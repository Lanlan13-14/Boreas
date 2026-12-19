use super::super::{OpCode, WsError, WsKeepaliveInterval, WsLimits, WsRole, WsStream};
use super::{Heartbeat, ManualClock, Phase, WS_V4_PONG_DEADLINE};
use crate::stream::Duplex;
use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct TestIo {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    budget: usize,
    waited: Arc<Mutex<Option<Duration>>>,
}

impl TestIo {
    fn new(input: Vec<u8>, budget: usize) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
            budget,
            waited: Arc::new(Mutex::new(None)),
        }
    }

    fn allow_writes(&mut self) {
        self.budget = usize::MAX;
    }
}

impl Read for TestIo {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(out)?;
        if read == 0 {
            Err(io::ErrorKind::WouldBlock.into())
        } else {
            Ok(read)
        }
    }
}

impl Write for TestIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.budget == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let take = bytes.len().min(self.budget);
        self.budget -= take;
        self.output.extend_from_slice(&bytes[..take]);
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Duplex for TestIo {
    fn has_buffered_input(&self) -> bool {
        self.input.position() < self.input.get_ref().len() as u64
    }

    fn enable_progress(&mut self) -> io::Result<bool> {
        Ok(true)
    }

    fn wait_progress(&self, timeout: Duration, _write: bool) -> io::Result<()> {
        *self.waited.lock().expect("wait record") = Some(timeout);
        Ok(())
    }
}

struct Harness {
    clock: ManualClock,
    ws: WsStream<TestIo>,
}

fn harness(role: WsRole, input: Vec<u8>, budget: usize) -> Harness {
    let clock = ManualClock::new(Instant::now());
    let mut ws = WsStream::new(TestIo::new(input, budget), role, WsLimits::default())
        .with_v4_heartbeat_clock(&clock);
    assert!(ws.enable_transport_progress().expect("progress enabled"));
    Harness { clock, ws }
}

fn interval(seconds: u64) -> WsKeepaliveInterval {
    WsKeepaliveInterval::new(seconds).expect("valid interval")
}

/// Decode every frame in `wire` without using the peer role checks: the test
/// inspects the mask bit itself to prove client mask parity.
fn frames(wire: &[u8]) -> Vec<(OpCode, bool, Vec<u8>)> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < wire.len() {
        assert!(wire.len() - pos >= 2, "truncated frame header");
        let first = wire[pos];
        let second = wire[pos + 1];
        let masked = second & 0x80 != 0;
        let mut length = usize::from(second & 0x7f);
        let mut header = 2usize;
        match length {
            126 => {
                assert!(wire.len() - pos >= header + 2, "truncated length");
                length = usize::from(u16::from_be_bytes([
                    wire[pos + header],
                    wire[pos + header + 1],
                ]));
                header += 2;
            }
            127 => {
                assert!(wire.len() - pos >= header + 8, "truncated length");
                length = usize::try_from(u64::from_be_bytes(
                    wire[pos + header..pos + header + 8]
                        .try_into()
                        .expect("eight length bytes"),
                ))
                .expect("test frame length");
                header += 8;
            }
            _ => {}
        }
        let mask = if masked {
            assert!(wire.len() - pos >= header + 4, "truncated mask");
            let mask = [
                wire[pos + header],
                wire[pos + header + 1],
                wire[pos + header + 2],
                wire[pos + header + 3],
            ];
            header += 4;
            Some(mask)
        } else {
            None
        };
        assert!(
            wire.len() - pos >= header + length,
            "truncated frame payload"
        );
        let mut payload = wire[pos + header..pos + header + length].to_vec();
        if let Some(mask) = mask {
            for (index, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        let opcode = OpCode::from_bits(first & 0x0f).expect("known opcode");
        frames.push((opcode, masked, payload));
        pos += header + length;
    }
    frames
}

fn typed(error: &io::Error) -> WsError {
    *error
        .get_ref()
        .and_then(|source| source.downcast_ref::<WsError>())
        .expect("typed WsError")
}

fn ping(masked: bool, payload: &[u8]) -> Vec<u8> {
    super::super::encode_frame(masked, true, OpCode::Ping, payload).expect("ping frame")
}

fn pong(masked: bool, payload: &[u8]) -> Vec<u8> {
    super::super::encode_frame(masked, true, OpCode::Pong, payload).expect("pong frame")
}

#[test]
fn response_only_never_originates_and_still_echoes_peer_ping() {
    for role in [WsRole::Client, WsRole::Server] {
        let mut harness = harness(role, Vec::new(), usize::MAX);
        assert_eq!(harness.ws.next_v4_heartbeat_wake(), None);

        harness.clock.advance(Duration::from_secs(300));
        harness.ws.progress_transport_io().expect("response-only");
        assert!(
            harness.ws.io.output.is_empty(),
            "response-only stream must not originate a Ping"
        );

        harness.ws.io.input = Cursor::new(ping(role == WsRole::Server, b"probe"));
        let mut out = [0u8; 1];
        assert_eq!(
            harness.ws.read(&mut out).expect_err("no data").kind(),
            io::ErrorKind::WouldBlock
        );
        let wire = frames(&harness.ws.io.output);
        assert_eq!(wire.len(), 1);
        assert_eq!(wire[0].0, OpCode::Pong);
        assert_eq!(wire[0].1, role == WsRole::Client, "client mask parity");
        assert_eq!(wire[0].2.as_slice(), b"probe");
    }
}

#[test]
fn one_second_interval_pings_then_arms_exactly_thirty_seconds() {
    for role in [WsRole::Client, WsRole::Server] {
        let mut harness = harness(role, Vec::new(), usize::MAX);
        let start = harness.clock.now();
        assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
        assert!(
            !harness.ws.configure_v4_heartbeat(Some(interval(1))),
            "activation is one-shot"
        );
        assert_eq!(
            harness.ws.next_v4_heartbeat_wake(),
            Some(start + Duration::from_secs(1))
        );

        harness.clock.advance(Duration::from_millis(999));
        harness.ws.progress_transport_io().expect("before interval");
        assert!(harness.ws.io.output.is_empty());

        harness.clock.advance(Duration::from_millis(1));
        harness.ws.progress_transport_io().expect("ping due");
        let wire = frames(&harness.ws.io.output);
        assert_eq!(wire.len(), 1);
        assert_eq!(wire[0].0, OpCode::Ping);
        assert_eq!(wire[0].1, role == WsRole::Client, "client mask parity");
        assert_eq!(wire[0].2.as_slice(), 1u64.to_be_bytes().as_slice());
        assert_eq!(
            harness.ws.next_v4_heartbeat_wake(),
            Some(harness.clock.now() + WS_V4_PONG_DEADLINE)
        );

        harness.clock.advance(Duration::from_millis(29_999));
        harness
            .ws
            .progress_transport_io()
            .expect("still inside Pong deadline");
        harness.clock.advance(Duration::from_millis(1));
        let error = harness
            .ws
            .progress_transport_io()
            .expect_err("Pong deadline expired");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(typed(&error), WsError::HeartbeatTimeout);
        assert!(harness.ws.failed);

        let error = harness.ws.read(&mut [0u8; 1]).expect_err("terminal link");
        assert_eq!(typed(&error), WsError::HeartbeatTimeout);
    }
}

#[test]
fn three_hundred_second_interval_and_matching_pong_preserve_cadence() {
    let mut harness = harness(WsRole::Client, Vec::new(), usize::MAX);
    let start = harness.clock.now();
    assert!(harness.ws.configure_v4_heartbeat(Some(interval(300))));

    harness.clock.advance(Duration::from_secs(299));
    harness.ws.progress_transport_io().expect("before 300 s");
    assert!(harness.ws.io.output.is_empty());

    harness.clock.advance(Duration::from_secs(1));
    harness.ws.progress_transport_io().expect("300 s ping");
    let wire = frames(&harness.ws.io.output);
    assert_eq!(wire.len(), 1);
    assert_eq!(wire[0].0, OpCode::Ping);
    assert_eq!(wire[0].2.as_slice(), 1u64.to_be_bytes().as_slice());

    // A matching Pong inside the fixed window clears the outstanding Ping. The
    // next Ping is still the independent 600 s schedule tick, not "now + 300".
    harness.clock.advance(Duration::from_secs(29));
    harness.ws.io.input = Cursor::new(pong(false, &1u64.to_be_bytes()));
    let mut out = [0u8; 1];
    assert_eq!(
        harness.ws.read(&mut out).expect_err("no data").kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        None
    );
    assert_eq!(
        harness.ws.next_v4_heartbeat_wake(),
        Some(start + Duration::from_secs(600))
    );

    harness.clock.advance(Duration::from_secs(270));
    harness.ws.progress_transport_io().expect("before 600 s");
    assert_eq!(frames(&harness.ws.io.output).len(), 1);
    harness.clock.advance(Duration::from_secs(1));
    harness.ws.progress_transport_io().expect("600 s ping");
    let wire = frames(&harness.ws.io.output);
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[1].0, OpCode::Ping);
    assert_eq!(wire[1].2.as_slice(), 2u64.to_be_bytes().as_slice());
}

#[test]
fn late_wake_emits_one_ping_not_a_catchup_burst() {
    let mut harness = harness(WsRole::Client, Vec::new(), usize::MAX);
    assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
    harness.clock.advance(Duration::from_secs(300));
    harness.ws.progress_transport_io().expect("late wake");
    let wire = frames(&harness.ws.io.output);
    assert_eq!(wire.len(), 1, "only one outstanding Ping per wake");
    assert_eq!(wire[0].0, OpCode::Ping);
    harness.ws.progress_transport_io().expect("no burst");
    assert_eq!(frames(&harness.ws.io.output).len(), 1);
}

#[test]
fn wrong_and_unsolicited_pongs_are_ignored_but_a_late_matching_pong_is_terminal() {
    let mut harness = harness(WsRole::Client, Vec::new(), usize::MAX);
    assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
    harness.clock.advance(Duration::from_secs(1));
    harness.ws.progress_transport_io().expect("ping");

    let mut wrong = 1u64.to_be_bytes();
    wrong[7] ^= 0xff;
    harness.ws.io.input = Cursor::new(pong(false, &wrong));
    let mut out = [0u8; 1];
    assert_eq!(
        harness.ws.read(&mut out).expect_err("no data").kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1)
    );

    harness.ws.io.input = Cursor::new(pong(false, &999u64.to_be_bytes()));
    assert_eq!(
        harness.ws.read(&mut out).expect_err("no data").kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1)
    );

    harness.clock.advance(WS_V4_PONG_DEADLINE);
    let error = harness.ws.progress_transport_io().expect_err("deadline");
    assert_eq!(typed(&error), WsError::HeartbeatTimeout);

    harness.ws.io.input = Cursor::new(pong(false, &1u64.to_be_bytes()));
    let error = harness
        .ws
        .read(&mut out)
        .expect_err("late Pong cannot revive");
    assert_eq!(typed(&error), WsError::HeartbeatTimeout);
}

#[test]
fn partial_ping_flush_starts_the_fixed_deadline_only_after_full_flush() {
    let mut harness = harness(WsRole::Client, Vec::new(), 3);
    assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
    harness.clock.advance(Duration::from_secs(1));
    harness.ws.progress_transport_io().expect("partial ping");
    assert_eq!(harness.ws.io.output.len(), 3, "header partially written");
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1)
    );
    assert_eq!(
        harness
            .ws
            .v4_heartbeat
            .as_ref()
            .unwrap()
            .pending
            .expect("pending ping")
            .phase,
        Phase::Queued
    );
    assert_eq!(
        harness.ws.next_v4_heartbeat_wake(),
        None,
        "blocked frame wakes on writability, not a timer"
    );

    harness.clock.advance(Duration::from_secs(30));
    harness
        .ws
        .progress_transport_io()
        .expect("queued ping has no deadline");

    harness.ws.io.allow_writes();
    harness.ws.progress_transport_io().expect("finish ping");
    assert_eq!(
        harness
            .ws
            .v4_heartbeat
            .as_ref()
            .unwrap()
            .pending
            .expect("pending ping")
            .phase,
        Phase::AwaitingPong {
            deadline: harness.clock.now() + WS_V4_PONG_DEADLINE
        }
    );
    harness.clock.advance(Duration::from_secs(29));
    harness.ws.progress_transport_io().expect("inside deadline");
    harness.clock.advance(Duration::from_secs(1));
    let error = harness
        .ws
        .progress_transport_io()
        .expect_err("deadline after full flush");
    assert_eq!(typed(&error), WsError::HeartbeatTimeout);
}

#[test]
fn backpressure_does_not_clobber_partial_data_pong_or_heartbeat_ping() {
    let mut harness = harness(WsRole::Client, Vec::new(), 4);
    assert_eq!(
        harness
            .ws
            .write(b"payload")
            .expect_err("partial data")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(harness.ws.write_active);
    assert_eq!(harness.ws.write_opcode, OpCode::Binary);
    assert_eq!(harness.ws.io.output.len(), 4);

    harness.ws.io.input = Cursor::new(ping(false, b"peer"));
    assert_eq!(
        harness.ws.read(&mut [0u8; 1]).expect_err("no data").kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(harness.ws.control_reply.is_some());
    assert_eq!(harness.ws.io.output.len(), 4, "no control clobbered data");

    assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
    harness.clock.advance(Duration::from_secs(1));
    harness
        .ws
        .progress_transport_io()
        .expect("queued behind data");
    assert_eq!(harness.ws.io.output.len(), 4);

    harness.ws.io.allow_writes();
    harness.ws.progress_transport_io().expect("pump data wire");
    assert!(
        harness.ws.write_active,
        "progress must not acknowledge the writer's frame"
    );
    assert_eq!(frames(&harness.ws.io.output).len(), 1);
    assert_eq!(
        harness.ws.write(b"payload").expect("exact retry"),
        7,
        "the original writer acknowledges the pumped slice exactly once"
    );
    harness
        .ws
        .progress_transport_io()
        .expect("send queued controls");
    let wire = frames(&harness.ws.io.output);
    assert_eq!(wire.len(), 3);
    assert_eq!(wire[0].0, OpCode::Binary);
    assert_eq!(wire[0].2.as_slice(), b"payload");
    assert_eq!(wire[1].0, OpCode::Pong);
    assert_eq!(wire[1].2.as_slice(), b"peer");
    assert_eq!(wire[2].0, OpCode::Ping);
    assert_eq!(wire[2].2.as_slice(), 1u64.to_be_bytes().as_slice());
    assert!(wire.iter().all(|frame| frame.1), "client masks every frame");
}

#[test]
fn progress_pumps_partial_data_and_exact_retry_does_not_duplicate_ciphertext() {
    let mut harness = harness(WsRole::Client, Vec::new(), 4);
    assert_eq!(
        harness
            .ws
            .write(b"payload")
            .expect_err("partial data")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(harness.ws.io.output.len(), 4);

    harness.ws.io.allow_writes();
    harness
        .ws
        .progress_transport_io()
        .expect("pump remaining data");
    assert!(
        harness.ws.write_active,
        "the unacknowledged writer still owns the active frame"
    );
    let full_len = harness.ws.io.output.len();
    assert!(full_len > 4);

    assert_eq!(harness.ws.write(b"payload").expect("exact slice retry"), 7);
    assert_eq!(
        harness.ws.io.output.len(),
        full_len,
        "the retry acknowledges the same encoded frame, it does not append one"
    );
    let wire = frames(&harness.ws.io.output);
    assert_eq!(wire.len(), 1);
    assert_eq!(wire[0].0, OpCode::Binary);
    assert_eq!(wire[0].2.as_slice(), b"payload");
    harness.ws.progress_transport_io().expect("nothing extra");
    assert_eq!(frames(&harness.ws.io.output).len(), 1);
}

#[test]
fn output_backpressure_does_not_hide_a_matching_pong() {
    let mut harness = harness(WsRole::Client, Vec::new(), usize::MAX);
    assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
    harness.clock.advance(Duration::from_secs(1));
    harness.ws.progress_transport_io().expect("ping");
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1)
    );

    // From here the socket cannot accept writes, but reads must still drain the
    // peer's Pong. A peer Ping also queues a Pong reply that cannot be written.
    harness.ws.io.budget = 0;
    let mut input = ping(false, b"peer");
    input.extend_from_slice(&pong(false, &1u64.to_be_bytes()));
    harness.ws.io.input = Cursor::new(input);
    assert_eq!(
        harness.ws.read(&mut [0u8; 1]).expect_err("no data").kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        None,
        "a readable matching Pong must clear even while replies are blocked"
    );
    assert!(
        harness.ws.control_reply.is_some(),
        "the blocked Pong reply is retained for later writability"
    );
}

#[test]
fn stalled_writer_with_full_control_backlog_has_no_busy_timer() {
    let mut harness = harness(WsRole::Client, Vec::new(), 0);
    assert_eq!(
        harness
            .ws
            .write(b"payload")
            .expect_err("stalled data")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(harness.ws.write_active);

    // One Pong occupies the active reply slot, 32 more fill the bounded queue,
    // while the stalled Binary frame owns the wire.
    for _ in 0..=32 {
        harness
            .ws
            .queue_control(OpCode::Pong, b"p".to_vec())
            .expect("bounded reply queue");
    }
    assert!(!harness.ws.can_queue_control());
    assert!(harness.ws.io.output.is_empty());

    assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
    harness.clock.advance(Duration::from_secs(1));
    assert_eq!(
        harness.ws.next_v4_heartbeat_wake(),
        None,
        "a full backlog must not advertise a due-now timer"
    );
    harness
        .ws
        .progress_transport_io()
        .expect("no spinner while backlogged");
    assert_eq!(harness.ws.next_v4_heartbeat_wake(), None);

    // Progress may finish writing the data bytes, but only the original writer's
    // exact retry acknowledges that frame. Until then the reply backlog stays
    // queued and the heartbeat stays unarmed.
    harness.ws.io.allow_writes();
    harness.ws.progress_transport_io().expect("pump data only");
    assert!(harness.ws.write_active);
    assert_eq!(frames(&harness.ws.io.output).len(), 1);
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        None
    );
    assert_eq!(harness.ws.write(b"payload").expect("acknowledge data"), 7);
    harness
        .ws
        .progress_transport_io()
        .expect("drain replies after acknowledgement");
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        None
    );
    assert_eq!(frames(&harness.ws.io.output).len(), 34);
    harness
        .ws
        .progress_transport_io()
        .expect("one delayed heartbeat");
    assert_eq!(
        harness.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1)
    );
    let wire = frames(&harness.ws.io.output);
    assert_eq!(wire.len(), 35, "data + 33 Pongs + exactly one Ping");
    assert_eq!(wire[0].0, OpCode::Binary);
    assert_eq!(wire[34].0, OpCode::Ping);
    assert_eq!(wire[34].2.as_slice(), 1u64.to_be_bytes().as_slice());
    let deadline = harness.clock.now() + WS_V4_PONG_DEADLINE;
    assert_eq!(harness.ws.next_v4_heartbeat_wake(), Some(deadline));
    harness.clock.advance(Duration::from_secs(1));
    harness.ws.progress_transport_io().expect("no catch-up");
    assert_eq!(frames(&harness.ws.io.output).len(), 35);
}

#[test]
fn next_wake_caps_idle_polling_and_stays_none_while_blocked() {
    let mut harness = harness(WsRole::Client, Vec::new(), usize::MAX);
    let start = harness.clock.now();
    assert_eq!(harness.ws.next_v4_heartbeat_wake(), None);
    assert!(harness.ws.configure_v4_heartbeat(Some(interval(1))));
    assert_eq!(
        harness.ws.next_v4_heartbeat_wake(),
        Some(start + Duration::from_secs(1))
    );
    harness.clock.advance(Duration::from_secs(1));
    harness.ws.progress_transport_io().expect("ping");
    assert_eq!(
        harness.ws.next_v4_heartbeat_wake(),
        Some(start + Duration::from_secs(1) + WS_V4_PONG_DEADLINE)
    );
    harness
        .ws
        .wait_transport_progress(Duration::from_secs(60), false)
        .expect("wait capped");
    assert_eq!(
        *harness.ws.io.waited.lock().expect("wait record"),
        Some(WS_V4_PONG_DEADLINE)
    );
}

#[test]
fn response_only_keeps_response_only_even_with_no_interval_configuration() {
    let mut harness = harness(WsRole::Server, Vec::new(), usize::MAX);
    assert!(harness.ws.configure_v4_heartbeat(None));
    assert!(!harness.ws.configure_v4_heartbeat(Some(interval(1))));
    assert!(!harness.ws.v4_heartbeat_active());
    harness.clock.advance(Duration::from_secs(300));
    harness.ws.progress_transport_io().expect("response-only");
    assert!(harness.ws.io.output.is_empty());
    assert_eq!(harness.ws.next_v4_heartbeat_wake(), None);
}

#[test]
fn fresh_connections_own_independent_pending_state_and_sequence() {
    let mut first = harness(WsRole::Client, Vec::new(), usize::MAX);
    let mut second = harness(WsRole::Client, Vec::new(), usize::MAX);
    let start = first.clock.now();
    assert!(first.ws.configure_v4_heartbeat(Some(interval(1))));
    assert!(second.ws.configure_v4_heartbeat(Some(interval(1))));
    first.clock.advance(Duration::from_secs(1));
    second.clock.advance(Duration::from_secs(1));
    first.ws.progress_transport_io().expect("first ping");
    second.ws.progress_transport_io().expect("second ping");
    assert_eq!(
        first.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1)
    );
    assert_eq!(
        second.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1)
    );
    first.clock.set(start + Duration::from_secs(2));
    first.ws.io.input = Cursor::new(pong(false, &1u64.to_be_bytes()));
    let mut out = [0u8; 1];
    assert_eq!(
        first.ws.read(&mut out).expect_err("no data").kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        first.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        None
    );
    assert_eq!(
        second.ws.v4_heartbeat.as_ref().unwrap().pending_sequence(),
        Some(1),
        "a Pong on one connection never clears another"
    );
}

#[test]
fn pure_heartbeat_state_is_independent_of_ws_frame_types() {
    let start = Instant::now();
    let mut heartbeat = Heartbeat::new(start);
    assert!(!heartbeat.is_active());
    assert!(heartbeat.configure(Some(interval(1)), start));
    assert_eq!(
        heartbeat.next_wake(start),
        Some(start + Duration::from_secs(1))
    );
    assert_eq!(heartbeat.poll_ping(start), Ok(None));
    assert_eq!(
        heartbeat.poll_ping(start + Duration::from_secs(1)),
        Ok(Some(1))
    );
    assert_eq!(heartbeat.pending_sequence(), Some(1));
    assert_eq!(heartbeat.awaiting_deadline(), None);
    assert!(!heartbeat.on_pong(start, 1).expect("not expired"));
    heartbeat.on_ping_flushed(start + Duration::from_secs(1), 1);
    assert_eq!(
        heartbeat.awaiting_deadline(),
        Some(start + Duration::from_secs(1) + WS_V4_PONG_DEADLINE)
    );
    assert!(
        !heartbeat
            .on_pong(start + Duration::from_secs(2), 2)
            .expect("wrong")
    );
    assert!(
        heartbeat
            .on_pong(start + Duration::from_secs(2), 1)
            .expect("match")
    );
    assert_eq!(heartbeat.pending_sequence(), None);
}
