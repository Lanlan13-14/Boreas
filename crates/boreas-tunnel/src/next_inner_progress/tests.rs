//! Unit tests for the non-blocking verified named-inner progress wrapper.
//!
//! The wrapper is exercised against a controlled transport model that mirrors
//! the exact reviewed backend contract used here:
//!
//! * `read_plaintext` returns `WouldBlock` for both `WANT_READ` and
//!   `WANT_WRITE`, `UnexpectedEof` for a terminated stream, and never treats a
//!   ready condition as a terminal state;
//! * `write_plaintext` acknowledges bytes only with `Ok(n)`, may return
//!   `WouldBlock` after retaining a partially consumed slice, and requires the
//!   *same* slice (pointer, length and contents) to be retried;
//! * the outer `Box<dyn Duplex>` only ever sees `progress_io`, `flush` and
//!   readiness calls from this wrapper, so a partially acknowledged WebSocket
//!   frame cannot be rewritten by a second caller.
//!
//! No fake TLS transcript is used and no v3/BWG fallback is present. The real
//! OpenSSL fixture remains the OpenSSL CI job's responsibility; these tests pin
//! the wrapper's scheduling, retry and fail-closed rules.

use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    rc::Rc,
    time::{Duration, Instant},
};

use crate::{
    next_transport::{SessionRole, WssHeartbeatActivation},
    ws::WsKeepaliveInterval,
};

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteStep {
    Accept(usize),
    OverAck(usize),
    WouldBlock,
    Interrupted,
    Eof,
    Fatal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ReadStep {
    Data(Vec<u8>),
    WouldBlock,
    Interrupted,
    Eof,
    Fatal,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum WaitReply {
    Ready,
    #[default]
    TimedOut,
    Unsupported,
    Error(io::ErrorKind),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WriteCall {
    ptr: usize,
    len: usize,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct ModelState {
    read_steps: VecDeque<ReadStep>,
    read_pending: Vec<u8>,
    read_calls: u64,
    write_steps: VecDeque<WriteStep>,
    write_calls: Vec<WriteCall>,
    last_blocked: Option<WriteCall>,
    retry_violations: usize,
    wait_calls: Vec<(Duration, bool)>,
    wait_reply: WaitReply,
    progress_calls: u64,
    flush_calls: u64,
    enable_reply: bool,
    activation_reply: bool,
    activation_applied: bool,
    order: Vec<&'static str>,
    heartbeat: Option<Instant>,
    heartbeat_timeout: bool,
    outer_pending: bool,
    outer_writes: u64,
}

#[derive(Clone)]
struct Model {
    state: Rc<RefCell<ModelState>>,
}

impl Model {
    fn new() -> (Self, Rc<RefCell<ModelState>>) {
        let state = Rc::new(RefCell::new(ModelState {
            enable_reply: true,
            activation_reply: true,
            ..ModelState::default()
        }));
        (
            Self {
                state: Rc::clone(&state),
            },
            state,
        )
    }
}

impl PlaintextIo for Model {
    fn read_plaintext(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut state = self.state.borrow_mut();
        state.read_calls += 1;
        if !state.read_pending.is_empty() {
            let take = state.read_pending.len().min(out.len());
            out[..take].copy_from_slice(&state.read_pending[..take]);
            state.read_pending.drain(..take);
            return Ok(take);
        }
        match state.read_steps.pop_front() {
            Some(ReadStep::Data(bytes)) => {
                state.read_pending = bytes;
                let take = state.read_pending.len().min(out.len());
                out[..take].copy_from_slice(&state.read_pending[..take]);
                state.read_pending.drain(..take);
                Ok(take)
            }
            Some(ReadStep::WouldBlock) | None => Err(io::ErrorKind::WouldBlock.into()),
            Some(ReadStep::Interrupted) => Err(io::ErrorKind::Interrupted.into()),
            Some(ReadStep::Eof) => Err(io::ErrorKind::UnexpectedEof.into()),
            Some(ReadStep::Fatal) => Err(io::Error::other("record failure")),
        }
    }

    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
        let call = WriteCall {
            ptr: buf.as_ptr() as usize,
            len: buf.len(),
            bytes: buf.to_vec(),
        };
        let mut state = self.state.borrow_mut();
        if state
            .last_blocked
            .as_ref()
            .is_some_and(|expected| *expected != call)
        {
            state.retry_violations += 1;
        }
        state.write_calls.push(call.clone());
        match state.write_steps.pop_front() {
            Some(WriteStep::Accept(count)) => {
                let count = count.min(buf.len());
                if count > 0 {
                    state.last_blocked = None;
                }
                Ok(count)
            }
            Some(WriteStep::OverAck(count)) => {
                state.last_blocked = None;
                Ok(count)
            }
            Some(WriteStep::WouldBlock) => {
                state.last_blocked = Some(call);
                Err(io::ErrorKind::WouldBlock.into())
            }
            Some(WriteStep::Interrupted) => Err(io::ErrorKind::Interrupted.into()),
            Some(WriteStep::Eof) => {
                state.last_blocked = None;
                Err(io::ErrorKind::UnexpectedEof.into())
            }
            Some(WriteStep::Fatal) => {
                state.last_blocked = None;
                Err(io::Error::other("record failure"))
            }
            None => {
                state.last_blocked = None;
                Ok(buf.len())
            }
        }
    }

    fn clear_deadline(&self) -> io::Result<()> {
        self.state.borrow_mut().order.push("clear");
        Ok(())
    }

    fn apply_heartbeat(&mut self, _activation: WssHeartbeatActivation) -> io::Result<()> {
        let mut state = self.state.borrow_mut();
        state.order.push("activation");
        state.activation_applied = true;
        if state.activation_reply {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidInput.into())
        }
    }

    fn enable_progress(&mut self) -> io::Result<bool> {
        let mut state = self.state.borrow_mut();
        state.order.push("enable");
        Ok(state.enable_reply)
    }

    fn progress_io(&mut self) -> io::Result<ProgressIo> {
        let mut state = self.state.borrow_mut();
        state.progress_calls += 1;
        if state.heartbeat_timeout {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                WsError::HeartbeatTimeout,
            ));
        }
        Ok(ProgressIo {
            advanced: false,
            read: true,
            write: false,
        })
    }

    fn flush_outer(&mut self) -> io::Result<()> {
        self.state.borrow_mut().flush_calls += 1;
        Ok(())
    }

    fn wait_progress(&self, timeout: Duration, write: bool) -> io::Result<()> {
        let mut state = self.state.borrow_mut();
        state.wait_calls.push((timeout, write));
        match state.wait_reply {
            WaitReply::Ready => Ok(()),
            WaitReply::TimedOut => Err(io::ErrorKind::TimedOut.into()),
            WaitReply::Unsupported => Err(io::ErrorKind::Unsupported.into()),
            WaitReply::Error(kind) => Err(kind.into()),
        }
    }

    fn has_pending_output(&self) -> bool {
        self.state.borrow().outer_pending
    }

    fn has_buffered_input(&self) -> bool {
        !self.state.borrow().read_pending.is_empty()
    }

    fn heartbeat_wake(&self) -> Option<Instant> {
        self.state.borrow().heartbeat
    }

    fn matched_pongs(&self) -> Option<u64> {
        None
    }
}

fn activation() -> WssHeartbeatActivation {
    let interval = WsKeepaliveInterval::new(30).expect("valid interval");
    WssHeartbeatActivation::from_verified_roles(SessionRole::Core, SessionRole::Edge, interval)
        .expect("authenticated role pair")
}

fn direct(model: Model) -> InnerProgress<Model> {
    InnerProgress::from_test_transport(model, NextTransport::Direct, None)
        .expect("Direct requires no WSS activation")
}

fn wss(model: Model) -> InnerProgress<Model> {
    InnerProgress::from_test_transport(model, NextTransport::Wss, Some(activation()))
        .expect("WSS requires one activation")
}

fn expired_deadline() -> Instant {
    Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("clock supports one second in the past")
}

#[test]
fn direct_and_wss_activation_requirements_fail_closed() {
    let (model, _) = Model::new();
    assert_eq!(
        InnerProgress::from_test_transport(model, NextTransport::Direct, Some(activation())).err(),
        Some(InnerProgressError::ActivationMismatch)
    );

    let (model, _) = Model::new();
    assert_eq!(
        InnerProgress::from_test_transport(model, NextTransport::Wss, None).err(),
        Some(InnerProgressError::ActivationMismatch)
    );
}

#[test]
fn enable_orders_clear_role_activation_and_progress_and_refuses_io_before_it() {
    let (model, state) = Model::new();
    let mut progress = wss(model);

    assert_eq!(progress.phase(), Phase::Dormant);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Err(InnerProgressError::NotEnabled)
    );
    assert_eq!(
        progress.queue_plaintext(b"x"),
        Err(InnerProgressError::NotEnabled)
    );
    assert!(state.borrow().write_calls.is_empty());
    assert_eq!(state.borrow().progress_calls, 0);

    progress.enable().expect("activation succeeds");
    assert_eq!(progress.phase(), Phase::Active);
    assert_eq!(
        state.borrow().order,
        vec!["clear", "activation", "enable"],
        "deadline clear, role activation, then progress"
    );
    assert!(state.borrow().activation_applied);

    progress.enable().expect("idempotent enable");
    assert_eq!(
        state.borrow().order,
        vec!["clear", "activation", "enable"],
        "activation is consumed exactly once"
    );
}

#[test]
fn direct_activation_skips_the_wss_role_hook() {
    let (model, state) = Model::new();
    let mut progress = direct(model);
    progress.enable().expect("Direct enable");
    assert_eq!(state.borrow().order, vec!["clear", "enable"]);
    assert!(!state.borrow().activation_applied);
}

#[test]
fn wss_progress_refusal_after_activation_never_revives() {
    let (model, state) = Model::new();
    state.borrow_mut().enable_reply = false;
    let mut progress = wss(model);
    assert_eq!(progress.enable(), Err(InnerProgressError::ProgressDisabled));
    assert_eq!(progress.phase(), Phase::Failed);
    assert!(state.borrow().activation_applied);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Err(InnerProgressError::Poisoned)
    );
    assert_eq!(progress.next_wake(Instant::now()), None);
}

#[test]
fn failed_role_activation_never_enables_or_schedules() {
    let (model, state) = Model::new();
    state.borrow_mut().activation_reply = false;
    let mut progress = wss(model);
    assert_eq!(
        progress.enable(),
        Err(InnerProgressError::ActivationMismatch)
    );
    assert_eq!(progress.phase(), Phase::Failed);
    assert_eq!(state.borrow().order, vec!["clear", "activation"]);
    assert!(!state.borrow().order.contains(&"enable"));
    assert_eq!(progress.next_wake(Instant::now()), None);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Err(InnerProgressError::Poisoned)
    );
}

#[test]
fn would_block_read_is_idle_and_a_later_read_succeeds() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .read_steps
        .push_back(ReadStep::WouldBlock);
    state
        .borrow_mut()
        .read_steps
        .push_back(ReadStep::Data(vec![1, 2, 3]));
    let mut progress = direct(model);
    progress.enable().expect("enable");

    assert!(matches!(
        progress.read_plaintext(&mut [0u8; 8], None),
        Ok(ReadOutcome::Idle { .. })
    ));
    assert_eq!(progress.phase(), Phase::Active);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 8], None),
        Ok(ReadOutcome::Data(3))
    );
    assert_eq!(progress.stats().read_would_block, 1);
    assert_eq!(progress.stats().read_bytes, 3);
}

#[test]
fn read_eof_is_stable_and_never_reopens_the_connection() {
    let (model, state) = Model::new();
    state.borrow_mut().read_steps.push_back(ReadStep::Eof);
    let mut progress = direct(model);
    progress.enable().expect("enable");

    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Ok(ReadOutcome::Closed)
    );
    assert_eq!(progress.phase(), Phase::Closed);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Ok(ReadOutcome::Closed)
    );
    assert_eq!(state.borrow().read_calls, 1);
    assert_eq!(
        progress.queue_plaintext(b"x"),
        Err(InnerProgressError::Closed)
    );
}

#[test]
fn fatal_read_poisons_without_any_fallback_path() {
    let (model, state) = Model::new();
    state.borrow_mut().read_steps.push_back(ReadStep::Fatal);
    let mut progress = direct(model);
    progress.enable().expect("enable");

    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Err(InnerProgressError::RecordLayer)
    );
    assert_eq!(progress.phase(), Phase::Failed);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Err(InnerProgressError::Poisoned)
    );
    assert_eq!(
        progress.wait_progress(Duration::from_secs(1), false),
        Err(InnerProgressError::Poisoned)
    );
}

#[test]
fn would_block_write_retries_the_exact_same_slice() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::WouldBlock);
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(5));
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"hello"), Ok(5));

    let first = progress.flush_plaintext(None).expect("flush");
    assert_eq!(first.wrote, 0);
    assert!(first.blocked);
    assert!(progress.is_write_blocked());
    assert!(progress.needs_write());

    let second = progress.flush_plaintext(None).expect("retry flush");
    assert_eq!(second.wrote, 5);
    assert!(!second.blocked);
    assert_eq!(progress.retained_len(), 0);

    let state = state.borrow();
    assert_eq!(state.retry_violations, 0);
    assert_eq!(state.write_calls.len(), 2);
    assert_eq!(state.write_calls[0], state.write_calls[1]);
    assert_eq!(state.write_calls[1].bytes, b"hello");
}

#[test]
fn partial_acknowledgement_advances_only_by_the_acknowledged_count() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(2));
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::WouldBlock);
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(3));
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"abcde"), Ok(5));

    let first = progress.flush_plaintext(None).expect("flush");
    assert_eq!(first.wrote, 2);
    assert!(first.blocked);
    assert_eq!(progress.retained_len(), 3);

    let second = progress.flush_plaintext(None).expect("retry flush");
    assert_eq!(second.wrote, 3);
    assert!(!second.blocked);
    assert_eq!(progress.retained_len(), 0);

    let state = state.borrow();
    assert_eq!(state.retry_violations, 0);
    assert_eq!(state.write_calls.len(), 3);
    assert_eq!(state.write_calls[0].bytes, b"abcde");
    assert_eq!(state.write_calls[1].bytes, b"cde");
    assert_eq!(state.write_calls[2].bytes, b"cde");
}

#[test]
fn queueing_while_blocked_never_disturbs_the_retained_slice() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::WouldBlock);
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(4));
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(3));
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"aaaa"), Ok(4));

    let first = progress.flush_plaintext(None).expect("flush");
    assert!(first.blocked);
    assert_eq!(progress.queue_plaintext(b"bbb"), Ok(3));
    let second = progress.flush_plaintext(None).expect("retry flush");
    assert_eq!(second.wrote, 7);
    assert!(!second.blocked);
    assert_eq!(progress.retained_len(), 0);

    let state = state.borrow();
    assert_eq!(state.retry_violations, 0);
    assert_eq!(state.write_calls[0].bytes, b"aaaa");
    assert_eq!(state.write_calls[1].bytes, b"aaaa");
    assert_eq!(state.write_calls[2].bytes, b"bbb");
}

#[test]
fn retained_queue_is_bounded_and_reports_zero_acceptance() {
    let (model, _) = Model::new();
    let mut progress = direct(model);
    progress.enable().expect("enable");

    let full = vec![7u8; MAX_RETAINED_PLAINTEXT];
    assert_eq!(progress.queue_plaintext(&full), Ok(MAX_RETAINED_PLAINTEXT));
    assert_eq!(progress.retained_len(), MAX_RETAINED_PLAINTEXT);
    assert_eq!(progress.queue_plaintext(b"x"), Ok(0));
    assert_eq!(progress.retained_len(), MAX_RETAINED_PLAINTEXT);
    assert_eq!(progress.stats().queue_rejected_bytes, 1);

    let flushed = progress.flush_plaintext(None).expect("flush");
    assert_eq!(flushed.wrote, MAX_RETAINED_PLAINTEXT);
    assert_eq!(progress.retained_len(), 0);
}

#[test]
fn idle_progress_drives_outer_progress_and_flush_without_writing_a_frame() {
    let (model, state) = Model::new();
    let mut progress = wss(model);
    progress.enable().expect("enable");

    let idle = progress.read_plaintext(&mut [], None).expect("idle read");
    assert!(matches!(
        idle,
        ReadOutcome::Idle {
            advanced: _,
            write_interest: false
        }
    ));
    let flushed = progress.flush_plaintext(None).expect("idle flush");
    assert_eq!(flushed.wrote, 0);
    assert!(!flushed.blocked);

    let state = state.borrow();
    assert!(
        state.progress_calls >= 2,
        "outer progress ran on idle steps"
    );
    assert!(state.flush_calls >= 2, "outer flush ran on idle steps");
    assert_eq!(
        state.outer_writes, 0,
        "the wrapper never writes a raw frame"
    );
    assert!(state.write_calls.is_empty());
}

#[test]
fn heartbeat_wake_is_transport_owned_and_not_synthesized_by_backpressure() {
    let (model, state) = Model::new();
    let wake = Instant::now() + Duration::from_secs(17);
    state.borrow_mut().heartbeat = Some(wake);
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::WouldBlock);
    let mut progress = wss(model);
    progress.enable().expect("enable");
    assert_eq!(progress.next_wake(Instant::now()), Some(wake));

    assert_eq!(progress.queue_plaintext(b"queued"), Ok(6));
    let blocked = progress.flush_plaintext(None).expect("flush");
    assert!(blocked.blocked);
    assert_eq!(
        progress.next_wake(Instant::now()),
        Some(wake),
        "backpressure does not replace the real heartbeat deadline"
    );

    let (model, state) = Model::new();
    state.borrow_mut().heartbeat = Some(wake);
    let mut direct_progress = direct(model);
    direct_progress.enable().expect("enable");
    assert_eq!(
        direct_progress.next_wake(Instant::now()),
        None,
        "Direct mux liveness is not this WSS timer"
    );
}

#[test]
fn wait_timeout_is_normal_and_pending_write_is_combined() {
    let (model, state) = Model::new();
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"abc"), Ok(3));

    assert_eq!(
        progress.wait_progress(Duration::from_secs(1), false),
        Ok(WaitOutcome::TimedOut)
    );
    assert_eq!(
        state.borrow().wait_calls,
        vec![(Duration::from_secs(1), true)]
    );

    state.borrow_mut().wait_reply = WaitReply::Ready;
    assert_eq!(
        progress.wait_progress(Duration::from_secs(1), false),
        Ok(WaitOutcome::Ready)
    );
    state.borrow_mut().wait_reply = WaitReply::Unsupported;
    assert_eq!(
        progress.wait_progress(Duration::from_secs(1), false),
        Ok(WaitOutcome::Unsupported)
    );

    assert_eq!(
        progress.wait_progress(Duration::ZERO, false),
        Err(InnerProgressError::InvalidTimeout)
    );
    assert_eq!(state.borrow().wait_calls.len(), 3);
}

#[test]
fn expired_deadline_fails_before_touching_the_transport() {
    let (model, state) = Model::new();
    let mut progress = direct(model);
    progress.enable().expect("enable");
    let before = state.borrow().progress_calls;

    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], Some(expired_deadline())),
        Err(InnerProgressError::Deadline)
    );
    assert_eq!(
        progress.flush_plaintext(Some(expired_deadline())),
        Err(InnerProgressError::Deadline)
    );
    assert_eq!(state.borrow().progress_calls, before);
}

#[test]
fn interrupted_write_retries_the_same_slice_then_succeeds() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Interrupted);
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(3));
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"xyz"), Ok(3));

    let outcome = progress.flush_plaintext(None).expect("flush");
    assert_eq!(outcome.wrote, 3);
    assert!(!outcome.blocked);
    let state = state.borrow();
    assert_eq!(state.retry_violations, 0);
    assert_eq!(state.write_calls[0], state.write_calls[1]);
}

#[test]
fn zero_and_over_acknowledged_writes_poison_the_wrapper() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(0));
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"a"), Ok(1));
    let outcome = progress.flush_plaintext(None).expect("flush");
    assert_eq!(outcome.failure, Some(InnerProgressError::WriteZero));
    assert_eq!(progress.phase(), Phase::Failed);

    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::OverAck(9));
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"a"), Ok(1));
    let outcome = progress.flush_plaintext(None).expect("flush");
    assert_eq!(outcome.failure, Some(InnerProgressError::InvalidProgress));
    assert_eq!(progress.phase(), Phase::Failed);
}

#[test]
fn write_eof_marks_closed_and_preserves_the_acknowledged_count() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(2));
    state.borrow_mut().write_steps.push_back(WriteStep::Eof);
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"abcd"), Ok(4));

    let outcome = progress.flush_plaintext(None).expect("flush");
    assert_eq!(outcome.wrote, 2);
    assert!(outcome.ended);
    assert_eq!(progress.phase(), Phase::Closed);
    assert_eq!(progress.retained_len(), 0);
}

#[test]
fn idle_pump_reads_retains_and_delivers_without_a_second_backend_read() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .read_steps
        .push_back(ReadStep::Data(vec![9, 8, 7]));
    let mut progress = wss(model);
    progress.enable().expect("enable");

    assert_eq!(
        progress.pump_idle(None),
        Ok(IdlePump::Retained {
            bytes: 3,
            advanced: false
        })
    );
    assert_eq!(progress.retained_input_len(), 3);
    assert!(progress.has_buffered_input());
    assert_eq!(state.borrow().read_calls, 1);

    let mut out = [0u8; 3];
    assert_eq!(
        progress.read_plaintext(&mut out, None),
        Ok(ReadOutcome::Data(3))
    );
    assert_eq!(out, [9, 8, 7]);
    assert_eq!(progress.retained_input_len(), 0);
    assert!(!progress.has_buffered_input());
    assert_eq!(
        state.borrow().read_calls,
        1,
        "retained bytes are delivered before another backend read"
    );
}

#[test]
fn idle_pump_stops_at_the_retained_input_bound() {
    let (model, state) = Model::new();
    for _ in 0..(MAX_RETAINED_INPUT / IDLE_READ_BYTES) {
        state
            .borrow_mut()
            .read_steps
            .push_back(ReadStep::Data(vec![0xAB; IDLE_READ_BYTES]));
    }
    let mut progress = wss(model);
    progress.enable().expect("enable");

    for _ in 0..(MAX_RETAINED_INPUT / IDLE_READ_BYTES) {
        assert!(matches!(
            progress.pump_idle(None),
            Ok(IdlePump::Retained { .. })
        ));
    }
    assert_eq!(progress.retained_input_len(), MAX_RETAINED_INPUT);
    assert_eq!(
        progress.pump_idle(None),
        Ok(IdlePump::Backpressured { advanced: false })
    );
    assert_eq!(
        state.borrow().read_calls,
        (MAX_RETAINED_INPUT / IDLE_READ_BYTES) as u64,
        "no backend read occurs while the retained bound is full"
    );
}

#[test]
fn idle_pump_would_block_is_a_normal_wake() {
    let (model, state) = Model::new();
    let mut progress = wss(model);
    progress.enable().expect("enable");

    assert_eq!(
        progress.pump_idle(None),
        Ok(IdlePump::Idle {
            write_interest: false,
            advanced: false
        })
    );
    assert!(state.borrow().progress_calls >= 1);
    assert!(!progress.needs_write());
}

#[test]
fn close_preserves_already_retained_final_plaintext() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .read_steps
        .push_back(ReadStep::Data(vec![4, 5]));
    state.borrow_mut().read_steps.push_back(ReadStep::Eof);
    let mut progress = direct(model);
    progress.enable().expect("enable");

    assert_eq!(
        progress.pump_idle(None),
        Ok(IdlePump::Retained {
            bytes: 2,
            advanced: false
        })
    );
    assert_eq!(progress.pump_idle(None), Ok(IdlePump::Closed));
    assert_eq!(progress.phase(), Phase::Closed);
    assert_eq!(progress.retained_input_len(), 2);

    let mut out = [0u8; 2];
    assert_eq!(
        progress.read_plaintext(&mut out, None),
        Ok(ReadOutcome::Data(2))
    );
    assert_eq!(out, [4, 5]);
    assert_eq!(
        progress.read_plaintext(&mut out, None),
        Ok(ReadOutcome::Closed)
    );
}

#[test]
fn retained_write_is_retried_before_any_unrelated_read() {
    let (model, state) = Model::new();
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::WouldBlock);
    state
        .borrow_mut()
        .write_steps
        .push_back(WriteStep::Accept(3));
    state
        .borrow_mut()
        .read_steps
        .push_back(ReadStep::Data(vec![1]));
    let mut progress = direct(model);
    progress.enable().expect("enable");
    assert_eq!(progress.queue_plaintext(b"abc"), Ok(3));

    let blocked = progress.flush_plaintext(None).expect("flush");
    assert!(blocked.blocked);
    let read_calls = state.borrow().read_calls;
    let progress_calls = state.borrow().progress_calls;
    assert!(matches!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Ok(ReadOutcome::Idle {
            write_interest: true,
            advanced: _
        })
    ));
    assert_eq!(
        state.borrow().read_calls,
        read_calls,
        "no SSL_read is issued while the exact write slice is outstanding"
    );
    assert_eq!(state.borrow().write_calls.len(), 1);
    assert!(
        state.borrow().progress_calls > progress_calls,
        "outer progress still drains the transport while SSL_write is pending"
    );

    let retried = progress.flush_plaintext(None).expect("retry flush");
    assert_eq!(retried.wrote, 3);
    assert_eq!(state.borrow().retry_violations, 0);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Ok(ReadOutcome::Data(1))
    );
}

#[test]
fn wss_heartbeat_timeout_is_terminal_and_distinct() {
    let (model, state) = Model::new();
    let mut progress = wss(model);
    progress.enable().expect("enable");
    state.borrow_mut().heartbeat_timeout = true;

    assert_eq!(
        progress.drive_outer(None),
        Err(InnerProgressError::WssHeartbeatTimeout)
    );
    assert_eq!(progress.phase(), Phase::Failed);
    assert_eq!(
        progress.read_plaintext(&mut [0u8; 1], None),
        Err(InnerProgressError::Poisoned)
    );
    assert_eq!(progress.next_wake(Instant::now()), None);
}
