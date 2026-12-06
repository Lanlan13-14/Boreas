use boreas_proto::next::{
    FrameHeader,
    lane_credit::{ConnCredit, ConnCreditError, LaneId},
    open::{OpenError, STREAM_OPEN_LEN, StreamOpen, StreamOpenFields},
};

use super::*;
use crate::next_stream::{MAX_CONCURRENT_STREAMS, Refusal};

const MAX_ID: u32 = 0x7FFF_FFFF;

fn driver(role: Role, max_concurrent: u8) -> MuxDriver {
    MuxDriver::new(role, max_concurrent).expect("valid test driver")
}

fn wire(raw: u32) -> StreamId {
    StreamId::from_wire(raw).expect("valid test identifier")
}

fn frame_bytes(kind: FrameKind, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let header =
        FrameHeader::new(kind, stream_id, payload.len() as u32).expect("valid test frame header");
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn decode_one(bytes: &[u8]) -> Frame {
    let mut decoder = Decoder::new();
    decoder
        .push(bytes)
        .expect("complete frame")
        .into_frame()
        .expect("one frame")
}

fn open_body(class_code: u8) -> StreamOpen {
    StreamOpen::new(StreamOpenFields {
        class: class_code,
        request_id: 0x0102_0304_0506_0708,
        auth_epoch: 0x1112_1314_1516_1718,
        target_core: 0x2122,
        capability: 0x3132_3334,
        address_ref: [0x41; 16],
        idempotency_key: [0x51; 16],
    })
}

fn open_payload(class_code: u8) -> [u8; STREAM_OPEN_LEN] {
    open_body(class_code).encode()
}

fn open_bytes(id: u32, class: Lane) -> Vec<u8> {
    open_bytes_for_code(id, class.code())
}

fn open_bytes_for_code(id: u32, class_code: u8) -> Vec<u8> {
    frame_bytes(FrameKind::StreamOpen, id, &open_payload(class_code))
}

fn fin_bytes(id: u32) -> Vec<u8> {
    frame_bytes(FrameKind::StreamFin, id, &[])
}

fn data_bytes(id: u32, payload: &[u8]) -> Vec<u8> {
    frame_bytes(FrameKind::StreamData, id, payload)
}

fn rst_bytes(id: u32, code: u16) -> Vec<u8> {
    frame_bytes(FrameKind::StreamRst, id, &code.to_be_bytes())
}

fn goaway_bytes(last: u32, code: u16) -> Vec<u8> {
    let payload = GoAway::new(last, code, 0, 0)
        .expect("valid test goaway")
        .encode();
    frame_bytes(FrameKind::GoAway, 0, &payload)
}

fn conn_credit_wire(lane: u8, released_total: u64) -> Vec<u8> {
    let mut payload = [0u8; 12];
    payload[0] = lane;
    payload[4..].copy_from_slice(&released_total.to_be_bytes());
    frame_bytes(FrameKind::ConnCredit, 0, &payload)
}

fn push_ok(driver: &mut MuxDriver, bytes: &[u8]) -> Step {
    driver.push(bytes).expect("push should succeed")
}

fn expect_open(step: Step) -> OpenNotice {
    match step.into_event() {
        Some(DriverEvent::Open(open)) => open,
        other => panic!("expected open, got {other:?}"),
    }
}

fn expect_data(step: Step) -> DataNotice {
    match step.into_event() {
        Some(DriverEvent::Data(data)) => data,
        other => panic!("expected data, got {other:?}"),
    }
}

fn expect_fin(step: Step) -> FinOutcome {
    match step.into_event() {
        Some(DriverEvent::Fin { outcome, .. }) => outcome,
        other => panic!("expected fin, got {other:?}"),
    }
}

fn expect_reset(step: Step) -> (u16, ResetOutcome) {
    match step.into_event() {
        Some(DriverEvent::Reset { code, outcome, .. }) => (code, outcome),
        other => panic!("expected reset, got {other:?}"),
    }
}

fn expect_credit(step: Step) -> ConnCredit {
    match step.into_event() {
        Some(DriverEvent::ConnCredit(credit)) => credit,
        other => panic!("expected conn credit, got {other:?}"),
    }
}

fn admit_open(driver: &mut MuxDriver, id: u32, class: Lane) {
    let step = push_ok(driver, &open_bytes(id, class));
    let open = expect_open(step);
    assert_eq!(open.id(), wire(id));
    assert_eq!(open.encoded_class(), class.code());
    assert_eq!(
        driver.admit_pending(wire(id), class),
        Ok(PeerOpen::Accepted {
            id: wire(id),
            class
        })
    );
}

#[test]
fn fragmented_frame_buffers_and_stops_at_one_event() {
    let mut driver = driver(Role::Initiator, 4);
    let open = open_bytes(2, Lane::Business);

    let step = push_ok(&mut driver, &open[..10]);
    assert_eq!(step.consumed(), 10);
    assert!(step.event().is_none());
    assert_eq!(driver.buffered_len(), 10);
    assert_eq!(driver.active_streams(), 0);

    let step = push_ok(&mut driver, &open[10..]);
    assert_eq!(step.consumed(), open.len() - 10);
    let notice = expect_open(step);
    assert_eq!(notice.id(), wire(2));
    assert_eq!(notice.encoded_class(), Lane::Business.code());
    assert_eq!(notice.body(), open_body(Lane::Business.code()));
    assert_eq!(notice.body().class(), Lane::Business.code());
    assert_eq!(notice.body().encode(), open_payload(Lane::Business.code()));
    assert_eq!(notice.body().encode().len(), STREAM_OPEN_LEN);
    assert_eq!(driver.buffered_len(), 0);

    // The open is classified but not owned or accounted for.
    assert_eq!(driver.active_streams(), 0);
    assert_eq!(driver.next_peer_id(), Some(wire(2)));
    assert_eq!(driver.pending_id(), Some(wire(2)));

    // No byte, not even an empty slice, is touched before the decision.
    assert_eq!(driver.push(&[]).unwrap_err(), DriverError::AdmissionPending);
    assert_eq!(
        driver
            .push(&conn_credit_wire(Lane::Business.code(), 1))
            .unwrap_err(),
        DriverError::AdmissionPending
    );
    assert_eq!(driver.pending_id(), Some(wire(2)));
    assert_eq!(driver.reject_pending(wire(2)), Ok(()));
    assert_eq!(driver.pending_id(), None);
}

#[test]
fn coalesced_frames_consume_exactly_one_frame_each() {
    let mut driver = driver(Role::Initiator, 4);
    let open = open_bytes(2, Lane::Business);
    let open_len = open.len();
    let fin = fin_bytes(2);
    let mut coalesced = open;
    coalesced.extend_from_slice(&fin);

    let step = push_ok(&mut driver, &coalesced);
    assert_eq!(step.consumed(), open_len);
    assert_eq!(expect_open(step).id(), wire(2));

    // The following FIN is not parsed ahead of admission.
    assert_eq!(
        driver.push(&coalesced[open_len..]).unwrap_err(),
        DriverError::AdmissionPending
    );
    assert_eq!(
        driver.admit_pending(wire(2), Lane::Business),
        Ok(PeerOpen::Accepted {
            id: wire(2),
            class: Lane::Business
        })
    );

    let step = push_ok(&mut driver, &coalesced[open_len..]);
    assert_eq!(step.consumed(), fin.len());
    assert_eq!(expect_fin(step), FinOutcome::HalfClosedRemote);
    assert_eq!(driver.active_streams(), 1);
    assert_eq!(driver.fin_local(wire(2)), Some(LocalClose::Closed));
    assert_eq!(driver.active_streams(), 0);
}

#[test]
fn pending_open_requires_exact_admission_id() {
    let mut driver = driver(Role::Initiator, 4);
    let bytes = open_bytes(2, Lane::Business);
    let decoded = decode_one(&bytes);
    assert_eq!(decoded.header().kind(), FrameKind::StreamOpen);
    let decoded_body = StreamOpen::parse(decoded.payload()).expect("typed test open");

    let step = push_ok(&mut driver, &bytes);
    let notice = expect_open(step);
    assert_eq!(notice.id(), wire(2));
    assert_eq!(notice.body(), decoded_body);
    assert_eq!(notice.encoded_class(), Lane::Business.code());

    assert_eq!(
        driver.admit_pending(wire(4), Lane::Business),
        Err(DriverError::AdmissionMismatch)
    );
    assert_eq!(driver.pending_id(), Some(wire(2)));
    assert_eq!(driver.active_streams(), 0);
    assert_eq!(driver.next_peer_id(), Some(wire(2)));

    assert_eq!(
        driver.admit_pending(wire(2), Lane::Business),
        Ok(PeerOpen::Accepted {
            id: wire(2),
            class: Lane::Business
        })
    );
    assert_eq!(driver.pending_id(), None);
    assert_eq!(driver.active_streams(), 1);
    assert_eq!(driver.stats().open_frames, 1);
}

#[test]
fn rejected_unsupported_open_spends_the_id_and_sequence_resumes() {
    let mut driver = driver(Role::Initiator, 4);

    // The body is typed, but this driver does not authorize its class. The
    // caller's admission layer refuses the enrolling lane and answers with
    // RST(UNSUPPORTED_CLASS).
    let step = push_ok(&mut driver, &open_bytes(2, Lane::Enroll));
    let notice = expect_open(step);
    assert_eq!(notice.id(), wire(2));
    assert_eq!(notice.encoded_class(), Lane::Enroll.code());
    assert_eq!(driver.reject_pending(wire(2)), Ok(()));
    assert_eq!(driver.active_streams(), 0);
    assert_eq!(driver.next_peer_id(), Some(wire(4)));
    assert_eq!(driver.last_accepted_peer_id(), 0);
    // The caller's RST for that unsupported open creates no local identity.
    assert_eq!(driver.reset_local(wire(2)), None);
    assert_eq!(
        driver.reject_pending(wire(2)),
        Err(DriverError::NoPendingAdmission)
    );

    admit_open(&mut driver, 4, Lane::Business);
    assert_eq!(driver.active_streams(), 1);
    assert_eq!(driver.next_peer_id(), Some(wire(6)));
    assert_eq!(driver.last_accepted_peer_id(), 4);
}

#[test]
fn typed_open_exposes_the_decoded_body_and_encoded_class() {
    let mut driver = driver(Role::Initiator, 4);
    let mut payload = [0u8; STREAM_OPEN_LEN];
    payload[0] = Lane::Business.code();
    payload[1] = 0;
    payload[2..10].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    payload[10..18].copy_from_slice(&0x1112_1314_1516_1718u64.to_be_bytes());
    payload[18..20].copy_from_slice(&0x2122u16.to_be_bytes());
    payload[20..24].copy_from_slice(&0x3132_3334u32.to_be_bytes());
    payload[24..40].copy_from_slice(&[0x41; 16]);
    payload[40..56].copy_from_slice(&[0x51; 16]);

    let step = push_ok(
        &mut driver,
        &frame_bytes(FrameKind::StreamOpen, 2, &payload),
    );
    let notice = expect_open(step);
    let body = notice.body();
    assert_eq!(notice.id(), wire(2));
    assert_eq!(notice.encoded_class(), Lane::Business.code());
    assert_eq!(body.class(), Lane::Business.code());
    assert_eq!(body.request_id(), 0x0102_0304_0506_0708);
    assert_eq!(body.auth_epoch(), 0x1112_1314_1516_1718);
    assert_eq!(body.target_core(), 0x2122);
    assert_eq!(body.capability(), 0x3132_3334);
    assert_eq!(body.address_ref(), [0x41; 16]);
    assert_eq!(body.idempotency_key(), [0x51; 16]);
    assert_eq!(body, StreamOpen::parse(&payload).expect("same wire vector"));
    assert_eq!(driver.pending_id(), Some(wire(2)));
    assert!(!driver.is_failed());
}

#[test]
fn malformed_open_bodies_fail_the_connection() {
    for payload in [
        vec![0u8; STREAM_OPEN_LEN - 1],
        vec![0u8; STREAM_OPEN_LEN + 1],
    ] {
        let mut driver = driver(Role::Initiator, 4);
        let error = driver
            .push(&frame_bytes(FrameKind::StreamOpen, 2, &payload))
            .unwrap_err();
        assert_eq!(error, DriverError::Open(OpenError::WrongPayloadLength));
        assert!(error.is_connection_error());
        assert!(driver.is_failed());
        assert_eq!(driver.pending_id(), None);
        assert_eq!(driver.active_streams(), 0);
        assert_eq!(driver.stats().open_frames, 1);
        assert_eq!(driver.stats().errors, 1);
    }

    let mut driver = driver(Role::Initiator, 4);
    let mut payload = [0u8; STREAM_OPEN_LEN];
    payload[0] = Lane::Business.code();
    payload[1] = 1;
    let error = driver
        .push(&frame_bytes(FrameKind::StreamOpen, 2, &payload))
        .unwrap_err();
    assert_eq!(error, DriverError::Open(OpenError::NonZeroReserved));
    assert!(driver.is_failed());
    assert_eq!(driver.pending_id(), None);
    assert_eq!(
        driver.push(&open_bytes(2, Lane::Business)).unwrap_err(),
        DriverError::Poisoned
    );
}

#[test]
fn unknown_open_class_is_codec_valid_and_spends_only_on_reject() {
    for class_code in [0u8, 9] {
        let mut driver = driver(Role::Initiator, 4);
        let notice = expect_open(push_ok(&mut driver, &open_bytes_for_code(2, class_code)));
        assert_eq!(notice.encoded_class(), class_code);
        assert_eq!(notice.body().class(), class_code);
        assert_eq!(driver.pending_id(), Some(wire(2)));
        assert_eq!(driver.next_peer_id(), Some(wire(2)));
        assert_eq!(driver.last_accepted_peer_id(), 0);
        assert!(!driver.is_failed());

        // No `Lane` maps to the unknown byte, so admission cannot succeed and
        // the pending decision is left intact.
        assert_eq!(
            driver.admit_pending(wire(2), Lane::Public),
            Err(DriverError::AdmissionClassMismatch)
        );
        assert_eq!(driver.pending_id(), Some(wire(2)));
        assert_eq!(driver.next_peer_id(), Some(wire(2)));

        // The rejected identifier is spent exactly once.
        assert_eq!(driver.reject_pending(wire(2)), Ok(()));
        assert_eq!(driver.pending_id(), None);
        assert_eq!(driver.next_peer_id(), Some(wire(4)));
        assert_eq!(driver.last_accepted_peer_id(), 0);
        assert_eq!(driver.active_streams(), 0);

        // The refusal is per-stream: the connection is usable and the next
        // sequential identifier can be admitted normally.
        admit_open(&mut driver, 4, Lane::Business);
        assert_eq!(driver.active_streams(), 1);
        assert_eq!(driver.last_accepted_peer_id(), 4);
    }
}

#[test]
fn admit_requires_the_exact_encoded_lane() {
    let mut driver = driver(Role::Initiator, 4);
    let notice = expect_open(push_ok(&mut driver, &open_bytes(2, Lane::Business)));
    assert_eq!(notice.encoded_class(), Lane::Business.code());

    assert_eq!(
        driver.admit_pending(wire(2), Lane::Event),
        Err(DriverError::AdmissionClassMismatch)
    );
    assert!(!driver.is_failed());
    assert_eq!(driver.pending_id(), Some(wire(2)));
    assert_eq!(driver.next_peer_id(), Some(wire(2)));
    assert_eq!(driver.active_streams(), 0);

    assert_eq!(
        driver.admit_pending(wire(2), Lane::Business),
        Ok(PeerOpen::Accepted {
            id: wire(2),
            class: Lane::Business
        })
    );
    assert_eq!(driver.pending_id(), None);
    assert_eq!(driver.active_streams(), 1);
}

#[test]
fn data_before_open_fails_closed() {
    let mut driver = driver(Role::Initiator, 4);
    assert_eq!(
        driver.push(&data_bytes(2, b"x")).unwrap_err(),
        DriverError::Stream(StreamError::UnknownStream)
    );
    assert!(driver.is_failed());
    assert_eq!(driver.stats().errors, 1);
    assert_eq!(
        driver.push(&fin_bytes(2)).unwrap_err(),
        DriverError::Poisoned
    );
}

#[test]
fn data_is_classified_after_admission_without_crediting() {
    let mut driver = driver(Role::Initiator, 4);
    admit_open(&mut driver, 2, Lane::Business);

    let payload = vec![0xAB; 128];
    let step = push_ok(&mut driver, &data_bytes(2, &payload));
    let data = expect_data(step);
    assert_eq!(data.id(), wire(2));
    assert_eq!(data.class(), Lane::Business);
    assert_eq!(data.bytes(), 128);
    assert_eq!(data.payload(), payload.as_slice());
    assert_eq!(driver.active_streams(), 1);
    assert_eq!(driver.stats().data_frames, 1);
    assert_eq!(driver.stats().data_bytes, 128);
    // Receipt emits no window and releases no credit.
    assert_eq!(driver.stats().goaway_frames, 0);
}

#[test]
fn peer_fin_then_data_is_a_connection_error() {
    let mut driver = driver(Role::Initiator, 4);
    admit_open(&mut driver, 2, Lane::Control);
    let step = push_ok(&mut driver, &fin_bytes(2));
    assert_eq!(expect_fin(step), FinOutcome::HalfClosedRemote);
    assert_eq!(
        driver.push(&data_bytes(2, b"late")).unwrap_err(),
        DriverError::Stream(StreamError::DataAfterFin)
    );
    assert!(driver.is_failed());
}

#[test]
fn duplicate_peer_fin_is_a_connection_error() {
    let mut driver = driver(Role::Initiator, 4);
    admit_open(&mut driver, 2, Lane::Control);
    assert_eq!(
        expect_fin(push_ok(&mut driver, &fin_bytes(2))),
        FinOutcome::HalfClosedRemote
    );
    assert_eq!(
        driver.push(&fin_bytes(2)).unwrap_err(),
        DriverError::Stream(StreamError::DuplicateFin)
    );
    assert!(driver.is_failed());
}

#[test]
fn terminal_data_without_context_fails_closed_after_closed_stream() {
    let mut driver = driver(Role::Initiator, 4);
    admit_open(&mut driver, 2, Lane::Event);
    assert_eq!(driver.fin_local(wire(2)), Some(LocalClose::HalfClosed));
    assert_eq!(
        expect_fin(push_ok(&mut driver, &fin_bytes(2))),
        FinOutcome::Closed
    );
    assert_eq!(driver.active_streams(), 0);

    assert_eq!(
        driver.push(&data_bytes(2, b"gone")).unwrap_err(),
        DriverError::DataWithoutContext
    );
    assert!(driver.is_failed());
}

#[test]
fn local_reset_resumes_sequence_and_terminal_frames_are_ignored() {
    let mut driver = driver(Role::Initiator, 4);
    admit_open(&mut driver, 2, Lane::Business);
    assert_eq!(driver.reset_local(wire(2)), Some(Lane::Business));
    assert_eq!(driver.active_streams(), 0);

    // FIN and RST on the now-terminal identifier are idempotent, not errors.
    assert_eq!(
        expect_fin(push_ok(&mut driver, &fin_bytes(2))),
        FinOutcome::Ignored
    );
    let (code, outcome) = expect_reset(push_ok(&mut driver, &rst_bytes(2, 5)));
    assert_eq!(code, 5);
    assert_eq!(outcome, ResetOutcome::Ignored);
    assert!(!driver.is_failed());

    // The next peer identifier is still in sequence and can be admitted.
    assert_eq!(driver.next_peer_id(), Some(wire(4)));
    admit_open(&mut driver, 4, Lane::Business);
    assert_eq!(driver.active_streams(), 1);

    // Terminal data has no reset context, even after an apparently clean RST.
    assert_eq!(
        driver.push(&data_bytes(2, b"race")).unwrap_err(),
        DriverError::DataWithoutContext
    );
    assert!(driver.is_failed());
}

#[test]
fn hello_and_auth_after_admission_are_wrong_phase_and_counted() {
    for kind in [
        FrameKind::Hello,
        FrameKind::HelloAck,
        FrameKind::Auth,
        FrameKind::AuthResult,
    ] {
        let mut driver = driver(Role::Initiator, 4);
        let frame = frame_bytes(kind, 0, &[0x01]);
        assert_eq!(driver.push(&frame).unwrap_err(), DriverError::WrongPhase);
        assert_eq!(driver.stats().wrong_frames, 1);
        assert_eq!(driver.stats().errors, 1);
        assert!(driver.is_failed());
        assert_eq!(
            driver.push(&open_bytes(2, Lane::Event)).unwrap_err(),
            DriverError::Poisoned
        );
    }
}

#[test]
fn unsupported_established_frames_are_rejected_not_guessed() {
    let cases = [
        (FrameKind::StreamWindow, 2, 1u32.to_be_bytes().to_vec()),
        (FrameKind::ConnWindow, 0, 1u32.to_be_bytes().to_vec()),
    ];
    for (kind, id, payload) in cases {
        let mut driver = driver(Role::Initiator, 4);
        assert_eq!(
            driver.push(&frame_bytes(kind, id, &payload)).unwrap_err(),
            DriverError::UnsupportedFrame
        );
        assert_eq!(driver.stats().unsupported_frames, 1);
        assert!(driver.is_failed());
    }
}

#[test]
fn direct_heartbeat_frames_are_typed_without_acknowledging_them() {
    let mut driver = driver(Role::Initiator, 4);
    let value = [0x42; 8];
    for (kind, expected) in [
        (FrameKind::Ping, DriverEvent::Ping(Ping::new(value))),
        (FrameKind::Pong, DriverEvent::Pong(Pong::new(value))),
    ] {
        let step = push_ok(&mut driver, &frame_bytes(kind, 0, &value));
        assert_eq!(step.into_event(), Some(expected));
    }
    assert_eq!(driver.active_streams(), 0);
    assert!(!driver.is_failed());
}

#[test]
fn conn_credit_is_typed_and_updates_no_stream_or_credit_state() {
    let mut driver = driver(Role::Initiator, 4);
    let released_total = 0x0102_0304_0506_0708;
    let bytes = conn_credit_wire(Lane::Business.code(), released_total);
    let step = push_ok(&mut driver, &bytes);
    assert_eq!(step.consumed(), bytes.len());
    let credit = expect_credit(step);
    let lane = LaneId::new(Lane::Business.code()).expect("valid test lane");
    assert_eq!(credit.lane(), lane);
    assert_eq!(credit.lane().code(), Lane::Business.code());
    assert_eq!(credit.released_total(), released_total);
    assert_eq!(credit, ConnCredit::new(lane, released_total));
    assert_eq!(driver.stats().credit_frames, 1);
    assert_eq!(driver.stats().unsupported_frames, 0);
    assert!(!driver.is_failed());
    assert_eq!(driver.active_streams(), 0);

    // Receipt neither spends an inbound identifier nor blocks the next open.
    assert_eq!(driver.next_peer_id(), Some(wire(2)));
    admit_open(&mut driver, 2, Lane::Business);
    assert_eq!(driver.active_streams(), 1);
}

#[test]
fn malformed_conn_credit_fails_closed() {
    for lane in [0u8, 9] {
        let mut driver = driver(Role::Initiator, 4);
        let error = driver.push(&conn_credit_wire(lane, 1)).unwrap_err();
        assert_eq!(error, DriverError::Credit(ConnCreditError::UnknownLane));
        assert!(error.is_connection_error());
        assert!(driver.is_failed());
        assert_eq!(driver.stats().credit_frames, 1);
        assert_eq!(driver.stats().errors, 1);
    }

    for offset in 1usize..=3 {
        let mut driver = driver(Role::Initiator, 4);
        let mut payload = [0u8; 12];
        payload[0] = Lane::Business.code();
        payload[offset] = 1;
        let error = driver
            .push(&frame_bytes(FrameKind::ConnCredit, 0, &payload))
            .unwrap_err();
        assert_eq!(error, DriverError::Credit(ConnCreditError::NonZeroReserved));
        assert!(driver.is_failed());
        assert_eq!(driver.stats().credit_frames, 1);
        assert_eq!(
            driver
                .push(&frame_bytes(FrameKind::ConnCredit, 0, &payload))
                .unwrap_err(),
            DriverError::Poisoned
        );
    }
}

#[test]
fn unknown_stream_frames_are_connection_errors() {
    for frame in [fin_bytes(2), rst_bytes(2, 1), data_bytes(2, b"orphan")] {
        let mut driver = driver(Role::Initiator, 4);
        assert_eq!(
            driver.push(&frame).unwrap_err(),
            DriverError::Stream(StreamError::UnknownStream)
        );
        assert!(driver.is_failed());
        assert_eq!(driver.active_streams(), 0);
    }
}

#[test]
fn goaway_reports_unprocessed_and_freezes_both_directions() {
    let mut driver = driver(Role::Initiator, 4);
    assert_eq!(driver.open_local(Lane::Control), Ok(wire(1)));
    assert_eq!(driver.open_local(Lane::Control), Ok(wire(3)));
    assert_eq!(driver.open_local(Lane::Control), Ok(wire(5)));

    let step = push_ok(&mut driver, &goaway_bytes(3, 0));
    let (notice, effect) = match step.into_event() {
        Some(DriverEvent::GoAway { notice, effect }) => (notice, effect),
        other => panic!("expected goaway, got {other:?}"),
    };
    assert_eq!(notice.last_stream_id(), 3);
    assert_eq!(notice.code(), 0);
    assert_eq!(effect.unprocessed().to_vec(), vec![wire(5)]);
    assert!(!effect.is_empty());
    assert_eq!(driver.active_streams(), 2);
    assert_eq!(
        driver.open_local(Lane::Event),
        Err(DriverError::Stream(StreamError::PeerDraining))
    );
    assert!(!driver.is_failed());

    // In-flight peer opens are consumed but refused, never accepted.
    assert_eq!(
        expect_open(push_ok(&mut driver, &open_bytes(2, Lane::Event))).id(),
        wire(2)
    );
    assert_eq!(
        driver.admit_pending(wire(2), Lane::Event),
        Ok(PeerOpen::Refused {
            id: wire(2),
            refusal: Refusal::Draining
        })
    );
    assert_eq!(driver.next_peer_id(), Some(wire(4)));
    assert_eq!(driver.last_accepted_peer_id(), 0);
    assert_eq!(driver.active_streams(), 2);

    // A repeated GOAWAY may lower the watermark and reports each removal once.
    let step = push_ok(&mut driver, &goaway_bytes(1, 0));
    match step.into_event() {
        Some(DriverEvent::GoAway { effect, .. }) => {
            assert_eq!(effect.unprocessed().to_vec(), vec![wire(3)]);
        }
        other => panic!("expected goaway, got {other:?}"),
    }
    assert_eq!(driver.active_streams(), 1);
    let step = push_ok(&mut driver, &goaway_bytes(1, 0));
    match step.into_event() {
        Some(DriverEvent::GoAway { effect, .. }) => assert!(effect.is_empty()),
        other => panic!("expected goaway, got {other:?}"),
    }
    assert_eq!(driver.stats().goaway_frames, 3);
}

#[test]
fn invalid_or_raised_goaway_watermarks_fail_the_connection() {
    let mut raised = driver(Role::Initiator, 4);
    assert_eq!(raised.open_local(Lane::Control), Ok(wire(1)));
    assert_eq!(raised.open_local(Lane::Control), Ok(wire(3)));
    assert!(
        push_ok(&mut raised, &goaway_bytes(3, 0))
            .into_event()
            .is_some()
    );
    assert!(
        push_ok(&mut raised, &goaway_bytes(3, 0))
            .into_event()
            .is_some()
    );
    assert!(
        push_ok(&mut raised, &goaway_bytes(1, 0))
            .into_event()
            .is_some()
    );
    assert_eq!(
        raised.push(&goaway_bytes(3, 0)).unwrap_err(),
        DriverError::Stream(StreamError::InvalidGoaway)
    );
    assert!(raised.is_failed());

    // Wrong parity for this role is invalid even on a fresh connection.
    let mut wrong_parity = driver(Role::Initiator, 2);
    assert_eq!(
        wrong_parity.push(&goaway_bytes(2, 0)).unwrap_err(),
        DriverError::Stream(StreamError::InvalidGoaway)
    );

    // The fixed layer rejects a 32-bit high-bit watermark before state changes.
    let mut high_bit = driver(Role::Initiator, 2);
    let mut payload = [0u8; 14];
    payload[0..4].copy_from_slice(&0x8000_0000u32.to_be_bytes());
    let error = high_bit
        .push(&frame_bytes(FrameKind::GoAway, 0, &payload))
        .unwrap_err();
    assert!(matches!(
        error,
        DriverError::Fixed(FixedError::LastStreamIdOutOfRange)
    ));
    assert!(high_bit.is_failed());
}

#[test]
fn thirty_one_bit_stream_ids_are_bounded() {
    let mut highest = driver(Role::Initiator, 4);
    let step = push_ok(&mut highest, &open_bytes(MAX_ID, Lane::Event));
    assert_eq!(expect_open(step).id(), wire(MAX_ID));
    assert_eq!(
        highest.admit_pending(wire(MAX_ID), Lane::Event),
        Err(DriverError::Stream(StreamError::ForeignStreamId))
    );
    assert!(highest.is_failed());

    let mut even_highest = driver(Role::Initiator, 4);
    let step = push_ok(&mut even_highest, &open_bytes(MAX_ID - 1, Lane::Event));
    assert_eq!(expect_open(step).id(), wire(MAX_ID - 1));
    assert_eq!(
        even_highest.admit_pending(wire(MAX_ID - 1), Lane::Event),
        Err(DriverError::Stream(StreamError::UnexpectedStreamId))
    );

    // The reserved high bit is rejected by the decoder, not silently masked.
    let mut high_bit = driver(Role::Initiator, 4);
    let mut raw = data_bytes(1, b"x");
    raw[8..12].copy_from_slice(&0x8000_0000u32.to_be_bytes());
    let error = high_bit.push(&raw).unwrap_err();
    assert!(matches!(
        error,
        DriverError::Frame(FrameError::StreamIdOutOfRange)
    ));
    assert!(high_bit.is_failed());
}

#[test]
fn constructor_and_frame_bounds_are_enforced() {
    assert!(matches!(
        MuxDriver::new(Role::Initiator, 0),
        Err(DriverError::Stream(StreamError::InvalidConcurrencyLimit))
    ));
    assert!(matches!(
        MuxDriver::new(Role::Initiator, MAX_CONCURRENT_STREAMS + 1),
        Err(DriverError::Stream(StreamError::InvalidConcurrencyLimit))
    ));

    let mut driver = driver(Role::Responder, MAX_CONCURRENT_STREAMS);
    assert_eq!(driver.role(), Role::Responder);
    assert_eq!(driver.max_concurrent(), MAX_CONCURRENT_STREAMS);
    assert_eq!(driver.active_streams(), 0);
    assert_eq!(driver.pending_id(), None);

    let header = FrameHeader::new(FrameKind::StreamData, 1, 16_384)
        .expect("maximum payload")
        .encode();
    let mut oversized = header;
    oversized[12..16].copy_from_slice(&16_385u32.to_be_bytes());
    let error = driver.push(&oversized).unwrap_err();
    assert!(matches!(
        error,
        DriverError::Frame(FrameError::PayloadLengthOutOfRange)
    ));
    assert_eq!(driver.buffered_len(), 0);
    assert!(driver.is_failed());
}

#[test]
fn driver_errors_are_static_and_secret_free() {
    let mut invalid_header = [0; 16];
    invalid_header[..4].copy_from_slice(b"x7z!");
    let frame_error = FrameHeader::parse(&invalid_header).expect_err("bad magic");
    let other_magic = FrameHeader::parse(&[0; 16]).expect_err("bad magic");
    assert_eq!(frame_error, other_magic);
    assert_eq!(frame_error.message(), other_magic.message());
    let fixed_error = GoAway::parse(&[]).expect_err("wrong payload length");
    let errors = [
        DriverError::Frame(frame_error),
        DriverError::Fixed(fixed_error),
        DriverError::Open(OpenError::NonZeroReserved),
        DriverError::Credit(ConnCreditError::UnknownLane),
        DriverError::Stream(StreamError::UnknownStream),
        DriverError::WrongPhase,
        DriverError::UnsupportedFrame,
        DriverError::AdmissionPending,
        DriverError::NoPendingAdmission,
        DriverError::AdmissionMismatch,
        DriverError::AdmissionClassMismatch,
        DriverError::DataWithoutContext,
        DriverError::Poisoned,
    ];
    for error in errors {
        let text = error.message();
        assert!(!text.is_empty());
        assert!(!text.contains("x7z!"), "{text}");
        assert_eq!(format!("{error}"), text);
        assert_eq!(
            error.is_connection_error(),
            matches!(error.scope(), ErrorScope::Connection)
        );
    }

    assert!(!DriverError::AdmissionPending.is_connection_error());
    assert!(!DriverError::NoPendingAdmission.is_connection_error());
    assert!(!DriverError::AdmissionMismatch.is_connection_error());
    assert!(!DriverError::AdmissionClassMismatch.is_connection_error());
    assert!(!DriverError::Stream(StreamError::LocalLimitReached).is_connection_error());
    assert!(DriverError::Open(OpenError::WrongPayloadLength).is_connection_error());
    assert!(DriverError::Credit(ConnCreditError::UnknownLane).is_connection_error());
    assert!(DriverError::WrongPhase.is_connection_error());
    assert!(DriverError::DataWithoutContext.is_connection_error());
}
