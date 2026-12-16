use boreas_proto::v4::{
    FrameHeader, FrameKind,
    frame::{HEADER_LEN, MAX_FRAME_PAYLOAD},
    lane_credit::{ConnCredit, LaneId},
    open::{StreamOpen, StreamOpenFields},
};

use super::*;
use crate::{
    v4_credit::{CreditError, Lane, LaneLimits},
    v4_mux_driver::{DataNotice, DriverEvent, MuxDriver},
    v4_mux_queue::{Budget, Class, MuxQueue, QueueConfig, QueueError},
    v4_stream::{Role, StreamId},
};

fn io_credit(outbound: [u32; 8], inbound: [u32; 8]) -> IoCredit {
    IoCredit::new(LaneLimits::new(outbound), LaneLimits::new(inbound))
        .expect("valid test lane ceilings")
}

fn conn_credit(lane: Lane, released_total: u64) -> ConnCredit {
    ConnCredit::new(
        LaneId::new(lane.code()).expect("valid test lane"),
        released_total,
    )
}

fn queue(
    business_bytes: u64,
    business_frames: u64,
    event_bytes: u64,
    event_frames: u64,
) -> MuxQueue<u32> {
    let mut lanes = [Budget::ZERO; 8];
    lanes[usize::from(Lane::Business.code()) - 1] = Budget::new(business_bytes, business_frames);
    lanes[usize::from(Lane::Event.code()) - 1] = Budget::new(event_bytes, event_frames);
    let session = Budget::new(business_bytes + event_bytes, business_frames + event_frames);
    let config = QueueConfig::new(session, Budget::ZERO, lanes, lanes, Budget::ZERO)
        .expect("valid test queue plan");
    MuxQueue::new(config)
}

fn frame_bytes(kind: FrameKind, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let header =
        FrameHeader::new(kind, stream_id, payload.len() as u32).expect("valid test frame header");
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn data_notice(lane: Lane, payload: &[u8]) -> DataNotice {
    let mut driver = MuxDriver::new(Role::Initiator, 4).expect("valid test driver");
    let body = StreamOpen::new(StreamOpenFields {
        class: lane.code(),
        request_id: 1,
        auth_epoch: 1,
        target_core: 1,
        capability: 0,
        address_ref: [0; 16],
        idempotency_key: [0; 16],
    })
    .encode();
    let open = frame_bytes(FrameKind::StreamOpen, 2, &body);
    match driver
        .push(&open)
        .expect("STREAM_OPEN should decode")
        .into_event()
    {
        Some(DriverEvent::Open(_)) => {}
        other => panic!("expected open, got {other:?}"),
    }
    let id = StreamId::from_wire(2).expect("valid test identifier");
    driver.admit_pending(id, lane).expect("open should admit");
    let data = frame_bytes(FrameKind::StreamData, 2, payload);
    match driver
        .push(&data)
        .expect("STREAM_DATA should decode")
        .into_event()
    {
        Some(DriverEvent::Data(notice)) => notice,
        other => panic!("expected data, got {other:?}"),
    }
}

#[test]
fn partial_inbound_consumption_returns_cumulative_watermarks() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 0, 10, 0, 0]);
    let notice = data_notice(Lane::Business, &[0xAB; 10]);
    let mut lease = credit
        .accept_inbound(Lane::Business, &notice)
        .expect("exact granted lane should account");
    assert_eq!(lease.lane(), Lane::Business);
    assert_eq!(lease.accepted(), 10);
    assert_eq!(lease.remaining(), 10);
    assert!(!lease.is_empty());
    assert_eq!(credit.inbound_remaining(Lane::Business), Ok(0));

    assert_eq!(credit.consume_inbound(&mut lease, 4), Ok(4));
    assert_eq!(lease.remaining(), 6);
    assert_eq!(credit.inbound_released(Lane::Business), 4);
    assert_eq!(credit.inbound_remaining(Lane::Business), Ok(4));

    assert_eq!(credit.consume_inbound(&mut lease, 6), Ok(10));
    assert!(lease.is_empty());
    assert_eq!(credit.inbound_released(Lane::Business), 10);
    assert_eq!(credit.inbound_remaining(Lane::Business), Ok(10));

    // A repeated release after exhaustion is refused, not silently applied.
    assert_eq!(
        credit.consume_inbound(&mut lease, 1),
        Err(IoCreditError::LeaseExhausted)
    );
    assert_eq!(credit.inbound_released(Lane::Business), 10);
    assert!(!credit.is_poisoned());
}

#[test]
fn inbound_discard_releases_once_and_zero_release_is_local() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 0, 8, 0, 0]);
    let notice = data_notice(Lane::Business, &[0xCD; 8]);
    let mut lease = credit
        .accept_inbound(Lane::Business, &notice)
        .expect("exact granted lane should account");

    assert_eq!(
        credit.consume_inbound(&mut lease, 0),
        Err(IoCreditError::ZeroRelease)
    );
    assert_eq!(lease.remaining(), 8);
    assert_eq!(credit.inbound_released(Lane::Business), 0);

    assert_eq!(credit.consume_inbound(&mut lease, 3), Ok(3));
    assert_eq!(lease.remaining(), 5);
    assert_eq!(credit.inbound_released(Lane::Business), 3);

    assert_eq!(credit.discard_inbound(&mut lease), Ok(8));
    assert!(lease.is_empty());
    assert_eq!(credit.inbound_released(Lane::Business), 8);
    assert_eq!(
        credit.discard_inbound(&mut lease),
        Err(IoCreditError::LeaseExhausted)
    );
    assert_eq!(credit.inbound_released(Lane::Business), 8);
    assert!(!credit.is_poisoned());
}

#[test]
fn inbound_over_release_is_local_and_does_not_move_the_watermark() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 0, 4, 0, 0]);
    let notice = data_notice(Lane::Business, &[0xDE; 4]);
    let mut lease = credit
        .accept_inbound(Lane::Business, &notice)
        .expect("four bytes fit");

    assert_eq!(
        credit.consume_inbound(&mut lease, 5),
        Err(IoCreditError::LeaseOverrun)
    );
    assert_eq!(lease.remaining(), 4);
    assert_eq!(credit.inbound_released(Lane::Business), 0);
    assert_eq!(credit.consume_inbound(&mut lease, 4), Ok(4));
    assert_eq!(credit.inbound_released(Lane::Business), 4);
    assert!(!credit.is_poisoned());
}

#[test]
fn inbound_lane_must_match_the_dispatched_grant() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 0, 4, 4, 0]);
    let notice = data_notice(Lane::Business, &[0x11; 2]);
    let error = credit
        .accept_inbound(Lane::Event, &notice)
        .expect_err("untrusted cross-lane data must not be credited");
    assert_eq!(error, IoCreditError::LaneMismatch);
    assert!(error.is_connection_error());
    assert!(credit.is_poisoned());
    assert_eq!(credit.inbound_released(Lane::Business), 0);
    assert_eq!(
        credit.accept_inbound(Lane::Business, &notice),
        Err(IoCreditError::Poisoned)
    );
}

#[test]
fn inbound_exhaustion_poisons_without_charging_extra_bytes() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 0, 4, 0, 0]);
    let first = data_notice(Lane::Business, &[0x22; 4]);
    let mut lease = credit
        .accept_inbound(Lane::Business, &first)
        .expect("first four bytes fit");

    let second = data_notice(Lane::Business, &[0x33; 1]);
    let error = credit
        .accept_inbound(Lane::Business, &second)
        .expect_err("the peer exceeded the advertised lane");
    assert_eq!(error, IoCreditError::Credit(CreditError::CapacityExceeded));
    assert!(error.is_connection_error());
    assert!(credit.is_poisoned());
    assert_eq!(credit.inbound_released(Lane::Business), 0);
    assert_eq!(
        credit.consume_inbound(&mut lease, 4),
        Err(IoCreditError::Poisoned)
    );
}

#[test]
fn inbound_release_lanes_are_isolated() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 1, 1, 0], [0, 0, 0, 0, 0, 4, 2, 0]);
    let business = data_notice(Lane::Business, &[0x44; 4]);
    let event = data_notice(Lane::Event, &[0x55; 2]);
    let mut business_lease = credit
        .accept_inbound(Lane::Business, &business)
        .expect("business lane has room");
    let mut event_lease = credit
        .accept_inbound(Lane::Event, &event)
        .expect("event lane has room");

    assert_eq!(credit.consume_inbound(&mut business_lease, 4), Ok(4));
    assert_eq!(credit.inbound_released(Lane::Business), 4);
    assert_eq!(credit.inbound_released(Lane::Event), 0);
    assert!(!event_lease.is_empty());

    assert_eq!(credit.discard_inbound(&mut event_lease), Ok(2));
    assert_eq!(credit.inbound_released(Lane::Event), 2);
    assert_eq!(credit.inbound_released(Lane::Business), 4);
    assert!(!credit.is_poisoned());
}

#[test]
fn inbound_lease_cannot_be_released_on_another_ledger() {
    let mut first = io_credit([0, 0, 0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 0, 2, 0, 0]);
    let mut second = io_credit([0, 0, 0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 0, 2, 0, 0]);
    let notice = data_notice(Lane::Business, &[0x66; 2]);
    let mut lease = first
        .accept_inbound(Lane::Business, &notice)
        .expect("first ledger accepts");

    assert_eq!(
        second.consume_inbound(&mut lease, 1),
        Err(IoCreditError::LeaseFromAnotherLedger)
    );
    assert!(!second.is_poisoned());
    assert_eq!(second.inbound_released(Lane::Business), 0);
    assert_eq!(first.consume_inbound(&mut lease, 2), Ok(2));
    assert_eq!(first.inbound_released(Lane::Business), 2);
}

#[test]
fn inbound_and_outbound_ceilings_are_independent() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 2, 0, 0], [0, 0, 0, 0, 0, 10, 0, 0]);
    let mut queue = queue(100, 1, 0, 0);
    let reservation = credit
        .enqueue_data(&mut queue, Lane::Business, 2, 1u32)
        .expect("queue accepts the frame");
    assert_eq!(credit.outbound_reserved(Lane::Business), 2);
    assert_eq!(credit.outbound_sent(Lane::Business), 0);
    assert_eq!(credit.outbound_available(Lane::Business), Ok(0));

    let notice = data_notice(Lane::Business, &[0x77; 10]);
    let mut lease = credit
        .accept_inbound(Lane::Business, &notice)
        .expect("inbound ceiling is separate from the exhausted outbound lane");
    assert_eq!(credit.discard_inbound(&mut lease), Ok(10));
    assert_eq!(credit.mark_sent(reservation), Ok(2));
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(credit.outbound_sent(Lane::Business), 2);
}

#[test]
fn outbound_queue_refusal_charges_nothing_and_retries_once() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 4, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 1, 0, 0);

    let first = credit
        .enqueue_data(&mut queue, Lane::Business, 2, 1u32)
        .expect("first frame fits the queue");
    assert_eq!(first.lane(), Lane::Business);
    assert_eq!(first.payload_bytes(), 2);
    assert_eq!(credit.outbound_reserved(Lane::Business), 2);
    assert_eq!(credit.outbound_sent(Lane::Business), 0);
    assert_eq!(credit.mark_sent(first), Ok(2));
    assert_eq!(credit.outbound_sent(Lane::Business), 2);
    assert_eq!(queue.class_len(Class::Lane(Lane::Business)), 1);

    let error = credit
        .enqueue_data(&mut queue, Lane::Business, 2, 2u32)
        .expect_err("the class frame cap allows only one item");
    assert!(!error.is_connection_error());
    match error {
        OutboundError::Queue(error) => {
            assert_eq!(error.kind(), QueueError::ClassFramesFull);
            assert_eq!(error.into_item(), 2);
        }
        other => panic!("expected queue refusal, got {other:?}"),
    }
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(credit.outbound_sent(Lane::Business), 2);
    assert_eq!(queue.class_len(Class::Lane(Lane::Business)), 1);

    let removed = queue.clear_class(Class::Lane(Lane::Business));
    assert_eq!(removed.frames(), 1);
    assert_eq!(removed.bytes(), HEADER_LEN as u64 + 2);
    let retry = credit
        .enqueue_data(&mut queue, Lane::Business, 2, 2u32)
        .expect("retry fits after the queue is cleared");
    assert_eq!(credit.outbound_reserved(Lane::Business), 2);
    assert_eq!(credit.mark_sent(retry), Ok(4));
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(credit.outbound_sent(Lane::Business), 4);
    assert_eq!(queue.class_len(Class::Lane(Lane::Business)), 1);
}

#[test]
fn conn_credit_cannot_ack_reserved_but_unwritten_bytes() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 4, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 1, 0, 0);
    let reservation = credit
        .enqueue_data(&mut queue, Lane::Business, 4, 1u32)
        .expect("queue accepts the frame");

    assert_eq!(credit.outbound_sent(Lane::Business), 0);
    assert_eq!(credit.outbound_reserved(Lane::Business), 4);
    let error = credit
        .apply_conn_credit(conn_credit(Lane::Business, 1))
        .expect_err("a peer cannot acknowledge a queued but unwritten frame");
    assert_eq!(error, IoCreditError::Credit(CreditError::AckBeyondSent));
    assert!(credit.is_poisoned());

    // The reservation can still be released conservatively after the poison;
    // it was never counted as sent.
    assert_eq!(
        credit.abort_outbound(reservation, OutboundWriteState::NotStarted),
        Ok(0)
    );
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(credit.outbound_sent(Lane::Business), 0);
}

#[test]
fn abort_unsent_releases_reservation_without_advancing_sent() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 4, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 1, 0, 0);
    let reservation = credit
        .enqueue_data(&mut queue, Lane::Business, 2, 1u32)
        .expect("queue accepts the frame");
    assert_eq!(credit.outbound_available(Lane::Business), Ok(2));

    assert_eq!(
        credit.abort_outbound(reservation, OutboundWriteState::NotStarted),
        Ok(0)
    );
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(credit.outbound_sent(Lane::Business), 0);
    assert_eq!(credit.outbound_available(Lane::Business), Ok(4));
    assert!(!credit.is_poisoned());
}

#[test]
fn abort_started_charges_full_payload_and_poisons() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 4, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 1, 0, 0);
    let reservation = credit
        .enqueue_data(&mut queue, Lane::Business, 2, 1u32)
        .expect("queue accepts the frame");

    let error = credit
        .abort_outbound(reservation, OutboundWriteState::Started)
        .expect_err("a started write is a terminal connection event");
    assert_eq!(error, IoCreditError::AbortedAfterWrite);
    assert!(error.is_connection_error());
    assert!(credit.is_poisoned());
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(credit.outbound_sent(Lane::Business), 2);
}

#[test]
fn outbound_exhaustion_is_retryable_after_conn_credit() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 3, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 2, 0, 0);
    let first = credit
        .enqueue_data(&mut queue, Lane::Business, 3, 1u32)
        .expect("first frame fits");
    assert_eq!(credit.outbound_reserved(Lane::Business), 3);
    assert_eq!(credit.mark_sent(first), Ok(3));
    assert_eq!(credit.outbound_available(Lane::Business), Ok(0));

    let error = credit
        .enqueue_data(&mut queue, Lane::Business, 1, 2u32)
        .expect_err("no sender credit remains");
    match error {
        OutboundError::Refused {
            reason: OutboundRefusal::Credit(CreditError::CapacityExceeded),
            item,
        } => assert_eq!(item, 2),
        other => panic!("expected capacity refusal, got {other:?}"),
    }
    assert_eq!(credit.outbound_sent(Lane::Business), 3);
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(queue.class_len(Class::Lane(Lane::Business)), 1);
    assert!(!credit.is_poisoned());

    let outcome = credit
        .apply_conn_credit(conn_credit(Lane::Business, 1))
        .expect("the peer released one byte");
    assert_eq!(
        outcome,
        ConnCreditOutcome::Applied {
            lane: Lane::Business,
            watermark: 1
        }
    );
    assert_eq!(credit.outbound_available(Lane::Business), Ok(1));
    let retry = credit
        .enqueue_data(&mut queue, Lane::Business, 1, 2u32)
        .expect("released credit permits a retry");
    assert_eq!(credit.outbound_reserved(Lane::Business), 1);
    assert_eq!(credit.mark_sent(retry), Ok(4));
    assert_eq!(credit.outbound_reserved(Lane::Business), 0);
    assert_eq!(credit.outbound_sent(Lane::Business), 4);
}

#[test]
fn conn_credit_stale_repeat_and_beyond_sent_are_fail_closed() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 4, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 1, 0, 0);
    let reservation = credit
        .enqueue_data(&mut queue, Lane::Business, 4, 1u32)
        .expect("frame fits");
    assert_eq!(credit.outbound_sent(Lane::Business), 0);
    assert_eq!(credit.mark_sent(reservation), Ok(4));

    assert_eq!(
        credit
            .apply_conn_credit(conn_credit(Lane::Business, 4))
            .expect("first watermark advances"),
        ConnCreditOutcome::Applied {
            lane: Lane::Business,
            watermark: 4
        }
    );
    assert_eq!(credit.outbound_available(Lane::Business), Ok(4));

    let repeat = credit
        .apply_conn_credit(conn_credit(Lane::Business, 4))
        .expect("a repeat is an idempotent no-op");
    assert_eq!(repeat.lane(), Lane::Business);
    assert_eq!(
        repeat,
        ConnCreditOutcome::Stale {
            lane: Lane::Business,
            watermark: 4
        }
    );
    assert!(repeat.is_stale());
    assert_eq!(credit.outbound_available(Lane::Business), Ok(4));

    let older = credit
        .apply_conn_credit(conn_credit(Lane::Business, 3))
        .expect("an older watermark is stale");
    assert!(older.is_stale());
    assert_eq!(older.watermark(), 4);
    assert!(!credit.is_poisoned());

    let error = credit
        .apply_conn_credit(conn_credit(Lane::Business, 5))
        .expect_err("a release beyond sent is terminal");
    assert_eq!(error, IoCreditError::Credit(CreditError::AckBeyondSent));
    assert!(error.is_connection_error());
    assert!(credit.is_poisoned());
    assert_eq!(credit.outbound_sent(Lane::Business), 4);
    assert_eq!(
        credit.apply_conn_credit(conn_credit(Lane::Business, 4)),
        Err(IoCreditError::Poisoned)
    );
}

#[test]
fn conn_credit_cannot_borrow_another_lane_sent_bytes() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 2, 2, 0], [0, 0, 0, 0, 0, 1, 1, 0]);
    let mut queue = queue(100, 1, 100, 1);
    let reservation = credit
        .enqueue_data(&mut queue, Lane::Business, 2, 1u32)
        .expect("frame fits");
    assert_eq!(credit.mark_sent(reservation), Ok(2));
    assert_eq!(credit.outbound_sent(Lane::Business), 2);
    assert_eq!(credit.outbound_sent(Lane::Event), 0);
    assert_eq!(credit.outbound_available(Lane::Event), Ok(2));

    let outcome = credit
        .apply_conn_credit(conn_credit(Lane::Business, 2))
        .expect("business credit applies to business only");
    assert_eq!(
        outcome,
        ConnCreditOutcome::Applied {
            lane: Lane::Business,
            watermark: 2
        }
    );
    assert_eq!(credit.outbound_available(Lane::Event), Ok(2));

    let error = credit
        .apply_conn_credit(conn_credit(Lane::Event, 1))
        .expect_err("event sent nothing, so it cannot release business bytes");
    assert_eq!(error, IoCreditError::Credit(CreditError::AckBeyondSent));
    assert!(credit.is_poisoned());
    assert_eq!(credit.outbound_sent(Lane::Business), 2);
}

#[test]
fn outbound_empty_and_oversized_payloads_return_the_item() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 2, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 2, 0, 0);

    let empty = credit
        .enqueue_data(&mut queue, Lane::Business, 0, 1u32)
        .expect_err("empty data is not a valid inbound or outbound frame");
    assert!(matches!(
        &empty,
        OutboundError::Refused {
            reason: OutboundRefusal::EmptyPayload,
            ..
        }
    ));
    assert_eq!(empty.into_item(), 1);

    let oversized = credit
        .enqueue_data(&mut queue, Lane::Business, MAX_FRAME_PAYLOAD + 1, 2u32)
        .expect_err("the frame maximum is enforced before enqueue");
    assert!(matches!(
        &oversized,
        OutboundError::Refused {
            reason: OutboundRefusal::PayloadTooLarge,
            ..
        }
    ));
    assert_eq!(oversized.into_item(), 2);

    assert_eq!(credit.outbound_sent(Lane::Business), 0);
    assert_eq!(queue.class_len(Class::Lane(Lane::Business)), 0);
    assert!(!credit.is_poisoned());
}

#[test]
fn outbound_available_matches_reservation_accounting() {
    let mut credit = io_credit([0, 0, 0, 0, 0, 8, 0, 0], [0, 0, 0, 0, 0, 1, 0, 0]);
    let mut queue = queue(100, 2, 0, 0);

    assert_eq!(credit.outbound_available(Lane::Business), Ok(8));
    assert!(!credit.has_outbound_reserved(Lane::Business));

    let first = credit
        .enqueue_data(&mut queue, Lane::Business, 3, 1u32)
        .expect("first frame fits");
    assert!(credit.has_outbound_reserved(Lane::Business));
    assert_eq!(credit.outbound_available(Lane::Business), Ok(5));
    assert_eq!(credit.mark_sent(first), Ok(3));
    assert!(credit.has_outbound_reserved(Lane::Business) == false);
    assert_eq!(credit.outbound_available(Lane::Business), Ok(5));

    let second = credit
        .enqueue_data(&mut queue, Lane::Business, 5, 2u32)
        .expect("frame fits the remaining credit");
    assert!(credit.has_outbound_reserved(Lane::Business));
    assert_eq!(credit.outbound_available(Lane::Business), Ok(0));
    assert_eq!(credit.mark_sent(second), Ok(8));
    assert!(!credit.has_outbound_reserved(Lane::Business));
    assert_eq!(credit.outbound_available(Lane::Business), Ok(0));

    // Releasing the watermark reopens the lane; fail-closed credit invariants
    // (zero release, over-release, poison) are untouched by the arithmetic.
    assert!(
        credit
            .apply_conn_credit(conn_credit(Lane::Business, 3))
            .expect("peer release applies")
            .watermark()
            == 3
    );
    assert_eq!(credit.outbound_available(Lane::Business), Ok(3));
    assert!(!credit.is_poisoned());
}

#[test]
fn errors_are_static_and_scope_is_explicit() {
    let errors = [
        IoCreditError::Credit(CreditError::CapacityExceeded),
        IoCreditError::UnknownLane,
        IoCreditError::LaneMismatch,
        IoCreditError::PayloadLengthMismatch,
        IoCreditError::EmptyData,
        IoCreditError::LeaseFromAnotherLedger,
        IoCreditError::ReservationFromAnotherLedger,
        IoCreditError::ReservationMismatch,
        IoCreditError::AbortedAfterWrite,
        IoCreditError::LeaseExhausted,
        IoCreditError::LeaseOverrun,
        IoCreditError::ZeroRelease,
        IoCreditError::Poisoned,
    ];
    for error in errors {
        let text = error.message();
        assert!(!text.is_empty());
        assert_eq!(format!("{error}"), text);
    }

    assert!(!IoCreditError::LeaseFromAnotherLedger.is_connection_error());
    assert!(!IoCreditError::ReservationFromAnotherLedger.is_connection_error());
    assert!(!IoCreditError::LeaseExhausted.is_connection_error());
    assert!(!IoCreditError::LeaseOverrun.is_connection_error());
    assert!(!IoCreditError::ZeroRelease.is_connection_error());
    assert!(IoCreditError::LaneMismatch.is_connection_error());
    assert!(IoCreditError::ReservationMismatch.is_connection_error());
    assert!(IoCreditError::AbortedAfterWrite.is_connection_error());
    assert!(IoCreditError::Poisoned.is_connection_error());
}
