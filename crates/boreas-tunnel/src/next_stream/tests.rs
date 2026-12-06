use std::collections::BTreeSet;

use super::*;

fn new_ledger(role: Role, max_concurrent: u8) -> StreamLedger {
    StreamLedger::new(role, max_concurrent).unwrap()
}

fn wire(raw: u32) -> StreamId {
    StreamId::from_wire(raw).unwrap()
}

fn accepted(id: StreamId, class: Lane) -> PeerOpen {
    PeerOpen::Accepted { id, class }
}

fn refused(id: StreamId, refusal: Refusal) -> PeerOpen {
    PeerOpen::Refused { id, refusal }
}

#[test]
fn wire_ids_reject_zero_and_overflow_and_keep_parity() {
    assert_eq!(
        StreamId::from_wire(0).err(),
        Some(StreamError::ZeroStreamId)
    );
    assert_eq!(
        StreamId::from_wire(MAX_STREAM_ID + 1).err(),
        Some(StreamError::StreamIdOutOfRange)
    );
    assert_eq!(
        StreamId::from_wire(u32::MAX).err(),
        Some(StreamError::StreamIdOutOfRange)
    );

    let odd_max = wire(MAX_STREAM_ID);
    assert_eq!(odd_max.parity(), Parity::Odd);
    assert_eq!(odd_max.next_in_parity(), None);
    let even_max = wire(MAX_STREAM_ID - 1);
    assert_eq!(even_max.parity(), Parity::Even);
    assert_eq!(even_max.next_in_parity(), None);
    assert_eq!(wire(1).next_in_parity(), Some(wire(3)));
    assert_eq!(wire(2).next_in_parity(), Some(wire(4)));

    assert!(Parity::Odd.accepts(wire(5)));
    assert!(!Parity::Odd.accepts(wire(6)));
    assert!(Parity::Even.accepts(wire(6)));
    assert_eq!(odd_max.to_string(), "2147483647");

    assert_eq!(Role::Initiator.local_parity(), Parity::Odd);
    assert_eq!(Role::Initiator.peer_parity(), Parity::Even);
    assert_eq!(Role::Responder.local_parity(), Parity::Even);
    assert_eq!(Role::Responder.peer_parity(), Parity::Odd);
    assert!(wire(1).belongs_to(Role::Initiator));
    assert!(!wire(2).belongs_to(Role::Initiator));
    assert!(wire(2).belongs_to(Role::Responder));
}

#[test]
fn peer_streams_open_in_strict_parity_order_and_errors_spend_nothing() {
    let mut ledger = new_ledger(Role::Initiator, 4);

    // Odd identifiers belong to this side, so the peer may not open them.
    assert_eq!(
        ledger.on_peer_open(wire(1), Lane::Event).err(),
        Some(StreamError::ForeignStreamId)
    );
    // The first peer identifier is 2; 4 skips ahead.
    assert_eq!(
        ledger.on_peer_open(wire(4), Lane::Event).err(),
        Some(StreamError::UnexpectedStreamId)
    );
    // Neither refusal moved the expected identifier.
    assert_eq!(ledger.next_peer_id(), Some(wire(2)));
    assert!(ledger.is_empty());

    assert_eq!(
        ledger.on_peer_open(wire(2), Lane::Event).unwrap(),
        accepted(wire(2), Lane::Event)
    );
    assert_eq!(ledger.next_peer_id(), Some(wire(4)));

    // Re-offering a live identifier is refused and changes nothing.
    assert_eq!(
        ledger.on_peer_open(wire(2), Lane::Control).err(),
        Some(StreamError::ReusedStreamId)
    );
    assert_eq!(ledger.state(wire(2)), Some(StreamState::Open));
    assert_eq!(ledger.class(wire(2)), Some(Lane::Event));

    // Skipping ahead is still refused after a successful open.
    assert_eq!(
        ledger.on_peer_open(wire(6), Lane::Event).err(),
        Some(StreamError::UnexpectedStreamId)
    );
    assert_eq!(
        ledger.on_peer_open(wire(4), Lane::Event).unwrap(),
        accepted(wire(4), Lane::Event)
    );
    assert_eq!(ledger.active_streams(), 2);

    // The responder mirrors the rule with the opposite parity.
    let mut responder = new_ledger(Role::Responder, 4);
    assert_eq!(
        responder.on_peer_open(wire(2), Lane::Event).err(),
        Some(StreamError::ForeignStreamId)
    );
    assert_eq!(responder.next_peer_id(), Some(wire(1)));
    assert_eq!(
        responder.on_peer_open(wire(1), Lane::Event).unwrap(),
        accepted(wire(1), Lane::Event)
    );
}

#[test]
fn local_streams_keep_their_parity_and_are_never_reused() {
    let mut initiator = new_ledger(Role::Initiator, 2);
    let first = initiator.open_local(Lane::Control).unwrap();
    let second = initiator.open_local(Lane::Control).unwrap();
    assert_eq!(first.raw(), 1);
    assert_eq!(second.raw(), 3);
    assert_eq!(initiator.next_local_id(), Some(wire(5)));

    assert_eq!(initiator.fin_local(first), Some(LocalClose::HalfClosed));
    assert_eq!(initiator.on_peer_fin(first).unwrap(), FinOutcome::Closed);
    assert_eq!(initiator.fin_local(second), Some(LocalClose::HalfClosed));
    assert_eq!(initiator.on_peer_fin(second).unwrap(), FinOutcome::Closed);

    let third = initiator.open_local(Lane::Control).unwrap();
    assert_eq!(third.raw(), 5);

    let mut responder = new_ledger(Role::Responder, 2);
    assert_eq!(responder.open_local(Lane::Event).unwrap().raw(), 2);
    assert_eq!(responder.open_local(Lane::Event).unwrap().raw(), 4);
}

#[test]
fn concurrency_budget_refuses_peer_open_but_still_burns_the_identifier() {
    let mut ledger = new_ledger(Role::Initiator, 2);
    assert_eq!(
        ledger.on_peer_open(wire(2), Lane::Business).unwrap(),
        accepted(wire(2), Lane::Business)
    );
    assert_eq!(
        ledger.on_peer_open(wire(4), Lane::Business).unwrap(),
        accepted(wire(4), Lane::Business)
    );

    // Third stream: refused, but its identifier is consumed exactly once.
    assert_eq!(
        ledger.on_peer_open(wire(6), Lane::Business).unwrap(),
        refused(wire(6), Refusal::ConcurrencyLimit)
    );
    assert_eq!(ledger.active_streams(), 2);
    assert_eq!(ledger.next_peer_id(), Some(wire(8)));
    assert!(!ledger.contains(wire(6)));
    assert_eq!(ledger.class(wire(6)), None);

    // In-flight frames for the refused stream are terminal, not errors, and the
    // identifier cannot be offered again even after a slot frees up.
    assert_eq!(
        ledger.on_peer_data(wire(6), 32).unwrap(),
        DataOutcome::Drop {
            bytes: 32,
            reason: DropReason::Terminal,
        }
    );
    assert_eq!(ledger.on_peer_fin(wire(6)).unwrap(), FinOutcome::Ignored);
    assert_eq!(
        ledger.on_peer_reset(wire(6)).unwrap(),
        ResetOutcome::Ignored
    );
    assert_eq!(
        ledger.on_peer_open(wire(6), Lane::Business).err(),
        Some(StreamError::ReusedStreamId)
    );

    assert_eq!(ledger.fin_local(wire(4)), Some(LocalClose::HalfClosed));
    assert_eq!(ledger.on_peer_fin(wire(4)).unwrap(), FinOutcome::Closed);
    assert_eq!(
        ledger.on_peer_open(wire(8), Lane::Business).unwrap(),
        accepted(wire(8), Lane::Business)
    );
}

#[test]
fn local_open_at_the_budget_does_not_consume_an_identifier() {
    let mut ledger = new_ledger(Role::Initiator, 1);
    let only = ledger.open_local(Lane::Control).unwrap();
    assert_eq!(only.raw(), 1);

    assert_eq!(
        ledger.open_local(Lane::Control).err(),
        Some(StreamError::LocalLimitReached)
    );
    assert_eq!(ledger.next_local_id(), Some(wire(3)));
    assert_eq!(ledger.active_streams(), 1);

    assert_eq!(ledger.fin_local(only), Some(LocalClose::HalfClosed));
    assert_eq!(ledger.on_peer_fin(only).unwrap(), FinOutcome::Closed);
    assert_eq!(ledger.open_local(Lane::Control).unwrap(), wire(3));
}

#[test]
fn data_is_delivered_until_the_peer_finishes() {
    let mut ledger = new_ledger(Role::Initiator, 2);
    let id = wire(2);
    assert_eq!(
        ledger.on_peer_open(id, Lane::Business).unwrap(),
        accepted(id, Lane::Business)
    );
    assert_eq!(
        ledger.on_peer_data(id, 100).unwrap(),
        DataOutcome::Deliver {
            class: Lane::Business,
            bytes: 100,
        }
    );

    // Our own FIN does not stop the peer from sending.
    assert_eq!(ledger.fin_local(id), Some(LocalClose::HalfClosed));
    assert_eq!(ledger.state(id), Some(StreamState::HalfClosedLocal));
    assert!(ledger.on_peer_data(id, 5).unwrap().is_deliverable());

    assert_eq!(ledger.on_peer_fin(id).unwrap(), FinOutcome::Closed);
    assert!(ledger.is_empty());
    assert_eq!(ledger.state(id), None);
    assert_eq!(
        ledger.on_peer_data(id, 1).unwrap(),
        DataOutcome::Drop {
            bytes: 1,
            reason: DropReason::Terminal,
        }
    );
    assert_eq!(ledger.on_peer_fin(id).unwrap(), FinOutcome::Ignored);
    assert_eq!(ledger.on_peer_reset(id).unwrap(), ResetOutcome::Ignored);

    // A peer that sends after its own FIN is broken, not merely late.
    let other = wire(4);
    assert_eq!(
        ledger.on_peer_open(other, Lane::Control).unwrap(),
        accepted(other, Lane::Control)
    );
    assert_eq!(
        ledger.on_peer_fin(other).unwrap(),
        FinOutcome::HalfClosedRemote
    );
    assert_eq!(
        ledger.on_peer_data(other, 1).err(),
        Some(StreamError::DataAfterFin)
    );
    assert_eq!(ledger.state(other), Some(StreamState::HalfClosedRemote));
}

#[test]
fn crossed_fin_and_reset_races_are_idempotent() {
    let mut ledger = new_ledger(Role::Initiator, 4);

    // Crossed FIN: local FIN first, peer FIN arrives second.
    let crossed = wire(2);
    assert_eq!(
        ledger.on_peer_open(crossed, Lane::Control).unwrap(),
        accepted(crossed, Lane::Control)
    );
    assert_eq!(ledger.fin_local(crossed), Some(LocalClose::HalfClosed));
    assert_eq!(ledger.on_peer_fin(crossed).unwrap(), FinOutcome::Closed);
    assert_eq!(ledger.on_peer_fin(crossed).unwrap(), FinOutcome::Ignored);
    assert_eq!(ledger.fin_local(crossed), None);
    assert_eq!(ledger.reset_local(crossed), None);

    // Crossed FIN with the peer first.
    let mirrored = wire(4);
    assert_eq!(
        ledger.on_peer_open(mirrored, Lane::Control).unwrap(),
        accepted(mirrored, Lane::Control)
    );
    assert_eq!(
        ledger.on_peer_fin(mirrored).unwrap(),
        FinOutcome::HalfClosedRemote
    );
    assert_eq!(ledger.fin_local(mirrored), Some(LocalClose::Closed));
    assert_eq!(
        ledger.on_peer_reset(mirrored).unwrap(),
        ResetOutcome::Ignored
    );

    // RST aborts a half-closed stream, and repeats are silent.
    let aborted = wire(6);
    assert_eq!(
        ledger.on_peer_open(aborted, Lane::Event).unwrap(),
        accepted(aborted, Lane::Event)
    );
    assert_eq!(
        ledger.on_peer_fin(aborted).unwrap(),
        FinOutcome::HalfClosedRemote
    );
    assert_eq!(
        ledger.on_peer_reset(aborted).unwrap(),
        ResetOutcome::Applied { class: Lane::Event }
    );
    assert_eq!(
        ledger.on_peer_reset(aborted).unwrap(),
        ResetOutcome::Ignored
    );
    assert_eq!(ledger.on_peer_fin(aborted).unwrap(), FinOutcome::Ignored);

    // A local reset and a peer reset cross without an error.
    let raced = wire(8);
    assert_eq!(
        ledger.on_peer_open(raced, Lane::Business).unwrap(),
        accepted(raced, Lane::Business)
    );
    assert_eq!(ledger.reset_local(raced), Some(Lane::Business));
    assert_eq!(ledger.on_peer_reset(raced).unwrap(), ResetOutcome::Ignored);
    assert_eq!(ledger.reset_local(raced), None);
    assert_eq!(
        ledger.on_peer_data(raced, 9).unwrap(),
        DataOutcome::Drop {
            bytes: 9,
            reason: DropReason::Terminal,
        }
    );
}

#[test]
fn never_opened_identifiers_are_connection_errors() {
    let mut ledger = new_ledger(Role::Initiator, 2);
    // One identifier of each parity, neither of them opened.
    for id in [wire(1), wire(2)] {
        assert_eq!(
            ledger.on_peer_data(id, 1).err(),
            Some(StreamError::UnknownStream)
        );
        assert_eq!(
            ledger.on_peer_fin(id).err(),
            Some(StreamError::UnknownStream)
        );
        assert_eq!(
            ledger.on_peer_reset(id).err(),
            Some(StreamError::UnknownStream)
        );
    }
    assert!(ledger.is_empty());

    // Once opened, terminal identifiers never error again.
    let id = wire(2);
    assert_eq!(
        ledger.on_peer_open(id, Lane::Public).unwrap(),
        accepted(id, Lane::Public)
    );
    assert_eq!(
        ledger.on_peer_reset(id).unwrap(),
        ResetOutcome::Applied {
            class: Lane::Public,
        }
    );
    assert_eq!(ledger.on_peer_fin(id).unwrap(), FinOutcome::Ignored);
    assert!(!ledger.on_peer_data(id, 1).unwrap().is_deliverable());
}

#[test]
fn inbound_goaway_marks_only_unprocessed_local_streams() {
    let mut ledger = new_ledger(Role::Initiator, 4);
    let first = ledger.open_local(Lane::Control).unwrap();
    assert_eq!(first.raw(), 1);
    assert_eq!(ledger.open_local(Lane::Control).unwrap().raw(), 3);
    assert_eq!(ledger.open_local(Lane::Control).unwrap().raw(), 5);

    let effect = ledger.on_peer_goaway(3).unwrap();
    assert_eq!(effect.unprocessed().to_vec(), vec![wire(5)]);
    assert!(!effect.is_empty());
    assert_eq!(ledger.active_streams(), 2);
    assert!(ledger.is_peer_draining());

    // Neither side may start a stream while draining.
    assert_eq!(
        ledger.open_local(Lane::Event).err(),
        Some(StreamError::PeerDraining)
    );
    // A peer OPEN after the peer's own GOAWAY is still spent in sequence, so the
    // following in-flight identifier is not mistaken for a gap.
    assert_eq!(
        ledger.on_peer_open(wire(2), Lane::Event).unwrap(),
        refused(wire(2), Refusal::Draining)
    );
    assert_eq!(ledger.next_peer_id(), Some(wire(4)));
    assert_eq!(ledger.last_accepted_peer_id(), 0);

    // A repeated GOAWAY may lower the watermark and marks further streams once.
    let effect = ledger.on_peer_goaway(1).unwrap();
    assert_eq!(effect.unprocessed().to_vec(), vec![wire(3)]);
    let effect = ledger.on_peer_goaway(1).unwrap();
    assert!(effect.is_empty());

    // The surviving stream still works.
    assert!(ledger.on_peer_data(wire(1), 7).unwrap().is_deliverable());
}

#[test]
fn invalid_goaway_watermarks_are_refused_without_state_change() {
    let mut fresh = new_ledger(Role::Initiator, 2);
    assert!(fresh.on_peer_goaway(0).unwrap().is_empty());
    assert_eq!(
        fresh.on_peer_goaway(1).err(),
        Some(StreamError::InvalidGoaway)
    );
    assert_eq!(
        fresh.on_peer_goaway(2).err(),
        Some(StreamError::InvalidGoaway)
    );

    let mut ledger = new_ledger(Role::Initiator, 2);
    assert_eq!(ledger.open_local(Lane::Event).unwrap(), wire(1));
    assert_eq!(
        ledger.on_peer_goaway(3).err(),
        Some(StreamError::InvalidGoaway)
    );
    assert_eq!(
        ledger.on_peer_goaway(MAX_STREAM_ID).err(),
        Some(StreamError::InvalidGoaway)
    );
    assert!(!ledger.is_peer_draining());

    // The responder's watermark must be even.
    let mut responder = new_ledger(Role::Responder, 2);
    assert_eq!(responder.open_local(Lane::Event).unwrap(), wire(2));
    assert_eq!(
        responder.on_peer_goaway(1).err(),
        Some(StreamError::InvalidGoaway)
    );
    assert!(responder.on_peer_goaway(2).unwrap().is_empty());
}

#[test]
fn outbound_goaway_reports_the_last_accepted_peer_stream() {
    let mut ledger = new_ledger(Role::Initiator, 2);
    assert_eq!(
        ledger.on_peer_open(wire(2), Lane::Control).unwrap(),
        accepted(wire(2), Lane::Control)
    );
    assert_eq!(
        ledger.on_peer_open(wire(4), Lane::Control).unwrap(),
        accepted(wire(4), Lane::Control)
    );
    // Refused for the budget: consumed, but never "accepted".
    assert_eq!(
        ledger.on_peer_open(wire(6), Lane::Control).unwrap(),
        refused(wire(6), Refusal::ConcurrencyLimit)
    );
    assert_eq!(ledger.last_accepted_peer_id(), 4);

    assert_eq!(ledger.begin_local_goaway(), 4);
    assert!(ledger.is_local_draining());
    assert_eq!(ledger.begin_local_goaway(), 4);
    assert_eq!(
        ledger.open_local(Lane::Event).err(),
        Some(StreamError::LocalDraining)
    );

    // In-flight opens after our GOAWAY are consumed and refused, never accepted:
    // two of them in a row must not turn the second into a gap, and the accepted
    // watermark must stay frozen.
    assert_eq!(
        ledger.on_peer_open(wire(8), Lane::Event).unwrap(),
        refused(wire(8), Refusal::Draining)
    );
    assert_eq!(
        ledger.on_peer_open(wire(10), Lane::Event).unwrap(),
        refused(wire(10), Refusal::Draining)
    );
    assert_eq!(ledger.next_peer_id(), Some(wire(12)));
    assert_eq!(ledger.last_accepted_peer_id(), 4);

    // An application-level refusal during drain spends the identifier too.
    assert_eq!(ledger.reject_peer_open(wire(12)), Ok(()));
    assert_eq!(ledger.next_peer_id(), Some(wire(14)));
    assert_eq!(ledger.last_accepted_peer_id(), 4);

    // Already open streams keep flowing until they finish.
    assert!(ledger.on_peer_data(wire(2), 4).unwrap().is_deliverable());
}

#[test]
fn application_refusals_spend_identifiers_in_order() {
    let mut ledger = new_ledger(Role::Initiator, 4);

    // Unknown class: admission decided outside this module.
    assert_eq!(ledger.reject_peer_open(wire(2)), Ok(()));
    assert_eq!(ledger.next_peer_id(), Some(wire(4)));
    assert_eq!(ledger.last_accepted_peer_id(), 0);
    assert!(ledger.is_empty());

    // Unauthorized class for the next identifier; still consumed.
    assert_eq!(ledger.reject_peer_open(wire(4)), Ok(()));
    assert_eq!(ledger.next_peer_id(), Some(wire(6)));

    // A legitimate stream is then accepted at the following identifier instead
    // of being rejected as a gap.
    assert_eq!(
        ledger.on_peer_open(wire(6), Lane::Business).unwrap(),
        accepted(wire(6), Lane::Business)
    );
    assert_eq!(ledger.last_accepted_peer_id(), 6);
    assert_eq!(ledger.active_streams(), 1);
}

#[test]
fn rejected_open_on_bad_identity_spends_nothing() {
    let mut ledger = new_ledger(Role::Initiator, 4);
    // Local parity: ownership violation.
    assert_eq!(
        ledger.reject_peer_open(wire(1)).err(),
        Some(StreamError::ForeignStreamId)
    );
    // Gap before the first peer identifier.
    assert_eq!(
        ledger.reject_peer_open(wire(4)).err(),
        Some(StreamError::UnexpectedStreamId)
    );
    assert_eq!(ledger.next_peer_id(), Some(wire(2)));

    assert_eq!(ledger.reject_peer_open(wire(2)), Ok(()));
    // Repeating a spent identifier is refused and changes nothing.
    assert_eq!(
        ledger.reject_peer_open(wire(2)).err(),
        Some(StreamError::ReusedStreamId)
    );
    assert_eq!(ledger.next_peer_id(), Some(wire(4)));
}

#[test]
fn repeated_goaway_never_raises_its_watermark() {
    let mut ledger = new_ledger(Role::Initiator, 4);
    assert_eq!(ledger.open_local(Lane::Control).unwrap(), wire(1));
    assert_eq!(ledger.open_local(Lane::Control).unwrap(), wire(3));
    assert_eq!(ledger.open_local(Lane::Control).unwrap(), wire(5));

    let effect = ledger.on_peer_goaway(3).unwrap();
    assert_eq!(effect.unprocessed().to_vec(), vec![wire(5)]);
    assert_eq!(ledger.active_streams(), 2);

    // Raising a watermark that was already declared is contradictory.
    assert_eq!(
        ledger.on_peer_goaway(5).err(),
        Some(StreamError::InvalidGoaway)
    );
    assert_eq!(ledger.active_streams(), 2);

    // Repeating is idempotent; lowering marks the next stream once, and a later
    // increase is still refused.
    assert!(ledger.on_peer_goaway(3).unwrap().is_empty());
    let effect = ledger.on_peer_goaway(1).unwrap();
    assert_eq!(effect.unprocessed().to_vec(), vec![wire(3)]);
    assert_eq!(
        ledger.on_peer_goaway(3).err(),
        Some(StreamError::InvalidGoaway)
    );
    assert_eq!(ledger.active_streams(), 1);
}

#[test]
fn identifier_exhaustion_is_terminal_and_never_wraps() {
    let mut initiator = new_ledger(Role::Initiator, 2);
    initiator.next_local = u64::from(MAX_STREAM_ID);
    assert_eq!(
        initiator.open_local(Lane::Event).unwrap(),
        wire(MAX_STREAM_ID)
    );
    assert_eq!(initiator.next_local_id(), None);
    assert_eq!(
        initiator.open_local(Lane::Event).err(),
        Some(StreamError::StreamIdExhausted)
    );

    let last = wire(MAX_STREAM_ID);
    assert_eq!(initiator.fin_local(last), Some(LocalClose::HalfClosed));
    assert_eq!(initiator.on_peer_fin(last).unwrap(), FinOutcome::Closed);
    assert_eq!(
        initiator.open_local(Lane::Event).err(),
        Some(StreamError::StreamIdExhausted)
    );

    let mut responder = new_ledger(Role::Responder, 2);
    responder.next_local = u64::from(MAX_STREAM_ID - 1);
    assert_eq!(
        responder.open_local(Lane::Event).unwrap(),
        wire(MAX_STREAM_ID - 1)
    );
    assert_eq!(
        responder.open_local(Lane::Event).err(),
        Some(StreamError::StreamIdExhausted)
    );

    // Peer side: the last even identifier is consumed once and cannot return.
    let mut peer_side = new_ledger(Role::Initiator, 2);
    peer_side.peer_consumed = MAX_STREAM_ID - 3;
    assert_eq!(peer_side.next_peer_id(), Some(wire(MAX_STREAM_ID - 1)));
    assert_eq!(
        peer_side
            .on_peer_open(wire(MAX_STREAM_ID - 1), Lane::Event)
            .unwrap(),
        accepted(wire(MAX_STREAM_ID - 1), Lane::Event)
    );
    assert_eq!(peer_side.next_peer_id(), None);
    assert_eq!(
        peer_side
            .on_peer_open(wire(MAX_STREAM_ID - 1), Lane::Event)
            .err(),
        Some(StreamError::ReusedStreamId)
    );
    assert_eq!(
        peer_side
            .on_peer_open(wire(MAX_STREAM_ID), Lane::Event)
            .err(),
        Some(StreamError::ForeignStreamId)
    );
}

#[test]
fn concurrency_limit_configuration_is_bounded() {
    assert_eq!(
        StreamLedger::new(Role::Initiator, 0).err(),
        Some(StreamError::InvalidConcurrencyLimit)
    );
    assert_eq!(
        StreamLedger::new(Role::Initiator, MAX_CONCURRENT_STREAMS + 1).err(),
        Some(StreamError::InvalidConcurrencyLimit)
    );
    assert!(StreamLedger::new(Role::Initiator, 1).is_ok());
    assert!(StreamLedger::new(Role::Responder, MAX_CONCURRENT_STREAMS).is_ok());

    let full = new_ledger(Role::Initiator, MAX_CONCURRENT_STREAMS);
    assert_eq!(full.max_concurrent(), MAX_CONCURRENT_STREAMS);
    assert_eq!(full.role(), Role::Initiator);
}

#[test]
fn a_thousand_sequential_streams_leave_no_history_behind() {
    let mut ledger = new_ledger(Role::Initiator, 1);
    let mut expected = 1u32;
    for _ in 0..1_000 {
        let id = ledger.open_local(Lane::Event).unwrap();
        assert_eq!(id.raw(), expected);
        assert_eq!(ledger.fin_local(id), Some(LocalClose::HalfClosed));
        assert_eq!(ledger.on_peer_fin(id).unwrap(), FinOutcome::Closed);
        assert!(ledger.is_empty());
        assert_eq!(ledger.active_streams(), 0);
        assert_eq!(ledger.state(id), None);
        expected += 2;
    }
    assert_eq!(ledger.next_local_id(), Some(wire(expected)));
    assert_eq!(ledger.active_streams(), 0);
}

#[test]
fn errors_are_static_and_echo_no_input() {
    let all = [
        StreamError::ZeroStreamId,
        StreamError::StreamIdOutOfRange,
        StreamError::InvalidConcurrencyLimit,
        StreamError::ForeignStreamId,
        StreamError::UnexpectedStreamId,
        StreamError::ReusedStreamId,
        StreamError::UnknownStream,
        StreamError::DataAfterFin,
        StreamError::DuplicateFin,
        StreamError::InvalidGoaway,
        StreamError::LocalDraining,
        StreamError::PeerDraining,
        StreamError::LocalLimitReached,
        StreamError::StreamIdExhausted,
    ];
    let mut connection = 0;
    let mut local = 0;
    for error in all {
        let text = error.message();
        assert!(!text.is_empty());
        assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
        assert_eq!(format!("{error}"), text);
        let debug = format!("{error:?}");
        assert!(debug.chars().all(|c| c.is_ascii_alphabetic()), "{debug}");
        assert_eq!(
            error.is_connection_error(),
            matches!(error.scope(), ErrorScope::Connection)
        );
        match error.scope() {
            ErrorScope::Connection => connection += 1,
            ErrorScope::Local => local += 1,
        }
    }
    assert_eq!((connection, local), (9, 5));
}

#[test]
fn deterministic_interleaving_keeps_identity_bookkeeping_exact() {
    let capacity = 3u8;
    let mut ledger = new_ledger(Role::Initiator, capacity);
    let mut state = 0x5eed_c0de_1234_5678u64;
    let mut next_local = 1u32;
    let mut next_peer = 2u32;
    let mut live: BTreeSet<u32> = BTreeSet::new();

    for _ in 0..800 {
        match next_u32(&mut state) % 4 {
            0 => {
                let before = ledger.next_local_id();
                let outcome = ledger.open_local(Lane::Control);
                if live.len() >= usize::from(capacity) {
                    assert_eq!(outcome.err(), Some(StreamError::LocalLimitReached));
                    assert_eq!(ledger.next_local_id(), before);
                    continue;
                }
                let id = outcome.unwrap();
                assert_eq!(id.raw(), next_local);
                assert_eq!(id.parity(), Parity::Odd);
                next_local += 2;
                assert!(live.insert(id.raw()));
            }
            1 => {
                let id = wire(next_peer);
                let outcome = ledger.on_peer_open(id, Lane::Business).unwrap();
                next_peer += 2;
                match outcome {
                    PeerOpen::Accepted { .. } => {
                        assert!(live.insert(id.raw()));
                    }
                    PeerOpen::Refused { .. } => {
                        assert_eq!(live.len(), usize::from(capacity));
                    }
                    _ => unreachable!(),
                }
            }
            2 => {
                if live.is_empty() {
                    continue;
                }
                let id = wire(pick(&live, &mut state));
                match next_u32(&mut state) % 3 {
                    0 => {
                        let _ = ledger.on_peer_data(id, 1);
                    }
                    1 => {
                        let _ = ledger.on_peer_fin(id);
                    }
                    _ => {
                        let _ = ledger.on_peer_reset(id);
                    }
                }
                live.retain(|raw| ledger.contains(wire(*raw)));
            }
            _ => {
                // A repeated open must never move the expected identifier.
                if next_peer > 2 {
                    let reused = wire(next_peer - 2);
                    assert_eq!(
                        ledger.on_peer_open(reused, Lane::Business).err(),
                        Some(StreamError::ReusedStreamId)
                    );
                    assert_eq!(ledger.next_peer_id(), StreamId::from_wire(next_peer).ok());
                }
            }
        }

        assert!(ledger.active_streams() <= usize::from(capacity));
        assert_eq!(ledger.active_streams(), live.len());
        for id in ledger.active_ids().collect::<Vec<_>>() {
            assert!(ledger.state(id).is_some());
            assert!(live.contains(&id.raw()));
        }
    }
}

#[test]
fn two_ledgers_mirror_a_session_with_opposite_roles() {
    let mut edge = new_ledger(Role::Initiator, 4);
    let mut core = new_ledger(Role::Responder, 4);

    let edge_stream = edge.open_local(Lane::Control).unwrap();
    assert_eq!(edge_stream.raw(), 1);
    assert_eq!(
        core.on_peer_open(edge_stream, Lane::Control).unwrap(),
        accepted(edge_stream, Lane::Control)
    );
    assert!(core.on_peer_data(edge_stream, 8).unwrap().is_deliverable());

    assert_eq!(edge.fin_local(edge_stream), Some(LocalClose::HalfClosed));
    assert_eq!(
        core.on_peer_fin(edge_stream).unwrap(),
        FinOutcome::HalfClosedRemote
    );
    assert_eq!(core.fin_local(edge_stream), Some(LocalClose::Closed));
    assert_eq!(edge.on_peer_fin(edge_stream).unwrap(), FinOutcome::Closed);

    // The responder may open the reverse direction with even identifiers.
    let core_stream = core.open_local(Lane::Business).unwrap();
    assert_eq!(core_stream.raw(), 2);
    assert_eq!(
        edge.on_peer_open(core_stream, Lane::Business).unwrap(),
        accepted(core_stream, Lane::Business)
    );
    assert_eq!(
        edge.on_peer_open(wire(3), Lane::Business).err(),
        Some(StreamError::ForeignStreamId)
    );
    assert!(edge.on_peer_data(core_stream, 16).unwrap().is_deliverable());
    assert_eq!(core.fin_local(core_stream), Some(LocalClose::HalfClosed));
    assert_eq!(
        edge.on_peer_fin(core_stream).unwrap(),
        FinOutcome::HalfClosedRemote
    );
    assert_eq!(edge.fin_local(core_stream), Some(LocalClose::Closed));
    assert_eq!(core.on_peer_fin(core_stream).unwrap(), FinOutcome::Closed);
    assert!(edge.is_empty() && core.is_empty());

    // Both sides agree on the next identifiers and on their watermarks.
    assert_eq!(edge.open_local(Lane::Event).unwrap().raw(), 3);
    assert_eq!(core.open_local(Lane::Event).unwrap().raw(), 4);
    assert_eq!(edge.last_accepted_peer_id(), 2);
    assert_eq!(core.last_accepted_peer_id(), 1);
}

/// Deterministic 64-bit LCG; the tests only need repeatable interleavings.
fn next_u32(state: &mut u64) -> u32 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*state >> 33) as u32
}

fn pick(set: &BTreeSet<u32>, state: &mut u64) -> u32 {
    let index = (next_u32(state) as usize) % set.len();
    *set.iter().nth(index).unwrap()
}
