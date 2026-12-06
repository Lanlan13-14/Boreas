use super::*;
use std::net::Ipv4Addr;

const T0: u64 = 1_800_000_000_000_000;
const ACK_TIMEOUT: u64 = 2_000_000;
const LEASE_TTL: u64 = 60_000_000;
const HOLD_FLOOR: u64 = 5_000_000;
const HOLD_CEILING: u64 = 30_000_000;

fn us(micros: u64) -> LeaseDuration {
    LeaseDuration::from_micros(micros).unwrap()
}

fn time(micros: u64) -> LeaseTime {
    LeaseTime::from_micros(micros)
}

fn core() -> CoreId {
    CoreId::new(1).unwrap()
}

fn epoch(value: u64) -> AllocatorEpoch {
    AllocatorEpoch::new(value).unwrap()
}

fn seq(value: u64) -> LeaseEpoch {
    LeaseEpoch::new(value).unwrap()
}

fn addr() -> LeaseAddress {
    LeaseAddress::new(Ipv4Addr::new(10, 20, 0, 7)).unwrap()
}

fn other_addr() -> LeaseAddress {
    LeaseAddress::new(Ipv4Addr::new(10, 20, 0, 8)).unwrap()
}

fn lease_id(seed: u8) -> LeaseId {
    LeaseId::from_bytes([seed; 16])
}

fn session_id(seed: u8) -> SessionId {
    SessionId::from_bytes([seed; 16])
}

fn request_nonce(seed: u8) -> RequestNonce {
    RequestNonce::from_bytes([seed; 16])
}

fn correlation(seed: u8) -> AckCorrelation {
    AckCorrelation::from_bytes([seed; 16])
}

fn net() -> NetId {
    NetId::from_bytes([0x42; 16])
}

fn context_on(core_id: u8, allocator_epoch: u64) -> AllocatorContext {
    AllocatorContext::new(
        net(),
        CoreId::new(core_id).unwrap(),
        epoch(allocator_epoch),
        us(ACK_TIMEOUT),
        us(LEASE_TTL),
        us(HOLD_FLOOR),
        us(HOLD_CEILING),
    )
    .unwrap()
}

fn ctx() -> AllocatorContext {
    context_on(1, 3)
}

fn binding_on(
    lease: u8,
    session: u8,
    lease_epoch: u64,
    core_id: u8,
    allocator_epoch: u64,
) -> LeaseBinding {
    LeaseBinding::new(
        lease_id(lease),
        session_id(session),
        addr(),
        CoreId::new(core_id).unwrap(),
        epoch(allocator_epoch),
        seq(lease_epoch),
    )
}

fn request(lease: u8, session: u8, lease_epoch: u64, nonce: u8) -> AllocationRequest {
    AllocationRequest::new(
        binding_on(lease, session, lease_epoch, 1, 3),
        request_nonce(nonce),
    )
}

fn request_on(
    lease: u8,
    session: u8,
    lease_epoch: u64,
    nonce: u8,
    core_id: u8,
    allocator_epoch: u64,
) -> AllocationRequest {
    AllocationRequest::new(
        binding_on(lease, session, lease_epoch, core_id, allocator_epoch),
        request_nonce(nonce),
    )
}

fn ack(lease: u8, session: u8, lease_epoch: u64, label: u8) -> LeaseAck {
    LeaseAck::new(
        lease_id(lease),
        seq(lease_epoch),
        session_id(session),
        addr(),
        correlation(label),
    )
}

fn machine() -> AddressLease {
    AddressLease::new(ctx(), addr(), time(T0))
}

fn committed() -> AddressLease {
    let mut lease = machine();
    assert_eq!(
        lease.commit(request(1, 1, 1, 1), time(T0)),
        Ok(CommitOutcome::Committed)
    );
    lease
}

fn active() -> AddressLease {
    let mut lease = committed();
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), time(T0 + 1_000_000)),
        Ok(AckOutcome::Activated)
    );
    lease
}

#[test]
fn commit_alone_is_not_routable_and_exact_ack_activates() {
    let mut lease = machine();
    assert_eq!(lease.state(), LeaseState::Free);
    assert!(!lease.is_routable_at(time(T0)));

    assert_eq!(
        lease.commit(request(1, 1, 1, 1), time(T0)),
        Ok(CommitOutcome::Committed)
    );
    assert_eq!(
        lease.state(),
        LeaseState::Committed {
            binding: binding_on(1, 1, 1, 1, 3),
            ack_deadline: time(T0 + ACK_TIMEOUT),
        }
    );
    assert!(!lease.is_routable_at(time(T0 + ACK_TIMEOUT - 1)));

    // A different session's ACK is not the exact ACK, even with the same id.
    assert_eq!(
        lease.acknowledge(ack(1, 2, 1, 9), time(T0 + 1)),
        Err(LeaseError::AckSessionMismatch)
    );
    assert!(matches!(lease.state(), LeaseState::Committed { .. }));
    assert!(!lease.is_routable_at(time(T0 + 1)));

    let activated = time(T0 + 1_000_000);
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), activated),
        Ok(AckOutcome::Activated)
    );
    let expires = time(activated.micros() + LEASE_TTL);
    assert_eq!(
        lease.state(),
        LeaseState::Active {
            binding: binding_on(1, 1, 1, 1, 3),
            expires,
            acknowledged: true,
        }
    );
    assert!(lease.is_routable_at(activated));
    assert!(lease.is_routable_at(time(expires.micros() - 1)));
    assert!(!lease.is_routable_at(expires), "now == expires is expired");

    // A retransmission with the accepted label is idempotent and adds nothing.
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), time(activated.micros() + 1)),
        Ok(AckOutcome::AlreadyConfirmed)
    );
    assert_eq!(
        lease.state(),
        LeaseState::Active {
            binding: binding_on(1, 1, 1, 1, 3),
            expires,
            acknowledged: true,
        }
    );
}

#[test]
fn duplicate_allocate_is_idempotent_only_for_the_exact_request() {
    let mut lease = committed();
    let snapshot = lease.state();

    assert_eq!(
        lease.commit(request(1, 1, 1, 1), time(T0 + 1)),
        Ok(CommitOutcome::AlreadyCommitted)
    );
    assert_eq!(lease.state(), snapshot, "a retransmission changes nothing");

    // Same nonce, different data: a conflict, not a retransmission.
    assert_eq!(
        lease.commit(request(2, 1, 1, 1), time(T0 + 1)),
        Err(LeaseError::DuplicateRequestConflict)
    );
    // Another session never gets the address.
    assert_eq!(
        lease.commit(request(2, 2, 1, 2), time(T0 + 1)),
        Err(LeaseError::LeaseBoundToOtherSession)
    );
    // The same session cannot open a second lease for the address.
    assert_eq!(
        lease.commit(request(1, 1, 2, 3), time(T0 + 1)),
        Err(LeaseError::AddressHeld)
    );
    assert_eq!(lease.state(), snapshot);

    // After the ACK, the exact same request still names the same lease.
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), time(T0 + 1)),
        Ok(AckOutcome::Activated)
    );
    let active = lease.state();
    assert_eq!(
        lease.commit(request(1, 1, 1, 1), time(T0 + 2)),
        Ok(CommitOutcome::AlreadyActive)
    );
    assert_eq!(lease.state(), active);
    assert_eq!(
        lease.commit(request(1, 2, 1, 5), time(T0 + 2)),
        Err(LeaseError::LeaseBoundToOtherSession)
    );
}

#[test]
fn wrong_core_or_stale_allocator_epoch_is_refused_without_state_change() {
    let mut lease = machine();
    assert_eq!(
        lease.commit(request_on(1, 1, 1, 1, 2, 3), time(T0)),
        Err(LeaseError::WrongAllocator)
    );
    assert_eq!(
        lease.commit(request_on(1, 1, 1, 1, 1, 2), time(T0)),
        Err(LeaseError::AllocatorEpochStale)
    );
    assert_eq!(lease.state(), LeaseState::Free);

    let mut active = active();
    let before = active.state();
    assert_eq!(
        active.renew(binding_on(2, 1, 2, 2, 3), time(T0 + 2)),
        Err(LeaseError::WrongAllocator)
    );
    assert_eq!(
        active.renew(binding_on(2, 1, 2, 1, 2), time(T0 + 2)),
        Err(LeaseError::AllocatorEpochStale)
    );
    assert_eq!(active.state(), before);

    let record = active.record();
    assert!(matches!(
        AddressLease::recover(record, context_on(2, 3), time(T0 + 2)),
        Err(LeaseError::WrongAllocator)
    ));
    assert!(matches!(
        AddressLease::recover(record, context_on(1, 4), time(T0 + 2)),
        Err(LeaseError::AllocatorEpochStale)
    ));
}

#[test]
fn renew_needs_the_next_sequence_and_a_fresh_exact_ack() {
    let mut lease = active();
    let renewed_at = time(T0 + 30_000_000);
    let next_expires = time(renewed_at.micros() + LEASE_TTL);
    assert_eq!(
        lease.renew(binding_on(2, 1, 2, 1, 3), renewed_at),
        Ok(next_expires)
    );
    assert_eq!(
        lease.state(),
        LeaseState::Active {
            binding: binding_on(2, 1, 2, 1, 3),
            expires: next_expires,
            acknowledged: false,
        }
    );
    assert!(
        !lease.is_routable_at(renewed_at),
        "a renewed sequence is not routable before its own ACK"
    );

    assert_eq!(
        lease.acknowledge(ack(2, 1, 1, 3), time(renewed_at.micros() + 1)),
        Err(LeaseError::AckEpochStale)
    );
    assert_eq!(
        lease.acknowledge(ack(2, 1, 3, 3), time(renewed_at.micros() + 1)),
        Err(LeaseError::AckEpochAhead)
    );
    assert!(!lease.is_routable_at(renewed_at));
    assert_eq!(
        lease.acknowledge(ack(2, 1, 2, 3), time(renewed_at.micros() + 1)),
        Ok(AckOutcome::RenewalConfirmed)
    );
    assert!(lease.is_routable_at(time(renewed_at.micros() + 1)));

    // Skipping or repeating a sequence is not a renewal.
    assert_eq!(
        lease.renew(binding_on(3, 1, 4, 1, 3), time(renewed_at.micros() + 2)),
        Err(LeaseError::LeaseEpochAhead)
    );
    assert_eq!(
        lease.renew(binding_on(3, 1, 2, 1, 3), time(renewed_at.micros() + 2)),
        Err(LeaseError::LeaseEpochStale)
    );
    assert_eq!(
        lease.renew(binding_on(3, 2, 3, 1, 3), time(renewed_at.micros() + 2)),
        Err(LeaseError::LeaseBoundToOtherSession)
    );

    // Equality with `expires` is expired for both routing and renewal.
    assert!(!lease.is_routable_at(next_expires));
    assert_eq!(
        lease.renew(binding_on(3, 1, 3, 1, 3), next_expires),
        Err(LeaseError::LeaseExpired)
    );

    // A renewal is only available after the exact ACK.
    let mut unacked = committed();
    assert_eq!(
        unacked.renew(binding_on(2, 1, 2, 1, 3), time(T0 + 1)),
        Err(LeaseError::NotActive)
    );
}

#[test]
fn ack_deadline_boundary_and_clock_regression_fail_closed() {
    let mut lease = committed();
    let deadline = time(T0 + ACK_TIMEOUT);

    assert_eq!(
        lease.commit(request(1, 1, 1, 1), time(T0 - 1)),
        Err(LeaseError::ClockWentBackwards)
    );

    // `now == ack_deadline` is already too late; the ACK changes nothing.
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 2), deadline),
        Err(LeaseError::AckAfterDeadline)
    );
    assert!(matches!(lease.state(), LeaseState::Committed { .. }));
    assert!(!lease.is_routable_at(deadline));

    assert_eq!(
        lease.tick(time(T0 + ACK_TIMEOUT - 1)),
        Ok(TickOutcome::Unchanged)
    );
    let until = time(deadline.micros() + HOLD_FLOOR);
    assert_eq!(
        lease.tick(deadline),
        Ok(TickOutcome::Quarantined {
            reason: QuarantineReason::AckTimeout,
            until,
        })
    );
    assert_eq!(
        lease.state(),
        LeaseState::Quarantined {
            binding: binding_on(1, 1, 1, 1, 3),
            until,
            reason: QuarantineReason::AckTimeout,
            cleanup: CleanupProgress::none(),
        }
    );
    assert!(!lease.is_routable_at(deadline));

    // A late ACK cannot resurrect a quarantined lease, and time never runs back.
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 3), time(deadline.micros() + 1)),
        Err(LeaseError::LeaseQuarantined)
    );
    assert_eq!(
        lease.tick(time(deadline.micros() - 1)),
        Err(LeaseError::ClockWentBackwards)
    );
}

#[test]
fn lost_ack_is_reused_only_after_hold_and_fencing() {
    let mut lease = committed();
    let deadline = time(T0 + ACK_TIMEOUT);
    let until = time(deadline.micros() + HOLD_FLOOR);
    assert_eq!(
        lease.tick(deadline),
        Ok(TickOutcome::Quarantined {
            reason: QuarantineReason::AckTimeout,
            until,
        })
    );

    for item in [
        CleanupItem::SessionClosed,
        CleanupItem::RouteWithdrawn,
        CleanupItem::SendQueueDrained,
    ] {
        assert_eq!(
            lease.confirm_cleanup(item, time(deadline.micros() + 1)),
            Ok(CleanupOutcome::Recorded)
        );
        assert_eq!(
            lease.confirm_cleanup(item, time(deadline.micros() + 1)),
            Ok(CleanupOutcome::AlreadyRecorded)
        );
    }

    // Everything but the ACK window is fenced, yet the hold is still running.
    assert_eq!(
        lease.tick(time(until.micros() - 1)),
        Ok(TickOutcome::Unchanged)
    );
    // The hold elapsed, but one fencing fact is still missing.
    assert_eq!(lease.tick(until), Ok(TickOutcome::Unchanged));
    assert!(!lease.is_free());

    // A second session cannot take a quarantined address.
    assert_eq!(
        lease.commit(request(2, 2, 1, 2), until),
        Err(LeaseError::LeaseQuarantined)
    );

    assert_eq!(
        lease.confirm_cleanup(CleanupItem::AckWindowClosed, until),
        Ok(CleanupOutcome::Complete)
    );
    assert_eq!(lease.tick(until), Ok(TickOutcome::Freed));
    assert_eq!(lease.state(), LeaseState::Free);
    assert!(!lease.is_routable_at(until));

    // Only now may a different session commit and activate the address, and the
    // new sequence must be above the address's watermark (epoch 1 is spent).
    assert_eq!(
        lease.commit(request(2, 3, 2, 2), until),
        Ok(CommitOutcome::Committed)
    );
    assert_eq!(
        lease.acknowledge(ack(2, 3, 2, 2), time(until.micros() + 1)),
        Ok(AckOutcome::Activated)
    );
    assert!(lease.is_routable_at(time(until.micros() + 1)));
}

#[test]
fn release_and_revoke_only_quarantine() {
    let mut lease = active();
    let released_at = time(T0 + 5_000_000);
    let hold = us(HOLD_FLOOR);
    let until = time(released_at.micros() + HOLD_FLOOR);
    assert_eq!(
        lease.release(ReleaseCause::ClientRelease, hold, released_at),
        Ok(until)
    );
    assert_eq!(
        lease.state(),
        LeaseState::Quarantined {
            binding: binding_on(1, 1, 1, 1, 3),
            until,
            reason: QuarantineReason::Released(ReleaseCause::ClientRelease),
            cleanup: CleanupProgress::none(),
        }
    );
    assert!(!lease.is_routable_at(released_at));
    assert_eq!(
        lease.release(ReleaseCause::CoreRevoke, hold, released_at),
        Err(LeaseError::AlreadyQuarantined)
    );

    for item in [
        CleanupItem::SessionClosed,
        CleanupItem::RouteWithdrawn,
        CleanupItem::SendQueueDrained,
    ] {
        assert_eq!(
            lease.confirm_cleanup(item, until),
            Ok(CleanupOutcome::Recorded)
        );
    }
    assert_eq!(
        lease.confirm_cleanup(CleanupItem::AckWindowClosed, until),
        Ok(CleanupOutcome::Complete)
    );
    assert_eq!(lease.tick(until), Ok(TickOutcome::Freed));
    assert_eq!(
        lease.release(ReleaseCause::ClientRelease, hold, until),
        Err(LeaseError::NotLeased)
    );

    // The requested hold must stay inside the allocator's window.
    let mut bounded = active();
    assert_eq!(
        bounded.release(ReleaseCause::ClientRelease, us(HOLD_FLOOR - 1), released_at),
        Err(LeaseError::HoldOutOfRange)
    );
    assert_eq!(
        bounded.release(
            ReleaseCause::ClientRelease,
            us(HOLD_CEILING + 1),
            released_at
        ),
        Err(LeaseError::HoldOutOfRange)
    );
    assert!(matches!(bounded.state(), LeaseState::Active { .. }));

    // A Core revoke keeps its cause and also only quarantines.
    let mut revoked = active();
    assert_eq!(
        revoked.release(ReleaseCause::CoreRevoke, hold, released_at),
        Ok(until)
    );
    assert!(matches!(
        revoked.state(),
        LeaseState::Quarantined {
            reason: QuarantineReason::Released(ReleaseCause::CoreRevoke),
            ..
        }
    ));

    // Releasing before the ACK also has to pass through quarantine.
    let mut unacked = committed();
    assert_eq!(
        unacked.release(ReleaseCause::SessionClosed, hold, time(T0 + 1)),
        Ok(time(T0 + 1 + HOLD_FLOOR))
    );
    assert!(matches!(
        unacked.state(),
        LeaseState::Quarantined {
            reason: QuarantineReason::Released(ReleaseCause::SessionClosed),
            ..
        }
    ));
}

#[test]
fn restart_quarantines_old_live_leases_and_requires_reconciliation() {
    let lease = active();
    let record = lease.record();
    assert!(record.live.is_some());

    // §11: the pre-crash Active/ACKed lease must not come back routable.
    let recovered_at = time(T0 + 2_000_000);
    let until = time(recovered_at.micros() + HOLD_FLOOR);
    let mut restored = AddressLease::recover(record, ctx(), recovered_at).unwrap();
    assert!(!restored.is_routable_at(recovered_at));
    assert!(!restored.is_free());
    assert_eq!(
        restored.state(),
        LeaseState::Quarantined {
            binding: binding_on(1, 1, 1, 1, 3),
            until,
            reason: QuarantineReason::Recovered,
            cleanup: CleanupProgress::none(),
        }
    );
    assert_eq!(restored.highest_allocated(), Some(seq(1)));

    // The old ACK cannot unseal a recovered frame.
    assert_eq!(
        restored.acknowledge(ack(1, 1, 1, 1), time(recovered_at.micros() + 1)),
        Err(LeaseError::LeaseQuarantined)
    );
    assert!(!restored.is_routable_at(time(recovered_at.micros() + 1)));

    // Reuse needs the recovery-time hold and fresh fencing confirmations.
    assert_eq!(
        restored.tick(time(until.micros() - 1)),
        Ok(TickOutcome::Unchanged)
    );
    for item in [
        CleanupItem::SessionClosed,
        CleanupItem::RouteWithdrawn,
        CleanupItem::SendQueueDrained,
    ] {
        assert_eq!(
            restored.confirm_cleanup(item, until),
            Ok(CleanupOutcome::Recorded)
        );
    }
    assert_eq!(
        restored.confirm_cleanup(CleanupItem::AckWindowClosed, until),
        Ok(CleanupOutcome::Complete)
    );
    assert_eq!(restored.tick(until), Ok(TickOutcome::Freed));
    assert_eq!(restored.highest_allocated(), Some(seq(1)));
    assert!(restored.is_free());

    // A pre-crash Committed frame is quarantined too, with a recovery-time hold.
    let unacked = committed();
    let record = unacked.record();
    let recovered_at = time(T0 + ACK_TIMEOUT);
    let mut restored = AddressLease::recover(record, ctx(), recovered_at).unwrap();
    assert!(matches!(
        restored.state(),
        LeaseState::Quarantined {
            reason: QuarantineReason::Recovered,
            until: recovered_until,
            ..
        } if recovered_until == time(recovered_at.micros() + HOLD_FLOOR)
    ));
    assert!(!restored.is_routable_at(recovered_at));

    // A record restored after its old expiry is still not Free.
    let record = active().record();
    let mut expired = AddressLease::recover(record, ctx(), time(T0 + 61_000_000)).unwrap();
    assert!(!expired.is_routable_at(time(T0 + 61_000_000)));
    assert!(!expired.is_free());
    assert!(matches!(expired.state(), LeaseState::Quarantined { .. }));

    assert!(matches!(
        AddressLease::recover(record, ctx(), time(T0)),
        Err(LeaseError::ClockWentBackwards)
    ));

    let free_record = machine().record();
    assert!(
        AddressLease::recover(free_record, ctx(), time(T0))
            .unwrap()
            .is_free()
    );
}

#[test]
fn unchecked_deadline_overflow_is_never_silently_wrapped() {
    let long_ttl = AllocatorContext::new(
        net(),
        core(),
        epoch(3),
        us(ACK_TIMEOUT),
        us(u64::MAX),
        us(1),
        us(u64::MAX),
    )
    .unwrap();
    let mut lease = AddressLease::new(long_ttl, addr(), time(T0));
    lease.commit(request(1, 1, 1, 1), time(T0)).unwrap();
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), time(T0 + 1)),
        Err(LeaseError::DeadlineOverflow)
    );
    assert!(matches!(lease.state(), LeaseState::Committed { .. }));

    let wide_hold = AllocatorContext::new(
        net(),
        core(),
        epoch(3),
        us(ACK_TIMEOUT),
        us(LEASE_TTL),
        us(1),
        us(u64::MAX),
    )
    .unwrap();
    let mut lease = AddressLease::new(wide_hold, addr(), time(T0));
    lease.commit(request(1, 1, 1, 1), time(T0)).unwrap();
    lease.acknowledge(ack(1, 1, 1, 1), time(T0 + 1)).unwrap();
    assert_eq!(
        lease.release(ReleaseCause::CoreRevoke, us(u64::MAX), time(T0 + 2)),
        Err(LeaseError::DeadlineOverflow)
    );
    assert!(matches!(lease.state(), LeaseState::Active { .. }));

    // A timer transition that cannot compute its quarantine deadline is refused
    // and leaves the committed lease in place.
    let huge_hold = AllocatorContext::new(
        net(),
        core(),
        epoch(3),
        us(ACK_TIMEOUT),
        us(LEASE_TTL),
        us(u64::MAX),
        us(u64::MAX),
    )
    .unwrap();
    let mut lease = AddressLease::new(huge_hold, addr(), time(T0));
    lease.commit(request(1, 1, 1, 1), time(T0)).unwrap();
    assert_eq!(
        lease.tick(time(T0 + ACK_TIMEOUT)),
        Err(LeaseError::DeadlineOverflow)
    );
    assert!(matches!(lease.state(), LeaseState::Committed { .. }));
}

#[test]
fn typed_construction_rejects_zero_and_unusable_values() {
    assert!(CoreId::new(0).is_none());
    assert!(CoreId::new(MAX_CORE_ID + 1).is_none());
    assert!(AllocatorEpoch::new(0).is_none());
    assert!(LeaseEpoch::new(0).is_none());
    assert!(LeaseDuration::from_micros(0).is_none());
    assert_eq!(LeaseEpoch::new(u64::MAX).unwrap().successor(), None);
    for bad in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::BROADCAST,
    ] {
        assert!(matches!(
            LeaseAddress::new(bad),
            Err(LeaseError::AddressNotLeasable)
        ));
    }
    assert_eq!(
        LeaseAddress::new(Ipv4Addr::new(10, 20, 0, 7)).unwrap(),
        addr()
    );
    assert_eq!(
        AllocatorContext::new(
            net(),
            core(),
            epoch(3),
            us(LEASE_TTL + 1),
            us(LEASE_TTL),
            us(1),
            us(2),
        )
        .unwrap_err(),
        LeaseError::InvalidPolicy
    );
    assert_eq!(
        AllocatorContext::new(net(), core(), epoch(3), us(1), us(LEASE_TTL), us(2), us(1))
            .unwrap_err(),
        LeaseError::InvalidPolicy
    );
}

#[test]
fn a_lease_is_bound_to_its_own_address_exactly() {
    let mut lease = machine();
    let foreign = AllocationRequest::new(
        LeaseBinding::new(
            lease_id(1),
            session_id(1),
            other_addr(),
            core(),
            epoch(3),
            seq(1),
        ),
        request_nonce(1),
    );
    assert_eq!(
        lease.commit(foreign, time(T0)),
        Err(LeaseError::AddressMismatch)
    );
    assert_eq!(lease.state(), LeaseState::Free);

    let mut lease = committed();
    let wrong_address = LeaseAck::new(
        lease_id(1),
        seq(1),
        session_id(1),
        other_addr(),
        correlation(1),
    );
    assert_eq!(
        lease.acknowledge(wrong_address, time(T0 + 1)),
        Err(LeaseError::AckAddressMismatch)
    );
    assert!(!lease.is_routable_at(time(T0 + 1)));

    let wrong_lease = LeaseAck::new(lease_id(9), seq(1), session_id(1), addr(), correlation(1));
    assert_eq!(
        lease.acknowledge(wrong_lease, time(T0 + 1)),
        Err(LeaseError::AckLeaseMismatch)
    );
}

#[test]
fn routability_fails_closed_for_a_rolled_back_observation() {
    let mut lease = active();
    assert!(lease.is_routable_at(time(T0 + 1_000_000)));
    assert_eq!(
        lease.tick(time(T0 + 10_000_000)),
        Ok(TickOutcome::Unchanged)
    );
    assert!(
        !lease.is_routable_at(time(T0 + 2_000_000)),
        "an earlier observation never grants routability"
    );
    assert!(lease.is_routable_at(time(T0 + 10_000_000)));
}

fn release_quarantine_and_free(
    lease: &mut AddressLease,
    cause: ReleaseCause,
    released_at: LeaseTime,
) -> LeaseTime {
    let until = time(released_at.micros() + HOLD_FLOOR);
    assert_eq!(lease.release(cause, us(HOLD_FLOOR), released_at), Ok(until));
    for item in [
        CleanupItem::SessionClosed,
        CleanupItem::RouteWithdrawn,
        CleanupItem::SendQueueDrained,
    ] {
        assert_eq!(
            lease.confirm_cleanup(item, until),
            Ok(CleanupOutcome::Recorded)
        );
    }
    assert_eq!(
        lease.confirm_cleanup(CleanupItem::AckWindowClosed, until),
        Ok(CleanupOutcome::Complete)
    );
    assert_eq!(lease.tick(until), Ok(TickOutcome::Freed));
    until
}

#[test]
fn accepted_ack_label_cannot_silently_change() {
    let mut lease = active();
    let accepted = lease.state();

    // Same exact binding, different label: refused, nothing changes.
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 9), time(T0 + 1_000_001)),
        Err(LeaseError::AckCorrelationMismatch)
    );
    assert_eq!(lease.state(), accepted);
    assert_eq!(
        lease.record().live.unwrap().ack,
        AckRecord::Confirmed(correlation(1))
    );
    assert!(lease.is_routable_at(time(T0 + 1_000_001)));
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), time(T0 + 1_000_002)),
        Ok(AckOutcome::AlreadyConfirmed)
    );

    // A new sequence may carry a new label, which then also becomes fixed.
    let renewed_at = time(T0 + 30_000_000);
    assert_eq!(
        lease.renew(binding_on(2, 1, 2, 1, 3), renewed_at),
        Ok(time(renewed_at.micros() + LEASE_TTL))
    );
    assert!(!lease.is_routable_at(time(renewed_at.micros() + 1)));
    assert_eq!(
        lease.acknowledge(ack(2, 1, 2, 4), time(renewed_at.micros() + 1)),
        Ok(AckOutcome::RenewalConfirmed)
    );
    assert_eq!(
        lease.acknowledge(ack(2, 1, 2, 5), time(renewed_at.micros() + 2)),
        Err(LeaseError::AckCorrelationMismatch)
    );
    assert_eq!(
        lease.acknowledge(ack(2, 1, 2, 4), time(renewed_at.micros() + 3)),
        Ok(AckOutcome::AlreadyConfirmed)
    );
}

#[test]
fn freed_address_cannot_be_reused_by_an_old_commit_or_ack() {
    let mut lease = active();
    let until = release_quarantine_and_free(
        &mut lease,
        ReleaseCause::ClientRelease,
        time(T0 + 5_000_000),
    );
    assert_eq!(lease.highest_allocated(), Some(seq(1)));

    // The old COMMIT and the old ACK stay dead once the lease terminated.
    assert_eq!(
        lease.commit(request(1, 1, 1, 1), until),
        Err(LeaseError::LeaseEpochReused)
    );
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), until),
        Err(LeaseError::NotLeased)
    );
    assert!(lease.is_free());

    // A recovered Free record keeps the watermark and still refuses the old
    // COMMIT.
    let mut recovered = AddressLease::recover(lease.record(), ctx(), until).unwrap();
    assert_eq!(recovered.highest_allocated(), Some(seq(1)));
    assert_eq!(
        recovered.commit(request(1, 1, 1, 1), until),
        Err(LeaseError::LeaseEpochReused)
    );
    assert!(recovered.is_free());

    // A fresh allocation needs a strictly higher sequence, and the old ACK
    // cannot confirm it.
    assert_eq!(
        lease.commit(request(2, 2, 2, 2), until),
        Ok(CommitOutcome::Committed)
    );
    assert_eq!(lease.highest_allocated(), Some(seq(2)));
    assert_eq!(
        lease.acknowledge(ack(1, 1, 1, 1), time(until.micros() + 1)),
        Err(LeaseError::AckLeaseMismatch)
    );
    assert!(matches!(lease.state(), LeaseState::Committed { .. }));
    assert_eq!(
        lease.acknowledge(ack(2, 2, 2, 3), time(until.micros() + 2)),
        Ok(AckOutcome::Activated)
    );
    assert!(lease.is_routable_at(time(until.micros() + 2)));
}

#[test]
fn exhausted_high_bit_sequence_fails_closed() {
    let mut lease = machine();
    let max_epoch = seq(u64::MAX);
    assert_eq!(
        lease.commit(
            AllocationRequest::new(
                LeaseBinding::new(
                    lease_id(1),
                    session_id(1),
                    addr(),
                    core(),
                    epoch(3),
                    max_epoch
                ),
                request_nonce(1),
            ),
            time(T0),
        ),
        Ok(CommitOutcome::Committed)
    );
    assert_eq!(lease.highest_allocated(), Some(max_epoch));
    assert_eq!(
        lease.acknowledge(ack(1, 1, u64::MAX, 1), time(T0 + 1)),
        Ok(AckOutcome::Activated)
    );

    // No renewal can mint a sequence above u64::MAX.
    assert_eq!(
        lease.renew(
            LeaseBinding::new(
                lease_id(2),
                session_id(1),
                addr(),
                core(),
                epoch(3),
                max_epoch
            ),
            time(T0 + 2),
        ),
        Err(LeaseError::EpochOverflow)
    );

    let until = release_quarantine_and_free(&mut lease, ReleaseCause::CoreRevoke, time(T0 + 3));
    assert_eq!(lease.highest_allocated(), Some(max_epoch));
    assert_eq!(
        lease.commit(request(2, 2, 1, 2), until),
        Err(LeaseError::EpochOverflow)
    );
    assert_eq!(
        lease.commit(request(2, 2, u64::MAX, 3), until),
        Err(LeaseError::EpochOverflow)
    );
}

#[test]
fn recover_refuses_impossible_records_and_never_revives() {
    let lease = active();
    let record = lease.record();
    assert_eq!(record.highest, Some(seq(1)));
    assert_eq!(
        record.live.unwrap().ack,
        AckRecord::Confirmed(correlation(1))
    );

    // Missing sequence watermark on a live record.
    let broken = LeaseRecord {
        highest: None,
        ..record
    };
    assert!(matches!(
        AddressLease::recover(broken, ctx(), time(T0 + 2_000_000)),
        Err(LeaseError::InvalidRecord)
    ));

    // A live lease older than the highest allocated sequence.
    let broken = LeaseRecord {
        highest: Some(seq(2)),
        ..record
    };
    assert!(matches!(
        AddressLease::recover(broken, ctx(), time(T0 + 2_000_000)),
        Err(LeaseError::InvalidRecord)
    ));

    // A confirmed ACK on a Committed phase is impossible.
    let broken = LeaseRecord {
        live: Some(LeaseSnapshot {
            binding: binding_on(1, 1, 1, 1, 3),
            request: request_nonce(1),
            phase: LeasePhase::Committed {
                ack_deadline: time(T0 + ACK_TIMEOUT),
            },
            ack: AckRecord::Confirmed(correlation(1)),
        }),
        ..record
    };
    assert!(matches!(
        AddressLease::recover(broken, ctx(), time(T0 + 1)),
        Err(LeaseError::InvalidRecord)
    ));

    // A renewed, not-yet-ACKed record is quarantined on restart, not resumed.
    let mut renewed = active();
    renewed
        .renew(binding_on(2, 1, 2, 1, 3), time(T0 + 30_000_000))
        .unwrap();
    let record = renewed.record();
    assert_eq!(record.highest, Some(seq(2)));
    let mut restored = AddressLease::recover(record, ctx(), time(T0 + 30_000_001)).unwrap();
    assert!(matches!(
        restored.state(),
        LeaseState::Quarantined {
            reason: QuarantineReason::Recovered,
            ..
        }
    ));
    assert!(!restored.is_routable_at(time(T0 + 30_000_001)));
    assert_eq!(restored.binding(), Some(binding_on(2, 1, 2, 1, 3)));
    assert_eq!(restored.highest_allocated(), Some(seq(2)));
    assert_eq!(
        restored.acknowledge(ack(2, 1, 2, 4), time(T0 + 30_000_002)),
        Err(LeaseError::LeaseQuarantined)
    );

    // A pre-crash quarantine keeps its `until`, but the fencing confirmations do
    // not survive the restart.
    let mut parked = active();
    let until = time(T0 + 5_000_000 + HOLD_FLOOR);
    parked
        .release(
            ReleaseCause::CoreRevoke,
            us(HOLD_FLOOR),
            time(T0 + 5_000_000),
        )
        .unwrap();
    for item in [
        CleanupItem::SessionClosed,
        CleanupItem::RouteWithdrawn,
        CleanupItem::SendQueueDrained,
    ] {
        assert_eq!(
            parked.confirm_cleanup(item, time(T0 + 5_000_001)),
            Ok(CleanupOutcome::Recorded)
        );
    }
    assert_eq!(
        parked.confirm_cleanup(CleanupItem::AckWindowClosed, time(T0 + 5_000_002)),
        Ok(CleanupOutcome::Complete)
    );
    assert!(matches!(
        parked.state(),
        LeaseState::Quarantined { cleanup, .. } if cleanup.is_complete()
    ));

    let record = parked.record();
    let mut restored = AddressLease::recover(record, ctx(), time(T0 + 5_000_003)).unwrap();
    assert!(matches!(
        restored.state(),
        LeaseState::Quarantined {
            until: restored_until,
            reason: QuarantineReason::Released(ReleaseCause::CoreRevoke),
            cleanup,
            ..
        } if restored_until == until && cleanup == CleanupProgress::none()
    ));
    assert_eq!(
        restored.acknowledge(ack(1, 1, 1, 1), time(T0 + 5_000_004)),
        Err(LeaseError::LeaseQuarantined)
    );
}

#[test]
fn allocator_context_binds_the_network_immutably() {
    let context = ctx();
    assert_eq!(context.net(), net());
    let lease = AddressLease::new(context, addr(), time(T0));
    assert_eq!(lease.context().net(), net());
    assert_eq!(lease.context(), context);

    let other = AllocatorContext::new(
        NetId::from_bytes([0x43; 16]),
        core(),
        epoch(3),
        us(ACK_TIMEOUT),
        us(LEASE_TTL),
        us(HOLD_FLOOR),
        us(HOLD_CEILING),
    )
    .unwrap();
    assert_ne!(other.net(), context.net());

    // A record cannot be restored under another network's context.
    let record = lease.record();
    assert!(matches!(
        AddressLease::recover(record, other, time(T0)),
        Err(LeaseError::WrongNetwork)
    ));
}

#[test]
fn free_record_owner_identity_blocks_authority_swap() {
    let record = machine().record();
    assert!(record.live.is_none());
    assert!(record.highest.is_none());
    assert_eq!(record.net, net());
    assert_eq!(record.owner, core());
    assert_eq!(record.owner_epoch, epoch(3));

    // A Free row still names its old owner: another Core or a newer allocator
    // epoch cannot adopt the address by pretending to be a restart.
    assert!(matches!(
        AddressLease::recover(record, context_on(2, 3), time(T0)),
        Err(LeaseError::WrongAllocator)
    ));
    assert!(matches!(
        AddressLease::recover(record, context_on(1, 4), time(T0)),
        Err(LeaseError::AllocatorEpochStale)
    ));
    assert!(
        AddressLease::recover(record, ctx(), time(T0))
            .unwrap()
            .is_free()
    );
}
