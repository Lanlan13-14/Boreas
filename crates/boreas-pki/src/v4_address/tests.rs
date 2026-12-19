use super::*;
use crate::v4_lease::{AllocatorEpoch, CoreId, NetId};
use std::net::Ipv4Addr;

// TEST-ONLY: deliberately not a production durable store. Tests inject loss and
// ambiguous commits; production must implement fsync, anti-rollback and fencing.
struct MemoryStore {
    image: Option<Snapshot>,
    fail: bool,
}
impl DurableStore for MemoryStore {
    fn load(&mut self) -> Result<Snapshot, StoreError> {
        self.image.clone().ok_or(StoreError)
    }
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
        Ok(1)
    }
    fn verify_fence(&mut self) -> Result<(), StoreError> {
        if self.image.is_some() {
            Ok(())
        } else {
            Err(StoreError)
        }
    }
    fn commit(&mut self, image: &Snapshot) -> Result<(), StoreError> {
        self.image = Some(image.clone());
        if self.fail { Err(StoreError) } else { Ok(()) }
    }
}
struct Deny;
impl LiveAuthority for Deny {
    fn check(
        &mut self,
        _: &VerifiedAttachmentGrant,
        _: Operation,
        _: LeaseTime,
    ) -> Result<(), AuthorityRejected> {
        Err(AuthorityRejected)
    }
}
fn time(t: u64) -> LeaseTime {
    LeaseTime::from_micros(t)
}
fn span(t: u64) -> LeaseDuration {
    LeaseDuration::from_micros(t).unwrap()
}
fn addr(n: u8) -> LeaseAddress {
    LeaseAddress::new(Ipv4Addr::new(10, 1, 0, n)).unwrap()
}
fn context() -> AllocatorContext {
    AllocatorContext::new(
        NetId::from_bytes([1; 16]),
        CoreId::new(1).unwrap(),
        AllocatorEpoch::new(1).unwrap(),
        span(10),
        span(100),
        span(20),
        span(40),
    )
    .unwrap()
}
fn pool() -> Pool {
    Pool::new(context(), vec![addr(1), addr(2)], vec![addr(3)]).unwrap()
}
fn store() -> MemoryStore {
    MemoryStore {
        image: Some(Snapshot::initial(pool(), time(1))),
        fail: false,
    }
}

#[test]
fn cleanup_mask_round_trips_and_rejects_unknown_bits() {
    use crate::v4_lease::CleanupProgress;
    for bits in 0..16 {
        assert_eq!(CleanupProgress::from_mask(bits).unwrap().mask(), bits);
    }
    assert_eq!(CleanupProgress::from_mask(16), None);
}

#[test]
fn pool_is_bounded_disjoint_and_unique() {
    assert_eq!(
        Pool::new(context(), vec![], vec![]),
        Err(Error::InvalidPool)
    );
    assert_eq!(
        Pool::new(context(), vec![addr(1), addr(1)], vec![]),
        Err(Error::InvalidPool)
    );
    assert_eq!(
        Pool::new(context(), vec![addr(1)], vec![addr(1)]),
        Err(Error::InvalidPool)
    );
    assert_eq!(
        Pool::new(context(), vec![addr(1); MAX_POOL_ADDRESSES + 1], vec![]),
        Err(Error::InvalidPool)
    );
}

#[test]
fn recovery_rejects_missing_partial_changed_or_ambiguous_storage() {
    assert!(matches!(
        Allocator::recover(
            MemoryStore {
                image: None,
                fail: false
            },
            Deny,
            pool(),
            time(2)
        ),
        Err(Error::Storage)
    ));
    let mut s = store();
    s.image.as_mut().unwrap().rows.pop();
    assert!(matches!(
        Allocator::recover(s, Deny, pool(), time(2)),
        Err(Error::MissingOrInvalidState)
    ));
    let s = store();
    let changed = Pool::new(context(), vec![addr(1), addr(4)], vec![addr(3)]).unwrap();
    assert!(matches!(
        Allocator::recover(s, Deny, changed, time(2)),
        Err(Error::PoolChanged)
    ));
    let mut s = store();
    s.fail = true;
    assert!(matches!(
        Allocator::recover(s, Deny, pool(), time(2)),
        Err(Error::Storage)
    ));
}

#[test]
fn crash_recovery_never_restores_old_session_and_preserves_epoch() {
    let mut s = store();
    let mut machine = AddressLease::new(context(), addr(1), time(1));
    let binding = LeaseBinding::new(
        LeaseId::from_bytes([4; 16]),
        SessionId::from_bytes([5; 16]),
        addr(1),
        context().core(),
        context().epoch(),
        LeaseEpoch::new(1).unwrap(),
    );
    machine
        .commit(
            AllocationRequest::new(binding, RequestNonce::from_bytes([6; 16])),
            time(2),
        )
        .unwrap();
    s.image.as_mut().unwrap().rows[0] = machine.record();
    s.image.as_mut().unwrap().replay.push(ReplayEntry {
        nonce: RequestNonce::from_bytes([6; 16]),
        lease_id: binding.lease_id(),
        initial_epoch: binding.lease_epoch(),
    });
    s.image.as_mut().unwrap().clock_floor = time(2);
    let mut allocator = Allocator::recover(s, Deny, pool(), time(3)).unwrap();
    assert!(matches!(
        allocator.state(addr(1)).unwrap(),
        LeaseState::Quarantined { .. }
    ));
    assert_eq!(
        allocator.tick(addr(1), time(24)).unwrap(),
        TickOutcome::Unchanged
    );
    for item in [
        CleanupItem::SessionClosed,
        CleanupItem::RouteWithdrawn,
        CleanupItem::SendQueueDrained,
        CleanupItem::AckWindowClosed,
    ] {
        allocator.confirm_cleanup(binding, item, time(24)).unwrap();
    }
    assert_eq!(
        allocator.tick(addr(1), time(24)).unwrap(),
        TickOutcome::Freed
    );
    assert_eq!(allocator.rows[0].highest_allocated(), LeaseEpoch::new(1));
    assert!(
        allocator
            .replay
            .iter()
            .any(|entry| entry.nonce == RequestNonce::from_bytes([6; 16])
                && entry.lease_id == binding.lease_id())
    );
}

#[test]
fn recovery_rejects_duplicate_live_session_across_rows() {
    let mut s = store();
    for i in 0..2 {
        let address = addr((i + 1) as u8);
        let mut machine = AddressLease::new(context(), address, time(1));
        let binding = LeaseBinding::new(
            LeaseId::from_bytes([(i + 1) as u8; 16]),
            SessionId::from_bytes([5; 16]),
            address,
            context().core(),
            context().epoch(),
            LeaseEpoch::new(1).unwrap(),
        );
        machine
            .commit(
                AllocationRequest::new(binding, RequestNonce::from_bytes([(i + 6) as u8; 16])),
                time(2),
            )
            .unwrap();
        s.image.as_mut().unwrap().rows[i] = machine.record();
        s.image.as_mut().unwrap().clock_floor = time(2);
        s.image.as_mut().unwrap().replay.push(ReplayEntry {
            nonce: RequestNonce::from_bytes([(i + 6) as u8; 16]),
            lease_id: binding.lease_id(),
            initial_epoch: binding.lease_epoch(),
        });
    }
    assert!(matches!(
        Allocator::recover(s, Deny, pool(), time(3)),
        Err(Error::MissingOrInvalidState)
    ));
}

#[test]
fn recovery_rejects_duplicate_nonce_across_different_sessions() {
    let mut store = store();
    for i in 0..2 {
        let address = addr((i + 1) as u8);
        let mut machine = AddressLease::new(context(), address, time(1));
        let binding = LeaseBinding::new(
            LeaseId::from_bytes([(i + 1) as u8; 16]),
            SessionId::from_bytes([(i + 3) as u8; 16]),
            address,
            context().core(),
            context().epoch(),
            LeaseEpoch::new(1).unwrap(),
        );
        machine
            .commit(
                AllocationRequest::new(binding, RequestNonce::from_bytes([6; 16])),
                time(2),
            )
            .unwrap();
        store.image.as_mut().unwrap().rows[i] = machine.record();
    }
    assert!(matches!(
        Allocator::recover(store, Deny, pool(), time(3)),
        Err(Error::MissingOrInvalidState)
    ));
}

#[test]
fn pool_clock_rollback_is_latched_across_different_addresses() {
    let mut allocator = Allocator::recover(store(), Deny, pool(), time(2)).unwrap();
    assert_eq!(
        allocator.tick(addr(1), time(10)).unwrap(),
        TickOutcome::Unchanged
    );
    assert_eq!(
        allocator.tick(addr(2), time(9)),
        Err(Error::Lease(LeaseError::ClockWentBackwards))
    );
    assert_eq!(allocator.tick(addr(1), time(11)), Err(Error::Poisoned));
    assert_eq!(allocator.state(addr(1)), Err(Error::Poisoned));
}

#[test]
fn lost_store_fence_poisoned_even_at_same_timestamp() {
    let mut allocator = Allocator::recover(store(), Deny, pool(), time(2)).unwrap();
    allocator.store.image = None;
    assert_eq!(allocator.tick(addr(1), time(2)), Err(Error::Storage));
    assert_eq!(allocator.state(addr(1)), Err(Error::Poisoned));
    assert_eq!(allocator.tick(addr(2), time(3)), Err(Error::Poisoned));
}

#[test]
fn uncertain_commit_poisoning_blocks_reuse() {
    let mut allocator = Allocator::recover(store(), Deny, pool(), time(2)).unwrap();
    allocator.store.fail = true;
    assert_eq!(allocator.tick(addr(1), time(3)), Err(Error::Storage));
    assert_eq!(allocator.state(addr(1)), Err(Error::Poisoned));
    assert_eq!(allocator.tick(addr(2), time(3)), Err(Error::Poisoned));
}

// Authorization stub is intentionally restricted to the test build. Real tokens
// below are dual signed and verified by the actual PKI code.
struct Gate {
    allow: bool,
}
impl LiveAuthority for Gate {
    fn check(
        &mut self,
        _: &VerifiedAttachmentGrant,
        _: Operation,
        _: LeaseTime,
    ) -> Result<(), AuthorityRejected> {
        if self.allow {
            Ok(())
        } else {
            Err(AuthorityRejected)
        }
    }
    fn directory_matches(
        &self,
        directory: &crate::v4_address_directory::VerifiedDirectory,
        pool: &Pool,
        now: LeaseTime,
    ) -> bool {
        let (start, end) = directory.validity();
        now.micros() >= start
            && now.micros() < end
            && pool.addresses().iter().all(|address| {
                directory.owns(
                    pool.context().core().id(),
                    pool.context().epoch().value(),
                    *address,
                )
            })
            && pool.static_reservations().iter().all(|address| {
                directory.owns(
                    pool.context().core().id(),
                    pool.context().epoch().value(),
                    *address,
                )
            })
    }
}
fn signed_pool() -> Pool {
    let ctx = AllocatorContext::new(
        NetId::from_bytes([0x42; 16]),
        CoreId::new(2).unwrap(),
        AllocatorEpoch::new(1).unwrap(),
        span(10),
        span(100),
        span(20),
        span(40),
    )
    .unwrap();
    Pool::new(ctx, vec![addr(1), addr(2)], vec![addr(3)]).unwrap()
}
fn signed_allocator() -> Allocator<MemoryStore, Gate> {
    let p = signed_pool();
    let s = MemoryStore {
        image: Some(Snapshot::initial(p.clone(), time(1500))),
        fail: false,
    };
    Allocator::recover(s, Gate { allow: true }, p, time(1500)).unwrap()
}

#[test]
fn real_access_and_attachment_are_required_on_both_branches() {
    let (access, attachment) =
        crate::v4_attach::tests::address_test_tokens(AccessCapabilities::ATTACH);
    let mut gate = Gate { allow: true };
    let request = crate::v4_static::PermitRequest {
        address: crate::v4_static::V4Address::new([10, 1, 0, 3]),
        assignment_id: [1; 16],
        assignment_epoch: 1,
        permit_id: [2; 16],
        permit_seq: 1,
        identity_generation: attachment.identity_generation(),
        access_epoch: attachment.access_epoch(),
        attach_epoch: attachment.attach_epoch(),
        session_id: attachment.session_id().as_bytes(),
        instance_id: None,
        anchor_generation: attachment.target_core_generation(),
        predecessor_permit_seq: None,
    };
    assert_eq!(
        authorize(
            &mut gate,
            &access,
            &attachment,
            Operation::Static(request),
            time(1500)
        ),
        Ok(())
    );
    assert_eq!(
        authorize(
            &mut gate,
            &access,
            &attachment,
            Operation::Allocate {
                nonce: RequestNonce::from_bytes([1; 16]),
                lease_id: LeaseId::from_bytes([2; 16])
            },
            time(1500)
        ),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        authorize(
            &mut gate,
            &access,
            &attachment,
            Operation::StaticRoute(request),
            time(1500)
        ),
        Err(Error::Unauthorized)
    );
    let mut wrong = request;
    wrong.session_id = [9; 16];
    assert_eq!(
        authorize(
            &mut gate,
            &access,
            &attachment,
            Operation::Static(wrong),
            time(1500)
        ),
        Err(Error::Unauthorized)
    );
    gate.allow = false;
    assert_eq!(
        authorize(
            &mut gate,
            &access,
            &attachment,
            Operation::Static(request),
            time(1500)
        ),
        Err(Error::Unauthorized)
    );
    gate.allow = true;
    assert_eq!(
        authorize(
            &mut gate,
            &access,
            &attachment,
            Operation::Static(request),
            time(10_000)
        ),
        Err(Error::Unauthorized)
    );
}

#[test]
fn another_session_cannot_reuse_a_live_allocation_nonce() {
    let (access, attachment) =
        crate::v4_attach::tests::address_test_tokens(AccessCapabilities::EDGE_ALLOWED);
    let mut allocator = signed_allocator();
    let nonce = RequestNonce::from_bytes([11; 16]);
    let other = LeaseBinding::new(
        LeaseId::from_bytes([12; 16]),
        SessionId::from_bytes([13; 16]),
        addr(1),
        allocator.pool.context.core(),
        allocator.pool.context.epoch(),
        LeaseEpoch::new(1).unwrap(),
    );
    allocator.rows[0]
        .commit(AllocationRequest::new(other, nonce), time(1501))
        .unwrap();
    assert_eq!(
        allocator.allocate(
            &access,
            &attachment,
            nonce,
            LeaseId::from_bytes([14; 16]),
            time(1502)
        ),
        Err(Error::Duplicate)
    );
    assert_eq!(allocator.state(addr(2)).unwrap(), LeaseState::Free);
}

#[test]
fn authenticated_allocate_retry_ack_renew_revoke_and_recovery() {
    use crate::v4_lease::AckCorrelation;
    let (access, attachment) =
        crate::v4_attach::tests::address_test_tokens(AccessCapabilities::EDGE_ALLOWED);
    let mut a = signed_allocator();
    let nonce = RequestNonce::from_bytes([1; 16]);
    let lease_id = LeaseId::from_bytes([2; 16]);
    let (binding, outcome) = a
        .allocate(&access, &attachment, nonce, lease_id, time(1501))
        .unwrap();
    assert_eq!(outcome, CommitOutcome::Committed);
    assert_eq!(
        a.allocate_request(
            &access,
            &attachment,
            nonce,
            LeaseId::from_bytes([99; 16]),
            time(1501)
        )
        .unwrap()
        .0,
        binding
    );
    assert_eq!(
        a.allocate(&access, &attachment, nonce, lease_id, time(1502))
            .unwrap()
            .0,
        binding
    );
    assert_eq!(
        a.allocate(
            &access,
            &attachment,
            RequestNonce::from_bytes([3; 16]),
            lease_id,
            time(1502)
        ),
        Err(Error::Duplicate)
    );
    assert!(
        !a.routable(&access, &attachment, binding, time(1502))
            .unwrap()
    );
    let wrong_ack = LeaseAck::new(
        lease_id,
        binding.lease_epoch(),
        SessionId::from_bytes([8; 16]),
        binding.address(),
        AckCorrelation::from_bytes([4; 16]),
    );
    assert!(
        a.acknowledge_for_test(&access, &attachment, binding, wrong_ack, time(1502))
            .is_err()
    );
    let ack = LeaseAck::new(
        lease_id,
        binding.lease_epoch(),
        binding.session_id(),
        binding.address(),
        AckCorrelation::from_bytes([4; 16]),
    );
    assert_eq!(
        a.acknowledge_for_test(&access, &attachment, binding, ack, time(1502)),
        Err(Error::InvalidRequest)
    );
    // MemoryStore exercises the lease state machine only; real signatures and
    // durable bytes are covered by the separate file-backed integration test.
    let mut placeholder = vec![0; crate::v4_dynamic_lease::ENVELOPE_LEN];
    placeholder[crate::v4_dynamic_lease::EXPIRES_OFFSET..crate::v4_dynamic_lease::TBS_LEN]
        .copy_from_slice(&1600u64.to_be_bytes());
    a.certificates[0] = Some(placeholder);
    a.acknowledge_for_test(&access, &attachment, binding, ack, time(1502))
        .unwrap();
    assert!(
        a.routable(&access, &attachment, binding, time(1502))
            .unwrap()
    );
    let (renewed, _) = a.renew(&access, &attachment, binding, time(1503)).unwrap();
    assert_eq!(renewed.lease_id(), binding.lease_id());
    assert_eq!(
        a.allocate_request(
            &access,
            &attachment,
            nonce,
            LeaseId::from_bytes([99; 16]),
            time(1503)
        ),
        Err(Error::Duplicate)
    );
    assert!(
        !a.routable(&access, &attachment, renewed, time(1503))
            .unwrap()
    );
    assert_eq!(
        a.renew(&access, &attachment, renewed, time(1504)),
        Err(Error::InvalidRequest)
    );
    a.authority.allow = false;
    assert_eq!(
        a.routable(&access, &attachment, renewed, time(1504)),
        Err(Error::Unauthorized)
    );
    a.fence(renewed, ReleaseCause::CoreRevoke, span(20), time(1504))
        .unwrap();
    assert!(matches!(
        a.state(binding.address()),
        Ok(LeaseState::Quarantined { .. })
    ));
    let image = a.store.image.clone().unwrap();
    let p = a.pool.clone();
    let mut recovered = Allocator::recover(
        MemoryStore {
            image: Some(image),
            fail: false,
        },
        Gate { allow: true },
        p,
        time(1505),
    )
    .unwrap();
    assert!(matches!(
        recovered.state(binding.address()),
        Ok(LeaseState::Quarantined { .. })
    ));
}

#[test]
fn read_only_time_watermark_is_durable_across_restart() {
    let p = signed_pool();
    let initial = MemoryStore {
        image: Some(Snapshot::initial(p.clone(), time(2))),
        fail: false,
    };
    let mut a = Allocator::recover(initial, Deny, p.clone(), time(2)).unwrap();
    // A rejected request must not allow wall-clock rollback to revive authority.
    let (access, attachment) =
        crate::v4_attach::tests::address_test_tokens(AccessCapabilities::EDGE_ALLOWED);
    assert_eq!(
        a.allocate(
            &access,
            &attachment,
            RequestNonce::from_bytes([1; 16]),
            LeaseId::from_bytes([2; 16]),
            time(1500)
        ),
        Err(Error::Unauthorized)
    );
    let image = a.store.image.clone().unwrap();
    assert_eq!(image.clock_floor, time(1500));
    assert!(matches!(
        Allocator::recover(
            MemoryStore {
                image: Some(image),
                fail: false
            },
            Deny,
            p,
            time(1499)
        ),
        Err(Error::MissingOrInvalidState)
    ));
}

/// `ack_fixture`'s directory owns 10.20.1.1–10.20.1.2, not this allocator's
/// 10.1.0.0 addresses. Live authorization still succeeds; issuance must refuse
/// before any certificate is stored.
#[test]
fn mismatched_directory_rejects_certificate_issue() {
    let (access, attachment) =
        crate::v4_attach::tests::address_test_tokens(AccessCapabilities::EDGE_ALLOWED);
    let mut allocator = signed_allocator();
    let (binding, outcome) = allocator
        .allocate(
            &access,
            &attachment,
            RequestNonce::from_bytes([0x61; 16]),
            LeaseId::from_bytes([0x71; 16]),
            time(1501),
        )
        .unwrap();
    assert_eq!(outcome, CommitOutcome::Committed);
    let foreign = crate::v4_attach::tests::ack_fixture();
    assert!(!foreign.directory.owns(
        allocator.pool().context().core().id(),
        allocator.pool().context().epoch().value(),
        binding.address(),
    ));
    assert!(!allocator.authority.directory_matches(
        &foreign.directory,
        allocator.pool(),
        time(1501),
    ));
    let signer = crate::v4_dynamic_lease::LeaseSigner::unbound_for_test(foreign.core).unwrap();
    assert!(matches!(
        allocator.issue_certificate(
            &access,
            &attachment,
            &foreign.directory,
            &signer,
            binding,
            time(1501),
        ),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        allocator.existing_certificate(
            &access,
            &attachment,
            &foreign.directory,
            &signer,
            binding,
            time(1501),
        ),
        Err(Error::Unauthorized)
    ));
    assert!(allocator.certificates.iter().all(|item| item.is_none()));
    assert!(matches!(
        allocator.state(binding.address()),
        Ok(LeaseState::Committed { .. })
    ));
}
