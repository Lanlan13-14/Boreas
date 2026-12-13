//! Real signed-certificate snapshots, separate from old-session quarantine.
use super::*;
use crate::{next_address::Allocator, next_lease::{AckRecord, AllocationRequest, RequestNonce}};
use std::{cell::RefCell, rc::Rc};

#[derive(Clone, Default)]
struct TestCheckpoint(Rc<RefCell<Option<Head>>>);
impl Checkpoint for TestCheckpoint {
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> { Ok(1) }
    fn current(&mut self) -> Result<Option<Head>, StoreError> { Ok(*self.0.borrow()) }
    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
        self.compare_advance_fenced(1, old, new)
    }
    fn compare_advance_fenced(&mut self, token: u64, old: Option<Head>, new: Head) -> Result<(), StoreError> {
        let mut head = self.0.borrow_mut();
        if token != 1 || *head != old { return Err(StoreError); }
        *head = Some(new);
        Ok(())
    }
}
struct Deny;
impl crate::next_address::LiveAuthority for Deny {
    fn check(&mut self, _: &crate::next_attach::VerifiedAttachmentGrant,
        _: crate::next_address::Operation, _: LeaseTime)
        -> Result<(), crate::next_address::AuthorityRejected> {
        Err(crate::next_address::AuthorityRejected)
    }
}

fn real_signed_row(active: bool) -> (Snapshot, PathBuf, u32, TestCheckpoint) {
    let cp = TestCheckpoint::default();
    let f = crate::next_attach::tests::ack_fixture();
    let dir = std::env::temp_dir().join(format!("boreas-signed-recovery-{}-{:?}",
        std::process::id(), std::thread::current().id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let path = dir.join("leases");
    let owner = fs::metadata(&dir).unwrap().uid();
    let c = AllocatorContext::new(NetId::from_bytes([0x42; 16]), CoreId::new(2).unwrap(),
        AllocatorEpoch::new(1).unwrap(), LeaseDuration::from_micros(10).unwrap(),
        LeaseDuration::from_micros(100).unwrap(), LeaseDuration::from_micros(20).unwrap(),
        LeaseDuration::from_micros(40).unwrap()).unwrap();
    let pool = Pool::new(c, vec![f.binding.address()], vec![]).unwrap();
    let mut image = Snapshot::initial(pool, LeaseTime::from_micros(1500));
    // ack_fixture and this store intentionally use the same network/Core/pool
    // parameters; the signed bytes are verified against the row before commit.
    assert_eq!(f.binding.address(), image.pool.addresses()[0]);
    let mut row = AddressLease::new(image.pool.context(), f.binding.address(),
        LeaseTime::from_micros(1500));
    row.commit(AllocationRequest::new(f.binding, RequestNonce::from_bytes([0x61; 16])),
        LeaseTime::from_micros(1500)).unwrap();
    if active {
        row.acknowledge(LeaseAck::new(f.binding.lease_id(), f.binding.lease_epoch(),
            f.binding.session_id(), f.binding.address(), AckCorrelation::from_bytes([0x91; 16])),
            LeaseTime::from_micros(1501)).unwrap();
    }
    image.clock_floor = LeaseTime::from_micros(if active { 1501 } else { 1500 });
    image.rows[0] = row.record();
    image.certificates[0] = Some(f.certificate);
    image.replay.push(ReplayEntry { nonce: RequestNonce::from_bytes([0x61; 16]),
        lease_id: f.binding.lease_id(), initial_epoch: f.binding.lease_epoch() });
    (image, path, owner, cp)
}

fn round_trip(active: bool) {
    let (image, path, owner, cp) = real_signed_row(active);
    let mut store = FileStore::create(&path, owner, cp.clone(), &Snapshot::initial(
        image.pool.clone(), LeaseTime::from_micros(1500))).unwrap();
    store.commit(&image).unwrap();
    let binding = image.rows[0].live.unwrap().binding;
    let expected_certificate = image.certificates[0].clone().unwrap();
    drop(store);
    let mut reopened = FileStore::open(&path, owner, cp.clone()).unwrap();
    let loaded = reopened.load().unwrap();
    assert_eq!(loaded, image);
    assert_eq!(loaded.certificates[0].as_ref().unwrap(), &expected_certificate);
    let live = loaded.rows[0].live.unwrap();
    if active {
        assert!(matches!(live.phase, LeasePhase::Active { .. }));
        assert_eq!(live.ack.correlation(), Some(AckCorrelation::from_bytes([0x91; 16])));
    } else {
        assert!(matches!(live.phase, LeasePhase::Committed { .. }));
        assert_eq!(live.ack, AckRecord::Unconfirmed);
    }
    drop(reopened);
    // A real restart may decode and retain every fact, but old transports are
    // never revived. This deliberately tests quarantine, not client recovery.
    let reopened = FileStore::open(&path, owner, cp).unwrap();
    let mut allocator = Allocator::recover(reopened, Deny, image.pool,
        LeaseTime::from_micros(1502)).unwrap();
    assert!(matches!(allocator.state(binding.address()).unwrap(),
        LeaseState::Quarantined { reason: QuarantineReason::Recovered, .. }));
    assert_eq!(allocator.tick(binding.address(), LeaseTime::from_micros(1503)).unwrap(),
        TickOutcome::Unchanged);
    drop(allocator);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn real_signed_committed_snapshot_round_trip_then_quarantine() {
    round_trip(false);
}

#[test]
fn real_signed_active_snapshot_round_trip_then_quarantine() {
    round_trip(true);
}

#[test]
fn persisted_ack_correlation_cannot_be_replaced() {
    let (image, path, owner, cp) = real_signed_row(true);
    let mut store = FileStore::create(&path, owner, cp, &Snapshot::initial(
        image.pool.clone(), LeaseTime::from_micros(1500))).unwrap();
    store.commit(&image).unwrap();
    let mut tampered = image;
    let mut live = tampered.rows[0].live.unwrap();
    live.ack = AckRecord::Confirmed(AckCorrelation::from_bytes([0x92; 16]));
    tampered.rows[0].live = Some(live);
    // A different ACK with otherwise identical binding must not be normalized
    // into a new certificate or accepted as an exact stored retry.
    assert!(store.commit(&tampered).is_err());
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
