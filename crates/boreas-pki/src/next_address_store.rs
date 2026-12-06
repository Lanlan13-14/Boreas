//! Linux crash-safe allocator snapshot adapter.
//!
//! The independently authenticated, monotonic `Checkpoint` is mandatory: a
//! local hash or lock cannot detect a whole-directory rollback or fence another
//! host. The implementation supplied by the integrator MUST hold a distributed
//! exclusive fencing lease for the entire store lifetime, and perform durable,
//! linearizable compare-and-swap in a rollback-resistant failure domain. It must
//! reject an expired/lost fence on *every* call. No such backend is supplied by
//! this module. Do not deploy using an in-memory checkpoint.
//!
//! The parent directory and ancestors must be trusted, private, and protected
//! from replacement. Files must be on a filesystem providing durable file and
//! directory fsync and atomic same-directory rename. Creation is explicitly
//! separate from opening; ambiguous failures leave the allocator closed.

use crate::next_address::{DurableStore, MAX_POOL_ADDRESSES, Pool, Snapshot, StoreError};
use crate::next_lease::*;
use openssl::sha::sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"BADR\0\0\0\x01";
const MAX_BYTES: u64 = 1024 * 1024;

/// Checkpoint in a failure domain independent of the allocator filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub sequence: u64,
    pub digest: [u8; 32],
}

/// Must be an already acquired, exclusive, durable distributed fence.
/// `compare_advance` must durably and atomically change only `old` to `new`,
/// reject stale owners, and never permit head regression/equivocation. Returning
/// an error may mean it committed: drop the store and recover under a new fence.
pub trait Checkpoint {
    fn current(&mut self) -> Result<Option<Head>, StoreError>;
    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError>;
}

pub struct FileStore<C: Checkpoint> {
    path: PathBuf,
    staging: PathBuf,
    lock_path: PathBuf,
    lock: File,
    owner: u32,
    head: Head,
    checkpoint: C,
    poisoned: bool,
}

fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}
fn options(create: bool) -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    if create {
        o.create_new(true);
    }
    o
}
fn check(file: &File, owner: u32) -> Result<(), StoreError> {
    let m = file.metadata().map_err(|_| StoreError)?;
    if !m.is_file() || m.uid() != owner || m.mode() & 0o077 != 0 || m.nlink() != 1 {
        return Err(StoreError);
    }
    Ok(())
}
fn same_file(a: &File, b: &File) -> Result<bool, StoreError> {
    let a = a.metadata().map_err(|_| StoreError)?;
    let b = b.metadata().map_err(|_| StoreError)?;
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}
fn read_file(path: &Path, owner: u32) -> Result<Vec<u8>, StoreError> {
    let mut f = options(false).open(path).map_err(|_| StoreError)?;
    check(&f, owner)?;
    let size = f.metadata().map_err(|_| StoreError)?.len();
    if size == 0 || size > MAX_BYTES {
        return Err(StoreError);
    }
    let mut b = Vec::with_capacity(size as usize);
    (&mut f)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut b)
        .map_err(|_| StoreError)?;
    if b.len() as u64 != size {
        return Err(StoreError);
    }
    Ok(b)
}
fn sync_parent(path: &Path) -> Result<(), StoreError> {
    File::open(path.parent().ok_or(StoreError)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| StoreError)
}
fn head(bytes: &[u8]) -> Result<Head, StoreError> {
    if bytes.len() < 16 || &bytes[..8] != MAGIC {
        return Err(StoreError);
    }
    let sequence = u64::from_be_bytes(bytes[8..16].try_into().map_err(|_| StoreError)?);
    if sequence == 0 {
        return Err(StoreError);
    }
    Ok(Head {
        sequence,
        digest: sha256(bytes),
    })
}
impl<C: Checkpoint> FileStore<C> {
    /// Explicit one-time provisioning. A failed creation must be investigated;
    /// never erase remnants and retry as an empty pool.
    pub fn create(
        path: &Path,
        owner: u32,
        mut checkpoint: C,
        initial: &Snapshot,
    ) -> Result<Self, StoreError> {
        if !path.is_absolute() || checkpoint.current()?.is_some() {
            return Err(StoreError);
        }
        let lp = side(path, ".lock");
        let lock = options(true).open(&lp).map_err(|_| StoreError)?;
        check(&lock, owner)?;
        lock.try_lock().map_err(|_| StoreError)?;
        lock.sync_all().map_err(|_| StoreError)?;
        sync_parent(path)?;
        let bytes = encode(initial, 1)?;
        let h = head(&bytes)?;
        let staging = side(path, ".staging");
        write_stage(&staging, owner, &bytes)?;
        sync_parent(path)?;
        checkpoint.compare_advance(None, h)?;
        // create_new, not rename, prevents accidental replacement during setup.
        let mut dest = options(true).open(path).map_err(|_| StoreError)?;
        check(&dest, owner)?;
        dest.write_all(&bytes).map_err(|_| StoreError)?;
        dest.sync_all().map_err(|_| StoreError)?;
        sync_parent(path)?;
        fs::remove_file(&staging).map_err(|_| StoreError)?;
        sync_parent(path)?;
        Ok(Self {
            path: path.into(),
            staging,
            lock_path: lp,
            lock,
            owner,
            head: h,
            checkpoint,
            poisoned: false,
        })
    }
    /// Open existing state only. If the checkpoint advanced before rename,
    /// the fsynced staging file is recovered; no older snapshot is accepted.
    pub fn open(path: &Path, owner: u32, mut checkpoint: C) -> Result<Self, StoreError> {
        if !path.is_absolute() {
            return Err(StoreError);
        }
        let lp = side(path, ".lock");
        let lock = options(false).open(&lp).map_err(|_| StoreError)?;
        check(&lock, owner)?;
        lock.try_lock().map_err(|_| StoreError)?;
        let h = checkpoint.current()?.ok_or(StoreError)?;
        let staging = side(path, ".staging");
        let main = match fs::symlink_metadata(path) {
            Ok(_) => Some(read_file(path, owner)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(StoreError),
        };
        let stage = match fs::symlink_metadata(&staging) {
            Ok(_) => Some(read_file(&staging, owner)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(StoreError),
        };
        let main_matches = main.as_ref().and_then(|b| head(b).ok()) == Some(h);
        let stage_matches = stage.as_ref().and_then(|b| head(b).ok()) == Some(h);
        if stage_matches && !main_matches {
            if let Some(existing) = &main {
                let previous = head(existing)?;
                if previous.sequence.checked_add(1) != Some(h.sequence) {
                    return Err(StoreError);
                }
                decode(existing)?;
            } else if h.sequence != 1 {
                return Err(StoreError);
            }
            decode(stage.as_ref().ok_or(StoreError)?)?;
            fs::rename(&staging, path).map_err(|_| StoreError)?;
            sync_parent(path)?;
        } else if main_matches && stage.is_none() {
            decode(main.as_ref().ok_or(StoreError)?)?;
        } else {
            // A pre-CAS staging image or malformed/extra file is ambiguous.
            return Err(StoreError);
        }
        if checkpoint.current()? != Some(h) {
            return Err(StoreError);
        }
        Ok(Self {
            path: path.into(),
            staging,
            lock_path: lp,
            lock,
            owner,
            head: h,
            checkpoint,
            poisoned: false,
        })
    }
    fn validate(&mut self) -> Result<Vec<u8>, StoreError> {
        if self.poisoned {
            return Err(StoreError);
        }
        let result = (|| {
            let lock_now = options(false)
                .open(&self.lock_path)
                .map_err(|_| StoreError)?;
            check(&lock_now, self.owner)?;
            if !same_file(&self.lock, &lock_now)? || self.checkpoint.current()? != Some(self.head) {
                return Err(StoreError);
            }
            match fs::symlink_metadata(&self.staging) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(StoreError),
            }
            let bytes = read_file(&self.path, self.owner)?;
            if head(&bytes)? != self.head {
                return Err(StoreError);
            }
            Ok(bytes)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}
fn write_stage(path: &Path, owner: u32, bytes: &[u8]) -> Result<(), StoreError> {
    let mut f = options(true).open(path).map_err(|_| StoreError)?;
    check(&f, owner)?;
    f.write_all(bytes).map_err(|_| StoreError)?;
    f.sync_all().map_err(|_| StoreError)
}
impl<C: Checkpoint> DurableStore for FileStore<C> {
    fn load(&mut self) -> Result<Snapshot, StoreError> {
        let bytes = self.validate()?;
        let result = decode(&bytes);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn verify_fence(&mut self) -> Result<(), StoreError> {
        self.validate().map(|_| ())
    }
    fn commit(&mut self, image: &Snapshot) -> Result<(), StoreError> {
        let previous = self.load()?;
        let result = (|| {
            if image.pool != previous.pool
                || image.clock_floor < previous.clock_floor
                || image.rows.len() != previous.rows.len()
                || image
                    .rows
                    .iter()
                    .zip(&previous.rows)
                    .any(|(new, old)| new.observed < old.observed || new.highest < old.highest)
            {
                return Err(StoreError);
            }
            let seq = self.head.sequence.checked_add(1).ok_or(StoreError)?;
            let bytes = encode(image, seq)?;
            let next = head(&bytes)?;
            write_stage(&self.staging, self.owner, &bytes)?;
            sync_parent(&self.path)?;
            self.checkpoint.compare_advance(Some(self.head), next)?;
            fs::rename(&self.staging, &self.path).map_err(|_| StoreError)?;
            sync_parent(&self.path)?;
            if self.checkpoint.current()? != Some(next) {
                return Err(StoreError);
            }
            self.head = next;
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

fn put64(out: &mut Vec<u8>, n: u64) {
    out.extend_from_slice(&n.to_be_bytes());
}
fn put_addr(out: &mut Vec<u8>, a: LeaseAddress) {
    out.extend_from_slice(&a.address().octets());
}
fn encode(image: &Snapshot, seq: u64) -> Result<Vec<u8>, StoreError> {
    if seq == 0 || image.rows.len() != image.pool.addresses().len() {
        return Err(StoreError);
    }
    let c = image.pool.context();
    let mut out = MAGIC.to_vec();
    put64(&mut out, seq);
    out.extend_from_slice(c.net().as_bytes());
    out.push(c.core().id());
    for n in [
        c.epoch().value(),
        c.ack_timeout().micros(),
        c.lease_ttl().micros(),
        c.hold_floor().micros(),
        c.hold_ceiling().micros(),
        image.clock_floor.micros(),
    ] {
        put64(&mut out, n);
    }
    out.extend_from_slice(&(image.pool.addresses().len() as u16).to_be_bytes());
    out.extend_from_slice(&(image.pool.static_reservations().len() as u16).to_be_bytes());
    for a in image.pool.addresses() {
        put_addr(&mut out, *a);
    }
    for a in image.pool.static_reservations() {
        put_addr(&mut out, *a);
    }
    for (r, a) in image.rows.iter().zip(image.pool.addresses()) {
        if r.net != c.net()
            || r.owner != c.core()
            || r.owner_epoch != c.epoch()
            || r.address != *a
            || r.observed > image.clock_floor
        {
            return Err(StoreError);
        }
        put64(&mut out, r.observed.micros());
        put64(&mut out, r.highest.map_or(0, |v| v.value()));
        if let Some(live) = r.live {
            let b = live.binding;
            if b.address() != *a
                || b.allocator() != c.core()
                || b.allocator_epoch() != c.epoch()
                || Some(b.lease_epoch()) != r.highest
                || b.lease_id().as_bytes() == &[0; 16]
                || b.session_id().as_bytes() == &[0; 16]
                || live.request.as_bytes() == &[0; 16]
            {
                return Err(StoreError);
            }
            out.push(1);
            out.extend_from_slice(b.lease_id().as_bytes());
            out.extend_from_slice(b.session_id().as_bytes());
            out.extend_from_slice(live.request.as_bytes());
            put64(&mut out, b.lease_epoch().value());
            match live.phase {
                LeasePhase::Committed { ack_deadline } => {
                    out.push(1);
                    put64(&mut out, ack_deadline.micros());
                    out.push(0);
                    out.push(0);
                }
                LeasePhase::Active { expires } => {
                    out.push(2);
                    put64(&mut out, expires.micros());
                    out.push(0);
                    out.push(0);
                }
                LeasePhase::Quarantined {
                    until,
                    reason,
                    cleanup,
                } => {
                    out.push(3);
                    put64(&mut out, until.micros());
                    out.push(match reason {
                        QuarantineReason::AckTimeout => 1,
                        QuarantineReason::Expired => 2,
                        QuarantineReason::Released(ReleaseCause::ClientRelease) => 3,
                        QuarantineReason::Released(ReleaseCause::CoreRevoke) => 4,
                        QuarantineReason::Released(ReleaseCause::SessionClosed) => 5,
                        QuarantineReason::Recovered => 6,
                    });
                    out.push(cleanup.mask());
                }
            }
            match live.ack {
                AckRecord::Unconfirmed => out.push(0),
                AckRecord::Confirmed(x) => {
                    if matches!(live.phase, LeasePhase::Committed { .. }) {
                        return Err(StoreError);
                    }
                    out.push(1);
                    out.extend_from_slice(x.as_bytes());
                }
            }
        } else {
            out.push(0);
        }
    }
    if out.len() as u64 > MAX_BYTES {
        return Err(StoreError);
    }
    Ok(out)
}
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], StoreError> {
        let end = self.pos.checked_add(n).ok_or(StoreError)?;
        let part = self.b.get(self.pos..end).ok_or(StoreError)?;
        self.pos = end;
        Ok(part)
    }
    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, StoreError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| StoreError)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| StoreError)?,
        ))
    }
    fn id(&mut self) -> Result<[u8; 16], StoreError> {
        self.take(16)?.try_into().map_err(|_| StoreError)
    }
    fn addr(&mut self) -> Result<LeaseAddress, StoreError> {
        LeaseAddress::new(Ipv4Addr::from(
            <[u8; 4]>::try_from(self.take(4)?).map_err(|_| StoreError)?,
        ))
        .map_err(|_| StoreError)
    }
}
fn decode(bytes: &[u8]) -> Result<Snapshot, StoreError> {
    let h = head(bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(StoreError);
    }
    let mut r = Reader { b: bytes, pos: 16 };
    let net = NetId::from_bytes(r.id()?);
    let core = CoreId::new(r.u8()?).ok_or(StoreError)?;
    let epoch = AllocatorEpoch::new(r.u64()?).ok_or(StoreError)?;
    let ack = LeaseDuration::from_micros(r.u64()?).ok_or(StoreError)?;
    let ttl = LeaseDuration::from_micros(r.u64()?).ok_or(StoreError)?;
    let floor = LeaseDuration::from_micros(r.u64()?).ok_or(StoreError)?;
    let ceiling = LeaseDuration::from_micros(r.u64()?).ok_or(StoreError)?;
    let clock = LeaseTime::from_micros(r.u64()?);
    let context = AllocatorContext::new(net, core, epoch, ack, ttl, floor, ceiling)
        .map_err(|_| StoreError)?;
    let n = r.u16()? as usize;
    let s = r.u16()? as usize;
    if n == 0 || n > MAX_POOL_ADDRESSES || s > MAX_POOL_ADDRESSES {
        return Err(StoreError);
    }
    let mut addresses = Vec::with_capacity(n);
    let mut statics = Vec::with_capacity(s);
    for _ in 0..n {
        addresses.push(r.addr()?);
    }
    for _ in 0..s {
        statics.push(r.addr()?);
    }
    let pool = Pool::new(context, addresses, statics).map_err(|_| StoreError)?;
    let mut rows = Vec::with_capacity(n);
    for a in pool.addresses() {
        let observed = LeaseTime::from_micros(r.u64()?);
        let highest_raw = r.u64()?;
        let highest = if highest_raw == 0 {
            None
        } else {
            Some(LeaseEpoch::new(highest_raw).ok_or(StoreError)?)
        };
        let live = match r.u8()? {
            0 => None,
            1 => {
                let lease = LeaseId::from_bytes(r.id()?);
                let session = SessionId::from_bytes(r.id()?);
                let request = RequestNonce::from_bytes(r.id()?);
                let le = LeaseEpoch::new(r.u64()?).ok_or(StoreError)?;
                let tag = r.u8()?;
                let time = LeaseTime::from_micros(r.u64()?);
                let reason = r.u8()?;
                let mask = r.u8()?;
                let phase = match (tag, reason, mask) {
                    (1, 0, 0) => LeasePhase::Committed { ack_deadline: time },
                    (2, 0, 0) => LeasePhase::Active { expires: time },
                    (3, reason, mask) => LeasePhase::Quarantined {
                        until: time,
                        reason: match reason {
                            1 => QuarantineReason::AckTimeout,
                            2 => QuarantineReason::Expired,
                            3 => QuarantineReason::Released(ReleaseCause::ClientRelease),
                            4 => QuarantineReason::Released(ReleaseCause::CoreRevoke),
                            5 => QuarantineReason::Released(ReleaseCause::SessionClosed),
                            6 => QuarantineReason::Recovered,
                            _ => return Err(StoreError),
                        },
                        cleanup: CleanupProgress::from_mask(mask).ok_or(StoreError)?,
                    },
                    _ => return Err(StoreError),
                };
                let ack = match r.u8()? {
                    0 => AckRecord::Unconfirmed,
                    1 => AckRecord::Confirmed(AckCorrelation::from_bytes(r.id()?)),
                    _ => return Err(StoreError),
                };
                Some(LeaseSnapshot {
                    binding: LeaseBinding::new(lease, session, *a, core, epoch, le),
                    request,
                    phase,
                    ack,
                })
            }
            _ => return Err(StoreError),
        };
        rows.push(LeaseRecord {
            net,
            owner: core,
            owner_epoch: epoch,
            address: *a,
            observed,
            highest,
            live,
        });
    }
    let image = Snapshot {
        pool,
        clock_floor: clock,
        rows,
    };
    if r.pos != bytes.len() || encode(&image, h.sequence)? != bytes {
        return Err(StoreError);
    }
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        rc::Rc,
        sync::atomic::{AtomicU64, Ordering},
    };
    // Test-only stand-in; not a production checkpoint or distributed fence.
    #[derive(Clone, Default)]
    struct TestCheckpoint(Rc<RefCell<Option<Head>>>);
    impl Checkpoint for TestCheckpoint {
        fn current(&mut self) -> Result<Option<Head>, StoreError> {
            Ok(*self.0.borrow())
        }
        fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
            let mut h = self.0.borrow_mut();
            if *h != old {
                return Err(StoreError);
            }
            *h = Some(new);
            Ok(())
        }
    }
    static ID: AtomicU64 = AtomicU64::new(0);
    fn setup() -> (PathBuf, u32, Snapshot, TestCheckpoint) {
        let p = std::env::temp_dir().join(format!(
            "boreas-address-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        let owner = fs::metadata(&p).unwrap().uid();
        let c = AllocatorContext::new(
            NetId::from_bytes([1; 16]),
            CoreId::new(1).unwrap(),
            AllocatorEpoch::new(1).unwrap(),
            LeaseDuration::from_micros(10).unwrap(),
            LeaseDuration::from_micros(100).unwrap(),
            LeaseDuration::from_micros(20).unwrap(),
            LeaseDuration::from_micros(40).unwrap(),
        )
        .unwrap();
        let pool = Pool::new(
            c,
            vec![LeaseAddress::new(Ipv4Addr::new(10, 0, 0, 1)).unwrap()],
            vec![],
        )
        .unwrap();
        (
            p.join("lease"),
            owner,
            Snapshot::initial(pool, LeaseTime::from_micros(1)),
            TestCheckpoint::default(),
        )
    }
    #[test]
    fn exclusive_lock_and_persistent_floor_survive_restart() {
        let (path, owner, initial, cp) = setup();
        let mut a = FileStore::create(&path, owner, cp.clone(), &initial).unwrap();
        assert!(FileStore::open(&path, owner, cp.clone()).is_err());
        let mut next = initial.clone();
        next.clock_floor = LeaseTime::from_micros(42);
        a.commit(&next).unwrap();
        drop(a);
        let mut b = FileStore::open(&path, owner, cp.clone()).unwrap();
        assert_eq!(b.load().unwrap(), next);
        drop(b);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    struct Deny;
    impl crate::next_address::LiveAuthority for Deny {
        fn check(
            &mut self,
            _: &crate::next_attach::VerifiedAttachmentGrant,
            _: crate::next_address::Operation,
            _: LeaseTime,
        ) -> Result<(), crate::next_address::AuthorityRejected> {
            Err(crate::next_address::AuthorityRejected)
        }
    }
    #[test]
    fn real_disk_restart_quarantines_unacked_lease() {
        let (path, owner, initial, cp) = setup();
        let mut store = FileStore::create(&path, owner, cp.clone(), &initial).unwrap();
        let c = initial.pool.context();
        let address = initial.pool.addresses()[0];
        let binding = LeaseBinding::new(
            LeaseId::from_bytes([1; 16]),
            SessionId::from_bytes([2; 16]),
            address,
            c.core(),
            c.epoch(),
            LeaseEpoch::new(1).unwrap(),
        );
        let mut row = AddressLease::new(c, address, LeaseTime::from_micros(1));
        row.commit(
            AllocationRequest::new(binding, RequestNonce::from_bytes([3; 16])),
            LeaseTime::from_micros(2),
        )
        .unwrap();
        let mut committed = initial.clone();
        committed.clock_floor = LeaseTime::from_micros(2);
        committed.rows[0] = row.record();
        store.commit(&committed).unwrap();
        drop(store);
        let reopened = FileStore::open(&path, owner, cp.clone()).unwrap();
        let a = crate::next_address::Allocator::recover(
            reopened,
            Deny,
            initial.pool,
            LeaseTime::from_micros(3),
        )
        .unwrap();
        assert!(matches!(
            a.state(address),
            Ok(LeaseState::Quarantined {
                reason: QuarantineReason::Recovered,
                ..
            })
        ));
        drop(a);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn rollback_corruption_and_missing_state_fail_closed() {
        let (path, owner, initial, cp) = setup();
        let mut a = FileStore::create(&path, owner, cp.clone(), &initial).unwrap();
        let old = fs::read(&path).unwrap();
        let mut next = initial.clone();
        next.clock_floor = LeaseTime::from_micros(2);
        a.commit(&next).unwrap();
        drop(a);
        fs::write(&path, old).unwrap();
        assert!(FileStore::open(&path, owner, cp.clone()).is_err());
        fs::remove_file(&path).unwrap();
        assert!(FileStore::open(&path, owner, cp.clone()).is_err());
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn recovery_after_checkpoint_advance_before_rename() {
        let (path, owner, initial, mut cp) = setup();
        let a = FileStore::create(&path, owner, cp.clone(), &initial).unwrap();
        let prior = a.head;
        drop(a);
        let mut next = initial.clone();
        next.clock_floor = LeaseTime::from_micros(2);
        let raw = encode(&next, prior.sequence + 1).unwrap();
        write_stage(&side(&path, ".staging"), owner, &raw).unwrap();
        sync_parent(&path).unwrap();
        cp.compare_advance(Some(prior), head(&raw).unwrap())
            .unwrap();
        let mut recovered = FileStore::open(&path, owner, cp.clone()).unwrap();
        assert_eq!(recovered.load().unwrap(), next);
        drop(recovered);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn unknown_staging_and_checkpoint_equivocation_fail_closed() {
        let (path, owner, initial, cp) = setup();
        let a = FileStore::create(&path, owner, cp.clone(), &initial).unwrap();
        drop(a);
        write_stage(&side(&path, ".staging"), owner, b"corrupt").unwrap();
        assert!(FileStore::open(&path, owner, cp.clone()).is_err());
        fs::remove_file(side(&path, ".staging")).unwrap();
        cp.0.borrow_mut().as_mut().unwrap().digest[0] ^= 1;
        assert!(FileStore::open(&path, owner, cp.clone()).is_err());
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
