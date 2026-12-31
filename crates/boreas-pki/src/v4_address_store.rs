//! Linux crash-safe allocator snapshot adapter.
//!
//! `LocalCheckpoint` supplies a real durable single-host exclusive authority.
//! It is safe only where exactly one host can access the allocator and checkpoint,
//! trusted storage is never restored/rolled back, and time is trustworthy across
//! restarts. Local locks and hashes cannot detect whole-disk rollback or fence a
//! different host. Multi-host operation instead requires an independently trusted,
//! durable linearizable remote checkpoint and fencing service; none is supplied.
//! Every fence check must reject stale ownership and uncertainty.
//!
//! The parent directory and ancestors must be trusted, private, and protected
//! from replacement. Files must be on a filesystem providing durable file and
//! directory fsync and atomic same-directory rename. Creation is explicitly
//! separate from opening; ambiguous failures leave the allocator closed.

use crate::v4_address::{
    DurableStore, Pool, ReplayEntry, Snapshot, MAX_POOL_ADDRESSES, MAX_REPLAY_ENTRIES,
};
// Public because `Checkpoint` names it. The type itself stays `v4_address::StoreError`.
pub use crate::v4_address::StoreError;
use crate::v4_lease::*;

#[cfg(feature = "openssl-backend")]
pub mod fence_server;
use openssl::sha::sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::Duration,
};

// Version 1 lacked certificate and replay history and is deliberately rejected;
// safe adoption requires explicit fenced migration, never silent re-provisioning.
const MAGIC: &[u8; 8] = b"BADR\0\0\0\x02";
// 4096 certificates of 3587 bytes plus rows, replay history and pool metadata.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Durable checkpoint. Multi-host deployments require an independent trusted
/// remote failure domain; local-only deployments instead rely on the documented
/// no-rollback and single-host assumptions of `LocalCheckpoint`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub sequence: u64,
    pub digest: [u8; 32],
}

/// `owner_fencing_token` is acquired from a rollback-resistant, linearizable
/// authority shared by every possible host. A new owner must receive a strictly
/// greater persistent token. `compare_advance` atomically checks BOTH token and
/// head; a stale token can neither read as current nor advance the journal.
/// Single-host LocalCheckpoint intentionally implements only token 1 under its
/// exclusive inode lock and is explicitly not valid for multi-host deployment.
pub trait Checkpoint {
    /// Obtain the current globally unique, rollback-resistant owner fence. The
    /// default is deny so pre-fence adapters cannot accidentally be promoted.
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
        Err(StoreError)
    }
    fn current(&mut self) -> Result<Option<Head>, StoreError>;
    /// Legacy single-host CAS. Kept source-compatible for existing adapters;
    /// FileStore never uses it for writes after this contract revision.
    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError>;
    /// Atomically compare token AND old head then durably set new head. Remote
    /// implementations MUST make this one linearizable operation. Default deny.
    fn compare_advance_fenced(
        &mut self,
        _fencing_token: u64,
        _old: Option<Head>,
        _new: Head,
    ) -> Result<(), StoreError> {
        Err(StoreError)
    }
}

pub struct FileStore<C: Checkpoint> {
    path: PathBuf,
    staging: PathBuf,
    lock_path: PathBuf,
    lock: File,
    owner: u32,
    head: Head,
    checkpoint: C,
    fencing_token: u64,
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
        let fencing_token = checkpoint.owner_fencing_token()?;
        if fencing_token == 0 || checkpoint.current()?.is_some() {
            return Err(StoreError);
        }
        lock.try_lock().map_err(|_| StoreError)?;
        lock.sync_all().map_err(|_| StoreError)?;
        sync_parent(path)?;
        let bytes = encode(initial, 1)?;
        let h = head(&bytes)?;
        let staging = side(path, ".staging");
        write_stage(&staging, owner, &bytes)?;
        sync_parent(path)?;
        checkpoint.compare_advance_fenced(fencing_token, None, h)?;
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
            fencing_token,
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
        let fencing_token = checkpoint.owner_fencing_token()?;
        if fencing_token == 0 {
            return Err(StoreError);
        }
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
        } else if main_matches && stage_matches && h.sequence == 1 {
            // Initial provisioning may have synced both identical files before
            // removing the stage. Checkpoint is already authoritative.
            decode(main.as_ref().ok_or(StoreError)?)?;
            fs::remove_file(&staging).map_err(|_| StoreError)?;
            sync_parent(path)?;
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
            fencing_token,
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
            if self.checkpoint.owner_fencing_token()? != self.fencing_token
                || !same_file(&self.lock, &lock_now)?
                || self.checkpoint.current()? != Some(self.head)
            {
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
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
        self.validate()?;
        Ok(self.fencing_token)
    }
    fn commit(&mut self, image: &Snapshot) -> Result<(), StoreError> {
        let previous = self.load()?;
        let result = (|| {
            if image.pool != previous.pool
                || image.clock_floor < previous.clock_floor
                || image.rows.len() != previous.rows.len()
                || image.certificates.len() != previous.certificates.len()
                || !image.replay.starts_with(&previous.replay)
                || image
                    .rows
                    .iter()
                    .zip(&previous.rows)
                    .zip(image.certificates.iter().zip(&previous.certificates))
                    .any(|((new, old), (new_cert, old_cert))| {
                        old.live.map(|v| v.binding) == new.live.map(|v| v.binding)
                            && new.live.is_some()
                            && matches!(
                                new.live.map(|v| v.phase),
                                Some(LeasePhase::Committed { .. } | LeasePhase::Active { .. })
                            )
                            && old_cert.is_some()
                            && new_cert != old_cert
                    })
                || image.rows.iter().zip(&previous.rows).any(|(new, old)| {
                    if new.observed < old.observed || new.highest < old.highest {
                        return true;
                    }
                    match (new.live, old.live) {
                        // An accepted signed ACK label is immutable for its
                        // exact binding. Quarantine/recovery may erase the
                        // old label only while changing the live phase to
                        // Quarantined, never while restoring Committed/Active.
                        (Some(new), Some(old))
                            if new.binding == old.binding
                                && !matches!(new.phase, LeasePhase::Quarantined { .. }) =>
                        {
                            matches!(old.ack, AckRecord::Confirmed(_)) && new.ack != old.ack
                        }
                        _ => false,
                    }
                })
            {
                return Err(StoreError);
            }
            let seq = self.head.sequence.checked_add(1).ok_or(StoreError)?;
            let bytes = encode(image, seq)?;
            let next = head(&bytes)?;
            write_stage(&self.staging, self.owner, &bytes)?;
            sync_parent(&self.path)?;
            self.checkpoint
                .compare_advance_fenced(self.fencing_token, Some(self.head), next)?;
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
    if seq == 0
        || image.rows.len() != image.pool.addresses().len()
        || image.certificates.len() != image.rows.len()
    {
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
    for (row, cert) in image.rows.iter().zip(&image.certificates) {
        match cert {
            None => out.push(0),
            Some(raw) => {
                let signed =
                    crate::v4_dynamic_lease::SignedLease::decode(raw).map_err(|_| StoreError)?;
                let live = row.live.ok_or(StoreError)?;
                let limit = match live.phase {
                    LeasePhase::Committed { ack_deadline } => ack_deadline
                        .micros()
                        .checked_sub(c.ack_timeout().micros())
                        .and_then(|committed| committed.checked_add(c.lease_ttl().micros()))
                        .ok_or(StoreError)?,
                    LeasePhase::Active { expires } => expires.micros(),
                    LeasePhase::Quarantined { .. } => return Err(StoreError),
                };
                let b = live.binding;
                let t = &signed.tbs;
                use crate::v4_dynamic_lease::{EXPIRES_OFFSET, ISSUED_OFFSET, TBS_LEN};
                let issued = u64::from_be_bytes(
                    t[ISSUED_OFFSET..EXPIRES_OFFSET]
                        .try_into()
                        .map_err(|_| StoreError)?,
                );
                let expires = u64::from_be_bytes(
                    t[EXPIRES_OFFSET..TBS_LEN]
                        .try_into()
                        .map_err(|_| StoreError)?,
                );
                if t[0] != 1
                    || t[1..17] != *c.net().as_bytes()
                    || t[89] != c.core().id()
                    || t[98..106] != c.epoch().value().to_be_bytes()
                    || t[106..122] != *b.lease_id().as_bytes()
                    || t[122..130] != b.lease_epoch().value().to_be_bytes()
                    || t[130..146] != *b.session_id().as_bytes()
                    || t[146..150] != b.address().address().octets()
                    || issued >= expires
                    || issued > image.clock_floor.micros()
                    || expires > limit
                {
                    return Err(StoreError);
                }
                out.push(1);
                out.extend_from_slice(raw);
            }
        }
    }
    if image.replay.len() > MAX_REPLAY_ENTRIES {
        return Err(StoreError);
    }
    let mut nonces = std::collections::BTreeMap::new();
    let mut ids = std::collections::BTreeSet::new();
    out.extend_from_slice(&(image.replay.len() as u32).to_be_bytes());
    for e in &image.replay {
        if e.nonce.as_bytes() == &[0; 16]
            || e.lease_id.as_bytes() == &[0; 16]
            || nonces
                .insert(e.nonce, (e.lease_id, e.initial_epoch))
                .is_some()
            || !ids.insert(*e.lease_id.as_bytes())
        {
            return Err(StoreError);
        }
        out.extend_from_slice(e.nonce.as_bytes());
        out.extend_from_slice(e.lease_id.as_bytes());
        put64(&mut out, e.initial_epoch.value());
    }
    if image.rows.iter().filter_map(|r| r.live).any(|live| {
        !matches!(nonces.get(&live.request), Some((id, epoch))
            if *id == live.binding.lease_id() && *epoch <= live.binding.lease_epoch())
    }) {
        return Err(StoreError);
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
    let mut certificates = Vec::with_capacity(n);
    for _ in 0..n {
        certificates.push(match r.u8()? {
            0 => None,
            1 => Some(r.take(crate::v4_dynamic_lease::ENVELOPE_LEN)?.to_vec()),
            _ => return Err(StoreError),
        });
    }
    let count = u32::from_be_bytes(r.take(4)?.try_into().map_err(|_| StoreError)?) as usize;
    if count > MAX_REPLAY_ENTRIES {
        return Err(StoreError);
    }
    let mut replay = Vec::with_capacity(count);
    for _ in 0..count {
        replay.push(ReplayEntry {
            nonce: RequestNonce::from_bytes(r.id()?),
            lease_id: LeaseId::from_bytes(r.id()?),
            initial_epoch: LeaseEpoch::new(r.u64()?).ok_or(StoreError)?,
        });
    }
    let image = Snapshot {
        pool,
        clock_floor: clock,
        rows,
        certificates,
        replay,
    };
    if r.pos != bytes.len() || encode(&image, h.sequence)? != bytes {
        return Err(StoreError);
    }
    Ok(image)
}

#[cfg(test)]
mod recovery_tests;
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
        fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
            Ok(1)
        }
        fn current(&mut self) -> Result<Option<Head>, StoreError> {
            Ok(*self.0.borrow())
        }
        fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
            self.compare_advance_fenced(1, old, new)
        }
        fn compare_advance_fenced(
            &mut self,
            fencing_token: u64,
            old: Option<Head>,
            new: Head,
        ) -> Result<(), StoreError> {
            if fencing_token != 1 {
                return Err(StoreError);
            }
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
    impl crate::v4_address::LiveAuthority for Deny {
        fn check(
            &mut self,
            _: &crate::v4_attach::VerifiedAttachmentGrant,
            _: crate::v4_address::Operation,
            _: LeaseTime,
        ) -> Result<(), crate::v4_address::AuthorityRejected> {
            Err(crate::v4_address::AuthorityRejected)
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
        committed.replay.push(ReplayEntry {
            nonce: RequestNonce::from_bytes([3; 16]),
            lease_id: binding.lease_id(),
            initial_epoch: binding.lease_epoch(),
        });
        store.commit(&committed).unwrap();
        drop(store);
        let reopened = FileStore::open(&path, owner, cp.clone()).unwrap();
        let mut a = crate::v4_address::Allocator::recover(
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

/// Local single-host fencing and durable checkpoint. The directory and all its
/// ancestors must be private and trusted; neither this directory nor the lease
/// store may be rolled back, copied to a second host, or restored from backup.
/// This is only a single-host inode lock, not a cross-host fence and not
/// rollback-resistant hardware. `compare_advance_fenced` checks token 1 plus
/// the previous head under that lock; it does not linearize owners across hosts.
/// A trusted external clock with persistent anti-rollback is also required.
/// Provision once with `create`, then reopen with `open`. Never delete remnants
/// or re-provision after an error. Incomplete writes fail closed.
pub struct LocalCheckpoint {
    path: PathBuf,
    lock_path: PathBuf,
    lock: File,
    owner: u32,
    expected: Option<Head>,
    poisoned: bool,
}

const LOCAL_MAGIC: &[u8; 8] = b"BALC\0\0\0\x01";
fn local_bytes(h: Option<Head>) -> Vec<u8> {
    let mut b = LOCAL_MAGIC.to_vec();
    match h {
        None => b.push(0),
        Some(h) => {
            b.push(1);
            b.extend_from_slice(&h.sequence.to_be_bytes());
            b.extend_from_slice(&h.digest);
        }
    }
    b
}
fn local_decode(b: &[u8]) -> Result<Option<Head>, StoreError> {
    if b == local_bytes(None) {
        return Ok(None);
    }
    if b.len() != 49 || &b[..8] != LOCAL_MAGIC || b[8] != 1 {
        return Err(StoreError);
    }
    let sequence = u64::from_be_bytes(b[9..17].try_into().map_err(|_| StoreError)?);
    if sequence == 0 {
        return Err(StoreError);
    }
    Ok(Some(Head {
        sequence,
        digest: b[17..49].try_into().map_err(|_| StoreError)?,
    }))
}
impl LocalCheckpoint {
    /// Explicit provisioning on one host only, before creating FileStore.
    pub fn create(path: &Path, owner: u32) -> Result<Self, StoreError> {
        if !path.is_absolute() {
            return Err(StoreError);
        }
        let lock_path = side(path, ".lock");
        let lock = options(true).open(&lock_path).map_err(|_| StoreError)?;
        check(&lock, owner)?;
        lock.try_lock().map_err(|_| StoreError)?;
        lock.sync_all().map_err(|_| StoreError)?;
        sync_parent(path)?;
        write_stage(path, owner, &local_bytes(None))?;
        sync_parent(path)?;
        Ok(Self {
            path: path.into(),
            lock_path,
            lock,
            owner,
            expected: None,
            poisoned: false,
        })
    }
    /// Open only an existing fully committed checkpoint; never initialize on absence.
    pub fn open(path: &Path, owner: u32) -> Result<Self, StoreError> {
        if !path.is_absolute() {
            return Err(StoreError);
        }
        let lock_path = side(path, ".lock");
        let lock = options(false).open(&lock_path).map_err(|_| StoreError)?;
        check(&lock, owner)?;
        lock.try_lock().map_err(|_| StoreError)?;
        match fs::symlink_metadata(side(path, ".staging")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(StoreError),
        }
        let expected = local_decode(&read_file(path, owner)?)?;
        Ok(Self {
            path: path.into(),
            lock_path,
            lock,
            owner,
            expected,
            poisoned: false,
        })
    }
    fn validate(&mut self) -> Result<Option<Head>, StoreError> {
        if self.poisoned {
            return Err(StoreError);
        }
        let result = (|| {
            let lock = options(false)
                .open(&self.lock_path)
                .map_err(|_| StoreError)?;
            check(&lock, self.owner)?;
            if !same_file(&self.lock, &lock)? {
                return Err(StoreError);
            }
            match fs::symlink_metadata(side(&self.path, ".staging")) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(StoreError),
            }
            let actual = local_decode(&read_file(&self.path, self.owner)?)?;
            if actual != self.expected {
                return Err(StoreError);
            }
            Ok(actual)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}
impl Checkpoint for LocalCheckpoint {
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
        self.validate()?;
        Ok(1)
    }
    fn current(&mut self) -> Result<Option<Head>, StoreError> {
        self.validate()
    }
    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
        self.compare_advance_fenced(1, old, new)
    }
    fn compare_advance_fenced(
        &mut self,
        fencing_token: u64,
        old: Option<Head>,
        new: Head,
    ) -> Result<(), StoreError> {
        if fencing_token != 1
            || self.validate()? != old
            || new.sequence == 0
            || old.is_some_and(|prior| new.sequence <= prior.sequence)
        {
            self.poisoned = true;
            return Err(StoreError);
        }
        let result = (|| {
            let stage = side(&self.path, ".staging");
            write_stage(&stage, self.owner, &local_bytes(Some(new)))?;
            sync_parent(&self.path)?;
            fs::rename(&stage, &self.path).map_err(|_| StoreError)?;
            sync_parent(&self.path)?;
            self.expected = Some(new);
            self.validate()?;
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID: AtomicU64 = AtomicU64::new(0);
    fn setup() -> (PathBuf, u32, Snapshot) {
        let dir = std::env::temp_dir().join(format!(
            "boreas-local-checkpoint-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let owner = fs::metadata(&dir).unwrap().uid();
        let duration = |n| LeaseDuration::from_micros(n).unwrap();
        let context = AllocatorContext::new(
            NetId::from_bytes([1; 16]),
            CoreId::new(1).unwrap(),
            AllocatorEpoch::new(1).unwrap(),
            duration(10),
            duration(100),
            duration(20),
            duration(40),
        )
        .unwrap();
        let pool = Pool::new(
            context,
            vec![LeaseAddress::new(Ipv4Addr::new(10, 0, 0, 1)).unwrap()],
            vec![],
        )
        .unwrap();
        (
            dir,
            owner,
            Snapshot::initial(pool, LeaseTime::from_micros(1)),
        )
    }
    #[test]
    fn local_checkpoint_accepts_monotone_ledger_offsets_but_not_forks() {
        let (dir, owner, _) = setup();
        let path = dir.join("ledger-anchor");
        let mut cp = LocalCheckpoint::create(&path, owner).unwrap();
        let initial = Head {
            sequence: 65,
            digest: [1; 32],
        };
        let appended = Head {
            sequence: 512,
            digest: [2; 32],
        };
        cp.compare_advance(None, initial).unwrap();
        cp.compare_advance(Some(initial), appended).unwrap();
        drop(cp);
        let mut cp = LocalCheckpoint::open(&path, owner).unwrap();
        assert_eq!(cp.current().unwrap(), Some(appended));
        assert!(cp
            .compare_advance(
                Some(appended),
                Head {
                    sequence: 512,
                    digest: [3; 32]
                }
            )
            .is_err());
        assert!(cp.current().is_err());
        drop(cp);
        let mut cp = LocalCheckpoint::open(&path, owner).unwrap();
        assert!(cp
            .compare_advance(
                Some(initial),
                Head {
                    sequence: 1024,
                    digest: [4; 32]
                }
            )
            .is_err());
        drop(cp);
        let mut cp = LocalCheckpoint::open(&path, owner).unwrap();
        assert!(cp.compare_advance(Some(appended), initial).is_err());
        drop(cp);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn real_local_checkpoint_fences_and_rejects_partial_rollback() {
        let (dir, owner, initial) = setup();
        let cp_path = dir.join("authority");
        let path = dir.join("leases");
        let cp = LocalCheckpoint::create(&cp_path, owner).unwrap();
        assert!(LocalCheckpoint::open(&cp_path, owner).is_err());
        let mut store = FileStore::create(&path, owner, cp, &initial).unwrap();
        let old = fs::read(&path).unwrap();
        let mut next = initial.clone();
        next.clock_floor = LeaseTime::from_micros(2);
        store.commit(&next).unwrap();
        drop(store);
        let cp = LocalCheckpoint::open(&cp_path, owner).unwrap();
        let mut reopened = FileStore::open(&path, owner, cp).unwrap();
        assert_eq!(reopened.load().unwrap(), next);
        drop(reopened);
        fs::write(&path, old).unwrap();
        let cp = LocalCheckpoint::open(&cp_path, owner).unwrap();
        assert!(FileStore::open(&path, owner, cp).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn real_local_checkpoint_recovers_advanced_staging_after_crash() {
        let (dir, owner, initial) = setup();
        let cp_path = dir.join("authority");
        let path = dir.join("leases");
        let cp = LocalCheckpoint::create(&cp_path, owner).unwrap();
        let store = FileStore::create(&path, owner, cp, &initial).unwrap();
        let old = store.head;
        drop(store);
        let mut next = initial.clone();
        next.clock_floor = LeaseTime::from_micros(2);
        let bytes = encode(&next, old.sequence + 1).unwrap();
        write_stage(&side(&path, ".staging"), owner, &bytes).unwrap();
        sync_parent(&path).unwrap();
        let mut cp = LocalCheckpoint::open(&cp_path, owner).unwrap();
        cp.compare_advance(Some(old), head(&bytes).unwrap())
            .unwrap();
        drop(cp);
        let cp = LocalCheckpoint::open(&cp_path, owner).unwrap();
        let mut store = FileStore::open(&path, owner, cp).unwrap();
        assert_eq!(store.load().unwrap(), next);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn local_lock_replacement_and_incomplete_checkpoint_fail_closed() {
        let (dir, owner, initial) = setup();
        let cp_path = dir.join("authority");
        let cp = LocalCheckpoint::create(&cp_path, owner).unwrap();
        let mut store = FileStore::create(&dir.join("leases"), owner, cp, &initial).unwrap();
        let lock = side(&cp_path, ".lock");
        fs::rename(&lock, side(&lock, ".old")).unwrap();
        options(true).open(&lock).unwrap();
        assert!(store.verify_fence().is_err());
        assert!(store.verify_fence().is_err());
        drop(store);
        write_stage(&side(&cp_path, ".staging"), owner, b"partial").unwrap();
        assert!(LocalCheckpoint::open(&cp_path, owner).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}

/// Client of the Unix-socket fence authority. It pins one acquired token for
/// the lifetime of the checkpoint and refuses silently renewed ownership.
pub struct UnixSocketCheckpoint {
    path: PathBuf,
    token: Option<u64>,
}

const FENCE_MAGIC: &[u8; 4] = b"BAFX";
const FENCE_VERSION: u8 = 1;
const FENCE_OP_TOKEN: u8 = 1;
const FENCE_OP_CURRENT: u8 = 2;
const FENCE_OP_CAS: u8 = 3;
const FENCE_OP_ACQUIRE: u8 = 4;
const FENCE_TIMEOUT: Duration = Duration::from_secs(2);
/// magic(4) + version(1) + op(1) + token(8) + old_present(1) + old head(40) + new head(40).
const FENCE_REQUEST_LEN: usize = 95;
/// magic(4) + status(1) + token(8) + present(1) + sequence(8) + digest(32).
const FENCE_RESPONSE_LEN: usize = 54;

fn put_head(out: &mut [u8], at: usize, head: Head) {
    out[at..at + 8].copy_from_slice(&head.sequence.to_be_bytes());
    out[at + 8..at + 40].copy_from_slice(&head.digest);
}

fn fence_request(op: u8, token: u64, old: Option<Head>, new: Head) -> [u8; FENCE_REQUEST_LEN] {
    let mut frame = [0u8; FENCE_REQUEST_LEN];
    frame[..4].copy_from_slice(FENCE_MAGIC);
    frame[4] = FENCE_VERSION;
    frame[5] = op;
    frame[6..14].copy_from_slice(&token.to_be_bytes());
    if let Some(old) = old {
        frame[14] = 1;
        put_head(&mut frame, 15, old);
    }
    put_head(&mut frame, 55, new);
    frame
}

struct FenceReply {
    token: u64,
    head: Option<Head>,
}

fn parse_fence_reply(buf: &[u8], expect_token: Option<u64>) -> Result<FenceReply, StoreError> {
    if buf.len() != FENCE_RESPONSE_LEN || &buf[..4] != FENCE_MAGIC || buf[4] != 0 {
        return Err(StoreError);
    }
    let token = u64::from_be_bytes(buf[5..13].try_into().map_err(|_| StoreError)?);
    if token <= 1 || expect_token.is_some_and(|requested| requested != token) {
        return Err(StoreError);
    }
    let head = match buf[13] {
        0 => None,
        1 => {
            let sequence = u64::from_be_bytes(buf[14..22].try_into().map_err(|_| StoreError)?);
            if sequence == 0 {
                return Err(StoreError);
            }
            Some(Head {
                sequence,
                digest: buf[22..54].try_into().map_err(|_| StoreError)?,
            })
        }
        _ => return Err(StoreError),
    };
    Ok(FenceReply { token, head })
}

/// Effective credential that owns files this process creates.
///
/// `/proc/self` is one procfs magic link. Its target must be a single numeric
/// pid directory; that directory must be a real directory (not a symlink) and
/// the object `metadata("/proc/self")` follows to must report the same owner.
/// The directory owner is the effective uid. Missing procfs, an extra path
/// component, a non-directory, or an owner mismatch fails closed. This crate
/// forbids `unsafe`, so `libc::getuid` is not available here.
///
/// Note: procfs inode numbers are not stable across `lstat`/`stat` views in
/// every environment (e.g. PRoot assigns fresh inodes per lookup), so the
/// cross-view dev/ino equality check is deliberately not used; pid equality
/// (single numeric component, non-symlink directory) plus owner agreement
/// between the two views gives the same anti-replacement guarantee.
fn process_owner_uid() -> Result<u32, StoreError> {
    let link = fs::read_link("/proc/self").map_err(|_| StoreError)?;
    let name = link.to_str().ok_or(StoreError)?;
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 20
        || bytes[0] == b'0'
        || !bytes.iter().all(|byte| byte.is_ascii_digit())
    {
        return Err(StoreError);
    }
    let direct = Path::new("/proc").join(name);
    let linked = fs::symlink_metadata(&direct).map_err(|_| StoreError)?;
    let followed = fs::metadata("/proc/self").map_err(|_| StoreError)?;
    if !linked.is_dir()
        || linked.file_type().is_symlink()
        || !followed.is_dir()
        || linked.uid() != followed.uid()
    {
        return Err(StoreError);
    }
    Ok(linked.uid())
}

fn set_socket_timeouts(stream: &UnixStream) -> Result<(), StoreError> {
    // std sets SO_RCVTIMEO and SO_SNDTIMEO (struct timeval, 2s). A zero timeout
    // is rejected by std; 2s is not retried by the caller.
    stream
        .set_read_timeout(Some(FENCE_TIMEOUT))
        .map_err(|_| StoreError)?;
    stream
        .set_write_timeout(Some(FENCE_TIMEOUT))
        .map_err(|_| StoreError)?;
    Ok(())
}

impl UnixSocketCheckpoint {
    /// `path` must be an absolute Unix socket inode, mode 0600, owned by this
    /// process, and not a symbolic link. The inode is validated with `lstat`
    /// (`symlink_metadata`), which never follows a symlink.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if !path.is_absolute() {
            return Err(StoreError);
        }
        // The socket inode cannot be opened for read/write access (ENXIO on
        // Linux) and `O_PATH` must not be combined with an access mode, so
        // validate the bound object with `symlink_metadata` (lstat): it
        // refuses a symlink itself and reports the inode's type, owner, mode
        // and link count without following it. The same lstat-based gate is
        // already used by `fence_server::bind_socket`/`socket_inode`. Every
        // fail-closed check below is preserved.
        let meta = fs::symlink_metadata(path).map_err(|_| StoreError)?;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_socket()
            || meta.uid() != process_owner_uid()?
            || meta.mode() & 0o777 != 0o600
            || meta.nlink() != 1
        {
            return Err(StoreError);
        }
        Ok(Self {
            path: path.into(),
            token: None,
        })
    }

    fn exchange(&self, frame: &[u8], expect_token: Option<u64>) -> Result<FenceReply, StoreError> {
        if frame.len() != FENCE_REQUEST_LEN {
            return Err(StoreError);
        }
        let stream = UnixStream::connect(&self.path).map_err(|_| StoreError)?;
        set_socket_timeouts(&stream)?;
        stream.set_nonblocking(false).map_err(|_| StoreError)?;
        (&stream).write_all(frame).map_err(|_| StoreError)?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| StoreError)?;
        let mut buf = [0u8; FENCE_RESPONSE_LEN];
        (&stream).read_exact(&mut buf).map_err(|_| StoreError)?;
        parse_fence_reply(&buf, expect_token)
    }
}

impl Checkpoint for UnixSocketCheckpoint {
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
        if let Some(token) = self.token {
            let reply = self.exchange(
                &fence_request(
                    FENCE_OP_TOKEN,
                    token,
                    None,
                    Head {
                        sequence: 0,
                        digest: [0; 32],
                    },
                ),
                Some(token),
            )?;
            if reply.head.is_some() {
                return Err(StoreError);
            }
            return Ok(token);
        }
        let reply = self.exchange(
            &fence_request(
                FENCE_OP_ACQUIRE,
                0,
                None,
                Head {
                    sequence: 0,
                    digest: [0; 32],
                },
            ),
            None,
        )?;
        if reply.head.is_some() || reply.token <= 1 {
            return Err(StoreError);
        }
        self.token = Some(reply.token);
        Ok(reply.token)
    }

    fn current(&mut self) -> Result<Option<Head>, StoreError> {
        let token = self.owner_fencing_token()?;
        Ok(self
            .exchange(
                &fence_request(
                    FENCE_OP_CURRENT,
                    token,
                    None,
                    Head {
                        sequence: 0,
                        digest: [0; 32],
                    },
                ),
                Some(token),
            )?
            .head)
    }

    fn compare_advance(&mut self, _old: Option<Head>, _new: Head) -> Result<(), StoreError> {
        // Cross-host CAS without a fencing token is not this client's contract.
        Err(StoreError)
    }

    fn compare_advance_fenced(
        &mut self,
        fencing_token: u64,
        old: Option<Head>,
        new: Head,
    ) -> Result<(), StoreError> {
        if fencing_token <= 1
            || new.sequence == 0
            || old.is_some_and(|prior| new.sequence <= prior.sequence)
        {
            return Err(StoreError);
        }
        let reply = self.exchange(
            &fence_request(FENCE_OP_CAS, fencing_token, old, new),
            Some(fencing_token),
        )?;
        if reply.head != Some(new) {
            return Err(StoreError);
        }
        Ok(())
    }
}

#[cfg(test)]
mod unix_socket_checkpoint_tests {
    use super::*;
    use std::os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream as ServerStream},
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static SOCK_ID: AtomicU64 = AtomicU64::new(0);

    struct Peer {
        token: u64,
        head: Option<Head>,
    }

    fn read_frame(stream: &mut ServerStream) -> std::io::Result<[u8; FENCE_REQUEST_LEN]> {
        let mut buf = [0u8; FENCE_REQUEST_LEN];
        stream.read_exact(&mut buf)?;
        let mut extra = [0u8; 1];
        match stream.read(&mut extra) {
            Ok(0) => Ok(buf),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "trailing",
            )),
        }
    }

    fn write_reply(
        stream: &mut ServerStream,
        status: u8,
        token: u64,
        head: Option<Head>,
    ) -> std::io::Result<()> {
        let mut buf = [0u8; FENCE_RESPONSE_LEN];
        buf[..4].copy_from_slice(FENCE_MAGIC);
        buf[4] = status;
        buf[5..13].copy_from_slice(&token.to_be_bytes());
        if let Some(head) = head {
            buf[13] = 1;
            buf[14..22].copy_from_slice(&head.sequence.to_be_bytes());
            buf[22..54].copy_from_slice(&head.digest);
        }
        stream.write_all(&buf)
    }

    fn serve(listener: UnixListener) {
        thread::spawn(move || {
            let mut peer = Peer {
                token: 2,
                head: None,
            };
            for incoming in listener.incoming() {
                let mut stream = match incoming {
                    Ok(stream) => stream,
                    Err(_) => break,
                };
                let frame = match read_frame(&mut stream) {
                    Ok(frame) => frame,
                    Err(_) => {
                        let _ = write_reply(&mut stream, 1, peer.token, peer.head);
                        continue;
                    }
                };
                if &frame[..4] != FENCE_MAGIC || frame[4] != FENCE_VERSION {
                    let _ = write_reply(&mut stream, 1, peer.token, peer.head);
                    continue;
                }
                let request_token = u64::from_be_bytes(frame[6..14].try_into().unwrap());
                let old = if frame[14] == 1 {
                    Some(Head {
                        sequence: u64::from_be_bytes(frame[15..23].try_into().unwrap()),
                        digest: frame[23..55].try_into().unwrap(),
                    })
                } else if frame[14] == 0 {
                    None
                } else {
                    let _ = write_reply(&mut stream, 1, peer.token, peer.head);
                    continue;
                };
                let new = Head {
                    sequence: u64::from_be_bytes(frame[55..63].try_into().unwrap()),
                    digest: frame[63..95].try_into().unwrap(),
                };
                match frame[5] {
                    FENCE_OP_TOKEN => {
                        if request_token != 0 && request_token != peer.token {
                            let _ = write_reply(&mut stream, 1, peer.token, None);
                        } else {
                            let _ = write_reply(&mut stream, 0, peer.token, None);
                        }
                    }
                    FENCE_OP_ACQUIRE => {
                        if request_token != 0
                            || old.is_some()
                            || new.sequence != 0
                            || new.digest != [0; 32]
                        {
                            let _ = write_reply(&mut stream, 1, peer.token, peer.head);
                            continue;
                        }
                        match peer.token.checked_add(1) {
                            Some(token) if token > 1 => {
                                peer.token = token;
                                let _ = write_reply(&mut stream, 0, peer.token, None);
                            }
                            _ => {
                                let _ = write_reply(&mut stream, 1, peer.token, peer.head);
                            }
                        }
                    }
                    FENCE_OP_CURRENT => {
                        let _ = write_reply(&mut stream, 0, peer.token, peer.head);
                    }
                    FENCE_OP_CAS => {
                        if request_token != peer.token
                            || old != peer.head
                            || new.sequence == 0
                            || old.is_some_and(|prior| new.sequence <= prior.sequence)
                        {
                            let _ = write_reply(&mut stream, 1, peer.token, peer.head);
                        } else {
                            peer.head = Some(new);
                            let _ = write_reply(&mut stream, 0, peer.token, peer.head);
                        }
                    }
                    _ => {
                        let _ = write_reply(&mut stream, 1, peer.token, peer.head);
                    }
                }
            }
        });
    }

    fn socket_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "boreas-fence-{}-{}",
            std::process::id(),
            SOCK_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn unix_socket_checkpoint_cas_then_current_rejects_stale_token_and_head() {
        let path = socket_path();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        serve(listener);
        let mut client = UnixSocketCheckpoint::open(&path).unwrap();
        // The in-memory peer starts at the reserved initial token 2. Acquire
        // persists token+1 before the reply, so the first owner is 3. Token 2
        // is never itself an owner and must not pass CAS.
        assert_eq!(client.owner_fencing_token().unwrap(), 3);
        assert_eq!(client.current().unwrap(), None);
        let first = Head {
            sequence: 1,
            digest: [7; 32],
        };
        let second = Head {
            sequence: 2,
            digest: [8; 32],
        };
        assert!(client.compare_advance_fenced(2, None, first).is_err());
        assert_eq!(client.current().unwrap(), None);
        client.compare_advance_fenced(3, None, first).unwrap();
        assert_eq!(client.current().unwrap(), Some(first));
        assert!(client
            .compare_advance_fenced(1, Some(first), second)
            .is_err());
        assert!(client
            .compare_advance_fenced(2, Some(first), second)
            .is_err());
        assert_eq!(client.current().unwrap(), Some(first));
        assert!(client.compare_advance_fenced(3, None, second).is_err());
        assert!(client
            .compare_advance_fenced(
                3,
                Some(second),
                Head {
                    sequence: 3,
                    digest: [9; 32]
                }
            )
            .is_err());
        client
            .compare_advance_fenced(3, Some(first), second)
            .unwrap();
        assert_eq!(client.current().unwrap(), Some(second));
        assert!(client
            .compare_advance(
                Some(second),
                Head {
                    sequence: 4,
                    digest: [1; 32]
                }
            )
            .is_err());
        drop(client);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unix_socket_checkpoint_rejects_single_host_token_and_bad_path() {
        let path = socket_path();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let mut stream = match incoming {
                    Ok(stream) => stream,
                    Err(_) => break,
                };
                if read_frame(&mut stream).is_err() {
                    continue;
                }
                let _ = write_reply(&mut stream, 0, 1, None);
            }
        });
        let mut client = UnixSocketCheckpoint::open(&path).unwrap();
        assert!(client.owner_fencing_token().is_err());
        assert!(client
            .compare_advance_fenced(
                2,
                None,
                Head {
                    sequence: 1,
                    digest: [1; 32]
                }
            )
            .is_err());
        drop(client);
        let _ = std::fs::remove_file(&path);
        assert!(UnixSocketCheckpoint::open(Path::new("relative.sock")).is_err());
        let file = socket_path();
        std::fs::write(&file, b"not-a-socket").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(UnixSocketCheckpoint::open(&file).is_err());
        let _ = std::fs::remove_file(&file);
        let loose = socket_path();
        let listener = UnixListener::bind(&loose).unwrap();
        drop(listener);
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(UnixSocketCheckpoint::open(&loose).is_err());
        let _ = std::fs::remove_file(&loose);
    }
}
