//! Durable anti-rollback watermarks for reconciliation inputs (Linux).
//!
//! This stores *watermarks*, not signed evidence or an authorization decision.
//! Every use must supply freshly verified membership and CoreOperational grants,
//! trusted UTC, current revocation/status, and a separately anti-rollback-checked
//! policy. An old but valid signature can still be the first object seen: initial
//! provisioning must start from an independently trusted latest view. Absence or
//! corruption is never interpreted as first use by `open`.
//!
//! The checkpoint and state must live on durable local filesystems with atomic
//! same-directory rename and file/directory fsync. Parent directories and all
//! ancestors must be protected against replacement. A `Checkpoint` must provide
//! the documented exclusive, linearizable, durable fence; `LocalCheckpoint`
//! is suitable only for its documented single-host/no-storage-rollback model.
//! Neither local files nor local locks detect whole-disk/VM rollback, restoration
//! from backup, or a second host. Those deployments need an independently trusted
//! monotonic anchor and cross-host fence. Never recreate state after an error.
//!
//! The store is bound permanently to one exact verified policy digest, root and
//! network. Policy transition requires a separately reviewed fenced migration;
//! silently starting a new store would lose the old anti-rollback floor. A
//! verified CoreOperational grant has an issuer generation, not an independent
//! signed authorization epoch. We use that signed generation as the per-Core
//! watermark and reject different grant contents at the same generation. This is
//! intentionally stricter than allowing same-generation renewals; this module
//! does not invent an unsigned authorization epoch.

use crate::{
    Authority, VerifiedNetworkContext,
    management::IssuerScope,
    v4_address::StoreError,
    v4_address_store::{Checkpoint, Head},
    node_directory::VerifiedMembership,
    root_authorization::VerifiedIssuerAuthorization,
};
use boreas_proto::objects::MldsaParameterSet;
use openssl::sha::sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

// Version 2 adds the durable trusted-UTC floor. Version 1 is not silently
// migrated: adopting it requires an explicitly reviewed, fenced transition.
const MAGIC: &[u8; 8] = b"BRRC\0\0\0\x02";
const SIZE: usize = 8 + 8 + 16 + 32 + 32 + 1 + 8 + 40 + 16 * 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark { seq: u64, digest: [u8; 32] }
impl Mark { const EMPTY: Self = Self { seq: 0, digest: [0; 32] }; }
#[derive(Clone, Debug, PartialEq, Eq)]
struct Image {
    revision: u64,
    net: [u8; 16], root: [u8; 32], policy: [u8; 32],
    frozen: bool, clock_floor: u64, membership: Mark, cores: [Mark; 16],
}

fn bad() -> io::Error { io::Error::other("unsafe reconciliation checkpoint") }
fn storage<T>(r: Result<T, crate::v4_address::StoreError>) -> io::Result<T> { r.map_err(|_| bad()) }
fn side(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_os_string(); s.push(suffix); s.into()
}
fn options(create: bool) -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true).write(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    if create { o.create_new(true); }
    o
}
fn checked_path(p: &Path, owner: u32) -> io::Result<PathBuf> {
    if !p.is_absolute() || p.file_name().is_none() { return Err(bad()); }
    let parent = p.parent().ok_or_else(bad)?;
    let mut cursor = PathBuf::new();
    for c in parent.components() {
        if !matches!(c, Component::RootDir | Component::Normal(_)) { return Err(bad()); }
        cursor.push(c.as_os_str());
        let m = fs::symlink_metadata(&cursor)?;
        if !m.is_dir() || m.file_type().is_symlink()
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
        { return Err(bad()); }
    }
    let parent = fs::canonicalize(parent)?;
    let m = fs::metadata(&parent)?;
    if m.uid() != owner || m.mode() & 0o077 != 0 { return Err(bad()); }
    Ok(parent.join(p.file_name().ok_or_else(bad)?))
}
fn check_file(p: &Path, f: &File, owner: u32) -> io::Result<()> {
    let a = fs::symlink_metadata(p)?; let b = f.metadata()?;
    if !a.is_file() || !b.is_file() || a.file_type().is_symlink()
        || a.dev() != b.dev() || a.ino() != b.ino()
        || a.nlink() != 1 || b.nlink() != 1 || b.uid() != owner
        || b.mode() & 0o7777 != 0o600 { return Err(bad()); }
    Ok(())
}
fn read(p: &Path, owner: u32) -> io::Result<Vec<u8>> {
    let mut f = options(false).open(p)?; check_file(p, &f, owner)?;
    if f.metadata()?.len() != SIZE as u64 { return Err(bad()); }
    let mut b = Vec::with_capacity(SIZE); (&mut f).take(SIZE as u64 + 1).read_to_end(&mut b)?;
    if b.len() != SIZE { return Err(bad()); } Ok(b)
}
fn stage(p: &Path, owner: u32, bytes: &[u8]) -> io::Result<()> {
    let mut f = options(true).open(p)?; check_file(p, &f, owner)?;
    f.write_all(bytes)?; f.sync_all()
}
fn sync_parent(p: &Path) -> io::Result<()> { File::open(p.parent().ok_or_else(bad)?)?.sync_all() }
fn absent(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) { Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()), _ => Err(bad()) }
}
fn encode(i: &Image) -> Vec<u8> {
    let mut b = Vec::with_capacity(SIZE); b.extend_from_slice(MAGIC);
    b.extend_from_slice(&i.revision.to_be_bytes()); b.extend_from_slice(&i.net);
    b.extend_from_slice(&i.root); b.extend_from_slice(&i.policy); b.push(u8::from(i.frozen));
    b.extend_from_slice(&i.clock_floor.to_be_bytes());
    for m in std::iter::once(&i.membership).chain(i.cores.iter()) {
        b.extend_from_slice(&m.seq.to_be_bytes()); b.extend_from_slice(&m.digest);
    } b
}
fn decode(b: &[u8]) -> io::Result<Image> {
    if b.len() != SIZE || &b[..8] != MAGIC { return Err(bad()); }
    let mut pos = 8;
    fn take<const N: usize>(b: &[u8], p: &mut usize) -> io::Result<[u8; N]> {
        let end = p.checked_add(N).ok_or_else(bad)?;
        let r = b.get(*p..end).ok_or_else(bad)?.try_into().map_err(|_| bad())?;
        *p = end; Ok(r)
    }
    let revision = u64::from_be_bytes(take(b, &mut pos)?);
    let net = take(b, &mut pos)?; let root = take(b, &mut pos)?; let policy = take(b, &mut pos)?;
    let frozen = match take::<1>(b, &mut pos)?[0] { 0 => false, 1 => true, _ => return Err(bad()) };
    let clock_floor = u64::from_be_bytes(take(b, &mut pos)?);
    if clock_floor == 0 || clock_floor > crate::v4_core_trust::MAX_TRUSTED_TIME_US { return Err(bad()); }
    let mut marks = [Mark::EMPTY; 17];
    for m in &mut marks {
        m.seq = u64::from_be_bytes(take(b, &mut pos)?); m.digest = take(b, &mut pos)?;
        if (m.seq == 0) != (m.digest == [0; 32]) { return Err(bad()); }
    }
    if revision == 0 || net == [0; 16] || root == [0; 32] || policy == [0; 32] { return Err(bad()); }
    let mut cores = [Mark::EMPTY; 16]; cores.copy_from_slice(&marks[1..]);
    Ok(Image { revision, net, root, policy, frozen, clock_floor, membership: marks[0], cores })
}
fn image_head(b: &[u8]) -> io::Result<Head> {
    let i = decode(b)?; Ok(Head { sequence: i.revision, digest: sha256(b) })
}
fn bound(i: &Image, p: &VerifiedNetworkContext) -> bool {
    i.net == p.net_id() && i.root == p.root_key_fingerprint() && i.policy == p.policy_digest()
}

/// The lock and checkpoint fence must remain held through the caller's gate
/// decision and publication. An error leaves the gate closed; after any storage
/// uncertainty discard this object and recover with `open`.
pub struct ReconcileCheckpoint<C: Checkpoint> {
    path: PathBuf, staging: PathBuf, lock_path: PathBuf, lock: File, owner: u32,
    anchor: C, head: Head, image: Image, poisoned: bool,
}
impl<C: Checkpoint> ReconcileCheckpoint<C> {
    /// Explicit, one-time provisioning. Requires a new empty anchor and paths.
    /// Failure may leave durable remnants; do not retry as a fresh install.
    pub fn create(path: &Path, owner: u32, policy: &VerifiedNetworkContext, mut anchor: C,
        trusted_now: u64) -> io::Result<Self> {
        if trusted_now == 0 || trusted_now > crate::v4_core_trust::MAX_TRUSTED_TIME_US { return Err(bad()); }
        let path = checked_path(path, owner)?;
        if storage(anchor.current())?.is_some() { return Err(bad()); }
        let lock_path = side(&path, ".lock"); let staging = side(&path, ".staging");
        absent(&path)?; absent(&staging)?;
        let lock = options(true).open(&lock_path)?; check_file(&lock_path, &lock, owner)?;
        lock.try_lock().map_err(|_| bad())?; lock.sync_all()?; sync_parent(&path)?;
        let image = Image { revision: 1, net: policy.net_id(), root: policy.root_key_fingerprint(),
            policy: policy.policy_digest(), frozen: false, clock_floor: trusted_now,
            membership: Mark::EMPTY, cores: [Mark::EMPTY; 16] };
        let bytes = encode(&image); let head = image_head(&bytes)?;
        stage(&staging, owner, &bytes)?; sync_parent(&path)?;
        storage(anchor.compare_advance(None, head))?;
        stage(&path, owner, &bytes)?; sync_parent(&path)?;
        fs::remove_file(&staging)?; sync_parent(&path)?;
        if storage(anchor.current())? != Some(head) { return Err(bad()); }
        Ok(Self { path, staging, lock_path, lock, owner, anchor, head, image, poisoned: false })
    }
    /// Reopen only provisioned state. Recover only the exact fsynced staged
    /// image already committed by the independent anchor. Unknown or pre-CAS
    /// staging is ambiguous and fails closed.
    pub fn open(path: &Path, owner: u32, policy: &VerifiedNetworkContext, mut anchor: C) -> io::Result<Self> {
        let path = checked_path(path, owner)?;
        let lock_path = side(&path, ".lock"); let staging = side(&path, ".staging");
        let lock = options(false).open(&lock_path)?; check_file(&lock_path, &lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        let head = storage(anchor.current())?.ok_or_else(bad)?;
        let get = |p: &Path| -> io::Result<Option<Vec<u8>>> {
            match fs::symlink_metadata(p) {
                Ok(_) => Ok(Some(read(p, owner)?)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        let main = get(&path)?; let pending = get(&staging)?;
        let main_match = main.as_ref().is_some_and(|v| image_head(v).ok() == Some(head));
        let pending_match = pending.as_ref().is_some_and(|v| image_head(v).ok() == Some(head));
        if pending_match && !main_match {
            if let Some(old) = &main {
                if image_head(old)?.sequence.checked_add(1) != Some(head.sequence) { return Err(bad()); }
            } else if head.sequence != 1 { return Err(bad()); }
            fs::rename(&staging, &path)?; sync_parent(&path)?;
        } else if main_match && pending.is_none() {
        } else if main_match && pending_match && head.sequence == 1 {
            fs::remove_file(&staging)?; sync_parent(&path)?;
        } else { return Err(bad()); }
        let bytes = read(&path, owner)?; let image = decode(&bytes)?;
        if image_head(&bytes)? != head || !bound(&image, policy) || storage(anchor.current())? != Some(head) { return Err(bad()); }
        Ok(Self { path, staging, lock_path, lock, owner, anchor, head, image, poisoned: false })
    }
    fn validate(&mut self) -> io::Result<()> {
        if self.poisoned { return Err(bad()); }
        let result = (|| {
            let current_lock = options(false).open(&self.lock_path)?;
            check_file(&self.lock_path, &current_lock, self.owner)?;
            let a = self.lock.metadata()?; let b = current_lock.metadata()?;
            if a.dev() != b.dev() || a.ino() != b.ino() { return Err(bad()); }
            absent(&self.staging)?;
            if image_head(&read(&self.path, self.owner)?)? != self.head
                || storage(self.anchor.current())? != Some(self.head) { return Err(bad()); }
            Ok(())
        })();
        if result.is_err() { self.poisoned = true; } result
    }
    fn commit(&mut self, mut next: Image) -> io::Result<()> {
        let result = (|| {
            self.validate()?;
            next.revision = self.head.sequence.checked_add(1).ok_or_else(bad)?;
            let bytes = encode(&next); let new_head = image_head(&bytes)?;
            stage(&self.staging, self.owner, &bytes)?; sync_parent(&self.path)?;
            let previous = self.head;
            storage(self.anchor.compare_advance(Some(previous), new_head))?;
            fs::rename(&self.staging, &self.path)?; sync_parent(&self.path)?;
            if storage(self.anchor.current())? != Some(new_head) { return Err(bad()); }
            self.head = new_head; self.image = next; self.validate()
        })();
        if result.is_err() { self.poisoned = true; } result
    }
    /// Verify the fence and durably advance the exact membership and every
    /// member's root-verified CoreOperational grant as one atomic image. Grant
    /// generation is compared per Core even across removal/re-addition. Every
    /// member must have exactly one grant; extra/duplicate grants are rejected.
    /// Equal versions with different contents durably freeze this store. A
    /// stale candidate is rejected without changing state. Identical input is
    /// idempotent. This is not a revocation-status or admission proof.
    ///
    /// `now` must be supplied by the trusted clock. Every successful distinct
    /// observation durably advances the UTC floor with membership/grants, so a
    /// later restart cannot accept an earlier time. The independent anchor still
    /// determines whether whole-storage rollback is detectable. Recheck the fence
    /// at the publication boundary and serialize status, policy, membership and
    /// gate changes with the caller's runtime owner.
    pub fn observe(
        &mut self, policy: &VerifiedNetworkContext, membership: &VerifiedMembership,
        grants: &[&VerifiedIssuerAuthorization], now: u64,
    ) -> io::Result<()> {
        self.validate()?;
        if self.image.frozen || !bound(&self.image, policy)
            || now < self.image.clock_floor || now > crate::v4_core_trust::MAX_TRUSTED_TIME_US
            || membership.check_current(policy, now).is_err() { return Err(bad()); }
        let body = membership.body();
        if grants.len() != body.members.len() { return Err(bad()); }
        let mut offered = [None; 16];
        for grant in grants {
            let r = grant.issuer_record();
            let core = match r.authority { Authority::CoreOperationalKey { core_id } if (1..=16).contains(&core_id) => core_id, _ => return Err(bad()) };
            let index = usize::from(core - 1);
            let (start, end) = grant.validity();
            if grant.net_id() != policy.net_id() || grant.root_fingerprint() != policy.root_key_fingerprint()
                || r.scope != IssuerScope::default() || r.mldsa_parameter_set != MldsaParameterSet::Mldsa65
                || r.issuer_generation == 0 || now < start || now >= end
                || !body.members.iter().any(|m| m.core == core) || offered[index].is_some() { return Err(bad()); }
            let digest = grant_digest(grant);
            if digest == [0; 32] { return Err(bad()); }
            offered[index] = Some(Mark { seq: r.issuer_generation, digest });
        }
        if body.members.iter().any(|m| offered[usize::from(m.core - 1)].is_none()) { return Err(bad()); }
        let member = Mark { seq: body.seq, digest: membership.hash() };
        if member.seq == 0 || member.digest == [0; 32] { return Err(bad()); }
        let mut conflict = false; let mut stale = false;
        let mut compare = |old: Mark, new: Mark| {
            stale |= new.seq < old.seq;
            conflict |= old.seq != 0 && new.seq == old.seq && new.digest != old.digest;
        };
        compare(self.image.membership, member);
        for (old, new) in self.image.cores.iter().zip(offered.iter()) {
            if let Some(new) = new { compare(*old, *new); }
        }
        if conflict {
            let mut next = self.image.clone(); next.frozen = true;
            self.commit(next)?; return Err(bad());
        }
        if stale { return Err(bad()); }
        let mut next = self.image.clone(); next.membership = member; next.clock_floor = now;
        for (old, new) in next.cores.iter_mut().zip(offered) {
            if let Some(new) = new { *old = new; }
        }
        if next != self.image { self.commit(next)?; }
        Ok(())
    }
    /// Revalidate the exclusive ownership, state image and anchor. Call while
    /// holding the runtime gate lock immediately before using a previous observe.
    pub fn verify_fence(&mut self) -> io::Result<()> {
        self.validate()?;
        if self.image.frozen || self.image.membership.seq == 0 { return Err(bad()); }
        Ok(())
    }
}

/// ReconcileCheckpoint itself remains an independent monotonic image store
/// while still delegating the actual durable CAS to its inner anchor.
impl<C: Checkpoint> Checkpoint for ReconcileCheckpoint<C> {
    fn owner_fencing_token(&mut self) -> Result<u64, StoreError> {
        self.anchor.owner_fencing_token()
    }
    fn current(&mut self) -> Result<Option<Head>, StoreError> {
        self.validate().map(|_| Some(self.head)).map_err(|_| StoreError)
    }
    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
        let fencing_token = self.anchor.owner_fencing_token()?;
        self.compare_advance_fenced(fencing_token, old, new)
    }
    fn compare_advance_fenced(
        &mut self,
        fencing_token: u64,
        old: Option<Head>,
        new: Head,
    ) -> Result<(), StoreError> {
        self.validate().map_err(|_| StoreError)?;
        if Some(self.head) != old
            || new.sequence == 0
            || old.is_some_and(|prior| new.sequence <= prior.sequence)
        {
            return Err(StoreError);
        }
        self.anchor.compare_advance_fenced(fencing_token, old, new)
    }
}

// Domain-separated digest of every trust-bearing field retained by the opaque
// root-verification token. Length prefixes prevent ambiguous concatenation.
pub(crate) fn grant_digest(g: &VerifiedIssuerAuthorization) -> [u8; 32] {
    let r = g.issuer_record();
    let mut b = b"BOREAS-RECONCILE-CHECKPOINT-CORE-GRANT\0\x01".to_vec();
    b.extend_from_slice(&g.net_id()); b.extend_from_slice(&g.root_fingerprint());
    let core = match r.authority { Authority::CoreOperationalKey { core_id } => core_id, _ => 0 };
    b.push(core); b.extend_from_slice(&r.issuer_generation.to_be_bytes());
    b.push(match r.mldsa_parameter_set { MldsaParameterSet::Mldsa65 => 65, MldsaParameterSet::Mldsa87 => 87 });
    b.extend_from_slice(&g.validity().0.to_be_bytes()); b.extend_from_slice(&g.validity().1.to_be_bytes());
    for field in [&r.issuer_key_id, &r.ed25519_public_key_der, &r.mldsa_public_key_der] {
        b.extend_from_slice(&(field.len() as u64).to_be_bytes()); b.extend_from_slice(field);
    }
    sha256(&b)
}

#[cfg(test)]
#[path = "v4_reconcile_checkpoint_tests.rs"]
mod tests;
