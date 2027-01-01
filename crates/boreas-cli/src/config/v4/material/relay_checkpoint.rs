//! Durable anti-rollback watermarks for Core relay grants (Linux).
//!
//! `boreas_pki::v4_core_relay::RelayHeads` is in-memory only. This module
//! persists the same (sequence, hash) heads per ordered Core pair behind the
//! existing `LocalCheckpoint`-style discipline (modelled on
//! `v4_reconcile_checkpoint`): 0600 files, `O_NOFOLLOW`, owner/nlink checks,
//! 0700 parent chain, staging-file fsync + atomic rename + parent fsync, and
//! an independent anchor CAS committed *before* the rename. Absence or
//! corruption is never treated as first use by `open`.
//!
//! The image is bound permanently to one (net, root fingerprint,
//! policy digest); `create`/`open` take the `VerifiedNetworkContext`
//! and refuse any other binding. It records watermarks only — every
//! use must still supply a freshly root-verified `VerifiedCoreRelayGrant` plus current membership,
//! directory and revocation state. Local files cannot detect whole-disk
//! rollback or fence a second host; multi-host deployments need a remote
//! linearizable anchor behind the same `Checkpoint` trait.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

use boreas_pki::v4_address_store::{Checkpoint, Head};
use boreas_pki::v4_core_relay::VerifiedCoreRelayGrant;
use boreas_pki::VerifiedNetworkContext;
use openssl::sha::sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"BRRL\0\0\0\x01";
/// Header: magic(8) revision(8) frozen(1) net(16) root_fp(32) policy_digest(32).
const HEADER: usize = 97;
/// Pair slots: local 1..=16 x peer 1..=16, each (sequence u64, hash 32B).
const PAIRS: usize = 16 * 16;
const PAIR_BYTES: usize = 8 + 32;
const SIZE: usize = HEADER + PAIRS * PAIR_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    seq: u64,
    digest: [u8; 32],
}
impl Mark {
    const EMPTY: Self = Self { seq: 0, digest: [0; 32] };
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Image {
    revision: u64,
    frozen: bool,
    net: [u8; 16],
    root_fp: [u8; 32],
    policy_digest: [u8; 32],
    heads: [Mark; PAIRS],
}

fn bad() -> io::Error {
    io::Error::other("unsafe relay checkpoint")
}
fn storage<T>(r: Result<T, boreas_pki::v4_address::StoreError>) -> io::Result<T> {
    r.map_err(|_| bad())
}
fn side(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_os_string();
    s.push(suffix);
    s.into()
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
fn checked_path(p: &Path, owner: u32) -> io::Result<PathBuf> {
    if !p.is_absolute() || p.file_name().is_none() {
        return Err(bad());
    }
    let parent = p.parent().ok_or_else(bad)?;
    let mut cursor = PathBuf::new();
    for c in parent.components() {
        if !matches!(c, Component::RootDir | Component::Normal(_)) {
            return Err(bad());
        }
        cursor.push(c.as_os_str());
        let m = fs::symlink_metadata(&cursor)?;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
        {
            return Err(bad());
        }
    }
    let parent = fs::canonicalize(parent)?;
    let m = fs::metadata(&parent)?;
    if m.uid() != owner || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    Ok(parent.join(p.file_name().ok_or_else(bad)?))
}
fn check_file(p: &Path, f: &File, owner: u32) -> io::Result<()> {
    let a = fs::symlink_metadata(p)?;
    let b = f.metadata()?;
    if !a.is_file()
        || !b.is_file()
        || a.file_type().is_symlink()
        || a.dev() != b.dev()
        || a.ino() != b.ino()
        || a.nlink() != 1
        || b.nlink() != 1
        || b.uid() != owner
        || b.mode() & 0o7777 != 0o600
    {
        return Err(bad());
    }
    Ok(())
}
fn read(p: &Path, owner: u32) -> io::Result<Vec<u8>> {
    let mut f = options(false).open(p)?;
    check_file(p, &f, owner)?;
    if f.metadata()?.len() != SIZE as u64 {
        return Err(bad());
    }
    let mut b = Vec::with_capacity(SIZE);
    (&mut f).take(SIZE as u64 + 1).read_to_end(&mut b)?;
    if b.len() != SIZE {
        return Err(bad());
    }
    Ok(b)
}
fn stage(p: &Path, owner: u32, bytes: &[u8]) -> io::Result<()> {
    let mut f = options(true).open(p)?;
    check_file(p, &f, owner)?;
    f.write_all(bytes)?;
    f.sync_all()
}
fn sync_parent(p: &Path) -> io::Result<()> {
    File::open(p.parent().ok_or_else(bad)?)?.sync_all()
}
fn absent(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(bad()),
    }
}
fn encode(i: &Image) -> Vec<u8> {
    let mut b = Vec::with_capacity(SIZE);
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&i.revision.to_be_bytes());
    b.push(u8::from(i.frozen));
    b.extend_from_slice(&i.net);
    b.extend_from_slice(&i.root_fp);
    b.extend_from_slice(&i.policy_digest);
    for m in &i.heads {
        b.extend_from_slice(&m.seq.to_be_bytes());
        b.extend_from_slice(&m.digest);
    }
    b
}
fn decode(b: &[u8]) -> io::Result<Image> {
    if b.len() != SIZE || &b[..8] != MAGIC {
        return Err(bad());
    }
    let revision = u64::from_be_bytes(b[8..16].try_into().map_err(|_| bad())?);
    let frozen = match b[16] {
        0 => false,
        1 => true,
        _ => return Err(bad()),
    };
    if revision == 0 {
        return Err(bad());
    }
    let mut net = [0u8; 16];
    net.copy_from_slice(&b[17..33]);
    let mut root_fp = [0u8; 32];
    root_fp.copy_from_slice(&b[33..65]);
    let mut policy_digest = [0u8; 32];
    policy_digest.copy_from_slice(&b[65..97]);
    if net == [0; 16] || root_fp == [0; 32] || policy_digest == [0; 32] {
        return Err(bad());
    }
    let mut heads = [Mark::EMPTY; PAIRS];
    let mut pos = HEADER;
    for m in &mut heads {
        m.seq = u64::from_be_bytes(b[pos..pos + 8].try_into().map_err(|_| bad())?);
        pos += 8;
        m.digest.copy_from_slice(&b[pos..pos + 32]);
        pos += 32;
        if (m.seq == 0) != (m.digest == [0; 32]) {
            return Err(bad());
        }
    }
    Ok(Image {
        revision,
        frozen,
        net,
        root_fp,
        policy_digest,
        heads,
    })
}
fn pair_index(local: u8, peer: u8) -> Option<usize> {
    if (1..=16).contains(&local) && (1..=16).contains(&peer) {
        Some(usize::from(local - 1) * 16 + usize::from(peer - 1))
    } else {
        None
    }
}
fn bound(i: &Image, policy: &VerifiedNetworkContext) -> bool {
    i.net == policy.net_id()
        && i.root_fp == policy.root_key_fingerprint()
        && i.policy_digest == policy.policy_digest()
}
fn image_head(b: &[u8]) -> io::Result<Head> {
    let i = decode(b)?;
    Ok(Head {
        sequence: i.revision,
        digest: sha256(b),
    })
}

/// Durable relay-head store. The lock and anchor fence stay held for the
/// lifetime of this object; any storage uncertainty poisons it (fail closed)
/// and the caller must discard and reopen.
pub struct RelayCheckpoint<C: Checkpoint> {
    path: PathBuf,
    staging: PathBuf,
    lock_path: PathBuf,
    lock: File,
    owner: u32,
    anchor: C,
    head: Head,
    image: Image,
    poisoned: bool,
}

impl<C: Checkpoint> RelayCheckpoint<C> {
    /// Explicit one-time provisioning next to an *empty* anchor.
    /// Failure may leave durable remnants; never retry as a fresh install.
    pub fn create(path: &Path, owner: u32, policy: &VerifiedNetworkContext, mut anchor: C) -> io::Result<Self> {
        let path = checked_path(path, owner)?;
        if storage(anchor.current())?.is_some() {
            return Err(bad());
        }
        let lock_path = side(&path, ".lock");
        let staging = side(&path, ".staging");
        absent(&path)?;
        absent(&staging)?;
        let lock = options(true).open(&lock_path)?;
        check_file(&lock_path, &lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        lock.sync_all()?;
        sync_parent(&path)?;
        let image = Image {
            revision: 1,
            frozen: false,
            net: policy.net_id(),
            root_fp: policy.root_key_fingerprint(),
            policy_digest: policy.policy_digest(),
            heads: [Mark::EMPTY; PAIRS],
        };
        let bytes = encode(&image);
        let head = image_head(&bytes)?;
        stage(&staging, owner, &bytes)?;
        sync_parent(&path)?;
        storage(anchor.compare_advance(None, head))?;
        stage(&path, owner, &bytes)?;
        sync_parent(&path)?;
        fs::remove_file(&staging)?;
        sync_parent(&path)?;
        if storage(anchor.current())? != Some(head) {
            return Err(bad());
        }
        Ok(Self {
            path,
            staging,
            lock_path,
            lock,
            owner,
            anchor,
            head,
            image,
            poisoned: false,
        })
    }

    /// Reopen only provisioned state. Recovers only the exact fsynced staged
    /// image already committed by the anchor; anything else fails closed.
    pub fn open(path: &Path, owner: u32, policy: &VerifiedNetworkContext, mut anchor: C) -> io::Result<Self> {
        let path = checked_path(path, owner)?;
        let lock_path = side(&path, ".lock");
        let staging = side(&path, ".staging");
        let lock = options(false).open(&lock_path)?;
        check_file(&lock_path, &lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        let head = storage(anchor.current())?.ok_or_else(bad)?;
        let get = |p: &Path| -> io::Result<Option<Vec<u8>>> {
            match fs::symlink_metadata(p) {
                Ok(_) => Ok(Some(read(p, owner)?)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        let main = get(&path)?;
        let pending = get(&staging)?;
        let main_match = main.as_ref().is_some_and(|v| image_head(v).ok() == Some(head));
        let pending_match = pending.as_ref().is_some_and(|v| image_head(v).ok() == Some(head));
        if pending_match && !main_match {
            if let Some(old) = &main {
                if image_head(old)?.sequence.checked_add(1) != Some(head.sequence) {
                    return Err(bad());
                }
            } else if head.sequence != 1 {
                return Err(bad());
            }
            fs::rename(&staging, &path)?;
            sync_parent(&path)?;
        } else if main_match && pending.is_none() {
        } else if main_match && pending_match && head.sequence == 1 {
            fs::remove_file(&staging)?;
            sync_parent(&path)?;
        } else {
            return Err(bad());
        }
        let bytes = read(&path, owner)?;
        let image = decode(&bytes)?;
        if image_head(&bytes)? != head || !bound(&image, policy) || storage(anchor.current())? != Some(head) {
            return Err(bad());
        }
        Ok(Self {
            path,
            staging,
            lock_path,
            lock,
            owner,
            anchor,
            head,
            image,
            poisoned: false,
        })
    }

    fn validate(&mut self) -> io::Result<()> {
        if self.poisoned {
            return Err(bad());
        }
        let result = (|| {
            let current_lock = options(false).open(&self.lock_path)?;
            check_file(&self.lock_path, &current_lock, self.owner)?;
            let a = self.lock.metadata()?;
            let b = current_lock.metadata()?;
            if a.dev() != b.dev() || a.ino() != b.ino() {
                return Err(bad());
            }
            absent(&self.staging)?;
            if image_head(&read(&self.path, self.owner)?)? != self.head
                || storage(self.anchor.current())? != Some(self.head)
            {
                return Err(bad());
            }
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn commit(&mut self, mut next: Image) -> io::Result<()> {
        let result = (|| {
            self.validate()?;
            next.revision = self.head.sequence.checked_add(1).ok_or_else(bad)?;
            let bytes = encode(&next);
            let new_head = image_head(&bytes)?;
            stage(&self.staging, self.owner, &bytes)?;
            sync_parent(&self.path)?;
            let previous = self.head;
            storage(self.anchor.compare_advance(Some(previous), new_head))?;
            fs::rename(&self.staging, &self.path)?;
            sync_parent(&self.path)?;
            if storage(self.anchor.current())? != Some(new_head) {
                return Err(bad());
            }
            self.head = new_head;
            self.image = next;
            self.validate()
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    /// Durably record a verified grant's head. Lower sequences are rejected
    /// (rollback), same sequence with a different hash freezes the store
    /// (equivocation) and is rejected, identical re-observation is a no-op.
    pub fn observe(&mut self, grant: &VerifiedCoreRelayGrant) -> io::Result<()> {
        self.validate()?;
        if self.image.frozen {
            return Err(bad());
        }
        let body = grant.body();
        // ForeignNetwork guard: a verified grant for another net/policy/
        // root must never write heads into this bound store.
        if body.net != self.image.net
            || body.policy_digest != self.image.policy_digest
            || grant.root_fingerprint() != self.image.root_fp
        {
            return Err(bad());
        }
        let index = pair_index(body.local_core, body.peer_core).ok_or_else(bad)?;
        let old = self.image.heads[index];
        let new = Mark {
            seq: body.sequence,
            digest: grant.hash(),
        };
        if old.seq != 0 {
            if new.seq < old.seq {
                return Err(bad());
            }
            if new.seq == old.seq && new.digest != old.digest {
                let mut frozen = self.image.clone();
                frozen.frozen = true;
                self.commit(frozen)?;
                return Err(bad());
            }
            if new == old {
                return Ok(());
            }
        }
        let mut next = self.image.clone();
        next.heads[index] = new;
        if next != self.image {
            self.commit(next)?;
        }
        Ok(())
    }

    /// Recorded head (sequence, grant hash) for one ordered pair, if any.
    /// READ-ONLY snapshot: it does not revalidate lock/anchor/image and
    /// must never be used alone as an authority decision. Enforcement is
    /// `observe` (validates before commit); per-packet gating must call
    /// the mutable `verify_fence` under the same owner lock first.
    pub fn head(&self, local: u8, peer: u8) -> Option<(u64, [u8; 32])> {
        let index = pair_index(local, peer)?;
        let mark = self.image.heads[index];
        if mark.seq == 0 {
            None
        } else {
            Some((mark.seq, mark.digest))
        }
    }

    /// Read-only: true when the in-memory image holds any head. Not a
    /// freshness proof — call `verify_fence` before relying on it.
    pub fn has_heads(&self) -> bool {
        self.image.heads.iter().any(|m| m.seq != 0)
    }

    /// Revalidate lock, image and anchor. Call while holding the runtime
    /// gate immediately before a relay decision that relied on `observe`.
    pub fn verify_fence(&mut self) -> io::Result<()> {
        self.validate()?;
        if self.image.frozen {
            return Err(bad());
        }
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use boreas_pki::v4_address_store::LocalCheckpoint;
    use boreas_pki::v4_core_relay::{CoreRelayGrant, DOMAIN as RELAY_DOMAIN, verify as verify_relay};
    use boreas_pki::{NetworkRootPin, verify_network_policy};
    use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
    use openssl::{
        pkey::{KeyType, PKey, Private},
        sign::Signer,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn sign(k: &PKey<Private>, msg: &[u8]) -> Vec<u8> {
        Signer::new_without_digest(k).unwrap().sign_oneshot_to_vec(msg).unwrap()
    }

    fn fixture() -> (PKey<Private>, PKey<Private>, NetworkRootPin, VerifiedNetworkContextForTest) {
        use std::sync::OnceLock;
        static CACHE: OnceLock<(PKey<Private>, PKey<Private>)> = OnceLock::new();
        // ML-DSA-only migration: `ed` slot now holds the same ML-DSA-65
        // key (kept for source-shape compatibility); production reads pq.
        let (ed, pq) = CACHE.get_or_init(|| {
            let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).unwrap();
            (pq.clone(), pq)
        }).clone();
        let net = [3; 16];
        let pin = NetworkRootPin::provisioned(
            net,
            MldsaParameterSet::Mldsa65,
            pq.public_key_to_der().unwrap(),
        )
        .unwrap();
        let candidate = NetworkPolicyCandidate {
            net_id: net,
            root_key_fingerprint: pin.fingerprint().unwrap(),
            overlay_base: [10, 20, 0, 0],
            version: boreas_proto::network_policy::SCHEMA_VERSION,
            seq: 1,
            issued_at: 10,
            expires: 1000,
        };
        let policy_raw = candidate.encode_tbs().unwrap();
        let m = NetworkPolicyCandidate::signature_input(&policy_raw).unwrap();
        let policy = verify_network_policy(&policy_raw, &sign(&pq, &m), &pin, net, 15)
            .unwrap()
            .require_default_runtime()
            .unwrap();
        (ed, pq, pin, policy)
    }
    type VerifiedNetworkContextForTest = boreas_pki::VerifiedNetworkContext;

    fn grant(policy_digest: [u8; 32], sequence: u64) -> VerifiedCoreRelayGrant {
        let (_ed, pq, pin, policy) = fixture();
        let g = CoreRelayGrant {
            net: [3; 16],
            policy_digest,
            local_core: 1,
            peer_core: 2,
            local_generation: 3,
            peer_generation: 4,
            local_spki: [0x11; 32],
            peer_spki: [0x22; 32],
            auth_epoch: 1,
            policy_epoch: 1,
            local_allocator_epoch: 1,
            peer_allocator_epoch: 1,
            local_first: 0x0a14_0101,
            local_last: 0x0a14_0104,
            peer_first: 0x0a14_0201,
            peer_last: 0x0a14_0204,
            sequence,
            not_before: 10,
            expires: 100,
        };
        let raw = g.encode().unwrap();
        let mut msg = RELAY_DOMAIN.to_vec();
        msg.extend_from_slice(&raw);
        verify_relay(&raw, &sign(&pq, &msg), &pin, &policy, 50).unwrap()
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("boreas-relayckpt-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn durable_heads_survive_reopen_and_reject_rollback() {
        let dir = tmpdir("reopen");
        let owner = fs::metadata(&dir).unwrap().uid();
        let anchor_path = dir.join("relay.anchor");
        let path = dir.join("relay.checkpoint");
        let anchor = LocalCheckpoint::create(&anchor_path, owner).unwrap();
        let (_ed, _pq, _pin, policy) = fixture();
        let mut store = RelayCheckpoint::create(&path, owner, &policy, anchor).unwrap();
        assert!(!store.has_heads());
        let g7 = grant(policy.policy_digest(), 7);
        store.observe(&g7).unwrap();
        assert_eq!(store.head(1, 2), Some((7, g7.hash())));
        // idempotent re-observe
        store.observe(&g7).unwrap();
        // rollback seq 6 rejected, durable head unchanged
        let g6 = grant(policy.policy_digest(), 6);
        assert!(store.observe(&g6).is_err());
        assert_eq!(store.head(1, 2), Some((7, g7.hash())));
        drop(store);
        // reopen from disk: head persisted
        let anchor2 = LocalCheckpoint::open(&anchor_path, owner).unwrap();
        let mut reopened = RelayCheckpoint::open(&path, owner, &policy, anchor2).unwrap();
        assert_eq!(reopened.head(1, 2), Some((7, g7.hash())));
        assert!(reopened.observe(&g6).is_err());
        let g8 = grant(policy.policy_digest(), 8);
        reopened.observe(&g8).unwrap();
        assert_eq!(reopened.head(1, 2), Some((8, g8.hash())));
        // file perms are exactly 0600
        let mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn observe_rejects_foreign_grant_and_keeps_head() {
        let dir = tmpdir("foreign");
        let owner = fs::metadata(&dir).unwrap().uid();
        let (_ed, _pq, _pin, policy_a) = fixture();
        // Foreign root+policy, same net/policy validity shape, validly signed.
        let pq2_pre = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[20; 32]).unwrap();
        let _ed2 = pq2_pre.clone();
        let pq2 = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[21; 32]).unwrap();
        let pin2 = NetworkRootPin::provisioned([3; 16], MldsaParameterSet::Mldsa65, pq2.public_key_to_der().unwrap()).unwrap();
        let cand2 = NetworkPolicyCandidate { net_id: [3; 16], root_key_fingerprint: pin2.fingerprint().unwrap(), overlay_base: [10, 20, 0, 0], version: boreas_proto::network_policy::SCHEMA_VERSION, seq: 1, issued_at: 10, expires: 1000 };
        let raw2 = cand2.encode_tbs().unwrap();
        let m2 = NetworkPolicyCandidate::signature_input(&raw2).unwrap();
        let policy_b = verify_network_policy(&raw2, &sign(&pq2, &m2), &pin2, [3; 16], 15).unwrap().require_default_runtime().unwrap();
        // Foreign grant verified under foreign root/policy.
        let g = CoreRelayGrant {
            net: [3; 16], policy_digest: policy_b.policy_digest(),
            local_core: 1, peer_core: 2, local_generation: 3, peer_generation: 4,
            local_spki: [0x11; 32], peer_spki: [0x22; 32],
            auth_epoch: 1, policy_epoch: 1, local_allocator_epoch: 1, peer_allocator_epoch: 1,
            local_first: 0x0a14_0101, local_last: 0x0a14_0104,
            peer_first: 0x0a14_0201, peer_last: 0x0a14_0204,
            sequence: 9, not_before: 10, expires: 100,
        };
        let raw = g.encode().unwrap();
        let mut msg = RELAY_DOMAIN.to_vec(); msg.extend_from_slice(&raw);
        let foreign = verify_relay(&raw, &sign(&pq2, &msg), &pin2, &policy_b, 50).unwrap();
        let anchor_path = dir.join("relay.anchor");
        let path = dir.join("relay.checkpoint");
        let anchor = LocalCheckpoint::create(&anchor_path, owner).unwrap();
        let mut store = RelayCheckpoint::create(&path, owner, &policy_a, anchor).unwrap();
        let home = grant(policy_a.policy_digest(), 7);
        store.observe(&home).unwrap();
        assert_eq!(store.head(1, 2), Some((7, home.hash())));
        assert!(store.observe(&foreign).is_err());
        assert_eq!(store.head(1, 2), Some((7, home.hash())), "foreign observe must not move head");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_without_provisioning_fails_closed() {
        let dir = tmpdir("openfail");
        let owner = fs::metadata(&dir).unwrap().uid();
        let anchor_path = dir.join("relay.anchor");
        let anchor = LocalCheckpoint::create(&anchor_path, owner).unwrap();
        // No relay.checkpoint was created: open must refuse, never init.
        let (_e,_q,_p,policy) = fixture();
        assert!(RelayCheckpoint::open(&dir.join("relay.checkpoint"), owner, &policy, anchor).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_bound_to_one_network_refuses_other_network() {
        let dir = tmpdir("crossnet");
        let owner = fs::metadata(&dir).unwrap().uid();
        let (_ed, _pq, _pin, policy_a) = fixture();
        // Foreign policy: different net/root (fresh keys, net [9;16]).
        let pq2_pre = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[20; 32]).unwrap();
        let _ed2 = pq2_pre.clone();
        let pq2 = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[8; 32]).unwrap();
        let pin2 = NetworkRootPin::provisioned([9; 16], MldsaParameterSet::Mldsa65, pq2.public_key_to_der().unwrap()).unwrap();
        let cand2 = NetworkPolicyCandidate { net_id: [9; 16], root_key_fingerprint: pin2.fingerprint().unwrap(), overlay_base: [10, 20, 0, 0], version: boreas_proto::network_policy::SCHEMA_VERSION, seq: 1, issued_at: 10, expires: 1000 };
        let raw2 = cand2.encode_tbs().unwrap();
        let m2 = NetworkPolicyCandidate::signature_input(&raw2).unwrap();
        let policy_b = verify_network_policy(&raw2, &sign(&pq2, &m2), &pin2, [9; 16], 15).unwrap().require_default_runtime().unwrap();
        let anchor_path = dir.join("relay.anchor");
        let path = dir.join("relay.checkpoint");
        let anchor = LocalCheckpoint::create(&anchor_path, owner).unwrap();
        let mut store = RelayCheckpoint::create(&path, owner, &policy_a, anchor).unwrap();
        let g = grant(policy_a.policy_digest(), 7);
        store.observe(&g).unwrap();
        drop(store);
        // Copying this checkpoint into the foreign network must refuse.
        let anchor2 = LocalCheckpoint::open(&anchor_path, owner).unwrap();
        assert!(RelayCheckpoint::open(&path, owner, &policy_b, anchor2).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
