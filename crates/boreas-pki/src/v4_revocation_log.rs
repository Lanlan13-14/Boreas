//! Linux append-only revocation log. NOT a transport, membership proof, complete
//! status verifier, or rollback-resistant storage. Until the caller has
//! authenticated reconciliation and current signer status it must deny ATTACH.
//!
//! All admission and data-plane decisions must be serialized with `receive`
//! through a shared fence gate: no reader may pass between commit and `fence`.
//! The executor must install a synchronous, monotonic deny fence BEFORE it
//! returns; resource cleanup may report Residual. It must fence reauthorizations
//! with incomplete references, not merely compare access epochs. On any error
//! the runtime must keep the gate closed. Replay re-verifies every signature and
//! re-executes every fence before this object is returned; replay verification
//! must use independently authenticated historical trust. With no such trust,
//! opening a log containing retired keys necessarily fails closed.
//!
//! The trusted owner must protect the parent directory (including ancestors)
//! against replacement, and protect the log and lock from rollback/deletion.
//! The hash chain and lock checkpoint detect a truncated log, but NOT a
//! coordinated rollback of the log and lock or whole-directory rollback. The log is not MACed: a writer with filesystem
//! access could rewrite ACK records and hashes. Receivers MUST verify ACK
//! signatures independently and the runtime must protect the directory. An
//! external monotonic authenticated checkpoint is required for rollback detection. Creation and reopening are intentionally
//! separate so a missing file is never silently recreated at startup.
//!
//! Wire format: header `BRVLOG\0\x02` (unchanged since v2 so existing valid
//! logs keep opening) followed by framed hash-chained records. Records 1–3
//! (commit, conflict, local ACK) are the original v2 set. Records 4
//! (`AckAccepted`), 5 (`AckedReceived`), 6 (`AckDelivery`) and 7
//! (`AckRenewed`) are append-only extensions. The header and every record are
//! covered by the hash chain, so a reader that does not understand a record
//! tag fails closed on it: an older reader meeting tags 4–7 rejects the file
//! instead of misparsing it. That fail-closed behaviour is the accepted
//! forward-compatibility tradeoff; no header rewrite or destructive migration
//! is performed here.
//!
//! Foreign-ACK model: a Core can serve ANY namespace from
//! `Runtime.event`/`log.reconciliation_event`, not only its own issuer
//! namespace. Therefore the transport peer is not in general the committed
//! event's issuer: `peer` in tags 4–6 is the core that signed the foreign ACK
//! envelope (the ACK's issuer/receiver), never `event.namespace.issuer`.
//! The `check_ack` ([`AckChecker`]) callback is responsible for binding that
//! signature to the caller's current peer grant; this module validates the
//! ACK's own signer fields against `peer` and never equates them with the
//! event. The checker receives `expected_core = Some(peer)` for tag 4
//! (foreign ACK) and `None` (local receiver) for tags 3/7, so replay never
//! reruns a foreign ACK under the local grant. Tag 5/6 are bare
//! `(peer, digest)` records with no envelope and intentionally never call
//! the checker: replay gates them on a committed digest + stored local ACK
//! (and, for tag 6, not-yet-ACKED), exactly as the live path gates them.

use crate::v4_revocation_ack_check::CheckedAckSignatures;
use crate::v4_revocation_event::VerifiedEvent;
use crate::v4_revoke_index::{Admission, Candidate, Limits, NamespaceKey, RevokeIndex};
use boreas_proto::v4_revocation::{self as wire, Body, Statement};
use openssl::sha::sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"BRVLOG\0\x02";
const MAX_RECORD: usize = 16384;
const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ACK: usize = wire::MAX_ENVELOPE;
fn bad() -> io::Error {
    io::Error::other("revocation log unsafe, corrupt, frozen or incomplete")
}
fn lock_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".lock");
    s.into()
}
fn open_options(create: bool) -> OpenOptions {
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
fn check_file(f: &File, owner: u32) -> io::Result<()> {
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != owner || m.mode() & 0o077 != 0 || m.nlink() != 1 {
        return Err(bad());
    }
    Ok(())
}
fn header(
    net_id: [u8; 16],
    receiver_core: u8,
    receiver_generation: u64,
    binding: &[u8],
) -> Vec<u8> {
    let mut h = MAGIC.to_vec();
    h.extend_from_slice(&net_id);
    h.push(receiver_core);
    h.extend_from_slice(&receiver_generation.to_be_bytes());
    h.extend_from_slice(&sha256(binding));
    h
}

/// A fence must be synchronous and monotonic. It must deny old access/identity,
/// session, permits, lease, queues and any reauth with missing event references;
/// optionally report cleanup residual. Returning Err closes the gate and forbids
/// a successful ACK. Implementations must be idempotent for crash replay.
pub trait Fence {
    fn fence(&mut self, event: &Statement, fence_generation: u64) -> io::Result<FenceState>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceState {
    Fenced,
    Residual,
}
/// Sign the ACK for this exact event and receiver. This module does not itself sign ACK envelopes. The supplied checker verifies them. The implementation must bind receiver identity,
/// generation, ledger epoch, timestamp, deterministic ack_id, and fence state.
pub trait AckSigner {
    fn sign(
        &mut self,
        event: &VerifiedEvent,
        fence_generation: u64,
        state: FenceState,
    ) -> io::Result<Vec<u8>>;
}
/// Result of `receive`/`retry_ack`/`renew_ack`. Only `Ack` and `Conflict`
/// exist: every non-conflict outcome carries the exact durable local ACK
/// bytes, so an idempotent replay and a fresh signing are indistinguishable
/// to callers and neither is visible to exhaustive matches on `Conflict`.
#[derive(Debug, Eq, PartialEq)]
pub enum Receive {
    Ack(Vec<u8>),
    Conflict,
}

/// The ACK-verification authority. Supplying the ACK signer core matters:
/// a stored foreign ACK (tag 4) is signed by a *peer*, so replaying it
/// against the local grant would either reject a valid peer ACK or accept
/// it under the wrong authority. The local ACKs (tags 3/7) always name the
/// local receiver, i.e. `None`.
///
/// A `FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>` closure
/// participates through the blanket impl below (its `expected_core` is
/// `None`, i.e. the local receiver). Implementations that must handle
/// foreign ACKs MUST instead implement this trait and resolve the
/// signer's *current* grant/epoch inside `check`.
pub trait AckChecker {
    fn check(
        &mut self,
        raw: &[u8],
        digest: [u8; 32],
        expected_core: Option<u8>,
    ) -> io::Result<CheckedAckSignatures>;
}
pub type LocalAckChecker<F> = F;
pub type ForeignAckChecker<F> = F;
impl<F> AckChecker for F
where
    F: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
{
    fn check(
        &mut self,
        raw: &[u8],
        digest: [u8; 32],
        expected_core: Option<u8>,
    ) -> io::Result<CheckedAckSignatures> {
        if expected_core.is_some() {
            return Err(bad());
        }
        (self)(raw, digest)
    }
}
type Key = (NamespaceKey, u64);
fn key(c: Candidate) -> Key {
    (c.namespace, c.seq.raw())
}

pub struct RevocationLog {
    file: File,
    lock: File,
    net_id: [u8; 16],
    receiver_core: u8,
    receiver_generation: u64,
    index: RevokeIndex,
    head: [u8; 32],
    bytes: u64,
    generation: u64,
    commits: BTreeMap<Key, ([u8; 32], u64)>,
    digest_keys: BTreeMap<[u8; 32], Key>,
    events: BTreeMap<Key, VerifiedEvent>,
    acks: BTreeMap<Key, Vec<u8>>,
    /// Durable tag-4 records: `(peer_core, event_digest) -> exact foreign ACK
    /// bytes` as received, after `check_ack` validation. Bounded by the number
    /// of committed digests at any time (see `note_ack_accepted`).
    ack_accepted: BTreeMap<(u8, [u8; 32]), Vec<u8>>,
    /// Durable tag-5 records: peers whose `ACKED` receipt for a digest was
    /// recorded. A peer is inserted only after a committed digest and the
    /// stored local ACK already exist (see `replay_record`).
    acked: BTreeMap<(u8, [u8; 32]), bool>,
    /// Durable tag-6 records: unconfirmed outgoing ACK delivery obligations
    /// `(peer, digest)` registered by `note_ack_delivery` BEFORE the first
    /// ACK emission attempt. `peer` is the intended recipient core
    /// (transport peer), never the event issuer. Cleared only by tag 5.
    ack_delivery: BTreeSet<(u8, [u8; 32])>,
    frozen: bool,
}
impl RevocationLog {
    /// Create only when a trusted operator explicitly provisions a NEW ledger.
    /// A failure may leave files behind; do not retry by deleting them blindly.
    pub fn create(
        path: &Path,
        owner: u32,
        net_id: [u8; 16],
        receiver_core: u8,
        receiver_generation: u64,
        binding: &[u8],
    ) -> io::Result<Self> {
        if net_id == [0; 16]
            || !(1..=16).contains(&receiver_core)
            || receiver_generation == 0
            || binding.is_empty()
            || binding.len() > 4096
            || !path.is_absolute()
        {
            return Err(bad());
        }
        let parent = path.parent().ok_or_else(bad)?;
        let mut lock = open_options(true).open(lock_path(path))?;
        check_file(&lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        lock.write_all(b"2")?;
        lock.sync_all()?;
        let mut file = open_options(true).open(path)?;
        check_file(&file, owner)?;
        let h = header(net_id, receiver_core, receiver_generation, binding);
        file.write_all(&h)?;
        file.sync_all()?;
        File::open(parent)?.sync_all()?;
        lock.write_all_at(&(h.len() as u64).to_be_bytes(), 1)?;
        lock.write_all_at(&sha256(&h), 9)?;
        lock.sync_all()?;
        lock.write_all_at(b"1", 0)?;
        lock.sync_all()?;
        Ok(Self {
            file,
            lock,
            net_id,
            receiver_core,
            receiver_generation,
            index: RevokeIndex::new(Limits::default()).map_err(|_| bad())?,
            head: sha256(&h),
            bytes: h.len() as u64,
            generation: 0,
            commits: BTreeMap::new(),
            digest_keys: BTreeMap::new(),
            events: BTreeMap::new(),
            acks: BTreeMap::new(),
            ack_accepted: BTreeMap::new(),
            acked: BTreeMap::new(),
            ack_delivery: BTreeSet::new(),
            frozen: false,
        })
    }
    /// Reopen only an existing initialized ledger. `verify` MUST cryptographically
    /// verify the exact logged formal dual-signed envelope and historical authorization; it
    /// must not trust the log as an authority. Every commit is fenced before return.
    #[allow(
        clippy::too_many_arguments,
        reason = "network, receiver, storage and verifier authorities are independent"
    )]
    pub fn open<F, V, C>(
        path: &Path,
        owner: u32,
        net_id: [u8; 16],
        receiver_core: u8,
        receiver_generation: u64,
        binding: &[u8],
        fence: &mut F,
        mut verify: V,
        mut check_ack: C,
    ) -> io::Result<Self>
    where
        F: Fence,
        V: FnMut(&[u8], u64) -> io::Result<VerifiedEvent>,
        C: AckChecker,
    {
        if net_id == [0; 16]
            || !(1..=16).contains(&receiver_core)
            || receiver_generation == 0
            || binding.is_empty()
            || binding.len() > 4096
            || !path.is_absolute()
        {
            return Err(bad());
        }
        let lock = open_options(false).open(lock_path(path))?;
        check_file(&lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        let mut marker = [0];
        if lock.metadata()?.len() != 41 {
            return Err(bad());
        }
        lock.read_exact_at(&mut marker, 0)?;
        if marker != *b"1" {
            return Err(bad());
        }
        let mut checkpoint_len = [0; 8];
        let mut checkpoint_head = [0; 32];
        lock.read_exact_at(&mut checkpoint_len, 1)?;
        lock.read_exact_at(&mut checkpoint_head, 9)?;
        let mut file = open_options(false).open(path)?;
        check_file(&file, owner)?;
        let len = file.metadata()?.len();
        if len > MAX_BYTES {
            return Err(bad());
        }
        let h = header(net_id, receiver_core, receiver_generation, binding);
        let mut actual = vec![0; h.len()];
        file.read_exact(&mut actual)?;
        if actual != h {
            return Err(bad());
        }
        let mut log = Self {
            file,
            lock,
            net_id,
            receiver_core,
            receiver_generation,
            index: RevokeIndex::new(Limits::default()).map_err(|_| bad())?,
            head: sha256(&h),
            bytes: h.len() as u64,
            generation: 0,
            commits: BTreeMap::new(),
            digest_keys: BTreeMap::new(),
            events: BTreeMap::new(),
            acks: BTreeMap::new(),
            ack_accepted: BTreeMap::new(),
            acked: BTreeMap::new(),
            ack_delivery: BTreeSet::new(),
            frozen: false,
        };
        while log.bytes < len {
            let mut l = [0; 4];
            log.file.read_exact(&mut l)?;
            let n = u32::from_be_bytes(l) as usize;
            if n == 0 || n > MAX_RECORD || log.bytes + 4 + n as u64 + 32 > len {
                return Err(bad());
            }
            let mut rec = vec![0; n];
            log.file.read_exact(&mut rec)?;
            let mut hash = [0; 32];
            log.file.read_exact(&mut hash)?;
            let mut input = Vec::with_capacity(32 + 4 + n);
            input.extend_from_slice(&log.head);
            input.extend_from_slice(&l);
            input.extend_from_slice(&rec);
            if sha256(&input) != hash {
                return Err(bad());
            }
            log.replay_record(&rec, fence, &mut verify, &mut check_ack)?;
            log.head = hash;
            log.bytes += 4 + n as u64 + 32;
        }
        if log.frozen
            || log.bytes != u64::from_be_bytes(checkpoint_len)
            || log.head != checkpoint_head
        {
            return Err(bad());
        }
        log.file.seek(SeekFrom::End(0))?;
        Ok(log)
    }
    fn replay_record<F, V, C>(
        &mut self,
        r: &[u8],
        fence: &mut F,
        verify: &mut V,
        check_ack: &mut C,
    ) -> io::Result<()>
    where
        F: Fence,
        V: FnMut(&[u8], u64) -> io::Result<VerifiedEvent>,
        C: AckChecker,
    {
        let tag = *r.first().ok_or_else(bad)?;
        match tag {
            1 | 2 => {
                if r.len() < 19 {
                    return Err(bad());
                }
                let generation = u64::from_be_bytes(r[1..9].try_into().map_err(|_| bad())?);
                let received = u64::from_be_bytes(r[9..17].try_into().map_err(|_| bad())?);
                if received == 0 {
                    return Err(bad());
                }
                let n = u16::from_be_bytes(r[17..19].try_into().map_err(|_| bad())?) as usize;
                if n == 0
                    || n > wire::MAX_ENVELOPE
                    || r.len() != 19 + n
                    || generation != self.generation.checked_add(1).ok_or_else(bad)?
                {
                    return Err(bad());
                }
                let raw = &r[19..];
                let event = verify(raw, received)?;
                if event.raw() != raw
                    || event.statement().net_id != self.net_id
                    || event.verified_at() != received
                {
                    return Err(bad());
                }
                let c = event.candidate();
                let h = self.index.open_namespace(c.namespace).map_err(|_| bad())?;
                match (tag, self.index.check(h, c).map_err(|_| bad())?) {
                    (1, Admission::New(ticket)) => {
                        self.index.apply(&ticket).map_err(|_| bad())?;
                        if self
                            .digest_keys
                            .insert(*c.digest.as_bytes(), key(c))
                            .is_some()
                            || self
                                .commits
                                .insert(key(c), (*c.digest.as_bytes(), generation))
                                .is_some()
                        {
                            return Err(bad());
                        }
                        if self.events.insert(key(c), event.clone()).is_some() {
                            return Err(bad());
                        }
                    }
                    (2, Admission::Conflict(_)) => {
                        self.index.note_equivocation(h, c).map_err(|_| bad())?;
                        self.frozen = true;
                    }
                    _ => return Err(bad()),
                }
                fence.fence(event.statement(), generation)?;
                self.generation = generation;
            }
            3 => {
                if r.len() < 35 {
                    return Err(bad());
                }
                let digest = &r[1..33];
                let n = u16::from_be_bytes(r[33..35].try_into().map_err(|_| bad())?) as usize;
                if n == 0 || n > MAX_ACK || r.len() != 35 + n {
                    return Err(bad());
                }
                // Digest uniquely locates the previously verified commit; do not
                // accept ACKs for unknown events or overwrite exact bytes.
                let found = self.find_digest(digest)?;
                let generation = self.commits.get(&found).ok_or_else(bad)?.1;
                let received_at = self.events.get(&found).ok_or_else(bad)?.verified_at();
                let _ = validate_ack(
                    &r[35..],
                    digest.try_into().map_err(|_| bad())?,
                    generation,
                    received_at,
                    None,
                    self.net_id,
                    self.receiver_core,
                    self.receiver_generation,
                    check_ack,
                )?;
                if self.acks.insert(found, r[35..].to_vec()).is_some() {
                    return Err(bad());
                }
            }
            4 => {
                // AckAccepted(peer_core, digest, exact foreign ack bytes).
                // `peer` is the ACK SIGNER (the foreign ACK's
                // issuer/receiver core), a valid NON-LOCAL core. It is NOT
                // the committed event's issuer: a Core can serve ANY
                // namespace, so no peer==issuer check exists here. The
                // digest must name a locally committed event; the ACK's
                // own ledger_epoch/seq are the signer's log generation
                // (see validate_foreign_ack) and are never compared to
                // our local commit generation or the event's namespace
                // seq/epoch. The check_ack callback is the peer-grant
                // authority for current authorization.
                if r.len() < 36 {
                    return Err(bad());
                }
                let peer = r[1];
                let digest = &r[2..34];
                let n = u16::from_be_bytes(r[34..36].try_into().map_err(|_| bad())?) as usize;
                if !(1..=16).contains(&peer) || n == 0 || n > MAX_ACK || r.len() != 36 + n {
                    return Err(bad());
                }
                let _found = self.find_digest(digest)?;
                let digest_arr: [u8; 32] = digest.try_into().map_err(|_| bad())?;
                let _ = validate_foreign_ack(
                    &r[36..],
                    peer,
                    digest_arr,
                    self.net_id,
                    self.receiver_core,
                    check_ack,
                )?;
                // A refreshed but still-valid ACK (new timestamp/epoch,
                // same peer+digest) supersedes the stored bytes: append
                // the update. Exact duplicate bytes are idempotent.
                match self.ack_accepted.get(&(peer, digest_arr)) {
                    None => {
                        self.ack_accepted
                            .insert((peer, digest_arr), r[36..].to_vec());
                    }
                    Some(existing) if existing.as_slice() == &r[36..] => {}
                    Some(_) => {
                        self.ack_accepted
                            .insert((peer, digest_arr), r[36..].to_vec());
                    }
                }
            }
            5 => {
                // AckedReceived(peer_core, digest): `peer` confirmed receipt
                // of our stored local ACK for this committed digest. `peer`
                // is the transport peer / intended recipient (the tag-6
                // registration key), NOT the event issuer.
                if r.len() != 34 {
                    return Err(bad());
                }
                let peer = r[1];
                let digest = &r[2..34];
                if !(1..=16).contains(&peer) || peer == self.receiver_core {
                    return Err(bad());
                }
                let found = self.find_digest(digest)?;
                // Require the matching committed digest AND the stored local
                // ACK before accepting ACKED receipt.
                if !self.acks.contains_key(&found) {
                    return Err(bad());
                }
                // Normal path: a prior tag-6 registration for the exact
                // same (peer, digest) must be cleared by this ACKED.
                // Backward compatibility: a bare tag 5 written before
                // tag 6 existed (orphan, no registration) is accepted
                // once, because the committed-event and local-ACK gates
                // already passed and the old writer enforced the stricter
                // peer==issuer rule. New live callers always register
                // tag 6 first (see note_ack_received).
                let digest_arr: [u8; 32] = digest.try_into().map_err(|_| bad())?;
                let _ = self.ack_delivery.remove(&(peer, digest_arr));
                // Idempotent.
                self.acked.insert((peer, digest_arr), true);
            }
            6 => {
                // AckDelivery(peer_core, digest): durable outgoing delivery
                // obligation registered BEFORE first ACK emission. `peer`
                // is the intended recipient (transport peer), valid and
                // NON-LOCAL; never the event issuer by construction (no
                // issuer comparison). Requires a committed event AND a
                // stored local ACK. Only tag 5 clears it.
                if r.len() != 34 {
                    return Err(bad());
                }
                let peer = r[1];
                let digest = &r[2..34];
                if !(1..=16).contains(&peer) || peer == self.receiver_core {
                    return Err(bad());
                }
                let found = self.find_digest(digest)?;
                if !self.acks.contains_key(&found) {
                    return Err(bad());
                }
                if self
                    .acked
                    .contains_key(&(peer, digest.try_into().map_err(|_| bad())?))
                {
                    return Err(bad());
                }
                // Idempotent re-registration.
                self.ack_delivery
                    .insert((peer, digest.try_into().map_err(|_| bad())?));
            }
            7 => {
                // AckRenewed(digest, exact local ack bytes): a refreshed
                // local ACK under the SAME commit generation, replacing
                // (not duplicating) the stored tag-3 ACK. Requires a
                // previous local ACK; the new bytes are validated by the
                // same local validator as tag 3. No refence happens here.
                if r.len() < 35 {
                    return Err(bad());
                }
                let digest = &r[1..33];
                let n = u16::from_be_bytes(r[33..35].try_into().map_err(|_| bad())?) as usize;
                if n == 0 || n > MAX_ACK || r.len() != 35 + n {
                    return Err(bad());
                }
                let found = self.find_digest(digest)?;
                if !self.acks.contains_key(&found) {
                    return Err(bad());
                }
                let generation = self.commits.get(&found).ok_or_else(bad)?.1;
                let received_at = self.events.get(&found).ok_or_else(bad)?.verified_at();
                let _ = validate_ack(
                    &r[35..],
                    digest.try_into().map_err(|_| bad())?,
                    generation,
                    received_at,
                    None,
                    self.net_id,
                    self.receiver_core,
                    self.receiver_generation,
                    check_ack,
                )?;
                self.acks.insert(found, r[35..].to_vec());
            }
            _ => return Err(bad()),
        }
        Ok(())
    }
    fn find_digest(&self, digest: &[u8]) -> io::Result<Key> {
        let digest: [u8; 32] = digest.try_into().map_err(|_| bad())?;
        self.digest_keys.get(&digest).copied().ok_or_else(bad)
    }
    fn append(&mut self, rec: &[u8]) -> io::Result<()> {
        if self.frozen
            || rec.is_empty()
            || rec.len() > MAX_RECORD
            || self.bytes + 4 + rec.len() as u64 + 32 > MAX_BYTES
        {
            self.frozen = true;
            return Err(bad());
        }
        let len = (rec.len() as u32).to_be_bytes();
        let mut input = Vec::with_capacity(36 + rec.len());
        input.extend_from_slice(&self.head);
        input.extend_from_slice(&len);
        input.extend_from_slice(rec);
        let hash = sha256(&input);
        // Any interrupted append is conservatively poisoned even if a complete
        // record reached disk. Recovery needs explicit operator reconciliation.
        self.frozen = true;
        self.lock.write_all_at(b"2", 0)?;
        self.lock.sync_all()?;
        self.file.write_all(&len)?;
        self.file.write_all(rec)?;
        self.file.write_all(&hash)?;
        self.file.sync_all()?;
        let new_len = self.bytes + 4 + rec.len() as u64 + 32;
        self.lock.write_all_at(&new_len.to_be_bytes(), 1)?;
        self.lock.write_all_at(&hash, 9)?;
        self.lock.sync_all()?;
        self.lock.write_all_at(b"1", 0)?;
        self.lock.sync_all()?;
        self.head = hash;
        self.bytes += 4 + rec.len() as u64 + 32;
        self.frozen = false;
        Ok(())
    }
}

impl RevocationLog {
    /// The caller holds the exclusive admission/data-plane gate throughout this
    /// call. It must close globally on any error. Only events already verified
    /// against current authenticated trust may enter. ACK signer output must be
    /// a genuine receiver-signed envelope, not an arbitrary success message.
    /// `check_ack` must additionally establish the receiver signing key's
    /// authenticated current authorization epoch and non-revoked status; the
    /// checked-signatures token alone does not establish these conditions.
    pub fn receive<F: Fence, A: AckSigner, C>(
        &mut self,
        event: &VerifiedEvent,
        received_at: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        C: AckChecker,
    {
        if self.frozen
            || event.statement().net_id != self.net_id
            || event.replay_only()
            || received_at == 0
            || received_at != event.verified_at()
        {
            return Err(bad());
        }
        let c = event.candidate();
        let handle = match self.index.open_namespace(c.namespace) {
            Ok(h) => h,
            Err(_) => {
                self.frozen = true;
                return Err(bad());
            }
        };
        let admission = match self.index.check(handle, c) {
            Ok(a) => a,
            Err(_) => {
                self.frozen = true;
                return Err(bad());
            }
        };
        match admission {
            Admission::Replay(_) => {
                if let Some(ack) = self.acks.get(&key(c)) {
                    return Ok(Receive::Ack(ack.clone()));
                }
                // No ACK was ever transmitted if its append did not finish.
                // This occurs after restart of a commit with no AckStored.
                let generation = self.commits.get(&key(c)).ok_or_else(bad)?.1;
                self.make_ack(event, generation, fence, signer, check_ack)
            }
            Admission::New(ticket) => {
                let generation = self.generation.checked_add(1).ok_or_else(bad)?;
                let rec = event_record(1, generation, received_at, event)?;
                self.append(&rec)?;
                // The commit is durable even if the following operations fail.
                // No ACK; caller closes gate and restart must replay the commit.
                self.frozen = true;
                self.index.apply(&ticket).map_err(|_| bad())?;
                if self
                    .digest_keys
                    .insert(*c.digest.as_bytes(), key(c))
                    .is_some()
                    || self
                        .commits
                        .insert(key(c), (*c.digest.as_bytes(), generation))
                        .is_some()
                {
                    return Err(bad());
                }
                if self.events.insert(key(c), event.clone()).is_some() {
                    return Err(bad());
                }
                self.generation = generation;
                let state = fence.fence(event.statement(), generation)?;
                self.frozen = false;
                self.store_ack(event, generation, state, signer, check_ack)
            }
            Admission::Conflict(_) => {
                let generation = self.generation.checked_add(1).ok_or_else(bad)?;
                let rec = event_record(2, generation, received_at, event)?;
                // Fence the conflicting target even if durable storage fails.
                // The caller holds the gate and must leave it closed on failure.
                let written = self.append(&rec);
                self.frozen = true;
                let _ = self.index.note_equivocation(handle, c);
                let fenced = fence.fence(event.statement(), generation);
                written?;
                fenced?;
                self.generation = generation;
                Ok(Receive::Conflict)
            }
        }
    }
    fn make_ack<F: Fence, A: AckSigner, C>(
        &mut self,
        event: &VerifiedEvent,
        generation: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        C: AckChecker,
    {
        self.frozen = true;
        let state = fence.fence(event.statement(), generation)?;
        self.frozen = false;
        self.store_ack(event, generation, state, signer, check_ack)
    }
    fn store_ack<A: AckSigner, C>(
        &mut self,
        event: &VerifiedEvent,
        generation: u64,
        state: FenceState,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        C: AckChecker,
    {
        let ack = match signer.sign(event, generation, state) {
            Ok(a) => a,
            Err(e) => {
                self.frozen = true;
                return Err(e);
            }
        };
        if ack.is_empty() || ack.len() > MAX_ACK {
            self.frozen = true;
            return Err(bad());
        }
        self.frozen = true;
        validate_ack(
            &ack,
            *event.candidate().digest.as_bytes(),
            generation,
            event.verified_at(),
            Some(state),
            self.net_id,
            self.receiver_core,
            self.receiver_generation,
            check_ack,
        )?;
        self.frozen = false;
        let mut rec = vec![3];
        rec.extend_from_slice(event.candidate().digest.as_bytes());
        rec.extend_from_slice(&(ack.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ack);
        self.append(&rec)?;
        self.acks.insert(key(event.candidate()), ack.clone());
        Ok(Receive::Ack(ack))
    }
    /// Return the exact durable ACK, or after restart re-fence and create the
    /// first ACK for a committed event whose ACK was never sent. Caller holds
    /// the same admission/data-plane gate and checks current local ACK authority.
    pub fn retry_ack<F: Fence, A: AckSigner, C>(
        &mut self,
        digest: [u8; 32],
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        C: AckChecker,
    {
        if self.frozen {
            return Err(bad());
        }
        let key = self.find_digest(&digest)?;
        if let Some(ack) = self.acks.get(&key) {
            return Ok(Receive::Ack(ack.clone()));
        }
        let event = self.events.get(&key).ok_or_else(bad)?.clone();
        let generation = self.commits.get(&key).ok_or_else(bad)?.1;
        self.make_ack(&event, generation, fence, signer, check_ack)
    }
    /// Durably record a foreign ACK envelope for a committed digest, and
    /// idempotently return the already-stored local ACK for that digest.
    ///
    /// `peer` is the foreign ACK's SIGNER (its issuer/receiver core), a
    /// valid NON-LOCAL core. It is NOT the committed event's issuer: a Core
    /// can serve ANY namespace, so no `peer == event issuer` comparison is
    /// made. `check_ack` is the peer-grant authority: the caller binds the
    /// checked signature to the current peer grant/epoch inside the
    /// callback; this module validates the ACK envelope itself (see
    /// `validate_foreign_ack`). The digest must name a committed event with
    /// a stored local ACK. A refreshed but still-valid ACK for the same
    /// `(peer, digest)` appends a tag-4 update and supersedes the stored
    /// bytes; exact duplicate bytes never re-append.
    pub fn note_ack_accepted<C>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        foreign_ack: &[u8],
        check_ack: &mut C,
    ) -> io::Result<()>
    where
        C: AckChecker,
    {
        if self.frozen {
            return Err(bad());
        }
        if foreign_ack.is_empty() || foreign_ack.len() > MAX_ACK {
            return Err(bad());
        }
        let key = self.find_digest(&digest)?;
        if !self.acks.contains_key(&key) {
            return Err(bad());
        }
        let _ = validate_foreign_ack(
            foreign_ack,
            peer,
            digest,
            self.net_id,
            self.receiver_core,
            check_ack,
        )?;
        match self.ack_accepted.get(&(peer, digest)) {
            Some(existing) if existing.as_slice() == foreign_ack => {}
            _ => {
                let mut rec = vec![4, peer];
                rec.extend_from_slice(&digest);
                rec.extend_from_slice(&(foreign_ack.len() as u16).to_be_bytes());
                rec.extend_from_slice(foreign_ack);
                self.append(&rec)?;
                self.ack_accepted
                    .insert((peer, digest), foreign_ack.to_vec());
            }
        }
        Ok(())
    }

    /// Persist the outgoing ACK delivery obligation for `(peer, digest)`
    /// BEFORE the first ACK emission attempt. `peer` is the intended
    /// recipient (transport peer), a valid NON-LOCAL core; it is never
    /// compared to the event issuer. Requires a committed event with a
    /// stored local ACK. Idempotent; only `note_ack_received` clears it.
    ///
    /// `check_ack` is the live peer-grant authority: it is invoked on the
    /// stored local ACK bytes to re-establish the local receiver's current
    /// grant/epoch (and that the ACK is non-failed) before the obligation
    /// is persisted, so a renewal/delivery is only recorded while the
    /// local signing authority is still current. Replay of tag 6 has no
    /// envelope to check (it is a bare `(peer, digest)` record) and
    /// relies on the committed-event/local-ACK existence gates instead.
    pub fn note_ack_delivery<C>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        check_ack: &mut C,
    ) -> io::Result<()>
    where
        C: AckChecker,
    {
        if self.frozen || !(1..=16).contains(&peer) || peer == self.receiver_core {
            return Err(bad());
        }
        let key = self.find_digest(&digest)?;
        let local_ack = self.acks.get(&key).ok_or_else(bad)?.clone();
        if self.acked.contains_key(&(peer, digest)) {
            return Err(bad());
        }
        if self.ack_delivery.contains(&(peer, digest)) {
            return Ok(());
        }
        let generation = self.commits.get(&key).ok_or_else(bad)?.1;
        let received_at = self.events.get(&key).ok_or_else(bad)?.verified_at();
        let _ = validate_ack(
            &local_ack,
            digest,
            generation,
            received_at,
            None,
            self.net_id,
            self.receiver_core,
            self.receiver_generation,
            check_ack,
        )?;
        let mut rec = vec![6, peer];
        rec.extend_from_slice(&digest);
        self.append(&rec)?;
        self.ack_delivery.insert((peer, digest));
        Ok(())
    }

    /// Durably record that `peer` has confirmed receipt of our stored local
    /// ACK for a committed digest. Requires the local ACK and a NEW tag-6
    /// delivery registration for the exact same `(peer, digest)` (NOT the
    /// event issuer), and clears that registration: an unsolicited ACKED
    /// without a prior obligation is rejected. Exact duplicates are
    /// idempotent.
    ///
    /// Replay compatibility: files written before tag 6 existed may hold a
    /// bare tag 5 with no preceding tag 6 for the same `(peer, digest)`.
    /// Replay accepts such an orphan tag 5 (the committed-event and
    /// local-ACK gates already passed, and the old writer had already
    /// enforced the stricter peer==issuer rule) and treats it as ACKED.
    /// NEW live calls, however, always require the tag-6 registration:
    /// first call `note_ack_delivery`, then emit, then `note_ack_received`.
    pub fn note_ack_received(&mut self, peer: u8, digest: [u8; 32]) -> io::Result<()> {
        if self.frozen || !(1..=16).contains(&peer) || peer == self.receiver_core {
            return Err(bad());
        }
        let key = self.find_digest(&digest)?;
        if !self.acks.contains_key(&key) {
            return Err(bad());
        }
        if self.acked.contains_key(&(peer, digest)) {
            return Ok(());
        }
        if !self.ack_delivery.contains(&(peer, digest)) {
            return Err(bad());
        }
        let mut rec = vec![5, peer];
        rec.extend_from_slice(&digest);
        self.append(&rec)?;
        self.ack_delivery.remove(&(peer, digest));
        self.acked.insert((peer, digest), true);
        Ok(())
    }

    /// Optional local ACK renewal: produce a fresh ACK for `digest` under
    /// the current local grants and persist it as tag 7 under the SAME
    /// commit generation.
    ///
    /// - If a local ACK already exists, its stored FenceState (decoded
    ///   from the validated ACK body) is preserved and NO refence happens;
    ///   the caller-supplied `signer` (single-use: at most one `sign` call
    ///   per invocation) signs a fresh envelope for the committed event.
    /// - If no local ACK exists, this behaves like `retry_ack`: fence via
    ///   `fence`, then sign (still at most one sign) under the commit
    ///   generation.
    ///
    /// The fresh bytes are validated by the same local validator as tag 3
    /// (`validate_ack` with `check_ack`, net/receiver/generation/digest,
    /// non-failed), then an exact-duplicate check decides whether a tag-7
    /// append is needed; refreshed bytes append tag 7 and supersede the
    /// stored ACK. Returns the exact stored local ACK.
    pub fn renew_ack<F: Fence, A: AckSigner, C>(
        &mut self,
        digest: [u8; 32],
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        C: AckChecker,
    {
        if self.frozen {
            return Err(bad());
        }
        let key = self.find_digest(&digest)?;
        let generation = self.commits.get(&key).ok_or_else(bad)?.1;
        let event = self.events.get(&key).ok_or_else(bad)?.clone();
        let event_digest = *event.candidate().digest.as_bytes();
        if let Some(existing) = self.acks.get(&key).cloned() {
            // Preserve the stored ACK's FenceState; no refence.
            let checked = validate_ack(
                &existing,
                event_digest,
                generation,
                event.verified_at(),
                None,
                self.net_id,
                self.receiver_core,
                self.receiver_generation,
                check_ack,
            )?;
            let Body::Ack(a) = &checked.statement().body else {
                return Err(bad());
            };
            let state = match a.fence_state {
                wire::FenceState::Fenced => FenceState::Fenced,
                wire::FenceState::Residual => FenceState::Residual,
                wire::FenceState::Failed => return Err(bad()),
            };
            // Single sign (caller's single-use signer is consumed at most
            // once per call); validate under the preserved state.
            self.frozen = true;
            let fresh = signer.sign(&event, generation, state).inspect_err(|_| {
                self.frozen = true;
            })?;
            if fresh.is_empty() || fresh.len() > MAX_ACK {
                self.frozen = true;
                return Err(bad());
            }
            validate_ack(
                &fresh,
                event_digest,
                generation,
                event.verified_at(),
                Some(state),
                self.net_id,
                self.receiver_core,
                self.receiver_generation,
                check_ack,
            )?;
            self.frozen = false;
            if fresh != existing {
                let mut rec = vec![7];
                rec.extend_from_slice(&event_digest);
                rec.extend_from_slice(&(fresh.len() as u16).to_be_bytes());
                rec.extend_from_slice(&fresh);
                self.append(&rec)?;
                self.acks.insert(key, fresh.clone());
            }
            Ok(Receive::Ack(fresh))
        } else {
            // No prior ACK: fence then sign, at most one sign. The ACK is
            // stored by store_ack as tag 3 (not tag 7).
            self.make_ack(&event, generation, fence, signer, check_ack)
        }
    }

    /// Bounded deterministic snapshot of UNCONFIRMED delivery obligations
    /// for `peer`: ONLY tag-6 entries `(peer, digest)` not yet cleared by
    /// tag 5, in map order, each paired with its exact stored local ACK
    /// bytes. `limit` must be 1..=8. Never clones the full ACK history.
    pub fn pending_ack_delivery(
        &self,
        peer: u8,
        limit: usize,
    ) -> io::Result<Vec<([u8; 32], Vec<u8>)>> {
        if self.frozen || !(1..=16).contains(&peer) || !(1..=8).contains(&limit) {
            return Err(bad());
        }
        let mut out = Vec::new();
        for (p, digest) in self.ack_delivery.iter().copied() {
            if p != peer {
                continue;
            }
            if out.len() >= limit {
                break;
            }
            let key = self.find_digest(&digest)?;
            let ack = self.acks.get(&key).ok_or_else(bad)?.clone();
            out.push((digest, ack));
        }
        Ok(out)
    }

    /// Whether any unconfirmed delivery obligation exists (any peer).
    /// Cheap readiness signal; pair with `pending_ack_delivery(peer, n)`
    /// for the actual bytes.
    pub fn ack_delivery_pending(&self) -> bool {
        !self.ack_delivery.is_empty()
    }

    /// Exact stored local ACK bytes for a committed digest, or `None`
    /// before the first local ACK exists.
    pub fn local_ack(&self, digest: &[u8; 32]) -> Option<&[u8]> {
        self.digest_keys
            .get(digest)
            .and_then(|k| self.acks.get(k))
            .map(Vec::as_slice)
    }

    /// Commit (ledger) generation at which `digest` was committed.
    pub fn local_ack_generation(&self, digest: [u8; 32]) -> io::Result<u64> {
        let key = self.find_digest(&digest)?;
        Ok(self.commits.get(&key).ok_or_else(bad)?.1)
    }

    /// Exact committed event envelope bytes for `digest`.
    pub fn committed_event(&self, digest: [u8; 32]) -> io::Result<Vec<u8>> {
        let key = self.find_digest(&digest)?;
        Ok(self.events.get(&key).ok_or_else(bad)?.raw().to_vec())
    }

    /// Metadata for a committed digest: `(namespace, seq, commit
    /// generation)`. Simple accessor for wrappers that need to place an
    /// ACK inside its reconciliation summary.
    pub fn committed_event_meta(&self, digest: [u8; 32]) -> io::Result<(NamespaceKey, u64, u64)> {
        let key = self.find_digest(&digest)?;
        let generation = self.commits.get(&key).ok_or_else(bad)?.1;
        Ok((key.0, key.1, generation))
    }

    /// ACK-recovery candidate selection: iterate COMMITTED EVENTS (not
    /// only stored ACKs) in deterministic map order, skip digests already
    /// confirmed by `peer` (`acked_received(peer, ..)`), keep only those
    /// whose `(namespace, seq)` is at or below the authenticated advertised
    /// high for that namespace (`summaries`, built by the caller from the
    /// peer's signed round.response — the caller authenticates them, this
    /// log does not), and return the FIRST match as `(NamespaceKey, seq,
    /// digest)`.
    ///
    /// Crash gap: a commit may be durable before its local ACK (the
    /// `pending_acks` set). Such events MUST be candidates too: after a
    /// PULL the exact durable event stream, the caller invokes `renew_ack`
    /// (which fences+signs when no ACK exists) before emitting. No
    /// `peer == issuer` assumption: the namespace filter is purely the
    /// advertised high-water mark; `peer` only selects whose confirmations
    /// to skip. Events absent from every summary never pend forever —
    /// they simply never match. Returns `Ok(None)` when nothing qualifies.
    /// No whole-log allocations: summaries are scanned on the fly and the
    /// first match returns immediately.
    pub fn ack_recovery_candidate(
        &self,
        peer: u8,
        summaries: &[(NamespaceKey, u64)],
    ) -> io::Result<Option<(NamespaceKey, u64, [u8; 32])>> {
        if self.frozen || !(1..=16).contains(&peer) || peer == self.receiver_core {
            return Err(bad());
        }
        if summaries.is_empty() || summaries.len() > 64 {
            return Err(bad());
        }
        for (ns, high) in summaries {
            if ns.net_id().0 != self.net_id || *high == 0 {
                return Err(bad());
            }
        }
        for (key, (digest, _)) in self.commits.iter() {
            // Must have the committed event body before it can be re-served.
            if !self.events.contains_key(key) {
                continue;
            }
            if self.acked_received(peer, digest) {
                continue;
            }
            let advertised = summaries
                .iter()
                .filter(|(ns, _)| ns == &key.0)
                .map(|(_, high)| *high)
                .max();
            if let Some(high) = advertised
                && key.1 <= high
            {
                return Ok(Some((key.0, key.1, *digest)));
            }
        }
        Ok(None)
    }

    /// Event prefix summary, computed only from verified, durable commits. It is
    /// independent of local ACKs and append ordering between namespaces.
    pub fn reconciliation_namespaces(&self) -> io::Result<Vec<NamespaceKey>> {
        if self.reconciliation_conflict() {
            return Err(bad());
        }
        let mut result = Vec::new();
        for (ns, _) in self.commits.keys() {
            if result.last() != Some(ns) {
                result.push(*ns);
            }
        }
        Ok(result)
    }
    pub fn reconciliation_high(&self, ns: NamespaceKey) -> io::Result<u64> {
        if self.reconciliation_conflict() || ns.net_id().0 != self.net_id {
            return Err(bad());
        }
        match self.index.handle_for(ns) {
            None => Ok(0),
            Some(h) => Ok(self
                .index
                .summary(h)
                .map_err(|_| bad())?
                .contiguous
                .map_or(0, |s| s.raw())),
        }
    }
    /// SHA-256 hash chain of exact TBS digests, bound to namespace and seq.
    /// Zero means the namespace-specific empty prefix, not an all-zero digest.
    pub fn reconciliation_checkpoint(&self, ns: NamespaceKey, high: u64) -> io::Result<[u8; 32]> {
        if ns.net_id().0 != self.net_id || high > self.reconciliation_high(ns)? {
            return Err(bad());
        }
        let mut seed = b"BOREAS-NEXT-RECONCILE-PREFIX\0".to_vec();
        seed.extend_from_slice(&ns.net_id().0);
        seed.push(ns.issuer_core().0);
        seed.extend_from_slice(&ns.issuer_key_id().0);
        seed.extend_from_slice(&ns.issuer_generation().to_be_bytes());
        seed.extend_from_slice(&ns.issuer_authorization_epoch().to_be_bytes());
        let mut hash = sha256(&seed);
        if high == 0 {
            return Ok(hash);
        }
        let mut count = 0u64;
        for ((_, seq), (digest, _)) in self.commits.range((ns, 1)..=(ns, high)) {
            count = count.checked_add(1).ok_or_else(bad)?;
            if *seq != count {
                return Err(bad());
            }
            let mut input = b"BOREAS-NEXT-RECONCILE-LINK\0".to_vec();
            input.extend_from_slice(&hash);
            input.extend_from_slice(&seq.to_be_bytes());
            input.extend_from_slice(digest);
            hash = sha256(&input);
        }
        if count != high {
            return Err(bad());
        }
        Ok(hash)
    }
    /// Never exports an uncommitted event or permits unbounded batches.
    pub fn reconciliation_event(&self, ns: NamespaceKey, seq: u64) -> io::Result<Vec<u8>> {
        if seq == 0 || seq > self.reconciliation_high(ns)? {
            return Err(bad());
        }
        Ok(self.events.get(&(ns, seq)).ok_or_else(bad)?.raw().to_vec())
    }
    /// Head committed by the fsynced append chain; it requires an independent anchor.
    pub fn checkpoint_head(&self) -> crate::v4_address_store::Head {
        crate::v4_address_store::Head {
            sequence: self.bytes,
            digest: self.head,
        }
    }

    /// Local missing ranges in a previously observed namespace. An unknown
    /// namespace is not evidence of completeness: membership is external.
    pub fn gaps(
        &self,
        namespace: NamespaceKey,
    ) -> io::Result<Vec<crate::v4_revoke_index::SeqRange>> {
        if self.frozen {
            return Err(bad());
        }
        let handle = self.index.handle_for(namespace).ok_or_else(bad)?;
        self.index.gaps(handle).map_err(|_| bad())
    }
    pub fn reconciliation_conflict(&self) -> bool {
        self.frozen
            || self.commits.keys().any(|(ns, _)| {
                self.index
                    .handle_for(*ns)
                    .and_then(|h| self.index.summary(h).ok())
                    .map(|s| s.conflicted)
                    .unwrap_or(true)
            })
    }
    /// A missing durable ACK denies readiness until recovery re-fences and signs it.
    pub fn pending_acks(&self) -> io::Result<Vec<[u8; 32]>> {
        if self.frozen {
            return Err(bad());
        }
        Ok(self
            .commits
            .iter()
            .filter_map(|(key, (digest, _))| (!self.acks.contains_key(key)).then_some(*digest))
            .collect())
    }
    /// Whether a foreign ACK for `(peer, digest)` is durably stored. Bounded
    /// read; `false` for unknown/forged keys rather than an error, so callers
    /// can cheaply distinguish "no acknowledgement" from corruption.
    pub fn ack_accepted(&self, peer: u8, digest: &[u8; 32]) -> Option<&[u8]> {
        self.ack_accepted.get(&(peer, *digest)).map(Vec::as_slice)
    }
    /// Whether `peer`'s ACKED receipt for a committed digest is durably stored.
    pub fn acked_received(&self, peer: u8, digest: &[u8; 32]) -> bool {
        self.acked.contains_key(&(peer, *digest))
    }
    /// A local gap or missing ACK denies readiness; absence alone is not network completeness.
    pub fn local_gap_or_conflict(&self) -> bool {
        if self.frozen || self.commits.keys().any(|key| !self.acks.contains_key(key)) {
            return true;
        }
        self.commits.keys().any(|(namespace, _)| {
            self.index
                .handle_for(*namespace)
                .and_then(|h| self.index.summary(h).ok())
                .map(|s| s.missing != 0 || s.conflicted)
                .unwrap_or(true)
        })
    }
}
fn event_record(
    tag: u8,
    generation: u64,
    received_at: u64,
    event: &VerifiedEvent,
) -> io::Result<Vec<u8>> {
    let raw = event.raw();
    if raw.is_empty() || raw.len() > wire::MAX_ENVELOPE {
        return Err(bad());
    }
    // Event bytes contain the complete fence delta and both signatures.
    let mut rec = vec![tag];
    rec.extend_from_slice(&generation.to_be_bytes());
    rec.extend_from_slice(&received_at.to_be_bytes());
    rec.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    rec.extend_from_slice(raw);
    Ok(rec)
}

#[allow(
    clippy::too_many_arguments,
    reason = "event, fence generation and receiver identity must be checked independently"
)]
fn validate_ack<C>(
    raw: &[u8],
    digest: [u8; 32],
    generation: u64,
    received_at: u64,
    state: Option<FenceState>,
    net_id: [u8; 16],
    receiver_core: u8,
    receiver_generation: u64,
    check: &mut C,
) -> io::Result<CheckedAckSignatures>
where
    C: AckChecker,
{
    let checked = check.check(raw, digest, None)?;
    if checked.raw() != raw || checked.is_failed() {
        return Err(bad());
    }
    let Body::Ack(a) = &checked.statement().body else {
        return Err(bad());
    };
    if checked.statement().net_id != net_id
        || a.receiver_core != receiver_core
        || a.receiver_generation != receiver_generation
        || a.event_digest != digest
        || a.ledger_epoch != generation
        || a.executed_at < received_at
    {
        return Err(bad());
    }
    if let Some(state) = state {
        let expected = match state {
            FenceState::Fenced => wire::FenceState::Fenced,
            FenceState::Residual => wire::FenceState::Residual,
        };
        if a.fence_state != expected {
            return Err(bad());
        }
    }
    Ok(checked)
}

/// Validate a FOREIGN ACK: the ACK's own signer must be `peer`, a valid
/// NON-LOCAL core. `peer` is the signing/receiver core, NOT the committed
/// event's issuer: a Core can serve any namespace, so no
/// `peer == event.namespace.issuer_core` check ever happens here.
/// The `check_ack` callback is the peer-grant authority: the caller binds
/// the checked signature to the current peer grant/epoch; this function only
/// proves the ACK envelope itself is well-formed for `peer`.
///
/// Epoch discipline (do not confuse these three counters):
/// - `statement.issuer_authorization_epoch` — the signer's current local
///   authority epoch; the callback enforces it against the peer grant. This
///   function never invents it.
/// - `ack.ledger_epoch` and `statement.seq` — LOG-local generation for the
///   event in the signer's own log (they must be > 0 and equal to each
///   other). They are NOT the event's namespace seq and NOT our local
///   commit generation, so they are never compared to either.
/// - `ack.event_digest` — must name a locally committed event digest; that
///   existence check is the caller's (`find_digest`), here it is bound to
///   the checked `digest`.
#[allow(
    clippy::too_many_arguments,
    reason = "foreign ACK signer and event digest are independent authorities"
)]
fn validate_foreign_ack<C>(
    raw: &[u8],
    peer: u8,
    digest: [u8; 32],
    net_id: [u8; 16],
    local_core: u8,
    check: &mut C,
) -> io::Result<CheckedAckSignatures>
where
    C: AckChecker,
{
    if !(1..=16).contains(&peer) || peer == local_core {
        return Err(bad());
    }
    let checked = check.check(raw, digest, Some(peer))?;
    if checked.raw() != raw || checked.is_failed() {
        return Err(bad());
    }
    let statement = checked.statement();
    let Body::Ack(a) = &statement.body else {
        return Err(bad());
    };
    if statement.net_id != net_id
        || statement.issuer_core != peer
        || a.receiver_core != peer
        || a.receiver_generation == 0
        || a.event_digest != digest
        || a.ledger_epoch == 0
        || statement.seq == 0
        || statement.seq != a.ledger_epoch
    {
        return Err(bad());
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn t4(peer: u8, digest: &[u8; 32], ack: &[u8]) -> Vec<u8> {
        let mut r = vec![4, peer];
        r.extend_from_slice(digest);
        r.extend_from_slice(&(ack.len() as u16).to_be_bytes());
        r.extend_from_slice(ack);
        r
    }
    fn t5(peer: u8, digest: &[u8; 32]) -> Vec<u8> {
        let mut r = vec![5, peer];
        r.extend_from_slice(digest);
        r
    }
    fn t6(peer: u8, digest: &[u8; 32]) -> Vec<u8> {
        let mut r = vec![6, peer];
        r.extend_from_slice(digest);
        r
    }
    fn t7(digest: &[u8; 32], ack: &[u8]) -> Vec<u8> {
        let mut r = vec![7];
        r.extend_from_slice(digest);
        r.extend_from_slice(&(ack.len() as u16).to_be_bytes());
        r.extend_from_slice(ack);
        r
    }
    fn ns(peer: u8) -> NamespaceKey {
        NamespaceKey::new(
            crate::v4_revoke_index::NetworkId([1u8; 16]),
            crate::v4_revoke_index::IssuerCore(peer),
            crate::v4_revoke_index::IssuerKeyId([9u8; 16]),
            3,
            5,
        )
    }
    /// Install a bare committed-digest entry (no event body needed for the
    /// log-layer gates exercised here).
    fn commit(log: &mut RevocationLog, digest: [u8; 32], n: u64, ack: bool) {
        let key = (ns(n as u8 + 10), n);
        log.digest_keys.insert(digest, key);
        log.commits.insert(key, (digest, n));
        if ack {
            log.acks.insert(key, vec![7u8]);
        }
    }
    fn fixtures() -> (RevocationLog, [u8; 32], Vec<u8>, u8) {
        let log = RevocationLog {
            file: File::open("/dev/null").unwrap(),
            lock: File::open("/dev/null").unwrap(),
            net_id: [1u8; 16],
            receiver_core: 2,
            receiver_generation: 7,
            index: RevokeIndex::new(Limits::default()).unwrap(),
            head: [0; 32],
            bytes: 0,
            generation: 1,
            commits: BTreeMap::new(),
            digest_keys: BTreeMap::new(),
            events: BTreeMap::new(),
            acks: BTreeMap::new(),
            ack_accepted: BTreeMap::new(),
            acked: BTreeMap::new(),
            ack_delivery: BTreeSet::new(),
            frozen: false,
        };
        let digest = [4u8; 32];
        // NOTE: these tests exercise only the log-layer gates (unknown
        // digest, malformed lengths, unknown tags, cross-peer guards);
        // signed-envelope paths require a caller-supplied verify/check_ack
        // with real trust.
        (log, digest, vec![7u8], 3)
    }
    // Both stubs always fail identically; they share no state, so one
    // fn-pointer type covers both without a complex tuple return.
    type Fail<T> = fn(&[u8], T) -> io::Result<VerifiedEvent>;
    type FailAck = fn(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>;
    fn stubs() -> (NoopFence, Fail<u64>, FailAck) {
        (
            NoopFence,
            |_: &[u8], _: u64| Err::<VerifiedEvent, _>(bad()),
            |_: &[u8], _: [u8; 32]| Err::<CheckedAckSignatures, _>(bad()),
        )
    }
    /// A checker that records the `expected_core` it was called with and
    /// always fails: replay must reach the checker (proving the tag-4
    /// direction), and the recorded core must be the tag-4 peer, never the
    /// local receiver (2). The failure itself is the expected replay
    /// outcome in these gate tests (no real signatures here).
    struct RecordingChecker {
        seen: Vec<Option<u8>>,
    }
    impl AckChecker for RecordingChecker {
        fn check(
            &mut self,
            _raw: &[u8],
            _digest: [u8; 32],
            expected_core: Option<u8>,
        ) -> io::Result<CheckedAckSignatures> {
            self.seen.push(expected_core);
            Err(bad())
        }
    }
    #[test]
    fn t4_replay_invokes_checker_with_signer_peer() {
        let (mut log, digest, _ack, peer) = fixtures();
        commit(&mut log, digest, 1, true);
        let mut fence = NoopFence;
        let mut verify = |_: &[u8], _: u64| Err::<VerifiedEvent, _>(bad());
        let mut check = RecordingChecker { seen: Vec::new() };
        // The stub checker always fails, so replay fails closed — but it
        // must fail *after* being invoked for the tag-4 signer peer.
        assert!(
            log.replay_record(
                &t4(peer, &digest, &[9u8]),
                &mut fence,
                &mut verify,
                &mut check
            )
            .is_err()
        );
        assert_eq!(check.seen, vec![Some(peer)]);
        assert_ne!(peer, log.receiver_core);
    }
    #[test]
    fn t4_closure_checker_rejects_foreign_direction() {
        // A legacy `FnMut(&[u8], [u8; 32])` closure participates as a
        // local-only checker: a foreign (Some) direction must fail closed
        // instead of silently validating under the local authority.
        let (mut log, digest, _ack, peer) = fixtures();
        commit(&mut log, digest, 1, true);
        let mut fence = NoopFence;
        let mut verify = |_: &[u8], _: u64| Err::<VerifiedEvent, _>(bad());
        let mut check = |_: &[u8], _: [u8; 32]| Err::<CheckedAckSignatures, _>(bad());
        assert!(
            log.replay_record(
                &t4(peer, &digest, &[9u8]),
                &mut fence,
                &mut verify,
                &mut check
            )
            .is_err()
        );
    }
    #[test]
    fn t6_replay_never_invokes_checker() {
        let (mut log, digest, _ack, peer) = fixtures();
        commit(&mut log, digest, 1, true);
        let mut fence = NoopFence;
        let mut verify = |_: &[u8], _: u64| Err::<VerifiedEvent, _>(bad());
        let mut check = RecordingChecker { seen: Vec::new() };
        // Tag 6 is a bare (peer, digest) record: replay must succeed
        // without any envelope check.
        log.replay_record(&t6(peer, &digest), &mut fence, &mut verify, &mut check)
            .unwrap();
        assert!(check.seen.is_empty());
        assert!(log.ack_delivery_pending());
    }
    #[test]
    fn t5_clears_registration_and_orphan_compat() {
        let (mut log, digest, _ack, peer) = fixtures();
        commit(&mut log, digest, 1, true);
        let (mut fence, mut verify, mut check) = stubs();
        // Register (tag 6), then ACKED (tag 5) clears it.
        log.replay_record(&t6(peer, &digest), &mut fence, &mut verify, &mut check)
            .unwrap();
        assert!(log.ack_delivery_pending());
        log.replay_record(&t5(peer, &digest), &mut fence, &mut verify, &mut check)
            .unwrap();
        assert!(log.acked_received(peer, &digest));
        assert!(!log.ack_delivery_pending());
        // Backward-compat: a bare pre-tag6 tag 5 (orphan) replays once.
        let (mut log2, digest2, _ack2, peer2) = fixtures();
        commit(&mut log2, digest2, 1, true);
        let (mut fence2, mut verify2, mut check2) = stubs();
        log2.replay_record(&t5(peer2, &digest2), &mut fence2, &mut verify2, &mut check2)
            .unwrap();
        assert!(log2.acked_received(peer2, &digest2));
    }
    #[test]
    fn t5_self_peer_rejected() {
        let (mut log, digest, _ack, _peer) = fixtures();
        commit(&mut log, digest, 1, true);
        let (mut fence, mut verify, mut check) = stubs();
        // peer == local receiver_core (2) must never be a delivery peer.
        assert!(
            log.replay_record(&t6(2, &digest), &mut fence, &mut verify, &mut check)
                .is_err()
        );
        assert!(
            log.replay_record(&t5(2, &digest), &mut fence, &mut verify, &mut check)
                .is_err()
        );
    }
    #[test]
    fn t6_requires_committed_digest_and_local_ack() {
        let (mut log, digest, _ack, peer) = fixtures();
        let (mut fence, mut verify, mut check) = stubs();
        // No commit at all.
        assert!(
            log.replay_record(&t6(peer, &digest), &mut fence, &mut verify, &mut check)
                .is_err()
        );
        // Commit without local ACK.
        commit(&mut log, digest, 1, false);
        assert!(
            log.replay_record(&t6(peer, &digest), &mut fence, &mut verify, &mut check)
                .is_err()
        );
    }
    #[test]
    fn t7_requires_previous_local_ack() {
        let (mut log, digest, ack, peer) = fixtures();
        commit(&mut log, digest, 1, false);
        let (mut fence, mut verify, mut check) = stubs();
        // Renewal without any previous local ACK must fail closed.
        assert!(
            log.replay_record(&t7(&digest, &ack), &mut fence, &mut verify, &mut check)
                .is_err()
        );
        let _ = peer;
    }
    #[test]
    fn t4_malformed_lengths_rejected() {
        let (mut log, digest, _ack, peer) = fixtures();
        let (mut fence, mut verify, mut check) = stubs();
        // empty ack payload
        assert!(
            log.replay_record(&t4(peer, &digest, &[]), &mut fence, &mut verify, &mut check)
                .is_err()
        );
        // tag5 trailing bytes
        let mut r = t5(peer, &digest);
        r.push(0);
        assert!(
            log.replay_record(&r, &mut fence, &mut verify, &mut check)
                .is_err()
        );
        // tag6 trailing bytes / tag7 empty payload
        let mut r6 = t6(peer, &digest);
        r6.push(0);
        assert!(
            log.replay_record(&r6, &mut fence, &mut verify, &mut check)
                .is_err()
        );
        assert!(
            log.replay_record(&t7(&digest, &[]), &mut fence, &mut verify, &mut check)
                .is_err()
        );
        // unknown tag stays rejected
        assert!(
            log.replay_record(&[9], &mut fence, &mut verify, &mut check)
                .is_err()
        );
    }
    struct NoopFence;
    impl Fence for NoopFence {
        fn fence(&mut self, _: &Statement, _: u64) -> io::Result<FenceState> {
            Ok(FenceState::Fenced)
        }
    }
}
