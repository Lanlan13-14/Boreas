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

use crate::next_revocation_ack_check::CheckedAckSignatures;
use crate::next_revocation_event::VerifiedEvent;
use crate::next_revoke_index::{Admission, Candidate, Limits, NamespaceKey, RevokeIndex};
use boreas_proto::next_revocation::{self as wire, Body, Statement};
use openssl::sha::sha256;
use std::{
    collections::BTreeMap,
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
#[derive(Debug, Eq, PartialEq)]
pub enum Receive {
    Ack(Vec<u8>),
    Conflict,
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
            frozen: false,
        })
    }
    /// Reopen only an existing initialized ledger. `verify` MUST cryptographically
    /// verify the exact logged formal dual-signed envelope and historical authorization; it
    /// must not trust the log as an authority. Every commit is fenced before return.
    #[allow(clippy::too_many_arguments, reason = "network, receiver, storage and verifier authorities are independent")]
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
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
                validate_ack(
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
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
    /// Event prefix summary, computed only from verified, durable commits. It is
    /// independent of local ACKs and append ordering between namespaces.
    pub fn reconciliation_namespaces(&self) -> io::Result<Vec<NamespaceKey>> {
        if self.reconciliation_conflict() { return Err(bad()); }
        let mut result = Vec::new();
        for (ns, _) in self.commits.keys() {
            if result.last() != Some(ns) { result.push(*ns); }
        }
        Ok(result)
    }
    pub fn reconciliation_high(&self, ns: NamespaceKey) -> io::Result<u64> {
        if self.reconciliation_conflict() || ns.net_id().0 != self.net_id { return Err(bad()); }
        match self.index.handle_for(ns) {
            None => Ok(0),
            Some(h) => Ok(self.index.summary(h).map_err(|_| bad())?.contiguous.map_or(0, |s| s.raw())),
        }
    }
    /// SHA-256 hash chain of exact TBS digests, bound to namespace and seq.
    /// Zero means the namespace-specific empty prefix, not an all-zero digest.
    pub fn reconciliation_checkpoint(&self, ns: NamespaceKey, high: u64) -> io::Result<[u8; 32]> {
        if ns.net_id().0 != self.net_id || high > self.reconciliation_high(ns)? { return Err(bad()); }
        let mut seed = b"BOREAS-NEXT-RECONCILE-PREFIX\0".to_vec();
        seed.extend_from_slice(&ns.net_id().0); seed.push(ns.issuer_core().0);
        seed.extend_from_slice(&ns.issuer_key_id().0);
        seed.extend_from_slice(&ns.issuer_generation().to_be_bytes());
        seed.extend_from_slice(&ns.issuer_authorization_epoch().to_be_bytes());
        let mut hash = sha256(&seed);
        if high == 0 { return Ok(hash); }
        let mut count = 0u64;
        for ((_, seq), (digest, _)) in self.commits.range((ns, 1)..=(ns, high)) {
            count = count.checked_add(1).ok_or_else(bad)?;
            if *seq != count { return Err(bad()); }
            let mut input = b"BOREAS-NEXT-RECONCILE-LINK\0".to_vec();
            input.extend_from_slice(&hash); input.extend_from_slice(&seq.to_be_bytes()); input.extend_from_slice(digest);
            hash = sha256(&input);
        }
        if count != high { return Err(bad()); }
        Ok(hash)
    }
    /// Never exports an uncommitted event or permits unbounded batches.
    pub fn reconciliation_event(&self, ns: NamespaceKey, seq: u64) -> io::Result<Vec<u8>> {
        if seq == 0 || seq > self.reconciliation_high(ns)? { return Err(bad()); }
        Ok(self.events.get(&(ns, seq)).ok_or_else(bad)?.raw().to_vec())
    }
    /// Head committed by the fsynced append chain; it requires an independent anchor.
    pub fn checkpoint_head(&self) -> crate::next_address_store::Head {
        crate::next_address_store::Head { sequence: self.bytes, digest: self.head }
    }

    /// Local missing ranges in a previously observed namespace. An unknown
    /// namespace is not evidence of completeness: membership is external.
    pub fn gaps(
        &self,
        namespace: NamespaceKey,
    ) -> io::Result<Vec<crate::next_revoke_index::SeqRange>> {
        if self.frozen {
            return Err(bad());
        }
        let handle = self.index.handle_for(namespace).ok_or_else(bad)?;
        self.index.gaps(handle).map_err(|_| bad())
    }
    pub fn reconciliation_conflict(&self) -> bool {
        self.frozen || self.commits.keys().any(|(ns, _)| {
            self.index.handle_for(*ns).and_then(|h| self.index.summary(h).ok())
                .map(|s| s.conflicted).unwrap_or(true)
        })
    }
    /// A missing durable ACK denies readiness until recovery re-fences and signs it.
    pub fn pending_acks(&self) -> io::Result<Vec<[u8; 32]>> {
        if self.frozen { return Err(bad()); }
        Ok(self.commits.iter()
            .filter_map(|(key, (digest, _))| (!self.acks.contains_key(key)).then_some(*digest))
            .collect())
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

#[allow(clippy::too_many_arguments, reason = "event, fence generation and receiver identity must be checked independently")]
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
) -> io::Result<()>
where
    C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
{
    let checked = check(raw, digest)?;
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
    Ok(())
}
