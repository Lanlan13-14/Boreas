//! Linux append-only revocation log. NOT a transport, membership proof, status
//! verifier, ACK verifier, or rollback-resistant storage. Until the caller has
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
//! The hash chain detects corruption and middle removal, NOT valid-prefix or
//! whole-directory rollback. The log is not MACed: a writer with filesystem
//! access could rewrite ACK records and hashes. Receivers MUST verify ACK
//! signatures independently and the runtime must protect the directory. An
//! external monotonic authenticated checkpoint is required for rollback detection. Creation and reopening are intentionally
//! separate so a missing file is never silently recreated at startup.

use crate::next_revoke_event::{Event, MAX_TBS, SIGNATURE_LEN, VerifiedEvent};
use crate::next_revoke_index::{Admission, Candidate, Limits, NamespaceKey, RevokeIndex};
use openssl::sha::sha256;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"BRVLOG\0\x01";
const MAX_RECORD: usize = 8192;
const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ACK: usize = 4096;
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
fn header(binding: &[u8]) -> Vec<u8> {
    let mut h = MAGIC.to_vec();
    h.extend_from_slice(&sha256(binding));
    h
}

/// A fence must be synchronous and monotonic. It must deny old access/identity,
/// session, permits, lease, queues and any reauth with missing event references;
/// optionally report cleanup residual. Returning Err closes the gate and forbids
/// a successful ACK. Implementations must be idempotent for crash replay.
pub trait Fence {
    fn fence(&mut self, event: &Event, fence_generation: u64) -> io::Result<FenceState>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceState {
    Fenced,
    Residual,
}
/// Sign the ACK for this exact event and receiver. This module does not sign or
/// validate ACK envelopes. The implementation must bind receiver identity,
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
    index: RevokeIndex,
    head: [u8; 32],
    bytes: u64,
    generation: u64,
    commits: BTreeMap<Key, ([u8; 32], u64)>,
    digest_keys: BTreeMap<[u8; 32], Key>,
    acks: BTreeMap<Key, Vec<u8>>,
    frozen: bool,
}
impl RevocationLog {
    /// Create only when a trusted operator explicitly provisions a NEW ledger.
    /// A failure may leave files behind; do not retry by deleting them blindly.
    pub fn create(path: &Path, owner: u32, binding: &[u8]) -> io::Result<Self> {
        if binding.is_empty() || binding.len() > 4096 || !path.is_absolute() {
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
        let h = header(binding);
        file.write_all(&h)?;
        file.sync_all()?;
        File::open(parent)?.sync_all()?;
        lock.write_all_at(b"1", 0)?;
        lock.sync_all()?;
        Ok(Self {
            file,
            lock,
            index: RevokeIndex::new(Limits::default()).map_err(|_| bad())?,
            head: sha256(&h),
            bytes: h.len() as u64,
            generation: 0,
            commits: BTreeMap::new(),
            digest_keys: BTreeMap::new(),
            acks: BTreeMap::new(),
            frozen: false,
        })
    }
    /// Reopen only an existing initialized ledger. `verify` MUST cryptographically
    /// verify the exact logged TBS/signature and historical authorization; it
    /// must not trust the log as an authority. Every commit is fenced before return.
    pub fn open<F, V>(
        path: &Path,
        owner: u32,
        binding: &[u8],
        fence: &mut F,
        mut verify: V,
    ) -> io::Result<Self>
    where
        F: Fence,
        V: FnMut(&[u8], &[u8]) -> io::Result<VerifiedEvent>,
    {
        if binding.is_empty() || binding.len() > 4096 || !path.is_absolute() {
            return Err(bad());
        }
        let lock = open_options(false).open(lock_path(path))?;
        check_file(&lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        let mut marker = [0];
        if lock.metadata()?.len() != 1 {
            return Err(bad());
        }
        lock.read_exact_at(&mut marker, 0)?;
        if marker != *b"1" {
            return Err(bad());
        }
        let mut file = open_options(false).open(path)?;
        check_file(&file, owner)?;
        let len = file.metadata()?.len();
        if len > MAX_BYTES {
            return Err(bad());
        }
        let h = header(binding);
        let mut actual = vec![0; h.len()];
        file.read_exact(&mut actual)?;
        if actual != h {
            return Err(bad());
        }
        let mut log = Self {
            file,
            lock,
            index: RevokeIndex::new(Limits::default()).map_err(|_| bad())?,
            head: sha256(&h),
            bytes: h.len() as u64,
            generation: 0,
            commits: BTreeMap::new(),
            digest_keys: BTreeMap::new(),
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
            log.replay_record(&rec, fence, &mut verify)?;
            log.head = hash;
            log.bytes += 4 + n as u64 + 32;
        }
        if log.frozen {
            return Err(bad());
        }
        log.file.seek(SeekFrom::End(0))?;
        Ok(log)
    }
    fn replay_record<F, V>(&mut self, r: &[u8], fence: &mut F, verify: &mut V) -> io::Result<()>
    where
        F: Fence,
        V: FnMut(&[u8], &[u8]) -> io::Result<VerifiedEvent>,
    {
        let tag = *r.first().ok_or_else(bad)?;
        match tag {
            1 | 2 => {
                if r.len() < 19 {
                    return Err(bad());
                }
                let generation = u64::from_be_bytes(r[1..9].try_into().map_err(|_| bad())?);
                let _received = u64::from_be_bytes(r[9..17].try_into().map_err(|_| bad())?);
                let n = u16::from_be_bytes(r[17..19].try_into().map_err(|_| bad())?) as usize;
                if n > MAX_TBS
                    || r.len() != 19 + n + SIGNATURE_LEN
                    || generation != self.generation.checked_add(1).ok_or_else(bad)?
                {
                    return Err(bad());
                }
                let raw = &r[19..19 + n];
                let sig = &r[19 + n..];
                let event = verify(raw, sig)?;
                if event.tbs() != raw || event.signature() != sig {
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
                    }
                    (2, Admission::Conflict(_)) => {
                        self.index.note_equivocation(h, c).map_err(|_| bad())?;
                        self.frozen = true;
                    }
                    _ => return Err(bad()),
                }
                fence.fence(event.event(), generation)?;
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
    pub fn receive<F: Fence, A: AckSigner>(
        &mut self,
        event: &VerifiedEvent,
        received_at: u64,
        fence: &mut F,
        signer: &mut A,
    ) -> io::Result<Receive> {
        if self.frozen || received_at == 0 {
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
                self.make_ack(event, generation, fence, signer)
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
                self.generation = generation;
                let state = fence.fence(event.event(), generation)?;
                self.frozen = false;
                self.store_ack(event, generation, state, signer)
            }
            Admission::Conflict(_) => {
                let generation = self.generation.checked_add(1).ok_or_else(bad)?;
                let rec = event_record(2, generation, received_at, event)?;
                // Fence the conflicting target even if durable storage fails.
                // The caller holds the gate and must leave it closed on failure.
                let written = self.append(&rec);
                self.frozen = true;
                let _ = self.index.note_equivocation(handle, c);
                let fenced = fence.fence(event.event(), generation);
                written?;
                fenced?;
                self.generation = generation;
                Ok(Receive::Conflict)
            }
        }
    }
    fn make_ack<F: Fence, A: AckSigner>(
        &mut self,
        event: &VerifiedEvent,
        generation: u64,
        fence: &mut F,
        signer: &mut A,
    ) -> io::Result<Receive> {
        self.frozen = true;
        let state = fence.fence(event.event(), generation)?;
        self.frozen = false;
        self.store_ack(event, generation, state, signer)
    }
    fn store_ack<A: AckSigner>(
        &mut self,
        event: &VerifiedEvent,
        generation: u64,
        state: FenceState,
        signer: &mut A,
    ) -> io::Result<Receive> {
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
        let mut rec = vec![3];
        rec.extend_from_slice(event.candidate().digest.as_bytes());
        rec.extend_from_slice(&(ack.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ack);
        self.append(&rec)?;
        self.acks.insert(key(event.candidate()), ack.clone());
        Ok(Receive::Ack(ack))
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
    /// A local gap is sufficient to deny readiness; no local gap is NOT proof
    /// that other members have no newer events. Reconciliation is separate.
    pub fn local_gap_or_conflict(&self) -> bool {
        if self.frozen {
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
    let tbs = event.tbs();
    let sig = event.signature();
    if tbs.len() > MAX_TBS || sig.len() != SIGNATURE_LEN {
        return Err(bad());
    }
    // The complete canonical event is the fence delta: its target, operation,
    // identity generation and access epoch are mandatory and replayable. The
    // executor derives ephemeral attachment/lease/route/queue cleanup intents.
    let mut rec = vec![tag];
    rec.extend_from_slice(&generation.to_be_bytes());
    rec.extend_from_slice(&received_at.to_be_bytes());
    rec.extend_from_slice(&(tbs.len() as u16).to_be_bytes());
    rec.extend_from_slice(tbs);
    rec.extend_from_slice(sig);
    Ok(rec)
}

#[cfg(test)]
mod storage_tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
        sync::atomic::{AtomicUsize, Ordering},
    };
    static ID: AtomicUsize = AtomicUsize::new(0);
    struct NoFence;
    impl Fence for NoFence {
        fn fence(&mut self, _: &Event, _: u64) -> io::Result<FenceState> {
            Ok(FenceState::Fenced)
        }
    }
    fn setup() -> (PathBuf, u32) {
        let dir = std::env::temp_dir().join(format!(
            "revoke-storage-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let owner = fs::metadata(&dir).unwrap().uid();
        (dir, owner)
    }
    #[test]
    fn lock_and_ledger_must_not_follow_links() {
        let (dir, owner) = setup();
        let path = dir.join("ledger");
        let log = RevocationLog::create(&path, owner, b"bound").unwrap();
        drop(log);
        let lock = lock_path(&path);
        let actual_lock = dir.join("original-lock");
        fs::rename(&lock, &actual_lock).unwrap();
        std::os::unix::fs::symlink(&actual_lock, &lock).unwrap();
        assert!(RevocationLog::open(&path, owner, b"bound", &mut NoFence, |_, _| Err(bad())).is_err());
        fs::remove_file(&lock).unwrap();
        fs::rename(&actual_lock, &lock).unwrap();
        let duplicate = dir.join("linked-ledger");
        fs::hard_link(&path, &duplicate).unwrap();
        assert!(RevocationLog::open(&path, owner, b"bound", &mut NoFence, |_, _| Err(bad())).is_err());
        fs::remove_file(&duplicate).unwrap();
        let original = dir.join("original-ledger");
        fs::rename(&path, &original).unwrap();
        std::os::unix::fs::symlink(&original, &path).unwrap();
        assert!(RevocationLog::open(&path, owner, b"bound", &mut NoFence, |_, _| Err(bad())).is_err());
        assert!(fs::metadata(&original).unwrap().len() > 0);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn poisoned_or_torn_tail_and_missing_ledger_fail_closed() {
        let (dir, owner) = setup();
        let path = dir.join("ledger");
        let log = RevocationLog::create(&path, owner, b"bound").unwrap();
        assert!(RevocationLog::create(&path, owner, b"bound").is_err());
        drop(log);
        let lock = OpenOptions::new()
            .write(true)
            .open(lock_path(&path))
            .unwrap();
        lock.write_all_at(b"2", 0).unwrap();
        lock.sync_all().unwrap();
        drop(lock);
        assert!(
            RevocationLog::open(&path, owner, b"bound", &mut NoFence, |_, _| Err(bad())).is_err()
        );
        let lock = OpenOptions::new()
            .write(true)
            .open(lock_path(&path))
            .unwrap();
        lock.write_all_at(b"1", 0).unwrap();
        lock.sync_all().unwrap();
        drop(lock);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[0, 0, 0, 10, 1]).unwrap();
        file.sync_all().unwrap();
        drop(file);
        assert!(
            RevocationLog::open(&path, owner, b"bound", &mut NoFence, |_, _| Err(bad())).is_err()
        );
        fs::remove_file(&path).unwrap();
        assert!(
            RevocationLog::open(&path, owner, b"bound", &mut NoFence, |_, _| Err(bad())).is_err()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
