//! Durable candidate authority bundle. This is storage, not latest-state proof.
//!
//! Caller must verify both root signatures, all referenced grants/key bindings,
//! policy and trusted time in `verify`, using independently trusted inputs.
//! A separate current-authority checkpoint is still required by AuthorityView.
//! This file's anchor and lock must not be shared with that checkpoint. All
//! paths and ancestors must be protected against replacement. A local anchor
//! cannot detect whole-disk rollback or fence other hosts.

use boreas_pki::{
    v4_address_store::{Checkpoint, Head},
    v4_current_authority::Manifest,
};
use openssl::sha::sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"BRAB\0\0\0\x01";
const ED_LEN: usize = 64;
const PQ_LEN: usize = 3309;
const MAX_MANIFEST: usize = 4096;
const MAX_BUNDLE: u64 = (8 + 4 + MAX_MANIFEST + ED_LEN + PQ_LEN) as u64;
fn bad() -> io::Error {
    io::Error::other("authority bundle unavailable or ambiguous")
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
    let n = f.metadata()?.len();
    if n == 0 || n > MAX_BUNDLE {
        return Err(bad());
    }
    let mut b = Vec::with_capacity(n as usize);
    (&mut f).take(MAX_BUNDLE + 1).read_to_end(&mut b)?;
    if b.len() as u64 != n {
        return Err(bad());
    }
    Ok(b)
}
fn stage(p: &Path, owner: u32, b: &[u8]) -> io::Result<()> {
    let mut f = options(true).open(p)?;
    check_file(p, &f, owner)?;
    f.write_all(b)?;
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
fn maybe_read(p: &Path, owner: u32) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(p) {
        Ok(_) => Ok(Some(read(p, owner)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Exact canonical manifest and detached NetworkRoot signatures. Debug never
/// prints key material (only public signatures are stored in this structure).
#[derive(Clone)]
pub(crate) struct Bundle {
    pub manifest: Vec<u8>,
    pub ed: Vec<u8>,
    pub pq: Vec<u8>,
}
impl Bundle {
    /// Authenticate the image with the same root, policy and time checks used
    /// by AuthorityView; callers must still construct the latter with all
    /// independently verified grants and revoker keys.
    pub fn verify(
        &self,
        root: &boreas_pki::NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        now: u64,
    ) -> io::Result<()> {
        boreas_pki::v4_current_authority::verify_manifest(
            &self.manifest,
            &self.ed,
            &self.pq,
            root,
            policy,
            now,
        )
        .map(|_| ())
    }
    fn encode(&self) -> io::Result<Vec<u8>> {
        if self.manifest.len() > MAX_MANIFEST || self.ed.len() != ED_LEN || self.pq.len() != PQ_LEN
        {
            return Err(bad());
        }
        Manifest::decode(&self.manifest)?;
        let mut out = Vec::with_capacity(12 + self.manifest.len() + ED_LEN + PQ_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.manifest.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.manifest);
        out.extend_from_slice(&self.ed);
        out.extend_from_slice(&self.pq);
        Ok(out)
    }
    fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() < 12 || &b[..8] != MAGIC {
            return Err(bad());
        }
        let n = u32::from_be_bytes(b[8..12].try_into().map_err(|_| bad())?) as usize;
        if n > MAX_MANIFEST || b.len() != 12 + n + ED_LEN + PQ_LEN {
            return Err(bad());
        }
        let out = Self {
            manifest: b[12..12 + n].to_vec(),
            ed: b[12 + n..12 + n + ED_LEN].to_vec(),
            pq: b[12 + n + ED_LEN..].to_vec(),
        };
        Manifest::decode(&out.manifest)?;
        Ok(out)
    }
    fn head(&self, encoded: &[u8]) -> io::Result<Head> {
        Ok(Head {
            sequence: Manifest::decode(&self.manifest)?.sequence,
            digest: sha256(encoded),
        })
    }
}

/// Storage fence remains held for the object's lifetime. Verification is
/// required at every read, open and update; the caller must also serialize the
/// actual authority transition with the revocation admission/I/O owner.
pub(crate) struct AuthorityStore<C: Checkpoint> {
    path: PathBuf,
    staging: PathBuf,
    lock_path: PathBuf,
    lock: File,
    owner: u32,
    checkpoint: C,
    head: Head,
    poisoned: bool,
}
impl<C: Checkpoint> AuthorityStore<C> {
    /// Explicitly provision an authenticated initial manifest; latest-ness must
    /// come from a separately trusted provisioning channel.
    pub fn create(
        path: &Path,
        owner: u32,
        checkpoint: C,
        bundle: &Bundle,
        root: &boreas_pki::NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        now: u64,
    ) -> io::Result<Self> {
        Self::create_with(path, owner, checkpoint, bundle, |b| {
            b.verify(root, policy, now)
        })
    }
    /// Reopen and authenticate; never initialize missing material.
    pub fn open(
        path: &Path,
        owner: u32,
        checkpoint: C,
        root: &boreas_pki::NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        now: u64,
    ) -> io::Result<Self> {
        Self::open_with(path, owner, checkpoint, |b| b.verify(root, policy, now))
    }
    pub fn load(
        &mut self,
        root: &boreas_pki::NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        now: u64,
    ) -> io::Result<Bundle> {
        self.validate(|b| b.verify(root, policy, now))
    }
    /// The caller holds the owner gate across the entire transition.
    pub fn update(
        &mut self,
        next: &Bundle,
        root: &boreas_pki::NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        now: u64,
    ) -> io::Result<()> {
        self.update_with(next, |b| b.verify(root, policy, now))
    }
    /// Explicit initial provisioning only; never call after an open failure.
    /// Initial latest-ness is an independently trusted operator assertion.
    fn create_with(
        path: &Path,
        owner: u32,
        mut checkpoint: C,
        bundle: &Bundle,
        verify: impl FnOnce(&Bundle) -> io::Result<()>,
    ) -> io::Result<Self> {
        let path = checked_path(path, owner)?;
        if storage(checkpoint.current())?.is_some() {
            return Err(bad());
        }
        let staging = side(&path, ".staging");
        let lock_path = side(&path, ".lock");
        absent(&path)?;
        absent(&staging)?;
        let bytes = bundle.encode()?;
        verify(bundle)?;
        let head = bundle.head(&bytes)?;
        let lock = options(true).open(&lock_path)?;
        check_file(&lock_path, &lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        lock.sync_all()?;
        sync_parent(&path)?;
        stage(&staging, owner, &bytes)?;
        sync_parent(&path)?;
        storage(checkpoint.compare_advance(None, head))?;
        stage(&path, owner, &bytes)?;
        sync_parent(&path)?;
        fs::remove_file(&staging)?;
        sync_parent(&path)?;
        if storage(checkpoint.current())? != Some(head) {
            return Err(bad());
        }
        Ok(Self {
            path,
            staging,
            lock_path,
            lock,
            owner,
            checkpoint,
            head,
            poisoned: false,
        })
    }
    /// Open only already anchored bytes. Recover an exact anchor-matching stage;
    /// pre-CAS or conflicting stages remain closed for operator investigation.
    fn open_with(
        path: &Path,
        owner: u32,
        mut checkpoint: C,
        verify: impl Fn(&Bundle) -> io::Result<()>,
    ) -> io::Result<Self> {
        let path = checked_path(path, owner)?;
        let staging = side(&path, ".staging");
        let lock_path = side(&path, ".lock");
        let lock = options(false).open(&lock_path)?;
        check_file(&lock_path, &lock, owner)?;
        lock.try_lock().map_err(|_| bad())?;
        let head = storage(checkpoint.current())?.ok_or_else(bad)?;
        let main = maybe_read(&path, owner)?;
        let pending = maybe_read(&staging, owner)?;
        let matches =
            |b: &[u8]| -> bool { Bundle::decode(b).and_then(|v| v.head(b)).ok() == Some(head) };
        let main_match = main.as_ref().is_some_and(|v| matches(v));
        let stage_match = pending.as_ref().is_some_and(|v| matches(v));
        if stage_match && !main_match {
            if let Some(old) = &main {
                let old_bundle = Bundle::decode(old)?;
                if old_bundle.head(old)?.sequence >= head.sequence {
                    return Err(bad());
                }
            }
            let candidate = Bundle::decode(pending.as_ref().ok_or_else(bad)?)?;
            verify(&candidate)?;
            fs::rename(&staging, &path)?;
            sync_parent(&path)?;
        } else if main_match && pending.is_none() {
        } else if main_match && stage_match && main == pending {
            let candidate = Bundle::decode(main.as_ref().ok_or_else(bad)?)?;
            verify(&candidate)?;
            fs::remove_file(&staging)?;
            sync_parent(&path)?;
        } else {
            return Err(bad());
        }
        let b = read(&path, owner)?;
        let bundle = Bundle::decode(&b)?;
        verify(&bundle)?;
        if bundle.head(&b)? != head || storage(checkpoint.current())? != Some(head) {
            return Err(bad());
        }
        Ok(Self {
            path,
            staging,
            lock_path,
            lock,
            owner,
            checkpoint,
            head,
            poisoned: false,
        })
    }
    fn validate(&mut self, verify: impl FnOnce(&Bundle) -> io::Result<()>) -> io::Result<Bundle> {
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
            let bytes = read(&self.path, self.owner)?;
            let bundle = Bundle::decode(&bytes)?;
            if bundle.head(&bytes)? != self.head
                || storage(self.checkpoint.current())? != Some(self.head)
            {
                return Err(bad());
            }
            verify(&bundle)?;
            Ok(bundle)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    #[cfg(test)]
    fn load_with(&mut self, verify: impl FnOnce(&Bundle) -> io::Result<()>) -> io::Result<Bundle> {
        self.validate(verify)
    }
    /// Verify old and new independently before writing. Any uncertain I/O or
    /// CAS poisons this instance; reopen, never blindly retry or reinitialize.
    fn update_with(
        &mut self,
        next: &Bundle,
        verify: impl Fn(&Bundle) -> io::Result<()>,
    ) -> io::Result<()> {
        self.validate(&verify)?;
        let result = (|| {
            let bytes = next.encode()?;
            verify(next)?;
            let head = next.head(&bytes)?;
            if head.sequence <= self.head.sequence {
                return Err(bad());
            }
            stage(&self.staging, self.owner, &bytes)?;
            sync_parent(&self.path)?;
            storage(self.checkpoint.compare_advance(Some(self.head), head))?;
            fs::rename(&self.staging, &self.path)?;
            sync_parent(&self.path)?;
            if storage(self.checkpoint.current())? != Some(head) {
                return Err(bad());
            }
            self.head = head;
            self.validate(&verify).map(|_| ())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

#[cfg(test)]
#[path = "authority_store_tests.rs"]
mod tests;
