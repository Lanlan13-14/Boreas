//! Private append-only catalogue of verified directory originals. It is a
//! replay/evidence input, never authorization: restore re-verifies every entry
//! and current consumers still enforce present-time identity/status bounds.
use super::control_wire::{MAX_OBJECT_BYTES, ObjectKind, RawObject};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

const MAGIC: &[u8; 8] = b"BRCAT\0\0\x01";
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECORDS: usize = 8192;
const HEADER: usize = 8 + 16 + 32;
const FLAGS: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
mod compact;
pub struct Catalog {
    file: File,
    _lock: File,
    bytes: usize,
    records: usize,
    known: BTreeSet<[u8; 32]>,
    poisoned: bool,
    path:PathBuf,
    owner:u32,
    serial:u64,
}
pub struct HistoricalObject {
    pub object: RawObject,
    pub accepted_utc: u64,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "directory catalogue rejected")
}
fn private_path(path: &Path, owner: u32) -> io::Result<PathBuf> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(invalid());
    }
    let parent = path.parent().ok_or_else(invalid)?;
    let mut cursor = PathBuf::new();
    for part in parent.components() {
        if !matches!(part, Component::RootDir | Component::Normal(_)) {
            return Err(invalid());
        }
        cursor.push(part.as_os_str());
        let m = fs::symlink_metadata(&cursor)?;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || (m.uid() != 0 && m.uid() != owner)
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
        {
            return Err(invalid());
        }
    }
    let m = fs::symlink_metadata(parent)?;
    if m.uid() != owner || m.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    Ok(parent
        .canonicalize()?
        .join(path.file_name().ok_or_else(invalid)?))
}
fn checked(file: &File, path: &Path, owner: u32) -> io::Result<()> {
    let m = file.metadata()?;
    let p = fs::symlink_metadata(path)?;
    if !m.is_file()
        || p.file_type().is_symlink()
        || m.uid() != owner
        || m.mode() & 0o777 != 0o600
        || m.nlink() != 1
        || p.nlink() != 1
        || m.ino() != p.ino()
        || m.dev() != p.dev()
    {
        return Err(invalid());
    }
    Ok(())
}
fn digest(object: &RawObject) -> [u8; 32] {
    let mut h = openssl::sha::Sha256::new();
    h.update(&[object.kind as u8]);
    h.update(&object.bytes);
    h.finish()
}
impl Catalog {
    pub fn open(
        path: &Path,
        owner: u32,
        net: [u8; 16],
        root: [u8; 32],
    ) -> io::Result<(Self, Vec<HistoricalObject>)> {
        let path = private_path(path, owner)?;
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(FLAGS)
            .open(&lock_path)?;
        checked(&lock, &lock_path, owner)?;
        lock.try_lock()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "directory catalogue busy"))?;
        let marker = lock.metadata()?.len();
        if marker > 1 {
            return Err(invalid());
        }
        if marker == 1 {
            let mut byte = [0];
            lock.read_exact_at(&mut byte, 0)?;
            if byte != *b"1" {
                return Err(invalid());
            }
        }
        let existed = match fs::symlink_metadata(&path) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        if marker == 1 && !existed {
            return Err(invalid());
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(!existed)
            .mode(0o600)
            .custom_flags(FLAGS)
            .open(&path)?;
        checked(&file, &path, owner)?;
        let mut header = MAGIC.to_vec();
        header.extend_from_slice(&net);
        header.extend_from_slice(&root);
        if !existed {
            file.write_all(&header)?;
            file.sync_all()?;
            File::open(path.parent().ok_or_else(invalid)?)?.sync_all()?;
        }
        if marker == 0 {
            let mut marker_file = &lock;
            marker_file.write_all(b"1")?;
            lock.sync_all()?;
            File::open(path.parent().ok_or_else(invalid)?)?.sync_all()?;
        }
        file.seek(SeekFrom::Start(0))?;
        let mut raw = Vec::new();
        (&file).take((MAX_BYTES + 1) as u64).read_to_end(&mut raw)?;
        if raw.len() > MAX_BYTES || !raw.starts_with(&header) {
            return Err(invalid());
        }
        let mut cursor = &raw[HEADER..];
        let mut known = BTreeSet::new();
        let mut records = Vec::new();
        while !cursor.is_empty() {
            if records.len() >= MAX_RECORDS || cursor.len() < 13 {
                return Err(invalid());
            }
            let tag = ObjectKind::try_from(cursor[0])?;
            if !matches!(
                tag,
                ObjectKind::Identity | ObjectKind::Lsa | ObjectKind::Attachment | ObjectKind::Membership | ObjectKind::Endpoint
            ) {
                return Err(invalid());
            }
            let accepted_utc = u64::from_be_bytes(cursor[1..9].try_into().map_err(|_| invalid())?);
            let size =
                u32::from_be_bytes(cursor[9..13].try_into().map_err(|_| invalid())?) as usize;
            if size == 0 || size > MAX_OBJECT_BYTES || cursor.len() < 13 + size + 32 {
                return Err(invalid());
            }
            let message = &cursor[..13 + size];
            if openssl::sha::sha256(message).as_slice() != &cursor[13 + size..13 + size + 32] {
                return Err(invalid());
            }
            let object = RawObject {
                kind: tag,
                bytes: cursor[13..13 + size].to_vec(),
            };
            if !known.insert(digest(&object)) {
                return Err(invalid());
            }
            records.push(HistoricalObject {
                object,
                accepted_utc,
            });
            cursor = &cursor[13 + size + 32..];
        }
        Ok((
            Self {
                file,
                _lock: lock,
                bytes: raw.len(),
                records: records.len(),
                known,
                poisoned: false,
                path,owner,serial:0,
            },
            records,
        ))
    }
    /// Must be called only AFTER signature verification, BEFORE publishing the
    /// corresponding live capability. An interrupted append blocks restart;
    /// a failed append permanently poisons this process instead of rolling back.
    pub fn block(&mut self) -> io::Result<()> {
        self.poisoned = true;
        self._lock.write_all_at(b"2", 0)?;
        self._lock.sync_all()
    }
    pub fn record_verified(&mut self, object: &RawObject, utc: u64) -> io::Result<()> {
        if self.poisoned {
            return Err(invalid());
        }
        if !matches!(
            object.kind,
            ObjectKind::Identity | ObjectKind::Lsa | ObjectKind::Attachment | ObjectKind::Membership | ObjectKind::Endpoint
        ) || object.bytes.is_empty()
            || object.bytes.len() > MAX_OBJECT_BYTES
        {
            return Err(invalid());
        }
        let id = digest(object);
        if self.known.contains(&id) {
            return Ok(());
        }
        let size = 13 + object.bytes.len() + 32;
        if self.records >= MAX_RECORDS || self.bytes + size > MAX_BYTES {
            self.compact()?;
        }
        if self.records >= MAX_RECORDS || self.bytes + size > MAX_BYTES {
            return Err(io::Error::other("directory catalogue live-set capacity exhausted"));
        }
        let mut raw = Vec::with_capacity(size);
        raw.push(object.kind as u8);
        raw.extend_from_slice(&utc.to_be_bytes());
        raw.extend_from_slice(&(object.bytes.len() as u32).to_be_bytes());
        raw.extend_from_slice(&object.bytes);
        let sum = openssl::sha::sha256(&raw);
        raw.extend_from_slice(&sum);
        self.poisoned = true;
        self._lock.write_all_at(b"2", 0)?;
        self._lock.sync_all()?;
        self.file.write_all(&raw)?;
        self.file.sync_all()?;
        self._lock.write_all_at(b"1", 0)?;
        self._lock.sync_all()?;
        self.bytes += size;
        self.records += 1;
        self.known.insert(id);
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static ID: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "boreas-catalog-{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn owner(t: &Temp) -> u32 {
        fs::metadata(&t.0).unwrap().uid()
    }
    fn object() -> RawObject {
        RawObject {
            kind: ObjectKind::Identity,
            bytes: vec![7; 4096],
        }
    }
    #[test]
    fn catalogue_retains_exact_originals_and_pins_lock_and_network() {
        let t = Temp::new();
        let path = t.0.join("directory");
        let uid = owner(&t);
        let (mut c, raw) = Catalog::open(&path, uid, [1; 16], [2; 32]).unwrap();
        assert!(raw.is_empty());
        assert!(Catalog::open(&path, uid, [1; 16], [2; 32]).is_err());
        c.record_verified(&object(), 5).unwrap();
        c.record_verified(&object(), 6).unwrap();
        drop(c);
        let (c, raw) = Catalog::open(&path, uid, [1; 16], [2; 32]).unwrap();
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].object, object());
        assert_eq!(raw[0].accepted_utc, 5);
        drop(c);
        assert!(Catalog::open(&path, uid, [9; 16], [2; 32]).is_err());
    }
    #[test]
    fn catalogue_interrupted_append_missing_head_and_truncation_fail_closed() {
        for case in 0..3 {
            let t = Temp::new();
            let path = t.0.join("directory");
            let uid = owner(&t);
            let (mut c, _) = Catalog::open(&path, uid, [1; 16], [2; 32]).unwrap();
            c.record_verified(&object(), 5).unwrap();
            drop(c);
            match case {
                0 => {
                    let mut marker = OpenOptions::new()
                        .write(true)
                        .open(t.0.join("directory.lock"))
                        .unwrap();
                    marker.write_all(b"2").unwrap();
                    marker.sync_all().unwrap();
                }
                1 => fs::remove_file(&path).unwrap(),
                _ => {
                    let f = OpenOptions::new().write(true).open(&path).unwrap();
                    f.set_len(f.metadata().unwrap().len() - 1).unwrap();
                }
            }
            assert!(Catalog::open(&path, uid, [1; 16], [2; 32]).is_err());
        }
    }
    #[test]
    fn catalogue_rejects_symlinks_hardlinks_and_insecure_modes() {
        for case in 0..3 {
            let t = Temp::new();
            let path = t.0.join("directory");
            let uid = owner(&t);
            let (c, _) = Catalog::open(&path, uid, [1; 16], [2; 32]).unwrap();
            drop(c);
            match case {
                0 => {
                    fs::rename(&path, t.0.join("target")).unwrap();
                    symlink(t.0.join("target"), &path).unwrap();
                }
                1 => fs::hard_link(&path, t.0.join("alias")).unwrap(),
                _ => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
            }
            assert!(Catalog::open(&path, uid, [1; 16], [2; 32]).is_err());
        }
    }
}
