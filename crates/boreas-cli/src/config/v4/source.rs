//! Phase D configuration source: fd-first, fail-closed reads for v4 documents.
//!
//! Shape is decided by the *opened handle*, never by `Path::is_dir`. On Linux
//! the reader walks from `/` with `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW |
//! O_CLOEXEC)`, fstats every level, opens the final component with `O_PATH |
//! O_NOFOLLOW` — which cannot block on a FIFO, cannot trigger device side
//! effects and cannot traverse a symlink — and only then reopens that
//! already-verified inode for reading.
//!
//! Assumptions that are verified rather than trusted:
//!
//! - `/proc/self/fd` must be mounted as procfs. The reader opens that directory
//!   as an `O_PATH` handle, checks `fstatfs` on the *descriptor* against
//!   `PROC_SUPER_MAGIC`, and only then performs a descriptor-relative
//!   `openat(<n>)`. No path string is resolved by the caller, and without a
//!   verified procfs anchor the read fails closed with `E_FILE_READ`.
//! - The reopened descriptor must still be the same device, inode, mode, owner,
//!   link count, size, mtime and ctime as the `O_PATH` handle that was fstat'ed
//!   and policy-checked. A substituted inode is refused, not accepted.
//! - Every directory from `/` down to the parent is owned by root or the
//!   effective user, has no group/world write bit, and cannot be a symlink:
//!   `O_NOFOLLOW` and `O_DIRECTORY` are applied to every level, including the
//!   `O_PATH` ancestor opens. The final directory is exactly `0700`; the final
//!   file is exactly `0600`; both are owned by root or the effective user; a
//!   file must have `st_nlink == 1`. File-type bits, setuid, setgid and the
//!   sticky bit are all part of the exact comparison (`mode & 0o7777`).
//! - A directory view is enumerated through a descriptor only, with an
//!   `F_DUPFD_CLOEXEC` duplicate handed to `fdopendir`, so no un-flaged
//!   descriptor can leak across an `exec` in the duplicate window.
//!
//! What this module does not claim:
//!
//! - A read is not a transaction snapshot. Metadata is compared before and
//!   after, and a directory view is re-enumerated and re-fstat'ed, so an
//!   observed change is refused with `E_FILE_CHANGED_DURING_READ`. A writer
//!   that rewrites bytes and restores every compared field is outside that
//!   check; the trust boundary is a trusted owner publishing atomically.
//! - No TOML is parsed here. Decoding, merging and canonicalisation belong to
//!   the sibling v4 modules and never reach diagnostics (contract §8).
//!
//! Non-Linux targets refuse to read secret configuration at all: this platform
//! cannot verify the owner/mode/ancestor policy, so the refusal is reported as
//! `E_PLATFORM_SECRET_CONFIDENTIALITY_UNVERIFIED` rather than as a runtime
//! support claim. A pure schema parser may be run by the caller on bytes it
//! already owns; this module never opens a production configuration path there.

#![allow(
    dead_code,
    reason = "the v4 orchestration module is not registered yet; only tests consume this surface today"
)]

use std::fmt;
use std::path::Path;

/// Hard upper bound on a whole v4 document (contract §6.1, §7.1).
pub(super) const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Hard upper bound on one directory shard, counted as actually read bytes.
pub(super) const MAX_MEMBER_BYTES: usize = 64 * 1024;

/// Maximum number of shard documents in a directory view.
pub(super) const MAX_MEMBERS: usize = 32;

/// Maximum number of direct entries a directory view may scan at all,
/// configuration or not. This bounds the work a hostile directory full of
/// ignored names can impose; it is reported as `E_SHARD_COUNT` because it is
/// the same "too much configuration directory" class.
pub(super) const MAX_SCAN_ENTRIES: usize = 1024;

/// Read one v4 configuration source.
///
/// `path` may be absolute, or relative and anchored once at
/// `std::env::current_dir()` before any I/O. `ParentDir` components, empty or
/// NUL-bearing components, the bare root and the bare current directory are
/// refused (`E_ENTRY_PATH_AMBIGUOUS`) instead of being normalised.
///
/// The returned text is validated UTF-8 without a BOM or NUL byte. Nothing is
/// trimmed, re-terminated or re-encoded, so `Member::text()` is byte-identical
/// to what a correct read produced.
pub(super) fn read(path: &Path) -> Result<Source, SourceError> {
    read_platform(path)
}

/// Single text file only; refuse a directory before enumerating any members.
pub(super) fn read_single(path: &Path) -> Result<Source, SourceError> {
    #[cfg(target_os = "linux")]
    {
        let absolute = linux::absolute_path(path)?;
        linux::read_single_absolute(&absolute)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(SourceError::SecretConfidentialityUnverified)
    }
}

/// Bounded single binary file with the same descriptor/owner/ancestor policy.
/// This never opens directories as document collections or decodes secret bytes.
pub(super) fn read_binary(path: &Path, limit: usize) -> Result<Vec<u8>, SourceError> {
    #[cfg(target_os = "linux")]
    {
        let absolute = linux::absolute_path(path)?;
        linux::read_binary_absolute(&absolute, limit)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, limit);
        Err(SourceError::SecretConfidentialityUnverified)
    }
}

#[cfg(target_os = "linux")]
fn read_platform(path: &Path) -> Result<Source, SourceError> {
    let absolute = linux::absolute_path(path)?;
    linux::read_absolute(&absolute)
}

#[cfg(not(target_os = "linux"))]
fn read_platform(_path: &Path) -> Result<Source, SourceError> {
    Err(SourceError::SecretConfidentialityUnverified)
}

/// Representation chosen from the opened handle (contract §1.3), never from a
/// path predicate. A directory view is only legal on a Core; that role check
/// belongs to the orchestration layer, not here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Shape {
    /// One self-contained `version = 4` document.
    SingleFile,
    /// A directory of `*.toml` shards merged in ASCII byte order.
    Directory,
}

/// Member label used for ordering, digests and duplicate diagnostics.
///
/// `Debug` deliberately never prints the label: a directory name must not become
/// an incidental way to leak configuration shape into debug output. Callers that
/// need the trusted label ask for it explicitly with [`MemberName::label`].
#[derive(Clone, Eq, PartialEq)]
pub(super) enum MemberName {
    /// The whole document came from one file. A fixed synthetic label: the
    /// input path and file name are never exposed by this module.
    Single,
    /// A shard name already validated against `^[a-z0-9][a-z0-9._-]*\.toml$`.
    Shard(String),
}

impl MemberName {
    /// Trusted printable label: `"<single>"` or a lower-case ASCII shard name.
    pub(super) fn label(&self) -> &str {
        match self {
            Self::Single => "<single>",
            Self::Shard(name) => name.as_str(),
        }
    }
}

impl fmt::Debug for MemberName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single => formatter.write_str("MemberName::Single"),
            Self::Shard(_) => formatter.write_str("MemberName::Shard(..)"),
        }
    }
}

/// One source document, already bounded and encoding-checked.
///
/// `Debug` prints nothing about the label or the payload: both are
/// secret-shaped. The payload is secret-bearing (`[credential].private`, inline
/// keys) and must never reach a log line.
pub(super) struct Member {
    name: MemberName,
    text: String,
}

impl Member {
    /// Trusted member label. Never a path. Printable only on explicit request.
    pub(super) fn name(&self) -> &MemberName {
        &self.name
    }

    /// The document body. Byte-identical to the validated read, including
    /// comment and whitespace bytes; UTF-8 without BOM or NUL.
    pub(super) fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Debug for Member {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Member { .. }")
    }
}

/// A validated source: one file or a directory view, never both.
///
/// `Debug` names neither members nor bytes; only the shape, the member count and
/// the ignored-entry count are visible.
#[derive(Debug)]
pub(super) struct Source {
    shape: Shape,
    members: Vec<Member>,
    ignored: usize,
}

impl Source {
    /// Representation decided by the opened handle.
    pub(super) fn shape(&self) -> Shape {
        self.shape
    }

    /// Members in ASCII byte order. A single-file source has exactly one member
    /// with the synthetic label `"<single>"`.
    pub(super) fn members(&self) -> &[Member] {
        &self.members
    }

    /// Entries in a directory view that were not configuration at all (hidden
    /// names, names whose extension is not exactly lower-case `.toml`, backup
    /// names) and were therefore skipped. The count is exposed so `check` can
    /// report the skip instead of hiding it; the names themselves are not
    /// retained.
    pub(super) fn ignored_entries(&self) -> usize {
        self.ignored
    }

    /// Sum of the accepted member bodies, as actually read.
    pub(super) fn total_bytes(&self) -> usize {
        self.members.iter().map(|member| member.text.len()).sum()
    }
}

/// Fail-closed source refusal. Carries no path, name, byte or OS error text, so
/// it is safe to print; `code` is the stable identifier from contract §20.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SourceError {
    /// Path is empty, `.`/`/`, or contains a parent or otherwise non-normal
    /// component (contract §1.2, applied before any I/O).
    PathAmbiguous,
    /// An ancestor is not a directory, is a symlink, has an untrusted owner or
    /// is group/world writable.
    AncestorUnsafe,
    /// The final component is a symbolic link, or the open refused to traverse
    /// one.
    Symlink,
    /// The final component is a FIFO, socket, device, or anything else that is
    /// neither a regular file nor a directory.
    NotRegular,
    /// A file has `st_nlink != 1` (hard-link alias).
    LinkCount,
    /// File mode is not exactly `0600`, or the directory mode is not `0700`.
    /// Setuid, setgid and sticky bits count as mismatches (`mode & 0o7777`).
    Permissions,
    /// Owner is neither root nor the effective user.
    Owner,
    /// The read failed, including a missing or unverified `/proc/self/fd`.
    ReadFailed,
    /// The single document is empty or larger than 256 KiB.
    TooLarge,
    /// A shard is empty or larger than 64 KiB, or the merged total exceeds
    /// 256 KiB.
    ShardTooLarge,
    /// More than 32 shards, or a directory scan exceeded its entry budget.
    ShardCount,
    /// A directory view with no shard document at all.
    ShardEmpty,
    /// A visible name ending in lower-case `.toml` that is not a legal shard
    /// name (for example `Core.toml`, `_core.toml`, `core toml.toml`). Such a
    /// name is a human configuration candidate, so it is refused instead of
    /// being silently skipped. The name itself is never carried in the error.
    ShardName,
    /// A shard-name-shaped entry is not a regular file.
    ShardKind,
    /// Metadata changed between the initial verification and the read, or the
    /// directory view changed between enumeration passes.
    ChangedDuringRead,
    /// Not UTF-8, or carries a UTF-8 BOM or a NUL byte.
    CanonicalForm,
    /// Secret configuration cannot be read because this platform cannot verify
    /// confidentiality (owner, mode, ancestors). This is not a runtime-support
    /// statement.
    SecretConfidentialityUnverified,
}

impl SourceError {
    /// Stable machine-readable identifier; wording never changes it.
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::PathAmbiguous => "E_ENTRY_PATH_AMBIGUOUS",
            Self::AncestorUnsafe => "E_ANCESTOR_UNSAFE",
            Self::Symlink => "E_FILE_SYMLINK",
            Self::NotRegular => "E_FILE_NOT_REGULAR",
            Self::LinkCount => "E_FILE_LINK_COUNT",
            Self::Permissions => "E_FILE_PERMISSIONS",
            Self::Owner => "E_FILE_OWNER",
            Self::ReadFailed => "E_FILE_READ",
            Self::TooLarge => "E_DOC_TOO_LARGE",
            Self::ShardTooLarge => "E_SHARD_TOO_LARGE",
            Self::ShardCount => "E_SHARD_COUNT",
            Self::ShardEmpty => "E_SHARD_EMPTY",
            Self::ShardName => "E_SHARD_NAME",
            Self::ShardKind => "E_SHARD_KIND",
            Self::ChangedDuringRead => "E_FILE_CHANGED_DURING_READ",
            Self::CanonicalForm => "E_CANONICAL_FORM",
            Self::SecretConfidentialityUnverified => "E_PLATFORM_SECRET_CONFIDENTIALITY_UNVERIFIED",
        }
    }

    /// Fixed diagnostic text: no path, no member name, no raw value, no OS error.
    fn message(self) -> &'static str {
        match self {
            Self::PathAmbiguous => {
                "configuration path must be absolute or relative without parent traversal"
            }
            Self::AncestorUnsafe => "configuration directory chain is not trusted",
            Self::Symlink => "configuration must not be reached through a symbolic link",
            Self::NotRegular => "configuration is not a regular file or directory",
            Self::LinkCount => "configuration file must not have hard links",
            Self::Permissions => "configuration file must be 0600 and its directory 0700",
            Self::Owner => "configuration must be owned by root or the effective user",
            Self::ReadFailed => "configuration could not be read",
            Self::TooLarge => "configuration exceeds 256 KiB",
            Self::ShardTooLarge => "configuration shard is empty or exceeds 64 KiB",
            Self::ShardCount => "configuration directory exceeds its shard or entry budget",
            Self::ShardEmpty => "configuration directory has no shard documents",
            Self::ShardName => "configuration shard name is not a lowercase .toml name",
            Self::ShardKind => "configuration shard is not a regular file",
            Self::ChangedDuringRead => "configuration changed while it was being read",
            Self::CanonicalForm => "configuration must be UTF-8 without BOM or NUL bytes",
            Self::SecretConfidentialityUnverified => {
                "secret configuration cannot be read on this platform"
            }
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for SourceError {}

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        MAX_DOCUMENT_BYTES, MAX_MEMBER_BYTES, MAX_MEMBERS, MAX_SCAN_ENTRIES, Member, MemberName,
        Shape, Source, SourceError,
    };
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::{File, Metadata};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};

    /// The final component, already opened with `O_PATH | O_NOFOLLOW` and
    /// fstat'ed. No path string is used again below this point.
    pub(super) struct Target {
        fd: File,
        meta: Metadata,
    }

    /// Resolve a caller path to an absolute path made only of root plus normal
    /// components. This is the only place a relative path is anchored, and it
    /// runs before any I/O.
    pub(super) fn absolute_path(path: &Path) -> Result<PathBuf, SourceError> {
        if path.as_os_str().is_empty() {
            return Err(SourceError::PathAmbiguous);
        }
        let mut components = path.components();
        let mut has_normal = false;
        let mut absolute = match components.next() {
            Some(Component::RootDir) => PathBuf::from("/"),
            Some(Component::CurDir) => anchored_cwd()?,
            Some(Component::Normal(name)) => {
                check_component(name)?;
                let mut base = anchored_cwd()?;
                base.push(name);
                has_normal = true;
                base
            }
            _ => return Err(SourceError::PathAmbiguous),
        };
        for component in components {
            let Component::Normal(name) = component else {
                return Err(SourceError::PathAmbiguous);
            };
            check_component(name)?;
            absolute.push(name);
            has_normal = true;
        }
        if !has_normal {
            return Err(SourceError::PathAmbiguous);
        }
        Ok(absolute)
    }

    fn anchored_cwd() -> Result<PathBuf, SourceError> {
        let cwd = std::env::current_dir().map_err(|_| SourceError::PathAmbiguous)?;
        if !cwd.is_absolute() {
            return Err(SourceError::PathAmbiguous);
        }
        Ok(cwd)
    }

    fn check_component(name: &OsStr) -> Result<(), SourceError> {
        if name.is_empty() || name.as_bytes().contains(&0u8) {
            return Err(SourceError::PathAmbiguous);
        }
        Ok(())
    }

    /// Open an absolute, pre-validated path and decide shape from the final
    /// handle. One open per run: the path string is not resolved a second time.
    pub(super) fn read_absolute(absolute: &Path) -> Result<Source, SourceError> {
        source_from_target(open_absolute(absolute)?)
    }

    pub(super) fn read_single_absolute(absolute: &Path) -> Result<Source, SourceError> {
        let target = open_absolute(absolute)?;
        if target.meta.file_type().is_symlink() {
            return Err(SourceError::Symlink);
        }
        if !target.meta.is_file() {
            return Err(SourceError::NotRegular);
        }
        if !owner_is_trusted(target.meta.uid()) {
            return Err(SourceError::Owner);
        }
        read_single_file(target)
    }

    pub(super) fn read_binary_absolute(
        absolute: &Path,
        limit: usize,
    ) -> Result<Vec<u8>, SourceError> {
        if limit == 0 || limit > MAX_DOCUMENT_BYTES {
            return Err(SourceError::TooLarge);
        }
        let target = open_absolute(absolute)?;
        let meta = &target.meta;
        if meta.file_type().is_symlink() {
            return Err(SourceError::Symlink);
        }
        if !meta.is_file() {
            return Err(SourceError::NotRegular);
        }
        if !owner_is_trusted(meta.uid()) {
            return Err(SourceError::Owner);
        }
        if meta.nlink() != 1 {
            return Err(SourceError::LinkCount);
        }
        if meta.mode() & 0o7777 != 0o600 {
            return Err(SourceError::Permissions);
        }
        if meta.size() == 0 || meta.size() > limit as u64 {
            return Err(SourceError::TooLarge);
        }
        read_verified_bytes(&target, limit, SourceError::TooLarge)
    }

    fn open_absolute(absolute: &Path) -> Result<Target, SourceError> {
        let mut names: Vec<&OsStr> = Vec::new();
        let mut rooted = false;
        for component in absolute.components() {
            match component {
                Component::RootDir if !rooted && names.is_empty() => rooted = true,
                Component::Normal(name) => {
                    check_component(name)?;
                    names.push(name);
                }
                _ => return Err(SourceError::PathAmbiguous),
            }
        }
        let Some((last, ancestors)) = names.split_last() else {
            return Err(SourceError::PathAmbiguous);
        };
        if !rooted {
            return Err(SourceError::PathAmbiguous);
        }
        let mut directory = open_root()?;
        check_ancestor(&metadata_of(&directory)?)?;
        for name in ancestors {
            let name = c_string(name)?;
            let child = open_directory_at(&directory, name.as_c_str())?;
            check_ancestor(&metadata_of(&child)?)?;
            directory = child;
        }
        let last = c_string(last)?;
        open_at(&directory, last.as_c_str())
    }

    fn open_root() -> Result<File, SourceError> {
        // SAFETY: `open` is called with a static NUL-terminated path and no
        // variadic mode argument; the returned descriptor is immediately owned.
        let raw = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(SourceError::AncestorUnsafe);
        }
        // SAFETY: `raw` is a fresh, valid descriptor and is owned from here on.
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    /// Descend one ancestor level. `O_NOFOLLOW` plus `O_DIRECTORY` means a
    /// symlinked ancestor is refused by the kernel, closing the gap that a
    /// final-component-only `O_NOFOLLOW` leaves open.
    pub(super) fn open_directory_at(directory: &File, name: &CStr) -> Result<File, SourceError> {
        // SAFETY: `directory` is a live directory descriptor and `name` is a
        // NUL-terminated string; `openat` has no variadic mode argument here.
        let raw = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(classify_ancestor_error());
        }
        // SAFETY: `raw` is a fresh, valid descriptor and is owned from here on.
        Ok(unsafe { File::from_raw_fd(raw) })
    }

    /// Open the final component without following it and without opening a
    /// device for I/O. `O_PATH` cannot block on a FIFO, so a shard replaced by a
    /// FIFO cannot hang the caller.
    pub(super) fn open_at(directory: &File, name: &CStr) -> Result<Target, SourceError> {
        // SAFETY: `directory` is a live directory descriptor and `name` is a
        // NUL-terminated string; `openat` has no variadic mode argument here.
        let raw = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(classify_target_error());
        }
        // SAFETY: `raw` is a fresh, valid descriptor and is owned from here on.
        let fd = unsafe { File::from_raw_fd(raw) };
        let meta = metadata_of(&fd)?;
        Ok(Target { fd, meta })
    }

    fn metadata_of(fd: &File) -> Result<Metadata, SourceError> {
        fd.metadata().map_err(|_| SourceError::ReadFailed)
    }

    fn last_errno() -> Option<i32> {
        std::io::Error::last_os_error().raw_os_error()
    }

    fn classify_ancestor_error() -> SourceError {
        match last_errno() {
            Some(libc::ENAMETOOLONG) => SourceError::PathAmbiguous,
            Some(_) | None => SourceError::AncestorUnsafe,
        }
    }

    fn classify_target_error() -> SourceError {
        match last_errno() {
            Some(libc::ENAMETOOLONG) => SourceError::PathAmbiguous,
            // Kernels that do not return a symlink inode for
            // `O_PATH | O_NOFOLLOW` report `ELOOP` instead; both mean "link".
            Some(libc::ELOOP) => SourceError::Symlink,
            Some(_) | None => SourceError::ReadFailed,
        }
    }

    fn c_string(name: &OsStr) -> Result<CString, SourceError> {
        CString::new(name.as_bytes()).map_err(|_| SourceError::PathAmbiguous)
    }

    /// Ancestor policy: directory, trusted owner, no group/world write. Group or
    /// world execute/read is fine; only write is refused.
    pub(super) fn ancestor_metadata_ok(meta: &Metadata) -> bool {
        meta.is_dir() && owner_is_trusted(meta.uid()) && meta.mode() & 0o022 == 0
    }

    fn check_ancestor(meta: &Metadata) -> Result<(), SourceError> {
        if ancestor_metadata_ok(meta) {
            Ok(())
        } else {
            Err(SourceError::AncestorUnsafe)
        }
    }

    pub(super) fn owner_is_trusted(owner: u32) -> bool {
        // SAFETY: `geteuid` is a pure getter with no arguments, no preconditions
        // and no side effects; it cannot fail.
        let effective_uid = unsafe { libc::geteuid() };
        owner == 0 || owner == effective_uid
    }

    /// Final-target policy, then shape dispatch. The handle is the only source
    /// of truth about the representation.
    pub(super) fn source_from_target(target: Target) -> Result<Source, SourceError> {
        if target.meta.file_type().is_symlink() {
            return Err(SourceError::Symlink);
        }
        if target.meta.is_dir() {
            if !owner_is_trusted(target.meta.uid()) {
                return Err(SourceError::Owner);
            }
            read_directory(target)
        } else if target.meta.is_file() {
            read_single_file(target)
        } else {
            // FIFO, socket, device, and every other non-regular, non-directory
            // kind. `O_PATH` already kept this open from having side effects.
            Err(SourceError::NotRegular)
        }
    }

    fn read_single_file(target: Target) -> Result<Source, SourceError> {
        let meta = &target.meta;
        if meta.nlink() != 1 {
            return Err(SourceError::LinkCount);
        }
        // `0o7777` also refuses setuid, setgid and sticky bits.
        if meta.mode() & 0o7777 != 0o600 {
            return Err(SourceError::Permissions);
        }
        let size = meta.size();
        if size == 0 || size > MAX_DOCUMENT_BYTES as u64 {
            return Err(SourceError::TooLarge);
        }
        let text = read_verified(&target, MAX_DOCUMENT_BYTES, SourceError::TooLarge)?;
        Ok(Source {
            shape: Shape::SingleFile,
            members: vec![Member {
                name: MemberName::Single,
                text,
            }],
            ignored: 0,
        })
    }

    fn read_directory(target: Target) -> Result<Source, SourceError> {
        // `0o7777` also refuses setuid, setgid and sticky bits.
        if target.meta.mode() & 0o7777 != 0o700 {
            return Err(SourceError::Permissions);
        }
        let directory_before = Identity::of(&target.meta);
        let (entries, ignored) = catalog(&target)?;
        if entries.is_empty() {
            return Err(SourceError::ShardEmpty);
        }
        let mut total = 0usize;
        let mut members = Vec::with_capacity(entries.len());
        for entry in &entries {
            let size = usize::try_from(entry.identity.size).map_err(|_| SourceError::TooLarge)?;
            total = total.checked_add(size).ok_or(SourceError::TooLarge)?;
            if total > MAX_DOCUMENT_BYTES {
                return Err(SourceError::TooLarge);
            }
            let text = read_member(&target, entry)?;
            members.push(Member {
                name: MemberName::Shard(entry.name.clone()),
                text,
            });
        }
        let (entries_after, ignored_after) = catalog(&target)?;
        if entries_after != entries || ignored_after != ignored {
            return Err(SourceError::ChangedDuringRead);
        }
        let directory_after = metadata_of(&target.fd)?;
        if Identity::of(&directory_after) != directory_before {
            return Err(SourceError::ChangedDuringRead);
        }
        Ok(Source {
            shape: Shape::Directory,
            members,
            ignored,
        })
    }

    /// Enumerate (does not read) the direct `*.toml` members of a directory.
    ///
    /// Classification is deliberately asymmetric:
    ///
    /// - names starting with `.` (hidden), and names whose extension is not
    ///   exactly lower-case `.toml` (including `X.TOML`, `x.toml~`,
    ///   `x.toml.bak`), are not configuration and are skipped;
    /// - a visible name that ends in lower-case `.toml` but is not a legal shard
    ///   name (`Core.toml`, `_core.toml`, `core toml.toml`) is a human
    ///   configuration candidate: it is refused with `E_SHARD_NAME` rather than
    ///   silently omitted;
    /// - a legal name is a member and is held to the full file policy by
    ///   [`read_member`], so a shard-named symlink, directory, FIFO or socket is
    ///   always an error.
    fn catalog(target: &Target) -> Result<(Vec<Entry>, usize), SourceError> {
        let readable = reopen_directory(target)?;
        let (names, ignored) = directory_names(&readable)?;
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let c_name = CString::new(name.as_bytes()).map_err(|_| SourceError::ShardName)?;
            // An entry that was listed and cannot be opened again is an observed
            // change, not an inaccessible configuration: `O_PATH` needs no
            // permission on the entry itself.
            let member = open_at(&readable, c_name.as_c_str())
                .map_err(|_| SourceError::ChangedDuringRead)?;
            entries.push(Entry {
                name,
                identity: Identity::of(&member.meta),
            });
        }
        Ok((entries, ignored))
    }

    /// Direct members in ASCII byte order, plus the count of non-configuration
    /// entries. Uses the directory descriptor only: no path string is resolved.
    fn directory_names(directory: &File) -> Result<(Vec<String>, usize), SourceError> {
        // `F_DUPFD_CLOEXEC` (not `dup`) so the duplicate handed to `fdopendir`
        // cannot be inherited by an `exec` that races the duplicate window.
        // SAFETY: `fcntl` reads a live descriptor and returns a fresh one.
        let raw = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if raw < 0 {
            return Err(SourceError::ReadFailed);
        }
        // SAFETY: `raw` is a fresh close-on-exec descriptor; on success
        // `fdopendir` owns it and `closedir` below releases both it and the stream.
        let stream = unsafe { libc::fdopendir(raw) };
        if stream.is_null() {
            // SAFETY: `fdopendir` failed, so `raw` is still ours to close.
            unsafe { libc::close(raw) };
            return Err(SourceError::ReadFailed);
        }
        // SAFETY: `stream` is the live stream from `fdopendir`; the callee
        // neither closes nor stores it.
        let outcome = unsafe { read_names(stream) };
        // SAFETY: `stream` is the live stream from `fdopendir` and is consumed
        // exactly once here.
        unsafe { libc::closedir(stream) };
        outcome
    }

    /// # Safety
    ///
    /// `stream` must be a valid `DIR *` owned by the caller for the whole call.
    /// It is neither closed nor stored here.
    unsafe fn read_names(stream: *mut libc::DIR) -> Result<(Vec<String>, usize), SourceError> {
        let mut members = Vec::new();
        let mut ignored = 0usize;
        let mut scanned = 0usize;
        loop {
            // `readdir` signals both end-of-stream and error with a null return,
            // so errno must be cleared before each call.
            // SAFETY: the pointer is the process-local errno location.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: `stream` is a live stream per the contract above.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                // SAFETY: reading errno through its accessor is always valid.
                if unsafe { *libc::__errno_location() } != 0 {
                    return Err(SourceError::ReadFailed);
                }
                break;
            }
            // SAFETY: `readdir` returns a NUL-terminated `d_name` inside a buffer
            // owned by the stream; the bytes are copied before the next call.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            // `readdir` always yields the `.` and `..` entries first; neither is
            // configuration and neither counts against the scan budget.
            if matches!(name, [b'.'] | [b'.', b'.']) {
                continue;
            }
            // Bound the work a hostile directory can impose, independent of how
            // many entries are configuration.
            scanned = scanned.saturating_add(1);
            if scanned > MAX_SCAN_ENTRIES {
                return Err(SourceError::ShardCount);
            }
            match classify_name(name)? {
                NameClass::Member => {
                    // Refuse the 33rd member as soon as it is seen: no
                    // collect-then-validate pass over an oversized directory.
                    if members.len() == MAX_MEMBERS {
                        return Err(SourceError::ShardCount);
                    }
                    // `classify_name` only returns `Member` for an ASCII
                    // lower-case name, so this conversion cannot fail; the
                    // explicit error keeps a lossy name from ever existing.
                    let name =
                        String::from_utf8(name.to_vec()).map_err(|_| SourceError::ShardName)?;
                    members.push(name);
                }
                NameClass::NotConfiguration => {
                    ignored = ignored.saturating_add(1);
                }
            }
        }
        members.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        Ok((members, ignored))
    }

    /// How one directory entry is treated by the configuration reader.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) enum NameClass {
        /// A legal shard name; the file policy applies.
        Member,
        /// Not configuration: hidden, wrong extension (including upper-case), or
        /// a backup-style name.
        NotConfiguration,
    }

    /// Classify one directory entry name by bytes, without any locale or case
    /// folding.
    ///
    /// A visible `*.toml` candidate that does not match the shard pattern is an
    /// error, not a skip: silently dropping a human configuration file would
    /// make a partially applied document look complete.
    pub(super) fn classify_name(name: &[u8]) -> Result<NameClass, SourceError> {
        let Some(stem) = name.strip_suffix(b".toml") else {
            return Ok(NameClass::NotConfiguration);
        };
        if name.starts_with(b".") {
            return Ok(NameClass::NotConfiguration);
        }
        if is_shard_stem(stem) {
            Ok(NameClass::Member)
        } else {
            Err(SourceError::ShardName)
        }
    }

    /// Full shard-name pattern `^[a-z0-9][a-z0-9._-]*\.toml$`, decided byte by
    /// byte (no regex, no locale, no case folding).
    pub(super) fn is_shard_name(name: &[u8]) -> bool {
        let Some(stem) = name.strip_suffix(b".toml") else {
            return false;
        };
        is_shard_stem(stem)
    }

    fn is_shard_stem(stem: &[u8]) -> bool {
        let Some((first, rest)) = stem.split_first() else {
            return false;
        };
        let head_ok = first.is_ascii_lowercase() || first.is_ascii_digit();
        head_ok
            && rest.iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(*byte, b'.' | b'_' | b'-')
            })
    }

    fn read_member(directory: &Target, entry: &Entry) -> Result<String, SourceError> {
        let readable = reopen_directory(directory)?;
        let name = CString::new(entry.name.as_bytes()).map_err(|_| SourceError::ShardName)?;
        let target =
            open_at(&readable, name.as_c_str()).map_err(|_| SourceError::ChangedDuringRead)?;
        let meta = &target.meta;
        if meta.file_type().is_symlink() {
            return Err(SourceError::Symlink);
        }
        if !meta.is_file() {
            return Err(SourceError::ShardKind);
        }
        if meta.nlink() != 1 {
            return Err(SourceError::LinkCount);
        }
        if !owner_is_trusted(meta.uid()) {
            return Err(SourceError::Owner);
        }
        // `0o7777` also refuses setuid, setgid and sticky bits.
        if meta.mode() & 0o7777 != 0o600 {
            return Err(SourceError::Permissions);
        }
        let size = meta.size();
        if size == 0 || size > MAX_MEMBER_BYTES as u64 {
            return Err(SourceError::ShardTooLarge);
        }
        if Identity::of(meta) != entry.identity {
            return Err(SourceError::ChangedDuringRead);
        }
        read_verified(&target, MAX_MEMBER_BYTES, SourceError::ShardTooLarge)
    }

    /// Reopen a verified directory as a readable descriptor without any path
    /// resolution outside the directory itself: `openat(fd, ".", ...)`.
    fn reopen_directory(target: &Target) -> Result<File, SourceError> {
        // SAFETY: `target.fd` is a live directory descriptor, `c"."` is
        // NUL-terminated, and `openat` takes no variadic mode argument here.
        let raw = unsafe {
            libc::openat(
                target.fd.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(SourceError::ReadFailed);
        }
        // SAFETY: `raw` is a fresh, valid descriptor and is owned from here on.
        let directory = unsafe { File::from_raw_fd(raw) };
        let meta = metadata_of(&directory)?;
        if Identity::of(&meta) != Identity::of(&target.meta) {
            return Err(SourceError::ChangedDuringRead);
        }
        Ok(directory)
    }

    /// Open `/proc/self/fd` as a descriptor and verify it *is* procfs.
    ///
    /// The verification is `fstatfs` on the descriptor itself (not a path
    /// statfs), so the magic number cannot be swapped between check and use.
    /// Only `openat` relative to this verified anchor is used afterwards, so a
    /// numeric descriptor name can never re-traverse a caller-controlled path.
    pub(super) fn open_proc_fd_directory() -> Result<File, SourceError> {
        // SAFETY: static NUL-terminated path; no variadic mode argument; the
        // final component `fd` is a directory, so `O_NOFOLLOW` is legal.
        let raw = unsafe {
            libc::open(
                c"/proc/self/fd".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(SourceError::ReadFailed);
        }
        // SAFETY: `raw` is a fresh, valid descriptor and is owned from here on.
        let directory = unsafe { File::from_raw_fd(raw) };
        if !is_procfs(&directory)? {
            return Err(SourceError::ReadFailed);
        }
        Ok(directory)
    }

    fn is_procfs(fd: &File) -> Result<bool, SourceError> {
        // SAFETY: `fstatfs` writes one `statfs` into a valid, zeroed buffer for a
        // live descriptor; it takes no ownership and cannot fail silently.
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        let status = unsafe { libc::fstatfs(fd.as_raw_fd(), stat.as_mut_ptr()) };
        if status != 0 {
            return Err(SourceError::ReadFailed);
        }
        // SAFETY: `fstatfs` succeeded, so the whole structure is initialised.
        let stat = unsafe { stat.assume_init() };
        // `PROC_SUPER_MAGIC` from `linux/magic.h`; the untyped literal adopts
        // the field's own integer type, so no lossy or redundant cast exists.
        Ok(stat.f_type == 0x9fa0)
    }

    /// Reopen an already verified regular file for reading.
    ///
    /// The descriptor name is our own number, opened `openat`-relative to a
    /// descriptor whose procfs superblock was checked, and `O_NOFOLLOW` cannot
    /// be applied to the magic link itself. The guarantee is the identity
    /// comparison after the reopen: same device, inode, mode, owner, link count,
    /// size, mtime and ctime, or the read fails closed.
    fn reopen_file(target: &Target, flags: libc::c_int) -> Result<File, SourceError> {
        let proc_fd = open_proc_fd_directory()?;
        let name =
            CString::new(target.fd.as_raw_fd().to_string()).map_err(|_| SourceError::ReadFailed)?;
        // SAFETY: `proc_fd` is a live procfs directory descriptor, `name` is a
        // NUL-terminated numeric string, and `openat` takes no variadic mode
        // argument. `O_NONBLOCK`/`O_NOCTTY` keep a substituted FIFO or terminal
        // from blocking or acquiring a controlling terminal during this step.
        let raw = unsafe {
            libc::openat(
                proc_fd.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
            )
        };
        if raw < 0 {
            return Err(SourceError::ReadFailed);
        }
        // SAFETY: `raw` is a fresh, valid descriptor and is owned from here on.
        let file = unsafe { File::from_raw_fd(raw) };
        let meta = metadata_of(&file)?;
        if Identity::of(&meta) != Identity::of(&target.meta) {
            return Err(SourceError::ChangedDuringRead);
        }
        Ok(file)
    }

    /// Read at most `limit` bytes, measured on what was actually read, then
    /// re-fstat the descriptor to refuse growth, truncation or replacement.
    fn read_verified(
        target: &Target,
        limit: usize,
        too_large: SourceError,
    ) -> Result<String, SourceError> {
        decode_checked(read_verified_bytes(target, limit, too_large)?)
    }

    fn read_verified_bytes(
        target: &Target,
        limit: usize,
        too_large: SourceError,
    ) -> Result<Vec<u8>, SourceError> {
        let file = reopen_file(target, libc::O_RDONLY)?;
        let before = Identity::of(&target.meta);
        let mut bytes = Vec::with_capacity(limit.min(8 * 1024));
        let mut limited = (&file).take(limit as u64 + 1);
        limited
            .read_to_end(&mut bytes)
            .map_err(|_| SourceError::ReadFailed)?;
        if bytes.len() > limit {
            return Err(too_large);
        }
        let after = metadata_of(&file)?;
        if Identity::of(&after) != before || after.size() != bytes.len() as u64 {
            return Err(SourceError::ChangedDuringRead);
        }
        Ok(bytes)
    }

    /// UTF-8, no BOM, no NUL. The exact bytes are preserved: nothing is trimmed,
    /// re-terminated or normalised, so the caller sees the file as written.
    fn decode_checked(bytes: Vec<u8>) -> Result<String, SourceError> {
        if bytes.starts_with(b"\xEF\xBB\xBF") || bytes.contains(&0u8) {
            return Err(SourceError::CanonicalForm);
        }
        String::from_utf8(bytes).map_err(|_| SourceError::CanonicalForm)
    }

    /// Every metadata field that a same-owner rewrite can plausibly change
    /// without changing the inode. `atime` is deliberately absent: reading the
    /// file is allowed to update it.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct Identity {
        dev: u64,
        ino: u64,
        mode: u32,
        uid: u32,
        nlink: u64,
        size: u64,
        mtime: i64,
        mtime_nsec: i64,
        ctime: i64,
        ctime_nsec: i64,
    }

    impl Identity {
        pub(super) fn of(meta: &Metadata) -> Self {
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                mode: meta.mode(),
                uid: meta.uid(),
                nlink: meta.nlink(),
                size: meta.size(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            }
        }
    }

    /// One enumerated member: trusted name plus the identity captured when it
    /// was opened. The second pass must reproduce this exactly. `Debug` is
    /// deliberately not derived, so the name cannot surface through a debug
    /// print of internal state.
    #[derive(Eq, PartialEq)]
    struct Entry {
        name: String,
        identity: Identity,
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod platform_tests {
    use super::{SourceError, read};
    use std::path::Path;

    #[test]
    fn v4_source_refuses_secret_reads_off_linux() {
        assert_eq!(
            read(Path::new("edge.toml")).unwrap_err(),
            SourceError::SecretConfidentialityUnverified
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "source/tests.rs"]
mod tests;
