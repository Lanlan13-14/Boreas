//! White-box tests for the v4 source reader.
//!
//! These fixtures enter the reader at an already-open directory descriptor: the
//! fixture directory is a private `0700` directory owned by the effective user,
//! but the chain above it is the platform temp directory (usually
//! world-writable, so deliberately untrusted). The production chain walk is
//! therefore not part of most fixtures; `v4_source_untrusted_ancestors_...` and
//! `v4_source_ancestor_policy_...` cover that policy instead.
//!
//! No test parses TOML, starts a runtime, or touches the network. The module is
//! compiled only on Linux (see the `cfg` on `mod tests` in `source.rs`).

use super::linux::{
    Identity, NameClass, absolute_path, ancestor_metadata_ok, classify_name, is_shard_name,
    open_at, open_directory_at, open_proc_fd_directory, owner_is_trusted, source_from_target,
};
use super::{
    MAX_DOCUMENT_BYTES, MAX_MEMBER_BYTES, MAX_MEMBERS, MAX_SCAN_ENTRIES, Shape, Source,
    SourceError, read,
};
use std::ffi::{CString, OsStr};
use std::fs::{File, Permissions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Unique private fixture directory under the platform temp directory.
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "boreas-v4-source-{}-{}-{}",
            label,
            std::process::id(),
            stamp
        ));
        std::fs::create_dir(&root).unwrap();
        set_mode(&root, 0o700);
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// Mode actually kept by the filesystem, after any silent stripping of
/// setuid/setgid/sticky bits.
fn effective_mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().mode() & 0o7777
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> PathBuf {
    std::fs::write(path, bytes).unwrap();
    set_mode(path, mode);
    path.to_path_buf()
}

fn create_dir(path: &Path, mode: u32) -> PathBuf {
    std::fs::create_dir(path).unwrap();
    set_mode(path, mode);
    path.to_path_buf()
}

/// Enter the reader through a verified parent descriptor, exactly where the
/// production chain walk would hand over.
fn read_in(root: &Path, name: &str) -> Result<Source, SourceError> {
    let directory = File::open(root).unwrap();
    let name = CString::new(name).unwrap();
    let target = open_at(&directory, name.as_c_str())?;
    source_from_target(target)
}

fn make_fifo(path: &Path) {
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `name` is a valid NUL-terminated path under a private fixture
    // directory; `mkfifo` has no unsafe preconditions beyond a valid string.
    let result = unsafe { libc::mkfifo(name.as_ptr(), 0o600) };
    assert_eq!(result, 0, "mkfifo failed for the fixture");
}

#[test]
fn v4_source_reads_single_file_bytes_exactly() {
    let sandbox = Sandbox::new("single");
    let body = b"version = 4\nendpoint = \"direct://203.0.113.10:7443\"\n# no trailing newline";
    write_file(&sandbox.path("edge.toml"), body, 0o600);
    let source = read_in(&sandbox.root, "edge.toml").unwrap();
    assert_eq!(source.shape(), Shape::SingleFile);
    assert_eq!(source.members().len(), 1);
    assert_eq!(source.members()[0].name().label(), "<single>");
    assert_eq!(source.members()[0].text().as_bytes(), &body[..]);
    assert_eq!(source.total_bytes(), body.len());
    assert_eq!(source.ignored_entries(), 0);
}

#[test]
fn v4_source_directory_shards_are_sorted_and_others_ignored() {
    let sandbox = Sandbox::new("shards");
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    write_file(&shards.join("b.toml"), b"version = 4\n", 0o600);
    write_file(&shards.join("a.toml"), b"version = 4\n", 0o600);
    write_file(&shards.join("10.toml"), b"version = 4\n", 0o600);
    write_file(&shards.join("02.toml"), b"version = 4\n", 0o600);
    // Not configuration: hidden, wrong extension (including an all-uppercase
    // extension) and backup names.
    write_file(&shards.join(".hidden.toml"), b"ignored\n", 0o600);
    write_file(&shards.join("core.toml.bak"), b"ignored\n", 0o600);
    write_file(&shards.join("core.toml~"), b"ignored\n", 0o600);
    write_file(&shards.join("Upper.TOML"), b"ignored\n", 0o600);
    write_file(&shards.join("note.txt"), b"ignored\n", 0o600);

    let source = read_in(&sandbox.root, "shards").unwrap();
    assert_eq!(source.shape(), Shape::Directory);
    let labels: Vec<&str> = source
        .members()
        .iter()
        .map(|member| member.name().label())
        .collect();
    // ASCII byte order, not "natural" numeric order.
    assert_eq!(labels, ["02.toml", "10.toml", "a.toml", "b.toml"]);
    assert_eq!(source.members()[0].text(), "version = 4\n");
    assert_eq!(source.total_bytes(), 4 * "version = 4\n".len());
    assert_eq!(source.ignored_entries(), 5);
}

#[test]
fn v4_source_visible_toml_candidate_with_bad_stem_is_refused() {
    let sandbox = Sandbox::new("candidate");
    let candidates = ["Core.toml", "_core.toml", "core toml.toml", "CORE.toml"];
    for (index, name) in candidates.iter().copied().enumerate() {
        let directory = format!("candidate-{index}");
        let shards = create_dir(&sandbox.path(&directory), 0o700);
        write_file(&shards.join(name), b"version = 4\n", 0o600);
        assert_eq!(
            read_in(&sandbox.root, &directory).unwrap_err(),
            SourceError::ShardName,
            "{name} was silently skipped"
        );
    }
}

#[test]
fn v4_source_hidden_candidate_is_not_configuration() {
    let sandbox = Sandbox::new("hidden-candidate");
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    // Hidden wins over the malformed stem: a hidden name is never configuration.
    write_file(&shards.join(".Core.toml"), b"version = 4\n", 0o600);
    assert_eq!(
        read_in(&sandbox.root, "shards").unwrap_err(),
        SourceError::ShardEmpty
    );
}

#[test]
fn v4_source_file_mode_must_be_exactly_0600() {
    let sandbox = Sandbox::new("mode");
    let path = sandbox.path("edge.toml");
    write_file(&path, b"version = 4\n", 0o600);
    assert!(read_in(&sandbox.root, "edge.toml").is_ok());
    // Group/world bits, missing owner bits, and setuid/setgid/sticky are all
    // exact-mode mismatches (`mode & 0o7777`).
    for mode in [0o644, 0o604, 0o400, 0o700, 0o000, 0o4600, 0o2600, 0o1600] {
        set_mode(&path, mode);
        if effective_mode(&path) != mode {
            // The filesystem silently stripped the special bit; nothing to test.
            continue;
        }
        assert_eq!(
            read_in(&sandbox.root, "edge.toml").unwrap_err(),
            SourceError::Permissions,
            "mode {mode:o} was accepted"
        );
    }

    // The same exact-mode rule applies to a directory member.
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    let member = write_file(&shards.join("a.toml"), b"version = 4\n", 0o600);
    set_mode(&member, 0o4600);
    if effective_mode(&member) == 0o4600 {
        assert_eq!(
            read_in(&sandbox.root, "shards").unwrap_err(),
            SourceError::Permissions
        );
    }
}

#[test]
fn v4_source_file_must_not_have_hard_links() {
    let sandbox = Sandbox::new("hardlink");
    let path = write_file(&sandbox.path("edge.toml"), b"version = 4\n", 0o600);
    std::fs::hard_link(&path, sandbox.path("alias.toml")).unwrap();
    assert_eq!(
        read_in(&sandbox.root, "edge.toml").unwrap_err(),
        SourceError::LinkCount
    );

    let shards = create_dir(&sandbox.path("shards"), 0o700);
    let member = write_file(&shards.join("a.toml"), b"version = 4\n", 0o600);
    std::fs::hard_link(&member, sandbox.path("member-alias")).unwrap();
    assert_eq!(
        read_in(&sandbox.root, "shards").unwrap_err(),
        SourceError::LinkCount
    );
}

#[test]
fn v4_source_final_symlink_is_refused_in_both_shapes() {
    let sandbox = Sandbox::new("symlink");
    let real = write_file(&sandbox.path("real.toml"), b"version = 4\n", 0o600);
    std::os::unix::fs::symlink(&real, sandbox.path("edge.toml")).unwrap();
    assert_eq!(
        read_in(&sandbox.root, "edge.toml").unwrap_err(),
        SourceError::Symlink
    );

    let shards = create_dir(&sandbox.path("shards"), 0o700);
    std::os::unix::fs::symlink(&real, shards.join("linked.toml")).unwrap();
    assert_eq!(
        read_in(&sandbox.root, "shards").unwrap_err(),
        SourceError::Symlink
    );

    let target_dir = create_dir(&sandbox.path("real-dir"), 0o700);
    std::os::unix::fs::symlink(&target_dir, sandbox.path("dir-link.toml")).unwrap();
    assert_eq!(
        read_in(&sandbox.root, "dir-link.toml").unwrap_err(),
        SourceError::Symlink
    );
}

#[test]
fn v4_source_symlinked_ancestor_component_is_refused() {
    let sandbox = Sandbox::new("ancestor-link");
    let real = create_dir(&sandbox.path("real"), 0o700);
    std::os::unix::fs::symlink(&real, sandbox.path("alias")).unwrap();
    let base = File::open(&sandbox.root).unwrap();
    let alias = CString::new("alias").unwrap();
    assert_eq!(
        open_directory_at(&base, alias.as_c_str()).unwrap_err(),
        SourceError::AncestorUnsafe
    );
}

#[test]
fn v4_source_non_regular_shard_and_target_are_refused() {
    let sandbox = Sandbox::new("non-regular");
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    make_fifo(&shards.join("fifo.toml"));
    let shards_fd = File::open(&shards).unwrap();
    let socket_path = format!("/proc/self/fd/{}/socket.toml", shards_fd.as_raw_fd());
    let _listener = std::os::unix::net::UnixListener::bind(socket_path).unwrap();
    std::fs::create_dir(shards.join("nested.toml")).unwrap();

    let error = read_in(&sandbox.root, "shards").unwrap_err();
    assert!(
        matches!(error, SourceError::ShardKind),
        "unexpected error {error:?}"
    );

    // A FIFO as the whole document must be refused without blocking on it.
    make_fifo(&sandbox.path("pipe.toml"));
    assert_eq!(
        read_in(&sandbox.root, "pipe.toml").unwrap_err(),
        SourceError::NotRegular
    );
}

#[test]
fn v4_source_member_and_document_size_limits() {
    let sandbox = Sandbox::new("size");
    // Exactly one MAX_MEMBER_BYTES shard is legal; one byte more is not, even though a
    // single-file document could still hold it.
    let exact = create_dir(&sandbox.path("exact"), 0o700);
    write_file(&exact.join("a.toml"), &b"a".repeat(MAX_MEMBER_BYTES), 0o600);
    assert_eq!(
        read_in(&sandbox.root, "exact").unwrap().total_bytes(),
        MAX_MEMBER_BYTES
    );
    let over = create_dir(&sandbox.path("over"), 0o700);
    write_file(
        &over.join("a.toml"),
        &b"a".repeat(MAX_MEMBER_BYTES + 1),
        0o600,
    );
    assert_eq!(
        read_in(&sandbox.root, "over").unwrap_err(),
        SourceError::ShardTooLarge
    );

    let document = sandbox.path("document.toml");
    write_file(&document, &b"a".repeat(MAX_DOCUMENT_BYTES), 0o600);
    assert!(read_in(&sandbox.root, "document.toml").is_ok());
    write_file(&document, &b"a".repeat(MAX_DOCUMENT_BYTES + 1), 0o600);
    assert_eq!(
        read_in(&sandbox.root, "document.toml").unwrap_err(),
        SourceError::TooLarge
    );
}

#[test]
fn v4_source_directory_total_and_count_limits() {
    let sandbox = Sandbox::new("totals");
    let total = create_dir(&sandbox.path("total"), 0o700);
    let shard_len = MAX_MEMBER_BYTES / 4;
    for index in 0..(MAX_DOCUMENT_BYTES / shard_len + 1) {
        write_file(
            &total.join(format!("{index:02}.toml")),
            &b"a".repeat(shard_len),
            0o600,
        );
    }
    assert_eq!(
        read_in(&sandbox.root, "total").unwrap_err(),
        SourceError::TooLarge
    );

    let count = create_dir(&sandbox.path("count"), 0o700);
    for index in 0..(MAX_MEMBERS + 1) {
        write_file(
            &count.join(format!("{index:02}.toml")),
            b"version = 4\n",
            0o600,
        );
    }
    assert_eq!(
        read_in(&sandbox.root, "count").unwrap_err(),
        SourceError::ShardCount
    );
}

#[test]
fn v4_source_directory_scan_budget_is_bounded() {
    let sandbox = Sandbox::new("scan-budget");
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    // One entry past the scan budget, all of them non-configuration names: a
    // hostile directory cannot make the reader walk without bound.
    for index in 0..=MAX_SCAN_ENTRIES {
        write_file(&shards.join(format!("note-{index:04}.txt")), b"x", 0o600);
    }
    assert_eq!(
        read_in(&sandbox.root, "shards").unwrap_err(),
        SourceError::ShardCount
    );
}

#[test]
fn v4_source_empty_document_and_empty_directory_are_refused() {
    let sandbox = Sandbox::new("empty");
    write_file(&sandbox.path("empty.toml"), b"", 0o600);
    assert_eq!(
        read_in(&sandbox.root, "empty.toml").unwrap_err(),
        SourceError::TooLarge
    );
    create_dir(&sandbox.path("empty-dir"), 0o700);
    assert_eq!(
        read_in(&sandbox.root, "empty-dir").unwrap_err(),
        SourceError::ShardEmpty
    );
}

#[test]
fn v4_source_encoding_refusals_and_verbatim_preservation() {
    let sandbox = Sandbox::new("encoding");
    let cases: [(&str, &[u8]); 3] = [
        ("bom.toml", b"\xEF\xBB\xBFversion = 4\n"),
        ("nul.toml", b"version = 4\n\0"),
        ("utf8-broken.toml", b"version = 4\n\xFF"),
    ];
    for (name, body) in cases {
        write_file(&sandbox.path(name), body, 0o600);
        assert_eq!(
            read_in(&sandbox.root, name).unwrap_err(),
            SourceError::CanonicalForm,
            "{name} was accepted"
        );
    }

    // Valid UTF-8 (including non-ASCII comments and no trailing newline) is
    // returned byte for byte; the reader is not a TOML normaliser.
    let body = "version = 4\n# 注释 without trailing newline";
    write_file(&sandbox.path("ok.toml"), body.as_bytes(), 0o600);
    let source = read_in(&sandbox.root, "ok.toml").unwrap();
    assert_eq!(source.members()[0].text(), body);
}

#[test]
fn v4_source_directory_mode_must_be_exactly_0700() {
    let sandbox = Sandbox::new("dir-mode");
    // Sticky/setgid directories are refused by the same `0o7777` comparison.
    for mode in [0o755, 0o750, 0o701, 0o700, 0o1700, 0o2700] {
        let name = format!("shards-{mode:o}");
        let shards = create_dir(&sandbox.path(&name), 0o700);
        write_file(&shards.join("a.toml"), b"version = 4\n", 0o600);
        set_mode(&shards, mode);
        if effective_mode(&shards) != mode {
            continue;
        }
        let result = read_in(&sandbox.root, &name);
        if mode == 0o700 {
            assert!(result.is_ok(), "0700 was refused");
        } else {
            assert_eq!(
                result.unwrap_err(),
                SourceError::Permissions,
                "mode {mode:o} was accepted"
            );
        }
    }
}

#[test]
fn v4_source_path_traversal_and_ambiguity_are_refused_before_io() {
    for path in ["", ".", "..", "../edge.toml", "a/../../edge.toml", "/"] {
        assert_eq!(
            read(Path::new(path)).unwrap_err(),
            SourceError::PathAmbiguous,
            "{path:?} was accepted"
        );
    }
    let with_nul = Path::new(OsStr::from_bytes(b"edge\0.toml"));
    assert_eq!(read(with_nul).unwrap_err(), SourceError::PathAmbiguous);
}

#[test]
fn v4_source_relative_paths_anchor_at_the_current_directory() {
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        absolute_path(Path::new("edge.toml")).unwrap(),
        cwd.join("edge.toml")
    );
    assert_eq!(
        absolute_path(Path::new("./edge.toml")).unwrap(),
        cwd.join("edge.toml")
    );
    assert_eq!(
        absolute_path(Path::new("/etc/boreas/core.toml")).unwrap(),
        PathBuf::from("/etc/boreas/core.toml")
    );
}

#[test]
fn v4_source_untrusted_ancestor_chain_is_refused_end_to_end() {
    let sandbox = Sandbox::new("ancestor-chain");
    let file = sandbox.path("edge.toml");
    write_file(&file, b"version = 4\n", 0o600);
    let temp = std::env::temp_dir();
    let temp_meta = std::fs::metadata(&temp).unwrap();
    if temp_meta.mode() & 0o022 == 0 {
        // A private TMPDIR cannot demonstrate the refusal; the predicate test
        // below covers the policy itself.
        return;
    }
    assert_eq!(read(&file).unwrap_err(), SourceError::AncestorUnsafe);
}

#[test]
fn v4_source_ancestor_policy_requires_trusted_owner_and_no_group_write() {
    let sandbox = Sandbox::new("ancestor-policy");
    let strict = create_dir(&sandbox.path("strict"), 0o700);
    assert!(ancestor_metadata_ok(&std::fs::metadata(&strict).unwrap()));
    let group_write = create_dir(&sandbox.path("group-write"), 0o775);
    assert!(!ancestor_metadata_ok(
        &std::fs::metadata(&group_write).unwrap()
    ));
    let world_write = create_dir(&sandbox.path("world-write"), 0o777);
    assert!(!ancestor_metadata_ok(
        &std::fs::metadata(&world_write).unwrap()
    ));
    let plain = write_file(&sandbox.path("plain"), b"x", 0o600);
    assert!(!ancestor_metadata_ok(&std::fs::metadata(&plain).unwrap()));
}

#[test]
fn v4_source_owner_trust_predicate() {
    assert!(owner_is_trusted(0));
    // SAFETY: `geteuid` is a pure getter with no preconditions.
    let effective = unsafe { libc::geteuid() };
    assert!(owner_is_trusted(effective));
    if effective != u32::MAX {
        assert!(!owner_is_trusted(effective + 1));
    }
}

#[test]
fn v4_source_name_pattern_accepts_only_lowercase_ascii_toml() {
    let accepted: [&[u8]; 4] = [b"00.toml", b"core.toml", b"a.b-c_d0.toml", b"9.toml"];
    for name in accepted {
        assert!(is_shard_name(name), "{name:?} was rejected");
    }
    let rejected: [&[u8]; 12] = [
        b"Core.toml",
        b"core.TOML",
        b".core.toml",
        b"_core.toml",
        b"-core.toml",
        b"core toml.toml",
        b"core",
        b".toml",
        b"x.toml~",
        b"x.toml.swp",
        b"x.toml.bak",
        b"\xFF.toml",
    ];
    for name in rejected {
        assert!(!is_shard_name(name), "{name:?} was accepted");
    }
}

#[test]
fn v4_source_name_classification_is_explicit() {
    for name in ["00.toml", "core.toml", "a.b-c_d0.toml"] {
        assert_eq!(
            classify_name(name.as_bytes()).unwrap(),
            NameClass::Member,
            "{name}"
        );
    }
    // Hidden, wrong extension (including all-uppercase), and backup names are
    // not configuration.
    for name in [
        ".hidden.toml",
        ".toml",
        "core.TOML",
        "Upper.TOML",
        "x.toml~",
        "x.toml.bak",
        "note.txt",
    ] {
        assert_eq!(
            classify_name(name.as_bytes()).unwrap(),
            NameClass::NotConfiguration,
            "{name}"
        );
    }
    // A visible `.toml` name with an illegal stem is a human candidate, not a
    // silent skip.
    for name in ["Core.toml", "CORE.toml", "_core.toml", "core toml.toml"] {
        assert_eq!(
            classify_name(name.as_bytes()),
            Err(SourceError::ShardName),
            "{name}"
        );
    }
}

#[test]
fn v4_source_ignored_entries_are_never_opened() {
    let sandbox = Sandbox::new("ignored-unopened");
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    write_file(&shards.join("a.toml"), b"version = 4\n", 0o600);
    // Not-configuration entries must not be opened, policy-checked, or cause
    // an error even when the entry itself is a symlink, a FIFO, or an
    // insecure-mode file: classification happens before any open.
    let real = write_file(&shards.join("real-target.toml"), b"version = 4\n", 0o600);
    std::os::unix::fs::symlink(&real, shards.join(".hidden-link.toml")).unwrap();
    std::os::unix::fs::symlink(&real, shards.join("backup.toml.bak")).unwrap();
    std::os::unix::fs::symlink(&real, shards.join("note.txt")).unwrap();
    make_fifo(&shards.join(".fifo.toml"));
    write_file(&shards.join("insecure.bak"), b"ignored\n", 0o777);

    let source = read_in(&sandbox.root, "shards").unwrap();
    let labels: Vec<&str> = source
        .members()
        .iter()
        .map(|member| member.name().label())
        .collect();
    assert_eq!(labels, ["a.toml", "real-target.toml"]);
    assert_eq!(source.ignored_entries(), 5);
}

#[test]
fn v4_source_nested_subdirectories_are_ignored_not_recursed() {
    let sandbox = Sandbox::new("nested");
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    write_file(&shards.join("a.toml"), b"version = 4\n", 0o600);
    // A nested directory is below the view: it is counted as ignored and
    // its contents are never enumerated or read.
    let nested = create_dir(&shards.join("nested"), 0o700);
    write_file(&nested.join("b.toml"), b"version = 4\n", 0o600);
    let nested_toml_dir = create_dir(&shards.join("dir.toml-backup"), 0o700);
    write_file(&nested_toml_dir.join("c.toml"), b"version = 4\n", 0o600);

    let source = read_in(&sandbox.root, "shards").unwrap();
    let labels: Vec<&str> = source
        .members()
        .iter()
        .map(|member| member.name().label())
        .collect();
    assert_eq!(labels, ["a.toml"]);
    assert_eq!(source.ignored_entries(), 2);
}

#[test]
fn v4_source_directory_total_at_document_limit_is_accepted_and_overflow_refused() {
    let sandbox = Sandbox::new("total-exact");
    let exact = create_dir(&sandbox.path("exact"), 0o700);
    for index in 0..(MAX_DOCUMENT_BYTES / MAX_MEMBER_BYTES) {
        write_file(
            &exact.join(format!("{index:02}.toml")),
            &b"a".repeat(MAX_MEMBER_BYTES),
            0o600,
        );
    }
    let source = read_in(&sandbox.root, "exact").unwrap();
    assert_eq!(source.total_bytes(), MAX_DOCUMENT_BYTES);

    write_file(&exact.join("04.toml"), b"x", 0o600);
    assert_eq!(
        read_in(&sandbox.root, "exact").unwrap_err(),
        SourceError::TooLarge
    );
}

#[test]
fn v4_source_identity_notices_metadata_changes() {
    let sandbox = Sandbox::new("identity");
    let path = write_file(&sandbox.path("edge.toml"), b"version = 4\n", 0o600);
    let file = File::open(&path).unwrap();
    let before = Identity::of(&file.metadata().unwrap());
    let again = Identity::of(&file.metadata().unwrap());
    assert_eq!(before, again);

    let mut appender = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    appender.write_all(b"\n").unwrap();
    drop(appender);
    let reopened = File::open(&path).unwrap();
    assert_ne!(before, Identity::of(&reopened.metadata().unwrap()));
}

#[test]
fn v4_source_proc_fd_anchor_is_verified_procfs() {
    let anchor = open_proc_fd_directory().expect("the Linux reader requires a verified procfs");
    let metadata = anchor.metadata().unwrap();
    assert!(metadata.is_dir());
}

#[test]
fn v4_source_debug_never_prints_names_or_bytes() {
    let sandbox = Sandbox::new("debug");
    let shards = create_dir(&sandbox.path("shards"), 0o700);
    write_file(
        &shards.join("a.toml"),
        b"version = 4\nsecret-shaped-body",
        0o600,
    );
    let source = read_in(&sandbox.root, "shards").unwrap();
    let rendered = format!("{source:?}");
    for forbidden in ["a.toml", "version", "secret-shaped-body"] {
        assert!(
            !rendered.contains(forbidden),
            "Debug leaked {forbidden:?}: {rendered}"
        );
    }
    let member = &source.members()[0];
    assert!(!format!("{:?}", member.name()).contains("a.toml"));
    assert!(!format!("{member:?}").contains("a.toml"));
}

#[test]
fn v4_source_diagnostics_never_echo_paths_names_or_bytes() {
    let sandbox = Sandbox::new("canary");
    let canary = "canary-name-DO-NOT-ECHO-7f3a";
    write_file(
        &sandbox.path(canary),
        b"\xEF\xBB\xBFversion = 4\n# CANARY-SECRET-DO-NOT-ECHO-7f3a\n",
        0o600,
    );
    let error = read_in(&sandbox.root, canary).unwrap_err();
    assert_eq!(error, SourceError::CanonicalForm);
    let text = format!("{error}");
    for forbidden in [canary, "CANARY-SECRET", "version", "<single>"] {
        assert!(
            !text.contains(forbidden),
            "diagnostic leaked {forbidden:?}: {text}"
        );
    }
    let root_text = sandbox.root.to_string_lossy().into_owned();
    assert!(!text.contains(root_text.as_str()));
}
