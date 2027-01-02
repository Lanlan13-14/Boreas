// Unit tests for the native v4 startup grammar, gates and secure state root.
//
// These never open a real network socket and never need a root-owned
// production path. Process-level namespace/TUN fixtures remain in CI.

use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use super::super::super::model::Config;
use super::super::super::{load, merge, source};
use super::{
    ATTACHMENT_STATE, AcceptScan, CORE_CLASSES, DEFAULT_STREAMS_PER_SESSION, DurableStore,
    EDGE_CLASSES, HELLO_CONN_WINDOW, HELLO_MAX_FRAME, PeerEntrance, REJECT_BACKOFF,
    REJECT_BACKOFF_CAP, RunError, StateRoot, accept_scan, admission_expiry, advance_time,
    SessionSlots, classify_peer_role, clip_limits, clip_limits_for, gate, hello_limits_for, is_attach_fin,
    is_core_attach_fin, limits_for, peer_ingress_rejection, peer_named_rejection, reject_pause,
    retryable_establishment, sockets_overlap, time_before_expiry, time_not_before,
    transport_name,
};
use boreas_tunnel::v4_endpoint::V4Transport;

mod core_relay_netns {
    include!("core_relay_netns_tests.rs");
}

mod dynamic_live {
    use super::*;
    include!("dynamic_live_owner_tests.rs");
}

mod core_relay {
    include!("core_relay_tests.rs");
}

fn load_error_is_bind(text: &str) -> bool {
    match load::validate(
        source::Shape::SingleFile,
        &[merge::Part::new(0, "<test>", text)],
    ) {
        Ok(_) => false,
        Err(error) => {
            let rendered = error.to_string();
            rendered.contains("same socket") || rendered.contains("cannot be proven")
        }
    }
}

fn config_from(text: &str) -> Config {
    load::validate(
        source::Shape::SingleFile,
        &[merge::Part::new(0, "<test>", text)],
    )
    .expect("fixture must validate")
}

fn edge_text(dynamic: bool, address: &str) -> String {
    let address = if dynamic {
        String::new()
    } else {
        format!("address = \"{address}\"\n")
    };
    format!(
        "version = 4\n\
         endpoint = \"direct://192.0.2.7:7443\"\n\
         {address}\
         [credential]\n\
         private = \"fixture-private\"\n\
         [trust]\n\
         network = \"00112233445566778899aabbccddeeff\"\n\
         root-pin = \"fixture-pin\"\n\
         policy = \"fixture-policy\"\n"
    )
}

fn edge_config(dynamic: bool) -> Config {
    config_from(&edge_text(dynamic, "10.20.0.2/32"))
}

fn core_text(enrollment: bool, second_listener: bool) -> String {
    let grant = if enrollment {
        "enrollment-grant = \"fixture-enrollment-grant\"\n"
    } else {
        ""
    };
    let enrollment = if enrollment {
        "[enrollment]\nenabled = true\n"
    } else {
        ""
    };
    let second = if second_listener {
        "[[listen]]\n\
         transport = \"wss\"\n\
         address = \"127.0.0.1:8443\"\n\
         advertise = \"wss://core.example.test/tunnel\"\n\
         certificate-chain = \"fixture-chain\"\n\
         private-key = \"fixture-key\"\n"
    } else {
        ""
    };
    format!(
        "version = 4\n\
         [node]\n\
         role = \"core\"\n\
         private = \"fixture-private\"\n\
         root-grant = \"fixture-root-grant\"\n\
         revocation-grant = \"fixture-revocation-grant\"\n\
         {grant}\
         [trust]\n\
         network = \"00112233445566778899aabbccddeeff\"\n\
         root-pin = \"fixture-pin\"\n\
         policy = \"fixture-policy\"\n\
         [[listen]]\n\
         transport = \"direct\"\n\
         address = \"127.0.0.1:7443\"\n\
         advertise = \"direct://192.0.2.7:7443\"\n\
         {second}\
         {enrollment}"
    )
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "boreas-v4-run-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("temp root");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("temp mode");
        Self(path)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn runtime_accepts_only_one_path_shaped_argument() {
    let call = |args: &[&str]| {
        let args = args.iter().copied().map(String::from).collect::<Vec<_>>();
        super::super::super::run::path_argument(&args).map(str::to_owned)
    };
    assert_eq!(call(&["edge.toml"]).as_deref(), Some("edge.toml"));
    assert_eq!(call(&["./shards"]).as_deref(), Some("./shards"));
    assert_eq!(
        call(&["/etc/boreas/net/core"]).as_deref(),
        Some("/etc/boreas/net/core")
    );
    assert_eq!(call(&["status"]), None);
    assert_eq!(call(&["boreas"]), None);
    assert_eq!(call(&["--config"]), None);
    assert_eq!(call(&["a.toml", "b.toml"]), None);
    assert_eq!(call(&["bad\npath.toml"]), None);
}

#[test]
fn startup_clock_must_never_recede_below_its_trusted_floor() {
    assert_eq!(time_not_before(100, 100).unwrap(), 100);
    assert_eq!(time_not_before(101, 100).unwrap(), 101);
    assert!(matches!(time_not_before(99, 100), Err(RunError::Time)));
    let mut floor = 100;
    assert_eq!(advance_time(&mut floor, 150, 100).unwrap(), 150);
    assert!(matches!(
        advance_time(&mut floor, 120, 100),
        Err(RunError::Time)
    ));
    assert_eq!(floor, 150);
    assert!(matches!(
        advance_time(&mut floor, 160, 170),
        Err(RunError::Time)
    ));
    assert_eq!(floor, 150);
    assert_eq!(advance_time(&mut floor, 170, 170).unwrap(), 170);
}

#[test]
fn runtime_reports_precise_revocation_fence_failure_without_opening_gate() {
    use super::super::super::revocation_fence::{Action, FenceError, RevocationFence};
    let fence_error = RevocationFence::unavailable()
        .check(Action::Startup)
        .unwrap_err();
    assert!(matches!(&fence_error, FenceError::ProviderUnavailable));

    let error = RunError::RevocationFence(fence_error);
    assert_eq!(
        error.code(),
        "E_RUNTIME_REVOCATION_RECONCILIATION_UNAVAILABLE"
    );
    let message = error.to_string();
    assert!(message.contains("authenticated live Core reconciliation provider is not installed"));
    assert!(message.contains("durable anti-rollback"));
    assert!(message.contains("atomic resource fencing"));

    // The generic "not wired" is gone: each missing business owner is a
    // distinct typed prerequisite under one stable code, and none of them
    // authorizes a packet.
    for (prerequisite, name) in [
        (
            super::BusinessPrerequisite::PacketAuthority,
            "packet authority",
        ),
        (
            super::BusinessPrerequisite::TransportFence,
            "transport fence",
        ),
        (
            super::BusinessPrerequisite::E2eAndDispatcher,
            "E2E identity and control dispatcher",
        ),
        (
            super::BusinessPrerequisite::TunAndRoute,
            "TUN packet and route owner",
        ),
    ] {
        let error = super::missing_business_prerequisite(prerequisite);
        assert_eq!(error.code(), "E_RUNTIME_BUSINESS_PREREQUISITE");
        let message = error.to_string();
        assert!(message.contains(name), "{message}");
        assert!(message.contains("no packet was forwarded"));
        assert!(message.contains("no node was started"));
    }
    // Untouched protocol violations stay under their own codes.
    let attach = RunError::AttachProtocol;
    assert_eq!(attach.code(), "E_RUNTIME_ATTACH_PROTOCOL");
    assert!(attach.to_string().contains("bilateral FIN protocol"));
    let business = RunError::BusinessProtocol;
    assert_eq!(business.code(), "E_RUNTIME_BUSINESS_PROTOCOL");
    assert!(business.to_string().contains("session protocol"));
}

#[test]
fn shared_entrance_routes_roles_to_distinct_drivers() {
    // Role is TLS-verified by the named handshake; routing happens before any
    // HELLO bytes are read. Only Edge reaches `attach_core`, only Core
    // reaches `drive_core_reconciliation`, and every other role is attached
    // via neither path.
    assert_eq!(
        classify_peer_role(boreas_crypto::NodeRole::Edge),
        PeerEntrance::Edge
    );
    assert_eq!(
        classify_peer_role(boreas_crypto::NodeRole::Core),
        PeerEntrance::Core
    );
    assert_eq!(
        classify_peer_role(boreas_crypto::NodeRole::EnrollmentService),
        PeerEntrance::Unsupported
    );
    assert_ne!(
        classify_peer_role(boreas_crypto::NodeRole::Core),
        PeerEntrance::Edge
    );
    assert_ne!(
        classify_peer_role(boreas_crypto::NodeRole::Edge),
        PeerEntrance::Core
    );
}

#[test]
fn retry_is_limited_to_path_failures() {
    use boreas_tunnel::v4_hello_exchange::HelloExchangeError as Hello;
    use boreas_tunnel::v4_inner_named::NamedInnerError as Named;
    use boreas_tunnel::v4_transport::V4TransportError as Transport;
    use boreas_tunnel::ws::WsError;
    assert!(retryable_establishment(&RunError::Dial(Transport::Dial(
        std::io::ErrorKind::ConnectionRefused
    ))));
    assert!(retryable_establishment(&RunError::Dial(Transport::Io(
        std::io::ErrorKind::ConnectionReset
    ))));
    assert!(!retryable_establishment(&RunError::Dial(Transport::Dial(
        std::io::ErrorKind::PermissionDenied
    ))));
    assert!(!retryable_establishment(&RunError::Dial(Transport::Io(
        std::io::ErrorKind::InvalidData
    ))));
    assert!(retryable_establishment(&RunError::Named(Named::Deadline)));
    assert!(retryable_establishment(&RunError::Named(Named::Transport)));
    assert!(!retryable_establishment(&RunError::Named(Named::Handshake)));
    assert!(retryable_establishment(&RunError::Hello(Hello::Closed)));
    // After a reboot the network and the name server may not be up yet.
    for kind in [
        std::io::ErrorKind::NetworkUnreachable,
        std::io::ErrorKind::HostUnreachable,
        std::io::ErrorKind::NetworkDown,
    ] {
        assert!(retryable_establishment(&RunError::Dial(Transport::Dial(kind))));
    }
    assert!(retryable_establishment(&RunError::Dial(Transport::Resolve(
        std::io::ErrorKind::Other
    ))));
    // A CDN answers 5xx while its origin, the Core, restarts.
    for error in [
        WsError::Unavailable(521),
        WsError::Closed,
        WsError::Io(std::io::ErrorKind::ConnectionReset),
    ] {
        assert!(retryable_establishment(&RunError::Dial(Transport::Upgrade(error))));
    }
    for error in [
        WsError::BadStatus,
        WsError::BadUpgrade,
        WsError::BadAcceptKey,
        WsError::Io(std::io::ErrorKind::InvalidData),
    ] {
        assert!(!retryable_establishment(&RunError::Dial(Transport::Upgrade(error))));
    }
    assert!(!retryable_establishment(&RunError::Dial(Transport::OuterTls(
        "outer TLS rejected the connection"
    ))));
    assert!(!retryable_establishment(&RunError::Dial(
        Transport::Redirect(boreas_tunnel::WsEndpointError::RedirectLoop)
    )));
    assert!(!retryable_establishment(&RunError::Named(
        Named::CoreBinding
    )));
    assert!(!retryable_establishment(&RunError::Hello(Hello::Io(
        std::io::ErrorKind::InvalidData
    ))));
    assert!(!retryable_establishment(&RunError::Attach(
        super::AttachError::Io
    )));
    for error in [super::AttachError::TransportLost, super::AttachError::HeartbeatTimeout] {
        assert!(retryable_establishment(&RunError::Attach(error)));
    }
    assert!(retryable_establishment(&RunError::AttachTimeout));
    // This clock is behind the Core's, as it may be right after a reboot.
    assert!(retryable_establishment(&RunError::Attach(
        super::AttachError::Attachment(boreas_pki::v4_attach::Error::NotYetValid)
    )));
    assert!(!retryable_establishment(&RunError::Attach(
        super::AttachError::Attachment(boreas_pki::v4_attach::Error::InvalidMlDsaSignature)
    )));
    assert!(!retryable_establishment(&RunError::Attach(
        super::AttachError::EpochReplay
    )));
    for error in [super::SessionError::TransportLost, super::SessionError::HeartbeatTimeout] {
        assert!(retryable_establishment(&RunError::Business(error)));
    }
    assert!(!retryable_establishment(&RunError::Business(
        super::SessionError::Authorization
    )));
    assert!(!retryable_establishment(&RunError::Business(
        super::SessionError::Protocol
    )));
    assert!(!retryable_establishment(
        &super::missing_business_prerequisite(super::BusinessPrerequisite::PacketAuthority)
    ));
    assert!(!retryable_establishment(&RunError::AttachProtocol));
    assert!(!retryable_establishment(&RunError::BusinessProtocol));
    assert!(!retryable_establishment(&RunError::DurableConflict));
}

#[test]
fn gate_admits_dynamic_edge_shape_but_runtime_owner_fails_closed() {
    let dynamic = edge_config(true);
    assert!(gate(&dynamic).is_ok());
    assert!(super::is_dynamic_edge(&dynamic));
    assert!(!super::is_dynamic_edge(&edge_config(false)));
    assert_eq!(
        RunError::DynamicAddressLiveOwnerMissing.code(),
        "E_RUNTIME_DYNAMIC_LIVE_OWNER_MISSING"
    );
    assert!(
        RunError::DynamicAddressLiveOwnerMissing
            .to_string()
            .contains("production allocator and CurrentState owner")
    );
    assert!(gate(&edge_config(false)).is_ok());

    let core = config_from(&core_text(false, false));
    assert!(gate(&core).is_ok());
    let core = config_from(&core_text(false, true));
    assert!(
        gate(&core).is_ok(),
        "Direct and WSS on distinct sockets are the proposal's two-entry Core"
    );
    let mixed = core_text(false, false)
        .replace("address = \"127.0.0.1:7443\"", "address = \"0.0.0.0:7443\"")
        + "\
         [[listen]]\n\
         transport = \"wss\"\n\
         address = \"0.0.0.0:7443\"\n\
         advertise = \"wss://core.example.test/tunnel\"\n\
         certificate-chain = \"fixture-chain\"\n\
         private-key = \"fixture-key\"\n";
    // Schema refuses the unproven same-port overlap before the runtime gate.
    // The classifier itself is covered by `same_socket_never_shares_a_transport`.
    assert!(load_error_is_bind(&mixed));
    // The schema never emits two listeners of one transport. A hand-built
    // model still has to be refused here, or both sockets would be Direct.
    let mut doubled = core.clone();
    if let super::super::super::model::Body::Core(body) = &mut doubled.body {
        body.listeners.push(body.listeners[0].clone());
    }
    assert!(matches!(gate(&doubled), Err(RunError::ListenerTransport)));
    let core = config_from(&core_text(true, false));
    assert!(matches!(gate(&core), Err(RunError::EnrollmentUnsupported)));
    let mut online = core_text(true, false);
    online.push_str(
        "mode = \"online\"\nstate = \"enrollment.journal\"\n\
         csr-pop = \"mldsa65-pkcs10\"\nidentity-ttl-seconds = 3600\n",
    );
    let core = config_from(&online);
    assert!(matches!(
        gate(&core),
        Err(RunError::EnrollmentNotProvisioned)
    ));
}
#[test]
fn state_root_is_derived_from_config_only() {
    let root = TempRoot::new("derive");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).expect("derived root");
    assert_eq!(
        derived.path,
        root.0
            .join("v4")
            .join("00112233445566778899aabbccddeeff")
            .join("edge")
            .join("default")
    );
    derived.ensure().expect("secured state root");
    let meta = fs::symlink_metadata(&derived.path).expect("state metadata");
    assert!(meta.is_dir());
    assert_eq!(meta.mode() & 0o777, 0o700);
    assert_eq!(meta.uid(), unsafe { libc::geteuid() });
    assert!(derived.path.ends_with("edge/default"));
}

#[test]
fn state_root_refuses_open_mode_and_symlink_leaf() {
    let root = TempRoot::new("refuse");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).expect("derived root");
    derived.ensure().expect("secured state root");

    fs::set_permissions(&derived.path, fs::Permissions::from_mode(0o755)).expect("open mode");
    assert!(matches!(derived.ensure(), Err(RunError::StateMode)));
    fs::set_permissions(&derived.path, fs::Permissions::from_mode(0o700)).expect("restore mode");

    let moved = root.0.join("moved-leaf");
    fs::rename(&derived.path, &moved).expect("move leaf");
    std::os::unix::fs::symlink(&moved, &derived.path).expect("symlink leaf");
    assert!(matches!(derived.ensure(), Err(RunError::StateShape)));
}

#[test]
fn durable_store_instance_lock_rejects_a_second_owner() {
    let root = TempRoot::new("exclusive");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).expect("derived root");
    derived.ensure().expect("secured state root");
    let first = DurableStore::open(&derived).expect("first owner");
    let fork = first.fork().expect("shared lock");
    assert!(matches!(
        DurableStore::open(&derived),
        Err(RunError::StateBusy)
    ));
    drop(first);
    assert!(matches!(
        DurableStore::open(&derived),
        Err(RunError::StateBusy)
    ));
    drop(fork);
    assert!(DurableStore::open(&derived).is_ok());
}

#[test]
fn durable_store_rejects_symlink_lock() {
    let root = TempRoot::new("lock-symlink");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).expect("derived root");
    derived.ensure().expect("secured state root");
    let outside = root.0.join("outside-lock");
    fs::write(&outside, b"unchanged").expect("outside file");
    std::os::unix::fs::symlink(&outside, derived.path.join("runtime.lock")).unwrap();
    assert!(matches!(
        DurableStore::open(&derived),
        Err(RunError::StateIo)
    ));
    assert_eq!(fs::read(outside).unwrap(), b"unchanged");
}

#[test]
fn durable_store_read_enforces_size_limit() {
    let root = TempRoot::new("read-limit");
    let derived = StateRoot::derive_under(&root.0, &edge_config(false)).unwrap();
    derived.ensure().unwrap();
    let store = DurableStore::open(&derived).unwrap();
    store.write_atomic("record", b"12345").unwrap();
    assert!(matches!(
        store.read_if_present("record", 4),
        Err(RunError::DurableShape)
    ));
    assert_eq!(
        store.read_if_present("record", 5).unwrap(),
        Some(b"12345".to_vec())
    );
}

#[test]
fn durable_store_rejects_fifo_without_blocking() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let root = TempRoot::new("fifo");
    let derived = StateRoot::derive_under(&root.0, &edge_config(false)).unwrap();
    derived.ensure().unwrap();
    let store = DurableStore::open(&derived).unwrap();
    let path = derived.path.join("fifo-record");
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(matches!(
        store.read_if_present("fifo-record", 1024),
        Err(RunError::DurableShape)
    ));
}

#[test]
fn attachment_snapshot_reconnect_is_atomic_and_replay_protected() {
    let root = TempRoot::new("attachment-snapshot");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).unwrap();
    derived.ensure().unwrap();
    let first = super::PermitPosition {
        assignment_id: [1; 16],
        assignment_epoch: 1,
        permit_id: [2; 16],
        permit_seq: 1,
    };
    let second = super::PermitPosition {
        permit_id: [3; 16],
        permit_seq: 2,
        ..first
    };
    {
        let store = DurableStore::open(&derived).unwrap();
        store
            .commit_attachment(ATTACHMENT_STATE, [4; 16], 1, Some(first), b"signed-first")
            .unwrap();
        store
            .commit_attachment(ATTACHMENT_STATE, [4; 16], 1, Some(first), b"signed-first")
            .unwrap();
        assert!(matches!(
            store.commit_attachment(ATTACHMENT_STATE, [4; 16], 1, Some(first), b"changed"),
            Err(RunError::DurableConflict)
        ));
        assert!(matches!(
            store.commit_attachment(ATTACHMENT_STATE, [5; 16], 1, Some(second), b"replay"),
            Err(RunError::DurableConflict)
        ));
        assert!(matches!(
            store.commit_attachment(ATTACHMENT_STATE, [5; 16], 2, Some(first), b"replay"),
            Err(RunError::DurableConflict)
        ));
        store
            .commit_attachment(ATTACHMENT_STATE, [5; 16], 2, Some(second), b"signed-second")
            .unwrap();
    }
    let reopened = DurableStore::open(&derived).unwrap();
    assert_eq!(
        reopened.read_attach_epoch(ATTACHMENT_STATE).unwrap(),
        Some(2)
    );
    assert_eq!(
        reopened.read_permit_position(ATTACHMENT_STATE).unwrap(),
        Some(second)
    );
    assert_eq!(
        reopened
            .read_attachment_state(ATTACHMENT_STATE)
            .unwrap()
            .unwrap()
            .payload,
        b"signed-second"
    );
    assert!(matches!(
        reopened.commit_attachment(ATTACHMENT_STATE, [4; 16], 1, Some(first), b"signed-first"),
        Err(RunError::DurableConflict)
    ));
}

#[test]
fn durable_store_serializes_competing_idempotency_keys() {
    let root = TempRoot::new("idempotent-race");
    let derived = StateRoot::derive_under(&root.0, &edge_config(false)).unwrap();
    derived.ensure().unwrap();
    let store = DurableStore::open(&derived).unwrap();
    let first = store.fork().unwrap();
    let second = store.fork().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let handles: Vec<_> = [(first, [1; 16]), (second, [2; 16])]
        .into_iter()
        .map(|(store, key)| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.commit_idempotent("record", key, b"payload")
            })
        })
        .collect();
    barrier.wait();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(RunError::DurableConflict)))
            .count(),
        1
    );
}

#[test]
fn durable_idempotent_commit_rejects_oversize_before_writing() {
    let root = TempRoot::new("idempotent-bound");
    let derived = StateRoot::derive_under(&root.0, &edge_config(false)).unwrap();
    derived.ensure().unwrap();
    let store = DurableStore::open(&derived).unwrap();
    let header = 8 + 16 + 4;
    let too_large = vec![7; super::MAX_DURABLE_RECORD - header + 1];
    assert!(matches!(
        store.commit_idempotent("record", [1; 16], &too_large),
        Err(RunError::DurableShape)
    ));
    assert!(
        store
            .read_if_present("record", super::MAX_DURABLE_RECORD)
            .unwrap()
            .is_none()
    );
    let max = vec![8; super::MAX_DURABLE_RECORD - header];
    store.commit_idempotent("record", [1; 16], &max).unwrap();
    assert_eq!(
        store
            .read_bounded("record", super::MAX_DURABLE_RECORD)
            .unwrap()
            .len(),
        super::MAX_DURABLE_RECORD
    );
}

#[test]
fn attachment_snapshot_serializes_concurrent_competing_commits() {
    let root = TempRoot::new("attachment-race");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).unwrap();
    derived.ensure().unwrap();
    let store = DurableStore::open(&derived).unwrap();
    let a = store.fork().unwrap();
    let b = store.fork().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let position = super::PermitPosition {
        assignment_id: [1; 16],
        assignment_epoch: 1,
        permit_id: [2; 16],
        permit_seq: 1,
    };
    let handles: Vec<_> = [(a, [3; 16]), (b, [4; 16])]
        .into_iter()
        .map(|(store, key)| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.commit_attachment(ATTACHMENT_STATE, key, 1, Some(position), b"same-payload")
            })
        })
        .collect();
    barrier.wait();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(RunError::DurableConflict)))
            .count(),
        1
    );
    assert_eq!(store.read_attach_epoch(ATTACHMENT_STATE).unwrap(), Some(1));
}

#[test]
fn attachment_snapshot_fails_closed_on_truncation_or_legacy_partial_state() {
    let root = TempRoot::new("attachment-corrupt");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).unwrap();
    derived.ensure().unwrap();
    let store = DurableStore::open(&derived).unwrap();
    store
        .write_atomic("attach-epoch", &1u64.to_be_bytes())
        .unwrap();
    assert!(matches!(
        store.read_attachment_state(ATTACHMENT_STATE),
        Err(RunError::DurableConflict)
    ));
    fs::remove_file(derived.path.join("attach-epoch")).unwrap();
    let position = super::PermitPosition {
        assignment_id: [1; 16],
        assignment_epoch: 1,
        permit_id: [2; 16],
        permit_seq: 1,
    };
    store
        .commit_attachment(ATTACHMENT_STATE, [3; 16], 1, Some(position), b"signed")
        .unwrap();
    let bytes = store.read_bounded("attachment-state", 1024).unwrap();
    for length in 0..bytes.len() {
        assert!(super::AttachmentState::decode(&bytes[..length]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(super::AttachmentState::decode(&trailing).is_err());
    store
        .write_atomic("attachment-state", b"truncated")
        .unwrap();
    assert!(matches!(
        store.read_attachment_state(ATTACHMENT_STATE),
        Err(RunError::DurableShape)
    ));
}

#[test]
fn durable_store_is_atomic_and_refuses_symlink_target() {
    let root = TempRoot::new("durable");
    let config = edge_config(false);
    let derived = StateRoot::derive_under(&root.0, &config).expect("derived root");
    derived.ensure().expect("secured state root");
    let store = DurableStore::open(&derived).expect("store");
    store
        .write_atomic("runtime-permit", b"first")
        .expect("first write");
    assert_eq!(
        store.read_bounded("runtime-permit", 1024).expect("read"),
        b"first"
    );
    store
        .write_atomic("runtime-permit", b"second")
        .expect("replace");
    assert_eq!(
        store.read_bounded("runtime-permit", 1024).expect("read"),
        b"second"
    );
    assert!(matches!(
        store.write_atomic("../escape", b"x"),
        Err(RunError::DurableShape)
    ));
    store
        .commit_idempotent("attach-commit", [7; 16], b"exact")
        .expect("first commit");
    store
        .commit_idempotent("attach-commit", [7; 16], b"exact")
        .expect("same commit is idempotent");
    assert!(matches!(
        store.commit_idempotent("attach-commit", [7; 16], b"changed"),
        Err(RunError::DurableConflict)
    ));
    assert!(matches!(
        store.commit_idempotent("attach-commit", [8; 16], b"exact"),
        Err(RunError::DurableConflict)
    ));

    let outside = root.0.join("outside");
    fs::write(&outside, b"outside").expect("outside file");
    std::os::unix::fs::symlink(&outside, derived.path.join("symlink-test"))
        .expect("symlink target");
    assert!(matches!(
        store.read_bounded("symlink-test", 1024),
        Err(RunError::DurableIo | RunError::DurableShape)
    ));
}

#[test]
fn hello_limits_match_the_class_bitmap_exactly() {
    let limits = limits_for(EDGE_CLASSES).expect("edge limits");
    let lanes = limits.lanes().as_array();
    assert_eq!(limits.max_streams(), DEFAULT_STREAMS_PER_SESSION);
    assert_eq!(limits.max_frame(), HELLO_MAX_FRAME);
    assert_eq!(limits.conn_window(), HELLO_CONN_WINDOW);
    let mut mask = 0u16;
    for (index, ceiling) in lanes.iter().enumerate() {
        if *ceiling != 0 {
            mask |= 1u16 << index;
        }
    }
    assert_eq!(mask, EDGE_CLASSES);
    // Direct and WSS share this bitmap. `core_hello` intersects the peer's
    // classes with EDGE_CLASSES and never consults which listener accepted,
    // so a second entry cannot drop a stream class the first one carries.
    let both = limits_for(EDGE_CLASSES | CORE_CLASSES).expect("both");
    // Lane 0 is in both bitmaps. Lane 7 is Core-only (0x00E5) and must stay
    // open on whichever listener accepted the peer.
    assert_eq!(both.lanes().as_array()[0], lanes[0]);
    assert_ne!(both.lanes().as_array()[7], 0);
    assert_eq!(lanes[7], 0);
    assert!(
        usize::try_from(lanes[3]).unwrap() >= boreas_tunnel::v4_attach_session::ATTACH_RESPONSE_LEN
    );
    assert!(limits.lanes().total() <= u64::from(limits.conn_window()));
}
#[test]
fn configured_streams_per_session_caps_hello_max_streams() {
    use crate::config::v4::model::Limits as ConfigLimits;
    // Configured value flows into HELLO max_streams.
    let configured = ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 2 * 1024 * 1024 };
    let limits = hello_limits_for(EDGE_CLASSES | CORE_CLASSES, Some(configured)).expect("configured limits");
    assert_eq!(limits.max_streams(), 8);
    // buffer-bytes scales the windows: 2 MiB is 1/16 of the 32 MiB baseline,
    // so conn_window and the BUSINESS ceiling shrink proportionally while
    // max_frame (a protocol cap, not a config-owned size) never changes.
    assert_eq!(limits.conn_window(), 2 * 1024 * 1024);
    assert_eq!(limits.stream_window(), 1024 * 1024);
    assert_eq!(limits.max_frame(), HELLO_MAX_FRAME);
    assert_eq!(limits.lanes().ceiling(6), Some(1024 * 1024));
    assert!(limits.lanes().total() <= u64::from(limits.conn_window()));
    // `sessions` does NOT enter HELLO limits (it binds at admission in
    // `run_core_multi`, not on the wire): two configs differing only in
    // sessions, at the same buffer-bytes, produce identical HELLO limits.
    let other_sessions = ConfigLimits { sessions: 1024, streams_per_session: 8, buffer_bytes: 2 * 1024 * 1024 };
    let limits_other_sessions = hello_limits_for(EDGE_CLASSES | CORE_CLASSES, Some(other_sessions)).expect("other sessions limits");
    assert_eq!(limits, limits_other_sessions);
    // buffer-bytes DOES enter HELLO limits: 256 MiB (8x baseline) widens the
    // negotiated window budget, still with lanes sum <= conn_window.
    let other = ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 256 * 1024 * 1024 };
    let limits_other = hello_limits_for(EDGE_CLASSES | CORE_CLASSES, Some(other)).expect("other limits");
    assert_eq!(limits_other.conn_window(), 256 * 1024 * 1024);
    assert_eq!(limits_other.lanes().ceiling(6), Some(128 * 1024 * 1024));
    assert!(limits_other.lanes().total() <= u64::from(limits_other.conn_window()));
    assert_ne!(limits, limits_other);
    // Default (no [limits]) keeps the model default of 64.
    assert_eq!(limits_for(EDGE_CLASSES).expect("default limits").max_streams(), DEFAULT_STREAMS_PER_SESSION);
    // Out-of-model configured value is refused, never clamped silently.
    let bogus = ConfigLimits { sessions: 8, streams_per_session: 65, buffer_bytes: 2 * 1024 * 1024 };
    assert!(matches!(hello_limits_for(EDGE_CLASSES, Some(bogus)), Err(RunError::HelloProfile)));
    let bogus_zero = ConfigLimits { sessions: 8, streams_per_session: 0, buffer_bytes: 2 * 1024 * 1024 };
    assert!(matches!(hello_limits_for(EDGE_CLASSES, Some(bogus_zero)), Err(RunError::HelloProfile)));
    // ACK clipping: a peer advertising fewer streams pulls the grant down;
    // a configured cap below the peer advertisement still wins.
    let peer_fewer = hello_limits_for(EDGE_CLASSES, Some(ConfigLimits { sessions: 8, streams_per_session: 4, buffer_bytes: 2 * 1024 * 1024 })).expect("peer limits");
    let clipped = clip_limits(EDGE_CLASSES, peer_fewer).expect("clip to peer");
    assert_eq!(clipped.max_streams(), 4);
    // Out-of-range buffer_bytes is refused here too (defense in depth; the
    // schema is the primary bounds check).
    let bogus_buffer = ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 512 * 1024 };
    assert!(matches!(hello_limits_for(EDGE_CLASSES, Some(bogus_buffer)), Err(RunError::HelloProfile)));
    let bogus_buffer_hi = ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 512 * 1024 * 1024 };
    assert!(matches!(hello_limits_for(EDGE_CLASSES, Some(bogus_buffer_hi)), Err(RunError::HelloProfile)));
}

#[test]
fn buffer_bytes_baseline_keeps_hello_limits_bit_identical() {
    use crate::config::v4::model::Limits as ConfigLimits;
    // Baseline: default (no [limits]) and explicit 32 MiB must produce the
    // exact historical advertisement, field for field, so existing HELLO
    // golden vectors and peer ceilings are unaffected.
    let baseline = limits_for(EDGE_CLASSES | CORE_CLASSES).expect("baseline limits");
    let configured_baseline = hello_limits_for(
        EDGE_CLASSES | CORE_CLASSES,
        Some(ConfigLimits { sessions: 256, streams_per_session: DEFAULT_STREAMS_PER_SESSION, buffer_bytes: 32 * 1024 * 1024 }),
    )
    .expect("configured baseline limits");
    assert_eq!(baseline, configured_baseline);
    assert_eq!(baseline.conn_window(), HELLO_CONN_WINDOW);
    assert_eq!(baseline.stream_window(), 16 * 1024 * 1024);
    assert_eq!(baseline.lanes().ceiling(6), Some(16 * 1024 * 1024));
    assert_eq!(baseline.lanes().ceiling(4), Some(8_192));
    assert_eq!(baseline.lanes().ceiling(1), Some(4_096));
    assert_eq!(baseline.lanes().total(), 16_777_216 + 8_192 + 5 * 4_096);
    // Explicit every-field equivalence: an explicitly configured default
    // `[limits]` (Some(Limits::default())) advertises exactly what no
    // `[limits]` section (None) advertises — every scalar and every lane.
    let explicit_default = hello_limits_for(
        EDGE_CLASSES | CORE_CLASSES,
        Some(ConfigLimits::default()),
    )
    .expect("explicit default limits");
    assert_eq!(explicit_default.conn_window(), baseline.conn_window());
    assert_eq!(explicit_default.stream_window(), baseline.stream_window());
    assert_eq!(explicit_default.max_streams(), baseline.max_streams());
    assert_eq!(explicit_default.max_frame(), baseline.max_frame());
    assert_eq!(explicit_default.lanes().as_array(), baseline.lanes().as_array());
    assert_eq!(explicit_default, baseline);
    // Protocol roundtrip: the baseline advertisement encodes and decodes to
    // the same Limits (the wire shape a conforming peer validates).
    use boreas_proto::v4::hello::{HELLO_VERSION as PROTO_HELLO_VERSION, Hello, HelloFields, Mode as HelloMode, TargetCore};
    let hello = Hello::new(HelloFields {
        version_min: PROTO_HELLO_VERSION,
        version_max: PROTO_HELLO_VERSION,
        net_id: [7u8; 16],
        target_core: TargetCore::new(1, 1).expect("target core"),
        mode: HelloMode::Device,
        capabilities: 0,
        limits: baseline,
        classes: EDGE_CLASSES | CORE_CLASSES,
        conn_epoch: 1,
    })
    .expect("valid hello");
    let decoded = Hello::parse(&hello.encode()).expect("decode baseline hello");
    assert_eq!(decoded.limits(), baseline);
    assert_eq!(decoded.encode(), hello.encode());
}

#[test]
fn buffer_bytes_scales_windows_and_ack_clips_to_smaller_peer() {
    use crate::config::v4::model::Limits as ConfigLimits;
    // Schema minimum 1 MiB (1/32 of baseline): HELLO structural rules allow
    // it (only 0 < stream_window <= conn_window and lanes sum <= conn_window
    // are required), so no floor-raising is needed. BUSINESS scales to
    // 512 KiB; the small lanes keep their floors and the sum stays inside.
    let tiny = hello_limits_for(
        EDGE_CLASSES | CORE_CLASSES,
        Some(ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 1024 * 1024 }),
    )
    .expect("1 MiB limits");
    assert_eq!(tiny.conn_window(), 1024 * 1024);
    assert_eq!(tiny.stream_window(), 512 * 1024);
    assert_eq!(tiny.lanes().ceiling(6), Some(512 * 1024));
    assert_eq!(tiny.lanes().ceiling(4), Some(8_192), "ATTACH lane floor keeps the signed response admissible");
    assert_eq!(tiny.lanes().ceiling(1), Some(4_096), "small-lane floor is its baseline ceiling, never above it");
    assert!(tiny.lanes().total() <= u64::from(tiny.conn_window()));
    assert_eq!(tiny.max_streams(), 8, "streams-per-session is unaffected by buffer scaling");
    assert_eq!(tiny.max_frame(), HELLO_MAX_FRAME, "frame cap never scales");

    // ACK clipping respects the peer's smaller window in both directions:
    // a baseline Core answering a 1 MiB Edge grants at most 1 MiB, and a
    // 1 MiB Core answering a baseline Edge grants at most its own 1 MiB.
    let baseline_peer = limits_for(EDGE_CLASSES).expect("baseline peer");
    let clipped = clip_limits(EDGE_CLASSES, tiny).expect("clip to tiny peer");
    assert_eq!(clipped.conn_window(), 1024 * 1024);
    assert_eq!(clipped.lanes().ceiling(6), Some(512 * 1024));
    assert!(clipped.lanes().total() <= u64::from(clipped.conn_window()));
    let _ = baseline_peer;
    let tiny_core_clip = clip_limits_for(
        EDGE_CLASSES,
        baseline_peer,
        Some(ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 1024 * 1024 }),
    )
    .expect("tiny core clips baseline peer");
    assert_eq!(tiny_core_clip.conn_window(), 1024 * 1024);
    assert_eq!(tiny_core_clip.stream_window(), 512 * 1024);
    assert!(tiny_core_clip.lanes().total() <= u64::from(tiny_core_clip.conn_window()));

    // Raising above baseline widens the budget without breaking the frame
    // cap or the lane-sum invariant: 64 MiB -> BUSINESS 32 MiB.
    let wide = hello_limits_for(
        EDGE_CLASSES | CORE_CLASSES,
        Some(ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 64 * 1024 * 1024 }),
    )
    .expect("64 MiB limits");
    assert_eq!(wide.conn_window(), 64 * 1024 * 1024);
    assert_eq!(wide.lanes().ceiling(6), Some(32 * 1024 * 1024));
    assert_eq!(wide.max_frame(), HELLO_MAX_FRAME);
    assert!(wide.lanes().total() <= u64::from(wide.conn_window()));
}

#[test]
fn buffer_bytes_budget_is_enforced_by_session_credit_gate() {
    use crate::config::v4::model::Limits as ConfigLimits;
    use boreas_tunnel::v4_credit::{CreditError, Lane, LaneLimits, ReceiverCredit, SenderCredit};
    // The negotiated HELLO lane ceilings ARE the session credit capacities
    // (SessionIo builds IoCredit from exactly these arrays). At 1 MiB the
    // BUSINESS lane admits exactly its scaled 512 KiB ceiling and refuses
    // one byte more, on both the sender and receiver ledgers.
    let tiny = hello_limits_for(
        EDGE_CLASSES,
        Some(ConfigLimits { sessions: 8, streams_per_session: 8, buffer_bytes: 1024 * 1024 }),
    )
    .expect("1 MiB limits");
    let lane_limits = LaneLimits::new(tiny.lanes().as_array());
    let total = lane_limits.total();
    let mut sender = SenderCredit::new(lane_limits, total).expect("sender ledger");
    let business = Lane::Business;
    assert_eq!(sender.available(business).expect("business available"), 512 * 1024);
    sender.charge(business, 512 * 1024).expect("charge exactly the scaled ceiling");
    assert_eq!(sender.available(business).expect("business drained"), 0);
    assert_eq!(sender.charge(business, 1), Err(CreditError::CapacityExceeded));
    let mut receiver = ReceiverCredit::new(lane_limits, total).expect("receiver ledger");
    receiver.account(business, 512 * 1024).expect("accept exactly the scaled ceiling");
    assert_eq!(receiver.account(business, 1), Err(CreditError::CapacityExceeded));
    // Control lanes keep their floors: ATTACH still admits its ~7 KiB
    // response at the schema minimum budget.
    let attach = Lane::Attach;
    assert_eq!(sender.available(attach).expect("attach available"), 8_192);
    // At the baseline the same ledgers admit the historical 16 MiB BUSINESS
    // window, proving the gate follows the configured budget, not a constant.
    let baseline = limits_for(EDGE_CLASSES).expect("baseline limits");
    let baseline_limits = LaneLimits::new(baseline.lanes().as_array());
    let mut baseline_sender = SenderCredit::new(baseline_limits, baseline_limits.total()).expect("baseline ledger");
    assert_eq!(baseline_sender.available(business).expect("baseline available"), 16 * 1024 * 1024);
    baseline_sender.charge(business, 16 * 1024 * 1024).expect("charge baseline ceiling");
    assert_eq!(baseline_sender.charge(business, 1), Err(CreditError::CapacityExceeded));
}

#[test]
fn configured_sessions_limit_binds_admission_before_attach() {
    // `[limits].sessions` (here 2) admits exactly two attach reservations;
    // the third is refused with nothing reserved. This is the pure-ledger
    // half of the `run_core_multi` gate: on the control thread the same
    // `try_reserve_attach` runs before the attach worker spawns, so a
    // refused Edge never reaches durable ATTACH / ADDRESS / handoff.
    let mut slots = SessionSlots::new();
    assert!(slots.try_reserve_attach(2));
    assert!(slots.try_reserve_attach(2));
    assert!(!slots.try_reserve_attach(2), "third attach must be refused at the limit");
    assert_eq!(slots.used(), 2);
    assert_eq!((slots.live, slots.attaching), (0, 2));

    // A failed attach releases its reservation: exactly one new attach fits.
    slots.attach_failed();
    assert_eq!(slots.used(), 1);
    assert!(slots.try_reserve_attach(2));
    assert!(!slots.try_reserve_attach(2));

    // Success moves attaching -> live without changing `used`, so racing
    // completions admitted against pre-spawn reservations can never push
    // the Core over the limit (no check-then-act gap: reservation precedes
    // the worker, admission only relabels it).
    slots.attach_succeeded();
    slots.attach_succeeded();
    assert_eq!((slots.live, slots.attaching), (2, 0));
    assert!(!slots.try_reserve_attach(2));

    // A live session ending frees exactly one slot for a later reconnect.
    slots.session_ended();
    assert_eq!(slots.used(), 1);
    assert!(slots.try_reserve_attach(2));
    assert!(!slots.try_reserve_attach(2));

    // Releases are saturating: stray/duplicate releases floor at zero and
    // can never manufacture negative usage (extra capacity) out of thin air.
    let mut drained = SessionSlots::new();
    drained.attach_failed();
    drained.attach_succeeded();
    drained.session_ended();
    assert_eq!(drained.used(), 0);
    assert!(drained.try_reserve_attach(1));
    assert!(!drained.try_reserve_attach(1), "stray releases must not widen capacity");

    // Limit 0 is unreachable via the schema (1..=SESSIONS_MAX) but the
    // ledger still fails closed rather than treating it as unlimited.
    let mut zero = SessionSlots::new();
    assert!(!zero.try_reserve_attach(0));
    assert_eq!(zero.used(), 0);

    // The refusal renders its own diagnosable code, never a generic permit.
    assert_eq!(RunError::SessionLimit.code(), "E_RUNTIME_SESSION_LIMIT");
}

#[test]
fn same_socket_never_shares_a_transport() {
    use std::net::SocketAddr;
    let parse = |text: &str| text.parse::<SocketAddr>().unwrap();
    let direct = parse("203.0.113.10:7443");
    let wss = parse("203.0.113.10:443");
    let mapped = parse("[::ffff:203.0.113.10]:7443");
    let wild_v4 = parse("0.0.0.0:7443");
    let wild_v6 = parse("[::]:7443");
    let mapped_wild = parse("[::ffff:0.0.0.0]:7443");
    let other = parse("203.0.113.11:7443");
    let other_v6 = parse("[2001:db8::1]:7443");
    assert!(!sockets_overlap(direct, wss));
    assert!(sockets_overlap(direct, mapped));
    assert!(sockets_overlap(direct, wild_v4));
    assert!(sockets_overlap(direct, wild_v6));
    assert!(sockets_overlap(wild_v4, wild_v6));
    // `::ffff:0.0.0.0` is unspecified. Equality after mapping it to 0.0.0.0
    // would call the next pair distinct and let two transports share one port.
    assert!(sockets_overlap(wild_v6, mapped_wild));
    assert!(sockets_overlap(wild_v4, mapped_wild));
    assert!(sockets_overlap(direct, mapped_wild));
    // A specified address against the mapped spelling of 0.0.0.0 is still one
    // port with a wildcard. `is_unspecified` is false for that spelling.
    assert!(sockets_overlap(direct, parse("[::ffff:0.0.0.0]:7443")));
    assert!(!sockets_overlap(direct, other));
    assert!(!sockets_overlap(direct, other_v6));
    assert!(sockets_overlap(direct, direct));
    assert!(!sockets_overlap(wild_v4, parse("0.0.0.0:443")));
    let conflict = |left: SocketAddr, right: SocketAddr| {
        !matches!(
            crate::config::v4::schema::bind_conflict(left, right),
            crate::config::v4::schema::BindConflict::None
        )
    };
    for (left, right) in [
        (direct, wss),
        (direct, mapped),
        (direct, wild_v4),
        (direct, wild_v6),
        (wild_v4, wild_v6),
        (wild_v6, mapped_wild),
        (wild_v4, mapped_wild),
        (direct, mapped_wild),
        (direct, other),
        (direct, other_v6),
        (direct, direct),
        (mapped, mapped_wild),
        (other_v6, wild_v6),
        (
            parse("[::ffff:203.0.113.10]:443"),
            parse("203.0.113.11:443"),
        ),
    ] {
        assert_eq!(
            sockets_overlap(left, right),
            conflict(left, right),
            "{left} vs {right}"
        );
    }
}
#[test]
fn transport_names_are_stable_and_never_include_a_locator() {
    assert_eq!(transport_name(V4Transport::Direct), "direct");
    assert_eq!(transport_name(V4Transport::Wss), "wss");
}

#[test]
fn state_root_rejects_paths_outside_the_install_root() {
    let config = edge_config(false);
    assert!(StateRoot::derive_under(Path::new("relative"), &config).is_err());
    assert!(StateRoot::derive_under(Path::new("/var/lib/boreas"), &config).is_ok());
}

#[test]
fn admission_deadline_never_rounds_past_signed_expiry() {
    assert!(admission_expiry(10_000, 10_000).is_err());
    assert!(admission_expiry(10_999, 10_000).is_err());
    assert!(admission_expiry(11_000, 10_000).is_ok());
    assert_eq!(
        admission_expiry(11_999, 10_000).unwrap(),
        boreas_tunnel::v4_admission::MonoTime::from_millis(1)
    );
}

#[test]
fn production_handoff_only_accepts_fin_for_the_attach_stream() {
    use boreas_proto::v4::frame::{Decoder, FrameHeader, FrameKind};
    let decode = |kind, id, payload: &[u8]| {
        let mut bytes = FrameHeader::new(kind, id, payload.len() as u32)
            .unwrap()
            .encode()
            .to_vec();
        bytes.extend_from_slice(payload);
        Decoder::new().push(&bytes).unwrap().into_frame().unwrap()
    };
    let fin = decode(FrameKind::StreamFin, 1, &[]);
    let other = decode(FrameKind::StreamFin, 3, &[]);
    let reset = decode(FrameKind::StreamRst, 1, &[0, 1]);
    assert!(is_attach_fin(&fin, 1));
    assert!(!is_attach_fin(&other, 1));
    assert!(!is_attach_fin(&reset, 1));
    use boreas_tunnel::v4_stream::{FinOutcome, StreamId};
    let attach = StreamId::from_wire(1).unwrap();
    let other = StreamId::from_wire(3).unwrap();
    assert!(is_core_attach_fin(
        attach,
        FinOutcome::HalfClosedRemote,
        Some(attach)
    ));
    assert!(is_core_attach_fin(attach, FinOutcome::Closed, Some(attach)));
    assert!(!is_core_attach_fin(other, FinOutcome::Closed, Some(attach)));
    assert!(!is_core_attach_fin(attach, FinOutcome::Closed, None));
    assert!(!is_core_attach_fin(
        attach,
        FinOutcome::Ignored,
        Some(attach)
    ));
}

/// Scan until a queued connection shows up; a fresh one may take a moment.
fn accept_queued(listeners: &[std::net::TcpListener], start: usize) -> usize {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
    loop {
        match accept_scan(listeners, start) {
            Ok((index, _)) => return index,
            Err(AcceptScan::Idle) => assert!(std::time::Instant::now() < until),
            Err(AcceptScan::Bind) => panic!("listener failed"),
        }
    }
}

#[test]
fn listener_selection_accepts_either_socket_and_reports_idle() {
    use std::net::{TcpListener, TcpStream};
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    first.set_nonblocking(true).unwrap();
    second.set_nonblocking(true).unwrap();
    let listeners = [first, second];
    let _client = TcpStream::connect(listeners[1].local_addr().unwrap()).unwrap();
    assert_eq!(accept_queued(&listeners, 0), 1);
    let _client = TcpStream::connect(listeners[0].local_addr().unwrap()).unwrap();
    assert_eq!(accept_queued(&listeners, 0), 0);
    assert!(matches!(accept_scan(&listeners, 0), Err(AcceptScan::Idle)));
    assert!(matches!(accept_scan(&[], 0), Err(AcceptScan::Bind)));
}
#[test]
fn a_busy_listener_cannot_hide_the_other_socket() {
    use std::net::{TcpListener, TcpStream};
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    first.set_nonblocking(true).unwrap();
    second.set_nonblocking(true).unwrap();
    let busy = first.local_addr().unwrap();
    let quiet = second.local_addr().unwrap();
    // Two queued peers on listener 0, one on listener 1. A scan that always
    // starts at 0 returns listener 0 twice and never observes listener 1.
    let _busy_a = TcpStream::connect(busy).unwrap();
    let _busy_b = TcpStream::connect(busy).unwrap();
    let _quiet = TcpStream::connect(quiet).unwrap();
    let listeners = [first, second];
    let first_index = accept_queued(&listeners, 0);
    assert_eq!(first_index, 0);
    assert_eq!(
        accept_queued(&listeners, first_index + 1),
        1,
        "listener 1 must be served before listener 0's backlog"
    );
}
#[test]
fn production_session_deadline_is_exclusive() {
    assert!(time_before_expiry(999, 1000).is_ok());
    assert!(matches!(
        time_before_expiry(1000, 1000),
        Err(RunError::AttachExpiry)
    ));
    assert!(matches!(
        time_before_expiry(1001, 1000),
        Err(RunError::AttachExpiry)
    ));
}

#[test]
fn unauthenticated_peer_errors_are_not_retried_as_edge_failures() {
    use boreas_tunnel::v4_inner_named::NamedInnerError;
    use boreas_tunnel::v4_transport::V4TransportError;
    use boreas_tunnel::ws::WsError;
    let peer = RunError::Dial(V4TransportError::OuterTls("outer accept"));
    assert!(peer_ingress_rejection(&peer));
    assert!(!retryable_establishment(&peer));
    assert!(peer_ingress_rejection(&RunError::Dial(
        V4TransportError::Upgrade(WsError::BadUpgrade)
    )));
    assert!(peer_ingress_rejection(&RunError::Dial(
        V4TransportError::Deadline
    )));
    assert!(!peer_ingress_rejection(&RunError::Dial(
        V4TransportError::InvalidPath
    )));
    assert!(!peer_ingress_rejection(&RunError::Dial(
        V4TransportError::BudgetOverflow
    )));
    assert!(!peer_ingress_rejection(&RunError::HelloProfile));
    assert!(!peer_ingress_rejection(&RunError::Time));
    for error in [
        NamedInnerError::Handshake,
        NamedInnerError::Transport,
        NamedInnerError::PeerKey,
        NamedInnerError::EdgeBinding,
        NamedInnerError::Profile,
    ] {
        assert!(peer_named_rejection(error), "{error}");
        assert_eq!(
            retryable_establishment(&RunError::Named(error)),
            error == NamedInnerError::Transport,
            "{error}"
        );
    }
    for error in [
        NamedInnerError::LocalIdentity,
        NamedInnerError::TrustAnchor,
        NamedInnerError::Policy,
        NamedInnerError::Exporter,
        NamedInnerError::Validity,
        NamedInnerError::EdgeScope,
        NamedInnerError::CoreScope,
    ] {
        assert!(!peer_named_rejection(error), "{error}");
        assert!(!retryable_establishment(&RunError::Named(error)));
    }
}

#[test]
fn rejected_peer_backoff_grows_to_its_cap() {
    let mut rejected = 0u32;
    let started = std::time::Instant::now();
    reject_pause(&mut rejected);
    assert_eq!(rejected, 1);
    assert!(started.elapsed() >= REJECT_BACKOFF);
    rejected = 1_000;
    let started = std::time::Instant::now();
    reject_pause(&mut rejected);
    assert!(started.elapsed() >= REJECT_BACKOFF_CAP);
    rejected = u32::MAX;
    reject_pause(&mut rejected);
    assert_eq!(rejected, u32::MAX);
}

#[test]
fn core_peer_role_is_never_edge_attachable() {
    // TLS-verified peer classification (mixed shared entrance):
    // only the named Edge may reach attach_core; a Core peer must fail before
    // attach, and a Core acceptor must never be replaced by the single-Edge one.
    assert_eq!(
        RunError::CorePeerRoleUnsupported.code(),
        "E_RUNTIME_CORE_PEER_ROLE"
    );
    assert!(
        RunError::CorePeerRoleUnsupported
            .render()
            .contains("neither the named Edge nor a configured member Core")
    );
    assert_eq!(RunError::NamedCoreHop.code(), "E_RUNTIME_NAMED_CORE_HOP");
}

/// Multi-IP Direct domain dial: a resolver returning one dead and one live
/// address must still connect (the same race `dial_wss` uses), a dead-only
/// resolution must stay a retryable establishment error, and resolver
/// failures map to the same retryable `V4TransportError::Resolve` kind WSS
/// produces.
#[test]
fn dial_direct_resolved_races_candidates_and_resolve_is_retryable() {
    use boreas_tunnel::v4_transport::{
        SystemDialer, V4TransportError, dial_direct_resolved,
    };
    use boreas_tunnel::ws_endpoint::WsEndpointResolver;
    use std::io;
    use std::net::{SocketAddr, TcpListener};
    use std::time::{Duration, Instant};

    struct FixedResolver(Vec<SocketAddr>);
    impl WsEndpointResolver for FixedResolver {
        fn resolve(
            &self,
            _host: &str,
            _port: u16,
            _deadline: Instant,
        ) -> io::Result<Vec<SocketAddr>> {
            Ok(self.0.clone())
        }
    }
    struct FailingResolver;
    impl WsEndpointResolver for FailingResolver {
        fn resolve(
            &self,
            _host: &str,
            _port: u16,
            _deadline: Instant,
        ) -> io::Result<Vec<SocketAddr>> {
            Err(io::Error::new(io::ErrorKind::NotFound, "no such host"))
        }
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
    let live: SocketAddr = listener.local_addr().unwrap();
    // A port with nothing listening: binding then dropping yields a dead
    // candidate that refuses fast instead of hanging the race.
    let dead_port = TcpListener::bind(("127.0.0.1", 0))
        .expect("probe listener")
        .local_addr()
        .unwrap()
        .port();
    let dead = SocketAddr::from(([127, 0, 0, 1], dead_port));
    let deadline = Instant::now() + Duration::from_secs(5);

    let resolver = FixedResolver(vec![dead, live]);
    let session = dial_direct_resolved(
        &SystemDialer,
        &resolver,
        "vpn.example.test",
        live.port(),
        deadline,
    )
    .expect("race must reach the live candidate");
    assert_eq!(session.class(), V4Transport::Direct);

    // Dead-only resolution fails as a dial error, not a panic.
    let dead_only = FixedResolver(vec![dead]);
    assert!(
        dial_direct_resolved(
            &SystemDialer,
            &dead_only,
            "vpn.example.test",
            dead_port,
            deadline,
        )
        .is_err()
    );

    // Resolver failure: exactly the WSS parity contract — a
    // `V4TransportError::Resolve` that `retryable_establishment` treats as
    // retryable, so a DNS outage at boot reconnects like any other
    // establishment failure.
    let failure = dial_direct_resolved(
        &SystemDialer,
        &FailingResolver,
        "vpn.example.test",
        7443,
        deadline,
    )
    .expect_err("resolution failure");
    assert!(
        matches!(failure, V4TransportError::Resolve(_)),
        "unexpected error: {failure:?}"
    );
    assert!(retryable_establishment(&RunError::Dial(failure)));

    drop(session);
}


#[test]
fn direct_domain_localhost_resolves_multiple_ips_and_completes_real_tls_handshake() {
    use super::super::super::control_provision::{
        Entrance, SingleCoreSpec, gen_mldsa65,
        issue_edge_bootstrap_slot, provision_single_member, render_core_toml, render_edge_toml,
    };
    use super::super::super::material::{Material, ProvisionedMaterial};
    use boreas_tunnel::v4_endpoint::V4Transport;
    use boreas_tunnel::v4_transport::{DirectIngress, SystemDialer, dial_direct_resolved};
    use boreas_tunnel::ws_endpoint::SystemWsEndpointResolver;
    use std::time::Duration;

    let localhost_ips: Vec<std::net::IpAddr> = std::net::ToSocketAddrs::to_socket_addrs(&("localhost", 0))
        .map(|it| it.map(|sa| sa.ip()).collect())
        .unwrap_or_default();
    if !localhost_ips.contains(&std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)) {
        return;
    }

    // Pure in-memory provisioning: never touches /tmp (world-writable on CI),
    // so `runtime_from_text` + Material::provision are identical across
    // root, non-root and sandboxed CI runners.
    let free_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let now_us = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as u64;
    let root_pq = gen_mldsa65();
    let net_id = [0x52; 16];
    let state_dir = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from("/root")).join(format!(".boreas-dd-mem-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    super::super::super::control_provision::ensure_0700_chain(&state_dir).unwrap();

    let spec = SingleCoreSpec {
        net_id,
        overlay_base: [10, 20, 0, 0],
        core_id: 1,
        core_generation: 1,
        advertise: format!("direct://127.0.0.1:{free_port}").parse().unwrap(),
        state_dir: state_dir.clone(),
        now_us,
        validity_us: 3600 * 1_000_000,
        advertise_aliases: Vec::new(),
    };
    let mut pc = provision_single_member(&spec, root_pq.clone()).expect("provision single member");
    let _ = &mut pc;
    let ia_key = openssl::pkey::PKey::private_key_from_pem(pc.ia_pq_key_pem.as_bytes()).unwrap();
    let ia_cert = openssl::x509::X509::from_der(&pc.ia_cert_der).unwrap();
    let slot = issue_edge_bootstrap_slot(
        &root_pq, &ia_key, &ia_cert, &pc.root_pin, &pc.policy, net_id, 1, 1, &pc.core_spki_der,
        0x0007, 1, [10, 20, 3, 7], now_us.saturating_sub(120_000_000), now_us + 3600 * 1_000_000,
    );
    let entrance = Entrance::loopback(free_port);

    // Build Core TOML via domain advertise: direct://localhost:<port> on Core, same on Edge.
    let domain_endpoint: boreas_tunnel::v4_endpoint::V4Endpoint = format!("direct://localhost:{free_port}").parse().unwrap();
    let core_text = render_core_toml(&pc, &slot, None, "10.20.3.7/32=edge1", &entrance, "");
    let core_domain_text = core_text.replace(
        &format!("advertise = \"direct://127.0.0.1:{free_port}\""),
        &format!("advertise = \"{domain_endpoint}\""),
    );
    assert!(core_domain_text.contains(&format!("advertise = \"direct://localhost:{free_port}\"")));
    let edge_text = render_edge_toml(&pc, &slot, None, None, false, &entrance);
    let edge_domain_text = edge_text.replace(&format!("endpoint = \"direct://127.0.0.1:{free_port}\""), &format!("endpoint = \"{domain_endpoint}\""));
    let core_cfg = crate::config::v4::load::runtime_from_text(&core_domain_text).expect("core domain text loads");
    let edge_cfg = crate::config::v4::load::runtime_from_text(&edge_domain_text).expect("edge domain text loads");
    match &edge_cfg.body {
        crate::config::v4::model::Body::Edge(b) => assert_eq!(b.endpoint.as_str(), domain_endpoint.to_string()),
        _ => unreachable!(),
    }

    let core_prov = match Material::from_config(&core_cfg).unwrap().provision(now_us).unwrap() {
        ProvisionedMaterial::Core(c) => c,
        _ => unreachable!(),
    };
    let edge_prov = match Material::from_config(&edge_cfg).unwrap().provision(now_us).unwrap() {
        ProvisionedMaterial::Edge(e) => e,
        _ => unreachable!(),
    };

    let listener = std::net::TcpListener::bind(("127.0.0.1", free_port)).unwrap();
    let acceptor = core_prov.core_acceptor().unwrap();
    let client = edge_prov.edge_client().unwrap();

    std::thread::scope(|s| {
        let server = s.spawn(|| {
            let (tcp, _) = listener.accept().unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let transport = DirectIngress::new().accept(tcp, deadline).unwrap();
            acceptor.accept(transport, now_us).expect("Core accepts domain-dialed Edge")
        });
        // Bind only 127.0.0.1 (never ::1) -> domain resolves to both ::1 and 127.0.0.1;
        // multi-address race must still land on the reachable 127.0.0.1.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let transport = dial_direct_resolved(&SystemDialer, &SystemWsEndpointResolver, "localhost", free_port, deadline)
            .expect("direct://localhost multi-IP dial");
        assert_eq!(transport.class(), V4Transport::Direct);
        let inner = client.connect(transport, now_us).expect("Edge inner handshake over domain dial");
        drop(inner);
        server.join().unwrap();
    });
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn try_edge_candidates_rotates_only_on_retryable_errors_in_priority_order() {
    use super::super::super::plan::{Egress, RuntimePlan};
    let edge_text = r#"
version = 4
endpoint = "wss://cn-cdn.example.com/tunnel"
endpoints = ["wss://global-cdn.example.com/tunnel", "wss://us-cdn.example.com/tunnel"]

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
"#;
    let cfg = crate::config::v4::load::runtime_from_text(edge_text).unwrap();
    let plan = RuntimePlan::new(&cfg).unwrap();
    let candidates = plan.as_edge().unwrap().outgoing_all();
    assert_eq!(candidates.len(), 3);

    // 1. Candidate 0 fails retryable -> candidate 1 succeeds in the same round.
    let mut seen = Vec::new();
    let (val, idx) = super::try_edge_candidates(candidates, |c| {
        let host = match c {
            Egress::Wss { endpoint, .. } => endpoint.url().host().to_owned(),
            _ => unreachable!(),
        };
        seen.push(host);
        if seen.len() == 1 {
            Err(RunError::Dial(boreas_tunnel::v4_transport::V4TransportError::Dial(std::io::ErrorKind::ConnectionRefused)))
        } else {
            Ok(42)
        }
    }).unwrap();
    assert_eq!(val, 42);
    assert_eq!(idx, 1);
    assert_eq!(seen, vec!["cn-cdn.example.com".to_owned(), "global-cdn.example.com".to_owned()]);

    // 2. Non-retryable trust/auth refusal on candidate 0 never rotates.
    let mut calls = 0;
    let err = super::try_edge_candidates(candidates, |_| -> Result<(), RunError> {
        calls += 1;
        Err(RunError::Time) // Time is non-retryable
    }).unwrap_err();
    assert_eq!(calls, 1);
    assert!(!retryable_establishment(&err));

    // 3. All candidates fail retryable -> returns a retryable error after trying all 3.
    let mut calls = 0;
    let err = super::try_edge_candidates(candidates, |_| -> Result<(), RunError> {
        calls += 1;
        Err(RunError::Dial(boreas_tunnel::v4_transport::V4TransportError::Dial(std::io::ErrorKind::ConnectionRefused)))
    }).unwrap_err();
    assert_eq!(calls, 3);
    assert!(retryable_establishment(&err));

    // 4. Single candidate unchanged (one call, error propagated).
    let single = &candidates[..1];
    let mut calls = 0;
    let _ = super::try_edge_candidates(single, |_| -> Result<(), RunError> {
        calls += 1;
        Err(RunError::Dial(boreas_tunnel::v4_transport::V4TransportError::Dial(std::io::ErrorKind::ConnectionRefused)))
    });
    assert_eq!(calls, 1);
}

#[test]
fn edge_multi_domain_plan_skips_unreachable_first_and_handshakes_on_second() {
    use super::super::super::control_provision::{
        Entrance, SingleCoreSpec, gen_mldsa65, issue_edge_bootstrap_slot,
        provision_single_member, render_edge_toml,
    };
    use crate::config::v4::material::{Material, ProvisionedMaterial};
    use std::time::Duration;
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from("/root"));
    let state_dir = home.join(format!(".boreas-multi-edge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    crate::config::v4::control_provision::ensure_0700_chain(&state_dir).unwrap();
    let free_port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    // Reserve a port then drop its listener so connecting to it gets ConnectionRefused.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = probe.local_addr().unwrap().port();
    drop(probe);

    let now_us = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
    let net_id = [0x67; 16];
    let root_pq = gen_mldsa65();
    let spec = SingleCoreSpec {
        net_id,
        overlay_base: [10, 20, 0, 0],
        core_id: 1,
        core_generation: 1,
        advertise: format!("direct://127.0.0.1:{free_port}").parse().unwrap(),
        state_dir: state_dir.clone(),
        now_us,
        validity_us: 3600 * 1_000_000,
        advertise_aliases: Vec::new(),
    };
    let pc = provision_single_member(&spec, root_pq.clone()).unwrap();
    let ia_key = openssl::pkey::PKey::private_key_from_pem(pc.ia_pq_key_pem.as_bytes()).unwrap();
    let ia_cert = openssl::x509::X509::from_der(&pc.ia_cert_der).unwrap();
    let slot = issue_edge_bootstrap_slot(
        &root_pq, &ia_key, &ia_cert, &pc.root_pin, &pc.policy, net_id, 1, 1, &pc.core_spki_der,
        0x0007, 1, [10, 20, 3, 7], now_us.saturating_sub(120_000_000), now_us + 3600 * 1_000_000,
    );
    let live_ep = format!("direct://127.0.0.1:{free_port}");
    let dead_ep = format!("direct://127.0.0.1:{closed_port}");
    let base_edge = render_edge_toml(&pc, &slot, None, None, false, &Entrance::loopback(free_port));
    let edge_text = base_edge.replace(
        &format!("endpoint = \"{live_ep}\""),
        &format!("endpoint = \"{dead_ep}\"\nendpoints = [\"{live_ep}\"]"),
    );
    assert!(edge_text.contains("endpoints = ["), "edge text: {edge_text}");
    let edge_cfg = crate::config::v4::load::runtime_from_text(&edge_text).unwrap();
    let plan = crate::config::v4::plan::RuntimePlan::new(&edge_cfg).unwrap();
    let candidates = plan.as_edge().unwrap().outgoing_all();
    assert_eq!(candidates.len(), 2);
    let edge_prov = match Material::from_config(&edge_cfg).unwrap().provision(now_us).unwrap() {
        ProvisionedMaterial::Edge(e) => e,
        _ => unreachable!(),
    };
    // Build Core acceptor from a matching single-listener Core doc with no aliases.
    let core_text = super::super::super::control_provision::render_core_toml(
        &pc, &slot, None, "10.20.3.7/32=edge1", &Entrance::loopback(free_port), "",
    );
    let core_cfg = crate::config::v4::load::runtime_from_text(&core_text).unwrap();
    let core_prov = match Material::from_config(&core_cfg).unwrap().provision(now_us).unwrap() {
        ProvisionedMaterial::Core(c) => c,
        _ => unreachable!(),
    };
    let listener = std::net::TcpListener::bind(("127.0.0.1", free_port)).unwrap();
    let acceptor = core_prov.core_acceptor().unwrap();
    let client = edge_prov.edge_client().unwrap();
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            let (tcp, _) = listener.accept().unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let transport = boreas_tunnel::v4_transport::DirectIngress::new().accept(tcp, deadline).unwrap();
            acceptor.accept(transport, now_us).expect("Core accepts Edge that failed over")
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let (transport, chosen) = super::try_edge_candidates(candidates, |cand| {
            let host_port = cand.direct_host_port().unwrap();
            boreas_tunnel::v4_transport::dial_direct_resolved(
                &boreas_tunnel::v4_transport::SystemDialer,
                &boreas_tunnel::ws_endpoint::SystemWsEndpointResolver,
                host_port.0,
                host_port.1,
                deadline,
            ).map_err(RunError::Dial)
        }).expect("Edge fails over to second candidate");
        assert_eq!(chosen, 1, "must have selected the second (live) candidate");
        let inner = client.connect(transport, now_us).expect("mTLS handshake on second candidate");
        drop(inner);
        server.join().unwrap();
    });
    let _ = std::fs::remove_dir_all(&state_dir);
}
