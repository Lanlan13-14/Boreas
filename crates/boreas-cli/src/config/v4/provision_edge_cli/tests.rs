use super::*;
use crate::config::v4::control_provision::{
    Entrance, MultiCoreSpec, ProvisionOptions, dynamic_edge_device_identity,
    ensure_0700_chain, gen_mldsa65, provision_multi_core, provision_to_dir_opts,
    render_core_toml, with_relay_grants,
};
use crate::config::v4::material::ProvisionedMaterial;
use std::os::unix::fs::PermissionsExt;

fn now_utc_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_micros() as u64
}

fn tmp_root(tag: &str) -> PathBuf {
    // `load()` rejects group/world-writable ancestors (`source.rs::check_ancestor`),
    // and `/tmp` is 01777 on real Linux runners. Use `$HOME` (or `/var/lib`) like
    // `main.rs::fixture_root` so every ancestor is owner-only writable.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    for base in [
        std::env::var_os("HOME").map(PathBuf::from),
        Some(PathBuf::from("/var/lib")),
        Some(std::env::current_dir().unwrap()),
    ]
    .into_iter()
    .flatten()
    {
        let parent = base.join(format!(".boreas-test-fixtures-{}", std::process::id()));
        if fs::create_dir_all(&parent).is_err() {
            continue;
        }
        let _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o700));
        let dir = parent.join(format!("boreas-issue-test-{tag}-{unique}-{seq}"));
        if fs::create_dir_all(&dir).is_err() {
            continue;
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod tmp root");
        return dir;
    }
    panic!("no trusted test fixture base directory available");
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn provision_core_and_edge(tmp: &Path) -> PathBuf {
    let out_dir = tmp.join("lab");
    let state_dir = tmp.join("core-state");
    ensure_0700_chain(&state_dir).expect("ensure state chain");
    let (core_path, _edge_path) = provision_to_dir_opts(
        &out_dir,
        &state_dir,
        &ProvisionOptions {
            entrance: Entrance::loopback(19443),
            force: true,
            ..Default::default()
        },
    )
    .expect("provision_to_dir_opts");
    core_path
}

fn verify_toml(path: &Path, now: u64) -> ProvisionedMaterial {
    let loaded = load(path).expect("load generated toml");
    let material = Material::from_config(&loaded.config).expect("Material::from_config");
    material.provision(now).expect("Material::provision")
}

fn device_id_of(path: &Path) -> u16 {
    let loaded = load(path).expect("load edge");
    let hop = loaded.config.hop.as_ref().expect("hop table");
    hop.get("edge-device-id")
        .and_then(|v| v.as_integer())
        .expect("edge-device-id") as u16
}

fn route_grant_subject(path: &Path) -> u16 {
    let loaded = load(path).expect("load edge for grant");
    let envelope_b64 = loaded
        .config
        .business
        .route_grant
        .as_ref()
        .expect("route grant configured")
        .envelope
        .clone();
    let signed = boreas_proto::messages::SignedObject::decode(&envelope_b64)
        .expect("decode route grant envelope");
    let mo = boreas_proto::objects::decode_tbs(&signed.raw_tbs).expect("decode route grant tbs");
    match mo.body {
        boreas_proto::objects::ObjectBody::RouteGrant(rg) => rg.subject_node_id,
        other => panic!("unexpected grant body: {other:?}"),
    }
}

fn issue_args(
    core_toml: &Path,
    out_dir: &Path,
    signing_dir: &Path,
    device_id: u16,
) -> IssueEdgeArgs {
    IssueEdgeArgs {
        core_toml: core_toml.to_path_buf(),
        out_dir: out_dir.to_path_buf(),
        signing_dir: signing_dir.to_path_buf(),
        root_keys_dir: None,
        ia_keys_dir: None,
        device_id,
        device_label: None,
        static_reserve_ip: None,
        static_address: None,
        validity_hours: 24,
        lease_ttl_seconds: None,
        udp_ports: vec![51820],
        full_materials: true,
        force: false,
    }
}

#[test]
fn provision_to_dir_outputs_verify_and_persist_keys() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("provision");
    let core_path = provision_core_and_edge(&tmp);
    let lab = tmp.join("lab");
    let now = now_utc_us();
    let core = verify_toml(&core_path, now);
    assert!(matches!(core, ProvisionedMaterial::Core(_)));
    let edge = verify_toml(&lab.join("edge.toml"), now);
    assert!(matches!(edge, ProvisionedMaterial::Edge(_)));
    for (sub, names) in [
        ("root-keys", ["network-root-mldsa65.pem"]),
        ("ia-keys", ["identity-authority-mldsa65.pem"]),
    ] {
        let dir = lab.join(sub);
        assert_eq!(mode_of(&dir), 0o700, "{sub} mode");
        for name in names {
            let f = dir.join(name);
            assert!(f.is_file(), "missing {f:?}");
            assert_eq!(mode_of(&f), 0o600, "{name} mode");
        }
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn provision_static_core_and_edge_verify_without_dynamic_material() {
    let tmp = tmp_root("provision-static");
    let out_dir = tmp.join("lab");
    let state_dir = tmp.join("core-state");
    ensure_0700_chain(&state_dir).expect("ensure state chain");
    let (core_path, edge_path) = provision_to_dir_opts(
        &out_dir,
        &state_dir,
        &ProvisionOptions {
            entrance: Entrance::loopback(19443),
            dynamic: false,
            force: true,
            ..Default::default()
        },
    )
    .expect("provision static Core and Edge");

    let now = now_utc_us();
    let core = verify_toml(&core_path, now);
    let ProvisionedMaterial::Core(core) = core else {
        panic!("expected static Core material");
    };
    assert!(core.dynamic_context().is_none());
    core.core_acceptor().expect("static Core acceptor");

    let edge = verify_toml(&edge_path, now);
    let ProvisionedMaterial::Edge(edge) = edge else {
        panic!("expected static Edge material");
    };
    assert!(edge.dynamic_context().is_none());
    assert!(edge.static_assignment().is_some());
    edge.edge_client().expect("static Edge client");

    let loaded_core = load(&core_path).expect("load static Core");
    let crate::config::v4::model::Body::Core(core_config) = &loaded_core.config.body else {
        panic!("expected Core config");
    };
    assert!(!core_config.addressing.dynamic);
    assert!(core_config.addressing.pool.is_empty());
    assert_eq!(core_config.addressing.statics.len(), 1);

    let core_text = fs::read_to_string(&core_path).expect("read Core config");
    let edge_text = fs::read_to_string(&edge_path).expect("read Edge config");
    assert!(
        edge_text
            .lines()
            .any(|line| line == "address = \"10.20.3.7/32\"")
    );
    assert!(
        edge_text
            .lines()
            .any(|line| line.starts_with("static-assignment = "))
    );
    let dynamic_keys = [
        "directory",
        "directory-mldsa65",
        "fence",
        "fence-mldsa65",
        "device-identity",
        "issuer-authorization",
        "issuer-mldsa65",
        "allocator-epoch",
        "ack-timeout-seconds",
        "lease-ttl-seconds",
        "hold-floor-seconds",
        "hold-ceiling-seconds",
        "release-hold-seconds",
        "issuer-epoch",
        "directory-head-sequence",
        "directory-head-hash",
        "fence-head-sequence",
        "fence-head-digest",
    ];
    for key in dynamic_keys {
        let assignment = format!("{key} =");
        assert!(
            !core_text.lines().any(|line| line.starts_with(&assignment)),
            "Core contains dynamic key {key}"
        );
        assert!(
            !edge_text.lines().any(|line| line.starts_with(&assignment)),
            "Edge contains dynamic key {key}"
        );
    }
    assert!(!edge_text.contains("device-mldsa65-private"));

    // Turning off only the flag on a dynamic generated Core stays fail-closed.
    let dynamic_out = tmp.join("dynamic-lab");
    let dynamic_state = tmp.join("dynamic-state");
    ensure_0700_chain(&dynamic_state).expect("ensure dynamic state chain");
    let (dynamic_core_path, _) = provision_to_dir_opts(
        &dynamic_out,
        &dynamic_state,
        &ProvisionOptions {
            entrance: Entrance::loopback(19444),
            force: true,
            ..Default::default()
        },
    )
    .expect("provision dynamic fixture");
    let dynamic_core_text = fs::read_to_string(dynamic_core_path).expect("read dynamic Core");
    let static_flag_text = dynamic_core_text
        .replacen("dynamic = true", "dynamic = false", 1)
        .replacen("pool = [\"10.20.50.0/26\"]", "pool = []", 1);
    let static_flag_path = tmp.join("dynamic-flag-disabled.toml");
    fs::write(&static_flag_path, static_flag_text).expect("write altered Core");
    set_mode(&static_flag_path, 0o600);
    let altered = load(&static_flag_path).expect("schema accepts empty static pool");
    assert_eq!(
        Material::from_config(&altered.config).unwrap_err(),
        crate::config::v4::material::MaterialError::DynamicMaterial
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn issue_two_edges_same_root_both_verify() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("issue-two");
    let core_path = provision_core_and_edge(&tmp);
    let lab = tmp.join("lab");
    let now = now_utc_us();
    let core_pin_before = {
        let loaded = load(&core_path).expect("load core");
        loaded.config.trust.root_pin.as_str().to_owned()
    };
    let out = tmp.join("issued");
    let first =
        issue_dynamic_edge(&issue_args(&core_path, &out, &lab, 0x0011)).expect("issue edge 0x11");
    let second =
        issue_dynamic_edge(&issue_args(&core_path, &out, &lab, 0x0022)).expect("issue edge 0x22");
    assert_eq!(first, out.join("edge-17.toml"));
    assert_eq!(second, out.join("edge-34.toml"));
    for (path, expected_id) in [(&first, 0x0011u16), (&second, 0x0022u16)] {
        let provisioned = verify_toml(path, now);
        let edge = provisioned.as_edge().expect("provisioned edge");
        let dynamic = edge.require_dynamic_context().expect("dynamic context");
        assert_eq!(dynamic.identity().statement().device_id, expected_id);
        assert_eq!(device_id_of(path), expected_id);
        assert_eq!(route_grant_subject(path), expected_id);
        let text = fs::read_to_string(path).expect("read edge toml");
        assert!(
            !text.lines().any(|l| l.starts_with("address =")),
            "dynamic edge must omit top-level address"
        );
        let loaded = load(path).expect("load for pin");
        assert_eq!(
            loaded.config.trust.root_pin.as_str(),
            core_pin_before.as_str(),
            "root pin must stay identical (no root rotation)"
        );
        assert_eq!(mode_of(path), 0o600);
    }
    assert_eq!(mode_of(&out), 0o700);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn issue_rejects_wrong_root_and_zero_device() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("issue-negative");
    let core_path = provision_core_and_edge(&tmp);

    // A second lab with a different root.
    let other = tmp_root("issue-negative-other");
    let _other_core = provision_core_and_edge(&other);
    let other_lab = other.join("lab");

    let out = tmp.join("issued-wrong");
    let err = issue_dynamic_edge(&issue_args(&core_path, &out, &other_lab, 0x0033))
        .expect_err("wrong root must be rejected");
    assert!(
        err.contains("E_ISSUE_ROOT_PIN_MISMATCH"),
        "unexpected error: {err}"
    );
    assert!(!out.join("edge-51.toml").exists());

    let err = issue_dynamic_edge(&issue_args(&core_path, &out, &tmp.join("lab"), 0))
        .expect_err("device-id 0 must be rejected");
    assert!(
        err.contains("E_ISSUE_INVALID_DEVICE_ID"),
        "unexpected error: {err}"
    );

    // Group-readable key file must be refused.
    let loose = tmp.join("loose-keys");
    fs::create_dir_all(loose.join("root-keys")).expect("mkdir loose root");
    fs::create_dir_all(loose.join("ia-keys")).expect("mkdir loose ia");
    set_mode(&loose, 0o700);
    set_mode(&loose.join("root-keys"), 0o700);
    set_mode(&loose.join("ia-keys"), 0o700);
    for (src, dst) in [
        (
            tmp.join("lab/root-keys/network-root-mldsa65.pem"),
            loose.join("root-keys/network-root-mldsa65.pem"),
        ),
        (
            tmp.join("lab/ia-keys/identity-authority-mldsa65.pem"),
            loose.join("ia-keys/identity-authority-mldsa65.pem"),
        ),
    ] {
        fs::copy(&src, &dst).expect("copy key");
        set_mode(&dst, 0o600);
    }
    set_mode(&loose.join("root-keys/network-root-mldsa65.pem"), 0o644);
    let err = issue_dynamic_edge(&issue_args(&core_path, &out, &loose, 0x0044))
        .expect_err("permissive key must be rejected");
    assert!(
        err.contains("E_ISSUE_KEY_PERMISSIONS"),
        "unexpected error: {err}"
    );

    let _ = fs::remove_dir_all(&tmp);
    let _ = fs::remove_dir_all(&other);
}

#[test]
fn issue_preserves_core_ttl_and_rejects_mismatched_ttl() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("ttl-consistency");
    let core_path = provision_core_and_edge(&tmp);
    let lab = tmp.join("lab");
    let out = tmp.join("issued-ttl");

    let ok_path = issue_dynamic_edge(&issue_args(&core_path, &out, &lab, 0x0055))
        .expect("default ttl inherits core ttl");
    let loaded = load(&ok_path).expect("load issued edge");
    assert_eq!(
        loaded
            .config
            .hop
            .as_ref()
            .unwrap()
            .get("lease-ttl-seconds")
            .and_then(|v| v.as_integer()),
        Some(300)
    );

    let mut bad = issue_args(&core_path, &out, &lab, 0x0056);
    bad.lease_ttl_seconds = Some(120);
    let err = issue_dynamic_edge(&bad).expect_err("mismatched pool TTL must be refused");
    assert!(
        err.contains("E_ISSUE_TTL_MISMATCH"),
        "unexpected error: {err}"
    );
    assert!(!out.join("edge-86.toml").exists());
    let _ = fs::remove_dir_all(&tmp);
}

fn provision_static_lab(tmp: &Path) -> (PathBuf, PathBuf) {
    // Returns (core_path, lab_dir) for a pure static Core fixture whose
    // derived state root lives under `tmp/state-base` via the test
    // override the runtime already honours.
    let out_dir = tmp.join("lab");
    let state_dir = tmp.join("core-state");
    ensure_0700_chain(&state_dir).expect("ensure state chain");
    let (core_path, _edge_path) = provision_to_dir_opts(
        &out_dir,
        &state_dir,
        &ProvisionOptions {
            entrance: Entrance::loopback(19445),
            dynamic: false,
            force: true,
            ..Default::default()
        },
    )
    .expect("provision static lab");
    (core_path, out_dir)
}

fn static_issue_args(
    core_toml: &Path,
    out_dir: &Path,
    signing_dir: &Path,
    device_id: u16,
    address: Ipv4Addr,
) -> IssueEdgeArgs {
    let mut args = issue_args(core_toml, out_dir, signing_dir, device_id);
    args.static_address = Some(address);
    args
}

#[test]
fn issue_static_edge_against_static_core_verifies_and_reserves() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("issue-static");
    let (core_path, lab) = provision_static_lab(&tmp);
    let now = now_utc_us();
    let out = tmp.join("issued-static");
    let address = Ipv4Addr::new(10, 20, 3, 20);

    let state_root = out.join("test-core-state");
    let path = issue_static_edge_with_state_root_for_test(
        &static_issue_args(&core_path, &out, &lab, 0x0031, address),
        &state_root,
    )
    .expect("issue static edge");
    assert_eq!(path, out.join("edge-49.toml"));
    assert_eq!(mode_of(&path), 0o600);

    // Edge self-verifies as a static Edge with no dynamic material.
    let provisioned = verify_toml(&path, now);
    let edge = provisioned.as_edge().expect("provisioned edge");
    assert!(edge.dynamic_context().is_none());
    let assignment = edge.static_assignment().expect("static assignment");
    assert_eq!(assignment.address().octets(), address.octets());
    assert_eq!(device_id_of(&path), 0x0031);
    let text = fs::read_to_string(&path).expect("read edge toml");
    assert!(!text.contains("device-mldsa65-private"));
    assert!(!text.contains("device-identity"));

    // Admission record verifies against the Core exactly as admit-edge
    // and the runtime will check it.
    let record_path = admission_path(&path);
    let record_text = fs::read_to_string(&record_path).expect("read admission");
    let record = crate::config::v4::edge_admission::EdgeAdmission::parse(&record_text)
        .expect("parse admission");
    assert_eq!(record.static_address(), Some(address));
    let core_config = load(&core_path).expect("load core").config;
    record.verify(&core_config, now).expect("record verifies");

    // The reservation was committed under the derived state root and
    // matches the admitted material.
    let store = crate::config::v4::static_reservation::read(&state_root)
        .expect("read reservations");
    let reservation = store.get_address(address).expect("address reserved");
    assert_eq!(reservation.device_id, 0x0031);
    assert_eq!(reservation.identity_generation, 1);
    assert_eq!(store.get_device(0x0031), Some(reservation));
    let admitted = record
        .provision(&core_config, now)
        .expect("admitted provision");
    crate::config::v4::static_reservation::check_admitted(&state_root, &admitted)
        .expect("reservation matches admitted material");

    // Core TOML untouched: still exactly one named static row.
    let loaded_core = load(&core_path).expect("reload core");
    let crate::config::v4::model::Body::Core(core_body) = &loaded_core.config.body else {
        panic!("expected Core body");
    };
    assert_eq!(core_body.addressing.statics.len(), 1);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn issue_static_edge_rejects_duplicates_and_bad_inputs() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("issue-static-negative");
    let (core_path, lab) = provision_static_lab(&tmp);
    let other = tmp_root("issue-static-other");
    let (_other_core, other_lab) = provision_static_lab(&other);
    let out = tmp.join("issued-static-neg");
    let address = Ipv4Addr::new(10, 20, 3, 20);

    issue_static_edge_with_state_root_for_test(
        &static_issue_args(&core_path, &out, &lab, 0x0031, address),
        &out.join("test-core-state"),
    )
        .expect("first issue");

    // Same address, different device.
    let err = issue_static_edge_with_state_root_for_test(
        &static_issue_args(&core_path, &out, &lab, 0x0032, address),
        &out.join("test-core-state"),
    )
        .expect_err("address reuse must be refused");
    assert!(
        err.contains("E_ISSUE_STATIC_ADDRESS_TAKEN"),
        "unexpected: {err}"
    );
    assert!(!out.join("edge-50.toml").exists());

    // Same device, different address.
    let err = issue_static_edge_with_state_root_for_test(
        &static_issue_args(
            &core_path,
            &out,
            &lab,
            0x0031,
            Ipv4Addr::new(10, 20, 3, 21),
        ),
        &out.join("test-core-state"),
    )
    .expect_err("device reuse must be refused");
    assert!(
        err.contains("E_ISSUE_STATIC_DEVICE_RESERVED"),
        "unexpected: {err}"
    );

    // Named Edge device / address, Core VIP, outside overlay, network addr.
    for (device, addr, code) in [
        (
            0x0007u16,
            Ipv4Addr::new(10, 20, 3, 30),
            "E_ISSUE_STATIC_DEVICE_IS_NAMED_EDGE",
        ),
        (
            0x0033,
            Ipv4Addr::new(10, 20, 3, 7),
            "E_ISSUE_STATIC_ADDRESS_IS_NAMED_EDGE",
        ),
        (
            0x0033,
            Ipv4Addr::new(10, 20, 1, 1),
            "E_ISSUE_STATIC_ADDRESS_IS_CORE",
        ),
        (
            0x0033,
            Ipv4Addr::new(10, 21, 0, 5),
            "E_ISSUE_STATIC_ADDRESS_NOT_OVERLAY",
        ),
        (
            0x0033,
            Ipv4Addr::new(10, 20, 0, 0),
            "E_ISSUE_STATIC_ADDRESS_NOT_OVERLAY",
        ),
    ] {
        let err = issue_static_edge_with_state_root_for_test(
            &static_issue_args(&core_path, &out, &lab, device, addr),
            &out.join("test-core-state"),
        )
        .expect_err("must be refused");
        assert!(err.contains(code), "expected {code}, got {err}");
    }

    // Wrong signing root.
    let err = issue_static_edge_with_state_root_for_test(
        &static_issue_args(
            &core_path,
            &out,
            &other_lab,
            0x0034,
            Ipv4Addr::new(10, 20, 3, 31),
        ),
        &out.join("test-core-state"),
    )
    .expect_err("wrong root must be refused");
    assert!(
        err.contains("E_ISSUE_ROOT_PIN_MISMATCH"),
        "unexpected: {err}"
    );
    assert!(!out.join("edge-52.toml").exists());

    // Missing static address / lease TTL are refused before signing.
    let mut no_addr = issue_args(&core_path, &out, &lab, 0x0035);
    let err = issue_static_edge(&no_addr).expect_err("address required");
    assert!(
        err.contains("E_ISSUE_STATIC_ADDRESS_REQUIRED"),
        "unexpected: {err}"
    );
    no_addr.static_address = Some(Ipv4Addr::new(10, 20, 3, 32));
    no_addr.lease_ttl_seconds = Some(300);
    let err = issue_static_edge(&no_addr).expect_err("lease ttl unsupported");
    assert!(
        err.contains("E_ISSUE_STATIC_LEASE_TTL_UNSUPPORTED"),
        "unexpected: {err}"
    );

    let _ = fs::remove_dir_all(&tmp);
    let _ = fs::remove_dir_all(&other);
}

/// Regression for the Linux acceptance failure
/// `admit-edge failed: E_ADMIT_RESERVATION_MISSING`: a static Edge issued
/// through the legacy dynamic path (`issue_dynamic_edge` with a static
/// address against a dynamic Core) has no reservation-store entry, so
/// `admit-edge` must register the verified assignment instead of
/// refusing it — while still refusing a conflicting reservation, and
/// while an identical reservation (the `issue-static-edge` flow) stays
/// an idempotent no-op.
#[test]
fn admit_static_edge_without_reservation_auto_registers_and_refuses_conflicts() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    // Dynamic Core fixture: the exact shape of the failing acceptance
    // test (NetLab issues static Edges through `issue_dynamic_edge`).
    let tmp = tmp_root("admit-static-auto-register");
    let core_path = provision_core_and_edge(&tmp);
    let lab = tmp.join("lab");
    let now = now_utc_us();
    let out = tmp.join("issued-auto");
    let address = Ipv4Addr::new(10, 20, 3, 20);

    let path = issue_dynamic_edge(&static_issue_args(&core_path, &out, &lab, 0x0031, address))
        .expect("issue static edge through dynamic path");
    let record_path = admission_path(&path);
    let record = crate::config::v4::edge_admission::EdgeAdmission::parse(
        &fs::read_to_string(&record_path).expect("read admission"),
    )
    .expect("parse admission");
    let core_config = load(&core_path).expect("load core").config;

    // Fresh state root with no reservation store at all: admission
    // must succeed and register the verified assignment.
    let state_root = tmp.join("admit-state");
    crate::config::v4::static_reservation::check_admission(
        &state_root,
        &core_config,
        &record,
        now,
    )
    .expect("admit auto-registers missing reservation");
    let store = crate::config::v4::static_reservation::read(&state_root)
        .expect("read reservations after auto-register");
    let reservation = store.get_address(address).expect("address reserved");
    assert_eq!(reservation.device_id, 0x0031);
    assert_eq!(reservation.identity_generation, 1);
    // The runtime gate now accepts the admitted material exactly.
    let admitted = record.provision(&core_config, now).expect("admitted provision");
    crate::config::v4::static_reservation::check_admitted(&state_root, &admitted)
        .expect("auto-registered reservation matches admitted material");

    // Re-admitting the identical record is idempotent.
    crate::config::v4::static_reservation::check_admission(
        &state_root,
        &core_config,
        &record,
        now,
    )
    .expect("re-admission is idempotent");

    // A conflicting pre-existing reservation for the same device
    // (different assignment epoch) must be refused, not overwritten.
    let conflict_root = tmp.join("conflict-state");
    {
        let _lock = crate::config::v4::static_reservation::lock(&conflict_root)
            .expect("reservation lock");
        let mut conflict_store = crate::config::v4::static_reservation::ReservationStore::default();
        conflict_store
            .upsert(crate::config::v4::static_reservation::Reservation {
                device_id: 0x0031,
                identity_generation: 1,
                address,
                core_id: reservation.core_id,
                core_generation: reservation.core_generation,
                assignment_epoch: reservation.assignment_epoch + 1,
                policy_digest: reservation.policy_digest,
                not_before: reservation.not_before,
                expires: reservation.expires,
            })
            .expect("seed conflicting reservation");
        crate::config::v4::static_reservation::write(&conflict_root, &conflict_store)
            .expect("write conflicting reservation");
    }
    let err = crate::config::v4::static_reservation::check_admission(
        &conflict_root,
        &core_config,
        &record,
        now,
    )
    .expect_err("conflicting reservation must be refused");
    assert!(
        err.contains("E_ADMIT_RESERVATION_MISMATCH"),
        "unexpected: {err}"
    );
    // And the conflicting entry must be left untouched.
    let store = crate::config::v4::static_reservation::read(&conflict_root)
        .expect("read conflict store");
    assert_eq!(
        store.get_device(0x0031).expect("device still reserved").assignment_epoch,
        reservation.assignment_epoch + 1
    );

    let _ = fs::remove_dir_all(&tmp);
}

/// Write a PEM key file the way `issue_edge_inner`'s signing loader
/// requires: owner-only (0600) file in a 0700 directory.
fn write_signing_key(dir: &Path, name: &str, pem: &str) {
    fs::create_dir_all(dir).expect("signing key dir");
    set_mode(dir, 0o700);
    let path = dir.join(name);
    fs::write(&path, pem).expect("write signing key");
    set_mode(&path, 0o600);
}

fn hop_str(path: &Path, key: &str) -> String {
    let loaded = load(path).expect("load for hop");
    loaded
        .config
        .hop
        .as_ref()
        .expect("hop table")
        .get(key)
        .and_then(|v| v.as_str())
        .expect("hop key")
        .to_owned()
}

/// A joint multi-Core directory carries every Core's range in ONE signed
/// directory. `issue-dynamic-edge` must copy that directory (and its
/// fence/heads/issuer fields) verbatim — regenerating a single-range
/// directory would produce different heads and must not be attempted.
#[test]
fn issue_dynamic_edge_against_joint_directory_core_copies_verified_bundle() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("issue-joint");
    let now = now_utc_us();
    let u32ip = |a: u8, b: u8, c: u8, d: u8| u32::from_be_bytes([a, b, c, d]);
    let root_pq = gen_mldsa65();
    let spec = MultiCoreSpec {
        net_id: [0x44; 16],
        overlay_base: [10, 20, 0, 0],
        cores: vec![(1, 1, 19511), (2, 1, 19512)],
        now_us: now,
        validity_us: 3600 * 1_000_000,
        ranges: vec![
            (1u8, 1u64, u32ip(10, 20, 1, 128), u32ip(10, 20, 1, 254)),
            (2u8, 1u64, u32ip(10, 20, 2, 128), u32ip(10, 20, 2, 254)),
        ],
        relay_pairs: vec![(1, 2), (2, 1)],
        state_dirs: vec![tmp.join("s1"), tmp.join("s2")],
        core_hosts: vec![],
        root_keys: Some(root_pq.clone()),
        // One named-Edge slot per Core; full device id derived per home core.
        edge_slots: vec![(7u8, 1, [10, 20, 1, 7])],
    };
    let provisioned = provision_multi_core(&spec).expect("provision 2 joint cores");
    assert_eq!(provisioned.len(), 2);
    let member = &provisioned[0];
    assert_eq!(member.bundle.verified_directory.ranges().len(), 2);

    // Render Core 1's real document exactly as the joint-provision test
    // does, then add its relay grants so admission verifies it whole.
    let pc = &member.control;
    let mut slot = member.slots[0].clone();
    let dev_keys = dynamic_edge_device_identity(
        pc,
        &slot,
        now.saturating_sub(60_000_000).max(1),
        now + 3600 * 1_000_000,
    );
    slot.device_identity = Some(dev_keys.clone());
    let static_ip = slot.static_ipv4;
    let static_entry = format!(
        "{}.{}.{}.{}/32=edge1",
        static_ip[0], static_ip[1], static_ip[2], static_ip[3]
    );
    let pool_cidr = member.bundle.pool_cidr();
    let mut core_text = render_core_toml(
        pc,
        &slot,
        Some((&member.bundle, member.bundle.lease_policy, &dev_keys.0)),
        &static_entry,
        &Entrance::loopback(19511),
        &pool_cidr,
    );
    core_text = with_relay_grants(core_text, &member.relay_entries);
    let core_path = tmp.join("joint-core.toml");
    fs::write(&core_path, &core_text).expect("write joint core");
    set_mode(&core_path, 0o600);

    // The joint Core provisions on its own before we issue against it.
    let core_before = verify_toml(&core_path, now);
    let core_prov = core_before.as_core().expect("joint core material");
    let joint = core_prov.dynamic_context().expect("joint dynamic context");
    assert_eq!(joint.directory().ranges().len(), 2);

    // Offline signing dir: the joint root + the shared IA key for Core 1.
    let signing = tmp.join("signing");
    let root_pem = String::from_utf8(
        root_pq
            .private_key_to_pem_pkcs8()
            .expect("root pkcs8")
            .to_vec(),
    )
    .expect("root pem utf8");
    write_signing_key(
        &signing.join("root-keys"),
        "network-root-mldsa65.pem",
        &root_pem,
    );
    write_signing_key(
        &signing.join("ia-keys"),
        "identity-authority-mldsa65.pem",
        &pc.ia_pq_key_pem,
    );

    let out = tmp.join("issued-joint");
    let path = issue_dynamic_edge(&issue_args(&core_path, &out, &signing, 0x0012))
        .expect("issue dynamic edge against joint-directory core");
    assert_eq!(path, out.join("edge-18.toml"));

    // The issued Edge self-verifies (Material::provision ran inside the
    // issuer) and keeps the joint directory byte-for-byte.
    let provisioned_edge = verify_toml(&path, now);
    let edge = provisioned_edge.as_edge().expect("issued edge");
    let dyn_ctx = edge.require_dynamic_context().expect("dynamic context");
    assert_eq!(dyn_ctx.identity().statement().device_id, 0x0012);
    assert_eq!(dyn_ctx.directory().ranges().len(), 2);
    assert_eq!(dyn_ctx.directory().hash(), joint.directory().hash());
    assert_eq!(
        dyn_ctx.directory_head_hash(),
        joint.directory_head_hash()
    );
    assert_eq!(dyn_ctx.fence_head_digest(), joint.fence_head_digest());
    assert_eq!(dyn_ctx.allocator_epoch(), joint.allocator_epoch());
    assert_eq!(dyn_ctx.issuer_epoch(), joint.issuer_epoch());
    for key in [
        "directory",
        "directory-mldsa65",
        "fence",
        "fence-mldsa65",
        "issuer-authorization",
        "issuer-mldsa65",
        "directory-head-hash",
        "fence-head-digest",
    ] {
        assert_eq!(
            hop_str(&path, key),
            hop_str(&core_path, key),
            "joint bundle field {key} must be copied verbatim"
        );
    }
    assert_eq!(device_id_of(&path), 0x0012);
    assert_eq!(route_grant_subject(&path), 0x0012);

    // Admission: the written record verifies and provisions against the
    // joint Core exactly as `admit-edge` will check it.
    let record = crate::config::v4::edge_admission::EdgeAdmission::parse(
        &fs::read_to_string(admission_path(&path)).expect("read admission"),
    )
    .expect("parse admission");
    assert_eq!(record.device_id(), Some(0x0012));
    assert_eq!(record.static_address(), None);
    let core_config = load(&core_path).expect("load joint core").config;
    record.verify(&core_config, now).expect("record verifies");
    let admitted = record.provision(&core_config, now).expect("admitted provision");
    let admitted_dyn = admitted
        .dynamic_context()
        .expect("admitted dynamic context");
    assert_eq!(admitted_dyn.directory().ranges().len(), 2);
    assert_eq!(
        admitted_dyn.identity().statement().device_id,
        0x0012
    );

    let _ = fs::remove_dir_all(&tmp);
}

/// Non-default signed overlay: the Core VIP check and the RouteGrant
/// scope must come from the verified policy, not the hardcoded
/// 10.20.0.0/16 default. Guards (3) against regression to `expected_vip`
/// (default overlay) or the shared issuer's fixed 10.20 scope.
#[test]
fn non_default_overlay_core_vip_and_route_grant_derive_from_signed_policy() {
    PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root("issue-nondefault-overlay");
    let out_dir = tmp.join("lab");
    let state_dir = tmp.join("core-state");
    ensure_0700_chain(&state_dir).expect("ensure state chain");
    let overlay: [u8; 4] = [192, 168, 0, 0];
    let (core_path, _edge_path) = provision_to_dir_opts(
        &out_dir,
        &state_dir,
        &ProvisionOptions {
            entrance: Entrance::loopback(19446),
            dynamic: false,
            force: true,
            overlay_base: overlay,
            static_ip: [192, 168, 3, 7],
            ..Default::default()
        },
    )
    .expect("provision non-default overlay static core");
    let lab = out_dir;
    let now = now_utc_us();
    let state_root = tmp.join("test-core-state");

    // The signed-policy Core VIP is 192.168.1.1; issuing it as a static
    // Edge address must be refused as the Core itself. (With the old
    // default-overlay `expected_vip` this address would have slipped
    // through the VIP check.)
    let err = issue_static_edge_with_state_root_for_test(
        &static_issue_args(
            &core_path,
            &tmp.join("issued-vip"),
            &lab,
            0x0033,
            Ipv4Addr::new(192, 168, 1, 1),
        ),
        &state_root,
    )
    .expect_err("policy-overlay Core VIP must be refused");
    assert!(
        err.contains("E_ISSUE_STATIC_ADDRESS_IS_CORE"),
        "unexpected: {err}"
    );

    // A free overlay address issues cleanly, and its RouteGrant covers
    // the signed overlay — verified through the real management trust,
    // which enforces the issuer scope.
    let address = Ipv4Addr::new(192, 168, 3, 20);
    let out = tmp.join("issued-nondefault");
    let path = issue_static_edge_with_state_root_for_test(
        &static_issue_args(&core_path, &out, &lab, 0x0031, address),
        &state_root,
    )
    .expect("issue static edge on non-default overlay");
    let provisioned = verify_toml(&path, now);
    let edge = provisioned.as_edge().expect("provisioned edge");
    assert!(edge.dynamic_context().is_none());
    assert_eq!(
        edge.static_assignment()
            .expect("static assignment")
            .address()
            .octets(),
        address.octets()
    );

    let loaded = load(&path).expect("load issued edge");
    let envelope = loaded
        .config
        .business
        .route_grant
        .as_ref()
        .expect("route grant configured")
        .envelope
        .clone();
    let signed = boreas_proto::messages::SignedObject::decode(&envelope)
        .expect("decode route grant envelope");
    let mo = boreas_proto::objects::decode_tbs(&signed.raw_tbs).expect("decode route grant tbs");
    let boreas_proto::objects::ObjectBody::RouteGrant(rg) = mo.body else {
        panic!("expected RouteGrant body");
    };
    assert_eq!(rg.prefix, overlay.to_vec());
    assert_eq!(rg.prefix_len, 16);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn issued_edge_inherits_core_advertise_aliases_as_endpoints() {
    // Verify Core::public_locators_matching helper used by issuance produces
    // primary + aliases in order and deduplicated, capped by MAX_ALTERNATE_LOCATORS.
    let root: std::path::PathBuf = {
        let h = std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from("/root"));
        let d = h.join(format!(".boreas-issue-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        crate::config::v4::control_provision::ensure_0700_chain(&d).unwrap();
        d
    };
    let state = root.join("state");
    crate::config::v4::control_provision::ensure_0700_chain(&state).unwrap();
    let opts = crate::config::v4::control_provision::ProvisionOptions {
        advertise_aliases: vec![
            "direct://alias-a.example.test:19443".to_owned(),
            "direct://alias-b.example.test:19443".to_owned(),
        ],
        ..Default::default()
    };
    let (core_p, _edge_p) = crate::config::v4::control_provision::provision_to_dir_opts(
        &root.join("out"), &state, &opts,
    ).expect("provision direct with aliases");
    let cfg = crate::config::v4::load::load(&core_p).unwrap().config;
    let locs = match &cfg.body {
        crate::config::v4::model::Body::Core(c) => c.public_locators_matching(false),
        _ => unreachable!(),
    };
    assert_eq!(locs.len(), 3);
    assert_eq!(locs[1], "direct://alias-a.example.test:19443");
    assert_eq!(locs[2], "direct://alias-b.example.test:19443");
    let _ = std::fs::remove_dir_all(&root);
}
