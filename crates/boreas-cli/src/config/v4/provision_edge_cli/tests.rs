use super::*;
use crate::config::v4::control_provision::{
    Entrance, ProvisionOptions, ensure_0700_chain, provision_to_dir_opts,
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
