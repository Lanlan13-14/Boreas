use super::*;
use crate::config::v4::{
    control_provision::provision_to_dir,
    provision_edge_cli::{IssueEdgeArgs, admission_path, issue_dynamic_edge},
};
use std::os::unix::fs::PermissionsExt as _;

struct Lab {
    root: PathBuf,
    core: PathBuf,
    now_us: u64,
}

impl Lab {
    fn new(tag: &str) -> Self {
        // Never /tmp: the loader requires a private ancestor chain.
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
        let root = home.join(format!("boreas-test-admit-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in [&root, &root.join("lab"), &root.join("state")] {
            DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        let (core, _) = provision_to_dir(&root.join("lab"), &root.join("state"), 4433, 300).unwrap();
        let now_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        Self { root, core, now_us }
    }

    fn issue(&self, device_id: u16) -> PathBuf {
        self.try_issue(device_id, None).unwrap()
    }

    fn try_issue(&self, device_id: u16, static_address: Option<Ipv4Addr>) -> Result<PathBuf, String> {
        issue_dynamic_edge(&IssueEdgeArgs {
            core_toml: self.core.clone(),
            out_dir: self.root.join("issued"),
            signing_dir: self.root.join("lab"),
            root_keys_dir: None,
            ia_keys_dir: None,
            device_id,
            device_label: None,
            static_reserve_ip: None,
            static_address,
            validity_hours: 1,
            lease_ttl_seconds: None,
            udp_ports: vec![51820],
            full_materials: false,
            force: false,
        })
    }

    fn config(&self) -> Config {
        load(&self.core).unwrap().config
    }

    fn record(&self, edge: &Path) -> EdgeAdmission {
        EdgeAdmission::parse(&read_private(&admission_path(edge)).unwrap()).unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn dynamic_keys() -> impl Iterator<Item = &'static str> {
    COMMON_KEYS.into_iter().chain(DYNAMIC_KEYS)
}

const FIXED: Ipv4Addr = Ipv4Addr::new(10, 20, 3, 20);

#[test]
fn static_edge_document_differs_by_its_address_and_gets_no_lease() {
    let lab = Lab::new("static");
    let config = lab.config();
    let edge = lab.try_issue(0x0031, Some(FIXED)).unwrap();
    let dynamic = lab.issue(0x0032);

    // Same three blocks as a dynamic document plus exactly one line.
    let keys = |path: &Path| -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| line.split('=').next().unwrap().trim().to_owned())
            .filter(|line| !line.is_empty())
            .collect()
    };
    let extra: Vec<_> = keys(&edge).into_iter().filter(|k| !keys(&dynamic).contains(k)).collect();
    assert_eq!(extra, ["address"]);
    let runtime = load(&edge).unwrap().into_runtime();
    let ProvisionedMaterial::Edge(edge_side) =
        Material::from_config(&runtime).unwrap().provision(lab.now_us).unwrap()
    else {
        panic!("Edge")
    };
    assert!(edge_side.dynamic_context().is_none());

    let record = lab.record(&edge);
    assert_eq!(record.static_address(), Some(FIXED));
    record.verify(&config, lab.now_us).unwrap();
    let core = record.provision(&config, lab.now_us).unwrap();
    assert!(core.is_admitted_edge());
    assert_eq!(core.static_assignment().unwrap().address().octets(), FIXED.octets());
    assert!(core.dynamic_context().is_none(), "one way to an address, never both");

    // The visible address must be the signed one, for this device.
    let mut moved = record.clone();
    moved.evidence.insert("static-address".into(), "10.20.3.21".into());
    assert!(moved.provision(&config, lab.now_us).is_err());
    let other = lab.record(&lab.try_issue(0x0033, Some(Ipv4Addr::new(10, 20, 3, 22))).unwrap());
    let mut stolen = record.clone();
    for key in STATIC_KEYS {
        stolen.evidence.insert(key.into(), other.evidence[key].clone());
    }
    assert!(stolen.provision(&config, lab.now_us).is_err());
    let mut unreadable = record.clone();
    unreadable.evidence.insert("static-address".into(), "nonsense".into());
    assert_eq!(EdgeAdmission::parse(&unreadable.encode()), None);
}

#[test]
fn conflicting_static_addresses_are_refused() {
    let lab = Lab::new("conflict");
    let config = lab.config();
    let material = Material::from_config(&config).unwrap().provision(lab.now_us).unwrap();
    let ProvisionedMaterial::Core(named) = material else { panic!("Core") };
    let named_address = Ipv4Addr::from(named.static_assignment().unwrap().address().octets());
    let pooled = named.dynamic_context().unwrap().pool().addresses()[0].address();
    for (what, address) in [
        ("pool", pooled),
        ("Core", Ipv4Addr::new(10, 20, 1, 1)),
        ("named Edge", named_address),
        ("outside", Ipv4Addr::new(10, 21, 0, 5)),
        ("network", Ipv4Addr::new(10, 20, 0, 0)),
    ] {
        assert!(lab.try_issue(0x0041, Some(address)).is_err(), "{what} {address}");
        assert!(!lab.root.join("issued/edge-65.toml").exists(), "nothing is left behind");
    }
    // Two devices, one address: the second is refused, reinstalling is not.
    let directory = lab.root.join("admitted");
    let first = lab.record(&lab.try_issue(0x0042, Some(FIXED)).unwrap());
    let second = lab.record(&lab.try_issue(0x0043, Some(FIXED)).unwrap());
    check_unclaimed(&directory, &first).unwrap();
    install(&directory, first.verify(&config, lab.now_us).unwrap(), &first).unwrap();
    check_unclaimed(&directory, &first).unwrap();
    assert!(check_unclaimed(&directory, &second).unwrap_err().starts_with("E_ADMIT_ADDRESS_TAKEN"));
}

#[test]
fn issued_record_is_public_and_verifies_as_a_dynamic_only_edge() {
    let lab = Lab::new("ok");
    let edge = lab.issue(0x0011);
    let text = fs::read_to_string(admission_path(&edge)).unwrap();
    assert!(!text.contains("PRIVATE") && !text.to_lowercase().contains("private"));

    let config = lab.config();
    let record = lab.record(&edge);
    assert_eq!(EdgeAdmission::parse(&record.encode()), Some(record.clone()));
    let core = record.provision(&config, lab.now_us).unwrap();
    assert_eq!(core.initial_access().device_id(), 0x0011);
    assert_eq!(core.dynamic_context().unwrap().identity().statement().device_id, 0x0011);
    assert!(core.static_assignment().is_none(), "an admitted Edge has no fixed address");
    // The Core document itself still requires its named static assignment.
    let named = Material::from_config(&config).unwrap().provision(lab.now_us).unwrap();
    let ProvisionedMaterial::Core(named) = named else { panic!("Core") };
    assert!(named.static_assignment().is_some());

    let key = record.verify(&config, lab.now_us).unwrap();
    let directory = lab.root.join("admitted");
    let path = install(&directory, key, &record).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(lookup(&directory, key), Some(record.clone()));
    assert_eq!(lookup(&directory, [7; 32]), None);

    // A record readable by others or reached through a symlink is ignored.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(lookup(&directory, key), None);
    let moved = lab.root.join("moved.toml");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&path, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    assert_eq!(lookup(&directory, key), None);
}

#[test]
fn altered_mixed_foreign_or_expired_records_are_refused() {
    let lab = Lab::new("bad");
    let config = lab.config();
    let (first, second) = (lab.issue(0x0011), lab.issue(0x0022));
    let (record, other) = (lab.record(&first), lab.record(&second));
    record.verify(&config, lab.now_us).unwrap();

    // Any single object swapped for another device's validly signed one.
    for key in dynamic_keys().chain(INTEGER_KEYS) {
        if record.evidence[key] == other.evidence[key] {
            assert_eq!(key, "edge-identity-generation", "{key} must be device-specific");
            continue;
        }
        let mut mixed = record.clone();
        mixed.evidence.insert(key.to_owned(), other.evidence[key].clone());
        assert!(mixed.verify(&config, lab.now_us).is_err(), "swapped {key}");
    }
    // One flipped hex digit in each signature.
    for key in dynamic_keys().filter(|k| k.ends_with("mldsa65")) {
        let mut bad = record.clone();
        let mut text = bad.evidence[key].as_str().unwrap().to_owned();
        let digit = if text.starts_with('0') { "1" } else { "0" };
        text.replace_range(0..1, digit);
        bad.evidence.insert(key.to_owned(), text.into());
        assert!(bad.verify(&config, lab.now_us).is_err(), "tampered {key}");
    }
    // Issued under another root, and used after its signed validity.
    let foreign = Lab::new("foreign");
    let foreign_record = foreign.record(&foreign.issue(0x0011));
    assert!(foreign_record.verify(&config, lab.now_us).is_err());
    assert!(record.verify(&config, lab.now_us + 48 * 3_600 * 1_000_000).is_err());

    // Strict shape: unknown keys, missing keys and wrong kinds do not parse.
    let text = record.encode();
    assert!(EdgeAdmission::parse(&format!("{text}extra = 1\n")).is_none());
    assert!(EdgeAdmission::parse(&text.replace(KIND, "other")).is_none());
    let current = format!("version = {RECORD_VERSION}\n");
    assert!(text.starts_with(&current));
    let legacy = text.replacen(&current, "version = 1\n", 1);
    assert!(EdgeAdmission::parse(&legacy).is_none());
    let legacy_signature = "00".repeat(64);
    let dual_signed = format!("{legacy}edge-hop-ed25519 = \"{legacy_signature}\"\naccess-ed25519 = \"{legacy_signature}\"\n");
    assert!(EdgeAdmission::parse(&dual_signed).is_none());
    assert!(EdgeAdmission::parse(&dual_signed.replacen("version = 1\n", &current, 1)).is_none());
}

/// Whatever the operator commands print about a minimal document, no part of
/// a private key or of the bundled credential may appear in it.
#[test]
fn operator_output_never_reveals_the_bundled_credential() {
    let lab = Lab::new("redact");
    let path = lab.issue(0x0051);
    let written = load(&path).unwrap();
    let debug = format!("{:?}", written.config);
    let text = fs::read_to_string(&path).unwrap();
    let bundle = text.split("bvc2:").nth(1).unwrap().split('"').next().unwrap().to_owned();
    let runtime = written.into_runtime();
    let super::super::model::Body::Edge(edge) = &runtime.body else { panic!("Edge") };
    let keys: Vec<&str> = [Some(&edge.credential), edge.device_mldsa65_private.as_ref()]
        .into_iter()
        .map(|secret| secret.expect("two private keys").expose())
        .collect();
    // Every 24-character window that could identify a secret. Runs of one byte
    // (padding in public signed objects) identify nothing.
    let windows = |secret: &str| -> Vec<String> {
        secret
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .flat_map(|line| line.as_bytes().as_chunks::<24>().0.iter().map(|c| String::from_utf8(c.to_vec()).unwrap()))
            .filter(|window| window.bytes().collect::<std::collections::HashSet<_>>().len() >= 8)
            .collect()
    };
    let private: Vec<String> = keys.iter().flat_map(|key| windows(key)).collect();
    let bundled = windows(&bundle);
    assert!(private.len() > 100 && bundled.len() > 1000);

    let damaged = lab.root.join("issued/damaged.toml");
    write_private(&damaged, &text.replacen("bvc2:", "bvc2:AAAA", 1)).unwrap();
    let run = |args: &[&str]| crate::config::v4::run(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>());
    let (good, bad) = (path.to_str().unwrap(), damaged.to_str().unwrap());
    let shown = run(&["show", good, "--redacted"]);
    assert_eq!(shown.0, 0, "{shown:?}");
    let refused = run(&["check", bad]);
    assert_eq!(refused.0, 2, "a damaged bundle is refused");
    // The expanded configuration spells out the public signed objects of the
    // bundle; only the keys are secret there. Nothing prints it today.
    let expanded = (0, format!("{runtime:?}"), String::new());
    let outputs = [
        shown,
        refused,
        run(&["check", good]),
        run(&["digest", good]),
        run(&["show", bad, "--redacted"]),
        (0, debug, String::new()),
    ];
    for (index, (_, stdout, stderr)) in outputs.iter().chain([&expanded]).enumerate() {
        for output in [stdout, stderr] {
            let private_hits: Vec<usize> = private.iter().enumerate().filter_map(|(n, window)| output.contains(window).then_some(n)).collect();
            let bundle_hits: Vec<usize> = bundled.iter().enumerate().filter_map(|(n, window)| output.contains(window).then_some(n)).collect();
            assert!(!output.contains("PRIVATE KEY") && private_hits.is_empty(), "output {index} reveals key windows {private_hits:?} ({} bytes)", output.len());
            assert!(index == outputs.len() || bundle_hits.is_empty(), "output {index} reveals bundle windows {bundle_hits:?} ({} bytes)", output.len());
        }
    }
}
