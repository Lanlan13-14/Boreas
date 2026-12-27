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
        issue_dynamic_edge(&IssueEdgeArgs {
            core_toml: self.core.clone(),
            out_dir: self.root.join("issued"),
            signing_dir: self.root.join("lab"),
            root_keys_dir: None,
            ia_keys_dir: None,
            device_id,
            device_label: None,
            static_reserve_ip: None,
            validity_hours: 1,
            lease_ttl_seconds: None,
            udp_ports: vec![51820],
            full_materials: false,
            force: false,
        })
        .unwrap()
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
    for key in TEXT_KEYS.into_iter().chain(INTEGER_KEYS) {
        if record.evidence[key] == other.evidence[key] {
            assert_eq!(key, "edge-identity-generation", "{key} must be device-specific");
            continue;
        }
        let mut mixed = record.clone();
        mixed.evidence.insert(key.to_owned(), other.evidence[key].clone());
        assert!(mixed.verify(&config, lab.now_us).is_err(), "swapped {key}");
    }
    // One flipped hex digit in each signature.
    for key in TEXT_KEYS.into_iter().filter(|k| k.ends_with("ed25519") || k.ends_with("mldsa65")) {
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
    assert!(EdgeAdmission::parse("version = 1\n").is_none());
}
