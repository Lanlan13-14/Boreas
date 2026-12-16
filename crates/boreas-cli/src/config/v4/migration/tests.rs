use super::*;
use boreas_proto::{
    messages::{SignerRole, SignerSignatures, ML_DSA_65_SIGNATURE_LEN},
    objects::{ManagementObject, NodeIdentity, ObjectType, SubjectIdentity},
};

const NET: [u8; 16] = [1; 16];
#[cfg(target_os = "linux")]
const EDGE_V4: &str = "version=4\nendpoint='direct://192.0.2.2:7443'\n[credential]\nprivate='CANARY-SECRET'\n[trust]\nnetwork='01010101010101010101010101010101'\nroot-pin='operator-root'\npolicy='operator-policy'\n";

// Fake signatures are solely structural fixtures, never verified or published.
fn envelope(role: SignedRole) -> Vec<u8> {
    let octet = if role == SignedRole::Core { 1 } else { 2 };
    let vip_block = if role == SignedRole::EnrollmentService {
        0
    } else {
        1
    };
    let node = NodeIdentity {
        net_id: NET,
        node_id: octet as u16,
        home_core_id: 1,
        vip: [10, 20, vip_block, octet],
        vip6: [0; 16],
        role,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        identity_pub_mldsa: vec![7; 1952],
        identity_pub_ed25519: [8; 32],
        identity_generation: 2,
        not_before: 100,
        expires: 200,
        scope: vec![],
    };
    let object = ManagementObject {
        net_id: NET,
        issuer_key_id: vec![9],
        issuer_generation: 1,
        subject_identity: SubjectIdentity::Node(octet as u16),
        seq: 2,
        issued_at: 100,
        expires: 200,
        extensions: vec![],
        body: ObjectBody::NodeIdentity(node),
    };
    SignedObject {
        object_type: ObjectType::NodeIdentity,
        raw_tbs: objects::encode_tbs(&object).unwrap(),
        signers: vec![SignerSignatures {
            role: SignerRole::Primary,
            ed25519: [0; 64],
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa: vec![0; ML_DSA_65_SIGNATURE_LEN],
        }],
    }
    .encode()
    .unwrap()
}

#[test]
fn only_structural_identity_claims() {
    let identity = decode_identity(&envelope(SignedRole::Edge)).unwrap();
    assert_eq!(identity.role, Role::Edge);
    assert_eq!(identity.network, hex(&NET));
    let core = decode_identity(&envelope(SignedRole::Core)).unwrap();
    assert_eq!(core.role, Role::Core);
    assert_eq!(core.network, hex(&NET));
    assert!(decode_identity(b"not an envelope").is_err());
    assert!(decode_identity(&envelope(SignedRole::EnrollmentService)).is_err());
}

#[test]
fn role_names_and_help() {
    assert_eq!(role_name(Role::Edge), "edge");
    assert_eq!(role_name(Role::Core), "core");
    for flag in ["--help", "-h"] {
        let args = [flag].map(String::from);
        let (status, out, err) = run(&args);
        assert_eq!(status, 0);
        assert!(err.is_empty());
        assert!(out.contains("legacy-verify"));
        assert!(!out.contains("legacy-review"));
        assert!(!out.contains("legacy-candidate"));
    }
}

#[test]
fn usage_errors_fail_closed() {
    for args in Vec::<Vec<String>>::from([
        Vec::from(["legacy-verify"])
            .into_iter()
            .map(String::from)
            .collect(),
        Vec::from(["legacy-verify", "CANARY-SECRET"])
            .into_iter()
            .map(String::from)
            .collect(),
        Vec::from(["legacy-verify", "a", "--identity"])
            .into_iter()
            .map(String::from)
            .collect(),
        Vec::from(["legacy-verify", "a", "--other", "b"])
            .into_iter()
            .map(String::from)
            .collect(),
        Vec::from(["legacy-verify", "a", "--identity", "b", "c"])
            .into_iter()
            .map(String::from)
            .collect(),
        Vec::from([
            "legacy-verify",
            "a",
            "--identity",
            "b",
            "--template",
            "c",
            "--confirm",
            "REVIEW-ONLY",
        ])
        .into_iter()
        .map(String::from)
        .collect(),
        Vec::from(["legacy-verify", "a", "--identity", "b", "--template", "c"])
            .into_iter()
            .map(String::from)
            .collect(),
        Vec::from(["check", "a"])
            .into_iter()
            .map(String::from)
            .collect(),
        Vec::<String>::new(),
    ]) {
        let (status, out, err) = run(&args);
        assert_eq!(status, 2, "args: {:?}", args);
        assert!(out.is_empty(), "args: {:?}", args);
        assert_eq!(err, "E_LEGACY_USAGE", "args: {:?}", args);
        assert!(!err.contains("CANARY-SECRET"));
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::Command,
    };

    fn write(path: &Path, contents: &[u8]) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn legacy_verify_only_v4_path() {
        const CHILD: &str = "BOREAS_NEXT_MIGRATION_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = PathBuf::from(root);
            let candidate = root.join("candidate.toml");
            let id = root.join("local.signed");
            write(&candidate, EDGE_V4.as_bytes());
            write(&id, &envelope(SignedRole::Edge));
            let identity = read_identity(&id).unwrap();
            assert_eq!(identity.role, Role::Edge);
            // `legacy-verify` accepts only a v4 candidate. The fixture uses
            // a placeholder credential, so it fails with a typed error (as
            // before) instead of ever parsing a legacy source.
            let args = [
                "legacy-verify",
                candidate.to_str().unwrap(),
                "--identity",
                id.to_str().unwrap(),
            ]
            .map(String::from);
            let (status, out, err) = run(&args);
            assert_eq!(status, 2);
            assert!(out.is_empty());
            assert!(!err.contains("CANARY-SECRET"));
            assert!(!err.contains("candidate.toml"));
            // Candidate bytes were not modified.
            assert_eq!(fs::read_to_string(&candidate).unwrap(), EDGE_V4);
            if !cfg!(feature = "openssl-inner-tls") {
                assert_eq!(err, "E_V4_VERIFICATION_UNAVAILABLE");
            }
            // A directory passed as the candidate is refused by the source
            // layer without being enumerated as a directory view.
            let args = [
                "legacy-verify",
                root.to_str().unwrap(),
                "--identity",
                id.to_str().unwrap(),
            ]
            .map(String::from);
            let (status, out, err) = run(&args);
            assert_eq!(status, 2);
            assert!(out.is_empty());
            assert!(!err.contains("CANARY-SECRET"));
            // The candidate is untouched after every refusal.
            assert_eq!(fs::read_to_string(&candidate).unwrap(), EDGE_V4);
            return;
        }
        // CI must supply a non-world-writable ancestor: /tmp is intentionally refused.
        let cwd = std::env::current_dir().unwrap();
        let root = cwd.join(format!(
            ".next-migration-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::v4::migration::tests::linux::legacy_verify_only_v4_path",
                "--nocapture",
            ])
            .env(CHILD, &root)
            .env("XDG_CONFIG_HOME", &root)
            .status()
            .unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(status.success());
    }
}
