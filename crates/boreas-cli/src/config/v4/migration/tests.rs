use super::*;
use boreas_proto::{
    messages::{ML_DSA_65_SIGNATURE_LEN, SignerRole, SignerSignatures},
    objects::{ManagementObject, NodeIdentity, ObjectType, SubjectIdentity},
};

const NET: [u8; 16] = [1; 16];
#[cfg(target_os = "linux")]
const EDGE_V3: &str = "version=3\nmaterials='/old/materials'\nstate-dir='/old/state'\nbootstrap=['direct://192.0.2.1:7443']\n[tun]\nname='bor0'\n";
#[cfg(target_os = "linux")]
const EDGE_V4: &str = "version=4\nendpoint='direct://192.0.2.2:7443'\n[credential]\nprivate='CANARY-SECRET'\n[trust]\nnetwork='01010101010101010101010101010101'\nroot-pin='operator-root'\npolicy='operator-policy'\n";
#[cfg(target_os = "linux")]
const CORE_V4: &str = "version=4\n[node]\nrole='core'\nprivate='CANARY-SECRET'\nroot-grant='operator-grant'\nrevocation-grant='operator-revocation'\n[trust]\nnetwork='01010101010101010101010101010101'\nroot-pin='operator-root'\npolicy='operator-policy'\n[[listen]]\ntransport='direct'\naddress='0.0.0.0:7443'\nadvertise='direct://192.0.2.2:7443'\n";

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
fn only_structural_identity_claims_and_no_false_verification() {
    let identity = decode_identity(&envelope(SignedRole::Edge)).unwrap();
    assert_eq!(identity.node_id, 2);
    let old = Legacy {
        version: 3,
        role: None,
        network: None,
        node_id: None,
        generation: None,
        state_dir: "/old/state".into(),
        flags: vec!["legacy-uplink-and-path-counts"],
    };
    let report = report(&old, Some(&identity));
    assert!(report.contains("\"verified_signatures\":false"));
    assert!(report.contains("unverified-possible-reuse-only"));
    assert!(report.contains("legacy-uplink-and-path-counts"));
    assert!(!report.contains("CANARY-SECRET"));
    assert!(decode_identity(b"not an envelope").is_err());
    assert!(decode_identity(&envelope(SignedRole::EnrollmentService)).is_err());
}

#[test]
fn mismatch_claims_and_usage_fail_closed() {
    let identity = decode_identity(&envelope(SignedRole::Edge)).unwrap();
    let mut old = Legacy {
        version: 2,
        role: Some(Role::Core),
        network: Some(hex(&NET)),
        node_id: Some(2),
        generation: Some(2),
        state_dir: "/old/state".into(),
        flags: vec![],
    };
    assert_eq!(
        compatible(&old, &identity),
        Err("E_LEGACY_IDENTITY_ROLE_MISMATCH")
    );
    old.role = Some(Role::Edge);
    old.network = Some(hex(&[2; 16]));
    assert_eq!(
        compatible(&old, &identity),
        Err("E_LEGACY_IDENTITY_NETWORK_MISMATCH")
    );
    old.network = Some(hex(&NET));
    old.generation = Some(3);
    assert_eq!(
        compatible(&old, &identity),
        Err("E_LEGACY_IDENTITY_BINDING_MISMATCH")
    );
    let args = [
        "legacy-candidate",
        "CANARY-SECRET",
        "--identity",
        "x",
        "--template",
        "y",
        "--confirm",
        "save",
    ]
    .map(String::from);
    let (status, out, err) = run(&args);
    assert_eq!(status, 2);
    assert!(out.is_empty());
    assert_eq!(err, "E_LEGACY_USAGE");
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::{Path, PathBuf},
        process::Command,
    };

    fn write(path: &Path, contents: &[u8]) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn review_and_candidate_are_private_and_never_rewrite_input() {
        const CHILD: &str = "BOREAS_NEXT_MIGRATION_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = PathBuf::from(root);
            let old = root.join("old.toml");
            let id = root.join("local.signed");
            let template = root.join("template.toml");
            for (version, source_text) in [
                (
                    1,
                    include_str!("../../../../../../docs/config/config.legacy-v1.example.toml"),
                ),
                (
                    2,
                    include_str!("../../../../../../docs/config/config.example.toml"),
                ),
                (3, EDGE_V3),
            ] {
                write(&old, source_text.as_bytes());
                let reviewed = read_legacy(&old).unwrap();
                assert_eq!(reviewed.version, version);
                assert_eq!(fs::read_to_string(&old).unwrap(), source_text);
            }
            write(&old, b"version=4\nsecret='CANARY-SECRET'\n");
            assert_eq!(
                read_legacy(&old).err(),
                Some("E_LEGACY_INVALID_OR_UNSUPPORTED")
            );
            write(&old, EDGE_V3.as_bytes());
            write(&id, &envelope(SignedRole::Edge));
            write(&template, EDGE_V4.as_bytes());
            let review_out = review(&old, Some(&id)).unwrap();
            assert!(review_out.contains("legacy_version\":3"));
            assert!(!review_out.contains("CANARY-SECRET"));
            let saved = create(&old, &id, &template).unwrap();
            assert!(saved.contains("\"activated\":false"));
            assert!(!saved.contains("CANARY-SECRET"));
            let dir = root.join("boreas/candidates");
            let files = fs::read_dir(&dir).unwrap().collect::<Vec<_>>();
            assert_eq!(files.len(), 1);
            let file = files[0].as_ref().unwrap().path();
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let document = fs::read_to_string(&file).unwrap();
            assert!(document.contains("REVIEW CANDIDATE ONLY"));
            assert!(document.contains(EDGE_V4));
            assert!(!document.contains("/old/state"));
            assert!(load::load(&file).is_ok());
            #[cfg(feature = "openssl-inner-tls")]
            assert_eq!(verify_candidate(&file, &id).unwrap_err(), "E_V4_MATERIAL_INVALID");
            #[cfg(not(feature = "openssl-inner-tls"))]
            assert_eq!(verify_candidate(&file, &id).unwrap_err(), "E_V4_VERIFICATION_UNAVAILABLE");
            assert_eq!(fs::read_to_string(&old).unwrap(), EDGE_V3);
            assert_eq!(fs::read_to_string(&template).unwrap(), EDGE_V4);
            assert_eq!(fs::read(&id).unwrap(), envelope(SignedRole::Edge));

            // A valid v4 single document is allowed to exceed v3's 64 KiB
            // configuration limit. Review still writes private exact bytes.
            let large = format!("{EDGE_V4}\n#{}\n", "x".repeat(70 * 1024));
            write(&template, large.as_bytes());
            assert!(create(&old, &id, &template).unwrap().contains("\"saved\":true"));
            let files = fs::read_dir(&dir).unwrap().collect::<Vec<_>>();
            assert_eq!(files.len(), 2);
            let large_path = files.iter().map(|e| e.as_ref().unwrap().path())
                .find(|path| fs::metadata(path).unwrap().len() > 64 * 1024).unwrap();
            assert_eq!(fs::metadata(&large_path).unwrap().permissions().mode() & 0o777, 0o600);
            assert!(load::load(&large_path).is_ok());
            fs::remove_file(large_path).unwrap();

            // No file appears after role/network/state/path/format failures.
            write(
                &template,
                EDGE_V4
                    .replace("CANARY-SECRET", "<not-provisioned>")
                    .as_bytes(),
            );
            assert_eq!(
                create(&old, &id, &template).unwrap_err(),
                "E_TEMPLATE_PLACEHOLDER_OR_UNSUPPORTED"
            );
            write(&template, b"version=4\n");
            assert_eq!(
                create(&old, &id, &template).unwrap_err(),
                "E_TEMPLATE_INVALID"
            );
            write(
                &template,
                EDGE_V4
                    .replace(
                        "01010101010101010101010101010101",
                        "02020202020202020202020202020202",
                    )
                    .as_bytes(),
            );
            assert_eq!(
                create(&old, &id, &template).unwrap_err(),
                "E_TEMPLATE_NETWORK_MISMATCH"
            );
            write(&template, EDGE_V4.as_bytes());
            write(
                &old,
                EDGE_V3
                    .replace("/old/state", "/var/lib/boreas/v4")
                    .as_bytes(),
            );
            assert_eq!(
                create(&old, &id, &template).unwrap_err(),
                "E_STATE_PATH_OVERLAP"
            );
            write(&old, EDGE_V3.as_bytes());
            write(&id, &envelope(SignedRole::Core));
            assert_eq!(
                create(&old, &id, &template).unwrap_err(),
                "E_TEMPLATE_ROLE_MISMATCH"
            );
            write(&template, CORE_V4.as_bytes());
            let core_identity = read_identity(&id).unwrap();
            let core_document =
                candidate(&read_legacy(&old).unwrap(), &core_identity, &template).unwrap();
            assert!(core_document.contains(CORE_V4));
            // Both shipped v1/v2 examples declare a different network and must
            // not be accepted by this identity even if role is Core.
            for text in [
                include_str!("../../../../../../docs/config/config.legacy-v1.example.toml"),
                include_str!("../../../../../../docs/config/config.example.toml"),
            ] {
                write(&old, text.as_bytes());
                assert_eq!(
                    review(&old, Some(&id)).unwrap_err(),
                    "E_LEGACY_IDENTITY_NETWORK_MISMATCH"
                );
                let matching = text
                    .replace(
                        "0123456789abcdef0123456789abcdef",
                        "01010101010101010101010101010101",
                    )
                    .replace("identity_generation = 1", "identity_generation = 2")
                    .replace(
                        "state_dir = \"/var/lib/boreas\"",
                        "state_dir = \"/old/state\"",
                    );
                write(&old, matching.as_bytes());
                assert!(candidate(&read_legacy(&old).unwrap(), &core_identity, &template).is_ok());
            }
            write(&old, EDGE_V3.as_bytes());
            write(&id, b"CANARY-SECRET");
            assert_eq!(
                review(&old, Some(&id)).unwrap_err(),
                "E_IDENTITY_INVALID_OR_UNSUPPORTED"
            );
            write(&id, &envelope(SignedRole::Edge));
            fs::set_permissions(&id, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(review(&old, Some(&id)).unwrap_err(), "E_FILE_PERMISSIONS");
            fs::set_permissions(&id, fs::Permissions::from_mode(0o600)).unwrap();
            let alias = root.join("alias");
            symlink(&id, &alias).unwrap();
            assert_eq!(review(&old, Some(&alias)).unwrap_err(), "E_FILE_SYMLINK");
            fs::remove_file(&alias).unwrap();
            fs::hard_link(&id, &alias).unwrap();
            assert_eq!(review(&old, Some(&id)).unwrap_err(), "E_FILE_LINK_COUNT");
            fs::remove_file(&alias).unwrap();
            write(&id, &vec![0; MAX_SIGNED_OBJECT_LEN + 1]);
            assert_eq!(review(&old, Some(&id)).unwrap_err(), "E_DOC_TOO_LARGE");
            assert_eq!(review(&old, Some(&root)).unwrap_err(), "E_FILE_NOT_REGULAR");
            fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(review(&old, None).unwrap_err(), "E_FILE_PERMISSIONS");
            assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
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
            .args(["--exact", "config::v4::migration::tests::linux::review_and_candidate_are_private_and_never_rewrite_input", "--nocapture"])
            .env(CHILD, &root).env("XDG_CONFIG_HOME", &root).status().unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(status.success());
    }
}
