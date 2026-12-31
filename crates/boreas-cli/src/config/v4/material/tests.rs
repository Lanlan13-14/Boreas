//! Pure material tests.
//!
//! These tests use generated public/private key material only to make a
//! structurally valid `RootsBundle`; they never sign a policy or hop statement.
//! The success cases therefore stop at parsing, and `provision` must still
//! refuse the unsigned fixture. No file, socket, daemon or state storage is
//! touched.

use super::super::{
    canonical::{config_digest, redacted_toml},
    model::{Body, Config, Role},
    schema,
};
use super::*;
use boreas_pki::{
    provisioning::{RootsBundle, SignedRootAuthorization},
    v4_access::{AccessCapabilities, InitialAccessStatement},
    v4_core_trust::{CoreHopAuthority, CoreHopStatement},
    v4_edge_trust::{EdgeHopAuthority, NamedEdgeHopStatement},
    v4_revoke_grant::{GrantAuthority, RevokeCapabilities, RevokeGrantStatement, RevokeScope},
    v4_static_trust::{
        Anchor, DeviceSubject, StaticAssignmentAuthority, StaticAssignmentStatement,
    },
};
use openssl::{
    base64::encode_block,
    pkey::{KeyType, PKey, Private},
};
use toml::{Table, Value};

const NET: [u8; 16] = [0x11; 16];
const CORE_ID: u8 = 4;
const CORE_GENERATION: u64 = 3;
const EDGE_DEVICE_ID: u16 = 0x0302;
const EDGE_GENERATION: u64 = 7;
const POLICY_DIGEST: [u8; 32] = [0x22; 32];

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn base64(bytes: &[u8]) -> String {
    encode_block(bytes)
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        base64(der)
    )
}

fn mldsa_key(seed: u8) -> PKey<Private> {
    PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
        .expect("in-process ML-DSA-65 key")
}

fn roots_bundle() -> RootsBundle {
    let ed = PKey::generate_ed25519().expect("in-process Ed25519 key");
    let pq = mldsa_key(7);
    RootsBundle {
        net_id: NET,
        root_ed25519_pub_der: ed.public_key_to_der().expect("Ed25519 SPKI"),
        root_mldsa65_pub_der: pq.public_key_to_der().expect("ML-DSA-65 SPKI"),
        authorizations: vec![SignedRootAuthorization {
            raw_candidate: vec![1],
            ed25519_signature: vec![2; 64],
            mldsa_signature: vec![3; 3309],
        }],
    }
}

fn core_hop_statement() -> CoreHopStatement {
    CoreHopStatement {
        net_id: NET,
        core_id: CORE_ID,
        identity_generation: CORE_GENERATION,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: [1; 32],
        network_policy_digest: POLICY_DIGEST,
        not_before: 1,
        expires: 100,
    }
}

fn edge_hop_statement() -> NamedEdgeHopStatement {
    NamedEdgeHopStatement {
        net_id: NET,
        device_id: EDGE_DEVICE_ID,
        home_core_id: CORE_ID,
        identity_generation: EDGE_GENERATION,
        authority: EdgeHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: [3; 32],
        network_policy_digest: POLICY_DIGEST,
        not_before: 1,
        expires: 100,
    }
}

fn revoke_statement() -> RevokeGrantStatement {
    RevokeGrantStatement {
        net_id: NET,
        core_id: CORE_ID,
        core_generation: CORE_GENERATION,
        authority: GrantAuthority::NetworkRoot,
        authority_ref: [0; 16],
        core_hop_spki_sha256: [1; 32],
        scope: RevokeScope::AllEdges,
        capabilities: RevokeCapabilities::ALL,
        authorization_epoch: 1,
        network_policy_digest: POLICY_DIGEST,
        not_before: 1,
        expires: 100,
    }
}

fn access_statement() -> InitialAccessStatement {
    InitialAccessStatement {
        net_id: NET,
        device: DeviceSubject {
            device_id: EDGE_DEVICE_ID,
            identity_generation: EDGE_GENERATION,
        },
        access_epoch: 1,
        target_core_id: CORE_ID,
        target_core_generation: CORE_GENERATION,
        capabilities: AccessCapabilities::ATTACH,
        network_policy_digest: POLICY_DIGEST,
        not_before: 1,
        expires: 100,
    }
}

fn static_assignment_statement() -> StaticAssignmentStatement {
    StaticAssignmentStatement {
        net_id: NET,
        assignment_id: [0x44; 16],
        address: [10, 20, 1, 8],
        prefix_len: 32,
        subject: DeviceSubject {
            device_id: EDGE_DEVICE_ID,
            identity_generation: EDGE_GENERATION,
        },
        assignment_epoch: 1,
        anchor: Anchor {
            core_id: CORE_ID,
            generation: CORE_GENERATION,
        },
        max_instances: 1,
        authority: StaticAssignmentAuthority::NetworkRoot,
        network_policy_digest: POLICY_DIGEST,
        not_before: 1,
        expires: 100,
    }
}

fn insert_string(table: &mut Table, key: &str, value: &str) {
    table.insert(key.to_owned(), Value::String(value.to_owned()));
}

fn insert_integer(table: &mut Table, key: &str, value: i64) {
    table.insert(key.to_owned(), Value::Integer(value));
}

fn common_hop_table(roots: &RootsBundle) -> Table {
    let core_hop = core_hop_statement().encode_tbs().expect("core hop TBS");
    let access = access_statement().encode_tbs().expect("access TBS");
    let mut hop = Table::new();
    insert_string(&mut hop, "roots", &base64(&roots.encode().expect("roots")));
    insert_string(&mut hop, "identity-ca", &pem("CERTIFICATE", &[0x30, 0x00]));
    insert_string(&mut hop, "policy-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "policy-mldsa65", &hex(&[0u8; 3309]));
    insert_integer(&mut hop, "core-id", i64::from(CORE_ID));
    insert_integer(&mut hop, "core-generation", CORE_GENERATION as i64);
    insert_string(&mut hop, "core-hop", &base64(&core_hop));
    insert_string(&mut hop, "core-hop-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "core-hop-mldsa65", &hex(&[0u8; 3309]));
    insert_string(&mut hop, "access", &base64(&access));
    insert_string(&mut hop, "access-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "access-mldsa65", &hex(&[0u8; 3309]));
    insert_integer(&mut hop, "edge-device-id", i64::from(EDGE_DEVICE_ID));
    insert_integer(&mut hop, "edge-identity-generation", EDGE_GENERATION as i64);
    hop
}

fn edge_hop_table(roots: &RootsBundle) -> Table {
    let mut hop = common_hop_table(roots);
    insert_string(&mut hop, "core-operational", &base64(&[4, 5, 6]));
    insert_string(&mut hop, "operational-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "operational-mldsa65", &hex(&[0u8; 3309]));
    let edge_hop = edge_hop_statement().encode_tbs().expect("edge hop TBS");
    insert_string(&mut hop, "edge-hop", &base64(&edge_hop));
    insert_string(&mut hop, "edge-hop-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "edge-hop-mldsa65", &hex(&[0u8; 3309]));
    let static_assignment = static_assignment_statement()
        .encode_tbs()
        .expect("static assignment TBS");
    insert_string(&mut hop, "static-assignment", &base64(&static_assignment));
    insert_string(&mut hop, "static-assignment-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "static-assignment-mldsa65", &hex(&[0u8; 3309]));
    hop
}

fn core_hop_table(roots: &RootsBundle) -> Table {
    let mut hop = common_hop_table(roots);
    let edge_hop = edge_hop_statement().encode_tbs().expect("edge hop TBS");
    let static_assignment = static_assignment_statement()
        .encode_tbs()
        .expect("static assignment TBS");
    insert_string(&mut hop, "operational-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "operational-mldsa65", &hex(&[0u8; 3309]));
    insert_string(&mut hop, "revocation-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "revocation-mldsa65", &hex(&[0u8; 3309]));
    insert_string(&mut hop, "edge-hop", &base64(&edge_hop));
    insert_string(&mut hop, "edge-hop-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "edge-hop-mldsa65", &hex(&[0u8; 3309]));
    insert_string(&mut hop, "static-assignment", &base64(&static_assignment));
    insert_string(&mut hop, "static-assignment-ed25519", &hex(&[0u8; 64]));
    insert_string(&mut hop, "static-assignment-mldsa65", &hex(&[0u8; 3309]));
    hop
}

fn edge_config_and_table() -> (Config, Table) {
    edge_config_and_table_for(Some("10.20.1.8/32"))
}

fn edge_dynamic_config_and_table() -> (Config, Table) {
    edge_config_and_table_for(None)
}

fn edge_config_and_table_for(address: Option<&str>) -> (Config, Table) {
    let roots = roots_bundle();
    let root_pin = hex(&roots
        .network_root_pin()
        .expect("root pin")
        .fingerprint()
        .expect("fingerprint"));
    let certificate = pem("CERTIFICATE", &[0x30, 0x00]);
    let private_key = pem("PRIVATE KEY", &[0x30, 0x02, 0x01, 0x00]);
    let source = format!(
        r#"
version = 4
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.8/32"

[credential]
private = """{private_key}"""
certificate = """{certificate}"""

[trust]
network = "11111111111111111111111111111111"
root-pin = "{root_pin}"
policy = "{policy}"
"#,
        policy = base64(&[0x80])
    );
    let mut table: Table = toml::from_str(&source).expect("edge TOML");
    if address.is_none() {
        table.remove("address");
    }
    table.insert("hop".to_owned(), Value::Table(edge_hop_table(&roots)));
    let config = schema::parse_document(&table).expect("edge schema");
    (config, table)
}

fn core_config_and_table() -> (Config, Table) {
    let roots = roots_bundle();
    let root_pin = hex(&roots
        .network_root_pin()
        .expect("root pin")
        .fingerprint()
        .expect("fingerprint"));
    let certificate = pem("CERTIFICATE", &[0x30, 0x00]);
    let private_key = pem("PRIVATE KEY", &[0x30, 0x02, 0x01, 0x00]);
    let revoke = revoke_statement().encode_tbs().expect("revoke TBS");
    let source = format!(
        r#"
version = 4

[node]
role = "core"
private = """{private_key}"""
operational-ed25519-private = """{ed25519_private_key}"""
certificate = """{certificate}"""
root-grant = "{root_grant}"
revocation-grant = "{revocation}"

[trust]
network = "11111111111111111111111111111111"
root-pin = "{root_pin}"
policy = "{policy}"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
static = ["10.20.1.8/32=edge"]
"#,
        root_grant = base64(&[1, 2, 3]),
        revocation = base64(&revoke),
        policy = base64(&[0x80]),
        ed25519_private_key = pem("PRIVATE KEY", &[0x30, 0x02, 0x01, 0x00]),
    );
    let mut table: Table = toml::from_str(&source).expect("core TOML");
    table.insert("hop".to_owned(), Value::Table(core_hop_table(&roots)));
    let config = schema::parse_document(&table).expect("core schema");
    (config, table)
}

#[test]
fn base64_is_canonical_standard_and_bounded() {
    assert_eq!(decode_base64("AA==", 1).unwrap(), vec![0]);
    assert_eq!(decode_base64("AAA=", 2).unwrap(), vec![0, 0]);
    assert_eq!(decode_base64("AAAA", 3).unwrap(), vec![0, 0, 0]);
    for invalid in ["AA=A", "A===", "AB==", "AAB=", "AAA", "AA==\n", "AA--"] {
        assert!(decode_base64(invalid, 3).is_err(), "accepted {invalid:?}");
    }
    assert!(decode_base64("AAAA", 2).is_err());
}

#[test]
fn hex_is_exact_lowercase_only() {
    assert_eq!(decode_hex_array::<2>("00ff").unwrap(), [0, 255]);
    for invalid in ["00FF", "0", "000", "0g"] {
        assert!(
            decode_hex_array::<2>(invalid).is_err(),
            "accepted {invalid:?}"
        );
    }
}

#[test]
fn signature_box_accepts_compact_and_legacy_spellings_identically() {
    // Legacy lowercase hex: unchanged behaviour.
    assert_eq!(
        decode_signature_box::<4>("00ff1001").unwrap().as_ref(),
        &[0, 255, 16, 1]
    );
    // Compact: `base64:` + canonical padded Base64 of the same bytes.
    let compact = encode_signature_compact(&[0, 255, 16, 1]);
    assert!(compact.starts_with("base64:"));
    assert_eq!(
        decode_signature_box::<4>(&compact).unwrap().as_ref(),
        &[0, 255, 16, 1]
    );
    // Round-trip at the real ML-DSA-65 size, with non-trivial bytes in
    // every position (pad-bit checks included): 3309 bytes encode to
    // 4412 payload chars (no padding: 3309 = 3*1103).
    let sig: Vec<u8> = (0..MLDSA65_SIGNATURE_LEN).map(|i| (i % 251) as u8).collect();
    let text = encode_signature_compact(&sig);
    assert_eq!(text.len(), "base64:".len() + 4412);
    assert_eq!(
        decode_signature_box::<MLDSA65_SIGNATURE_LEN>(&text)
            .unwrap()
            .as_ref(),
        sig.as_slice()
    );
    // The legacy hex spelling of the same bytes decodes identically.
    let legacy: String = sig.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        decode_signature_box::<MLDSA65_SIGNATURE_LEN>(&legacy)
            .unwrap()
            .as_ref(),
        sig.as_slice()
    );
}

#[test]
fn signature_box_rejects_noncanonical_and_mixed_spellings() {
    for invalid in [
        // Compact payload of the wrong length (too short / too long).
        "base64:AAAA",
        "base64:AAAAAAAA",
        // Missing mandatory padding for a 4-byte payload (canonical = 8 chars).
        "base64:AP8QAQ",
        // Non-zero pad bit in a 1-byte-payload spelling.
        "base64:AB==",
        // Non-canonical: whitespace, URL alphabet, stray prefix casing.
        "base64:AP8Q AQ==",
        "base64:AP8Q-AQ==",
        "Base64:AAFFAQ==",
        "BASE64:AAFFAQ==",
        // Mixed/ambiguous: hex after prefix, prefix after hex, double prefix.
        "base64:00ff1001",
        "00ff1001base64:AP8QAQ==",
        "base64:base64:AP8QAQ==",
        // Uppercase hex stays rejected on the legacy path.
        "00FF1001",
        // Empty payload.
        "base64:",
        "",
    ] {
        assert!(
            decode_signature_box::<4>(invalid).is_err(),
            "accepted {invalid:?}"
        );
    }
    // Canonical-length payload whose pad bits are zero decodes (sanity).
    assert_eq!(
        decode_signature_box::<4>("base64:AP8QAQ==").unwrap().as_ref(),
        &[0, 255, 16, 1]
    );
}

#[test]
fn pem_is_exactly_one_bounded_block() {
    let certificate = pem("CERTIFICATE", &[0x30, 0x00]);
    assert_eq!(
        parse_pem(&certificate, 4096, PemKind::Certificate).unwrap(),
        certificate.as_bytes()
    );

    let two = format!("{certificate}{certificate}");
    assert!(parse_pem(&two, 4096, PemKind::Certificate).is_err());
    assert!(parse_pem(&certificate, 32, PemKind::Certificate).is_err());
    assert!(parse_pem(&certificate, 4096, PemKind::PrivateKey).is_err());

    let bad_body = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    assert!(parse_pem(bad_body, 4096, PemKind::Certificate).is_err());

    let no_end = "-----BEGIN CERTIFICATE-----\nAA==\n";
    assert!(parse_pem(no_end, 4096, PemKind::Certificate).is_err());
}

#[test]
fn edge_hop_material_parses_but_provision_still_requires_signatures() {
    let (config, table) = edge_config_and_table();
    let material = Material::from_table(&table, &config).expect("edge material");
    Material::from_config(&config).expect("edge material from config");
    assert_eq!(material.role(), Role::Edge);
    assert_eq!(material.network(), NET);
    assert!(!format!("{material:?}").contains("PRIVATE KEY"));

    // The fixture is structurally valid but unsigned: no fake acceptance.
    assert_eq!(material.provision(1).unwrap_err(), MaterialError::Policy);
}

#[test]
fn core_hop_material_parses_all_mandatory_grant_material() {
    let (config, table) = core_config_and_table();
    let material = Material::from_table(&table, &config).expect("core material");
    assert_eq!(material.role(), Role::Core);
    assert_eq!(material.network(), NET);
    assert!(!format!("{material:?}").contains("PRIVATE KEY"));

    // Policy signatures are intentionally fake in this fixture.
    assert_eq!(material.provision(1).unwrap_err(), MaterialError::Policy);
}

#[test]
fn role_scoped_hop_keys_are_strict() {
    let (_, mut table) = edge_config_and_table();
    let mut hop = table
        .remove("hop")
        .expect("hop")
        .as_table()
        .expect("table")
        .clone();
    insert_string(&mut hop, "unexpected-edge-field", "not-valid-for-edge");
    table.insert("hop".to_owned(), Value::Table(hop));
    let structural_error = schema::parse_document(&table).unwrap_err();
    assert_eq!(
        structural_error.code,
        super::super::schema::ErrorCode::UnknownField
    );
    assert_eq!(structural_error.path.to_string(), "hop.*");

    let mut table: Table = toml::from_str(
        r#"
version = 4
endpoint = "direct://203.0.113.10:7443"
[credential]
private = "not-a-pem"
[trust]
network = "11111111111111111111111111111111"
root-pin = "0000000000000000000000000000000000000000000000000000000000000000"
policy = "AA=="
"#,
    )
    .expect("TOML");
    let config = schema::parse_document(&table).expect("schema");
    assert_eq!(
        Material::from_table(&table, &config).unwrap_err(),
        MaterialError::MissingHop
    );
    table.insert("hop".to_owned(), Value::String("not a table".into()));
    assert_eq!(
        Material::from_table(&table, &config).unwrap_err(),
        MaterialError::HopNotTable
    );
}

#[test]
fn accepted_hop_survives_canonical_redacted_and_digest() {
    let (config, table) = edge_config_and_table();
    Material::from_table(&table, &config).expect("material");

    let redacted = redacted_toml(&config);
    for (key, value) in config.hop.as_ref().expect("hop") {
        match value {
            Value::String(value) => {
                let escaped = value.replace('\n', "\\n");
                assert!(redacted.contains(escaped.as_str()), "hop {key} bytes lost");
            }
            Value::Integer(value) => {
                assert!(
                    redacted.contains(format!("{key} = {value}").as_str()),
                    "hop {key} lost"
                );
            }
            _ => panic!("schema accepted a non-string/integer hop field"),
        }
    }
    assert!(!redacted.contains("PRIVATE KEY"));

    let before = config_digest(&config).expect("digest");
    let mut changed = config.clone();
    changed.hop.as_mut().expect("hop").insert(
        "core-hop-mldsa65".to_owned(),
        Value::String("11".repeat(3309)),
    );
    let after = config_digest(&changed).expect("digest");
    assert_ne!(before, after);
    assert!(redacted_toml(&changed).contains("11".repeat(3309).as_str()));
}

#[test]
fn static_and_dynamic_assignment_presence_are_enforced() {
    let (edge_config, mut edge_table) = edge_config_and_table();
    let mut edge_config = edge_config;
    let config_hop = edge_config.hop.as_mut().expect("config hop");
    let table_hop = edge_table
        .get_mut("hop")
        .and_then(Value::as_table_mut)
        .expect("table hop");
    for key in [
        "static-assignment",
        "static-assignment-ed25519",
        "static-assignment-mldsa65",
    ] {
        config_hop.remove(key);
        table_hop.remove(key);
    }
    assert_eq!(
        Material::from_table(&edge_table, &edge_config).unwrap_err(),
        MaterialError::StaticAssignmentMissing
    );

    let (mut core_config, core_table) = core_config_and_table();
    if let Body::Core(core) = &mut core_config.body {
        core.addressing.dynamic = true;
    }
    assert_eq!(
        Material::from_table(&core_table, &core_config).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}
