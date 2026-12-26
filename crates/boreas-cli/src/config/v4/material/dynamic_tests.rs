//! Dynamic-address bundle assembly tests.
//!
//! These tests run a real root/policy/grant chain inside the test process
//! (generated keys only, no file/socket/daemon access) so `Material::provision`
//! can succeed end to end for a dynamic Edge. The negative cases flip exactly
//! one binding at a time — missing bundle, flipped signature, wrong epoch,
//! expired window, bundle on the static path — and assert the error is the
//! fail-closed one rather than any incidental error.

use super::super::schema;
use super::*;
use boreas_pki::{
    NetworkRootPin, NodeRole,
    provisioning::{RootsBundle, SignedRootAuthorization},
    root_authorization::{Purpose, RootAuthorizationCandidate, Scope},
    v4_access::{AccessCapabilities, InitialAccessStatement},
    v4_address_directory::{Directory, Range},
    v4_address_fence::{DOMAIN as FENCE_DOMAIN, Statement as FenceStatement},
    v4_core_trust::{CoreHopAuthority, CoreHopStatement},
    v4_edge_trust::{EdgeHopAuthority, NamedEdgeHopStatement},
    v4_static_trust::{
        Anchor, DeviceSubject, StaticAssignmentAuthority, StaticAssignmentStatement,
    },
};
use boreas_proto::{
    network_policy::NetworkPolicyCandidate,
    v4_device_identity::{DeviceIdentity as WireDeviceIdentity, Envelope as WireEnvelope},
};
use openssl::{
    asn1::Asn1Time,
    base64::encode_block,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{KeyType, PKey, Private},
    sign::Signer,
    x509::{X509, X509NameBuilder},
};
use toml::{Table, Value};

const NET: [u8; 16] = [0x52; 16];
const CORE_ID: u8 = 1;
const CORE_GENERATION: u64 = 3;
const EDGE_DEVICE_ID: u16 = 0x0002;
const EDGE_GENERATION: u64 = 7;
const ALLOCATOR_EPOCH: u64 = 11;
const ISSUER_EPOCH: u64 = 9;
const POLICY_SEQ: u64 = 1;
const NOW: u64 = 500_000;
const DIRECTORY_SEQUENCE: u64 = 4;
const FENCE_SEQUENCE: u64 = 6;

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

fn pair(seed: u8) -> (PKey<Private>, PKey<Private>) {
    (
        PKey::generate_ed25519().expect("ed25519 key"),
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("mldsa65 key"),
    )
}

fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(key)
        .expect("signer")
        .sign_oneshot_to_vec(message)
        .expect("signature")
}

fn domain_message(domain: &[u8], raw: &[u8]) -> Vec<u8> {
    let mut message = domain.to_vec();
    message.extend_from_slice(raw);
    message
}

fn certificate_pem(key: &PKey<Private>) -> Vec<u8> {
    let mut builder = X509::builder().expect("builder");
    builder.set_version(2).expect("version");
    let serial = BigNum::from_u32(1)
        .expect("serial")
        .to_asn1_integer()
        .expect("serial");
    builder.set_serial_number(&serial).expect("serial");
    let mut name = X509NameBuilder::new().expect("name");
    name.append_entry_by_text("CN", "fixture").expect("cn");
    let name = name.build();
    builder.set_subject_name(&name).expect("subject");
    builder.set_issuer_name(&name).expect("issuer");
    builder.set_pubkey(key).expect("pubkey");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
        .expect("not before");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
        .expect("not after");
    let signer = PKey::generate_ed25519().expect("cert signer");
    builder
        .sign(&signer, MessageDigest::null())
        .expect("sign cert");
    builder.build().to_pem().expect("cert pem")
}

struct Root {
    ed: PKey<Private>,
    pq: PKey<Private>,
    pin: NetworkRootPin,
    policy_raw: Vec<u8>,
    policy_ed: Vec<u8>,
    policy_pq: Vec<u8>,
    policy_digest: [u8; 32],
}

fn root() -> Root {
    let (ed, pq) = pair(1);
    let pin = NetworkRootPin::provisioned(
        NET,
        ed.public_key_to_der().expect("root ed spki"),
        MldsaParameterSet::Mldsa65,
        pq.public_key_to_der().expect("root pq spki"),
    )
    .expect("root pin");
    let candidate = NetworkPolicyCandidate {
        net_id: NET,
        root_key_fingerprint: pin.fingerprint().expect("fingerprint"),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: POLICY_SEQ,
        issued_at: 100,
        expires: 1_200_000,
    };
    let raw = candidate.encode_tbs().expect("policy tbs");
    let input = NetworkPolicyCandidate::signature_input(&raw).expect("policy input");
    let policy_ed = sign(&ed, &input);
    let policy_pq = sign(&pq, &input);
    let policy_digest = openssl::sha::sha256(&raw);
    Root {
        ed,
        pq,
        pin,
        policy_raw: raw,
        policy_ed,
        policy_pq,
        policy_digest,
    }
}

fn issuer_authorization(
    root: &Root,
    identity_key: &(PKey<Private>, PKey<Private>),
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let candidate = RootAuthorizationCandidate {
        net_id: NET,
        issuer_key_id: vec![5],
        issuer_generation: 2,
        purpose: Purpose::Identity,
        ed25519_public_key_der: identity_key.0.public_key_to_der().expect("issuer ed spki"),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: identity_key.1.public_key_to_der().expect("issuer pq spki"),
        scope: Scope::Identity {
            roles: vec![NodeRole::Edge],
            home_cores: vec![CORE_ID],
        },
        not_before: 100,
        expires: 900_000,
        chain_depth: 1,
        may_delegate: false,
    };
    let raw = candidate.encode_candidate().expect("issuer candidate");
    let input = domain_message(b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0", &raw);
    (raw, sign(&root.ed, &input), sign(&root.pq, &input))
}

struct Fixture {
    root: Root,
    roots: RootsBundle,
    identity_ca_pem: Vec<u8>,
    core_key: PKey<Private>,
    edge_key: PKey<Private>,
    device_key: (PKey<Private>, PKey<Private>),
    issuer_key: (PKey<Private>, PKey<Private>),
    issuer_raw: Vec<u8>,
    issuer_ed: Vec<u8>,
    issuer_pq: Vec<u8>,
    root_pin: String,
}

fn fixture() -> Fixture {
    let root = root();
    let identity_key = pair(3);
    let identity_ca_pem = certificate_pem(&identity_key.1);
    // The anchor's SPKI must be exactly the IdentityAuthority key in
    // `roots`: rebuild the bundle from that same key pair.
    let anchor = RootAuthorizationCandidate {
        net_id: NET,
        issuer_key_id: vec![5],
        issuer_generation: 2,
        purpose: Purpose::Identity,
        ed25519_public_key_der: identity_key.0.public_key_to_der().expect("anchor ed spki"),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: identity_key.1.public_key_to_der().expect("anchor pq spki"),
        scope: Scope::Identity {
            roles: vec![NodeRole::Edge],
            home_cores: vec![CORE_ID],
        },
        not_before: 100,
        expires: 900_000,
        chain_depth: 1,
        may_delegate: false,
    };
    let anchor_raw = anchor.encode_candidate().expect("anchor candidate");
    let anchor_input = domain_message(b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0", &anchor_raw);
    let roots = RootsBundle {
        net_id: NET,
        root_ed25519_pub_der: root.ed.public_key_to_der().expect("root ed spki"),
        root_mldsa65_pub_der: root.pq.public_key_to_der().expect("root pq spki"),
        authorizations: vec![SignedRootAuthorization {
            raw_candidate: anchor_raw,
            ed25519_signature: sign(&root.ed, &anchor_input),
            mldsa_signature: sign(&root.pq, &anchor_input),
        }],
    };
    let (issuer_raw, issuer_ed, issuer_pq) = issuer_authorization(&root, &identity_key);
    let root_pin = hex(&roots
        .network_root_pin()
        .expect("root pin")
        .fingerprint()
        .expect("fingerprint"));
    Fixture {
        root,
        roots,
        identity_ca_pem,
        core_key: pair(4).1,
        edge_key: pair(5).1,
        device_key: pair(6),
        issuer_key: identity_key,
        issuer_raw,
        issuer_ed,
        issuer_pq,
        root_pin,
    }
}

/// Build a fully signed dynamic hop table for the fixture.
///
/// `dynamic` fields are all issued against the real policy digest and the
/// real root keys. The 17-key bundle is signed as one object so tests can
/// mutate one field at a time and keep everything else honest.
fn dynamic_hop(f: &Fixture, mutate: impl FnOnce(&mut Table)) -> Table {
    let policy_digest = f.root.policy_digest;
    let spki = |key: &PKey<Private>| -> Vec<u8> {
        let cert = certificate_pem(key);
        let x = X509::from_pem(&cert).expect("certificate");
        x.public_key()
            .expect("public key")
            .public_key_to_der()
            .expect("spki")
    };
    let core_spki = scheme_spki(&f.core_key);
    let edge_spki = scheme_spki(&f.edge_key);
    let _ = spki;

    let directory = Directory {
        net: NET,
        policy_digest,
        sequence: DIRECTORY_SEQUENCE,
        not_before: 100,
        expires: 900_000,
        ranges: vec![Range {
            core: CORE_ID,
            allocator_epoch: ALLOCATOR_EPOCH,
            first: 0x0a14_0101,
            last: 0x0a14_0104,
        }],
        static_reservations: vec![0x0a14_0105],
    };
    let directory_raw = directory.encode().expect("directory tbs");
    let directory_input = domain_message(boreas_pki::v4_address_directory::DOMAIN, &directory_raw);
    let directory_ed = sign(&f.root.ed, &directory_input);
    let directory_pq = sign(&f.root.pq, &directory_input);
    let directory_hash = openssl::sha::sha256(&directory_raw);

    let fence = FenceStatement {
        net: NET,
        directory_hash,
        directory_sequence: DIRECTORY_SEQUENCE,
        core: CORE_ID,
        core_generation: CORE_GENERATION,
        allocator_epoch: ALLOCATOR_EPOCH,
        incarnation: [7; 16],
        sequence: FENCE_SEQUENCE,
        not_before: 100,
        expires: 900_000,
    };
    let fence_raw = fence.encode().expect("fence tbs");
    let fence_input = domain_message(FENCE_DOMAIN, &fence_raw);
    let fence_ed = sign(&f.root.ed, &fence_input);
    let fence_pq = sign(&f.root.pq, &fence_input);

    let statement = WireDeviceIdentity {
        net_id: NET,
        issuer_key_id: vec![5],
        issuer_generation: 2,
        issuer_authorization_epoch: ISSUER_EPOCH,
        device_id: EDGE_DEVICE_ID,
        identity_generation: EDGE_GENERATION,
        seq: 1,
        not_before: 100,
        expires: 900_000,
        previous_object_hash: None,
        home_core_id: CORE_ID,
        ed25519_pub: f
            .device_key
            .0
            .raw_public_key()
            .expect("device ed")
            .try_into()
            .expect("ed pub"),
        mldsa_pub: f.device_key.1.raw_public_key().expect("device pq"),
        policy_epoch: POLICY_SEQ,
        scope: vec![1],
    };
    let tbs = statement.encode().expect("device tbs");
    let input = boreas_proto::v4_device_identity::signature_input(&tbs).expect("device input");
    let device_envelope = WireEnvelope {
        tbs,
        ed25519: sign(&f.issuer_key.0, &input),
        mldsa65: sign(&f.issuer_key.1, &input),
    }
    .encode()
    .expect("device envelope");

    let core_hop_statement = CoreHopStatement {
        net_id: NET,
        core_id: CORE_ID,
        identity_generation: CORE_GENERATION,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&core_spki),
        network_policy_digest: policy_digest,
        not_before: 100,
        expires: 900_000,
    };
    let core_hop = core_hop_statement.encode_tbs().expect("core hop tbs");
    let core_hop_input = domain_message(b"BOREAS-V4-CORE-HOP-KEY-BINDING\0", &core_hop);
    let core_hop_ed = sign(&f.root.ed, &core_hop_input);
    let core_hop_pq = sign(&f.root.pq, &core_hop_input);

    let access_statement = InitialAccessStatement {
        net_id: NET,
        device: DeviceSubject {
            device_id: EDGE_DEVICE_ID,
            identity_generation: EDGE_GENERATION,
        },
        access_epoch: 1,
        target_core_id: CORE_ID,
        target_core_generation: CORE_GENERATION,
        capabilities: AccessCapabilities::ATTACH,
        network_policy_digest: policy_digest,
        not_before: 100,
        expires: 900_000,
    };
    let access = access_statement.encode_tbs().expect("access tbs");
    let access_input = domain_message(b"BOREAS-V4-INITIAL-ACCESS\0", &access);
    let access_ed = sign(&f.root.ed, &access_input);
    let access_pq = sign(&f.root.pq, &access_input);

    let edge_hop_statement = NamedEdgeHopStatement {
        net_id: NET,
        device_id: EDGE_DEVICE_ID,
        home_core_id: CORE_ID,
        identity_generation: EDGE_GENERATION,
        authority: EdgeHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&edge_spki),
        network_policy_digest: policy_digest,
        not_before: 100,
        expires: 900_000,
    };
    let edge_hop = edge_hop_statement.encode_tbs().expect("edge hop tbs");
    let edge_hop_input = domain_message(b"BOREAS-V4-NAMED-EDGE-HOP-KEY-BINDING\0", &edge_hop);
    let edge_hop_ed = sign(&f.root.ed, &edge_hop_input);
    let edge_hop_pq = sign(&f.root.pq, &edge_hop_input);

    let operational = RootAuthorizationCandidate {
        net_id: NET,
        issuer_key_id: vec![4],
        issuer_generation: 1,
        purpose: Purpose::CoreOperational,
        ed25519_public_key_der: vec![0; 44],
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: core_spki.clone(),
        scope: Scope::CoreOperational { core_id: CORE_ID },
        not_before: 100,
        expires: 900_000,
        chain_depth: 1,
        may_delegate: false,
    };
    // The operational grant is only verified via its ML-DSA SPKI binding
    // against the core hop, so an empty Ed25519 SPKI is never consulted
    // for a CoreOperational authorization... replace it with the real
    // Ed25519 operational key below.
    let operational_raw = operational
        .encode_candidate()
        .expect("operational candidate");
    let operational_input =
        domain_message(b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0", &operational_raw);
    let operational_ed = sign(&f.root.ed, &operational_input);
    let operational_pq = sign(&f.root.pq, &operational_input);

    let mut hop = Table::new();
    let insert = |hop: &mut Table, key: &str, value: &str| {
        hop.insert(key.to_owned(), Value::String(value.to_owned()));
    };
    insert(
        &mut hop,
        "roots",
        &base64(&f.roots.encode().expect("roots")),
    );
    insert(
        &mut hop,
        "identity-ca",
        &String::from_utf8(f.identity_ca_pem.clone()).expect("pem"),
    );
    insert(&mut hop, "policy-ed25519", &hex(&f.root.policy_ed));
    insert(&mut hop, "policy-mldsa65", &hex(&f.root.policy_pq));
    hop.insert("core-id".to_owned(), Value::Integer(i64::from(CORE_ID)));
    hop.insert(
        "core-generation".to_owned(),
        Value::Integer(CORE_GENERATION as i64),
    );
    insert(&mut hop, "core-hop", &base64(&core_hop));
    insert(&mut hop, "core-hop-ed25519", &hex(&core_hop_ed));
    insert(&mut hop, "core-hop-mldsa65", &hex(&core_hop_pq));
    insert(&mut hop, "access", &base64(&access));
    insert(&mut hop, "access-ed25519", &hex(&access_ed));
    insert(&mut hop, "access-mldsa65", &hex(&access_pq));
    hop.insert(
        "edge-device-id".to_owned(),
        Value::Integer(i64::from(EDGE_DEVICE_ID)),
    );
    hop.insert(
        "edge-identity-generation".to_owned(),
        Value::Integer(EDGE_GENERATION as i64),
    );
    insert(&mut hop, "edge-hop", &base64(&edge_hop));
    insert(&mut hop, "edge-hop-ed25519", &hex(&edge_hop_ed));
    insert(&mut hop, "edge-hop-mldsa65", &hex(&edge_hop_pq));
    insert(&mut hop, "core-operational", &base64(&operational_raw));
    insert(&mut hop, "operational-ed25519", &hex(&operational_ed));
    insert(&mut hop, "operational-mldsa65", &hex(&operational_pq));
    // A dynamic Edge has no static assignment; it obtains a signed lease
    // after ATTACH over the authenticated ADDRESS lane.

    insert(&mut hop, "directory", &base64(&directory_raw));
    insert(&mut hop, "directory-ed25519", &hex(&directory_ed));
    insert(&mut hop, "directory-mldsa65", &hex(&directory_pq));
    insert(&mut hop, "fence", &base64(&fence_raw));
    insert(&mut hop, "fence-ed25519", &hex(&fence_ed));
    insert(&mut hop, "fence-mldsa65", &hex(&fence_pq));
    insert(&mut hop, "device-identity", &base64(&device_envelope));
    insert(&mut hop, "issuer-authorization", &base64(&f.issuer_raw));
    insert(&mut hop, "issuer-ed25519", &hex(&f.issuer_ed));
    insert(&mut hop, "issuer-mldsa65", &hex(&f.issuer_pq));
    hop.insert(
        "allocator-epoch".to_owned(),
        Value::Integer(ALLOCATOR_EPOCH as i64),
    );
    hop.insert("ack-timeout-seconds".to_owned(), Value::Integer(1));
    hop.insert("lease-ttl-seconds".to_owned(), Value::Integer(60));
    hop.insert("hold-floor-seconds".to_owned(), Value::Integer(5));
    hop.insert("hold-ceiling-seconds".to_owned(), Value::Integer(30));
    hop.insert("release-hold-seconds".to_owned(), Value::Integer(10));
    hop.insert(
        "issuer-epoch".to_owned(),
        Value::Integer(ISSUER_EPOCH as i64),
    );
    // Independently pinned head: computed from the same signed objects in
    // this fixture only so the happy path has a matching pin. Real
    // provisioning pins the head from the control plane, never this way.
    hop.insert(
        "directory-head-sequence".to_owned(),
        Value::Integer(DIRECTORY_SEQUENCE as i64),
    );
    insert(&mut hop, "directory-head-hash", &hex(&directory_hash));
    hop.insert(
        "fence-head-sequence".to_owned(),
        Value::Integer(FENCE_SEQUENCE as i64),
    );
    insert(
        &mut hop,
        "fence-head-digest",
        &hex(&openssl::sha::sha256(&fence_raw)),
    );

    mutate(&mut hop);
    hop
}

fn scheme_spki(key: &PKey<Private>) -> Vec<u8> {
    key.public_key_to_der().expect("spki")
}

fn edge_config(f: &Fixture, hop: Table, address: Option<&str>) -> (Config, Table) {
    let certificate = String::from_utf8(certificate_pem(&f.edge_key)).expect("cert");
    let private_key = String::from_utf8(
        f.edge_key
            .private_key_to_pem_pkcs8()
            .expect("edge PKCS8 PEM"),
    )
    .expect("private key PEM UTF-8");
    let device_ed25519_private = String::from_utf8(
        f.device_key
            .0
            .private_key_to_pem_pkcs8()
            .expect("device Ed25519 PKCS8 PEM"),
    )
    .expect("device Ed25519 PEM UTF-8");
    let device_mldsa65_private = String::from_utf8(
        f.device_key
            .1
            .private_key_to_pem_pkcs8()
            .expect("device ML-DSA-65 PKCS8 PEM"),
    )
    .expect("device ML-DSA-65 PEM UTF-8");
    let address_line = match address {
        Some(address) => format!("address = \"{address}\"\n"),
        None => String::new(),
    };
    let source = format!(
        r#"
version = 4
endpoint = "direct://203.0.113.10:7443"
{address_line}
[credential]
private = """{private_key}"""
certificate = """{certificate}"""
device-ed25519-private = """{device_ed25519_private}"""
device-mldsa65-private = """{device_mldsa65_private}"""

[trust]
network = "{}"
root-pin = "{}"
policy = "{}"
"#,
        hex(&NET),
        f.root_pin,
        base64(&f.root.policy_raw)
    );
    let mut table: Table = toml::from_str(&source).expect("edge TOML");
    table.insert("hop".to_owned(), Value::Table(hop));
    let config = schema::parse_document(&table).expect("edge schema");
    (config, table)
}

fn dynamic_edge(f: &Fixture, mutate: impl FnOnce(&mut Table)) -> (Config, Table) {
    let hop = dynamic_hop(f, mutate);
    edge_config(f, hop, None)
}

#[test]
fn dynamic_edge_provisions_every_verified_typed_context() {
    let f = fixture();
    let (config, table) = dynamic_edge(&f, |_| {});
    let material = Material::from_table(&table, &config).expect("dynamic material");
    assert!(super::is_dynamic(&config));
    let provisioned = material.provision(NOW).expect("provisioned");
    let provisioned = provisioned.as_edge().expect("edge");
    assert!(provisioned.static_assignment().is_none());
    let dynamic = provisioned
        .require_dynamic_context()
        .expect("dynamic context");
    let directory = dynamic.directory();
    assert_eq!(directory.net_id(), NET);
    assert_eq!(directory.sequence(), DIRECTORY_SEQUENCE);
    assert_eq!(directory_validity(dynamic), (100, 900_000));
    let statement = dynamic.fence().statement();
    assert_eq!(statement.core, CORE_ID);
    assert_eq!(statement.allocator_epoch, ALLOCATOR_EPOCH);
    assert_eq!(
        dynamic.fence().digest(),
        openssl::sha::sha256(&statement.encode().expect("fence raw"))
    );
    let pool = dynamic.pool();
    assert_eq!(pool.context().core().id(), CORE_ID);
    assert_eq!(pool.context().epoch().value(), ALLOCATOR_EPOCH);
    assert_eq!(pool.addresses().len(), 4);
    assert_eq!(
        pool.addresses()[0].address(),
        "10.20.1.1"
            .parse::<std::net::Ipv4Addr>()
            .expect("first address")
    );
    let identity = dynamic.identity();
    assert_eq!(identity.statement().device_id, EDGE_DEVICE_ID);
    assert_eq!(identity.statement().home_core_id, CORE_ID);
    assert_eq!(identity.policy_digest(), f.root.policy_digest);
    assert_eq!(dynamic.allocator_epoch(), ALLOCATOR_EPOCH);
    assert_eq!(dynamic.issuer_epoch(), ISSUER_EPOCH);
    assert_eq!(dynamic.policy_epoch(), POLICY_SEQ);
    assert_eq!(dynamic.directory_head_sequence(), DIRECTORY_SEQUENCE);
    assert_eq!(dynamic.fence_head_sequence(), FENCE_SEQUENCE);
    assert_eq!(dynamic.directory_head_hash(), dynamic.directory().hash());
    assert_eq!(dynamic.fence_head_digest(), dynamic.fence().digest());
    assert!(dynamic.valid_at(NOW));
    assert!(!dynamic.valid_at(900_000));
    let (ack, ttl, hold_floor, hold_ceiling, release_hold) = dynamic.lease_policy();
    assert_eq!(ack.micros(), 1_000_000);
    assert_eq!(ttl.micros(), 60_000_000);
    assert_eq!(hold_floor.micros(), 5_000_000);
    assert_eq!(hold_ceiling.micros(), 30_000_000);
    assert_eq!(release_hold.micros(), 10_000_000);
}

fn directory_validity(dynamic: &ProvisionedDynamic) -> (u64, u64) {
    dynamic.directory_validity()
}

#[test]
fn missing_dynamic_bundle_fails_closed_at_parse() {
    let f = fixture();
    // A dynamic document with no signed bundle at all must fail closed
    // at material assembly, never produce a material that could pass
    // `provision` as if it were statically authorized.
    let mut hop = dynamic_hop(&f, |_| {});
    for key in DynamicMaterialBytes::KEYS {
        hop.remove(*key);
    }
    let (config, table) = edge_config(&f, hop, None);
    assert_eq!(
        Material::from_table(&table, &config).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn partial_dynamic_bundle_is_rejected_at_parse() {
    let f = fixture();
    let (config, table) = dynamic_edge(&f, |hop| {
        hop.remove("fence");
    });
    assert_eq!(
        Material::from_table(&table, &config).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn independent_directory_head_mismatch_fails_closed() {
    let f = fixture();
    // The independent head is pinned state, not derived from the supplied
    // directory: a stale or forged head sequence must not be rubber-stamped
    // by the signed bytes it claims to describe.
    let (config, table) = dynamic_edge(&f, |hop| {
        hop.insert(
            "directory-head-sequence".to_owned(),
            Value::Integer((DIRECTORY_SEQUENCE + 1) as i64),
        );
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn independent_fence_head_mismatch_fails_closed() {
    let f = fixture();
    let (config, table) = dynamic_edge(&f, |hop| {
        hop.insert(
            "fence-head-sequence".to_owned(),
            Value::Integer((FENCE_SEQUENCE + 1) as i64),
        );
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn independent_head_hash_mismatch_fails_closed() {
    let f = fixture();
    let (config, table) = dynamic_edge(&f, |hop| {
        let mut hash = hex(&[0u8; 32]);
        hash.replace_range(..2, "ff");
        hop.insert("directory-head-hash".to_owned(), Value::String(hash));
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn flipped_directory_signature_fails_closed() {
    let f = fixture();
    let (config, table) = dynamic_edge(&f, |hop| {
        let mut signature = hex(&[0u8; 64]);
        signature.replace_range(..2, "ff");
        hop.insert("directory-ed25519".to_owned(), Value::String(signature));
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn flipped_fence_signature_fails_closed() {
    let f = fixture();
    let (config, table) = dynamic_edge(&f, |hop| {
        let mut signature = hex(&[0u8; 3309]);
        signature.replace_range(..2, "00");
        hop.insert("fence-mldsa65".to_owned(), Value::String(signature));
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn wrong_allocator_epoch_binding_fails_closed() {
    let f = fixture();
    // The bundle itself is signed for ALLOCATOR_EPOCH; claiming another
    // epoch in config must not drift the fence/pool binding.
    let (config, table) = dynamic_edge(&f, |hop| {
        hop.insert(
            "allocator-epoch".to_owned(),
            Value::Integer((ALLOCATOR_EPOCH + 1) as i64),
        );
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn wrong_issuer_epoch_binding_fails_closed() {
    let f = fixture();
    let (config, table) = dynamic_edge(&f, |hop| {
        hop.insert(
            "issuer-epoch".to_owned(),
            Value::Integer((ISSUER_EPOCH + 1) as i64),
        );
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn expired_dynamic_window_fails_closed() {
    let f = fixture();
    let (_, table) = dynamic_edge(&f, |_| {});
    let config = schema::parse_document(&table).expect("schema");
    let material = Material::from_table(&table, &config).expect("parsed inputs");
    assert_eq!(
        material.provision(1_200_000).unwrap_err(),
        MaterialError::Policy
    );
}

#[test]
fn dynamic_bundle_on_static_edge_fails_closed() {
    let f = fixture();
    // This is a mode mismatch; Material requires a static assignment
    // instead of silently treating the signed dynamic lease as static.
    let hop = dynamic_hop(&f, |_| {});
    let (config, table) = edge_config(&f, hop, Some("10.20.1.8/32"));
    assert_eq!(
        Material::from_table(&table, &config).unwrap_err(),
        MaterialError::StaticAssignmentMissing
    );
}

#[test]
fn unsigned_pool_value_cannot_authorize_an_address() {
    let f = fixture();
    // A dynamic Edge that supplies only a self-consistent but unsigned
    // directory (its signatures are zeros) must fail at signature
    // verification, never fall back to any configured pool.
    let (config, table) = dynamic_edge(&f, |hop| {
        hop.insert(
            "directory-ed25519".to_owned(),
            Value::String(hex(&[0u8; 64])),
        );
        hop.insert(
            "directory-mldsa65".to_owned(),
            Value::String(hex(&[0u8; 3309])),
        );
    });
    let material = Material::from_table(&table, &config).expect("parses");
    assert_eq!(
        material.provision(NOW).unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn static_edge_is_unchanged_by_dynamic_slice() {
    let f = fixture();
    // Static is the absence of ADDRESS bundle plus a real static assignment.
    let mut hop = dynamic_hop(&f, |_| {});
    for key in DynamicMaterialBytes::KEYS {
        hop.remove(*key);
    }
    let (_, mut table) = edge_config(&f, hop.clone(), Some("10.20.1.8/32"));
    let static_statement = StaticAssignmentStatement {
        net_id: NET,
        assignment_id: [0x46; 16],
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
        network_policy_digest: f.root.policy_digest,
        not_before: 100,
        expires: 900_000,
    };
    let raw = static_statement.encode_tbs().expect("static assignment");
    let mut signature_input = b"BOREAS-V4-STATIC-ASSIGNMENT\0".to_vec();
    signature_input.extend_from_slice(&raw);
    let input = signature_input;
    hop.insert("static-assignment".to_owned(), Value::String(base64(&raw)));
    hop.insert(
        "static-assignment-ed25519".to_owned(),
        Value::String(hex(&sign(&f.root.ed, &input))),
    );
    hop.insert(
        "static-assignment-mldsa65".to_owned(),
        Value::String(hex(&sign(&f.root.pq, &input))),
    );
    table.insert("hop".to_owned(), Value::Table(hop));
    let config = schema::parse_document(&table).expect("static config");
    let material = Material::from_table(&table, &config).expect("static material");
    assert!(!super::is_dynamic(&config));
    let provisioned = material.provision(NOW).expect("static provisions");
    let provisioned = provisioned.as_edge().expect("edge");
    assert!(provisioned.static_assignment().is_some());
    assert!(provisioned.dynamic_context().is_none());
    assert_eq!(
        provisioned.require_dynamic_context().unwrap_err(),
        MaterialError::DynamicMaterial
    );
}

#[test]
fn dynamic_schema_accepts_new_keys_and_rejects_unknown() {
    let f = fixture();
    let (_, table) = dynamic_edge(&f, |_| {});
    let config = schema::parse_document(&table).expect("valid dynamic schema");
    assert!(config.hop.as_ref().expect("hop").contains_key("directory"));
    let mut unknown_table = table.clone();
    let mut unknown_hop = unknown_table
        .get("hop")
        .and_then(Value::as_table)
        .expect("hop")
        .clone();
    unknown_hop.insert(
        "unexpected-key".to_owned(),
        Value::String("nope".to_owned()),
    );
    unknown_table.insert("hop".to_owned(), Value::Table(unknown_hop));
    assert_eq!(
        schema::parse_document(&unknown_table).unwrap_err().code,
        super::super::schema::ErrorCode::UnknownField
    );
}
