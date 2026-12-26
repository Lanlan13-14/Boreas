use crate::config::v4::run::native::*;
use super::TempRoot;
use std::io;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};
use boreas_pki::NetworkRootPin;
use boreas_pki::provisioning::{RootsBundle, SignedRootAuthorization};
use boreas_pki::root_authorization::{MAX_CHAIN_DEPTH, Purpose, RootAuthorizationCandidate, Scope};
use boreas_pki::v4_access::{AccessCapabilities, INITIAL_ACCESS_EPOCH, InitialAccessStatement, SIGNING_DOMAIN as ACCESS_DOMAIN, verify_initial_access};
use boreas_pki::v4_address::Pool;
use boreas_pki::v4_address_directory::{DOMAIN as DIR_DOMAIN, Directory, Range, VerifiedDirectory, verify as verify_directory};
use boreas_pki::v4_address_fence::{DOMAIN as FENCE_DOMAIN, Statement as FenceStatement, VerifiedFence, verify as verify_fence};
use boreas_pki::v4_attach::{VerifiedCoreOperational, verify_core_operational};
use boreas_pki::v4_core_trust::{CoreHopAuthority, CoreHopStatement, ExpectedCoreHop, SIGNING_DOMAIN as CORE_HOP_DOMAIN};
use boreas_pki::v4_edge_trust::{EdgeHopAuthority, NamedEdgeHopStatement, SIGNING_DOMAIN as EDGE_HOP_DOMAIN};
use boreas_pki::v4_revoke_grant::{GrantAuthority, RevokeCapabilities, RevokeGrantStatement, RevokeScope, SIGNING_DOMAIN as REVOKE_GRANT_DOMAIN};
use boreas_pki::v4_static_trust::{Anchor, DeviceSubject, ExpectedStaticAssignment, SIGNING_DOMAIN as STATIC_DOMAIN, StaticAssignmentAuthority, StaticAssignmentStatement, verify_static_assignment};
use boreas_pki::{NodeRole as PkiNodeRole, VerifiedNetworkContext, verify_network_policy};
use boreas_proto::network_policy::NetworkPolicyCandidate;
use boreas_proto::objects::MldsaParameterSet;
use boreas_proto::v4_device_identity::{DeviceIdentity as WireDeviceIdentity, Envelope as WireEnvelope};
use openssl::asn1::Asn1Time;
use openssl::base64::encode_block;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Name, X509NameBuilder};

const L_NET: [u8; 16] = [0x71; 16];
const L_CORE_ID: u8 = 3;
const L_CORE_GEN: u64 = 5;
const L_ALLOC_EPOCH: u64 = 2;
const L_DEVICE_ID: u16 = 0x0207;
const L_DEVICE_GEN: u64 = 11;
const L_ISSUER_EPOCH: u64 = 4;
const L_POLICY_SEQ: u64 = 1;
const L_DIR_SEQ: u64 = 7;
const L_FENCE_SEQ: u64 = 9;
const L_STATIC_IP: [u8; 4] = [10, 20, 0, 2];

fn t_str(v: &str) -> String {
    let escaped = v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "");
    format!("\"{escaped}\"")
}
fn b64(b: &[u8]) -> String {
    encode_block(b)
}
fn hx(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for v in b {
        s.push_str(&format!("{v:02x}"));
    }
    s
}
fn pem_private(key: &PKey<Private>) -> String {
    String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap()
}
fn sign1(k: &PKey<Private>, m: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(k).unwrap().sign_oneshot_to_vec(m).unwrap()
}
fn sign_dom(ked: &PKey<Private>, kpq: &PKey<Private>, dom: &[u8], raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut m = dom.to_vec();
    m.extend_from_slice(raw);
    (sign1(ked, &m), sign1(kpq, &m))
}
fn xname(cn: &str) -> X509Name {
    let mut b = X509NameBuilder::new().unwrap();
    b.append_entry_by_text("CN", cn).unwrap();
    b.build()
}
fn ca_x509(key: &PKey<Private>) -> X509 {
    let n = xname("Boreas Live Test IA");
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&BigNum::from_u32(0x9001).unwrap().to_asn1_integer().unwrap()).unwrap();
    b.set_subject_name(&n).unwrap();
    b.set_issuer_name(&n).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap()).unwrap();
    b.append_extension(BasicConstraints::new().critical().ca().pathlen(1).build().unwrap()).unwrap();
    b.append_extension(KeyUsage::new().critical().key_cert_sign().crl_sign().build().unwrap()).unwrap();
    b.sign(key, MessageDigest::null()).unwrap();
    b.build()
}
fn leaf_x509(key: &PKey<Private>, ca: &X509, ca_key: &PKey<Private>, cn: &str, serial: u32) -> X509 {
    let n = xname(cn);
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap()).unwrap();
    b.set_subject_name(&n).unwrap();
    b.set_issuer_name(ca.subject_name()).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap()).unwrap();
    b.append_extension(BasicConstraints::new().critical().build().unwrap()).unwrap();
    b.append_extension(KeyUsage::new().critical().digital_signature().build().unwrap()).unwrap();
    b.append_extension(ExtendedKeyUsage::new().client_auth().server_auth().build().unwrap()).unwrap();
    let san = SubjectAlternativeName::new().dns(cn).build(&b.x509v3_context(Some(ca), None)).unwrap();
    b.append_extension(san).unwrap();
    b.sign(ca_key, MessageDigest::null()).unwrap();
    b.build()
}

struct LKeys {
    root_ed: PKey<Private>,
    root_pq: PKey<Private>,
    pin: NetworkRootPin,
    pin_hex: String,
    policy_raw: Vec<u8>,
    policy_b64: String,
    policy: VerifiedNetworkContext,
    roots_b64: String,
    ia_cert_pem: String,
    issuer_raw: Vec<u8>,
    issuer_ed: Vec<u8>,
    issuer_pq: Vec<u8>,
}

struct LBundle {
    l: LKeys,
    core_key: PKey<Private>,
    core_cert_pem: String,
    core_priv_pem: String,
    core_spki: Vec<u8>,
    core_hop: Vec<u8>,
    core_hop_ed: Vec<u8>,
    core_hop_pq: Vec<u8>,
    core_op_ed: PKey<Private>,
    core_op_tbs: Vec<u8>,
    core_op_ed_sig: Vec<u8>,
    core_op_pq_sig: Vec<u8>,
    core_revoke: Vec<u8>,
    core_revoke_ed: Vec<u8>,
    core_revoke_pq: Vec<u8>,
    access: Vec<u8>,
    access_ed: Vec<u8>,
    access_pq: Vec<u8>,
    static_assignment: Vec<u8>,
    static_assignment_ed: Vec<u8>,
    static_assignment_pq: Vec<u8>,
    directory: VerifiedDirectory,
    directory_raw: Vec<u8>,
    directory_ed: Vec<u8>,
    directory_pq: Vec<u8>,
    fence: VerifiedFence,
    fence_raw: Vec<u8>,
    fence_ed: Vec<u8>,
    fence_pq: Vec<u8>,
    pool: Pool,
    dev_ed: PKey<Private>,
    dev_pq: PKey<Private>,
    device_identity_env: Vec<u8>,
    edge_key: PKey<Private>,
    edge_cert_pem: String,
    edge_hop: Vec<u8>,
    edge_hop_ed: Vec<u8>,
    edge_hop_pq: Vec<u8>,
}

fn build_bundle() -> LBundle {
    let now_us = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
    let start = now_us.saturating_sub(60_000_000);
    let expires = now_us + 3_600_000_000;
    let root_ed = PKey::generate_ed25519().unwrap();
    let root_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x91; 32]).unwrap();
    let pin = NetworkRootPin::provisioned(
        L_NET,
        root_ed.public_key_to_der().unwrap(),
        MldsaParameterSet::Mldsa65,
        root_pq.public_key_to_der().unwrap(),
    )
    .unwrap();

    let pol = NetworkPolicyCandidate {
        net_id: L_NET,
        root_key_fingerprint: pin.fingerprint().unwrap(),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: L_POLICY_SEQ,
        issued_at: start,
        expires,
    };
    let policy_raw = pol.encode_tbs().unwrap();
    let pin_input = NetworkPolicyCandidate::signature_input(&policy_raw).unwrap();
    let policy = verify_network_policy(
        &policy_raw,
        &sign1(&root_ed, &pin_input),
        &sign1(&root_pq, &pin_input),
        &pin,
        L_NET,
        now_us,
    )
    .unwrap()
    .require_default_runtime()
    .unwrap();

    let ia_key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x92; 32]).unwrap();
    let ia_ed = PKey::generate_ed25519().unwrap();
    let ia_cert = ca_x509(&ia_key);
    let ia_cert_pem = String::from_utf8(ia_cert.to_pem().unwrap()).unwrap();

    let cand = RootAuthorizationCandidate {
        net_id: L_NET,
        issuer_key_id: vec![0x42, 0x01],
        issuer_generation: 2,
        purpose: Purpose::Identity,
        ed25519_public_key_der: ia_ed.public_key_to_der().unwrap(),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: ia_key.public_key_to_der().unwrap(),
        scope: Scope::Identity {
            roles: vec![PkiNodeRole::Edge, PkiNodeRole::Core],
            home_cores: vec![L_CORE_ID],
        },
        not_before: start,
        expires,
        chain_depth: MAX_CHAIN_DEPTH,
        may_delegate: false,
    };
    let issuer_raw = cand.encode_candidate().unwrap();
    let (issuer_ed, issuer_pq) =
        sign_dom(&root_ed, &root_pq, b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0", &issuer_raw);
    let roots = RootsBundle {
        net_id: L_NET,
        root_ed25519_pub_der: root_ed.public_key_to_der().unwrap(),
        root_mldsa65_pub_der: root_pq.public_key_to_der().unwrap(),
        authorizations: vec![SignedRootAuthorization {
            raw_candidate: issuer_raw.clone(),
            ed25519_signature: issuer_ed.clone(),
            mldsa_signature: issuer_pq.clone(),
        }],
    };
    let roots_b64 = b64(&roots.encode().unwrap());

    let core_key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x93; 32]).unwrap();
    let core_cert = leaf_x509(&core_key, &ia_cert, &ia_key, "core-3.boreas.live", 0x1001);
    let core_cert_pem = String::from_utf8(core_cert.to_pem().unwrap()).unwrap();
    let core_priv_pem = pem_private(&core_key);
    let core_spki = core_key.public_key_to_der().unwrap();

    let ch = CoreHopStatement {
        net_id: L_NET,
        core_id: L_CORE_ID,
        identity_generation: L_CORE_GEN,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&core_spki),
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let core_hop = ch.encode_tbs().unwrap();
    let (core_hop_ed, core_hop_pq) = sign_dom(&root_ed, &root_pq, CORE_HOP_DOMAIN, &core_hop);
    let core_hop_token = boreas_pki::v4_core_trust::verify_core_hop_key_binding(
        &boreas_pki::v4_core_trust::CoreHopVerification {
            statement: &core_hop,
            ed25519_signature: &core_hop_ed,
            mldsa65_signature: &core_hop_pq,
            root: &pin,
            expected_core: ExpectedCoreHop::new(L_CORE_ID, L_CORE_GEN).unwrap(),
            policy: &policy,
            verified_peer_spki_der: &core_spki,
            now_us,
        },
    )
    .unwrap();

    let core_op_ed = PKey::generate_ed25519().unwrap();
    let op_cand = RootAuthorizationCandidate {
        net_id: L_NET,
        issuer_key_id: b"core-op".to_vec(),
        issuer_generation: 1,
        purpose: Purpose::CoreOperational,
        ed25519_public_key_der: core_op_ed.public_key_to_der().unwrap(),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: core_spki.clone(),
        scope: Scope::CoreOperational { core_id: L_CORE_ID },
        not_before: start,
        expires,
        chain_depth: 1,
        may_delegate: false,
    };
    let core_op_tbs = op_cand.encode_candidate().unwrap();
    let (core_op_ed_sig, core_op_pq_sig) =
        sign_dom(&root_ed, &root_pq, b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0", &core_op_tbs);
    verify_core_operational(&core_op_tbs, &core_op_ed_sig, &core_op_pq_sig, &pin, &core_hop_token, now_us).unwrap();

    let rev_stmt = RevokeGrantStatement {
        net_id: L_NET,
        core_id: L_CORE_ID,
        core_generation: L_CORE_GEN,
        authority: GrantAuthority::NetworkRoot,
        authority_ref: [0; 16],
        core_hop_spki_sha256: openssl::sha::sha256(&core_spki),
        scope: RevokeScope::AllEdges,
        capabilities: RevokeCapabilities::ALL,
        authorization_epoch: 1,
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let core_revoke = rev_stmt.encode_tbs().unwrap();
    let (core_revoke_ed, core_revoke_pq) = sign_dom(&root_ed, &root_pq, REVOKE_GRANT_DOMAIN, &core_revoke);

    let access_stmt = InitialAccessStatement {
        net_id: L_NET,
        device: DeviceSubject { device_id: L_DEVICE_ID, identity_generation: L_DEVICE_GEN },
        access_epoch: INITIAL_ACCESS_EPOCH,
        target_core_id: L_CORE_ID,
        target_core_generation: L_CORE_GEN,
        capabilities: AccessCapabilities::EDGE_ALLOWED,
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let access = access_stmt.encode_tbs().unwrap();
    let (access_ed, access_pq) = sign_dom(&root_ed, &root_pq, ACCESS_DOMAIN, &access);

    let static_stmt = StaticAssignmentStatement {
        net_id: L_NET,
        assignment_id: [0x33; 16],
        address: L_STATIC_IP,
        prefix_len: 32,
        subject: DeviceSubject { device_id: L_DEVICE_ID, identity_generation: L_DEVICE_GEN },
        assignment_epoch: 1,
        anchor: Anchor { core_id: L_CORE_ID, generation: L_CORE_GEN },
        max_instances: 1,
        authority: StaticAssignmentAuthority::NetworkRoot,
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let static_assignment = static_stmt.encode_tbs().unwrap();
    let (static_assignment_ed, static_assignment_pq) = sign_dom(&root_ed, &root_pq, STATIC_DOMAIN, &static_assignment);
    // Sanity-check verifier:
    let _ = verify_static_assignment(&boreas_pki::v4_static_trust::StaticAssignmentVerification {
        statement: &static_assignment,
        ed25519_signature: &static_assignment_ed,
        mldsa65_signature: &static_assignment_pq[..],
        root: &pin,
        policy: &policy,
        expected: ExpectedStaticAssignment {
            subject: Some(DeviceSubject { device_id: L_DEVICE_ID, identity_generation: L_DEVICE_GEN }),
            anchor: Some(Anchor { core_id: L_CORE_ID, generation: L_CORE_GEN }),
        },
        now_us,
    })
    .unwrap();
    verify_initial_access(&boreas_pki::v4_access::InitialAccessVerification {
        statement: &access,
        ed25519_signature: &access_ed,
        mldsa65_signature: &access_pq[..],
        root: &pin,
        policy: &policy,
        expected: boreas_pki::v4_access::ExpectedInitialAccess {
            net_id: L_NET,
            device_id: L_DEVICE_ID,
            identity_generation: L_DEVICE_GEN,
            access_epoch: INITIAL_ACCESS_EPOCH,
            target_core_id: L_CORE_ID,
            target_core_generation: L_CORE_GEN,
        },
        now_us,
    })
    .unwrap();

    let dir = Directory {
        net: L_NET,
        policy_digest: policy.policy_digest(),
        sequence: L_DIR_SEQ,
        not_before: start,
        expires,
        ranges: vec![Range {
            core: L_CORE_ID,
            allocator_epoch: L_ALLOC_EPOCH,
            first: u32::from_be_bytes([10, 20, 55, 10]),
            last: u32::from_be_bytes([10, 20, 55, 30]),
        }],
        static_reservations: vec![],
    };
    let directory_raw = dir.encode().unwrap();
    let (directory_ed, directory_pq) = sign_dom(&root_ed, &root_pq, DIR_DOMAIN, &directory_raw);
    let directory = verify_directory(
        &directory_raw, &directory_ed, &directory_pq, &pin, &policy, L_DIR_SEQ,
        openssl::sha::sha256(&directory_raw), now_us,
    )
    .unwrap();

    let span = |secs: u64| boreas_pki::v4_lease::LeaseDuration::from_micros(secs * 1_000_000).unwrap();
    let pool = directory
        .pool(
            boreas_pki::v4_lease::CoreId::new(L_CORE_ID).unwrap(),
            span(5), span(300), span(10), span(30),
        )
        .unwrap();

    let fence_stmt = FenceStatement {
        net: L_NET,
        directory_hash: directory.hash(),
        directory_sequence: L_DIR_SEQ,
        core: L_CORE_ID,
        core_generation: L_CORE_GEN,
        allocator_epoch: L_ALLOC_EPOCH,
        incarnation: [0x77; 16],
        sequence: L_FENCE_SEQ,
        not_before: start,
        expires,
    };
    let fence_raw = fence_stmt.encode().unwrap();
    let (fence_ed, fence_pq) = sign_dom(&root_ed, &root_pq, FENCE_DOMAIN, &fence_raw);
    let fence = verify_fence(
        &fence_raw, &fence_ed, &fence_pq, &pin, &directory, &pool,
        L_FENCE_SEQ, openssl::sha::sha256(&fence_raw), L_CORE_GEN, now_us,
    )
    .unwrap();

    // Edge TLS leaf SPKI must match `edge_hop` statement (`verify_local_edge_hop`).
    let edge_key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x95; 32]).unwrap();
    let edge_cert = leaf_x509(&edge_key, &ia_cert, &ia_key, "edge-3-7.boreas.live", 0x1002);
    let edge_cert_pem = String::from_utf8(edge_cert.to_pem().unwrap()).unwrap();
    let edge_spki = edge_key.public_key_to_der().unwrap();
    let eh = NamedEdgeHopStatement {
        net_id: L_NET,
        device_id: L_DEVICE_ID,
        home_core_id: L_CORE_ID,
        identity_generation: L_DEVICE_GEN,
        authority: EdgeHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&edge_spki),
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let edge_hop = eh.encode_tbs().unwrap();
    let (edge_hop_ed, edge_hop_pq) = sign_dom(&root_ed, &root_pq, EDGE_HOP_DOMAIN, &edge_hop);

    // Device dual keys (Ed25519 + ML-DSA65) bound in `DeviceIdentity`
    let dev_ed = PKey::generate_ed25519().unwrap();
    let dev_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x94; 32]).unwrap();
    let dev_stmt = WireDeviceIdentity {
        net_id: L_NET,
        issuer_key_id: cand.issuer_key_id.clone(),
        issuer_generation: cand.issuer_generation,
        issuer_authorization_epoch: L_ISSUER_EPOCH,
        device_id: L_DEVICE_ID,
        identity_generation: L_DEVICE_GEN,
        seq: 1,
        not_before: start,
        expires,
        previous_object_hash: None,
        home_core_id: L_CORE_ID,
        ed25519_pub: dev_ed.raw_public_key().unwrap().try_into().unwrap(),
        mldsa_pub: dev_pq.raw_public_key().unwrap(),
        policy_epoch: L_POLICY_SEQ,
        scope: vec![1],
    };
    let tbs = dev_stmt.encode().unwrap();
    let input = boreas_proto::v4_device_identity::signature_input(&tbs).unwrap();
    let env = WireEnvelope {
        tbs,
        ed25519: sign1(&ia_ed, &input),
        mldsa65: sign1(&ia_key, &input),
    };
    let device_identity_env = env.encode().unwrap();

    LBundle {
        l: LKeys {
            pin_hex: hx(&pin.fingerprint().unwrap()),
            policy_b64: b64(&policy_raw),
            root_ed, root_pq, pin,
            policy_raw, policy,
            roots_b64, ia_cert_pem,
            issuer_raw, issuer_ed, issuer_pq,
        },
        core_key, core_cert_pem, core_priv_pem, core_spki,
        core_hop, core_hop_ed, core_hop_pq,
        core_op_ed, core_op_tbs, core_op_ed_sig, core_op_pq_sig,
        core_revoke, core_revoke_ed, core_revoke_pq,
        access, access_ed, access_pq,
        static_assignment, static_assignment_ed, static_assignment_pq,
        directory, directory_raw, directory_ed, directory_pq,
        fence, fence_raw, fence_ed, fence_pq, pool,
        dev_ed, dev_pq, device_identity_env,
        edge_key, edge_cert_pem, edge_hop, edge_hop_ed, edge_hop_pq,
    }
}

fn edge_toml(b: &LBundle, port: u16, dynamic: bool) -> String {
    let address_line = if dynamic {
        String::new()
    } else {
        format!("address = \"{}.{}.{}.{}/32\"\n", L_STATIC_IP[0], L_STATIC_IP[1], L_STATIC_IP[2], L_STATIC_IP[3])
    };
    let static_hop = if dynamic {
        String::new()
    } else {
        format!(
            "static-assignment = \"{}\"\nstatic-assignment-ed25519 = \"{}\"\nstatic-assignment-mldsa65 = \"{}\"\n",
            b64(&b.static_assignment), hx(&b.static_assignment_ed), hx(&b.static_assignment_pq),
        )
    };
    let dynamic_hop = if dynamic {
        format!(
            "directory = \"{}\"\ndirectory-ed25519 = \"{}\"\ndirectory-mldsa65 = \"{}\"\n\
             fence = \"{}\"\nfence-ed25519 = \"{}\"\nfence-mldsa65 = \"{}\"\n\
             device-identity = \"{}\"\nissuer-authorization = \"{}\"\nissuer-ed25519 = \"{}\"\nissuer-mldsa65 = \"{}\"\n\
             allocator-epoch = {}\nack-timeout-seconds = 5\nlease-ttl-seconds = 300\nhold-floor-seconds = 10\nhold-ceiling-seconds = 30\nrelease-hold-seconds = 10\n\
             issuer-epoch = {}\ndirectory-head-sequence = {}\ndirectory-head-hash = \"{}\"\nfence-head-sequence = {}\nfence-head-digest = \"{}\"\n",
            b64(&b.directory_raw), hx(&b.directory_ed), hx(&b.directory_pq),
            b64(&b.fence_raw), hx(&b.fence_ed), hx(&b.fence_pq),
            b64(&b.device_identity_env), b64(&b.l.issuer_raw), hx(&b.l.issuer_ed), hx(&b.l.issuer_pq),
            L_ALLOC_EPOCH, L_ISSUER_EPOCH,
            L_DIR_SEQ, hx(&b.directory.hash()),
            L_FENCE_SEQ, hx(&b.fence.digest()),
        )
    } else {
        String::new()
    };
    let cred_extra = if dynamic {
        format!(
            "device-ed25519-private = {}\ndevice-mldsa65-private = {}\n",
            t_str(&pem_private(&b.dev_ed)), t_str(&pem_private(&b.dev_pq)),
        )
    } else {
        String::new()
    };
    format!(
        "version = 4\n\
         endpoint = \"direct://127.0.0.1:{port}\"\n\
         {address_line}\
         [credential]\n\
         private = {}\n\
         certificate = {}\n\
         {cred_extra}\
         [trust]\n\
         network = \"{}\"\n\
         root-pin = \"{}\"\n\
         policy = \"{}\"\n\
         [hop]\n\
         roots = \"{}\"\n\
         identity-ca = {}\n\
         policy-ed25519 = \"{}\"\npolicy-mldsa65 = \"{}\"\n\
         core-id = {}\ncore-generation = {}\n\
         core-hop = \"{}\"\ncore-hop-ed25519 = \"{}\"\ncore-hop-mldsa65 = \"{}\"\n\
         access = \"{}\"\naccess-ed25519 = \"{}\"\naccess-mldsa65 = \"{}\"\n\
         edge-device-id = {}\nedge-identity-generation = {}\n\
         edge-hop = \"{}\"\nedge-hop-ed25519 = \"{}\"\nedge-hop-mldsa65 = \"{}\"\n\
         core-operational = \"{}\"\n\
         operational-ed25519 = \"{}\"\noperational-mldsa65 = \"{}\"\n\
         {static_hop}{dynamic_hop}",
        t_str(&pem_private(&b.edge_key)),
        t_str(&b.edge_cert_pem),
        hx(&L_NET), b.l.pin_hex, b.l.policy_b64,
        b.l.roots_b64,
        t_str(&b.l.ia_cert_pem),
        hx(&b.l.policy_ed()), hx(&b.l.policy_pq()),
        L_CORE_ID, L_CORE_GEN,
        b64(&b.core_hop), hx(&b.core_hop_ed), hx(&b.core_hop_pq),
        b64(&b.access), hx(&b.access_ed), hx(&b.access_pq),
        L_DEVICE_ID, L_DEVICE_GEN,
        b64(&b.edge_hop), hx(&b.edge_hop_ed), hx(&b.edge_hop_pq),
        b64(&b.core_op_tbs),
        hx(&b.core_op_ed_sig), hx(&b.core_op_pq_sig),
    )
}

fn core_toml(b: &LBundle, port: u16, dynamic: bool) -> String {
    let static_entry = "10.20.0.2/32=edge1";
    let addr_section = if dynamic {
        format!("[addressing]\ndynamic = true\npool = [\"10.20.55.0/24\"]\nstatic = [\"{static_entry}\"]\n")
    } else {
        format!("[addressing]\ndynamic = false\nstatic = [\"{static_entry}\"]\n")
    };
    let static_hop = format!(
        "static-assignment = \"{}\"\nstatic-assignment-ed25519 = \"{}\"\nstatic-assignment-mldsa65 = \"{}\"\n",
        b64(&b.static_assignment), hx(&b.static_assignment_ed), hx(&b.static_assignment_pq),
    );
    let dynamic_hop = if dynamic {
        format!(
            "directory = \"{}\"\ndirectory-ed25519 = \"{}\"\ndirectory-mldsa65 = \"{}\"\n\
             fence = \"{}\"\nfence-ed25519 = \"{}\"\nfence-mldsa65 = \"{}\"\n\
             device-identity = \"{}\"\nissuer-authorization = \"{}\"\nissuer-ed25519 = \"{}\"\nissuer-mldsa65 = \"{}\"\n\
             allocator-epoch = {}\nack-timeout-seconds = 5\nlease-ttl-seconds = 300\nhold-floor-seconds = 10\nhold-ceiling-seconds = 30\nrelease-hold-seconds = 10\n\
             issuer-epoch = {}\ndirectory-head-sequence = {}\ndirectory-head-hash = \"{}\"\nfence-head-sequence = {}\nfence-head-digest = \"{}\"\n",
            b64(&b.directory_raw), hx(&b.directory_ed), hx(&b.directory_pq),
            b64(&b.fence_raw), hx(&b.fence_ed), hx(&b.fence_pq),
            b64(&b.device_identity_env), b64(&b.l.issuer_raw), hx(&b.l.issuer_ed), hx(&b.l.issuer_pq),
            L_ALLOC_EPOCH, L_ISSUER_EPOCH,
            L_DIR_SEQ, hx(&b.directory.hash()),
            L_FENCE_SEQ, hx(&b.fence.digest()),
        )
    } else {
        String::new()
    };
    format!(
        "version = 4\n\
         [node]\n\
         role = \"core\"\n\
         private = {}\n\
         operational-ed25519-private = {}\n\
         certificate = {}\n\
         root-grant = \"{}\"\n\
         revocation-grant = \"{}\"\n\
         [trust]\n\
         network = \"{}\"\n\
         root-pin = \"{}\"\n\
         policy = \"{}\"\n\
         [[listen]]\n\
         transport = \"direct\"\n\
         address = \"127.0.0.1:{port}\"\n\
         advertise = \"direct://127.0.0.1:{port}\"\n\
         {addr_section}\
         [hop]\n\
         roots = \"{}\"\n\
         identity-ca = {}\n\
         policy-ed25519 = \"{}\"\npolicy-mldsa65 = \"{}\"\n\
         core-id = {}\ncore-generation = {}\n\
         core-hop = \"{}\"\ncore-hop-ed25519 = \"{}\"\ncore-hop-mldsa65 = \"{}\"\n\
         access = \"{}\"\naccess-ed25519 = \"{}\"\naccess-mldsa65 = \"{}\"\n\
         operational-ed25519 = \"{}\"\noperational-mldsa65 = \"{}\"\n\
         revocation-ed25519 = \"{}\"\nrevocation-mldsa65 = \"{}\"\n\
         edge-device-id = {}\nedge-identity-generation = {}\n\
         edge-hop = \"{}\"\nedge-hop-ed25519 = \"{}\"\nedge-hop-mldsa65 = \"{}\"\n\
         {static_hop}{dynamic_hop}",
        t_str(&b.core_priv_pem), t_str(&pem_private(&b.core_op_ed)), t_str(&b.core_cert_pem),
        b64(&b.core_op_tbs), b64(&b.core_revoke),
        hx(&L_NET), b.l.pin_hex, b.l.policy_b64,
        b.l.roots_b64, t_str(&b.l.ia_cert_pem),
        hx(&b.l.policy_ed()), hx(&b.l.policy_pq()),
        L_CORE_ID, L_CORE_GEN,
        b64(&b.core_hop), hx(&b.core_hop_ed), hx(&b.core_hop_pq),
        b64(&b.access), hx(&b.access_ed), hx(&b.access_pq),
        hx(&b.core_op_ed_sig), hx(&b.core_op_pq_sig),
        hx(&b.core_revoke_ed), hx(&b.core_revoke_pq),
        L_DEVICE_ID, L_DEVICE_GEN,
        b64(&b.edge_hop), hx(&b.edge_hop_ed), hx(&b.edge_hop_pq),
    )
}

/// Real on-disk revocation/log/index/head gate implementing `DynamicAddressGate`.
/// Every transaction borrows a shared exclusive mutex over the gate, checks
/// the real `FenceIndex` for the exact principal/session/epoch, checks the real
/// `RevocationLog::local_gap_or_conflict()`, and verifies the live
/// `LocalCheckpoint` head has not rolled back. Test injects a `FenceIndex` or
/// `RevocationLog` denial to verify fail-closed behavior.
struct DiskGate {
    log: std::sync::Mutex<boreas_pki::v4_revocation_log::RevocationLog>,
    index: std::sync::Mutex<boreas_pki::v4_revoke_fence::FenceIndex>,
    checkpoint: std::sync::Mutex<boreas_pki::v4_address_store::LocalCheckpoint>,
    expected_head: boreas_pki::v4_address_store::Head,
}

impl crate::config::v4::dynamic_runtime::DynamicAddressGate for DiskGate {
    fn with_address_gate<T>(
        &self,
        _utc: u64,
        principal: &boreas_pki::v4_revoke_fence::Principal,
        session: [u8; 16],
        access_epoch: u64,
        body: &mut dyn FnMut(&boreas_pki::v4_revoke_fence::FenceIndex, &boreas_pki::v4_revocation_log::RevocationLog, &boreas_pki::v4_address_store::Head) -> io::Result<T>,
    ) -> io::Result<T> {
        let log = self.log.lock().map_err(|_| io::Error::other("log lock"))?;
        let index = self.index.lock().map_err(|_| io::Error::other("index lock"))?;
        let mut cp = self.checkpoint.lock().map_err(|_| io::Error::other("cp lock"))?;
        use boreas_pki::v4_address_store::Checkpoint;
        let current = cp.current().map_err(|_| io::Error::other("cp current"))?;
        if current != Some(self.expected_head) || log.local_gap_or_conflict() {
            return Err(io::Error::other("disk gate head/gap mismatch"));
        }
        index
            .check(principal, session, access_epoch, &[])
            .map_err(|_| io::Error::other("disk gate fence denied"))?;
        body(&index, &log, &self.expected_head)
    }
}

/// Open the ONE pool-wide `DynamicPoolRuntime` for the Core (persisted in a
/// protected temp dir, never inside `/var/lib` in tests) over the real disk gate.
fn open_pool_runtime(
    b: &LBundle,
    state_dir: &Path,
    now_us: u64,
    gate: &DiskGate,
) -> DynamicPoolRuntime {
    let _ = gate;
    let directory = b.directory.clone();
    let fence = b.fence.clone();
    let pool = b.pool.clone();
    let core_op_ed_der = b.core_op_ed.private_key_to_der().unwrap();
    let core_op_pq_der = b.core_key.private_key_to_der().unwrap();

    // Build real `ProvisionedCore` via `Material::from_config(&core_config_dyn)`:
    let core_cfg = config_from_multi(&core_toml(b, 9000, true));
    let core_mat = match crate::config::v4::material::Material::from_config(&core_cfg)
        .expect("Core material parse")
        .provision(now_us)
        .expect("Core material provision")
    {
        crate::config::v4::material::ProvisionedMaterial::Core(c) => c,
        _ => panic!("expected Core provisioned"),
    };
    let (ed_der, pq_der) = core_mat.operational_private_keys_der().unwrap();
    assert_eq!(ed_der, core_op_ed_der);
    assert_eq!(pq_der, core_op_pq_der);
    let bundle = core_mat.dynamic_context().unwrap().clone();
    DynamicPoolRuntime::open_from_parts(
        state_dir,
        &directory,
        &fence,
        &pool,
        &b.verified_core_op(now_us),
        &ed_der,
        &pq_der,
        b.l.policy,
        bundle,
        now_us,
        || Ok(()),
    )
    .expect("open_from_parts must succeed on real disk store")
}

impl LBundle {
    fn verified_core_op(&self, now_us: u64) -> VerifiedCoreOperational {
        let core_hop_token = boreas_pki::v4_core_trust::verify_core_hop_key_binding(
            &boreas_pki::v4_core_trust::CoreHopVerification {
                statement: &self.core_hop,
                ed25519_signature: &self.core_hop_ed,
                mldsa65_signature: &self.core_hop_pq,
                root: &self.l.pin,
                expected_core: ExpectedCoreHop::new(L_CORE_ID, L_CORE_GEN).unwrap(),
                policy: &self.l.policy,
                verified_peer_spki_der: &self.core_spki,
                now_us,
            },
        )
        .unwrap();
        verify_core_operational(&self.core_op_tbs, &self.core_op_ed_sig, &self.core_op_pq_sig, &self.l.pin, &core_hop_token, now_us).unwrap()
    }

}

#[allow(clippy::too_many_arguments)]
fn dyn_ip_valid_at(outcome: &AttachedSession, now_us: u64) -> bool {
    let p = outcome.dynamic_use_permit().unwrap();
    now_us >= p.validity().0 && now_us < p.validity().1
}

fn run_edge_session(
    _b: &LBundle,
    pool_lease_path: &Path,
    edge_ex: boreas_tunnel::v4_hello_exchange::VerifiedHelloExchange,
    core_hop: boreas_pki::v4_core_trust::VerifiedCoreHopKey,
    edge_cfg: Config,
    base_dir: &Path,
    round: usize,
    now_us: u64,
    keepalive: boreas_tunnel::ws::WsKeepaliveInterval,
) -> ([u8; 4], bool, Option<Vec<u8>>) {
    let sr = StateRoot::derive_under(base_dir, &edge_cfg).unwrap();
    // Use unique instance subdir per round so runtime.lock never conflicts:
    let unique_dir = sr.path.join(format!("round-{round}"));
    fs::create_dir_all(&unique_dir).unwrap();
    fs::set_permissions(&unique_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let custom_root = StateRoot { path: unique_dir, base: base_dir.to_path_buf() };
    let store = DurableStore::open(&custom_root).unwrap();
    let edge_prov = match crate::config::v4::material::Material::from_config(&edge_cfg).unwrap().provision(now_us).unwrap() {
        crate::config::v4::material::ProvisionedMaterial::Edge(e) => e,
        _ => panic!("expected Edge"),
    };
    let mut uf = now_us;
    let mut outcome = attach_edge(
        edge_ex, core_hop.clone(),
        &edge_cfg,
        match &edge_cfg.body { Body::Edge(e) => e, _ => unreachable!() },
        &edge_prov,
        V4Transport::Direct,
        keepalive,
        &store,
        &mut uf,
    )
    .expect("edge production grant-only ATTACH");
    assert!(outcome.static_permit().is_none(), "dynamic Edge must not hold static permit during promote");
    let core_op = edge_prov.verify_core_operational(&core_hop, now_us).unwrap();
    promote_dynamic_edge_session(
        &mut outcome, &edge_cfg, &edge_prov, &core_op, &store,
        &mut uf, now_us, &mut None,
    )
    .unwrap_or_else(|e| panic!("promote failed: {e:?}"));
    assert!(outcome.is_dynamic());

    let persisted = store.load_client_slot().unwrap().expect("Active client durable slot");
    assert_eq!(persisted.phase, boreas_tunnel::v4_address_client::Phase::Active);
    assert!(store.read_pending_nonce().unwrap().is_none(), "pending nonce cleared on assign");
    let lease_store_bytes = fs::read(pool_lease_path).expect("pool allocator lease store exists on disk");
    assert!(!lease_store_bytes.is_empty());
    let persisted = store.load_client_slot().unwrap().expect("Active client durable slot");
    assert_eq!(persisted.phase, boreas_tunnel::v4_address_client::Phase::Active);
    assert!(store.read_pending_nonce().unwrap().is_none(), "pending nonce cleared on assign");
    let dyn_permit = outcome.dynamic_use_permit().unwrap().clone();
    let business = handoff_session(&mut outcome, &mut uf, now_us, &mut None)
        .expect("edge handoff_session");
    let seal = business.attachment_evidence().expect("edge seal");
    assert!(seal.is_dynamic_address() && !seal.is_static_address());
    assert_eq!(seal.permit(), None);
    assert_eq!(seal.assignment(), None);
    assert_eq!(seal.address().address, dyn_permit.address());
    drop(business);
    outcome.retire().unwrap();
    (dyn_permit.address(), true, None)
}

#[allow(clippy::too_many_arguments)]
fn run_core_session(
    _b: &LBundle,
    core_ex: boreas_tunnel::v4_hello_exchange::VerifiedHelloExchange,
    core_cfg: Config,
    core_prov: &crate::config::v4::material::ProvisionedCore,
    pool_rt: &DynamicPoolRuntime,
    gate: &DiskGate,
    base_dir: &Path,
    round: usize,
    now_us: u64,
    keepalive: boreas_tunnel::ws::WsKeepaliveInterval,
) -> ([u8; 4], bool) {
    let sr = StateRoot::derive_under(base_dir, &core_cfg).unwrap();
    let unique_dir = sr.path.join(format!("round-{round}"));
    fs::create_dir_all(&unique_dir).unwrap();
    fs::set_permissions(&unique_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let custom_root = StateRoot { path: unique_dir, base: base_dir.to_path_buf() };
    let store = DurableStore::open(&custom_root).unwrap();
    let mut uf = now_us;
    let mut outcome = attach_core(
        core_ex,
        &core_cfg,
        match &core_cfg.body { Body::Core(c) => c, _ => unreachable!() },
        core_prov,
        V4Transport::Direct,
        keepalive,
        &store,
        &mut uf,
        Some(pool_rt),
        Some(gate),
    )
    .unwrap_or_else(|e| panic!("core attach_core failed: {e:?}"));
    assert!(outcome.is_dynamic());

    let dyn_permit = outcome.dynamic_use_permit().unwrap().clone();
    let business = handoff_session(&mut outcome, &mut uf, now_us, &mut None)
        .expect("Core handoff_session");
    let seal = business.attachment_evidence().expect("Core seal");
    assert!(seal.is_dynamic_address() && !seal.is_static_address());
    assert_eq!(seal.address().address, dyn_permit.address());
    drop(business);
    outcome.retire().unwrap();
    (dyn_permit.address(), true)
}

#[test]
fn live_dynamic_pool_owner_allocates_two_sessions_over_one_disk_allocator_and_seals_dynamic() {
    // Skip when OpenSSL provider lacks ML-DSA-65 (same rule as real_tls_tests):
    if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).is_err() {
        eprintln!("skipping ML-DSA-65 dependent live test");
        return;
    }
    let b = build_bundle();
    let now_us = trusted_now_us().unwrap();
    assert!(b.l.policy.validity().0 < now_us && now_us < b.l.policy.validity().1);

    let root = TempRoot::new("dyn-live");
    let core_state = root.0.join("core-pool");
    fs::DirBuilder::new().mode(0o700).create(&core_state).unwrap();
    fs::set_permissions(&core_state, fs::Permissions::from_mode(0o700)).unwrap();

    // Real on-disk gate state (real revocation log + fence index + local checkpoint).
    let uid = current_uid();
    let log = boreas_pki::v4_revocation_log::RevocationLog::create(
        &core_state.join("revoke.log"), uid, L_NET, L_CORE_ID, L_CORE_GEN, b"live-test",
    )
    .expect("real RevocationLog::create");
    let index = boreas_pki::v4_revoke_fence::FenceIndex::new(L_NET).unwrap();
    let mut cp = boreas_pki::v4_address_store::LocalCheckpoint::create(
        &core_state.join("pin.checkpoint"), uid,
    )
    .unwrap();
    use boreas_pki::v4_address_store::Checkpoint;
    let target_head = boreas_pki::v4_address_store::Head { sequence: 1, digest: [0x11; 32] };
    cp.compare_advance(None, target_head).unwrap();
    let gate = DiskGate {
        log: std::sync::Mutex::new(log),
        index: std::sync::Mutex::new(index),
        checkpoint: std::sync::Mutex::new(cp),
        expected_head: target_head,
    };

    // ONE pool-wide runtime shared by ALL sessions below:
    let pool_rt = open_pool_runtime(&b, &core_state, now_us, &gate);

    let core_cfg = config_from_multi(&core_toml(&b, 19443, true));
    let core_prov = match crate::config::v4::material::Material::from_config(&core_cfg)
        .unwrap()
        .provision(now_us)
        .unwrap()
    {
        crate::config::v4::material::ProvisionedMaterial::Core(c) => c,
        _ => panic!("expected core"),
    };
    let acceptor = core_prov.core_acceptor().unwrap();

    let keepalive = boreas_tunnel::ws::WsKeepaliveInterval::new(1).unwrap();

    // Track leased addresses across two live sessions to prove pool allocator is shared.
    let mut leased_ips = Vec::new();

    for round in 0..2 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let edge_cfg = config_from_multi(&edge_toml(&b, port, true));
        let edge_prov = match crate::config::v4::material::Material::from_config(&edge_cfg)
            .unwrap()
            .provision(now_us)
            .unwrap()
        {
            crate::config::v4::material::ProvisionedMaterial::Edge(e) => e,
            _ => panic!("expected edge"),
        };
        let edge_client = edge_prov.edge_client().unwrap();
        let addr = listener.local_addr().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let client_transport: boreas_tunnel::v4_transport::TransportSession =
            boreas_tunnel::v4_transport::dial_direct(&boreas_tunnel::v4_transport::SystemDialer, addr, deadline).unwrap();
        let (tcp, _) = listener.accept().unwrap();
        let server_transport: boreas_tunnel::v4_transport::TransportSession =
            boreas_tunnel::v4_transport::DirectIngress::new().accept(tcp, deadline).unwrap();
        let (edge_inner, core_inner) = thread::scope(|s| {
            let server = s.spawn(|| acceptor.accept(server_transport, now_us));
            let c = edge_client.connect(client_transport, now_us).unwrap();
            (c, server.join().unwrap().unwrap())
        });

        // Use production `edge_hello` / `core_hello` to run HELLO/ACK with lane ceilings:
        let ((edge_ex, core_hop), core_ex) = thread::scope(|s| {
            let srv = s.spawn(|| {
                core_hello(
                    core_inner,
                    &core_cfg,
                    match &core_cfg.body { Body::Core(c) => c, _ => unreachable!() },
                    &core_prov,
                    now_us,
                    deadline,
                )
                .unwrap()
            });
            let cli = edge_hello(edge_inner, &edge_cfg, &edge_prov).unwrap();
            (cli, srv.join().unwrap())
        });
        assert!(core_ex.ack().granted_classes() & (1 << (Lane::Address.code() - 1)) != 0, "ADDRESS lane must be negotiated");

        let edge_base = core_state.join("edge-states");
        let core_base = core_state.join("core-states");
        fs::create_dir_all(&edge_base).unwrap();
        fs::create_dir_all(&core_base).unwrap();
        let edge_ret = thread::scope(|s| {
            let eh = s.spawn(|| {
                run_edge_session(&b, &core_state.join("dynamic-address/leases"), edge_ex, core_hop, edge_cfg, &edge_base, round, now_us, keepalive)
            });
            let cr = run_core_session(&b, core_ex, core_cfg.clone(), &core_prov, &pool_rt, &gate, &core_base, round, now_us, keepalive);
            (eh.join().unwrap(), cr)
        });
        assert!(edge_ret.0.1 && edge_ret.1.1);
        assert_eq!(edge_ret.0.0, edge_ret.1.0, "both sides must seal the exact same committed lease IPv4");
        leased_ips.push(edge_ret.0.0);
        // Let previous session's lease row remain Active/committed without conflict.
    }
    assert_eq!(leased_ips.len(), 2);
    assert_ne!(leased_ips[0], leased_ips[1], "pool-wide allocator must hand out distinct lease IPs to distinct live sessions");
}


fn config_from_multi(text: &str) -> Config {
    let table = merge::merge(&[merge::Part::new(0, "<single>", text)]).expect("single-file merge");
    crate::config::v4::schema::parse_document(&table).expect("single-file schema")
}

impl LKeys {
    fn policy_ed(&self) -> Vec<u8> {
        let msg = NetworkPolicyCandidate::signature_input(&self.policy_raw).unwrap();
        sign1(&self.root_ed, &msg)
    }
    fn policy_pq(&self) -> Vec<u8> {
        let msg = NetworkPolicyCandidate::signature_input(&self.policy_raw).unwrap();
        sign1(&self.root_pq, &msg)
    }
}

#[test]
fn pool_owner_denies_allocation_when_fence_index_denies_device() {
    if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).is_err() {
        return;
    }
    let b = build_bundle();
    let now_us = trusted_now_us().unwrap();
    let root = TempRoot::new("dyn-deny");
    let state_dir = root.0.join("pool");
    fs::DirBuilder::new().mode(0o700).create(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let uid = current_uid();
    let log = boreas_pki::v4_revocation_log::RevocationLog::create(
        &state_dir.join("revoke.log"), uid, L_NET, L_CORE_ID, L_CORE_GEN, b"deny-test",
    )
    .unwrap();
    // Build a FenceIndex that DENIES this device's access epoch:
    use boreas_proto::v4_revocation::{Body, EventBody, Operation as RevOp, Statement as RevStatement, Subject};
    let rev = RevStatement {
        net_id: L_NET,
        issuer_core: L_CORE_ID,
        issuer_key_id: vec![0x11; 16],
        issuer_generation: 1,
        issuer_authorization_epoch: 1,
        subject: Subject::Device { device_id: L_DEVICE_ID, identity_generation: L_DEVICE_GEN },
        seq: 1,
        not_before: now_us.saturating_sub(10_000_000),
        expires: now_us + 3_600_000_000,
        previous_object_hash: None,
        body: Body::Event(EventBody {
            event_id: [0x99; 16],
            operation: RevOp::RevokeAccess,
            identity_generation: L_DEVICE_GEN,
            revoked_access_epoch: Some(boreas_pki::v4_access::INITIAL_ACCESS_EPOCH),
            previous_authorization_hash: None,
            reason: 0,
            session_subject_hash: None,
        }),
    };
    let mut index = boreas_pki::v4_revoke_fence::FenceIndex::new(L_NET).unwrap();
    index.apply([0x77; 32], &rev).unwrap();

    let mut cp = boreas_pki::v4_address_store::LocalCheckpoint::create(&state_dir.join("pin"), uid).unwrap();
    use boreas_pki::v4_address_store::Checkpoint;
    let head = boreas_pki::v4_address_store::Head { sequence: 1, digest: [0x44; 32] };
    cp.compare_advance(None, head).unwrap();
    let gate = DiskGate {
        log: std::sync::Mutex::new(log),
        index: std::sync::Mutex::new(index),
        checkpoint: std::sync::Mutex::new(cp),
        expected_head: head,
    };
    let pool_rt = open_pool_runtime(&b, &state_dir, now_us, &gate);

    // Verify with `with_dynamic_address_transaction` directly on the pool runtime:
    // Since `with_dynamic_address_transaction` calls `gate.with_address_gate` and
    // `DiskGate` refuses at `FenceIndex::check` before running the body, `body`
    // must NEVER run (`called == false`) and the result must be `Err`.
    use crate::config::v4::dynamic_runtime::with_dynamic_address_transaction;
    use boreas_pki::v4_revoke_fence::Principal;
    let called = std::cell::Cell::new(false);
    let principal = Principal::Device { id: L_DEVICE_ID, generation: L_DEVICE_GEN };
    let res: std::io::Result<()> = with_dynamic_address_transaction(
        &gate,
        &pool_rt.snapshot_slot,
        &principal,
        [0x22; 16],
        INITIAL_ACCESS_EPOCH,
        now_us,
        || {
            called.set(true);
        },
    );
    assert!(res.is_err(), "revoked principal must fail closed in owner gate");
    assert!(!called.get(), "revocation must deny BEFORE allocator transaction body runs");
}

/// Re-run the real lease allocation inside an isolated `unshare --net` namespace
/// (root + TUN required; enforced by `linux-system.yml` `BOREAS_DYNAMIC_NET_TEST=1`).
#[test]
fn dynamic_apply_network_installs_real_tun_lease_ip_and_cleans_up() {
    if std::env::var_os("BOREAS_DYNAMIC_NET_TEST").is_none() {
        return;
    }
    if std::env::var_os("BOREAS_IN_DYNAMIC_NETNS").is_none() {
        // Re-exec ONLY this single test inside a private network + mount namespace.
        let status = std::process::Command::new("unshare")
            .args([
                "--net", "--mount", "--fork", "sh", "-c",
                "mount --make-rprivate / && mount -t sysfs sysfs /sys && ip link set lo up && exec \"$@\"",
                "sh",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::v4::run::native::tests::dynamic_live::dynamic_apply_network_installs_real_tun_lease_ip_and_cleans_up",
                "--nocapture",
            ])
            .env("BOREAS_DYNAMIC_NET_TEST", "1")
            .env("BOREAS_IN_DYNAMIC_NETNS", "1")
            .status()
            .expect("unshare binary must be available when BOREAS_DYNAMIC_NET_TEST is set");
        assert!(status.success(), "dynamic TUN test inside isolated netns failed");
        return;
    }
    // Inside isolated netns: root required.
    assert_eq!(unsafe { libc::geteuid() }, 0, "dynamic TUN test requires root");
    let b = build_bundle();
    let now_us = trusted_now_us().unwrap();
    let root = TempRoot::new("dyn-tun");
    let state_dir = root.0.join("pool");
    fs::DirBuilder::new().mode(0o700).create(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let uid = current_uid();
    let log = boreas_pki::v4_revocation_log::RevocationLog::create(
        &state_dir.join("revoke.log"), uid, L_NET, L_CORE_ID, L_CORE_GEN, b"tun-test",
    )
    .unwrap();
    let index = boreas_pki::v4_revoke_fence::FenceIndex::new(L_NET).unwrap();
    let mut cp = boreas_pki::v4_address_store::LocalCheckpoint::create(&state_dir.join("pin"), uid).unwrap();
    use boreas_pki::v4_address_store::Checkpoint;
    let head = boreas_pki::v4_address_store::Head { sequence: 1, digest: [0x33; 32] };
    cp.compare_advance(None, head).unwrap();
    let gate = DiskGate {
        log: std::sync::Mutex::new(log),
        index: std::sync::Mutex::new(index),
        checkpoint: std::sync::Mutex::new(cp),
        expected_head: head,
    };
    let pool_rt = open_pool_runtime(&b, &state_dir, now_us, &gate);

    let core_cfg = config_from_multi(&core_toml(&b, 19444, true));
    let core_prov = match crate::config::v4::material::Material::from_config(&core_cfg).unwrap().provision(now_us).unwrap() {
        crate::config::v4::material::ProvisionedMaterial::Core(c) => c,
        _ => panic!("expected Core"),
    };
    let acceptor = core_prov.core_acceptor().unwrap();
    let keepalive = boreas_tunnel::ws::WsKeepaliveInterval::new(1).unwrap();

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let edge_cfg = config_from_multi(&edge_toml(&b, port, true));
    let edge_prov = match crate::config::v4::material::Material::from_config(&edge_cfg).unwrap().provision(now_us).unwrap() {
        crate::config::v4::material::ProvisionedMaterial::Edge(e) => e,
        _ => panic!("expected Edge"),
    };
    let edge_client = edge_prov.edge_client().unwrap();
    let addr = listener.local_addr().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let client_transport: boreas_tunnel::v4_transport::TransportSession =
        boreas_tunnel::v4_transport::dial_direct(&boreas_tunnel::v4_transport::SystemDialer, addr, deadline).unwrap();
    let (tcp, _) = listener.accept().unwrap();
    let server_transport: boreas_tunnel::v4_transport::TransportSession =
        boreas_tunnel::v4_transport::DirectIngress::new().accept(tcp, deadline).unwrap();
    let (edge_inner, core_inner) = thread::scope(|s| {
        let server = s.spawn(|| acceptor.accept(server_transport, now_us));
        let c = edge_client.connect(client_transport, now_us).unwrap();
        (c, server.join().unwrap().unwrap())
    });

    let ((edge_ex, core_hop), core_ex) = thread::scope(|s| {
        let srv = s.spawn(|| {
            core_hello(
                core_inner,
                &core_cfg,
                match &core_cfg.body { Body::Core(c) => c, _ => unreachable!() },
                &core_prov,
                now_us,
                deadline,
            )
            .unwrap()
        });
        let cli = edge_hello(edge_inner, &edge_cfg, &edge_prov).unwrap();
        (cli, srv.join().unwrap())
    });

    let edge_base = root.0.join("edge-states");
    fs::create_dir_all(&edge_base).unwrap();
    let sr = StateRoot::derive_under(&edge_base, &edge_cfg).unwrap();
    let unique_dir = sr.path.join("tun");
    fs::create_dir_all(&unique_dir).unwrap();
    fs::set_permissions(&unique_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let custom_root = StateRoot { path: unique_dir, base: edge_base.clone() };
    let store = DurableStore::open(&custom_root).unwrap();

    // Run Core on its own thread returning only owned seal summary; run Edge here
    // so we can call `install_tun_and_routes` inside this isolated netns before retiring.
    let ((tun_ip, tun_ok), (core_addr, core_ok)) = thread::scope(|s| {
        let eh = s.spawn(|| -> ([u8; 4], bool) {
            let mut uf = now_us;
            let mut outcome = attach_edge(
                edge_ex,
                core_hop.clone(),
                &edge_cfg,
                match &edge_cfg.body { Body::Edge(e) => e, _ => unreachable!() },
                &edge_prov,
                V4Transport::Direct,
                keepalive,
                &store,
                &mut uf,
            )
            .expect("edge attach_edge");
            let core_op = edge_prov.verify_core_operational(&core_hop, now_us).unwrap();
            promote_dynamic_edge_session(
                &mut outcome, &edge_cfg, &edge_prov, &core_op, &store,
                &mut uf, now_us, &mut None,
            )
            .expect("promote_dynamic_edge_session");
            let dyn_ip = outcome.dynamic_use_permit().unwrap().address();
            assert_ne!(dyn_ip, L_STATIC_IP, "lease IP must not equal static IP");

            // Run the real production TUN/route installation against the leased permit
            // at current observed UTC (lease `not_before` is `max(lease.issued, attachment.not_before)`
            // and is produced on the live lane after `now_us` captured at session start).
            let now_for_tun = observe_time(&mut uf).unwrap();
            assert!(dyn_ip_valid_at(&outcome, now_for_tun));
            let applied = install_tun_and_routes(&mut outcome, &edge_cfg, now_for_tun)
                .expect("install_tun_and_routes must install dynamic TUN and lease address");
            assert_eq!(applied.state, "applied");
            assert!(outcome._network.is_some(), "LinuxNetGuard must be owned by AttachedSession");

            // Verify the kernel interface actually has the leased IP (not the static IP) via `ip -4 -o address show`.
            let out = std::process::Command::new("ip")
                .args(["-4", "-o", "address", "show"])
                .output()
                .expect("run ip -4 -o address show");
            assert!(out.status.success(), "ip address show failed: {}", String::from_utf8_lossy(&out.stderr));
            let listing = String::from_utf8(out.stdout).unwrap();
            let expected_cidr = format!("{}/32", std::net::Ipv4Addr::from(dyn_ip));
            let mut matched_tun = false;
            for line in listing.lines() {
                if line.contains(&expected_cidr) {
                    matched_tun = true;
                    assert!(!line.contains(" lo "), "lease IP must not be on loopback: {line}");
                }
            }
            assert!(matched_tun, "kernel interfaces did not contain {expected_cidr}: {listing}");

            // Clean up via production `retire` and verify the address is removed from the kernel.
            outcome.retire().unwrap();
            let after = std::process::Command::new("ip")
                .args(["-4", "-o", "address", "show"])
                .output()
                .unwrap();
            let after_listing = String::from_utf8(after.stdout).unwrap();
            assert!(!after_listing.contains(&expected_cidr), "lease IP still present after retire: {after_listing}");
            (dyn_ip, true)
        });

        // Core side runs `attach_core` (serves the ADDRESS lane) and then finalizes its dynamic handoff.
        let cr = run_core_session(&b, core_ex, core_cfg, &core_prov, &pool_rt, &gate, &root.0.join("core-states"), 0, now_us, keepalive);
        (eh.join().unwrap(), cr)
    });

    assert_eq!(tun_ip, core_addr, "Edge TUN lease IP and Core sealed lease IP must match");
    assert!(tun_ok && core_ok);
}
