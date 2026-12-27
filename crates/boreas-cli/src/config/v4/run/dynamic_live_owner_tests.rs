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

fn dyn_ip_valid_at(outcome: &AttachedSession, now_us: u64) -> bool {
    let p = outcome.dynamic_use_permit().unwrap();
    now_us >= p.validity().0 && now_us < p.validity().1
}

#[allow(clippy::too_many_arguments)]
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

// ---------------------------------------------------------------------------
// Post-handoff E2E packet forwarding + ACL + Renew lifecycle (real PQ crypto)
// ---------------------------------------------------------------------------

use std::net::Ipv4Addr;

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += u32::from(word);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn make_udp_packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

struct TestCorePool<'a, G: crate::config::v4::dynamic_runtime::DynamicAddressGate> {
    pool: &'a DynamicPoolRuntime,
    gate: &'a G,
    directory: boreas_pki::v4_address_directory::VerifiedDirectory,
    identity: boreas_pki::v4_device_identity::VerifiedDeviceIdentity,
    access: boreas_pki::v4_access::VerifiedInitialAccess,
}

impl<G: crate::config::v4::dynamic_runtime::DynamicAddressGate> crate::config::v4::business_live::CorePoolHandler
    for TestCorePool<'_, G>
{
    fn handle_address(
        &mut self,
        grant: &boreas_pki::v4_attach::VerifiedAttachmentGrant,
        msg: &boreas_proto::v4::address::Message,
        now_us: u64,
    ) -> Result<Option<boreas_proto::v4::address::Message>, String> {
        use crate::config::v4::address_owner::{ServerDeps, ServerSession};
        use crate::config::v4::dynamic_runtime::{DynamicAddressCurrentState, with_dynamic_address_transaction};
        let principal = boreas_pki::v4_revoke_fence::Principal::Device {
            id: grant.device_id(),
            generation: grant.identity_generation(),
        };
        let slot = self.pool.snapshot_slot.clone();
        let current_rc = std::rc::Rc::new(std::cell::RefCell::new(
            DynamicAddressCurrentState::new(
                &self.pool.pool,
                slot.clone(),
                self.pool.core.core_id(),
                self.pool.core.identity_generation(),
            )
            .map_err(|e| format!("current: {e:?}"))?,
        ));
        let identity = self.identity.clone();
        let directory = self.directory.clone();
        let fence = &self.pool.fence;
        let pool_ref = &self.pool.pool;
        let core_ref = &self.pool.core;
        let owner = &self.pool.owner;
        let request = msg.clone();
        let deps_current = current_rc.clone();
        let res = with_dynamic_address_transaction(
            self.gate,
            &slot,
            &principal,
            grant.session_id().as_bytes(),
            grant.access_epoch(),
            now_us,
            || {
                let deps = ServerDeps {
                    directory: &directory,
                    fence,
                    pool: pool_ref,
                    core: core_ref,
                    ed_der: self.pool.ed_der.as_slice(),
                    pq_der: self.pool.pq_der.as_slice(),
                    current: &deps_current,
                };
                let mut guard = owner.lock().map_err(|_| "poisoned mutex".to_owned())?;
                guard
                    .drive_wire_message(
                        &deps,
                        ServerSession {
                            access: &self.access,
                            attachment: grant,
                            identity: &identity,
                        },
                        request,
                        now_us,
                    )
                    .map_err(|e| format!("drive_wire: {e:?}"))
            },
        )
        .map_err(|e| format!("gate: {e:?}"))??;

        match res {
            Some(bytes) => boreas_proto::v4::address::Message::decode(&bytes[2..])
                .map(Some)
                .map_err(|e| format!("decode reply: {e:?}")),
            None => Ok(None),
        }
    }

    fn is_quarantined_or_expired(
        &mut self,
        edge_ip: Ipv4Addr,
        _grant: &boreas_pki::v4_attach::VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<bool, String> {
        use boreas_pki::v4_lease::LeaseState;
        let addr = boreas_pki::v4_lease::LeaseAddress::new(edge_ip).map_err(|e| format!("{e:?}"))?;
        let mut guard = self.pool.owner.lock().map_err(|_| "mutex".to_owned())?;
        let st = guard.lease_state_of(addr).map_err(|e| format!("state: {e:?}"))?;
        Ok(match st {
            LeaseState::Quarantined { .. } | LeaseState::Free => true,
            LeaseState::Active { expires, .. } => now_us >= expires.micros(),
            LeaseState::Committed { ack_deadline, .. } => now_us >= ack_deadline.micros(),
        })
    }

    fn tick_pool(&mut self, addresses: &[Ipv4Addr], now_us: u64) {
        if let Ok(mut guard) = self.pool.owner.lock() {
            for ip in addresses {
                if let Ok(addr) = boreas_pki::v4_lease::LeaseAddress::new(*ip) {
                    let _ = guard.tick_address(addr, now_us);
                }
            }
        }
    }
}

fn replace_endpoint_port(text: &str, port: u16) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("endpoint = ") {
            let (scheme, rest) = line.split_once("://").unwrap();
            let host = rest.split(':').next().unwrap();
            out.push_str(&format!("{scheme}://{host}:{port}\"\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[test]
fn post_handoff_business_forwards_e2e_packets_enforces_acl_and_renews_lease() {
    use crate::config::v4::business_live as bl;

    if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).is_err() {
        return;
    }
    let b = build_bundle();
    let now_us = trusted_now_us().unwrap();
    let root = TempRoot::new("dyn-biz-e2e");
    let core_state = root.0.join("core-pool");
    fs::DirBuilder::new().mode(0o700).create(&core_state).unwrap();
    fs::set_permissions(&core_state, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = current_uid();
    let log = boreas_pki::v4_revocation_log::RevocationLog::create(
        &core_state.join("revoke.log"), uid, L_NET, L_CORE_ID, L_CORE_GEN, b"biz-test",
    )
    .unwrap();
    let index = boreas_pki::v4_revoke_fence::FenceIndex::new(L_NET).unwrap();
    let mut cp = boreas_pki::v4_address_store::LocalCheckpoint::create(
        &core_state.join("pin.checkpoint"), uid,
    )
    .unwrap();
    use boreas_pki::v4_address_store::Checkpoint;
    let target_head = boreas_pki::v4_address_store::Head { sequence: 1, digest: [0x22; 32] };
    cp.compare_advance(None, target_head).unwrap();
    let gate = DiskGate {
        log: std::sync::Mutex::new(log),
        index: std::sync::Mutex::new(index),
        checkpoint: std::sync::Mutex::new(cp),
        expected_head: target_head,
    };
    let pool_rt = open_pool_runtime(&b, &core_state, now_us, &gate);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let edge_port = listener.local_addr().unwrap().port();

    let mut edge_text = edge_toml(&b, edge_port, true).replace("lease-ttl-seconds = 300", "lease-ttl-seconds = 15");
    edge_text = replace_endpoint_port(&edge_text, edge_port);
    edge_text.push_str("\n[business]\nenabled = true\nallowed-udp-ports = [51820]\nrenew-before-seconds = 5\n");
    let edge_cfg = config_from_multi(&edge_text);

    let mut core_text = core_toml(&b, 19443, true).replace("lease-ttl-seconds = 300", "lease-ttl-seconds = 15");
    core_text.push_str("\n[business]\nenabled = true\nallowed-udp-ports = [51820]\nrenew-before-seconds = 5\n");
    let core_cfg = config_from_multi(&core_text);

    let core_prov = match crate::config::v4::material::Material::from_config(&core_cfg)
        .unwrap().provision(now_us).unwrap()
    {
        crate::config::v4::material::ProvisionedMaterial::Core(c) => c,
        _ => panic!("expected core"),
    };
    let acceptor = core_prov.core_acceptor().unwrap();
    let keepalive = boreas_tunnel::ws::WsKeepaliveInterval::new(1).unwrap();

    let (edge_os_tun, edge_pump_tun) = boreas_tun::VirtualTun::try_pair(64, 64, 1400).unwrap();
    let (core_os_tun, core_pump_tun) = boreas_tun::VirtualTun::try_pair(64, 64, 1400).unwrap();

    let (hint_tx, hint_rx) = std::sync::mpsc::channel::<std::net::Ipv4Addr>();

    let root_e = root.0.clone();
    thread::scope(|s| {
        // Edge runs in child thread (never touches `pool_rt` which is !Sync):
        let edge_handle = s.spawn(move || {
            let client_transport = boreas_tunnel::v4_transport::dial_direct(
                &boreas_tunnel::v4_transport::SystemDialer,
                std::net::SocketAddr::from(([127, 0, 0, 1], edge_port)),
                Instant::now() + Duration::from_secs(10),
            ).unwrap();
            let edge_prov = match crate::config::v4::material::Material::from_config(&edge_cfg)
                .unwrap().provision(now_us).unwrap()
            {
                crate::config::v4::material::ProvisionedMaterial::Edge(e) => e,
                _ => panic!("expected edge"),
            };
            let edge_client = edge_prov.edge_client().unwrap();
            let edge_inner = edge_client.connect(client_transport, now_us).unwrap();
            let (edge_ex, core_hop) = edge_hello(edge_inner, &edge_cfg, &edge_prov).unwrap();
            let sr0 = StateRoot::derive_under(&root_e.join("e-state"), &edge_cfg).unwrap();
            fs::create_dir_all(&sr0.path).unwrap();
            fs::set_permissions(&sr0.path, fs::Permissions::from_mode(0o700)).unwrap();
            let sr = StateRoot { path: sr0.path, base: root_e.join("e-state") };
            let store = DurableStore::open(&sr).unwrap();
            let mut uf = now_us;
            let mut outcome = attach_edge(
                edge_ex, core_hop, &edge_cfg,
                match &edge_cfg.body { Body::Edge(e) => e, _ => unreachable!() },
                &edge_prov, V4Transport::Direct, keepalive, &store, &mut uf,
            ).expect("edge attach_edge");
            let core_op = edge_prov.verify_core_operational(&outcome.core_hop.clone().unwrap(), now_us).unwrap();
            promote_dynamic_edge_session(&mut outcome, &edge_cfg, &edge_prov, &core_op, &store, &mut uf, now_us, &mut None).expect("promote");
            let dyn_permit = outcome.dynamic_use_permit().unwrap().clone();
            let edge_ip = std::net::Ipv4Addr::from(dyn_permit.address());
            let core_vip = std::net::Ipv4Addr::from(boreas_pki::expected_vip(L_CORE_ID, 1, boreas_pki::NodeRole::Core).unwrap());
            let access = edge_prov.initial_access().clone();

            let holder = outcome.edge_renew_state.take().unwrap();
            let business = handoff_session(&mut outcome, &mut uf, now_us, &mut None).expect("edge handoff");

            // Spawn Edge OS-stack traffic simulator on nested thread with `edge_os_tun` and lease IP hint:
            std::thread::spawn(move || {
                run_edge_host_traffic(edge_os_tun, core_vip, hint_rx);
            });
            hint_tx.send(edge_ip).unwrap();

            let store_for_save = holder.client_store.fork().unwrap();
            let store_for_clear = holder.client_store.fork().unwrap();
            let cur_binding = holder.active_client.binding().unwrap();
            let rstore = bl::RenewStore {
                mirror: Some(boreas_tunnel::v4_address_client::Durable {
                    binding: cur_binding,
                    phase: boreas_tunnel::v4_address_client::Phase::Active,
                }),
                persist_external: Box::new(move |img| {
                    let bytes = crate::config::v4::address_owner::encode_durable(img).map_err(|_| "enc".to_owned())?;
                    store_for_save.write_raw_atomic_public("address-client-image", &bytes).map_err(|e| format!("{e:?}"))
                }),
                clear_external: Box::new(move || {
                    store_for_clear.remove_raw_public("address-client-image").map_err(|e| format!("{e:?}"))
                }),
            };
            let rctx = bl::EdgeRenewContext {
                core: holder.core,
                directory: edge_prov.dynamic_context().unwrap().directory().clone(),
                identity: edge_prov.dynamic_context().unwrap().identity().clone(),
                device_ed_der: holder.device_ed_der,
                device_pq_der: holder.device_pq_der,
                renew_before_us: 5_000_000,
                active_client: holder.active_client,
            };
            let local_id = boreas_tunnel::PeerIdentity::policy_bound(
                L_NET, outcome.grant.device_id(), outcome.grant.identity_generation(),
                boreas_crypto::NodeRole::Edge, edge_prov.policy(),
            ).unwrap();
            let peer_identity = business.attachment_evidence().unwrap().peer().identity();
            let edge_hub = bl::TunView::direct(edge_pump_tun);
            let spec = bl::SessionLoopSpec {
                is_edge: true, is_dynamic: true,
                destination: core_vip, local_src_ip: edge_ip, remote_dst_ip: core_vip,
                local_identity: local_id, peer_identity,
                peer_spki: outcome.peer_spki_der.clone().unwrap(),
                pq_pem: edge_prov.local_private_key_pem().to_vec(),
                acl: bl::build_acl(edge_ip, core_vip, &[51820], &[]).unwrap(),
                grant: outcome.grant.clone(), access,
                trusted_until_us: outcome.trusted_until_us,
                initial_expires_us: dyn_permit.validity().1,
                max_duration: Some(Duration::from_millis(8000)),
                business_address_ref: business.attachment_evidence().unwrap().address().address_ref.as_bytes(),
                epoch: outcome.started,
                relay: None,
                mtu: 1400,
            };
            let r = bl::run_session_loop(
                business, edge_hub, spec, Some(rctx), Some(rstore),
                None, None, None, None,
            );
            let final_image = store.load_client_slot().unwrap();
            outcome.retire().unwrap();
            (r, edge_ip, final_image.map(|d| d.binding.epoch))
        });

        // Core runs on the main thread (`pool_rt` stays on this thread):
        let (tcp, _) = listener.accept().unwrap();
        let server_transport: boreas_tunnel::v4_transport::TransportSession =
            boreas_tunnel::v4_transport::DirectIngress::new()
                .accept(tcp, Instant::now() + Duration::from_secs(10))
                .unwrap();
        let core_inner = std::thread::scope(|s2| {
            let acc_t = s2.spawn(|| acceptor.accept(server_transport, now_us).unwrap());
            acc_t.join().unwrap()
        });
        let core_ex = core_hello(core_inner, &core_cfg, match &core_cfg.body { Body::Core(c) => c, _ => unreachable!() }, &core_prov, now_us, Instant::now() + Duration::from_secs(10)).unwrap();
        let sr0 = StateRoot::derive_under(&root.0.join("c-state"), &core_cfg).unwrap();
        fs::create_dir_all(&sr0.path).unwrap();
        fs::set_permissions(&sr0.path, fs::Permissions::from_mode(0o700)).unwrap();
        let sr = StateRoot { path: sr0.path, base: root.0.join("c-state") };
        let store = DurableStore::open(&sr).unwrap();
        let mut uf = now_us;
        let mut outcome = attach_core(
            core_ex, &core_cfg,
            match &core_cfg.body { Body::Core(c) => c, _ => unreachable!() },
            &core_prov, V4Transport::Direct, keepalive, &store, &mut uf,
            Some(&pool_rt), Some(&gate),
        ).expect("core attach_core");
        let edge_ip = std::net::Ipv4Addr::from(outcome.dynamic_use_permit().unwrap().address());
        let core_vip = std::net::Ipv4Addr::from(boreas_pki::expected_vip(L_CORE_ID, 1, boreas_pki::NodeRole::Core).unwrap());
        let access = core_prov.initial_access().clone();
        let business = handoff_session(&mut outcome, &mut uf, now_us, &mut None).expect("core handoff");

        std::thread::spawn(move || {
            run_core_host_traffic(core_os_tun, edge_ip, core_vip, ());
        });
        let local_id = boreas_tunnel::PeerIdentity::policy_bound(
            L_NET, boreas_pki::node_id(L_CORE_ID, 1, boreas_pki::NodeRole::Core).unwrap(),
            L_CORE_GEN, boreas_crypto::NodeRole::Core, core_prov.policy(),
        ).unwrap();
        let peer_identity = business.attachment_evidence().unwrap().peer().identity();
        let hub = bl::TunView::direct(core_pump_tun);
        let spec = bl::SessionLoopSpec {
            is_edge: false, is_dynamic: true,
            destination: edge_ip, local_src_ip: core_vip, remote_dst_ip: edge_ip,
            local_identity: local_id, peer_identity,
            peer_spki: outcome.peer_spki_der.clone().unwrap(),
            pq_pem: core_prov.local_private_key_pem().to_vec(),
            acl: bl::build_acl(core_vip, edge_ip, &[51820], &[]).unwrap(),
            grant: outcome.grant.clone(), access: access.clone(),
            trusted_until_us: outcome.trusted_until_us,
            initial_expires_us: now_us + 15_000_000,
            max_duration: Some(Duration::from_millis(8000)),
                        business_address_ref: business.attachment_evidence().unwrap().address().address_ref.as_bytes(),
                epoch: outcome.started,
                relay: None,
                mtu: 1400,
            };
        let mut pool_h = TestCorePool {
            pool: &pool_rt, gate: &gate,
            directory: pool_rt.directory_ref().clone(),
            identity: pool_rt.bundle_ref().identity().clone(),
            access,
        };
        let core_r = bl::run_session_loop(
            business, hub, spec, None, None,
            Some(&mut pool_h), None, None, None,
        );
        outcome.retire().unwrap();

        let (edge_r, edge_ip2, final_epoch) = edge_handle.join().unwrap();
        eprintln!("EDGE result: {:?}", edge_r);
        eprintln!("CORE result: {:?}", core_r);
        assert_eq!(edge_ip, edge_ip2);
        assert!(edge_r.is_ok(), "edge loop should exit cleanly: {:?}", edge_r);
        assert!(core_r.is_ok(), "core loop should exit cleanly: {:?}", core_r);
        assert!(final_epoch.unwrap_or(0) >= 2, "lease must have been renewed (epoch >= 2), got {:?}", final_epoch);
        assert!(HOST_STATS.allowed_to_core.load(std::sync::atomic::Ordering::Acquire) > 0, "E2E forward Edge->Core failed");
        assert!(HOST_STATS.allowed_from_core.load(std::sync::atomic::Ordering::Acquire) > 0, "E2E reverse Core->Edge failed");
        assert_eq!(HOST_STATS.forbidden_to_core.load(std::sync::atomic::Ordering::Acquire), 0, "forbidden packets leaked to Core!");
        assert_eq!(HOST_STATS.forbidden_from_core.load(std::sync::atomic::Ordering::Acquire), 0, "forbidden packets leaked to Edge!");
    });
}

struct HostStats {
    allowed_to_core: std::sync::atomic::AtomicUsize,
    allowed_from_core: std::sync::atomic::AtomicUsize,
    forbidden_to_core: std::sync::atomic::AtomicUsize,
    forbidden_from_core: std::sync::atomic::AtomicUsize,
}
static HOST_STATS: HostStats = HostStats {
    allowed_to_core: std::sync::atomic::AtomicUsize::new(0),
    allowed_from_core: std::sync::atomic::AtomicUsize::new(0),
    forbidden_to_core: std::sync::atomic::AtomicUsize::new(0),
    forbidden_from_core: std::sync::atomic::AtomicUsize::new(0),
};


fn run_edge_host_traffic(tun: boreas_tun::VirtualTun, core_vip: std::net::Ipv4Addr, hint_rx: std::sync::mpsc::Receiver<std::net::Ipv4Addr>) {
    use boreas_tun::PacketIo;
    // Learn our lease IP from the first IP we see arriving on TUN? No: we know allowed src must be our lease IP;
    // host learns lease IP from traffic from Core: poll Core packets, extract src? Core sends from core_vip to edge_lease_ip -> dst is edge_lease_ip!
    let start = std::time::Instant::now();
    let mut edge_lease_ip: Option<std::net::Ipv4Addr> = None;
    while start.elapsed() < std::time::Duration::from_millis(8800) {
        while let Ok(Some(pkt)) = tun.read_packet() {
            if let Ok(info) = boreas_tun::inspect_packet(&pkt)
                && let std::net::IpAddr::V4(dst) = info.destination
                && dst != core_vip
            {
                edge_lease_ip = Some(dst);
                // Check if it's an allowed reverse packet (sport 51820 -> dport 51820):
                if pkt.len() >= 28 && u16::from_be_bytes([pkt[20], pkt[21]]) == 51820 && u16::from_be_bytes([pkt[22], pkt[23]]) == 51820 {
                    HOST_STATS.allowed_from_core.fetch_add(1, std::sync::atomic::Ordering::Release);
                } else if pkt.len() >= 28 && u16::from_be_bytes([pkt[22], pkt[23]]) == 9999 {
                    HOST_STATS.forbidden_from_core.fetch_add(1, std::sync::atomic::Ordering::Release);
                }
            }
        }
        if let Some(lip) = edge_lease_ip {
            // Send allowed packet from Edge lease IP port 51820 -> Core VIP port 51820:
            let p1 = make_udp_packet(lip, core_vip, 51820, 51820, b"hello-core-e2e");
            let _ = tun.write_packet(&p1);
            // Send forbidden packet from Edge lease IP port 9999 -> Core VIP port 9999 (not in ACL [51820]):
            let p2 = make_udp_packet(lip, core_vip, 9999, 9999, b"forbidden-packet");
            let _ = tun.write_packet(&p2);
        } else if let Ok(lip) = hint_rx.try_recv() {
            edge_lease_ip = Some(lip);
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    drop(hint_rx);
}


fn run_core_host_traffic(tun: boreas_tun::VirtualTun, edge_ip: std::net::Ipv4Addr, core_vip: std::net::Ipv4Addr, _unused: ()) {
    use boreas_tun::PacketIo;
    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_millis(8800) {
        while let Ok(Some(pkt)) = tun.read_packet() {
            if boreas_tun::inspect_packet(&pkt).is_ok() && pkt.len() >= 28 {
                let sport = u16::from_be_bytes([pkt[20], pkt[21]]);
                let dport = u16::from_be_bytes([pkt[22], pkt[23]]);
                if sport == 51820 && dport == 51820 {
                    HOST_STATS.allowed_to_core.fetch_add(1, std::sync::atomic::Ordering::Release);
                    let reply = make_udp_packet(core_vip, edge_ip, 51820, 51820, b"reply-from-core");
                    let _ = tun.write_packet(&reply);
                }
                if dport == 9999 || sport == 9999 {
                    HOST_STATS.forbidden_to_core.fetch_add(1, std::sync::atomic::Ordering::Release);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn full_native_start_core_cold_boots_offline_state_and_binds_listener() {
    use crate::config::v4::control_provision::provision_to_dir;
    if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).is_err() {
        return;
    }
    // Child mode: run the real production `native::start` directly (blocks serving).
    if std::env::var_os("BOREAS_CORE_COLD_BOOT_CHILD").is_some() {
        let path = std::env::var("BOREAS_CORE_COLD_BOOT_CONFIG").unwrap();
        let r = super::super::start(&path);
        panic!("core exited unexpectedly: {r:?}");
    }

    // Parent mode: spawn an isolated child process, wait for real listener bind, kill+reap it.
    let base = safe_test_base_dir("core-cold");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
    let free_port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let cfg_dir = base.join("cfg");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Compute derived StateRoot path under `base` without creating state yet:
    let tmp_state = base.join("tmp-state");
    fs::create_dir_all(&tmp_state).unwrap();
    fs::set_permissions(&tmp_state, fs::Permissions::from_mode(0o700)).unwrap();
    let (tmp_core_toml, _) = provision_to_dir(&cfg_dir.join("tmp"), &tmp_state, free_port, 300).unwrap();
    let tmp_cfg = crate::config::v4::load::load(&tmp_core_toml).unwrap().config;
    let sr = StateRoot::derive_under(&base, &tmp_cfg).unwrap();
    crate::config::v4::control_provision::ensure_0700_chain(&sr.path).unwrap();

    let (core_toml_path, _edge) = provision_to_dir(&cfg_dir, &sr.path, free_port, 300).unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut child = std::process::Command::new(exe)
        .arg("--exact")
        .arg("config::v4::run::native::tests::dynamic_live::full_native_start_core_cold_boots_offline_state_and_binds_listener")
        .arg("--nocapture")
        .env("BOREAS_CORE_COLD_BOOT_CHILD", "1")
        .env("BOREAS_CORE_COLD_BOOT_CONFIG", &core_toml_path)
        .env("BOREAS_TEST_STATE_BASE", &base)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn isolated cold-boot child");

    // Poll for up to 10s for the listener to accept TCP connections (or child to exit early with error):
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut bound = false;
    let mut child_err = String::new();
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            if let Some(mut stderr) = child.stderr.take() {
                use std::io::Read;
                let _ = stderr.read_to_string(&mut child_err);
            }
            panic!("cold-boot child exited early ({status}): {child_err}");
        }
        if let Ok(stream) = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], free_port)),
            Duration::from_millis(200),
        ) {
            drop(stream);
            bound = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&base);
    assert!(bound, "Core must complete open_core with offline-pinned state and bind its listener");
}

#[test]
fn address_lease_release_quarantines_server_row_and_clears_client_active() {
    use crate::config::v4::address_owner::ServerSession;
    use crate::config::v4::dynamic_runtime::{DynamicAddressCurrentState, with_dynamic_address_transaction};
    use boreas_pki::v4_lease::LeaseState;

    if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).is_err() {
        return;
    }
    let b = build_bundle();
    let now_us = trusted_now_us().unwrap();
    let root = TempRoot::new("lease-release");
    let core_state = root.0.join("core-pool");
    fs::DirBuilder::new().mode(0o700).create(&core_state).unwrap();
    fs::set_permissions(&core_state, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = current_uid();
    let log = boreas_pki::v4_revocation_log::RevocationLog::create(
        &core_state.join("revoke.log"), uid, L_NET, L_CORE_ID, L_CORE_GEN, b"rel-test",
    ).unwrap();
    let index = boreas_pki::v4_revoke_fence::FenceIndex::new(L_NET).unwrap();
    let mut cp = boreas_pki::v4_address_store::LocalCheckpoint::create(
        &core_state.join("pin.checkpoint"), uid,
    ).unwrap();
    use boreas_pki::v4_address_store::Checkpoint;
    let target_head = boreas_pki::v4_address_store::Head { sequence: 1, digest: [0x33; 32] };
    cp.compare_advance(None, target_head).unwrap();
    let gate = DiskGate {
        log: std::sync::Mutex::new(log),
        index: std::sync::Mutex::new(index),
        checkpoint: std::sync::Mutex::new(cp),
        expected_head: target_head,
    };
    let pool_rt = open_pool_runtime(&b, &core_state, now_us, &gate);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let edge_cfg = config_from_multi(&edge_toml(&b, port, true));
    let core_cfg = config_from_multi(&core_toml(&b, port, true));
    let core_prov = match crate::config::v4::material::Material::from_config(&core_cfg)
        .unwrap().provision(now_us).unwrap()
    {
        crate::config::v4::material::ProvisionedMaterial::Core(c) => c,
        _ => panic!("expected core"),
    };
    let acceptor = core_prov.core_acceptor().unwrap();
    let keepalive = boreas_tunnel::ws::WsKeepaliveInterval::new(1).unwrap();
    let root_e = root.0.clone();

    thread::scope(|s| {
        let eh = s.spawn(move || {
            // Reuse the existing real production promote helper on a real EdgeAttachSession:
            let edge_prov = match crate::config::v4::material::Material::from_config(&edge_cfg)
                .unwrap().provision(now_us).unwrap()
            {
                crate::config::v4::material::ProvisionedMaterial::Edge(e) => e,
                _ => panic!("expected edge"),
            };
            let edge_client = edge_prov.edge_client().unwrap();
            let client_transport = boreas_tunnel::v4_transport::dial_direct(
                &boreas_tunnel::v4_transport::SystemDialer,
                std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                Instant::now() + Duration::from_secs(10),
            ).unwrap();
            let edge_inner = edge_client.connect(client_transport, now_us).unwrap();
            let (edge_ex, core_hop) = edge_hello(edge_inner, &edge_cfg, &edge_prov).unwrap();
            let sr0 = StateRoot::derive_under(&root_e.join("rel-e"), &edge_cfg).unwrap();
            fs::create_dir_all(&sr0.path).unwrap();
            fs::set_permissions(&sr0.path, fs::Permissions::from_mode(0o700)).unwrap();
            let sr = StateRoot { path: sr0.path, base: root_e.join("rel-e") };
            let store = DurableStore::open(&sr).unwrap();
            let mut uf = now_us;
            let mut outcome = attach_edge(
                edge_ex, core_hop, &edge_cfg,
                match &edge_cfg.body { Body::Edge(e) => e, _ => unreachable!() },
                &edge_prov, V4Transport::Direct, keepalive, &store, &mut uf,
            ).expect("edge attach_edge");
            let core_op = edge_prov.verify_core_operational(&outcome.core_hop.clone().unwrap(), now_us).unwrap();
            promote_dynamic_edge_session(&mut outcome, &edge_cfg, &edge_prov, &core_op, &store, &mut uf, now_us, &mut None).unwrap();

            let holder = outcome.edge_renew_state.take().unwrap();
            let active_client = holder.active_client.clone();
            let binding = active_client.binding().unwrap();
            let access = edge_prov.initial_access().clone();
            let grant = outcome.grant.clone();
            let identity = edge_prov.dynamic_context().unwrap().identity().clone();
            let (ed_der, pq_der) = (holder.device_ed_der.clone(), holder.device_pq_der.clone());
            (edge_ip_of(binding.address), active_client, access, grant, identity, core_op, ed_der, pq_der, binding)
        });

        let (tcp, _) = listener.accept().unwrap();
        let server_transport = boreas_tunnel::v4_transport::DirectIngress::new()
            .accept(tcp, Instant::now() + Duration::from_secs(10)).unwrap();
        let core_inner = std::thread::scope(|s2| s2.spawn(|| acceptor.accept(server_transport, now_us).unwrap()).join().unwrap());
        let core_ex = core_hello(core_inner, &core_cfg, match &core_cfg.body { Body::Core(c) => c, _ => unreachable!() }, &core_prov, now_us, Instant::now() + Duration::from_secs(10)).unwrap();
        let sr0 = StateRoot::derive_under(&root.0.join("rel-c"), &core_cfg).unwrap();
        fs::create_dir_all(&sr0.path).unwrap();
        fs::set_permissions(&sr0.path, fs::Permissions::from_mode(0o700)).unwrap();
        let sr = StateRoot { path: sr0.path, base: root.0.join("rel-c") };
        let store = DurableStore::open(&sr).unwrap();
        let mut uf = now_us;
        let mut core_outcome = attach_core(
            core_ex, &core_cfg,
            match &core_cfg.body { Body::Core(c) => c, _ => unreachable!() },
            &core_prov, V4Transport::Direct, keepalive, &store, &mut uf,
            Some(&pool_rt), Some(&gate),
        ).expect("core attach_core");
        // Complete bilateral ATTACH close + handoff on Core so Edge's `promote_dynamic_edge_session` FIN handshake completes cleanly:
        let core_biz = handoff_session(&mut core_outcome, &mut uf, now_us, &mut None).expect("core handoff for release test");
        drop(core_biz);

        let (edge_ip, mut client, access, grant, identity, _core_op, _ed, _pq, binding) = eh.join().unwrap();
        assert_eq!(client.phase(), boreas_tunnel::v4_address_client::Phase::Active);

        // Issue Release on the real active client state machine:
        let now_rel = trusted_now_us().unwrap();
        let rel_msg = client.release(&access, &grant, now_rel).unwrap();
        assert_eq!(client.phase(), boreas_tunnel::v4_address_client::Phase::Releasing);

        // Server processes Release through pool owner under gate:
        let principal = boreas_pki::v4_revoke_fence::Principal::Device {
            id: grant.device_id(), generation: grant.identity_generation(),
        };
        let slot = pool_rt.snapshot_slot.clone();
        let current_rc = std::rc::Rc::new(std::cell::RefCell::new(
            DynamicAddressCurrentState::new(&pool_rt.pool, slot.clone(), pool_rt.core.core_id(), pool_rt.core.identity_generation()).unwrap(),
        ));
        let pool_dir = &pool_rt.directory;
        let pool_fence = &pool_rt.fence;
        let pool_ref = &pool_rt.pool;
        let pool_core = &pool_rt.core;
        let ed_ref = pool_rt.ed_der.as_slice();
        let pq_ref = pool_rt.pq_der.as_slice();
        let reply_opt = with_dynamic_address_transaction(&gate, &slot, &principal, grant.session_id().as_bytes(), grant.access_epoch(), trusted_now_us().unwrap(), || {
            let deps = crate::config::v4::address_owner::ServerDeps {
                directory: pool_dir, fence: pool_fence, pool: pool_ref, core: pool_core,
                ed_der: ed_ref, pq_der: pq_ref, current: &current_rc,
            };
            pool_rt.owner.lock().unwrap().drive_wire_message(
                &deps,
                ServerSession { access: &access, attachment: &grant, identity: &identity },
                rel_msg,
                trusted_now_us().unwrap(),
            )
        }).unwrap().unwrap();
        let reply = boreas_proto::v4::address::Message::decode(&reply_opt.unwrap()[2..]).unwrap();
        client.release_result(&reply, &access, &grant, trusted_now_us().unwrap()).unwrap();
        assert_eq!(client.phase(), boreas_tunnel::v4_address_client::Phase::Idle);
        assert!(client.binding().is_none());

        // Server row must be Quarantined and NOT Free (not reusable without cleanup):
        let st = pool_rt.owner.lock().unwrap().lease_state_of(
            boreas_pki::v4_lease::LeaseAddress::new(edge_ip).unwrap(),
        ).unwrap();
        assert!(matches!(st, LeaseState::Quarantined { .. }), "expected Quarantined, got {st:?}");
        assert_eq!(binding.address, edge_ip.octets());
    });
}

fn edge_ip_of(b: [u8; 4]) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from(b)
}

/// Real end-to-end two-namespace test with production `native::start` Core and Edge,
/// kernel TUN interfaces, signed RouteGrant routing and UDP echo over PQ E2E.
/// Enabled only by `BOREAS_FULL_NETNS_TEST=1` (CI `linux-system.yml` sudo step).
#[test]
fn two_netns_full_processes_forward_udp_over_kernel_tun() {
    use std::process::{Command, Stdio};

    // Child modes (invoked inside separate `nsenter` network namespaces):
    if let Ok(path) = std::env::var("BOREAS_NN_CHILD_CORE") {
        let r = super::super::start(&path);
        panic!("Core process exited unexpectedly: {r:?}");
    }
    if let Ok(path) = std::env::var("BOREAS_NN_CHILD_EDGE") {
        let r = super::super::start(&path);
        // Edge `native::start` returns Ok summary when business loop stops or link closes.
        if r.0 != 0 {
            panic!("EDGE native::start failed: {r:?}");
        }
        return;
    }

    if std::env::var_os("BOREAS_FULL_NETNS_TEST").is_none() {
        return;
    }

    // Outer isolation netns so veth pair never touches host interfaces:
    if std::env::var_os("BOREAS_NN_OUTER_DONE").is_none() {
        let exe = std::env::current_exe().unwrap();
        let status = Command::new("unshare")
            .args(["--net", "--mount", "--fork", "sh", "-c"])
            .arg("mount --make-rprivate / && mount -t sysfs sysfs /sys && ip link set lo up && exec \"$@\"")
            .arg("sh")
            .arg(&exe)
            .args(["--exact", "config::v4::run::native::tests::dynamic_live::two_netns_full_processes_forward_udp_over_kernel_tun", "--nocapture"])
            .env("BOREAS_FULL_NETNS_TEST", "1")
            .env("BOREAS_NN_OUTER_DONE", "1")
            .status()
            .expect("unshare outer netns");
        assert!(status.success(), "outer netns test failed: {status}");
        return;
    }

    // Build helper to run commands and assert success:
    let sh_ok = |cmd: &str| {
        let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
        assert!(out.status.success(), "cmd failed: {cmd}\nstderr={}", String::from_utf8_lossy(&out.stderr));
    };

    // Spawn two netns keepers (sleep 60) and bring up their loopbacks.
    // Each keeper owns a private *mount* namespace too and mounts a fresh
    // sysfs inside it *after* entering its own network namespace. A plain
    // `unshare --net` keeper would inherit the outer mount namespace, whose
    // sysfs was mounted for the outer netns; `LinuxTunDevice::create` then
    // fails writing `/sys/class/net/<tun>/mtu` with ENOENT because sysfs
    // stays pinned to the outer netns and has no entry for a TUN created in
    // the nested Core/Edge netns. Children are launched with
    // `nsenter --net --mount` so they share the keeper's mount namespace
    // and see the per-netns sysfs (the pattern `netns_daemon_smoke.sh`
    // uses: setns into the netns, then `unshare --mount` + remount sysfs).
    let mount_sysfs_sleep = "mount --make-rprivate / && mount -t sysfs sysfs /sys && exec sleep 60";
    let mut core_ns = Command::new("unshare")
        .args(["--net", "--mount", "--fork", "sh", "-c", mount_sysfs_sleep])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let mut edge_ns = Command::new("unshare")
        .args(["--net", "--mount", "--fork", "sh", "-c", mount_sysfs_sleep])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    thread::sleep(Duration::from_millis(300));
    let core_pid = core_ns.id();
    let edge_pid = edge_ns.id();

    sh_ok("ip link add veth-core type veth peer name veth-edge");
    sh_ok(&format!("ip link set veth-core netns {core_pid}"));
    sh_ok(&format!("ip link set veth-edge netns {edge_pid}"));
    let ns_run = |pid: u32, cmd: &str| -> String {
        let out = Command::new("nsenter")
            .args(["--target", &pid.to_string(), "--net", "--mount", "--", "sh", "-c", cmd])
            .output().unwrap();
        assert!(out.status.success(), "nsenter({pid}) failed: {cmd}\n{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    ns_run(core_pid, "ip addr add 10.200.1.1/24 dev veth-core && ip link set veth-core up && ip link set lo up");
    ns_run(edge_pid, "ip addr add 10.200.1.2/24 dev veth-edge && ip link set veth-edge up && ip link set lo up");

    let base = safe_test_base_dir("nn-e2e");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();

    let core_base = base.join("core-base");
    let edge_base = base.join("edge-base");
    fs::create_dir_all(&core_base).unwrap();
    fs::create_dir_all(&edge_base).unwrap();
    fs::set_permissions(&core_base, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&edge_base, fs::Permissions::from_mode(0o700)).unwrap();

    // Compute Core's derived state root inside `core_base` before offline pin writes:
    let port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let scratch = base.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    let (tmp_core, _) = crate::config::v4::control_provision::provision_to_dir(&base.join("tmp-cfg"), &scratch, port, 300).unwrap();
    let tmp_cfg = crate::config::v4::load::load(&tmp_core).unwrap().config;
    let core_sr = StateRoot::derive_under(&core_base, &tmp_cfg).unwrap();
    let _ = fs::remove_dir_all(&core_sr.path);
    crate::config::v4::control_provision::ensure_0700_chain(&core_sr.path).unwrap();

    let cfg_out = base.join("final-cfg");
    fs::create_dir_all(&cfg_out).unwrap();
    fs::set_permissions(&cfg_out, fs::Permissions::from_mode(0o700)).unwrap();
    let (core_cfg_path, edge_cfg_path) = crate::config::v4::control_provision::provision_to_dir(
        &cfg_out, &core_sr.path, port, 300,
    ).unwrap();

    // Rewrite Core `listen` to 10.200.1.1:port and Edge `endpoint` to 10.200.1.1:port:
    let ct = fs::read_to_string(&core_cfg_path).unwrap();
    let mut ct_new = String::new();
    for line in ct.lines() {
        if line.starts_with("address = \"") {
            ct_new.push_str(&format!("address = \"10.200.1.1:{port}\"\n"));
        } else if line.starts_with("advertise = \"") {
            ct_new.push_str(&format!("advertise = \"direct://10.200.1.1:{port}\"\n"));
        } else {
            ct_new.push_str(line);
            ct_new.push('\n');
        }
    }
    fs::write(&core_cfg_path, &ct_new).unwrap();

    let et = fs::read_to_string(&edge_cfg_path).unwrap();
    let mut et_new = String::new();
    for line in et.lines() {
        if line.starts_with("endpoint = ") {
            et_new.push_str(&format!("endpoint = \"direct://10.200.1.1:{port}\"\n"));
        } else {
            et_new.push_str(line);
            et_new.push('\n');
        }
    }
    fs::write(&edge_cfg_path, &et_new).unwrap();

    // Start Core process inside core netns:
    let exe = std::env::current_exe().unwrap();
    let test_exact = "config::v4::run::native::tests::dynamic_live::two_netns_full_processes_forward_udp_over_kernel_tun";
    let mut core_child = Command::new("nsenter")
        .args(["--target", &core_pid.to_string(), "--net", "--mount", "--", "env",
               &format!("BOREAS_NN_CHILD_CORE={}", core_cfg_path.display()),
               &format!("BOREAS_TEST_STATE_BASE={}", core_base.display()),
               "BOREAS_BUSINESS_TEST_DURATION_SECS=60",
               exe.to_str().unwrap(), "--exact", test_exact, "--nocapture"])
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    thread::sleep(Duration::from_secs(2));
    if core_child.try_wait().unwrap().is_some() {
        let mut core_err = String::new();
        if let Some(mut s) = core_child.stderr.take() { use std::io::Read; let _ = s.read_to_string(&mut core_err); }
        let mut core_out = String::new();
        if let Some(mut s) = core_child.stdout.take() { use std::io::Read; let _ = s.read_to_string(&mut core_out); }
        panic!("Core process died before Edge connected;\nCore stdout:\n{core_out}\nCore stderr:\n{core_err}");
    }

    // Start Edge process inside edge netns (Edge will install TUN, lease IP and routes and run E2E BUSINESS pump):
    let mut edge_child = Command::new("nsenter")
        .args(["--target", &edge_pid.to_string(), "--net", "--mount", "--", "env",
               &format!("BOREAS_NN_CHILD_EDGE={}", edge_cfg_path.display()),
               &format!("BOREAS_TEST_STATE_BASE={}", edge_base.display()),
               "BOREAS_BUSINESS_TEST_DURATION_SECS=60",
               exe.to_str().unwrap(), "--exact", test_exact, "--nocapture"])
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    // Wait for Edge TUN interface and lease address to appear (poll `ip -4 -o addr` inside edge netns):
    let mut lease_ip: Option<String> = None;
    let find_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < find_deadline {
        let out = ns_exec_out(edge_pid, "ip -4 -o address show scope global");
        for line in out.lines() {
            // Skip veth-edge's 10.200.1.2 address; TUN address is in 10.20.50.0/26 pool:
            if line.contains("10.20.50.")
                && let Some(inet) = line.split_whitespace().nth(3)
            {
                lease_ip = Some(inet.split('/').next().unwrap().to_string());
            }
        }
        if let Some(ip) = lease_ip.as_deref() {
            // Confirm the authorized route to the Core overlay is installed on
            // the same device that owns the lease address. Production names
            // interfaces `boreas%d`, not `tun*`.
            let routes = ns_exec_out(edge_pid, "ip -4 -o route show 10.20.0.0/16");
            let lease_if = out
                .lines()
                .find(|line| line.contains(ip))
                .and_then(|line| line.split_whitespace().nth(1));
            if lease_if.is_some_and(|ifname| {
                routes.lines().any(|line| {
                    line.split_whitespace().any(|field| field == ifname)
                })
            }) {
                break;
            }
        }
        if let Some(st) = edge_child.try_wait().unwrap() {
            let mut se = String::new();
            if let Some(mut s) = edge_child.stderr.take() { use std::io::Read; let _ = s.read_to_string(&mut se); }
            let mut so = String::new();
            if let Some(mut s) = edge_child.stdout.take() { use std::io::Read; let _ = s.read_to_string(&mut so); }
            let core_status = core_child.try_wait().unwrap();
            if core_status.is_none() {
                let _ = core_child.kill();
                let _ = core_child.wait();
            }
            let mut core_err = String::new();
            if let Some(mut s) = core_child.stderr.take() { use std::io::Read; let _ = s.read_to_string(&mut core_err); }
            let mut core_out = String::new();
            if let Some(mut s) = core_child.stdout.take() { use std::io::Read; let _ = s.read_to_string(&mut core_out); }
            let edge_addrs = ns_exec_out(edge_pid, "ip -4 -o address show scope global");
            let edge_routes = ns_exec_out(edge_pid, "ip -4 route show table all");
            let core_addrs = ns_exec_out(core_pid, "ip -4 -o address show scope global");
            let core_routes = ns_exec_out(core_pid, "ip -4 route show table all");
            panic!("Edge process exited before TUN route appeared ({st});\nEdge stdout:\n{so}\nEdge stderr:\n{se}\nEdge addresses:\n{edge_addrs}\nEdge routes:\n{edge_routes}\nCore status before diagnostic cleanup: {core_status:?}\nCore stdout:\n{core_out}\nCore stderr:\n{core_err}\nCore addresses:\n{core_addrs}\nCore routes:\n{core_routes}");
        }
        thread::sleep(Duration::from_millis(200));
    }
    let lease_ip = lease_ip.expect("Edge TUN lease IP (10.20.50.x) must be installed on kernel TUN");
    // Keep production Core and Edge sessions alive until the UDP assertion
    // has completed. A generous timeout guards against hung CI jobs without
    // ending either peer before the packets are sent.
    if let Some(status) = edge_child.try_wait().unwrap() {
        let _ = core_child.kill();
        let _ = core_child.wait();
        panic!("Edge exited after route installation but before UDP assertion: {status}");
    }
    if let Some(status) = core_child.try_wait().unwrap() {
        let _ = edge_child.kill();
        let _ = edge_child.wait();
        panic!("Core exited after route installation but before UDP assertion: {status}");
    }

    // Start a UDP echo server on Core's TUN VIP 10.20.1.1:51820 inside Core's netns:
    let echo_script = "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('10.20.1.1',51820))\ns.settimeout(10)\nimport sys\ntry:\n    while True:\n        d,a=s.recvfrom(2048)\n        s.sendto(b'ECHO:'+d,a)\nexcept Exception as e:\n    sys.exit(0)\n";
    let echo_handle = Command::new("nsenter")
        .args(["--target", &core_pid.to_string(), "--net", "--mount", "--", "python3", "-c", echo_script])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn();

    thread::sleep(Duration::from_millis(500));

    // Send UDP datagrams from Edge's lease IP to Core VIP 10.20.1.1:51820 inside Edge's netns and read echo replies:
    let client_script = format!(
        "import socket,sys\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('{}',51820))\ns.settimeout(8)\nok=0\nfor i in range(5):\n    try:\n        s.sendto(('ping-%d'%i).encode(),('10.20.1.1',51820))\n        d,_=s.recvfrom(2048)\n        if d.startswith(b'ECHO:'):\n            ok+=1\n    except Exception as e:\n        sys.stderr.write(str(e)+'\\n')\nprint('ECHO_OK='+str(ok))\nsys.exit(0 if ok>=3 else 1)\n",
        lease_ip
    );
    let client_out = Command::new("nsenter")
        .args(["--target", &edge_pid.to_string(), "--net", "--mount", "--", "python3", "-c", &client_script])
        .output().unwrap();

    let _ = edge_child.kill();
    let _ = edge_child.wait();
    let _ = core_child.kill();
    let _ = core_child.wait();
    let mut core_out_log = String::new();
    if let Some(mut s) = core_child.stdout.take() { use std::io::Read; let _ = s.read_to_string(&mut core_out_log); }
    let mut edge_out_log = String::new();
    if let Some(mut s) = edge_child.stdout.take() { use std::io::Read; let _ = s.read_to_string(&mut edge_out_log); }
    let _ = edge_ns.kill();
    let _ = edge_ns.wait();
    let _ = core_ns.kill();
    let _ = core_ns.wait();

    let stdout = String::from_utf8_lossy(&client_out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&client_out.stderr).into_owned();
    assert!(client_out.status.success() && stdout.contains("ECHO_OK=") && !stdout.contains("ECHO_OK=0"),
        "UDP E2E echo over real kernel TUN failed!\nstatus={}\nstdout={}\nstderr={}\nlease_ip={lease_ip}\nCore stdout:\n{core_out_log}\nEdge stdout:\n{edge_out_log}",
        client_out.status, stdout, stderr);
    let _ = echo_handle;
    let _ = fs::remove_dir_all(&base);
}

fn ns_exec_out(pid: u32, cmd: &str) -> String {
    let out = std::process::Command::new("nsenter")
        .args(["--target", &pid.to_string(), "--net", "--mount", "--", "sh", "-c", cmd])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn safe_test_base_dir(tag: &str) -> PathBuf {
    let pid = std::process::id();
    for root in [PathBuf::from("/var/lib"), std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/root"))] {
        let cand = root.join(format!("boreas-test-{tag}-{pid}"));
        if fs::create_dir_all(&cand).is_ok() {
            let _ = fs::set_permissions(&cand, fs::Permissions::from_mode(0o700));
            return cand;
        }
    }
    panic!("no safe test base dir writable");
}


#[test]
fn business_freshness_probe_reads_disk_log_and_live_fence_index() {
    let now_us = trusted_now_us().unwrap();
    let root = TempRoot::new("business-freshness-revoke");
    let dir = root.0.join("owner");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let log = boreas_pki::v4_revocation_log::RevocationLog::create(
        &dir.join("revoke.log"), current_uid(), L_NET, L_CORE_ID, L_CORE_GEN, b"freshness-probe",
    ).unwrap();
    let principal = boreas_pki::v4_revoke_fence::Principal::Device {
        id: L_DEVICE_ID, generation: L_DEVICE_GEN,
    };
    let session = [0x6a; 16];
    let mut index = boreas_pki::v4_revoke_fence::FenceIndex::new(L_NET).unwrap();
    assert!(crate::config::v4::business_live::core_revocation_current(
        &index, &log, &principal, session, INITIAL_ACCESS_EPOCH,
    ));
    use boreas_proto::v4_revocation::{Body, EventBody, Operation, Statement, Subject};
    let revoke = Statement {
        net_id: L_NET,
        issuer_core: L_CORE_ID,
        issuer_key_id: vec![0x18; 16],
        issuer_generation: 1,
        issuer_authorization_epoch: 1,
        subject: Subject::Device { device_id: L_DEVICE_ID, identity_generation: L_DEVICE_GEN },
        seq: 1,
        not_before: now_us.saturating_sub(1_000_000),
        expires: now_us.saturating_add(3_600_000_000),
        previous_object_hash: None,
        body: Body::Event(EventBody {
            event_id: [0x6b; 16], operation: Operation::RevokeAccess,
            identity_generation: L_DEVICE_GEN,
            revoked_access_epoch: Some(INITIAL_ACCESS_EPOCH),
            previous_authorization_hash: None, reason: 0, session_subject_hash: None,
        }),
    };
    index.apply([0x6c; 32], &revoke).unwrap();
    assert!(!crate::config::v4::business_live::core_revocation_current(
        &index, &log, &principal, session, INITIAL_ACCESS_EPOCH,
    ));
}

/// Each admitted device owns its replay counter: one device's epoch neither
/// blocks another device nor lets that other device replay its own.
#[test]
fn admitted_edges_have_independent_attach_replay_counters() {
    let base = safe_test_base_dir("attach-epochs");
    let store = DurableStore::open(&StateRoot { path: base.clone(), base: base.clone() }).unwrap();
    let a = AdmittedAttachCommit::record_name(0x0011, 1);
    let b = AdmittedAttachCommit::record_name(0x0022, 1);
    assert_ne!(a, b);
    assert_ne!(a, AdmittedAttachCommit::record_name(0x0011, 2));
    store.commit_dynamic_grant(DYNAMIC_ATTACH_STATE, [9; 16], 100, b"named").unwrap();
    store.commit_dynamic_grant(&a, [1; 16], 50, b"a").unwrap();
    store.commit_dynamic_grant(&b, [2; 16], 1, b"b").unwrap();
    assert_eq!(store.read_dynamic_attach_epoch(&a).unwrap(), Some(50));
    assert_eq!(store.read_dynamic_attach_epoch(&b).unwrap(), Some(1));
    assert_eq!(store.read_dynamic_attach_epoch(DYNAMIC_ATTACH_STATE).unwrap(), Some(100));
    // Exact retry is idempotent; an equal or older epoch is a replay.
    store.commit_dynamic_grant(&a, [1; 16], 50, b"a").unwrap();
    assert!(store.commit_dynamic_grant(&a, [3; 16], 50, b"a").is_err());
    assert!(store.commit_dynamic_grant(&b, [4; 16], 1, b"b").is_err());
    store.commit_dynamic_grant(&b, [5; 16], 2, b"b").unwrap();
    drop(store);
    let _ = fs::remove_dir_all(&base);
}

/// One production Core serving two dynamic Edges at once on a single shared
/// kernel TUN: Edge -> Core, Edge A <-> Edge B through the Core relay, and an
/// Edge restart while the other Edge keeps working. Enabled only by
/// `BOREAS_FULL_NETNS_TEST=1` (root, netns, /dev/net/tun).
/// Kills and reaps every registered child when dropped, including on panic,
/// so a failed netns test never leaves Core/Edge processes behind.
struct ChildGuard(std::sync::Mutex<Vec<std::process::Child>>);
impl ChildGuard {
    fn keep(&self, child: std::process::Child) -> u32 {
        let pid = child.id();
        self.0.lock().unwrap().push(child);
        pid
    }
    fn kill(&self, pid: u32) {
        let mut children = self.0.lock().unwrap();
        if let Some(index) = children.iter().position(|c| c.id() == pid) {
            let mut child = children.swap_remove(index);
            let _ = child.kill();
            let _ = child.wait();
        }
    }
    fn exited(&self, pid: u32) -> Option<std::process::ExitStatus> {
        let mut children = self.0.lock().unwrap();
        children.iter_mut().find(|c| c.id() == pid).and_then(|c| c.try_wait().unwrap())
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let children = self.0.get_mut().map(std::mem::take).unwrap_or_default();
        for mut child in children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn multi_edge_shared_tun_and_peer_forwarding() {
    use std::process::{Command, Stdio};
    const TEST: &str = "config::v4::run::native::tests::dynamic_live::multi_edge_shared_tun_and_peer_forwarding";

    if let Ok(path) = std::env::var("BOREAS_NN_CHILD_CORE") {
        let r = super::super::start(&path);
        panic!("Core process exited unexpectedly: {r:?}");
    }
    if let Ok(path) = std::env::var("BOREAS_NN_CHILD_EDGE") {
        let r = super::super::start(&path);
        if r.0 != 0 {
            panic!("EDGE native::start failed: {r:?}");
        }
        return;
    }
    // `admit-edge` as its own process, against the live Core's state root.
    if let (Ok(core), Ok(record)) = (std::env::var("BOREAS_NN_ADMIT_CORE"), std::env::var("BOREAS_NN_ADMIT_RECORD")) {
        let r = crate::config::v4::edge_admission::run(&[core, record]);
        assert_eq!(r.0, 0, "admit-edge failed: {r:?}");
        return;
    }
    if std::env::var_os("BOREAS_FULL_NETNS_TEST").is_none() {
        return;
    }
    if std::env::var_os("BOREAS_NN_OUTER_DONE").is_none() {
        let exe = std::env::current_exe().unwrap();
        let status = Command::new("unshare")
            .args(["--net", "--mount", "--fork", "sh", "-c"])
            .arg("mount --make-rprivate / && mount -t sysfs sysfs /sys && ip link set lo up && exec \"$@\"")
            .arg("sh")
            .arg(&exe)
            .args(["--exact", TEST, "--nocapture"])
            .env("BOREAS_FULL_NETNS_TEST", "1")
            .env("BOREAS_NN_OUTER_DONE", "1")
            .status()
            .expect("unshare outer netns");
        assert!(status.success(), "outer netns test failed: {status}");
        return;
    }

    let sh_ok = |cmd: &str| {
        let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
        assert!(out.status.success(), "cmd failed: {cmd}\nstderr={}", String::from_utf8_lossy(&out.stderr));
    };
    let ns_run = |pid: u32, cmd: &str| -> String {
        let out = Command::new("nsenter")
            .args(["--target", &pid.to_string(), "--net", "--mount", "--", "sh", "-c", cmd])
            .output()
            .unwrap();
        assert!(out.status.success(), "nsenter({pid}) failed: {cmd}\n{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let guard = ChildGuard(std::sync::Mutex::new(Vec::new()));
    let keeper = || {
        guard.keep(
            Command::new("unshare")
                .args(["--net", "--mount", "--fork", "sh", "-c", "mount --make-rprivate / && mount -t sysfs sysfs /sys && exec sleep 300"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let (core_pid, a_pid, b_pid) = (keeper(), keeper(), keeper());
    thread::sleep(Duration::from_millis(300));

    // Core netns bridges both Edge links: Core 10.200.1.1, A .2, B .3.
    sh_ok("ip link add va-c type veth peer name va-e");
    sh_ok("ip link add vb-c type veth peer name vb-e");
    sh_ok(&format!("ip link set va-c netns {core_pid}"));
    sh_ok(&format!("ip link set vb-c netns {core_pid}"));
    sh_ok(&format!("ip link set va-e netns {a_pid}"));
    sh_ok(&format!("ip link set vb-e netns {b_pid}"));
    ns_run(core_pid, "ip link set lo up && ip link add br0 type bridge && ip addr add 10.200.1.1/24 dev br0 && ip link set br0 up && ip link set va-c master br0 && ip link set vb-c master br0 && ip link set va-c up && ip link set vb-c up");
    ns_run(a_pid, "ip link set lo up && ip addr add 10.200.1.2/24 dev va-e && ip link set va-e up");
    ns_run(b_pid, "ip link set lo up && ip addr add 10.200.1.3/24 dev vb-e && ip link set vb-e up");

    let base = safe_test_base_dir("nn-multi");
    let _ = fs::remove_dir_all(&base);
    let private_dir = |p: &Path| {
        fs::create_dir_all(p).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
    };
    private_dir(&base);
    let (core_base, a_base, b_base, scratch) =
        (base.join("core-base"), base.join("a-base"), base.join("b-base"), base.join("scratch"));
    for dir in [&core_base, &a_base, &b_base, &scratch] {
        private_dir(dir);
    }
    let port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let (tmp_core, _) = crate::config::v4::control_provision::provision_to_dir(&base.join("tmp-cfg"), &scratch, port, 300).unwrap();
    let tmp_cfg = crate::config::v4::load::load(&tmp_core).unwrap().config;
    let core_sr = StateRoot::derive_under(&core_base, &tmp_cfg).unwrap();
    let _ = fs::remove_dir_all(&core_sr.path);
    crate::config::v4::control_provision::ensure_0700_chain(&core_sr.path).unwrap();
    let cfg_out = base.join("final-cfg");
    private_dir(&cfg_out);
    let (core_cfg_path, a_cfg_path) =
        crate::config::v4::control_provision::provision_to_dir(&cfg_out, &core_sr.path, port, 300).unwrap();
    let rewrite = |path: &Path, core: bool| {
        let text = fs::read_to_string(path).unwrap();
        let mut out = String::new();
        for line in text.lines() {
            if core && line.starts_with("address = \"") {
                out.push_str(&format!("address = \"10.200.1.1:{port}\"\n"));
            } else if core && line.starts_with("advertise = \"") {
                out.push_str(&format!("advertise = \"direct://10.200.1.1:{port}\"\n"));
            } else if line.starts_with("allowed-udp-ports")
                || line.starts_with("route-grant")
                || line.starts_with("renew-before-seconds")
            {
                // Defaults only: any overlay traffic, and the overlay route
                // authorized by the signed network policy.
            } else if !core && line.starts_with("endpoint = ") {
                out.push_str(&format!("endpoint = \"direct://10.200.1.1:{port}\"\n"));
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        fs::write(path, out).unwrap();
    };
    rewrite(&core_cfg_path, true);
    rewrite(&a_cfg_path, false);
    let a_full_path = a_cfg_path;
    let a_cfg_path = cfg_out.join("edge-a-minimal.toml");
    let minimized = crate::config::v4::provision_edge_cli::run_minimize(&[
        a_full_path.display().to_string(),
        a_cfg_path.display().to_string(),
    ]);
    assert_eq!(minimized.0, 0, "minimize-edge failed: {minimized:?}");
    // Second Edge from the same offline root, issued after the Core exists.
    let b_cfg_path = crate::config::v4::provision_edge_cli::issue_dynamic_edge(
        &crate::config::v4::provision_edge_cli::IssueEdgeArgs {
            core_toml: core_cfg_path.clone(),
            out_dir: cfg_out.join("issued"),
            signing_dir: cfg_out.clone(),
            root_keys_dir: None,
            ia_keys_dir: None,
            device_id: 0x0011,
            device_label: None,
            static_reserve_ip: None,
            validity_hours: 1,
            lease_ttl_seconds: None,
            udp_ports: Vec::new(),
            full_materials: false,
            force: false,
        },
    )
    .expect("issue second dynamic edge");
    rewrite(&b_cfg_path, false);
    for path in [&a_cfg_path, &b_cfg_path] {
        let text = fs::read_to_string(path).unwrap();
        for section in ["[hop]", "[business]", "route-grant", "device-ed25519-private"] {
            assert!(!text.contains(section), "minimal Edge document shows {section}");
        }
    }

    let exe = std::env::current_exe().unwrap();
    let spawn = |pid: u32, var: &str, cfg: &Path, state: &Path| -> u32 {
        guard.keep(Command::new("nsenter")
            .args(["--target", &pid.to_string(), "--net", "--mount", "--", "env",
                   &format!("{var}={}", cfg.display()),
                   &format!("BOREAS_TEST_STATE_BASE={}", state.display()),
                   "BOREAS_BUSINESS_TEST_DURATION_SECS=90",
                   exe.to_str().unwrap(), "--exact", TEST, "--nocapture"])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap())
    };
    let lease_of = |pid: u32| -> Option<String> {
        let out = ns_exec_out(pid, "ip -4 -o address show scope global");
        let lease = out.lines().find(|l| l.contains("10.20.50.")).and_then(|l| l.split_whitespace().nth(3))?;
        let lease = lease.split('/').next()?.to_owned();
        let routes = ns_exec_out(pid, "ip -4 -o route show 10.20.0.0/16");
        (!routes.trim().is_empty()).then_some(lease)
    };
    let wait_lease = |pid: u32, child: u32, who: &str| -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Some(lease) = lease_of(pid) {
                return lease;
            }
            if let Some(status) = guard.exited(child) {
                panic!("{who} exited before its lease appeared: {status}");
            }
            thread::sleep(Duration::from_millis(200));
        }
        let addrs = ns_exec_out(pid, "ip -4 -o address show");
        let routes = ns_exec_out(pid, "ip -4 route show table all");
        let socks = ns_exec_out(pid, "ss -tnp 2>/dev/null || true");
        panic!("{who} lease never appeared (alive={})\naddrs:\n{addrs}\nroutes:\n{routes}\nsockets:\n{socks}", guard.exited(child).is_none());
    };
    let udp_echo = |pid: u32, ip: &str| {
        let script = format!(
            "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('{ip}',51820))\ns.settimeout(60)\ntry:\n    while True:\n        d,a=s.recvfrom(4096)\n        s.sendto(b'ECHO:'+d,a)\nexcept Exception:\n    pass\n"
        );
        guard.keep(Command::new("nsenter")
            .args(["--target", &pid.to_string(), "--net", "--mount", "--", "python3", "-c", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap())
    };
    // Returns how many of `count` datagrams came back echoed.
    let ping = |pid: u32, src: &str, dst: &str, count: u32| -> u32 {
        let script = format!(
            "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('{src}',0))\ns.settimeout(2)\nok=0\nfor i in range({count}):\n    try:\n        s.sendto(('p-%d'%i).encode(),('{dst}',51820))\n        d,_=s.recvfrom(4096)\n        ok+=d==('ECHO:p-%d'%i).encode()\n    except Exception:\n        pass\nprint(ok)\n"
        );
        let out = Command::new("nsenter")
            .args(["--target", &pid.to_string(), "--net", "--mount", "--", "python3", "-c", &script])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
    };

    let core_child = spawn(core_pid, "BOREAS_NN_CHILD_CORE", &core_cfg_path, &core_base);
    thread::sleep(Duration::from_secs(2));
    assert!(guard.exited(core_child).is_none(), "Core died before Edges connected");
    // Edge B is admitted while the Core is already running: no restart.
    let admitted = Command::new(&exe)
        .args(["--exact", TEST, "--nocapture"])
        .env("BOREAS_NN_ADMIT_CORE", &core_cfg_path)
        .env("BOREAS_NN_ADMIT_RECORD", crate::config::v4::provision_edge_cli::admission_path(&b_cfg_path))
        .env("BOREAS_TEST_STATE_BASE", &core_base)
        .status()
        .unwrap();
    assert!(admitted.success(), "admit-edge against a running Core failed");
    let a_child = spawn(a_pid, "BOREAS_NN_CHILD_EDGE", &a_cfg_path, &a_base);
    let b_child = spawn(b_pid, "BOREAS_NN_CHILD_EDGE", &b_cfg_path, &b_base);
    let a_ip = wait_lease(a_pid, a_child, "Edge A");
    let b_ip = wait_lease(b_pid, b_child, "Edge B");
    assert_ne!(a_ip, b_ip, "two live Edges never share an address");

    udp_echo(core_pid, "10.20.1.1");
    udp_echo(b_pid, &b_ip);
    thread::sleep(Duration::from_millis(500));

    let mut failures = Vec::new();
    let a_core = ping(a_pid, &a_ip, "10.20.1.1", 5);
    let b_core = ping(b_pid, &b_ip, "10.20.1.1", 5);
    let a_b = ping(a_pid, &a_ip, &b_ip, 20);
    let icmp = Command::new("nsenter")
        .args(["--target", &a_pid.to_string(), "--net", "--mount", "--", "ping", "-c", "3", "-W", "2", &b_ip])
        .output()
        .unwrap();
    if !icmp.status.success() { failures.push("A->B ICMP".into()); }
    udp_echo(a_pid, &a_ip);
    thread::sleep(Duration::from_millis(300));
    let b_a = ping(b_pid, &b_ip, &a_ip, 20);
    if b_a < 18 { failures.push(format!("B->A {b_a}/20")); }
    if a_core < 4 { failures.push(format!("A->Core {a_core}/5")); }
    if b_core < 4 { failures.push(format!("B->Core {b_core}/5")); }
    if a_b < 18 { failures.push(format!("A->B {a_b}/20")); }
    let core_tuns = ns_exec_out(core_pid, "ip -o link show").lines().filter(|l| l.contains(": boreas")).count();
    if core_tuns != 1 { failures.push(format!("Core has {core_tuns} boreas TUNs, want 1")); }

    // Restart Edge A; Edge B and the Core keep running.
    guard.kill(a_child);
    thread::sleep(Duration::from_secs(2));
    if guard.exited(core_child).is_some() { failures.push("Core exited when Edge A left".into()); }
    let b_alone = ping(b_pid, &b_ip, "10.20.1.1", 5);
    if b_alone < 4 { failures.push(format!("B->Core after A left {b_alone}/5")); }
    let a_child = spawn(a_pid, "BOREAS_NN_CHILD_EDGE", &a_cfg_path, &a_base);
    let a_ip2 = wait_lease(a_pid, a_child, "restarted Edge A");
    thread::sleep(Duration::from_millis(300));
    let a_b2 = ping(a_pid, &a_ip2, &b_ip, 20);
    if a_b2 < 18 { failures.push(format!("restarted A->B {a_b2}/20")); }
    let core_tuns = ns_exec_out(core_pid, "ip -o link show").lines().filter(|l| l.contains(": boreas")).count();
    if core_tuns != 1 { failures.push(format!("after restart Core has {core_tuns} boreas TUNs")); }

    // Restart the Core. Neither Edge process is touched: both must notice,
    // authenticate from scratch and carry traffic again on their own.
    guard.kill(core_child);
    thread::sleep(Duration::from_secs(1));
    let core_child = spawn(core_pid, "BOREAS_NN_CHILD_CORE", &core_cfg_path, &core_base);
    let recovered = |pid: u32| -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Some(ip) = lease_of(pid)
                && ping(pid, &ip, "10.20.1.1", 2) == 2
            {
                return Some(ip);
            }
            thread::sleep(Duration::from_millis(300));
        }
        None
    };
    // The old socket stays bound to the VIP that vanished with the old TUN.
    thread::sleep(Duration::from_secs(1));
    udp_echo(core_pid, "10.20.1.1");
    let (a_ip3, b_ip3) = (recovered(a_pid), recovered(b_pid));
    if guard.exited(core_child).is_some() { failures.push("restarted Core exited".into()); }
    if guard.exited(a_child).is_some() || guard.exited(b_child).is_some() {
        failures.push("an Edge exited when the Core restarted".into());
    }
    match (&a_ip3, &b_ip3) {
        (Some(a), Some(b)) => {
            udp_echo(b_pid, b);
            thread::sleep(Duration::from_millis(300));
            let again = ping(a_pid, a, b, 20);
            if again < 18 { failures.push(format!("A->B after Core restart {again}/20")); }
        }
        _ => failures.push(format!("no recovery after Core restart: A={a_ip3:?} B={b_ip3:?}")),
    }

    drop(guard);
    let _ = fs::remove_dir_all(&base);
    assert!(failures.is_empty(), "multi-Edge forwarding failed: {failures:?} (A={a_ip} A'={a_ip2} B={b_ip})");
}
