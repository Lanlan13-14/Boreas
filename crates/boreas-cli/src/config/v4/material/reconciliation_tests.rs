use super::*;
use boreas_pki::{
    management::MANAGEMENT_SCHEMA_VERSION,
    node_directory::signing::sign_membership_offline,
    root_authorization::{Purpose, RootAuthorizationCandidate, Scope},
};
use boreas_proto::{
    messages::{SignedObject, SignerRole, SignerSignatures},
    network_policy::NetworkPolicyCandidate,
    node_directory::{Member, Membership},
    objects::{self, ManagementObject, NodeIdentity, SubjectIdentity},
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{KeyType, PKey, Private},
    sign::Signer,
    x509::{X509, X509NameBuilder},
};

const NET: [u8; 16] = [0x71; 16];
fn pair(seed: u8) -> (PKey<Private>, PKey<Private>) {
    (
        PKey::generate_ed25519().unwrap(),
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap(),
    )
}
fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(key)
        .unwrap()
        .sign_oneshot_to_vec(message)
        .unwrap()
}
fn cert(key: &PKey<Private>) -> Vec<u8> {
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "core").unwrap();
    let name = name.build();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    // The fixture only reads the public key; its certificate chain is verified
    // separately by AuthorizedTrustAnchor in actual provisioning.
    let signer = PKey::generate_ed25519().unwrap();
    builder.sign(&signer, MessageDigest::null()).unwrap();
    builder.build().to_pem().unwrap()
}
struct Fixture {
    pin: NetworkRootPin,
    policy: VerifiedNetworkContext,
    core: ExpectedCoreHop,
    local: LocalIdentity,
    input: ReconciliationBytes,
}
impl Fixture {
    fn new() -> Self {
        let root = pair(1);
        let ia = pair(2);
        let node = pair(3);
        let pin = NetworkRootPin::provisioned(
            NET,
            root.0.public_key_to_der().unwrap(),
            MldsaParameterSet::Mldsa65,
            root.1.public_key_to_der().unwrap(),
        )
        .unwrap();
        let policy_body = NetworkPolicyCandidate {
            net_id: NET,
            root_key_fingerprint: pin.fingerprint().unwrap(),
            overlay_base: [10, 20, 0, 0],
            version: 1,
            seq: 1,
            issued_at: 100,
            expires: 10_000,
        };
        let policy_tbs = policy_body.encode_tbs().unwrap();
        let msg = NetworkPolicyCandidate::signature_input(&policy_tbs).unwrap();
        let policy = verify_network_policy(
            &policy_tbs,
            &sign(&root.0, &msg),
            &sign(&root.1, &msg),
            &pin,
            NET,
            100,
        )
        .unwrap()
        .require_default_runtime()
        .unwrap();
        let candidate = RootAuthorizationCandidate {
            net_id: NET,
            issuer_key_id: vec![2],
            issuer_generation: 1,
            purpose: Purpose::Identity,
            ed25519_public_key_der: ia.0.public_key_to_der().unwrap(),
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa_public_key_der: ia.1.public_key_to_der().unwrap(),
            scope: Scope::Identity {
                roles: vec![boreas_pki::NodeRole::Core],
                home_cores: vec![1],
            },
            not_before: 100,
            expires: 500,
            chain_depth: 1,
            may_delegate: false,
        };
        let identity_authority = candidate.encode_candidate().unwrap();
        let mut auth_input = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
        auth_input.extend_from_slice(&identity_authority);
        let identity_authority_ed25519 = sign(&root.0, &auth_input).try_into().unwrap();
        let identity_authority_mldsa65 = Box::new(sign(&root.1, &auth_input).try_into().unwrap());
        let body = ObjectBody::NodeIdentity(NodeIdentity {
            net_id: NET,
            node_id: 1,
            home_core_id: 1,
            vip: [10, 20, 1, 1],
            vip6: [0; 16],
            role: NodeRole::Core,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            identity_pub_mldsa: node.1.raw_public_key().unwrap(),
            identity_pub_ed25519: node.0.raw_public_key().unwrap().try_into().unwrap(),
            identity_generation: 1,
            not_before: 100,
            expires: 900,
            scope: Vec::new(),
        });
        let object = ManagementObject {
            net_id: NET,
            issuer_key_id: vec![2],
            issuer_generation: 1,
            subject_identity: SubjectIdentity::Node(1),
            seq: 1,
            issued_at: 100,
            expires: 900,
            extensions: Vec::new(),
            body,
        };
        let tbs = objects::encode_tbs(&object).unwrap();
        let identity_hash = openssl::sha::sha256(&tbs);
        let msg =
            objects::signature_input(&tbs, object.body.object_type(), MANAGEMENT_SCHEMA_VERSION)
                .unwrap();
        let identity = SignedObject {
            object_type: object.body.object_type(),
            raw_tbs: tbs,
            signers: vec![SignerSignatures {
                role: SignerRole::Primary,
                ed25519: sign(&ia.0, &msg).try_into().unwrap(),
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa: sign(&ia.1, &msg),
            }],
        }
        .encode()
        .unwrap();
        let membership_body = Membership {
            net: NET,
            root: policy.root_key_fingerprint(),
            policy: policy.policy_digest(),
            seq: 1,
            issued: 100,
            expires: 800,
            members: vec![Member {
                core: 1,
                identity_generation: 1,
                identity_hash,
            }],
        };
        let membership = sign_membership_offline(
            &membership_body,
            &pin,
            &policy,
            &root.0.private_key_to_der().unwrap(),
            &root.1.private_key_to_der().unwrap(),
            100,
        )
        .unwrap();
        Self {
            pin,
            policy,
            core: ExpectedCoreHop::new(1, 1).unwrap(),
            local: LocalIdentity {
                certificate_pem: cert(&node.1),
                private_key_pem: node.1.private_key_to_pem_pkcs8().unwrap(),
                operational_ed25519_private_pem: None,
                device_ed25519_private_pem: None,
                device_mldsa65_private_pem: None,
            },
            input: ReconciliationBytes {
                membership,
                identity,
                identity_authority,
                identity_authority_ed25519,
                identity_authority_mldsa65,
            },
        }
    }
    fn verify(&self, now: u64) -> Result<ProvisionedReconciliation, MaterialError> {
        self.input
            .verify(&self.pin, &self.policy, self.core, &self.local, now)
    }
}

#[test]
fn verifies_real_identity_membership_and_fails_closed() {
    let mut f = Fixture::new();
    let proof = f.verify(150).unwrap();
    assert!(proof.membership().permits(1, 1, proof.identity_hash()));
    assert_eq!(proof.identity_hash(), proof.identity().object_id());
    assert!(f.verify(500).is_err()); // identity authority expired
    f.input.membership[0] ^= 1;
    assert!(f.verify(150).is_err());
}

#[test]
fn rejects_wrong_identity_generation_key_and_signature() {
    let mut f = Fixture::new();
    assert!(
        f.input
            .verify(
                &f.pin,
                &f.policy,
                ExpectedCoreHop::new(1, 2).unwrap(),
                &f.local,
                150
            )
            .is_err()
    );
    f.local.private_key_pem = pair(8).1.private_key_to_pem_pkcs8().unwrap();
    assert!(f.verify(150).is_err());
    let mut f = Fixture::new();
    f.input.identity_authority_ed25519[0] ^= 1;
    assert!(f.verify(150).is_err());
    let mut f = Fixture::new();
    let last = f.input.identity.len() - 1;
    f.input.identity[last] ^= 1;
    assert!(f.verify(150).is_err());
}

#[test]
fn optional_set_is_complete_and_bounded() {
    let mut hop = Table::new();
    assert!(ReconciliationBytes::parse_optional(&hop).unwrap().is_none());
    hop.insert("membership".into(), Value::String("AA==".into()));
    assert!(matches!(
        ReconciliationBytes::parse_optional(&hop),
        Err(MaterialError::MissingHopField)
    ));
    for key in [
        "local-identity",
        "identity-authority",
        "identity-authority-ed25519",
        "identity-authority-mldsa65",
    ] {
        hop.insert(key.into(), Value::String("AA==".into()));
    }
    assert!(ReconciliationBytes::parse_optional(&hop).is_err());
}

#[test]
fn local_edge_proof_binds_both_root_signatures_certificate_and_expiry() {
    use boreas_pki::v4_edge_trust::{EdgeHopAuthority, SIGNING_DOMAIN};
    use openssl::sha::sha256;
    let root = pair(11);
    let pin = NetworkRootPin::provisioned(
        NET,
        root.0.public_key_to_der().unwrap(),
        MldsaParameterSet::Mldsa65,
        root.1.public_key_to_der().unwrap(),
    )
    .unwrap();
    let p = NetworkPolicyCandidate {
        net_id: NET,
        root_key_fingerprint: pin.fingerprint().unwrap(),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: 1,
        issued_at: 100,
        expires: 10_000,
    };
    let raw = p.encode_tbs().unwrap();
    let message = NetworkPolicyCandidate::signature_input(&raw).unwrap();
    let policy = verify_network_policy(
        &raw,
        &sign(&root.0, &message),
        &sign(&root.1, &message),
        &pin,
        NET,
        100,
    )
    .unwrap()
    .require_default_runtime()
    .unwrap();
    let key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[15; 32]).unwrap();
    let local = LocalIdentity {
        certificate_pem: cert(&key),
        private_key_pem: vec![],
        operational_ed25519_private_pem: None,
        device_ed25519_private_pem: None,
        device_mldsa65_private_pem: None,
    };
    let statement = NamedEdgeHopStatement {
        net_id: NET,
        device_id: 7,
        home_core_id: 1,
        identity_generation: 3,
        authority: EdgeHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: sha256(&key.public_key_to_der().unwrap()),
        network_policy_digest: policy.policy_digest(),
        not_before: 100,
        expires: 800,
    };
    let raw = statement.encode_tbs().unwrap();
    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(&raw);
    let edge = EdgeHopBytes {
        statement: raw.try_into().unwrap(),
        ed25519: sign(&root.0, &message).try_into().unwrap(),
        mldsa65: sign(&root.1, &message)
            .into_boxed_slice()
            .try_into()
            .unwrap(),
    };
    let expected = ExpectedNamedEdgeHop::new(7, 3).unwrap();
    let core = ExpectedCoreHop::new(1, 1).unwrap();
    let proof = verify_local_edge_hop(&edge, &local, &pin, &policy, expected, core, 100).unwrap();
    assert_eq!(proof.validity(), (100, 800));
    assert!(verify_local_edge_hop(&edge, &local, &pin, &policy, expected, core, 800).is_err());
    assert!(
        verify_local_edge_hop(
            &edge,
            &local,
            &pin,
            &policy,
            expected,
            ExpectedCoreHop::new(2, 1).unwrap(),
            100
        )
        .is_err()
    );
    let wrong_key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[16; 32]).unwrap();
    let wrong = LocalIdentity {
        certificate_pem: cert(&wrong_key),
        private_key_pem: vec![],
        operational_ed25519_private_pem: None,
        device_ed25519_private_pem: None,
        device_mldsa65_private_pem: None,
    };
    assert!(verify_local_edge_hop(&edge, &wrong, &pin, &policy, expected, core, 100).is_err());
    let mut tampered = edge.clone();
    tampered.ed25519[0] ^= 1;
    assert!(verify_local_edge_hop(&tampered, &local, &pin, &policy, expected, core, 100).is_err());
    let mut tampered = edge;
    tampered.mldsa65[0] ^= 1;
    assert!(verify_local_edge_hop(&tampered, &local, &pin, &policy, expected, core, 100).is_err());
}
