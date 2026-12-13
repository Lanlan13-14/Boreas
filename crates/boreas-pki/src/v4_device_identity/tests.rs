use super::*;
use crate::root_authorization::{self, NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope};
use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
use openssl::pkey::Private;

fn sign(key: &PKey<Private>, bytes: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(key)
        .unwrap()
        .sign_oneshot_to_vec(bytes)
        .unwrap()
}
fn pair(seed: u8) -> (PKey<Private>, PKey<Private>) {
    (
        PKey::generate_ed25519().unwrap(),
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap(),
    )
}
struct Fixture {
    root_ed: PKey<Private>,
    root_pq: PKey<Private>,
    pin: NetworkRootPin,
    ia_ed: PKey<Private>,
    ia_pq: PKey<Private>,
    device_ed: PKey<Private>,
    device_pq: PKey<Private>,
    grant: VerifiedIssuerAuthorization,
    policy: VerifiedNetworkContext,
    statement: wire::DeviceIdentity,
    expected: ExpectedDevice,
}
impl Fixture {
    fn new() -> Self {
        let net = [0x31; 16];
        let (root_ed, root_pq) = pair(1);
        let (ia_ed, ia_pq) = pair(2);
        let (device_ed, device_pq) = pair(3);
        let pin = NetworkRootPin::provisioned(
            net,
            root_ed.public_key_to_der().unwrap(),
            MldsaParameterSet::Mldsa65,
            root_pq.public_key_to_der().unwrap(),
        )
        .unwrap();
        let p = NetworkPolicyCandidate {
            net_id: net,
            root_key_fingerprint: pin.fingerprint().unwrap(),
            overlay_base: [10, 20, 0, 0],
            version: 1,
            seq: 1,
            issued_at: 100,
            expires: 1000,
        };
        let tbs = p.encode_tbs().unwrap();
        let msg = NetworkPolicyCandidate::signature_input(&tbs).unwrap();
        let policy = crate::verify_network_policy(
            &tbs,
            &sign(&root_ed, &msg),
            &sign(&root_pq, &msg),
            &pin,
            net,
            150,
        )
        .unwrap()
        .require_default_runtime()
        .unwrap();
        let candidate = RootAuthorizationCandidate {
            net_id: net,
            issuer_key_id: vec![3],
            issuer_generation: 7,
            purpose: Purpose::Identity,
            ed25519_public_key_der: ia_ed.public_key_to_der().unwrap(),
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa_public_key_der: ia_pq.public_key_to_der().unwrap(),
            scope: Scope::Identity {
                roles: vec![NodeRole::Edge],
                home_cores: vec![1],
            },
            not_before: 100,
            expires: 900,
            chain_depth: 1,
            may_delegate: false,
        };
        let tbs = candidate.encode_candidate().unwrap();
        let mut msg = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
        msg.extend_from_slice(&tbs);
        let grant = root_authorization::verify_raw(
            &tbs,
            &sign(&root_ed, &msg),
            &sign(&root_pq, &msg),
            &pin,
            net,
            150,
        )
        .unwrap();
        let statement = wire::DeviceIdentity {
            net_id: net,
            issuer_key_id: vec![3],
            issuer_generation: 7,
            issuer_authorization_epoch: 4,
            device_id: 2,
            identity_generation: 8,
            seq: 1,
            not_before: 120,
            expires: 800,
            previous_object_hash: None,
            home_core_id: 1,
            ed25519_pub: device_ed.raw_public_key().unwrap().try_into().unwrap(),
            mldsa_pub: device_pq.raw_public_key().unwrap(),
            policy_epoch: 5,
            scope: vec![1, 2, 3],
        };
        let expected = ExpectedDevice {
            device_id: 2,
            home_core_id: 1,
            identity_generation: 8,
            policy_epoch: 5,
            issuer_epoch: 4,
        };
        Self {
            root_ed,
            root_pq,
            pin,
            ia_ed,
            ia_pq,
            device_ed,
            device_pq,
            grant,
            policy,
            statement,
            expected,
        }
    }
    fn sign_statement(&self, s: &wire::DeviceIdentity) -> wire::Envelope {
        let tbs = s.encode().unwrap();
        let input = wire::signature_input(&tbs).unwrap();
        wire::Envelope {
            tbs,
            ed25519: sign(&self.ia_ed, &input),
            mldsa65: sign(&self.ia_pq, &input),
        }
    }
    fn verify(
        &self,
        raw: &[u8],
        expected: ExpectedDevice,
        now: u64,
    ) -> Result<VerifiedDeviceIdentity, Error> {
        verify(raw, &self.grant, &self.policy, expected, now)
    }
}
#[test]
fn stable_identity_tbs_golden_vectors() {
    // Fixed codec inputs, independent of the cryptographic fixture.
    let statement = wire::DeviceIdentity {
        net_id: [0x31; 16],
        issuer_key_id: vec![3],
        issuer_generation: 7,
        issuer_authorization_epoch: 4,
        device_id: 2,
        identity_generation: 8,
        seq: 1,
        not_before: 120,
        expires: 800,
        previous_object_hash: None,
        home_core_id: 1,
        ed25519_pub: [0x33; 32],
        mldsa_pub: vec![0x44; 1952],
        policy_epoch: 5,
        scope: vec![1, 2, 3],
    };
    let raw = statement.encode().unwrap();
    assert_eq!(raw, include_bytes!("vectors/device_identity_initial.cbor"));
    assert_eq!(wire::DeviceIdentity::decode(&raw).unwrap(), statement);
    let previous = [0x5a; 32];
    let mut chained = statement.clone();
    chained.previous_object_hash = Some(previous);
    chained.seq = 2;
    let raw = chained.encode().unwrap();
    assert_eq!(raw, include_bytes!("vectors/device_identity_chained.cbor"));
    assert_eq!(wire::DeviceIdentity::decode(&raw).unwrap(), chained);
    assert_ne!(wire::signature_input(&raw).unwrap(), wire::signature_input(&statement.encode().unwrap()).unwrap());
}

#[test]
fn identity_dual_signatures_local_binding_and_provisioning() {
    let f = Fixture::new();
    let raw = issue(
        &f.statement,
        &f.grant,
        &f.policy,
        f.expected,
        150,
        &f.ia_ed.private_key_to_der().unwrap(),
        &f.ia_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let verified = provision_local(
        &raw,
        &f.grant,
        &f.policy,
        f.expected,
        150,
        &f.device_ed.private_key_to_der().unwrap(),
        &f.device_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    assert_eq!(verified.statement(), &f.statement);
    assert_eq!(verified.raw(), raw);
    assert_eq!(verified.policy_digest(), f.policy.policy_digest());
    assert_eq!(verified.validity(), (120, 800));
    assert_eq!(
        verified.mldsa_spki_der().unwrap(),
        f.device_pq.public_key_to_der().unwrap()
    );
    verify_local_key_binding(
        &verified,
        &f.device_ed.private_key_to_der().unwrap(),
        &f.device_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let (other_ed, other_pq) = pair(4);
    assert!(
        provision_local(
            &raw,
            &f.grant,
            &f.policy,
            f.expected,
            150,
            &other_ed.private_key_to_der().unwrap(),
            &f.device_pq.private_key_to_der().unwrap()
        )
        .is_err()
    );
    assert!(
        verify_local_key_binding(
            &verified,
            &other_ed.private_key_to_der().unwrap(),
            &f.device_pq.private_key_to_der().unwrap()
        )
        .is_err()
    );
    assert!(
        verify_local_key_binding(
            &verified,
            &f.device_ed.private_key_to_der().unwrap(),
            &other_pq.private_key_to_der().unwrap()
        )
        .is_err()
    );
    assert!(
        issue(
            &f.statement,
            &f.grant,
            &f.policy,
            f.expected,
            150,
            &other_ed.private_key_to_der().unwrap(),
            &f.ia_pq.private_key_to_der().unwrap()
        )
        .is_err()
    );
    assert!(
        issue(
            &f.statement,
            &f.grant,
            &f.policy,
            f.expected,
            150,
            &f.ia_ed.private_key_to_der().unwrap(),
            &other_pq.private_key_to_der().unwrap()
        )
        .is_err()
    );
    let msg = b"caller-supplied protocol transcript";
    let ed = sign(&f.device_ed, msg);
    let pq = sign(&f.device_pq, msg);
    verified.verify_dual_signature(msg, &ed, &pq, 150).unwrap();
    assert!(verified.verify_dual_signature(msg, &ed, &pq, 800).is_err());
    assert!(
        verified
            .verify_dual_signature(b"other transcript", &ed, &pq, 150)
            .is_err()
    );
    assert!(
        verified
            .verify_dual_signature(msg, &sign(&other_ed, msg), &pq, 150)
            .is_err()
    );
    assert!(
        verified
            .verify_dual_signature(msg, &ed, &sign(&other_pq, msg), 150)
            .is_err()
    );
}

#[test]
fn reject_signature_swaps_tampering_and_cross_domain_replay() {
    let f = Fixture::new();
    let signed = f.sign_statement(&f.statement);
    let raw = signed.encode().unwrap();
    assert!(f.verify(&raw, f.expected, 150).is_ok());
    for which in 0..2 {
        let mut bad = signed.clone();
        if which == 0 {
            bad.ed25519[0] ^= 1;
        } else {
            bad.mldsa65[0] ^= 1;
        }
        assert!(f.verify(&bad.encode().unwrap(), f.expected, 150).is_err());
    }
    let (wrong_ed, wrong_pq) = pair(9);
    let input = wire::signature_input(&signed.tbs).unwrap();
    let mut bad = signed.clone();
    bad.ed25519 = sign(&wrong_ed, &input);
    assert!(f.verify(&bad.encode().unwrap(), f.expected, 150).is_err());
    let mut bad = signed.clone();
    bad.mldsa65 = sign(&wrong_pq, &input);
    assert!(f.verify(&bad.encode().unwrap(), f.expected, 150).is_err());
    let mut altered = f.statement.clone();
    altered.scope.push(8);
    let mut bad = signed.clone();
    bad.tbs = altered.encode().unwrap();
    assert!(f.verify(&bad.encode().unwrap(), f.expected, 150).is_err());
    let mut wrong_domain = b"BOREAS-NEXT-REVOKE\0".to_vec();
    wrong_domain.extend_from_slice(&input[wire::DOMAIN.len()..]);
    let mut bad = signed;
    bad.ed25519 = sign(&f.ia_ed, &wrong_domain);
    bad.mldsa65 = sign(&f.ia_pq, &wrong_domain);
    assert!(f.verify(&bad.encode().unwrap(), f.expected, 150).is_err());
}

#[test]
fn reject_context_generation_epoch_identity_scope_and_time() {
    let f = Fixture::new();
    let signed = f.sign_statement(&f.statement);
    let raw = signed.encode().unwrap();
    assert!(f.verify(&raw, f.expected, 120).is_ok());
    assert!(f.verify(&raw, f.expected, 119).is_err());
    assert!(f.verify(&raw, f.expected, 800).is_err());
    for (start, end) in [(99, 800), (120, 901)] {
        let mut s = f.statement.clone();
        s.not_before = start;
        s.expires = end;
        assert!(
            f.verify(&f.sign_statement(&s).encode().unwrap(), f.expected, 150)
                .is_err()
        );
    }
    for expected in [
        ExpectedDevice {
            device_id: 3,
            ..f.expected
        },
        ExpectedDevice {
            home_core_id: 2,
            ..f.expected
        },
        ExpectedDevice {
            identity_generation: 7,
            ..f.expected
        },
        ExpectedDevice {
            policy_epoch: 6,
            ..f.expected
        },
        ExpectedDevice {
            issuer_epoch: 5,
            ..f.expected
        },
    ] {
        assert!(f.verify(&raw, expected, 150).is_err());
    }
    for change in 0..5 {
        let mut s = f.statement.clone();
        match change {
            0 => s.net_id[0] ^= 1,
            1 => s.issuer_key_id = vec![4],
            2 => s.issuer_generation += 1,
            3 => s.home_core_id = 2,
            _ => s.issuer_authorization_epoch += 1,
        }
        let expected = if change == 3 {
            ExpectedDevice {
                home_core_id: 2,
                ..f.expected
            }
        } else {
            f.expected
        };
        let raw = f.sign_statement(&s).encode().unwrap();
        assert!(f.verify(&raw, expected, 150).is_err());
    }
}

#[test]
fn canonical_bounded_parser_rejects_alternates_and_extensions() {
    let f = Fixture::new();
    let signed = f.sign_statement(&f.statement);
    let tbs = signed.tbs.clone();
    assert_eq!(wire::DeviceIdentity::decode(&tbs).unwrap(), f.statement);
    let mut trailing = tbs.clone();
    trailing.push(0);
    assert!(wire::DeviceIdentity::decode(&trailing).is_err());
    let mut nonminimal = tbs.clone();
    nonminimal.splice(0..1, [0xb8, 12]);
    assert!(wire::DeviceIdentity::decode(&nonminimal).is_err());
    let mut indefinite = tbs.clone();
    indefinite[0] = 0xbf;
    assert!(wire::DeviceIdentity::decode(&indefinite).is_err());
    let mut unknown_ext = tbs.clone();
    *unknown_ext.last_mut().unwrap() = 0x81;
    unknown_ext.push(0);
    assert!(wire::DeviceIdentity::decode(&unknown_ext).is_err());
    let mut duplicate = tbs.clone();
    duplicate.push(0);
    duplicate.push(0);
    duplicate[0] += 1;
    assert!(wire::DeviceIdentity::decode(&duplicate).is_err());
    assert!(wire::DeviceIdentity::decode(&vec![0; wire::MAX_TBS + 1]).is_err());
    let mut raw = signed.encode().unwrap();
    raw.push(0);
    assert!(wire::Envelope::decode(&raw).is_err());
    assert!(wire::Envelope::decode(&vec![0; wire::MAX_ENVELOPE + 1]).is_err());
    let mut invalid = f.statement.clone();
    invalid.scope = vec![1; 1025];
    assert!(invalid.encode().is_err());
    invalid = f.statement.clone();
    invalid.mldsa_pub.pop();
    assert!(invalid.encode().is_err());
}

#[test]
fn root_delegation_must_verify_and_authorize_identity_edge_and_home_core() {
    let f = Fixture::new();
    let net = f.statement.net_id;
    let (root_ed, root_pq) = pair(20);
    let pin = NetworkRootPin::provisioned(
        net,
        root_ed.public_key_to_der().unwrap(),
        MldsaParameterSet::Mldsa65,
        root_pq.public_key_to_der().unwrap(),
    )
    .unwrap();
    let candidate = RootAuthorizationCandidate {
        net_id: net,
        issuer_key_id: vec![3],
        issuer_generation: 7,
        purpose: Purpose::Identity,
        ed25519_public_key_der: f.ia_ed.public_key_to_der().unwrap(),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: f.ia_pq.public_key_to_der().unwrap(),
        scope: Scope::Identity {
            roles: vec![NodeRole::Edge],
            home_cores: vec![1],
        },
        not_before: 100,
        expires: 900,
        chain_depth: 1,
        may_delegate: false,
    };
    let tbs = candidate.encode_candidate().unwrap();
    let mut input = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
    input.extend_from_slice(&tbs);
    let sig_ed = sign(&root_ed, &input);
    let sig_pq = sign(&root_pq, &input);
    let mut corrupt = sig_ed.clone();
    corrupt[0] ^= 1;
    assert!(root_authorization::verify_raw(&tbs, &corrupt, &sig_pq, &pin, net, 150).is_err());
    let mut corrupt = sig_pq.clone();
    corrupt[0] ^= 1;
    assert!(root_authorization::verify_raw(&tbs, &sig_ed, &corrupt, &pin, net, 150).is_err());
    let foreign = root_authorization::verify_raw(&tbs, &sig_ed, &sig_pq, &pin, net, 150).unwrap();
    let raw = f.sign_statement(&f.statement).encode().unwrap();
    assert!(verify(&raw, &foreign, &f.policy, f.expected, 150).is_err());
    // Even with a correctly signed issuer and matching raw keys, the policy's
    // root must be the same independent pin; a peer cannot supply a new root.
    for scope in [
        Scope::Identity {
            roles: vec![NodeRole::Core],
            home_cores: vec![1],
        },
        Scope::Identity {
            roles: vec![NodeRole::Edge],
            home_cores: vec![2],
        },
    ] {
        let mut altered = candidate.clone();
        altered.scope = scope;
        let tbs = altered.encode_candidate().unwrap();
        let mut input = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
        input.extend_from_slice(&tbs);
        let grant = root_authorization::verify_raw(
            &tbs,
            &sign(&f.root_ed, &input),
            &sign(&f.root_pq, &input),
            &f.pin,
            net,
            150,
        )
        .unwrap();
        assert!(verify(&raw, &grant, &f.policy, f.expected, 150).is_err());
    }
}
