use super::*;
use crate::{
    node_directory::{signing::sign_membership_offline, verify_membership},
    root_authorization::{self, NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope},
};
use boreas_proto::{
    network_policy::NetworkPolicyCandidate,
    node_directory::{Member, Membership},
    objects::MldsaParameterSet,
    next_revocation::{AckBody, Envelope, Subject},
};
use openssl::{pkey::{PKey, Private}, sign::Signer};

fn sign(key: &PKey<Private>, bytes: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(key).unwrap().sign_oneshot_to_vec(bytes).unwrap()
}
fn pair(seed: u8) -> (PKey<Private>, PKey<Private>) {
    (
        PKey::generate_ed25519().unwrap(),
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap(),
    )
}

#[test]
fn signed_ack_requires_both_keys_membership_scope_and_freshness() {
    let network = [0x31; 16];
    let (root_ed, root_pq) = pair(1);
    let (core_ed, core_pq) = pair(2);
    let pin = NetworkRootPin::provisioned(network, root_ed.public_key_to_der().unwrap(),
        MldsaParameterSet::Mldsa65, root_pq.public_key_to_der().unwrap()).unwrap();
    let policy_candidate = NetworkPolicyCandidate {
        net_id: network, root_key_fingerprint: pin.fingerprint().unwrap(), overlay_base: [10, 20, 0, 0],
        version: 1, seq: 1, issued_at: 100, expires: 1000,
    };
    let p = policy_candidate.encode_tbs().unwrap();
    let message = NetworkPolicyCandidate::signature_input(&p).unwrap();
    let policy = crate::verify_network_policy(&p, &sign(&root_ed, &message), &sign(&root_pq, &message), &pin, network, 150)
        .unwrap().require_default_runtime().unwrap();
    let auth = RootAuthorizationCandidate {
        net_id: network, issuer_key_id: vec![3], issuer_generation: 1,
        purpose: Purpose::CoreOperational, ed25519_public_key_der: core_ed.public_key_to_der().unwrap(),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: core_pq.public_key_to_der().unwrap(), scope: Scope::CoreOperational { core_id: 1 },
        not_before: 100, expires: 900, chain_depth: 1, may_delegate: false,
    };
    let auth_raw = auth.encode_candidate().unwrap();
    let mut msg = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
    msg.extend_from_slice(&auth_raw);
    let grant = root_authorization::verify_raw(&auth_raw, &sign(&root_ed, &msg), &sign(&root_pq, &msg), &pin, network, 150).unwrap();
    let members = Membership {
        net: network, root: policy.root_key_fingerprint(), policy: policy.policy_digest(),
        seq: 1, issued: 100, expires: 800,
        members: vec![Member { core: 1, identity_generation: 7, identity_hash: [8; 32] }],
    };
    let membership_raw = sign_membership_offline(&members, &pin, &policy,
        &root_ed.private_key_to_der().unwrap(), &root_pq.private_key_to_der().unwrap(), 150).unwrap();
    let membership = verify_membership(&membership_raw, &pin, &policy, 150).unwrap();
    let statement = Statement {
        net_id: network, issuer_core: 1, issuer_key_id: vec![3], issuer_generation: 1,
        issuer_authorization_epoch: 1, subject: Subject::Core { core_id: 1, core_generation: 7 },
        seq: 1, not_before: 100, expires: 700, previous_object_hash: None,
        body: Body::Ack(AckBody { event_digest: [9; 32], receiver_core: 1, receiver_generation: 7,
            ledger_epoch: 1, fence_state: FenceState::Fenced, executed_at: 150,
            residual_digest: [0; 32], ack_id: [10; 16] }),
    };
    let tbs = statement.encode().unwrap();
    let input = wire::signature_input(&tbs).unwrap();
    let signed = Envelope { tbs, ed25519: sign(&core_ed, &input), mldsa65: sign(&core_pq, &input) };
    let raw = signed.encode().unwrap();
    assert!(!check_ack_signatures(&raw, [9; 32], 1, 150, &grant, &membership, &policy).unwrap().is_failed());
    assert!(check_ack_current(&raw, [9; 32], 1, 7, 1, 150, &grant, &membership, &policy).is_ok());
    // Current epoch and signed Core identity generation are independent inputs;
    // a correctly signed ACK bound to either stale value must not pass.
    assert!(check_ack_current(&raw, [9; 32], 1, 7, 2, 150, &grant, &membership, &policy).is_err());
    assert!(check_ack_current(&raw, [9; 32], 1, 8, 1, 150, &grant, &membership, &policy).is_err());
    assert!(check_ack_current(&raw, [8; 32], 1, 7, 1, 150, &grant, &membership, &policy).is_err());
    assert!(check_ack_current(&raw, [9; 32], 2, 7, 1, 150, &grant, &membership, &policy).is_err());
    assert!(check_ack_current(&raw, [9; 32], 1, 0, 1, 150, &grant, &membership, &policy).is_err());
    assert!(check_ack_signatures(&raw, [8; 32], 1, 150, &grant, &membership, &policy).is_err());
    assert!(check_ack_signatures(&raw, [9; 32], 2, 150, &grant, &membership, &policy).is_err());
    assert!(check_ack_signatures(&raw, [9; 32], 1, 700, &grant, &membership, &policy).is_err());
    let mut damaged = signed.clone();
    damaged.ed25519[0] ^= 1;
    assert!(check_ack_signatures(&damaged.encode().unwrap(), [9; 32], 1, 150, &grant, &membership, &policy).is_err());
    let mut damaged = signed;
    damaged.mldsa65[0] ^= 1;
    assert!(check_ack_signatures(&damaged.encode().unwrap(), [9; 32], 1, 150, &grant, &membership, &policy).is_err());
}
