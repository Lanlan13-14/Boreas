//! Unit tests for the v4 `EdgeAccessRevoker` grant verifier.
//!
//! These tests generate ephemeral Ed25519 and ML-DSA-65 keys in-process and
//! build a real Core hop token, a real NetworkPolicy, and a real dual-signed
//! grant. They run only where `boreas-pki` is built with `openssl-backend` and
//! the OpenSSL provider supports ML-DSA-65. Durable-log tests use temporary
//! local files; no tests start a listener or use the CLI.

#[path = "formal_tests.rs"]
mod formal_tests;
#[path = "offline_tests.rs"]
mod offline_tests;

use super::*;

use boreas_proto::network_policy::NetworkPolicyCandidate;
use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::Signer,
};

use crate::{
    network_policy::{VerifiedNetworkContext, verify_network_policy},
    root_authorization::NetworkRootPin,
    v4_core_trust::{
        CoreHopAuthority, CoreHopStatement, CoreHopStatementVerification, CoreHopVerification,
        ExpectedCoreHop, RootSignedCoreHop, SIGNING_DOMAIN as CORE_HOP_SIGNING_DOMAIN,
        verify_core_hop_key_binding, verify_core_hop_statement,
    },
};

const NET_ID: [u8; 16] = [5; 16];
const CORE_ID: u8 = 6;
const GENERATION: u64 = 9;
const EPOCH: u64 = 7;
const NOW: u64 = 1_000;

struct RootKeys {
    ed: PKey<Private>,
    pq: PKey<Private>,
}

fn root_keys(seed: u8) -> RootKeys {
    RootKeys {
        ed: PKey::generate_ed25519().expect("generate Ed25519 key"),
        pq: PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("generate ML-DSA-65 key"),
    }
}

fn root_pin(keys: &RootKeys, net_id: [u8; 16]) -> NetworkRootPin {
    NetworkRootPin::provisioned(
        net_id,
        keys.ed.public_key_to_der().expect("Ed25519 SPKI"),
        boreas_proto::objects::MldsaParameterSet::Mldsa65,
        keys.pq.public_key_to_der().expect("ML-DSA-65 SPKI"),
    )
    .expect("provision pin")
}

fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new_without_digest(key).expect("signer");
    signer.sign_oneshot_to_vec(message).expect("sign")
}

fn domain_message(domain: &[u8], raw: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + raw.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(raw);
    message
}

fn sign_domain(keys: &RootKeys, domain: &[u8], raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let message = domain_message(domain, raw);
    (sign(&keys.ed, &message), sign(&keys.pq, &message))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    openssl::sha::sha256(bytes)
}

fn with_byte(mut raw: Vec<u8>, offset: usize, value: u8) -> Vec<u8> {
    raw[offset] = value;
    raw
}

fn with_slice(mut raw: Vec<u8>, range: std::ops::Range<usize>, value: &[u8]) -> Vec<u8> {
    raw[range].copy_from_slice(value);
    raw
}

fn policy_context(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    seq: u64,
    not_before: u64,
    expires: u64,
    now: u64,
) -> VerifiedNetworkContext {
    let candidate = NetworkPolicyCandidate {
        net_id: NET_ID,
        root_key_fingerprint: pin.fingerprint().expect("pin fingerprint"),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq,
        issued_at: not_before,
        expires,
    };
    let raw = candidate.encode_tbs().expect("policy TBS");
    let (ed, pq) = {
        let message = NetworkPolicyCandidate::signature_input(&raw).expect("policy signing input");
        (sign(&keys.ed, &message), sign(&keys.pq, &message))
    };
    verify_network_policy(&raw, &ed, &pq, pin, NET_ID, now)
        .expect("verify policy")
        .require_default_runtime()
        .expect("default runtime policy")
}

fn hop_public_key(seed: u8) -> Vec<u8> {
    PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
        .expect("generate hop key")
        .public_key_to_der()
        .expect("hop SPKI")
}

#[allow(clippy::too_many_arguments)]
fn core_hop_token(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    hop_spki: &[u8],
    core_id: u8,
    generation: u64,
    not_before: u64,
    expires: u64,
    now: u64,
) -> VerifiedCoreHopKey {
    let statement = CoreHopStatement {
        net_id: NET_ID,
        core_id,
        identity_generation: generation,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: sha256(hop_spki),
        network_policy_digest: policy.policy_digest(),
        not_before,
        expires,
    };
    let raw = statement.encode_tbs().expect("hop TBS");
    let (ed, pq) = sign_domain(keys, CORE_HOP_SIGNING_DOMAIN, &raw);
    verify_core_hop_key_binding(&CoreHopVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        expected_core: ExpectedCoreHop::new(core_id, generation).expect("expected hop core"),
        policy,
        verified_peer_spki_der: hop_spki,
        now_us: now,
    })
    .expect("verify Core hop token")
}

/// A root-signed hop statement for the expected Core, produced by the real
/// TLS-free verifier. No peer SPKI is supplied anywhere.
#[allow(clippy::too_many_arguments)]
fn root_signed_hop(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    hop_spki: &[u8],
    core_id: u8,
    generation: u64,
    not_before: u64,
    expires: u64,
    now: u64,
) -> RootSignedCoreHop {
    let statement = CoreHopStatement {
        net_id: NET_ID,
        core_id,
        identity_generation: generation,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: sha256(hop_spki),
        network_policy_digest: policy.policy_digest(),
        not_before,
        expires,
    };
    let raw = statement.encode_tbs().expect("hop TBS");
    let (ed, pq) = sign_domain(keys, CORE_HOP_SIGNING_DOMAIN, &raw);
    verify_core_hop_statement(&CoreHopStatementVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        expected_core: ExpectedCoreHop::new(core_id, generation).expect("expected hop core"),
        policy,
        now_us: now,
    })
    .expect("verify root-signed hop statement")
}

fn grant_statement(
    policy: &VerifiedNetworkContext,
    hop_spki: &[u8],
    core_id: u8,
    generation: u64,
    epoch: u64,
    not_before: u64,
    expires: u64,
) -> RevokeGrantStatement {
    RevokeGrantStatement {
        net_id: NET_ID,
        core_id,
        core_generation: generation,
        authority: GrantAuthority::NetworkRoot,
        authority_ref: [0; 16],
        core_hop_spki_sha256: sha256(hop_spki),
        scope: RevokeScope::AllEdges,
        capabilities: RevokeCapabilities::ALL,
        authorization_epoch: epoch,
        network_policy_digest: policy.policy_digest(),
        not_before,
        expires,
    }
}

struct Fixture {
    keys: RootKeys,
    pin: NetworkRootPin,
    policy: VerifiedNetworkContext,
    hop_spki: Vec<u8>,
    hop: VerifiedCoreHopKey,
    /// The same hop statement, verified root-only with no peer key. Its window
    /// equals the policy window so the offline verifier's own time gate can be
    /// exercised independently through `now`.
    signed_hop: RootSignedCoreHop,
    statement: RevokeGrantStatement,
    raw: Vec<u8>,
    ed_sig: Vec<u8>,
    pq_sig: Vec<u8>,
}

fn expected() -> ExpectedRevokerCore {
    ExpectedRevokerCore::new(CORE_ID, GENERATION).expect("expected core")
}

fn fixture() -> Fixture {
    fixture_with_windows(NOW, NOW + 100, NOW, NOW + 100)
}

fn fixture_with_windows(
    policy_not_before: u64,
    policy_expires: u64,
    grant_not_before: u64,
    grant_expires: u64,
) -> Fixture {
    let keys = root_keys(7);
    let pin = root_pin(&keys, NET_ID);
    let policy = policy_context(
        &keys,
        &pin,
        1,
        policy_not_before,
        policy_expires,
        policy_not_before,
    );
    let hop_spki = hop_public_key(9);
    let hop = core_hop_token(
        &keys,
        &pin,
        &policy,
        &hop_spki,
        CORE_ID,
        GENERATION,
        policy_not_before,
        policy_expires,
        policy_not_before,
    );
    let signed_hop = root_signed_hop(
        &keys,
        &pin,
        &policy,
        &hop_spki,
        CORE_ID,
        GENERATION,
        policy_not_before,
        policy_expires,
        policy_not_before,
    );
    let statement = grant_statement(
        &policy,
        &hop_spki,
        CORE_ID,
        GENERATION,
        EPOCH,
        grant_not_before,
        grant_expires,
    );
    let raw = statement.encode_tbs().expect("grant TBS");
    let (ed_sig, pq_sig) = sign_domain(&keys, SIGNING_DOMAIN, &raw);
    Fixture {
        keys,
        pin,
        policy,
        hop_spki,
        hop,
        signed_hop,
        statement,
        raw,
        ed_sig,
        pq_sig,
    }
}

fn verify_with_hop(
    fixture: &Fixture,
    raw: &[u8],
    ed_sig: &[u8],
    pq_sig: &[u8],
    expected_core: ExpectedRevokerCore,
    hop: &VerifiedCoreHopKey,
    now: u64,
) -> Result<VerifiedEdgeAccessRevokeScope, RevokeGrantError> {
    verify_edge_access_revoker_grant(&RevokeGrantVerification {
        grant: raw,
        ed25519_signature: ed_sig,
        mldsa65_signature: pq_sig,
        root: &fixture.pin,
        policy: &fixture.policy,
        expected_core,
        core_hop: hop,
        now_us: now,
    })
}

fn verify_raw(
    fixture: &Fixture,
    raw: &[u8],
    ed_sig: &[u8],
    pq_sig: &[u8],
    expected_core: ExpectedRevokerCore,
    now: u64,
) -> Result<VerifiedEdgeAccessRevokeScope, RevokeGrantError> {
    verify_with_hop(
        fixture,
        raw,
        ed_sig,
        pq_sig,
        expected_core,
        &fixture.hop,
        now,
    )
}

fn verify_fixture(
    fixture: &Fixture,
    now: u64,
) -> Result<VerifiedEdgeAccessRevokeScope, RevokeGrantError> {
    verify_raw(
        fixture,
        &fixture.raw,
        &fixture.ed_sig,
        &fixture.pq_sig,
        expected(),
        now,
    )
}

fn verify_statement(
    fixture: &Fixture,
    statement: &RevokeGrantStatement,
    expected_core: ExpectedRevokerCore,
    now: u64,
) -> Result<VerifiedEdgeAccessRevokeScope, RevokeGrantError> {
    let raw = statement.encode_tbs().expect("statement encodes");
    let (ed_sig, pq_sig) = sign_domain(&fixture.keys, SIGNING_DOMAIN, &raw);
    verify_raw(fixture, &raw, &ed_sig, &pq_sig, expected_core, now)
}

#[test]
fn valid_grant_yields_only_a_typed_scope() {
    let fixture = fixture();
    let scope = verify_fixture(&fixture, NOW).expect("valid grant");

    assert_eq!(scope.net_id(), NET_ID);
    assert_eq!(scope.core_id(), CORE_ID);
    assert_eq!(scope.core_generation(), GENERATION);
    assert_eq!(scope.core_hop_spki_sha256(), sha256(&fixture.hop_spki));
    assert_eq!(scope.authorization_epoch(), EPOCH);
    assert_eq!(scope.capabilities(), RevokeCapabilities::ALL);
    assert_eq!(scope.scope(), RevokeScope::AllEdges);
    assert_eq!(
        scope.network_policy_digest(),
        fixture.policy.policy_digest()
    );
    assert_eq!(scope.validity(), (NOW, NOW + 100));
    assert_eq!(
        scope.root_fingerprint(),
        fixture.pin.fingerprint().expect("pin fingerprint")
    );
    assert!(scope.binds_core_hop(&fixture.hop));
}

#[test]
fn tbs_layout_is_fixed_width_and_domain_separated() {
    let fixture = fixture();
    let raw = &fixture.raw;

    assert_eq!(raw.len(), EDGE_ACCESS_REVOKER_GRANT_TBS_LEN);
    assert_eq!(raw[0], 1);
    assert_eq!(raw[1], 3);
    assert_eq!(raw[2], 3);
    assert_eq!(raw[3], 1);
    assert_eq!(&raw[4..20], &NET_ID);
    assert_eq!(raw[20], CORE_ID);
    assert_eq!(&raw[21..29], &GENERATION.to_be_bytes());
    assert_eq!(&raw[29..61], &sha256(&fixture.hop_spki));
    assert_eq!(raw[61], 1);
    assert_eq!(raw[62], RevokeCapabilities::ALL.bits());
    assert_eq!(&raw[63..71], &EPOCH.to_be_bytes());
    assert_eq!(&raw[71..103], &fixture.policy.policy_digest());
    assert_eq!(&raw[103..111], &NOW.to_be_bytes());
    assert_eq!(&raw[111..119], &(NOW + 100).to_be_bytes());
    assert_eq!(&raw[119..135], &[0u8; 16]);

    assert_eq!(
        RevokeGrantStatement::decode_tbs(raw).expect("round trip"),
        fixture.statement
    );

    // The same bytes signed under the Core hop domain must not verify here.
    assert_ne!(SIGNING_DOMAIN, CORE_HOP_SIGNING_DOMAIN);
    let (ed, pq) = sign_domain(&fixture.keys, CORE_HOP_SIGNING_DOMAIN, raw);
    assert_eq!(
        verify_raw(&fixture, raw, &ed, &pq, expected(), NOW),
        Err(RevokeGrantError::InvalidEdSignature)
    );
}

#[test]
fn runtime_root_authority_is_forbidden() {
    let fixture = fixture();

    let mut raw = fixture.raw.clone();
    raw[3] = 2;
    assert_eq!(
        RevokeGrantStatement::decode_tbs(&raw),
        Err(RevokeGrantError::RuntimeAuthorityForbidden)
    );
    // Even a correctly signed runtime-authority grant is refused at decode.
    let (ed, pq) = sign_domain(&fixture.keys, SIGNING_DOMAIN, &raw);
    assert_eq!(
        verify_raw(&fixture, &raw, &ed, &pq, expected(), NOW),
        Err(RevokeGrantError::RuntimeAuthorityForbidden)
    );

    raw[3] = 3;
    assert_eq!(
        RevokeGrantStatement::decode_tbs(&raw),
        Err(RevokeGrantError::UnsupportedAuthority)
    );
}

#[test]
fn scope_must_be_all_edges() {
    let fixture = fixture();
    for scope in [0u8, 2, 255] {
        let mut raw = fixture.raw.clone();
        raw[61] = scope;
        assert_eq!(
            RevokeGrantStatement::decode_tbs(&raw),
            Err(RevokeGrantError::InvalidScope),
            "scope byte {scope}"
        );
    }
}

#[test]
fn capabilities_must_be_nonzero_and_known() {
    assert_eq!(
        RevokeCapabilities::from_bits(0),
        Err(RevokeGrantError::InvalidCapabilities)
    );
    assert_eq!(
        RevokeCapabilities::from_bits(0x80),
        Err(RevokeGrantError::InvalidCapabilities)
    );
    assert_eq!(RevokeCapabilities::ALL.bits(), 7);
    assert!(RevokeCapabilities::ALL.contains(RevokeCapabilities::REVOKE_ACCESS));
    assert!(RevokeCapabilities::ALL.contains(RevokeCapabilities::REVOKE_IDENTITY));
    assert!(RevokeCapabilities::ALL.contains(RevokeCapabilities::REVOKE_SESSION));

    let fixture = fixture();
    for bits in [0u8, 0x80, 0xff] {
        let mut raw = fixture.raw.clone();
        raw[62] = bits;
        assert_eq!(
            RevokeGrantStatement::decode_tbs(&raw),
            Err(RevokeGrantError::InvalidCapabilities),
            "capability bits {bits:#04x}"
        );
    }

    let mut statement = fixture.statement.clone();
    statement.capabilities =
        RevokeCapabilities::REVOKE_ACCESS.union(RevokeCapabilities::REVOKE_SESSION);
    let scope = verify_statement(&fixture, &statement, expected(), NOW).expect("partial grant");
    assert_eq!(scope.capabilities().bits(), 5);
    assert!(
        scope
            .capabilities()
            .contains(RevokeCapabilities::REVOKE_ACCESS)
    );
    assert!(
        !scope
            .capabilities()
            .contains(RevokeCapabilities::REVOKE_IDENTITY)
    );
    assert!(
        scope
            .capabilities()
            .contains(RevokeCapabilities::REVOKE_SESSION)
    );
}

#[test]
fn wrong_network_is_refused() {
    let fixture = fixture();
    let mut statement = fixture.statement.clone();
    statement.net_id = [9; 16];
    assert_eq!(
        verify_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongNetwork)
    );
}

#[test]
fn wrong_core_or_generation_is_refused() {
    let fixture = fixture();

    let mut statement = fixture.statement.clone();
    statement.core_id = CORE_ID + 1;
    assert_eq!(
        verify_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongCore)
    );

    let mut statement = fixture.statement.clone();
    statement.core_generation = GENERATION + 1;
    assert_eq!(
        verify_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongGeneration)
    );

    // The independently expected target also refuses a grant for another Core.
    let other_expected = ExpectedRevokerCore::new(CORE_ID + 1, GENERATION).expect("expected");
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            other_expected,
            NOW
        ),
        Err(RevokeGrantError::WrongCore)
    );
}

#[test]
fn grant_must_bind_the_verified_core_hop_key() {
    let fixture = fixture();

    let other_spki = hop_public_key(11);
    let mut statement = fixture.statement.clone();
    statement.core_hop_spki_sha256 = sha256(&other_spki);
    assert_eq!(
        verify_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongCoreHopKey)
    );

    // A hop token for another Core or generation cannot satisfy the binding.
    let other_core_hop = core_hop_token(
        &fixture.keys,
        &fixture.pin,
        &fixture.policy,
        &fixture.hop_spki,
        CORE_ID + 1,
        GENERATION,
        NOW,
        NOW + 100,
        NOW,
    );
    assert_eq!(
        verify_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &other_core_hop,
            NOW
        ),
        Err(RevokeGrantError::WrongCore)
    );

    let other_generation_hop = core_hop_token(
        &fixture.keys,
        &fixture.pin,
        &fixture.policy,
        &fixture.hop_spki,
        CORE_ID,
        GENERATION + 1,
        NOW,
        NOW + 100,
        NOW,
    );
    assert_eq!(
        verify_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &other_generation_hop,
            NOW
        ),
        Err(RevokeGrantError::WrongGeneration)
    );
}

#[test]
fn hop_token_must_use_the_verified_policy() {
    let fixture = fixture();
    let other_policy = policy_context(&fixture.keys, &fixture.pin, 2, NOW, NOW + 100, NOW);
    let other_hop = core_hop_token(
        &fixture.keys,
        &fixture.pin,
        &other_policy,
        &fixture.hop_spki,
        CORE_ID,
        GENERATION,
        NOW,
        NOW + 100,
        NOW,
    );
    assert_eq!(
        verify_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &other_hop,
            NOW
        ),
        Err(RevokeGrantError::WrongPolicyDigest)
    );
}

#[test]
fn wrong_policy_digest_is_refused() {
    let fixture = fixture();
    let mut statement = fixture.statement.clone();
    statement.network_policy_digest = [7; 32];
    assert_eq!(
        verify_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongPolicyDigest)
    );
}

#[test]
fn authorization_epoch_must_be_nonzero() {
    let fixture = fixture();
    let mut statement = fixture.statement.clone();
    statement.authorization_epoch = 0;
    assert_eq!(statement.encode_tbs(), Err(RevokeGrantError::InvalidEpoch));

    let mut raw = fixture.raw.clone();
    raw[63..71].copy_from_slice(&0u64.to_be_bytes());
    assert_eq!(
        RevokeGrantStatement::decode_tbs(&raw),
        Err(RevokeGrantError::InvalidEpoch)
    );
}

#[test]
fn signed_fields_cannot_be_changed_without_a_new_root_signature() {
    let fixture = fixture();

    // A different epoch is structurally valid, so only the signature stands
    // between it and acceptance.
    let mut raw = fixture.raw.clone();
    raw[63..71].copy_from_slice(&(EPOCH + 1).to_be_bytes());
    assert_eq!(
        verify_raw(
            &fixture,
            &raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidEdSignature)
    );

    // A substituted hop digest is refused by the hop binding, before the
    // signature is even consulted.
    let mut raw = fixture.raw.clone();
    raw[29..61].copy_from_slice(&sha256(&hop_public_key(11)));
    assert_eq!(
        verify_raw(
            &fixture,
            &raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::WrongCoreHopKey)
    );
}

#[test]
fn validity_is_half_open_and_policy_must_be_fresh() {
    let fixture = fixture();
    assert_eq!(
        verify_fixture(&fixture, NOW - 1),
        Err(RevokeGrantError::InvalidValidity)
    );
    assert_eq!(
        verify_fixture(&fixture, NOW + 100),
        Err(RevokeGrantError::InvalidValidity)
    );
    assert!(verify_fixture(&fixture, NOW + 99).is_ok());

    // The grant outlives the policy: the policy gate still fails closed.
    let short_policy = fixture_with_windows(NOW, NOW + 5, NOW, NOW + 100);
    assert_eq!(
        verify_fixture(&short_policy, NOW + 5),
        Err(RevokeGrantError::StalePolicy)
    );
    assert!(verify_fixture(&short_policy, NOW + 4).is_ok());
}

#[test]
fn wrong_root_pin_or_network_is_refused() {
    let fixture = fixture();

    let other_pin = root_pin(&root_keys(21), NET_ID);
    let input = RevokeGrantVerification {
        grant: &fixture.raw,
        ed25519_signature: &fixture.ed_sig,
        mldsa65_signature: &fixture.pq_sig,
        root: &other_pin,
        policy: &fixture.policy,
        expected_core: expected(),
        core_hop: &fixture.hop,
        now_us: NOW,
    };
    assert_eq!(
        verify_edge_access_revoker_grant(&input),
        Err(RevokeGrantError::WrongRootFingerprint)
    );

    let wrong_net_pin = root_pin(&fixture.keys, [8; 16]);
    let input = RevokeGrantVerification {
        grant: &fixture.raw,
        ed25519_signature: &fixture.ed_sig,
        mldsa65_signature: &fixture.pq_sig,
        root: &wrong_net_pin,
        policy: &fixture.policy,
        expected_core: expected(),
        core_hop: &fixture.hop,
        now_us: NOW,
    };
    assert_eq!(
        verify_edge_access_revoker_grant(&input),
        Err(RevokeGrantError::WrongNetwork)
    );
}

#[test]
fn non_root_signer_is_refused() {
    let fixture = fixture();
    let runtime_keys = root_keys(31);

    // A complete dual signature from an online/runtime key pair is not enough:
    // only the pinned NetworkRoot signs.
    let (ed, pq) = sign_domain(&runtime_keys, SIGNING_DOMAIN, &fixture.raw);
    assert_eq!(
        verify_raw(&fixture, &fixture.raw, &ed, &pq, expected(), NOW),
        Err(RevokeGrantError::InvalidEdSignature)
    );

    // Mixing one genuine root signature with a runtime signature is refused too.
    let (_, runtime_pq) = sign_domain(&runtime_keys, SIGNING_DOMAIN, &fixture.raw);
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &runtime_pq,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidMlDsaSignature)
    );
}

#[test]
fn missing_truncated_wrong_algorithm_or_corrupt_signatures_are_refused() {
    let fixture = fixture();

    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &[],
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::MissingSignature)
    );
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &[],
            expected(),
            NOW
        ),
        Err(RevokeGrantError::MissingSignature)
    );
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig[..63],
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidSignatureLength)
    );
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig[..3308],
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidSignatureLength)
    );

    let message = domain_message(SIGNING_DOMAIN, &fixture.raw);
    let pq87 = PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[12; 32])
        .expect("generate ML-DSA-87 key");
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &sign(&pq87, &message),
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidSignatureLength)
    );

    let mut bad_ed = fixture.ed_sig.clone();
    bad_ed[0] ^= 1;
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &bad_ed,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidEdSignature)
    );

    let mut bad_pq = fixture.pq_sig.clone();
    bad_pq[0] ^= 1;
    assert_eq!(
        verify_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &bad_pq,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidMlDsaSignature)
    );
}

#[test]
fn decode_rejects_malformed_layout_before_any_trust_input() {
    let fixture = fixture();

    assert_eq!(
        RevokeGrantStatement::decode_tbs(&fixture.raw[..EDGE_ACCESS_REVOKER_GRANT_TBS_LEN - 1]),
        Err(RevokeGrantError::InvalidLength)
    );
    let mut longer = fixture.raw.clone();
    longer.push(0);
    assert_eq!(
        RevokeGrantStatement::decode_tbs(&longer),
        Err(RevokeGrantError::InvalidLength)
    );

    for (offset, value, expected) in [
        (0usize, 2u8, RevokeGrantError::UnsupportedVersion),
        (1, 1, RevokeGrantError::WrongStatementType),
        (2, 1, RevokeGrantError::WrongUsage),
        (20, 0, RevokeGrantError::InvalidCoreId),
        (20, 17, RevokeGrantError::InvalidCoreId),
        (119, 1, RevokeGrantError::InvalidAuthorityRef),
    ] {
        assert_eq!(
            RevokeGrantStatement::decode_tbs(&with_byte(fixture.raw.clone(), offset, value)),
            Err(expected),
            "byte {offset} = {value}"
        );
    }

    let zero16 = [0u8; 16];
    let zero8 = [0u8; 8];
    let zero32 = [0u8; 32];
    for (range, value, expected) in [
        (4usize..20, &zero16[..], RevokeGrantError::InvalidGrant),
        (21..29, &zero8[..], RevokeGrantError::InvalidGeneration),
        (29..61, &zero32[..], RevokeGrantError::InvalidDigest),
        (71..103, &zero32[..], RevokeGrantError::InvalidDigest),
        (103..111, &zero8[..], RevokeGrantError::InvalidValidity),
        (111..119, &zero8[..], RevokeGrantError::InvalidValidity),
    ] {
        assert_eq!(
            RevokeGrantStatement::decode_tbs(&with_slice(fixture.raw.clone(), range, value)),
            Err(expected),
            "slice"
        );
    }

    // A non-empty but zero-length validity window is refused.
    let mut raw = fixture.raw.clone();
    raw[111..119].copy_from_slice(&NOW.to_be_bytes());
    assert_eq!(
        RevokeGrantStatement::decode_tbs(&raw),
        Err(RevokeGrantError::InvalidValidity)
    );
}

#[test]
fn expected_core_rejects_bad_values() {
    assert_eq!(
        ExpectedRevokerCore::new(0, 1),
        Err(RevokeGrantError::InvalidExpectedCore)
    );
    assert_eq!(
        ExpectedRevokerCore::new(17, 1),
        Err(RevokeGrantError::InvalidExpectedCore)
    );
    assert_eq!(
        ExpectedRevokerCore::new(1, 0),
        Err(RevokeGrantError::InvalidExpectedCore)
    );
    let expected = ExpectedRevokerCore::new(1, 1).expect("valid expected core");
    assert_eq!(expected.core_id(), 1);
    assert_eq!(expected.core_generation(), 1);
}

#[cfg(feature = "experimental-v4-revocation")]
#[test]
fn revoke_event_requires_actual_grant_bound_mldsa_and_canonical_bytes() {
    use crate::v4_revoke_event::{self as ev, Event, EventError, Operation, Target};
    let f = fixture();
    let scope = verify_fixture(&f, NOW).unwrap();
    let key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32]).unwrap();
    let hash = sha256(&f.hop_spki);
    let mut key_id = [0; 16];
    key_id.copy_from_slice(&hash[..16]);
    let event = Event {
        net_id: NET_ID,
        issuer_core: CORE_ID,
        issuer_key_id: key_id,
        issuer_generation: GENERATION,
        authorization_epoch: EPOCH,
        seq: 1,
        issued_at: NOW,
        event_id: [2; 16],
        operation: Operation::Access,
        target: Target::Device { device_id: 55 },
        identity_generation: 3,
        revoked_access_epoch: Some(7),
        previous_authorization_hash: None,
        reason: 0,
    };
    let raw = event.encode().unwrap();
    assert_eq!(Event::decode(&raw).unwrap(), event);
    let sig = sign(&key, &domain_message(ev::SIGNING_DOMAIN, &raw));
    assert!(ev::verify_current(&raw, &sig, &f.hop_spki, &scope, GENERATION, EPOCH, NOW).is_ok());
    assert!(matches!(
        ev::verify_current(&raw, &sig, &f.hop_spki, &scope, GENERATION, EPOCH + 1, NOW),
        Err(EventError::Unauthorized)
    ));
    assert!(matches!(
        ev::verify_current(&raw, &sig, &f.hop_spki, &scope, GENERATION + 1, EPOCH, NOW),
        Err(EventError::Unauthorized)
    ));
    let other = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[11; 32]).unwrap();
    let bad_sig = sign(&other, &domain_message(ev::SIGNING_DOMAIN, &raw));
    assert!(
        ev::verify_current(&raw, &bad_sig, &f.hop_spki, &scope, GENERATION, EPOCH, NOW).is_err()
    );
    let cross_domain = sign(&key, &domain_message(SIGNING_DOMAIN, &raw));
    assert!(
        ev::verify_current(
            &raw,
            &cross_domain,
            &f.hop_spki,
            &scope,
            GENERATION,
            EPOCH,
            NOW
        )
        .is_err()
    );
    let mut extra = raw.clone();
    extra.push(0);
    assert!(Event::decode(&extra).is_err());
    let mut bad = event.clone();
    bad.operation = Operation::Session;
    assert!(bad.encode().is_err());
    bad = event;
    bad.revoked_access_epoch = None;
    assert!(bad.encode().is_err());
}

#[cfg(all(target_os = "linux", feature = "experimental-v4-revocation"))]
#[test]
fn revocation_log_replays_gaps_retransmits_exact_ack_and_freezes_conflict() {
    use crate::v4_revoke_event::{self as ev, Event, Operation, Target};
    use crate::v4_revoke_log::{AckSigner, Fence, FenceState, Receive, RevocationLog};
    use std::{
        fs, io,
        os::unix::fs::{MetadataExt, PermissionsExt},
        sync::atomic::{AtomicUsize, Ordering},
    };
    static ID: AtomicUsize = AtomicUsize::new(0);
    struct Executor(Vec<u64>);
    impl Fence for Executor {
        fn fence(&mut self, e: &Event, _: u64) -> io::Result<FenceState> {
            self.0.push(e.seq);
            Ok(FenceState::Residual)
        }
    }
    struct Signer(u8);
    impl AckSigner for Signer {
        fn sign(&mut self, _: &ev::VerifiedEvent, _: u64, _: FenceState) -> io::Result<Vec<u8>> {
            self.0 += 1;
            Ok(vec![self.0, 42])
        }
    }
    let dir = std::env::temp_dir().join(format!(
        "boreas-revoke-log-{}-{}",
        std::process::id(),
        ID.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = fs::metadata(&dir).unwrap().uid();
    let path = dir.join("journal");
    let f = fixture();
    let scope = verify_fixture(&f, NOW).unwrap();
    let sk = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32]).unwrap();
    let hash = sha256(&f.hop_spki);
    let mut key_id = [0; 16];
    key_id.copy_from_slice(&hash[..16]);
    let make = |seq: u64, device_id: u16| {
        let raw = Event {
            net_id: NET_ID,
            issuer_core: CORE_ID,
            issuer_key_id: key_id,
            issuer_generation: GENERATION,
            authorization_epoch: EPOCH,
            seq,
            issued_at: NOW,
            event_id: [seq as u8; 16],
            operation: Operation::Access,
            target: Target::Device { device_id },
            identity_generation: 1,
            revoked_access_epoch: Some(1),
            previous_authorization_hash: None,
            reason: 0,
        }
        .encode()
        .unwrap();
        let sig = sign(&sk, &domain_message(ev::SIGNING_DOMAIN, &raw));
        ev::verify_current(&raw, &sig, &f.hop_spki, &scope, GENERATION, EPOCH, NOW).unwrap()
    };
    let verify = |raw: &[u8], sig: &[u8]| {
        ev::verify_current(raw, sig, &f.hop_spki, &scope, GENERATION, EPOCH, NOW)
            .map_err(|_| io::Error::other("bad event"))
    };
    let mut executor = Executor(vec![]);
    let mut signer = Signer(0);
    let mut log = RevocationLog::create(&path, uid, b"network-and-local-core").unwrap();
    assert!(
        RevocationLog::open(
            &path,
            uid,
            b"network-and-local-core",
            &mut Executor(vec![]),
            verify
        )
        .is_err()
    );
    let two = make(2, 20);
    let one = make(1, 10);
    assert_eq!(
        log.receive(&two, NOW, &mut executor, &mut signer).unwrap(),
        Receive::Ack(vec![1, 42])
    );
    assert!(log.local_gap_or_conflict());
    assert_eq!(
        log.receive(&one, NOW, &mut executor, &mut signer).unwrap(),
        Receive::Ack(vec![2, 42])
    );
    assert!(!log.local_gap_or_conflict());
    assert_eq!(
        log.receive(&two, NOW, &mut executor, &mut signer).unwrap(),
        Receive::Ack(vec![1, 42])
    );
    assert_eq!(executor.0, vec![2, 1]);
    drop(log);
    let mut executor = Executor(vec![]);
    let mut log =
        RevocationLog::open(&path, uid, b"network-and-local-core", &mut executor, verify).unwrap();
    assert_eq!(executor.0, vec![2, 1]);
    assert_eq!(
        log.receive(&two, NOW, &mut executor, &mut signer).unwrap(),
        Receive::Ack(vec![1, 42])
    );
    assert_eq!(executor.0, vec![2, 1]);
    struct FailingSigner;
    impl AckSigner for FailingSigner {
        fn sign(&mut self, _: &ev::VerifiedEvent, _: u64, _: FenceState) -> io::Result<Vec<u8>> {
            Err(io::Error::other("signer failed"))
        }
    }
    let three = make(3, 30);
    assert!(
        log.receive(&three, NOW, &mut executor, &mut FailingSigner)
            .is_err()
    );
    drop(log);
    let mut executor = Executor(vec![]);
    let mut log =
        RevocationLog::open(&path, uid, b"network-and-local-core", &mut executor, verify).unwrap();
    assert_eq!(executor.0, vec![2, 1, 3]);
    assert_eq!(
        log.receive(&three, NOW, &mut executor, &mut signer)
            .unwrap(),
        Receive::Ack(vec![3, 42])
    );
    assert_eq!(executor.0, vec![2, 1, 3, 3]);
    assert_eq!(
        log.receive(&make(2, 99), NOW, &mut executor, &mut signer)
            .unwrap(),
        Receive::Conflict
    );
    assert_eq!(executor.0, vec![2, 1, 3, 3, 2]);
    assert!(log.local_gap_or_conflict());
    drop(log);
    let mut executor = Executor(vec![]);
    assert!(
        RevocationLog::open(&path, uid, b"network-and-local-core", &mut executor, verify).is_err()
    );
    assert_eq!(executor.0, vec![2, 1, 3, 2]);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(all(target_os = "linux", feature = "experimental-v4-revocation"))]
#[test]
fn signed_ack_binds_event_and_receiver_and_detects_tampering() {
    use crate::{
        v4_revoke_ack::{self, LocalAckSigner},
        v4_revoke_event::{self as ev, Event, Operation, Target},
        v4_revoke_log::{AckSigner, FenceState},
    };
    let f = fixture();
    let scope = verify_fixture(&f, NOW).unwrap();
    let sk = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32]).unwrap();
    let hash = sha256(&f.hop_spki);
    let mut key_id = [0; 16];
    key_id.copy_from_slice(&hash[..16]);
    let raw = Event {
        net_id: NET_ID,
        issuer_core: CORE_ID,
        issuer_key_id: key_id,
        issuer_generation: GENERATION,
        authorization_epoch: EPOCH,
        seq: 1,
        issued_at: NOW,
        event_id: [3; 16],
        operation: Operation::Identity,
        target: Target::Device { device_id: 2 },
        identity_generation: 1,
        revoked_access_epoch: None,
        previous_authorization_hash: None,
        reason: 0,
    }
    .encode()
    .unwrap();
    let sig = sign(&sk, &domain_message(ev::SIGNING_DOMAIN, &raw));
    let event =
        ev::verify_current(&raw, &sig, &f.hop_spki, &scope, GENERATION, EPOCH, NOW).unwrap();
    let mut signer = LocalAckSigner {
        key: &sk,
        hop: &f.hop,
        current_generation: GENERATION,
        now: NOW,
        ledger_epoch: 1,
        residual_digest: [8; 32],
        operational_authorized: true,
    };
    let ack = signer.sign(&event, 1, FenceState::Residual).unwrap();
    let digest = *event.candidate().digest.as_bytes();
    assert_eq!(
        v4_revoke_ack::verify(
            &ack,
            digest,
            NET_ID,
            CORE_ID,
            GENERATION,
            NOW,
            true,
            &f.hop,
            &f.hop_spki
        )
        .unwrap()
        .state,
        FenceState::Residual
    );
    assert!(
        v4_revoke_ack::verify(
            &ack,
            [9; 32],
            NET_ID,
            CORE_ID,
            GENERATION,
            NOW,
            true,
            &f.hop,
            &f.hop_spki
        )
        .is_err()
    );
    assert!(
        v4_revoke_ack::verify(
            &ack,
            digest,
            NET_ID,
            CORE_ID + 1,
            GENERATION,
            NOW,
            true,
            &f.hop,
            &f.hop_spki
        )
        .is_err()
    );
    assert!(
        v4_revoke_ack::verify(
            &ack,
            digest,
            NET_ID,
            CORE_ID,
            GENERATION,
            NOW,
            false,
            &f.hop,
            &f.hop_spki
        )
        .is_err()
    );
    let mut damaged = ack;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(
        v4_revoke_ack::verify(
            &damaged,
            digest,
            NET_ID,
            CORE_ID,
            GENERATION,
            NOW,
            true,
            &f.hop,
            &f.hop_spki
        )
        .is_err()
    );
}
