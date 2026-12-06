use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::Signer,
};

use super::*;
use crate::{
    VerifiedNetworkContext,
    next_attach::SIGNING_DOMAIN as ATTACHMENT_DOMAIN,
    next_core_trust::{MAX_TRUSTED_TIME_US, SIGNING_DOMAIN as CORE_HOP_DOMAIN},
    next_edge_trust::SIGNING_DOMAIN as EDGE_HOP_DOMAIN,
    next_revoke_grant::SIGNING_DOMAIN as REVOKE_GRANT_DOMAIN,
    next_static_trust::{DeviceSubject, SIGNING_DOMAIN as STATIC_ASSIGNMENT_DOMAIN},
    root_authorization::NetworkRootPin,
    verify_network_policy,
};

const NET: [u8; 16] = [0x42; 16];
const OTHER_NET: [u8; 16] = [0x43; 16];
const CORE: u8 = 2;
const CORE_GEN: u64 = 11;
const DEVICE: u16 = 7;
const DEVICE_GEN: u64 = 13;
const NOW: u64 = 1_500;
const POLICY_NOT_BEFORE: u64 = 1_000;
const POLICY_EXPIRES: u64 = 20_000;
const ACCESS_NOT_BEFORE: u64 = 1_200;
const ACCESS_EXPIRES: u64 = 10_000;

struct RootKeys {
    ed: PKey<Private>,
    pq: PKey<Private>,
}

fn pair(seed: u8) -> (PKey<Private>, PKey<Private>) {
    (
        PKey::generate_ed25519().expect("Ed25519 key"),
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("ML-DSA-65 key"),
    )
}

fn root_keys(seed: u8) -> RootKeys {
    let (ed, pq) = pair(seed);
    RootKeys { ed, pq }
}

fn pin_for(root: &RootKeys, net_id: [u8; 16]) -> NetworkRootPin {
    NetworkRootPin::provisioned(
        net_id,
        root.ed.public_key_to_der().expect("root Ed SPKI"),
        MldsaParameterSet::Mldsa65,
        root.pq.public_key_to_der().expect("root PQ SPKI"),
    )
    .expect("root pin")
}

fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new_without_digest(key).expect("signer");
    signer.sign_oneshot_to_vec(message).expect("sign")
}

fn policy_at(
    root: &RootKeys,
    pin: &NetworkRootPin,
    net_id: [u8; 16],
    not_before: u64,
    expires: u64,
) -> VerifiedNetworkContext {
    let candidate = NetworkPolicyCandidate {
        net_id,
        root_key_fingerprint: pin.fingerprint().expect("fingerprint"),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: 1,
        issued_at: not_before,
        expires,
    };
    let raw = candidate.encode_tbs().expect("policy TBS");
    let message = NetworkPolicyCandidate::signature_input(&raw).expect("policy signing input");
    let ed = sign(&root.ed, &message);
    let pq = sign(&root.pq, &message);
    verify_network_policy(&raw, &ed, &pq, pin, net_id, NOW)
        .expect("verify policy")
        .require_default_runtime()
        .expect("default policy")
}

fn policy(root: &RootKeys, pin: &NetworkRootPin) -> VerifiedNetworkContext {
    policy_at(root, pin, NET, POLICY_NOT_BEFORE, POLICY_EXPIRES)
}

fn statement(policy: &VerifiedNetworkContext) -> InitialAccessStatement {
    InitialAccessStatement {
        net_id: NET,
        device: DeviceSubject {
            device_id: DEVICE,
            identity_generation: DEVICE_GEN,
        },
        access_epoch: INITIAL_ACCESS_EPOCH,
        target_core_id: CORE,
        target_core_generation: CORE_GEN,
        capabilities: AccessCapabilities::EDGE_ALLOWED,
        network_policy_digest: policy.policy_digest(),
        not_before: ACCESS_NOT_BEFORE,
        expires: ACCESS_EXPIRES,
    }
}

fn expected_access() -> ExpectedInitialAccess {
    ExpectedInitialAccess {
        net_id: NET,
        device_id: DEVICE,
        identity_generation: DEVICE_GEN,
        access_epoch: INITIAL_ACCESS_EPOCH,
        target_core_id: CORE,
        target_core_generation: CORE_GEN,
    }
}

fn signed(root: &RootKeys, raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(raw);
    (sign(&root.ed, &message), sign(&root.pq, &message))
}

struct Fixture {
    root: RootKeys,
    pin: NetworkRootPin,
    policy: VerifiedNetworkContext,
    statement: InitialAccessStatement,
    raw: Vec<u8>,
    ed25519_signature: Vec<u8>,
    mldsa65_signature: Vec<u8>,
}

fn fixture() -> Fixture {
    let root = root_keys(3);
    let pin = pin_for(&root, NET);
    let policy = policy(&root, &pin);
    let statement = statement(&policy);
    let raw = statement.encode_tbs().expect("statement TBS");
    let (ed25519_signature, mldsa65_signature) = signed(&root, &raw);
    Fixture {
        root,
        pin,
        policy,
        statement,
        raw,
        ed25519_signature,
        mldsa65_signature,
    }
}

fn verify(
    fixture: &Fixture,
    statement: &[u8],
    ed25519_signature: &[u8],
    mldsa65_signature: &[u8],
    expected: ExpectedInitialAccess,
    now_us: u64,
) -> Result<VerifiedInitialAccess, Error> {
    verify_initial_access(&InitialAccessVerification {
        statement,
        ed25519_signature,
        mldsa65_signature,
        root: &fixture.pin,
        policy: &fixture.policy,
        expected,
        now_us,
    })
}

fn signed_mutation(fixture: &Fixture, offset: usize, bytes: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut raw = fixture.raw.clone();
    raw[offset..offset + bytes.len()].copy_from_slice(bytes);
    let (ed25519_signature, mldsa65_signature) = signed(&fixture.root, &raw);
    (raw, ed25519_signature, mldsa65_signature)
}

#[test]
fn real_root_dual_signature_round_trip_exposes_only_verified_facts() {
    let fixture = fixture();
    assert_eq!(fixture.raw.len(), INITIAL_ACCESS_TBS_LEN);
    assert_eq!(fixture.raw[0], 1);
    assert_eq!(fixture.raw[1], OBJECT_TYPE_ACCESS_AUTHORIZATION);
    assert_eq!(fixture.raw[1], 3);
    assert_eq!(fixture.raw[2], 1);
    assert_eq!(fixture.raw[3], 1);
    assert_eq!(fixture.raw[4], 1);
    assert_eq!(fixture.raw[48], AccessCapabilities::EDGE_ALLOWED.bits());
    assert_eq!(
        InitialAccessStatement::decode_tbs(&fixture.raw).expect("decode"),
        fixture.statement
    );

    let verified = verify(
        &fixture,
        &fixture.raw,
        &fixture.ed25519_signature,
        &fixture.mldsa65_signature,
        expected_access(),
        NOW,
    )
    .expect("verify initial access");

    assert_eq!(verified.net_id(), NET);
    assert_eq!(verified.device(), fixture.statement.device);
    assert_eq!(verified.device_id(), DEVICE);
    assert_eq!(verified.identity_generation(), DEVICE_GEN);
    assert_eq!(verified.access_epoch(), INITIAL_ACCESS_EPOCH);
    assert_eq!(verified.auth_epoch(), INITIAL_ACCESS_EPOCH);
    assert_eq!(verified.capabilities(), AccessCapabilities::EDGE_ALLOWED);
    assert!(verified.grants(AccessCapabilities::ATTACH));
    assert!(verified.grants(AccessCapabilities::ADDRESS));
    assert!(verified.grants(AccessCapabilities::BUSINESS));
    assert_eq!(verified.target_core_id(), CORE);
    assert_eq!(verified.target_core_generation(), CORE_GEN);
    assert_eq!(verified.validity(), (ACCESS_NOT_BEFORE, ACCESS_EXPIRES));
    assert_eq!(verified.expires(), ACCESS_EXPIRES);
    assert_eq!(verified.policy_digest(), fixture.policy.policy_digest());
    assert_eq!(
        verified.root_fingerprint(),
        fixture.pin.fingerprint().expect("fingerprint")
    );
    assert_eq!(
        verified.subject_hash(),
        DeviceSubject {
            device_id: DEVICE,
            identity_generation: DEVICE_GEN,
        }
        .hash()
    );
    assert!(verified.is_valid_at(ACCESS_NOT_BEFORE));
    assert!(verified.is_valid_at(ACCESS_EXPIRES - 1));
    assert!(!verified.is_valid_at(ACCESS_EXPIRES));
    assert!(verified.authorizes_attachment(
        NOW,
        NET,
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        CORE,
        CORE_GEN
    ));
    assert!(!verified.authorizes_attachment(
        NOW,
        OTHER_NET,
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        CORE,
        CORE_GEN
    ));
    assert!(!verified.authorizes_attachment(
        NOW,
        NET,
        DEVICE + 1,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        CORE,
        CORE_GEN
    ));
    assert!(!verified.authorizes_attachment(
        NOW,
        NET,
        DEVICE,
        DEVICE_GEN + 1,
        INITIAL_ACCESS_EPOCH,
        CORE,
        CORE_GEN
    ));
    assert!(!verified.authorizes_attachment(
        NOW,
        NET,
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH + 1,
        CORE,
        CORE_GEN
    ));
    assert!(!verified.authorizes_attachment(
        NOW,
        NET,
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        CORE + 1,
        CORE_GEN
    ));
    assert!(!verified.authorizes_attachment(
        NOW,
        NET,
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        CORE,
        CORE_GEN + 1
    ));
    assert!(!verified.authorizes_attachment(
        ACCESS_EXPIRES,
        NET,
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        CORE,
        CORE_GEN
    ));
}

#[test]
fn expected_subject_target_epoch_and_network_mismatches_fail() {
    let fixture = fixture();

    let mut expected = expected_access();
    expected.device_id = DEVICE + 1;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected,
            NOW
        ),
        Err(Error::WrongDevice)
    );

    let mut expected = expected_access();
    expected.identity_generation = DEVICE_GEN + 1;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected,
            NOW
        ),
        Err(Error::WrongIdentityGeneration)
    );

    let mut expected = expected_access();
    expected.access_epoch = INITIAL_ACCESS_EPOCH + 1;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected,
            NOW
        ),
        Err(Error::WrongAccessEpoch)
    );

    let mut expected = expected_access();
    expected.target_core_id = CORE + 1;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected,
            NOW
        ),
        Err(Error::WrongTargetCore)
    );

    let mut expected = expected_access();
    expected.target_core_generation = CORE_GEN + 1;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected,
            NOW
        ),
        Err(Error::WrongTargetGeneration)
    );

    let mut expected = expected_access();
    expected.net_id = OTHER_NET;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected,
            NOW
        ),
        Err(Error::WrongNetwork)
    );
}

#[test]
fn initial_only_kind_and_epoch_cannot_be_reauthorization() {
    let fixture = fixture();
    let mut expected = expected_access();
    expected.access_epoch = 2;
    let (raw, ed, pq) = signed_mutation(&fixture, 31, &2u64.to_be_bytes());
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected, NOW),
        Err(Error::InvalidAccessEpoch)
    );

    let (raw, ed, pq) = signed_mutation(&fixture, 3, &[2]);
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected_access(), NOW),
        Err(Error::UnsupportedKind)
    );

    let (raw, ed, pq) = signed_mutation(&fixture, 4, &[2]);
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected_access(), NOW),
        Err(Error::UnsupportedSubject)
    );
}

#[test]
fn forbidden_unknown_and_empty_capabilities_fail_closed() {
    let fixture = fixture();
    for (bits, error) in [
        (0u8, Error::EmptyCapabilities),
        (1 << 3, Error::ForbiddenCapability),
        (1 << 4, Error::ForbiddenCapability),
        (1 << 5, Error::ForbiddenCapability),
        (1 << 6, Error::ForbiddenCapability),
        (1 << 7, Error::UnknownCapability),
    ] {
        let (raw, ed, pq) = signed_mutation(&fixture, 48, &[bits]);
        assert_eq!(
            verify(&fixture, &raw, &ed, &pq, expected_access(), NOW),
            Err(error),
            "bitmap {bits:#010b}"
        );
    }

    assert_eq!(
        AccessCapabilities::from_bits(0),
        Err(Error::EmptyCapabilities)
    );
    assert_eq!(
        AccessCapabilities::from_bits(1 << 3),
        Err(Error::ForbiddenCapability)
    );
    assert_eq!(
        AccessCapabilities::from_bits(1 << 4),
        Err(Error::ForbiddenCapability)
    );
    assert_eq!(
        AccessCapabilities::from_bits(1 << 5),
        Err(Error::ForbiddenCapability)
    );
    assert_eq!(
        AccessCapabilities::from_bits(1 << 6),
        Err(Error::ForbiddenCapability)
    );
    assert_eq!(
        AccessCapabilities::from_bits(1 << 7),
        Err(Error::UnknownCapability)
    );
    for bits in 1..=AccessCapabilities::EDGE_ALLOWED.bits() {
        assert!(AccessCapabilities::from_bits(bits).is_ok());
    }

    let mut only_address = fixture.statement.clone();
    only_address.capabilities = AccessCapabilities::ADDRESS;
    let raw = only_address.encode_tbs().expect("address-only TBS");
    let (ed, pq) = signed(&fixture.root, &raw);
    let verified = verify(&fixture, &raw, &ed, &pq, expected_access(), NOW).expect("address-only");
    assert!(verified.grants(AccessCapabilities::ADDRESS));
    assert!(!verified.grants(AccessCapabilities::ATTACH));
    assert!(!verified.grants(AccessCapabilities::BUSINESS));
    assert!(!verified.authorizes_attachment(
        NOW,
        NET,
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        CORE,
        CORE_GEN
    ));
}

#[test]
fn network_policy_root_and_time_bindings_are_enforced() {
    let fixture = fixture();

    let mut other_network = fixture.statement.clone();
    other_network.net_id = OTHER_NET;
    let raw = other_network.encode_tbs().expect("other network TBS");
    let (ed, pq) = signed(&fixture.root, &raw);
    let mut expected = expected_access();
    expected.net_id = OTHER_NET;
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected, NOW),
        Err(Error::WrongNetwork)
    );

    let mut other_policy = fixture.statement.clone();
    other_policy.network_policy_digest = [0x77; 32];
    let raw = other_policy.encode_tbs().expect("other policy TBS");
    let (ed, pq) = signed(&fixture.root, &raw);
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected_access(), NOW),
        Err(Error::WrongPolicyDigest)
    );

    let other = root_keys(90);
    let other_pin = pin_for(&other, NET);
    let other_policy = policy_at(&other, &other_pin, NET, POLICY_NOT_BEFORE, POLICY_EXPIRES);
    assert_eq!(
        verify_initial_access(&InitialAccessVerification {
            statement: &fixture.raw,
            ed25519_signature: &fixture.ed25519_signature,
            mldsa65_signature: &fixture.mldsa65_signature,
            root: &fixture.pin,
            policy: &other_policy,
            expected: expected_access(),
            now_us: NOW,
        }),
        Err(Error::WrongRootFingerprint)
    );
    assert_eq!(
        verify_initial_access(&InitialAccessVerification {
            statement: &fixture.raw,
            ed25519_signature: &fixture.ed25519_signature,
            mldsa65_signature: &fixture.mldsa65_signature,
            root: &other_pin,
            policy: &fixture.policy,
            expected: expected_access(),
            now_us: NOW,
        }),
        Err(Error::WrongRootFingerprint)
    );

    let other_net_pin = pin_for(&other, OTHER_NET);
    let other_net_policy = policy_at(
        &other,
        &other_net_pin,
        OTHER_NET,
        POLICY_NOT_BEFORE,
        POLICY_EXPIRES,
    );
    assert_eq!(
        verify_initial_access(&InitialAccessVerification {
            statement: &fixture.raw,
            ed25519_signature: &fixture.ed25519_signature,
            mldsa65_signature: &fixture.mldsa65_signature,
            root: &fixture.pin,
            policy: &other_net_policy,
            expected: expected_access(),
            now_us: NOW,
        }),
        Err(Error::WrongNetwork)
    );

    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected_access(),
            ACCESS_NOT_BEFORE - 1
        ),
        Err(Error::NotYetValid)
    );
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected_access(),
            ACCESS_EXPIRES
        ),
        Err(Error::Expired)
    );
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature,
            expected_access(),
            POLICY_EXPIRES
        ),
        Err(Error::Expired)
    );

    let mut outlives_policy = fixture.statement.clone();
    outlives_policy.not_before = 500;
    outlives_policy.expires = 30_000;
    let raw = outlives_policy.encode_tbs().expect("policy-window TBS");
    let (ed, pq) = signed(&fixture.root, &raw);
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected_access(), 800),
        Err(Error::StalePolicy)
    );
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected_access(), 25_000),
        Err(Error::StalePolicy)
    );
}

#[test]
fn signature_domain_and_root_key_failures_are_rejected() {
    let fixture = fixture();

    let mut bad_ed = fixture.ed25519_signature.clone();
    bad_ed[0] ^= 1;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &bad_ed,
            &fixture.mldsa65_signature,
            expected_access(),
            NOW
        ),
        Err(Error::InvalidEdSignature)
    );

    let mut bad_pq = fixture.mldsa65_signature.clone();
    bad_pq[0] ^= 1;
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &bad_pq,
            expected_access(),
            NOW
        ),
        Err(Error::InvalidMlDsaSignature)
    );

    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature[..0],
            &fixture.mldsa65_signature,
            expected_access(),
            NOW
        ),
        Err(Error::MissingSignature)
    );
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature[..0],
            expected_access(),
            NOW
        ),
        Err(Error::MissingSignature)
    );
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature[..fixture.ed25519_signature.len() - 1],
            &fixture.mldsa65_signature,
            expected_access(),
            NOW
        ),
        Err(Error::InvalidSignatureLength)
    );
    assert_eq!(
        verify(
            &fixture,
            &fixture.raw,
            &fixture.ed25519_signature,
            &fixture.mldsa65_signature[..fixture.mldsa65_signature.len() - 1],
            expected_access(),
            NOW
        ),
        Err(Error::InvalidSignatureLength)
    );

    let other = root_keys(91);
    let (ed, pq) = signed(&other, &fixture.raw);
    assert_eq!(
        verify(&fixture, &fixture.raw, &ed, &pq, expected_access(), NOW),
        Err(Error::InvalidEdSignature)
    );

    let mut cross_domain = ATTACHMENT_DOMAIN.to_vec();
    cross_domain.extend_from_slice(&fixture.raw);
    let ed = sign(&fixture.root.ed, &cross_domain);
    let pq = sign(&fixture.root.pq, &cross_domain);
    assert_eq!(
        verify(&fixture, &fixture.raw, &ed, &pq, expected_access(), NOW),
        Err(Error::InvalidEdSignature)
    );

    for domain in [
        ATTACHMENT_DOMAIN,
        CORE_HOP_DOMAIN,
        EDGE_HOP_DOMAIN,
        REVOKE_GRANT_DOMAIN,
        STATIC_ASSIGNMENT_DOMAIN,
    ] {
        assert_ne!(SIGNING_DOMAIN, domain);
    }
}

#[test]
fn fixed_shape_rejects_wrong_constants_zero_fields_and_trailing_data() {
    let fixture = fixture();

    assert_eq!(
        InitialAccessStatement::decode_tbs(&fixture.raw[..fixture.raw.len() - 1]),
        Err(Error::InvalidLength)
    );
    let mut longer = fixture.raw.clone();
    longer.push(0);
    assert_eq!(
        InitialAccessStatement::decode_tbs(&longer),
        Err(Error::InvalidLength)
    );

    for (offset, value, error) in [
        (0, 2, Error::UnsupportedVersion),
        (1, 4, Error::WrongObjectType),
        (2, 2, Error::UnsupportedAuthority),
        (3, 2, Error::UnsupportedKind),
        (4, 2, Error::UnsupportedSubject),
    ] {
        let mut raw = fixture.raw.clone();
        raw[offset] = value;
        assert_eq!(InitialAccessStatement::decode_tbs(&raw), Err(error));
    }

    let (raw, ed, pq) = signed_mutation(&fixture, 97, &[1; 16]);
    assert_eq!(
        verify(&fixture, &raw, &ed, &pq, expected_access(), NOW),
        Err(Error::InvalidAuthorityRef)
    );

    let zero_net = [0u8; 16];
    let zero_device = [0u8; 2];
    let zero_generation = [0u8; 8];
    let epoch_two = 2u64.to_be_bytes();
    let target_zero = [0u8];
    let target_seventeen = [17u8];
    let zero_policy = [0u8; 32];
    let not_before = ACCESS_NOT_BEFORE.to_be_bytes();
    let out_of_range = (MAX_TRUSTED_TIME_US + 1).to_be_bytes();
    let cases: [(usize, &[u8], Error); 11] = [
        (5, &zero_net[..], Error::InvalidIdentifier),
        (21, &zero_device[..], Error::ZeroDevice),
        (23, &zero_generation[..], Error::ZeroIdentityGeneration),
        (31, &epoch_two[..], Error::InvalidAccessEpoch),
        (39, &target_zero[..], Error::InvalidTargetCore),
        (39, &target_seventeen[..], Error::InvalidTargetCore),
        (40, &zero_generation[..], Error::ZeroTargetGeneration),
        (49, &zero_policy[..], Error::ZeroPolicyDigest),
        (81, &zero_generation[..], Error::InvalidValidity),
        (89, &not_before[..], Error::InvalidValidity),
        (89, &out_of_range[..], Error::InvalidValidity),
    ];
    for (offset, bytes, error) in cases {
        let (raw, ed, pq) = signed_mutation(&fixture, offset, bytes);
        assert_eq!(
            verify(&fixture, &raw, &ed, &pq, expected_access(), NOW),
            Err(error),
            "offset {offset}"
        );
    }
}

#[test]
fn statement_validation_rejects_unrepresentable_or_absurd_fields() {
    let fixture = fixture();

    let mut bad = fixture.statement.clone();
    bad.net_id = [0; 16];
    assert_eq!(bad.encode_tbs(), Err(Error::InvalidIdentifier));

    let mut bad = fixture.statement.clone();
    bad.device.device_id = 0;
    assert_eq!(bad.encode_tbs(), Err(Error::ZeroDevice));

    let mut bad = fixture.statement.clone();
    bad.device.identity_generation = 0;
    assert_eq!(bad.encode_tbs(), Err(Error::ZeroIdentityGeneration));

    let mut bad = fixture.statement.clone();
    bad.access_epoch = 2;
    assert_eq!(bad.encode_tbs(), Err(Error::InvalidAccessEpoch));

    for target_core_id in [0, MAX_HOME_CORE_ID + 1] {
        let mut bad = fixture.statement.clone();
        bad.target_core_id = target_core_id;
        assert_eq!(bad.encode_tbs(), Err(Error::InvalidTargetCore));
    }

    let mut bad = fixture.statement.clone();
    bad.target_core_generation = 0;
    assert_eq!(bad.encode_tbs(), Err(Error::ZeroTargetGeneration));

    let mut bad = fixture.statement.clone();
    bad.network_policy_digest = [0; 32];
    assert_eq!(bad.encode_tbs(), Err(Error::ZeroPolicyDigest));

    let mut bad = fixture.statement.clone();
    bad.not_before = 0;
    assert_eq!(bad.encode_tbs(), Err(Error::InvalidValidity));

    let mut bad = fixture.statement.clone();
    bad.not_before = bad.expires;
    assert_eq!(bad.encode_tbs(), Err(Error::InvalidValidity));

    let mut bad = fixture.statement.clone();
    bad.expires = MAX_TRUSTED_TIME_US + 1;
    assert_eq!(bad.encode_tbs(), Err(Error::InvalidValidity));
}
