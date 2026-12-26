use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
use openssl::{
    pkey::{KeyType, PKey, Private},
    sha::sha256 as openssl_sha256,
    sign::Signer,
};

use super::*;
use crate::{
    VerifiedNetworkContext,
    v4_core_trust::{
        CoreHopAuthority, CoreHopStatement, CoreHopVerification, ExpectedCoreHop,
        SIGNING_DOMAIN as CORE_HOP_DOMAIN, VerifiedCoreHopKey, verify_core_hop_key_binding,
    },
    root_authorization::{NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope},
    verify_network_policy,
};

const NET: [u8; 16] = [0x42; 16];
const CORE: u8 = 2;
const CORE_GEN: u64 = 11;
const DEVICE: u16 = 7;
const DEVICE_GEN: u64 = 13;
const ACCESS_EPOCH: u64 = 4;
const ATTACH_EPOCH: u64 = 9;
const NOW: u64 = 1_500;
const ROOT_NOT_BEFORE: u64 = 1_000;
const ROOT_EXPIRES: u64 = 20_000;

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

fn root_keys() -> RootKeys {
    let (ed, pq) = pair(3);
    RootKeys { ed, pq }
}

fn pin(root: &RootKeys) -> NetworkRootPin {
    NetworkRootPin::provisioned(
        NET,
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

fn policy(root: &RootKeys, pin: &NetworkRootPin) -> VerifiedNetworkContext {
    let candidate = NetworkPolicyCandidate {
        net_id: NET,
        root_key_fingerprint: pin.fingerprint().expect("fingerprint"),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: 1,
        issued_at: ROOT_NOT_BEFORE,
        expires: ROOT_EXPIRES,
    };
    let raw = candidate.encode_tbs().expect("policy TBS");
    let message = NetworkPolicyCandidate::signature_input(&raw).expect("policy signing input");
    let ed = sign(&root.ed, &message);
    let pq = sign(&root.pq, &message);
    verify_network_policy(&raw, &ed, &pq, pin, NET, NOW)
        .expect("verify policy")
        .require_default_runtime()
        .expect("default policy")
}

#[allow(clippy::too_many_arguments)]
fn authorization(
    root: &RootKeys,
    core_id: u8,
    core_ed: &PKey<Private>,
    core_pq: &PKey<Private>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let candidate = RootAuthorizationCandidate {
        net_id: NET,
        issuer_key_id: b"core-operational".to_vec(),
        issuer_generation: 1,
        purpose: Purpose::CoreOperational,
        ed25519_public_key_der: core_ed.public_key_to_der().expect("core Ed SPKI"),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: core_pq.public_key_to_der().expect("core PQ SPKI"),
        scope: Scope::CoreOperational { core_id },
        not_before: ROOT_NOT_BEFORE,
        expires: ROOT_EXPIRES,
        chain_depth: 1,
        may_delegate: false,
    };
    let raw = candidate.encode_candidate().expect("authorization TBS");
    let mut message = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
    message.extend_from_slice(&raw);
    (raw, sign(&root.ed, &message), sign(&root.pq, &message))
}

fn hop(
    root: &RootKeys,
    pin: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    core_pq: &PKey<Private>,
) -> VerifiedCoreHopKey {
    let peer_spki = core_pq.public_key_to_der().expect("hop SPKI");
    let statement = CoreHopStatement {
        net_id: NET,
        core_id: CORE,
        identity_generation: CORE_GEN,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl_sha256(&peer_spki),
        network_policy_digest: policy.policy_digest(),
        not_before: ROOT_NOT_BEFORE,
        expires: ROOT_EXPIRES,
    };
    let raw = statement.encode_tbs().expect("hop TBS");
    let mut message = CORE_HOP_DOMAIN.to_vec();
    message.extend_from_slice(&raw);
    let ed = sign(&root.ed, &message);
    let pq = sign(&root.pq, &message);
    verify_core_hop_key_binding(&CoreHopVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        expected_core: ExpectedCoreHop::new(CORE, CORE_GEN).expect("expected core"),
        policy,
        verified_peer_spki_der: &peer_spki,
        now_us: NOW,
    })
    .expect("verified Core hop")
}

struct Fixture {
    root: RootKeys,
    pin: NetworkRootPin,
    policy: VerifiedNetworkContext,
    core_ed: PKey<Private>,
    core_pq: PKey<Private>,
    core: VerifiedCoreOperational,
    binding: ChannelBinding,
}

fn fixture() -> Fixture {
    let root = root_keys();
    let pin = pin(&root);
    let policy = policy(&root, &pin);
    let (core_ed, core_pq) = pair(21);
    let hop = hop(&root, &pin, &policy, &core_pq);
    let (raw, ed, pq) = authorization(&root, CORE, &core_ed, &core_pq);
    let core = verify_core_operational(&raw, &ed, &pq, &pin, &hop, NOW).expect("core auth");
    Fixture {
        root,
        pin,
        policy,
        core_ed,
        core_pq,
        core,
        binding: ChannelBinding::for_test([0x5a; 32]),
    }
}

pub(crate) struct DeviceFixture {
    pub(crate) identity: crate::v4_device_identity::VerifiedDeviceIdentity,
    pub(crate) ed: PKey<Private>,
    pub(crate) pq: PKey<Private>,
    pub(crate) other: crate::v4_device_identity::VerifiedDeviceIdentity,
}

/// Test-only real root -> IdentityAuthority -> DeviceIdentity chain.
fn device_identity(f: &Fixture) -> DeviceFixture {
    let (ia_ed, ia_pq) = pair(50);
    let (dev_ed, dev_pq) = pair(51);
    let ia = RootAuthorizationCandidate {
        net_id: NET, issuer_key_id: vec![50], issuer_generation: 1,
        purpose: Purpose::Identity,
        ed25519_public_key_der: ia_ed.public_key_to_der().unwrap(),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: ia_pq.public_key_to_der().unwrap(),
        scope: Scope::Identity { roles: vec![crate::NodeRole::Edge], home_cores: vec![CORE] },
        not_before: ROOT_NOT_BEFORE, expires: ROOT_EXPIRES, chain_depth: 1,
        may_delegate: false,
    };
    let raw = ia.encode_candidate().unwrap();
    let mut input = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
    input.extend_from_slice(&raw);
    let grant = crate::root_authorization::verify_raw(&raw, &sign(&f.root.ed, &input),
        &sign(&f.root.pq, &input), &f.pin, NET, NOW).unwrap();
    let statement = boreas_proto::v4_device_identity::DeviceIdentity {
        net_id: NET, issuer_key_id: vec![50], issuer_generation: 1,
        issuer_authorization_epoch: 1, device_id: DEVICE,
        identity_generation: DEVICE_GEN, seq: 1, not_before: ROOT_NOT_BEFORE,
        expires: ROOT_EXPIRES, previous_object_hash: None, home_core_id: CORE,
        ed25519_pub: dev_ed.raw_public_key().unwrap().try_into().unwrap(),
        mldsa_pub: dev_pq.raw_public_key().unwrap(), policy_epoch: 1, scope: vec![],
    };
    let expected = crate::v4_device_identity::ExpectedDevice {
        device_id: DEVICE, home_core_id: CORE, identity_generation: DEVICE_GEN,
        policy_epoch: 1, issuer_epoch: 1,
    };
    let identity_raw = crate::v4_device_identity::issue(&statement, &grant, &f.policy,
        expected, NOW, &ia_ed.private_key_to_der().unwrap(),
        &ia_pq.private_key_to_der().unwrap()).unwrap();
    let identity = crate::v4_device_identity::verify(&identity_raw, &grant, &f.policy,
        expected, NOW).unwrap();
    // A second valid root/IA-signed identity demonstrates that signature
    // validity alone does not authorize the expected attachment's keys.
    let (other_ed, other_pq) = pair(52);
    let mut statement = statement;
    statement.seq = 2;
    statement.ed25519_pub = other_ed.raw_public_key().unwrap().try_into().unwrap();
    statement.mldsa_pub = other_pq.raw_public_key().unwrap();
    let other_raw = crate::v4_device_identity::issue(&statement, &grant, &f.policy,
        expected, NOW, &ia_ed.private_key_to_der().unwrap(),
        &ia_pq.private_key_to_der().unwrap()).unwrap();
    let other = crate::v4_device_identity::verify(&other_raw, &grant, &f.policy,
        expected, NOW).unwrap();
    DeviceFixture { identity, ed: dev_ed, pq: dev_pq, other }
}

pub(crate) struct AckFixture {
    pub(crate) identity: crate::v4_device_identity::VerifiedDeviceIdentity,
    pub(crate) other: crate::v4_device_identity::VerifiedDeviceIdentity,
    pub(crate) device_ed: PKey<Private>,
    pub(crate) device_pq: PKey<Private>,
    pub(crate) core: VerifiedCoreOperational,
    pub(crate) directory: crate::v4_address_directory::VerifiedDirectory,
    pub(crate) attachment: VerifiedAttachmentGrant,
    pub(crate) binding: crate::v4_lease::LeaseBinding,
    pub(crate) certificate: Vec<u8>,
}

pub(crate) fn ack_fixture() -> AckFixture {
    let f = fixture();
    let (_, attachment) = address_tokens_from(&f, crate::v4_access::AccessCapabilities::EDGE_ALLOWED);
    let device = device_identity(&f);
    let d = crate::v4_address_directory::Directory {
        net: NET, policy_digest: f.policy.policy_digest(), sequence: 1,
        not_before: 1200, expires: 10000,
        ranges: vec![crate::v4_address_directory::Range {
            core: CORE, allocator_epoch: 1, first: 0x0a140101, last: 0x0a140102,
        }], static_reservations: vec![],
    };
    let raw = d.encode().unwrap();
    let mut input = crate::v4_address_directory::DOMAIN.to_vec();
    input.extend_from_slice(&raw);
    let directory = crate::v4_address_directory::verify(&raw, &sign(&f.root.ed, &input),
        &sign(&f.root.pq, &input), &f.pin, &f.policy, 1, openssl_sha256(&raw), NOW).unwrap();
    let address = crate::v4_lease::LeaseAddress::new(std::net::Ipv4Addr::new(10, 20, 1, 1)).unwrap();
    let binding = crate::v4_lease::LeaseBinding::new(
        crate::v4_lease::LeaseId::from_bytes([0x71; 16]),
        crate::v4_lease::SessionId::from_bytes(attachment.session_id().as_bytes()),
        address, crate::v4_lease::CoreId::new(CORE).unwrap(),
        crate::v4_lease::AllocatorEpoch::new(1).unwrap(),
        crate::v4_lease::LeaseEpoch::new(1).unwrap(),
    );
    let signer = crate::v4_dynamic_lease::LeaseSigner::new(f.core.clone(),
        &f.core_ed.private_key_to_der().unwrap(), &f.core_pq.private_key_to_der().unwrap()).unwrap();
    let certificate = signer.sign(&directory, &attachment, binding, NOW, NOW + 100, NOW)
        .unwrap().encode().unwrap();
    AckFixture { identity: device.identity, other: device.other,
        device_ed: device.ed, device_pq: device.pq, core: f.core, directory,
        attachment, binding, certificate }
}

fn signer(fixture: &Fixture) -> CoreAttachmentSigner {
    CoreAttachmentSigner::new(
        fixture.core.clone(),
        fixture.binding,
        &fixture
            .core_ed
            .private_key_to_der()
            .expect("core Ed private DER"),
        &fixture
            .core_pq
            .private_key_to_der()
            .expect("core PQ private DER"),
    )
    .expect("core signer")
}

fn grant(binding: ChannelBinding, attach_epoch: u64, expires: u64) -> AttachmentGrant {
    AttachmentGrant::new(
        binding,
        NET,
        [0x11; 16],
        DEVICE,
        DEVICE_GEN,
        ACCESS_EPOCH,
        attach_epoch,
        CORE,
        CORE_GEN,
        [0x21; 32],
        [0x22; 32],
        1_400,
        expires,
    )
    .expect("grant")
}

fn expectation() -> AttachmentExpectation {
    AttachmentExpectation {
        net_id: NET,
        device_id: DEVICE,
        identity_generation: DEVICE_GEN,
        access_epoch: ACCESS_EPOCH,
        target_core_id: CORE,
        target_core_generation: CORE_GEN,
        client_nonce: [0x21; 32],
        server_nonce: [0x22; 32],
    }
}

fn verify(
    fixture: &Fixture,
    signed: &SignedAttachmentGrant,
    expected: &AttachmentExpectation,
    binding: ChannelBinding,
    previous: Option<u64>,
    now_us: u64,
) -> Result<VerifiedAttachmentGrant, Error> {
    verify_attachment_grant(&AttachmentGrantVerification {
        signed,
        core: &fixture.core,
        binding,
        expected,
        previous_attach_epoch: previous,
        now_us,
    })
}

#[test]
fn real_root_authorization_and_core_signature_round_trip() {
    let fixture = fixture();
    assert_eq!(fixture.core.core_id(), CORE);
    assert_eq!(fixture.core.identity_generation(), CORE_GEN);
    assert_eq!(fixture.core.policy_digest(), fixture.policy.policy_digest());
    let signer = signer(&fixture);
    let grant = grant(fixture.binding, ATTACH_EPOCH, 10_000);
    let signed = signer.sign(&grant, NOW).expect("sign grant");
    assert_eq!(signed.tbs().len(), ATTACHMENT_TBS_LEN);
    assert_eq!(signed.tbs()[1], OBJECT_TYPE_ATTACHMENT_GRANT);

    let verified = verify(
        &fixture,
        &signed,
        &expectation(),
        fixture.binding,
        None,
        NOW,
    )
    .expect("verify grant");
    assert_eq!(verified.device_id(), DEVICE);
    assert_eq!(verified.identity_generation(), DEVICE_GEN);
    assert_eq!(verified.attach_epoch(), ATTACH_EPOCH);
    assert_eq!(verified.target_core_id(), CORE);
    assert_eq!(verified.target_core_generation(), CORE_GEN);
    assert_eq!(verified.session_id(), grant.session_id());
    assert_eq!(
        verified.attachment_facts().session_id,
        verified.session_id().as_bytes()
    );
    assert_eq!(verified.attachment_facts().subject, verified.subject_hash());
}

#[test]
fn attach_epoch_is_strictly_monotonic_and_replay_is_rejected() {
    let fixture = fixture();
    let signer = signer(&fixture);
    let signed = signer
        .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
        .expect("sign");
    let verified = verify(
        &fixture,
        &signed,
        &expectation(),
        fixture.binding,
        None,
        NOW,
    )
    .expect("first accept");
    assert_eq!(
        verify(
            &fixture,
            &signed,
            &expectation(),
            fixture.binding,
            Some(verified.attach_epoch()),
            NOW
        ),
        Err(Error::StaleAttachEpoch)
    );
    assert_eq!(
        verify(
            &fixture,
            &signed,
            &expectation(),
            fixture.binding,
            Some(verified.attach_epoch() - 1),
            NOW
        )
        .map(|value| value.attach_epoch()),
        Ok(ATTACH_EPOCH)
    );
}

#[test]
fn session_binding_device_access_target_and_nonce_mismatches_fail() {
    let fixture = fixture();
    let mut expected = expectation();

    expected.device_id = DEVICE + 1;
    assert_eq!(
        verify(
            &fixture,
            &signer(&fixture)
                .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
                .unwrap(),
            &expected,
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::DeviceMismatch)
    );

    expected = expectation();
    expected.identity_generation += 1;
    assert_eq!(
        verify(
            &fixture,
            &signer(&fixture)
                .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
                .unwrap(),
            &expected,
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::GenerationMismatch)
    );

    expected = expectation();
    expected.access_epoch += 1;
    assert_eq!(
        verify(
            &fixture,
            &signer(&fixture)
                .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
                .unwrap(),
            &expected,
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::AccessEpochMismatch)
    );

    expected = expectation();
    expected.target_core_id += 1;
    assert_eq!(
        verify(
            &fixture,
            &signer(&fixture)
                .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
                .unwrap(),
            &expected,
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::TargetCoreMismatch)
    );

    expected = expectation();
    expected.target_core_generation += 1;
    assert_eq!(
        verify(
            &fixture,
            &signer(&fixture)
                .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
                .unwrap(),
            &expected,
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::TargetGenerationMismatch)
    );

    expected = expectation();
    expected.client_nonce[0] ^= 1;
    assert_eq!(
        verify(
            &fixture,
            &signer(&fixture)
                .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
                .unwrap(),
            &expected,
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::NonceMismatch)
    );

    // A grant signed over another exporter binding cannot be replayed here.
    let other_binding = ChannelBinding::for_test([0x99; 32]);
    let other_signer = CoreAttachmentSigner::new(
        fixture.core.clone(),
        other_binding,
        &fixture.core_ed.private_key_to_der().unwrap(),
        &fixture.core_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let signed = other_signer
        .sign(&grant(other_binding, ATTACH_EPOCH, 10_000), NOW)
        .unwrap();
    assert_eq!(
        verify(
            &fixture,
            &signed,
            &expectation(),
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::SessionMismatch)
    );
}

#[test]
fn validity_is_half_open_and_not_yet_valid_is_rejected() {
    let fixture = fixture();
    let signer = signer(&fixture);

    let expired_grant = grant(fixture.binding, ATTACH_EPOCH, NOW);
    let signed = signer
        .sign(&expired_grant, NOW - 1)
        .expect("sign before expiry");
    assert_eq!(
        verify(
            &fixture,
            &signed,
            &expectation(),
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::Expired)
    );

    let future = AttachmentGrant::new(
        fixture.binding,
        NET,
        [0x11; 16],
        DEVICE,
        DEVICE_GEN,
        ACCESS_EPOCH,
        ATTACH_EPOCH + 1,
        CORE,
        CORE_GEN,
        [0x21; 32],
        [0x22; 32],
        NOW + 1,
        10_000,
    )
    .expect("future grant");
    assert_eq!(signer.sign(&future, NOW), Err(Error::NotYetValid));
}

#[test]
fn wrong_signature_and_wrong_runtime_key_fail() {
    let fixture = fixture();
    let signer = signer(&fixture);
    let signed = signer
        .sign(&grant(fixture.binding, ATTACH_EPOCH, 10_000), NOW)
        .unwrap();

    let mut bad_ed = signed.ed25519_signature().to_vec();
    bad_ed[0] ^= 1;
    let tampered = SignedAttachmentGrant::from_parts(
        signed.tbs().to_vec(),
        bad_ed,
        signed.mldsa65_signature().to_vec(),
    );
    assert_eq!(
        verify(
            &fixture,
            &tampered,
            &expectation(),
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::InvalidEdSignature)
    );

    let mut bad_pq = signed.mldsa65_signature().to_vec();
    bad_pq[0] ^= 1;
    let tampered = SignedAttachmentGrant::from_parts(
        signed.tbs().to_vec(),
        signed.ed25519_signature().to_vec(),
        bad_pq,
    );
    assert_eq!(
        verify(
            &fixture,
            &tampered,
            &expectation(),
            fixture.binding,
            None,
            NOW
        ),
        Err(Error::InvalidMlDsaSignature)
    );

    // The NetworkRoot key is not a runtime delegated Core key.
    assert_eq!(
        CoreAttachmentSigner::new(
            fixture.core.clone(),
            fixture.binding,
            &fixture.root.ed.private_key_to_der().unwrap(),
            &fixture.root.pq.private_key_to_der().unwrap(),
        )
        .err(),
        Some(Error::KeyMismatch)
    );
}

#[test]
fn root_authorization_scope_and_hop_key_binding_are_enforced() {
    let fixture = fixture();
    let policy = policy(&fixture.root, &fixture.pin);
    let hop = hop(&fixture.root, &fixture.pin, &policy, &fixture.core_pq);

    let (raw, ed, pq) = authorization(&fixture.root, CORE + 1, &fixture.core_ed, &fixture.core_pq);
    assert_eq!(
        verify_core_operational(&raw, &ed, &pq, &fixture.pin, &hop, NOW).err(),
        Some(Error::WrongScope)
    );

    let (other_ed, other_pq) = pair(31);
    let (raw, ed, pq) = authorization(&fixture.root, CORE, &other_ed, &other_pq);
    assert_eq!(
        verify_core_operational(&raw, &ed, &pq, &fixture.pin, &hop, NOW).err(),
        Some(Error::WrongHopKey)
    );
}

#[test]
fn malformed_grants_and_zero_fields_fail_closed() {
    let binding = ChannelBinding::for_test([0x5a; 32]);
    let mut bad = grant(binding, ATTACH_EPOCH, 10_000);
    bad.device_id = 0;
    assert_eq!(bad.encode_tbs().err(), Some(Error::ZeroDevice));

    let mut bad = grant(binding, ATTACH_EPOCH, 10_000);
    bad.client_nonce = bad.server_nonce;
    assert_eq!(bad.encode_tbs().err(), Some(Error::InvalidNonces));

    let mut bad = grant(binding, ATTACH_EPOCH, 10_000);
    bad.target_core_id = 0;
    assert_eq!(bad.encode_tbs().err(), Some(Error::InvalidTargetCore));

    let mut bad = grant(binding, ATTACH_EPOCH, 10_000);
    bad.not_before = 0;
    assert_eq!(bad.encode_tbs().err(), Some(Error::InvalidValidity));

    assert_eq!(
        AttachmentGrant::decode_tbs(&[0u8; ATTACHMENT_TBS_LEN - 1]).err(),
        Some(Error::InvalidGrant)
    );

    let mut wrong_type = grant(binding, ATTACH_EPOCH, 10_000)
        .encode_tbs()
        .expect("TBS");
    wrong_type[1] = 3;
    assert_eq!(
        AttachmentGrant::decode_tbs(&wrong_type).err(),
        Some(Error::InvalidGrant)
    );
}

// Real dual-signed tokens for the address integration tests; never compiled into
// production. The runtime authority and durability adapters remain separate.
pub(crate) fn address_test_tokens(
    capabilities: crate::v4_access::AccessCapabilities,
) -> (
    crate::v4_access::VerifiedInitialAccess,
    VerifiedAttachmentGrant,
) {
    address_tokens_from(&fixture(), capabilities)
}
fn address_tokens_from(
    f: &Fixture,
    capabilities: crate::v4_access::AccessCapabilities,
) -> (
    crate::v4_access::VerifiedInitialAccess,
    VerifiedAttachmentGrant,
) {
    use crate::v4_access::{
        ExpectedInitialAccess, INITIAL_ACCESS_EPOCH, InitialAccessStatement,
        InitialAccessVerification, SIGNING_DOMAIN as ACCESS_DOMAIN, verify_initial_access,
    };
    use crate::v4_static_trust::DeviceSubject;
    let statement = InitialAccessStatement {
        net_id: NET,
        device: DeviceSubject {
            device_id: DEVICE,
            identity_generation: DEVICE_GEN,
        },
        access_epoch: INITIAL_ACCESS_EPOCH,
        target_core_id: CORE,
        target_core_generation: CORE_GEN,
        capabilities,
        network_policy_digest: f.policy.policy_digest(),
        not_before: 1_200,
        expires: 10_000,
    };
    let raw = statement.encode_tbs().unwrap();
    let mut message = ACCESS_DOMAIN.to_vec();
    message.extend_from_slice(&raw);
    let ed = sign(&f.root.ed, &message);
    let pq = sign(&f.root.pq, &message);
    let expected = ExpectedInitialAccess {
        net_id: NET,
        device_id: DEVICE,
        identity_generation: DEVICE_GEN,
        access_epoch: INITIAL_ACCESS_EPOCH,
        target_core_id: CORE,
        target_core_generation: CORE_GEN,
    };
    let access = verify_initial_access(&InitialAccessVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: &f.pin,
        policy: &f.policy,
        expected,
        now_us: NOW,
    })
    .unwrap();
    let grant = AttachmentGrant::new(
        f.binding,
        NET,
        [0x11; 16],
        DEVICE,
        DEVICE_GEN,
        INITIAL_ACCESS_EPOCH,
        ATTACH_EPOCH,
        CORE,
        CORE_GEN,
        [0x21; 32],
        [0x22; 32],
        1_400,
        10_000,
    )
    .unwrap();
    let signed = signer(f).sign(&grant, NOW).unwrap();
    let mut expected = expectation();
    expected.access_epoch = INITIAL_ACCESS_EPOCH;
    let attachment = verify(f, &signed, &expected, f.binding, None, NOW).unwrap();
    (access, attachment)
}

#[test]
fn dynamic_lease_dual_signatures_bind_session_directory_and_expiry() {
    use crate::v4_address_directory::{Directory, Range};
    use crate::v4_dynamic_lease::{LeaseSigner, SignedLease};
    use crate::v4_lease::{
        AllocatorEpoch, CoreId, LeaseAddress, LeaseBinding, LeaseEpoch, LeaseId,
        SessionId as LeaseSession,
    };
    let f = fixture();
    let grant = grant(f.binding, ATTACH_EPOCH, 10_000);
    let signed_attachment = signer(&f).sign(&grant, NOW).unwrap();
    let attachment = verify(&f, &signed_attachment, &expectation(), f.binding, None, NOW).unwrap();
    let d = Directory {
        net: NET,
        policy_digest: f.policy.policy_digest(),
        sequence: 1,
        not_before: 1200,
        expires: 10000,
        ranges: vec![Range {
            core: CORE,
            allocator_epoch: 1,
            first: 0x0a140101,
            last: 0x0a140102,
        }],
        static_reservations: vec![],
    };
    let raw = d.encode().unwrap();
    let mut message = crate::v4_address_directory::DOMAIN.to_vec();
    message.extend_from_slice(&raw);
    let directory = crate::v4_address_directory::verify(
        &raw,
        &sign(&f.root.ed, &message),
        &sign(&f.root.pq, &message),
        &f.pin,
        &f.policy,
        1,
        openssl_sha256(&raw),
        NOW,
    )
    .unwrap();
    let lease_signer = LeaseSigner::new(
        f.core.clone(),
        &f.core_ed.private_key_to_der().unwrap(),
        &f.core_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let binding = LeaseBinding::new(
        LeaseId::from_bytes([7; 16]),
        LeaseSession::from_bytes(attachment.session_id().as_bytes()),
        LeaseAddress::new(std::net::Ipv4Addr::new(10, 20, 1, 1)).unwrap(),
        CoreId::new(CORE).unwrap(),
        AllocatorEpoch::new(1).unwrap(),
        LeaseEpoch::new(1).unwrap(),
    );
    let cert = lease_signer
        .sign(&directory, &attachment, binding, NOW, NOW + 10, NOW)
        .unwrap();
    assert_eq!(cert.tbs.len(), crate::v4_dynamic_lease::TBS_LEN);
    assert_eq!(
        cert.encode().unwrap().len(),
        crate::v4_dynamic_lease::ENVELOPE_LEN
    );
    let raw_cert = cert.encode().unwrap();
    let decoded = SignedLease::decode(&raw_cert).unwrap();
    let accepted = crate::v4_dynamic_lease::verify_envelope(
        &raw_cert, &f.core, &directory, &attachment, NOW,
    ).unwrap();
    assert_eq!(accepted.binding(), binding);
    assert_eq!((accepted.issued(), accepted.expires()), (NOW, NOW + 10));
    assert!(crate::v4_dynamic_lease::verify_envelope(
        &raw_cert, &f.core, &directory, &attachment, NOW + 10,
    ).is_err());
    assert!(crate::v4_dynamic_lease::verify_envelope(
        &raw_cert[..raw_cert.len() - 1], &f.core, &directory, &attachment, NOW,
    ).is_err());
    for offset in [89, 106, 130, 146, crate::v4_dynamic_lease::TBS_LEN,
        crate::v4_dynamic_lease::TBS_LEN + 64] {
        let mut tampered = raw_cert.clone();
        tampered[offset] ^= 1;
        assert!(crate::v4_dynamic_lease::verify_envelope(
            &tampered, &f.core, &directory, &attachment, NOW,
        ).is_err());
    }
    assert!(
        crate::v4_dynamic_lease::verify(
            &decoded,
            &f.core,
            &directory,
            &attachment,
            binding,
            NOW,
            NOW + 10,
            NOW
        )
        .is_ok()
    );
    assert!(
        crate::v4_dynamic_lease::verify(
            &decoded,
            &f.core,
            &directory,
            &attachment,
            binding,
            NOW,
            NOW + 11,
            NOW
        )
        .is_err()
    );
    let other = LeaseBinding::new(
        binding.lease_id(),
        LeaseSession::from_bytes([9; 16]),
        binding.address(),
        binding.allocator(),
        binding.allocator_epoch(),
        binding.lease_epoch(),
    );
    assert!(
        crate::v4_dynamic_lease::verify(
            &decoded,
            &f.core,
            &directory,
            &attachment,
            other,
            NOW,
            NOW + 10,
            NOW
        )
        .is_err()
    );
    let mut bad = decoded.clone();
    bad.ed25519[0] ^= 1;
    assert!(
        crate::v4_dynamic_lease::verify(
            &bad,
            &f.core,
            &directory,
            &attachment,
            binding,
            NOW,
            NOW + 10,
            NOW
        )
        .is_err()
    );
    let mut bad = decoded;
    bad.mldsa65[0] ^= 1;
    assert!(
        crate::v4_dynamic_lease::verify(
            &bad,
            &f.core,
            &directory,
            &attachment,
            binding,
            NOW,
            NOW + 10,
            NOW
        )
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn dynamic_certificate_is_persisted_before_publication_and_replayed_exactly() {
    use crate::v4_access::AccessCapabilities;
    use crate::v4_address::{
        Allocator, AuthorityRejected, LiveAuthority, Operation, Pool, Snapshot,
    };
    use crate::v4_address_directory::{Directory, Range};
    use crate::v4_address_store::{FileStore, LocalCheckpoint};
    use crate::v4_dynamic_lease::LeaseSigner;
    use crate::v4_lease::{
        AckCorrelation, AllocatorContext, AllocatorEpoch, CoreId, LeaseAck, LeaseAddress,
        LeaseDuration, LeaseId, LeaseTime, RequestNonce,
    };
    use std::os::unix::fs::MetadataExt;
    struct Gate;
    struct FailingStore<S> {
        inner: S,
        fail: std::rc::Rc<std::cell::Cell<bool>>,
    }
    impl<S: crate::v4_address::DurableStore> crate::v4_address::DurableStore for FailingStore<S> {
        fn load(&mut self) -> Result<Snapshot, crate::v4_address::StoreError> {
            self.inner.load()
        }
        fn owner_fencing_token(&mut self) -> Result<u64, crate::v4_address::StoreError> {
            self.inner.owner_fencing_token()
        }
        fn verify_fence(&mut self) -> Result<(), crate::v4_address::StoreError> {
            self.inner.verify_fence()
        }
        fn commit(&mut self, image: &Snapshot) -> Result<(), crate::v4_address::StoreError> {
            self.inner.commit(image)?;
            if self.fail.get() {
                return Err(crate::v4_address::StoreError);
            }
            Ok(())
        }
    }
    impl LiveAuthority for Gate {
        fn check(
            &mut self,
            _: &VerifiedAttachmentGrant,
            operation: Operation,
            _: LeaseTime,
        ) -> Result<(), AuthorityRejected> {
            // This gate is not AddressAuthority. It still refuses operations
            // the test does not authenticate, and directory_matches below
            // refuses a directory that is not this pool.
            match operation {
                Operation::Allocate { .. }
                | Operation::Issue(_)
                | Operation::Acknowledge { .. }
                | Operation::Renew(_)
                | Operation::Route(_) => Ok(()),
                Operation::Static(_) | Operation::StaticRoute(_) | Operation::Release(_) => {
                    Err(AuthorityRejected)
                }
            }
        }
        fn directory_matches(
            &self,
            directory: &crate::v4_address_directory::VerifiedDirectory,
            pool: &Pool,
            now: LeaseTime,
        ) -> bool {
            directory.net_id() == *pool.context().net().as_bytes()
                && directory.sequence() == 1
                && now.micros() >= directory.validity().0
                && now.micros() < directory.validity().1
                && pool
                    .addresses()
                    .iter()
                    .all(|address| directory.owns(pool.context().core().id(), pool.context().epoch().value(), *address))
        }
    }
    let f = fixture();
    let (access, attachment) = address_tokens_from(&f, AccessCapabilities::EDGE_ALLOWED);
    let d = Directory {
        net: NET,
        policy_digest: f.policy.policy_digest(),
        sequence: 1,
        not_before: 1200,
        expires: 10000,
        ranges: vec![Range {
            core: CORE,
            allocator_epoch: 1,
            first: 0x0a140101,
            last: 0x0a140102,
        }],
        static_reservations: vec![],
    };
    let raw = d.encode().unwrap();
    let mut msg = crate::v4_address_directory::DOMAIN.to_vec();
    msg.extend_from_slice(&raw);
    let directory = crate::v4_address_directory::verify(
        &raw,
        &sign(&f.root.ed, &msg),
        &sign(&f.root.pq, &msg),
        &f.pin,
        &f.policy,
        1,
        openssl_sha256(&raw),
        NOW,
    )
    .unwrap();
    let signer = LeaseSigner::new(
        f.core.clone(),
        &f.core_ed.private_key_to_der().unwrap(),
        &f.core_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let duration = |v| LeaseDuration::from_micros(v).unwrap();
    let context = AllocatorContext::new(
        crate::v4_lease::NetId::from_bytes(NET),
        CoreId::new(CORE).unwrap(),
        AllocatorEpoch::new(1).unwrap(),
        duration(10),
        duration(100),
        duration(20),
        duration(40),
    )
    .unwrap();
    let pool = Pool::new(
        context,
        vec![LeaseAddress::new(std::net::Ipv4Addr::new(10, 20, 1, 1)).unwrap()],
        vec![],
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "boreas-signed-address-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let owner = std::fs::metadata(&dir).unwrap().uid();
    let cp_path = dir.join("checkpoint");
    let path = dir.join("lease");
    let failed_cp = LocalCheckpoint::create(&dir.join("failed-checkpoint"), owner).unwrap();
    let failed_file = FileStore::create(
        &dir.join("failed-lease"),
        owner,
        failed_cp,
        &Snapshot::initial(pool.clone(), LeaseTime::from_micros(NOW)),
    )
    .unwrap();
    let fail = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut failed = Allocator::recover(
        FailingStore {
            inner: failed_file,
            fail: fail.clone(),
        },
        Gate,
        pool.clone(),
        LeaseTime::from_micros(NOW),
    )
    .unwrap();
    let (failed_binding, _) = failed
        .allocate(
            &access,
            &attachment,
            RequestNonce::from_bytes([21; 16]),
            LeaseId::from_bytes([22; 16]),
            LeaseTime::from_micros(NOW),
        )
        .unwrap();
    fail.set(true);
    assert!(
        failed
            .issue_certificate(
                &access,
                &attachment,
                &directory,
                &signer,
                failed_binding,
                LeaseTime::from_micros(NOW)
            )
            .is_err()
    );
    assert!(
        failed
            .issue_certificate(
                &access,
                &attachment,
                &directory,
                &signer,
                failed_binding,
                LeaseTime::from_micros(NOW)
            )
            .is_err()
    );
    drop(failed);
    let cp = LocalCheckpoint::create(&cp_path, owner).unwrap();
    let store = FileStore::create(
        &path,
        owner,
        cp,
        &Snapshot::initial(pool.clone(), LeaseTime::from_micros(NOW)),
    )
    .unwrap();
    let mut a = Allocator::recover(store, Gate, pool.clone(), LeaseTime::from_micros(NOW)).unwrap();
    let nonce = RequestNonce::from_bytes([1; 16]);
    let id = LeaseId::from_bytes([2; 16]);
    let (binding, _) = a
        .allocate(&access, &attachment, nonce, id, LeaseTime::from_micros(NOW))
        .unwrap();
    let early_ack = LeaseAck::new(
        id,
        binding.lease_epoch(),
        binding.session_id(),
        binding.address(),
        AckCorrelation::from_bytes([4; 16]),
    );
    assert!(
        a.acknowledge_for_test(
            &access,
            &attachment,
            binding,
            early_ack,
            LeaseTime::from_micros(NOW)
        )
        .is_err()
    );
    let cert = a
        .issue_certificate(
            &access,
            &attachment,
            &directory,
            &signer,
            binding,
            LeaseTime::from_micros(NOW),
        )
        .unwrap()
        .encode()
        .unwrap();
    let request = boreas_proto::v4::address::Message::Allocate { nonce: [1; 16] };
    let (replayed_binding, response) = a
        .assign_request(
            &access,
            &attachment,
            &directory,
            &signer,
            &request,
            LeaseId::from_bytes([99; 16]),
            LeaseTime::from_micros(NOW + 1),
        )
        .unwrap();
    assert_eq!(replayed_binding, binding);
    let wire = response.encode().unwrap();
    let retry = match boreas_proto::v4::address::Message::decode(&wire).unwrap() {
        boreas_proto::v4::address::Message::Assign { certificate } => certificate,
        _ => panic!("expected assignment"),
    };
    assert_eq!(cert, retry);
    let envelope = crate::v4_dynamic_lease::SignedLease::decode(&retry).unwrap();
    crate::v4_dynamic_lease::verify(
        &envelope,
        &f.core,
        &directory,
        &attachment,
        binding,
        NOW,
        NOW + 100,
        NOW + 1,
    )
    .unwrap();
    assert!(
        crate::v4_dynamic_lease::verify(
            &envelope,
            &f.core,
            &directory,
            &attachment,
            binding,
            NOW,
            NOW + 100,
            NOW + 100
        )
        .is_err()
    );
    for ed in [true, false] {
        let mut invalid = envelope.clone();
        if ed {
            invalid.ed25519[0] ^= 1;
        } else {
            invalid.mldsa65[0] ^= 1;
        }
        assert!(
            crate::v4_dynamic_lease::verify(
                &invalid,
                &f.core,
                &directory,
                &attachment,
                binding,
                NOW,
                NOW + 100,
                NOW + 1
            )
            .is_err()
        );
    }
    assert!(
        std::fs::read(&path)
            .unwrap()
            .windows(cert.len())
            .any(|window| window == cert)
    );
    let ack = LeaseAck::new(
        id,
        binding.lease_epoch(),
        binding.session_id(),
        binding.address(),
        AckCorrelation::from_bytes([4; 16]),
    );
    a.acknowledge_for_test(
        &access,
        &attachment,
        binding,
        ack,
        LeaseTime::from_micros(NOW + 2),
    )
    .unwrap();
    assert!(
        a.routable(
            &access,
            &attachment,
            binding,
            LeaseTime::from_micros(NOW + 2)
        )
        .unwrap()
    );
    // The signed lease remains valid after the ACK deadline, but ACTIVE
    // cannot outlive the signed lease even when the row expires later.
    assert!(a.acknowledge_for_test(
        &access,
        &attachment,
        binding,
        ack,
        LeaseTime::from_micros(NOW + 100),
    ).is_err());
    assert!(!a.routable(
        &access,
        &attachment,
        binding,
        LeaseTime::from_micros(NOW + 100),
    ).unwrap());
    assert!(a.renew(
        &access,
        &attachment,
        binding,
        LeaseTime::from_micros(NOW + 100),
    ).is_err());
    assert!(
        a.issue_certificate(
            &access,
            &attachment,
            &directory,
            &signer,
            binding,
            LeaseTime::from_micros(NOW + 100)
        )
        .is_err()
    );
    let mut lock_name = cp_path.as_os_str().to_os_string();
    lock_name.push(".lock");
    let lock = std::path::PathBuf::from(lock_name);
    std::fs::rename(&lock, dir.join("detached-lock")).unwrap();
    std::fs::write(&lock, b"").unwrap();
    assert!(
        a.routable(
            &access,
            &attachment,
            binding,
            LeaseTime::from_micros(NOW + 100)
        )
        .is_err()
    );
    assert!(
        a.routable(
            &access,
            &attachment,
            binding,
            LeaseTime::from_micros(NOW + 100)
        )
        .is_err()
    );
    drop(a);
    std::fs::remove_file(&lock).unwrap();
    std::fs::rename(dir.join("detached-lock"), &lock).unwrap();
    let cp = LocalCheckpoint::open(&cp_path, owner).unwrap();
    let store = FileStore::open(&path, owner, cp).unwrap();
    let mut a = Allocator::recover(store, Gate, pool, LeaseTime::from_micros(NOW + 101)).unwrap();
    assert!(
        a.issue_certificate(
            &access,
            &attachment,
            &directory,
            &signer,
            binding,
            LeaseTime::from_micros(NOW + 101)
        )
        .is_err()
    );
    assert!(
        a.allocate(
            &access,
            &attachment,
            nonce,
            id,
            LeaseTime::from_micros(NOW + 101)
        )
        .is_err()
    );
    for item in [
        crate::v4_lease::CleanupItem::SessionClosed,
        crate::v4_lease::CleanupItem::RouteWithdrawn,
        crate::v4_lease::CleanupItem::SendQueueDrained,
        crate::v4_lease::CleanupItem::AckWindowClosed,
    ] {
        a.confirm_cleanup(binding, item, LeaseTime::from_micros(NOW + 121))
            .unwrap();
    }
    a.tick(binding.address(), LeaseTime::from_micros(NOW + 121))
        .unwrap();
    assert!(
        a.allocate_request(
            &access,
            &attachment,
            nonce,
            LeaseId::from_bytes([9; 16]),
            LeaseTime::from_micros(NOW + 121)
        )
        .is_err()
    );
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn address_dispatch_real_signatures_fence_and_durable_replay() {
    use crate::v4_access::{AccessCapabilities, VerifiedInitialAccess};
    use crate::v4_address::{Allocator, AuthorityRejected, Snapshot};
    use crate::v4_address_directory::{Directory, Range, VerifiedDirectory};
    use crate::v4_address_dispatch::{dispatch, dispatch_verified};
    use crate::v4_address_fence::{self, Statement, VerifiedFence};
    use crate::v4_address_live::{AddressAuthority, CurrentState};
    use crate::v4_address_store::{FileStore, LocalCheckpoint};
    use crate::v4_dynamic_lease::LeaseSigner;
    use crate::v4_lease::{CoreId, LeaseDuration, LeaseTime};
    use crate::v4_revocation_log::RevocationLog;
    use crate::v4_revoke_fence::FenceIndex;
    use boreas_proto::v4_revocation::{Body, EventBody, Operation as RevokeOperation, Statement as RevokeStatement, Subject};
    use boreas_proto::v4::address::Message;
    use std::os::unix::fs::MetadataExt;

    // This gate is deliberately test-only. Production needs a real linearizable
    // reconciliation/channel/attachment/control-plane adapter and shared gate.
    struct Gate { allowed: bool }
    impl CurrentState for Gate {
        fn check_current(&mut self, _: &VerifiedInitialAccess, _: &VerifiedAttachmentGrant,
            _: &Message, _: &VerifiedDirectory, _: &VerifiedFence, _: LeaseTime)
            -> Result<(), AuthorityRejected> {
            if self.allowed { Ok(()) } else { Err(AuthorityRejected) }
        }
        fn check_route(&mut self, _: &VerifiedInitialAccess, _: &VerifiedAttachmentGrant,
            _: crate::v4_lease::LeaseBinding, _: &VerifiedDirectory, _: &VerifiedFence,
            _: LeaseTime) -> Result<(), AuthorityRejected> {
            if self.allowed { Ok(()) } else { Err(AuthorityRejected) }
        }
    }
    let f = fixture();
    let (access, attachment) = address_tokens_from(&f, AccessCapabilities::EDGE_ALLOWED);
    let d = Directory { net: NET, policy_digest: f.policy.policy_digest(), sequence: 1,
        not_before: 1200, expires: 10000, ranges: vec![Range { core: CORE,
            allocator_epoch: 1, first: 0x0a140101, last: 0x0a140102 }],
        static_reservations: vec![] };
    let raw = d.encode().unwrap();
    let mut msg = crate::v4_address_directory::DOMAIN.to_vec(); msg.extend_from_slice(&raw);
    let directory = crate::v4_address_directory::verify(&raw, &sign(&f.root.ed, &msg),
        &sign(&f.root.pq, &msg), &f.pin, &f.policy, 1, openssl_sha256(&raw), NOW).unwrap();
    let span = |n| LeaseDuration::from_micros(n).unwrap();
    let pool = directory.pool(CoreId::new(CORE).unwrap(), span(10), span(100), span(20), span(40)).unwrap();
    let statement = Statement { net: NET, directory_hash: directory.hash(), directory_sequence: 1,
        core: CORE, core_generation: attachment.target_core_generation(), allocator_epoch: 1,
        incarnation: [42; 16], sequence: 3, not_before: 1200, expires: 10000 };
    let raw = statement.encode().unwrap();
    assert_eq!(Statement::decode(&raw).unwrap(), statement);
    let mut input = v4_address_fence::DOMAIN.to_vec(); input.extend_from_slice(&raw);
    let ed = sign(&f.root.ed, &input); let pq = sign(&f.root.pq, &input);
    let digest = openssl_sha256(&raw);
    let generation = attachment.target_core_generation();
    let fence = v4_address_fence::verify(&raw, &ed, &pq, &f.pin, &directory, &pool, 3, digest, generation, NOW).unwrap();
    assert!(v4_address_fence::verify(&raw, &ed, &pq, &f.pin, &directory, &pool, 4, digest, generation, NOW).is_err());
    assert!(v4_address_fence::verify(&raw, &ed, &pq, &f.pin, &directory, &pool, 3, [0; 32], generation, NOW).is_err());
    assert!(v4_address_fence::verify(&raw, &ed, &pq, &f.pin, &directory, &pool, 3, digest, generation, 10000).is_err());
    let mut bad = pq.clone(); bad[0] ^= 1;
    assert!(v4_address_fence::verify(&raw, &ed, &bad, &f.pin, &directory, &pool, 3, digest, generation, NOW).is_err());
    let mut bad = ed.clone(); bad[0] ^= 1;
    assert!(v4_address_fence::verify(&raw, &bad, &pq, &f.pin, &directory, &pool, 3, digest, generation, NOW).is_err());
    let signer = LeaseSigner::new(f.core.clone(), &f.core_ed.private_key_to_der().unwrap(),
        &f.core_pq.private_key_to_der().unwrap()).unwrap();
    let dir = std::env::temp_dir().join(format!("boreas-address-dispatch-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let owner = std::fs::metadata(&dir).unwrap().uid();
    let revlog = std::cell::RefCell::new(RevocationLog::create(&dir.join("revoke"), owner, NET, CORE, generation, b"test").unwrap());
    let _revocations = std::cell::RefCell::new(FenceIndex::new(NET).unwrap());
    let cp = LocalCheckpoint::create(&dir.join("checkpoint"), owner).unwrap();
    let path = dir.join("leases");
    let store = FileStore::create(&path, owner, cp, &Snapshot::initial(pool.clone(), LeaseTime::from_micros(NOW))).unwrap();
    let gate = std::rc::Rc::new(std::cell::RefCell::new(Gate { allowed: true }));
    let authority = AddressAuthority::new(&directory, &fence, &pool, std::rc::Rc::clone(&gate));
    let mut alloc = Allocator::recover(store, authority, pool.clone(), LeaseTime::from_micros(NOW)).unwrap();
    let request = Message::Allocate { nonce: [7; 16] };
    let first = dispatch(&mut alloc, &access, &attachment, &directory, &signer, request.clone(), span(20), LeaseTime::from_micros(NOW)).unwrap().unwrap();
    let second = dispatch(&mut alloc, &access, &attachment, &directory, &signer, request, span(20), LeaseTime::from_micros(NOW + 1)).unwrap().unwrap();
    assert_eq!(first, second);
    let Message::Assign { certificate } = first else { panic!("expected ASSIGN") };
    assert!(std::fs::read(&path).unwrap().windows(certificate.len()).any(|v| v == certificate));
    let signed = crate::v4_dynamic_lease::SignedLease::decode(&certificate).unwrap();
    let t = &signed.tbs;
    let lease = t[106..122].try_into().unwrap(); let epoch = u64::from_be_bytes(t[122..130].try_into().unwrap());
    let session = t[130..146].try_into().unwrap(); let address = t[146..150].try_into().unwrap();
    let unsigned = Message::Ack { lease, epoch, session, address, correlation: [9; 16] };
    assert!(dispatch(&mut alloc, &access, &attachment, &directory, &signer,
        unsigned, span(20), LeaseTime::from_micros(NOW + 2)).is_err());
    let device = device_identity(&f);
    let body = crate::v4_device_lease_ack::AckBody::from_certificate(&certificate,
        &f.core, &directory, &attachment, [9; 16], NOW + 2).unwrap();
    let envelope = crate::v4_device_lease_ack::sign_for_identity(&body, &device.identity,
        &attachment, &device.ed.private_key_to_der().unwrap(),
        &device.pq.private_key_to_der().unwrap(), NOW + 2).unwrap();
    let ack = body.into_message(envelope.clone());
    let mut corrupted = ack.clone();
    if let Message::SignedAck { mldsa65, .. } = &mut corrupted { mldsa65[0] ^= 1; }
    assert!(dispatch_verified(&mut alloc, &access, &attachment, &directory, &signer,
        &device.identity, corrupted, span(20), LeaseTime::from_micros(NOW + 2)).is_err());
    assert!(dispatch_verified(&mut alloc, &access, &attachment, &directory, &signer,
        &device.other, ack.clone(), span(20), LeaseTime::from_micros(NOW + 2)).is_err());
    // A cryptographically valid ACK is not a replacement for the live gate.
    gate.borrow_mut().allowed = false;
    assert!(dispatch_verified(&mut alloc, &access, &attachment, &directory, &signer,
        &device.identity, ack.clone(), span(20), LeaseTime::from_micros(NOW + 2)).is_err());
    gate.borrow_mut().allowed = true;
    let active = dispatch_verified(&mut alloc, &access, &attachment, &directory, &signer,
        &device.identity, ack.clone(), span(20), LeaseTime::from_micros(NOW + 2)).unwrap();
    assert!(matches!(active, Some(Message::AckResult { .. })));
    // Exact signed retransmission is idempotent and returns the same result.
    assert_eq!(active, dispatch_verified(&mut alloc, &access, &attachment, &directory,
        &signer, &device.identity, ack, span(20), LeaseTime::from_micros(NOW + 2)).unwrap());
    alloc.authority_mut().bind_session(&access, &attachment);
    assert!(alloc.routable(&access, &attachment, crate::v4_lease::LeaseBinding::new(
        crate::v4_lease::LeaseId::from_bytes(lease), crate::v4_lease::SessionId::from_bytes(session),
        crate::v4_lease::LeaseAddress::new(std::net::Ipv4Addr::from(address)).unwrap(),
        CoreId::new(CORE).unwrap(), crate::v4_lease::AllocatorEpoch::new(1).unwrap(),
        crate::v4_lease::LeaseEpoch::new(epoch).unwrap()),
        LeaseTime::from_micros(NOW + 2)).unwrap());
    let renew = Message::Renew { lease, epoch, session, address };
    let renewed = dispatch(&mut alloc, &access, &attachment, &directory, &signer, renew.clone(), span(20), LeaseTime::from_micros(NOW + 3)).unwrap();
    assert_eq!(renewed, dispatch(&mut alloc, &access, &attachment, &directory, &signer, renew, span(20), LeaseTime::from_micros(NOW + 4)).unwrap());
    let Message::Assign { certificate: renewed_cert } = renewed.unwrap() else { panic!("expected renewal") };
    assert!(std::fs::read(&path).unwrap().windows(renewed_cert.len()).any(|v| v == renewed_cert));
    let renewed_body = crate::v4_device_lease_ack::AckBody::from_certificate(&renewed_cert,
        &f.core, &directory, &attachment, [19; 16], NOW + 4).unwrap();
    assert_eq!(renewed_body.wire().lease_epoch, epoch + 1);
    let renewed_envelope = crate::v4_device_lease_ack::sign_for_identity(&renewed_body,
        &device.identity, &attachment, &device.ed.private_key_to_der().unwrap(),
        &device.pq.private_key_to_der().unwrap(), NOW + 4).unwrap();
    let renewed_ack = renewed_body.into_message(renewed_envelope);
    let renewed_active = dispatch_verified(&mut alloc, &access, &attachment, &directory,
        &signer, &device.identity, renewed_ack, span(20), LeaseTime::from_micros(NOW + 4)).unwrap();
    assert!(matches!(renewed_active, Some(Message::AckResult { epoch: active_epoch, .. })
        if active_epoch == epoch + 1));
    let release = Message::Release { lease, epoch: epoch + 1, session, address };
    gate.borrow_mut().allowed = false;
    assert!(dispatch(&mut alloc, &access, &attachment, &directory, &signer, release.clone(), span(20), LeaseTime::from_micros(NOW + 5)).is_err());
    gate.borrow_mut().allowed = true;
    assert!(matches!(dispatch(&mut alloc, &access, &attachment, &directory, &signer, release, span(20), LeaseTime::from_micros(NOW + 5)).unwrap(), Some(Message::ReleaseResult { .. })));
    // Replacing the independent checkpoint's locked inode immediately poisons
    // the allocator, even at the same timestamp and for a denied request.
    let lock = dir.join("checkpoint.lock");
    std::fs::rename(&lock, dir.join("old-lock")).unwrap();
    std::fs::write(&lock, b"").unwrap();
    let denied = Message::Allocate { nonce: [8; 16] };
    assert!(dispatch(&mut alloc, &access, &attachment, &directory, &signer, denied.clone(), span(20), LeaseTime::from_micros(NOW + 5)).is_err());
    assert!(dispatch(&mut alloc, &access, &attachment, &directory, &signer, denied, span(20), LeaseTime::from_micros(NOW + 5)).is_err());
    drop(alloc);
    let mut denied_index = FenceIndex::new(NET).unwrap();
    let event = RevokeStatement { net_id: NET, issuer_core: CORE, issuer_key_id: vec![2; 16],
        issuer_generation: generation, issuer_authorization_epoch: 1,
        subject: Subject::Device { device_id: attachment.device_id(), identity_generation: attachment.identity_generation() },
        seq: 1, not_before: 1, expires: 10000, previous_object_hash: None,
        body: Body::Event(EventBody { event_id: [3; 16], operation: RevokeOperation::RevokeIdentity,
            identity_generation: attachment.identity_generation(), revoked_access_epoch: None,
            previous_authorization_hash: None, reason: 0, session_subject_hash: None }) };
    denied_index.apply([4; 32], &event).unwrap();
    // A CurrentState adapter that consumes the replayed deny index (as the
    // production adapter does inside RevocationOwner's gate) rejects the
    // committed revocation even with a fresh valid lease request.
    struct DenyIndexGate { index: std::cell::RefCell<FenceIndex> }
    impl DenyIndexGate {
        fn deny_check(&self, attachment: &VerifiedAttachmentGrant) -> Result<(), AuthorityRejected> {
            let principal = crate::v4_revoke_fence::Principal::Device {
                id: attachment.device_id(), generation: attachment.identity_generation(),
            };
            self.index.borrow().check(&principal, attachment.session_id().as_bytes(), attachment.access_epoch(), &[])
                .map_err(|_| AuthorityRejected)
        }
    }
    impl CurrentState for DenyIndexGate {
        fn check_current(&mut self, _: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
            _: &Message, _: &VerifiedDirectory, _: &VerifiedFence, _: LeaseTime)
            -> Result<(), AuthorityRejected> {
            self.deny_check(attachment)
        }
        fn check_route(&mut self, _: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
            _: crate::v4_lease::LeaseBinding, _: &VerifiedDirectory, _: &VerifiedFence, _: LeaseTime)
            -> Result<(), AuthorityRejected> {
            self.deny_check(attachment)
        }
    }
    let gate = std::rc::Rc::new(std::cell::RefCell::new(DenyIndexGate { index: std::cell::RefCell::new(denied_index) }));
    // Simulated replay of a committed revocation into the deny index; the log
    // itself must be verified/reconciled by the real current-state adapter.
    std::fs::remove_file(&lock).unwrap();
    std::fs::rename(dir.join("old-lock"), &lock).unwrap();
    let cp = LocalCheckpoint::open(&dir.join("checkpoint"), owner).unwrap();
    let store = FileStore::open(&path, owner, cp).unwrap();
    let authority = AddressAuthority::new(&directory, &fence, &pool, std::rc::Rc::clone(&gate));
    let mut alloc = Allocator::recover(store, authority, pool.clone(), LeaseTime::from_micros(NOW + 6)).unwrap();
    assert!(dispatch(&mut alloc, &access, &attachment, &directory, &signer,
        Message::Allocate { nonce: [10; 16] }, span(20), LeaseTime::from_micros(NOW + 6)).is_err());
    assert!(dispatch(&mut alloc, &access, &attachment, &directory, &signer,
        Message::Allocate { nonce: [11; 16] }, span(20), LeaseTime::from_micros(NOW + 5)).is_err());
    drop(alloc); drop(revlog); std::fs::remove_dir_all(dir).unwrap();
}

/// `clock_floor` is the sixth u64 after magic, sequence, net id and core id:
/// epoch, ack timeout, lease TTL, hold floor, hold ceiling, then the watermark.
fn durable_clock_floor(bytes: &[u8]) -> u64 {
    const OFFSET: usize = 8 + 8 + 16 + 1 + 8 * 5;
    assert!(bytes.starts_with(b"BADR\0\0\0\x02") && bytes.len() >= OFFSET + 8);
    u64::from_be_bytes(bytes[OFFSET..OFFSET + 8].try_into().unwrap())
}

/// RENEW through dispatch is one `renew_request` transaction: the successor
/// row and its signed ASSIGN share a single snapshot commit. A signer that
/// cannot produce a signature fails before that commit and leaves no new row.
#[cfg(target_os = "linux")]
#[test]
fn dispatch_renew_commits_one_snapshot_and_failure_writes_no_row() {
    use crate::v4_access::AccessCapabilities;
    use crate::v4_address::{Allocator, AuthorityRejected, Snapshot};
    use crate::v4_address_directory::{Directory, Range};
    use crate::v4_address_dispatch::dispatch;
    use crate::v4_address_fence::{self, Statement};
    use crate::v4_address_live::{AddressAuthority, CurrentState};
    use crate::v4_address_store::{FileStore, LocalCheckpoint};
    use crate::v4_dynamic_lease::LeaseSigner;
    use crate::v4_lease::{CoreId, LeaseDuration, LeaseTime};
    use crate::v4_revocation_log::RevocationLog;
    use crate::v4_revoke_fence::FenceIndex;
    use boreas_proto::v4::address::Message;
    use std::os::unix::fs::MetadataExt;

    struct Gate;
    impl CurrentState for Gate {
        fn check_current(
            &mut self,
            _: &crate::v4_access::VerifiedInitialAccess,
            _: &VerifiedAttachmentGrant,
            _: &Message,
            _: &crate::v4_address_directory::VerifiedDirectory,
            _: &crate::v4_address_fence::VerifiedFence,
            _: LeaseTime,
        ) -> Result<(), AuthorityRejected> {
            Ok(())
        }
        fn check_route(
            &mut self,
            _: &crate::v4_access::VerifiedInitialAccess,
            _: &VerifiedAttachmentGrant,
            _: crate::v4_lease::LeaseBinding,
            _: &crate::v4_address_directory::VerifiedDirectory,
            _: &crate::v4_address_fence::VerifiedFence,
            _: LeaseTime,
        ) -> Result<(), AuthorityRejected> {
            Ok(())
        }
    }
    fn snapshot_sequence(path: &std::path::Path) -> u64 {
        let bytes = std::fs::read(path).unwrap();
        assert!(bytes.starts_with(b"BADR\0\0\0\x02") && bytes.len() >= 16);
        u64::from_be_bytes(bytes[8..16].try_into().unwrap())
    }
    let f = fixture();
    let (access, attachment) = address_tokens_from(&f, AccessCapabilities::EDGE_ALLOWED);
    let d = Directory {
        net: NET,
        policy_digest: f.policy.policy_digest(),
        sequence: 1,
        not_before: 1200,
        expires: 10000,
        ranges: vec![Range {
            core: CORE,
            allocator_epoch: 1,
            first: 0x0a140101,
            last: 0x0a140102,
        }],
        static_reservations: vec![],
    };
    let raw = d.encode().unwrap();
    let mut msg = crate::v4_address_directory::DOMAIN.to_vec();
    msg.extend_from_slice(&raw);
    let directory = crate::v4_address_directory::verify(
        &raw,
        &sign(&f.root.ed, &msg),
        &sign(&f.root.pq, &msg),
        &f.pin,
        &f.policy,
        1,
        openssl_sha256(&raw),
        NOW,
    )
    .unwrap();
    let span = |n| LeaseDuration::from_micros(n).unwrap();
    let pool = directory
        .pool(
            CoreId::new(CORE).unwrap(),
            span(10),
            span(100),
            span(20),
            span(40),
        )
        .unwrap();
    let statement = Statement {
        net: NET,
        directory_hash: directory.hash(),
        directory_sequence: 1,
        core: CORE,
        core_generation: attachment.target_core_generation(),
        allocator_epoch: 1,
        incarnation: [42; 16],
        sequence: 3,
        not_before: 1200,
        expires: 10000,
    };
    let fence_raw = statement.encode().unwrap();
    let mut input = v4_address_fence::DOMAIN.to_vec();
    input.extend_from_slice(&fence_raw);
    let fence = v4_address_fence::verify(
        &fence_raw,
        &sign(&f.root.ed, &input),
        &sign(&f.root.pq, &input),
        &f.pin,
        &directory,
        &pool,
        3,
        openssl_sha256(&fence_raw),
        attachment.target_core_generation(),
        NOW,
    )
    .unwrap();
    let signer = LeaseSigner::new(
        f.core.clone(),
        &f.core_ed.private_key_to_der().unwrap(),
        &f.core_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "boreas-renew-atomic-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let owner = std::fs::metadata(&dir).unwrap().uid();
    let revlog = std::cell::RefCell::new(
        RevocationLog::create(
            &dir.join("revoke"),
            owner,
            NET,
            CORE,
            attachment.target_core_generation(),
            b"test",
        )
        .unwrap(),
    );
    let _revocations = std::cell::RefCell::new(FenceIndex::new(NET).unwrap());
    let gate = std::rc::Rc::new(std::cell::RefCell::new(Gate));
    let cp = LocalCheckpoint::create(&dir.join("checkpoint"), owner).unwrap();
    let path = dir.join("leases");
    let store = FileStore::create(
        &path,
        owner,
        cp,
        &Snapshot::initial(pool.clone(), LeaseTime::from_micros(NOW)),
    )
    .unwrap();
    let authority = AddressAuthority::new(&directory, &fence, &pool, std::rc::Rc::clone(&gate));
    let mut alloc =
        Allocator::recover(store, authority, pool.clone(), LeaseTime::from_micros(NOW)).unwrap();
    let assigned = dispatch(
        &mut alloc,
        &access,
        &attachment,
        &directory,
        &signer,
        Message::Allocate { nonce: [7; 16] },
        span(20),
        LeaseTime::from_micros(NOW),
    )
    .unwrap()
    .unwrap();
    let Message::Assign { certificate } = assigned else {
        panic!("expected ASSIGN")
    };
    let signed = crate::v4_dynamic_lease::SignedLease::decode(&certificate).unwrap();
    let t = &signed.tbs;
    let lease = t[106..122].try_into().unwrap();
    let epoch = u64::from_be_bytes(t[122..130].try_into().unwrap());
    let session = t[130..146].try_into().unwrap();
    let address = t[146..150].try_into().unwrap();
    let device = device_identity(&f);
    let body = crate::v4_device_lease_ack::AckBody::from_certificate(
        &certificate,
        &f.core,
        &directory,
        &attachment,
        [9; 16],
        NOW,
    )
    .unwrap();
    let envelope = crate::v4_device_lease_ack::sign_for_identity(
        &body,
        &device.identity,
        &attachment,
        &device.ed.private_key_to_der().unwrap(),
        &device.pq.private_key_to_der().unwrap(),
        NOW,
    )
    .unwrap();
    crate::v4_address_dispatch::dispatch_verified(
        &mut alloc,
        &access,
        &attachment,
        &directory,
        &signer,
        &device.identity,
        body.into_message(envelope),
        span(20),
        LeaseTime::from_micros(NOW),
    )
    .unwrap()
    .unwrap();
    let before = std::fs::read(&path).unwrap();
    let before_seq = snapshot_sequence(&path);
    let before_floor = durable_clock_floor(&before);
    assert_eq!(before_floor, NOW);
    // Public keys only: sign() refuses before any snapshot is staged.
    let refused = LeaseSigner::unbound_for_test(f.core.clone()).unwrap();
    let renew = Message::Renew {
        lease,
        epoch,
        session,
        address,
    };
    assert!(
        dispatch(
            &mut alloc,
            &access,
            &attachment,
            &directory,
            &refused,
            renew.clone(),
            span(20),
            LeaseTime::from_micros(NOW + 1)
        )
        .is_err()
    );
    let failed = std::fs::read(&path).unwrap();
    assert_eq!(failed, before, "failed renew must not write a row");
    assert_eq!(snapshot_sequence(&path), before_seq);
    assert_eq!(
        durable_clock_floor(&failed),
        before_floor,
        "failed signing must not advance the decoded clock floor"
    );
    let renewed = dispatch(
        &mut alloc,
        &access,
        &attachment,
        &directory,
        &signer,
        renew.clone(),
        span(20),
        LeaseTime::from_micros(NOW + 1),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        snapshot_sequence(&path),
        before_seq + 1,
        "renew commits exactly one snapshot"
    );
    assert_eq!(
        durable_clock_floor(&std::fs::read(&path).unwrap()),
        NOW + 1,
        "the successor snapshot commits the renew watermark"
    );
    let Message::Assign {
        certificate: renewed_cert,
    } = &renewed
    else {
        panic!("expected renewal")
    };
    let image = std::fs::read(&path).unwrap();
    assert_eq!(
        image
            .windows(renewed_cert.len())
            .filter(|w| *w == renewed_cert.as_slice())
            .count(),
        1
    );
    let renewed_signed = crate::v4_dynamic_lease::SignedLease::decode(renewed_cert).unwrap();
    assert_eq!(
        u64::from_be_bytes(renewed_signed.tbs[122..130].try_into().unwrap()),
        epoch + 1
    );
    // The published ASSIGN is the real successor certificate: both signatures
    // verify, it names the next epoch of the same lease, and it is not a
    // republish of the old envelope.
    let next_binding = crate::v4_lease::LeaseBinding::new(
        crate::v4_lease::LeaseId::from_bytes(lease),
        crate::v4_lease::SessionId::from_bytes(session),
        crate::v4_lease::LeaseAddress::new(std::net::Ipv4Addr::from(address)).unwrap(),
        CoreId::new(CORE).unwrap(),
        crate::v4_lease::AllocatorEpoch::new(1).unwrap(),
        crate::v4_lease::LeaseEpoch::new(epoch + 1).unwrap(),
    );
    let accepted = crate::v4_dynamic_lease::verify_envelope(
        renewed_cert,
        &f.core,
        &directory,
        &attachment,
        NOW + 1,
    )
    .unwrap();
    assert_eq!(accepted.binding(), next_binding);
    assert!(accepted.issued() > NOW && accepted.expires() > accepted.issued());
    crate::v4_dynamic_lease::verify(
        &renewed_signed,
        &f.core,
        &directory,
        &attachment,
        next_binding,
        accepted.issued(),
        accepted.expires(),
        NOW + 1,
    )
    .unwrap();
    assert_ne!(renewed_cert.as_slice(), certificate.as_slice());
    assert_eq!(
        image
            .windows(certificate.len())
            .filter(|w| *w == certificate.as_slice())
            .count(),
        0,
        "the committed image replaces the predecessor envelope"
    );
    let mut tampered = renewed_cert.clone();
    tampered[crate::v4_dynamic_lease::TBS_LEN] ^= 1;
    assert!(
        crate::v4_dynamic_lease::verify_envelope(
            &tampered,
            &f.core,
            &directory,
            &attachment,
            NOW + 1,
        )
        .is_err()
    );
    // Exact retry of the old binding republishes the stored successor and
    // does not commit another snapshot. The clock floor deliberately stays at
    // the successor's committed time: a later `now` must not move the watermark
    // when the row and certificate are unchanged.
    let replay = dispatch(
        &mut alloc,
        &access,
        &attachment,
        &directory,
        &signer,
        renew,
        span(20),
        LeaseTime::from_micros(NOW + 2),
    )
    .unwrap()
    .unwrap();
    assert_eq!(replay, renewed);
    let replayed = std::fs::read(&path).unwrap();
    assert_eq!(snapshot_sequence(&path), before_seq + 1);
    assert_eq!(replayed, image);
    assert_eq!(
        durable_clock_floor(&replayed),
        NOW + 1,
        "exact retry keeps the committed successor clock floor"
    );
    drop(alloc);
    drop(revlog);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Losing the store fence before RENEW is checked by `stage_for_dispatch`, so
/// signing and the successor snapshot never start. The lost inode poisons the
/// allocator; a later retry is refused without touching the image.
#[cfg(target_os = "linux")]
#[test]
fn dispatch_renew_lost_fence_writes_no_image_and_poisons_allocator() {
    use crate::v4_access::AccessCapabilities;
    use crate::v4_address::{Allocator, AuthorityRejected, Error, Snapshot};
    use crate::v4_address_directory::{Directory, Range};
    use crate::v4_address_dispatch::dispatch;
    use crate::v4_address_fence::{self, Statement};
    use crate::v4_address_live::{AddressAuthority, CurrentState};
    use crate::v4_address_store::{FileStore, LocalCheckpoint};
    use crate::v4_dynamic_lease::LeaseSigner;
    use crate::v4_lease::{CoreId, LeaseDuration, LeaseTime};
    use crate::v4_revocation_log::RevocationLog;
    use crate::v4_revoke_fence::FenceIndex;
    use boreas_proto::v4::address::Message;
    use std::os::unix::fs::MetadataExt;

    struct Gate;
    impl CurrentState for Gate {
        fn check_current(
            &mut self,
            _: &crate::v4_access::VerifiedInitialAccess,
            _: &VerifiedAttachmentGrant,
            _: &Message,
            _: &crate::v4_address_directory::VerifiedDirectory,
            _: &crate::v4_address_fence::VerifiedFence,
            _: LeaseTime,
        ) -> Result<(), AuthorityRejected> {
            Ok(())
        }
        fn check_route(
            &mut self,
            _: &crate::v4_access::VerifiedInitialAccess,
            _: &VerifiedAttachmentGrant,
            _: crate::v4_lease::LeaseBinding,
            _: &crate::v4_address_directory::VerifiedDirectory,
            _: &crate::v4_address_fence::VerifiedFence,
            _: LeaseTime,
        ) -> Result<(), AuthorityRejected> {
            Ok(())
        }
    }
    let f = fixture();
    let (access, attachment) = address_tokens_from(&f, AccessCapabilities::EDGE_ALLOWED);
    let d = Directory {
        net: NET,
        policy_digest: f.policy.policy_digest(),
        sequence: 1,
        not_before: 1200,
        expires: 10000,
        ranges: vec![Range {
            core: CORE,
            allocator_epoch: 1,
            first: 0x0a140101,
            last: 0x0a140102,
        }],
        static_reservations: vec![],
    };
    let raw = d.encode().unwrap();
    let mut msg = crate::v4_address_directory::DOMAIN.to_vec();
    msg.extend_from_slice(&raw);
    let directory = crate::v4_address_directory::verify(
        &raw,
        &sign(&f.root.ed, &msg),
        &sign(&f.root.pq, &msg),
        &f.pin,
        &f.policy,
        1,
        openssl_sha256(&raw),
        NOW,
    )
    .unwrap();
    let span = |n| LeaseDuration::from_micros(n).unwrap();
    let pool = directory
        .pool(
            CoreId::new(CORE).unwrap(),
            span(10),
            span(100),
            span(20),
            span(40),
        )
        .unwrap();
    let statement = Statement {
        net: NET,
        directory_hash: directory.hash(),
        directory_sequence: 1,
        core: CORE,
        core_generation: attachment.target_core_generation(),
        allocator_epoch: 1,
        incarnation: [42; 16],
        sequence: 3,
        not_before: 1200,
        expires: 10000,
    };
    let fence_raw = statement.encode().unwrap();
    let mut input = v4_address_fence::DOMAIN.to_vec();
    input.extend_from_slice(&fence_raw);
    let fence = v4_address_fence::verify(
        &fence_raw,
        &sign(&f.root.ed, &input),
        &sign(&f.root.pq, &input),
        &f.pin,
        &directory,
        &pool,
        3,
        openssl_sha256(&fence_raw),
        attachment.target_core_generation(),
        NOW,
    )
    .unwrap();
    let signer = LeaseSigner::new(
        f.core.clone(),
        &f.core_ed.private_key_to_der().unwrap(),
        &f.core_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "boreas-renew-fence-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let owner = std::fs::metadata(&dir).unwrap().uid();
    let revlog = std::cell::RefCell::new(
        RevocationLog::create(
            &dir.join("revoke"),
            owner,
            NET,
            CORE,
            attachment.target_core_generation(),
            b"test",
        )
        .unwrap(),
    );
    let _revocations = std::cell::RefCell::new(FenceIndex::new(NET).unwrap());
    let gate = std::rc::Rc::new(std::cell::RefCell::new(Gate));
    let cp = LocalCheckpoint::create(&dir.join("checkpoint"), owner).unwrap();
    let path = dir.join("leases");
    let store = FileStore::create(
        &path,
        owner,
        cp,
        &Snapshot::initial(pool.clone(), LeaseTime::from_micros(NOW)),
    )
    .unwrap();
    let authority = AddressAuthority::new(&directory, &fence, &pool, std::rc::Rc::clone(&gate));
    let mut alloc =
        Allocator::recover(store, authority, pool.clone(), LeaseTime::from_micros(NOW)).unwrap();
    let assigned = dispatch(
        &mut alloc,
        &access,
        &attachment,
        &directory,
        &signer,
        Message::Allocate { nonce: [7; 16] },
        span(20),
        LeaseTime::from_micros(NOW),
    )
    .unwrap()
    .unwrap();
    let Message::Assign { certificate } = assigned else {
        panic!("expected ASSIGN")
    };
    let signed = crate::v4_dynamic_lease::SignedLease::decode(&certificate).unwrap();
    let t = &signed.tbs;
    let renew = Message::Renew {
        lease: t[106..122].try_into().unwrap(),
        epoch: u64::from_be_bytes(t[122..130].try_into().unwrap()),
        session: t[130..146].try_into().unwrap(),
        address: t[146..150].try_into().unwrap(),
    };
    let device = device_identity(&f);
    let body = crate::v4_device_lease_ack::AckBody::from_certificate(
        &certificate,
        &f.core,
        &directory,
        &attachment,
        [9; 16],
        NOW,
    )
    .unwrap();
    let envelope = crate::v4_device_lease_ack::sign_for_identity(
        &body,
        &device.identity,
        &attachment,
        &device.ed.private_key_to_der().unwrap(),
        &device.pq.private_key_to_der().unwrap(),
        NOW,
    )
    .unwrap();
    crate::v4_address_dispatch::dispatch_verified(
        &mut alloc,
        &access,
        &attachment,
        &directory,
        &signer,
        &device.identity,
        body.into_message(envelope),
        span(20),
        LeaseTime::from_micros(NOW),
    )
    .unwrap()
    .unwrap();
    let before = std::fs::read(&path).unwrap();
    let before_seq = u64::from_be_bytes(before[8..16].try_into().unwrap());
    let before_floor = durable_clock_floor(&before);
    // Replacing the checkpoint lock inode drops the owner fence before Renew
    // can stage a successor. The same replacement is the established poison
    // fixture for this local checkpoint.
    let lock = dir.join("checkpoint.lock");
    std::fs::rename(&lock, dir.join("old-lock")).unwrap();
    std::fs::write(&lock, b"").unwrap();
    assert_eq!(
        dispatch(
            &mut alloc,
            &access,
            &attachment,
            &directory,
            &signer,
            renew.clone(),
            span(20),
            LeaseTime::from_micros(NOW + 1),
        )
        .unwrap_err(),
        Error::Storage
    );
    let denied = std::fs::read(&path).unwrap();
    assert_eq!(denied, before, "lost fence must not write the lease image");
    assert_eq!(
        u64::from_be_bytes(denied[8..16].try_into().unwrap()),
        before_seq
    );
    assert_eq!(durable_clock_floor(&denied), before_floor);
    assert_eq!(
        dispatch(
            &mut alloc,
            &access,
            &attachment,
            &directory,
            &signer,
            renew,
            span(20),
            LeaseTime::from_micros(NOW + 1),
        )
        .unwrap_err(),
        Error::Poisoned
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(alloc);
    drop(revlog);
    std::fs::remove_dir_all(dir).unwrap();
}

// These tests exercise the production AddressAuthority rather than a permissive
// LiveAuthority. The gate models only the runtime-owned CurrentState decision;
// it is not an implementation suitable for production.
#[cfg(target_os = "linux")]
mod current_lease_regressions {
    use super::*;
    use boreas_proto::v4::address::Message;
    use crate::v4_access::{AccessCapabilities, VerifiedInitialAccess};
    use crate::v4_address::{Allocator, AuthorityRejected, Error, Snapshot};
    use crate::v4_address_directory::{Directory, Range, VerifiedDirectory};
    use crate::v4_address_fence::{self, Statement, VerifiedFence};
    use crate::v4_address_live::{AddressAuthority, CurrentState};
    use crate::v4_address_persist::current_lease;
    use crate::v4_address_store::{FileStore, LocalCheckpoint};
    use crate::v4_dynamic_lease::LeaseSigner;
    use crate::v4_lease::{
        CoreId, LeaseBinding, LeaseDuration, LeaseId,
        LeaseTime, RequestNonce,
    };
    use crate::v4_revocation_log::RevocationLog;
    use crate::v4_revoke_fence::FenceIndex;
    use std::cell::RefCell;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    struct Gate {
        allowed: bool,
        calls: usize,
    }

    impl CurrentState for Gate {
        fn check_current(
            &mut self,
            _: &VerifiedInitialAccess,
            _: &VerifiedAttachmentGrant,
            _: &Message,
            _: &VerifiedDirectory,
            _: &VerifiedFence,
            _: LeaseTime,
        ) -> Result<(), AuthorityRejected> {
            self.calls += 1;
            if self.allowed { Ok(()) } else { Err(AuthorityRejected) }
        }
        fn check_route(&mut self, _: &VerifiedInitialAccess, _: &VerifiedAttachmentGrant,
            _: LeaseBinding, _: &VerifiedDirectory, _: &VerifiedFence, _: LeaseTime)
            -> Result<(), AuthorityRejected> {
            self.calls += 1;
            if self.allowed { Ok(()) } else { Err(AuthorityRejected) }
        }
    }

    type TestAllocator<'a> = Allocator<FileStore<LocalCheckpoint>, AddressAuthority<Gate>>;

    // Recovery is performed only on the initial empty image: recovery of a
    // live session intentionally quarantines it, rather than replaying a lease.
    fn with_fixture(
        issue: bool,
        test: impl FnOnce(
            &mut TestAllocator<'_>, &VerifiedInitialAccess, &VerifiedAttachmentGrant,
            &VerifiedDirectory, &LeaseSigner, LeaseBinding, &RefCell<Gate>, &Path,
            &Path, &Fixture,
        ),
    ) {
        let f = fixture();
        let (access, attachment) = address_tokens_from(&f, AccessCapabilities::EDGE_ALLOWED);
        let d = Directory {
            net: NET, policy_digest: f.policy.policy_digest(), sequence: 1,
            not_before: 1200, expires: 10000,
            ranges: vec![Range { core: CORE, allocator_epoch: 1,
                first: 0x0a140101, last: 0x0a140102 }],
            static_reservations: vec![],
        };
        let raw = d.encode().unwrap();
        let mut input = crate::v4_address_directory::DOMAIN.to_vec();
        input.extend_from_slice(&raw);
        let directory = crate::v4_address_directory::verify(
            &raw, &sign(&f.root.ed, &input), &sign(&f.root.pq, &input),
            &f.pin, &f.policy, 1, openssl_sha256(&raw), NOW,
        ).unwrap();
        let span = |n| LeaseDuration::from_micros(n).unwrap();
        let pool = directory.pool(CoreId::new(CORE).unwrap(), span(10), span(100), span(20), span(40)).unwrap();
        let statement = Statement {
            net: NET, directory_hash: directory.hash(), directory_sequence: 1,
            core: CORE, core_generation: attachment.target_core_generation(), allocator_epoch: 1,
            incarnation: [42; 16], sequence: 3, not_before: 1200, expires: 10000,
        };
        let raw = statement.encode().unwrap();
        let mut input = v4_address_fence::DOMAIN.to_vec();
        input.extend_from_slice(&raw);
        let fence = v4_address_fence::verify(
            &raw, &sign(&f.root.ed, &input), &sign(&f.root.pq, &input),
            &f.pin, &directory, &pool, 3, openssl_sha256(&raw),
            attachment.target_core_generation(), NOW,
        ).unwrap();
        let signer = LeaseSigner::new(f.core.clone(), &f.core_ed.private_key_to_der().unwrap(),
            &f.core_pq.private_key_to_der().unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("boreas-current-lease-{}-{}",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let revlog = RefCell::new(RevocationLog::create(&dir.join("revoke"), owner, NET, CORE,
            attachment.target_core_generation(), b"test").unwrap());
        let _revocations = RefCell::new(FenceIndex::new(NET).unwrap());
        let cp_path = dir.join("checkpoint");
        let cp = LocalCheckpoint::create(&cp_path, owner).unwrap();
        let path = dir.join("leases");
        let store = FileStore::create(&path, owner, cp,
            &Snapshot::initial(pool.clone(), LeaseTime::from_micros(NOW))).unwrap();
        let gate = std::rc::Rc::new(std::cell::RefCell::new(Gate { allowed: true, calls: 0 }));
        let authority = AddressAuthority::new(&directory, &fence, &pool, std::rc::Rc::clone(&gate));
        let mut allocator = Allocator::recover(store, authority, pool.clone(), LeaseTime::from_micros(NOW)).unwrap();
        // current_lease is a generic helper, not dispatch. It cannot bind an
        // authenticated request itself; bind one here to test the allowed path.
        allocator.authority_mut().bind_session(&access, &attachment); allocator.authority_mut().bind_request(Message::Allocate { nonce: [7; 16] });
        let (binding, _) = allocator.allocate(&access, &attachment,
            RequestNonce::from_bytes([7; 16]), LeaseId::from_bytes([8; 16]),
            LeaseTime::from_micros(NOW)).unwrap();
        if issue {
            // Issue is authorized only against the ALLOCATE request that
            // created this row. Rebind it afterwards: current_lease is not
            // dispatch and does not bind a request itself.
            allocator.issue_certificate(&access, &attachment, &directory, &signer,
                binding, LeaseTime::from_micros(NOW)).unwrap();
            allocator.authority_mut().bind_session(&access, &attachment); allocator.authority_mut().bind_request(Message::Allocate { nonce: [7; 16] });
        }
        test(&mut allocator, &access, &attachment, &directory, &signer, binding,
            &gate, &path, &cp_path, &f);
        drop(allocator);
        drop(revlog);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn activate(a: &mut TestAllocator<'_>, access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant, directory: &VerifiedDirectory,
        signer: &LeaseSigner, binding: LeaseBinding, f: &Fixture) {
        let now = NOW + 1;
        let current = current_lease(a, access, attachment, directory, signer, binding,
            LeaseTime::from_micros(now)).unwrap();
        let device = device_identity(f);
        let body = crate::v4_device_lease_ack::AckBody::from_certificate(
            &current.certificate.encode().unwrap(), &f.core, directory, attachment, [9; 16], now).unwrap();
        let envelope = crate::v4_device_lease_ack::sign_for_identity(&body, &device.identity,
            attachment, &device.ed.private_key_to_der().unwrap(),
            &device.pq.private_key_to_der().unwrap(), now).unwrap();
        crate::v4_address_dispatch::dispatch_verified(a, access, attachment, directory,
            signer, &device.identity, body.into_message(envelope),
            LeaseDuration::from_micros(20).unwrap(), LeaseTime::from_micros(now)).unwrap();
    }

    #[test]
    fn current_lease_returns_exact_persisted_signed_certificate() {
        with_fixture(true, |a, access, attachment, directory, signer, binding, _, path, _, f| {
            let before = std::fs::read(path).unwrap();
            let current = current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap();
            let encoded = current.certificate.encode().unwrap();
            assert_eq!(current.binding, binding);
            assert!(before.windows(encoded.len()).any(|window| window == encoded));
            assert_eq!(std::fs::read(path).unwrap(), before);
            crate::v4_dynamic_lease::verify(&current.certificate, &f.core, directory, attachment,
                binding, NOW, NOW + 100, NOW).unwrap();
            let again = current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap();
            assert_eq!(again.certificate.encode().unwrap(), encoded);
        });
    }

    #[test]
    fn current_lease_denies_stale_clock_and_poisons_allocator() {
        with_fixture(true, |a, access, attachment, directory, signer, binding, _, _, _, _| {
            assert_eq!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW - 1)).unwrap_err(),
                Error::Lease(crate::v4_lease::LeaseError::ClockWentBackwards));
            assert_eq!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap_err(), Error::Poisoned);
        });
    }

    #[test]
    fn current_lease_denies_expired_assignment_certificate_after_ack() {
        with_fixture(true, |a, access, attachment, directory, signer, binding, _, _, _, f| {
            activate(a, access, attachment, directory, signer, binding, f);
            // The confirmed row is no longer the ALLOCATE. Reading its
            // certificate requires the exact SignedAck that activated it.
            a.authority_mut().bind_session(access, attachment); a.authority_mut().bind_request(Message::SignedAck {
                lease: *binding.lease_id().as_bytes(),
                epoch: binding.lease_epoch().value(),
                session: *binding.session_id().as_bytes(),
                address: binding.address().address().octets(),
                correlation: [9; 16],
                tbs: Vec::new(),
                ed25519: Vec::new(),
                mldsa65: Vec::new(),
            });
            // The ACK makes the row active beyond the original signed window;
            // it must not extend the certificate's signed expiry.
            current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW + 99)).unwrap();
            assert!(a.routable(access, attachment, binding, LeaseTime::from_micros(NOW + 99)).unwrap());
            assert!(!a.routable(access, attachment, binding, LeaseTime::from_micros(NOW + 100)).unwrap());
            a.authority_mut().bind_session(access, attachment); a.authority_mut().bind_request(Message::Renew { lease: *binding.lease_id().as_bytes(),
                epoch: binding.lease_epoch().value(), session: *binding.session_id().as_bytes(),
                address: binding.address().address().octets() });
            assert_eq!(a.renew(access, attachment, binding, LeaseTime::from_micros(NOW + 100)), Err(Error::InvalidRequest));
            a.authority_mut().bind_session(access, attachment); a.authority_mut().bind_request(Message::SignedAck {
                lease: *binding.lease_id().as_bytes(),
                epoch: binding.lease_epoch().value(),
                session: *binding.session_id().as_bytes(),
                address: binding.address().address().octets(),
                correlation: [9; 16],
                tbs: Vec::new(),
                ed25519: Vec::new(),
                mldsa65: Vec::new(),
            });
            assert!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW + 100)).is_err());
        });
    }

    #[test]
    fn live_route_denies_revoked_or_missing_current_authority() {
        with_fixture(true, |a, access, attachment, directory, signer, binding, gate, _, _, f| {
            activate(a, access, attachment, directory, signer, binding, f);
            a.authority_mut().clear_request();
            a.authority_mut().bind_session(access, attachment);
            assert!(a.routable(access, attachment, binding, LeaseTime::from_micros(NOW + 2)).unwrap());
            gate.borrow_mut().allowed = false;
            assert_eq!(a.routable(access, attachment, binding, LeaseTime::from_micros(NOW + 3)), Err(Error::Unauthorized));
        });
    }

    #[test]
    fn current_lease_denies_unauthorized_current_state() {
        with_fixture(true, |a, access, attachment, directory, signer, binding, gate, path, _, _| {
            let before = std::fs::read(path).unwrap();
            let calls = gate.borrow().calls;
            gate.borrow_mut().allowed = false;
            assert_eq!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap_err(), Error::Unauthorized);
            assert_eq!(gate.borrow().calls, calls + 1);
            assert_eq!(std::fs::read(path).unwrap(), before);
            gate.borrow_mut().allowed = true;
            current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap();
        });
    }

    #[test]
    fn current_lease_denies_missing_request_context() {
        with_fixture(true, |a, access, attachment, directory, signer, binding, gate, _, _, _| {
            let calls = gate.borrow().calls;
            a.authority_mut().clear_request();
            assert_eq!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap_err(), Error::Unauthorized);
            assert_eq!(gate.borrow().calls, calls);
        });
    }

    #[test]
    fn current_lease_denies_lost_store_fence_and_poisons_allocator() {
        with_fixture(true, |a, access, attachment, directory, signer, binding, _, _, cp, _| {
            let lock = cp.with_extension("lock");
            let old_lock = cp.with_extension("old-lock");
            std::fs::rename(&lock, &old_lock).unwrap();
            std::fs::write(&lock, b"").unwrap();
            assert_eq!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap_err(), Error::Storage);
            assert_eq!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap_err(), Error::Poisoned);
            std::fs::remove_file(&lock).unwrap();
            std::fs::rename(&old_lock, &lock).unwrap();
        });
    }

    #[test]
    fn current_lease_denies_unsigned_row_without_signing() {
        with_fixture(false, |a, access, attachment, directory, signer, binding, _, path, _, _| {
            let before = std::fs::read(path).unwrap();
            // The row exists but has no certificate. Authorization still
            // requires the ALLOCATE that created it; NotFound comes after that.
            a.authority_mut().bind_session(access, attachment); a.authority_mut().bind_request(Message::Allocate { nonce: [7; 16] });
            assert_eq!(current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap_err(), Error::NotFound);
            assert_eq!(std::fs::read(path).unwrap(), before);
            // Explicit issuance is a different operation, and proves the row
            // remains usable rather than merely failing due to bad setup.
            let issued = a.issue_certificate(access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap().encode().unwrap();
            let found = current_lease(a, access, attachment, directory, signer, binding,
                LeaseTime::from_micros(NOW)).unwrap().certificate.encode().unwrap();
            assert_eq!(found, issued);
        });
    }
}
