use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
use openssl::{
    pkey::{KeyType, PKey, Private},
    sha::sha256 as openssl_sha256,
    sign::Signer,
};

use super::*;
use crate::{
    VerifiedNetworkContext,
    next_attach::{
        AttachmentExpectation, AttachmentGrant, AttachmentGrantVerification, ChannelBinding,
        CoreAttachmentSigner, VerifiedAttachmentGrant, verify_attachment_grant,
        verify_core_operational,
    },
    next_core_trust::{
        CoreHopAuthority, CoreHopStatement, CoreHopVerification, ExpectedCoreHop,
        SIGNING_DOMAIN as CORE_HOP_DOMAIN, VerifiedCoreHopKey, verify_core_hop_key_binding,
    },
    next_static::{PermitGrant, PermitRequest, StaticPermitLedger},
    next_static_trust::{
        Anchor, DeviceSubject, ExpectedStaticAssignment,
        SIGNING_DOMAIN as STATIC_ASSIGNMENT_DOMAIN, StaticAssignmentAuthority,
        StaticAssignmentStatement, StaticAssignmentVerification, VerifiedStaticAssignment,
        verify_static_assignment,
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
const ASSIGNMENT_ID: [u8; 16] = [0x44; 16];
const ASSIGNMENT_EPOCH: u64 = 1;
const PERMIT_ID: [u8; 16] = [0x55; 16];
const PERMIT_SEQ: u64 = 1;
const ADDRESS: [u8; 4] = [10, 20, 0, 7];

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
    core_ed: PKey<Private>,
    core_pq: PKey<Private>,
    core: VerifiedCoreOperational,
    attachment: VerifiedAttachmentGrant,
    assignment: VerifiedStaticAssignment,
    permit: PermitGrant,
}

fn attachment(
    fixture: &(VerifiedCoreOperational, ChannelBinding),
    core_ed: &PKey<Private>,
    core_pq: &PKey<Private>,
) -> VerifiedAttachmentGrant {
    let (core, binding) = fixture;
    let grant = AttachmentGrant::new(
        *binding,
        NET,
        [0x11; 16],
        DEVICE,
        DEVICE_GEN,
        ACCESS_EPOCH,
        ATTACH_EPOCH,
        CORE,
        CORE_GEN,
        [0x21; 32],
        [0x22; 32],
        1_400,
        10_000,
    )
    .expect("attachment body");
    let signer = CoreAttachmentSigner::new(
        core.clone(),
        *binding,
        &core_ed.private_key_to_der().expect("core Ed private DER"),
        &core_pq.private_key_to_der().expect("core PQ private DER"),
    )
    .expect("attachment signer");
    let signed = signer.sign(&grant, NOW).expect("sign attachment");
    let expected = AttachmentExpectation {
        net_id: NET,
        device_id: DEVICE,
        identity_generation: DEVICE_GEN,
        access_epoch: ACCESS_EPOCH,
        target_core_id: CORE,
        target_core_generation: CORE_GEN,
        client_nonce: [0x21; 32],
        server_nonce: [0x22; 32],
    };
    verify_attachment_grant(&AttachmentGrantVerification {
        signed: &signed,
        core,
        binding: *binding,
        expected: &expected,
        previous_attach_epoch: None,
        now_us: NOW,
    })
    .expect("verified attachment")
}

fn assignment(
    root: &RootKeys,
    pin: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
) -> VerifiedStaticAssignment {
    let subject = DeviceSubject {
        device_id: DEVICE,
        identity_generation: DEVICE_GEN,
    };
    let anchor = Anchor {
        core_id: CORE,
        generation: CORE_GEN,
    };
    let statement = StaticAssignmentStatement {
        net_id: NET,
        assignment_id: ASSIGNMENT_ID,
        address: ADDRESS,
        prefix_len: 32,
        subject,
        assignment_epoch: ASSIGNMENT_EPOCH,
        anchor,
        max_instances: 1,
        authority: StaticAssignmentAuthority::NetworkRoot,
        network_policy_digest: policy.policy_digest(),
        not_before: ROOT_NOT_BEFORE,
        expires: ROOT_EXPIRES,
    };
    let raw = statement.encode_tbs().expect("assignment TBS");
    let mut message = STATIC_ASSIGNMENT_DOMAIN.to_vec();
    message.extend_from_slice(&raw);
    let ed = sign(&root.ed, &message);
    let pq = sign(&root.pq, &message);
    verify_static_assignment(&StaticAssignmentVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        policy,
        expected: ExpectedStaticAssignment {
            subject: Some(subject),
            anchor: Some(anchor),
        },
        now_us: NOW,
    })
    .expect("verified assignment")
}

fn fixture() -> Fixture {
    let root = root_keys();
    let pin = pin(&root);
    let policy = policy(&root, &pin);
    let (core_ed, core_pq) = pair(21);
    let hop = hop(&root, &pin, &policy, &core_pq);
    let (raw, ed, pq) = authorization(&root, CORE, &core_ed, &core_pq);
    let core = verify_core_operational(&raw, &ed, &pq, &pin, &hop, NOW).expect("core auth");
    let binding = ChannelBinding::for_test([0x5a; 32]);
    let attachment = attachment(&(core.clone(), binding), &core_ed, &core_pq);
    let assignment = assignment(&root, &pin, &policy);

    let mut ledger = StaticPermitLedger::new(NET).expect("ledger");
    ledger
        .register_assignment(&assignment.to_ledger_assignment())
        .expect("assignment registration");
    let request = PermitRequest {
        address: assignment.address(),
        assignment_id: assignment.assignment_id(),
        assignment_epoch: assignment.assignment_epoch(),
        permit_id: PERMIT_ID,
        permit_seq: PERMIT_SEQ,
        identity_generation: attachment.identity_generation(),
        access_epoch: attachment.access_epoch(),
        attach_epoch: attachment.attach_epoch(),
        session_id: attachment.session_id().as_bytes(),
        instance_id: None,
        anchor_generation: assignment.anchor().generation,
        predecessor_permit_seq: None,
    };
    let acquired = ledger
        .acquire(&attachment.attachment_facts(), &request)
        .expect("permit acquisition");
    let permit = acquired.permit();

    Fixture {
        root,
        core_ed,
        core_pq,
        core,
        attachment,
        assignment,
        permit,
    }
}

fn signer(fixture: &Fixture) -> CoreStaticPermitSigner {
    CoreStaticPermitSigner::new(
        fixture.core.clone(),
        &fixture
            .core_ed
            .private_key_to_der()
            .expect("core Ed private DER"),
        &fixture
            .core_pq
            .private_key_to_der()
            .expect("core PQ private DER"),
    )
    .expect("static permit signer")
}

fn issue(
    fixture: &Fixture,
    not_before: u64,
    expires: u64,
    previous: Option<PermitPosition>,
    now_us: u64,
) -> SignedStaticUsePermit {
    signer(fixture)
        .issue(
            &fixture.assignment,
            &fixture.attachment,
            &fixture.permit,
            not_before,
            expires,
            previous,
            now_us,
        )
        .expect("issue static permit")
}

fn verify(
    fixture: &Fixture,
    signed: &SignedStaticUsePermit,
    previous: Option<PermitPosition>,
    now_us: u64,
) -> Result<VerifiedStaticUsePermit, Error> {
    verify_static_use_permit(&StaticUsePermitVerification {
        signed,
        core: &fixture.core,
        assignment: &fixture.assignment,
        attachment: &fixture.attachment,
        previous_permit: previous,
        now_us,
    })
}

fn sign_raw(fixture: &Fixture, raw: &[u8]) -> SignedStaticUsePermit {
    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(raw);
    SignedStaticUsePermit::from_parts(
        raw.to_vec(),
        sign(&fixture.core_ed, &message),
        sign(&fixture.core_pq, &message),
    )
}

fn resign(fixture: &Fixture, mutate: impl FnOnce(&mut StaticUsePermit)) -> SignedStaticUsePermit {
    let baseline = issue(fixture, 1_500, 9_000, None, NOW);
    let mut body = StaticUsePermit::decode_tbs(baseline.tbs()).expect("decode baseline");
    mutate(&mut body);
    let raw = body.encode_tbs().expect("mutated permit TBS");
    sign_raw(fixture, &raw)
}

#[test]
fn verified_assignment_and_attachment_produce_a_verifiable_use_permit() {
    let fixture = fixture();
    let signed = issue(&fixture, 1_500, 9_000, None, NOW);
    assert_eq!(signed.tbs().len(), STATIC_USE_PERMIT_TBS_LEN);
    assert_eq!(signed.tbs()[1], OBJECT_TYPE_STATIC_USE_PERMIT);

    let verified = verify(&fixture, &signed, None, NOW).expect("verified permit");
    assert_eq!(verified.net_id(), NET);
    assert_eq!(verified.subject_hash(), fixture.assignment.subject_hash());
    assert_eq!(verified.address(), ADDRESS);
    assert_eq!(verified.assignment_id(), ASSIGNMENT_ID);
    assert_eq!(verified.assignment_epoch(), ASSIGNMENT_EPOCH);
    assert_eq!(verified.anchor_core(), CORE);
    assert_eq!(verified.anchor_generation(), CORE_GEN);
    assert_eq!(verified.permit_id(), PERMIT_ID);
    assert_eq!(verified.permit_seq(), PERMIT_SEQ);
    assert_eq!(
        verified.session_id(),
        fixture.attachment.session_id().as_bytes()
    );
    assert_eq!(verified.validity(), (1_500, 9_000));

    let request = verified.to_ledger_request(None);
    assert_eq!(request.address, fixture.assignment.address());
    assert_eq!(request.assignment_id, ASSIGNMENT_ID);
    assert_eq!(request.permit_id, PERMIT_ID);
    assert_eq!(request.permit_seq, PERMIT_SEQ);
    assert_eq!(request.session_id, verified.session_id());
    assert_eq!(request.anchor_generation, CORE_GEN);
}

#[test]
fn assignment_address_subject_anchor_session_and_epochs_are_exact() {
    let fixture = fixture();
    type PermitCase = (&'static str, fn(&mut StaticUsePermit), Error);
    let cases: [PermitCase; 10] = [
        (
            "address",
            |body| body.address = [10, 20, 0, 8],
            Error::WrongAddress,
        ),
        (
            "assignment id",
            |body| body.assignment_id = [0x45; 16],
            Error::WrongAssignment,
        ),
        (
            "assignment epoch",
            |body| body.assignment_epoch += 1,
            Error::WrongAssignment,
        ),
        (
            "subject",
            |body| body.subject = [0x99; 32],
            Error::WrongSubject,
        ),
        (
            "anchor core",
            |body| body.anchor_core = CORE + 1,
            Error::WrongAnchor,
        ),
        (
            "anchor generation",
            |body| body.anchor_generation += 1,
            Error::WrongAnchor,
        ),
        (
            "session",
            |body| body.session_id = [0x99; 16],
            Error::WrongSession,
        ),
        (
            "identity generation",
            |body| body.identity_generation += 1,
            Error::WrongIdentityGeneration,
        ),
        (
            "access epoch",
            |body| body.access_epoch += 1,
            Error::WrongAccessEpoch,
        ),
        (
            "attach epoch",
            |body| body.attach_epoch += 1,
            Error::WrongAttachEpoch,
        ),
    ];
    for (name, mutate, expected) in cases {
        let signed = resign(&fixture, mutate);
        assert_eq!(
            verify(&fixture, &signed, None, NOW).err(),
            Some(expected),
            "{name}"
        );
    }
}

#[test]
fn permit_validity_cannot_precede_or_outlive_attachment() {
    let fixture = fixture();

    let before = resign(&fixture, |body| body.not_before = 1_300);
    assert_eq!(
        verify(&fixture, &before, None, NOW).err(),
        Some(Error::PermitBeforeAttachment)
    );

    let outlives = resign(&fixture, |body| body.expires = 10_001);
    assert_eq!(
        verify(&fixture, &outlives, None, NOW).err(),
        Some(Error::PermitOutlivesAttachment)
    );

    let expired = resign(&fixture, |body| {
        body.not_before = 1_400;
        body.expires = 1_500;
    });
    assert_eq!(
        verify(&fixture, &expired, None, NOW).err(),
        Some(Error::Expired)
    );

    let future = resign(&fixture, |body| body.not_before = 1_501);
    assert_eq!(
        verify(&fixture, &future, None, NOW).err(),
        Some(Error::NotYetValid)
    );

    let issued_after_attachment = issue(&fixture, 1_400, 9_000, None, NOW);
    assert!(verify(&fixture, &issued_after_attachment, None, NOW).is_ok());
}

#[test]
fn permit_sequence_replay_and_permit_id_reuse_are_rejected() {
    let fixture = fixture();
    let signed = issue(&fixture, 1_500, 9_000, None, NOW);
    let verified = verify(&fixture, &signed, None, NOW).expect("first permit");

    // Exact replay of the same signed permit.
    assert_eq!(
        verify(&fixture, &signed, Some(verified.position()), NOW).err(),
        Some(Error::PermitIdReused)
    );

    // A different permit id at the same sequence is a stale replacement.
    let same_seq = resign(&fixture, |body| body.permit_id = [0x56; 16]);
    assert_eq!(
        verify(&fixture, &same_seq, Some(verified.position()), NOW).err(),
        Some(Error::StalePermitSequence)
    );

    // Reusing the same id with a higher sequence is still refused.
    let reused_id = resign(&fixture, |body| body.permit_seq += 1);
    assert_eq!(
        verify(&fixture, &reused_id, Some(verified.position()), NOW).err(),
        Some(Error::PermitIdReused)
    );

    // A newer assignment epoch supersedes the previous position.
    let stale_epoch = PermitPosition {
        assignment_id: ASSIGNMENT_ID,
        assignment_epoch: ASSIGNMENT_EPOCH + 1,
        permit_id: PERMIT_ID,
        permit_seq: PERMIT_SEQ,
    };
    let next_epoch = resign(&fixture, |body| {
        body.permit_id = [0x57; 16];
        body.permit_seq += 1;
    });
    assert_eq!(
        verify(&fixture, &next_epoch, Some(stale_epoch), NOW).err(),
        Some(Error::StaleAssignmentEpoch)
    );
}

#[test]
fn wrong_signature_and_root_runtime_key_fail() {
    let fixture = fixture();
    let signed = issue(&fixture, 1_500, 9_000, None, NOW);

    let mut bad_ed = signed.ed25519_signature().to_vec();
    bad_ed[0] ^= 1;
    let tampered = SignedStaticUsePermit::from_parts(
        signed.tbs().to_vec(),
        bad_ed,
        signed.mldsa65_signature().to_vec(),
    );
    assert_eq!(
        verify(&fixture, &tampered, None, NOW).err(),
        Some(Error::InvalidEdSignature)
    );

    let mut bad_pq = signed.mldsa65_signature().to_vec();
    bad_pq[0] ^= 1;
    let tampered = SignedStaticUsePermit::from_parts(
        signed.tbs().to_vec(),
        signed.ed25519_signature().to_vec(),
        bad_pq,
    );
    assert_eq!(
        verify(&fixture, &tampered, None, NOW).err(),
        Some(Error::InvalidMlDsaSignature)
    );

    assert_eq!(
        CoreStaticPermitSigner::new(
            fixture.core.clone(),
            &fixture.root.ed.private_key_to_der().unwrap(),
            &fixture.root.pq.private_key_to_der().unwrap(),
        )
        .err(),
        Some(Error::KeyMismatch)
    );

    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(signed.tbs());
    let root_signed = SignedStaticUsePermit::from_parts(
        signed.tbs().to_vec(),
        sign(&fixture.root.ed, &message),
        sign(&fixture.root.pq, &message),
    );
    assert_eq!(
        verify(&fixture, &root_signed, None, NOW).err(),
        Some(Error::InvalidEdSignature)
    );
}

#[test]
fn malformed_permit_shape_and_zero_fields_fail_closed() {
    assert_eq!(
        StaticUsePermit::decode_tbs(&[0u8; STATIC_USE_PERMIT_TBS_LEN - 1]).err(),
        Some(Error::InvalidPermit)
    );

    let fixture = fixture();
    let baseline = issue(&fixture, 1_500, 9_000, None, NOW);
    let body = StaticUsePermit::decode_tbs(baseline.tbs()).expect("decode");

    let mut zero_id = body.clone();
    zero_id.permit_id = [0; 16];
    assert_eq!(zero_id.encode_tbs().err(), Some(Error::InvalidPermitId));

    let mut zero_seq = body.clone();
    zero_seq.permit_seq = 0;
    assert_eq!(
        zero_seq.encode_tbs().err(),
        Some(Error::InvalidPermitSequence)
    );

    let mut bad_address = body.clone();
    bad_address.address = [0; 4];
    assert_eq!(bad_address.encode_tbs().err(), Some(Error::InvalidAddress));

    let mut wrong_type = baseline.tbs().to_vec();
    wrong_type[1] = 6;
    assert_eq!(
        StaticUsePermit::decode_tbs(&wrong_type).err(),
        Some(Error::InvalidPermit)
    );
}
