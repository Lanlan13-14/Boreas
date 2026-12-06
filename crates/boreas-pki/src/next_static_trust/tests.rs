//! Unit tests for the v4 signed `StaticAssignment` verifier.
//!
//! These tests generate ephemeral Ed25519 and ML-DSA-65 keys in-process. They run
//! only where `boreas-pki` is built with `openssl-backend` and the OpenSSL
//! provider supports ML-DSA-65 (the CI `rust-tls` job). They perform no I/O,
//! start no listener, and use no CLI.

use super::*;

use boreas_proto::network_policy::NetworkPolicyCandidate;
use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::Signer,
};

use crate::{
    MAX_HOME_CORE_ID, VerifiedNetworkContext,
    network_policy::verify_network_policy,
    next_static::{
        ApplyOutcome, AttachmentFacts, GrantOutcome, PermitRequest, StaticPermitLedger, V4Address,
    },
    root_authorization::NetworkRootPin,
};

const NET_ID: [u8; 16] = [3; 16];
const WIRE_ADDRESS: [u8; 4] = [10, 20, 2, 5];
const DEVICE_ID: u16 = 0x0105;
const GENERATION: u64 = 3;
const ANCHOR_CORE: u8 = 2;
const ANCHOR_GENERATION: u64 = 7;
const NOW: u64 = 15;
const EXPECTED_DOMAIN: &[u8] = b"BOREAS-V4-STATIC-ASSIGNMENT\0";
const CORE_DOMAIN: &[u8] = b"BOREAS-V4-CORE-HOP-KEY-BINDING\0";
const EDGE_DOMAIN: &[u8] = b"BOREAS-V4-NAMED-EDGE-HOP-KEY-BINDING\0";

/// Independent fixed vector for the 117-byte TBS layout. It is not produced by
/// [`StaticAssignmentStatement::encode_tbs`].
const FIXED_TBS_HEX: &str = "
    01 06 01 11 11 11 11 11 11 11 11 11 11 11 11 11
    11 11 11 a1 a1 a1 a1 a1 a1 a1 a1 a1 a1 a1 a1 a1
    a1 a1 a1 0a 14 02 05 20 01 05 00 00 00 00 00 00
    00 03 00 00 00 00 00 00 00 01 02 00 00 00 00 00
    00 00 07 00 01 22 22 22 22 22 22 22 22 22 22 22
    22 22 22 22 22 22 22 22 22 22 22 22 22 22 22 22
    22 22 22 22 22 00 00 00 00 00 00 00 0a 00 00 00
    00 00 00 00 14
";

struct RootKeys {
    ed: PKey<Private>,
    pq: PKey<Private>,
}

fn root_keys(seed: u8) -> RootKeys {
    RootKeys {
        ed: PKey::generate_ed25519().expect("generate Ed25519 root key"),
        pq: PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("generate ML-DSA-65 root key"),
    }
}

fn root_pin(keys: &RootKeys, net_id: [u8; 16]) -> NetworkRootPin {
    NetworkRootPin::provisioned(
        net_id,
        keys.ed.public_key_to_der().expect("Ed25519 root SPKI"),
        boreas_proto::objects::MldsaParameterSet::Mldsa65,
        keys.pq.public_key_to_der().expect("ML-DSA-65 root SPKI"),
    )
    .expect("provision root pin")
}

fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new_without_digest(key).expect("signer");
    signer.sign_oneshot_to_vec(message).expect("sign")
}

fn sign_statement(keys: &RootKeys, raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(raw);
    (sign(&keys.ed, &message), sign(&keys.pq, &message))
}

fn sign_policy(keys: &RootKeys, raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let message = NetworkPolicyCandidate::signature_input(raw).expect("policy signing input");
    (sign(&keys.ed, &message), sign(&keys.pq, &message))
}

fn verified_policy(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    net_id: [u8; 16],
    window: (u64, u64),
) -> VerifiedNetworkContext {
    let candidate = NetworkPolicyCandidate {
        net_id,
        root_key_fingerprint: pin.fingerprint().expect("pin fingerprint"),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: 1,
        issued_at: window.0,
        expires: window.1,
    };
    let raw = candidate.encode_tbs().expect("policy TBS");
    let (policy_ed, policy_pq) = sign_policy(keys, &raw);
    verify_network_policy(&raw, &policy_ed, &policy_pq, pin, net_id, window.0)
        .expect("verify policy")
        .require_default_runtime()
        .expect("default runtime policy")
}

struct Fixture {
    keys: RootKeys,
    pin: NetworkRootPin,
    policy: VerifiedNetworkContext,
    statement: StaticAssignmentStatement,
    raw: Vec<u8>,
    ed_sig: Vec<u8>,
    pq_sig: Vec<u8>,
}

fn fixture() -> Fixture {
    fixture_with_windows((10, 1_000), (10, 1_000))
}

fn fixture_with_windows(policy_window: (u64, u64), statement_window: (u64, u64)) -> Fixture {
    let keys = root_keys(7);
    let pin = root_pin(&keys, NET_ID);
    let policy = verified_policy(&keys, &pin, NET_ID, policy_window);
    let statement = StaticAssignmentStatement {
        net_id: NET_ID,
        assignment_id: [0xa1; 16],
        address: WIRE_ADDRESS,
        prefix_len: 32,
        subject: DeviceSubject {
            device_id: DEVICE_ID,
            identity_generation: GENERATION,
        },
        assignment_epoch: 1,
        anchor: Anchor {
            core_id: ANCHOR_CORE,
            generation: ANCHOR_GENERATION,
        },
        max_instances: 1,
        authority: StaticAssignmentAuthority::NetworkRoot,
        network_policy_digest: policy.policy_digest(),
        not_before: statement_window.0,
        expires: statement_window.1,
    };
    let raw = statement.encode_tbs().expect("statement TBS");
    let (ed_sig, pq_sig) = sign_statement(&keys, &raw);
    Fixture {
        keys,
        pin,
        policy,
        statement,
        raw,
        ed_sig,
        pq_sig,
    }
}

impl Fixture {
    fn check(&self) -> Check {
        Check {
            raw: self.raw.clone(),
            ed_sig: self.ed_sig.clone(),
            pq_sig: self.pq_sig.clone(),
            pin: self.pin.clone(),
            policy: self.policy,
            expected: ExpectedStaticAssignment::default(),
            now: NOW,
        }
    }

    fn resigned(&self, raw: Vec<u8>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (ed_sig, pq_sig) = sign_statement(&self.keys, &raw);
        (raw, ed_sig, pq_sig)
    }
}

struct Check {
    raw: Vec<u8>,
    ed_sig: Vec<u8>,
    pq_sig: Vec<u8>,
    pin: NetworkRootPin,
    policy: VerifiedNetworkContext,
    expected: ExpectedStaticAssignment,
    now: u64,
}

impl Check {
    fn run(&self) -> Result<VerifiedStaticAssignment, StaticTrustError> {
        verify_static_assignment(&StaticAssignmentVerification {
            statement: self.raw.as_slice(),
            ed25519_signature: self.ed_sig.as_slice(),
            mldsa65_signature: self.pq_sig.as_slice(),
            root: &self.pin,
            policy: &self.policy,
            expected: self.expected,
            now_us: self.now,
        })
    }
}

fn run_raw(fixture: &Fixture, raw: &[u8]) -> Result<VerifiedStaticAssignment, StaticTrustError> {
    verify_static_assignment(&StaticAssignmentVerification {
        statement: raw,
        ed25519_signature: &[],
        mldsa65_signature: &[],
        root: &fixture.pin,
        policy: &fixture.policy,
        expected: ExpectedStaticAssignment::default(),
        now_us: NOW,
    })
}

fn fixed_statement() -> StaticAssignmentStatement {
    StaticAssignmentStatement {
        net_id: [0x11; 16],
        assignment_id: [0xa1; 16],
        address: [10, 20, 2, 5],
        prefix_len: 32,
        subject: DeviceSubject {
            device_id: 0x0105,
            identity_generation: 3,
        },
        assignment_epoch: 1,
        anchor: Anchor {
            core_id: 2,
            generation: 7,
        },
        max_instances: 1,
        authority: StaticAssignmentAuthority::NetworkRoot,
        network_policy_digest: [0x22; 32],
        not_before: 10,
        expires: 20,
    }
}

fn with_byte(mut raw: Vec<u8>, offset: usize, value: u8) -> Vec<u8> {
    raw[offset] = value;
    raw
}

fn with_slice(mut raw: Vec<u8>, range: std::ops::Range<usize>, value: &[u8]) -> Vec<u8> {
    raw[range].copy_from_slice(value);
    raw
}

fn hex(text: &str) -> Vec<u8> {
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    let bytes = compact.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, remainder) = bytes.as_chunks::<2>();
    for pair in pairs {
        let pair = std::str::from_utf8(pair).expect("hex pair");
        out.push(u8::from_str_radix(pair, 16).expect("hex byte"));
    }
    assert!(remainder.is_empty(), "odd-length hex fixture");
    out
}

#[test]
fn exact_v4_statement_round_trips_and_binds_policy_root_and_time() {
    let fixture = fixture();
    assert_eq!(fixture.raw.len(), STATIC_ASSIGNMENT_TBS_LEN);
    assert_eq!(
        StaticAssignmentStatement::decode_tbs(&fixture.raw).expect("decode"),
        fixture.statement
    );
    assert_eq!(fixture.statement.encode_tbs().expect("encode"), fixture.raw);

    let verified = fixture.check().run().expect("valid statement");
    assert_eq!(verified.net_id(), NET_ID);
    assert_eq!(verified.assignment_id(), [0xa1; 16]);
    assert_eq!(verified.address(), V4Address::new(WIRE_ADDRESS));
    assert_eq!(verified.address().octets(), WIRE_ADDRESS);
    assert_eq!(verified.prefix_len(), 32);
    assert_eq!(
        verified.subject(),
        DeviceSubject {
            device_id: DEVICE_ID,
            identity_generation: GENERATION,
        }
    );
    assert_eq!(verified.assignment_epoch(), 1);
    assert_eq!(
        verified.anchor(),
        Anchor {
            core_id: ANCHOR_CORE,
            generation: ANCHOR_GENERATION,
        }
    );
    assert_eq!(verified.max_instances(), 1);
    assert_eq!(verified.authority(), StaticAssignmentAuthority::NetworkRoot);
    assert_eq!(
        verified.network_policy_digest(),
        fixture.policy.policy_digest()
    );
    assert_eq!(verified.validity(), (10, 1_000));
    assert_eq!(
        verified.root_fingerprint(),
        fixture.pin.fingerprint().expect("pin fingerprint")
    );
    assert_eq!(verified.object_hash(), openssl::sha::sha256(&fixture.raw));
    assert_eq!(
        verified.subject_hash(),
        openssl::sha::sha256(&[1u8, 0x01, 0x05, 0, 0, 0, 0, 0, 0, 0, 3])
    );

    let mut check = fixture.check();
    check.expected = ExpectedStaticAssignment {
        subject: Some(DeviceSubject {
            device_id: DEVICE_ID,
            identity_generation: GENERATION,
        }),
        anchor: Some(Anchor {
            core_id: ANCHOR_CORE,
            generation: ANCHOR_GENERATION,
        }),
    };
    assert!(check.run().is_ok());
}

#[test]
fn fixed_tbs_layout_is_exact_and_versioned() {
    assert_eq!(SIGNING_DOMAIN, EXPECTED_DOMAIN);
    assert_ne!(SIGNING_DOMAIN, CORE_DOMAIN);
    assert_ne!(SIGNING_DOMAIN, EDGE_DOMAIN);
    assert_ne!(SIGNING_DOMAIN, boreas_proto::objects::SIGNATURE_DOMAIN);

    let statement = fixed_statement();
    let raw = statement.encode_tbs().expect("statement TBS");
    assert_eq!(raw.len(), STATIC_ASSIGNMENT_TBS_LEN);
    assert_eq!(raw, hex(FIXED_TBS_HEX));
    assert_eq!(
        StaticAssignmentStatement::decode_tbs(&raw).expect("decode"),
        statement
    );
    assert_eq!(statement.encode_tbs().expect("encode"), raw);
}

#[test]
fn converts_into_the_static_ledger_and_registers() {
    let fixture = fixture();
    let verified = fixture.check().run().expect("valid statement");
    let ledger_assignment = verified.to_ledger_assignment();

    assert_eq!(ledger_assignment.net_id, NET_ID);
    assert_eq!(ledger_assignment.assignment_id, [0xa1; 16]);
    assert_eq!(ledger_assignment.assignment_epoch, 1);
    assert_eq!(ledger_assignment.address, V4Address::new(WIRE_ADDRESS));
    assert_eq!(ledger_assignment.prefix_len, 32);
    assert_eq!(ledger_assignment.subject, verified.subject_hash());
    assert_eq!(ledger_assignment.identity_generation, GENERATION);
    assert_eq!(ledger_assignment.anchor_core, ANCHOR_CORE);
    assert_eq!(ledger_assignment.anchor_generation, ANCHOR_GENERATION);
    assert_eq!(ledger_assignment.max_instances, 1);
    assert!(verified.matches_ledger_assignment(&ledger_assignment));

    let mut mutated = ledger_assignment;
    mutated.address = V4Address::new([10, 20, 2, 6]);
    assert!(!verified.matches_ledger_assignment(&mutated));

    let mut ledger = StaticPermitLedger::new(NET_ID).expect("ledger");
    assert_eq!(
        ledger.register_assignment(&ledger_assignment),
        Ok(ApplyOutcome::Applied)
    );
    let session = AttachmentFacts {
        net_id: NET_ID,
        session_id: [0x31; 16],
        subject: verified.subject_hash(),
        identity_generation: GENERATION,
        access_epoch: 5,
        attach_epoch: 4,
        target_core_id: ANCHOR_CORE,
        target_core_generation: ANCHOR_GENERATION,
        instance_id: None,
    };
    let request = PermitRequest {
        address: V4Address::new(WIRE_ADDRESS),
        assignment_id: [0xa1; 16],
        assignment_epoch: 1,
        permit_id: [0x91; 16],
        permit_seq: 1,
        identity_generation: GENERATION,
        access_epoch: 5,
        attach_epoch: 4,
        session_id: [0x31; 16],
        instance_id: None,
        anchor_generation: ANCHOR_GENERATION,
        predecessor_permit_seq: None,
    };
    let acquisition = ledger.acquire(&session, &request).expect("acquire");
    assert_eq!(acquisition.outcome(), GrantOutcome::Issued);
}

#[test]
fn rejects_wrong_network_policy_root_and_overlay() {
    let fixture = fixture();

    let raw = with_slice(fixture.raw.clone(), 3..19, &[4u8; 16]);
    let (raw, ed_sig, pq_sig) = fixture.resigned(raw);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert_eq!(check.run(), Err(StaticTrustError::WrongNetwork));

    let mut check = fixture.check();
    check.pin = root_pin(&root_keys(8), NET_ID);
    assert_eq!(check.run(), Err(StaticTrustError::WrongRootFingerprint));

    let mut check = fixture.check();
    check.pin = root_pin(&root_keys(9), [4u8; 16]);
    assert_eq!(check.run(), Err(StaticTrustError::WrongNetwork));

    let raw = with_slice(fixture.raw.clone(), 69..101, &[0x33u8; 32]);
    let (raw, ed_sig, pq_sig) = fixture.resigned(raw);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert_eq!(check.run(), Err(StaticTrustError::WrongPolicyDigest));

    let raw = with_slice(fixture.raw.clone(), 35..39, &[10, 99, 2, 5]);
    let (raw, ed_sig, pq_sig) = fixture.resigned(raw);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert_eq!(check.run(), Err(StaticTrustError::AddressOutsideOverlay));
}

#[test]
fn rejects_malformed_fixed_fields() {
    let fixture = fixture();
    let base = fixture.statement.clone();

    let mut statement = base.clone();
    statement.net_id = [0u8; 16];
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidStatement)
    );

    let mut statement = base.clone();
    statement.assignment_id = [0u8; 16];
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidAssignmentId)
    );

    let mut statement = base.clone();
    statement.address = [0, 0, 0, 0];
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidAddress)
    );

    let mut statement = base.clone();
    statement.address = [224, 0, 0, 1];
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidAddress)
    );

    let mut statement = base.clone();
    statement.prefix_len = 24;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidPrefix)
    );

    let mut statement = base.clone();
    statement.subject.device_id = 0;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidDeviceId)
    );

    let mut statement = base.clone();
    statement.subject.identity_generation = 0;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidGeneration)
    );

    let mut statement = base.clone();
    statement.assignment_epoch = 0;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidEpoch)
    );

    let mut statement = base.clone();
    statement.anchor.core_id = 0;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidAnchorCore)
    );

    let mut statement = base.clone();
    statement.anchor.core_id = MAX_HOME_CORE_ID + 1;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidAnchorCore)
    );

    let mut statement = base.clone();
    statement.anchor.generation = 0;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidAnchorGeneration)
    );

    let mut statement = base.clone();
    statement.max_instances = 2;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidMaxInstances)
    );

    let mut statement = base.clone();
    statement.network_policy_digest = [0u8; 32];
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidDigest)
    );

    let mut statement = base.clone();
    statement.not_before = 0;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidValidity)
    );

    let mut statement = base.clone();
    statement.not_before = statement.expires;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidValidity)
    );

    let mut statement = base;
    statement.expires = MAX_TRUSTED_TIME_US + 1;
    assert_eq!(
        run_raw(&fixture, &statement.encode_raw()),
        Err(StaticTrustError::InvalidValidity)
    );
}

#[test]
fn rejects_unsupported_version_type_authority_and_length() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.raw = with_byte(fixture.raw.clone(), 0, 2);
    assert_eq!(check.run(), Err(StaticTrustError::UnsupportedVersion));

    let mut check = fixture.check();
    check.raw = with_byte(fixture.raw.clone(), 1, 8);
    assert_eq!(check.run(), Err(StaticTrustError::WrongObjectType));

    let mut check = fixture.check();
    check.raw = with_byte(fixture.raw.clone(), 2, 2);
    assert_eq!(check.run(), Err(StaticTrustError::UnsupportedAuthority));

    let mut check = fixture.check();
    check.raw.truncate(STATIC_ASSIGNMENT_TBS_LEN - 1);
    assert_eq!(check.run(), Err(StaticTrustError::InvalidLength));

    let mut check = fixture.check();
    check.raw.push(0);
    assert_eq!(check.run(), Err(StaticTrustError::InvalidLength));

    assert_eq!(
        StaticAssignmentStatement::decode_tbs(&[]),
        Err(StaticTrustError::InvalidLength)
    );
    // A 125-byte Core-hop statement is not a static assignment and is not adapted.
    assert_eq!(
        StaticAssignmentStatement::decode_tbs(&[0u8; 125]),
        Err(StaticTrustError::InvalidLength)
    );
}

#[test]
fn rejects_wrong_time_and_stale_policy() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.now = fixture.statement.not_before - 1;
    assert_eq!(check.run(), Err(StaticTrustError::InvalidValidity));

    let mut check = fixture.check();
    check.now = fixture.statement.expires;
    assert_eq!(check.run(), Err(StaticTrustError::InvalidValidity));

    let stale = fixture_with_windows((10, 20), (10, 1_000));
    let mut check = stale.check();
    check.now = 20;
    assert_eq!(check.run(), Err(StaticTrustError::StalePolicy));

    let mut check = stale.check();
    check.now = 25;
    assert_eq!(check.run(), Err(StaticTrustError::StalePolicy));

    let mut check = stale.check();
    check.now = 15;
    assert!(check.run().is_ok());
}

#[test]
fn rejects_wrong_expected_subject_and_anchor() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.expected = ExpectedStaticAssignment {
        subject: Some(DeviceSubject {
            device_id: DEVICE_ID + 1,
            identity_generation: GENERATION,
        }),
        anchor: None,
    };
    assert_eq!(check.run(), Err(StaticTrustError::WrongSubject));

    let mut check = fixture.check();
    check.expected = ExpectedStaticAssignment {
        subject: None,
        anchor: Some(Anchor {
            core_id: ANCHOR_CORE + 1,
            generation: ANCHOR_GENERATION,
        }),
    };
    assert_eq!(check.run(), Err(StaticTrustError::WrongAnchor));
}

#[test]
fn rejects_tampered_truncated_and_wrong_domain_signatures() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.ed_sig[0] ^= 1;
    assert_eq!(check.run(), Err(StaticTrustError::InvalidEdSignature));

    let mut check = fixture.check();
    check.pq_sig[0] ^= 1;
    assert_eq!(check.run(), Err(StaticTrustError::InvalidMlDsaSignature));

    let mut check = fixture.check();
    check.ed_sig.clear();
    check.pq_sig.clear();
    assert_eq!(check.run(), Err(StaticTrustError::MissingSignature));

    let mut check = fixture.check();
    check.ed_sig.truncate(63);
    assert_eq!(check.run(), Err(StaticTrustError::InvalidSignatureLength));

    let mut check = fixture.check();
    check.pq_sig.truncate(3_308);
    assert_eq!(check.run(), Err(StaticTrustError::InvalidSignatureLength));

    let mut check = fixture.check();
    check.ed_sig = fixture.pq_sig.clone();
    assert_eq!(check.run(), Err(StaticTrustError::InvalidSignatureLength));

    let pq87 = PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[12; 32])
        .expect("generate ML-DSA-87 key");
    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(&fixture.raw);
    let mut check = fixture.check();
    check.pq_sig = sign(&pq87, &message);
    assert_eq!(check.run(), Err(StaticTrustError::InvalidSignatureLength));

    // Undomained bytes are not accepted.
    let mut check = fixture.check();
    check.ed_sig = sign(&fixture.keys.ed, &fixture.raw);
    check.pq_sig = sign(&fixture.keys.pq, &fixture.raw);
    assert_eq!(check.run(), Err(StaticTrustError::InvalidEdSignature));

    for domain in [
        CORE_DOMAIN,
        EDGE_DOMAIN,
        boreas_proto::objects::SIGNATURE_DOMAIN,
    ] {
        let mut message = domain.to_vec();
        message.extend_from_slice(&fixture.raw);
        let mut check = fixture.check();
        check.ed_sig = sign(&fixture.keys.ed, &message);
        check.pq_sig = sign(&fixture.keys.pq, &message);
        assert_eq!(
            check.run(),
            Err(StaticTrustError::InvalidEdSignature),
            "domain {domain:?}"
        );
    }
}
