//! Unit tests for the v4 Core hop key-binding verifier.
//!
//! These tests generate ephemeral Ed25519 and ML-DSA-65 keys in-process. They
//! run only where `boreas-pki` is built with `openssl-backend` and the OpenSSL
//! provider supports ML-DSA-65 (the CI `rust-tls` job). They perform no I/O,
//! start no listener, and use no CLI.
//!
//! Two verification entry points share the fixtures below: the TLS-free
//! statement check (`verify_core_hop_statement`) and the full key binding
//! (`verify_core_hop_key_binding`). Both are exercised against real root
//! signatures produced in-process; no test asserts on a function pointer or
//! on a declaration instead of running the verifier.

use super::*;

use boreas_proto::network_policy::NetworkPolicyCandidate;
use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::Signer,
};

use crate::{
    network_policy::{VerifiedNetworkContext, verify_network_policy},
    root_authorization::NetworkRootPin,
};

const NET_ID: [u8; 16] = [3; 16];
const CORE_ID: u8 = 4;
const GENERATION: u64 = 3;
const NOW: u64 = 10;
const EXPECTED_DOMAIN: &[u8] = b"BOREAS-V4-CORE-HOP-KEY-BINDING\0";

/// Independent fixed vector for the 125-byte TBS layout. It is not produced by
/// [`CoreHopStatement::encode_tbs`].
const FIXED_TBS_HEX: &str = "
    01 01 01 01 11 11 11 11 11 11 11 11 11 11 11 11
    11 11 11 11 04 01 02 03 04 05 06 07 08 22 22 22
    22 22 22 22 22 22 22 22 22 22 22 22 22 22 22 22
    22 22 22 22 22 22 22 22 22 22 22 22 22 33 33 33
    33 33 33 33 33 33 33 33 33 33 33 33 33 33 33 33
    33 33 33 33 33 33 33 33 33 33 33 33 33 01 02 03
    04 05 06 07 08 11 12 13 14 15 16 17 18 00 00 00
    00 00 00 00 00 00 00 00 00 00 00 00 00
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

struct Fixture {
    keys: RootKeys,
    pin: NetworkRootPin,
    policy: VerifiedNetworkContext,
    peer_spki: Vec<u8>,
    statement: CoreHopStatement,
    raw: Vec<u8>,
    ed_sig: Vec<u8>,
    pq_sig: Vec<u8>,
}

fn fixture() -> Fixture {
    fixture_with_windows(NOW, 20, NOW, 20)
}

fn fixture_with_windows(
    policy_not_before: u64,
    policy_expires: u64,
    statement_not_before: u64,
    statement_expires: u64,
) -> Fixture {
    let keys = root_keys(7);
    let pin = root_pin(&keys, NET_ID);
    let policy_candidate = NetworkPolicyCandidate {
        net_id: NET_ID,
        root_key_fingerprint: pin.fingerprint().expect("pin fingerprint"),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: 1,
        issued_at: policy_not_before,
        expires: policy_expires,
    };
    let policy_raw = policy_candidate.encode_tbs().expect("policy TBS");
    let (policy_ed, policy_pq) = sign_policy(&keys, &policy_raw);
    let policy = verify_network_policy(
        &policy_raw,
        &policy_ed,
        &policy_pq,
        &pin,
        NET_ID,
        policy_not_before,
    )
    .expect("verify policy")
    .require_default_runtime()
    .expect("default runtime policy");
    let peer_spki = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32])
        .expect("generate peer key")
        .public_key_to_der()
        .expect("peer SPKI");
    let statement = CoreHopStatement {
        net_id: NET_ID,
        core_id: CORE_ID,
        identity_generation: GENERATION,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&peer_spki),
        network_policy_digest: policy.policy_digest(),
        not_before: statement_not_before,
        expires: statement_expires,
    };
    let raw = statement.encode_tbs().expect("statement TBS");
    let (ed_sig, pq_sig) = sign_statement(&keys, &raw);
    Fixture {
        keys,
        pin,
        policy,
        peer_spki,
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
            expected: ExpectedCoreHop::new(CORE_ID, GENERATION).expect("expected core"),
            policy: self.policy,
            peer_spki: self.peer_spki.clone(),
            now: NOW,
        }
    }
}

struct Check {
    raw: Vec<u8>,
    ed_sig: Vec<u8>,
    pq_sig: Vec<u8>,
    pin: NetworkRootPin,
    expected: ExpectedCoreHop,
    policy: VerifiedNetworkContext,
    peer_spki: Vec<u8>,
    now: u64,
}

impl Check {
    fn run(&self) -> Result<VerifiedCoreHopKey, CoreHopTrustError> {
        verify_core_hop_key_binding(&self.binding_input())
    }

    fn binding_input(&self) -> CoreHopVerification<'_> {
        CoreHopVerification {
            statement: self.raw.as_slice(),
            ed25519_signature: self.ed_sig.as_slice(),
            mldsa65_signature: self.pq_sig.as_slice(),
            root: &self.pin,
            expected_core: self.expected,
            policy: &self.policy,
            verified_peer_spki_der: self.peer_spki.as_slice(),
            now_us: self.now,
        }
    }

    /// The same inputs as [`Check::binding_input`] without any peer key.
    fn statement_input(&self) -> CoreHopStatementVerification<'_> {
        CoreHopStatementVerification {
            statement: self.raw.as_slice(),
            ed25519_signature: self.ed_sig.as_slice(),
            mldsa65_signature: self.pq_sig.as_slice(),
            root: &self.pin,
            expected_core: self.expected,
            policy: &self.policy,
            now_us: self.now,
        }
    }

    fn run_statement(&self) -> Result<RootSignedCoreHop, CoreHopTrustError> {
        verify_core_hop_statement(&self.statement_input())
    }
}

fn signed_statement(keys: &RootKeys, statement: &CoreHopStatement) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let raw = statement.encode_tbs().expect("statement TBS");
    let (ed_sig, pq_sig) = sign_statement(keys, &raw);
    (raw, ed_sig, pq_sig)
}

fn resigned_raw(fixture: &Fixture, raw: Vec<u8>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (ed_sig, pq_sig) = sign_statement(&fixture.keys, &raw);
    (raw, ed_sig, pq_sig)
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
fn exact_v4_statement_round_trips_and_binds_the_verified_peer() {
    let fixture = fixture();
    assert_eq!(fixture.raw.len(), CORE_HOP_TBS_LEN);
    assert_eq!(
        CoreHopStatement::decode_tbs(&fixture.raw).expect("decode"),
        fixture.statement
    );
    assert_eq!(fixture.statement.encode_tbs().expect("encode"), fixture.raw);

    let verified = fixture.check().run().expect("valid statement");
    assert_eq!(verified.net_id(), NET_ID);
    assert_eq!(verified.core_id(), CORE_ID);
    assert_eq!(verified.identity_generation(), GENERATION);
    assert_eq!(verified.authority(), CoreHopAuthority::NetworkRoot);
    assert_eq!(
        verified.hop_spki_sha256(),
        openssl::sha::sha256(&fixture.peer_spki)
    );
    assert_eq!(
        verified.network_policy_digest(),
        fixture.policy.policy_digest()
    );
    assert_eq!(
        verified.validity(),
        (fixture.statement.not_before, fixture.statement.expires)
    );
    assert_eq!(
        verified.root_fingerprint(),
        fixture.pin.fingerprint().expect("pin fingerprint")
    );
}

#[test]
fn root_signed_statement_is_authenticated_without_any_peer_key() {
    let fixture = fixture();

    // No peer SPKI is supplied anywhere: the statement check needs no TLS.
    let root_signed = fixture
        .check()
        .run_statement()
        .expect("root-signed statement");
    assert_eq!(root_signed.net_id(), NET_ID);
    assert_eq!(root_signed.core_id(), CORE_ID);
    assert_eq!(root_signed.identity_generation(), GENERATION);
    assert_eq!(
        root_signed.hop_spki_sha256(),
        fixture.statement.hop_spki_sha256
    );
    assert_eq!(
        root_signed.network_policy_digest(),
        fixture.policy.policy_digest()
    );
    assert_eq!(
        root_signed.validity(),
        (fixture.statement.not_before, fixture.statement.expires)
    );
    assert_eq!(
        root_signed.root_fingerprint(),
        fixture.pin.fingerprint().expect("pin fingerprint")
    );

    // The token is a plain value type: clone and compare.
    assert_eq!(root_signed.clone(), root_signed);

    // A statement that another root signed is not authenticated: the signature
    // is checked against the provisioned pin, whose fingerprint differs from
    // the verified policy's, so the check fails closed before the signatures.
    let other = root_keys(11);
    let other_pin = root_pin(&other, NET_ID);
    let mut check = fixture.check();
    check.pin = other_pin;
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::WrongRootFingerprint)
    );

    // The provisioned pin with signatures from a key that is not that pin: the
    // dual-signature step must reject.
    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(&fixture.raw);
    let mut check = fixture.check();
    check.ed_sig = sign(&other.ed, &message);
    check.pq_sig = sign(&other.pq, &message);
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::InvalidEdSignature)
    );

    // The token cannot be swapped for the TLS-authenticated one: with a valid
    // root signature but a different real peer key, the binding still fails.
    let mut check = fixture.check();
    check.peer_spki = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[10; 32])
        .expect("generate other peer key")
        .public_key_to_der()
        .expect("other peer SPKI");
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongHopKey));
    assert!(
        check.run_statement().is_ok(),
        "the statement itself is root-signed"
    );
}

/// Every statement-level rejection must be identical with and without a peer
/// key, so the split did not reorder or weaken any check.
#[test]
fn statement_check_rejects_the_same_inputs_as_the_binding() {
    let fixture = fixture();

    // Wrong network: statement names another network, correctly re-signed.
    let mut statement = fixture.statement.clone();
    statement.net_id = [4; 16];
    let (raw, ed_sig, pq_sig) = signed_statement(&fixture.keys, &statement);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::WrongNetwork));
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongNetwork));

    // Wrong network: the pin belongs to another network than the policy.
    let mut check = fixture.check();
    check.pin = root_pin(&fixture.keys, [4; 16]);
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::WrongNetwork));
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongNetwork));

    // Wrong root: the policy was verified against a different pin.
    let mut check = fixture.check();
    check.pin = root_pin(&root_keys(8), NET_ID);
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::WrongRootFingerprint)
    );
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongRootFingerprint));

    // Wrong policy digest, correctly re-signed by the real root.
    let mut statement = fixture.statement.clone();
    statement.network_policy_digest = [9; 32];
    let (raw, ed_sig, pq_sig) = signed_statement(&fixture.keys, &statement);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::WrongPolicyDigest)
    );
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongPolicyDigest));

    // Wrong expected CoreID / generation.
    let mut check = fixture.check();
    check.expected = ExpectedCoreHop::new(CORE_ID + 1, GENERATION).expect("expected core");
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::WrongCore));
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongCore));

    let mut check = fixture.check();
    check.expected = ExpectedCoreHop::new(CORE_ID, GENERATION + 1).expect("expected core");
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::WrongGeneration)
    );
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongGeneration));

    // Time: before, at, and after the statement window.
    for now in [9u64, 20] {
        let mut check = fixture.check();
        check.now = now;
        assert_eq!(
            check.run_statement(),
            Err(CoreHopTrustError::InvalidValidity)
        );
        assert_eq!(check.run(), Err(CoreHopTrustError::InvalidValidity));
    }

    // The last valid instant is accepted by both.
    let mut check = fixture.check();
    check.now = 19;
    assert!(check.run_statement().is_ok());
    assert!(check.run().is_ok());

    // Stale policy: statement still valid, policy expired.
    let stale = fixture_with_windows(10, 15, 10, 20);
    let mut check = stale.check();
    check.now = 16;
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::StalePolicy));
    assert_eq!(check.run(), Err(CoreHopTrustError::StalePolicy));

    // Not-yet-valid policy.
    let future_policy = fixture_with_windows(10, 20, 5, 20);
    let mut check = future_policy.check();
    check.now = 9;
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::StalePolicy));
    assert_eq!(check.run(), Err(CoreHopTrustError::StalePolicy));

    // Error order is a property of the shared check: a statement with several
    // defects reports the first one in the documented order, identically for
    // both entry points. Here a wrong network is reported even though the
    // signatures are also missing.
    let mut statement = fixture.statement.clone();
    statement.net_id = [5; 16];
    let (raw, _ed_sig, _pq_sig) = signed_statement(&fixture.keys, &statement);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig.clear();
    check.pq_sig.clear();
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::WrongNetwork));
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongNetwork));

    // ... and a wrong policy digest is reported before a missing signature.
    let mut statement = fixture.statement.clone();
    statement.network_policy_digest = [8; 32];
    let (raw, _ed_sig, _pq_sig) = signed_statement(&fixture.keys, &statement);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig.clear();
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::WrongPolicyDigest)
    );
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongPolicyDigest));
}

#[test]
fn statement_check_rejects_shape_errors_missing_or_corrupt_signatures() {
    let fixture = fixture();

    // Shape errors are found before any signature is checked, so a valid
    // signature over a malformed statement still fails.
    for (name, raw, expected) in [
        (
            "schema version",
            with_byte(fixture.raw.clone(), 0, 2),
            CoreHopTrustError::UnsupportedVersion,
        ),
        (
            "statement type",
            with_byte(fixture.raw.clone(), 1, 2),
            CoreHopTrustError::WrongStatementType,
        ),
        (
            "usage",
            with_byte(fixture.raw.clone(), 2, 2),
            CoreHopTrustError::WrongUsage,
        ),
        (
            "authority",
            with_byte(fixture.raw.clone(), 3, 2),
            CoreHopTrustError::UnsupportedAuthority,
        ),
        (
            "zero core",
            with_byte(fixture.raw.clone(), 20, 0),
            CoreHopTrustError::InvalidCoreId,
        ),
        (
            "zero hop hash",
            with_slice(fixture.raw.clone(), 29..61, &[0; 32]),
            CoreHopTrustError::InvalidDigest,
        ),
    ] {
        let (raw, ed_sig, pq_sig) = resigned_raw(&fixture, raw);
        let mut check = fixture.check();
        check.raw = raw;
        check.ed_sig = ed_sig;
        check.pq_sig = pq_sig;
        assert_eq!(check.run_statement(), Err(expected), "{name}");
        assert_eq!(check.run(), Err(expected), "{name}");
    }

    // Wrong length.
    let mut check = fixture.check();
    check.raw.truncate(CORE_HOP_TBS_LEN - 1);
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::InvalidLength));
    let mut check = fixture.check();
    check.raw.push(0);
    assert_eq!(check.run_statement(), Err(CoreHopTrustError::InvalidLength));

    // Missing, truncated, corrupt, and foreign signatures.
    let mut check = fixture.check();
    check.ed_sig.clear();
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::MissingSignature)
    );

    let mut check = fixture.check();
    check.pq_sig.clear();
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::MissingSignature)
    );

    let mut check = fixture.check();
    check.ed_sig.truncate(63);
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::InvalidSignatureLength)
    );

    let mut check = fixture.check();
    let truncated_len = fixture.pq_sig.len() - 1;
    check.pq_sig.truncate(truncated_len);
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::InvalidSignatureLength)
    );

    // Tampered statement bytes: the original signatures no longer cover them,
    // and a field tamper surfaces as its own check before the signature step.
    let mut check = fixture.check();
    check.raw = with_byte(fixture.raw.clone(), 61, fixture.raw[61] ^ 1);
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::WrongPolicyDigest)
    );

    // Tamper a signed byte while keeping every decoded field check happy: flip
    // the low byte of `expires` so the window still contains NOW, and do not
    // re-sign. Only the root signatures can reject this.
    let mut check = fixture.check();
    let mut tampered = fixture.raw.clone();
    tampered[108] = tampered[108].wrapping_add(1);
    check.raw = tampered.clone();
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::InvalidEdSignature)
    );
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidEdSignature));
    // The same tampered bytes re-signed by the real root are accepted again,
    // which proves the rejection above came from the signature, not the shape.
    let (raw, ed_sig, pq_sig) = resigned_raw(&fixture, tampered);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert!(check.run_statement().is_ok());

    let mut bad_ed = fixture.ed_sig.clone();
    bad_ed[0] ^= 1;
    let mut check = fixture.check();
    check.ed_sig = bad_ed;
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::InvalidEdSignature)
    );

    let mut bad_pq = fixture.pq_sig.clone();
    bad_pq[0] ^= 1;
    let mut check = fixture.check();
    check.pq_sig = bad_pq;
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::InvalidMlDsaSignature)
    );

    // Signatures over the statement without the domain separator.
    let mut check = fixture.check();
    check.ed_sig = sign(&fixture.keys.ed, &fixture.raw);
    check.pq_sig = sign(&fixture.keys.pq, &fixture.raw);
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::InvalidEdSignature)
    );

    // Only one of the two root signatures: still rejected.
    let mut check = fixture.check();
    check.ed_sig = sign(&fixture.keys.ed, &{
        let mut message = SIGNING_DOMAIN.to_vec();
        message.extend_from_slice(&fixture.raw);
        message
    });
    check.pq_sig.clear();
    assert_eq!(
        check.run_statement(),
        Err(CoreHopTrustError::MissingSignature)
    );
}

/// A correctly root-signed statement must still fail the key binding when the
/// real TLS peer key differs: passing the statement check grants nothing.
#[test]
fn valid_root_signature_does_not_accept_a_wrong_real_peer_spki() {
    let fixture = fixture();

    // Precondition: the statement is root-signed and would pass on its own.
    assert!(fixture.check().run_statement().is_ok());

    // Another real ML-DSA-65 peer key.
    let other_peer = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[10; 32])
        .expect("generate other peer key")
        .public_key_to_der()
        .expect("other peer SPKI");
    assert_ne!(
        openssl::sha::sha256(&other_peer),
        fixture.statement.hop_spki_sha256
    );
    let mut check = fixture.check();
    check.peer_spki = other_peer;
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongHopKey));

    // An SPKI DER that merely embeds the signed hash as bytes is not the key.
    let mut synthetic = fixture.statement.hop_spki_sha256.to_vec();
    synthetic.extend_from_slice(&fixture.statement.hop_spki_sha256);
    let mut check = fixture.check();
    check.peer_spki = synthetic;
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidPeerKey));

    // A declared hash in place of SPKI DER is not key material either.
    let mut check = fixture.check();
    check.peer_spki = fixture.statement.hop_spki_sha256.to_vec();
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidPeerKey));

    // The valid peer key is still accepted.
    assert!(fixture.check().run().is_ok());
}

#[test]
fn fixed_tbs_layout_is_exact_and_versioned() {
    assert_eq!(SIGNING_DOMAIN, EXPECTED_DOMAIN);
    let statement = CoreHopStatement {
        net_id: [0x11; 16],
        core_id: 4,
        identity_generation: 0x0102_0304_0506_0708,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: [0x22; 32],
        network_policy_digest: [0x33; 32],
        not_before: 0x0102_0304_0506_0708,
        expires: 0x1112_1314_1516_1718,
    };
    let raw = statement.encode_tbs().expect("encode");
    assert_eq!(raw.len(), CORE_HOP_TBS_LEN);
    assert_eq!(raw, hex(FIXED_TBS_HEX));
    assert_eq!(
        CoreHopStatement::decode_tbs(&raw).expect("decode"),
        statement
    );
}

#[test]
fn encode_rejects_invalid_statement_shape() {
    let fixture = fixture();
    for (name, statement, expected) in [
        (
            "zero network",
            CoreHopStatement {
                net_id: [0; 16],
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidStatement,
        ),
        (
            "zero core",
            CoreHopStatement {
                core_id: 0,
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidCoreId,
        ),
        (
            "core 17",
            CoreHopStatement {
                core_id: 17,
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidCoreId,
        ),
        (
            "zero generation",
            CoreHopStatement {
                identity_generation: 0,
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidGeneration,
        ),
        (
            "authority reference",
            CoreHopStatement {
                authority_ref: [1; 16],
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidAuthorityRef,
        ),
        (
            "zero hop hash",
            CoreHopStatement {
                hop_spki_sha256: [0; 32],
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidDigest,
        ),
        (
            "zero policy digest",
            CoreHopStatement {
                network_policy_digest: [0; 32],
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidDigest,
        ),
        (
            "zero not-before",
            CoreHopStatement {
                not_before: 0,
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidValidity,
        ),
        (
            "empty validity",
            CoreHopStatement {
                expires: fixture.statement.not_before,
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidValidity,
        ),
        (
            "out-of-range expiry",
            CoreHopStatement {
                expires: MAX_TRUSTED_TIME_US + 1,
                ..fixture.statement.clone()
            },
            CoreHopTrustError::InvalidValidity,
        ),
    ] {
        assert_eq!(statement.encode_tbs(), Err(expected), "{name}");
    }
}

#[test]
fn rejects_non_v4_statement_shape_even_when_resigned() {
    let fixture = fixture();
    for (name, raw, expected) in [
        (
            "schema version",
            with_byte(fixture.raw.clone(), 0, 2),
            CoreHopTrustError::UnsupportedVersion,
        ),
        (
            "statement type",
            with_byte(fixture.raw.clone(), 1, 2),
            CoreHopTrustError::WrongStatementType,
        ),
        (
            "usage",
            with_byte(fixture.raw.clone(), 2, 2),
            CoreHopTrustError::WrongUsage,
        ),
        (
            "authority",
            with_byte(fixture.raw.clone(), 3, 2),
            CoreHopTrustError::UnsupportedAuthority,
        ),
        (
            "authority reference",
            with_slice(fixture.raw.clone(), 109..CORE_HOP_TBS_LEN, &[1; 16]),
            CoreHopTrustError::InvalidAuthorityRef,
        ),
        (
            "zero network",
            with_slice(fixture.raw.clone(), 4..20, &[0; 16]),
            CoreHopTrustError::InvalidStatement,
        ),
        (
            "zero core",
            with_byte(fixture.raw.clone(), 20, 0),
            CoreHopTrustError::InvalidCoreId,
        ),
        (
            "core 17",
            with_byte(fixture.raw.clone(), 20, 17),
            CoreHopTrustError::InvalidCoreId,
        ),
        (
            "zero generation",
            with_slice(fixture.raw.clone(), 21..29, &[0; 8]),
            CoreHopTrustError::InvalidGeneration,
        ),
        (
            "zero hop hash",
            with_slice(fixture.raw.clone(), 29..61, &[0; 32]),
            CoreHopTrustError::InvalidDigest,
        ),
        (
            "zero policy digest",
            with_slice(fixture.raw.clone(), 61..93, &[0; 32]),
            CoreHopTrustError::InvalidDigest,
        ),
        (
            "zero not-before",
            with_slice(fixture.raw.clone(), 93..101, &[0; 8]),
            CoreHopTrustError::InvalidValidity,
        ),
        (
            "empty validity",
            with_slice(
                fixture.raw.clone(),
                101..109,
                &fixture.statement.not_before.to_be_bytes(),
            ),
            CoreHopTrustError::InvalidValidity,
        ),
        (
            "out-of-range expiry",
            with_slice(
                fixture.raw.clone(),
                101..109,
                &(MAX_TRUSTED_TIME_US + 1).to_be_bytes(),
            ),
            CoreHopTrustError::InvalidValidity,
        ),
    ] {
        let (raw, ed_sig, pq_sig) = resigned_raw(&fixture, raw);
        let mut check = fixture.check();
        check.raw = raw;
        check.ed_sig = ed_sig;
        check.pq_sig = pq_sig;
        assert_eq!(check.run(), Err(expected), "{name}");
    }
}

#[test]
fn rejects_wrong_network_target_generation_policy_and_time() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.expected = ExpectedCoreHop::new(CORE_ID + 1, GENERATION).expect("expected core");
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongCore));

    let mut check = fixture.check();
    check.expected = ExpectedCoreHop::new(CORE_ID, GENERATION + 1).expect("expected core");
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongGeneration));

    let mut check = fixture.check();
    check.now = 9;
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidValidity));

    let mut check = fixture.check();
    check.now = 20;
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidValidity));

    let mut check = fixture.check();
    check.now = 19;
    assert!(
        check.run().is_ok(),
        "the last valid instant must be accepted"
    );

    let mut statement = fixture.statement.clone();
    statement.net_id = [4; 16];
    let (raw, ed_sig, pq_sig) = signed_statement(&fixture.keys, &statement);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongNetwork));

    let mut statement = fixture.statement.clone();
    statement.network_policy_digest = [9; 32];
    let (raw, ed_sig, pq_sig) = signed_statement(&fixture.keys, &statement);
    let mut check = fixture.check();
    check.raw = raw;
    check.ed_sig = ed_sig;
    check.pq_sig = pq_sig;
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongPolicyDigest));

    let stale = fixture_with_windows(10, 15, 10, 20);
    let mut check = stale.check();
    check.now = 16;
    assert_eq!(check.run(), Err(CoreHopTrustError::StalePolicy));

    let future_policy = fixture_with_windows(10, 20, 5, 20);
    let mut check = future_policy.check();
    check.now = 9;
    assert_eq!(check.run(), Err(CoreHopTrustError::StalePolicy));

    assert_eq!(
        ExpectedCoreHop::new(0, 1),
        Err(CoreHopTrustError::InvalidExpectedCore)
    );
    assert_eq!(
        ExpectedCoreHop::new(17, 1),
        Err(CoreHopTrustError::InvalidExpectedCore)
    );
    assert_eq!(
        ExpectedCoreHop::new(1, 0),
        Err(CoreHopTrustError::InvalidExpectedCore)
    );
}

#[test]
fn rejects_wrong_root_pin_and_wrong_peer_key() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.pin = root_pin(&root_keys(8), NET_ID);
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongRootFingerprint));

    let mut check = fixture.check();
    check.pin = root_pin(&fixture.keys, [4; 16]);
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongNetwork));

    let other_peer = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[10; 32])
        .expect("generate other peer key")
        .public_key_to_der()
        .expect("other peer SPKI");
    let mut check = fixture.check();
    check.peer_spki = other_peer;
    assert_eq!(check.run(), Err(CoreHopTrustError::WrongHopKey));

    let mut check = fixture.check();
    check.peer_spki = vec![0; 16];
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidPeerKey));

    let mut check = fixture.check();
    check.peer_spki = PKey::generate_ed25519()
        .expect("generate Ed25519 peer key")
        .public_key_to_der()
        .expect("Ed25519 peer SPKI");
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidPeerKey));
}

#[test]
fn rejects_missing_truncated_wrong_algorithm_or_corrupt_signatures() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.ed_sig.clear();
    assert_eq!(check.run(), Err(CoreHopTrustError::MissingSignature));

    let mut check = fixture.check();
    check.pq_sig.clear();
    assert_eq!(check.run(), Err(CoreHopTrustError::MissingSignature));

    let mut check = fixture.check();
    check.ed_sig.truncate(63);
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidSignatureLength));

    let mut check = fixture.check();
    let truncated_len = fixture.pq_sig.len() - 1;
    check.pq_sig.truncate(truncated_len);
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidSignatureLength));

    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(&fixture.raw);
    let pq87 = PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[12; 32])
        .expect("generate ML-DSA-87 key");
    let mut check = fixture.check();
    check.pq_sig = sign(&pq87, &message);
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidSignatureLength));

    let mut bad_ed = fixture.ed_sig.clone();
    bad_ed[0] ^= 1;
    let mut check = fixture.check();
    check.ed_sig = bad_ed;
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidEdSignature));

    let mut bad_pq = fixture.pq_sig.clone();
    bad_pq[0] ^= 1;
    let mut check = fixture.check();
    check.pq_sig = bad_pq;
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidMlDsaSignature));
}

#[test]
fn signatures_are_domain_separated() {
    let fixture = fixture();
    let message = fixture.raw.clone();
    let mut check = fixture.check();
    check.ed_sig = sign(&fixture.keys.ed, &message);
    check.pq_sig = sign(&fixture.keys.pq, &message);
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidEdSignature));
}

#[test]
fn rejects_wrong_statement_length_before_any_trust_input() {
    let fixture = fixture();

    let mut check = fixture.check();
    check.raw.truncate(CORE_HOP_TBS_LEN - 1);
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidLength));

    let mut check = fixture.check();
    check.raw.push(0);
    assert_eq!(check.run(), Err(CoreHopTrustError::InvalidLength));

    assert_eq!(
        CoreHopStatement::decode_tbs(&[]),
        Err(CoreHopTrustError::InvalidLength)
    );
}
