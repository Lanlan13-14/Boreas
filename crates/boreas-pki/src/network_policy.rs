//! Verification of NetworkPolicy candidates against a separately provisioned pin.
//! Runtime conversion accepts the default overlay and any other well-formed
//! RFC1918 `/16` overlay that this signed policy itself carries; the policy
//! signature is the authorization for the prefix, never the identity bytes.
//! A static context is not a live freshness proof: renewal, trusted time and
//! revocation remain separate gates.
#![cfg(feature = "openssl-backend")]

use crate::root_authorization::{self, NetworkRootPin};
use boreas_proto::network_policy::NetworkPolicyCandidate;
use std::fmt;

/// Static tokens prove signature and stated-time validity only; they are not durable fresh permission.
#[derive(Clone, Debug)]
pub struct VerifiedNetworkPolicy {
    net_id: [u8; 16],
    root_key_fingerprint: [u8; 32],
    overlay_base: [u8; 4],
    version: u64,
    seq: u64,
    issued_at: u64,
    expires: u64,
    /// Digest of the exact signed TBS, present on every platform so downstream
    /// identities can bind to this verified policy without retaining raw bytes.
    policy_digest: [u8; 32],
    #[cfg(target_os = "linux")]
    object_hash: [u8; 32],
}
impl VerifiedNetworkPolicy {
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }
    pub fn root_key_fingerprint(&self) -> [u8; 32] {
        self.root_key_fingerprint
    }
    pub fn overlay_base(&self) -> [u8; 4] {
        self.overlay_base
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn validity(&self) -> (u64, u64) {
        (self.issued_at, self.expires)
    }

    /// Stable digest of the exact TBS candidate whose dual signatures were
    /// verified. This is a binding identifier, not standalone authorization.
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }

    /// Legacy runtime remains restricted to the original overlay.
    pub fn require_default_runtime(&self) -> Result<VerifiedNetworkContext, NetworkPolicyError> {
        let context = self.require_v4_runtime()?;
        if self.overlay_base != crate::OverlayPrefix::DEFAULT.base() {
            return Err(NetworkPolicyError::UnsupportedRuntimePrefix);
        }
        Ok(context)
    }

    /// Convert verified policy to the native v4 runtime context.
    /// The default overlay is always supported. A non-default overlay is
    /// supported only when this verified policy itself names a well-formed
    /// RFC1918 `/16` base; a malformed prefix is still refused here even if
    /// it somehow reached verification.
    pub fn require_v4_runtime(&self) -> Result<VerifiedNetworkContext, NetworkPolicyError> {
        // Explicit version gate (defense in depth): only v2 verified
        // policies become runtime contexts. decode_tbs + verify already
        // enforce this; keep the gate here so a widened decode cannot leak.
        if self.version != boreas_proto::network_policy::SCHEMA_VERSION {
            return Err(NetworkPolicyError::UnsupportedSchemaVersion);
        }
        if crate::OverlayPrefix::new(self.overlay_base, crate::OverlayPrefix::PREFIX_LEN).is_err() {
            return Err(NetworkPolicyError::UnsupportedRuntimePrefix);
        }
        Ok(self.context())
    }


    pub(crate) fn context(&self) -> VerifiedNetworkContext {
        VerifiedNetworkContext {
            net_id: self.net_id,
            root_key_fingerprint: self.root_key_fingerprint,
            overlay_base: self.overlay_base,
            policy_digest: self.policy_digest,
            version: self.version,
            seq: self.seq,
            issued_at: self.issued_at,
            expires: self.expires,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_raw(&self, raw_tbs: &[u8]) -> bool {
        use openssl::hash::{MessageDigest, hash};
        hash(MessageDigest::sha256(), raw_tbs)
            .ok()
            .and_then(|digest| <[u8; 32]>::try_from(digest.as_ref()).ok())
            .is_some_and(|digest| digest == self.object_hash)
    }
}

/// Runtime-safe subset of a cryptographically verified policy. Private fields and
/// no public constructor make the binding originate only from verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedNetworkContext {
    net_id: [u8; 16],
    root_key_fingerprint: [u8; 32],
    overlay_base: [u8; 4],
    policy_digest: [u8; 32],
    version: u64,
    seq: u64,
    issued_at: u64,
    expires: u64,
}
impl VerifiedNetworkContext {
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }
    pub fn root_key_fingerprint(&self) -> [u8; 32] {
        self.root_key_fingerprint
    }
    pub fn overlay_base(&self) -> [u8; 4] {
        self.overlay_base
    }
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }
    pub fn version(&self) -> u64 {
        self.version
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn validity(&self) -> (u64, u64) {
        (self.issued_at, self.expires)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkPolicyError {
    InvalidCandidate,
    /// TBS schema/issuer/signature-domain version is not the current v2.
    /// v1 (schema 1, `network-root-v1`, domain version 1) lands here —
    /// an explicit rejection, distinct from generic malformed input, with
    /// no fallback.
    UnsupportedSchemaVersion,
    WrongNetwork,
    WrongRootFingerprint,
    InvalidTime,
    InvalidRootOrSignature,
    UnsupportedRuntimePrefix,
}
impl fmt::Display for NetworkPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for NetworkPolicyError {}

/// Verify the exact raw TBS candidate and the ML-DSA-65 root signature against an independent pin.
/// Validity is the half-open interval [issued_at, expires); callers supply their trusted now.
pub fn verify_network_policy(
    raw_tbs: &[u8],
    mldsa65_signature: &[u8],
    pin: &NetworkRootPin,
    expected_net_id: [u8; 16],
    now: u64,
) -> Result<VerifiedNetworkPolicy, NetworkPolicyError> {
    if raw_tbs.is_empty()
        || raw_tbs.len() > boreas_proto::network_policy::MAX_TBS_LEN
        || mldsa65_signature.len() != 3309
    {
        return Err(NetworkPolicyError::InvalidCandidate);
    }
    let candidate = NetworkPolicyCandidate::decode_tbs(raw_tbs).map_err(|e| match e {
        boreas_proto::network_policy::Error::Invalid(
            "schema version" | "issuer" | "issuer generation",
        ) => NetworkPolicyError::UnsupportedSchemaVersion,
        boreas_proto::network_policy::Error::TooLarge => NetworkPolicyError::InvalidCandidate,
        boreas_proto::network_policy::Error::Invalid(_) => NetworkPolicyError::InvalidCandidate,
    })?;
    // Defense in depth: decode_tbs already gates on SCHEMA_VERSION, but a
    // future widening of decode must never widen what this verifier accepts.
    if candidate.version != boreas_proto::network_policy::SCHEMA_VERSION {
        return Err(NetworkPolicyError::UnsupportedSchemaVersion);
    }
    if candidate.net_id != expected_net_id || pin.net_id() != expected_net_id {
        return Err(NetworkPolicyError::WrongNetwork);
    }
    let fingerprint = pin
        .fingerprint()
        .map_err(|_| NetworkPolicyError::InvalidRootOrSignature)?;
    if candidate.root_key_fingerprint != fingerprint {
        return Err(NetworkPolicyError::WrongRootFingerprint);
    }
    if now < candidate.issued_at || now >= candidate.expires {
        return Err(NetworkPolicyError::InvalidTime);
    }
    root_authorization::verify_network_policy_message(
        raw_tbs,
        mldsa65_signature,
        pin,
        expected_net_id,
        fingerprint,
    )
    .map_err(|e| match e {
        root_authorization::Error::WrongNetwork => NetworkPolicyError::WrongNetwork,
        root_authorization::Error::InvalidCandidate | root_authorization::Error::TooLarge => {
            NetworkPolicyError::InvalidCandidate
        }
        _ => NetworkPolicyError::InvalidRootOrSignature,
    })?;
    let policy_digest: [u8; 32] =
        openssl::hash::hash(openssl::hash::MessageDigest::sha256(), raw_tbs)
            .map_err(|_| NetworkPolicyError::InvalidCandidate)?
            .as_ref()
            .try_into()
            .map_err(|_| NetworkPolicyError::InvalidCandidate)?;
    Ok(VerifiedNetworkPolicy {
        net_id: candidate.net_id,
        root_key_fingerprint: candidate.root_key_fingerprint,
        overlay_base: candidate.overlay_base,
        version: candidate.version,
        seq: candidate.seq,
        issued_at: candidate.issued_at,
        expires: candidate.expires,
        policy_digest,
        #[cfg(target_os = "linux")]
        object_hash: policy_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
    use openssl::{
        pkey::{KeyType, PKey, Private},
        sign::Signer,
    };

    fn keys(seed: u8) -> PKey<Private> {
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap()
    }
    fn make_pin(pq: &PKey<Private>) -> NetworkRootPin {
        NetworkRootPin::provisioned(
            [3; 16],
            MldsaParameterSet::Mldsa65,
            pq.public_key_to_der().unwrap(),
        )
        .unwrap()
    }
    fn sign(pq: &PKey<Private>, raw: &[u8]) -> Vec<u8> {
        let msg = NetworkPolicyCandidate::signature_input(raw).unwrap();
        let mut signer = Signer::new_without_digest(pq).unwrap();
        signer.sign_oneshot_to_vec(&msg).unwrap()
    }
    fn fixture() -> (NetworkRootPin, Vec<u8>, Vec<u8>) {
        let pq = keys(7);
        let pin = make_pin(&pq);
        let candidate = NetworkPolicyCandidate {
            net_id: [3; 16],
            root_key_fingerprint: pin.fingerprint().unwrap(),
            overlay_base: [10, 20, 0, 0],
            version: boreas_proto::network_policy::SCHEMA_VERSION,
            seq: 4,
            issued_at: 10,
            expires: 20,
        };
        let raw = candidate.encode_tbs().unwrap();
        let ps = sign(&pq, &raw);
        (pin, raw, ps)
    }
    #[test]
    fn rejects_mldsa87_pin_even_with_valid_mldsa87_signature() {
        let pq87 = PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[9; 32]).unwrap();
        let pin_result = NetworkRootPin::provisioned(
            [3; 16],
            MldsaParameterSet::Mldsa87,
            pq87.public_key_to_der().unwrap(),
        );
        assert!(matches!(pin_result, Err(crate::root_authorization::Error::InvalidRootKey)));
        let pin = NetworkRootPin::provisioned(
            [3; 16],
            MldsaParameterSet::Mldsa65,
            pq87.public_key_to_der().unwrap(),
        );
        assert!(pin.is_err());
    }

    /// Build a legacy v1 TBS by hand (schema 1, network-root-v1) and sign it
    /// under the v1 signature domain (u16be 1). Only used to prove explicit
    /// rejection — production code never constructs v1.
    fn v1_fixture() -> (NetworkRootPin, Vec<u8>, Vec<u8>) {
        let pq = keys(17);
        let pin = make_pin(&pq);
        let fp = pin.fingerprint().unwrap();
        // Take the v2 encoding and downgrade the two version-bearing bytes:
        // envelope key 0 value 2 -> 1, issuer last byte '2' -> '1'.
        let v2 = NetworkPolicyCandidate {
            net_id: [3; 16],
            root_key_fingerprint: fp,
            overlay_base: [10, 20, 0, 0],
            version: boreas_proto::network_policy::SCHEMA_VERSION,
            seq: 4,
            issued_at: 10,
            expires: 20,
        }
        .encode_tbs()
        .unwrap();
        let mut v1 = v2.clone();
        assert_eq!(v1[2], 2); // schema version byte
        v1[2] = 1;
        let pos = v1.windows(15).position(|w| w == b"network-root-v2").unwrap();
        v1[pos + 14] = b'1';
        // Sign the v1 TBS under the v1 domain so rejection cannot be
        // attributed to a merely bad signature.
        let mut msg = b"BOREAS-MGMT-OBJECT\0".to_vec();
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.push(boreas_proto::network_policy::CANDIDATE_OBJECT_TYPE);
        msg.extend_from_slice(&(v1.len() as u64).to_be_bytes());
        msg.extend_from_slice(&v1);
        let mut signer = Signer::new_without_digest(&pq).unwrap();
        let ps = signer.sign_oneshot_to_vec(&msg).unwrap();
        (pin, v1, ps)
    }

    #[test]
    fn rejects_explicit_v1_even_with_valid_v1_signature_and_independent_pin() {
        let (pin, v1, ps) = v1_fixture();
        // Independent pin check is preserved: right pin, right net, in-window,
        // valid v1 ML-DSA signature — still an explicit version rejection.
        assert!(matches!(
            verify_network_policy(&v1, &ps, &pin, [3; 16], 10),
            Err(NetworkPolicyError::UnsupportedSchemaVersion)
        ));
        // And a v2 signature over the v1 TBS does not help either.
        let mut msg2 = b"BOREAS-MGMT-OBJECT\0".to_vec();
        msg2.extend_from_slice(&2u16.to_be_bytes());
        msg2.push(boreas_proto::network_policy::CANDIDATE_OBJECT_TYPE);
        msg2.extend_from_slice(&(v1.len() as u64).to_be_bytes());
        msg2.extend_from_slice(&v1);
        assert!(NetworkPolicyCandidate::decode_tbs(&v1).is_err());
        assert_eq!(msg2[19..21], [0, 2]);
    }

    #[test]
    fn verifies_v2_valid_signature_and_version_through_runtime() {
        let (pin, raw, ps) = fixture();
        let msg = NetworkPolicyCandidate::signature_input(&raw).unwrap();
        assert_eq!(msg[19..21], [0, 2], "v2 signature domain version");
        let ok = verify_network_policy(&raw, &ps, &pin, [3; 16], 10).unwrap();
        assert_eq!(ok.version(), boreas_proto::network_policy::SCHEMA_VERSION);
        let context = ok.require_default_runtime().unwrap();
        assert_eq!(
            context.version(),
            boreas_proto::network_policy::SCHEMA_VERSION
        );
    }

    #[test]
    fn verifies_real_mldsa_signature_and_fails_closed() {
        let (pin, raw, ps) = fixture();
        let ok = verify_network_policy(&raw, &ps, &pin, [3; 16], 10).unwrap();
        assert_eq!(ok.seq(), 4);
        assert_eq!(ok.validity(), (10, 20));
        assert_eq!(ok.policy_digest(), openssl::sha::sha256(&raw));
        let context = ok.require_default_runtime().unwrap();
        assert_eq!(context.net_id(), [3; 16]);
        assert_eq!(context.overlay_base(), [10, 20, 0, 0]);
        assert_eq!(context.policy_digest(), ok.policy_digest());
        assert_eq!(context.validity(), ok.validity());
        let mut bad = ps.clone();
        bad[0] ^= 1;
        assert!(verify_network_policy(&raw, &bad, &pin, [3; 16], 10).is_err());
        let wrong_pq = keys(8);
        let wrong = make_pin(&wrong_pq);
        assert!(verify_network_policy(&raw, &ps, &wrong, [3; 16], 10).is_err());
        assert!(verify_network_policy(&raw, &ps, &pin, [4; 16], 10).is_err());
        assert!(verify_network_policy(&raw, &ps, &pin, [3; 16], 9).is_err());
        assert!(verify_network_policy(&raw, &ps, &pin, [3; 16], 20).is_err());
        let mut parsed = NetworkPolicyCandidate::decode_tbs(&raw).unwrap();
        parsed.seq = 5;
        let changed = parsed.encode_tbs().unwrap();
        assert_ne!(changed, raw);
        assert!(verify_network_policy(&changed, &ps, &pin, [3; 16], 10).is_err());
    }

    #[test]
    fn signed_private_prefix_becomes_runtime_context_only_with_its_own_base() {
        let pq = keys(11);
        let pin = make_pin(&pq);
        let candidate = NetworkPolicyCandidate {
            net_id: [3; 16],
            root_key_fingerprint: pin.fingerprint().unwrap(),
            overlay_base: [10, 21, 0, 0],
            version: boreas_proto::network_policy::SCHEMA_VERSION,
            seq: 1,
            issued_at: 10,
            expires: 20,
        };
        let raw = candidate.encode_tbs().unwrap();
        let ps = sign(&pq, &raw);
        let verified = verify_network_policy(&raw, &ps, &pin, [3; 16], 10).unwrap();
        assert_eq!(verified.overlay_base(), [10, 21, 0, 0]);
        assert_eq!(verified.require_default_runtime().err(), Some(NetworkPolicyError::UnsupportedRuntimePrefix));
        let context = verified.require_v4_runtime().unwrap();
        assert_eq!(context.overlay_base(), [10, 21, 0, 0]);
        assert_eq!(context.policy_digest(), verified.policy_digest());
        // A malformed (non-/16-aligned or public) base is still refused.
        let malformed = NetworkPolicyCandidate {
            overlay_base: [172, 19, 0, 253],
            ..candidate
        };
        assert!(malformed.encode_tbs().is_err());
    }
}
