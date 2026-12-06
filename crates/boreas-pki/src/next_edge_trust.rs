//! Production verifier for the Boreas Next (v4) named Edge hop key-binding
//! statement.
//!
//! This module is the verifier half of the statement. It does not issue, sign,
//! generate keys, read files, open sockets, or call a CLI. Statement issuance is
//! an offline NetworkRoot operation; an authentic v4 deployment must not put the
//! NetworkRoot signing keys on an online Core or Edge.
//!
//! The statement is a new fixed 127-byte layout, not a
//! `boreas_proto::objects::NodeIdentity` payload and not the Core hop statement
//! in [`crate::next_core_trust`]. There is no v3/v4-old decoder and no
//! compatibility fallback: a wrong length, schema version, statement type,
//! usage, authority, or field value fails closed.
//!
//! # What a successful verification proves
//!
//! For the exact bytes supplied, a successful verification proves that:
//!
//! 1. the statement is a canonical v4 NamedEdgeHop statement;
//! 2. the independently provisioned NetworkRoot pin signed it with both
//!    Ed25519 and ML-DSA-65;
//! 3. the statement names the expected network, Edge device id, identity
//!    generation, and home Core;
//! 4. the named home Core is exactly the permanent Edge slot encoded by the
//!    device id (`device_id == ((home_core - 1) << 8) | host`, host `2..=251`);
//! 5. the statement binds the exact network policy digest that the caller
//!    independently verified against the same pin;
//! 6. the statement binds the SHA-256 of the exact peer SPKI that the caller
//!    obtained from the chain-verified TLS peer; and
//! 7. the statement and the policy are both valid at the caller's trusted
//!    `now_us`.
//!
//! It does not prove that the TLS chain was valid; the caller must have done
//! that before supplying the peer SPKI. It does not prove that the Edge is not
//! revoked, that the generation is current, that the policy is the latest, that
//! the accepting Core's IdentityAuthority scope covers the home Core, or that
//! the Edge holds any traffic grant. Those remain separate admission checks.
//!
//! # Trust inputs
//!
//! * [`NetworkRootPin`] is independently provisioned public key material. It is
//!   not read from the peer, the locator, the statement, or a TLS callback.
//! * [`ExpectedNamedEdgeHop`] is the independently configured Edge. Its home
//!   Core is derived from the permanent slot instead of being claimed by the
//!   peer. The statement's device id, home Core, and generation are compared to
//!   it; the statement cannot choose its own target.
//! * [`VerifiedNetworkContext`] is a runtime-safe token produced only by
//!   verifying a NetworkPolicy with the same pin. The statement's policy digest
//!   must equal this token's digest, and both must be valid at `now_us`. The
//!   runtime-safe context also keeps the default-overlay restriction: a
//!   custom-prefix migration remains a separate reviewed path.
//! * `verified_peer_spki_der` must be the SPKI DER of the peer leaf certificate
//!   returned by the strict backend after `verify_result == OK` and after
//!   `Policy::validate_negotiated`. This module hashes it; it does not verify
//!   the chain and cannot be used as a TLS verify callback. The peer SPKI must
//!   be an ML-DSA-65 SubjectPublicKeyInfo; any other key type is rejected.
//!
//! A locator, DNS name, IP address, `HELLO` field, certificate common name, or
//! the statement's own device id cannot substitute for [`ExpectedNamedEdgeHop`].
//! The peer SPKI is supplied as bytes, not as a precomputed hash, so the
//! statement cannot supply its own comparison value.
//!
//! # Authority and offline issuance
//!
//! Version 1 accepts only [`EdgeHopAuthority::NetworkRoot`]: the statement is
//! signed directly by the pinned NetworkRoot. `authority_ref` is reserved and
//! must be all zero. This is an offline issuance model: the root signs the
//! statement out of band, and only public keys and the signed statement reach
//! the online Core. A future version may define a delegated issuer reference;
//! until then, a non-zero reference or any other authority value is rejected,
//! not reinterpreted.
//!
//! # Validity
//!
//! Both windows are half-open `[not_before, expires)`. The caller supplies
//! trusted UTC microseconds; this module has no clock. The effective statement
//! validity is the intersection of the statement window and the verified policy
//! window. A statement is a long-term key binding, not a session or channel
//! binding: replay of the same statement is not a failure by itself, because the
//! TLS `CertificateVerify` proof supplies the handshake freshness. This is not
//! the BID-2 exporter binding; it binds a long-term hop key, not the TLS
//! handshake transcript.
//!
//! # Exact TBS layout
//!
//! All integers are big-endian. There is no optional field, extension slot,
//! padding, or trailing data.
//!
//! ```text
//! offset  len  field
//! 0       1    schema version = 1
//! 1       1    statement type = 2 (NamedEdgeHopKeyBinding)
//! 2       1    usage = 2 (NamedEdgeHop)
//! 3       1    authority = 1 (NetworkRoot)
//! 4       16   network id
//! 20      2    Edge device id (permanent slot)
//! 22      1    home CoreID, 1..=16
//! 23      8    identity generation, non-zero
//! 31      32   hop SPKI SHA-256
//! 63      32   network policy digest
//! 95      8    not_before (inclusive)
//! 103     8    expires (exclusive)
//! 111     16   authority reference, all zero in v1
//! ```
//!
//! Signatures cover `SIGNING_DOMAIN || raw_tbs`, where [`SIGNING_DOMAIN`] is
//! `b"BOREAS-V4-NAMED-EDGE-HOP-KEY-BINDING\0"`. The domain is distinct from the
//! Core hop, management-object, and root-authorization domains. A future
//! statement version must use a new domain, not reuse this one.
//!
//! # What remains outside this verifier
//!
//! The verifier deliberately stops at the SPKI hash. To complete the TLS
//! admission path, the caller still needs:
//!
//! * the strict TLS 1.3 handshake result and its `CertificateVerify` proof;
//! * a verified chain from the peer leaf to the independently pinned trust
//!   anchor (path A: a pre-provisioned IA certificate whose SPKI is bound to the
//!   root authorization; path B: a root X.509 CA certificate with a root-signed
//!   IA intermediate). This module does not close path B;
//! * the exact peer leaf SPKI at the TLS layer, captured from the completed
//!   handshake rather than from the statement or an unauthenticated callback;
//! * the accepting Core's root-authorized IdentityAuthority scope covering the
//!   named Edge's home Core and role;
//! * revocation/status, current-generation, and policy anti-rollback checks;
//! * a `Policy::validate_negotiated` gate on the inner TLS session; and
//! * an `InnerTlsSession::from_verified_tls`-equivalent that carries the
//!   verified negotiated facts into the session layer.
//!
//! This statement is also not a `DeviceIdentity`, `GroupCredential`, enrollment
//! receipt, or access grant. It proves that a pinned root authorized one named
//! Edge hop key for one network and slot; it does not grant traffic permission
//! and makes no revocation claim.

#![cfg(feature = "openssl-backend")]

use std::fmt;

use openssl::{
    hash::{MessageDigest, hash},
    pkey::{KeyType, PKey},
};

use crate::{
    MAX_HOME_CORE_ID,
    network_policy::VerifiedNetworkContext,
    next_core_trust::{RootSignatureError, verify_root_signatures},
    root_authorization::NetworkRootPin,
};

pub use crate::next_core_trust::MAX_TRUSTED_TIME_US;

/// Exact length of the canonical named Edge hop statement TBS.
pub const NAMED_EDGE_HOP_TBS_LEN: usize = 127;

/// Domain separator for both root signatures.
///
/// The bytes are `b"BOREAS-V4-NAMED-EDGE-HOP-KEY-BINDING\0"`. A future version
/// must use a new domain.
pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-NAMED-EDGE-HOP-KEY-BINDING\0";

const SCHEMA_VERSION: u8 = 1;
const STATEMENT_TYPE_NAMED_EDGE_HOP: u8 = 2;
const USAGE_NAMED_EDGE_HOP: u8 = 2;
const MAX_PEER_SPKI_DER: usize = 4096;

/// The signer authority accepted by schema version 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum EdgeHopAuthority {
    /// The statement is signed directly by the independently pinned NetworkRoot.
    NetworkRoot = 1,
}

/// A decoded v4 named Edge hop key-binding statement.
///
/// This is untrusted input. Only [`verify_named_edge_hop_binding`] returns a
/// [`VerifiedNamedEdgeHop`]. The fields are public so an offline issuer can
/// build the TBS, but building or encoding a statement grants no trust: the
/// NetworkRoot signature is the only trust source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedEdgeHopStatement {
    /// Network this statement belongs to.
    pub net_id: [u8; 16],
    /// Permanent v4 Edge slot id; this is the `node_id` of the named peer.
    pub device_id: u16,
    /// Home Core in `1..=16`; must equal the slot-derived home Core.
    pub home_core_id: u8,
    /// Edge identity generation; non-zero.
    pub identity_generation: u64,
    /// Signer authority. Version 1 accepts only direct NetworkRoot.
    pub authority: EdgeHopAuthority,
    /// Reserved issuer-authority reference; all zero for direct NetworkRoot.
    pub authority_ref: [u8; 16],
    /// SHA-256 over the exact DER SubjectPublicKeyInfo of the Edge hop key.
    pub hop_spki_sha256: [u8; 32],
    /// SHA-256 over the exact verified network-policy TBS.
    pub network_policy_digest: [u8; 32],
    /// First instant at which the statement is valid (inclusive).
    pub not_before: u64,
    /// First instant at which the statement is invalid (exclusive).
    pub expires: u64,
}

impl NamedEdgeHopStatement {
    /// Validate the statement shape without checking any trust input.
    ///
    /// This is not authorization: it only proves the fields are in range and the
    /// fixed-layout invariants hold. Only [`verify_named_edge_hop_binding`]
    /// returns a [`VerifiedNamedEdgeHop`].
    pub fn validate(&self) -> Result<(), EdgeHopTrustError> {
        if self.net_id == [0; 16] {
            return Err(EdgeHopTrustError::InvalidStatement);
        }
        if !(1..=MAX_HOME_CORE_ID).contains(&self.home_core_id) {
            return Err(EdgeHopTrustError::InvalidHomeCoreId);
        }
        if self.device_id == 0 {
            return Err(EdgeHopTrustError::InvalidDeviceId);
        }
        if home_core_of(self.device_id) != Some(self.home_core_id) {
            return Err(EdgeHopTrustError::InvalidDeviceSlot);
        }
        if self.identity_generation == 0 {
            return Err(EdgeHopTrustError::InvalidGeneration);
        }
        if self.authority_ref != [0; 16] {
            return Err(EdgeHopTrustError::InvalidAuthorityRef);
        }
        if self.hop_spki_sha256 == [0; 32] || self.network_policy_digest == [0; 32] {
            return Err(EdgeHopTrustError::InvalidDigest);
        }
        if self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > MAX_TRUSTED_TIME_US
        {
            return Err(EdgeHopTrustError::InvalidValidity);
        }
        Ok(())
    }

    /// Encode the exact canonical TBS.
    ///
    /// The layout is fixed-width, so this is the only encoding. This does not
    /// sign anything; issuance is an offline NetworkRoot operation outside this
    /// module.
    pub fn encode_tbs(&self) -> Result<Vec<u8>, EdgeHopTrustError> {
        self.validate()?;
        let mut out = Vec::with_capacity(NAMED_EDGE_HOP_TBS_LEN);
        out.push(SCHEMA_VERSION);
        out.push(STATEMENT_TYPE_NAMED_EDGE_HOP);
        out.push(USAGE_NAMED_EDGE_HOP);
        out.push(self.authority as u8);
        out.extend_from_slice(&self.net_id);
        out.extend_from_slice(&self.device_id.to_be_bytes());
        out.push(self.home_core_id);
        out.extend_from_slice(&self.identity_generation.to_be_bytes());
        out.extend_from_slice(&self.hop_spki_sha256);
        out.extend_from_slice(&self.network_policy_digest);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&self.authority_ref);
        debug_assert_eq!(out.len(), NAMED_EDGE_HOP_TBS_LEN);
        Ok(out)
    }

    /// Parse exactly [`NAMED_EDGE_HOP_TBS_LEN`] bytes and validate the shape.
    ///
    /// There is no compatibility path: wrong length, schema version, statement
    /// type, usage, authority, or field value fails closed. The returned
    /// statement is still untrusted until [`verify_named_edge_hop_binding`]
    /// verifies both root signatures and the external bindings.
    pub fn decode_tbs(raw: &[u8]) -> Result<Self, EdgeHopTrustError> {
        if raw.len() != NAMED_EDGE_HOP_TBS_LEN {
            return Err(EdgeHopTrustError::InvalidLength);
        }
        if raw[0] != SCHEMA_VERSION {
            return Err(EdgeHopTrustError::UnsupportedVersion);
        }
        if raw[1] != STATEMENT_TYPE_NAMED_EDGE_HOP {
            return Err(EdgeHopTrustError::WrongStatementType);
        }
        if raw[2] != USAGE_NAMED_EDGE_HOP {
            return Err(EdgeHopTrustError::WrongUsage);
        }
        let authority = match raw[3] {
            1 => EdgeHopAuthority::NetworkRoot,
            _ => return Err(EdgeHopTrustError::UnsupportedAuthority),
        };
        let statement = Self {
            net_id: fixed(raw, 4)?,
            device_id: u16::from_be_bytes(fixed(raw, 20)?),
            home_core_id: raw[22],
            identity_generation: u64::from_be_bytes(fixed(raw, 23)?),
            hop_spki_sha256: fixed(raw, 31)?,
            network_policy_digest: fixed(raw, 63)?,
            not_before: u64::from_be_bytes(fixed(raw, 95)?),
            expires: u64::from_be_bytes(fixed(raw, 103)?),
            authority,
            authority_ref: fixed(raw, 111)?,
        };
        statement.validate()?;
        Ok(statement)
    }
}

fn fixed<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N], EdgeHopTrustError> {
    raw.get(offset..offset + N)
        .ok_or(EdgeHopTrustError::InvalidLength)?
        .try_into()
        .map_err(|_| EdgeHopTrustError::InvalidLength)
}

/// Home Core encoded by the permanent v4 Edge slot.
///
/// This is the exact inverse of the reviewed permanent slot mapping
/// `device_id == ((home_core - 1) << 8) | host` with an Edge host octet in
/// `2..=251`. It is the same policy mapping as
/// `next_inner_named::home_core_of`, not a peer claim. A future v4 Edge identity
/// mapping change must update this check together with the PKI mapping instead
/// of silently accepting an inconsistent binding.
fn home_core_of(device_id: u16) -> Option<u8> {
    let host = (device_id & 0xff) as u8;
    if !(2..=251).contains(&host) {
        return None;
    }
    let core = (device_id >> 8).checked_add(1)?;
    (core <= u16::from(MAX_HOME_CORE_ID)).then_some(core as u8)
}

/// Independently expected named Edge.
///
/// The values must come from local configuration or an offline provisioning
/// step, never from a locator, DNS, `HELLO`, or the peer's own claim. The home
/// Core is derived from the permanent slot, so the caller cannot accidentally
/// pair an id with a contradictory home Core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedNamedEdgeHop {
    device_id: u16,
    home_core_id: u8,
    identity_generation: u64,
}

impl ExpectedNamedEdgeHop {
    /// Build an expected Edge from its permanent slot and generation.
    ///
    /// A zero generation, a zero id, a Core/non-Edge host octet, or an encoded
    /// home Core outside `1..=16` is rejected.
    pub fn new(device_id: u16, identity_generation: u64) -> Result<Self, EdgeHopTrustError> {
        if identity_generation == 0 {
            return Err(EdgeHopTrustError::InvalidExpectedEdge);
        }
        let home_core_id = home_core_of(device_id).ok_or(EdgeHopTrustError::InvalidExpectedEdge)?;
        Ok(Self {
            device_id,
            home_core_id,
            identity_generation,
        })
    }

    /// The expected Edge device id.
    pub fn device_id(&self) -> u16 {
        self.device_id
    }

    /// The slot-derived expected home Core.
    pub fn home_core_id(&self) -> u8 {
        self.home_core_id
    }

    /// The expected identity generation.
    pub fn identity_generation(&self) -> u64 {
        self.identity_generation
    }
}

/// A verified named Edge hop key binding.
///
/// Private fields and no public constructor make this token originate only from
/// [`verify_named_edge_hop_binding`]. It proves the root-signed binding and the
/// exact peer SPKI hash; it is not traffic authorization and does not replace
/// the TLS chain or the admission layer's scope, revocation, and status checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedNamedEdgeHop {
    net_id: [u8; 16],
    device_id: u16,
    home_core_id: u8,
    identity_generation: u64,
    authority: EdgeHopAuthority,
    hop_spki_sha256: [u8; 32],
    network_policy_digest: [u8; 32],
    not_before: u64,
    expires: u64,
    root_fingerprint: [u8; 32],
}

impl VerifiedNamedEdgeHop {
    /// The verified network id.
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// The verified permanent Edge device id (the named peer's `node_id`).
    pub fn device_id(&self) -> u16 {
        self.device_id
    }

    /// The verified slot-derived home Core.
    pub fn home_core_id(&self) -> u8 {
        self.home_core_id
    }

    /// The verified identity generation.
    pub fn identity_generation(&self) -> u64 {
        self.identity_generation
    }

    /// The signer authority (always direct NetworkRoot in version 1).
    pub fn authority(&self) -> EdgeHopAuthority {
        self.authority
    }

    /// SHA-256 of the bound hop SPKI DER.
    pub fn hop_spki_sha256(&self) -> [u8; 32] {
        self.hop_spki_sha256
    }

    /// The bound network-policy digest.
    pub fn network_policy_digest(&self) -> [u8; 32] {
        self.network_policy_digest
    }

    /// The statement validity window `[not_before, expires)`.
    pub fn validity(&self) -> (u64, u64) {
        (self.not_before, self.expires)
    }

    /// The independently provisioned root pin fingerprint that signed it.
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }
}

/// Inputs to one named Edge hop key-binding verification.
///
/// Every reference must outlive the call. The trust inputs are deliberately
/// typed: [`NetworkRootPin`] is the independently provisioned public-key pin,
/// and [`VerifiedNetworkContext`] has no public constructor. A caller cannot
/// substitute a raw key blob or an arbitrary policy digest for either.
#[derive(Debug)]
pub struct NamedEdgeHopVerification<'a> {
    /// Exact canonical 127-byte statement TBS, as received.
    pub statement: &'a [u8],
    /// Ed25519 signature over `SIGNING_DOMAIN || statement`.
    pub ed25519_signature: &'a [u8],
    /// ML-DSA-65 signature over `SIGNING_DOMAIN || statement`.
    pub mldsa65_signature: &'a [u8],
    /// Independently provisioned NetworkRoot public-key pin.
    pub root: &'a NetworkRootPin,
    /// Independently expected named Edge.
    pub expected_edge: ExpectedNamedEdgeHop,
    /// Network policy verified against the same pin and a trusted `now`.
    pub policy: &'a VerifiedNetworkContext,
    /// SPKI DER of the peer key from the chain-verified TLS handshake.
    pub verified_peer_spki_der: &'a [u8],
    /// Trusted UTC microseconds at actual authorization.
    pub now_us: u64,
}

/// Verify one v4 named Edge hop key-binding statement.
///
/// The order is deliberate: exact shape, then the independently expected
/// network/policy/Edge/slot/time bindings, then both root signatures, then the
/// peer SPKI hash. Only a root-signed statement can reach the peer-key
/// comparison.
///
/// `now_us` is trusted UTC microseconds supplied by the caller at the point of
/// authorization. It is not a local monotonic clock and is not clamped.
pub fn verify_named_edge_hop_binding(
    input: &NamedEdgeHopVerification<'_>,
) -> Result<VerifiedNamedEdgeHop, EdgeHopTrustError> {
    let statement = NamedEdgeHopStatement::decode_tbs(input.statement)?;
    let root_fingerprint = input
        .root
        .fingerprint()
        .map_err(|_| EdgeHopTrustError::Backend)?;

    if input.root.net_id() != input.policy.net_id() || statement.net_id != input.policy.net_id() {
        return Err(EdgeHopTrustError::WrongNetwork);
    }
    if root_fingerprint != input.policy.root_key_fingerprint() {
        return Err(EdgeHopTrustError::WrongRootFingerprint);
    }
    if statement.network_policy_digest != input.policy.policy_digest() {
        return Err(EdgeHopTrustError::WrongPolicyDigest);
    }
    if statement.device_id != input.expected_edge.device_id() {
        return Err(EdgeHopTrustError::WrongEdge);
    }
    if statement.identity_generation != input.expected_edge.identity_generation() {
        return Err(EdgeHopTrustError::WrongGeneration);
    }
    if input.now_us < statement.not_before || input.now_us >= statement.expires {
        return Err(EdgeHopTrustError::InvalidValidity);
    }
    let (policy_not_before, policy_expires) = input.policy.validity();
    if input.now_us < policy_not_before || input.now_us >= policy_expires {
        return Err(EdgeHopTrustError::StalePolicy);
    }

    verify_root_signatures(
        input.root,
        SIGNING_DOMAIN,
        input.statement,
        input.ed25519_signature,
        input.mldsa65_signature,
    )?;

    let peer_spki_sha256 = verified_peer_spki_sha256(input.verified_peer_spki_der)?;
    if peer_spki_sha256 != statement.hop_spki_sha256 {
        return Err(EdgeHopTrustError::WrongHopKey);
    }

    Ok(VerifiedNamedEdgeHop {
        net_id: statement.net_id,
        device_id: statement.device_id,
        home_core_id: statement.home_core_id,
        identity_generation: statement.identity_generation,
        authority: statement.authority,
        hop_spki_sha256: statement.hop_spki_sha256,
        network_policy_digest: statement.network_policy_digest,
        not_before: statement.not_before,
        expires: statement.expires,
        root_fingerprint,
    })
}

fn verified_peer_spki_sha256(spki_der: &[u8]) -> Result<[u8; 32], EdgeHopTrustError> {
    if spki_der.is_empty() || spki_der.len() > MAX_PEER_SPKI_DER {
        return Err(EdgeHopTrustError::InvalidPeerKey);
    }
    let key = PKey::public_key_from_der(spki_der).map_err(|_| EdgeHopTrustError::InvalidPeerKey)?;
    if !key.is_a(KeyType::ML_DSA_65) {
        return Err(EdgeHopTrustError::InvalidPeerKey);
    }
    let digest = hash(MessageDigest::sha256(), spki_der).map_err(|_| EdgeHopTrustError::Backend)?;
    digest
        .as_ref()
        .try_into()
        .map_err(|_| EdgeHopTrustError::Backend)
}

/// Stable failure classes of the named Edge hop key-binding verifier.
///
/// These are local diagnostics. They do not define a wire error frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeHopTrustError {
    /// The statement is not exactly [`NAMED_EDGE_HOP_TBS_LEN`] bytes.
    InvalidLength,
    /// A fixed-layout field is zero or otherwise malformed.
    InvalidStatement,
    /// The schema version is not 1.
    UnsupportedVersion,
    /// The statement type is not NamedEdgeHopKeyBinding.
    WrongStatementType,
    /// The usage is not NamedEdgeHop.
    WrongUsage,
    /// The authority is not direct NetworkRoot.
    UnsupportedAuthority,
    /// The reserved authority reference is not all zero.
    InvalidAuthorityRef,
    /// The Edge device id is zero.
    InvalidDeviceId,
    /// The home CoreID is outside `1..=16`.
    InvalidHomeCoreId,
    /// The home CoreID does not equal the permanent Edge slot of the device id.
    InvalidDeviceSlot,
    /// The identity generation is zero.
    InvalidGeneration,
    /// A digest field is all zero.
    InvalidDigest,
    /// The statement validity window is empty, zero-based, or out of range.
    InvalidValidity,
    /// The caller's expected Edge id, slot, or generation is invalid.
    InvalidExpectedEdge,
    /// The statement, pin, and policy do not name the same network.
    WrongNetwork,
    /// The policy was verified against a different NetworkRoot pin.
    WrongRootFingerprint,
    /// The statement is bound to a different network policy.
    WrongPolicyDigest,
    /// The statement names a different Edge than the independently expected one.
    WrongEdge,
    /// The statement names a different generation than the independently expected one.
    WrongGeneration,
    /// The verified policy is not valid at the caller's trusted time.
    StalePolicy,
    /// The peer SPKI is empty, oversize, malformed, or not ML-DSA-65.
    InvalidPeerKey,
    /// The peer SPKI hash does not match the root-signed statement.
    WrongHopKey,
    /// The pinned root key is malformed or not the required algorithm.
    InvalidRootKey,
    /// One or both mandatory signatures are absent.
    MissingSignature,
    /// A signature is present but has the wrong length.
    InvalidSignatureLength,
    /// The Ed25519 signature does not verify.
    InvalidEdSignature,
    /// The ML-DSA-65 signature does not verify.
    InvalidMlDsaSignature,
    /// The OpenSSL backend failed.
    Backend,
}

impl From<RootSignatureError> for EdgeHopTrustError {
    fn from(error: RootSignatureError) -> Self {
        match error {
            RootSignatureError::InvalidRootKey => Self::InvalidRootKey,
            RootSignatureError::MissingSignature => Self::MissingSignature,
            RootSignatureError::InvalidSignatureLength => Self::InvalidSignatureLength,
            RootSignatureError::InvalidEdSignature => Self::InvalidEdSignature,
            RootSignatureError::InvalidMlDsaSignature => Self::InvalidMlDsaSignature,
            RootSignatureError::Backend => Self::Backend,
        }
    }
}

impl fmt::Display for EdgeHopTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for EdgeHopTrustError {}

#[cfg(test)]
mod tests;
