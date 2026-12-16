//! Production verifier for the Boreas Next (v4) Core hop key-binding statement.
//!
//! This module is the verifier half of the statement. It does not issue, sign,
//! generate keys, read files, open sockets, or call a CLI. Statement issuance is
//! an offline NetworkRoot operation; an authentic v4 deployment must not put the
//! NetworkRoot signing keys on an online Core.
//!
//! The statement is a new fixed 125-byte layout, not a
//! `boreas_proto::objects::NodeIdentity` payload. There is no v3/v4-old decoder
//! and no compatibility fallback: a wrong length, schema version, statement
//! type, usage, authority, or field value fails closed.
//!
//! # What a successful verification proves
//!
//! For the exact bytes supplied, a successful verification proves that:
//!
//! 1. the statement is a canonical v4 CoreHop statement;
//! 2. the independently provisioned NetworkRoot pin signed it with both
//!    Ed25519 and ML-DSA-65;
//! 3. the statement names the expected network, CoreID, and identity
//!    generation;
//! 4. the statement binds the exact network policy digest that the caller
//!    independently verified against the same pin;
//! 5. the statement binds the SHA-256 of the exact peer SPKI that the caller
//!    obtained from the chain-verified TLS peer; and
//! 6. the statement and the policy are both valid at the caller's trusted
//!    `now_us`.
//!
//! It does not prove that the TLS chain was valid; the caller must have done
//! that before supplying the peer SPKI. It does not prove that the Core is not
//! revoked, that the generation is current, or that the policy is the latest.
//! Those remain separate admission checks.
//!
//! # Two verification entry points
//!
//! * [`verify_core_hop_statement`] authenticates the statement against the
//!   pinned root and the expected network/policy/Core/generation/time, and
//!   returns a [`RootSignedCoreHop`]. It takes no peer key, so it needs no TLS
//!   session and a caller cannot feed it a declared hash or a synthetic SPKI.
//!   This is what a startup path may use to check a provisioned statement
//!   before any connection exists. A [`RootSignedCoreHop`] proves only that
//!   the pinned root signed these exact bytes (items 1-4 and 6 above); it
//!   carries **no TLS authentication**, its hop-SPKI hash is a root-signed
//!   claim rather than an observed peer key, and it must not be used for
//!   admission or as a substitute for [`VerifiedCoreHopKey`].
//! * [`verify_core_hop_key_binding`] runs exactly the same statement
//!   verification and only then compares the statement's hop-SPKI hash with
//!   the SHA-256 of the real SPKI DER taken from the chain-verified TLS peer
//!   (item 5). Only this function returns a [`VerifiedCoreHopKey`], and it
//!   never derives the peer SPKI from the statement or from a
//!   caller-supplied hash.
//!
//! Both functions share one check order and one error mapping, so a statement
//! that one rejects before the signature step is rejected by the other with
//! the same error.
//!
//! # Trust inputs
//!
//! * [`NetworkRootPin`] is independently provisioned public key material. It is
//!   not read from the peer, the locator, the statement, or a TLS callback.
//! * [`ExpectedCoreHop`] is the independently configured target Core. The
//!   statement's CoreID and generation are compared to it; the statement cannot
//!   choose its own target.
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
//! A locator, DNS name, IP address, `HELLO.target_core`, or the statement's own
//! CoreID cannot substitute for [`ExpectedCoreHop`]. The peer SPKI is supplied
//! as bytes, not as a precomputed hash, so the statement cannot supply its own
//! comparison value.
//!
//! # Authority and offline issuance
//!
//! Version 1 accepts only [`CoreHopAuthority::NetworkRoot`]: the statement is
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
//! 1       1    statement type = 1 (CoreHopKeyBinding)
//! 2       1    usage = 1 (CoreHop)
//! 3       1    authority = 1 (NetworkRoot)
//! 4       16   network id
//! 20      1    CoreID, 1..=16
//! 21      8    identity generation, non-zero
//! 29      32   hop SPKI SHA-256
//! 61      32   network policy digest
//! 93      8    not_before (inclusive)
//! 101     8    expires (exclusive)
//! 109     16   authority reference, all zero in v1
//! ```
//!
//! Signatures cover `SIGNING_DOMAIN || raw_tbs`, where [`SIGNING_DOMAIN`] is
//! `b"BOREAS-V4-CORE-HOP-KEY-BINDING\0"`. The domain is distinct from the
//! management-object and root-authorization domains. A future statement version
//! must use a new domain, not reuse this one.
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
//!   IA intermediate);
//! * the IA intermediate certificate in the server's TLS chain for path B (the
//!   current backend sends only the leaf, and the current IA certificate is
//!   self-signed);
//! * a source for the expected CoreID and generation that is independent of the
//!   locator, DNS, IP, and `HELLO` (for example configuration or a signed
//!   `CoreEndpointSet`);
//! * the peer leaf's IA-signed `NodeIdentity` (`net_id`, `node_id`,
//!   `home_core_id`, role, and generation) checked against that same expected
//!   Core and network; this module does not parse or accept a `NodeIdentity`;
//! * revocation/status and current-generation checks, plus policy anti-rollback
//!   and freshness;
//! * a `Policy::validate_negotiated` gate on the inner TLS session; and
//! * an `InnerTlsSession::from_verified_tls`-equivalent that carries the
//!   verified negotiated facts into the session layer.
//!
//! The current v4 PKI has no root X.509 certificate, `root-pin` is capped at
//! 512 bytes and cannot carry one, and the backend does not send an IA
//! intermediate certificate. Path B therefore remains open; this verifier does
//! not pretend to close it.

#![cfg(feature = "openssl-backend")]

use std::fmt;

use boreas_proto::objects::MldsaParameterSet;
use openssl::{
    hash::{MessageDigest, hash},
    pkey::{KeyType, PKey},
    sign::Verifier,
};

use crate::{
    MAX_HOME_CORE_ID, network_policy::VerifiedNetworkContext, root_authorization::NetworkRootPin,
};

/// Exact length of the canonical Core hop statement TBS.
pub const CORE_HOP_TBS_LEN: usize = 125;

/// Domain separator for both root signatures.
///
/// The bytes are `b"BOREAS-V4-CORE-HOP-KEY-BINDING\0"`. A future version must
/// use a new domain.
pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-CORE-HOP-KEY-BINDING\0";

/// Largest trusted timestamp this verifier accepts for a statement or policy.
///
/// Bounding the clock well below `u64::MAX` keeps every validity comparison
/// exact and rejects absurd signed times instead of silently accepting them.
pub const MAX_TRUSTED_TIME_US: u64 = u64::MAX / 4;

const SCHEMA_VERSION: u8 = 1;
const STATEMENT_TYPE_CORE_HOP: u8 = 1;
const USAGE_CORE_HOP: u8 = 1;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA65_SIGNATURE_LEN: usize = 3309;
const MAX_PEER_SPKI_DER: usize = 4096;

/// The signer authority accepted by schema version 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CoreHopAuthority {
    /// The statement is signed directly by the independently pinned NetworkRoot.
    NetworkRoot = 1,
}

/// A decoded v4 Core hop key-binding statement.
///
/// This is untrusted input. Only [`verify_core_hop_statement`] returns a
/// [`RootSignedCoreHop`], and only [`verify_core_hop_key_binding`] returns a
/// [`VerifiedCoreHopKey`]. The fields are public so an offline issuer can
/// build the TBS, but building or encoding a statement grants no trust: the
/// NetworkRoot signature is the only trust source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreHopStatement {
    /// Network this statement belongs to.
    pub net_id: [u8; 16],
    /// CoreID in `1..=16`; this is the home-Core id, not the u16 NodeID.
    pub core_id: u8,
    /// Core identity generation; non-zero.
    pub identity_generation: u64,
    /// Signer authority. Version 1 accepts only direct NetworkRoot.
    pub authority: CoreHopAuthority,
    /// Reserved issuer-authority reference; all zero for direct NetworkRoot.
    pub authority_ref: [u8; 16],
    /// SHA-256 over the exact DER SubjectPublicKeyInfo of the hop key.
    pub hop_spki_sha256: [u8; 32],
    /// SHA-256 over the exact verified network-policy TBS.
    pub network_policy_digest: [u8; 32],
    /// First instant at which the statement is valid (inclusive).
    pub not_before: u64,
    /// First instant at which the statement is invalid (exclusive).
    pub expires: u64,
}

impl CoreHopStatement {
    /// Validate the statement shape without checking any trust input.
    ///
    /// This is not authorization: it only proves the fields are in range and the
    /// fixed-layout invariants hold. Only [`verify_core_hop_statement`] returns
    /// a [`RootSignedCoreHop`], and only [`verify_core_hop_key_binding`] returns
    /// a [`VerifiedCoreHopKey`].
    pub fn validate(&self) -> Result<(), CoreHopTrustError> {
        if self.net_id == [0; 16] {
            return Err(CoreHopTrustError::InvalidStatement);
        }
        if !(1..=MAX_HOME_CORE_ID).contains(&self.core_id) {
            return Err(CoreHopTrustError::InvalidCoreId);
        }
        if self.identity_generation == 0 {
            return Err(CoreHopTrustError::InvalidGeneration);
        }
        if self.authority_ref != [0; 16] {
            return Err(CoreHopTrustError::InvalidAuthorityRef);
        }
        if self.hop_spki_sha256 == [0; 32] || self.network_policy_digest == [0; 32] {
            return Err(CoreHopTrustError::InvalidDigest);
        }
        if self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > MAX_TRUSTED_TIME_US
        {
            return Err(CoreHopTrustError::InvalidValidity);
        }
        Ok(())
    }

    /// Encode the exact canonical TBS.
    ///
    /// The layout is fixed-width, so this is the only encoding. This does not
    /// sign anything; issuance is an offline NetworkRoot operation outside this
    /// module.
    pub fn encode_tbs(&self) -> Result<Vec<u8>, CoreHopTrustError> {
        self.validate()?;
        let mut out = Vec::with_capacity(CORE_HOP_TBS_LEN);
        out.push(SCHEMA_VERSION);
        out.push(STATEMENT_TYPE_CORE_HOP);
        out.push(USAGE_CORE_HOP);
        out.push(self.authority as u8);
        out.extend_from_slice(&self.net_id);
        out.push(self.core_id);
        out.extend_from_slice(&self.identity_generation.to_be_bytes());
        out.extend_from_slice(&self.hop_spki_sha256);
        out.extend_from_slice(&self.network_policy_digest);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&self.authority_ref);
        debug_assert_eq!(out.len(), CORE_HOP_TBS_LEN);
        Ok(out)
    }

    /// Parse exactly [`CORE_HOP_TBS_LEN`] bytes and validate the shape.
    ///
    /// There is no compatibility path: wrong length, schema version, statement
    /// type, usage, authority, or field value fails closed. The returned
    /// statement is still untrusted until [`verify_core_hop_statement`] verifies
    /// both root signatures and the external bindings; the TLS peer key is
    /// bound only by [`verify_core_hop_key_binding`].
    pub fn decode_tbs(raw: &[u8]) -> Result<Self, CoreHopTrustError> {
        if raw.len() != CORE_HOP_TBS_LEN {
            return Err(CoreHopTrustError::InvalidLength);
        }
        if raw[0] != SCHEMA_VERSION {
            return Err(CoreHopTrustError::UnsupportedVersion);
        }
        if raw[1] != STATEMENT_TYPE_CORE_HOP {
            return Err(CoreHopTrustError::WrongStatementType);
        }
        if raw[2] != USAGE_CORE_HOP {
            return Err(CoreHopTrustError::WrongUsage);
        }
        let authority = match raw[3] {
            1 => CoreHopAuthority::NetworkRoot,
            _ => return Err(CoreHopTrustError::UnsupportedAuthority),
        };
        let statement = Self {
            net_id: fixed(raw, 4)?,
            core_id: raw[20],
            identity_generation: u64::from_be_bytes(fixed(raw, 21)?),
            hop_spki_sha256: fixed(raw, 29)?,
            network_policy_digest: fixed(raw, 61)?,
            not_before: u64::from_be_bytes(fixed(raw, 93)?),
            expires: u64::from_be_bytes(fixed(raw, 101)?),
            authority,
            authority_ref: fixed(raw, 109)?,
        };
        statement.validate()?;
        Ok(statement)
    }
}

fn fixed<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N], CoreHopTrustError> {
    raw.get(offset..offset + N)
        .ok_or(CoreHopTrustError::InvalidLength)?
        .try_into()
        .map_err(|_| CoreHopTrustError::InvalidLength)
}

/// Independently expected Core target.
///
/// The expected values must come from local configuration or a signed
/// directory/`CoreEndpointSet`, never from the peer's locator or `HELLO` claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedCoreHop {
    core_id: u8,
    identity_generation: u64,
}

impl ExpectedCoreHop {
    /// Build an expected target, rejecting an invalid CoreID or zero generation.
    pub fn new(core_id: u8, identity_generation: u64) -> Result<Self, CoreHopTrustError> {
        if !(1..=MAX_HOME_CORE_ID).contains(&core_id) || identity_generation == 0 {
            return Err(CoreHopTrustError::InvalidExpectedCore);
        }
        Ok(Self {
            core_id,
            identity_generation,
        })
    }

    /// The expected CoreID.
    pub fn core_id(&self) -> u8 {
        self.core_id
    }

    /// The expected identity generation.
    pub fn identity_generation(&self) -> u64 {
        self.identity_generation
    }
}

/// A verified Core hop key binding.
///
/// Private fields and no public constructor make this token originate only
/// from [`verify_core_hop_key_binding`], which constructs it only after both
/// root signatures verify *and* the SHA-256 of the real chain-verified TLS
/// peer SPKI equals the signed hash. It proves the root-signed binding and the
/// exact peer SPKI hash; it is not traffic authorization and does not replace
/// the TLS chain or the admission layer's revocation/status checks. A
/// [`RootSignedCoreHop`] alone can never be turned into this token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedCoreHopKey {
    net_id: [u8; 16],
    core_id: u8,
    identity_generation: u64,
    authority: CoreHopAuthority,
    hop_spki_sha256: [u8; 32],
    network_policy_digest: [u8; 32],
    not_before: u64,
    expires: u64,
    root_fingerprint: [u8; 32],
}

impl VerifiedCoreHopKey {
    /// The verified network id.
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// The verified CoreID.
    pub fn core_id(&self) -> u8 {
        self.core_id
    }

    /// The verified identity generation.
    pub fn identity_generation(&self) -> u64 {
        self.identity_generation
    }

    /// The signer authority (always direct NetworkRoot in version 1).
    pub fn authority(&self) -> CoreHopAuthority {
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

/// A root-authenticated v4 Core hop key-binding statement.
///
/// Private fields and no public constructor make this token originate only
/// from [`verify_core_hop_statement`]. It proves exactly this: the exact
/// canonical statement bytes were signed by the independently pinned
/// NetworkRoot with both Ed25519 and ML-DSA-65, and the statement names the
/// caller's expected network, CoreID, identity generation, and verified policy
/// digest, with the statement and the policy valid at the trusted `now_us`.
///
/// # This is not a TLS-authenticated key binding
///
/// A [`RootSignedCoreHop`] carries **no TLS authentication**. No peer key took
/// part in its verification, so [`RootSignedCoreHop::hop_spki_sha256`] is only
/// a root-signed *claim* about which hop key a Core is provisioned with; it
/// says nothing about who is on the other end of a connection. In particular:
///
/// * it must **not** be used for admission, traffic authorization, attach, or
///   any decision that a peer is the expected Core;
/// * it is **not** a substitute for [`VerifiedCoreHopKey`], and there is no
///   conversion from one to the other. A [`VerifiedCoreHopKey`] exists only
///   after the hash of a real chain-verified TLS peer SPKI matched the signed
///   hash through [`verify_core_hop_key_binding`];
/// * a caller must not derive a peer SPKI, a pin, or a "verified" hop key from
///   its hop-SPKI hash. A hash is not key material and cannot authenticate a
///   peer;
/// * it does not show that the Core is not revoked or that the generation is
///   current.
///
/// It is suited to startup-time checks of a provisioned statement, such as
/// "is this statement really signed by our pinned root, for our network and
/// expected Core, and unexpired", before any TLS session exists. Every use at
/// connection time must go through [`verify_core_hop_key_binding`] instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootSignedCoreHop {
    statement: CoreHopStatement,
    root_fingerprint: [u8; 32],
}

impl RootSignedCoreHop {
    /// The network id the pinned root signed.
    pub fn net_id(&self) -> [u8; 16] {
        self.statement.net_id
    }

    /// The CoreID the pinned root signed, equal to the caller's expected CoreID.
    pub fn core_id(&self) -> u8 {
        self.statement.core_id
    }

    /// The identity generation the pinned root signed, equal to the caller's
    /// expected generation.
    pub fn identity_generation(&self) -> u64 {
        self.statement.identity_generation
    }

    /// The **root-signed claim** of the hop key's SPKI SHA-256.
    ///
    /// No peer key was compared to produce this value. See the type
    /// documentation: this is not an authenticated peer key hash.
    pub fn hop_spki_sha256(&self) -> [u8; 32] {
        self.statement.hop_spki_sha256
    }

    /// The bound network-policy digest, equal to the verified policy's digest.
    pub fn network_policy_digest(&self) -> [u8; 32] {
        self.statement.network_policy_digest
    }

    /// The statement validity window `[not_before, expires)`.
    pub fn validity(&self) -> (u64, u64) {
        (self.statement.not_before, self.statement.expires)
    }

    /// The independently provisioned root pin fingerprint that signed it.
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }
}

/// Inputs to one root-only Core hop statement verification.
///
/// This is the TLS-free half of [`CoreHopVerification`]: the same statement
/// bytes, signatures, pin, expected Core, verified policy, and trusted time,
/// with no peer key. There is deliberately no field for a hop-SPKI hash or a
/// peer SPKI, so a caller cannot authenticate a statement against a declared
/// hash. Every reference must outlive the call. The trust inputs are
/// deliberately typed: [`NetworkRootPin`] is the independently provisioned
/// public-key pin, and [`VerifiedNetworkContext`] has no public constructor.
#[derive(Debug)]
pub struct CoreHopStatementVerification<'a> {
    /// Exact canonical 125-byte statement TBS, as received.
    pub statement: &'a [u8],
    /// Ed25519 signature over `SIGNING_DOMAIN || statement`.
    pub ed25519_signature: &'a [u8],
    /// ML-DSA-65 signature over `SIGNING_DOMAIN || statement`.
    pub mldsa65_signature: &'a [u8],
    /// Independently provisioned NetworkRoot public-key pin.
    pub root: &'a NetworkRootPin,
    /// Independently expected Core target.
    pub expected_core: ExpectedCoreHop,
    /// Network policy verified against the same pin and a trusted `now`.
    pub policy: &'a VerifiedNetworkContext,
    /// Trusted UTC microseconds.
    pub now_us: u64,
}

/// Verify one v4 Core hop key-binding statement against the pinned root only.
///
/// This is the TLS-free statement check. The order is the first part of
/// [`verify_core_hop_key_binding`], unchanged: exact shape, then the
/// independently expected network/policy/Core/time bindings, then both root
/// signatures. There is no peer-key step, so the result carries no TLS
/// authentication; see [`RootSignedCoreHop`] for what may and may not be done
/// with it.
///
/// `now_us` is trusted UTC microseconds supplied by the caller. It is not a
/// local monotonic clock and is not clamped.
pub fn verify_core_hop_statement(
    input: &CoreHopStatementVerification,
) -> Result<RootSignedCoreHop, CoreHopTrustError> {
    let statement = CoreHopStatement::decode_tbs(input.statement)?;
    let root_fingerprint = input
        .root
        .fingerprint()
        .map_err(|_| CoreHopTrustError::Backend)?;

    if input.root.net_id() != input.policy.net_id() || statement.net_id != input.policy.net_id() {
        return Err(CoreHopTrustError::WrongNetwork);
    }
    if root_fingerprint != input.policy.root_key_fingerprint() {
        return Err(CoreHopTrustError::WrongRootFingerprint);
    }
    if statement.network_policy_digest != input.policy.policy_digest() {
        return Err(CoreHopTrustError::WrongPolicyDigest);
    }
    if statement.core_id != input.expected_core.core_id() {
        return Err(CoreHopTrustError::WrongCore);
    }
    if statement.identity_generation != input.expected_core.identity_generation() {
        return Err(CoreHopTrustError::WrongGeneration);
    }
    if input.now_us < statement.not_before || input.now_us >= statement.expires {
        return Err(CoreHopTrustError::InvalidValidity);
    }
    let (policy_not_before, policy_expires) = input.policy.validity();
    if input.now_us < policy_not_before || input.now_us >= policy_expires {
        return Err(CoreHopTrustError::StalePolicy);
    }

    verify_root_signatures(
        input.root,
        SIGNING_DOMAIN,
        input.statement,
        input.ed25519_signature,
        input.mldsa65_signature,
    )?;

    Ok(RootSignedCoreHop {
        statement,
        root_fingerprint,
    })
}

/// Inputs to one Core hop key-binding verification.
///
/// Every reference must outlive the call. The trust inputs are deliberately
/// typed: [`NetworkRootPin`] is the independently provisioned public-key pin,
/// and [`VerifiedNetworkContext`] has no public constructor. A caller cannot
/// substitute a raw key blob or an arbitrary policy digest for either.
#[derive(Debug)]
pub struct CoreHopVerification<'a> {
    /// Exact canonical 125-byte statement TBS, as received.
    pub statement: &'a [u8],
    /// Ed25519 signature over `SIGNING_DOMAIN || statement`.
    pub ed25519_signature: &'a [u8],
    /// ML-DSA-65 signature over `SIGNING_DOMAIN || statement`.
    pub mldsa65_signature: &'a [u8],
    /// Independently provisioned NetworkRoot public-key pin.
    pub root: &'a NetworkRootPin,
    /// Independently expected Core target.
    pub expected_core: ExpectedCoreHop,
    /// Network policy verified against the same pin and a trusted `now`.
    pub policy: &'a VerifiedNetworkContext,
    /// SPKI DER of the peer key from the chain-verified TLS handshake.
    pub verified_peer_spki_der: &'a [u8],
    /// Trusted UTC microseconds.
    pub now_us: u64,
}

/// Verify one v4 Core hop key-binding statement and bind it to the real peer.
///
/// The order is deliberate: exact shape, then the independently expected
/// network/policy/Core/time bindings, then both root signatures, then the peer
/// SPKI hash. Only a root-signed statement can reach the peer-key comparison.
///
/// The first steps are [`verify_core_hop_statement`], called with the same
/// inputs, so the statement checks and their error order are identical. The
/// resulting [`RootSignedCoreHop`] is then promoted to a
/// [`VerifiedCoreHopKey`] only if the SHA-256 of `verified_peer_spki_der`
/// equals the signed hop-SPKI hash. The peer SPKI comes solely from that
/// argument; it is never taken from the statement, from a caller-supplied
/// hash, or from the token.
///
/// `now_us` is trusted UTC microseconds supplied by the caller. It is not a
/// local monotonic clock and is not clamped.
pub fn verify_core_hop_key_binding(
    input: &CoreHopVerification,
) -> Result<VerifiedCoreHopKey, CoreHopTrustError> {
    let root_signed = verify_core_hop_statement(&CoreHopStatementVerification {
        statement: input.statement,
        ed25519_signature: input.ed25519_signature,
        mldsa65_signature: input.mldsa65_signature,
        root: input.root,
        expected_core: input.expected_core,
        policy: input.policy,
        now_us: input.now_us,
    })?;

    let peer_spki_sha256 = verified_peer_spki_sha256(input.verified_peer_spki_der)?;
    if peer_spki_sha256 != root_signed.statement.hop_spki_sha256 {
        return Err(CoreHopTrustError::WrongHopKey);
    }

    let statement = root_signed.statement;
    Ok(VerifiedCoreHopKey {
        net_id: statement.net_id,
        core_id: statement.core_id,
        identity_generation: statement.identity_generation,
        authority: statement.authority,
        hop_spki_sha256: statement.hop_spki_sha256,
        network_policy_digest: statement.network_policy_digest,
        not_before: statement.not_before,
        expires: statement.expires,
        root_fingerprint: root_signed.root_fingerprint,
    })
}

/// Failure classes of the shared NetworkRoot dual-signature check.
///
/// The check itself is domain-explicit: each statement version passes its own
/// domain constant, so a Core statement and an Edge statement can never be
/// verified under one another's domain. Call sites map this narrow type to
/// their own stable statement error enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootSignatureError {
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

impl From<RootSignatureError> for CoreHopTrustError {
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

/// Verify both pinned NetworkRoot signatures over `domain || raw_statement`.
///
/// The caller supplies the domain explicitly; this function never selects one.
pub(crate) fn verify_root_signatures(
    root: &NetworkRootPin,
    domain: &[u8],
    raw_statement: &[u8],
    ed25519_signature: &[u8],
    mldsa65_signature: &[u8],
) -> Result<(), RootSignatureError> {
    debug_assert!(!domain.is_empty(), "signature domain must be explicit");
    if root.mldsa_parameter_set() != MldsaParameterSet::Mldsa65 {
        return Err(RootSignatureError::InvalidRootKey);
    }
    if ed25519_signature.is_empty() || mldsa65_signature.is_empty() {
        return Err(RootSignatureError::MissingSignature);
    }
    if ed25519_signature.len() != ED25519_SIGNATURE_LEN
        || mldsa65_signature.len() != MLDSA65_SIGNATURE_LEN
    {
        return Err(RootSignatureError::InvalidSignatureLength);
    }

    let ed_key = PKey::public_key_from_der(root.ed25519_public_key_der())
        .map_err(|_| RootSignatureError::InvalidRootKey)?;
    if !ed_key.is_a(KeyType::ED25519) {
        return Err(RootSignatureError::InvalidRootKey);
    }
    let pq_key = PKey::public_key_from_der(root.mldsa_public_key_der())
        .map_err(|_| RootSignatureError::InvalidRootKey)?;
    if !pq_key.is_a(KeyType::ML_DSA_65) {
        return Err(RootSignatureError::InvalidRootKey);
    }

    let mut message = Vec::with_capacity(domain.len() + raw_statement.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(raw_statement);

    let mut ed_verifier =
        Verifier::new_without_digest(&ed_key).map_err(|_| RootSignatureError::Backend)?;
    if !ed_verifier
        .verify_oneshot(ed25519_signature, &message)
        .map_err(|_| RootSignatureError::Backend)?
    {
        return Err(RootSignatureError::InvalidEdSignature);
    }
    let mut pq_verifier =
        Verifier::new_without_digest(&pq_key).map_err(|_| RootSignatureError::Backend)?;
    if !pq_verifier
        .verify_oneshot(mldsa65_signature, &message)
        .map_err(|_| RootSignatureError::Backend)?
    {
        return Err(RootSignatureError::InvalidMlDsaSignature);
    }
    Ok(())
}

fn verified_peer_spki_sha256(spki_der: &[u8]) -> Result<[u8; 32], CoreHopTrustError> {
    if spki_der.is_empty() || spki_der.len() > MAX_PEER_SPKI_DER {
        return Err(CoreHopTrustError::InvalidPeerKey);
    }
    let key = PKey::public_key_from_der(spki_der).map_err(|_| CoreHopTrustError::InvalidPeerKey)?;
    if !key.is_a(KeyType::ML_DSA_65) {
        return Err(CoreHopTrustError::InvalidPeerKey);
    }
    let digest = hash(MessageDigest::sha256(), spki_der).map_err(|_| CoreHopTrustError::Backend)?;
    digest
        .as_ref()
        .try_into()
        .map_err(|_| CoreHopTrustError::Backend)
}

/// Stable failure classes of the Core hop statement and key-binding verifiers.
///
/// These are local diagnostics. They do not define a wire error frame.
/// [`verify_core_hop_statement`] never returns [`CoreHopTrustError::InvalidPeerKey`]
/// or [`CoreHopTrustError::WrongHopKey`]; those belong to the peer-key step of
/// [`verify_core_hop_key_binding`] only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreHopTrustError {
    /// The statement is not exactly [`CORE_HOP_TBS_LEN`] bytes.
    InvalidLength,
    /// A fixed-layout field is zero or otherwise malformed.
    InvalidStatement,
    /// The schema version is not 1.
    UnsupportedVersion,
    /// The statement type is not CoreHopKeyBinding.
    WrongStatementType,
    /// The usage is not CoreHop.
    WrongUsage,
    /// The authority is not direct NetworkRoot.
    UnsupportedAuthority,
    /// The reserved authority reference is not all zero.
    InvalidAuthorityRef,
    /// The CoreID is outside `1..=16`.
    InvalidCoreId,
    /// The identity generation is zero.
    InvalidGeneration,
    /// A digest field is all zero.
    InvalidDigest,
    /// The statement validity window is empty, zero-based, or out of range.
    InvalidValidity,
    /// The caller's expected CoreID or generation is invalid.
    InvalidExpectedCore,
    /// The statement, pin, and policy do not name the same network.
    WrongNetwork,
    /// The policy was verified against a different NetworkRoot pin.
    WrongRootFingerprint,
    /// The statement is bound to a different network policy.
    WrongPolicyDigest,
    /// The statement names a different CoreID than the independently expected one.
    WrongCore,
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

impl fmt::Display for CoreHopTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CoreHopTrustError {}

#[cfg(test)]
mod tests;
