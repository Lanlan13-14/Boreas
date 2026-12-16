//! Production verifier for the Boreas Next (v4) `EdgeAccessRevoker` authority
//! grant named by `[node].revocation-grant`.
//!
//! This is the **authority grant**, not the network event. It does not execute a
//! revocation, create or sign a `RevocationEvent`, choose an operation or target,
//! touch the revocation ledger, produce an ACK, persist anything, or read a
//! clock. A successful verification yields only a typed scope token: which Core,
//! at which generation, with which hop key, may revoke all Edges for which
//! authorization epoch and capabilities. Every later decision — event
//! signature, `scope = ALL_EDGES` on the event, issuer epoch/generation, replay
//! sequence, commit, fence and ACK — stays outside this module.
//!
//! The grant is a new fixed 135-byte layout, not a v3 management object and not
//! the Core hop or Named Edge hop statement in [`crate::v4_core_trust`] and
//! [`crate::v4_edge_trust`]. There is no v3 decoder and no compatibility
//! fallback: a wrong length, schema version, statement type, usage, authority,
//! scope, capability, epoch, or field value fails closed.
//!
//! # What a successful verification proves
//!
//! For the exact bytes supplied, a successful verification proves that:
//!
//! 1. the grant is a canonical v4 `EdgeAccessRevokerGrant` TBS;
//! 2. the independently provisioned [`NetworkRootPin`] signed it with both
//!    Ed25519 and ML-DSA-65 under [`SIGNING_DOMAIN`];
//! 3. the grant names the expected network, CoreID and Core generation;
//! 4. the grant binds the SHA-256 of the exact Core hop SPKI that the caller
//!    already verified, and that [`VerifiedCoreHopKey`] agrees on network, Core,
//!    generation and policy digest;
//! 5. the grant binds the network policy digest that the caller independently
//!    verified against the same pin;
//! 6. its scope is `ALL_EDGES` — never a home-Core list, a static/dynamic
//!    address scope, a device/group restriction, or a current-Attachment scope;
//! 7. its authorization epoch is non-zero and its capabilities are a known,
//!    non-empty subset of `RevokeAccess`, `RevokeIdentity` and `RevokeSession`;
//! 8. the grant and the verified policy are both valid at the caller's trusted
//!    `now_us`.
//!
//! It does **not** prove that any revocation event is authentic, that a target
//! exists or is currently attached, that this epoch is still the current one,
//! that the Core has not been revoked, that the revocation ledger is complete,
//! or that a revocation was committed, fenced or acknowledged. Those are
//! separate admission checks.
//!
//! # Signer authority
//!
//! Only the independently pinned NetworkRoot signs, and only through the two
//! mandatory signatures. There is no input for a delegated or "runtime" root:
//! a `VerifiedIssuerAuthorization` from the runtime publisher, the online Core's
//! operational key, an IdentityAuthority, a ReleaseRoot, or any root-authorized
//! online issuer is not a signer of this grant and has no path into this
//! verifier. The layout has exactly one accepted authority value, `1`
//! (`NetworkRoot`). Value `2` is reserved for a runtime/delegated-root form and
//! is rejected as [`RevokeGrantError::RuntimeAuthorityForbidden`] instead of
//! being reinterpreted as NetworkRoot; any other value is
//! [`RevokeGrantError::UnsupportedAuthority`].
//!
//! # Trust inputs
//!
//! * [`NetworkRootPin`] is independently provisioned public-key material. It is
//!   not read from the Core, the grant, the policy, or a TLS callback.
//! * [`ExpectedRevokerCore`] is the independently configured CoreID and
//!   generation. The grant cannot choose its own target.
//! * [`VerifiedNetworkContext`] is a runtime-safe token produced only by
//!   verifying a `NetworkPolicy` against the same pin. The grant's policy digest
//!   must equal this token's digest, and both must be valid at `now_us`.
//! * [`VerifiedCoreHopKey`] is the already-verified Core hop key binding. The
//!   grant's `core_hop_spki_sha256` must equal its `hop_spki_sha256`, and the
//!   token must name the same network, Core and generation as the grant. This is
//!   what makes the grant bind the *actual* Core hop key instead of a digest the
//!   grant supplies for itself. This input is used only by
//!   [`verify_edge_access_revoker_grant`].
//! * [`RootSignedCoreHop`] is the TLS-free hop token used only by
//!   [`verify_offline_current_revoker_grant`]. It proves both NetworkRoot
//!   signatures cover the hop statement and that the statement names the
//!   expected network, Core, generation and policy. Its `hop_spki_sha256` is a
//!   root-signed *claim*, not an observed peer key; checking the grant against
//!   it only proves the two root-signed statements agree on the claimed hash.
//!   It has no public constructor, so a caller cannot substitute a self-chosen
//!   digest — but it also cannot, and must not, stand in for a session peer.
//!
//! # Validity
//!
//! Both windows are half-open `[not_before, expires)`. The caller supplies
//! trusted UTC microseconds; this module has no clock. The effective grant
//! validity is the intersection of the grant window and the verified policy
//! window. A grant is a long-term authority statement, not a session binding:
//! replay of the same grant is not a failure by itself, because it authorizes a
//! Core and epoch rather than a handshake.
//!
//! # Exact TBS layout
//!
//! All integers are big-endian. There is no optional field, extension slot,
//! padding, or trailing data.
//!
//! ```text
//! offset  len  field
//! 0       1    schema version = 1
//! 1       1    statement type = 3 (EdgeAccessRevokerGrant)
//! 2       1    usage = 3 (RevocationAuthority)
//! 3       1    authority = 1 (NetworkRoot); 2 reserved (runtime root), rejected
//! 4       16   network id
//! 20      1    authorized CoreID, 1..=16
//! 21      8    authorized Core generation, non-zero
//! 29      32   authorized Core hop SPKI SHA-256
//! 61      1    scope = 1 (ALL_EDGES)
//! 62      1    capabilities: 1 RevokeAccess, 2 RevokeIdentity, 4 RevokeSession
//! 63      8    authorization epoch, non-zero
//! 71      32   network policy digest
//! 103     8    not_before (inclusive)
//! 111     8    expires (exclusive)
//! 119     16   authority reference, all zero in version 1
//! ```
//!
//! Signatures cover `SIGNING_DOMAIN || raw_tbs`, where [`SIGNING_DOMAIN`] is
//! `b"BOREAS-V4-EDGE-ACCESS-REVOKER-GRANT\0"`. The domain is distinct from the
//! Core hop, Named Edge hop, management-object, root-authorization and network
//! policy domains, so a signature valid for any of those cannot be replayed
//! here. A future grant version must use a new domain, not reuse this one.
//!
//! # Two verification entry points and the trust tier of each
//!
//! * [`verify_edge_access_revoker_grant`] is the **session** verifier. It takes
//!   a [`VerifiedCoreHopKey`], which exists only after the SHA-256 of a real
//!   chain-verified TLS peer SPKI matched the root-signed hop hash. The scope
//!   it returns therefore binds the grant to the *actual session peer*.
//! * [`verify_offline_current_revoker_grant`] is the **offline metadata**
//!   verifier. It takes a [`RootSignedCoreHop`] — an opaque token proving only
//!   that both NetworkRoot signatures cover the Core hop statement — and needs
//!   no TLS session, so a startup `AuthorityView` can model the current
//!   revoker/grant of every Core named in a manifest *before* any Core-Core
//!   session exists. Its hop hash is a root-signed *claim*, never an observed
//!   peer key. See the trust-tier section below.
//!
//! Both run the same checks in the same order and return the same
//! [`RevokeGrantError`] for the same bytes; they differ only in which hop
//! token supplies the hop hash, and in the type of scope they return.
//!
//! # Trust tiers: offline metadata is not a session peer
//!
//! A [`VerifiedOfflineRevokerGrant`] belongs to a strictly lower trust tier
//! than a [`VerifiedEdgeAccessRevokeScope`]. It states: *"our pinned root
//! signed, for our network, expected Core, generation and policy, a grant and a
//! hop statement that agree with each other on the hop hash, both valid now."*
//! It is the right input for modelling the **offline current authority /
//! revocation metadata** of a Core (which epoch/capabilities a Core is
//! provisioned with, whether its grant has expired, which hop key hash the
//! root says it should present).
//!
//! It is **not** a statement about any connection. Because
//! [`RootSignedCoreHop::hop_spki_sha256`] was never compared to a peer key:
//!
//! * it must **not** be used for TLS admission, HELLO/identity acceptance,
//!   attach, traffic authorization, or any decision that a peer *is* that Core;
//! * it must **not** be used to accept a `RevocationEvent`, a revocation ACK, or
//!   any message from a peer — those require the session tier;
//! * it must not be turned into a pin, a peer SPKI, or a
//!   [`VerifiedCoreHopKey`]; there is deliberately no conversion, and
//!   [`VerifiedOfflineRevokerGrant::binds_core_hop`] accepts only a
//!   [`RootSignedCoreHop`], so it cannot even be compared against a session
//!   token by accident;
//! * it does not show that the Core is unrevoked or that the generation is
//!   current; that is the caller's authority model.
//!
//! When the Core-Core TLS session is later established, the caller must run
//! [`verify_edge_access_revoker_grant`] with the resulting
//! [`VerifiedCoreHopKey`] before any session-tier use. The offline result may
//! be used to *select* which grant bytes to verify, never to *skip* that step.
//!
//! # What remains outside this verifier
//!
//! The revocation path still needs the event verifier (signature, scope, epoch,
//! generation and sequence), the durable commit and fence, and the ACK record.
//! The authorization layer still decides whether the named epoch and generation
//! are current, retired-but-historical, or stale, and whether the Core has been
//! revoked. This module deliberately returns no executable grant and claims no
//! execution.

#![cfg(feature = "openssl-backend")]

use std::fmt;

use crate::{
    MAX_HOME_CORE_ID,
    network_policy::VerifiedNetworkContext,
    root_authorization::NetworkRootPin,
    v4_core_trust::{
        RootSignatureError, RootSignedCoreHop, VerifiedCoreHopKey, verify_root_signatures,
    },
};

pub use crate::v4_core_trust::MAX_TRUSTED_TIME_US;

/// Exact length of the canonical `EdgeAccessRevokerGrant` TBS.
pub const EDGE_ACCESS_REVOKER_GRANT_TBS_LEN: usize = 135;

/// Exact Ed25519 signature length, for sizing configuration material.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Exact ML-DSA-65 signature length, for sizing configuration material.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Domain separator for both NetworkRoot signatures.
///
/// The bytes are `b"BOREAS-V4-EDGE-ACCESS-REVOKER-GRANT\0"`. A future version
/// must use a new domain.
pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-EDGE-ACCESS-REVOKER-GRANT\0";

const SCHEMA_VERSION: u8 = 1;
const STATEMENT_TYPE_EDGE_ACCESS_REVOKER_GRANT: u8 = 3;
const USAGE_REVOCATION_AUTHORITY: u8 = 3;

/// The only signer authority accepted by schema version 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum GrantAuthority {
    /// The grant is signed directly by the independently pinned NetworkRoot.
    NetworkRoot = 1,
}

/// Scope of an `EdgeAccessRevoker` grant.
///
/// Section 8.1 gives every revoker the whole NetworkID: there is no home-Core
/// list and no target-membership requirement. The enum has one variant so a
/// caller cannot express a narrower or a "current Attachment only" scope here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RevokeScope {
    /// Every Edge in the network, regardless of home Core or current Core.
    AllEdges = 1,
}

/// Capability bits of the grant, as defined by section 8.1.
///
/// A grant is non-empty by construction: zero or unknown bits are refused rather
/// than ignored. The type does not decide whether a particular event may use a
/// capability; it only reports what the root authorized.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevokeCapabilities(u8);

impl RevokeCapabilities {
    /// `RevokeAccess`: revoke current/future access up to an epoch.
    pub const REVOKE_ACCESS: Self = Self(1);
    /// `RevokeIdentity`: revoke the long-term identity generation.
    pub const REVOKE_IDENTITY: Self = Self(2);
    /// `RevokeSession`: terminate one session without consuming access.
    pub const REVOKE_SESSION: Self = Self(4);
    /// Every capability defined by version 1.
    pub const ALL: Self = Self(7);

    const KNOWN_BITS: u8 = 7;

    /// Build a capability set from raw bits, refusing zero and unknown bits.
    pub fn from_bits(bits: u8) -> Result<Self, RevokeGrantError> {
        if bits == 0 || bits & !Self::KNOWN_BITS != 0 {
            return Err(RevokeGrantError::InvalidCapabilities);
        }
        Ok(Self(bits))
    }

    /// Raw bits, for layout encoding and configuration mapping.
    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether every capability in `other` is present.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union of two capability sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A decoded v4 `EdgeAccessRevoker` authority grant.
///
/// This is untrusted input. Only [`verify_edge_access_revoker_grant`] returns a
/// [`VerifiedEdgeAccessRevokeScope`]. The fields are public so an offline issuer
/// can build the TBS, but building or encoding a grant grants no trust: the
/// pinned NetworkRoot dual signature is the only trust source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokeGrantStatement {
    /// Network this grant belongs to.
    pub net_id: [u8; 16],
    /// Authorized CoreID in `1..=16`; the home-Core slot, not the u16 NodeID.
    pub core_id: u8,
    /// Authorized Core generation; non-zero.
    pub core_generation: u64,
    /// Signer authority. Version 1 accepts only direct NetworkRoot.
    pub authority: GrantAuthority,
    /// Reserved issuer-authority reference; all zero for direct NetworkRoot.
    pub authority_ref: [u8; 16],
    /// SHA-256 over the exact DER SubjectPublicKeyInfo of the Core hop key.
    pub core_hop_spki_sha256: [u8; 32],
    /// Scope of the grant; only `ALL_EDGES` exists in version 1.
    pub scope: RevokeScope,
    /// Authorized revocation capabilities.
    pub capabilities: RevokeCapabilities,
    /// Authorization epoch; non-zero.
    pub authorization_epoch: u64,
    /// SHA-256 over the exact verified network-policy TBS.
    pub network_policy_digest: [u8; 32],
    /// First instant at which the grant is valid (inclusive).
    pub not_before: u64,
    /// First instant at which the grant is invalid (exclusive).
    pub expires: u64,
}

impl RevokeGrantStatement {
    /// Validate the grant shape without checking any trust input.
    ///
    /// This is not authorization: it only proves the fields are in range and the
    /// fixed-layout invariants hold. Only
    /// [`verify_edge_access_revoker_grant`] returns a verified scope.
    pub fn validate(&self) -> Result<(), RevokeGrantError> {
        if self.net_id == [0; 16] {
            return Err(RevokeGrantError::InvalidGrant);
        }
        if !(1..=MAX_HOME_CORE_ID).contains(&self.core_id) {
            return Err(RevokeGrantError::InvalidCoreId);
        }
        if self.core_generation == 0 {
            return Err(RevokeGrantError::InvalidGeneration);
        }
        if self.authority_ref != [0; 16] {
            return Err(RevokeGrantError::InvalidAuthorityRef);
        }
        if self.core_hop_spki_sha256 == [0; 32] || self.network_policy_digest == [0; 32] {
            return Err(RevokeGrantError::InvalidDigest);
        }
        if self.capabilities.is_empty() {
            return Err(RevokeGrantError::InvalidCapabilities);
        }
        if self.authorization_epoch == 0 {
            return Err(RevokeGrantError::InvalidEpoch);
        }
        if self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > MAX_TRUSTED_TIME_US
        {
            return Err(RevokeGrantError::InvalidValidity);
        }
        Ok(())
    }

    /// Encode the exact canonical TBS.
    ///
    /// The layout is fixed-width, so this is the only encoding. This does not
    /// sign anything; issuance is an offline NetworkRoot operation outside this
    /// module.
    pub fn encode_tbs(&self) -> Result<Vec<u8>, RevokeGrantError> {
        self.validate()?;
        let mut out = Vec::with_capacity(EDGE_ACCESS_REVOKER_GRANT_TBS_LEN);
        out.push(SCHEMA_VERSION);
        out.push(STATEMENT_TYPE_EDGE_ACCESS_REVOKER_GRANT);
        out.push(USAGE_REVOCATION_AUTHORITY);
        out.push(self.authority as u8);
        out.extend_from_slice(&self.net_id);
        out.push(self.core_id);
        out.extend_from_slice(&self.core_generation.to_be_bytes());
        out.extend_from_slice(&self.core_hop_spki_sha256);
        out.push(self.scope as u8);
        out.push(self.capabilities.bits());
        out.extend_from_slice(&self.authorization_epoch.to_be_bytes());
        out.extend_from_slice(&self.network_policy_digest);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&self.authority_ref);
        debug_assert_eq!(out.len(), EDGE_ACCESS_REVOKER_GRANT_TBS_LEN);
        Ok(out)
    }

    /// Parse exactly [`EDGE_ACCESS_REVOKER_GRANT_TBS_LEN`] bytes and validate the
    /// shape.
    ///
    /// There is no compatibility path: wrong length, schema version, statement
    /// type, usage, authority, scope, capability, epoch, or field value fails
    /// closed. The returned grant is still untrusted until
    /// [`verify_edge_access_revoker_grant`] verifies both root signatures and the
    /// external bindings.
    pub fn decode_tbs(raw: &[u8]) -> Result<Self, RevokeGrantError> {
        if raw.len() != EDGE_ACCESS_REVOKER_GRANT_TBS_LEN {
            return Err(RevokeGrantError::InvalidLength);
        }
        if raw[0] != SCHEMA_VERSION {
            return Err(RevokeGrantError::UnsupportedVersion);
        }
        if raw[1] != STATEMENT_TYPE_EDGE_ACCESS_REVOKER_GRANT {
            return Err(RevokeGrantError::WrongStatementType);
        }
        if raw[2] != USAGE_REVOCATION_AUTHORITY {
            return Err(RevokeGrantError::WrongUsage);
        }
        let authority = match raw[3] {
            1 => GrantAuthority::NetworkRoot,
            2 => return Err(RevokeGrantError::RuntimeAuthorityForbidden),
            _ => return Err(RevokeGrantError::UnsupportedAuthority),
        };
        let scope = match raw[61] {
            1 => RevokeScope::AllEdges,
            _ => return Err(RevokeGrantError::InvalidScope),
        };
        let capabilities = RevokeCapabilities::from_bits(raw[62])?;
        let statement = Self {
            net_id: fixed(raw, 4)?,
            core_id: raw[20],
            core_generation: u64::from_be_bytes(fixed(raw, 21)?),
            authority,
            authority_ref: fixed(raw, 119)?,
            core_hop_spki_sha256: fixed(raw, 29)?,
            scope,
            capabilities,
            authorization_epoch: u64::from_be_bytes(fixed(raw, 63)?),
            network_policy_digest: fixed(raw, 71)?,
            not_before: u64::from_be_bytes(fixed(raw, 103)?),
            expires: u64::from_be_bytes(fixed(raw, 111)?),
        };
        statement.validate()?;
        Ok(statement)
    }
}

fn fixed<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N], RevokeGrantError> {
    raw.get(offset..offset + N)
        .ok_or(RevokeGrantError::InvalidLength)?
        .try_into()
        .map_err(|_| RevokeGrantError::InvalidLength)
}

/// Independently expected Core target for a grant.
///
/// The expected values must come from local configuration or a signed
/// directory/`CoreEndpointSet`, never from the Core's own claim or from the
/// grant being verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedRevokerCore {
    core_id: u8,
    core_generation: u64,
}

impl ExpectedRevokerCore {
    /// Build an expected target, rejecting an invalid CoreID or zero generation.
    pub fn new(core_id: u8, core_generation: u64) -> Result<Self, RevokeGrantError> {
        if !(1..=MAX_HOME_CORE_ID).contains(&core_id) || core_generation == 0 {
            return Err(RevokeGrantError::InvalidExpectedCore);
        }
        Ok(Self {
            core_id,
            core_generation,
        })
    }

    /// The expected CoreID.
    pub fn core_id(&self) -> u8 {
        self.core_id
    }

    /// The expected Core generation.
    pub fn core_generation(&self) -> u64 {
        self.core_generation
    }
}

/// A verified `EdgeAccessRevoker` scope.
///
/// Private fields and no public constructor make this token originate only from
/// [`verify_edge_access_revoker_grant`]. It is a *scope*, not an executable
/// grant: it does not sign, persist, revoke, fence, ACK, or claim that any
/// revocation happened. Revocation still requires an authentic
/// `RevocationEvent`, the local commit, the fence and the ACK record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedEdgeAccessRevokeScope {
    net_id: [u8; 16],
    core_id: u8,
    core_generation: u64,
    core_hop_spki_sha256: [u8; 32],
    authorization_epoch: u64,
    capabilities: RevokeCapabilities,
    network_policy_digest: [u8; 32],
    not_before: u64,
    expires: u64,
    root_fingerprint: [u8; 32],
    grant_digest: [u8; 32],
}

impl VerifiedEdgeAccessRevokeScope {
    /// The verified network id.
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// The authorized CoreID.
    pub fn core_id(&self) -> u8 {
        self.core_id
    }

    /// The authorized Core generation.
    pub fn core_generation(&self) -> u64 {
        self.core_generation
    }

    /// SHA-256 of the authorized Core hop SPKI.
    pub fn core_hop_spki_sha256(&self) -> [u8; 32] {
        self.core_hop_spki_sha256
    }

    /// The authorized revocation epoch.
    pub fn authorization_epoch(&self) -> u64 {
        self.authorization_epoch
    }

    /// The authorized capabilities.
    pub fn capabilities(&self) -> RevokeCapabilities {
        self.capabilities
    }

    /// The authorized scope; version 1 has only `ALL_EDGES`.
    pub fn scope(&self) -> RevokeScope {
        RevokeScope::AllEdges
    }

    /// The bound network-policy digest.
    pub fn network_policy_digest(&self) -> [u8; 32] {
        self.network_policy_digest
    }

    /// The grant validity window `[not_before, expires)`.
    pub fn validity(&self) -> (u64, u64) {
        (self.not_before, self.expires)
    }

    /// SHA-256 of the exact root-signed grant TBS, for key-binding statements.
    pub fn grant_digest(&self) -> [u8; 32] {
        self.grant_digest
    }

    /// The independently provisioned root pin fingerprint that signed it.
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }

    /// Whether this scope names the same Core, generation, network and hop key as
    /// an already verified Core hop token.
    ///
    /// This is a comparison helper for a caller that verifies the grant and the
    /// hop at different times; it makes no new trust decision and reads no clock.
    /// It accepts only a session-tier [`VerifiedCoreHopKey`]; a
    /// [`RootSignedCoreHop`] is a different trust tier and is refused by the
    /// type system on purpose.
    pub fn binds_core_hop(&self, hop: &VerifiedCoreHopKey) -> bool {
        hop.net_id() == self.net_id
            && hop.core_id() == self.core_id
            && hop.identity_generation() == self.core_generation
            && hop.hop_spki_sha256() == self.core_hop_spki_sha256
    }

    /// Private constructor shared with the offline verifier's body.
    fn from_fields(fields: VerifiedGrantFields) -> Self {
        Self {
            net_id: fields.net_id,
            core_id: fields.core_id,
            core_generation: fields.core_generation,
            core_hop_spki_sha256: fields.core_hop_spki_sha256,
            authorization_epoch: fields.authorization_epoch,
            capabilities: fields.capabilities,
            network_policy_digest: fields.network_policy_digest,
            not_before: fields.not_before,
            expires: fields.expires,
            root_fingerprint: fields.root_fingerprint,
            grant_digest: fields.grant_digest,
        }
    }
}

/// Inputs to one **session-tier** `EdgeAccessRevoker` grant verification.
///
/// Every reference must outlive the call. The trust inputs are deliberately
/// typed: [`NetworkRootPin`] is the independently provisioned public-key pin,
/// [`VerifiedNetworkContext`] has no public constructor, and
/// [`VerifiedCoreHopKey`] has no public constructor, so a caller cannot
/// substitute a raw key blob, an arbitrary policy digest, or a self-chosen hop
/// digest for any of them. Because a [`VerifiedCoreHopKey`] exists only after a
/// real TLS peer SPKI matched the signed hash, this struct cannot be built
/// before a session exists; for the pre-session, offline-metadata check use
/// [`OfflineRevokerGrantVerification`] instead, whose result is a different,
/// lower trust tier.
#[derive(Debug)]
pub struct RevokeGrantVerification<'a> {
    /// Exact canonical 135-byte grant TBS, as received.
    pub grant: &'a [u8],
    /// Ed25519 signature over `SIGNING_DOMAIN || grant`.
    pub ed25519_signature: &'a [u8],
    /// ML-DSA-65 signature over `SIGNING_DOMAIN || grant`.
    pub mldsa65_signature: &'a [u8],
    /// Independently provisioned NetworkRoot public-key pin.
    pub root: &'a NetworkRootPin,
    /// Network policy verified against the same pin and a trusted `now`.
    pub policy: &'a VerifiedNetworkContext,
    /// Independently expected Core target.
    pub expected_core: ExpectedRevokerCore,
    /// Already verified Core hop key binding for the Core that presented it.
    pub core_hop: &'a VerifiedCoreHopKey,
    /// Trusted UTC microseconds.
    pub now_us: u64,
}

/// The independently-bound values of a hop token that both verifiers compare
/// the grant against.
///
/// This is a private, internal view. It exists so that
/// [`verify_edge_access_revoker_grant`] and [`verify_offline_current_revoker_grant`]
/// run exactly the same comparisons in exactly the same order; it is not a
/// trust input and cannot be constructed outside this module.
struct HopBinding {
    net_id: [u8; 16],
    core_id: u8,
    core_generation: u64,
    hop_spki_sha256: [u8; 32],
    network_policy_digest: [u8; 32],
    /// The hop statement's own validity window, when the tier requires it to be
    /// re-checked at the grant's `now_us`. `None` for the session tier, whose
    /// verifier semantics are unchanged and never had this check.
    validity: Option<(u64, u64)>,
}

impl HopBinding {
    /// The session tier: a key binding whose hash was matched to a real TLS
    /// peer SPKI.
    fn session(hop: &VerifiedCoreHopKey) -> Self {
        Self {
            net_id: hop.net_id(),
            core_id: hop.core_id(),
            core_generation: hop.identity_generation(),
            hop_spki_sha256: hop.hop_spki_sha256(),
            network_policy_digest: hop.network_policy_digest(),
            validity: None,
        }
    }

    /// The offline tier: a root-signed statement whose hash is only a claim.
    /// Its window is re-checked because the token may have been produced at an
    /// earlier `now_us` than the grant check.
    fn root_signed(hop: &RootSignedCoreHop) -> Self {
        Self {
            net_id: hop.net_id(),
            core_id: hop.core_id(),
            core_generation: hop.identity_generation(),
            hop_spki_sha256: hop.hop_spki_sha256(),
            network_policy_digest: hop.network_policy_digest(),
            validity: Some(hop.validity()),
        }
    }
}

/// The verified fields shared by both trust tiers.
struct VerifiedGrantFields {
    net_id: [u8; 16],
    core_id: u8,
    core_generation: u64,
    core_hop_spki_sha256: [u8; 32],
    authorization_epoch: u64,
    capabilities: RevokeCapabilities,
    network_policy_digest: [u8; 32],
    not_before: u64,
    expires: u64,
    root_fingerprint: [u8; 32],
    grant_digest: [u8; 32],
}

/// Shared body of both verifiers. The check order is fixed and identical:
/// exact shape, then the independent network/policy/Core/time bindings, then
/// the hop-token binding, then both root signatures.
#[allow(clippy::too_many_arguments)]
fn verify_grant_against_hop(
    raw_grant: &[u8],
    ed25519_signature: &[u8],
    mldsa65_signature: &[u8],
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    expected_core: ExpectedRevokerCore,
    hop: HopBinding,
    now_us: u64,
) -> Result<VerifiedGrantFields, RevokeGrantError> {
    let grant = RevokeGrantStatement::decode_tbs(raw_grant)?;
    let root_fingerprint = root.fingerprint().map_err(|_| RevokeGrantError::Backend)?;

    if root.net_id() != policy.net_id() || grant.net_id != policy.net_id() {
        return Err(RevokeGrantError::WrongNetwork);
    }
    if root_fingerprint != policy.root_key_fingerprint() {
        return Err(RevokeGrantError::WrongRootFingerprint);
    }
    if grant.network_policy_digest != policy.policy_digest() {
        return Err(RevokeGrantError::WrongPolicyDigest);
    }
    if grant.core_id != expected_core.core_id() {
        return Err(RevokeGrantError::WrongCore);
    }
    if grant.core_generation != expected_core.core_generation() {
        return Err(RevokeGrantError::WrongGeneration);
    }

    // The grant must name the same Core, generation, policy and hop hash as the
    // hop token. For the session tier the hash is an observed peer key; for the
    // offline tier it is a root-signed claim (see the module documentation).
    if hop.net_id != grant.net_id {
        return Err(RevokeGrantError::WrongNetwork);
    }
    if hop.core_id != grant.core_id {
        return Err(RevokeGrantError::WrongCore);
    }
    if hop.core_generation != grant.core_generation {
        return Err(RevokeGrantError::WrongGeneration);
    }
    if hop.network_policy_digest != policy.policy_digest() {
        return Err(RevokeGrantError::WrongPolicyDigest);
    }
    if hop.hop_spki_sha256 != grant.core_hop_spki_sha256 {
        return Err(RevokeGrantError::WrongCoreHopKey);
    }

    if now_us < grant.not_before || now_us >= grant.expires {
        return Err(RevokeGrantError::InvalidValidity);
    }
    let (policy_not_before, policy_expires) = policy.validity();
    if now_us < policy_not_before || now_us >= policy_expires {
        return Err(RevokeGrantError::StalePolicy);
    }
    // Offline tier only: the root-signed hop statement must still be valid at
    // this `now_us`. The session tier leaves this `None` and never reaches it.
    if let Some((hop_not_before, hop_expires)) = hop.validity
        && (now_us < hop_not_before || now_us >= hop_expires)
    {
        return Err(RevokeGrantError::StaleCoreHopStatement);
    }

    verify_root_signatures(
        root,
        SIGNING_DOMAIN,
        raw_grant,
        ed25519_signature,
        mldsa65_signature,
    )?;

    Ok(VerifiedGrantFields {
        net_id: grant.net_id,
        core_id: grant.core_id,
        core_generation: grant.core_generation,
        core_hop_spki_sha256: grant.core_hop_spki_sha256,
        authorization_epoch: grant.authorization_epoch,
        capabilities: grant.capabilities,
        network_policy_digest: grant.network_policy_digest,
        not_before: grant.not_before,
        expires: grant.expires,
        root_fingerprint,
        grant_digest: openssl::sha::sha256(raw_grant),
    })
}

/// Verify one v4 `EdgeAccessRevoker` authority grant against a **session** peer.
///
/// The order is deliberate: exact shape, then the independent
/// network/policy/Core/time bindings, then the Core hop binding, then both root
/// signatures. Only a root-signed grant can reach the returned scope.
///
/// `now_us` is trusted UTC microseconds supplied by the caller. It is not a
/// local monotonic clock and is not clamped.
pub fn verify_edge_access_revoker_grant(
    input: &RevokeGrantVerification<'_>,
) -> Result<VerifiedEdgeAccessRevokeScope, RevokeGrantError> {
    let fields = verify_grant_against_hop(
        input.grant,
        input.ed25519_signature,
        input.mldsa65_signature,
        input.root,
        input.policy,
        input.expected_core,
        HopBinding::session(input.core_hop),
        input.now_us,
    )?;
    Ok(VerifiedEdgeAccessRevokeScope::from_fields(fields))
}

/// An `EdgeAccessRevoker` grant verified against a **root-signed claim**, for
/// offline current-authority / revocation-metadata modelling only.
///
/// Private fields and no public constructor make this token originate only from
/// [`verify_offline_current_revoker_grant`]. It is a *distinct type* from
/// [`VerifiedEdgeAccessRevokeScope`] on purpose: no API that needs a session
/// binding accepts it, and there is no conversion between the two.
///
/// # This is not a session peer
///
/// No TLS peer key took part. The hop hash inside is the value both root
/// signatures *claim* this Core is provisioned with, never an observed key:
///
/// * do **not** use it for TLS admission, HELLO/identity acceptance, attach,
///   traffic authorization, or any decision that a peer *is* this Core;
/// * do **not** use it to accept a `RevocationEvent`, an ACK, or any message
///   from a peer;
/// * do **not** derive a pin or a peer SPKI from its hop hash, and do not
///   treat it as a [`VerifiedCoreHopKey`];
/// * it does not show that the Core is unrevoked or that the generation or
///   epoch is current — that is the caller's authority model.
///
/// It is suited to a startup `AuthorityView` that must know, before any
/// Core-Core session exists, which epoch and capabilities each Core in a
/// manifest is provisioned with and whether its grant is still valid. Once the
/// Core-Core TLS session is established, run
/// [`verify_edge_access_revoker_grant`] with the real [`VerifiedCoreHopKey`]
/// before any session-tier use; this token may select which grant bytes to
/// verify, never replace that step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedOfflineRevokerGrant {
    net_id: [u8; 16],
    core_id: u8,
    core_generation: u64,
    /// The root-signed *claim* of the hop hash; not an observed peer key.
    claimed_core_hop_spki_sha256: [u8; 32],
    authorization_epoch: u64,
    capabilities: RevokeCapabilities,
    network_policy_digest: [u8; 32],
    not_before: u64,
    expires: u64,
    root_fingerprint: [u8; 32],
    grant_digest: [u8; 32],
}

impl VerifiedOfflineRevokerGrant {
    /// The verified network id.
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// The CoreID the grant names, equal to the caller's expected CoreID.
    pub fn core_id(&self) -> u8 {
        self.core_id
    }

    /// The Core generation the grant names, equal to the caller's expected one.
    pub fn core_generation(&self) -> u64 {
        self.core_generation
    }

    /// The hop-SPKI SHA-256 that **both root-signed statements claim**.
    ///
    /// This is a signed claim, not an authenticated peer key hash. It must not
    /// be used as a pin, as a peer SPKI, or for any admission decision.
    pub fn claimed_core_hop_spki_sha256(&self) -> [u8; 32] {
        self.claimed_core_hop_spki_sha256
    }

    /// The authorized revocation epoch the root signed.
    pub fn authorization_epoch(&self) -> u64 {
        self.authorization_epoch
    }

    /// The authorized capabilities the root signed.
    pub fn capabilities(&self) -> RevokeCapabilities {
        self.capabilities
    }

    /// The authorized scope; version 1 has only `ALL_EDGES`.
    pub fn scope(&self) -> RevokeScope {
        RevokeScope::AllEdges
    }

    /// The bound network-policy digest.
    pub fn network_policy_digest(&self) -> [u8; 32] {
        self.network_policy_digest
    }

    /// The grant validity window `[not_before, expires)`.
    pub fn validity(&self) -> (u64, u64) {
        (self.not_before, self.expires)
    }

    /// SHA-256 of the exact root-signed grant TBS, for key-binding statements.
    pub fn grant_digest(&self) -> [u8; 32] {
        self.grant_digest
    }

    /// The independently provisioned root pin fingerprint that signed it.
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }

    /// Whether this grant names the same Core, generation, network and claimed
    /// hop hash as the root-signed hop statement it was verified against, or
    /// another one checked later with the same `now`.
    ///
    /// This accepts only a [`RootSignedCoreHop`]. It is a pure comparison: it
    /// makes no new trust decision, reads no clock, and still proves nothing
    /// about any connection.
    pub fn binds_root_signed_hop(&self, hop: &RootSignedCoreHop) -> bool {
        hop.net_id() == self.net_id
            && hop.core_id() == self.core_id
            && hop.identity_generation() == self.core_generation
            && hop.hop_spki_sha256() == self.claimed_core_hop_spki_sha256
            && hop.network_policy_digest() == self.network_policy_digest
    }

    fn from_fields(fields: VerifiedGrantFields) -> Self {
        Self {
            net_id: fields.net_id,
            core_id: fields.core_id,
            core_generation: fields.core_generation,
            claimed_core_hop_spki_sha256: fields.core_hop_spki_sha256,
            authorization_epoch: fields.authorization_epoch,
            capabilities: fields.capabilities,
            network_policy_digest: fields.network_policy_digest,
            not_before: fields.not_before,
            expires: fields.expires,
            root_fingerprint: fields.root_fingerprint,
            grant_digest: fields.grant_digest,
        }
    }
}

/// Inputs to one **offline** `EdgeAccessRevoker` grant verification.
///
/// This is the TLS-free counterpart of [`RevokeGrantVerification`]: the same
/// grant bytes, signatures, pin, policy, expected Core and trusted time, with
/// [`RootSignedCoreHop`] in place of [`VerifiedCoreHopKey`]. There is
/// deliberately no field for a peer SPKI or a session hop key, so a caller
/// cannot present this verifier's result as session-authenticated, and a
/// [`VerifiedCoreHopKey`] cannot be passed where the offline tier is meant.
///
/// Use it only to model offline current authority / revocation metadata. It is
/// not an admission or HELLO identity check; see
/// [`VerifiedOfflineRevokerGrant`].
#[derive(Debug)]
pub struct OfflineRevokerGrantVerification<'a> {
    /// Exact canonical 135-byte grant TBS, as received.
    pub grant: &'a [u8],
    /// Ed25519 signature over `SIGNING_DOMAIN || grant`.
    pub ed25519_signature: &'a [u8],
    /// ML-DSA-65 signature over `SIGNING_DOMAIN || grant`.
    pub mldsa65_signature: &'a [u8],
    /// Independently provisioned NetworkRoot public-key pin.
    pub root: &'a NetworkRootPin,
    /// Network policy verified against the same pin and a trusted `now`.
    pub policy: &'a VerifiedNetworkContext,
    /// Independently expected Core target.
    pub expected_core: ExpectedRevokerCore,
    /// Root-signed Core hop statement for the expected Core. Its hop hash is a
    /// signed claim, not an observed peer key.
    pub signed_hop: &'a RootSignedCoreHop,
    /// Trusted UTC microseconds.
    pub now_us: u64,
}

/// Verify one v4 `EdgeAccessRevoker` authority grant for **offline metadata**
/// against a root-signed hop claim.
///
/// This is the startup-time counterpart of [`verify_edge_access_revoker_grant`]
/// and exists to break the boot cycle: an `AuthorityView` must check the
/// current revoker/grant of every Core in a manifest *before* any Core-Core
/// TLS session exists, so no [`VerifiedCoreHopKey`] is available yet. It runs
/// exactly the same checks in the same order and returns the same
/// [`RevokeGrantError`] for the same bytes:
///
/// 1. exact canonical grant shape;
/// 2. pin, policy and grant name one network, and the policy was verified
///    against this pin;
/// 3. the grant binds the verified policy digest;
/// 4. the grant names the expected CoreID and generation;
/// 5. the hop token names the same network, Core, generation and policy as the
///    grant, and `grant.core_hop_spki_sha256 == signed_hop.hop_spki_sha256()`;
/// 6. the grant and the policy are valid at the trusted `now_us`;
/// 7. both NetworkRoot signatures verify over `SIGNING_DOMAIN || grant`.
///
/// Step 5 only proves the two root-signed statements *agree* on the claimed
/// hop hash. The result carries **no TLS authentication** and is not a session
/// peer; see [`VerifiedOfflineRevokerGrant`] for what it may and may not be
/// used for. Before any session-tier use, re-verify the grant with
/// [`verify_edge_access_revoker_grant`] and the real [`VerifiedCoreHopKey`].
///
/// `now_us` is trusted UTC microseconds supplied by the caller. It is not a
/// local monotonic clock and is not clamped.
pub fn verify_offline_current_revoker_grant(
    input: &OfflineRevokerGrantVerification<'_>,
) -> Result<VerifiedOfflineRevokerGrant, RevokeGrantError> {
    // The hop token is opaque and has no public constructor, so its network,
    // Core, generation and policy digest were already checked against its own
    // pin and policy when it was produced. They are compared again here so the
    // grant, *this* policy and the hop token all agree even if the caller
    // verified the hop against a different policy or pin.
    let fields = verify_grant_against_hop(
        input.grant,
        input.ed25519_signature,
        input.mldsa65_signature,
        input.root,
        input.policy,
        input.expected_core,
        HopBinding::root_signed(input.signed_hop),
        input.now_us,
    )?;

    // Both root-signed statements must come from the same pinned root. The hop
    // token's fingerprint was fixed when it was produced; if that was a
    // different root, the two statements are not about the same trust domain.
    if input.signed_hop.root_fingerprint() != fields.root_fingerprint {
        return Err(RevokeGrantError::WrongRootFingerprint);
    }

    Ok(VerifiedOfflineRevokerGrant::from_fields(fields))
}

impl From<RootSignatureError> for RevokeGrantError {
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

/// Stable failure classes of the `EdgeAccessRevoker` grant verifier.
///
/// These are local diagnostics. They do not define a wire error frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevokeGrantError {
    /// The grant is not exactly [`EDGE_ACCESS_REVOKER_GRANT_TBS_LEN`] bytes.
    InvalidLength,
    /// A fixed-layout field is zero or otherwise malformed.
    InvalidGrant,
    /// The schema version is not 1.
    UnsupportedVersion,
    /// The statement type is not `EdgeAccessRevokerGrant`.
    WrongStatementType,
    /// The usage is not `RevocationAuthority`.
    WrongUsage,
    /// The authority byte is the reserved runtime/delegated-root form.
    RuntimeAuthorityForbidden,
    /// The authority is not direct NetworkRoot.
    UnsupportedAuthority,
    /// The reserved authority reference is not all zero.
    InvalidAuthorityRef,
    /// The CoreID is outside `1..=16`.
    InvalidCoreId,
    /// The Core generation is zero.
    InvalidGeneration,
    /// A digest field is all zero.
    InvalidDigest,
    /// The scope is not `ALL_EDGES`.
    InvalidScope,
    /// The capability bits are zero or contain an unknown bit.
    InvalidCapabilities,
    /// The authorization epoch is zero.
    InvalidEpoch,
    /// The grant validity window is empty, zero-based, or out of range.
    InvalidValidity,
    /// The caller's expected CoreID or generation is invalid.
    InvalidExpectedCore,
    /// The grant, pin, policy and hop token do not name the same network.
    WrongNetwork,
    /// The policy was verified against a different NetworkRoot pin.
    WrongRootFingerprint,
    /// The grant or hop token is bound to a different network policy.
    WrongPolicyDigest,
    /// The grant or hop token names a different CoreID than expected.
    WrongCore,
    /// The grant or hop token names a different generation than expected.
    WrongGeneration,
    /// The grant's authorized SPKI digest is not the verified Core hop key.
    WrongCoreHopKey,
    /// The verified policy is not valid at the caller's trusted time.
    StalePolicy,
    /// Offline tier only: the root-signed hop statement is not valid at the
    /// caller's trusted time (it may have been verified at an earlier `now`).
    StaleCoreHopStatement,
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

impl fmt::Display for RevokeGrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RevokeGrantError {}

#[cfg(test)]
mod tests;
