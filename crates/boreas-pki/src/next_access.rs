//! Native v4 signed *initial* access authorization verification.
//!
//! This module defines one fixed-layout object family for the first static
//! milestone of the Next (v4) protocol. It is not the canonical CBOR
//! `AccessAuthorization` envelope of `docs/protocol/boreas-next-lifecycle.zh-CN.md`
//! §3.4/§5.1, is not a `DeviceIdentity`, `GroupCredential` or enrollment object,
//! and has no v3 compatibility path.
//!
//! # What a successful verification proves
//!
//! For the exact bytes supplied, a successful [`verify_initial_access`] proves
//! that:
//!
//! 1. the statement is the canonical 113-byte v4 initial-access object with
//!    object type 3 (`AccessAuthorization` in lifecycle §3.3);
//! 2. the independently provisioned [`NetworkRootPin`] signed it with both
//!    Ed25519 and ML-DSA-65 over [`SIGNING_DOMAIN`];
//! 3. it names the same network as the pin and the [`VerifiedNetworkContext`];
//! 4. it is bound to that context's exact policy digest, and both the statement
//!    and the policy are valid at the caller's trusted `now_us`;
//! 5. it names exactly the caller's independently expected Device subject,
//!    access epoch, target Core and target Core generation; and
//! 6. its capability bitmap contains only the Edge capabilities
//!    [`AccessCapabilities::ATTACH`], [`AccessCapabilities::ADDRESS`] and
//!    [`AccessCapabilities::BUSINESS`].
//!
//! The only successful result is the opaque [`VerifiedInitialAccess`] token.
//! Its fields are private and it has no public constructor, so it cannot be
//! fabricated from configuration, a peer claim or a decoded statement.
//!
//! # Exactly what is fixed in version 1
//!
//! * **Initial access only.** `kind = 1` and `access_epoch = 1` are layout
//!   constants. A reauthorization (`kind = 2`, `access_epoch > 1`) has no
//!   decoder and no signing domain in this module; it is a different object
//!   family for a later, separately reviewed profile. An access epoch is never
//!   derived from an identity generation.
//! * **Device subject only.** The subject tag is `1` (Device), followed by the
//!   v4 Device id and identity generation. There is no Group subject, no
//!   `GroupCredential`, no group session and no ENROLL transaction.
//! * **One current target Core.** The object names one `target_core_id`
//!   (`1..=16`) and one non-zero `target_core_generation`. The expected values
//!   come from local configuration or a signed directory, never from the
//!   statement, a locator or `HELLO`.
//! * **No implicit permission.** The object carries no address, prefix,
//!   assignment id, session id, nonce, transport id, static-permit id or lease
//!   id. `ADDRESS` means only "this subject may attempt an address
//!   transaction"; it is not address ownership and does not replace a
//!   `StaticAssignment`, `StaticUsePermit` or `AddressLease`. `ATTACH` is not
//!   an attachment and `BUSINESS` is not an ACL decision.
//! * **No online reauthorization, no runtime signing and no key generation.**
//!   Issuance is an offline NetworkRoot operation implemented outside this
//!   module. There is no I/O, storage, clock read, daemon or config wiring here.
//!
//! # Authority and the lifecycle deviation
//!
//! Lifecycle §5.1 assigns the initial `AccessAuthorization` to the
//! `IdentityAuthority`. No verified `IdentityAuthority` delegation path for a
//! fixed-layout access statement exists in this codebase, so version 1 accepts
//! only a statement signed directly by the independently pinned NetworkRoot
//! (`authority = 1`) with an all-zero reserved authority reference. This is a
//! deliberate narrowing for the first static milestone, not a claim that the
//! lifecycle's delegated issuer is implemented. An `IdentityAuthority`
//! delegation, a reauthorization or a revocation reference requires a new
//! schema version and a new signing domain; it must not be inferred from this
//! one.
//!
//! # Integration contract
//!
//! Both the Edge and the target Core must verify the same initial-access
//! statement, against the same pin and policy, before an `AttachmentGrant` is
//! proposed or co-signed. [`VerifiedInitialAccess::authorizes_attachment`]
//! performs the exact network/device/generation/epoch/target/expiry and
//! `ATTACH` capability comparison that this gate needs. A configured `access_epoch`
//! that is merely parsed from configuration is never permission: the verified
//! token's [`VerifiedInitialAccess::access_epoch`] is the signed value, and an
//! expectation naming any other epoch fails with [`Error::WrongAccessEpoch`].
//!
//! The token deliberately exposes no session binding. `session_id` is derived
//! later from the reviewed inner-channel exporter and the attachment facts
//! (§5.3); this object cannot stand in for that binding.
//!
//! # Exact TBS layout
//!
//! All integers are big-endian. There is no optional field, extension slot,
//! padding or trailing data.
//!
//! ```text
//! offset  len  field
//! 0       1    schema version = 1
//! 1       1    object type = 3 (AccessAuthorization)
//! 2       1    authority = 1 (NetworkRoot, direct)
//! 3       1    kind = 1 (initial)
//! 4       1    subject type = 1 (Device)
//! 5       16   network id, non-zero
//! 21      2    subject Device id, non-zero
//! 23      8    subject identity generation, non-zero
//! 31      8    access epoch, exactly 1
//! 39      1    target CoreID, 1..=16
//! 40      8    target Core generation, non-zero
//! 48      1    capability bitmap, non-zero, subset of ATTACH|ADDRESS|BUSINESS
//! 49      32   network policy digest (SHA-256), non-zero
//! 81      8    not_before (inclusive, non-zero)
//! 89      8    expires (exclusive)
//! 97      16   authority reference, all zero in v1
//! ```
//!
//! Both signatures cover `SIGNING_DOMAIN || raw_tbs`. The domain is
//! `b"BOREAS-V4-INITIAL-ACCESS\0"` and is distinct from the lifecycle CBOR
//! `BOREAS-NEXT-ACCESS\0` namespace, the Core hop, Edge hop, `AttachmentGrant`,
//! `StaticAssignment`, `StaticUsePermit` and root-authorization domains.
//!
//! # Capability alignment
//!
//! The bitmap values match the admission layer's Edge capability bits:
//! `ATTACH = 1<<0`, `ADDRESS = 1<<1`, `BUSINESS = 1<<2`. Bits `1<<3..=1<<6`
//! (`CONTROL`, `REVOKE`, `RELAY`, `ENROLL`) are known to the broader protocol
//! but are forbidden in this object; an unknown high bit is also rejected.
//! Refusal is fail-closed and happens before any signature can make the object
//! acceptable.
//!
//! # CI scope
//!
//! `cargo test -p boreas-pki --features openssl-backend next_access::`.
//! The tests generate ephemeral Ed25519 and ML-DSA-65 keys in-process and need
//! the OpenSSL 3.5+ ML-DSA provider used by the CI `rust-tls` job.
#![cfg(feature = "openssl-backend")]

use std::fmt;

use crate::{
    MAX_HOME_CORE_ID,
    network_policy::VerifiedNetworkContext,
    next_core_trust::{MAX_TRUSTED_TIME_US, RootSignatureError, verify_root_signatures},
    next_static_trust::DeviceSubject,
    root_authorization::NetworkRootPin,
};

/// Exact length of the canonical initial-access TBS.
pub const INITIAL_ACCESS_TBS_LEN: usize = 113;

/// Lifecycle §3.3 object type for `AccessAuthorization`.
pub const OBJECT_TYPE_ACCESS_AUTHORIZATION: u8 = 3;

/// The only access epoch this object family can represent.
pub const INITIAL_ACCESS_EPOCH: u64 = 1;

/// Domain separator for both NetworkRoot signatures.
///
/// The bytes are `b"BOREAS-V4-INITIAL-ACCESS\0"`. This is deliberately not the
/// lifecycle CBOR `BOREAS-NEXT-ACCESS\0` domain and not one of the hop,
/// attachment or static-address domains. A future statement version must use a
/// new domain, not reuse this one.
pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-INITIAL-ACCESS\0";

const SCHEMA_VERSION: u8 = 1;
const AUTHORITY_NETWORK_ROOT: u8 = 1;
const KIND_INITIAL: u8 = 1;
const SUBJECT_DEVICE: u8 = 1;

/// Failure classes. Variants are fieldless and never echo key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The statement is not exactly [`INITIAL_ACCESS_TBS_LEN`] bytes.
    InvalidLength,
    /// The schema version is not 1.
    UnsupportedVersion,
    /// The object type is not `AccessAuthorization` (3).
    WrongObjectType,
    /// The authority is not direct NetworkRoot.
    UnsupportedAuthority,
    /// The authorization kind is not initial (1).
    UnsupportedKind,
    /// The subject is not Device (1).
    UnsupportedSubject,
    /// The network id is all zero.
    InvalidIdentifier,
    /// The subject Device id is zero.
    ZeroDevice,
    /// The subject identity generation is zero.
    ZeroIdentityGeneration,
    /// The access epoch is not [`INITIAL_ACCESS_EPOCH`].
    InvalidAccessEpoch,
    /// The target CoreID is outside `1..=16`.
    InvalidTargetCore,
    /// The target Core generation is zero.
    ZeroTargetGeneration,
    /// The capability bitmap is zero.
    EmptyCapabilities,
    /// The capability bitmap contains a Core, revoke, relay or enrollment bit.
    ForbiddenCapability,
    /// The capability bitmap contains a bit outside the registered set.
    UnknownCapability,
    /// The bound network-policy digest is all zero.
    ZeroPolicyDigest,
    /// The reserved authority reference is not all zero.
    InvalidAuthorityRef,
    /// The validity window is zero-based, empty or out of range.
    InvalidValidity,
    /// The statement, pin and policy do not name the same network.
    WrongNetwork,
    /// The policy was verified against a different NetworkRoot pin.
    WrongRootFingerprint,
    /// The statement is bound to a different network policy.
    WrongPolicyDigest,
    /// The statement names a different Device id than expected.
    WrongDevice,
    /// The statement names a different identity generation than expected.
    WrongIdentityGeneration,
    /// The statement names a different access epoch than expected.
    WrongAccessEpoch,
    /// The statement names a different target Core than expected.
    WrongTargetCore,
    /// The statement names a different target Core generation than expected.
    WrongTargetGeneration,
    /// The statement is not yet valid.
    NotYetValid,
    /// The statement has expired.
    Expired,
    /// The verified network policy is not valid at the caller's trusted time.
    StalePolicy,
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

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

impl From<RootSignatureError> for Error {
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

/// The exact Edge capability bits an initial-access statement may grant.
///
/// Values align with the admission layer: `ATTACH = 1<<0`,
/// `ADDRESS = 1<<1`, `BUSINESS = 1<<2`. The type cannot represent a Core,
/// revoke, relay, enrollment or unknown capability: [`Self::from_bits`] refuses
/// those, and the signed object's decoder refuses them even if a root signature
/// is valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessCapabilities(u8);

impl AccessCapabilities {
    /// Edge attach/renew.
    pub const ATTACH: Self = Self(1 << 0);
    /// An address transaction attempt; not address ownership.
    pub const ADDRESS: Self = Self(1 << 1);
    /// Edge business traffic; not an ACL decision.
    pub const BUSINESS: Self = Self(1 << 2);
    /// Every capability this object family may grant.
    pub const EDGE_ALLOWED: Self = Self(0b111);

    /// All protocol-known bits, including the forbidden Core/revoke/enroll bits.
    const KNOWN: u8 = 0b111_1111;

    /// Build a capability set from an object or admission bitmap.
    ///
    /// Zero is refused because an initial access with no usable capability is
    /// not an authorization. Known but non-Edge bits are
    /// [`Error::ForbiddenCapability`]; bits outside the registered seven are
    /// [`Error::UnknownCapability`].
    pub fn from_bits(bits: u8) -> Result<Self, Error> {
        if bits == 0 {
            return Err(Error::EmptyCapabilities);
        }
        if bits & !Self::KNOWN != 0 {
            return Err(Error::UnknownCapability);
        }
        if bits & !Self::EDGE_ALLOWED.0 != 0 {
            return Err(Error::ForbiddenCapability);
        }
        Ok(Self(bits))
    }

    /// Raw bitmap.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether every capability in `other` is present.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether no bit is set outside `other`.
    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }
}

/// A decoded v4 initial-access statement.
///
/// This is untrusted input. Only [`verify_initial_access`] returns a
/// [`VerifiedInitialAccess`]. The fields are public so an offline issuer can
/// build the TBS, but encoding a statement grants no trust: the pinned
/// NetworkRoot dual signature is the only trust source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialAccessStatement {
    /// Network this authorization belongs to.
    pub net_id: [u8; 16],
    /// The authorized Device subject.
    pub device: DeviceSubject,
    /// The first and only initial access epoch represented by version 1.
    pub access_epoch: u64,
    /// The one current target CoreID.
    pub target_core_id: u8,
    /// The target Core generation the authorization was issued for.
    pub target_core_generation: u64,
    /// Explicitly allowed Edge capabilities.
    pub capabilities: AccessCapabilities,
    /// SHA-256 over the exact verified network-policy TBS.
    pub network_policy_digest: [u8; 32],
    /// First instant at which the statement is valid (inclusive).
    pub not_before: u64,
    /// First instant at which the statement is invalid (exclusive).
    pub expires: u64,
}

impl InitialAccessStatement {
    /// Validate the fixed-layout field ranges without checking any trust input.
    ///
    /// This is not authorization: it only proves the fields are in range and
    /// the fixed-layout invariants hold. Only [`verify_initial_access`] returns
    /// a [`VerifiedInitialAccess`].
    pub fn validate(&self) -> Result<(), Error> {
        if self.net_id == [0; 16] {
            return Err(Error::InvalidIdentifier);
        }
        if self.device.device_id == 0 {
            return Err(Error::ZeroDevice);
        }
        if self.device.identity_generation == 0 {
            return Err(Error::ZeroIdentityGeneration);
        }
        if self.access_epoch != INITIAL_ACCESS_EPOCH {
            return Err(Error::InvalidAccessEpoch);
        }
        if !(1..=MAX_HOME_CORE_ID).contains(&self.target_core_id) {
            return Err(Error::InvalidTargetCore);
        }
        if self.target_core_generation == 0 {
            return Err(Error::ZeroTargetGeneration);
        }
        if self.capabilities.bits() == 0 {
            return Err(Error::EmptyCapabilities);
        }
        if !self
            .capabilities
            .is_subset_of(AccessCapabilities::EDGE_ALLOWED)
        {
            return Err(Error::ForbiddenCapability);
        }
        if self.network_policy_digest == [0; 32] {
            return Err(Error::ZeroPolicyDigest);
        }
        if self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > MAX_TRUSTED_TIME_US
        {
            return Err(Error::InvalidValidity);
        }
        Ok(())
    }

    /// Encode the exact canonical TBS. This does not sign.
    pub fn encode_tbs(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = Vec::with_capacity(INITIAL_ACCESS_TBS_LEN);
        out.push(SCHEMA_VERSION);
        out.push(OBJECT_TYPE_ACCESS_AUTHORIZATION);
        out.push(AUTHORITY_NETWORK_ROOT);
        out.push(KIND_INITIAL);
        out.push(SUBJECT_DEVICE);
        out.extend_from_slice(&self.net_id);
        out.extend_from_slice(&self.device.device_id.to_be_bytes());
        out.extend_from_slice(&self.device.identity_generation.to_be_bytes());
        out.extend_from_slice(&self.access_epoch.to_be_bytes());
        out.push(self.target_core_id);
        out.extend_from_slice(&self.target_core_generation.to_be_bytes());
        out.push(self.capabilities.bits());
        out.extend_from_slice(&self.network_policy_digest);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&[0; 16]);
        debug_assert_eq!(out.len(), INITIAL_ACCESS_TBS_LEN);
        Ok(out)
    }

    /// Parse exactly [`INITIAL_ACCESS_TBS_LEN`] bytes and validate the shape.
    ///
    /// There is no compatibility path: a wrong length, schema version, object
    /// type, authority, kind, subject type, capability or field value fails
    /// closed. The returned statement is still untrusted until
    /// [`verify_initial_access`] verifies both root signatures and the external
    /// bindings.
    pub fn decode_tbs(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != INITIAL_ACCESS_TBS_LEN {
            return Err(Error::InvalidLength);
        }
        if raw[0] != SCHEMA_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if raw[1] != OBJECT_TYPE_ACCESS_AUTHORIZATION {
            return Err(Error::WrongObjectType);
        }
        if raw[2] != AUTHORITY_NETWORK_ROOT {
            return Err(Error::UnsupportedAuthority);
        }
        if raw[3] != KIND_INITIAL {
            return Err(Error::UnsupportedKind);
        }
        if raw[4] != SUBJECT_DEVICE {
            return Err(Error::UnsupportedSubject);
        }
        if fixed::<16>(raw, 97)? != [0; 16] {
            return Err(Error::InvalidAuthorityRef);
        }
        let statement = Self {
            net_id: fixed(raw, 5)?,
            device: DeviceSubject {
                device_id: u16::from_be_bytes(fixed(raw, 21)?),
                identity_generation: u64::from_be_bytes(fixed(raw, 23)?),
            },
            access_epoch: u64::from_be_bytes(fixed(raw, 31)?),
            target_core_id: raw[39],
            target_core_generation: u64::from_be_bytes(fixed(raw, 40)?),
            capabilities: AccessCapabilities::from_bits(raw[48])?,
            network_policy_digest: fixed(raw, 49)?,
            not_before: u64::from_be_bytes(fixed(raw, 81)?),
            expires: u64::from_be_bytes(fixed(raw, 89)?),
        };
        statement.validate()?;
        Ok(statement)
    }
}

fn fixed<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N], Error> {
    raw.get(offset..offset + N)
        .ok_or(Error::InvalidLength)?
        .try_into()
        .map_err(|_| Error::InvalidLength)
}

/// Independently expected initial-access bindings.
///
/// Every value must come from local configuration or a signed directory, never
/// from the statement being verified, a locator, `HELLO`, DNS or the peer's own
/// claim. `access_epoch` is compared exactly so a configured epoch can never be
/// treated as a signed permission: only an object carrying
/// [`INITIAL_ACCESS_EPOCH`] can verify at all, and any other configured value
/// fails with [`Error::WrongAccessEpoch`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedInitialAccess {
    /// Expected network id.
    pub net_id: [u8; 16],
    /// Expected Device id.
    pub device_id: u16,
    /// Expected identity generation.
    pub identity_generation: u64,
    /// Expected access epoch; only [`INITIAL_ACCESS_EPOCH`] can verify.
    pub access_epoch: u64,
    /// Expected target CoreID.
    pub target_core_id: u8,
    /// Expected target Core generation.
    pub target_core_generation: u64,
}

/// Inputs to one initial-access verification.
///
/// Every reference must outlive the call. The trust inputs are deliberately
/// typed: [`NetworkRootPin`] is the independently provisioned public-key pin,
/// and [`VerifiedNetworkContext`] has no public constructor.
#[derive(Debug)]
pub struct InitialAccessVerification<'a> {
    /// Exact canonical 113-byte statement TBS, as received.
    pub statement: &'a [u8],
    /// Ed25519 signature over `SIGNING_DOMAIN || statement`.
    pub ed25519_signature: &'a [u8],
    /// ML-DSA-65 signature over `SIGNING_DOMAIN || statement`.
    pub mldsa65_signature: &'a [u8],
    /// Independently provisioned NetworkRoot public-key pin.
    pub root: &'a NetworkRootPin,
    /// Network policy verified against the same pin and a trusted `now`.
    pub policy: &'a VerifiedNetworkContext,
    /// Independently expected subject, epoch and target.
    pub expected: ExpectedInitialAccess,
    /// Trusted UTC microseconds at the point of authorization.
    pub now_us: u64,
}

/// A verified v4 initial access authorization.
///
/// Private fields and no public constructor make this token originate only from
/// [`verify_initial_access`]. It proves the root-signed initial-access fields
/// and their network/policy/time bindings. It is not an address, session,
/// attachment, permit or traffic authorization, and it does not replace the
/// separate revocation and current-generation admission checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedInitialAccess {
    net_id: [u8; 16],
    device: DeviceSubject,
    access_epoch: u64,
    capabilities: AccessCapabilities,
    target_core_id: u8,
    target_core_generation: u64,
    validity: (u64, u64),
    network_policy_digest: [u8; 32],
    root_fingerprint: [u8; 32],
}

impl VerifiedInitialAccess {
    /// The verified network id.
    #[must_use]
    pub const fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// The verified Device subject.
    #[must_use]
    pub const fn device(&self) -> DeviceSubject {
        self.device
    }

    /// The verified Device id.
    #[must_use]
    pub const fn device_id(&self) -> u16 {
        self.device.device_id
    }

    /// The verified identity generation.
    #[must_use]
    pub const fn identity_generation(&self) -> u64 {
        self.device.identity_generation
    }

    /// The §5.3 SHA-256 subject hash for this Device subject.
    #[must_use]
    pub fn subject_hash(&self) -> [u8; 32] {
        self.device.hash()
    }

    /// The verified initial access epoch (always [`INITIAL_ACCESS_EPOCH`]).
    #[must_use]
    pub const fn access_epoch(&self) -> u64 {
        self.access_epoch
    }

    /// Alias for [`Self::access_epoch`], matching the admission layer's auth
    /// epoch terminology. It is the signed access epoch, never a local counter.
    #[must_use]
    pub const fn auth_epoch(&self) -> u64 {
        self.access_epoch
    }

    /// The root-authorized capabilities.
    #[must_use]
    pub const fn capabilities(&self) -> AccessCapabilities {
        self.capabilities
    }

    /// Whether the signed capability bitmap contains `capability`.
    #[must_use]
    pub const fn grants(&self, capability: AccessCapabilities) -> bool {
        self.capabilities.contains(capability)
    }

    /// The verified target CoreID.
    #[must_use]
    pub const fn target_core_id(&self) -> u8 {
        self.target_core_id
    }

    /// The verified target Core generation.
    #[must_use]
    pub const fn target_core_generation(&self) -> u64 {
        self.target_core_generation
    }

    /// The statement validity window `[not_before, expires)`.
    #[must_use]
    pub const fn validity(&self) -> (u64, u64) {
        self.validity
    }

    /// The exclusive expiry instant.
    #[must_use]
    pub const fn expires(&self) -> u64 {
        self.validity.1
    }

    /// The bound network-policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> [u8; 32] {
        self.network_policy_digest
    }

    /// The independently provisioned root pin fingerprint that signed it.
    #[must_use]
    pub const fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }

    /// Whether the signed validity window contains `now_us`.
    #[must_use]
    pub const fn is_valid_at(&self, now_us: u64) -> bool {
        now_us >= self.validity.0 && now_us < self.validity.1
    }

    /// Exact gate the attachment issuer must pass before proposing or co-signing.
    ///
    /// Returns true only when this token is still time-valid, contains the
    /// `ATTACH` capability, and names exactly the attachment's network, Device
    /// subject, identity generation, access epoch, target Core and target
    /// generation. It does not create or sign an `AttachmentGrant`; it only
    /// decides whether this initial access covers the proposed attachment facts.
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "each field is an independent signed binding")]
    pub fn authorizes_attachment(
        &self,
        now_us: u64,
        net_id: [u8; 16],
        device_id: u16,
        identity_generation: u64,
        access_epoch: u64,
        target_core_id: u8,
        target_core_generation: u64,
    ) -> bool {
        self.is_valid_at(now_us)
            && self.grants(AccessCapabilities::ATTACH)
            && self.net_id == net_id
            && self.device.device_id == device_id
            && self.device.identity_generation == identity_generation
            && self.access_epoch == access_epoch
            && self.target_core_id == target_core_id
            && self.target_core_generation == target_core_generation
    }
}

/// Verify one v4 initial access authorization.
///
/// The order is deliberate: exact fixed shape, independently expected
/// subject/epoch/target, pin/policy/network binding, statement and policy
/// validity, then both root signatures. Only successful verification returns a
/// [`VerifiedInitialAccess`].
///
/// `now_us` is trusted UTC microseconds supplied by the caller. It is not a
/// local monotonic clock and is not clamped.
pub fn verify_initial_access(
    input: &InitialAccessVerification<'_>,
) -> Result<VerifiedInitialAccess, Error> {
    let statement = InitialAccessStatement::decode_tbs(input.statement)?;
    let expected = input.expected;

    if statement.net_id != expected.net_id {
        return Err(Error::WrongNetwork);
    }
    if statement.device.device_id != expected.device_id {
        return Err(Error::WrongDevice);
    }
    if statement.device.identity_generation != expected.identity_generation {
        return Err(Error::WrongIdentityGeneration);
    }
    if statement.access_epoch != expected.access_epoch {
        return Err(Error::WrongAccessEpoch);
    }
    if statement.target_core_id != expected.target_core_id {
        return Err(Error::WrongTargetCore);
    }
    if statement.target_core_generation != expected.target_core_generation {
        return Err(Error::WrongTargetGeneration);
    }

    if input.root.net_id() != input.policy.net_id() || statement.net_id != input.policy.net_id() {
        return Err(Error::WrongNetwork);
    }
    let root_fingerprint = input.root.fingerprint().map_err(|_| Error::Backend)?;
    if root_fingerprint != input.policy.root_key_fingerprint() {
        return Err(Error::WrongRootFingerprint);
    }
    if statement.network_policy_digest != input.policy.policy_digest() {
        return Err(Error::WrongPolicyDigest);
    }

    if input.now_us < statement.not_before {
        return Err(Error::NotYetValid);
    }
    if input.now_us >= statement.expires {
        return Err(Error::Expired);
    }
    let (policy_not_before, policy_expires) = input.policy.validity();
    if input.now_us < policy_not_before || input.now_us >= policy_expires {
        return Err(Error::StalePolicy);
    }

    verify_root_signatures(
        input.root,
        SIGNING_DOMAIN,
        input.statement,
        input.ed25519_signature,
        input.mldsa65_signature,
    )?;

    Ok(VerifiedInitialAccess {
        net_id: statement.net_id,
        device: statement.device,
        access_epoch: statement.access_epoch,
        capabilities: statement.capabilities,
        target_core_id: statement.target_core_id,
        target_core_generation: statement.target_core_generation,
        validity: (statement.not_before, statement.expires),
        network_policy_digest: statement.network_policy_digest,
        root_fingerprint,
    })
}

#[cfg(test)]
mod tests;
