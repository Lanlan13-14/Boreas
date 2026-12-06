//! Production verifier for the Boreas Next (v4) signed `StaticAssignment`.
//!
//! This module is the verifier half of the static-address assignment. It does not
//! issue, sign, generate keys, read files, open sockets, or call a CLI. Static
//! assignments are an offline `NetworkRoot` operation; an authentic v4 deployment
//! must not put the NetworkRoot signing keys on an online Core or Edge.
//!
//! The object is a new fixed 117-byte layout. It is not a
//! `boreas_proto::objects` payload, not the CBOR lifecycle envelope of
//! `docs/protocol/boreas-next-lifecycle.zh-CN.md` §3.4, and not a v3
//! `AttachmentLease`. There is no v3 or old-v4 decoder and no compatibility
//! fallback: a wrong length, schema version, object type, authority, or field
//! value fails closed.
//!
//! # What a successful verification proves
//!
//! For the exact bytes supplied, a successful verification proves that:
//!
//! 1. the object is a canonical v4 `StaticAssignment` with the fixed field
//!    layout documented below;
//! 2. the independently provisioned [`NetworkRootPin`] signed it with both
//!    Ed25519 and ML-DSA-65 over the domain-separated message;
//! 3. it names the same network as the pin and the verified network policy;
//! 4. it is bound to the exact [`VerifiedNetworkContext::policy_digest`] that
//!    the caller independently verified against the same pin;
//! 5. the assigned IPv4 address is inside that policy's overlay /16;
//! 6. it matches the independently expected Device subject and/or anchor when
//!    the caller supplies an expectation; and
//! 7. both the assignment window and the policy window contain the caller's
//!    trusted UTC `now_us`.
//!
//! It does **not** prove that the assignment is the latest epoch, that the
//! subject identity is current or not revoked, that the anchor Core generation
//! is still current, that a previous assignment was fenced, or that the address
//! is unused. Those are separate admission checks (§6.3, §8.3, §8.7). It does
//! not issue a `StaticUsePermit`, does not own an address, and does not
//! authorize traffic.
//!
//! # Trust inputs
//!
//! * [`NetworkRootPin`] is independently provisioned public key material. It is
//!   never read from the object, a peer, a locator, or a TLS callback.
//! * [`VerifiedNetworkContext`] is a runtime-safe token produced only by
//!   verifying a NetworkPolicy against the same pin. The object's policy digest
//!   must equal this token's digest, and both windows must contain `now_us`.
//! * [`ExpectedStaticAssignment`] is optional but recommended: independently
//!   configured subject and/or anchor. The object cannot choose its own target.
//! * [`MAX_TRUSTED_TIME_US`] bounds accepted signed times well below `u64::MAX`,
//!   so every validity comparison stays exact.
//!
//! `now_us` is trusted UTC microseconds supplied by the caller at the point of
//! authorization. This module has no clock, never calls `SystemTime`, and never
//! derives liveness from a local timer.
//!
//! # Authority and offline issuance
//!
//! Version 1 accepts only [`StaticAssignmentAuthority::NetworkRoot`]: the object
//! is signed directly by the pinned NetworkRoot. No `AddressAuthority`
//! delegation is implemented, because no verified delegation semantics exist in
//! this codebase; inventing one here would be an unverified trust expansion. An
//! unknown authority value is rejected, not reinterpreted. Delegated issuance
//! therefore requires a new schema version and a new signing domain.
//!
//! # Deterministic identity
//!
//! `assignment_id` is carried in the signed object; this module does not derive
//! it. Two digests are derived deterministically and exposed:
//!
//! * `object_hash` = SHA-256 over the exact 117 TBS bytes. This is the object
//!   identity used for correlation and future `previous_assignment_hash` chains;
//!   it is never inside the TBS, so there is no self-reference.
//! * `subject_hash` = SHA-256 over the 11 canonical subject bytes required by
//!   §5.3: `tag(1=Device) || u16be(device_id) || u64be(identity_generation)`.
//!   This is the same opaque `StaticAssignment.subject` value the ledger
//!   compares.
//!
//! # Exact TBS layout
//!
//! All integers are big-endian. There is no optional field, extension slot,
//! padding, or trailing data.
//!
//! ```text
//! offset  len  field
//! 0       1    schema version = 1
//! 1       1    object type = 6 (StaticAssignment)
//! 2       1    authority = 1 (NetworkRoot)
//! 3       16   net_id, non-zero
//! 19      16   assignment_id, non-zero
//! 35      4    IPv4 address
//! 39      1    prefix_len = 32
//! 40      2    subject device_id, non-zero
//! 42      8    subject identity_generation, non-zero
//! 50      8    assignment_epoch, non-zero
//! 58      1    anchor_core, 1..=16
//! 59      8    anchor_generation, non-zero
//! 67      2    max_instances = 1
//! 69      32   network policy digest (SHA-256), non-zero
//! 101     8    not_before (inclusive, non-zero)
//! 109     8    expires (exclusive)
//! ```
//!
//! Signatures cover `SIGNING_DOMAIN || raw_tbs`, where [`SIGNING_DOMAIN`] is
//! `b"BOREAS-V4-STATIC-ASSIGNMENT\0"`. The domain is distinct from the
//! management-object, root-authorization, Core-hop, and Edge-hop domains, so no
//! statement of another family can be replayed here. A future version must use
//! a new domain, not reuse this one.
//!
//! The lifecycle document registers a CBOR `StaticAssignment` under the
//! `BOREAS-NEXT-ADDRESS\0` domain. That encoding family is not implemented here.
//! This fixed-layout statement deliberately uses its own domain so that a future
//! CBOR object can never be confused with, or silently accepted as, this one.
//!
//! # What remains outside this verifier
//!
//! The caller still needs: the current assignment epoch and re-anchor fencing
//! proof (§6.3 S-3), current identity/access/attachment state, revocation and
//! status checks, a trusted source for `now_us`, durable storage, and the
//! `StaticUsePermit` issuance and runtime ownership machine. This module only
//! converts a verified statement into a ledger-ready
//! [`crate::next_static::StaticAssignment`].
//!
//! # CI scope
//!
//! `cargo test -p boreas-pki --features openssl-backend next_static_trust::`.
//! The tests generate ephemeral Ed25519 and ML-DSA-65 keys in-process and need
//! the OpenSSL 3.5+ ML-DSA provider used by the CI `rust-tls` job.
#![cfg(feature = "openssl-backend")]

use std::fmt;

use crate::{
    MAX_HOME_CORE_ID,
    network_policy::VerifiedNetworkContext,
    next_core_trust::{RootSignatureError, verify_root_signatures},
    next_static::{StaticAssignment as LedgerAssignment, V4Address},
    root_authorization::NetworkRootPin,
};

pub use crate::next_core_trust::MAX_TRUSTED_TIME_US;

/// Exact length of the canonical `StaticAssignment` TBS.
pub const STATIC_ASSIGNMENT_TBS_LEN: usize = 117;

/// Domain separator for both NetworkRoot signatures.
///
/// The bytes are `b"BOREAS-V4-STATIC-ASSIGNMENT\0"`. A future version must use
/// a different domain.
pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-STATIC-ASSIGNMENT\0";

const SCHEMA_VERSION: u8 = 1;
const OBJECT_TYPE_STATIC_ASSIGNMENT: u8 = 6;
const PREFIX_LEN_HOST: u8 = 32;
const DEVICE_SUBJECT_TAG: u8 = 1;

/// The signer authority accepted by schema version 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum StaticAssignmentAuthority {
    /// The object is signed directly by the independently pinned NetworkRoot.
    NetworkRoot = 1,
}

/// The verified Device subject of a static assignment.
///
/// `device_id` is the v4 Device id, not a Core id. `identity_generation` is the
/// long-term identity generation that the assignment is bound to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceSubject {
    pub device_id: u16,
    pub identity_generation: u64,
}

impl DeviceSubject {
    /// The 11 canonical subject bytes: `tag(1=Device) || u16be(id) || u64be(gen)`.
    pub fn canonical_bytes(&self) -> [u8; 11] {
        let mut out = [0u8; 11];
        out[0] = DEVICE_SUBJECT_TAG;
        out[1..3].copy_from_slice(&self.device_id.to_be_bytes());
        out[3..11].copy_from_slice(&self.identity_generation.to_be_bytes());
        out
    }

    /// SHA-256 of [`Self::canonical_bytes`], the §5.3 subject hash.
    pub fn hash(&self) -> [u8; 32] {
        openssl::sha::sha256(&self.canonical_bytes())
    }
}

/// The anchor Core of a static assignment: the only Core allowed to issue a
/// `StaticUsePermit` for the assigned address (§6.3 S-1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Anchor {
    pub core_id: u8,
    pub generation: u64,
}

/// A decoded v4 `StaticAssignment`.
///
/// This is untrusted input. Only [`verify_static_assignment`] returns a
/// [`VerifiedStaticAssignment`]. The fields are public so an offline issuer can
/// build the TBS, but encoding an object grants no trust: the NetworkRoot
/// signature is the only trust source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticAssignmentStatement {
    /// Network this assignment belongs to.
    pub net_id: [u8; 16],
    /// Authority-assigned assignment identifier; non-zero.
    pub assignment_id: [u8; 16],
    /// Assigned IPv4 address.
    pub address: [u8; 4],
    /// Interface prefix length; exactly 32 in v1.
    pub prefix_len: u8,
    /// Verified Device subject.
    pub subject: DeviceSubject,
    /// Assignment revision; non-zero.
    pub assignment_epoch: u64,
    /// The only Core that may issue a permit for this address.
    pub anchor: Anchor,
    /// Only `1` is representable; a shared-IP multi-instance group is refused.
    pub max_instances: u16,
    /// Signer authority. Version 1 accepts only direct NetworkRoot.
    pub authority: StaticAssignmentAuthority,
    /// SHA-256 over the exact verified network-policy TBS.
    pub network_policy_digest: [u8; 32],
    /// First instant at which the assignment is valid (inclusive).
    pub not_before: u64,
    /// First instant at which the assignment is invalid (exclusive).
    pub expires: u64,
}

impl StaticAssignmentStatement {
    /// Validate the fixed-layout field ranges without checking any trust input.
    ///
    /// This is not authorization: it only proves the fields are in range and the
    /// fixed-layout invariants hold. Only [`verify_static_assignment`] returns a
    /// [`VerifiedStaticAssignment`].
    pub fn validate(&self) -> Result<(), StaticTrustError> {
        if self.net_id == [0u8; 16] {
            return Err(StaticTrustError::InvalidStatement);
        }
        if self.assignment_id == [0u8; 16] {
            return Err(StaticTrustError::InvalidAssignmentId);
        }
        if !is_usable_unicast(self.address) {
            return Err(StaticTrustError::InvalidAddress);
        }
        if self.prefix_len != PREFIX_LEN_HOST {
            return Err(StaticTrustError::InvalidPrefix);
        }
        if self.subject.device_id == 0 {
            return Err(StaticTrustError::InvalidDeviceId);
        }
        if self.subject.identity_generation == 0 {
            return Err(StaticTrustError::InvalidGeneration);
        }
        if self.assignment_epoch == 0 {
            return Err(StaticTrustError::InvalidEpoch);
        }
        if !(1..=MAX_HOME_CORE_ID).contains(&self.anchor.core_id) {
            return Err(StaticTrustError::InvalidAnchorCore);
        }
        if self.anchor.generation == 0 {
            return Err(StaticTrustError::InvalidAnchorGeneration);
        }
        if self.max_instances != 1 {
            return Err(StaticTrustError::InvalidMaxInstances);
        }
        if self.network_policy_digest == [0u8; 32] {
            return Err(StaticTrustError::InvalidDigest);
        }
        if self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > MAX_TRUSTED_TIME_US
        {
            return Err(StaticTrustError::InvalidValidity);
        }
        Ok(())
    }

    /// Encode the exact canonical TBS.
    ///
    /// The layout is fixed-width, so this is the only encoding. This does not
    /// sign anything; issuance is an offline NetworkRoot operation outside this
    /// module.
    pub fn encode_tbs(&self) -> Result<Vec<u8>, StaticTrustError> {
        self.validate()?;
        Ok(self.encode_raw())
    }

    /// Parse exactly [`STATIC_ASSIGNMENT_TBS_LEN`] bytes and validate the shape.
    ///
    /// There is no compatibility path: wrong length, schema version, object
    /// type, authority, or field value fails closed. The returned statement is
    /// still untrusted until [`verify_static_assignment`] verifies both root
    /// signatures and the external bindings.
    pub fn decode_tbs(raw: &[u8]) -> Result<Self, StaticTrustError> {
        if raw.len() != STATIC_ASSIGNMENT_TBS_LEN {
            return Err(StaticTrustError::InvalidLength);
        }
        if raw[0] != SCHEMA_VERSION {
            return Err(StaticTrustError::UnsupportedVersion);
        }
        if raw[1] != OBJECT_TYPE_STATIC_ASSIGNMENT {
            return Err(StaticTrustError::WrongObjectType);
        }
        let authority = match raw[2] {
            1 => StaticAssignmentAuthority::NetworkRoot,
            _ => return Err(StaticTrustError::UnsupportedAuthority),
        };
        let statement = Self {
            net_id: fixed(raw, 3)?,
            assignment_id: fixed(raw, 19)?,
            address: fixed(raw, 35)?,
            prefix_len: raw[39],
            subject: DeviceSubject {
                device_id: u16::from_be_bytes(fixed(raw, 40)?),
                identity_generation: u64::from_be_bytes(fixed(raw, 42)?),
            },
            assignment_epoch: u64::from_be_bytes(fixed(raw, 50)?),
            anchor: Anchor {
                core_id: raw[58],
                generation: u64::from_be_bytes(fixed(raw, 59)?),
            },
            max_instances: u16::from_be_bytes(fixed(raw, 67)?),
            network_policy_digest: fixed(raw, 69)?,
            not_before: u64::from_be_bytes(fixed(raw, 101)?),
            expires: u64::from_be_bytes(fixed(raw, 109)?),
            authority,
        };
        statement.validate()?;
        Ok(statement)
    }

    fn encode_raw(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATIC_ASSIGNMENT_TBS_LEN);
        out.push(SCHEMA_VERSION);
        out.push(OBJECT_TYPE_STATIC_ASSIGNMENT);
        out.push(self.authority as u8);
        out.extend_from_slice(&self.net_id);
        out.extend_from_slice(&self.assignment_id);
        out.extend_from_slice(&self.address);
        out.push(self.prefix_len);
        out.extend_from_slice(&self.subject.device_id.to_be_bytes());
        out.extend_from_slice(&self.subject.identity_generation.to_be_bytes());
        out.extend_from_slice(&self.assignment_epoch.to_be_bytes());
        out.push(self.anchor.core_id);
        out.extend_from_slice(&self.anchor.generation.to_be_bytes());
        out.extend_from_slice(&self.max_instances.to_be_bytes());
        out.extend_from_slice(&self.network_policy_digest);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        debug_assert_eq!(out.len(), STATIC_ASSIGNMENT_TBS_LEN);
        out
    }
}

fn fixed<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N], StaticTrustError> {
    raw.get(offset..offset + N)
        .ok_or(StaticTrustError::InvalidLength)?
        .try_into()
        .map_err(|_| StaticTrustError::InvalidLength)
}

/// Decidable address sanity gate, identical to the ledger's acceptance gate.
///
/// It says nothing about network policy or reservations; the overlay membership
/// check is separate.
fn is_usable_unicast(address: [u8; 4]) -> bool {
    let first = address[0];
    first != 0 && first != 127 && first < 224
}

/// Independently expected static-assignment subject and/or anchor.
///
/// Both parts are optional: a caller that only knows the subject, or only knows
/// the anchor, still gets an exact comparison for that part. The values must come
/// from local configuration or a signed directory, never from the object itself.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExpectedStaticAssignment {
    pub subject: Option<DeviceSubject>,
    pub anchor: Option<Anchor>,
}

/// A verified v4 `StaticAssignment`.
///
/// Private fields and no public constructor make this token originate only from
/// [`verify_static_assignment`]. It proves the root-signed assignment fields and
/// their network/policy/time bindings; it is not a permit, not address
/// ownership, and not traffic authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedStaticAssignment {
    net_id: [u8; 16],
    assignment_id: [u8; 16],
    address: [u8; 4],
    prefix_len: u8,
    subject: DeviceSubject,
    assignment_epoch: u64,
    anchor: Anchor,
    max_instances: u16,
    authority: StaticAssignmentAuthority,
    network_policy_digest: [u8; 32],
    not_before: u64,
    expires: u64,
    root_fingerprint: [u8; 32],
    object_hash: [u8; 32],
    subject_hash: [u8; 32],
}

impl VerifiedStaticAssignment {
    /// The verified network id.
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// The verified assignment id.
    pub fn assignment_id(&self) -> [u8; 16] {
        self.assignment_id
    }

    /// The verified IPv4 address.
    pub fn address(&self) -> V4Address {
        V4Address::new(self.address)
    }

    /// The verified prefix length (exactly 32 in v1).
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// The verified Device subject.
    pub fn subject(&self) -> DeviceSubject {
        self.subject
    }

    /// The §5.3 SHA-256 subject hash, identical to the ledger's `subject` field.
    pub fn subject_hash(&self) -> [u8; 32] {
        self.subject_hash
    }

    /// The verified assignment epoch.
    pub fn assignment_epoch(&self) -> u64 {
        self.assignment_epoch
    }

    /// The verified anchor Core.
    pub fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// The verified `max_instances` (always `1`).
    pub fn max_instances(&self) -> u16 {
        self.max_instances
    }

    /// The verified signer authority (direct NetworkRoot in version 1).
    pub fn authority(&self) -> StaticAssignmentAuthority {
        self.authority
    }

    /// The bound network-policy digest.
    pub fn network_policy_digest(&self) -> [u8; 32] {
        self.network_policy_digest
    }

    /// The assignment validity window `[not_before, expires)`.
    pub fn validity(&self) -> (u64, u64) {
        (self.not_before, self.expires)
    }

    /// The independently provisioned root pin fingerprint that signed it.
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }

    /// SHA-256 over the exact TBS that both signatures covered.
    pub fn object_hash(&self) -> [u8; 32] {
        self.object_hash
    }

    /// Convert into the ledger's decidable `StaticAssignment` view.
    ///
    /// The conversion is total: every verified field maps one-to-one, and the
    /// resulting value passes the ledger's own registration gate. It does not
    /// register anything, claim the address, or issue a permit.
    pub fn to_ledger_assignment(&self) -> LedgerAssignment {
        LedgerAssignment {
            net_id: self.net_id,
            assignment_id: self.assignment_id,
            assignment_epoch: self.assignment_epoch,
            address: V4Address::new(self.address),
            prefix_len: self.prefix_len,
            subject: self.subject_hash,
            identity_generation: self.subject.identity_generation,
            anchor_core: self.anchor.core_id,
            anchor_generation: self.anchor.generation,
            max_instances: self.max_instances,
        }
    }

    /// Exact comparison against a ledger assignment, including the subject hash.
    ///
    /// A false answer means the ledger view was built from different fields and
    /// must not be used as this verified statement's ownership record.
    pub fn matches_ledger_assignment(&self, assignment: &LedgerAssignment) -> bool {
        *assignment == self.to_ledger_assignment()
    }
}

/// Inputs to one `StaticAssignment` verification.
///
/// Every reference must outlive the call. The trust inputs are deliberately
/// typed: [`NetworkRootPin`] is the independently provisioned public-key pin,
/// and [`VerifiedNetworkContext`] has no public constructor.
#[derive(Debug)]
pub struct StaticAssignmentVerification<'a> {
    /// Exact canonical 117-byte assignment TBS, as received.
    pub statement: &'a [u8],
    /// Ed25519 signature over `SIGNING_DOMAIN || statement`.
    pub ed25519_signature: &'a [u8],
    /// ML-DSA-65 signature over `SIGNING_DOMAIN || statement`.
    pub mldsa65_signature: &'a [u8],
    /// Independently provisioned NetworkRoot public-key pin.
    pub root: &'a NetworkRootPin,
    /// Network policy verified against the same pin and a trusted `now`.
    pub policy: &'a VerifiedNetworkContext,
    /// Independently expected subject and/or anchor.
    pub expected: ExpectedStaticAssignment,
    /// Trusted UTC microseconds at the point of authorization.
    pub now_us: u64,
}

/// Verify one v4 `StaticAssignment`.
///
/// The order is deliberate: exact fixed shape, then the independently expected
/// network/policy/address/subject/anchor/time bindings, then both root
/// signatures. Only a root-signed object can reach the hashes.
///
/// `now_us` is trusted UTC microseconds supplied by the caller. It is not a
/// local monotonic clock and is not clamped.
pub fn verify_static_assignment(
    input: &StaticAssignmentVerification<'_>,
) -> Result<VerifiedStaticAssignment, StaticTrustError> {
    let statement = StaticAssignmentStatement::decode_tbs(input.statement)?;
    let root_fingerprint = input
        .root
        .fingerprint()
        .map_err(|_| StaticTrustError::Backend)?;

    if input.root.net_id() != input.policy.net_id() || statement.net_id != input.policy.net_id() {
        return Err(StaticTrustError::WrongNetwork);
    }
    if root_fingerprint != input.policy.root_key_fingerprint() {
        return Err(StaticTrustError::WrongRootFingerprint);
    }
    if statement.network_policy_digest != input.policy.policy_digest() {
        return Err(StaticTrustError::WrongPolicyDigest);
    }
    let overlay = input.policy.overlay_base();
    if statement.address[0] != overlay[0] || statement.address[1] != overlay[1] {
        return Err(StaticTrustError::AddressOutsideOverlay);
    }
    if let Some(subject) = input.expected.subject {
        if statement.subject != subject {
            return Err(StaticTrustError::WrongSubject);
        }
    }
    if let Some(anchor) = input.expected.anchor {
        if statement.anchor != anchor {
            return Err(StaticTrustError::WrongAnchor);
        }
    }
    if input.now_us < statement.not_before || input.now_us >= statement.expires {
        return Err(StaticTrustError::InvalidValidity);
    }
    let (policy_not_before, policy_expires) = input.policy.validity();
    if input.now_us < policy_not_before || input.now_us >= policy_expires {
        return Err(StaticTrustError::StalePolicy);
    }

    verify_root_signatures(
        input.root,
        SIGNING_DOMAIN,
        input.statement,
        input.ed25519_signature,
        input.mldsa65_signature,
    )?;

    Ok(VerifiedStaticAssignment {
        net_id: statement.net_id,
        assignment_id: statement.assignment_id,
        address: statement.address,
        prefix_len: statement.prefix_len,
        subject: statement.subject,
        assignment_epoch: statement.assignment_epoch,
        anchor: statement.anchor,
        max_instances: statement.max_instances,
        authority: statement.authority,
        network_policy_digest: statement.network_policy_digest,
        not_before: statement.not_before,
        expires: statement.expires,
        root_fingerprint,
        object_hash: openssl::sha::sha256(input.statement),
        subject_hash: statement.subject.hash(),
    })
}

/// Failure classes of the v4 `StaticAssignment` verifier.
///
/// These are local diagnostics. They do not define a wire error frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaticTrustError {
    /// The statement is not exactly [`STATIC_ASSIGNMENT_TBS_LEN`] bytes.
    InvalidLength,
    /// The schema version is not 1.
    UnsupportedVersion,
    /// The object type is not `StaticAssignment` (6).
    WrongObjectType,
    /// The authority is not direct NetworkRoot.
    UnsupportedAuthority,
    /// A fixed-layout field is zero or otherwise malformed.
    InvalidStatement,
    /// The assignment id is all zero.
    InvalidAssignmentId,
    /// The IPv4 address is unspecified, loopback, multicast, or reserved.
    InvalidAddress,
    /// The prefix length is not 32.
    InvalidPrefix,
    /// The subject device id is zero.
    InvalidDeviceId,
    /// The subject identity generation is zero.
    InvalidGeneration,
    /// The assignment epoch is zero.
    InvalidEpoch,
    /// The anchor Core id is outside `1..=16`.
    InvalidAnchorCore,
    /// The anchor generation is zero.
    InvalidAnchorGeneration,
    /// `max_instances` is not 1.
    InvalidMaxInstances,
    /// The bound network-policy digest is all zero.
    InvalidDigest,
    /// The validity window is zero-based, empty, or out of range.
    InvalidValidity,
    /// The statement, pin, and policy do not name the same network.
    WrongNetwork,
    /// The policy was verified against a different NetworkRoot pin.
    WrongRootFingerprint,
    /// The statement is bound to a different network policy.
    WrongPolicyDigest,
    /// The assigned address is outside the policy's overlay /16.
    AddressOutsideOverlay,
    /// The statement names a different subject than the expected one.
    WrongSubject,
    /// The statement names a different anchor than the expected one.
    WrongAnchor,
    /// The verified policy is not valid at the caller's trusted time.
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

impl From<RootSignatureError> for StaticTrustError {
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

impl fmt::Display for StaticTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StaticTrustError {}

#[cfg(test)]
mod tests;
