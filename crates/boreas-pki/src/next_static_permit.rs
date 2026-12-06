//! Native v4 `StaticUsePermit` issuance and verification.
//!
//! This is a new fixed-layout object family. It is not a v3 `AttachmentLease`
//! and it does not reuse any v3 object type or domain.
//!
//! # What this module proves
//!
//! A successful [`verify_static_use_permit`] proves, for the exact bytes supplied:
//!
//! 1. the permit is the canonical 167-byte v4 `StaticUsePermit`;
//! 2. it is signed by the same root-authorized, hop-bound CoreOperational key
//!    accepted by [`crate::next_attach::verify_core_operational`];
//! 3. the signer is the static assignment's anchor Core and anchor generation,
//!    and that anchor's network policy matches the verified Core hop policy;
//! 4. the permit names the exact verified static assignment: network, subject,
//!    address, assignment id and assignment epoch;
//! 5. the permit names the exact committed attachment session: subject, session,
//!    identity generation, access epoch and attach epoch;
//! 6. the permit names the ledger's permit id and monotone permit sequence, and
//!    a replacement advances sequence for the same assignment epoch without
//!    reusing the permit id;
//! 7. validity is half-open and does not begin before, or end after, the
//!    attachment (or the assignment); and
//! 8. the dual Ed25519 + ML-DSA-65 signatures cover a domain distinct from
//!    `AttachmentGrant` and `StaticAssignment`.
//!
//! # Explicit non-goals
//!
//! This module does not create a ledger record. Issuance takes a real
//! [`next_static::PermitGrant`] produced by the existing static ledger after
//! attachment facts were supplied; it does not fabricate ownership from a static
//! configuration. `StaticUsePermit` is not traffic authorization by itself; the
//! caller still has to enforce the address/data plane and revocation.
//!
//! No I/O, storage, key generation or clock reads. The caller supplies trusted
//! UTC microseconds and provisioned private-key DER.
//!
//! # Exact TBS layout
//!
//! ```text
//! offset  len  field
//! 0       1    schema version = 1
//! 1       1    object type = 7 (StaticUsePermit)
//! 2       16   network id
//! 18      32   subject hash (Device subject)
//! 50      4    IPv4 address
//! 54      16   assignment id
//! 70      8    assignment epoch
//! 78      1    anchor CoreID
//! 79      8    anchor generation
//! 87      16   permit id
//! 103     8    permit sequence
//! 111     8    identity generation
//! 119     8    access epoch
//! 127     8    attach epoch
//! 135     16   session id
//! 151     8    not_before (inclusive)
//! 159     8    expires (exclusive)
//! ```
//!
//! Signatures cover `SIGNING_DOMAIN || raw_tbs`, where the domain is
//! `b"BOREAS-V4-STATIC-USE-PERMIT\0"`.

#![cfg(feature = "openssl-backend")]

use std::fmt;

use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::{Signer, Verifier},
};

use crate::{
    MAX_HOME_CORE_ID,
    next_attach::{VerifiedAttachmentGrant, VerifiedCoreOperational},
    next_core_trust::MAX_TRUSTED_TIME_US,
    next_static::{PermitGrant, PermitRequest, V4Address},
    next_static_trust::VerifiedStaticAssignment,
};

/// Exact length of the canonical `StaticUsePermit` TBS.
pub const STATIC_USE_PERMIT_TBS_LEN: usize = 167;

/// Lifecycle §3.3 object type for `StaticUsePermit`.
pub const OBJECT_TYPE_STATIC_USE_PERMIT: u8 = 7;

/// Domain separator for both Core signatures.
pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-STATIC-USE-PERMIT\0";

const SCHEMA_VERSION: u8 = 1;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Failure classes. Variants are fieldless and never echo key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPermit,
    WrongNetwork,
    InvalidAddress,
    InvalidAssignment,
    InvalidAnchor,
    InvalidPermitId,
    InvalidPermitSequence,
    InvalidValidity,
    WrongSubject,
    WrongAssignment,
    WrongAddress,
    WrongAnchor,
    WrongSession,
    WrongIdentityGeneration,
    WrongAccessEpoch,
    WrongAttachEpoch,
    WrongPolicy,
    WrongCore,
    WrongRoot,
    PermitBeforeAttachment,
    PermitOutlivesAttachment,
    PermitBeforeAssignment,
    PermitOutlivesAssignment,
    PermitOutlivesCore,
    NotYetValid,
    Expired,
    AttachmentNotCurrent,
    AssignmentNotCurrent,
    CoreNotCurrent,
    StaleAssignmentEpoch,
    StalePermitSequence,
    PermitIdReused,
    UnsupportedInstance,
    InvalidSignatureLength,
    InvalidEdSignature,
    InvalidMlDsaSignature,
    KeyMismatch,
    Backend,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// The canonical v4 `StaticUsePermit` body.
///
/// Fields are public for an offline issuer, but a decoded body is untrusted
/// until [`verify_static_use_permit`] verifies all external bindings and both
/// signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticUsePermit {
    pub net_id: [u8; 16],
    pub subject: [u8; 32],
    pub address: [u8; 4],
    pub assignment_id: [u8; 16],
    pub assignment_epoch: u64,
    pub anchor_core: u8,
    pub anchor_generation: u64,
    pub permit_id: [u8; 16],
    pub permit_seq: u64,
    pub identity_generation: u64,
    pub access_epoch: u64,
    pub attach_epoch: u64,
    pub session_id: [u8; 16],
    pub not_before: u64,
    pub expires: u64,
}

impl StaticUsePermit {
    /// Encode the exact canonical TBS. This does not sign.
    pub fn encode_tbs(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = Vec::with_capacity(STATIC_USE_PERMIT_TBS_LEN);
        out.push(SCHEMA_VERSION);
        out.push(OBJECT_TYPE_STATIC_USE_PERMIT);
        out.extend_from_slice(&self.net_id);
        out.extend_from_slice(&self.subject);
        out.extend_from_slice(&self.address);
        out.extend_from_slice(&self.assignment_id);
        out.extend_from_slice(&self.assignment_epoch.to_be_bytes());
        out.push(self.anchor_core);
        out.extend_from_slice(&self.anchor_generation.to_be_bytes());
        out.extend_from_slice(&self.permit_id);
        out.extend_from_slice(&self.permit_seq.to_be_bytes());
        out.extend_from_slice(&self.identity_generation.to_be_bytes());
        out.extend_from_slice(&self.access_epoch.to_be_bytes());
        out.extend_from_slice(&self.attach_epoch.to_be_bytes());
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        debug_assert_eq!(out.len(), STATIC_USE_PERMIT_TBS_LEN);
        Ok(out)
    }

    /// Decode exactly [`STATIC_USE_PERMIT_TBS_LEN`] bytes. The result is
    /// untrusted until verification.
    pub fn decode_tbs(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != STATIC_USE_PERMIT_TBS_LEN {
            return Err(Error::InvalidPermit);
        }
        if raw[0] != SCHEMA_VERSION || raw[1] != OBJECT_TYPE_STATIC_USE_PERMIT {
            return Err(Error::InvalidPermit);
        }
        let body = Self {
            net_id: fixed(raw, 2)?,
            subject: fixed(raw, 18)?,
            address: fixed(raw, 50)?,
            assignment_id: fixed(raw, 54)?,
            assignment_epoch: u64::from_be_bytes(fixed(raw, 70)?),
            anchor_core: raw[78],
            anchor_generation: u64::from_be_bytes(fixed(raw, 79)?),
            permit_id: fixed(raw, 87)?,
            permit_seq: u64::from_be_bytes(fixed(raw, 103)?),
            identity_generation: u64::from_be_bytes(fixed(raw, 111)?),
            access_epoch: u64::from_be_bytes(fixed(raw, 119)?),
            attach_epoch: u64::from_be_bytes(fixed(raw, 127)?),
            session_id: fixed(raw, 135)?,
            not_before: u64::from_be_bytes(fixed(raw, 151)?),
            expires: u64::from_be_bytes(fixed(raw, 159)?),
        };
        body.validate()?;
        Ok(body)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.net_id == [0; 16] || self.subject == [0; 32] {
            return Err(Error::InvalidPermit);
        }
        if !is_usable_unicast(self.address) {
            return Err(Error::InvalidAddress);
        }
        if self.assignment_id == [0; 16] || self.assignment_epoch == 0 {
            return Err(Error::InvalidAssignment);
        }
        if !(1..=MAX_HOME_CORE_ID).contains(&self.anchor_core) || self.anchor_generation == 0 {
            return Err(Error::InvalidAnchor);
        }
        if self.permit_id == [0; 16] {
            return Err(Error::InvalidPermitId);
        }
        if self.permit_seq == 0 {
            return Err(Error::InvalidPermitSequence);
        }
        if self.identity_generation == 0
            || self.access_epoch == 0
            || self.attach_epoch == 0
            || self.session_id == [0; 16]
        {
            return Err(Error::InvalidPermit);
        }
        if self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > MAX_TRUSTED_TIME_US
        {
            return Err(Error::InvalidValidity);
        }
        Ok(())
    }
}

fn fixed<const N: usize>(raw: &[u8], offset: usize) -> Result<[u8; N], Error> {
    raw.get(offset..offset + N)
        .ok_or(Error::InvalidPermit)?
        .try_into()
        .map_err(|_| Error::InvalidPermit)
}

fn is_usable_unicast(address: [u8; 4]) -> bool {
    let first = address[0];
    first != 0 && first != 127 && first < 224
}

/// A raw permit TBS plus both Core signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedStaticUsePermit {
    tbs: Vec<u8>,
    ed25519_signature: Vec<u8>,
    mldsa65_signature: Vec<u8>,
}

impl SignedStaticUsePermit {
    /// Wrap exact TBS and signature bytes. No trust is implied.
    #[must_use]
    pub fn from_parts(
        tbs: Vec<u8>,
        ed25519_signature: Vec<u8>,
        mldsa65_signature: Vec<u8>,
    ) -> Self {
        Self {
            tbs,
            ed25519_signature,
            mldsa65_signature,
        }
    }

    /// Exact signed TBS bytes.
    #[must_use]
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Ed25519 signature bytes.
    #[must_use]
    pub fn ed25519_signature(&self) -> &[u8] {
        &self.ed25519_signature
    }

    /// ML-DSA-65 signature bytes.
    #[must_use]
    pub fn mldsa65_signature(&self) -> &[u8] {
        &self.mldsa65_signature
    }
}

/// The last accepted permit for replay/sequence comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PermitPosition {
    pub assignment_id: [u8; 16],
    pub assignment_epoch: u64,
    pub permit_id: [u8; 16],
    pub permit_seq: u64,
}

/// Provisioned Core signer for StaticUsePermits.
///
/// The token comes from [`crate::next_attach::verify_core_operational`], and the
/// private keys' public DER must equal that token's authorized Core keys. The
/// NetworkRoot key is therefore not the runtime signer.
pub struct CoreStaticPermitSigner {
    authorization: VerifiedCoreOperational,
    ed25519: PKey<Private>,
    mldsa65: PKey<Private>,
}

impl CoreStaticPermitSigner {
    /// Bind provisioned private keys to the verified CoreOperational token.
    pub fn new(
        authorization: VerifiedCoreOperational,
        ed25519_private_key_der: &[u8],
        mldsa65_private_key_der: &[u8],
    ) -> Result<Self, Error> {
        let ed25519 =
            PKey::private_key_from_der(ed25519_private_key_der).map_err(|_| Error::KeyMismatch)?;
        let mldsa65 =
            PKey::private_key_from_der(mldsa65_private_key_der).map_err(|_| Error::KeyMismatch)?;
        if !ed25519.is_a(KeyType::ED25519) || !mldsa65.is_a(KeyType::ML_DSA_65) {
            return Err(Error::KeyMismatch);
        }
        let (authorized_ed, authorized_pq) = authorization.core_public_keys();
        if ed25519
            .public_key_to_der()
            .map_err(|_| Error::KeyMismatch)?
            .as_slice()
            != authorized_ed
            || mldsa65
                .public_key_to_der()
                .map_err(|_| Error::KeyMismatch)?
                .as_slice()
                != authorized_pq
        {
            return Err(Error::KeyMismatch);
        }
        Ok(Self {
            authorization,
            ed25519,
            mldsa65,
        })
    }

    /// Issue one permit from committed, verified inputs.
    ///
    /// `grant` must be the real ledger record for this session/assignment. This
    /// method does not register anything; it only validates and signs the permit.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        assignment: &VerifiedStaticAssignment,
        attachment: &VerifiedAttachmentGrant,
        grant: &PermitGrant,
        not_before: u64,
        expires: u64,
        previous_permit: Option<PermitPosition>,
        now_us: u64,
    ) -> Result<SignedStaticUsePermit, Error> {
        check_ledger_grant(&self.authorization, assignment, attachment, grant)?;
        let body = StaticUsePermit {
            net_id: assignment.net_id(),
            subject: assignment.subject_hash(),
            address: assignment.address().octets(),
            assignment_id: assignment.assignment_id(),
            assignment_epoch: assignment.assignment_epoch(),
            anchor_core: assignment.anchor().core_id,
            anchor_generation: assignment.anchor().generation,
            permit_id: grant.permit_id(),
            permit_seq: grant.permit_seq(),
            identity_generation: grant.identity_generation(),
            access_epoch: grant.access_epoch(),
            attach_epoch: grant.attach_epoch(),
            session_id: grant.session_id(),
            not_before,
            expires,
        };
        validate_body(
            &body,
            &self.authorization,
            assignment,
            attachment,
            previous_permit,
            now_us,
        )?;
        let raw = body.encode_tbs()?;
        let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + raw.len());
        message.extend_from_slice(SIGNING_DOMAIN);
        message.extend_from_slice(&raw);
        let mut ed = Signer::new_without_digest(&self.ed25519).map_err(|_| Error::Backend)?;
        let ed_sig = ed
            .sign_oneshot_to_vec(&message)
            .map_err(|_| Error::Backend)?;
        let mut pq = Signer::new_without_digest(&self.mldsa65).map_err(|_| Error::Backend)?;
        let pq_sig = pq
            .sign_oneshot_to_vec(&message)
            .map_err(|_| Error::Backend)?;
        Ok(SignedStaticUsePermit::from_parts(raw, ed_sig, pq_sig))
    }
}

/// Inputs to one StaticUsePermit verification.
#[derive(Debug)]
pub struct StaticUsePermitVerification<'a> {
    /// Exact signed TBS and signatures.
    pub signed: &'a SignedStaticUsePermit,
    /// Root-authorized CoreOperational token for the anchor Core.
    pub core: &'a VerifiedCoreOperational,
    /// Root-signed static assignment token.
    pub assignment: &'a VerifiedStaticAssignment,
    /// Verified committed attachment.
    pub attachment: &'a VerifiedAttachmentGrant,
    /// Last accepted permit for replay/sequence checks.
    pub previous_permit: Option<PermitPosition>,
    /// Trusted UTC microseconds.
    pub now_us: u64,
}

/// A verified native StaticUsePermit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedStaticUsePermit {
    net_id: [u8; 16],
    subject: [u8; 32],
    address: [u8; 4],
    assignment_id: [u8; 16],
    assignment_epoch: u64,
    anchor_core: u8,
    anchor_generation: u64,
    permit_id: [u8; 16],
    permit_seq: u64,
    identity_generation: u64,
    access_epoch: u64,
    attach_epoch: u64,
    session_id: [u8; 16],
    validity: (u64, u64),
}

impl VerifiedStaticUsePermit {
    pub const fn net_id(&self) -> [u8; 16] {
        self.net_id
    }
    pub const fn subject_hash(&self) -> [u8; 32] {
        self.subject
    }
    pub const fn address(&self) -> [u8; 4] {
        self.address
    }
    pub const fn assignment_id(&self) -> [u8; 16] {
        self.assignment_id
    }
    pub const fn assignment_epoch(&self) -> u64 {
        self.assignment_epoch
    }
    pub const fn anchor_core(&self) -> u8 {
        self.anchor_core
    }
    pub const fn anchor_generation(&self) -> u64 {
        self.anchor_generation
    }
    pub const fn permit_id(&self) -> [u8; 16] {
        self.permit_id
    }
    pub const fn permit_seq(&self) -> u64 {
        self.permit_seq
    }
    pub const fn identity_generation(&self) -> u64 {
        self.identity_generation
    }
    pub const fn access_epoch(&self) -> u64 {
        self.access_epoch
    }
    pub const fn attach_epoch(&self) -> u64 {
        self.attach_epoch
    }
    pub const fn session_id(&self) -> [u8; 16] {
        self.session_id
    }
    pub const fn validity(&self) -> (u64, u64) {
        self.validity
    }

    /// Position for the next replay/sequence check.
    #[must_use]
    pub const fn position(&self) -> PermitPosition {
        PermitPosition {
            assignment_id: self.assignment_id,
            assignment_epoch: self.assignment_epoch,
            permit_id: self.permit_id,
            permit_seq: self.permit_seq,
        }
    }

    /// Convert to the existing static ledger's acquisition input.
    ///
    /// `predecessor_permit_seq` is explicit because a same-session renewal must
    /// cite the live sequence; this conversion does not decide that.
    #[must_use]
    pub fn to_ledger_request(&self, predecessor_permit_seq: Option<u64>) -> PermitRequest {
        PermitRequest {
            address: V4Address::new(self.address),
            assignment_id: self.assignment_id,
            assignment_epoch: self.assignment_epoch,
            permit_id: self.permit_id,
            permit_seq: self.permit_seq,
            identity_generation: self.identity_generation,
            access_epoch: self.access_epoch,
            attach_epoch: self.attach_epoch,
            session_id: self.session_id,
            instance_id: None,
            anchor_generation: self.anchor_generation,
            predecessor_permit_seq,
        }
    }
}

/// Verify one StaticUsePermit.
///
/// Order: canonical decode, verified assignment/attachment/core bindings,
/// validity and sequence, then both Core signatures. Only success returns an
/// opaque token.
pub fn verify_static_use_permit(
    input: &StaticUsePermitVerification<'_>,
) -> Result<VerifiedStaticUsePermit, Error> {
    let body = StaticUsePermit::decode_tbs(input.signed.tbs())?;
    if body.encode_tbs()?.as_slice() != input.signed.tbs() {
        return Err(Error::InvalidPermit);
    }
    validate_body(
        &body,
        input.core,
        input.assignment,
        input.attachment,
        input.previous_permit,
        input.now_us,
    )?;
    verify_core_signatures(
        input.core,
        input.signed.tbs(),
        input.signed.ed25519_signature(),
        input.signed.mldsa65_signature(),
    )?;
    Ok(VerifiedStaticUsePermit {
        net_id: body.net_id,
        subject: body.subject,
        address: body.address,
        assignment_id: body.assignment_id,
        assignment_epoch: body.assignment_epoch,
        anchor_core: body.anchor_core,
        anchor_generation: body.anchor_generation,
        permit_id: body.permit_id,
        permit_seq: body.permit_seq,
        identity_generation: body.identity_generation,
        access_epoch: body.access_epoch,
        attach_epoch: body.attach_epoch,
        session_id: body.session_id,
        validity: (body.not_before, body.expires),
    })
}

fn check_ledger_grant(
    core: &VerifiedCoreOperational,
    assignment: &VerifiedStaticAssignment,
    attachment: &VerifiedAttachmentGrant,
    grant: &PermitGrant,
) -> Result<(), Error> {
    if grant.instance_id().is_some() {
        return Err(Error::UnsupportedInstance);
    }
    if grant.net_id() != assignment.net_id() || grant.net_id() != attachment.net_id() {
        return Err(Error::WrongNetwork);
    }
    if grant.address() != assignment.address() {
        return Err(Error::WrongAddress);
    }
    if grant.assignment_id() != assignment.assignment_id()
        || grant.assignment_epoch() != assignment.assignment_epoch()
    {
        return Err(Error::WrongAssignment);
    }
    if grant.anchor_core() != assignment.anchor().core_id
        || grant.anchor_generation() != assignment.anchor().generation
        || grant.anchor_core() != core.core_id()
        || grant.anchor_generation() != core.identity_generation()
    {
        return Err(Error::WrongAnchor);
    }
    if grant.permit_id() == [0; 16] {
        return Err(Error::InvalidPermitId);
    }
    if grant.permit_seq() == 0 {
        return Err(Error::InvalidPermitSequence);
    }
    if grant.session_id() != attachment.session_id().as_bytes() {
        return Err(Error::WrongSession);
    }
    if grant.identity_generation() != attachment.identity_generation() {
        return Err(Error::WrongIdentityGeneration);
    }
    if grant.access_epoch() != attachment.access_epoch() {
        return Err(Error::WrongAccessEpoch);
    }
    if grant.attach_epoch() != attachment.attach_epoch() {
        return Err(Error::WrongAttachEpoch);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_body(
    body: &StaticUsePermit,
    core: &VerifiedCoreOperational,
    assignment: &VerifiedStaticAssignment,
    attachment: &VerifiedAttachmentGrant,
    previous_permit: Option<PermitPosition>,
    now_us: u64,
) -> Result<(), Error> {
    if core.net_id() != assignment.net_id()
        || core.net_id() != attachment.net_id()
        || body.net_id != core.net_id()
    {
        return Err(Error::WrongNetwork);
    }
    if core.core_id() != assignment.anchor().core_id
        || core.identity_generation() != assignment.anchor().generation
    {
        return Err(Error::WrongCore);
    }
    if core.policy_digest() != assignment.network_policy_digest()
        || attachment.policy_digest() != assignment.network_policy_digest()
    {
        return Err(Error::WrongPolicy);
    }
    if core.root_fingerprint() != assignment.root_fingerprint()
        || attachment.root_fingerprint() != core.root_fingerprint()
    {
        return Err(Error::WrongRoot);
    }
    if !core.is_valid_at(now_us) {
        return Err(Error::CoreNotCurrent);
    }
    if !within(assignment.validity(), now_us) {
        return Err(Error::AssignmentNotCurrent);
    }
    if !within(attachment.validity(), now_us) {
        return Err(Error::AttachmentNotCurrent);
    }
    if body.subject != assignment.subject_hash()
        || body.subject != attachment.subject_hash()
        || assignment.subject().device_id != attachment.device_id()
        || assignment.subject().identity_generation != attachment.identity_generation()
    {
        return Err(Error::WrongSubject);
    }
    if body.address != assignment.address().octets() {
        return Err(Error::WrongAddress);
    }
    if assignment.anchor().core_id != attachment.target_core_id()
        || assignment.anchor().generation != attachment.target_core_generation()
    {
        return Err(Error::WrongAnchor);
    }
    if body.assignment_id != assignment.assignment_id()
        || body.assignment_epoch != assignment.assignment_epoch()
    {
        return Err(Error::WrongAssignment);
    }
    if body.anchor_core != assignment.anchor().core_id
        || body.anchor_generation != assignment.anchor().generation
        || body.anchor_core != core.core_id()
        || body.anchor_generation != core.identity_generation()
    {
        return Err(Error::WrongAnchor);
    }
    if body.permit_id == [0; 16] {
        return Err(Error::InvalidPermitId);
    }
    if body.permit_seq == 0 {
        return Err(Error::InvalidPermitSequence);
    }
    if body.session_id != attachment.session_id().as_bytes() {
        return Err(Error::WrongSession);
    }
    if body.identity_generation != attachment.identity_generation() {
        return Err(Error::WrongIdentityGeneration);
    }
    if body.access_epoch != attachment.access_epoch() {
        return Err(Error::WrongAccessEpoch);
    }
    if body.attach_epoch != attachment.attach_epoch() {
        return Err(Error::WrongAttachEpoch);
    }
    if body.identity_generation != assignment.subject().identity_generation {
        return Err(Error::WrongIdentityGeneration);
    }

    let (attach_not_before, attach_expires) = attachment.validity();
    let (assign_not_before, assign_expires) = assignment.validity();
    if body.not_before < attach_not_before {
        return Err(Error::PermitBeforeAttachment);
    }
    if body.expires > attach_expires {
        return Err(Error::PermitOutlivesAttachment);
    }
    if body.not_before < assign_not_before {
        return Err(Error::PermitBeforeAssignment);
    }
    if body.expires > assign_expires {
        return Err(Error::PermitOutlivesAssignment);
    }
    if body.expires > core.authorization_validity().1 || body.expires > core.hop_validity().1 {
        return Err(Error::PermitOutlivesCore);
    }
    if body.not_before >= body.expires {
        return Err(Error::InvalidValidity);
    }
    if now_us < body.not_before {
        return Err(Error::NotYetValid);
    }
    if now_us >= body.expires {
        return Err(Error::Expired);
    }
    check_sequence(previous_permit, body)
}

fn check_sequence(previous: Option<PermitPosition>, body: &StaticUsePermit) -> Result<(), Error> {
    let Some(previous) = previous else {
        return Ok(());
    };
    if previous.assignment_id != body.assignment_id {
        return Ok(());
    }
    if previous.permit_id == body.permit_id {
        return Err(Error::PermitIdReused);
    }
    if previous.assignment_epoch > body.assignment_epoch {
        return Err(Error::StaleAssignmentEpoch);
    }
    if previous.assignment_epoch == body.assignment_epoch {
        if body.permit_seq <= previous.permit_seq {
            return Err(Error::StalePermitSequence);
        }
    }
    Ok(())
}

fn verify_core_signatures(
    core: &VerifiedCoreOperational,
    raw: &[u8],
    ed25519_signature: &[u8],
    mldsa65_signature: &[u8],
) -> Result<(), Error> {
    if raw.len() != STATIC_USE_PERMIT_TBS_LEN {
        return Err(Error::InvalidPermit);
    }
    if ed25519_signature.is_empty() || mldsa65_signature.is_empty() {
        return Err(Error::InvalidSignatureLength);
    }
    if ed25519_signature.len() != ED25519_SIGNATURE_LEN
        || mldsa65_signature.len() != MLDSA65_SIGNATURE_LEN
    {
        return Err(Error::InvalidSignatureLength);
    }
    let (ed_der, pq_der) = core.core_public_keys();
    let ed_key = PKey::public_key_from_der(ed_der).map_err(|_| Error::KeyMismatch)?;
    let pq_key = PKey::public_key_from_der(pq_der).map_err(|_| Error::KeyMismatch)?;
    if !ed_key.is_a(KeyType::ED25519) || !pq_key.is_a(KeyType::ML_DSA_65) {
        return Err(Error::KeyMismatch);
    }
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + raw.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(raw);
    let mut ed = Verifier::new_without_digest(&ed_key).map_err(|_| Error::Backend)?;
    if !ed
        .verify_oneshot(ed25519_signature, &message)
        .map_err(|_| Error::Backend)?
    {
        return Err(Error::InvalidEdSignature);
    }
    let mut pq = Verifier::new_without_digest(&pq_key).map_err(|_| Error::Backend)?;
    if !pq
        .verify_oneshot(mldsa65_signature, &message)
        .map_err(|_| Error::Backend)?
    {
        return Err(Error::InvalidMlDsaSignature);
    }
    Ok(())
}

fn within((not_before, expires): (u64, u64), now_us: u64) -> bool {
    now_us >= not_before && now_us < expires
}

#[cfg(test)]
mod tests;
