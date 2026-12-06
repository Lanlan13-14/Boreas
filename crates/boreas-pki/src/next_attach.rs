//! Native v4 `AttachmentGrant` issuance and verification.
//!
//! This is a new, fixed-layout object family for the Next application protocol.
//! It does not parse, accept or adapt a v3 `AttachmentLease`, and it does not
//! define the legacy `DeviceIdentity`, `NodeIdentity` or enrollment objects.
//!
//! # What this module proves
//!
//! A successful [`verify_attachment_grant`] proves, for the exact bytes supplied:
//!
//! 1. the grant is the canonical 165-byte v4 `AttachmentGrant`;
//! 2. the core signature is made by the Ed25519 + ML-DSA-65 key pair that a
//!    NetworkRoot-signed `CoreOperational` authorization delegates to the exact
//!    target Core;
//! 3. that authorized ML-DSA-65 key is the same SPKI as the Core hop leaf whose
//!    root-signed `CoreHopKeyBinding` the caller already verified, so the
//!    delegated operational key is also bound to the verified network policy;
//! 4. the grant's session id is derived from the shared TLS exporter, the
//!    authenticated device/generation, the target Core/generation, the access
//!    and attach epochs, and the two nonces;
//! 5. the expected device, access epoch, target Core, target generation and
//!    nonces match exactly;
//! 6. the validity window contains the caller's trusted `now_us`; and
//! 7. the attach epoch is strictly greater than the caller's previously
//!    accepted epoch, when one is supplied.
//!
//! # Explicit non-goals
//!
//! `StaticUsePermit` is deliberately not defined here yet. The existing
//! [`crate::next_static`] ledger treats a `StaticAssignment` as already verified
//! by an AddressAuthority, and the separately delegated `next_static_trust`
//! verifier is not in this file. Issuing a permit against unverified
//! assignment/anchor data would turn a caller assertion into authorization, so
//! this module does not fabricate that object. The `AttachmentFacts` conversion
//! below is the intended input to the reviewed static-permit issuer once that
//! verifier lands.
//!
//! This module does no I/O, no startup wiring, no daemon work, no storage, no
//! key generation and no clock reads. The caller supplies trusted UTC
//! microseconds. Runtime keys must be provisioned separately; [`CoreAttachmentSigner`]
//! refuses a private key whose public half is not the root-authorized Core
//! operational key, so the NetworkRoot key cannot be used as the runtime signer.
//!
//! # Exact TBS layout
//!
//! All integers are big-endian; there is no optional field, extension slot,
//! padding or trailing data.
//!
//! ```text
//! offset  len  field
//! 0       1    schema version = 1
//! 1       1    object type = 4 (AttachmentGrant)
//! 2       16   network id
//! 18      16   attachment id, non-zero
//! 34      16   session id, non-zero
//! 50      2    device id, non-zero
//! 52      8    identity generation, non-zero
//! 60      8    access epoch, non-zero
//! 68      8    attach epoch, non-zero
//! 76      1    target CoreID, 1..=16
//! 77      8    target Core generation, non-zero
//! 85      32   client nonce, non-zero
//! 117     32   server nonce, non-zero and distinct from client nonce
//! 149     8    not_before (inclusive)
//! 157     8    expires (exclusive)
//! ```
//!
//! Both signatures cover `SIGNING_DOMAIN || raw_tbs`. The domain is
//! `b"BOREAS-V4-ATTACHMENT-GRANT\0"` and is distinct from the root-authorization,
//! Core hop and Edge hop domains.

#![cfg(feature = "openssl-backend")]

use std::fmt;

use boreas_crypto::backend::next_channel::ExporterSecret;
use boreas_proto::objects::MldsaParameterSet;
use openssl::{
    hash::{MessageDigest, hash},
    pkey::{KeyType, PKey, Private},
    sign::{Signer, Verifier},
};

use crate::{
    Authority, MAX_HOME_CORE_ID,
    management::{IssuerRecord, IssuerScope},
    next_core_trust::{MAX_TRUSTED_TIME_US, VerifiedCoreHopKey},
    root_authorization::{self, NetworkRootPin},
};

/// Exact length of the canonical `AttachmentGrant` TBS.
pub const ATTACHMENT_TBS_LEN: usize = 165;

/// Domain separator for both Core signatures.
pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-ATTACHMENT-GRANT\0";

const SCHEMA_VERSION: u8 = 1;
/// Lifecycle §3.3 object type for the native v4 AttachmentGrant.
pub const OBJECT_TYPE_ATTACHMENT_GRANT: u8 = 4;
const PROFILE_VERSION: u16 = 1;
const SESSION_DOMAIN: &[u8] = b"BOREAS-NEXT-SESSION\0";
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Failure classes. Variants are fieldless and never echo key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The TBS has the wrong length, schema, object type or field shape.
    InvalidGrant,
    /// The object names a different network.
    WrongNetwork,
    /// The attachment id or session id is all zero.
    InvalidIdentifier,
    /// The device id is zero.
    ZeroDevice,
    /// An identity or core generation is zero.
    ZeroGeneration,
    /// An access or attach epoch is zero.
    ZeroEpoch,
    /// The target CoreID is outside `1..=16`.
    InvalidTargetCore,
    /// A nonce is zero or both nonces are equal.
    InvalidNonces,
    /// The validity window is empty, starts at zero or is absurd.
    InvalidValidity,
    /// The root-signed Core authorization did not verify.
    InvalidRootAuthorization,
    /// The root authorization is not `CoreOperational` for the expected Core.
    WrongScope,
    /// The root authorization carries a non-core-operational scope payload.
    InvalidScope,
    /// The authorized ML-DSA key is not the Core hop leaf SPKI.
    WrongHopKey,
    /// A key has the wrong algorithm or does not match the authorization.
    KeyMismatch,
    /// A mandatory signature is absent or has the wrong length.
    InvalidSignatureLength,
    /// The Ed25519 signature does not verify.
    InvalidEdSignature,
    /// The ML-DSA-65 signature does not verify.
    InvalidMlDsaSignature,
    /// The derived export session id does not match the grant.
    SessionMismatch,
    /// The grant names a different device.
    DeviceMismatch,
    /// The grant names a different identity generation.
    GenerationMismatch,
    /// The grant names a different access epoch.
    AccessEpochMismatch,
    /// The grant names a different target Core.
    TargetCoreMismatch,
    /// The grant names a different target Core generation.
    TargetGenerationMismatch,
    /// The grant names different nonces than the caller expected.
    NonceMismatch,
    /// The attach epoch did not advance past the caller's accepted epoch.
    StaleAttachEpoch,
    /// The grant is not yet valid.
    NotYetValid,
    /// The grant has expired.
    Expired,
    /// The root-signed Core authorization is not valid at the caller's time.
    CoreAuthorizationExpired,
    /// The Core hop binding is not valid at the caller's time.
    StaleHop,
    /// The OpenSSL backend failed.
    Backend,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// A shared TLS exporter binding.
///
/// The only production constructor consumes the reviewed channel exporter token
/// exposed by the named-inner transport. The byte constructor exists only under
/// `cfg(test)` so tests can exercise the object without a live TLS session; it is
/// not compiled into production builds.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ChannelBinding([u8; 32]);

impl ChannelBinding {
    /// Copy the exporter value that both ends obtained from the same TLS session.
    #[must_use]
    pub fn from_exporter(exporter: &ExporterSecret) -> Self {
        Self(*exporter.expose_for_comparison())
    }

    #[cfg(test)]
    pub(crate) fn for_test(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    const fn bytes(self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for ChannelBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChannelBinding(<redacted>)")
    }
}

/// A derived, non-zero session identifier.
///
/// There is no public raw constructor: values come from [`derive_session_id`] or
/// from the canonical TBS decode inside verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionId([u8; 16]);

impl SessionId {
    /// Wire bytes.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 16] {
        self.0
    }

    fn from_wire(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }
}

/// The exact device subject digest used by the lifecycle session derivation.
fn compute_subject_hash(device_id: u16, identity_generation: u64) -> Result<[u8; 32], Error> {
    Ok(crate::next_static_trust::DeviceSubject {
        device_id,
        identity_generation,
    }
    .hash())
}

/// Derive the lifecycle §5.3 session id over the shared exporter binding.
#[allow(clippy::too_many_arguments)]
fn derive_session_id(
    binding: ChannelBinding,
    net_id: [u8; 16],
    subject_hash: [u8; 32],
    identity_generation: u64,
    access_epoch: u64,
    attach_epoch: u64,
    target_core_id: u8,
    target_core_generation: u64,
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
) -> Result<SessionId, Error> {
    let mut input = Vec::with_capacity(2 + 32 + 16 + 32 + 8 + 8 + 8 + 1 + 8 + 64);
    input.extend_from_slice(SESSION_DOMAIN);
    input.extend_from_slice(&PROFILE_VERSION.to_be_bytes());
    input.extend_from_slice(&binding.bytes());
    input.extend_from_slice(&net_id);
    input.extend_from_slice(&subject_hash);
    input.extend_from_slice(&identity_generation.to_be_bytes());
    input.extend_from_slice(&access_epoch.to_be_bytes());
    input.extend_from_slice(&attach_epoch.to_be_bytes());
    input.push(target_core_id);
    input.extend_from_slice(&target_core_generation.to_be_bytes());
    input.extend_from_slice(&client_nonce);
    input.extend_from_slice(&server_nonce);
    let digest = sha256(&input)?;
    let mut session = [0u8; 16];
    session.copy_from_slice(&digest[..16]);
    SessionId::from_wire(session).ok_or(Error::InvalidIdentifier)
}

/// The canonical v4 AttachmentGrant body.
///
/// Fields are public for the issuer. The session id is private and is only
/// produced by [`Self::new`] or canonical decode; a caller cannot choose it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachmentGrant {
    pub net_id: [u8; 16],
    pub attachment_id: [u8; 16],
    pub device_id: u16,
    pub identity_generation: u64,
    pub access_epoch: u64,
    pub attach_epoch: u64,
    pub target_core_id: u8,
    pub target_core_generation: u64,
    pub client_nonce: [u8; 32],
    pub server_nonce: [u8; 32],
    pub not_before: u64,
    pub expires: u64,
    session_id: SessionId,
}

impl AttachmentGrant {
    /// Build a grant and derive its session id from the shared exporter binding.
    ///
    /// No field is defaulted. Shape validation runs before the value is returned;
    /// the attach epoch is monotonic only when the verifier supplies the previous
    /// accepted epoch.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        binding: ChannelBinding,
        net_id: [u8; 16],
        attachment_id: [u8; 16],
        device_id: u16,
        identity_generation: u64,
        access_epoch: u64,
        attach_epoch: u64,
        target_core_id: u8,
        target_core_generation: u64,
        client_nonce: [u8; 32],
        server_nonce: [u8; 32],
        not_before: u64,
        expires: u64,
    ) -> Result<Self, Error> {
        let subject = compute_subject_hash(device_id, identity_generation)?;
        let session_id = derive_session_id(
            binding,
            net_id,
            subject,
            identity_generation,
            access_epoch,
            attach_epoch,
            target_core_id,
            target_core_generation,
            client_nonce,
            server_nonce,
        )?;
        let grant = Self {
            net_id,
            attachment_id,
            device_id,
            identity_generation,
            access_epoch,
            attach_epoch,
            target_core_id,
            target_core_generation,
            client_nonce,
            server_nonce,
            not_before,
            expires,
            session_id,
        };
        grant.validate()?;
        Ok(grant)
    }

    /// The derived session id.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// The subject digest bound into the session derivation.
    pub fn subject_hash(&self) -> Result<[u8; 32], Error> {
        compute_subject_hash(self.device_id, self.identity_generation)
    }

    /// Encode the exact canonical TBS. This does not sign.
    pub fn encode_tbs(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = Vec::with_capacity(ATTACHMENT_TBS_LEN);
        out.push(SCHEMA_VERSION);
        out.push(OBJECT_TYPE_ATTACHMENT_GRANT);
        out.extend_from_slice(&self.net_id);
        out.extend_from_slice(&self.attachment_id);
        out.extend_from_slice(&self.session_id.0);
        out.extend_from_slice(&self.device_id.to_be_bytes());
        out.extend_from_slice(&self.identity_generation.to_be_bytes());
        out.extend_from_slice(&self.access_epoch.to_be_bytes());
        out.extend_from_slice(&self.attach_epoch.to_be_bytes());
        out.push(self.target_core_id);
        out.extend_from_slice(&self.target_core_generation.to_be_bytes());
        out.extend_from_slice(&self.client_nonce);
        out.extend_from_slice(&self.server_nonce);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        debug_assert_eq!(out.len(), ATTACHMENT_TBS_LEN);
        Ok(out)
    }

    /// Decode exactly [`ATTACHMENT_TBS_LEN`] bytes. The result is untrusted until
    /// [`verify_attachment_grant`] verifies the signatures and external bindings.
    pub fn decode_tbs(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != ATTACHMENT_TBS_LEN {
            return Err(Error::InvalidGrant);
        }
        if raw[0] != SCHEMA_VERSION || raw[1] != OBJECT_TYPE_ATTACHMENT_GRANT {
            return Err(Error::InvalidGrant);
        }
        let net_id = fixed(raw, 2)?;
        let attachment_id = fixed(raw, 18)?;
        let session_bytes = fixed(raw, 34)?;
        let session_id = SessionId::from_wire(session_bytes).ok_or(Error::InvalidIdentifier)?;
        let device_id = u16::from_be_bytes(fixed(raw, 50)?);
        let identity_generation = u64::from_be_bytes(fixed(raw, 52)?);
        let access_epoch = u64::from_be_bytes(fixed(raw, 60)?);
        let attach_epoch = u64::from_be_bytes(fixed(raw, 68)?);
        let target_core_id = raw[76];
        let target_core_generation = u64::from_be_bytes(fixed(raw, 77)?);
        let client_nonce = fixed(raw, 85)?;
        let server_nonce = fixed(raw, 117)?;
        let not_before = u64::from_be_bytes(fixed(raw, 149)?);
        let expires = u64::from_be_bytes(fixed(raw, 157)?);
        let grant = Self {
            net_id,
            attachment_id,
            device_id,
            identity_generation,
            access_epoch,
            attach_epoch,
            target_core_id,
            target_core_generation,
            client_nonce,
            server_nonce,
            not_before,
            expires,
            session_id,
        };
        grant.validate()?;
        Ok(grant)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.net_id == [0; 16] || self.attachment_id == [0; 16] || self.session_id.0 == [0; 16] {
            return Err(Error::InvalidIdentifier);
        }
        if self.device_id == 0 {
            return Err(Error::ZeroDevice);
        }
        if self.identity_generation == 0 || self.target_core_generation == 0 {
            return Err(Error::ZeroGeneration);
        }
        if self.access_epoch == 0 || self.attach_epoch == 0 {
            return Err(Error::ZeroEpoch);
        }
        if !(1..=MAX_HOME_CORE_ID).contains(&self.target_core_id) {
            return Err(Error::InvalidTargetCore);
        }
        if self.client_nonce == [0; 32]
            || self.server_nonce == [0; 32]
            || self.client_nonce == self.server_nonce
        {
            return Err(Error::InvalidNonces);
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
        .ok_or(Error::InvalidGrant)?
        .try_into()
        .map_err(|_| Error::InvalidGrant)
}

/// A raw grant TBS plus both Core signatures, exactly as received.
///
/// This container does not verify anything. It is a transport shape; only
/// [`verify_attachment_grant`] returns a trusted token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedAttachmentGrant {
    tbs: Vec<u8>,
    ed25519_signature: Vec<u8>,
    mldsa65_signature: Vec<u8>,
}

impl SignedAttachmentGrant {
    /// Wrap the exact TBS and signature bytes. Length and trust checks are
    /// deliberately left to verification.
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

/// Caller's independently expected attachment facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentExpectation {
    pub net_id: [u8; 16],
    pub device_id: u16,
    pub identity_generation: u64,
    pub access_epoch: u64,
    pub target_core_id: u8,
    pub target_core_generation: u64,
    pub client_nonce: [u8; 32],
    pub server_nonce: [u8; 32],
}

/// The root-authorized, hop-bound Core operational key.
///
/// Private fields and no public constructor make this token originate only from
/// [`verify_core_operational`]. It is not traffic authorization.
#[derive(Clone, Debug)]
pub struct VerifiedCoreOperational {
    record: IssuerRecord,
    net_id: [u8; 16],
    core_id: u8,
    identity_generation: u64,
    policy_digest: [u8; 32],
    hop_spki_sha256: [u8; 32],
    authorization_validity: (u64, u64),
    hop_validity: (u64, u64),
    root_fingerprint: [u8; 32],
}

impl VerifiedCoreOperational {
    /// Verified network.
    #[must_use]
    pub const fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// Verified target CoreID.
    #[must_use]
    pub const fn core_id(&self) -> u8 {
        self.core_id
    }

    /// Verified target Core identity generation.
    #[must_use]
    pub const fn identity_generation(&self) -> u64 {
        self.identity_generation
    }

    /// Verified network-policy digest that the Core hop key is bound to.
    #[must_use]
    pub const fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }

    /// SHA-256 of the Core hop leaf SPKI that the operational key equals.
    #[must_use]
    pub const fn hop_spki_sha256(&self) -> [u8; 32] {
        self.hop_spki_sha256
    }

    /// Root-authorization validity window.
    #[must_use]
    pub const fn authorization_validity(&self) -> (u64, u64) {
        self.authorization_validity
    }

    /// Core hop binding validity window.
    #[must_use]
    pub const fn hop_validity(&self) -> (u64, u64) {
        self.hop_validity
    }

    /// Root pin fingerprint that authorized the operational key.
    #[must_use]
    pub const fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }

    /// Whether both root authorization and hop binding are valid at `now_us`.
    #[must_use]
    pub fn is_valid_at(&self, now_us: u64) -> bool {
        within(self.authorization_validity, now_us) && within(self.hop_validity, now_us)
    }

    /// Authorized public keys for another proof family issued by this same
    /// restricted Core key; no issuer record or private material is exposed.
    pub fn core_public_keys(&self) -> (&[u8], &[u8]) {
        (
            &self.record.ed25519_public_key_der,
            &self.record.mldsa_public_key_der,
        )
    }
}

fn within((not_before, expires): (u64, u64), now_us: u64) -> bool {
    now_us >= not_before && now_us < expires
}

/// Verify the root-signed CoreOperational authorization and bind it to the
/// already-verified Core hop leaf.
///
/// The root-authorization candidate has no hop-SPKI or policy field. The binding
/// is therefore the exact ML-DSA-65 SPKI: the authorized operational key must
/// hash to `hop.hop_spki_sha256()`. Because that hop key is itself bound to the
/// verified policy by `next_core_trust`, the operational delegation inherits the
/// same network, target Core, generation and policy.
pub fn verify_core_operational(
    raw_candidate: &[u8],
    ed25519_signature: &[u8],
    mldsa65_signature: &[u8],
    root: &NetworkRootPin,
    hop: &VerifiedCoreHopKey,
    now_us: u64,
) -> Result<VerifiedCoreOperational, Error> {
    let auth = root_authorization::verify_raw(
        raw_candidate,
        ed25519_signature,
        mldsa65_signature,
        root,
        hop.net_id(),
        now_us,
    )
    .map_err(|_| Error::InvalidRootAuthorization)?;
    if auth.net_id() != hop.net_id() || root.net_id() != hop.net_id() {
        return Err(Error::WrongNetwork);
    }
    if auth.authority()
        != (Authority::CoreOperationalKey {
            core_id: hop.core_id(),
        })
    {
        return Err(Error::WrongScope);
    }
    let record = auth.issuer_record();
    if record.scope != IssuerScope::default() {
        return Err(Error::InvalidScope);
    }
    if record.mldsa_parameter_set != MldsaParameterSet::Mldsa65 {
        return Err(Error::KeyMismatch);
    }
    let ed_key = PKey::public_key_from_der(&record.ed25519_public_key_der)
        .map_err(|_| Error::KeyMismatch)?;
    let pq_key =
        PKey::public_key_from_der(&record.mldsa_public_key_der).map_err(|_| Error::KeyMismatch)?;
    if !ed_key.is_a(KeyType::ED25519) || !pq_key.is_a(KeyType::ML_DSA_65) {
        return Err(Error::KeyMismatch);
    }
    if sha256(&record.mldsa_public_key_der)? != hop.hop_spki_sha256() {
        return Err(Error::WrongHopKey);
    }
    let hop_validity = hop.validity();
    if !within(hop_validity, now_us) {
        return Err(Error::StaleHop);
    }
    Ok(VerifiedCoreOperational {
        record,
        net_id: auth.net_id(),
        core_id: hop.core_id(),
        identity_generation: hop.identity_generation(),
        policy_digest: hop.network_policy_digest(),
        hop_spki_sha256: hop.hop_spki_sha256(),
        authorization_validity: auth.validity(),
        hop_validity,
        root_fingerprint: auth.root_fingerprint(),
    })
}

/// Provisioned Core signer for native AttachmentGrants.
///
/// The constructor compares both private keys' public DER against the
/// root-authorized operational record. A NetworkRoot private key therefore cannot
/// become the runtime signer unless the root itself was delegated as that Core's
/// operational key, which the separate root-authorization scope would have to
/// state explicitly.
pub struct CoreAttachmentSigner {
    authorization: VerifiedCoreOperational,
    binding: ChannelBinding,
    ed25519: PKey<Private>,
    mldsa65: PKey<Private>,
}

impl CoreAttachmentSigner {
    /// Bind provisioned private keys to a verified CoreOperational authorization.
    pub fn new(
        authorization: VerifiedCoreOperational,
        binding: ChannelBinding,
        ed25519_private_key_der: &[u8],
        mldsa65_private_key_der: &[u8],
    ) -> Result<Self, Error> {
        let ed25519 =
            PKey::private_key_from_der(ed25519_private_key_der).map_err(|_| Error::KeyMismatch)?;
        let mldsa65 =
            PKey::private_key_from_der(mldsa65_private_key_der).map_err(|_| Error::KeyMismatch)?;
        let ed_der = ed25519
            .public_key_to_der()
            .map_err(|_| Error::KeyMismatch)?;
        let pq_der = mldsa65
            .public_key_to_der()
            .map_err(|_| Error::KeyMismatch)?;
        if !ed25519.is_a(KeyType::ED25519) || !mldsa65.is_a(KeyType::ML_DSA_65) {
            return Err(Error::KeyMismatch);
        }
        if ed_der != authorization.record.ed25519_public_key_der
            || pq_der != authorization.record.mldsa_public_key_der
        {
            return Err(Error::KeyMismatch);
        }
        Ok(Self {
            authorization,
            binding,
            ed25519,
            mldsa65,
        })
    }

    /// Sign one grant at trusted UTC microseconds.
    ///
    /// The grant must be current, name this Core, and carry the session id derived
    /// from this signer's exporter binding. No root key is used.
    pub fn sign(
        &self,
        grant: &AttachmentGrant,
        now_us: u64,
    ) -> Result<SignedAttachmentGrant, Error> {
        if !self.authorization.is_valid_at(now_us) {
            return Err(Error::CoreAuthorizationExpired);
        }
        if !within((grant.not_before, grant.expires), now_us) {
            return if now_us < grant.not_before {
                Err(Error::NotYetValid)
            } else {
                Err(Error::Expired)
            };
        }
        if grant.net_id != self.authorization.net_id {
            return Err(Error::WrongNetwork);
        }
        if grant.target_core_id != self.authorization.core_id {
            return Err(Error::TargetCoreMismatch);
        }
        if grant.target_core_generation != self.authorization.identity_generation {
            return Err(Error::TargetGenerationMismatch);
        }
        let subject = grant.subject_hash()?;
        let session = derive_session_id(
            self.binding,
            grant.net_id,
            subject,
            grant.identity_generation,
            grant.access_epoch,
            grant.attach_epoch,
            grant.target_core_id,
            grant.target_core_generation,
            grant.client_nonce,
            grant.server_nonce,
        )?;
        if session != grant.session_id {
            return Err(Error::SessionMismatch);
        }
        let raw = grant.encode_tbs()?;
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
        Ok(SignedAttachmentGrant::from_parts(raw, ed_sig, pq_sig))
    }
}

/// Inputs to one AttachmentGrant verification.
#[derive(Debug)]
pub struct AttachmentGrantVerification<'a> {
    /// Exact signed TBS and both signatures.
    pub signed: &'a SignedAttachmentGrant,
    /// Root-authorized Core operational key token.
    pub core: &'a VerifiedCoreOperational,
    /// Shared exporter binding for this session.
    pub binding: ChannelBinding,
    /// Independently expected device/access/target/nonce facts.
    pub expected: &'a AttachmentExpectation,
    /// Last attach epoch already accepted for this device/target, if any.
    pub previous_attach_epoch: Option<u64>,
    /// Trusted UTC microseconds.
    pub now_us: u64,
}

/// A verified native AttachmentGrant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAttachmentGrant {
    net_id: [u8; 16],
    attachment_id: [u8; 16],
    session_id: SessionId,
    device_id: u16,
    identity_generation: u64,
    access_epoch: u64,
    attach_epoch: u64,
    target_core_id: u8,
    target_core_generation: u64,
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
    validity: (u64, u64),
    subject_hash: [u8; 32],
    policy_digest: [u8; 32],
    root_fingerprint: [u8; 32],
}

impl VerifiedAttachmentGrant {
    pub const fn net_id(&self) -> [u8; 16] {
        self.net_id
    }
    pub const fn attachment_id(&self) -> [u8; 16] {
        self.attachment_id
    }
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }
    pub const fn device_id(&self) -> u16 {
        self.device_id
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
    pub const fn target_core_id(&self) -> u8 {
        self.target_core_id
    }
    pub const fn target_core_generation(&self) -> u64 {
        self.target_core_generation
    }
    pub const fn client_nonce(&self) -> [u8; 32] {
        self.client_nonce
    }
    pub const fn server_nonce(&self) -> [u8; 32] {
        self.server_nonce
    }
    pub const fn validity(&self) -> (u64, u64) {
        self.validity
    }
    pub const fn subject_hash(&self) -> [u8; 32] {
        self.subject_hash
    }
    pub const fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }
    pub const fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }

    /// Decidable facts for the existing `next_static` ledger. The subject digest
    /// is derived from the verified device id/generation, never caller-supplied.
    #[must_use]
    pub fn attachment_facts(&self) -> crate::next_static::AttachmentFacts {
        crate::next_static::AttachmentFacts {
            net_id: self.net_id,
            session_id: self.session_id.as_bytes(),
            subject: self.subject_hash,
            identity_generation: self.identity_generation,
            access_epoch: self.access_epoch,
            attach_epoch: self.attach_epoch,
            target_core_id: self.target_core_id,
            target_core_generation: self.target_core_generation,
            instance_id: None,
        }
    }
}

/// Verify one native AttachmentGrant.
///
/// The order is: canonical decode, independently expected bindings, Core/hop
/// authorization currency, exporter-derived session id, grant validity, monotonic
/// attach epoch, then both Core signatures. Only successful verification returns
/// [`VerifiedAttachmentGrant`].
pub fn verify_attachment_grant(
    input: &AttachmentGrantVerification<'_>,
) -> Result<VerifiedAttachmentGrant, Error> {
    let grant = AttachmentGrant::decode_tbs(input.signed.tbs())?;
    if grant.encode_tbs()?.as_slice() != input.signed.tbs() {
        return Err(Error::InvalidGrant);
    }
    let expected = input.expected;
    if grant.net_id != expected.net_id {
        return Err(Error::WrongNetwork);
    }
    if grant.device_id != expected.device_id {
        return Err(Error::DeviceMismatch);
    }
    if grant.identity_generation != expected.identity_generation {
        return Err(Error::GenerationMismatch);
    }
    if grant.access_epoch != expected.access_epoch {
        return Err(Error::AccessEpochMismatch);
    }
    if grant.target_core_id != expected.target_core_id {
        return Err(Error::TargetCoreMismatch);
    }
    if grant.target_core_generation != expected.target_core_generation {
        return Err(Error::TargetGenerationMismatch);
    }
    if grant.client_nonce != expected.client_nonce || grant.server_nonce != expected.server_nonce {
        return Err(Error::NonceMismatch);
    }
    if grant.net_id != input.core.net_id
        || grant.target_core_id != input.core.core_id
        || grant.target_core_generation != input.core.identity_generation
    {
        return Err(Error::TargetCoreMismatch);
    }
    if !input.core.is_valid_at(input.now_us) {
        return Err(Error::CoreAuthorizationExpired);
    }
    let subject = grant.subject_hash()?;
    let session = derive_session_id(
        input.binding,
        grant.net_id,
        subject,
        grant.identity_generation,
        grant.access_epoch,
        grant.attach_epoch,
        grant.target_core_id,
        grant.target_core_generation,
        grant.client_nonce,
        grant.server_nonce,
    )?;
    if session != grant.session_id {
        return Err(Error::SessionMismatch);
    }
    if input.now_us < grant.not_before {
        return Err(Error::NotYetValid);
    }
    if input.now_us >= grant.expires {
        return Err(Error::Expired);
    }
    if let Some(previous) = input.previous_attach_epoch
        && grant.attach_epoch <= previous
    {
        return Err(Error::StaleAttachEpoch);
    }
    verify_dual(
        &input.core.record,
        SIGNING_DOMAIN,
        input.signed.tbs(),
        input.signed.ed25519_signature(),
        input.signed.mldsa65_signature(),
    )?;
    Ok(VerifiedAttachmentGrant {
        net_id: grant.net_id,
        attachment_id: grant.attachment_id,
        session_id: grant.session_id,
        device_id: grant.device_id,
        identity_generation: grant.identity_generation,
        access_epoch: grant.access_epoch,
        attach_epoch: grant.attach_epoch,
        target_core_id: grant.target_core_id,
        target_core_generation: grant.target_core_generation,
        client_nonce: grant.client_nonce,
        server_nonce: grant.server_nonce,
        validity: (grant.not_before, grant.expires),
        subject_hash: subject,
        policy_digest: input.core.policy_digest,
        root_fingerprint: input.core.root_fingerprint,
    })
}

fn verify_dual(
    record: &IssuerRecord,
    domain: &[u8],
    raw_statement: &[u8],
    ed25519_signature: &[u8],
    mldsa65_signature: &[u8],
) -> Result<(), Error> {
    if raw_statement.len() != ATTACHMENT_TBS_LEN {
        return Err(Error::InvalidGrant);
    }
    if ed25519_signature.is_empty() || mldsa65_signature.is_empty() {
        return Err(Error::InvalidSignatureLength);
    }
    if ed25519_signature.len() != ED25519_SIGNATURE_LEN
        || mldsa65_signature.len() != MLDSA65_SIGNATURE_LEN
    {
        return Err(Error::InvalidSignatureLength);
    }
    let ed_key = PKey::public_key_from_der(&record.ed25519_public_key_der)
        .map_err(|_| Error::KeyMismatch)?;
    let pq_key =
        PKey::public_key_from_der(&record.mldsa_public_key_der).map_err(|_| Error::KeyMismatch)?;
    if !ed_key.is_a(KeyType::ED25519) || !pq_key.is_a(KeyType::ML_DSA_65) {
        return Err(Error::KeyMismatch);
    }
    let mut message = Vec::with_capacity(domain.len() + raw_statement.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(raw_statement);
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

fn sha256(data: &[u8]) -> Result<[u8; 32], Error> {
    let digest = hash(MessageDigest::sha256(), data).map_err(|_| Error::Backend)?;
    digest.as_ref().try_into().map_err(|_| Error::Backend)
}

#[cfg(test)]
pub(crate) mod tests;
