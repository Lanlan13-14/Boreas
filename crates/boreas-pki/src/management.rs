//! ML-DSA-65-only management-object verification and issuer authorization.
//!
//! This module is compiled only with the `openssl-backend` feature because it performs
//! actual ML-DSA-65 signature verification through OpenSSL 3.5+. Verification and
//! authorization are deliberately separate: a cryptographically valid signature is
//! never sufficient unless the issuer, generation, object type, target core, scope,
//! network and freshness checks also pass.
//!
//! The envelope is `boreas_proto::messages::SignedObject`, whose total cap is 16 KiB.
//! Every signer carries exactly one mandatory ML-DSA signature; v1 dual-signed
//! envelopes are rejected by the version gate in the proto decoder. Signatures cover
//! the exact original TBS bytes; decode requires canonical byte-for-byte re-encoding.
//!
//! Trust boundary: [`IssuerRecord`] values are provisioned trust anchors. This module
//! checks object authority, scope and signature possession; it does not parse or validate
//! X.509 chains and does not replace NetworkRoot/RootAuthorization. A caller that treats
//! arbitrary issuer records as a chain widens the trust boundary incorrectly.
//!
//! Durability boundary: generic replay is process-local. The dedicated Linux Core mesh
//! enables a bounded ledger for CoreLSAs only, committing each head or conflict pair
//! before exposing the result.
//!
//! `AttachmentLease` uses two ML-DSA signers: the Primary is checked against the
//! IdentityAuthority-bound NodeIdentity key and the CoSign against the target Core's
//! `CoreOperationalKey`. A forwarding Core cannot add a signer.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

use boreas_proto::messages::{MAX_SIGNED_OBJECT_LEN, SignedObject, SignerRole, SignerSignatures};
use boreas_proto::objects::{
    self, ManagementObject, MldsaParameterSet, NodeIdentity, NodeRole as ObjectNodeRole,
    ObjectBody, ObjectType, SubjectIdentity,
};
use openssl::hash::{MessageDigest, hash};
use openssl::pkey::{KeyType, PKey, Private};
use openssl::sign::{Signer, Verifier};

use crate::{
    Authority, NodeRole, VerifiedNetworkPolicy, root_authorization::VerifiedIssuerAuthorization,
};

/// Whether a non-default overlay NodeIdentity carries an explicit
/// authorization for `policy_digest`: offline migration evidence whose
/// destination half is this digest, or a fresh policy binding equal to it.
fn overlay_binding_matches(object: &ManagementObject, policy_digest: [u8; 32]) -> bool {
    let [extension] = object.extensions.as_slice() else {
        return false;
    };
    if !extension.critical {
        return false;
    }
    if extension.id == objects::OVERLAY_POLICY_BINDING_EXTENSION {
        extension.value.as_slice() == policy_digest
    } else if extension.id == objects::OFFLINE_IPV4_POOL_MIGRATION_EXTENSION {
        extension.value.len() == 64 && extension.value[..32] == policy_digest
    } else {
        false
    }
}

mod pool_migration;
pub use pool_migration::verify_ipv4_pool_migration;
pub(crate) use pool_migration::verify_migration_objects;

/// Candidate management-object schema version used by `boreas-proto`.
/// v2 is ML-DSA-65-only: v1 dual-signed (Ed25519 + ML-DSA) envelopes are
/// rejected, never fallen back to.
pub const MANAGEMENT_SCHEMA_VERSION: u16 = 2;
/// Total signed-object container cap from the master plan and the 16 KiB
/// `DirectoryPage` single-object cap. The TBS budget is this total minus the
/// actual signature envelope and container headers; layers must not each add 16 KiB.
pub const MAX_SIGNED_OBJECT_BYTES: usize = MAX_SIGNED_OBJECT_LEN;
/// Bounded provisioned issuer list, to keep a malicious-but-authorized issuer
/// provisioning stream from growing trust memory without limit.
pub const MAX_TRUSTED_ISSUERS: usize = 256;
/// Bounded replay/equivocation slot table. Route grants can address many prefixes,
/// so the table needs its own cap rather than assuming one entry per issuer.
pub const MAX_REPLAY_SLOTS: usize = 16_384;
/// Maximum verified NodeIdentity records retained for Lease two-party verification.
pub const MAX_NODE_IDENTITIES: usize = 4_096;
const MAX_SCOPE_ROLES: usize = 3;
const MAX_SCOPE_CORES: usize = 16;
const MAX_SCOPE_PREFIXES: usize = 256;

const MLDSA65_SIGNATURE_LEN: usize = 3309;
const MLDSA87_SIGNATURE_LEN: usize = 4627;
const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
const MAX_ISSUER_KEY_ID_LEN: usize = 64;
const MAX_PUBLIC_KEY_DER_LEN: usize = 4096;
const MAX_SCOPE_LEN: usize = 1024;
const MAX_PREFIX_LEN: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ObjectTooLarge,
    MalformedObject,
    NonCanonicalObject,
    WrongNetwork,
    NotYetValid,
    Expired,
    UnknownIssuer,
    UnknownNodeIdentity,
    StaleNodeIdentity,
    IssuerGenerationMismatch,
    IssuerNotValid,
    UnauthorizedObjectType,
    OutOfScope,
    InvalidIdentityKey,
    InvalidIssuerKey,
    MalformedSignedObject,
    ImproperSignerRole,
    MlDsaParameterMismatch,
    InvalidEd25519Signature,
    InvalidMlDsaSignature,
    SignatureBackend,
    StaleSequence,
    IssuedAtRegression,
    Equivocation,
    CoreLsaState,
    UnsupportedTwoPartyObject,
    DuplicateIssuer,
    TrustFull,
    ReplayFull,
    InvalidIssuerRecord,
    InvalidPrefix,
    InvalidTemplate,
    InvalidValidity,
    InvalidPoolMigration,
    /// A non-default overlay identity whose policy binding does not match
    /// the verified policy presented to the runtime entry point.
    OverlayPolicyMismatch,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// A canonical prefix pool entry for a RouteAuthority scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowedPrefix {
    bytes: Vec<u8>,
    prefix_len: u8,
}
impl AllowedPrefix {
    pub fn new(bytes: Vec<u8>, prefix_len: u8) -> Result<Self, Error> {
        if !matches!(bytes.len(), 4 | 16) || usize::from(prefix_len) > MAX_PREFIX_LEN {
            return Err(Error::InvalidPrefix);
        }
        if usize::from(prefix_len) > bytes.len() * 8 {
            return Err(Error::InvalidPrefix);
        }
        // Route prefixes in the plan are at least /8 (IPv4) and /48 (IPv6); reject
        // overly broad scopes rather than silently authorizing most of the address space.
        let minimum = if bytes.len() == 4 { 8 } else { 48 };
        if prefix_len < minimum || !host_bits_zero(&bytes, prefix_len) {
            return Err(Error::InvalidPrefix);
        }
        Ok(Self { bytes, prefix_len })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
    pub(crate) fn contains(&self, candidate: &Self) -> bool {
        self.bytes.len() == candidate.bytes.len()
            && candidate.prefix_len >= self.prefix_len
            && prefix_matches(&self.bytes, &candidate.bytes, self.prefix_len)
    }
}

/// Explicit issuer authority scope. Empty role/core/prefix sets authorize nothing.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IssuerScope {
    pub allowed_roles: Vec<NodeRole>,
    pub allowed_home_cores: Vec<u8>,
    pub allowed_prefixes: Vec<AllowedPrefix>,
}
impl IssuerScope {
    pub fn for_identity(roles: Vec<NodeRole>, home_cores: Vec<u8>) -> Result<Self, Error> {
        if roles.len() > MAX_SCOPE_ROLES
            || home_cores.len() > MAX_SCOPE_CORES
            || home_cores.iter().any(|core| !(1..=16).contains(core))
        {
            return Err(Error::InvalidIssuerRecord);
        }
        Ok(Self {
            allowed_roles: roles,
            allowed_home_cores: home_cores,
            allowed_prefixes: Vec::new(),
        })
    }
    pub fn for_route(prefixes: Vec<AllowedPrefix>) -> Result<Self, Error> {
        if prefixes.len() > MAX_SCOPE_PREFIXES {
            return Err(Error::InvalidIssuerRecord);
        }
        Ok(Self {
            allowed_roles: Vec::new(),
            allowed_home_cores: Vec::new(),
            allowed_prefixes: prefixes,
        })
    }
}

/// Provisioned issuer trust record. The public keys are DER SubjectPublicKeyInfo values
/// imported and type-checked by `add_issuer`; they are never raw attacker-supplied blobs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuerRecord {
    pub issuer_key_id: Vec<u8>,
    pub issuer_generation: u64,
    pub authority: Authority,
    pub mldsa_parameter_set: MldsaParameterSet,
    pub mldsa_public_key_der: Vec<u8>,
    pub scope: IssuerScope,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedObject {
    /// Authenticated authority of the issuer, never inferred from the subject.
    issuer_authority: Authority,
    /// SHA-256 of the exact TBS bytes; also the candidate `object_id` rule.
    object_id: [u8; 32],
    object: ManagementObject,
    /// Exact original TBS bytes; never a re-encoded substitute.
    raw_tbs: Vec<u8>,
    /// Parsed proto `SignedObject` carrying the exact raw TBS and every signer.
    signed_object: SignedObject,
    /// Exact original envelope bytes, retained so a directory can persist the full
    /// object and preserve both sides of an equivocation instead of only the TBS.
    raw_signed_object: Vec<u8>,
    /// True when the exact same `(logical slot, seq, TBS)` was already accepted.
    duplicate: bool,
    /// Exclusive UTC cutoff: the earlier of object and issuer delegation expiry.
    valid_until: u64,
}
impl VerifiedObject {
    pub fn issuer_authority(&self) -> Authority {
        self.issuer_authority
    }

    pub fn object_id(&self) -> [u8; 32] {
        self.object_id
    }
    pub fn object(&self) -> &ManagementObject {
        &self.object
    }
    pub fn raw_tbs(&self) -> &[u8] {
        &self.raw_tbs
    }
    pub fn signed_object(&self) -> &SignedObject {
        &self.signed_object
    }
    pub fn raw_signed_object(&self) -> &[u8] {
        &self.raw_signed_object
    }
    /// Exclusive UTC cutoff for this object, including any root delegation.
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }
    pub fn is_duplicate(&self) -> bool {
        self.duplicate
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum ReplayKey {
    NodeIdentity(u16),
    CoreLsa(u8),
    RouteGrant {
        issuer_key_id: Vec<u8>,
        subject_node_id: u16,
        prefix: Vec<u8>,
        prefix_len: u8,
    },
    DirectGrant {
        issuer_key_id: Vec<u8>,
        subject_node_id: u16,
    },
    Lease {
        node_id: u16,
    },
    StatusSnapshot,
}
#[derive(Clone, Copy, Debug)]
struct ReplayState {
    version: (u64, u64),
    issued_at: u64,
    object_id: [u8; 32],
    conflicted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TrustedIssuer {
    record: IssuerRecord,
    /// `None` is reserved for explicitly provisioned out-of-band anchors.
    validity: Option<(u64, u64)>,
    /// Present only for a verified root delegation; out-of-band anchors cannot
    /// be silently upgraded to v3 NetworkRoot-authorized identities.
    root_fingerprint: Option<[u8; 32]>,
}

/// Stateful verifier with provisioned issuer records and per-logical-slot replay watermarks.
///
/// Generic replay is process-local. On Linux, mesh callers may opt into the
/// durable CoreLSA ledger before verifying their first LSA.
#[derive(Debug)]
pub struct ManagementTrust {
    net_id: [u8; 16],
    issuers: BTreeMap<Vec<u8>, TrustedIssuer>,
    /// Only NodeIdentity records accepted through this verifier; a Lease Primary key is
    /// never taken from an unsigned caller-supplied map.
    node_identities: BTreeMap<u16, NodeIdentity>,
    node_identity_raw: BTreeMap<u16, Vec<u8>>,
    replay: BTreeMap<ReplayKey, ReplayState>,
    /// Last conflicting envelope bytes for the generic replay API.
    conflict_evidence: Option<Vec<u8>>,
    #[cfg(target_os = "linux")]
    core_lsa_ledger: Option<crate::core_lsa_store::Ledger>,
}
impl ManagementTrust {
    pub fn new(net_id: [u8; 16]) -> Self {
        Self {
            net_id,
            issuers: BTreeMap::new(),
            node_identities: BTreeMap::new(),
            node_identity_raw: BTreeMap::new(),
            replay: BTreeMap::new(),
            conflict_evidence: None,
            #[cfg(target_os = "linux")]
            core_lsa_ledger: None,
        }
    }
    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }
    pub fn issuer_count(&self) -> usize {
        self.issuers.len()
    }
    /// Require every installed issuer to originate from this exact verified
    /// root delegation. Empty/OOB trust cannot satisfy v3 admission.
    pub fn is_bound_to_network_root(&self, root: [u8; 32]) -> bool {
        !self.issuers.is_empty()
            && self.issuers.values().all(|issuer| issuer.root_fingerprint == Some(root))
    }

    pub(crate) fn same_issuers(&self, expected: &Self) -> bool {
        self.net_id == expected.net_id && self.issuers == expected.issuers
    }
    /// Full envelope bytes of the most recent equivocation, if any.
    pub fn conflict_evidence(&self) -> Option<&[u8]> {
        self.conflict_evidence.as_deref()
    }
    /// Verified NodeIdentity used for the Lease Primary signer, if already accepted.
    pub fn node_identity(&self, node_id: u16) -> Option<&NodeIdentity> {
        self.node_identities.get(&node_id)
    }

    /// Whether an already-verified identity is still the live process-local
    /// watermark for its node. Callers must separately verify a signature and
    /// check revocation and expiry; this is not durable replay state.
    pub fn is_current_identity(&self, node_id: u16, object_id: [u8; 32]) -> bool {
        self.replay
            .get(&ReplayKey::NodeIdentity(node_id))
            .is_some_and(|head| !head.conflicted && head.object_id == object_id)
    }

    /// Check a previously verified LSA against the current process-local slot.
    pub fn is_current_core_lsa(&self, core_id: u8, object_id: [u8; 32]) -> bool {
        #[cfg(target_os = "linux")]
        if self
            .core_lsa_ledger
            .as_ref()
            .is_some_and(|ledger| ledger.blocked)
        {
            return false;
        }
        self.replay
            .get(&ReplayKey::CoreLsa(core_id))
            .is_some_and(|head| !head.conflicted && head.object_id == object_id)
    }

    /// Provision an out-of-band trust anchor with no root-delegation window.
    /// Use [`Self::add_verified_issuer`] for root-delegated trust instead.
    pub fn add_issuer(&mut self, issuer: IssuerRecord) -> Result<(), Error> {
        self.insert_issuer(issuer, None, None)
    }

    /// Install a verifier-produced root authorization, retaining its exclusive validity window.
    pub fn add_verified_issuer(
        &mut self,
        authorization: &VerifiedIssuerAuthorization,
    ) -> Result<(), Error> {
        if authorization.net_id() != self.net_id {
            return Err(Error::WrongNetwork);
        }
        self.insert_issuer(
            authorization.issuer_record(),
            Some(authorization.validity()),
            Some(authorization.root_fingerprint()),
        )
    }

    fn insert_issuer(
        &mut self,
        issuer: IssuerRecord,
        validity: Option<(u64, u64)>,
        root_fingerprint: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        if issuer.issuer_key_id.is_empty()
            || issuer.issuer_key_id.len() > MAX_ISSUER_KEY_ID_LEN
            || issuer.issuer_generation == 0
            || issuer.mldsa_parameter_set != MldsaParameterSet::Mldsa65
            || issuer.mldsa_public_key_der.is_empty()
            || issuer.mldsa_public_key_der.len() > MAX_PUBLIC_KEY_DER_LEN
        {
            return Err(Error::InvalidIssuerRecord);
        }
        if issuer.scope.allowed_roles.len() > MAX_SCOPE_ROLES
            || issuer.scope.allowed_home_cores.len() > MAX_SCOPE_CORES
            || issuer.scope.allowed_prefixes.len() > MAX_SCOPE_PREFIXES
            || issuer
                .scope
                .allowed_home_cores
                .iter()
                .any(|core| !(1..=16).contains(core))
        {
            return Err(Error::InvalidIssuerRecord);
        }
        if self.issuers.contains_key(&issuer.issuer_key_id) {
            return Err(Error::DuplicateIssuer);
        }
        if self.issuers.len() >= MAX_TRUSTED_ISSUERS {
            return Err(Error::TrustFull);
        }
        if let Authority::CoreOperationalKey { core_id } = issuer.authority
            && !(1..=16).contains(&core_id)
        {
            return Err(Error::InvalidIssuerRecord);
        }
        if !key_matches(
            &issuer.mldsa_public_key_der,
            mldsa_key_type(issuer.mldsa_parameter_set),
        ) {
            return Err(Error::InvalidIssuerKey);
        }
        self.issuers
            .insert(issuer.issuer_key_id.clone(), TrustedIssuer {
                record: issuer,
                validity,
                root_fingerprint,
            });
        Ok(())
    }

    /// Verify both signatures over the exact TBS and apply issuer/object/scope/replay policy.
    ///
    /// `now_us` is trusted UTC microseconds supplied by the caller; it is not a local
    /// monotonic clock and it is not silently clamped.
    pub fn verify_and_authorize(
        &mut self,
        raw_signed_object: &[u8],
        now_us: u64,
    ) -> Result<VerifiedObject, Error> {
        self.verify_with_issuer_time(raw_signed_object, now_us, now_us)
    }

    /// Policy-bound verification: the overlay and the expected policy digest
    /// come from the caller's already verified [`crate::VerifiedNetworkContext`],
    /// never from the identity bytes. Non-default NodeIdentity objects must
    /// carry either offline migration evidence for this exact policy digest
    /// or a fresh policy-binding extension naming it; anything else fails
    /// closed. Non-identity objects keep the default-overlay wire rules.
    pub fn verify_and_authorize_in_policy(
        &mut self,
        raw_signed_object: &[u8],
        policy: &crate::VerifiedNetworkContext,
        now_us: u64,
    ) -> Result<VerifiedObject, Error> {
        if self.net_id != policy.net_id() {
            return Err(Error::WrongNetwork);
        }
        let overlay = crate::OverlayPrefix::new(policy.overlay_base(), crate::OverlayPrefix::PREFIX_LEN)
            .map_err(|_| Error::InvalidPrefix)?;
        if overlay == crate::OverlayPrefix::DEFAULT {
            return self.verify_with_issuer_time(raw_signed_object, now_us, now_us);
        }
        let (start, end) = policy.validity();
        if now_us < start || now_us >= end {
            return Err(Error::Expired);
        }
        match SignedObject::decode(raw_signed_object) {
            Ok(signed) if signed.object_type != ObjectType::NodeIdentity => {
                return self.verify_with_issuer_time(raw_signed_object, now_us, now_us);
            }
            _ => {}
        }
        let verified = self.authenticate_in_overlay(raw_signed_object, now_us, now_us, None, overlay)?;
        let issuer = self.issuers.get(&verified.object.issuer_key_id).ok_or(Error::UnknownIssuer)?;
        if issuer.root_fingerprint != Some(policy.root_key_fingerprint())
            || !overlay_binding_matches(&verified.object, policy.policy_digest())
        {
            return Err(Error::OverlayPolicyMismatch);
        }
        self.record_verified(raw_signed_object, verified)
    }

    /// Reauthenticate a current v3 identity under the exact verified policy's
    /// root delegation, without advancing any replay watermark. This is not a
    /// status, membership or routing permission. OOB `add_issuer` anchors are
    /// intentionally insufficient for this API.
    pub fn revalidate_node_identity(
        &self,
        raw: &[u8],
        policy: &crate::VerifiedNetworkContext,
        now: u64,
    ) -> Result<VerifiedObject, Error> {
        if self.net_id != policy.net_id() {
            return Err(Error::WrongNetwork);
        }
        let (start, end) = policy.validity();
        if now < start || now >= end {
            return Err(Error::Expired);
        }
        let overlay = crate::OverlayPrefix::new(policy.overlay_base(), crate::OverlayPrefix::PREFIX_LEN)
            .map_err(|_| Error::InvalidPrefix)?;
        let mut verified = self.authenticate_in_overlay(raw, now, now, None, overlay)?;
        if overlay != crate::OverlayPrefix::DEFAULT {
            let ObjectBody::NodeIdentity(_) = &verified.object.body else {
                return Err(Error::UnknownNodeIdentity);
            };
            if !overlay_binding_matches(&verified.object, policy.policy_digest()) {
                return Err(Error::OverlayPolicyMismatch);
            }
        }
        let ObjectBody::NodeIdentity(node) = &verified.object.body else {
            return Err(Error::UnknownNodeIdentity);
        };
        let issuer = self.issuers.get(&verified.object.issuer_key_id)
            .ok_or(Error::UnknownIssuer)?;
        if issuer.root_fingerprint != Some(policy.root_key_fingerprint()) {
            return Err(Error::OutOfScope);
        }
        if !self.is_current_identity(node.node_id, verified.object_id) {
            return Err(Error::StaleNodeIdentity);
        }
        verified.valid_until = verified.valid_until.min(end);
        Ok(verified)
    }

    /// Revalidate an exact cached attachment lease without changing replay
    /// state. The original lease and both authorizations must still be live.
    #[cfg(target_os = "linux")]
    pub fn revalidate_attachment_lease(
        &self,
        raw: &[u8],
        raw_identity: &[u8],
        now: u64,
    ) -> Result<VerifiedObject, Error> {
        let verified = self.authenticate_at(raw, now, now, None)?;
        let ObjectBody::AttachmentLease(lease) = &verified.object.body else {
            return Err(Error::UnauthorizedObjectType);
        };
        let identity = self.authenticate_at(raw_identity, now, now, None)?;
        let ObjectBody::NodeIdentity(node) = &identity.object.body else {
            return Err(Error::UnknownNodeIdentity);
        };
        if node.node_id != lease.node_id || node.identity_generation != lease.identity_generation
            || !self.is_current_identity(node.node_id, identity.object_id)
        {
            return Err(Error::StaleNodeIdentity);
        }
        let key = replay_key(&verified.object)?;
        if !self.replay.get(&key).is_some_and(|head| !head.conflicted
            && head.object_id == verified.object_id)
        {
            return Err(Error::StaleSequence);
        }
        Ok(verified)
    }

    /// Attach a private, exclusively locked ledger before the first CoreLSA.
    /// Reverify every stored envelope at its historical signed time, reject a
    /// future-dated head and refuse service if an authenticated fork is present.
    /// Returned heads are replay floors, not proof of current authorization.
    #[cfg(target_os = "linux")]
    pub fn open_core_lsa_ledger(
        &mut self,
        path: &std::path::Path,
        owner: u32,
        root: [u8; 32],
        local: u8,
        now: u64,
    ) -> Result<Vec<(u8, VerifiedObject)>, Error> {
        use crate::core_lsa_store::Ledger;

        if self.core_lsa_ledger.is_some()
            || self
                .replay
                .keys()
                .any(|key| matches!(key, ReplayKey::CoreLsa(_)))
        {
            return Err(Error::CoreLsaState);
        }
        let ledger =
            Ledger::open(path, owner, self.net_id, root, local).map_err(|_| Error::CoreLsaState)?;
        let authenticate = |raw: &[u8], core| {
            let signed = SignedObject::decode(raw).map_err(|_| Error::CoreLsaState)?;
            let issued = objects::decode_tbs(&signed.raw_tbs)
                .map_err(|_| Error::CoreLsaState)?
                .issued_at;
            if issued > now {
                return Err(Error::CoreLsaState);
            }
            self.authenticate_at(raw, issued, issued, Some(core))
                .map_err(|_| Error::CoreLsaState)
        };
        let mut heads = Vec::with_capacity(ledger.heads.len());
        let mut conflicted = false;
        for (&core, pair) in &ledger.heads {
            let head = authenticate(&pair.head, core)?;
            if let Some(other) = &pair.conflict {
                let other = authenticate(other, core)?;
                if lsa_version(&head) != lsa_version(&other) || head.object_id == other.object_id {
                    return Err(Error::CoreLsaState);
                }
                conflicted = true;
            }
            heads.push((core, head));
        }
        if conflicted {
            return Err(Error::Equivocation);
        }
        if ledger.conflict_pending || self.replay.len() + heads.len() > MAX_REPLAY_SLOTS {
            return Err(Error::CoreLsaState);
        }
        for (core, head) in &heads {
            self.record_replay(
                ReplayKey::CoreLsa(*core),
                lsa_version(head),
                head.object.issued_at,
                head.object_id,
            )?;
        }
        self.core_lsa_ledger = Some(ledger);
        Ok(heads)
    }

    /// Authenticate an LSA for this exact Core before changing any replay slot.
    /// `StaleSequence` is returned only after successful signature/authority checks.
    pub fn verify_core_lsa(
        &mut self,
        raw_signed_object: &[u8],
        core_id: u8,
        now_us: u64,
    ) -> Result<VerifiedObject, Error> {
        self.verify_at(raw_signed_object, now_us, now_us, Some(core_id))
    }

    /// The status store can authenticate evidence at its signed time while still
    /// checking delegation expiry against a separate, conservative UTC bound.
    pub(crate) fn verify_with_issuer_time(
        &mut self,
        raw_signed_object: &[u8],
        object_now_us: u64,
        issuer_now_us: u64,
    ) -> Result<VerifiedObject, Error> {
        self.verify_at(raw_signed_object, object_now_us, issuer_now_us, None)
    }

    fn verify_at(
        &mut self,
        raw_signed_object: &[u8],
        object_now_us: u64,
        issuer_now_us: u64,
        expected_lsa_core: Option<u8>,
    ) -> Result<VerifiedObject, Error> {
        self.verify_at_in_overlay(
            raw_signed_object,
            object_now_us,
            issuer_now_us,
            expected_lsa_core,
            crate::OverlayPrefix::DEFAULT,
        )
    }

    fn verify_at_in_overlay(
        &mut self,
        raw_signed_object: &[u8],
        object_now_us: u64,
        issuer_now_us: u64,
        expected_lsa_core: Option<u8>,
        overlay: crate::OverlayPrefix,
    ) -> Result<VerifiedObject, Error> {
        let verified = self.authenticate_in_overlay(
            raw_signed_object,
            object_now_us,
            issuer_now_us,
            expected_lsa_core,
            overlay,
        )?;
        self.record_verified(raw_signed_object, verified)
    }

    fn record_verified(
        &mut self,
        raw_signed_object: &[u8],
        mut verified: VerifiedObject,
    ) -> Result<VerifiedObject, Error> {
        #[cfg(target_os = "linux")]
        if let ObjectBody::CoreLsa(lsa) = &verified.object.body {
            self.persist_core_lsa(lsa.core_id, &verified)?;
        }
        verified.duplicate = match self.record_replay(
            replay_key(&verified.object)?,
            lsa_version(&verified),
            verified.object.issued_at,
            verified.object_id,
        ) {
            Ok(duplicate) => duplicate,
            Err(Error::Equivocation) => {
                self.conflict_evidence = Some(raw_signed_object.to_vec());
                return Err(Error::Equivocation);
            }
            Err(error) => return Err(error),
        };
        if let ObjectBody::NodeIdentity(node) = &verified.object.body {
            self.node_identities.insert(node.node_id, node.clone());
            self.node_identity_raw.insert(node.node_id, raw_signed_object.to_vec());
        }
        Ok(verified)
    }

    pub(crate) fn authenticate_at(
        &self,
        raw_signed_object: &[u8],
        object_now_us: u64,
        issuer_now_us: u64,
        expected_lsa_core: Option<u8>,
    ) -> Result<VerifiedObject, Error> {
        self.authenticate_in_overlay(
            raw_signed_object,
            object_now_us,
            issuer_now_us,
            expected_lsa_core,
            crate::OverlayPrefix::DEFAULT,
        )
    }

    fn authenticate_in_overlay(
        &self,
        raw_signed_object: &[u8],
        object_now_us: u64,
        issuer_now_us: u64,
        expected_lsa_core: Option<u8>,
        overlay: crate::OverlayPrefix,
    ) -> Result<VerifiedObject, Error> {
        if raw_signed_object.is_empty() || raw_signed_object.len() > MAX_SIGNED_OBJECT_BYTES {
            return Err(Error::ObjectTooLarge);
        }
        let base = overlay.base();
        let signed = SignedObject::decode_for_overlay(raw_signed_object, base)
            .map_err(|_| Error::MalformedSignedObject)?;
        let raw_tbs = signed.raw_tbs.clone();
        let object =
            objects::decode_tbs_for_overlay(&raw_tbs, base).map_err(|_| Error::MalformedObject)?;
        let canonical =
            objects::encode_tbs_for_overlay(&object, base).map_err(|_| Error::MalformedObject)?;
        if canonical != raw_tbs {
            return Err(Error::NonCanonicalObject);
        }
        if object.net_id != self.net_id {
            return Err(Error::WrongNetwork);
        }
        if object_now_us < object.issued_at {
            return Err(Error::NotYetValid);
        }
        if object_now_us >= object.expires {
            return Err(Error::Expired);
        }
        let issuer = self
            .issuers
            .get(&object.issuer_key_id)
            .cloned()
            .ok_or(Error::UnknownIssuer)?;
        let mut valid_until = if let Some((not_before, expires)) = issuer.validity {
            // A grant cannot retroactively authorize an object signed before
            // its delegation started, even when reception is inside the grant.
            if object.issued_at < not_before || issuer_now_us.max(object_now_us) >= expires {
                return Err(Error::IssuerNotValid);
            }
            object.expires.min(expires)
        } else {
            object.expires
        };
        let issuer = issuer.record;
        if object.issuer_generation != issuer.issuer_generation {
            return Err(Error::IssuerGenerationMismatch);
        }
        if let Some(expected) = expected_lsa_core
            && !matches!(&object.body, ObjectBody::CoreLsa(lsa) if lsa.core_id == expected)
        {
            return Err(Error::OutOfScope);
        }
        let kind = object_kind(&object.body)?;
        let is_lease = matches!(&object.body, ObjectBody::AttachmentLease(_));
        let expected_signers = if is_lease { 2 } else { 1 };
        if signed.signers.len() != expected_signers {
            return Err(Error::ImproperSignerRole);
        }
        let target_core_id = target_core_id(issuer.authority, &object.body);
        if !crate::may_issue_for_core(issuer.authority, kind, target_core_id) {
            return Err(Error::UnauthorizedObjectType);
        }
        authorize_scope(&issuer, &object)?;
        if let ObjectBody::NodeIdentity(node) = &object.body
            && !self.node_identities.contains_key(&node.node_id)
            && self.node_identities.len() >= MAX_NODE_IDENTITIES
        {
            return Err(Error::ReplayFull);
        }
        let message = objects::signature_input(
            &raw_tbs,
            object.body.object_type(),
            MANAGEMENT_SCHEMA_VERSION,
        )
        .map_err(|_| Error::MalformedObject)?;
        if is_lease {
            valid_until = valid_until.min(self.verify_lease(
                &object, &issuer, &signed, &message, object_now_us, issuer_now_us,
            )?);
        } else {
            verify_signer_signatures(&issuer, &message, &signed.signers[0], SignerRole::Primary)?;
        }
        Ok(VerifiedObject {
            issuer_authority: issuer.authority,
            object_id: sha256(&raw_tbs)?,
            object,
            raw_tbs,
            signed_object: signed,
            raw_signed_object: raw_signed_object.to_vec(),
            duplicate: false,
            valid_until,
        })
    }

    #[cfg(target_os = "linux")]
    fn persist_core_lsa(&mut self, core: u8, candidate: &VerifiedObject) -> Result<(), Error> {
        use crate::core_lsa_store::Pair;

        let Some(ledger) = &mut self.core_lsa_ledger else {
            return Ok(());
        };
        if ledger.blocked {
            return Err(Error::CoreLsaState);
        }
        let raw = candidate.raw_signed_object();
        let key = ReplayKey::CoreLsa(core);
        match self.replay.get(&key) {
            Some(current) if current.conflicted => return Err(Error::Equivocation),
            Some(current) if lsa_version(candidate) < current.version => {
                return Err(Error::StaleSequence);
            }
            Some(current) if lsa_version(candidate) == current.version => {
                if candidate.object_id() == current.object_id {
                    return Ok(());
                }
                if ledger.mark_conflict().is_err() {
                    // Still try to persist the full immutable pair. A durable
                    // image on its own is also enough to reject on reopen.
                    ledger.blocked = true;
                }
                let Some(pair) = ledger.heads.get_mut(&core) else {
                    ledger.blocked = true;
                    return Err(Error::CoreLsaState);
                };
                pair.conflict = Some(raw.to_vec());
            }
            Some(current) if candidate.object().issued_at < current.issued_at => {
                return Err(Error::IssuedAtRegression);
            }
            current => {
                if current.is_none() && self.replay.len() >= MAX_REPLAY_SLOTS {
                    return Err(Error::ReplayFull);
                }
                ledger.heads.insert(core, Pair {
                    head: raw.to_vec(),
                    conflict: None,
                });
            }
        }
        if ledger.commit().is_err() {
            ledger.blocked = true;
            return Err(Error::CoreLsaState);
        }
        Ok(())
    }

    /// True two-party AttachmentLease authorization: the Primary signer must be the
    /// already-verified NodeIdentity's Ed25519 + ML-DSA keys, and the CoSign signer must
    /// be the target CoreOperationalKey. Both signatures cover the same TBS.
    fn verify_lease(
        &self,
        object: &ManagementObject,
        issuer: &IssuerRecord,
        signed: &SignedObject,
        message: &[u8],
        object_now_us: u64,
        issuer_now_us: u64,
    ) -> Result<u64, Error> {
        let ObjectBody::AttachmentLease(body) = &object.body else {
            return Err(Error::UnsupportedTwoPartyObject);
        };
        if signed.signers.len() != 2 {
            return Err(Error::ImproperSignerRole);
        }
        let primary = &signed.signers[0];
        let co_sign = &signed.signers[1];
        if primary.role != SignerRole::Primary || co_sign.role != SignerRole::CoSign {
            return Err(Error::ImproperSignerRole);
        }
        let node = self
            .node_identities
            .get(&body.node_id)
            .ok_or(Error::UnknownNodeIdentity)?;
        if node.identity_generation != body.identity_generation {
            return Err(Error::StaleNodeIdentity);
        }
        let raw = self.node_identity_raw.get(&body.node_id).ok_or(Error::UnknownNodeIdentity)?;
        let identity = self.authenticate_at(raw, object_now_us, issuer_now_us, None)?;
        if !self.is_current_identity(body.node_id, identity.object_id) {
            return Err(Error::StaleNodeIdentity);
        }
        verify_node_signatures(node, message, primary)?;
        verify_signer_signatures(issuer, message, co_sign, SignerRole::CoSign)?;
        Ok(identity.valid_until())
    }

    /// Test convenience that binds the separately supplied TBS to the envelope's exact
    /// `raw_tbs` before verification. Negative tests that intend to change signed bytes
    /// must mutate the envelope's raw TBS and re-encode it; a mismatched argument fails.
    #[cfg(test)]
    fn verify_test(
        &mut self,
        raw_tbs: &[u8],
        raw_signed: &[u8],
        now_us: u64,
    ) -> Result<VerifiedObject, Error> {
        let signed = SignedObject::decode(raw_signed).map_err(|_| Error::MalformedSignedObject)?;
        if signed.raw_tbs.as_slice() != raw_tbs {
            return Err(Error::NonCanonicalObject);
        }
        self.verify_and_authorize(raw_signed, now_us)
    }

    fn record_replay(
        &mut self,
        key: ReplayKey,
        version: (u64, u64),
        issued_at: u64,
        object_id: [u8; 32],
    ) -> Result<bool, Error> {
        let replay_full = self.replay.len() >= MAX_REPLAY_SLOTS;
        match self.replay.entry(key) {
            Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                if state.conflicted {
                    return Err(Error::Equivocation);
                }
                if version < state.version {
                    return Err(Error::StaleSequence);
                }
                if version == state.version {
                    if state.object_id == object_id {
                        return Ok(true);
                    }
                    // Freeze this slot on same-version, different TBS bytes.
                    state.conflicted = true;
                    return Err(Error::Equivocation);
                }
                if issued_at < state.issued_at {
                    return Err(Error::IssuedAtRegression);
                }
                state.version = version;
                state.issued_at = issued_at;
                state.object_id = object_id;
                Ok(false)
            }
            Entry::Vacant(entry) => {
                if replay_full {
                    return Err(Error::ReplayFull);
                }
                entry.insert(ReplayState {
                    version,
                    issued_at,
                    object_id,
                    conflicted: false,
                });
                Ok(false)
            }
        }
    }
}

fn lsa_version(object: &VerifiedObject) -> (u64, u64) {
    match &object.object.body {
        ObjectBody::CoreLsa(lsa) => (lsa.core_generation, object.object.seq),
        ObjectBody::AttachmentLease(lease) => (lease.identity_generation, lease.attach_generation),
        _ => (0, object.object.seq),
    }
}

/// Verify a persisted proto `SignedObject` against a trust store containing the
/// signing authority. The exact envelope bytes are decoded by the proto parser and
/// retained in [`VerifiedObject::raw_signed_object`].
pub fn verify_signed_identity(
    trust: &mut ManagementTrust,
    raw_signed: &[u8],
    now_us: u64,
) -> Result<VerifiedObject, Error> {
    trust.verify_and_authorize(raw_signed, now_us)
}

/// Inputs controlled by the enrollment transaction, not by an untrusted CSR subject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityTemplate {
    pub node_id: u16,
    pub home_core_id: u8,
    pub vip_octet: u8,
    pub role: NodeRole,
    pub identity_generation: u64,
    pub not_before_us: u64,
    pub expires_us: u64,
    pub scope: Vec<u8>,
}

/// Offline IdentityAuthority signing boundary.
///
/// Private keys are loaded from PKCS#8 DER and type-checked. There is no public constructor
/// that accepts a caller-supplied "already signed" blob, and no unchecked test bypass in
/// non-test builds. Signing produces an ML-DSA-65-signed NodeIdentity object; it does not issue a
/// TLS certificate, which remains a separate certificate-profile integration step.
pub struct IdentityAuthority {
    net_id: [u8; 16],
    issuer_key_id: Vec<u8>,
    issuer_generation: u64,
    mldsa: PKey<Private>,
}
impl IdentityAuthority {
    pub fn from_pkcs8_der(
        net_id: [u8; 16],
        issuer_key_id: Vec<u8>,
        issuer_generation: u64,
        mldsa_pkcs8_der: &[u8],
    ) -> Result<Self, Error> {
        if issuer_key_id.is_empty()
            || issuer_key_id.len() > MAX_ISSUER_KEY_ID_LEN
            || issuer_generation == 0
        {
            return Err(Error::InvalidIssuerRecord);
        }
        let mldsa =
            PKey::private_key_from_der(mldsa_pkcs8_der).map_err(|_| Error::InvalidIssuerKey)?;
        if !mldsa.is_a(KeyType::ML_DSA_65) {
            return Err(Error::InvalidIssuerKey);
        }
        Ok(Self {
            net_id,
            issuer_key_id,
            issuer_generation,
            mldsa,
        })
    }

    pub fn net_id(&self) -> [u8; 16] {
        self.net_id
    }
    pub fn issuer_key_id(&self) -> &[u8] {
        &self.issuer_key_id
    }
    pub fn issuer_generation(&self) -> u64 {
        self.issuer_generation
    }

    pub fn issuer_record(&self, scope: IssuerScope) -> Result<IssuerRecord, Error> {
        Ok(IssuerRecord {
            issuer_key_id: self.issuer_key_id.clone(),
            issuer_generation: self.issuer_generation,
            authority: Authority::IdentityAuthority,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa_public_key_der: self
                .mldsa
                .public_key_to_der()
                .map_err(|_| Error::SignatureBackend)?,
            scope,
        })
    }

    /// Build the NodeIdentity body from the exact CSR read back from the journal.
    /// The CSR's PKCS#10 proof is verified again here before its public key is used.
    pub fn node_identity_from_csr(
        &self,
        template: IdentityTemplate,
        csr_der: &[u8],
    ) -> Result<NodeIdentity, Error> {
        if template.scope.len() > MAX_SCOPE_LEN
            || template.identity_generation == 0
            || template.not_before_us >= template.expires_us
        {
            return Err(Error::InvalidTemplate);
        }
        let expected_node_id =
            crate::node_id(template.home_core_id, template.vip_octet, template.role)
                .map_err(|_| Error::InvalidTemplate)?;
        if expected_node_id != template.node_id {
            return Err(Error::InvalidTemplate);
        }
        let vip = crate::expected_vip(template.home_core_id, template.vip_octet, template.role)
            .map_err(|_| Error::InvalidTemplate)?;
        let request =
            openssl::x509::X509Req::from_der(csr_der).map_err(|_| Error::InvalidIdentityKey)?;
        let public_key = request
            .public_key()
            .map_err(|_| Error::InvalidIdentityKey)?;
        if !public_key.is_a(KeyType::ML_DSA_65) {
            return Err(Error::InvalidIdentityKey);
        }
        if !request
            .verify(&public_key)
            .map_err(|_| Error::InvalidIdentityKey)?
        {
            return Err(Error::InvalidIdentityKey);
        }
        let raw_public_key = public_key
            .raw_public_key()
            .map_err(|_| Error::InvalidIdentityKey)?;
        if raw_public_key.len() != MLDSA65_PUBLIC_KEY_LEN {
            return Err(Error::InvalidIdentityKey);
        }
        let role = match template.role {
            NodeRole::Edge => ObjectNodeRole::Edge,
            NodeRole::Core => ObjectNodeRole::Core,
            NodeRole::EnrollmentService => ObjectNodeRole::EnrollmentService,
        };
        Ok(NodeIdentity {
            net_id: self.net_id,
            node_id: template.node_id,
            home_core_id: template.home_core_id,
            vip,
            vip6: [0u8; 16],
            role,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            identity_pub_mldsa: raw_public_key,
            identity_generation: template.identity_generation,
            not_before: template.not_before_us,
            expires: template.expires_us,
            scope: template.scope,
        })
    }

    pub fn sign_node_identity(&self, body: NodeIdentity) -> Result<SignedObject, Error> {
        self.sign_node_identity_in_overlay(body, crate::OverlayPrefix::DEFAULT, Vec::new())
    }

    /// Sign a freshly provisioned identity for a non-default overlay. The
    /// caller supplies the verified policy whose digest is bound into the
    /// identity; the VIP prefix must equal that policy's overlay and the
    /// validity window must stay inside the policy window. No legacy source
    /// is consulted and no migration evidence is fabricated.
    pub fn sign_fresh_node_identity_for_policy(
        &self,
        body: NodeIdentity,
        policy: &VerifiedNetworkPolicy,
    ) -> Result<SignedObject, Error> {
        let overlay = crate::OverlayPrefix::new(policy.overlay_base(), crate::OverlayPrefix::PREFIX_LEN)
            .map_err(|_| Error::InvalidTemplate)?;
        if overlay == crate::OverlayPrefix::DEFAULT
            || body.net_id != policy.net_id()
            || body.vip[..2] != overlay.base()[..2]
            || body.vip[2] != body.home_core_id
            || body.not_before < policy.validity().0
            || body.expires > policy.validity().1
        {
            return Err(Error::InvalidTemplate);
        }
        self.sign_node_identity_in_overlay(
            body,
            overlay,
            vec![objects::Extension {
                id: objects::OVERLAY_POLICY_BINDING_EXTENSION,
                critical: true,
                value: policy.policy_digest().to_vec(),
            }],
        )
    }

    fn sign_node_identity_in_overlay(
        &self,
        body: NodeIdentity,
        overlay: crate::OverlayPrefix,
        extensions: Vec<objects::Extension>,
    ) -> Result<SignedObject, Error> {
        if body.net_id != self.net_id
            || body.identity_generation == 0
            || body.not_before >= body.expires
            || body.scope.len() > MAX_SCOPE_LEN
        {
            return Err(Error::InvalidTemplate);
        }
        let envelope = ManagementObject {
            net_id: self.net_id,
            issuer_key_id: self.issuer_key_id.clone(),
            issuer_generation: self.issuer_generation,
            subject_identity: SubjectIdentity::Node(body.node_id),
            seq: body.identity_generation,
            issued_at: body.not_before,
            expires: body.expires,
            extensions,
            body: ObjectBody::NodeIdentity(body),
        };
        let raw_tbs = objects::encode_tbs_for_overlay(&envelope, overlay.base())
            .map_err(|_| Error::MalformedObject)?;
        let message = objects::signature_input(
            &raw_tbs,
            envelope.body.object_type(),
            MANAGEMENT_SCHEMA_VERSION,
        )
        .map_err(|_| Error::MalformedObject)?;
        let mldsa = self.sign_message(&message)?;
        let signed = SignedObject {
            object_type: ObjectType::NodeIdentity,
            raw_tbs,
            signers: vec![SignerSignatures {
                role: SignerRole::Primary,
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa,
            }],
        };
        signed
            .encode_for_overlay(overlay.base())
            .map_err(|_| Error::MalformedSignedObject)?;
        Ok(signed)
    }

    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut mldsa_signer =
            Signer::new_without_digest(&self.mldsa).map_err(|_| Error::SignatureBackend)?;
        let mldsa = mldsa_signer
            .sign_oneshot_to_vec(message)
            .map_err(|_| Error::SignatureBackend)?;
        if mldsa.len() != MLDSA65_SIGNATURE_LEN {
            return Err(Error::SignatureBackend);
        }
        Ok(mldsa)
    }
}

fn object_kind(body: &ObjectBody) -> Result<crate::ObjectKind, Error> {
    Ok(match body {
        ObjectBody::NodeIdentity(_) => crate::ObjectKind::Identity,
        ObjectBody::CoreLsa(_) => crate::ObjectKind::CoreLsa,
        ObjectBody::AttachmentLease(_) => crate::ObjectKind::AttachmentLeaseConfirmation,
        ObjectBody::RouteGrant(_) => crate::ObjectKind::RouteGrant,
        ObjectBody::DirectGrant(_) => crate::ObjectKind::OwnDirectGrant,
        ObjectBody::StatusSnapshot(_) => crate::ObjectKind::StatusSnapshot,
    })
}

fn target_core_id(authority: Authority, body: &ObjectBody) -> u8 {
    match body {
        ObjectBody::NodeIdentity(body) => body.home_core_id,
        ObjectBody::CoreLsa(body) => body.core_id,
        ObjectBody::AttachmentLease(body) => body.target_core_id,
        ObjectBody::RouteGrant(body) => ((body.subject_node_id >> 8) as u8).saturating_add(1),
        ObjectBody::DirectGrant(_) => match authority {
            Authority::CoreOperationalKey { core_id } => core_id,
            _ => 0,
        },
        ObjectBody::StatusSnapshot(_) => 0,
    }
}

fn authorize_scope(issuer: &IssuerRecord, object: &ManagementObject) -> Result<(), Error> {
    match &object.body {
        ObjectBody::NodeIdentity(body) => {
            let role = match body.role {
                ObjectNodeRole::Edge => NodeRole::Edge,
                ObjectNodeRole::Core => NodeRole::Core,
                ObjectNodeRole::EnrollmentService => NodeRole::EnrollmentService,
            };
            if !issuer.scope.allowed_roles.contains(&role)
                || !issuer.scope.allowed_home_cores.contains(&body.home_core_id)
            {
                return Err(Error::OutOfScope);
            }
            validate_identity_public_key(body)?;
        }
        ObjectBody::RouteGrant(body) => {
            let candidate = AllowedPrefix::new(body.prefix.clone(), body.prefix_len)?;
            if !issuer
                .scope
                .allowed_prefixes
                .iter()
                .any(|prefix| prefix.contains(&candidate))
            {
                return Err(Error::OutOfScope);
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_identity_public_key(body: &NodeIdentity) -> Result<(), Error> {
    // v2 management allowlist (defense in depth behind the proto gate):
    // a NodeIdentity identity key outside ML-DSA-65 is refused before any
    // key import, regardless of what the envelope declares.
    if body.mldsa_parameter_set != MldsaParameterSet::Mldsa65 {
        return Err(Error::InvalidIdentityKey);
    }
    let expected_length = match body.mldsa_parameter_set {
        MldsaParameterSet::Mldsa65 => MLDSA65_PUBLIC_KEY_LEN,
        MldsaParameterSet::Mldsa87 => MLDSA87_PUBLIC_KEY_LEN,
    };
    if body.identity_pub_mldsa.len() != expected_length {
        return Err(Error::InvalidIdentityKey);
    }
    let key_type = mldsa_key_type(body.mldsa_parameter_set);
    let key = PKey::public_key_from_raw_bytes_ex(None, key_type, None, &body.identity_pub_mldsa)
        .map_err(|_| Error::InvalidIdentityKey)?;
    if !key.is_a(key_type) {
        return Err(Error::InvalidIdentityKey);
    }
    Ok(())
}

fn verify_node_signatures(
    node: &NodeIdentity,
    message: &[u8],
    signer: &SignerSignatures,
) -> Result<(), Error> {
    if signer.role != SignerRole::Primary {
        return Err(Error::ImproperSignerRole);
    }
    if signer.mldsa_parameter_set != node.mldsa_parameter_set {
        return Err(Error::MlDsaParameterMismatch);
    }
    // v2 allowlist: even a self-consistent non-65 pair (identity key and
    // signer both declaring ML-DSA-87) is refused on the Lease Primary
    // path; only ML-DSA-65 node signatures are admitted.
    if node.mldsa_parameter_set != MldsaParameterSet::Mldsa65 {
        return Err(Error::MlDsaParameterMismatch);
    }
    let expected_mldsa_len = match node.mldsa_parameter_set {
        MldsaParameterSet::Mldsa65 => MLDSA65_SIGNATURE_LEN,
        MldsaParameterSet::Mldsa87 => MLDSA87_SIGNATURE_LEN,
    };
    if signer.mldsa.len() != expected_mldsa_len {
        return Err(Error::InvalidMlDsaSignature);
    }
    let key_type = mldsa_key_type(node.mldsa_parameter_set);
    let mldsa_key =
        PKey::public_key_from_raw_bytes_ex(None, key_type, None, &node.identity_pub_mldsa)
            .map_err(|_| Error::InvalidIdentityKey)?;
    if !mldsa_key.is_a(key_type) {
        return Err(Error::InvalidIdentityKey);
    }
    let mut mldsa_verifier =
        Verifier::new_without_digest(&mldsa_key).map_err(|_| Error::SignatureBackend)?;
    if !mldsa_verifier
        .verify_oneshot(&signer.mldsa, message)
        .map_err(|_| Error::SignatureBackend)?
    {
        return Err(Error::InvalidMlDsaSignature);
    }
    Ok(())
}

fn verify_signer_signatures(
    issuer: &IssuerRecord,
    message: &[u8],
    signer: &SignerSignatures,
    expected_role: SignerRole,
) -> Result<(), Error> {
    if signer.role != expected_role {
        return Err(Error::ImproperSignerRole);
    }
    if signer.mldsa_parameter_set != issuer.mldsa_parameter_set {
        return Err(Error::MlDsaParameterMismatch);
    }
    // v2 allowlist: `insert_issuer` already refuses non-65 issuer records;
    // refuse again here so no verification path can admit an ML-DSA-87
    // issuer/node signer through a differently-constructed record.
    if issuer.mldsa_parameter_set != MldsaParameterSet::Mldsa65 {
        return Err(Error::MlDsaParameterMismatch);
    }
    let expected_mldsa_len = match issuer.mldsa_parameter_set {
        MldsaParameterSet::Mldsa65 => MLDSA65_SIGNATURE_LEN,
        MldsaParameterSet::Mldsa87 => MLDSA87_SIGNATURE_LEN,
    };
    if signer.mldsa.len() != expected_mldsa_len {
        return Err(Error::InvalidMlDsaSignature);
    }
    let key_type = mldsa_key_type(issuer.mldsa_parameter_set);
    let mldsa_key = PKey::public_key_from_der(&issuer.mldsa_public_key_der)
        .map_err(|_| Error::InvalidIssuerKey)?;
    if !mldsa_key.is_a(key_type) {
        return Err(Error::InvalidIssuerKey);
    }
    let mut mldsa_verifier =
        Verifier::new_without_digest(&mldsa_key).map_err(|_| Error::SignatureBackend)?;
    if !mldsa_verifier
        .verify_oneshot(&signer.mldsa, message)
        .map_err(|_| Error::SignatureBackend)?
    {
        return Err(Error::InvalidMlDsaSignature);
    }
    Ok(())
}

fn replay_key(object: &ManagementObject) -> Result<ReplayKey, Error> {
    Ok(match &object.body {
        ObjectBody::NodeIdentity(body) => ReplayKey::NodeIdentity(body.node_id),
        ObjectBody::CoreLsa(body) => ReplayKey::CoreLsa(body.core_id),
        ObjectBody::RouteGrant(body) => ReplayKey::RouteGrant {
            issuer_key_id: object.issuer_key_id.clone(),
            subject_node_id: body.subject_node_id,
            prefix: body.prefix.clone(),
            prefix_len: body.prefix_len,
        },
        ObjectBody::DirectGrant(body) => ReplayKey::DirectGrant {
            issuer_key_id: object.issuer_key_id.clone(),
            subject_node_id: body.subject_node_id,
        },
        ObjectBody::StatusSnapshot(_) => ReplayKey::StatusSnapshot,
        ObjectBody::AttachmentLease(body) => ReplayKey::Lease {
            node_id: body.node_id,
        },
    })
}

fn mldsa_key_type(parameter_set: MldsaParameterSet) -> KeyType {
    match parameter_set {
        MldsaParameterSet::Mldsa65 => KeyType::ML_DSA_65,
        MldsaParameterSet::Mldsa87 => KeyType::ML_DSA_87,
    }
}

fn key_matches(der: &[u8], expected: KeyType) -> bool {
    PKey::public_key_from_der(der).is_ok_and(|key| key.is_a(expected))
}

fn sha256(data: &[u8]) -> Result<[u8; 32], Error> {
    let digest = hash(MessageDigest::sha256(), data).map_err(|_| Error::SignatureBackend)?;
    let bytes: &[u8] = digest.as_ref();
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn host_bits_zero(bytes: &[u8], prefix_len: u8) -> bool {
    let full = usize::from(prefix_len) / 8;
    let remainder = usize::from(prefix_len) % 8;
    if remainder != 0 {
        let Some(byte) = bytes.get(full) else {
            return false;
        };
        if byte & ((1u8 << (8 - remainder)) - 1) != 0 {
            return false;
        }
    }
    let start = full + usize::from(remainder != 0);
    bytes
        .get(start..)
        .is_some_and(|tail| tail.iter().all(|byte| *byte == 0))
}

fn prefix_matches(left: &[u8], right: &[u8], prefix_len: u8) -> bool {
    let full = usize::from(prefix_len) / 8;
    let remainder = usize::from(prefix_len) % 8;
    if left.get(..full) != right.get(..full) {
        return false;
    }
    if remainder == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - remainder);
    left.get(full)
        .zip(right.get(full))
        .is_some_and(|(left, right)| (left & mask) == (right & mask))
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_proto::messages::{
        MAX_SIGNED_OBJECT_LEN, SignedObject, SignerRole, SignerSignatures,
    };
    use boreas_proto::objects::{
        AttachmentLease, CoreLsa, DirectGrant, Endpoint, NodeIdentity, NodeRole as ObjectNodeRole,
        ObjectType, RouteGrant, StatusSnapshot,
    };
    use openssl::pkey::{KeyType, PKey, Private};
    use openssl::sign::Signer;

    const NET: [u8; 16] = [0x42; 16];

    struct TestSigner {
        key_id: Vec<u8>,
        mldsa: PKey<Private>,
        authority: Authority,
        scope: IssuerScope,
    }
    impl TestSigner {
        fn new(key_id: u8, authority: Authority, scope: IssuerScope) -> Self {
            let mldsa =
                PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[key_id; 32]).unwrap();
            Self {
                key_id: vec![key_id],
                mldsa,
                authority,
                scope,
            }
        }
        fn record(&self) -> IssuerRecord {
            IssuerRecord {
                issuer_key_id: self.key_id.clone(),
                issuer_generation: 1,
                authority: self.authority,
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa_public_key_der: self.mldsa.public_key_to_der().unwrap(),
                scope: self.scope.clone(),
            }
        }
        fn sign(&self, object: &ManagementObject) -> Vec<u8> {
            let raw_tbs = objects::encode_tbs(object).unwrap();
            let message = objects::signature_input(
                &raw_tbs,
                object.body.object_type(),
                MANAGEMENT_SCHEMA_VERSION,
            )
            .unwrap();
            let mut mldsa_signer = Signer::new_without_digest(&self.mldsa).unwrap();
            let mldsa = mldsa_signer.sign_oneshot_to_vec(&message).unwrap();
            let primary = SignerSignatures {
                role: SignerRole::Primary,
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa,
            };
            let signers = if object.body.object_type() == ObjectType::AttachmentLease {
                // The proto schema requires two signers for a Lease. This test signer is
                // only exercising the disabled-policy branch, not a real node/core pair.
                let co_sign = SignerSignatures {
                    role: SignerRole::CoSign,
                    ..primary.clone()
                };
                vec![primary, co_sign]
            } else {
                vec![primary]
            };
            SignedObject {
                object_type: object.body.object_type(),
                raw_tbs,
                signers,
            }
            .encode()
            .unwrap()
        }
    }
    fn sign_bytes(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
        let mut signer = Signer::new_without_digest(key).unwrap();
        signer.sign_oneshot_to_vec(message).unwrap()
    }
    fn sign_lease(
        object: &ManagementObject,
        node_mldsa: &PKey<Private>,
        core: &TestSigner,
    ) -> Vec<u8> {
        let raw_tbs = objects::encode_tbs(object).unwrap();
        let message = objects::signature_input(
            &raw_tbs,
            object.body.object_type(),
            MANAGEMENT_SCHEMA_VERSION,
        )
        .unwrap();
        let node_ml = sign_bytes(node_mldsa, &message);
        let core_ml = sign_bytes(&core.mldsa, &message);
        SignedObject {
            object_type: object.body.object_type(),
            raw_tbs,
            signers: vec![
                SignerSignatures {
                    role: SignerRole::Primary,
                    mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                    mldsa: node_ml,
                },
                SignerSignatures {
                    role: SignerRole::CoSign,
                    mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                    mldsa: core_ml,
                },
            ],
        }
        .encode()
        .unwrap()
    }
    fn trust_with(signers: &[&TestSigner]) -> ManagementTrust {
        let mut trust = ManagementTrust::new(NET);
        for signer in signers {
            trust.add_issuer(signer.record()).unwrap();
        }
        trust
    }
    fn ml_identity_key(seed: u8) -> PKey<Private> {
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap()
    }
    fn node_identity_object(
        signer: &TestSigner,
        role: ObjectNodeRole,
        home_core_id: u8,
        vip_octet: u8,
        generation: u64,
        identity_public_key: &[u8],
    ) -> ManagementObject {
        let node_id = ((u16::from(home_core_id) - 1) << 8) | u16::from(vip_octet);
        ManagementObject {
            net_id: NET,
            issuer_key_id: signer.key_id.clone(),
            issuer_generation: 1,
            subject_identity: SubjectIdentity::Node(node_id),
            seq: generation,
            issued_at: 100,
            expires: 1_000,
            extensions: Vec::new(),
            body: ObjectBody::NodeIdentity(NodeIdentity {
                net_id: NET,
                node_id,
                home_core_id,
                vip: [10, 20, home_core_id, vip_octet],
                vip6: [0; 16],
                role,
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                identity_pub_mldsa: identity_public_key.to_vec(),
                identity_generation: generation,
                not_before: 100,
                expires: 1_000,
                scope: Vec::new(),
            }),
        }
    }
    fn route_grant_object(
        signer: &TestSigner,
        prefix: Vec<u8>,
        prefix_len: u8,
    ) -> ManagementObject {
        ManagementObject {
            net_id: NET,
            issuer_key_id: signer.key_id.clone(),
            issuer_generation: 1,
            subject_identity: SubjectIdentity::Node(2),
            seq: 1,
            issued_at: 100,
            expires: 1_000,
            extensions: Vec::new(),
            body: ObjectBody::RouteGrant(RouteGrant {
                subject_node_id: 2,
                prefix,
                prefix_len,
                metric: 10,
                ha_group: Vec::new(),
                seq: 1,
                expires: 1_000,
            }),
        }
    }
    fn core_lsa_object(signer: &TestSigner, core_id: u8) -> ManagementObject {
        ManagementObject {
            net_id: NET,
            issuer_key_id: signer.key_id.clone(),
            issuer_generation: 1,
            subject_identity: SubjectIdentity::Core(core_id),
            seq: 1,
            issued_at: 100,
            expires: 1_000,
            extensions: Vec::new(),
            body: ObjectBody::CoreLsa(CoreLsa {
                core_id,
                core_generation: 1,
                seq: 1,
                neighbors: Vec::new(),
            }),
        }
    }
    fn direct_grant_object(signer: &TestSigner) -> ManagementObject {
        ManagementObject {
            net_id: NET,
            issuer_key_id: signer.key_id.clone(),
            issuer_generation: 1,
            subject_identity: SubjectIdentity::Node(2),
            seq: 1,
            issued_at: 100,
            expires: 1_000,
            extensions: Vec::new(),
            body: ObjectBody::DirectGrant(DirectGrant {
                subject_node_id: 2,
                endpoint: Endpoint::Ip(vec![10, 0, 0, 1]),
                port: 443,
                sni: b"example.boreas".to_vec(),
                expires: 1_000,
            }),
        }
    }
    fn status_snapshot_object(signer: &TestSigner) -> ManagementObject {
        ManagementObject {
            net_id: NET,
            issuer_key_id: signer.key_id.clone(),
            issuer_generation: 1,
            subject_identity: SubjectIdentity::Network,
            seq: 1,
            issued_at: 100,
            expires: 1_000,
            extensions: Vec::new(),
            body: ObjectBody::StatusSnapshot(StatusSnapshot {
                issued_at: 100,
                next_update: 1_000,
                sequence: 1,
                revocations: Vec::new(),
            }),
        }
    }

    #[test]
    fn node_identity_requires_both_real_signatures_and_retains_evidence() {
        let signer = TestSigner::new(
            1,
            Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap(),
        );
        let identity_key = ml_identity_key(21);
        let identity_public = identity_key.raw_public_key().unwrap();
        let object = node_identity_object(&signer, ObjectNodeRole::Edge, 1, 2, 1, &identity_public);
        let raw_tbs = objects::encode_tbs(&object).unwrap();
        let signatures = signer.sign(&object);
        let mut trust = trust_with(&[&signer]);
        let verified = trust.verify_test(&raw_tbs, &signatures, 200).unwrap();
        assert_eq!(verified.object_id(), sha256(&raw_tbs).unwrap());
        assert_eq!(verified.raw_tbs(), raw_tbs.as_slice());
        assert_eq!(verified.raw_signed_object(), signatures.as_slice());
        assert!(!verified.is_duplicate());
        let duplicate = trust.verify_test(&raw_tbs, &signatures, 200).unwrap();
        assert!(duplicate.duplicate);
        let mut mismatched_tbs = raw_tbs.clone();
        mismatched_tbs[0] ^= 1;
        assert_eq!(
            trust.verify_test(&mismatched_tbs, &signatures, 200),
            Err(Error::NonCanonicalObject)
        );

        let mut bad_ed = SignedObject::decode(&signatures).unwrap();
        bad_ed.signers[0].mldsa[0] ^= 1;
        assert_eq!(
            trust.verify_test(&raw_tbs, &bad_ed.encode().unwrap(), 200),
            Err(Error::InvalidMlDsaSignature)
        );
        let mut bad_mldsa = SignedObject::decode(&signatures).unwrap();
        bad_mldsa.signers[0].mldsa[0] ^= 1;
        assert_eq!(
            trust.verify_test(&raw_tbs, &bad_mldsa.encode().unwrap(), 200),
            Err(Error::InvalidMlDsaSignature)
        );
        // The proto envelope has no optional Ed25519 flag: a truncated signature stream
        // must fail decoding rather than becoming an ML-DSA-only acceptance.
        let truncated = &signatures[..signatures.len() - 1];
        assert!(SignedObject::decode(truncated).is_err());
    }

    #[test]
    fn core_cannot_sign_identity_and_scope_blocks_role_or_home_escalation() {
        let identity_signer = TestSigner::new(
            2,
            Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap(),
        );
        let identity_key = ml_identity_key(22);
        let identity_public = identity_key.raw_public_key().unwrap();
        let core_signer = TestSigner::new(
            3,
            Authority::CoreOperationalKey { core_id: 1 },
            IssuerScope::default(),
        );
        let core_identity = node_identity_object(
            &core_signer,
            ObjectNodeRole::Edge,
            1,
            2,
            1,
            &identity_public,
        );
        let raw = objects::encode_tbs(&core_identity).unwrap();
        let signatures = core_signer.sign(&core_identity);
        let mut trust = trust_with(&[&identity_signer, &core_signer]);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::UnauthorizedObjectType)
        );

        let core_role = node_identity_object(
            &identity_signer,
            ObjectNodeRole::Core,
            1,
            1,
            1,
            &identity_public,
        );
        let raw = objects::encode_tbs(&core_role).unwrap();
        let signatures = identity_signer.sign(&core_role);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::OutOfScope)
        );
        let other_home = node_identity_object(
            &identity_signer,
            ObjectNodeRole::Edge,
            2,
            2,
            1,
            &identity_public,
        );
        let raw = objects::encode_tbs(&other_home).unwrap();
        let signatures = identity_signer.sign(&other_home);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::OutOfScope)
        );
    }

    #[test]
    fn route_grant_scope_and_core_lsa_target_are_enforced() {
        let route_signer = TestSigner::new(
            4,
            Authority::RouteAuthority,
            IssuerScope::for_route(vec![AllowedPrefix::new(vec![192, 168, 0, 0], 16).unwrap()])
                .unwrap(),
        );
        let in_scope = route_grant_object(&route_signer, vec![192, 168, 10, 0], 24);
        let raw = objects::encode_tbs(&in_scope).unwrap();
        let signatures = route_signer.sign(&in_scope);
        let mut trust = trust_with(&[&route_signer]);
        assert!(trust.verify_test(&raw, &signatures, 200).is_ok());
        let out_of_scope = route_grant_object(&route_signer, vec![192, 169, 10, 0], 24);
        let raw = objects::encode_tbs(&out_of_scope).unwrap();
        let signatures = route_signer.sign(&out_of_scope);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::OutOfScope)
        );

        let core_one = TestSigner::new(
            5,
            Authority::CoreOperationalKey { core_id: 1 },
            IssuerScope::default(),
        );
        trust.add_issuer(core_one.record()).unwrap();
        let own_lsa = core_lsa_object(&core_one, 1);
        let raw = objects::encode_tbs(&own_lsa).unwrap();
        let signatures = core_one.sign(&own_lsa);
        assert!(trust.verify_test(&raw, &signatures, 200).is_ok());
        let other_lsa = core_lsa_object(&core_one, 2);
        let raw = objects::encode_tbs(&other_lsa).unwrap();
        let signatures = core_one.sign(&other_lsa);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::UnauthorizedObjectType)
        );
    }

    #[test]
    fn same_sequence_equivocation_stale_generation_and_regression_are_rejected() {
        let signer = TestSigner::new(
            6,
            Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap(),
        );
        let identity_key = ml_identity_key(26);
        let identity_public = identity_key.raw_public_key().unwrap();
        let first = node_identity_object(&signer, ObjectNodeRole::Edge, 1, 2, 2, &identity_public);
        let raw_first = objects::encode_tbs(&first).unwrap();
        let signatures = signer.sign(&first);
        let mut trust = trust_with(&[&signer]);
        assert!(trust.verify_test(&raw_first, &signatures, 200).is_ok());

        let mut higher = first.clone();
        if let ObjectBody::NodeIdentity(body) = &mut higher.body {
            body.identity_generation = 3;
            body.not_before = 110;
            body.expires = 1_000;
        }
        higher.seq = 3;
        higher.issued_at = 110;
        let raw_higher = objects::encode_tbs(&higher).unwrap();
        let signatures = signer.sign(&higher);
        assert!(trust.verify_test(&raw_higher, &signatures, 200).is_ok());

        let stale = first.clone();
        let raw_stale = objects::encode_tbs(&stale).unwrap();
        let signatures = signer.sign(&stale);
        assert_eq!(
            trust.verify_test(&raw_stale, &signatures, 200),
            Err(Error::StaleSequence)
        );

        let mut regressed = first.clone();
        if let ObjectBody::NodeIdentity(body) = &mut regressed.body {
            body.identity_generation = 4;
            body.not_before = 105;
            body.expires = 1_000;
        }
        regressed.seq = 4;
        regressed.issued_at = 105;
        let raw_regressed = objects::encode_tbs(&regressed).unwrap();
        let signatures = signer.sign(&regressed);
        assert_eq!(
            trust.verify_test(&raw_regressed, &signatures, 200),
            Err(Error::IssuedAtRegression)
        );

        // Same logical slot and seq as the accepted generation 3, different TBS bytes:
        // accepted objects remain usable, but this writer slot then latches as conflicted.
        let mut conflicted = higher.clone();
        if let ObjectBody::NodeIdentity(body) = &mut conflicted.body {
            body.scope = vec![9];
        }
        let raw_conflicted = objects::encode_tbs(&conflicted).unwrap();
        let signatures = signer.sign(&conflicted);
        assert_eq!(
            trust.verify_test(&raw_conflicted, &signatures, 200),
            Err(Error::Equivocation)
        );
        assert_eq!(trust.conflict_evidence(), Some(signatures.as_slice()));
    }

    #[test]
    fn cross_network_freshness_and_forged_signer_fail_closed() {
        let signer = TestSigner::new(
            7,
            Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap(),
        );
        let identity_key = ml_identity_key(27);
        let identity_public = identity_key.raw_public_key().unwrap();
        let mut object =
            node_identity_object(&signer, ObjectNodeRole::Edge, 1, 2, 1, &identity_public);
        object.net_id = [0x41; 16];
        if let ObjectBody::NodeIdentity(body) = &mut object.body {
            body.net_id = object.net_id;
        }
        let raw = objects::encode_tbs(&object).unwrap();
        let signatures = signer.sign(&object);
        let mut trust = trust_with(&[&signer]);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::WrongNetwork)
        );
        let valid = node_identity_object(&signer, ObjectNodeRole::Edge, 1, 2, 1, &identity_public);
        let raw = objects::encode_tbs(&valid).unwrap();
        let signatures = signer.sign(&valid);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 99),
            Err(Error::NotYetValid)
        );
        assert_eq!(
            trust.verify_test(&raw, &signatures, 1_000),
            Err(Error::Expired)
        );

        let attacker = TestSigner::new(
            8,
            Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap(),
        );
        let mut forged = valid;
        forged.issuer_key_id = signer.key_id.clone();
        let raw = objects::encode_tbs(&forged).unwrap();
        let signatures = attacker.sign(&forged);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::InvalidMlDsaSignature)
        );
    }

    #[test]
    fn direct_grant_status_snapshot_and_real_two_party_lease() {
        let core = TestSigner::new(
            9,
            Authority::CoreOperationalKey { core_id: 1 },
            IssuerScope::default(),
        );
        let grant = direct_grant_object(&core);
        let raw = objects::encode_tbs(&grant).unwrap();
        let signatures = core.sign(&grant);
        let mut trust = trust_with(&[&core]);
        assert!(trust.verify_test(&raw, &signatures, 200).is_ok());

        let status = TestSigner::new(10, Authority::StatusSigner, IssuerScope::default());
        let snapshot = status_snapshot_object(&status);
        let raw = objects::encode_tbs(&snapshot).unwrap();
        let signatures = status.sign(&snapshot);
        trust.add_issuer(status.record()).unwrap();
        assert!(trust.verify_test(&raw, &signatures, 200).is_ok());

        let identity_authority = TestSigner::new(
            11,
            Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap(),
        );
        trust.add_issuer(identity_authority.record()).unwrap();
        let node_ml = ml_identity_key(31);
        let node_ml_public = node_ml.raw_public_key().unwrap();
        let identity = node_identity_object(
            &identity_authority,
            ObjectNodeRole::Edge,
            1,
            2,
            1,
            &node_ml_public,
        );
        let raw_identity = objects::encode_tbs(&identity).unwrap();
        let identity_signatures = identity_authority.sign(&identity);
        assert!(
            trust
                .verify_test(&raw_identity, &identity_signatures, 200)
                .is_ok()
        );

        let lease = ManagementObject {
            net_id: NET,
            issuer_key_id: core.key_id.clone(),
            issuer_generation: 1,
            subject_identity: SubjectIdentity::Node(2),
            seq: 1,
            issued_at: 100,
            expires: 1_000,
            extensions: Vec::new(),
            body: ObjectBody::AttachmentLease(AttachmentLease {
                node_id: 2,
                identity_generation: 1,
                attach_generation: 1,
                target_core_id: 1,
                not_before: 100,
                expires: 1_000,
            }),
        };
        let raw = objects::encode_tbs(&lease).unwrap();
        let lease_signatures = sign_lease(&lease, &node_ml, &core);
        assert!(trust.verify_test(&raw, &lease_signatures, 200).is_ok());

        // A different ML-DSA key cannot take the Primary slot for the verified node.
        let attacker_pq = PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[231; 32]).unwrap();
        let signatures = sign_lease(&lease, &attacker_pq, &core);
        assert_eq!(
            trust.verify_test(&raw, &signatures, 200),
            Err(Error::InvalidMlDsaSignature)
        );
        // A stale node generation is not accepted even with a valid counter-signature.
        let mut stale = lease.clone();
        if let ObjectBody::AttachmentLease(body) = &mut stale.body {
            body.identity_generation = 2;
        }
        let raw_stale = objects::encode_tbs(&stale).unwrap();
        let signatures = sign_lease(&stale, &node_ml, &core);
        assert_eq!(
            trust.verify_test(&raw_stale, &signatures, 200),
            Err(Error::StaleNodeIdentity)
        );
        // Without an already verified NodeIdentity, Lease Primary is unknown.
        let mut bare_trust = trust_with(&[&core]);
        assert_eq!(
            bare_trust.verify_test(&raw, &lease_signatures, 200),
            Err(Error::UnknownNodeIdentity)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_revocations_persist_and_invalidate_only_owned_bindings() {
        use boreas_proto::authority_revocation::{AuthorityRevocation, RevocationClass, RevocationScope};
        use crate::{NetworkRootPin, authority_revocation::AuthorityRevocationTrust,
            status_store::{AuthenticatedPeer, Error as StoreError, StatusStore,
                IDENTITY_REVOCATION_MAGIC, SCOPED_REVOCATION_MAGIC}};
        use std::{fs, os::unix::fs::{DirBuilderExt, MetadataExt}};

        let root = TestSigner::new(40, Authority::NetworkRoot, IssuerScope::default());
        let pin = NetworkRootPin::provisioned(NET,
            MldsaParameterSet::Mldsa65, root.mldsa.public_key_to_der().unwrap()).unwrap();
        let fingerprint = pin.fingerprint().unwrap();
        let route_scope = IssuerScope::for_route(vec![AllowedPrefix::new(vec![192, 168, 0, 0], 16).unwrap()]).unwrap();
        let route = TestSigner::new(41, Authority::RouteAuthority, route_scope.clone());
        let other_route = TestSigner::new(42, Authority::RouteAuthority, route_scope);
        let roaming = TestSigner::new(43, Authority::CoreOperationalKey { core_id: 2 }, IssuerScope::default());
        let home = TestSigner::new(44, Authority::CoreOperationalKey { core_id: 1 }, IssuerScope::default());
        let identity = TestSigner::new(45, Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap());
        let same_core_other_key = TestSigner::new(47, roaming.authority, IssuerScope::default());
        let signers = [&route, &other_route, &roaming, &home, &identity, &same_core_other_key];
        let mut management = trust_with(&signers);
        let prefix = vec![192, 168, 10, 0];
        let original_route = route_grant_object(&route, prefix.clone(), 24);
        let route_grant = management.verify_and_authorize(&route.sign(&original_route), 200).unwrap();
        let other_prefix = route_grant_object(&route, vec![192, 168, 11, 0], 24);
        let other_prefix_grant = management.verify_and_authorize(&route.sign(&other_prefix), 200).unwrap();
        let narrower_prefix = route_grant_object(&route, prefix.clone(), 25);
        let narrower_grant = management.verify_and_authorize(&route.sign(&narrower_prefix), 200).unwrap();
        let same_prefix_other_issuer = route_grant_object(&other_route, prefix.clone(), 24);
        let other_route_grant = management.verify_and_authorize(&other_route.sign(&same_prefix_other_issuer), 200).unwrap();
        let direct_grant = management.verify_and_authorize(&roaming.sign(&direct_grant_object(&roaming)), 200).unwrap();
        let other_direct_grant = management.verify_and_authorize(&home.sign(&direct_grant_object(&home)), 200).unwrap();
        let same_core_other_grant = management.verify_and_authorize(
            &same_core_other_key.sign(&direct_grant_object(&same_core_other_key)), 200,
        ).unwrap();
        // ManagementTrust accepts one generation per key ID. A second verifier
        // models a grant issued under a successor generation without replacing
        // the trust needed to reauthenticate the historical denial.
        let mut next_management = ManagementTrust::new(NET);
        let mut next_record = roaming.record();
        next_record.issuer_generation = 2;
        next_management.add_issuer(next_record).unwrap();
        let mut next_direct = direct_grant_object(&roaming);
        next_direct.issuer_generation = 2;
        let next_direct_grant = next_management.verify_and_authorize(&roaming.sign(&next_direct), 200).unwrap();

        let node_ml = ml_identity_key(46);
        let identity_object = node_identity_object(&identity, ObjectNodeRole::Edge, 1, 2, 9,
            &node_ml.raw_public_key().unwrap());
        let signed_identity = identity.sign(&identity_object);
        management.verify_and_authorize(&signed_identity, 200).unwrap();
        let lease = |core: &TestSigner, target_core_id| ManagementObject {
            seq: if target_core_id == 2 { 1 } else { 2 },
            issuer_key_id: core.key_id.clone(),
            body: ObjectBody::AttachmentLease(AttachmentLease {
                node_id: 2, identity_generation: 9, attach_generation: if target_core_id == 2 { 1 } else { 2 }, target_core_id,
                not_before: 100, expires: 1_000,
            }),
            ..original_route.clone()
        };
        let signed_roaming_lease = sign_lease(&lease(&roaming, 2), &node_ml, &roaming);
        let roaming_lease = management.verify_and_authorize(&signed_roaming_lease, 200).unwrap();
        assert_eq!(management.revalidate_attachment_lease(&signed_roaming_lease, &signed_identity, 200).unwrap().object_id(), roaming_lease.object_id());
        let mut unaccepted_identity = identity_object.clone();
        unaccepted_identity.issued_at += 1;
        if let ObjectBody::NodeIdentity(node) = &mut unaccepted_identity.body {
            node.not_before = unaccepted_identity.issued_at;
        }
        assert_eq!(management.revalidate_attachment_lease(&signed_roaming_lease, &identity.sign(&unaccepted_identity), 200), Err(Error::StaleNodeIdentity));
        let other_lease = sign_lease(&lease(&home, 1), &node_ml, &home);
        let other_lease = management.verify_and_authorize(&other_lease, 200).unwrap();

        let path = std::env::temp_dir().join(format!("boreas-scoped-status-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let _cleanup = Cleanup(path.clone());
        let uid = fs::metadata(&path).unwrap().uid();
        let open = || {
            let mut trust = AuthorityRevocationTrust::new(NET);
            trust.add_network_root(&pin, fingerprint).unwrap();
            for signer in signers {
                trust.add_issuer(signer.record(), 100, 400).unwrap();
            }
            StatusStore::open_with_identity_revocations(path.join("status.state"), NET, uid,
                ManagementTrust::new(NET), fingerprint, trust).unwrap()
        };
        let sign = |object: &AuthorityRevocation, signer: &TestSigner| {
            let tbs = object.encode_tbs().unwrap();
            let input = AuthorityRevocation::signature_input(&tbs).unwrap();
            let mut raw = if object.class == RevocationClass::Identity { IDENTITY_REVOCATION_MAGIC }
                else { SCOPED_REVOCATION_MAGIC }.to_vec();
            raw.extend(sign_bytes(&signer.mldsa, &input));
            raw.extend(tbs);
            raw
        };
        let route_denial = AuthorityRevocation {
            net_id: NET, class: RevocationClass::Route, subject_node_id: 2, identity_generation: 9,
            issuer_key_id: route.key_id.clone(), issuer_generation: 1,
            scope: RevocationScope { prefix, prefix_len: 24, core_id: 0 },
            seq: 5, issued_at: 150, next_update: 300,
        };
        let direct_denial = AuthorityRevocation {
            class: RevocationClass::Direct, issuer_key_id: roaming.key_id.clone(),
            scope: RevocationScope { core_id: 2, ..RevocationScope::default() }, seq: 1,
            ..route_denial.clone()
        };
        let core_denial = AuthorityRevocation {
            class: RevocationClass::Core, subject_node_id: 257, identity_generation: 7,
            issuer_key_id: fingerprint.to_vec(), scope: RevocationScope::default(), seq: 1,
            ..route_denial.clone()
        };
        let identity_denial = AuthorityRevocation {
            class: RevocationClass::Identity, subject_node_id: 3,
            issuer_key_id: identity.key_id.clone(), scope: RevocationScope::default(), seq: 1,
            ..route_denial.clone()
        };
        let edge = AuthenticatedPeer::new(NET, 2, 9).unwrap();
        let edge_next = AuthenticatedPeer::new(NET, 2, 10).unwrap();
        let core = AuthenticatedPeer::new(NET, 257, 7).unwrap();
        let core_next = AuthenticatedPeer::new(NET, 257, 8).unwrap();
        let home_core = AuthenticatedPeer::new(NET, 1, 7).unwrap();
        let identity_peer = AuthenticatedPeer::new(NET, 3, 9).unwrap();
        let route_bytes = sign(&route_denial, &route);
        let mut status = open();
        status.accept_identity_revocation(&sign(&identity_denial, &identity), 200).unwrap();
        drop(status); // Existing Identity-only image must reopen before scoped upgrade.
        let mut status = open();
        assert!(status.identity_revoked(&identity_peer).unwrap());
        assert!(status.accept_identity_revocation(&route_bytes, 200).is_err());
        assert!(status.accept_scoped_revocation(RevocationClass::Direct, &route_bytes, 200).is_err());
        let mut forged = route_bytes.clone();
        forged[SCOPED_REVOCATION_MAGIC.len()] ^= 1;
        assert!(status.accept_scoped_revocation(RevocationClass::Route, &forged, 200).is_err());
        let mut outside = route_denial.clone();
        outside.scope.prefix = vec![172, 16, 0, 0];
        assert!(matches!(status.accept_scoped_revocation(RevocationClass::Route, &sign(&outside, &route), 200),
            Err(StoreError::AuthorityRevocation(crate::authority_revocation::Error::OutOfScope))));
        let mut wrong_core = direct_denial.clone();
        wrong_core.scope.core_id = 1;
        assert!(matches!(status.accept_scoped_revocation(RevocationClass::Direct, &sign(&wrong_core, &roaming), 200),
            Err(StoreError::AuthorityRevocation(crate::authority_revocation::Error::WrongAuthority))));
        let mut wrong_root = core_denial.clone();
        wrong_root.issuer_key_id = roaming.key_id.clone();
        assert!(matches!(status.accept_scoped_revocation(RevocationClass::Core, &sign(&wrong_root, &roaming), 200),
            Err(StoreError::AuthorityRevocation(crate::authority_revocation::Error::WrongAuthority))));
        let mut wrong_root_generation = core_denial.clone();
        wrong_root_generation.issuer_generation = 2;
        assert!(matches!(status.accept_scoped_revocation(RevocationClass::Core, &sign(&wrong_root_generation, &root), 200),
            Err(StoreError::AuthorityRevocation(crate::authority_revocation::Error::IssuerGenerationMismatch))));
        assert!(!status.route_grant_revoked(&edge, &route_grant).unwrap());
        assert!(!status.core_revoked(&core).unwrap());
        status.accept_scoped_revocation(RevocationClass::Route, &route_bytes, 200).unwrap();
        status.accept_scoped_revocation(RevocationClass::Direct, &sign(&direct_denial, &roaming), 201).unwrap();
        assert!(!status.attachment_lease_revoked(&core, &roaming_lease).unwrap());
        status.accept_scoped_revocation(RevocationClass::Core, &sign(&core_denial, &root), 202).unwrap();
        drop(status);
        assert!(matches!(StatusStore::open(path.join("status.state"), NET, uid, ManagementTrust::new(NET)),
            Err(StoreError::RevocationPermission)));
        let mut status = open();
        assert!(status.identity_revoked(&identity_peer).unwrap());
        assert!(status.core_revoked(&core).unwrap());
        assert!(!status.identity_revoked(&core).unwrap());
        assert!(!status.core_revoked(&core_next).unwrap());
        assert!(status.attachment_lease_revoked(&core, &roaming_lease).unwrap());
        assert!(!status.attachment_lease_revoked(&home_core, &other_lease).unwrap());
        assert!(status.attachment_lease_revoked(&home_core, &roaming_lease).is_err());
        assert!(status.route_grant_revoked(&edge, &route_grant).unwrap());
        assert!(!status.route_grant_revoked(&edge, &other_route_grant).unwrap());
        assert!(!status.route_grant_revoked(&edge, &other_prefix_grant).unwrap());
        assert!(!status.route_grant_revoked(&edge, &narrower_grant).unwrap());
        assert!(!status.route_grant_revoked(&edge_next, &route_grant).unwrap());
        assert!(status.direct_grant_revoked(&edge, &direct_grant).unwrap());
        assert!(!status.direct_grant_revoked(&edge, &other_direct_grant).unwrap());
        assert!(!status.direct_grant_revoked(&edge, &same_core_other_grant).unwrap());
        assert!(!status.direct_grant_revoked(&edge, &next_direct_grant).unwrap());
        assert!(!status.direct_grant_revoked(&edge_next, &direct_grant).unwrap());
        assert!(!status.identity_revoked(&edge).unwrap());
        let mut older = route_denial.clone();
        older.seq -= 1;
        assert!(matches!(status.accept_scoped_revocation(RevocationClass::Route, &sign(&older, &route), 203),
            Err(StoreError::RevocationStale)));
        let mut conflict = route_denial.clone();
        conflict.next_update += 1;
        assert!(matches!(status.accept_scoped_revocation(RevocationClass::Route, &sign(&conflict, &route), 204),
            Err(StoreError::ScopedRevocationConflict)));
        // Independently scoped lower sequence must not share the first floor.
        let mut independent = route_denial;
        independent.seq = 1;
        independent.scope.prefix = vec![192, 168, 11, 0];
        status.accept_scoped_revocation(RevocationClass::Route, &sign(&independent, &route), 205).unwrap();
        status.accept_scoped_revocation(RevocationClass::Route, &route_bytes, 500).unwrap();
        assert!(status.route_grant_revoked(&edge, &route_grant).unwrap());
        assert!(status.route_grant_revoked(&edge, &other_prefix_grant).unwrap());
    }

    #[test]
    fn signed_object_total_cap_is_sixteen_kibibytes() {
        assert_eq!(MAX_SIGNED_OBJECT_BYTES, MAX_SIGNED_OBJECT_LEN);
        let too_large = vec![0; MAX_SIGNED_OBJECT_BYTES + 1];
        assert!(SignedObject::decode(&too_large).is_err());
    }

    #[test]
    fn v2_allowlist_rejects_mldsa87_identity_even_when_validly_signed() {
        // Defense in depth: build a genuine ML-DSA-87 identity key and a
        // NodeIdentity declaring ML-DSA-87, signed by a real ML-DSA-65
        // IdentityAuthority. The envelope is cryptographically valid yet
        // must be refused by the v2 allowlist before key import/trust.
        let signer = TestSigner::new(
            91,
            Authority::IdentityAuthority,
            IssuerScope::for_identity(vec![NodeRole::Edge], vec![1]).unwrap(),
        );
        let mldsa87_key =
            PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[87; 32]).unwrap();
        let mldsa87_public = mldsa87_key.raw_public_key().unwrap();
        assert_eq!(mldsa87_public.len(), MLDSA87_PUBLIC_KEY_LEN);
        // Encode with a genuine ML-DSA-65 node key first (the typed
        // encoder refuses an ML-DSA-87-declaring body), then splice in
        // the real ML-DSA-87 public key blob and flip only the body
        // field-6 value byte 1 -> 2. The marker is the body tail
        // `(key5=5)(role=1 Edge)(key6=6)(value=1)(key7=7)(bstr16 header
        // 0x59 0x0790 = 1936 for ML-DSA-65 / 0x59 0x0a20 = 2592 for 87)`.
        // The patched TBS stays canonical CBOR; sign it for real with
        // the ML-DSA-65 authority key so the wire envelope is
        // cryptographically valid yet outside the allowlist.
        let object = node_identity_object(
            &signer,
            ObjectNodeRole::Edge,
            1,
            2,
            1,
            &ml_identity_key(92).raw_public_key().unwrap(),
        );
        let mut raw_tbs = objects::encode_tbs(&object).unwrap();
        // Locate the field-6 value by its long surrounding context:
        // (key6=6)(value=1)(key7=7)(bstr16 0x59 0x07a0 = 1952). CBOR map
        // keys here are bare uints, so the value byte sits at at+1.
        let marker65 = [0x06u8, 0x01, 0x07, 0x59, 0x07, 0xa0];
        let at = raw_tbs
            .windows(marker65.len())
            .position(|w| w == marker65)
            .expect("body field-6 marker present");
        let key_start = at + marker65.len();
        // Replace the 1952-byte ML-DSA-65 key blob with the 2592-byte
        // ML-DSA-87 blob and re-frame its bstr16 length header.
        raw_tbs.splice(
            key_start..key_start + MLDSA65_PUBLIC_KEY_LEN,
            mldsa87_public.iter().copied(),
        );
        raw_tbs[at + 4] = 0x0a;
        raw_tbs[at + 5] = 0x20;
        raw_tbs[at + 1] = 2;
        let message = objects::signature_input(&raw_tbs, ObjectType::NodeIdentity, MANAGEMENT_SCHEMA_VERSION).unwrap();
        let mut mldsa_signer = Signer::new_without_digest(&signer.mldsa).unwrap();
        let signature = mldsa_signer.sign_oneshot_to_vec(&message).unwrap();
        // Build the wire envelope by hand (SignedObject::encode would
        // refuse the 87 body): v2 header + one ML-DSA-65 Primary signer.
        let mut wire = Vec::new();
        wire.push(2u8); // SIGNED_OBJECT_VERSION
        wire.push(ObjectType::NodeIdentity as u8);
        wire.extend_from_slice(&MANAGEMENT_SCHEMA_VERSION.to_be_bytes());
        wire.push(1u8);
        wire.push(SignerRole::Primary as u8);
        wire.push(MldsaParameterSet::Mldsa65 as u8);
        wire.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        wire.extend_from_slice(&signature);
        wire.extend_from_slice(&(raw_tbs.len() as u32).to_be_bytes());
        wire.extend_from_slice(&raw_tbs);
        // The proto gate refuses the envelope at decode; the verifier
        // must surface that (never downgrade to ML-DSA-65 acceptance).
        assert!(SignedObject::decode(&wire).is_err());
        let mut trust = trust_with(&[&signer]);
        assert_eq!(
            trust.verify_and_authorize(&wire, 200),
            Err(Error::MalformedSignedObject)
        );
        // home_core_id 1 / vip octet 2 -> node_id 2; nothing was admitted.
        assert!(trust.node_identity(2).is_none());
    }

    mod attachment_epoch_tests {
    use super::*;
    #[test]
    fn node_level_attachment_epoch_conflicts_across_target_cores_and_does_not_revive(){
        let ia=TestSigner::new(81,Authority::IdentityAuthority,IssuerScope::for_identity(vec![NodeRole::Edge],vec![1]).unwrap());
        let c1=TestSigner::new(82,Authority::CoreOperationalKey{core_id:1},IssuerScope::default());let c2=TestSigner::new(83,Authority::CoreOperationalKey{core_id:2},IssuerScope::default());
        let ml=ml_identity_key(84);let identity=node_identity_object(&ia,ObjectNodeRole::Edge,1,2,1,&ml.raw_public_key().unwrap());
        let make=|core:&TestSigner,target,epoch|ManagementObject{net_id:NET,issuer_key_id:core.key_id.clone(),issuer_generation:1,subject_identity:SubjectIdentity::Node(2),seq:epoch,issued_at:100,expires:900,extensions:Vec::new(),body:ObjectBody::AttachmentLease(AttachmentLease{node_id:2,identity_generation:1,attach_generation:epoch,target_core_id:target,not_before:100,expires:900})};
        let open=||{let mut trust=trust_with(&[&ia,&c1,&c2]);trust.verify_and_authorize(&ia.sign(&identity),200).unwrap();trust};
        let a=sign_lease(&make(&c1,1,1),&ml,&c1);let b=sign_lease(&make(&c2,2,1),&ml,&c2);
        let mut trust=open();trust.verify_and_authorize(&a,200).unwrap();assert_eq!(trust.verify_and_authorize(&b,200),Err(Error::Equivocation));assert_eq!(trust.verify_and_authorize(&a,200),Err(Error::Equivocation));
        let mut trust=open();trust.verify_and_authorize(&a,200).unwrap();trust.verify_and_authorize(&sign_lease(&make(&c2,2,2),&ml,&c2),200).unwrap();assert_eq!(trust.verify_and_authorize(&a,200),Err(Error::StaleSequence));
        let mut expired=identity.clone();expired.expires=300;if let ObjectBody::NodeIdentity(body)=&mut expired.body{body.expires=300;}
        let mut trust=trust_with(&[&ia,&c1]);trust.verify_and_authorize(&ia.sign(&expired),200).unwrap();assert_eq!(trust.verify_and_authorize(&a,400),Err(Error::Expired));
    }
}
}
