//! Strict v4 `[hop]` trust-material projection.
//!
//! This module is deliberately not a second configuration schema. It reads one
//! already-merged `toml::Table` (the same document the structural schema
//! accepted) plus the typed [`Config`], and turns the self-contained trust
//! material into the exact inputs used by [`NamedEdgeClient`] and
//! [`NamedCoreAcceptor`].
//!
//! It performs no file, network, daemon or state-directory I/O. Decoding and
//! structural validation happen in [`Material::from_config`] /
//! [`Material::from_table`]; cryptographic verification and typed client
//! construction happen only in [`Material::provision`] with a caller-supplied
//! trusted `now_us`.
//! Runtime code should use [`Material::from_config`], which reads the
//! schema-stored `Config.hop` table.
//!
//! # Material is not full runtime readiness
//!
//! This slice maps the named-hop trust path, the network policy, the
//! CoreOperational grant, and the EdgeAccessRevoker scope. Enrollment remains
//! refused unless disabled, and the static-assignment authority is a separate
//! API that must not be replaced by an unsigned address. Consequently
//! [`ProvisionedMaterial::readiness`] is always [`Readiness::MaterialOnly`]: it
//! can construct the two named-hop clients and carries the verified grant
//! scopes, but it is not a declaration that a complete v4 node may start.
//!
//! # Strict text encodings
//!
//! * Base64 is standard padded alphabet only, with canonical zero pad bits and
//!   no whitespace.
//! * The root pin and Ed25519 signatures are exact-length lowercase hex.
//!   ML-DSA-65 signatures additionally accept the compact `base64:`-prefixed
//!   canonical Base64 spelling (see `decode_signature_box`); provisioning
//!   renders only the compact form, which keeps multi-Core evidence inside
//!   the 256 KiB document budget without changing any signed bytes.
//! * PEM is exactly one bounded `CERTIFICATE` or `PRIVATE KEY` block; private
//!   key bytes are never rendered by `Debug`.
//!
//! The Edge `[hop]` contains `edge-hop`, `edge-hop-ed25519` and
//! `edge-hop-mldsa65`: the root-signed local identity proof is checked against
//! the actual configured certificate SPKI before constructing the client. Its
//! validity bounds the runtime, but it is not a revocation-status proof.
//!
//! No old key names, aliases, migration or fallback parser exists. A Core may
//! additionally supply all five `[hop]` fields `membership`, `local-identity`,
//! `identity-authority`, `identity-authority-ed25519`, and
//! `identity-authority-mldsa65`. The first three are canonical padded standard
//! base64 of the signed membership envelope, signed NodeIdentity envelope, and
//! root IdentityAuthority authorization candidate respectively. The remaining
//! two are root signatures over the candidate (Ed25519 lowercase hex;
//! ML-DSA-65 in either legacy lowercase hex or the compact `base64:` form). Leaving
//! all five absent preserves existing configurations, but cannot make the
//! revocation gate ready. Any partial or invalid set is rejected.
//! Verification here is not durable anti-rollback, revocation status, or peer
//! reconciliation; consumers must independently enforce all three.

#![cfg(feature = "openssl-inner-tls")]
#![forbid(unsafe_code)]
#![allow(
    dead_code,
    reason = "the v4 runtime consumes this material in the next layer"
)]

use std::fmt;

use boreas_pki::{
    MAX_HOME_CORE_ID, NetworkRootPin, VerifiedNetworkContext,
    management::ManagementTrust,
    node_directory::{VerifiedMembership, verify_membership},
    provisioning::RootsBundle,
    root_authorization::{VerifiedIssuerAuthorization, verify_raw as verify_root_authorization},
    v4_access::{
        ExpectedInitialAccess, INITIAL_ACCESS_EPOCH, INITIAL_ACCESS_TBS_LEN,
        InitialAccessVerification, VerifiedInitialAccess, verify_initial_access,
    },
    v4_address::Pool,
    v4_address_directory::{VerifiedDirectory, verify as verify_directory},
    v4_address_fence::{FENCE_LEN, VerifiedFence, verify as verify_fence},
    v4_attach::{
        ChannelBinding, CoreAttachmentSigner, VerifiedAttachmentGrant, VerifiedCoreOperational,
        verify_core_operational as verify_core_operational_grant,
    },
    v4_core_trust::{
        CORE_HOP_TBS_LEN, CoreHopStatement, CoreHopVerification, ExpectedCoreHop,
        VerifiedCoreHopKey, verify_core_hop_key_binding,
    },
    v4_device_identity::{
        ExpectedDevice, VerifiedDeviceIdentity, verify as verify_device_identity,
        verify_local_key_binding,
    },
    v4_edge_trust::{
        ExpectedNamedEdgeHop, NAMED_EDGE_HOP_TBS_LEN, NamedEdgeHopStatement,
        NamedEdgeHopVerification, VerifiedNamedEdgeHop, verify_named_edge_hop_binding,
    },
    v4_lease::{AllocatorEpoch, CoreId, LeaseDuration},
    v4_revoke_grant::{
        EDGE_ACCESS_REVOKER_GRANT_TBS_LEN, ExpectedRevokerCore, RevokeGrantStatement,
        RevokeGrantVerification, VerifiedEdgeAccessRevokeScope, verify_edge_access_revoker_grant,
    },
    v4_static_permit::CoreStaticPermitSigner,
    v4_static_trust::{
        Anchor, DeviceSubject, ExpectedStaticAssignment, STATIC_ASSIGNMENT_TBS_LEN,
        StaticAssignmentVerification, VerifiedStaticAssignment, verify_static_assignment,
    },
    verify_network_policy,
};
use boreas_proto::objects::{MldsaParameterSet, NodeRole, ObjectBody};
use boreas_tunnel::v4_inner_named::{
    AuthorizedTrustAnchor, CoreHopEvidence, EdgeHopEvidence, NamedCoreAcceptor, NamedEdgeClient,
    NamedInnerError,
};
use openssl::{pkey::PKey, x509::X509};
use toml::{Table, Value};

#[cfg(target_os = "linux")]
pub(crate) mod authority_store;

use super::model::{Body, Config, Core, Edge, Role};
use super::schema::{CORE_HOP_KEYS, EDGE_HOP_KEYS};

/// Largest encoded `[hop].roots` accepted. The raw bundle itself is bounded by
/// `RootsBundle::decode`; this keeps one Edge document inside the v4 member cap.
const MAX_ROOTS_BASE64: usize = 48 * 1024;
/// `RootsBundle::decode` owns the real raw bound; this is only the local input cap.
const MAX_ROOTS_DECODED: usize = 128 * 1024;
/// The policy TBS is bounded by `boreas_proto`; this matches its 16 KiB limit.
const MAX_POLICY_TBS: usize = 16 * 1024;
/// `[trust].policy` is bounded by the structural schema to 32 KiB.
const MAX_POLICY_BASE64: usize = 32 * 1024;
/// One CoreOperational candidate is bounded to 16 KiB by `root_authorization`.
const MAX_OPERATIONAL_GRANT: usize = 16 * 1024;
/// The existing structural grant field caps the encoded candidate at 16 KiB.
const MAX_OPERATIONAL_GRANT_BASE64: usize = 16 * 1024;
const MAX_CERTIFICATE_PEM: usize = 64 * 1024;
const MAX_PRIVATE_KEY_PEM: usize = 16 * 1024;
const MAX_PEM_LINE: usize = 64;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// Largest encoded signed address directory accepted. `boreas_pki` owns the
/// real TBS bound (64 KiB); this keeps one `[hop]` document inside the member
/// cap without lowering that bound.
const MAX_DIRECTORY_BASE64: usize = 96 * 1024;
/// One DeviceIdentity envelope is bounded by `boreas_proto`; this matches its
/// 16 KiB envelope limit.
const MAX_DEVICE_IDENTITY: usize = 16 * 1024;

/// Why the `[hop]` material could not be turned into a typed provisioned value.
///
/// Variants are static and carry no operator-supplied text, PEM bytes, keys or
/// signatures. A `NamedInnerError` is safe because that type is fieldless.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaterialError {
    RoleBodyMismatch,
    MissingHop,
    HopNotTable,
    HopMismatch,
    UnknownHopField,
    MissingHopField,
    FieldType,
    FieldRange,
    InvalidBase64,
    InvalidHex,
    InvalidPem,
    LocalCertificateMissing,
    LocalIdentity,
    RootsBundle,
    RootPinMismatch,
    NetworkMismatch,
    Policy,
    TrustAnchor(NamedInnerError),
    CoreHop,
    Access,
    OperationalGrant,
    RevocationAuthority,
    ReconciliationMaterial,
    ControlEvidenceMissing,
    ControlEvidenceInvalid,
    StaticAssignment,
    StaticAssignmentMissing,
    StaticAssignmentUnexpected,
    StaticAssignmentScope,
    /// The signed dynamic-address bundle is missing, partial, misbound or
    /// no longer valid. Every refusal stays fail-closed: no directory, fence
    /// or identity verified here is ever replaced by a config pool/address.
    DynamicMaterial,
    EdgeEvidence,
    EnrollmentUnsupported,
    AttachmentSigner,
    NamedHop(NamedInnerError),
}

impl fmt::Display for MaterialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RoleBodyMismatch => formatter.write_str("configuration role and body disagree"),
            Self::MissingHop => formatter.write_str("hop trust table is required"),
            Self::HopNotTable => formatter.write_str("hop must be a table"),
            Self::HopMismatch => {
                formatter.write_str("hop table does not match the stored configuration")
            }
            Self::UnknownHopField => {
                formatter.write_str("hop contains a field not valid for this role")
            }
            Self::MissingHopField => formatter.write_str("hop is missing a required field"),
            Self::FieldType => formatter.write_str("hop field has the wrong type"),
            Self::FieldRange => formatter.write_str("hop field is out of range"),
            Self::InvalidBase64 => {
                formatter.write_str("material is not canonical padded standard base64")
            }
            Self::InvalidHex => {
                formatter.write_str("signature or root pin is not in a canonical text form")
            }
            Self::InvalidPem => {
                formatter.write_str("credential material is not one bounded PEM block")
            }
            Self::LocalCertificateMissing => {
                formatter.write_str("the named role credential certificate is missing")
            }
            Self::LocalIdentity => formatter.write_str("local named identity material is unusable"),
            Self::RootsBundle => formatter.write_str("roots bundle is malformed"),
            Self::RootPinMismatch => {
                formatter.write_str("trust root-pin does not match the roots bundle")
            }
            Self::NetworkMismatch => {
                formatter.write_str("trust network does not match roots or policy")
            }
            Self::Policy => formatter.write_str("network policy is invalid or not default runtime"),
            Self::TrustAnchor(error) => {
                write!(formatter, "trust anchor rejected: {}", (*error).message())
            }
            Self::CoreHop => {
                formatter.write_str("core hop statement is invalid for this configuration")
            }
            Self::Access => formatter.write_str("initial access authorization is invalid"),
            Self::OperationalGrant => formatter.write_str("core operational grant is invalid"),
            Self::RevocationAuthority => {
                formatter.write_str("edge access revocation authority is invalid")
            }
            Self::ReconciliationMaterial => {
                formatter.write_str("local identity or root-signed membership material is invalid")
            }
            Self::ControlEvidenceMissing => formatter.write_str(
                "operator control evidence is absent; current authority, status, endpoints or external fence material was not supplied",
            ),
            Self::ControlEvidenceInvalid => formatter.write_str(
                "operator control evidence is present but not the exact signed schema",
            ),
            Self::StaticAssignment => formatter.write_str("static assignment is invalid"),
            Self::StaticAssignmentMissing => {
                formatter.write_str("static assignment material is required")
            }
            Self::StaticAssignmentUnexpected => {
                formatter.write_str("static assignment material is not valid for this address")
            }
            Self::StaticAssignmentScope => {
                formatter.write_str("static assignment scope is not the first named slice")
            }
            Self::DynamicMaterial => formatter.write_str(
                "signed dynamic-address material is missing, partial, misbound or no longer valid",
            ),
            Self::EdgeEvidence => formatter.write_str("named Edge evidence is invalid"),
            Self::EnrollmentUnsupported => {
                formatter.write_str("enrollment is not supported by this material slice")
            }
            Self::AttachmentSigner => {
                formatter.write_str("Core attachment signer keys do not match the op grant")
            }
            Self::NamedHop(error) => {
                write!(
                    formatter,
                    "named hop client rejected: {}",
                    (*error).message()
                )
            }
        }
    }
}

impl std::error::Error for MaterialError {}

/// Whether this material is eligible for the dynamic path at all.
///
/// A document is dynamic only when the Edge declares no `address` or the
/// Core declares `addressing.dynamic`. On that path `provision` requires
/// the verified dynamic bundle; elsewhere the static assignment is the
/// only authority.
pub fn is_dynamic(config: &Config) -> bool {
    dynamic_path_of(config)
}

/// Local policy availability for full startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Readiness {
    /// Named-hop clients, policy, initial access, and static assignment are
    /// provisioned; a Core also carries the verified CoreOperational and
    /// EdgeAccessRevoker scopes. Full v4 startup still requires non-material
    /// layers; an unsigned address is never treated as a permit here.
    MaterialOnly,
}

/// Parsed, structurally validated `[hop]` material plus the existing typed
/// local credential. Cryptographic verification happens in [`Self::provision`].
pub struct Material {
    role: Role,
    network: [u8; 16],
    roots: RootsBundle,
    root_pin: NetworkRootPin,
    root_fingerprint: [u8; 32],
    identity_ca_pem: Vec<u8>,
    policy_tbs: Vec<u8>,
    policy_ed25519: [u8; ED25519_SIGNATURE_LEN],
    policy_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    expected_core: ExpectedCoreHop,
    core_statement: CoreHopStatement,
    core_hop: CoreHopBytes,
    access: AccessBytes,
    expected_edge: ExpectedNamedEdgeHop,
    local: LocalIdentity,
    operational: Option<OperationalGrantBytes>,
    core_operational: Option<CoreOperationalBytes>,
    revocation: Option<RevocationGrantBytes>,
    reconciliation: Option<ReconciliationBytes>,
    edge_statement: Option<NamedEdgeHopStatement>,
    edge_hop: Option<EdgeHopBytes>,
    static_address: Option<[u8; 4]>,
    static_assignment: Option<StaticAssignmentBytes>,
    /// Signed dynamic-address bundle. `Some` only on the dynamic path
    /// (Edge with no `address`, Core with `addressing.dynamic`); it is
    /// rejected outright on the static path, where the static assignment
    /// remains the only address authority.
    dynamic: Option<DynamicMaterialBytes>,
    /// Whether this document selected the dynamic path. A dynamic document
    /// without a verified bundle fails closed in `provision`, so a plain
    /// parse can never be mistaken for address authority.
    dynamic_path: bool,
    /// Built by [`Self::for_admitted_edge`]: no static assignment exists.
    admitted_edge: bool,
}

impl Material {
    /// Parse the strict `[hop]` table already stored in the validated [`Config`].
    ///
    /// This validates text encodings, role-scoped key sets, PEM envelopes,
    /// roots-bundle structure, root-pin equality, and the Core/Edge statement
    /// shape. It does not verify signatures; [`Self::provision`] does that with
    /// trusted time.
    pub fn from_config(config: &Config) -> Result<Self, MaterialError> {
        let hop = config.hop.as_ref().ok_or(MaterialError::MissingHop)?;
        Self::parse_hop(hop, config)
    }

    /// Parse from an already-merged table only when it carries the exact same
    /// `[hop]` table that the schema stored in `config.hop`.
    ///
    /// Runtime code should prefer [`Self::from_config`]; this entry point keeps
    /// the pure table-based tests and any pre-integration assembly explicit.
    pub fn from_table(table: &Table, config: &Config) -> Result<Self, MaterialError> {
        let hop = table
            .get("hop")
            .ok_or(MaterialError::MissingHop)?
            .as_table()
            .ok_or(MaterialError::HopNotTable)?;
        if config.hop.as_ref() != Some(hop) {
            return Err(MaterialError::HopMismatch);
        }
        Self::parse_hop(hop, config)
    }

    fn parse_hop(hop: &Table, config: &Config) -> Result<Self, MaterialError> {
        let role = match (&config.body, config.role) {
            (Body::Edge(_), Role::Edge) => Role::Edge,
            (Body::Core(_), Role::Core) => Role::Core,
            _ => return Err(MaterialError::RoleBodyMismatch),
        };
        reject_unknown(hop, role)?;

        let network = config.trust.network.octets();
        let root_pin = decode_hex_array::<32>(config.trust.root_pin.as_str())?;
        let roots_value = required_str(hop, "roots")?;
        if roots_value.len() > MAX_ROOTS_BASE64 {
            return Err(MaterialError::InvalidBase64);
        }
        let roots = RootsBundle::decode(&decode_base64(roots_value, MAX_ROOTS_DECODED)?)
            .map_err(|_| MaterialError::RootsBundle)?;
        if roots.net_id != network {
            return Err(MaterialError::NetworkMismatch);
        }
        let network_root_pin = roots
            .network_root_pin()
            .map_err(|_| MaterialError::RootsBundle)?;
        let root_fingerprint = network_root_pin
            .fingerprint()
            .map_err(|_| MaterialError::RootsBundle)?;
        if root_fingerprint != root_pin {
            return Err(MaterialError::RootPinMismatch);
        }

        let identity_ca_pem = parse_pem(
            required_str(hop, "identity-ca")?,
            MAX_CERTIFICATE_PEM,
            PemKind::Certificate,
        )?;
        if config.trust.policy.as_str().len() > MAX_POLICY_BASE64 {
            return Err(MaterialError::InvalidBase64);
        }
        let policy_tbs = decode_base64(config.trust.policy.as_str(), MAX_POLICY_TBS)?;
        let policy_ed25519 =
            decode_hex_array::<ED25519_SIGNATURE_LEN>(required_str(hop, "policy-ed25519")?)?;
        let policy_mldsa65 =
            decode_signature_box::<MLDSA65_SIGNATURE_LEN>(required_str(hop, "policy-mldsa65")?)?;

        let core_id = required_u8(hop, "core-id")?;
        if !(1..=MAX_HOME_CORE_ID).contains(&core_id) {
            return Err(MaterialError::FieldRange);
        }
        let core_generation = required_u64_nonzero(hop, "core-generation")?;
        let expected_core =
            ExpectedCoreHop::new(core_id, core_generation).map_err(|_| MaterialError::CoreHop)?;
        let core_hop = CoreHopBytes::parse(hop)?;
        let core_statement = CoreHopStatement::decode_tbs(&core_hop.statement)
            .map_err(|_| MaterialError::CoreHop)?;
        if core_statement.net_id != network
            || core_statement.core_id != core_id
            || core_statement.identity_generation != core_generation
        {
            return Err(MaterialError::CoreHop);
        }
        let access = AccessBytes::parse(hop)?;
        let expected_edge = parse_expected_edge(hop)?;
        if expected_edge.home_core_id() != core_id {
            return Err(MaterialError::EdgeEvidence);
        }
        let static_assignment = StaticAssignmentBytes::parse_optional(hop)?;
        let reconciliation = if role == Role::Core {
            ReconciliationBytes::parse_optional(hop)?
        } else {
            None
        };

        type ParsedBindings = (
            LocalIdentity,
            Option<OperationalGrantBytes>,
            Option<CoreOperationalBytes>,
            Option<RevocationGrantBytes>,
            Option<NamedEdgeHopStatement>,
            Option<EdgeHopBytes>,
            Option<[u8; 4]>,
            Option<StaticAssignmentBytes>,
            Option<DynamicMaterialBytes>,
        );
        let (
            local,
            operational,
            core_operational,
            revocation,
            edge_statement,
            edge_hop,
            static_address,
            static_assignment,
            dynamic,
        ): ParsedBindings = match (&config.body, role) {
            (Body::Edge(edge), Role::Edge) => {
                let static_address = edge.address.map(|address| address.octets());
                match (static_address, static_assignment.as_ref()) {
                    (None, None) | (Some(_), Some(_)) => {}
                    (None, Some(_)) => return Err(MaterialError::StaticAssignmentUnexpected),
                    (Some(_), None) => return Err(MaterialError::StaticAssignmentMissing),
                }
                // Dynamic Edge: no configured address, so the signed bundle
                // is mandatory. Static Edge: it must be absent, so an
                // unsigned or misplaced bundle can never shadow the static
                // assignment.
                let dynamic = DynamicMaterialBytes::parse_optional(hop, edge.address.is_none())?;
                let (edge_statement, edge_hop) =
                    parse_edge_hop(hop, network, core_id, expected_edge)?;
                (
                    local_identity(edge)?,
                    None,
                    Some(CoreOperationalBytes::parse_edge(hop)?),
                    None,
                    Some(edge_statement),
                    Some(edge_hop),
                    static_address,
                    static_assignment,
                    dynamic,
                )
            }
            (Body::Core(core), Role::Core) => {
                if core.enrollment.is_online() || core.enrollment.enabled {
                    // Online policy is parsed by schema, but this material slice
                    // still has no issuer, journal or invite to provision.
                    return Err(MaterialError::EnrollmentUnsupported);
                }
                let operational = OperationalGrantBytes::parse(hop, core)?;
                let revocation = RevocationGrantBytes::parse(hop, core)?;
                let (edge_statement, edge_hop) =
                    parse_edge_hop(hop, network, core_id, expected_edge)?;
                let static_address = core_static_address(core)?;
                let static_assignment =
                    static_assignment.ok_or(MaterialError::StaticAssignmentMissing)?;
                // Dynamic Core: the allocator bundle is mandatory. A purely
                // static Core must not carry it, so it cannot be mistaken
                // for a second address authority.
                let dynamic = DynamicMaterialBytes::parse_optional(hop, core.addressing.dynamic)?;
                (
                    local_identity_core(core)?,
                    Some(operational),
                    None,
                    Some(revocation),
                    Some(edge_statement),
                    Some(edge_hop),
                    Some(static_address),
                    Some(static_assignment),
                    dynamic,
                )
            }
            _ => return Err(MaterialError::RoleBodyMismatch),
        };

        Ok(Self {
            role,
            network,
            roots,
            root_pin: network_root_pin,
            root_fingerprint,
            identity_ca_pem,
            policy_tbs,
            policy_ed25519,
            policy_mldsa65,
            expected_core,
            core_statement,
            core_hop,
            access,
            expected_edge,
            local,
            operational,
            core_operational,
            revocation,
            reconciliation,
            edge_statement,
            edge_hop,
            static_address,
            static_assignment,
            dynamic,
            dynamic_path: dynamic_path_of(config),
            admitted_edge: false,
        })
    }

    /// Core material viewed for one Edge admitted by record.
    ///
    /// Only the Edge-specific signed objects of the Core document are
    /// replaced, by those of a locally installed admission record. Nothing is
    /// verified here and nothing is trusted: [`Self::provision`] then runs the
    /// same root, IdentityAuthority, policy, binding and time checks as for
    /// the Edge named in the Core document.
    ///
    /// A record grants exactly one way to an address. With a static assignment
    /// the Edge gets that root-signed address and no lease; without one it can
    /// only bootstrap a pool lease, never claim a fixed address.
    pub fn for_admitted_edge(
        config: &Config,
        record: &super::edge_admission::EdgeAdmission,
    ) -> Result<Self, MaterialError> {
        let mut material = Self::from_config(config)?;
        if material.role != Role::Core {
            return Err(MaterialError::RoleBodyMismatch);
        }
        let table = record.evidence();
        let expected_edge = parse_expected_edge(table)?;
        let core_id = material.expected_core.core_id();
        if expected_edge.home_core_id() != core_id {
            return Err(MaterialError::EdgeEvidence);
        }
        let (statement, edge_hop) =
            parse_edge_hop(table, material.network, core_id, expected_edge)?;
        match record.static_address() {
            Some(address) => {
                material.static_assignment = Some(
                    StaticAssignmentBytes::parse_optional(table)?
                        .ok_or(MaterialError::StaticAssignmentMissing)?,
                );
                material.static_address = Some(address.octets());
                material.dynamic = None;
                material.dynamic_path = false;
            }
            None => {
                let dynamic = material
                    .dynamic
                    .as_mut()
                    .ok_or(MaterialError::DynamicMaterial)?;
                dynamic.device_identity =
                    decode_base64(required_str(table, "device-identity")?, MAX_DEVICE_IDENTITY)?;
                material.static_address = None;
                material.static_assignment = None;
            }
        }
        material.access = AccessBytes::parse(table)?;
        material.expected_edge = expected_edge;
        material.edge_statement = Some(statement);
        material.edge_hop = Some(edge_hop);
        material.admitted_edge = true;
        Ok(material)
    }

    /// Verify the policy, provision the authorized identity anchor, and return
    /// the role-scoped typed material. `now_us` is caller-supplied trusted UTC.
    pub fn provision(&self, now_us: u64) -> Result<ProvisionedMaterial, MaterialError> {
        let policy = verify_network_policy(
            &self.policy_tbs,
            &self.policy_ed25519,
            &self.policy_mldsa65[..],
            &self.root_pin,
            self.network,
            now_us,
        )
        .map_err(|_| MaterialError::Policy)?
        .require_default_runtime()
        .map_err(|_| MaterialError::Policy)?;
        if policy.net_id() != self.network || policy.root_key_fingerprint() != self.root_fingerprint
        {
            return Err(MaterialError::Policy);
        }
        if self.core_statement.network_policy_digest != policy.policy_digest() {
            return Err(MaterialError::CoreHop);
        }
        let anchor =
            AuthorizedTrustAnchor::provision(&self.roots, policy, &self.identity_ca_pem, now_us)
                .map_err(MaterialError::TrustAnchor)?;
        let access = verify_initial_access(&InitialAccessVerification {
            statement: &self.access.statement,
            ed25519_signature: &self.access.ed25519,
            mldsa65_signature: &self.access.mldsa65[..],
            root: &self.root_pin,
            policy: &policy,
            expected: ExpectedInitialAccess {
                net_id: self.network,
                device_id: self.expected_edge.device_id(),
                identity_generation: self.expected_edge.identity_generation(),
                access_epoch: INITIAL_ACCESS_EPOCH,
                target_core_id: self.expected_core.core_id(),
                target_core_generation: self.expected_core.identity_generation(),
            },
            now_us,
        })
        .map_err(|_| MaterialError::Access)?;
        let static_assignment = self.verify_static(&policy, now_us)?;
        // The dynamic bundle is verified after the policy, never from the
        // config pool/address. A dynamic document without one fails closed
        // here; its own errors (expired, misbound, bad signature,
        // incomplete) all map to `DynamicMaterial`.
        let dynamic = match self.dynamic.as_ref() {
            Some(bytes) => Some(bytes.verify(
                &self.root_pin,
                &policy,
                self.expected_core,
                self.expected_edge,
                now_us,
            )?),
            None if self.dynamic_path => return Err(MaterialError::DynamicMaterial),
            None => None,
        };

        match self.role {
            Role::Edge => {
                let edge = self.edge_hop.as_ref().ok_or(MaterialError::EdgeEvidence)?;
                let local_hop = verify_local_edge_hop(
                    edge,
                    &self.local,
                    &self.root_pin,
                    &policy,
                    self.expected_edge,
                    self.expected_core,
                    now_us,
                )?;
                if let Some(dynamic_context) = dynamic.as_ref() {
                    let ed_pem = self
                        .local
                        .device_ed25519_private_pem
                        .as_ref()
                        .ok_or(MaterialError::DynamicMaterial)?;
                    let pq_pem = self
                        .local
                        .device_mldsa65_private_pem
                        .as_ref()
                        .ok_or(MaterialError::DynamicMaterial)?;
                    let ed_der = private_key_der(ed_pem)
                        .map_err(|_| MaterialError::DynamicMaterial)?;
                    let pq_der = private_key_der(pq_pem)
                        .map_err(|_| MaterialError::DynamicMaterial)?;
                    verify_local_key_binding(dynamic_context.identity(), &ed_der, &pq_der)
                        .map_err(|_| MaterialError::DynamicMaterial)?;
                }
                Ok(ProvisionedMaterial::Edge(Box::new(ProvisionedEdge {
                    anchor,
                    policy,
                    local: self.local.clone(),
                    expected_core: self.expected_core,
                    core_hop: self.core_hop.clone(),
                    root_pin: self.root_pin.clone(),
                    core_operational: self
                        .core_operational
                        .clone()
                        .ok_or(MaterialError::OperationalGrant)?,
                    access,
                    local_hop,
                    static_assignment,
                    dynamic,
                })))
            }
            Role::Core => {
                let core_spki = core_leaf_spki(&self.local.certificate_pem)?;
                let core_hop = verify_core_hop_key_binding(&CoreHopVerification {
                    statement: &self.core_hop.statement,
                    ed25519_signature: &self.core_hop.ed25519,
                    mldsa65_signature: &self.core_hop.mldsa65[..],
                    root: &self.root_pin,
                    expected_core: self.expected_core,
                    policy: &policy,
                    verified_peer_spki_der: &core_spki,
                    now_us,
                })
                .map_err(|_| MaterialError::CoreHop)?;

                let operational = self
                    .operational
                    .as_ref()
                    .ok_or(MaterialError::OperationalGrant)?;
                let verified_operational = verify_core_operational_grant(
                    &operational.raw,
                    &operational.ed25519,
                    &operational.mldsa65[..],
                    &self.root_pin,
                    &core_hop,
                    now_us,
                )
                .map_err(|_| MaterialError::OperationalGrant)?;

                let operational_authorization = verify_root_authorization(
                    &operational.raw,
                    &operational.ed25519,
                    &operational.mldsa65[..],
                    &self.root_pin,
                    self.network,
                    now_us,
                )
                .map_err(|_| MaterialError::OperationalGrant)?;
                let reconciliation = self
                    .reconciliation
                    .as_ref()
                    .map(|bytes| {
                        bytes.verify(
                            &self.root_pin,
                            &policy,
                            self.expected_core,
                            &self.local,
                            now_us,
                        )
                    })
                    .transpose()?;

                let revocation = self
                    .revocation
                    .as_ref()
                    .ok_or(MaterialError::RevocationAuthority)?;
                let verified_revocation =
                    verify_edge_access_revoker_grant(&RevokeGrantVerification {
                        grant: &revocation.raw,
                        ed25519_signature: &revocation.ed25519,
                        mldsa65_signature: &revocation.mldsa65[..],
                        root: &self.root_pin,
                        policy: &policy,
                        expected_core: ExpectedRevokerCore::new(
                            self.expected_core.core_id(),
                            self.expected_core.identity_generation(),
                        )
                        .map_err(|_| MaterialError::RevocationAuthority)?,
                        core_hop: &core_hop,
                        now_us,
                    })
                    .map_err(|_| MaterialError::RevocationAuthority)?;

                let edge = self.edge_hop.as_ref().ok_or(MaterialError::EdgeEvidence)?;
                let statement = self
                    .edge_statement
                    .as_ref()
                    .ok_or(MaterialError::EdgeEvidence)?;
                if statement.network_policy_digest != policy.policy_digest() {
                    return Err(MaterialError::EdgeEvidence);
                }
                let expected_edge = self.expected_edge;
                if static_assignment.is_none() && !self.admitted_edge {
                    return Err(MaterialError::StaticAssignmentMissing);
                }
                Ok(ProvisionedMaterial::Core(Box::new(ProvisionedCore {
                    anchor,
                    policy,
                    local: self.local.clone(),
                    own_core: self.expected_core,
                    expected_edge,
                    edge_hop: edge.clone(),
                    core_hop_bytes: self.core_hop.clone(),
                    core_hop,
                    root_pin: self.root_pin.clone(),
                    reconciliation,
                    operational_authorization,
                    access,
                    static_assignment,
                    admitted_edge: self.admitted_edge,
                    dynamic,
                    operational: ProvisionedOperationalGrant {
                        verified: verified_operational,
                    },
                    revocation: ProvisionedRevocationAuthority {
                        scope: verified_revocation,
                    },
                })))
            }
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn network(&self) -> [u8; 16] {
        self.network
    }

    fn verify_static(
        &self,
        policy: &VerifiedNetworkContext,
        now_us: u64,
    ) -> Result<Option<VerifiedStaticAssignment>, MaterialError> {
        let Some(raw) = self.static_assignment.as_ref() else {
            return Ok(None);
        };
        let address = self
            .static_address
            .ok_or(MaterialError::StaticAssignmentMissing)?;
        let expected = ExpectedStaticAssignment {
            subject: Some(DeviceSubject {
                device_id: self.expected_edge.device_id(),
                identity_generation: self.expected_edge.identity_generation(),
            }),
            anchor: Some(Anchor {
                core_id: self.expected_core.core_id(),
                generation: self.expected_core.identity_generation(),
            }),
        };
        let verified = verify_static_assignment(&StaticAssignmentVerification {
            statement: &raw.statement,
            ed25519_signature: &raw.ed25519,
            mldsa65_signature: &raw.mldsa65[..],
            root: &self.root_pin,
            policy,
            expected,
            now_us,
        })
        .map_err(|_| MaterialError::StaticAssignment)?;
        if verified.address().octets() != address {
            return Err(MaterialError::StaticAssignment);
        }
        Ok(Some(verified))
    }
}

impl fmt::Debug for Material {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Material")
            .field("role", &self.role)
            .field("network", &self.network)
            .field("core_id", &self.expected_core.core_id())
            .field("core_generation", &self.expected_core.identity_generation())
            .field("local_certificate_len", &self.local.certificate_pem.len())
            .field("local_private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Role-scoped, cryptographically provisioned material.
#[derive(Debug)]
pub enum ProvisionedMaterial {
    Edge(Box<ProvisionedEdge>),
    Core(Box<ProvisionedCore>),
}

impl ProvisionedMaterial {
    pub fn role(&self) -> Role {
        match self {
            Self::Edge(_) => Role::Edge,
            Self::Core(_) => Role::Core,
        }
    }

    pub fn as_edge(&self) -> Option<&ProvisionedEdge> {
        match self {
            Self::Edge(edge) => Some(edge),
            Self::Core(_) => None,
        }
    }

    pub fn as_core(&self) -> Option<&ProvisionedCore> {
        match self {
            Self::Core(core) => Some(core),
            Self::Edge(_) => None,
        }
    }

    /// This material never claims full runtime readiness.
    pub fn readiness(&self) -> Readiness {
        Readiness::MaterialOnly
    }
}

/// Provisioned named-Edge material. It can construct the real
/// [`NamedEdgeClient`]; it does not by itself prove a Core is reachable.
/// Core hop evidence is retained exactly and is verified by
/// [`NamedEdgeClient::connect`] against the authenticated peer SPKI.
pub struct ProvisionedEdge {
    anchor: AuthorizedTrustAnchor,
    policy: VerifiedNetworkContext,
    local: LocalIdentity,
    expected_core: ExpectedCoreHop,
    core_hop: CoreHopBytes,
    root_pin: NetworkRootPin,
    core_operational: CoreOperationalBytes,
    access: VerifiedInitialAccess,
    local_hop: VerifiedNamedEdgeHop,
    static_assignment: Option<VerifiedStaticAssignment>,
    /// Verified dynamic-address context; `Some` only for a dynamic Edge.
    dynamic: Option<ProvisionedDynamic>,
}

impl ProvisionedEdge {
    /// Construct the real strict named-Edge client.
    pub fn edge_client(&self) -> Result<NamedEdgeClient, MaterialError> {
        let evidence = CoreHopEvidence::new(
            &self.core_hop.statement,
            &self.core_hop.ed25519,
            &self.core_hop.mldsa65[..],
        )
        .map_err(MaterialError::NamedHop)?;
        NamedEdgeClient::new(
            &self.local.certificate_pem,
            &self.local.private_key_pem,
            self.anchor.clone(),
            self.policy,
            self.expected_core,
            evidence,
        )
        .map_err(MaterialError::NamedHop)
    }

    pub fn policy(&self) -> VerifiedNetworkContext {
        self.policy
    }

    /// ML-DSA private key PEM already bound to the verified local certificate.
    /// Callers must not log or persist this value again.
    pub fn local_private_key_pem(&self) -> &[u8] {
        &self.local.private_key_pem
    }

    /// Device Ed25519 private key PEM, when configured. Dynamic Edges that
    /// reach provisioning have this key bound to the verified device identity.
    /// Callers must not log or persist it.
    pub fn device_ed25519_private_pem(&self) -> Option<&[u8]> {
        self.local.device_ed25519_private_pem.as_deref()
    }

    /// Device ML-DSA-65 private key PEM, when configured. Callers must not
    /// log or persist it.
    pub fn device_mldsa65_private_pem(&self) -> Option<&[u8]> {
        self.local.device_mldsa65_private_pem.as_deref()
    }

    /// Return the device signing keys as PKCS#8 DER for SignedAck. The
    /// dynamic provisioning path already verified their binding to the
    /// provisioned device identity; static Edges fail closed here.
    pub fn device_private_keys_der(&self) -> Result<(Vec<u8>, Vec<u8>), MaterialError> {
        let ed_pem = self
            .local
            .device_ed25519_private_pem
            .as_ref()
            .ok_or(MaterialError::DynamicMaterial)?;
        let pq_pem = self
            .local
            .device_mldsa65_private_pem
            .as_ref()
            .ok_or(MaterialError::DynamicMaterial)?;
        Ok((private_key_der(ed_pem)?, private_key_der(pq_pem)?))
    }

    pub fn expected_core(&self) -> ExpectedCoreHop {
        self.expected_core
    }

    pub fn local_hop_validity(&self) -> (u64, u64) {
        self.local_hop.validity()
    }

    pub fn initial_access(&self) -> &VerifiedInitialAccess {
        &self.access
    }

    pub fn static_assignment(&self) -> Option<&VerifiedStaticAssignment> {
        self.static_assignment.as_ref()
    }

    /// Verified dynamic-address context. A static Edge returns `None`; a
    /// dynamic Edge that reaches this value has every component
    /// (`directory`, `fence`, `pool`, `identity`) verified in `provision`.
    pub fn dynamic_context(&self) -> Option<&ProvisionedDynamic> {
        self.dynamic.as_ref()
    }

    /// Ed25519 and ML-DSA65 device private-key PEMs (present only when the
    /// dynamic device-key bundle was configured and key-bound at provision).
    pub fn device_private_key_pems(&self) -> Option<(&[u8], &[u8])> {
        Some((
            self.local.device_ed25519_private_pem.as_deref()?,
            self.local.device_mldsa65_private_pem.as_deref()?,
        ))
    }

    /// Fail-closed dynamic context for an Edge that must hold an address.
    pub fn require_dynamic_context(&self) -> Result<&ProvisionedDynamic, MaterialError> {
        self.dynamic.as_ref().ok_or(MaterialError::DynamicMaterial)
    }

    /// Verify the Core operational grant after the named connection has proved
    /// the actual Core hop key. The configured Edge has no peer SPKI before that
    /// point, so only the exact lower-level bytes are provisioned here.
    pub fn verify_core_operational(
        &self,
        core_hop: &VerifiedCoreHopKey,
        now_us: u64,
    ) -> Result<VerifiedCoreOperational, MaterialError> {
        verify_core_operational_grant(
            &self.core_operational.raw,
            &self.core_operational.ed25519,
            &self.core_operational.mldsa65[..],
            &self.root_pin,
            core_hop,
            now_us,
        )
        .map_err(|_| MaterialError::OperationalGrant)
    }
}

impl fmt::Debug for ProvisionedEdge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProvisionedEdge")
            .field("expected_core", &self.expected_core)
            .field("local_certificate_len", &self.local.certificate_pem.len())
            .field("local_private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Provisioned named-Core material. It can construct the real
/// [`NamedCoreAcceptor`] for exactly one named Edge and carries the verified
/// CoreOperational and EdgeAccessRevoker scopes. The named Edge hop evidence is
/// retained exactly and is verified by [`NamedCoreAcceptor::accept`] against
/// the authenticated peer SPKI.
pub struct ProvisionedCore {
    anchor: AuthorizedTrustAnchor,
    policy: VerifiedNetworkContext,
    local: LocalIdentity,
    own_core: ExpectedCoreHop,
    expected_edge: ExpectedNamedEdgeHop,
    edge_hop: EdgeHopBytes,
    core_hop_bytes: CoreHopBytes,
    core_hop: VerifiedCoreHopKey,
    root_pin: NetworkRootPin,
    reconciliation: Option<ProvisionedReconciliation>,
    operational_authorization: VerifiedIssuerAuthorization,
    access: VerifiedInitialAccess,
    /// `None` only for an Edge admitted by record without one, which may never
    /// attach statically; see [`Material::for_admitted_edge`].
    static_assignment: Option<VerifiedStaticAssignment>,
    admitted_edge: bool,
    /// Verified dynamic-address context; `Some` only when the Core's
    /// `addressing.dynamic` is set. The named-Edge static assignment above
    /// is retained for the existing attach handoff.
    dynamic: Option<ProvisionedDynamic>,
    operational: ProvisionedOperationalGrant,
    revocation: ProvisionedRevocationAuthority,
}

impl ProvisionedCore {
    /// Construct the real strict named-Core acceptor.
    pub fn core_acceptor(&self) -> Result<NamedCoreAcceptor, MaterialError> {
        let evidence = EdgeHopEvidence::new(
            &self.edge_hop.statement,
            &self.edge_hop.ed25519,
            &self.edge_hop.mldsa65[..],
        )
        .map_err(MaterialError::NamedHop)?;
        NamedCoreAcceptor::new(
            &self.local.certificate_pem,
            &self.local.private_key_pem,
            self.anchor.clone(),
            self.policy,
            self.own_core,
            self.expected_edge,
            evidence,
        )
        .map_err(MaterialError::NamedHop)
    }

    /// Construct the mixed Core/Edge acceptor used by the existing Direct or
    /// WSS Core listener. `peers` must be derived from verified membership; this
    /// method performs no membership lookup and does not authenticate their TLS
    /// keys until `accept`. An empty remote set preserves the single named-Edge
    /// acceptor. No additional listener or socket is created here.
    pub fn shared_core_acceptor(
        &self,
        peers: Vec<(ExpectedCoreHop, CoreHopEvidence)>,
    ) -> Result<NamedCoreAcceptor, MaterialError> {
        let acceptor = self.core_acceptor()?;
        if peers.is_empty() {
            return Ok(acceptor);
        }
        let own = self.core_hop_evidence()?;
        acceptor
            .with_core_peers(own, peers)
            .map_err(MaterialError::NamedHop)
    }

    /// Root keys whose fingerprint was matched against the configured pin and
    /// used to verify the network policy and Core grants.
    pub fn network_root_pin(&self) -> &NetworkRootPin {
        &self.root_pin
    }

    /// The exact root-verified operational authorization, additionally bound
    /// to the Core hop by `verify_core_operational` during provisioning.
    /// Its validity is not proof of current non-revocation.
    pub fn operational_authorization(&self) -> &VerifiedIssuerAuthorization {
        &self.operational_authorization
    }

    /// Authenticated startup inputs, if the optional complete material set was
    /// configured. The caller MUST recheck expiry, identity/authority status and
    /// durable membership/identity rollback before using these for admission.
    pub fn reconciliation_material(&self) -> Option<&ProvisionedReconciliation> {
        self.reconciliation.as_ref()
    }

    pub fn core_hop(&self) -> &VerifiedCoreHopKey {
        &self.core_hop
    }

    pub fn initial_access(&self) -> &VerifiedInitialAccess {
        &self.access
    }

    pub fn static_assignment(&self) -> Option<&VerifiedStaticAssignment> {
        self.static_assignment.as_ref()
    }

    /// Whether this material was verified from an admission record instead of
    /// the Edge the Core document names.
    pub fn is_admitted_edge(&self) -> bool {
        self.admitted_edge
    }

    /// Verify the root signature binding `spki_der` to this material's Edge.
    /// Returns the key's SHA-256.
    pub fn verify_edge_key(&self, spki_der: &[u8], now_us: u64) -> Result<[u8; 32], MaterialError> {
        let proof = verify_named_edge_hop_binding(&NamedEdgeHopVerification {
            statement: &self.edge_hop.statement,
            ed25519_signature: &self.edge_hop.ed25519,
            mldsa65_signature: &self.edge_hop.mldsa65[..],
            root: &self.root_pin,
            expected_edge: self.expected_edge,
            policy: &self.policy,
            verified_peer_spki_der: spki_der,
            now_us,
        })
        .map_err(|_| MaterialError::EdgeEvidence)?;
        if proof.home_core_id() != self.own_core.core_id() {
            return Err(MaterialError::EdgeEvidence);
        }
        Ok(proof.hop_spki_sha256())
    }

    /// The Edge this material was verified for, with the evidence the named
    /// acceptor re-verifies against the real TLS key.
    pub fn edge_hop_evidence(
        &self,
    ) -> Result<(ExpectedNamedEdgeHop, EdgeHopEvidence), MaterialError> {
        let evidence = EdgeHopEvidence::new(
            &self.edge_hop.statement,
            &self.edge_hop.ed25519,
            &self.edge_hop.mldsa65[..],
        )
        .map_err(MaterialError::NamedHop)?;
        Ok((self.expected_edge, evidence))
    }

    /// Verified dynamic-address context. A static Core returns `None`
    /// (static provisioning unchanged); a dynamic Core that reaches this
    /// value has directory, fence, pool and identity all verified.
    pub fn dynamic_context(&self) -> Option<&ProvisionedDynamic> {
        self.dynamic.as_ref()
    }

    /// Fail-closed dynamic context for a Core that must run an allocator.
    pub fn require_dynamic_context(&self) -> Result<&ProvisionedDynamic, MaterialError> {
        self.dynamic.as_ref().ok_or(MaterialError::DynamicMaterial)
    }

    pub fn operational_grant(&self) -> &ProvisionedOperationalGrant {
        &self.operational
    }

    pub fn revocation_authority(&self) -> &ProvisionedRevocationAuthority {
        &self.revocation
    }

    pub fn policy(&self) -> VerifiedNetworkContext {
        self.policy
    }

    /// Local certificate PEM already matched to the operational ML-DSA key.
    pub fn local_certificate_pem(&self) -> &[u8] {
        &self.local.certificate_pem
    }

    /// Local ML-DSA private key PEM. Callers must not log it.
    pub fn local_private_key_pem(&self) -> &[u8] {
        &self.local.private_key_pem
    }

    /// Ed25519 operational private key PEM, when the config supplied one.
    pub fn operational_ed25519_private_pem(&self) -> Option<&[u8]> {
        self.local.operational_ed25519_private_pem.as_deref()
    }

    /// Trust anchor already checked against the configured root pin.
    pub fn trust_anchor(&self) -> &AuthorizedTrustAnchor {
        &self.anchor
    }

    /// Exact hop statement and root signatures used to verify `core_hop`.
    pub fn core_hop_evidence(&self) -> Result<CoreHopEvidence, MaterialError> {
        CoreHopEvidence::new(
            &self.core_hop_bytes.statement,
            &self.core_hop_bytes.ed25519,
            &self.core_hop_bytes.mldsa65[..],
        )
        .map_err(MaterialError::NamedHop)
    }

    pub fn own_core(&self) -> ExpectedCoreHop {
        self.own_core
    }

    pub fn expected_edge(&self) -> ExpectedNamedEdgeHop {
        self.expected_edge
    }

    /// Construct a one-use ACK signer from the exact verified CoreOperational
    /// grant and existing local private keys. The caller must first consult a
    /// rollback-resistant authority/status source for the *current* epoch,
    /// membership and identity, and keep the gate serialized through signing.
    /// This helper cannot attest that the supplied epoch or residual is current.
    #[cfg(target_os = "linux")]
    pub fn revocation_ack_signer(
        &self,
        authorization_epoch: u64,
        now_us: u64,
        expires: u64,
        residual_digest: [u8; 32],
    ) -> Result<boreas_pki::v4_revocation_ack_signer::OperationalAckSigner, MaterialError> {
        let data = self
            .reconciliation
            .as_ref()
            .ok_or(MaterialError::ReconciliationMaterial)?;
        let (hop_start, hop_end) = self.core_hop.validity();
        if now_us < data.identity.object().issued_at
            || now_us >= data.identity.valid_until()
            || expires > data.identity.valid_until()
            || now_us < hop_start
            || now_us >= hop_end
            || expires > hop_end
        {
            return Err(MaterialError::ReconciliationMaterial);
        }
        let ed_pem = self
            .local
            .operational_ed25519_private_pem
            .as_ref()
            .ok_or(MaterialError::LocalIdentity)?;
        let ed_der = private_key_der(ed_pem)?;
        let pq_der = private_key_der(&self.local.private_key_pem)?;
        boreas_pki::v4_revocation_ack_signer::OperationalAckSigner::new(
            self.operational_authorization.clone(),
            data.membership.clone(),
            self.policy,
            self.own_core.core_id(),
            self.own_core.identity_generation(),
            data.identity.object_id(),
            authorization_epoch,
            now_us,
            expires,
            residual_digest,
            &ed_der,
            &pq_der,
        )
        .map_err(|_| MaterialError::RevocationAuthority)
    }

    /// Bind both provisioned Core private keys to the verified operational grant.
    ///
    /// `binding` must come from the same live named connection. This uses no
    /// root key; the operational grant is already verified in [`Self`].
    pub fn attachment_signer(
        &self,
        binding: ChannelBinding,
    ) -> Result<CoreAttachmentSigner, MaterialError> {
        let ed25519_pem = self
            .local
            .operational_ed25519_private_pem
            .as_ref()
            .ok_or(MaterialError::LocalIdentity)?;
        let ed25519_der = private_key_der(ed25519_pem)?;
        let mldsa65_der = private_key_der(&self.local.private_key_pem)?;
        CoreAttachmentSigner::new(
            self.operational.verified().clone(),
            binding,
            &ed25519_der,
            &mldsa65_der,
        )
        .map_err(|_| MaterialError::AttachmentSigner)
    }

    /// Bind the same restricted Core key to static-permit issuance. No channel
    /// binding is needed: a permit is bound to the attachment, not to the
    /// exporter directly.
    /// Exact operational Ed25519/ML-DSA65 private-key DER bytes, checked
    /// against the verified operational grant by `LeaseSigner` on use.
    pub fn operational_private_keys_der(&self) -> Result<(Vec<u8>, Vec<u8>), MaterialError> {
        let ed_pem = self
            .local
            .operational_ed25519_private_pem
            .as_ref()
            .ok_or(MaterialError::LocalIdentity)?;
        Ok((
            private_key_der(ed_pem)?,
            private_key_der(&self.local.private_key_pem)?,
        ))
    }

    pub fn static_permit_signer(&self) -> Result<CoreStaticPermitSigner, MaterialError> {
        let ed25519_pem = self
            .local
            .operational_ed25519_private_pem
            .as_ref()
            .ok_or(MaterialError::LocalIdentity)?;
        let ed25519_der = private_key_der(ed25519_pem)?;
        let mldsa65_der = private_key_der(&self.local.private_key_pem)?;
        CoreStaticPermitSigner::new(
            self.operational.verified().clone(),
            &ed25519_der,
            &mldsa65_der,
        )
        .map_err(|_| MaterialError::AttachmentSigner)
    }
}

impl fmt::Debug for ProvisionedCore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProvisionedCore")
            .field("own_core", &self.own_core)
            .field("expected_edge", &self.expected_edge)
            .field("local_certificate_len", &self.local.certificate_pem.len())
            .field("local_private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A verified CoreOperational root grant.
///
/// The token is produced only by `v4_attach::verify_core_operational` against
/// the independently provisioned root pin and the verified Core hop key. It is
/// not an access revocation authority and is not a substitute for
/// `[node].revocation-grant`.
#[derive(Clone, Debug)]
pub struct ProvisionedOperationalGrant {
    verified: VerifiedCoreOperational,
}

impl ProvisionedOperationalGrant {
    pub fn verified(&self) -> &VerifiedCoreOperational {
        &self.verified
    }
}

/// A verified `EdgeAccessRevoker` authority scope.
///
/// This is a scope, not an executable revocation. Event signatures, durable
/// commit, fencing, and ACK remain outside this material layer.
#[derive(Clone, Copy, Debug)]
pub struct ProvisionedRevocationAuthority {
    scope: VerifiedEdgeAccessRevokeScope,
}

impl ProvisionedRevocationAuthority {
    pub fn scope(&self) -> VerifiedEdgeAccessRevokeScope {
        self.scope
    }
}

/// Authenticated local Core identity and root-signed membership. The identity
/// object id is SHA-256 of its exact signed TBS, NOT a certificate/SPKI hash.
/// These values establish authenticity at provisioning time only: the caller
/// must enforce durable anti-rollback and current revocation/status separately.
#[derive(Debug)]
pub struct ProvisionedReconciliation {
    membership: VerifiedMembership,
    identity: boreas_pki::management::VerifiedObject,
    identity_authorization: VerifiedIssuerAuthorization,
}

impl ProvisionedReconciliation {
    pub fn membership(&self) -> &VerifiedMembership {
        &self.membership
    }
    pub fn identity_hash(&self) -> [u8; 32] {
        self.identity.object_id()
    }
    pub fn identity(&self) -> &boreas_pki::management::VerifiedObject {
        &self.identity
    }
    pub fn identity_authorization(&self) -> &VerifiedIssuerAuthorization {
        &self.identity_authorization
    }
}

/// Optional, all-or-nothing public input set. Missing all fields preserves old
/// configs, but yields no reconciliation material and must never open a gate.
struct ReconciliationBytes {
    membership: Vec<u8>,
    identity: Vec<u8>,
    identity_authority: Vec<u8>,
    identity_authority_ed25519: [u8; ED25519_SIGNATURE_LEN],
    identity_authority_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl ReconciliationBytes {
    fn parse_optional(hop: &Table) -> Result<Option<Self>, MaterialError> {
        const KEYS: &[&str] = &[
            "membership",
            "local-identity",
            "identity-authority",
            "identity-authority-ed25519",
            "identity-authority-mldsa65",
        ];
        let present = KEYS.iter().filter(|key| hop.contains_key(**key)).count();
        if present == 0 {
            return Ok(None);
        }
        if present != KEYS.len() {
            return Err(MaterialError::MissingHopField);
        }
        Ok(Some(Self {
            membership: decode_base64(required_str(hop, "membership")?, 12 * 1024)?,
            identity: decode_base64(required_str(hop, "local-identity")?, 16 * 1024)?,
            identity_authority: decode_base64(required_str(hop, "identity-authority")?, 16 * 1024)?,
            identity_authority_ed25519: decode_hex_array(required_str(
                hop,
                "identity-authority-ed25519",
            )?)?,
            identity_authority_mldsa65: decode_signature_box(required_str(
                hop,
                "identity-authority-mldsa65",
            )?)?,
        }))
    }

    fn verify(
        &self,
        root: &NetworkRootPin,
        policy: &VerifiedNetworkContext,
        core: ExpectedCoreHop,
        local: &LocalIdentity,
        now: u64,
    ) -> Result<ProvisionedReconciliation, MaterialError> {
        let membership = verify_membership(&self.membership, root, policy, now)
            .map_err(|_| MaterialError::ReconciliationMaterial)?;
        let identity_authorization = verify_root_authorization(
            &self.identity_authority,
            &self.identity_authority_ed25519,
            &self.identity_authority_mldsa65[..],
            root,
            policy.net_id(),
            now,
        )
        .map_err(|_| MaterialError::ReconciliationMaterial)?;
        if identity_authorization.issuer_record().authority
            != boreas_pki::Authority::IdentityAuthority
        {
            return Err(MaterialError::ReconciliationMaterial);
        }
        let mut trust = ManagementTrust::new(policy.net_id());
        trust
            .add_verified_issuer(&identity_authorization)
            .map_err(|_| MaterialError::ReconciliationMaterial)?;
        trust
            .verify_and_authorize(&self.identity, now)
            .map_err(|_| MaterialError::ReconciliationMaterial)?;
        // Revalidation also requires the issuer to be delegated by this policy's
        // root and the exact object to occupy the current in-memory replay slot.
        // This transient slot is NOT a durable anti-rollback check.
        let identity = trust
            .revalidate_node_identity(&self.identity, policy, now)
            .map_err(|_| MaterialError::ReconciliationMaterial)?;
        let ObjectBody::NodeIdentity(node) = &identity.object().body else {
            return Err(MaterialError::ReconciliationMaterial);
        };
        let expected_node_id = ((u16::from(core.core_id()) - 1) << 8) | 1;
        if node.net_id != policy.net_id()
            || node.role != NodeRole::Core
            || node.node_id != expected_node_id
            || node.home_core_id != core.core_id()
            || node.identity_generation != core.identity_generation()
            || node.mldsa_parameter_set != MldsaParameterSet::Mldsa65
            || !membership.permits(
                core.core_id(),
                core.identity_generation(),
                identity.object_id(),
            )
        {
            return Err(MaterialError::ReconciliationMaterial);
        }
        // A membership entry and a certificate with the same numeric ID are
        // insufficient: bind the signed identity's ML-DSA key to the verified
        // local hop certificate and prove the configured private key matches.
        let cert = X509::from_pem(&local.certificate_pem)
            .map_err(|_| MaterialError::ReconciliationMaterial)?;
        let cert_key = cert
            .public_key()
            .map_err(|_| MaterialError::ReconciliationMaterial)?;
        let private = PKey::private_key_from_pem(&local.private_key_pem)
            .map_err(|_| MaterialError::ReconciliationMaterial)?;
        if !cert_key.is_a(openssl::pkey::KeyType::ML_DSA_65)
            || !private.is_a(openssl::pkey::KeyType::ML_DSA_65)
            || cert_key
                .raw_public_key()
                .map_err(|_| MaterialError::ReconciliationMaterial)?
                != node.identity_pub_mldsa
            || private
                .public_key_to_der()
                .map_err(|_| MaterialError::ReconciliationMaterial)?
                != cert_key
                    .public_key_to_der()
                    .map_err(|_| MaterialError::ReconciliationMaterial)?
        {
            return Err(MaterialError::ReconciliationMaterial);
        }
        Ok(ProvisionedReconciliation {
            membership,
            identity,
            identity_authorization,
        })
    }
}

/// Signed dynamic-address bundle held by the dynamic Edge/Core path.
///
/// The bundle is all-or-nothing: every key must be present together and none
/// may appear on a static document. Field formats (all `[hop]`, strings only):
///
/// * `directory` — canonical padded standard base64 of the raw
///   `boreas_pki::v4_address_directory::Directory` TBS, checked with
///   `Directory::decode` here and root-verified with `verify_directory`
///   against the provisioned policy. Never the config `addressing.pool`.
/// * `directory-ed25519` / `directory-mldsa65` — dual root signatures
///   over `BOREAS-V4-ADDRESS-DIRECTORY\0 || TBS` (64 / 3309 bytes).
/// * `fence` — base64 of the exact 121-byte `v4_address_fence::Statement`
///   (`FENCE_LEN`), plus `fence-ed25519` / `fence-mldsa65` over
///   `BOREAS-V4-ALLOCATOR-FENCE\0 || statement`.
/// * `device-identity` — base64 of the signed
///   `boreas_proto::v4_device_identity::Envelope` (TBS + dual issuer
///   signatures), verified by `verify_device_identity`.
/// * `issuer-authorization` + `issuer-ed25519` / `issuer-mldsa65` — base64
///   root authorization candidate plus root signatures (hex or compact), verified by
///   `verify_root_authorization`; it must be the IdentityAuthority scope.
/// * `allocator-epoch` — nonzero integer, the fence binding.
/// * `ack-timeout-seconds`, `lease-ttl-seconds`, `hold-floor-seconds`,
///   `hold-ceiling-seconds`, `release-hold-seconds` — nonzero integers
///   (strictly positive, in seconds). They feed `LeaseDuration` and, via
///   `VerifiedDirectory::pool`, the `Pool` context; they never authorize an
///   address on their own.
/// * `issuer-epoch` — nonzero integer, the ExpectedDevice issuer epoch.
/// * `directory-head-sequence` / `directory-head-hash`,
///   `fence-head-sequence` / `fence-head-digest` — the independent
///   anti-rollback head, pinned in the document by whoever provisioned it
///   (the control plane, a verified status source, or the operator pinning
///   the currently published head). They are the optimistically-trusted
///   values the directory/fence verifiers compare against; a head that
///   does not match the supplied signed objects fails closed. They are
///   never derived from the supplied bytes themselves.
///
/// The four head fields are the only anti-rollback source this layer has.
/// They are trusted-provisioning input, not signed objects: an operator
/// who pins an arbitrary head can authorize an arbitrary signed directory
/// they supply alongside it, exactly like a wrong `root-pin`. Provisioning
/// only proves the signed objects match the pinned head and bind together
/// (network/policy/core/epoch/validity); it does not prove the head was
/// current when pinned. Live allocation must re-check `directory`,
/// `fence` and `identity` against a rollback-resistant live source;
/// `fence_route()` exists for that.
struct DynamicMaterialBytes {
    directory: Vec<u8>,
    directory_ed25519: [u8; ED25519_SIGNATURE_LEN],
    directory_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    fence: [u8; FENCE_LEN],
    fence_ed25519: [u8; ED25519_SIGNATURE_LEN],
    fence_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    device_identity: Vec<u8>,
    issuer_authorization: Vec<u8>,
    issuer_ed25519: [u8; ED25519_SIGNATURE_LEN],
    issuer_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    allocator_epoch: u64,
    ack: LeaseDuration,
    ttl: LeaseDuration,
    hold_floor: LeaseDuration,
    hold_ceiling: LeaseDuration,
    release_hold: LeaseDuration,
    issuer_epoch: u64,
    /// Independently pinned control-plane head. The document asserts that
    /// these are the current directory sequence/hash and fence
    /// sequence/digest; `verify` compares the signed objects against them.
    directory_head_sequence: u64,
    directory_head_hash: [u8; 32],
    fence_head_sequence: u64,
    fence_head_digest: [u8; 32],
}

impl DynamicMaterialBytes {
    const KEYS: &[&str] = &[
        "directory",
        "directory-ed25519",
        "directory-mldsa65",
        "fence",
        "fence-ed25519",
        "fence-mldsa65",
        "device-identity",
        "issuer-authorization",
        "issuer-ed25519",
        "issuer-mldsa65",
        "allocator-epoch",
        "ack-timeout-seconds",
        "lease-ttl-seconds",
        "hold-floor-seconds",
        "hold-ceiling-seconds",
        "release-hold-seconds",
        "issuer-epoch",
        "directory-head-sequence",
        "directory-head-hash",
        "fence-head-sequence",
        "fence-head-digest",
    ];

    /// All-or-nothing parse. On the static path any stray key is refused so
    /// the bundle can never act as a second address authority there; on the
    /// dynamic path a partial set is refused instead of being half-trusted.
    fn parse_optional(hop: &Table, dynamic_path: bool) -> Result<Option<Self>, MaterialError> {
        let present = Self::KEYS
            .iter()
            .filter(|key| hop.contains_key(**key))
            .count();
        if present == 0 {
            // A dynamic document without the bundle fail-closes at parse:
            // the material never represents an address authority it cannot
            // prove. The static path simply has no bundle.
            if dynamic_path {
                return Err(MaterialError::DynamicMaterial);
            }
            return Ok(None);
        }
        if !dynamic_path || present != Self::KEYS.len() {
            return Err(MaterialError::DynamicMaterial);
        }
        let directory_value = required_str(hop, "directory")?;
        if directory_value.len() > MAX_DIRECTORY_BASE64 {
            return Err(MaterialError::InvalidBase64);
        }
        let directory = decode_base64(directory_value, 64 * 1024)?;
        if directory.is_empty() {
            return Err(MaterialError::DynamicMaterial);
        }
        let device_identity =
            decode_base64(required_str(hop, "device-identity")?, MAX_DEVICE_IDENTITY)?;
        if device_identity.is_empty() {
            return Err(MaterialError::DynamicMaterial);
        }
        let issuer_authorization = decode_base64(
            required_str(hop, "issuer-authorization")?,
            MAX_OPERATIONAL_GRANT,
        )?;
        if issuer_authorization.is_empty() {
            return Err(MaterialError::DynamicMaterial);
        }
        Ok(Some(Self {
            directory,
            directory_ed25519: decode_hex_array(required_str(hop, "directory-ed25519")?)?,
            directory_mldsa65: decode_signature_box(required_str(hop, "directory-mldsa65")?)?,
            fence: decode_base64_exact(required_str(hop, "fence")?, FENCE_LEN)?,
            fence_ed25519: decode_hex_array(required_str(hop, "fence-ed25519")?)?,
            fence_mldsa65: decode_signature_box(required_str(hop, "fence-mldsa65")?)?,
            device_identity,
            issuer_authorization,
            issuer_ed25519: decode_hex_array(required_str(hop, "issuer-ed25519")?)?,
            issuer_mldsa65: decode_signature_box(required_str(hop, "issuer-mldsa65")?)?,
            allocator_epoch: required_u64_nonzero(hop, "allocator-epoch")?,
            ack: duration_seconds(hop, "ack-timeout-seconds")?,
            ttl: duration_seconds(hop, "lease-ttl-seconds")?,
            hold_floor: duration_seconds(hop, "hold-floor-seconds")?,
            hold_ceiling: duration_seconds(hop, "hold-ceiling-seconds")?,
            release_hold: duration_seconds(hop, "release-hold-seconds")?,
            issuer_epoch: required_u64_nonzero(hop, "issuer-epoch")?,
            directory_head_sequence: required_u64_nonzero(hop, "directory-head-sequence")?,
            directory_head_hash: decode_hex_array(required_str(hop, "directory-head-hash")?)?,
            fence_head_sequence: required_u64_nonzero(hop, "fence-head-sequence")?,
            fence_head_digest: decode_hex_array(required_str(hop, "fence-head-digest")?)?,
        }))
    }

    /// Verify directory, fence, pool and device identity. Every failure
    /// maps to one fail-closed `DynamicMaterial`, including a forged
    /// signature, a crossed binding, or a window that does not contain
    /// `now_us`.
    fn verify(
        &self,
        root: &NetworkRootPin,
        policy: &VerifiedNetworkContext,
        core: ExpectedCoreHop,
        edge: ExpectedNamedEdgeHop,
        now_us: u64,
    ) -> Result<ProvisionedDynamic, MaterialError> {
        let directory = verify_directory(
            &self.directory,
            &self.directory_ed25519,
            &self.directory_mldsa65[..],
            root,
            policy,
            self.directory_head_sequence,
            self.directory_head_hash,
            now_us,
        )
        .map_err(|_| MaterialError::DynamicMaterial)?;
        let core_id = CoreId::new(core.core_id()).ok_or(MaterialError::DynamicMaterial)?;
        let pool = directory
            .pool(
                core_id,
                self.ack,
                self.ttl,
                self.hold_floor,
                self.hold_ceiling,
            )
            .map_err(|_| MaterialError::DynamicMaterial)?;
        let allocator_epoch =
            AllocatorEpoch::new(self.allocator_epoch).ok_or(MaterialError::DynamicMaterial)?;
        if pool.context().epoch() != allocator_epoch {
            return Err(MaterialError::DynamicMaterial);
        }
        if !directory.owns(core.core_id(), self.allocator_epoch, pool.addresses()[0]) {
            return Err(MaterialError::DynamicMaterial);
        }
        let fence = verify_fence(
            &self.fence,
            &self.fence_ed25519,
            &self.fence_mldsa65[..],
            root,
            &directory,
            &pool,
            self.fence_head_sequence,
            self.fence_head_digest,
            core.identity_generation(),
            now_us,
        )
        .map_err(|_| MaterialError::DynamicMaterial)?;
        let issuer_authorization = verify_root_authorization(
            &self.issuer_authorization,
            &self.issuer_ed25519,
            &self.issuer_mldsa65[..],
            root,
            policy.net_id(),
            now_us,
        )
        .map_err(|_| MaterialError::DynamicMaterial)?;
        if issuer_authorization.issuer_record().authority
            != boreas_pki::Authority::IdentityAuthority
        {
            return Err(MaterialError::DynamicMaterial);
        }
        let identity = verify_device_identity(
            &self.device_identity,
            &issuer_authorization,
            policy,
            ExpectedDevice {
                device_id: edge.device_id(),
                home_core_id: core.core_id(),
                identity_generation: edge.identity_generation(),
                policy_epoch: policy.seq(),
                issuer_epoch: self.issuer_epoch,
            },
            now_us,
        )
        .map_err(|_| MaterialError::DynamicMaterial)?;
        Ok(ProvisionedDynamic {
            directory,
            fence,
            pool,
            identity,
            issuer_authorization,
            allocator_epoch: self.allocator_epoch,
            policy_epoch: policy.seq(),
            issuer_epoch: self.issuer_epoch,
            directory_head_sequence: self.directory_head_sequence,
            directory_head_hash: self.directory_head_hash,
            fence_head_sequence: self.fence_head_sequence,
            fence_head_digest: self.fence_head_digest,
            ack: self.ack,
            ttl: self.ttl,
            hold_floor: self.hold_floor,
            hold_ceiling: self.hold_ceiling,
            release_hold: self.release_hold,
        })
    }
}

fn duration_seconds(hop: &Table, key: &str) -> Result<LeaseDuration, MaterialError> {
    let value = required_u64_nonzero(hop, key)?;
    let micros = value
        .checked_mul(1_000_000)
        .ok_or(MaterialError::FieldRange)?;
    LeaseDuration::from_micros(micros).ok_or(MaterialError::FieldRange)
}

/// Verified dynamic-address context shared by the dynamic Edge and Core.
///
/// Every field below was produced by its real PKI verifier in
/// [`DynamicMaterialBytes::verify`]. The pool comes from the verified
/// directory range, never from `[addressing] pool` or a configured address.
/// The owner layer (`address_owner::ServerDeps` / `ClientOwner`) still
/// needs its own live fence/rollback checks; these tokens only prove the
/// static objects are authentic and bound together.
#[derive(Debug, Clone)]
pub struct ProvisionedDynamic {
    directory: VerifiedDirectory,
    fence: VerifiedFence,
    pool: Pool,
    identity: VerifiedDeviceIdentity,
    issuer_authorization: VerifiedIssuerAuthorization,
    allocator_epoch: u64,
    policy_epoch: u64,
    issuer_epoch: u64,
    /// The independently pinned head these tokens were checked against.
    directory_head_sequence: u64,
    directory_head_hash: [u8; 32],
    fence_head_sequence: u64,
    fence_head_digest: [u8; 32],
    ack: LeaseDuration,
    ttl: LeaseDuration,
    hold_floor: LeaseDuration,
    hold_ceiling: LeaseDuration,
    release_hold: LeaseDuration,
}

impl ProvisionedDynamic {
    /// Root-signed address-pool directory, bound to network and policy.
    pub fn directory(&self) -> &VerifiedDirectory {
        &self.directory
    }

    /// Root-signed allocator ownership statement, bound to the directory.
    pub fn fence(&self) -> &VerifiedFence {
        &self.fence
    }

    /// Directory-derived pool for this Core at this allocator epoch.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Verified device identity for the named Edge device, including its
    /// dual device-key binding.
    pub fn identity(&self) -> &VerifiedDeviceIdentity {
        &self.identity
    }

    /// Crate-internal assembly from already-verified PKI tokens produced by
    /// the public verifiers (`verify_directory`, `verify_fence`,
    /// `verify_device_identity`, `verify_root_authorization`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_verified_parts(
        directory: VerifiedDirectory,
        fence: VerifiedFence,
        pool: Pool,
        identity: VerifiedDeviceIdentity,
        issuer_authorization: VerifiedIssuerAuthorization,
        allocator_epoch: u64,
        policy_epoch: u64,
        issuer_epoch: u64,
        directory_head_sequence: u64,
        directory_head_hash: [u8; 32],
        fence_head_sequence: u64,
        fence_head_digest: [u8; 32],
        ack: LeaseDuration,
        ttl: LeaseDuration,
        hold_floor: LeaseDuration,
        hold_ceiling: LeaseDuration,
        release_hold: LeaseDuration,
    ) -> Self {
        Self {
            directory,
            fence,
            pool,
            identity,
            issuer_authorization,
            allocator_epoch,
            policy_epoch,
            issuer_epoch,
            directory_head_sequence,
            directory_head_hash,
            fence_head_sequence,
            fence_head_digest,
            ack,
            ttl,
            hold_floor,
            hold_ceiling,
            release_hold,
        }
    }

    /// Root-verified IdentityAuthority authorization for that identity.
    pub fn issuer_authorization(&self) -> &VerifiedIssuerAuthorization {
        &self.issuer_authorization
    }

    pub fn allocator_epoch(&self) -> u64 {
        self.allocator_epoch
    }

    /// Independently pinned directory head the directory was checked against.
    pub fn directory_head_sequence(&self) -> u64 {
        self.directory_head_sequence
    }

    /// Independently pinned directory head hash the directory was checked against.
    pub fn directory_head_hash(&self) -> [u8; 32] {
        self.directory_head_hash
    }

    /// Independently pinned fence head sequence the fence was checked against.
    pub fn fence_head_sequence(&self) -> u64 {
        self.fence_head_sequence
    }

    /// Independently pinned fence head digest the fence was checked against.
    pub fn fence_head_digest(&self) -> [u8; 32] {
        self.fence_head_digest
    }

    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    pub fn issuer_epoch(&self) -> u64 {
        self.issuer_epoch
    }

    /// Verified directory validity (`not_before`, `expires`), in trusted
    /// UTC microseconds — the same units every PKI verifier uses.
    pub fn directory_validity(&self) -> (u64, u64) {
        self.directory.validity()
    }

    /// Fence validity, the `statement().not_before` / `expires` pair.
    pub fn fence_validity(&self) -> (u64, u64) {
        (
            self.fence.statement().not_before,
            self.fence.statement().expires,
        )
    }

    /// Identity validity: the intersection of statement, issuer and policy
    /// windows.
    pub fn identity_validity(&self) -> (u64, u64) {
        self.identity.validity()
    }

    /// Fail-closed validity: `now_us` must lie inside directory, fence and
    /// identity windows. True does not imply a lease exists.
    pub fn valid_at(&self, now_us: u64) -> bool {
        let (directory_start, directory_end) = self.directory.validity();
        let (fence_start, fence_end) = self.fence_validity();
        let (identity_start, identity_end) = self.identity_validity();
        now_us >= directory_start
            && now_us < directory_end
            && now_us >= fence_start
            && now_us < fence_end
            && now_us >= identity_start
            && now_us < identity_end
    }

    /// Re-verify the fence against a later directory/pool without
    /// rebuilding the whole material. Runtimes call this after a directory
    /// refresh before the fence may gate leases again; it refuses when any
    /// binding moved. The caller supplies the statement's exact root
    /// signatures (kept alongside the statement in the bundle); empty
    /// signatures are refused, never treated as verified.
    #[allow(clippy::too_many_arguments)]
    pub fn fence_route(
        &self,
        root: &NetworkRootPin,
        directory: &VerifiedDirectory,
        pool: &Pool,
        ed25519: &[u8],
        mldsa65: &[u8],
        expected_sequence: u64,
        expected_digest: [u8; 32],
        expected_core_generation: u64,
        now_us: u64,
    ) -> Result<VerifiedFence, MaterialError> {
        verify_fence(
            &self
                .fence
                .statement()
                .encode()
                .map_err(|_| MaterialError::DynamicMaterial)?,
            ed25519,
            mldsa65,
            root,
            directory,
            pool,
            expected_sequence,
            expected_digest,
            expected_core_generation,
            now_us,
        )
        .map_err(|_| MaterialError::DynamicMaterial)
    }

    /// Lease timing supplied by the signed bundle, as verified `LeaseDuration`s.
    pub fn lease_policy(
        &self,
    ) -> (
        LeaseDuration,
        LeaseDuration,
        LeaseDuration,
        LeaseDuration,
        LeaseDuration,
    ) {
        (
            self.ack,
            self.ttl,
            self.hold_floor,
            self.hold_ceiling,
            self.release_hold,
        )
    }

    /// Re-verify this bundle's exact signed DeviceIdentity envelope against
    /// the root-signed IdentityAuthority grant, network policy and current UTC,
    /// binding it to `device_id`/`identity_generation` of the verified ATTACH
    /// session. Core-side callers obtain `policy_epoch`/`issuer_epoch` from
    /// this provisioned bundle's independently pinned head values.
    pub fn reverify_identity_for(
        &self,
        policy: &VerifiedNetworkContext,
        device_id: u16,
        identity_generation: u64,
        now_us: u64,
    ) -> Result<VerifiedDeviceIdentity, MaterialError> {
        let env = boreas_proto::v4_device_identity::Envelope::decode(self.identity.raw())
            .map_err(|_| MaterialError::DynamicMaterial)?;
        let body = boreas_proto::v4_device_identity::DeviceIdentity::decode(&env.tbs)
            .map_err(|_| MaterialError::DynamicMaterial)?;
        let home_core_id = self.fence.statement().core;
        if home_core_id == 0 || body.home_core_id != home_core_id {
            return Err(MaterialError::DynamicMaterial);
        }
        verify_device_identity(
            self.identity.raw(),
            &self.issuer_authorization,
            policy,
            ExpectedDevice {
                device_id,
                home_core_id,
                identity_generation,
                policy_epoch: self.policy_epoch,
                issuer_epoch: self.issuer_epoch,
            },
            now_us,
        )
        .map_err(|_| MaterialError::DynamicMaterial)
    }
}

/// Owned transaction-scoped dynamic authority material derived only from
/// already-verified tokens. Cheap to move into an `Arc` for one session's
/// single-threaded pump; no private key bytes are placed in `Debug`.
#[derive(Clone)]
pub struct DynamicTransactionMaterial {
    pub access: VerifiedInitialAccess,
    pub attachment: VerifiedAttachmentGrant,
    pub directory: VerifiedDirectory,
    pub fence: VerifiedFence,
    pub pool: Pool,
    pub identity: VerifiedDeviceIdentity,
    pub core: VerifiedCoreOperational,
    pub ed_der: Vec<u8>,
    pub pq_der: Vec<u8>,
}

impl DynamicTransactionMaterial {
    pub fn lease_policy(&self, bundle: &ProvisionedDynamic) -> super::address_owner::LeasePolicy {
        let (ack, ttl, hold_floor, hold_ceiling, release_hold) = bundle.lease_policy();
        super::address_owner::LeasePolicy::new(ack, ttl, hold_floor, hold_ceiling, release_hold)
    }

    pub fn server_deps<'a, C>(
        &'a self,
        current: &'a std::rc::Rc<std::cell::RefCell<C>>,
    ) -> super::address_owner::ServerDeps<'a, C> {
        super::address_owner::ServerDeps {
            directory: &self.directory,
            fence: &self.fence,
            pool: &self.pool,
            core: &self.core,
            ed_der: &self.ed_der,
            pq_der: &self.pq_der,
            current,
        }
    }

    pub fn server_session(&self) -> super::address_owner::ServerSession<'_> {
        super::address_owner::ServerSession {
            access: &self.access,
            attachment: &self.attachment,
            identity: &self.identity,
        }
    }
}

impl std::fmt::Debug for DynamicTransactionMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicTransactionMaterial")
            .field("core", &self.core.core_id())
            .field("device_id", &self.attachment.device_id())
            .field("pool_len", &self.pool.addresses().len())
            .finish()
    }
}

impl ProvisionedDynamic {
}


struct LocalIdentity {
    certificate_pem: Vec<u8>,
    private_key_pem: Vec<u8>,
    operational_ed25519_private_pem: Option<Vec<u8>>,
    device_ed25519_private_pem: Option<Vec<u8>>,
    device_mldsa65_private_pem: Option<Vec<u8>>,
}

impl Clone for LocalIdentity {
    fn clone(&self) -> Self {
        Self {
            certificate_pem: self.certificate_pem.clone(),
            private_key_pem: self.private_key_pem.clone(),
            operational_ed25519_private_pem: self.operational_ed25519_private_pem.clone(),
            device_ed25519_private_pem: self.device_ed25519_private_pem.clone(),
            device_mldsa65_private_pem: self.device_mldsa65_private_pem.clone(),
        }
    }
}

#[derive(Clone)]
struct CoreHopBytes {
    statement: [u8; CORE_HOP_TBS_LEN],
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl CoreHopBytes {
    fn parse(hop: &Table) -> Result<Self, MaterialError> {
        Ok(Self {
            statement: decode_base64_exact(required_str(hop, "core-hop")?, CORE_HOP_TBS_LEN)?,
            ed25519: decode_hex_array(required_str(hop, "core-hop-ed25519")?)?,
            mldsa65: decode_signature_box(required_str(hop, "core-hop-mldsa65")?)?,
        })
    }
}

#[derive(Clone)]
struct EdgeHopBytes {
    statement: [u8; NAMED_EDGE_HOP_TBS_LEN],
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

struct AccessBytes {
    statement: [u8; INITIAL_ACCESS_TBS_LEN],
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl AccessBytes {
    fn parse(hop: &Table) -> Result<Self, MaterialError> {
        Ok(Self {
            statement: decode_base64_exact(required_str(hop, "access")?, INITIAL_ACCESS_TBS_LEN)?,
            ed25519: decode_hex_array(required_str(hop, "access-ed25519")?)?,
            mldsa65: decode_signature_box(required_str(hop, "access-mldsa65")?)?,
        })
    }
}

#[derive(Clone)]
struct CoreOperationalBytes {
    raw: Vec<u8>,
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl CoreOperationalBytes {
    fn parse_edge(hop: &Table) -> Result<Self, MaterialError> {
        let raw = decode_base64(
            required_str(hop, "core-operational")?,
            MAX_OPERATIONAL_GRANT,
        )?;
        if raw.is_empty() || raw.len() > MAX_OPERATIONAL_GRANT {
            return Err(MaterialError::OperationalGrant);
        }
        Ok(Self {
            raw,
            ed25519: decode_hex_array(required_str(hop, "operational-ed25519")?)?,
            mldsa65: decode_signature_box(required_str(hop, "operational-mldsa65")?)?,
        })
    }
}

struct StaticAssignmentBytes {
    statement: [u8; STATIC_ASSIGNMENT_TBS_LEN],
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl StaticAssignmentBytes {
    fn parse_optional(hop: &Table) -> Result<Option<Self>, MaterialError> {
        let keys = [
            "static-assignment",
            "static-assignment-ed25519",
            "static-assignment-mldsa65",
        ];
        let present = keys.iter().filter(|key| hop.get(**key).is_some()).count();
        if present == 0 {
            return Ok(None);
        }
        if present != keys.len() {
            return Err(MaterialError::MissingHopField);
        }
        Ok(Some(Self {
            statement: decode_base64_exact(
                required_str(hop, "static-assignment")?,
                STATIC_ASSIGNMENT_TBS_LEN,
            )?,
            ed25519: decode_hex_array(required_str(hop, "static-assignment-ed25519")?)?,
            mldsa65: decode_signature_box(required_str(hop, "static-assignment-mldsa65")?)?,
        }))
    }
}

struct OperationalGrantBytes {
    raw: Vec<u8>,
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl OperationalGrantBytes {
    fn parse(hop: &Table, core: &Core) -> Result<Self, MaterialError> {
        if core.root_grant.expose().len() > MAX_OPERATIONAL_GRANT_BASE64 {
            return Err(MaterialError::InvalidBase64);
        }
        Ok(Self {
            raw: decode_base64(core.root_grant.expose(), MAX_OPERATIONAL_GRANT)?,
            ed25519: decode_hex_array(required_str(hop, "operational-ed25519")?)?,
            mldsa65: decode_signature_box(required_str(hop, "operational-mldsa65")?)?,
        })
    }
}

struct RevocationGrantBytes {
    raw: [u8; EDGE_ACCESS_REVOKER_GRANT_TBS_LEN],
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl RevocationGrantBytes {
    fn parse(hop: &Table, core: &Core) -> Result<Self, MaterialError> {
        let raw = decode_base64_exact(
            core.revocation_grant.expose(),
            EDGE_ACCESS_REVOKER_GRANT_TBS_LEN,
        )?;
        RevokeGrantStatement::decode_tbs(&raw).map_err(|_| MaterialError::RevocationAuthority)?;
        Ok(Self {
            raw,
            ed25519: decode_hex_array(required_str(hop, "revocation-ed25519")?)?,
            mldsa65: decode_signature_box(required_str(hop, "revocation-mldsa65")?)?,
        })
    }
}

fn core_leaf_spki(certificate_pem: &[u8]) -> Result<Vec<u8>, MaterialError> {
    let certificate = X509::from_pem(certificate_pem).map_err(|_| MaterialError::LocalIdentity)?;
    let key = certificate
        .public_key()
        .map_err(|_| MaterialError::LocalIdentity)?;
    if !key.is_a(openssl::pkey::KeyType::ML_DSA_65) {
        return Err(MaterialError::LocalIdentity);
    }
    let spki = key
        .public_key_to_der()
        .map_err(|_| MaterialError::LocalIdentity)?;
    if spki.is_empty() || spki.len() > 4096 {
        return Err(MaterialError::LocalIdentity);
    }
    Ok(spki)
}

fn private_key_der(private_key_pem: &[u8]) -> Result<Vec<u8>, MaterialError> {
    let key =
        PKey::private_key_from_pem(private_key_pem).map_err(|_| MaterialError::LocalIdentity)?;
    key.private_key_to_der()
        .map_err(|_| MaterialError::LocalIdentity)
}

fn verify_local_edge_hop(
    edge: &EdgeHopBytes,
    local: &LocalIdentity,
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    expected: ExpectedNamedEdgeHop,
    core: ExpectedCoreHop,
    now_us: u64,
) -> Result<VerifiedNamedEdgeHop, MaterialError> {
    let spki = core_leaf_spki(&local.certificate_pem)?;
    let proof = verify_named_edge_hop_binding(&NamedEdgeHopVerification {
        statement: &edge.statement,
        ed25519_signature: &edge.ed25519,
        mldsa65_signature: &edge.mldsa65[..],
        root,
        expected_edge: expected,
        policy,
        verified_peer_spki_der: &spki,
        now_us,
    })
    .map_err(|_| MaterialError::EdgeEvidence)?;
    if proof.home_core_id() != core.core_id() {
        return Err(MaterialError::EdgeEvidence);
    }
    Ok(proof)
}

fn parse_expected_edge(hop: &Table) -> Result<ExpectedNamedEdgeHop, MaterialError> {
    let device_id = required_u16(hop, "edge-device-id")?;
    if device_id == 0 {
        return Err(MaterialError::FieldRange);
    }
    let identity_generation = required_u64_nonzero(hop, "edge-identity-generation")?;
    ExpectedNamedEdgeHop::new(device_id, identity_generation)
        .map_err(|_| MaterialError::EdgeEvidence)
}

fn parse_edge_hop(
    hop: &Table,
    network: [u8; 16],
    core_id: u8,
    expected_edge: ExpectedNamedEdgeHop,
) -> Result<(NamedEdgeHopStatement, EdgeHopBytes), MaterialError> {
    let edge_hop = EdgeHopBytes {
        statement: decode_base64_exact(required_str(hop, "edge-hop")?, NAMED_EDGE_HOP_TBS_LEN)?,
        ed25519: decode_hex_array(required_str(hop, "edge-hop-ed25519")?)?,
        mldsa65: decode_signature_box(required_str(hop, "edge-hop-mldsa65")?)?,
    };
    let statement = NamedEdgeHopStatement::decode_tbs(&edge_hop.statement)
        .map_err(|_| MaterialError::EdgeEvidence)?;
    if statement.net_id != network
        || statement.device_id != expected_edge.device_id()
        || statement.identity_generation != expected_edge.identity_generation()
        || statement.home_core_id != core_id
    {
        return Err(MaterialError::EdgeEvidence);
    }
    Ok((statement, edge_hop))
}

/// Whether the document selected the dynamic address path. This only
/// decides which fail-closed branch `provision` takes; it never implies
/// the signed bundle verified.
fn dynamic_path_of(config: &Config) -> bool {
    match &config.body {
        Body::Edge(edge) => edge.address.is_none(),
        Body::Core(core) => core.addressing.dynamic,
    }
}

fn core_static_address(core: &Core) -> Result<[u8; 4], MaterialError> {
    // A dynamic Core still serves one named Edge via the existing attach
    // handoff, so that slice stays exactly one static entry. The dynamic
    // pool in `addressing.pool` is intent-only: nothing in this module
    // derives authority from it, and the verified directory range is the
    // only pool authority (checked in `DynamicMaterialBytes::verify`).
    // Before this dynamic slice, any dynamic flag was a scope refusal:
    // keep that so an unprovisioned dynamic Core stays
    // `StaticAssignmentScope` — a config shape refusal, never disguised
    // dynamic authority.
    if core.addressing.dynamic && core.addressing.statics.len() != 1 {
        return Err(MaterialError::StaticAssignmentScope);
    }
    if core.addressing.statics.len() != 1 {
        return Err(MaterialError::StaticAssignmentScope);
    }
    Ok(core.addressing.statics[0].address.octets())
}

fn local_identity(edge: &Edge) -> Result<LocalIdentity, MaterialError> {
    let certificate = edge
        .certificate
        .as_ref()
        .ok_or(MaterialError::LocalCertificateMissing)?;
    let device_ed25519_private_pem = edge
        .device_ed25519_private
        .as_ref()
        .map(|secret| parse_pem(secret.expose(), MAX_PRIVATE_KEY_PEM, PemKind::PrivateKey))
        .transpose()?;
    let device_mldsa65_private_pem = edge
        .device_mldsa65_private
        .as_ref()
        .map(|secret| parse_pem(secret.expose(), MAX_PRIVATE_KEY_PEM, PemKind::PrivateKey))
        .transpose()?;
    match (
        device_ed25519_private_pem.as_ref(),
        device_mldsa65_private_pem.as_ref(),
    ) {
        (Some(ed_pem), Some(pq_pem)) => {
            let ed_key = PKey::private_key_from_pem(ed_pem)
                .map_err(|_| MaterialError::LocalIdentity)?;
            let pq_key = PKey::private_key_from_pem(pq_pem)
                .map_err(|_| MaterialError::LocalIdentity)?;
            if !ed_key.is_a(openssl::pkey::KeyType::ED25519)
                || !pq_key.is_a(openssl::pkey::KeyType::ML_DSA_65)
            {
                return Err(MaterialError::LocalIdentity);
            }
        }
        (Some(_), None) | (None, Some(_)) => return Err(MaterialError::LocalIdentity),
        (None, None) => {}
    }
    Ok(LocalIdentity {
        certificate_pem: parse_pem(
            certificate.as_str(),
            MAX_CERTIFICATE_PEM,
            PemKind::Certificate,
        )?,
        private_key_pem: parse_pem(
            edge.credential.expose(),
            MAX_PRIVATE_KEY_PEM,
            PemKind::PrivateKey,
        )?,
        operational_ed25519_private_pem: None,
        device_ed25519_private_pem,
        device_mldsa65_private_pem,
    })
}

fn local_identity_core(core: &Core) -> Result<LocalIdentity, MaterialError> {
    let certificate = core
        .certificate
        .as_ref()
        .ok_or(MaterialError::LocalCertificateMissing)?;
    Ok(LocalIdentity {
        certificate_pem: parse_pem(
            certificate.as_str(),
            MAX_CERTIFICATE_PEM,
            PemKind::Certificate,
        )?,
        private_key_pem: parse_pem(
            core.private.expose(),
            MAX_PRIVATE_KEY_PEM,
            PemKind::PrivateKey,
        )?,
        operational_ed25519_private_pem: Some(parse_pem(
            core.operational_ed25519_private
                .as_ref()
                .ok_or(MaterialError::LocalIdentity)?
                .expose(),
            MAX_PRIVATE_KEY_PEM,
            PemKind::PrivateKey,
        )?),
        device_ed25519_private_pem: None,
        device_mldsa65_private_pem: None,
    })
}

fn reject_unknown(hop: &Table, role: Role) -> Result<(), MaterialError> {
    let allowed = match role {
        Role::Edge => EDGE_HOP_KEYS,
        Role::Core => CORE_HOP_KEYS,
    };
    for key in hop.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(MaterialError::UnknownHopField);
        }
    }
    Ok(())
}

fn required_str<'a>(table: &'a Table, key: &str) -> Result<&'a str, MaterialError> {
    table
        .get(key)
        .and_then(Value::as_str)
        .ok_or(MaterialError::MissingHopField)
}

fn required_i64(table: &Table, key: &str) -> Result<i64, MaterialError> {
    table
        .get(key)
        .and_then(Value::as_integer)
        .ok_or(MaterialError::FieldType)
}

fn required_u8(table: &Table, key: &str) -> Result<u8, MaterialError> {
    u8::try_from(required_i64(table, key)?).map_err(|_| MaterialError::FieldRange)
}

fn required_u16(table: &Table, key: &str) -> Result<u16, MaterialError> {
    u16::try_from(required_i64(table, key)?).map_err(|_| MaterialError::FieldRange)
}

fn required_u64_nonzero(table: &Table, key: &str) -> Result<u64, MaterialError> {
    let value = u64::try_from(required_i64(table, key)?).map_err(|_| MaterialError::FieldRange)?;
    if value == 0 {
        return Err(MaterialError::FieldRange);
    }
    Ok(value)
}

#[derive(Clone, Copy)]
enum PemKind {
    Certificate,
    PrivateKey,
}

impl PemKind {
    const fn begin(self) -> &'static str {
        match self {
            Self::Certificate => "-----BEGIN CERTIFICATE-----",
            Self::PrivateKey => "-----BEGIN PRIVATE KEY-----",
        }
    }

    const fn end(self) -> &'static str {
        match self {
            Self::Certificate => "-----END CERTIFICATE-----",
            Self::PrivateKey => "-----END PRIVATE KEY-----",
        }
    }
}

/// Validate exactly one bounded PEM block and return the original bytes.
fn parse_pem(value: &str, max: usize, kind: PemKind) -> Result<Vec<u8>, MaterialError> {
    if value.is_empty() || value.len() > max || !value.is_ascii() {
        return Err(MaterialError::InvalidPem);
    }
    let normalized = value.replace("\r\n", "\n");
    if normalized.contains('\r') {
        return Err(MaterialError::InvalidPem);
    }
    let trimmed = normalized.strip_suffix('\n').unwrap_or(&normalized);
    let mut lines = trimmed.split('\n');
    if lines.next() != Some(kind.begin()) {
        return Err(MaterialError::InvalidPem);
    }
    if lines.next_back() != Some(kind.end()) {
        return Err(MaterialError::InvalidPem);
    }
    let mut body = String::new();
    for line in lines {
        if line.is_empty() || line.len() > MAX_PEM_LINE {
            return Err(MaterialError::InvalidPem);
        }
        body.push_str(line);
    }
    let der = decode_base64(&body, max)?;
    if der.is_empty() {
        return Err(MaterialError::InvalidPem);
    }
    Ok(value.as_bytes().to_vec())
}

/// Strict canonical standard Base64 with `=` padding and no whitespace.
fn decode_base64(value: &str, max_decoded: usize) -> Result<Vec<u8>, MaterialError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(MaterialError::InvalidBase64);
    }
    if bytes.len() / 4 * 3 > max_decoded.saturating_add(2) {
        return Err(MaterialError::InvalidBase64);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let chunks = bytes.len() / 4;
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = index + 1 == chunks;
        let a = base64_value(chunk[0]).ok_or(MaterialError::InvalidBase64)?;
        let b = base64_value(chunk[1]).ok_or(MaterialError::InvalidBase64)?;
        let (c, d, pad) = if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err(MaterialError::InvalidBase64);
            }
            (0, 0, 2)
        } else if chunk[3] == b'=' {
            if !last {
                return Err(MaterialError::InvalidBase64);
            }
            let c = base64_value(chunk[2]).ok_or(MaterialError::InvalidBase64)?;
            if (c & 0x03) != 0 {
                return Err(MaterialError::InvalidBase64);
            }
            (c, 0, 1)
        } else {
            (
                base64_value(chunk[2]).ok_or(MaterialError::InvalidBase64)?,
                base64_value(chunk[3]).ok_or(MaterialError::InvalidBase64)?,
                0,
            )
        };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad < 1 {
            out.push((c << 6) | d);
        }
    }
    if out.len() > max_decoded {
        return Err(MaterialError::InvalidBase64);
    }
    Ok(out)
}

fn decode_base64_exact<const N: usize>(
    value: &str,
    expected: usize,
) -> Result<[u8; N], MaterialError> {
    let decoded = decode_base64(value, expected)?;
    if decoded.len() != expected {
        return Err(MaterialError::InvalidBase64);
    }
    decoded.try_into().map_err(|_| MaterialError::InvalidBase64)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_hex_array<const N: usize>(value: &str) -> Result<[u8; N], MaterialError> {
    if value.len() != N * 2 {
        return Err(MaterialError::InvalidHex);
    }
    let bytes = value.as_bytes();
    let mut out = [0u8; N];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn decode_hex_box<const N: usize>(value: &str) -> Result<Box<[u8; N]>, MaterialError> {
    Ok(Box::new(decode_hex_array(value)?))
}

/// Text prefix selecting the compact Base64 spelling of a large signature.
pub(crate) const SIG_BASE64_PREFIX: &str = "base64:";

/// Canonical padded Base64 length of `n` bytes: `ceil(n/3)*4`.
const fn base64_canonical_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// Encode a signature for provisioning output: compact `base64:`-prefixed
/// standard padded Base64 (the provisioning-side twin of
/// [`decode_signature_box`]). This helper lives in `material` because the
/// decoder's strictness contract is defined here; `control_provision`
/// rendering calls it so the two sides can never drift apart.
pub(crate) fn encode_signature_compact(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(SIG_BASE64_PREFIX.len() + base64_canonical_len(bytes.len()));
    out.push_str(SIG_BASE64_PREFIX);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Decode one ML-DSA-65 signature leaf into its exact raw bytes.
///
/// Two spellings, never mixed, never ambiguous:
///
/// * legacy: exact-length lowercase hex (`2*N` chars) — unchanged, so every
///   pre-existing document keeps decoding to the identical bytes;
/// * compact: `base64:` + canonical standard padded Base64 of exactly `N`
///   bytes. The payload length must equal the canonical length for `N`
///   (so padding, when `N % 3 != 0`, is mandatory and exact), the strict
///   decoder rejects whitespace, non-alphabet bytes and non-zero pad bits,
///   and the decoded length must be exactly `N`.
///
/// `base64:` can never be a hex spelling (':' is not a hex digit and the
/// legacy length is fixed), so the branch is selected by exactly one
/// unambiguous prefix test; anything else falls through the legacy path
/// and fails there. Both spellings decode to the same raw bytes, so the
/// signed payload and every verification input are unchanged — only the
/// text representation differs, which is exactly what the canonical
/// digest/redaction layers already treat as opaque protected text.
fn decode_signature_box<const N: usize>(
    value: &str,
) -> Result<Box<[u8; N]>, MaterialError> {
    if let Some(payload) = value.strip_prefix(SIG_BASE64_PREFIX) {
        if payload.len() != base64_canonical_len(N) {
            return Err(MaterialError::InvalidBase64);
        }
        let decoded = decode_base64(payload, N)?;
        if decoded.len() != N {
            return Err(MaterialError::InvalidBase64);
        }
        return decoded
            .try_into()
            .map(Box::new)
            .map_err(|_| MaterialError::InvalidBase64);
    }
    decode_hex_box(value)
}

fn hex_value(byte: u8) -> Result<u8, MaterialError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(MaterialError::InvalidHex),
    }
}

#[cfg(test)]
#[path = "material/dynamic_tests.rs"]
mod dynamic_tests;
#[cfg(test)]
#[path = "material/reconciliation_tests.rs"]
mod reconciliation_tests;
#[cfg(test)]
mod tests;

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#[path = "material/control_evidence.rs"]
pub(in crate::config::v4) mod control_evidence;

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#[path = "material/relay_checkpoint.rs"]
pub(in crate::config::v4) mod relay_checkpoint;
