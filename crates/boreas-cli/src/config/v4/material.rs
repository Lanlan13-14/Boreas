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
//! * Signatures and the root pin are exact-length lowercase hex.
//! * PEM is exactly one bounded `CERTIFICATE` or `PRIVATE KEY` block; private
//!   key bytes are never rendered by `Debug`.
//!
//! No old key names, aliases, migration or fallback parser exists.

#![cfg(feature = "openssl-inner-tls")]
#![forbid(unsafe_code)]
#![allow(
    dead_code,
    reason = "the v4 runtime consumes this material in the next layer"
)]

use std::fmt;

use boreas_pki::{
    MAX_HOME_CORE_ID, NetworkRootPin, VerifiedNetworkContext,
    next_access::{
        ExpectedInitialAccess, INITIAL_ACCESS_EPOCH, INITIAL_ACCESS_TBS_LEN,
        InitialAccessVerification, VerifiedInitialAccess, verify_initial_access,
    },
    next_attach::{
        ChannelBinding, CoreAttachmentSigner, VerifiedCoreOperational,
        verify_core_operational as verify_core_operational_grant,
    },
    next_core_trust::{
        CORE_HOP_TBS_LEN, CoreHopStatement, CoreHopVerification, ExpectedCoreHop,
        VerifiedCoreHopKey, verify_core_hop_key_binding,
    },
    next_edge_trust::{ExpectedNamedEdgeHop, NAMED_EDGE_HOP_TBS_LEN, NamedEdgeHopStatement},
    next_revoke_grant::{
        EDGE_ACCESS_REVOKER_GRANT_TBS_LEN, ExpectedRevokerCore, RevokeGrantStatement,
        RevokeGrantVerification, VerifiedEdgeAccessRevokeScope, verify_edge_access_revoker_grant,
    },
    next_static_permit::CoreStaticPermitSigner,
    next_static_trust::{
        Anchor, DeviceSubject, ExpectedStaticAssignment, STATIC_ASSIGNMENT_TBS_LEN,
        StaticAssignmentVerification, VerifiedStaticAssignment, verify_static_assignment,
    },
    provisioning::RootsBundle,
    verify_network_policy,
};
use boreas_tunnel::next_inner_named::{
    AuthorizedTrustAnchor, CoreHopEvidence, EdgeHopEvidence, NamedCoreAcceptor, NamedEdgeClient,
    NamedInnerError,
};
use openssl::{pkey::PKey, x509::X509};
use toml::{Table, Value};

use super::model::{Body, Config, Core, Edge, Role};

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

const EDGE_HOP_KEYS: &[&str] = &[
    "roots",
    "identity-ca",
    "policy-ed25519",
    "policy-mldsa65",
    "core-id",
    "core-generation",
    "core-hop",
    "core-hop-ed25519",
    "core-hop-mldsa65",
    "access",
    "access-ed25519",
    "access-mldsa65",
    "edge-device-id",
    "edge-identity-generation",
    "core-operational",
    "operational-ed25519",
    "operational-mldsa65",
    "static-assignment",
    "static-assignment-ed25519",
    "static-assignment-mldsa65",
];
const CORE_HOP_KEYS: &[&str] = &[
    "roots",
    "identity-ca",
    "policy-ed25519",
    "policy-mldsa65",
    "core-id",
    "core-generation",
    "core-hop",
    "core-hop-ed25519",
    "core-hop-mldsa65",
    "access",
    "access-ed25519",
    "access-mldsa65",
    "operational-ed25519",
    "operational-mldsa65",
    "revocation-ed25519",
    "revocation-mldsa65",
    "edge-device-id",
    "edge-identity-generation",
    "edge-hop",
    "edge-hop-ed25519",
    "edge-hop-mldsa65",
    "static-assignment",
    "static-assignment-ed25519",
    "static-assignment-mldsa65",
];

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
    StaticAssignment,
    StaticAssignmentMissing,
    StaticAssignmentUnexpected,
    StaticAssignmentScope,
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
                formatter.write_str("signature or root pin is not canonical lowercase hex")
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
    edge_statement: Option<NamedEdgeHopStatement>,
    edge_hop: Option<EdgeHopBytes>,
    static_address: Option<[u8; 4]>,
    static_assignment: Option<StaticAssignmentBytes>,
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
            decode_hex_box::<MLDSA65_SIGNATURE_LEN>(required_str(hop, "policy-mldsa65")?)?;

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

        type ParsedBindings = (
            LocalIdentity,
            Option<OperationalGrantBytes>,
            Option<CoreOperationalBytes>,
            Option<RevocationGrantBytes>,
            Option<NamedEdgeHopStatement>,
            Option<EdgeHopBytes>,
            Option<[u8; 4]>,
            Option<StaticAssignmentBytes>,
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
        ): ParsedBindings = match (&config.body, role) {
            (Body::Edge(edge), Role::Edge) => {
                let static_address = edge.address.map(|address| address.octets());
                match (static_address, static_assignment.as_ref()) {
                    (None, None) | (Some(_), Some(_)) => {}
                    (None, Some(_)) => return Err(MaterialError::StaticAssignmentUnexpected),
                    (Some(_), None) => return Err(MaterialError::StaticAssignmentMissing),
                }
                (
                    local_identity(edge)?,
                    None,
                    Some(CoreOperationalBytes::parse_edge(hop)?),
                    None,
                    None,
                    None,
                    static_address,
                    static_assignment,
                )
            }
            (Body::Core(core), Role::Core) => {
                if core.enrollment.enabled {
                    return Err(MaterialError::EnrollmentUnsupported);
                }
                let operational = OperationalGrantBytes::parse(hop, core)?;
                let revocation = RevocationGrantBytes::parse(hop, core)?;
                let (edge_statement, edge_hop) =
                    parse_edge_hop(hop, network, core_id, expected_edge)?;
                let static_address = core_static_address(core)?;
                let static_assignment =
                    static_assignment.ok_or(MaterialError::StaticAssignmentMissing)?;
                (
                    local_identity_core(core)?,
                    Some(operational),
                    None,
                    Some(revocation),
                    Some(edge_statement),
                    Some(edge_hop),
                    Some(static_address),
                    Some(static_assignment),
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
            edge_statement,
            edge_hop,
            static_address,
            static_assignment,
        })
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

        match self.role {
            Role::Edge => Ok(ProvisionedMaterial::Edge(Box::new(ProvisionedEdge {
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
                static_assignment,
            }))),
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
                let static_assignment =
                    static_assignment.ok_or(MaterialError::StaticAssignmentMissing)?;
                Ok(ProvisionedMaterial::Core(Box::new(ProvisionedCore {
                    anchor,
                    policy,
                    local: self.local.clone(),
                    own_core: self.expected_core,
                    expected_edge,
                    edge_hop: edge.clone(),
                    core_hop,
                    access,
                    static_assignment,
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
    static_assignment: Option<VerifiedStaticAssignment>,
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

    pub fn expected_core(&self) -> ExpectedCoreHop {
        self.expected_core
    }

    pub fn initial_access(&self) -> &VerifiedInitialAccess {
        &self.access
    }

    pub fn static_assignment(&self) -> Option<&VerifiedStaticAssignment> {
        self.static_assignment.as_ref()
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
    core_hop: VerifiedCoreHopKey,
    access: VerifiedInitialAccess,
    static_assignment: VerifiedStaticAssignment,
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

    pub fn core_hop(&self) -> &VerifiedCoreHopKey {
        &self.core_hop
    }

    pub fn initial_access(&self) -> &VerifiedInitialAccess {
        &self.access
    }

    pub fn static_assignment(&self) -> &VerifiedStaticAssignment {
        &self.static_assignment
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

    pub fn own_core(&self) -> ExpectedCoreHop {
        self.own_core
    }

    pub fn expected_edge(&self) -> ExpectedNamedEdgeHop {
        self.expected_edge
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
/// The token is produced only by `next_attach::verify_core_operational` against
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

struct LocalIdentity {
    certificate_pem: Vec<u8>,
    private_key_pem: Vec<u8>,
    operational_ed25519_private_pem: Option<Vec<u8>>,
}

impl Clone for LocalIdentity {
    fn clone(&self) -> Self {
        Self {
            certificate_pem: self.certificate_pem.clone(),
            private_key_pem: self.private_key_pem.clone(),
            operational_ed25519_private_pem: self.operational_ed25519_private_pem.clone(),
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
            mldsa65: decode_hex_box(required_str(hop, "core-hop-mldsa65")?)?,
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
            mldsa65: decode_hex_box(required_str(hop, "access-mldsa65")?)?,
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
            mldsa65: decode_hex_box(required_str(hop, "operational-mldsa65")?)?,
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
            mldsa65: decode_hex_box(required_str(hop, "static-assignment-mldsa65")?)?,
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
            mldsa65: decode_hex_box(required_str(hop, "operational-mldsa65")?)?,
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
            mldsa65: decode_hex_box(required_str(hop, "revocation-mldsa65")?)?,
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
        mldsa65: decode_hex_box(required_str(hop, "edge-hop-mldsa65")?)?,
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

fn core_static_address(core: &Core) -> Result<[u8; 4], MaterialError> {
    if core.addressing.dynamic
        || !core.addressing.pool.is_empty()
        || core.addressing.statics.len() != 1
    {
        return Err(MaterialError::StaticAssignmentScope);
    }
    Ok(core.addressing.statics[0].address.octets())
}

fn local_identity(edge: &Edge) -> Result<LocalIdentity, MaterialError> {
    let certificate = edge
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
            edge.credential.expose(),
            MAX_PRIVATE_KEY_PEM,
            PemKind::PrivateKey,
        )?,
        operational_ed25519_private_pem: None,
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
    })
}

fn reject_unknown(hop: &Table, role: Role) -> Result<(), MaterialError> {
    let allowed = match role {
        Role::Edge => EDGE_HOP_KEYS,
        Role::Core => CORE_HOP_KEYS,
    };
    if hop.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(MaterialError::UnknownHopField);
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

fn hex_value(byte: u8) -> Result<u8, MaterialError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(MaterialError::InvalidHex),
    }
}

#[cfg(test)]
mod tests;
