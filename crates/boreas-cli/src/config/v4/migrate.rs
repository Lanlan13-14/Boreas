//! Phase G migration review: a bounded, pure in-memory planner.
//!
//! The input is a *trusted listing* of facts that a later adapter extracts from
//! an already parsed v1/v2/v3 document and from directory metadata. This module
//! intentionally accepts no TOML text, file path, material bytes, or arbitrary
//! field name:
//!
//! * it cannot start a legacy runtime or call an old parser;
//! * it cannot open, hash, copy, decode, or echo a material file;
//! * it has no filesystem, network, environment, clock, or process access;
//! * it never signs, issues, activates, verifies, or writes anything.
//!
//! The planner classifies the declared version explicitly. Versions 1, 2, and 3
//! are review inputs; version 4 is refused with a dedicated downgrade error
//! rather than being treated as an older document. Unknown facts enter the
//! report only as counts, never as supplied names.
//!
//! Output is a [`ReviewReport`] with four fixed categories and fixed reason
//! codes. The later CLI owns input adaptation, JSON serialization, candidate
//! rendering, and the candidate sentinel. A static address claim is reported as
//! requiring issuer/network review; it is never turned into a candidate here,
//! and a NodeID is never decoded into a VIP.

#![allow(
    dead_code,
    reason = "the planner has no production file or CLI adapter yet"
)]

/// Maximum number of layout facts retained from one trusted listing.
pub const MAX_LAYOUT_KINDS: usize = 64;
/// Maximum number of material kinds retained from one trusted listing.
pub const MAX_MATERIAL_KINDS: usize = 64;
/// Maximum number of runtime-state kinds retained from one trusted listing.
pub const MAX_RUNTIME_STATES: usize = 32;
/// Maximum unknown-field count accepted from one trusted listing.
pub const MAX_UNKNOWN_FIELDS: u16 = 4096;

/// The declared legacy document version, classified explicitly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum LegacyVersion {
    V1,
    V2,
    V3,
}

impl LegacyVersion {
    /// Classify a declared integer version. `4` is not "another legacy shape":
    /// accepting it here would be an implicit v4-to-v3 downgrade.
    pub fn from_declared(value: i64) -> Result<Self, ReviewError> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            4 => Err(ReviewError::V4Downgrade),
            _ => Err(ReviewError::UnsupportedVersion),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }
}

/// Planner refusal. These are supplied-listing errors, not a second legacy
/// parser's diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewError {
    V4Downgrade,
    UnsupportedVersion,
    TooManyLayoutKinds,
    TooManyMaterialKinds,
    TooManyRuntimeStates,
    TooManyUnknownFields,
    InvalidIdentity,
    InvalidOverlayPrefix,
}

impl ReviewError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V4Downgrade => "E_MIGRATE_V4_DOWNGRADE",
            Self::UnsupportedVersion => "E_MIGRATE_VERSION_UNSUPPORTED",
            Self::TooManyLayoutKinds => "E_MIGRATE_LAYOUT_BOUND",
            Self::TooManyMaterialKinds => "E_MIGRATE_MATERIAL_BOUND",
            Self::TooManyRuntimeStates => "E_MIGRATE_RUNTIME_BOUND",
            Self::TooManyUnknownFields => "E_MIGRATE_UNKNOWN_FIELD_BOUND",
            Self::InvalidIdentity => "E_MIGRATE_IDENTITY_INVALID",
            Self::InvalidOverlayPrefix => "E_MIGRATE_OVERLAY_INVALID",
        }
    }
}

/// Public network facts. Only presence and bounded scalars are retained; no
/// path, key, signature, or material bytes are accepted.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LegacyNetwork {
    /// Declared network id, if the document carries one. v3 carries it in
    /// signed materials instead, so absence is expected and creates a note.
    pub net_id: Option<[u8; 16]>,
    /// First two octets of an explicitly declared overlay /16.
    pub overlay_prefix: Option<[u8; 2]>,
}

/// A node role that a v1/v2 document can claim. EnrollmentService is not a
/// provisionable node role and is deliberately absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyRole {
    Core,
    Edge,
}

/// Legacy permanent slot claims. These are declarations only, not authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegacyIdentity {
    pub role: LegacyRole,
    pub home_core_id: u8,
    /// Explicit legacy slot octet. Never decode this from `node_id`.
    pub vip_octet: u8,
    pub node_id: u16,
    pub identity_generation: u64,
}

/// Legacy security intent, retained only to classify refusals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacySecurityMode {
    E2eRequired,
    HopOnly,
    Unrecognized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyCryptoSuite {
    Pq768,
    Pq1024,
    Unrecognized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LegacySecurity {
    pub mode: LegacySecurityMode,
    pub suite: LegacyCryptoSuite,
}

/// Recognized legacy layout facts. A trusted adapter emits only facts that were
/// explicitly present or enabled; this is not a reimplementation of any parser.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum LegacyLayoutKind {
    Bootstrap,
    Recovery,
    Uplink,
    Listener,
    ListenerKind,
    Neighbor,
    Tun,
    Selection,
    LegacyLimits,
    Dns,
    Ipv6,
    AdvertiseRoutes,
    AcceptRoutes,
    EdgeDirect,
    AllowEdges,
    DefaultRoute,
    WssFallback,
    IdentityKeyReference,
    RootsReference,
    StateDirectory,
    MaterialsDirectory,
}

/// Known material kinds. The planner never inspects a file; it classifies the
/// kind only. Private-key kinds are never opened, hashed, copied, or decoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum MaterialKind {
    NodeIdentityPublicKey,
    NodeIdentitySigned,
    CoreOperationalGrant,
    StatusSignerGrant,
    EdgeAccessRevokerGrant,
    EnrollmentGrant,
    NetworkPolicy,
    CoreLsa,
    RootsBundle,
    TlsCertificate,
    StaticAddressAssignment,
    IdentityPrivateKey,
    WssPrivateKey,
    NetworkRootPrivateKey,
    OtherPrivateKey,
    Unknown,
}

/// Runtime-owned state. None of it can become a v4 Session, Attachment, lease,
/// revocation decision, random value, or session key.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RuntimeStateKind {
    StateLedger,
    Session,
    Attachment,
    Lease,
    RevocationLedger,
    Randomness,
    SessionKey,
    Unknown,
}

/// Minimal typed listing supplied by the later adapter. It contains no paths,
/// names, secrets, material contents, or old runtime handles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacySnapshot {
    pub version: i64,
    pub network: LegacyNetwork,
    pub identity: Option<LegacyIdentity>,
    pub security: Option<LegacySecurity>,
    pub layout: Vec<LegacyLayoutKind>,
    pub materials: Vec<MaterialKind>,
    pub runtime: Vec<RuntimeStateKind>,
    /// Count of unrecognized legacy fields. Names are never accepted.
    pub unknown_fields: u16,
}

impl LegacySnapshot {
    pub fn new(version: i64) -> Self {
        Self {
            version,
            network: LegacyNetwork::default(),
            identity: None,
            security: None,
            layout: Vec::new(),
            materials: Vec::new(),
            runtime: Vec::new(),
            unknown_fields: 0,
        }
    }
}

/// Fixed report object. Nested material/layout/runtime kinds are known names
/// owned by this module, never text supplied by a document.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ReviewObject {
    NetworkId,
    OverlayPrefix,
    RoleClaim,
    NodeId,
    VipClaim,
    IdentityGeneration,
    SecurityMode,
    SecuritySuite,
    Material(MaterialKind),
    Field(LegacyLayoutKind),
    Runtime(RuntimeStateKind),
    UnknownLegacyFields,
}

/// Stable, machine-readable reason codes. Wording may change; these strings and
/// their meaning are the migration API.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ReasonCode {
    PreserveNetworkIdDeclaration,
    PreserveOverlayPrefixDeclaration,
    PreserveRoleClaimNotAuthority,
    PreserveNodeIdDeclarationNotVip,
    PreserveVipDeclaration,
    PreserveIdentityGenerationDeclaration,
    PreserveLongTermIdentityDeclaration,
    PreserveStaticClaimRequiresIssuerNetworkReview,
    ResignIdentityNewNetworkScope,
    ResignCoreOperationalNewNetworkScope,
    ResignStatusSignerNewNetworkScope,
    ResignEdgeAccessRevokerNewNetworkScope,
    ResignEnrollmentNewNetworkScope,
    ResignNetworkPolicyNewNetworkScope,
    NotImportPrivateKey,
    NotImportPrivateKeyReference,
    NotImportTrustReference,
    NotImportLegacyTrustMaterial,
    NotImportLegacyTlsMaterial,
    NotImportMaterialsDirectory,
    NotImportStateDirectory,
    NotImportBootstrapTopology,
    NotImportRecoveryTopology,
    NotImportUplink,
    NotImportListenerTopology,
    NotImportListenerKind,
    NotImportNeighborGraph,
    NotImportTunLayout,
    NotImportSelection,
    NotImportLegacyLimits,
    NotImportStateLedger,
    NotImportSessionState,
    NotImportAttachmentState,
    NotImportAddressLease,
    NotImportRevocationLedger,
    NotImportRandomness,
    NotImportSessionKey,
    NotImportCoreLsa,
    NotImportUnknownMaterial,
    NotImportUnknownRuntimeState,
    NotImportUnknownLegacyFields,
    RefuseHopOnlySecurity,
    RefusePq1024,
    RefuseUnrecognizedSecurityMode,
    RefuseUnrecognizedSecuritySuite,
    RefuseDns,
    RefuseIpv6,
    RefuseAdvertiseRoutes,
    RefuseAcceptRoutes,
    RefuseEdgeDirect,
    RefuseAllowEdges,
    RefuseDefaultRoute,
    RefuseWssFallback,
}

impl ReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreserveNetworkIdDeclaration => "P_NETWORK_ID_DECLARATION",
            Self::PreserveOverlayPrefixDeclaration => "P_OVERLAY_PREFIX_DECLARATION",
            Self::PreserveRoleClaimNotAuthority => "P_ROLE_CLAIM_NOT_AUTHORITY",
            Self::PreserveNodeIdDeclarationNotVip => "P_NODE_ID_DECLARATION_NOT_VIP",
            Self::PreserveVipDeclaration => "P_VIP_DECLARATION",
            Self::PreserveIdentityGenerationDeclaration => "P_IDENTITY_GENERATION_DECLARATION",
            Self::PreserveLongTermIdentityDeclaration => "P_LONG_TERM_IDENTITY_DECLARATION",
            Self::PreserveStaticClaimRequiresIssuerNetworkReview => {
                "P_STATIC_CLAIM_REQUIRES_ISSUER_NETWORK_REVIEW"
            }
            Self::ResignIdentityNewNetworkScope => "R_IDENTITY_NEW_NETWORK_SCOPE",
            Self::ResignCoreOperationalNewNetworkScope => "R_CORE_OPERATIONAL_NEW_NETWORK_SCOPE",
            Self::ResignStatusSignerNewNetworkScope => "R_STATUS_SIGNER_NEW_NETWORK_SCOPE",
            Self::ResignEdgeAccessRevokerNewNetworkScope => {
                "R_EDGE_ACCESS_REVOKER_NEW_NETWORK_SCOPE"
            }
            Self::ResignEnrollmentNewNetworkScope => "R_ENROLLMENT_NEW_NETWORK_SCOPE",
            Self::ResignNetworkPolicyNewNetworkScope => "R_NETWORK_POLICY_NEW_NETWORK_SCOPE",
            Self::NotImportPrivateKey => "N_PRIVATE_KEY_NEVER_READ",
            Self::NotImportPrivateKeyReference => "N_PRIVATE_KEY_REFERENCE_NOT_READ",
            Self::NotImportTrustReference => "N_TRUST_REFERENCE_NOT_IMPORTED",
            Self::NotImportLegacyTrustMaterial => "N_LEGACY_TRUST_MATERIAL_NOT_IMPORTED",
            Self::NotImportLegacyTlsMaterial => "N_LEGACY_TLS_MATERIAL_NOT_IMPORTED",
            Self::NotImportMaterialsDirectory => "N_MATERIALS_DIRECTORY_NOT_IMPORTED",
            Self::NotImportStateDirectory => "N_STATE_DIRECTORY_NOT_IMPORTED",
            Self::NotImportBootstrapTopology => "N_BOOTSTRAP_TOPOLOGY_NOT_IMPORTED",
            Self::NotImportRecoveryTopology => "N_RECOVERY_TOPOLOGY_NOT_IMPORTED",
            Self::NotImportUplink => "N_LEGACY_UPLINK_NOT_IMPORTED",
            Self::NotImportListenerTopology => "N_LISTENER_TOPOLOGY_NOT_IMPORTED",
            Self::NotImportListenerKind => "N_LISTENER_KIND_NOT_IMPORTED",
            Self::NotImportNeighborGraph => "N_NEIGHBOR_GRAPH_NOT_IMPORTED",
            Self::NotImportTunLayout => "N_TUN_LAYOUT_NOT_IMPORTED",
            Self::NotImportSelection => "N_SELECTION_NOT_IMPORTED",
            Self::NotImportLegacyLimits => "N_LEGACY_LIMITS_NOT_IMPORTED",
            Self::NotImportStateLedger => "N_STATE_LEDGER_NOT_IMPORTED",
            Self::NotImportSessionState => "N_SESSION_STATE_NOT_IMPORTED",
            Self::NotImportAttachmentState => "N_ATTACHMENT_STATE_NOT_IMPORTED",
            Self::NotImportAddressLease => "N_ADDRESS_LEASE_NOT_IMPORTED",
            Self::NotImportRevocationLedger => "N_REVOCATION_LEDGER_NOT_IMPORTED",
            Self::NotImportRandomness => "N_RANDOMNESS_NOT_REUSED",
            Self::NotImportSessionKey => "N_SESSION_KEY_NOT_REUSED",
            Self::NotImportCoreLsa => "N_CORE_LSA_TOPOLOGY_NOT_IMPORTED",
            Self::NotImportUnknownMaterial => "N_UNKNOWN_MATERIAL_KIND_NOT_IMPORTED",
            Self::NotImportUnknownRuntimeState => "N_UNKNOWN_RUNTIME_STATE_NOT_IMPORTED",
            Self::NotImportUnknownLegacyFields => "N_UNKNOWN_LEGACY_FIELDS_NOT_IMPORTED",
            Self::RefuseHopOnlySecurity => "X_HOP_ONLY_SECURITY",
            Self::RefusePq1024 => "X_PQ1024",
            Self::RefuseUnrecognizedSecurityMode => "X_UNRECOGNIZED_SECURITY_MODE",
            Self::RefuseUnrecognizedSecuritySuite => "X_UNRECOGNIZED_SECURITY_SUITE",
            Self::RefuseDns => "X_DNS",
            Self::RefuseIpv6 => "X_IPV6",
            Self::RefuseAdvertiseRoutes => "X_ADVERTISE_ROUTES",
            Self::RefuseAcceptRoutes => "X_ACCEPT_ROUTES",
            Self::RefuseEdgeDirect => "X_EDGE_DIRECT",
            Self::RefuseAllowEdges => "X_ALLOW_EDGES",
            Self::RefuseDefaultRoute => "X_DEFAULT_ROUTE",
            Self::RefuseWssFallback => "X_WSS_FALLBACK",
        }
    }
}

/// A static claim may only feed a later candidate review. It is never eligible
/// in this planner because issuer and network confirmation is external.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CandidateUse {
    NotEligible,
    RequiresIssuerAndNetworkReview,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ReviewEntry {
    pub object: ReviewObject,
    pub reason: ReasonCode,
    pub candidate_use: CandidateUse,
}

impl ReviewEntry {
    pub const fn new(
        object: ReviewObject,
        reason: ReasonCode,
        candidate_use: CandidateUse,
    ) -> Self {
        Self {
            object,
            reason,
            candidate_use,
        }
    }
}

/// Fixed report notes. Only the unknown-field count carries a number; no note
/// carries a supplied name, path, secret, or material excerpt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ReviewNote {
    V1LegacyLayout,
    V2LegacyLayout,
    V3MaterialsLayout,
    NetworkIdRequiresVerifiedMaterialReview,
    IdentitySlotRequiresVerifiedMaterialReview,
    StaticClaimNeedsOverlayPrefix,
    StaticAddressRequiresIssuerNetworkReview,
    NodeIdIsNotVip,
    PrivateKeysNeverRead,
    TrustMaterialRequiresIndependentProvisioning,
    TlsMaterialRequiresReissuance,
    HistoricRevocationsRequireVerifiedAudit,
    LegacyRuntimeStateNotImported,
    SecurityIntentNotAssumed,
    UnknownLegacyFieldCount(u16),
    PreservedDeclarationsRemainUnverified,
    CandidateNotRendered,
    NoRuntimeStarted,
    IdentityContinuityNotPromised,
}

impl ReviewNote {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1LegacyLayout => "N_V1_LEGACY_LAYOUT",
            Self::V2LegacyLayout => "N_V2_LEGACY_LAYOUT",
            Self::V3MaterialsLayout => "N_V3_MATERIALS_LAYOUT",
            Self::NetworkIdRequiresVerifiedMaterialReview => {
                "N_NETWORK_ID_REQUIRES_VERIFIED_MATERIAL_REVIEW"
            }
            Self::IdentitySlotRequiresVerifiedMaterialReview => {
                "N_IDENTITY_SLOT_REQUIRES_VERIFIED_MATERIAL_REVIEW"
            }
            Self::StaticClaimNeedsOverlayPrefix => "N_STATIC_CLAIM_NEEDS_EXPLICIT_OVERLAY_PREFIX",
            Self::StaticAddressRequiresIssuerNetworkReview => {
                "N_STATIC_ADDRESS_REQUIRES_ISSUER_NETWORK_REVIEW"
            }
            Self::NodeIdIsNotVip => "N_NODE_ID_IS_NOT_A_VIP",
            Self::PrivateKeysNeverRead => "N_PRIVATE_KEYS_NEVER_READ",
            Self::TrustMaterialRequiresIndependentProvisioning => {
                "N_TRUST_MATERIAL_REQUIRES_INDEPENDENT_PROVISIONING"
            }
            Self::TlsMaterialRequiresReissuance => "N_TLS_MATERIAL_REQUIRES_REISSUANCE",
            Self::HistoricRevocationsRequireVerifiedAudit => {
                "N_HISTORIC_REVOCATIONS_REQUIRE_VERIFIED_AUDIT"
            }
            Self::LegacyRuntimeStateNotImported => "N_LEGACY_RUNTIME_STATE_NOT_IMPORTED",
            Self::SecurityIntentNotAssumed => "N_SECURITY_INTENT_NOT_ASSUMED",
            Self::UnknownLegacyFieldCount(_) => "N_UNKNOWN_LEGACY_FIELD_COUNT",
            Self::PreservedDeclarationsRemainUnverified => {
                "N_PRESERVED_DECLARATIONS_REMAIN_UNVERIFIED"
            }
            Self::CandidateNotRendered => "N_CANDIDATE_NOT_RENDERED",
            Self::NoRuntimeStarted => "N_NO_RUNTIME_STARTED",
            Self::IdentityContinuityNotPromised => "N_IDENTITY_CONTINUITY_NOT_PROMISED",
        }
    }
}

/// Pure review result. The four categories and notes are deterministic, sorted,
/// and deduplicated. Every entry is either a preserved declaration, an object
/// requiring reissue, something explicitly not imported, or a refused feature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewReport {
    pub source_version: LegacyVersion,
    pub preserved: Vec<ReviewEntry>,
    pub resign: Vec<ReviewEntry>,
    pub not_migratable: Vec<ReviewEntry>,
    pub refused_features: Vec<ReviewEntry>,
    pub notes: Vec<ReviewNote>,
}

impl ReviewReport {
    /// No report can claim application, activation, verification, or candidate
    /// rendering. The later CLI must emit these as false/null as well.
    pub const APPLIED: bool = false;
    pub const ACTIVATED: bool = false;
    pub const VERIFIED: bool = false;
    pub const CANDIDATE_RENDERED: bool = false;
}

/// Plan a read-only review from a trusted listing.
///
/// Version classification happens before bounds/identity checks so a v4 input
/// always gets the explicit downgrade refusal.
pub fn review(snapshot: &LegacySnapshot) -> Result<ReviewReport, ReviewError> {
    let source_version = LegacyVersion::from_declared(snapshot.version)?;
    validate_snapshot(snapshot)?;

    let mut entries = Entries::default();
    let mut notes = vec![version_note(source_version)];

    if snapshot.network.net_id.is_some() {
        entries.preserve(
            ReviewObject::NetworkId,
            ReasonCode::PreserveNetworkIdDeclaration,
        );
    } else {
        notes.push(ReviewNote::NetworkIdRequiresVerifiedMaterialReview);
    }
    if snapshot.network.overlay_prefix.is_some() {
        entries.preserve(
            ReviewObject::OverlayPrefix,
            ReasonCode::PreserveOverlayPrefixDeclaration,
        );
    }

    let mut static_claim = false;
    if let Some(identity) = snapshot.identity {
        entries.preserve(
            ReviewObject::RoleClaim,
            ReasonCode::PreserveRoleClaimNotAuthority,
        );
        entries.preserve(
            ReviewObject::NodeId,
            ReasonCode::PreserveNodeIdDeclarationNotVip,
        );
        entries.preserve(
            ReviewObject::IdentityGeneration,
            ReasonCode::PreserveIdentityGenerationDeclaration,
        );
        // The static claim uses only the explicit slot octets and overlay
        // prefix. NodeID is reported as a declaration, never decoded into VIP.
        match identity.role {
            LegacyRole::Core => {
                entries.preserve(ReviewObject::VipClaim, ReasonCode::PreserveVipDeclaration)
            }
            LegacyRole::Edge => {
                if snapshot.network.overlay_prefix.is_some() {
                    entries.preserve_candidate(
                        ReviewObject::VipClaim,
                        ReasonCode::PreserveStaticClaimRequiresIssuerNetworkReview,
                        CandidateUse::RequiresIssuerAndNetworkReview,
                    );
                    static_claim = true;
                } else {
                    entries.preserve(ReviewObject::VipClaim, ReasonCode::PreserveVipDeclaration);
                    notes.push(ReviewNote::StaticClaimNeedsOverlayPrefix);
                }
            }
        }
    } else {
        notes.push(ReviewNote::IdentitySlotRequiresVerifiedMaterialReview);
    }

    if let Some(security) = snapshot.security {
        match security.mode {
            LegacySecurityMode::E2eRequired => {}
            LegacySecurityMode::HopOnly => entries.refuse(
                ReviewObject::SecurityMode,
                ReasonCode::RefuseHopOnlySecurity,
            ),
            LegacySecurityMode::Unrecognized => entries.refuse(
                ReviewObject::SecurityMode,
                ReasonCode::RefuseUnrecognizedSecurityMode,
            ),
        }
        match security.suite {
            LegacyCryptoSuite::Pq768 => {}
            LegacyCryptoSuite::Pq1024 => {
                entries.refuse(ReviewObject::SecuritySuite, ReasonCode::RefusePq1024);
            }
            LegacyCryptoSuite::Unrecognized => entries.refuse(
                ReviewObject::SecuritySuite,
                ReasonCode::RefuseUnrecognizedSecuritySuite,
            ),
        }
    } else {
        notes.push(ReviewNote::SecurityIntentNotAssumed);
    }

    for kind in &snapshot.layout {
        apply_layout(*kind, &mut entries);
    }

    let mut trust_material = false;
    let mut tls_material = false;
    for kind in &snapshot.materials {
        let flags = apply_material(*kind, &mut entries);
        trust_material |= flags.trust_material;
        tls_material |= flags.tls_material;
        static_claim |= flags.static_claim;
    }

    let mut revocations = false;
    for kind in &snapshot.runtime {
        let flags = apply_runtime(*kind, &mut entries);
        revocations |= flags.revocations;
    }
    if !snapshot.runtime.is_empty() {
        notes.push(ReviewNote::LegacyRuntimeStateNotImported);
    }

    if snapshot.unknown_fields != 0 {
        entries.not_import(
            ReviewObject::UnknownLegacyFields,
            ReasonCode::NotImportUnknownLegacyFields,
        );
        notes.push(ReviewNote::UnknownLegacyFieldCount(snapshot.unknown_fields));
    }

    if static_claim {
        notes.push(ReviewNote::StaticAddressRequiresIssuerNetworkReview);
        notes.push(ReviewNote::NodeIdIsNotVip);
    }
    if trust_material {
        notes.push(ReviewNote::TrustMaterialRequiresIndependentProvisioning);
    }
    if tls_material {
        notes.push(ReviewNote::TlsMaterialRequiresReissuance);
    }
    if revocations {
        notes.push(ReviewNote::HistoricRevocationsRequireVerifiedAudit);
    }
    notes.push(ReviewNote::PrivateKeysNeverRead);
    notes.push(ReviewNote::PreservedDeclarationsRemainUnverified);
    notes.push(ReviewNote::CandidateNotRendered);
    notes.push(ReviewNote::NoRuntimeStarted);
    notes.push(ReviewNote::IdentityContinuityNotPromised);

    notes.sort();
    notes.dedup();
    let (preserved, resign, not_migratable, refused_features) = entries.finish();
    Ok(ReviewReport {
        source_version,
        preserved,
        resign,
        not_migratable,
        refused_features,
        notes,
    })
}

fn version_note(version: LegacyVersion) -> ReviewNote {
    match version {
        LegacyVersion::V1 => ReviewNote::V1LegacyLayout,
        LegacyVersion::V2 => ReviewNote::V2LegacyLayout,
        LegacyVersion::V3 => ReviewNote::V3MaterialsLayout,
    }
}

fn validate_snapshot(snapshot: &LegacySnapshot) -> Result<(), ReviewError> {
    if snapshot.layout.len() > MAX_LAYOUT_KINDS {
        return Err(ReviewError::TooManyLayoutKinds);
    }
    if snapshot.materials.len() > MAX_MATERIAL_KINDS {
        return Err(ReviewError::TooManyMaterialKinds);
    }
    if snapshot.runtime.len() > MAX_RUNTIME_STATES {
        return Err(ReviewError::TooManyRuntimeStates);
    }
    if snapshot.unknown_fields > MAX_UNKNOWN_FIELDS {
        return Err(ReviewError::TooManyUnknownFields);
    }
    if let Some(prefix) = snapshot.network.overlay_prefix
        && !valid_overlay_prefix(prefix)
    {
        return Err(ReviewError::InvalidOverlayPrefix);
    }
    if let Some(identity) = snapshot.identity {
        if identity.home_core_id == 0 || identity.home_core_id > 16 {
            return Err(ReviewError::InvalidIdentity);
        }
        if identity.identity_generation == 0 {
            return Err(ReviewError::InvalidIdentity);
        }
        if identity.node_id >= 4096 {
            return Err(ReviewError::InvalidIdentity);
        }
        // Deliberately no node_id -> VIP derivation or consistency check here:
        // the later static review must use the explicit slot fields.
        let octet_valid = match identity.role {
            LegacyRole::Core => identity.vip_octet == 1,
            LegacyRole::Edge => identity.vip_octet >= 2 && identity.vip_octet <= 251,
        };
        if !octet_valid {
            return Err(ReviewError::InvalidIdentity);
        }
    }
    Ok(())
}

fn valid_overlay_prefix([first, second]: [u8; 2]) -> bool {
    first == 10 || (first == 172 && (16..=31).contains(&second)) || (first == 192 && second == 168)
}

fn apply_layout(kind: LegacyLayoutKind, entries: &mut Entries) {
    match kind {
        LegacyLayoutKind::Bootstrap => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportBootstrapTopology,
        ),
        LegacyLayoutKind::Recovery => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportRecoveryTopology,
        ),
        LegacyLayoutKind::Uplink => {
            entries.not_import(ReviewObject::Field(kind), ReasonCode::NotImportUplink)
        }
        LegacyLayoutKind::Listener => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportListenerTopology,
        ),
        LegacyLayoutKind::ListenerKind => {
            entries.not_import(ReviewObject::Field(kind), ReasonCode::NotImportListenerKind)
        }
        LegacyLayoutKind::Neighbor => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportNeighborGraph,
        ),
        LegacyLayoutKind::Tun => {
            entries.not_import(ReviewObject::Field(kind), ReasonCode::NotImportTunLayout)
        }
        LegacyLayoutKind::Selection => {
            entries.not_import(ReviewObject::Field(kind), ReasonCode::NotImportSelection)
        }
        LegacyLayoutKind::LegacyLimits => {
            entries.not_import(ReviewObject::Field(kind), ReasonCode::NotImportLegacyLimits)
        }
        LegacyLayoutKind::Dns => entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseDns),
        LegacyLayoutKind::Ipv6 => entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseIpv6),
        LegacyLayoutKind::AdvertiseRoutes => {
            entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseAdvertiseRoutes)
        }
        LegacyLayoutKind::AcceptRoutes => {
            entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseAcceptRoutes)
        }
        LegacyLayoutKind::EdgeDirect => {
            entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseEdgeDirect)
        }
        LegacyLayoutKind::AllowEdges => {
            entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseAllowEdges)
        }
        LegacyLayoutKind::DefaultRoute => {
            entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseDefaultRoute)
        }
        LegacyLayoutKind::WssFallback => {
            entries.refuse(ReviewObject::Field(kind), ReasonCode::RefuseWssFallback)
        }
        LegacyLayoutKind::IdentityKeyReference => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportPrivateKeyReference,
        ),
        LegacyLayoutKind::RootsReference => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportTrustReference,
        ),
        LegacyLayoutKind::StateDirectory => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportStateDirectory,
        ),
        LegacyLayoutKind::MaterialsDirectory => entries.not_import(
            ReviewObject::Field(kind),
            ReasonCode::NotImportMaterialsDirectory,
        ),
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct MaterialFlags {
    trust_material: bool,
    tls_material: bool,
    static_claim: bool,
}

fn apply_material(kind: MaterialKind, entries: &mut Entries) -> MaterialFlags {
    let mut flags = MaterialFlags::default();
    match kind {
        MaterialKind::NodeIdentityPublicKey => entries.preserve(
            ReviewObject::Material(kind),
            ReasonCode::PreserveLongTermIdentityDeclaration,
        ),
        MaterialKind::NodeIdentitySigned => entries.resign(
            ReviewObject::Material(kind),
            ReasonCode::ResignIdentityNewNetworkScope,
        ),
        MaterialKind::CoreOperationalGrant => entries.resign(
            ReviewObject::Material(kind),
            ReasonCode::ResignCoreOperationalNewNetworkScope,
        ),
        MaterialKind::StatusSignerGrant => entries.resign(
            ReviewObject::Material(kind),
            ReasonCode::ResignStatusSignerNewNetworkScope,
        ),
        MaterialKind::EdgeAccessRevokerGrant => entries.resign(
            ReviewObject::Material(kind),
            ReasonCode::ResignEdgeAccessRevokerNewNetworkScope,
        ),
        MaterialKind::EnrollmentGrant => entries.resign(
            ReviewObject::Material(kind),
            ReasonCode::ResignEnrollmentNewNetworkScope,
        ),
        MaterialKind::NetworkPolicy => entries.resign(
            ReviewObject::Material(kind),
            ReasonCode::ResignNetworkPolicyNewNetworkScope,
        ),
        MaterialKind::CoreLsa => {
            entries.not_import(ReviewObject::Material(kind), ReasonCode::NotImportCoreLsa)
        }
        MaterialKind::RootsBundle => {
            flags.trust_material = true;
            entries.not_import(
                ReviewObject::Material(kind),
                ReasonCode::NotImportLegacyTrustMaterial,
            );
        }
        MaterialKind::TlsCertificate => {
            flags.tls_material = true;
            entries.not_import(
                ReviewObject::Material(kind),
                ReasonCode::NotImportLegacyTlsMaterial,
            );
        }
        MaterialKind::StaticAddressAssignment => {
            flags.static_claim = true;
            entries.preserve_candidate(
                ReviewObject::Material(kind),
                ReasonCode::PreserveStaticClaimRequiresIssuerNetworkReview,
                CandidateUse::RequiresIssuerAndNetworkReview,
            );
        }
        MaterialKind::IdentityPrivateKey
        | MaterialKind::WssPrivateKey
        | MaterialKind::NetworkRootPrivateKey
        | MaterialKind::OtherPrivateKey => {
            entries.not_import(
                ReviewObject::Material(kind),
                ReasonCode::NotImportPrivateKey,
            );
        }
        MaterialKind::Unknown => entries.not_import(
            ReviewObject::Material(kind),
            ReasonCode::NotImportUnknownMaterial,
        ),
    }
    flags
}

#[derive(Clone, Copy, Debug, Default)]
struct RuntimeFlags {
    revocations: bool,
}

fn apply_runtime(kind: RuntimeStateKind, entries: &mut Entries) -> RuntimeFlags {
    let mut flags = RuntimeFlags::default();
    match kind {
        RuntimeStateKind::StateLedger => entries.not_import(
            ReviewObject::Runtime(kind),
            ReasonCode::NotImportStateLedger,
        ),
        RuntimeStateKind::Session => entries.not_import(
            ReviewObject::Runtime(kind),
            ReasonCode::NotImportSessionState,
        ),
        RuntimeStateKind::Attachment => entries.not_import(
            ReviewObject::Runtime(kind),
            ReasonCode::NotImportAttachmentState,
        ),
        RuntimeStateKind::Lease => entries.not_import(
            ReviewObject::Runtime(kind),
            ReasonCode::NotImportAddressLease,
        ),
        RuntimeStateKind::RevocationLedger => {
            flags.revocations = true;
            entries.not_import(
                ReviewObject::Runtime(kind),
                ReasonCode::NotImportRevocationLedger,
            );
        }
        RuntimeStateKind::Randomness => {
            entries.not_import(ReviewObject::Runtime(kind), ReasonCode::NotImportRandomness)
        }
        RuntimeStateKind::SessionKey => {
            entries.not_import(ReviewObject::Runtime(kind), ReasonCode::NotImportSessionKey)
        }
        RuntimeStateKind::Unknown => entries.not_import(
            ReviewObject::Runtime(kind),
            ReasonCode::NotImportUnknownRuntimeState,
        ),
    }
    flags
}

#[derive(Default)]
struct Entries {
    preserved: Vec<ReviewEntry>,
    resign: Vec<ReviewEntry>,
    not_migratable: Vec<ReviewEntry>,
    refused: Vec<ReviewEntry>,
}

impl Entries {
    fn preserve(&mut self, object: ReviewObject, reason: ReasonCode) {
        self.preserved
            .push(ReviewEntry::new(object, reason, CandidateUse::NotEligible));
    }

    fn preserve_candidate(
        &mut self,
        object: ReviewObject,
        reason: ReasonCode,
        candidate_use: CandidateUse,
    ) {
        self.preserved
            .push(ReviewEntry::new(object, reason, candidate_use));
    }

    fn resign(&mut self, object: ReviewObject, reason: ReasonCode) {
        self.resign
            .push(ReviewEntry::new(object, reason, CandidateUse::NotEligible));
    }

    fn not_import(&mut self, object: ReviewObject, reason: ReasonCode) {
        self.not_migratable
            .push(ReviewEntry::new(object, reason, CandidateUse::NotEligible));
    }

    fn refuse(&mut self, object: ReviewObject, reason: ReasonCode) {
        self.refused
            .push(ReviewEntry::new(object, reason, CandidateUse::NotEligible));
    }

    fn finish(
        self,
    ) -> (
        Vec<ReviewEntry>,
        Vec<ReviewEntry>,
        Vec<ReviewEntry>,
        Vec<ReviewEntry>,
    ) {
        (
            normalize(self.preserved),
            normalize(self.resign),
            normalize(self.not_migratable),
            normalize(self.refused),
        )
    }
}

fn normalize(mut entries: Vec<ReviewEntry>) -> Vec<ReviewEntry> {
    entries.sort();
    entries.dedup();
    entries
}

#[cfg(test)]
mod tests;
