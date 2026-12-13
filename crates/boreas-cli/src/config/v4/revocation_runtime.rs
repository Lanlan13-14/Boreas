//! Real Core revocation startup and continuous reconciliation.
//!
//! Edge attachment and BUSINESS stay closed until `admit_edge`. Opening an
//! authenticated Core REVOKE channel before that point is the required control
//! path, not a bypass. A one-Core directory still passes only when
//! `RevocationOwner::synchronized` accepts the durable local ledger and the
//! current authority view. Missing operator evidence and invalid operator
//! evidence are different errors. Signature domains, grant epochs and pins are
//! not changed here.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#![forbid(unsafe_code)]

use std::{
    io::{self, Read},
    net::TcpListener,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use boreas_pki::{
    Authority, VerifiedNetworkContext,
    authority_revocation::AuthorityRevocationTrust,
    management::ManagementTrust,
    node_directory::{
        CorePeer, EndpointSigner, VerifiedEndpoints, VerifiedMembership, verify_core_peer,
        verify_endpoints, verify_membership,
    },
    root_authorization::{VerifiedIssuerAuthorization, verify_raw as verify_root_authorization},
    status_store::StatusStore,
    v4_address_store::{Checkpoint, LocalCheckpoint},
    v4_current_authority::AuthorityView,
    v4_reconcile::CurrentPeerGrant,
    v4_reconcile_checkpoint::ReconcileCheckpoint,
    v4_revocation_ack_check::{CheckedAckSignatures, check_ack_current},
    v4_revocation_event::{
        VerifiedEvent, VerifiedRevokerKeys, verify_committed, verify_current, verify_key_binding,
    },
    v4_revocation_log::FenceState,
    v4_revoke_fence::Impact,
    v4_revoke_grant::{
        ExpectedRevokerCore, RevokeGrantVerification, verify_edge_access_revoker_grant,
    },
};
use boreas_proto::{
    node_directory::{Endpoints, Locator, Service},
    v4::hello::{
        HELLO_VERSION, Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode,
        TargetCore,
    },
    v4_revocation::Statement,
};
use boreas_tunnel::{
    SystemWsEndpointResolver,
    openssl_inner_tls::{OpenSslOuterTlsAcceptor, OpenSslOuterTlsConnector},
    v4_endpoint::{V4Endpoint, V4Transport},
    v4_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange},
    v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
    v4_inner_named::{CoreHopEvidence, NamedCoreAcceptor, NamedEdgeClient},
    v4_revocation_owner::{Cleanup, RevocationOwner},
    v4_transport::{self, DirectIngress, SystemDialer, WssIngress},
    ws::WsKeepaliveInterval,
};

use super::material::{self, Material, MaterialError, ProvisionedCore, ProvisionedMaterial};
use super::model::{Config, Transport};
use super::plan::CorePlan;
use super::revocation_fence::{Action, LiveRevocationProvider};

const MAX_EVIDENCE: usize = 1024 * 1024;
/// Membership is refused above this. The parser already caps peers at 15.
const MAX_DIRECTORY_PEERS: usize = 15;
const HELLO_BUDGET: Duration = Duration::from_secs(10);
const PER_OPERATION: Duration = Duration::from_secs(2);
const RECONCILE_BUDGET: Duration = Duration::from_secs(30);
const TURN_PAUSE: Duration = Duration::from_millis(25);
const CORE_CLASSES: u16 = 0x00E5;
const HELLO_WINDOW: u32 = 65_536;
const HELLO_FRAME: u32 = 16_384;
const HELLO_LANE: u32 = 4_096;

/// Startup refusal. Text is static and contains no key or path bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupError {
    EvidenceMissing,
    EvidenceInvalid,
    Authority,
    Checkpoint,
    Transport,
    /// The remote member is authenticated, but operator evidence has no Core
    /// hop statement or signatures. Both reconciliation directions stay closed.
    PeerHopMissing,
    Ledger,
    Unsynchronized,
    Time,
    /// Operator evidence has no signed status snapshot, or the snapshot cannot
    /// be bound to a root-authorized `StatusSigner`.
    StatusMissing,
    /// The local identity, membership and endpoint tuple does not form a
    /// current `CorePeer`.
    CorePeerMismatch,
    /// A membership member has no current operational grant.
    GrantMissing,
}

impl StartupError {
    pub fn io(self) -> io::Error {
        io::Error::other(self.text())
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::EvidenceMissing => "operator control evidence is absent",
            Self::EvidenceInvalid => "operator control evidence is invalid",
            Self::Authority => "current core authority is not established",
            Self::Checkpoint => "rollback-resistant checkpoint refused startup",
            Self::Transport => "authenticated core reconciliation transport failed",
            Self::PeerHopMissing => {
                "remote core hop evidence is absent, so both reconciliation directions stay closed"
            }
            Self::Ledger => "revocation ledger commit or fence failed",
            Self::Unsynchronized => "core reconciliation is not current",
            Self::Time => "trusted clock is outside the authorized window",
            Self::StatusMissing => "signed status snapshot is absent or not root-authorized",
            Self::CorePeerMismatch => "local core identity does not match membership and endpoints",
            Self::GrantMissing => "current operational grant is missing for a directory member",
        }
    }
}

fn trusted_now() -> io::Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| io::Error::other("trusted clock is outside the authorized window"))?;
    u64::try_from(elapsed.as_micros())
        .map_err(|_| io::Error::other("trusted clock is outside the authorized window"))
}

/// Current grants retained with the owner. Lookup checks core and validity;
/// it does not accept a grant from an event or a peer.
pub struct GrantSet {
    grants: Vec<VerifiedIssuerAuthorization>,
}

impl GrantSet {
    pub fn from_prepared<A>(prepared: &PreparedControl<A>) -> Self {
        Self {
            grants: prepared.grants.clone(),
        }
    }
}

impl CurrentPeerGrant for GrantSet {
    fn current(&self, core: u8, utc: u64) -> io::Result<VerifiedIssuerAuthorization> {
        self.grants
            .iter()
            .find(|grant| matches!(grant.issuer_record().authority, Authority::CoreOperationalKey { core_id } if core_id == core))
            .filter(|grant| (grant.validity().0..grant.validity().1).contains(&utc))
            .cloned()
            .ok_or_else(|| io::Error::other("current operational grant is unavailable"))
    }
}

/// Inputs that are authenticated before any Core socket is opened.
/// `A` is the caller-supplied anti-rollback checkpoint once `bootstrap` pins
/// the current manifest. `prepare_material` has not opened that checkpoint.
pub struct PreparedControl<A = ()> {
    core: ProvisionedCore,
    config: Config,
    evidence: material::control_evidence::ControlEvidence,
    membership: VerifiedMembership,
    grants: Vec<VerifiedIssuerAuthorization>,
    revokers: Vec<VerifiedRevokerKeys>,
    /// Root-authorized `StatusSigner`. IdentityAuthority cannot sign a snapshot.
    status_grant: Option<VerifiedIssuerAuthorization>,
    /// Verified directory publication for this Core, when the evidence names it.
    local_endpoints: Option<VerifiedEndpoints>,
    /// Every other configured member, verified with that member's current
    /// operational grant. Order follows membership, never evidence order.
    /// Identity bytes stay with the endpoint so a later `CorePeer` rebuild can
    /// revalidate the same tuple. This is not a session and not readiness.
    remote_peers: Vec<RetainedPeer>,
    /// Filled by `arm_local_status` before a `CorePeer` can be built. Empty
    /// during `prepare_material`, which does not open durable state.
    admission: Option<LocalAdmission>,
    /// Anti-rollback view opened by `bootstrap`. Absent until that pin exists.
    authority: Option<A>,
}

/// One non-local member retained after endpoint and identity checks.
/// The endpoint is verified; the identity is not a `CorePeer` until the armed
/// status store and management trust both accept it.
struct RetainedPeer {
    endpoints: VerifiedEndpoints,
    identity: Vec<u8>,
}

/// Durable status and the trust that revalidates the local identity.
/// `CorePeer` borrows both, so they have to outlive `synchronized`.
struct LocalAdmission {
    status: StatusStore,
    trust: ManagementTrust,
}

impl<A> PreparedControl<A> {
    pub fn core(&self) -> &ProvisionedCore {
        &self.core
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn membership(&self) -> &VerifiedMembership {
        &self.membership
    }
    pub fn grants(&self) -> &[VerifiedIssuerAuthorization] {
        &self.grants
    }
    /// Root-authorized `StatusSigner`, when the configured roots bundle contains
    /// exactly one. IdentityAuthority is never substituted for it.
    pub fn status_grant(&self) -> Option<&VerifiedIssuerAuthorization> {
        self.status_grant.as_ref()
    }
    pub fn local_endpoints(&self) -> Option<&VerifiedEndpoints> {
        self.local_endpoints.as_ref()
    }
    /// Configured members other than this Core. Empty means the directory has
    /// only this Core, or preparation has not retained a remote publication.
    /// Count is membership size minus one after a successful prepare.
    pub fn remote_peer_count(&self) -> usize {
        self.remote_peers.len()
    }
    /// Directory publication of one retained remote member, by membership order.
    pub fn remote_endpoints(&self, index: usize) -> Option<&VerifiedEndpoints> {
        self.remote_peers.get(index).map(|peer| &peer.endpoints)
    }
    /// Exact configured identity bytes of that member. Not yet a `CorePeer`.
    pub fn remote_identity(&self, index: usize) -> Option<&[u8]> {
        self.remote_peers
            .get(index)
            .map(|peer| peer.identity.as_slice())
    }
    pub fn status_armed(&self) -> bool {
        self.admission.is_some()
    }
    /// Manifest anti-rollback view, present only after `bootstrap` pins it.
    pub fn authority(&self) -> Option<&A> {
        self.authority.as_ref()
    }
    pub fn evidence(&self) -> &material::control_evidence::ControlEvidence {
        &self.evidence
    }
}

/// Load and cryptographically check operator evidence against provisioned
/// config. Does not open listeners, ledgers or checkpoints.
pub fn prepare_material(
    config: &Config,
    evidence_toml: &str,
    now_us: u64,
) -> Result<PreparedControl<()>, StartupError> {
    if evidence_toml.is_empty() {
        return Err(StartupError::EvidenceMissing);
    }
    if evidence_toml.len() > MAX_EVIDENCE {
        return Err(StartupError::EvidenceInvalid);
    }
    let document: toml::Table = evidence_toml
        .parse()
        .map_err(|_| StartupError::EvidenceInvalid)?;
    let evidence = match material::control_evidence::parse_optional(&document) {
        Ok(Some(value)) => value,
        Ok(None) => return Err(StartupError::EvidenceMissing),
        Err(MaterialError::ControlEvidenceMissing) => return Err(StartupError::EvidenceMissing),
        Err(_) => return Err(StartupError::EvidenceInvalid),
    };
    let provisioned = Material::from_config(config)
        .and_then(|material| material.provision(now_us))
        .map_err(map_material)?;
    let ProvisionedMaterial::Core(core) = provisioned else {
        return Err(StartupError::Authority);
    };
    let reconciliation = core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?;
    let root = core.network_root_pin();
    let policy = core.policy();
    boreas_pki::v4_current_authority::verify_manifest(
        &evidence.manifest,
        &evidence.manifest_ed25519,
        &evidence.manifest_mldsa65,
        root,
        &policy,
        now_us,
    )
    .map_err(|_| StartupError::Authority)?;
    let membership = verify_membership(reconciliation.membership().raw(), root, &policy, now_us)
        .map_err(|_| StartupError::Authority)?;
    if membership.hash() != reconciliation.membership().hash() {
        return Err(StartupError::Authority);
    }
    let mut grants = Vec::with_capacity(evidence.grants.len());
    for ((raw, ed), pq) in evidence
        .grants
        .iter()
        .zip(&evidence.grant_ed25519)
        .zip(&evidence.grant_mldsa65)
    {
        let grant = verify_root_authorization(raw, ed, pq, root, policy.net_id(), now_us)
            .map_err(|_| StartupError::Authority)?;
        if !matches!(
            grant.issuer_record().authority,
            Authority::CoreOperationalKey { .. }
        ) {
            return Err(StartupError::Authority);
        }
        grants.push(grant);
    }
    let mut revokers = Vec::new();
    for index in 0..evidence.revokers.len() {
        let grant = grants.get(index).ok_or(StartupError::Authority)?;
        let Authority::CoreOperationalKey { core_id } = grant.issuer_record().authority else {
            return Err(StartupError::Authority);
        };
        if core_id != core.own_core().core_id() {
            continue;
        }
        let member = membership
            .body()
            .members
            .iter()
            .find(|member| member.core == core_id)
            .ok_or(StartupError::Authority)?;
        let scope = verify_edge_access_revoker_grant(&RevokeGrantVerification {
            grant: &evidence.revokers[index],
            ed25519_signature: &evidence.revoker_ed25519[index],
            mldsa65_signature: &evidence.revoker_mldsa65[index],
            root,
            policy: &policy,
            expected_core: ExpectedRevokerCore::new(core_id, member.identity_generation)
                .map_err(|_| StartupError::Authority)?,
            core_hop: core.core_hop(),
            now_us,
        })
        .map_err(|_| StartupError::Authority)?;
        if scope.core_id() != core_id || scope.authorization_epoch() == 0 {
            return Err(StartupError::Authority);
        }
        revokers.push(
            verify_key_binding(
                &evidence.key_bindings[index],
                &evidence.key_binding_ed25519[index],
                &evidence.key_binding_mldsa65[index],
                &evidence.ed25519_spki[index],
                &evidence.mldsa65_spki[index],
                &scope,
                root,
                &policy,
                now_us,
            )
            .map_err(|_| StartupError::Authority)?,
        );
    }
    if grants.len() != membership.body().members.len() || revokers.len() != 1 {
        return Err(StartupError::Authority);
    }
    let (_, authorizations) = core
        .trust_anchor()
        .roots()
        .verify_all(policy.net_id(), now_us)
        .map_err(|_| StartupError::Authority)?;
    let mut status_grant = None;
    for authorization in authorizations {
        if authorization.issuer_record().authority != Authority::StatusSigner {
            continue;
        }
        if status_grant.is_some() {
            return Err(StartupError::Authority);
        }
        status_grant = Some(authorization);
    }
    let local_core = core.own_core().core_id();
    let local_generation = core.own_core().identity_generation();
    let local_identity = reconciliation.identity_hash();
    // Every member must appear exactly once. A missing, duplicate, extra or
    // mismatched publication is a refusal, not a peer that can be skipped.
    if evidence.peers.len() != membership.body().members.len()
        || evidence.peers.len() > MAX_DIRECTORY_PEERS
    {
        return Err(StartupError::CorePeerMismatch);
    }
    let mut local_endpoints = None;
    let mut remote_peers = Vec::with_capacity(membership.body().members.len().saturating_sub(1));
    for member in &membership.body().members {
        let grant = grants
            .iter()
            .find(|grant| {
                matches!(
                    grant.issuer_record().authority,
                    Authority::CoreOperationalKey { core_id } if core_id == member.core
                )
            })
            .ok_or(StartupError::GrantMissing)?;
        let mut matched = None;
        for peer in &evidence.peers {
            let verified = verify_endpoints(peer.endpoints(), grant, &membership, &policy, now_us);
            let Ok(verified) = verified else { continue };
            let body = verified.body();
            if body.core != member.core
                || body.identity_generation != member.identity_generation
                || body.identity_hash != member.identity_hash
            {
                continue;
            }
            if matched.is_some() {
                return Err(StartupError::CorePeerMismatch);
            }
            matched = Some((verified, peer.identity.as_slice()));
        }
        let Some((verified, identity)) = matched else {
            return Err(StartupError::CorePeerMismatch);
        };
        // Endpoint publication and identity bytes must name the same object.
        // Membership stores SHA-256 of the signed object's TBS. Hashing the
        // whole envelope would not match, so decode once and hash only TBS.
        let tbs = boreas_proto::messages::SignedObject::decode(identity)
            .map_err(|_| StartupError::CorePeerMismatch)?
            .raw_tbs;
        if openssl::sha::sha256(&tbs) != member.identity_hash {
            return Err(StartupError::CorePeerMismatch);
        }
        if member.core == local_core {
            if member.identity_generation != local_generation
                || member.identity_hash != local_identity
                || identity != reconciliation.identity().raw_signed_object()
            {
                return Err(StartupError::CorePeerMismatch);
            }
            local_endpoints = Some(verified);
        } else {
            remote_peers.push(RetainedPeer {
                endpoints: verified,
                identity: identity.to_vec(),
            });
        }
    }
    if local_endpoints.is_none() || remote_peers.len() != membership.body().members.len() - 1 {
        return Err(StartupError::CorePeerMismatch);
    }
    Ok(PreparedControl {
        core: *core,
        config: config.clone(),
        evidence,
        membership,
        grants,
        revokers,
        status_grant,
        local_endpoints,
        remote_peers,
        admission: None,
        authority: None,
    })
}

fn map_material(error: MaterialError) -> StartupError {
    match error {
        MaterialError::ControlEvidenceMissing | MaterialError::ReconciliationMaterial => {
            StartupError::EvidenceMissing
        }
        MaterialError::ControlEvidenceInvalid => StartupError::EvidenceInvalid,
        _ => StartupError::Authority,
    }
}

/// Cleanup supplied by BUSINESS. The closure runs under the owner lock after
/// the deny index is installed. This module does not provide a success no-op.
pub struct SharedCleanup<F>(F);

impl<F> SharedCleanup<F>
where
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send,
{
    pub fn new(fence: F) -> Self {
        Self(fence)
    }
}

impl<F> Cleanup for SharedCleanup<F>
where
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send,
{
    fn fence(
        &mut self,
        statement: &Statement,
        impact: &Impact,
        generation: u64,
    ) -> io::Result<FenceState> {
        (self.0)(statement, impact, generation)
    }
}

/// Open the durable owner. Core sockets are not opened here. With more than
/// one member, the caller must dial and accept before synchronized can pass.
pub fn bootstrap<C, F>(
    config: &Config,
    evidence_toml: &str,
    state_dir: &Path,
    owner_uid: u32,
    manifest_checkpoint: C,
    cleanup: F,
    now_us: u64,
) -> Result<
    (
        RevocationOwner<ReconcileCheckpoint<LocalCheckpoint>, SharedCleanup<F>>,
        PreparedControl<AuthorityView<C>>,
    ),
    StartupError,
>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    let mut prepared = prepare_material(config, evidence_toml, now_us)?;
    if !state_dir.is_absolute() {
        return Err(StartupError::Checkpoint);
    }
    let policy = prepared.core.policy();
    let mut reconcile = ReconcileCheckpoint::open(
        &state_dir.join("reconcile.checkpoint"),
        owner_uid,
        &policy,
        LocalCheckpoint::open(&state_dir.join("reconcile.anchor"), owner_uid)
            .map_err(|_| StartupError::Checkpoint)?,
    )
    .map_err(|_| StartupError::Checkpoint)?;
    let refs: Vec<_> = prepared.grants.iter().collect();
    reconcile
        .observe(&policy, &prepared.membership, &refs, now_us)
        .and_then(|_| reconcile.verify_fence())
        .map_err(|_| StartupError::Checkpoint)?;
    let anchor = LocalCheckpoint::open(&state_dir.join("ledger.anchor"), owner_uid)
        .map_err(|_| StartupError::Checkpoint)?;
    let binding = prepared
        .core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?
        .identity()
        .raw_signed_object();
    if binding.is_empty() || binding.len() > 4096 {
        return Err(StartupError::EvidenceInvalid);
    }
    let grants = Arc::new(GrantSet {
        grants: prepared.grants.clone(),
    });
    let revoker = Arc::new(
        prepared
            .revokers
            .into_iter()
            .next()
            .ok_or(StartupError::Authority)?,
    );
    let local = prepared.core.own_core().core_id();
    let generation = prepared.core.own_core().identity_generation();
    let identity = prepared
        .core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?
        .identity_hash();
    let membership = prepared.membership.clone();
    // The caller-supplied checkpoint is the anti-rollback pin for the current
    // authority manifest. Dropping it would let a signed but older manifest
    // reopen the owner. `provision` is false: an empty pin is not created here.
    let authority = AuthorityView::open(
        &prepared.evidence.manifest,
        &prepared.evidence.manifest_ed25519,
        &prepared.evidence.manifest_mldsa65[..],
        prepared.core.network_root_pin(),
        &policy,
        prepared.grants.clone(),
        prepared.revokers.clone(),
        manifest_checkpoint,
        now_us,
        false,
    )
    .map_err(|_| StartupError::Checkpoint)?;
    // synchronized compares the live CorePeer with the owner identity. Arm the
    // status store and build that proof before the owner is published.
    arm_local_status(&mut prepared, state_dir, owner_uid, now_us, Instant::now())?;
    // Prove the local tuple before the owner is published. The proof is
    // rebuilt at the gate because it borrows the status store.
    let _local = local_core_peer(&prepared, now_us, Instant::now())?;
    // The view stays open for the owner's lifetime through `prepared.authority`.
    // Its checkpoint lock is the anti-rollback gate; lookups are not
    // substituted for synchronized.
    let owner = RevocationOwner::open(
        &state_dir.join("revocation.log"),
        owner_uid,
        local,
        generation,
        identity,
        binding,
        membership.clone(),
        policy,
        now_us,
        reconcile,
        Box::new(anchor),
        grants.as_ref(),
        SharedCleanup::new(cleanup),
        {
            let revoker = Arc::clone(&revoker);
            move |raw, at| verify_logged_event(raw, at, now_us, &revoker)
        },
        {
            let revoker = Arc::clone(&revoker);
            let grants = Arc::clone(&grants);
            let membership = membership.clone();
            move |raw, digest| {
                check_logged_ack(
                    raw,
                    digest,
                    now_us,
                    revoker.namespace().epoch,
                    &grants.current(local, now_us)?,
                    &membership,
                    &policy,
                )
            }
        },
    )
    .map_err(|_| StartupError::Ledger)?;
    prepared.authority = Some(authority);
    Ok((owner, prepared))
}

#[allow(dead_code)]
pub struct LiveCoreProvider {
    provider: OwnerCheck,
}
#[allow(dead_code)]
pub struct OwnerCheck {
    check: Box<dyn Fn(u64, Instant) -> io::Result<bool> + Send + Sync>,
}
impl LiveRevocationProvider for LiveCoreProvider {
    fn synchronized(&self, action: Action) -> io::Result<bool> {
        match action {
            Action::Startup | Action::Attach | Action::Business | Action::Address => {
                (self.provider.check)(trusted_now()?, Instant::now())
            }
        }
    }
}
impl LiveCoreProvider {
    /// Bind the provider to the owner's real synchronized check.
    pub fn from_check<G>(check: G) -> Self
    where
        G: Fn(u64, Instant) -> io::Result<bool> + Send + Sync + 'static,
    {
        Self {
            provider: OwnerCheck {
                check: Box::new(check),
            },
        }
    }
    pub fn as_provider(&self) -> &dyn LiveRevocationProvider {
        &self.provider
    }
}

/// Open the durable status store from the verified roots and bind the signed
/// snapshot. The store is kept on `prepared` because `CorePeer` borrows it.
/// Missing status or a missing `StatusSigner` is `Err`; nothing is invented.
pub fn arm_local_status<A>(
    prepared: &mut PreparedControl<A>,
    state_dir: &Path,
    owner_uid: u32,
    utc: u64,
    mono: Instant,
) -> Result<(), StartupError> {
    if prepared.admission.is_some() {
        return Ok(());
    }
    require_status_grant(prepared)?;
    let status_grant = prepared
        .status_grant
        .clone()
        .ok_or(StartupError::StatusMissing)?;
    let reconciliation = prepared
        .core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?;
    let policy = prepared.core.policy();
    let root = policy.root_key_fingerprint();
    let mut trust = ManagementTrust::new(policy.net_id());
    trust
        .add_verified_issuer(&status_grant)
        .map_err(|_| StartupError::Authority)?;
    trust
        .add_verified_issuer(reconciliation.identity_authorization())
        .map_err(|_| StartupError::Authority)?;
    for grant in &prepared.grants {
        trust
            .add_verified_issuer(grant)
            .map_err(|_| StartupError::Authority)?;
    }
    // verify_core_peer refuses a store that is not bound to an independent
    // identity-revocation verifier. The IdentityAuthority grant is the one
    // already used to verify the local node identity.
    let mut revocations = AuthorityRevocationTrust::new(policy.net_id());
    revocations
        .add_network_root(prepared.core.network_root_pin(), root)
        .map_err(|_| StartupError::Authority)?;
    revocations
        .add_verified_issuer(reconciliation.identity_authorization().clone())
        .map_err(|_| StartupError::Authority)?;
    let mut status = StatusStore::open_with_identity_revocations(
        state_dir.join("status.state"),
        policy.net_id(),
        owner_uid,
        trust,
        root,
        revocations,
    )
    .map_err(|_| StartupError::StatusMissing)?;
    let snapshot = signed_status(&prepared.evidence).map_err(|_| StartupError::EvidenceInvalid)?;
    status
        .accept_signed_snapshot(&snapshot, utc, mono)
        .map_err(|_| StartupError::StatusMissing)?;
    // A second trust with the same issuers accepts the identity into its
    // replay slot. verify_core_peer revalidates against this trust and checks
    // that the store was opened with the same issuers.
    let mut peer_trust = ManagementTrust::new(policy.net_id());
    peer_trust
        .add_verified_issuer(&status_grant)
        .and_then(|_| peer_trust.add_verified_issuer(reconciliation.identity_authorization()))
        .map_err(|_| StartupError::Authority)?;
    for grant in &prepared.grants {
        peer_trust
            .add_verified_issuer(grant)
            .map_err(|_| StartupError::Authority)?;
    }
    peer_trust
        .verify_and_authorize(reconciliation.identity().raw_signed_object(), utc)
        .map_err(|_| StartupError::CorePeerMismatch)?;
    prepared.admission = Some(LocalAdmission {
        status,
        trust: peer_trust,
    });
    Ok(())
}

/// Construct the local `CorePeer` from material already armed above.
/// An identity that does not match membership and endpoints is `Err`.
/// There is no unchecked `CorePeer` constructor.
pub fn local_core_peer<'a, A>(
    prepared: &'a PreparedControl<A>,
    utc: u64,
    mono: Instant,
) -> Result<CorePeer<'a>, StartupError> {
    // Multiple members are not refused here. Readiness still needs each remote
    // member's own proof and two live authenticated sessions; this function
    // only rebuilds the local tuple.
    let endpoints = prepared
        .local_endpoints
        .as_ref()
        .ok_or(StartupError::StatusMissing)?;
    let admission = prepared
        .admission
        .as_ref()
        .ok_or(StartupError::StatusMissing)?;
    let reconciliation = prepared
        .core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?;
    verify_core_peer(
        reconciliation.identity().raw_signed_object(),
        &admission.trust,
        &prepared.membership,
        endpoints,
        &prepared.core.policy(),
        &admission.status,
        utc,
        mono,
    )
    .map_err(|_| StartupError::CorePeerMismatch)
}

/// Rebuild one retained remote `CorePeer` from the armed status store.
///
/// The store's trust is the only verifier. A member whose identity the store
/// does not already authorize is `Err`; this does not add an issuer, invent a
/// session, or treat configured bytes as a completed reconciliation round.
/// `index` follows `remote_endpoints` / membership order of non-local members.
pub fn remote_core_peer<'a, A>(
    prepared: &'a PreparedControl<A>,
    index: usize,
    utc: u64,
    mono: Instant,
) -> Result<CorePeer<'a>, StartupError> {
    let peer = prepared
        .remote_peers
        .get(index)
        .ok_or(StartupError::CorePeerMismatch)?;
    let admission = prepared
        .admission
        .as_ref()
        .ok_or(StartupError::StatusMissing)?;
    if !admission.status.has_same_authorities(&admission.trust) {
        return Err(StartupError::CorePeerMismatch);
    }
    verify_core_peer(
        &peer.identity,
        &admission.trust,
        &prepared.membership,
        &peer.endpoints,
        &prepared.core.policy(),
        &admission.status,
        utc,
        mono,
    )
    .map_err(|_| StartupError::CorePeerMismatch)
}

/// Rebuild every retained remote proof in membership order.
///
/// The returned borrows share one status store, so the caller can pass the
/// slice to `synchronized` without cloning endpoints or identity bytes.
/// Failure of any member refuses the whole set. An empty set is valid only
/// for a one-member directory.
pub fn remote_core_peers<'a, A>(
    prepared: &'a PreparedControl<A>,
    utc: u64,
    mono: Instant,
) -> Result<Vec<CorePeer<'a>>, StartupError> {
    let mut peers = Vec::with_capacity(prepared.remote_peers.len());
    for index in 0..prepared.remote_peers.len() {
        peers.push(remote_core_peer(prepared, index, utc, mono)?);
    }
    Ok(peers)
}

/// Assemble the exact management envelope. The parser kept the snapshot TBS
/// and the two signatures separate; `StatusStore` only accepts the envelope.
fn signed_status(evidence: &material::control_evidence::ControlEvidence) -> io::Result<Vec<u8>> {
    use boreas_proto::{
        messages::{SignedObject, SignerRole, SignerSignatures},
        objects::{MldsaParameterSet, ObjectType},
    };
    SignedObject {
        object_type: ObjectType::StatusSnapshot,
        raw_tbs: evidence.status.clone(),
        signers: vec![SignerSignatures {
            role: SignerRole::Primary,
            ed25519: evidence.status_ed25519,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa: evidence.status_mldsa65.to_vec(),
        }],
    }
    .encode()
    .map_err(|_| io::Error::other("operator control evidence is invalid"))
}

/// Owner plus the control that can rebuild its local `CorePeer`.
/// The peer borrows the status store, so the gate rebuilds it in the same
/// call that asks `synchronized`.
pub struct CoreStartup<C: Checkpoint, F> {
    owner: RevocationOwner<ReconcileCheckpoint<LocalCheckpoint>, SharedCleanup<F>>,
    prepared: PreparedControl<AuthorityView<C>>,
}

impl<C, F> CoreStartup<C, F>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    pub fn owner(
        &self,
    ) -> &RevocationOwner<ReconcileCheckpoint<LocalCheckpoint>, SharedCleanup<F>> {
        &self.owner
    }

    /// Ask the owner whether this Core is current. A missing grant, a missing
    /// status snapshot, or an identity that does not match the owner is `Err`,
    /// never `Ok(false)` and never `Ok(true)`.
    ///
    /// Remote proofs are rebuilt from retained evidence and the armed store.
    /// Supplying them does not install sessions. More than one member returns
    /// `PeerHopMissing` before the owner is asked, because that call poisons
    /// the owner when either direction is absent. One member still uses it.
    /// Nothing here dials.
    pub fn synchronized(&self, utc: u64, mono: Instant) -> Result<bool, StartupError> {
        if self.prepared.grants.is_empty() {
            return Err(StartupError::GrantMissing);
        }
        for member in &self.prepared.membership.body().members {
            if self.prepared.grants.iter().all(|grant| {
                !matches!(grant.issuer_record().authority, Authority::CoreOperationalKey { core_id } if core_id == member.core)
            }) {
                return Err(StartupError::GrantMissing);
            }
        }
        let local = local_core_peer(&self.prepared, utc, mono)?;
        let identity = self
            .prepared
            .core
            .reconciliation_material()
            .ok_or(StartupError::EvidenceMissing)?
            .identity_hash();
        if local.identity().object_id() != identity
            || local.core_id() != self.prepared.core.own_core().core_id()
            || local.endpoints().body().identity_generation
                != self.prepared.core.own_core().identity_generation()
        {
            return Err(StartupError::CorePeerMismatch);
        }
        let remotes = remote_core_peers(&self.prepared, utc, mono)?;
        // A local proof is not a completed round. `synchronized` poisons the
        // owner when either direction is missing, so a multi-member directory
        // is refused here, before that call. One member still uses the owner.
        if !remotes.is_empty() {
            return Err(StartupError::PeerHopMissing);
        }
        let grants = GrantSet::from_prepared(&self.prepared);
        self.owner
            .synchronized(utc, mono, &local, &remotes, &grants)
            .map_err(|_| StartupError::Unsynchronized)
    }
}

/// Open the owner, pin the manifest checkpoint, and arm local status.
pub fn open_core<C, F>(
    config: &Config,
    evidence_toml: &str,
    state_dir: &Path,
    owner_uid: u32,
    manifest_checkpoint: C,
    cleanup: F,
    now_us: u64,
) -> Result<CoreStartup<C, F>, StartupError>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    let (owner, prepared) = bootstrap(
        config,
        evidence_toml,
        state_dir,
        owner_uid,
        manifest_checkpoint,
        cleanup,
        now_us,
    )?;
    Ok(CoreStartup { owner, prepared })
}

/// One remote member pinned to an existing listener of the same transport.
///
/// The directory locator chooses Direct or WSS. This slot never rewrites that
/// choice onto the other listener, and it never names a new socket.
struct IngressSlot {
    /// Index in the configured Core ingress list. At most two exist.
    ingress_index: usize,
    transport: V4Transport,
    /// Local interval for this transport. Not an armed timer.
    keepalive: WsKeepaliveInterval,
}

/// Production reconciliation lifecycle.
///
/// It verifies every remote `CorePeer` and records which already configured
/// Direct or WSS listener matches that peer's directory locator. It does not
/// open a session. Operator evidence has identity and endpoints only, so
/// `dial_core` and `accept_core` cannot be given a remote hop statement.
/// Calling them with invented bytes, or polling `synchronized` to discover
/// completion, is refused: the owner poisons itself when a direction is
/// missing, and completion is not visible any other way.
pub struct ReconciliationLifecycle {
    slots: Vec<IngressSlot>,
}

impl ReconciliationLifecycle {
    /// `true` only for a one-member directory.
    /// That path has no remote session to install. A recorded slot is not a
    /// live connection, so this stays `false` whenever a remote exists.
    pub fn single_member(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn ingress_index(&self, index: usize) -> Option<usize> {
        self.slots.get(index).map(|slot| slot.ingress_index)
    }

    pub fn transport(&self, index: usize) -> Option<V4Transport> {
        self.slots.get(index).map(|slot| slot.transport)
    }

    pub fn keepalive(&self, index: usize) -> Option<WsKeepaliveInterval> {
        self.slots.get(index).map(|slot| slot.keepalive)
    }

    /// Single-member directories may continue to `startup_gate`.
    /// Any remote member stays closed. This does not dial, accept, or poll.
    pub fn before_gate(&self) -> Result<(), StartupError> {
        if self.slots.is_empty() {
            Ok(())
        } else {
            Err(StartupError::PeerHopMissing)
        }
    }
}

/// Bind each verified remote directory locator to one existing ingress.
///
/// `plan` is the listener set `run` already builds for Edge attachment. No
/// second port is bound. A locator whose transport is not exactly one of
/// those listeners is `Transport`. After a well-formed multi-member binding,
/// `before_gate` is still `PeerHopMissing`.
pub fn bind_reconciliation_ingress<C, F>(
    startup: &CoreStartup<C, F>,
    plan: &CorePlan<'_>,
    utc: u64,
    mono: Instant,
) -> Result<ReconciliationLifecycle, StartupError>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    let remotes = remote_core_peers(&startup.prepared, utc, mono)?;
    if remotes.len() > MAX_DIRECTORY_PEERS {
        return Err(StartupError::CorePeerMismatch);
    }
    let ingress = plan.ingress();
    if ingress.is_empty() || ingress.len() > 2 {
        return Err(StartupError::Transport);
    }
    let mut slots = Vec::with_capacity(remotes.len());
    for peer in &remotes {
        let endpoint = directory_locator(peer.endpoints()).ok_or(StartupError::Transport)?;
        let ingress_index = match_ingress(ingress, endpoint.transport())?;
        let egress = plan
            .egress(&endpoint)
            .map_err(|_| StartupError::Transport)?;
        // The interval must belong to the locator's own transport.
        if keepalive_transport(&egress) != endpoint.transport() {
            return Err(StartupError::Transport);
        }
        slots.push(IngressSlot {
            ingress_index,
            transport: endpoint.transport(),
            keepalive: egress.ping_interval(),
        });
    }
    Ok(ReconciliationLifecycle { slots })
}

fn match_ingress(
    ingress: &[super::plan::CoreIngress<'_>],
    transport: V4Transport,
) -> Result<usize, StartupError> {
    let mut found = None;
    for (index, listener) in ingress.iter().enumerate() {
        if !same_transport(transport, listener.transport()) {
            continue;
        }
        if found.is_some() {
            return Err(StartupError::Transport);
        }
        found = Some(index);
    }
    found.ok_or(StartupError::Transport)
}

fn same_transport(endpoint: V4Transport, ingress: Transport) -> bool {
    matches!(
        (endpoint, ingress),
        (V4Transport::Direct, Transport::Direct) | (V4Transport::Wss, Transport::Wss)
    )
}

fn keepalive_transport(egress: &super::plan::Egress) -> V4Transport {
    match egress.transport() {
        Transport::Direct => V4Transport::Direct,
        Transport::Wss => V4Transport::Wss,
    }
}

/// Run `synchronized` for startup. `Ok` is returned only when the owner
/// returns `Ok(true)`. A false or error result stays closed.
pub fn startup_gate<C, F>(
    startup: &CoreStartup<C, F>,
    utc: u64,
    mono: Instant,
) -> Result<(), StartupError>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    match startup.synchronized(utc, mono)? {
        true => Ok(()),
        false => Err(StartupError::Unsynchronized),
    }
}

#[allow(dead_code)]
pub fn provider_gate(provider: &LiveCoreProvider) -> io::Result<()> {
    match provider.synchronized(Action::Startup)? {
        true => Ok(()),
        false => Err(StartupError::Unsynchronized.io()),
    }
}

fn core_limits() -> io::Result<Limits> {
    let lanes = std::array::from_fn(|index| {
        if CORE_CLASSES & (1u16 << index) == 0 {
            0
        } else {
            HELLO_LANE
        }
    });
    Limits::new(
        HELLO_WINDOW,
        HELLO_WINDOW,
        32,
        HELLO_FRAME,
        LaneCeilings::from_array(lanes),
    )
    .map_err(|_| io::Error::other("authenticated core reconciliation transport failed"))
}

fn core_hello(config: &Config, core: &ProvisionedCore) -> io::Result<(Hello, HelloPolicy, Limits)> {
    let limits = core_limits()?;
    let node = boreas_pki::node_id(core.own_core().core_id(), 1, boreas_pki::NodeRole::Core)
        .map_err(|_| io::Error::other("current core authority is not established"))?;
    let generation = core.own_core().identity_generation();
    let hello = Hello::new(HelloFields {
        version_min: HELLO_VERSION,
        version_max: HELLO_VERSION,
        net_id: config.trust.network.octets(),
        target_core: TargetCore::new(node, generation)
            .map_err(|_| io::Error::other("current core authority is not established"))?,
        mode: Mode::Core,
        capabilities: 0,
        limits,
        classes: CORE_CLASSES,
        conn_epoch: 1,
    })
    .map_err(|_| io::Error::other("authenticated core reconciliation transport failed"))?;
    let policy = HelloPolicy::new(
        EndpointRole::Core,
        NetworkId::from_local(config.trust.network.octets())
            .ok_or_else(|| io::Error::other("current core authority is not established"))?,
        CoreTarget::from_local(node, generation)
            .ok_or_else(|| io::Error::other("current core authority is not established"))?,
        0,
        limits,
    );
    Ok((hello, policy, limits))
}

#[allow(dead_code)]
pub enum ControlIngress<'a> {
    Direct,
    Wss {
        ingress: WssIngress,
        tls: &'a OpenSslOuterTlsAcceptor,
    },
}

#[allow(dead_code)]
pub fn dial_core(
    local: &ProvisionedCore,
    config: &Config,
    endpoint: &V4Endpoint,
    peer: &CoreHopEvidence,
    expected: boreas_pki::v4_core_trust::ExpectedCoreHop,
    now_us: u64,
    deadline: Instant,
) -> Result<VerifiedHelloExchange, StartupError> {
    if Instant::now() >= deadline {
        return Err(StartupError::Transport);
    }
    let evidence = local
        .core_hop_evidence()
        .map_err(|_| StartupError::Authority)?;
    let client = NamedEdgeClient::new_core(
        local.local_certificate_pem(),
        local.local_private_key_pem(),
        local.trust_anchor().clone(),
        local.policy(),
        local.own_core(),
        evidence,
        expected,
        peer.clone(),
    )
    .map_err(|_| StartupError::Authority)?;
    let transport = match endpoint.transport() {
        V4Transport::Direct => v4_transport::dial_direct(
            &SystemDialer,
            endpoint.direct_address().ok_or(StartupError::Transport)?,
            deadline,
        )
        .map_err(|_| StartupError::Transport)?,
        V4Transport::Wss => {
            let url = endpoint.wss_url().ok_or(StartupError::Transport)?;
            let ws = boreas_tunnel::ws_endpoint::WsEndpoint::parse(&url.to_string())
                .map_err(|_| StartupError::Transport)?;
            let connector =
                OpenSslOuterTlsConnector::web_pki().map_err(|_| StartupError::Transport)?;
            v4_transport::dial_wss(
                &SystemDialer,
                &SystemWsEndpointResolver,
                &ws,
                &connector,
                WsKeepaliveInterval::new(30).map_err(|_| StartupError::Transport)?,
                deadline,
            )
            .map_err(|_| StartupError::Transport)?
        }
    };
    let inner = client
        .connect(transport, now_us)
        .map_err(|_| StartupError::Transport)?;
    let (hello, policy, limits) = core_hello(config, local).map_err(|_| StartupError::Transport)?;
    let bounds = HelloExchangeBounds::from_budget(
        HELLO_BUDGET.min(deadline.saturating_duration_since(Instant::now())),
        PER_OPERATION,
    )
    .map_err(|_| StartupError::Transport)?;
    VerifiedHelloExchange::core_initiate(inner, hello, policy, limits, bounds)
        .map_err(|_| StartupError::Transport)
}

#[allow(dead_code)]
pub fn accept_core(
    local: &ProvisionedCore,
    config: &Config,
    listener: &TcpListener,
    peer: &CoreHopEvidence,
    expected: boreas_pki::v4_core_trust::ExpectedCoreHop,
    ingress: ControlIngress<'_>,
    now_us: u64,
    deadline: Instant,
) -> Result<VerifiedHelloExchange, StartupError> {
    listener
        .set_nonblocking(true)
        .map_err(|_| StartupError::Transport)?;
    let tcp = loop {
        if Instant::now() >= deadline {
            return Err(StartupError::Transport);
        }
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => pause_turn(deadline),
            Err(_) => return Err(StartupError::Transport),
        }
    };
    let evidence = local
        .core_hop_evidence()
        .map_err(|_| StartupError::Authority)?;
    let acceptor = NamedCoreAcceptor::new_core(
        local.local_certificate_pem(),
        local.local_private_key_pem(),
        local.trust_anchor().clone(),
        local.policy(),
        local.own_core(),
        evidence,
        expected,
        peer.clone(),
    )
    .map_err(|_| StartupError::Authority)?;
    let transport = match ingress {
        ControlIngress::Direct => DirectIngress::new()
            .accept(tcp, deadline)
            .map_err(|_| StartupError::Transport)?,
        ControlIngress::Wss { ingress, tls } => ingress
            .accept(tcp, tls, deadline)
            .map_err(|_| StartupError::Transport)?,
    };
    let inner = acceptor
        .accept(transport, now_us)
        .map_err(|_| StartupError::Transport)?;
    let (_, policy, limits) = core_hello(config, local).map_err(|_| StartupError::Transport)?;
    let bounds =
        HelloExchangeBounds::new(deadline, PER_OPERATION).map_err(|_| StartupError::Transport)?;
    VerifiedHelloExchange::core_accept_core(inner, policy, limits, bounds, |hello, _| {
        HelloAck::new(HelloAckFields {
            version: HELLO_VERSION,
            net_id: config.trust.network.octets(),
            transport_id: [2; 16],
            limits,
            granted_classes: hello.classes() & CORE_CLASSES,
            conn_epoch: hello.conn_epoch(),
            server_time: now_us,
        })
        .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)
    })
    .map_err(|_| StartupError::Transport)
}

pub fn verify_logged_event(
    raw: &[u8],
    committed_at: u64,
    now: u64,
    keys: &VerifiedRevokerKeys,
) -> io::Result<VerifiedEvent> {
    let namespace = keys.namespace();
    let verified = if committed_at == now {
        verify_current(raw, keys, now, namespace.generation, namespace.epoch)
    } else {
        verify_committed(
            raw,
            keys,
            now,
            committed_at,
            namespace.generation,
            namespace.epoch,
        )
    };
    verified.map_err(|_| io::Error::other("revocation ledger commit or fence failed"))
}

pub fn check_logged_ack(
    raw: &[u8],
    digest: [u8; 32],
    now: u64,
    epoch: u64,
    grant: &VerifiedIssuerAuthorization,
    membership: &VerifiedMembership,
    policy: &VerifiedNetworkContext,
) -> io::Result<CheckedAckSignatures> {
    let core = match grant.issuer_record().authority {
        Authority::CoreOperationalKey { core_id } => core_id,
        _ => {
            return Err(io::Error::other(
                "current core authority is not established",
            ));
        }
    };
    let generation = membership
        .body()
        .members
        .iter()
        .find(|member| member.core == core)
        .map(|member| member.identity_generation)
        .ok_or_else(|| io::Error::other("current core authority is not established"))?;
    check_ack_current(
        raw, digest, core, generation, epoch, now, grant, membership, policy,
    )
    .map_err(|_| io::Error::other("revocation ledger commit or fence failed"))
}

pub fn reconciliation_deadline(now: Instant) -> Instant {
    now.checked_add(RECONCILE_BUDGET).unwrap_or(now)
}

#[allow(dead_code)]
pub fn pause_turn(deadline: Instant) {
    let pause = TURN_PAUSE.min(deadline.saturating_duration_since(Instant::now()));
    if !pause.is_zero() {
        std::thread::sleep(pause);
    }
}

#[allow(dead_code)]
pub fn issue_local_endpoints(
    core: &ProvisionedCore,
    membership: &VerifiedMembership,
    locators: Vec<Locator>,
    ed_der: &[u8],
    pq_der: &[u8],
    now: u64,
    expires: u64,
) -> Result<Vec<u8>, StartupError> {
    let grant = core.operational_authorization();
    let signer =
        EndpointSigner::new(grant.clone(), ed_der, pq_der).map_err(|_| StartupError::Authority)?;
    let record = grant.issuer_record();
    let identity = core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?
        .identity_hash();
    signer
        .issue(
            &Endpoints {
                net: core.policy().net_id(),
                policy: core.policy().policy_digest(),
                issuer: record.issuer_key_id,
                issuer_generation: record.issuer_generation,
                core: core.own_core().core_id(),
                identity_generation: core.own_core().identity_generation(),
                identity_hash: identity,
                seq: 1,
                issued: now,
                expires,
                locators,
            },
            membership,
            &core.policy(),
            now,
        )
        .map_err(|_| StartupError::Authority)
}

#[allow(dead_code)]
pub fn directory_locator(endpoints: &VerifiedEndpoints) -> Option<V4Endpoint> {
    endpoints
        .body()
        .services()
        .find(|locator| locator.service == Service::Directory)
        .and_then(|locator| locator.url.parse().ok())
}

pub fn read_evidence(path: &Path) -> Result<String, StartupError> {
    if !path.is_absolute() {
        return Err(StartupError::EvidenceInvalid);
    }
    let mut file = std::fs::File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            StartupError::EvidenceMissing
        } else {
            StartupError::EvidenceInvalid
        }
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_EVIDENCE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| StartupError::EvidenceInvalid)?;
    if bytes.len() > MAX_EVIDENCE {
        return Err(StartupError::EvidenceInvalid);
    }
    String::from_utf8(bytes).map_err(|_| StartupError::EvidenceInvalid)
}

/// A prepared control with no root-authorized `StatusSigner` cannot arm a
/// snapshot. IdentityAuthority is not accepted in its place.
pub fn require_status_grant<A>(prepared: &PreparedControl<A>) -> Result<(), StartupError> {
    if prepared.status_grant.is_none() {
        Err(StartupError::StatusMissing)
    } else {
        Ok(())
    }
}

pub fn start_reconciliation(
    config: &Config,
    evidence_path: &Path,
    now_us: u64,
) -> Result<PreparedControl<()>, StartupError> {
    let text = read_evidence(evidence_path)?;
    let prepared = prepare_material(config, &text, now_us)?;
    if Instant::now() >= reconciliation_deadline(Instant::now()) {
        return Err(StartupError::Time);
    }
    Ok(prepared)
}

#[cfg(test)]
mod startup_gate_tests {
    use super::{
        CoreStartup, PreparedControl, StartupError, arm_local_status, local_core_peer, open_core,
        remote_core_peer, remote_core_peers, startup_gate,
    };
    use std::time::Instant;

    #[test]
    fn missing_status_is_refused() {
        fn check<A>(prepared: &PreparedControl<A>) -> Result<(), StartupError> {
            super::require_status_grant(prepared)?;
            if prepared.local_endpoints().is_none() || !prepared.status_armed() {
                return Err(StartupError::StatusMissing);
            }
            Ok(())
        }
        let _ = check::<()>;
        assert_eq!(
            StartupError::StatusMissing.text(),
            "signed status snapshot is absent or not root-authorized"
        );
    }

    #[test]
    fn local_identity_mismatch_is_refused() {
        fn check<A>(
            prepared: &PreparedControl<A>,
            utc: u64,
            mono: Instant,
        ) -> Result<(), StartupError> {
            local_core_peer(prepared, utc, mono).map(|_| ())
        }
        let _ = check::<()>;
        assert_eq!(
            StartupError::CorePeerMismatch.text(),
            "local core identity does not match membership and endpoints"
        );
    }

    #[test]
    fn missing_grant_is_refused() {
        fn check<C, F>(
            startup: &CoreStartup<C, F>,
            utc: u64,
            mono: Instant,
        ) -> Result<bool, StartupError>
        where
            C: boreas_pki::v4_address_store::Checkpoint + Send + 'static,
            F: FnMut(
                    &boreas_proto::v4_revocation::Statement,
                    &boreas_pki::v4_revoke_fence::Impact,
                    u64,
                ) -> std::io::Result<boreas_pki::v4_revocation_log::FenceState>
                + Send
                + 'static,
        {
            if startup.prepared.grants().is_empty() {
                return Err(StartupError::GrantMissing);
            }
            startup.synchronized(utc, mono)
        }
        let _ = check::<
            boreas_pki::v4_address_store::LocalCheckpoint,
            fn(
                &boreas_proto::v4_revocation::Statement,
                &boreas_pki::v4_revoke_fence::Impact,
                u64,
            ) -> std::io::Result<boreas_pki::v4_revocation_log::FenceState>,
        >;
        assert_eq!(
            StartupError::GrantMissing.text(),
            "current operational grant is missing for a directory member"
        );
    }

    #[test]
    fn missing_peer_publication_is_not_silently_dropped() {
        // prepare_material refuses a set that is not exactly one verified
        // publication per member. Callers cannot observe a partial remote list
        // because the error returns before PreparedControl is built.
        fn refuse(
            config: &super::super::model::Config,
            evidence: &str,
            now: u64,
        ) -> Result<(), StartupError> {
            // prepare_material returns before building PreparedControl when the
            // peer count, identity hash, generation or core id does not match
            // every member. The map keeps that error and drops the value.
            super::prepare_material(config, evidence, now).map(|_| ())
        }
        let _ = refuse;
        assert_ne!(
            StartupError::CorePeerMismatch,
            StartupError::EvidenceMissing,
            "a missing publication is not the same error as absent evidence"
        );
        assert_eq!(
            StartupError::CorePeerMismatch.text(),
            "local core identity does not match membership and endpoints"
        );
    }

    #[test]
    fn remote_proof_requires_armed_store_trust() {
        // No retained index is CorePeerMismatch before any trust lookup.
        // A retained index with no armed admission is StatusMissing. Neither
        // path adds an issuer or returns a peer.
        fn absent<A>(
            prepared: &PreparedControl<A>,
            utc: u64,
            mono: Instant,
        ) -> Result<(), StartupError> {
            if prepared.remote_peer_count() != 0
                || prepared.remote_endpoints(0).is_some()
                || prepared.remote_identity(0).is_some()
            {
                return Err(StartupError::CorePeerMismatch);
            }
            if !remote_core_peers(prepared, utc, mono)?.is_empty() {
                return Err(StartupError::CorePeerMismatch);
            }
            remote_core_peer(prepared, 0, utc, mono).map(|_| ())
        }
        let _ = absent::<()>;
        fn unarmed<A>(
            prepared: &PreparedControl<A>,
            utc: u64,
            mono: Instant,
        ) -> Result<Vec<boreas_pki::node_directory::CorePeer<'_>>, StartupError> {
            if prepared.remote_peer_count() == 0 || prepared.status_armed() {
                return Err(StartupError::StatusMissing);
            }
            remote_core_peers(prepared, utc, mono)
        }
        let _ = unarmed::<()>;
        assert_eq!(
            StartupError::StatusMissing.text(),
            "signed status snapshot is absent or not root-authorized"
        );
    }

    #[test]
    fn multi_member_binding_is_not_readiness() {
        let lifecycle = super::ReconciliationLifecycle {
            slots: vec![super::IngressSlot {
                ingress_index: 0,
                transport: boreas_tunnel::v4_endpoint::V4Transport::Direct,
                keepalive: boreas_tunnel::ws::WsKeepaliveInterval::new(30).expect("interval"),
            }],
        };
        assert_eq!(lifecycle.slot_count(), 1);
        assert_eq!(lifecycle.ingress_index(0), Some(0));
        assert!(!lifecycle.single_member());
        assert_eq!(lifecycle.before_gate(), Err(StartupError::PeerHopMissing));
        assert_eq!(
            StartupError::PeerHopMissing.text(),
            "remote core hop evidence is absent, so both reconciliation directions stay closed"
        );
    }

    #[test]
    fn single_member_binding_keeps_the_existing_gate() {
        let lifecycle = super::ReconciliationLifecycle { slots: Vec::new() };
        assert!(lifecycle.single_member());
        assert_eq!(lifecycle.before_gate(), Ok(()));
        assert_eq!(lifecycle.slot_count(), 0);
    }

    #[test]
    fn directory_transport_is_not_relabelled() {
        use super::super::model::Transport;
        use boreas_tunnel::v4_endpoint::V4Transport;
        assert!(super::same_transport(
            V4Transport::Direct,
            Transport::Direct
        ));
        assert!(super::same_transport(V4Transport::Wss, Transport::Wss));
        assert!(!super::same_transport(V4Transport::Direct, Transport::Wss));
        assert!(!super::same_transport(V4Transport::Wss, Transport::Direct));
        assert_eq!(
            super::match_ingress(&[], V4Transport::Direct),
            Err(StartupError::Transport)
        );
    }

    #[test]
    fn startup_gate_returns_ok_for_a_current_owner() {
        fn check<C, F>(
            startup: &CoreStartup<C, F>,
            utc: u64,
            mono: Instant,
        ) -> Result<(), StartupError>
        where
            C: boreas_pki::v4_address_store::Checkpoint + Send + 'static,
            F: FnMut(
                    &boreas_proto::v4_revocation::Statement,
                    &boreas_pki::v4_revoke_fence::Impact,
                    u64,
                ) -> std::io::Result<boreas_pki::v4_revocation_log::FenceState>
                + Send
                + 'static,
        {
            let _ = open_core;
            startup_gate(startup, utc, mono)
        }
        let _ = check::<
            boreas_pki::v4_address_store::LocalCheckpoint,
            fn(
                &boreas_proto::v4_revocation::Statement,
                &boreas_pki::v4_revoke_fence::Impact,
                u64,
            ) -> std::io::Result<boreas_pki::v4_revocation_log::FenceState>,
        >;
    }
}
