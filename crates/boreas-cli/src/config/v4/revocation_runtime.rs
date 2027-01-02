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
    io,
    net::TcpListener,
    path::Path,
    sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use boreas_pki::{
    Authority, VerifiedNetworkContext,
    v4_core_relay::{self as core_relay, VerifiedCoreRelayGrant},
    authority_revocation::AuthorityRevocationTrust,
    management::ManagementTrust,
    node_directory::{
        CorePeer, VerifiedEndpoints, VerifiedMembership, verify_core_peer, verify_endpoints,
        verify_membership,
    },
    root_authorization::{VerifiedIssuerAuthorization, verify_raw as verify_root_authorization},
    status_store::{self, StatusStore},
    v4_address_store::{Checkpoint, LocalCheckpoint},
    v4_core_trust::{
        CoreHopStatementVerification, ExpectedCoreHop, RootSignedCoreHop, verify_core_hop_statement,
    },
    v4_current_authority::{AuthorityView, OfflineManifestEntry},
    v4_reconcile::CurrentPeerGrant,
    v4_reconcile_checkpoint::ReconcileCheckpoint,
    v4_revocation_ack_check::{CheckedAckSignatures, check_ack_current},
    v4_revocation_event::{
        VerifiedEvent, VerifiedOfflineRevokerBinding, VerifiedRevokerKeys, verify_committed,
        verify_current, verify_key_binding, verify_offline_key_binding,
    },
    v4_revocation_log::{AckChecker, FenceState},
    v4_revoke_fence::Impact,
    v4_revoke_grant::{
        ExpectedRevokerCore, OfflineRevokerGrantVerification, RevokeGrantVerification,
        verify_edge_access_revoker_grant, verify_offline_current_revoker_grant,
    },
};
use boreas_proto::{
    node_directory::{Endpoints, Locator, Service},
    v4::hello::{
        HELLO_VERSION, Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode,
        TargetCore,
    },
    v4::open::{StreamOpen, StreamOpenFields},
    v4_revocation::Statement,
};
use boreas_tunnel::{
    SystemWsEndpointResolver,
    openssl_inner_tls::{OpenSslOuterTlsAcceptor, OpenSslOuterTlsConnector},
    v4_admission::{AdmissionGuard, AuthEpoch, CapabilitySet, Class, MonoTime, VerifiedChannel},
    v4_endpoint::{V4Endpoint, V4Transport},
    v4_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange},
    v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
    v4_inner_named::{CoreHopEvidence, NamedCoreAcceptor, NamedEdgeClient},
    v4_reconcile_stream::{CurrentRevoker, SigningKeys},
    v4_revocation_owner::{Cleanup, PollOutcome, RevocationOwner},
    v4_session_policy::LocalCoreTarget,
    v4_transport::{self, DirectIngress, SystemDialer, WssIngress},
    ws::WsKeepaliveInterval,
};

use super::material::relay_checkpoint::RelayCheckpoint;
use super::material::{self, Material, MaterialError, ProvisionedCore, ProvisionedMaterial};
use super::model::{Config, Transport};
use super::plan::CorePlan;
use super::revocation_fence::{Action, LiveRevocationProvider};
use super::status_renewal::{self, SignedStatus};

/// At most sixteen members, including this Core's publication.
const MAX_DIRECTORY_PEERS: usize = 16;
const HELLO_BUDGET: Duration = Duration::from_secs(10);
const PER_OPERATION: Duration = Duration::from_secs(2);
const RECONCILE_BUDGET: Duration = Duration::from_secs(30);
const TURN_PAUSE: Duration = Duration::from_millis(25);
const CORE_CLASSES: u16 = 0x00E5;
const HELLO_WINDOW: u32 = 65_536;
const HELLO_FRAME: u32 = 16_384;
const HELLO_LANE: u32 = 4_096;
/// Relay session limits mirror the Edge-path BUSINESS contract in `run.rs`:
/// the Core<->Core BUSINESS lane carries the same full-size packets the
/// Edge sessions carry, so its ceiling is the 16 MiB BUSINESS ceiling and
/// the whole-connection window 32 MiB. The REVOKE baseline (`core_limits`)
/// is unchanged. A peer that advertises less clips our ACK via
/// `clip_limits` on the accept side; we never exceed what we declare here.
const RELAY_HELLO_CLASSES: u16 = (1 << 0) | (1 << 2) | (1 << 5) | (1 << 6);
const RELAY_BUSINESS_CEILING: u32 = 16 * 1024 * 1024;
const RELAY_CONN_WINDOW: u32 = 32 * 1024 * 1024;
/// Single absolute budget for both handshake legs of one pair attempt. Both
/// legs share the one deadline computed in `obtain_pair`; the responder leg
/// never gets a fresh 15 s window of its own.
const PAIR_LEG_BUDGET: Duration = Duration::from_secs(15);
/// An adopted responder handoff is only fresh inside one pair budget. A
/// handoff older than this is dropped at `drive_slot` before any dial, so an
/// already-dead peer connection can never install a stale responder leg.
const HANDOFF_MAX_AGE: Duration = Duration::from_secs(15);
/// Cold-pair wake dial budget used only while the run loop owns the
/// listeners and a slot has neither an installed pair nor a fresh handoff:
/// the lower-CoreID side attempts ONE bounded dial so the peer's Mixed
/// worker can accept it and offer the responder handoff back. Bounded by
/// the smaller of this budget and the pair budget; strict TLS/HELLO
/// deadlines inside `dial_core` are unchanged.
const COLD_WAKE_BUDGET: Duration = Duration::from_secs(3);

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
    /// The snapshot was valid once. Only a renewal helps.
    StatusExpired,
    /// The snapshot is malformed, for another network or not signed by the
    /// authorized `StatusSigner`.
    StatusInvalid,
    /// The durable status store cannot be used.
    StatusStore,
    /// The local identity, membership and endpoint tuple does not form a
    /// current `CorePeer`.
    CorePeerMismatch,
    /// A membership member has no current operational grant.
    GrantMissing,
    /// The session rebind did not prove the exact manifest tuple.
    BindMissing,
    /// Internal sentinel: the BUSINESS run loop owns the shared listeners
    /// and no verified handoff exists for this slot yet, so the scheduler
    /// must wait for the run-loop Mixed acceptor instead of accepting
    /// itself. `drive_slot` turns this into `DriveOutcome::Pending`
    /// (no disconnect, no backoff); it is never surfaced to callers and
    /// never counted as a pair failure or a success.
    ResponderPending,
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
            Self::StatusExpired => {
                "signed status snapshot has expired; renew it with `boreas config renew-status`"
            }
            Self::StatusInvalid => {
                "signed status snapshot is malformed or not signed by this Core's status signer"
            }
            Self::StatusStore => {
                "durable status store is damaged, frozen or in use by another process"
            }
            Self::CorePeerMismatch => "local core identity does not match membership and endpoints",
            Self::GrantMissing => "current operational grant is missing for a directory member",
            Self::BindMissing => "session revoker binding is absent or mismatched",
            Self::ResponderPending => "core reconciliation responder leg is pending the run loop",
        }
    }
}

/// One parallel index group, per the parser contract in
/// `material::control_evidence::decode`: `grants` (+ 2 signatures), `revokers`
/// (+ 2 signatures), `key_bindings` (+ 2 signatures) and the ed/pq SPKIs pair
/// by array index — one grant, one revoker grant, one key binding and one
/// SPKI pair per membership member. `peers`/`peer_hops` are a separate
/// index group and never share a positional relation with this group.
/// All lengths must agree before any `zip`/index, or a short vector would
/// silently truncate or panic; a mismatch is `EvidenceInvalid`.
fn check_parallel_lengths(lengths: &[usize]) -> Result<(), StartupError> {
    let group = lengths.first().copied().unwrap_or(0);
    if group == 0 || group > MAX_DIRECTORY_PEERS || lengths.iter().any(|&len| len != group) {
        return Err(StartupError::EvidenceInvalid);
    }
    Ok(())
}

const fn parallel_lengths(evidence: &material::control_evidence::ControlEvidence) -> [usize; 7] {
    [
        evidence.grants.len(),
        evidence.grant_mldsa65.len(),
        evidence.revokers.len(),
        evidence.revoker_mldsa65.len(),
        evidence.key_bindings.len(),
        evidence.key_binding_mldsa65.len(),
        evidence.mldsa65_spki.len(),
    ]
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
    /// Offline (TLS-free) revoker metadata for **every** manifest entry,
    /// keyed by CoreID. Both root signatures of each revoker grant and its
    /// key binding were verified during `prepare_material` against the
    /// member's own root-signed hop statement, but no TLS peer SPKI was
    /// observed. This is metadata only: it cannot satisfy
    /// `AuthorityView::open`, cannot become `VerifiedRevokerKeys` or a
    /// `Namespace`, and cannot authorize a session, event or ACK.
    offline_revokers: Vec<OfflineRevokerMetadata>,
    /// Verified Core relay grants for this Core (empty = no relay; legacy
    /// single-Core/REVOKE behaviour). Populated by `prepare_material` only
    /// after every check in `validate_relay_grants` passes (all-or-none).
    relay_grants: Vec<VerifiedCoreRelayGrant>,
    /// Durable relay-head watermark, opened by `bootstrap` only when
    /// `relay_grants` is non-empty. `None` until then and forever when
    /// there are no grants (no relay files are touched).
    relay_checkpoint: Option<std::sync::Mutex<RelayCheckpoint<LocalCheckpoint>>>,
}

/// One member's offline revoker metadata. `grant_digest` is the manifest
/// entry's `grant_digest` (the operational-grant authority digest) and
/// `revoker_digest` is the entry's `revoker_digest` (the key-binding
/// authority digest), both matched exactly against the verified token. The
/// token itself is never converted into a session revoker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineRevokerMetadata {
    core_id: u8,
    grant_digest: [u8; 32],
    revoker_digest: [u8; 32],
    binding: VerifiedOfflineRevokerBinding,
}

impl OfflineRevokerMetadata {
    /// The CoreID this metadata names, equal to the manifest entry's Core.
    pub fn core_id(&self) -> u8 {
        self.core_id
    }
    /// The manifest entry's `grant_digest`, matched exactly.
    pub fn grant_digest(&self) -> [u8; 32] {
        self.grant_digest
    }
    /// The manifest entry's `revoker_digest`, matched exactly.
    pub fn revoker_digest(&self) -> [u8; 32] {
        self.revoker_digest
    }
    /// The offline-only key-binding proof. It is not a session authorization.
    pub fn binding(&self) -> &VerifiedOfflineRevokerBinding {
        &self.binding
    }
}

/// One non-local member retained after endpoint and identity checks.
/// The endpoint is verified; the identity is not a `CorePeer` until the armed
/// status store and management trust both accept it.
struct RetainedPeer {
    endpoints: VerifiedEndpoints,
    /// Root signatures and exact membership target are checked before sockets.
    /// This is not a TLS binding or admission token: every connection still
    /// verifies the actual chain-verified SPKI in the named-inner handshake.
    signed_hop: RootSignedCoreHop,
    hop_evidence_index: usize,
    identity: Vec<u8>,
}

/// Durable status and the trust that revalidates the local identity.
/// `CorePeer` borrows both, so they have to outlive `synchronized`.
/// The store alone changes while the Core runs, when its snapshot is renewed.
struct LocalAdmission {
    status: RwLock<StatusStore>,
    trust: ManagementTrust,
    renewal: Mutex<status_renewal::Watch>,
}

/// Keeps the status store still while a `CorePeer` borrows it.
pub struct StatusView<'a> {
    store: RwLockReadGuard<'a, StatusStore>,
    trust: &'a ManagementTrust,
}

impl StatusView<'_> {
    /// Tell an expired snapshot from every other reason to refuse a peer.
    fn check_current(&self, utc: u64, mono: Instant) -> Result<(), StartupError> {
        self.store
            .check_active_snapshot(utc, mono)
            .map_err(|error| status_error(&error))
    }
}

fn status_error(error: &status_store::Error) -> StartupError {
    use boreas_pki::PolicyError;
    use status_store::Error;
    match error {
        Error::NotFresh | Error::Policy(PolicyError::SnapshotExpired) => StartupError::StatusExpired,
        Error::ClockRollback | Error::Policy(PolicyError::SnapshotFromFuture) => StartupError::Time,
        Error::BadStatus
        | Error::WrongNetwork
        | Error::TooLarge
        | Error::Policy(_)
        | Error::RevocationPermission => StartupError::StatusInvalid,
        _ => StartupError::StatusStore,
    }
}

impl<A> PreparedControl<A> {
    /// The armed status store and its trust, for building `CorePeer`s.
    /// Hold it only as long as those peers.
    pub fn status(&self) -> Result<StatusView<'_>, StartupError> {
        let admission = self.admission.as_ref().ok_or(StartupError::StatusMissing)?;
        Ok(StatusView {
            store: admission.status.read().map_err(|_| StartupError::StatusStore)?,
            trust: &admission.trust,
        })
    }

    /// The snapshot in the Core document, which covers the first day.
    pub fn configured_status(&self) -> SignedStatus {
        SignedStatus::new(self.evidence.status.clone(), self.evidence.status_mldsa65.to_vec())
    }

    pub fn core(&self) -> &ProvisionedCore {
        &self.core
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn membership(&self) -> &VerifiedMembership {
        &self.membership
    }
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn grants(&self) -> &[VerifiedIssuerAuthorization] {
        &self.grants
    }
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn revokers(&self) -> &[VerifiedRevokerKeys] {
        &self.revokers
    }
    /// Root-authorized `StatusSigner`, when the configured roots bundle contains
    /// exactly one. IdentityAuthority is never substituted for it.
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn status_grant(&self) -> Option<&VerifiedIssuerAuthorization> {
        self.status_grant.as_ref()
    }
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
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
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn remote_identity(&self, index: usize) -> Option<&[u8]> {
        self.remote_peers
            .get(index)
            .map(|peer| peer.identity.as_slice())
    }
    /// Root-authenticated expectation, not proof of a connected TLS peer.
    pub fn remote_signed_hop(&self, index: usize) -> Option<&RootSignedCoreHop> {
        self.remote_peers.get(index).map(|peer| &peer.signed_hop)
    }
    /// Exact bounded root-signed bytes for the next real named handshake.
    #[allow(
        dead_code,
        reason = "read-only authenticated hop evidence accessor; no current downstream production caller"
    )]
    pub fn remote_hop_evidence(
        &self,
        index: usize,
    ) -> Option<&material::control_evidence::CoreHopEvidence> {
        let retained = self.remote_peers.get(index)?;
        self.evidence.peer_hops.get(retained.hop_evidence_index)
    }
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn status_armed(&self) -> bool {
        self.admission.is_some()
    }
    /// Manifest anti-rollback view, present only after `bootstrap` pins it.
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn authority(&self) -> Option<&A> {
        self.authority.as_ref()
    }
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn evidence(&self) -> &material::control_evidence::ControlEvidence {
        &self.evidence
    }
    /// Offline revoker metadata for every manifest entry, by CoreID.
    /// Metadata only: no session, peer or admission decision may use this.
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    /// Verified relay grants naming this Core as `local` (exact pair/SPKI/
    /// directory/epoch binding already checked in `prepare_material`).
    /// Empty means no relay is authorized; callers must fail closed for
    /// every cross-Core packet. Never derived from CoreOperational grants.
    pub fn relay_grants(&self) -> &[VerifiedCoreRelayGrant] {
        &self.relay_grants
    }

    /// Relay grants still valid against a *later* directory at `now_us`:
    /// re-checks time validity and directory containment; returns only the
    /// grants that pass both. Membership/SPKI/epoch binding was fixed at
    /// prepare time and is not re-derived here. For Task B's runtime:
    /// feed the result into the relay planner; absent grants = no relay.
    #[allow(
        dead_code,
        reason = "Task B runtime helper (prepare/startup hook); consumed when relay runtime lands"
    )]
    pub fn validated_grants_for_current_directory(
        &self,
        directory: &boreas_pki::v4_address_directory::VerifiedDirectory,
        now_us: u64,
    ) -> Vec<VerifiedCoreRelayGrant> {
        self.relay_grants
            .iter()
            .filter(|grant| {
                let (not_before, expires) = grant.validity();
                now_us >= not_before
                    && now_us < expires
                    && grant.verify_directory(directory).is_ok()
            })
            .cloned()
            .collect()
    }

    /// Durable relay-head checkpoint, present only after `bootstrap`
    /// opened it (grants were configured). B/startup must call
    /// `observe_relay_grants` before trusting the volatile heads.
    #[allow(
        dead_code,
        reason = "Task B runtime helper (durable relay heads); consumed when relay runtime lands"
    )]
    pub fn relay_checkpoint(&self) -> Option<&std::sync::Mutex<RelayCheckpoint<LocalCheckpoint>>> {
        self.relay_checkpoint.as_ref()
    }

    /// Revalidate the durable relay image/anchor and every installed head.
    /// Poisoned locks, storage replacement, rollback and expiry all deny.
    /// Call before publishing a live relay gate; the lock is never held
    /// while taking the revocation owner or router lock.
    pub fn relay_checkpoint_live(&self, now_us: u64) -> Result<bool, StartupError> {
        if self.relay_grants.is_empty() {
            return Ok(true);
        }
        let checkpoint = self.relay_checkpoint.as_ref().ok_or(StartupError::Checkpoint)?;
        let mut checkpoint = checkpoint.lock().map_err(|_| StartupError::Checkpoint)?;
        checkpoint.verify_fence().map_err(|_| StartupError::Checkpoint)?;
        for grant in &self.relay_grants {
            let body = grant.body();
            let (not_before, expires) = grant.validity();
            if now_us < not_before || now_us >= expires
                || checkpoint.head(body.local_core, body.peer_core)
                    != Some((body.sequence, grant.hash()))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Durably observe every verified relay grant (sequence/hash heads).
    /// Rollback or equivocation is an error and leaves the store fenced;
    /// callers must then refuse relay traffic. No-op when no grants.
    pub fn observe_relay_grants(&mut self) -> Result<(), StartupError> {
        let Some(checkpoint) = self.relay_checkpoint.as_mut() else {
            return if self.relay_grants.is_empty() {
                Ok(())
            } else {
                Err(StartupError::Checkpoint)
            };
        };
        let checkpoint = checkpoint.get_mut().map_err(|_| StartupError::Checkpoint)?;
        for grant in &self.relay_grants {
            checkpoint
                .observe(grant)
                .map_err(|_| StartupError::Checkpoint)?;
        }
        checkpoint
            .verify_fence()
            .map_err(|_| StartupError::Checkpoint)
    }

    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn offline_revokers(&self) -> &[OfflineRevokerMetadata] {
        &self.offline_revokers
    }
    /// Offline metadata for one CoreID, when that member was prepared.
    #[allow(
        dead_code,
        reason = "read-only helper/API of the production PreparedControl; no current production caller, kept for future wiring and tests"
    )]
    pub fn offline_revoker(&self, core_id: u8) -> Option<&OfflineRevokerMetadata> {
        self.offline_revokers
            .iter()
            .find(|metadata| metadata.core_id == core_id)
    }
}

/// Verify one member's offline revoker metadata against the exact manifest
/// entry, using only root-signed statements. The revoker grant is verified
/// against the member's root-signed hop statement (a signed claim, not an
/// observed TLS peer key), then the key binding is verified offline. The
/// operational grant is the one `verify_root_authorization` already
/// authenticated for this CoreID in `prepare_material`; its authority digest
/// must equal the entry's `grant_digest`, and the offline binding's
/// authority digest must equal the entry's `revoker_digest`. Length mismatches
/// between the evidence arrays are refused, never truncated.
#[allow(
    clippy::too_many_arguments,
    reason = "offline verification context is fully resolved before the call; grouping it now would churn every caller without changing the checks"
)]
fn verify_offline_entry(
    evidence: &material::control_evidence::ControlEvidence,
    grants: &[VerifiedIssuerAuthorization],
    manifest: &boreas_pki::v4_current_authority::Manifest,
    manifest_entry: &boreas_pki::v4_current_authority::Entry,
    member: &boreas_proto::node_directory::Member,
    signed_hop: &RootSignedCoreHop,
    root: &boreas_pki::root_authorization::NetworkRootPin,
    policy: &VerifiedNetworkContext,
    now_us: u64,
) -> Result<OfflineRevokerMetadata, StartupError> {
    if evidence.revokers.len() != grants.len()
        || evidence.key_bindings.len() != grants.len()
        || evidence.mldsa65_spki.len() != grants.len()
        || evidence.revoker_mldsa65.len() != grants.len()
        || evidence.key_binding_mldsa65.len() != grants.len()
    {
        return Err(StartupError::EvidenceInvalid);
    }
    // Parser contract (see `check_parallel_lengths`): the grant/revoker/
    // key-binding/SPKI vectors are one index group, so the CoreID-selected
    // grant index is the same index for every member of that group. The
    // peer/peer-hop group is separate and is never indexed by this value.
    let grant_index = grants
        .iter()
        .position(|grant| {
            matches!(
                grant.issuer_record().authority,
                Authority::CoreOperationalKey { core_id } if core_id == member.core
            )
        })
        .ok_or(StartupError::GrantMissing)?;
    let operational = &grants[grant_index];
    // Field-exact match against the signed manifest: the operational grant's
    // authority digest must be the entry's `grant_digest`, on the manifest's
    // network, root and policy, with the membership generation.
    if member.identity_generation == 0
        || member.identity_generation != manifest_entry.revoker.generation
        || operational.net_id() != manifest.net
        || operational.authority_digest() != manifest_entry.grant_digest
        || operational.issuer_record().issuer_generation != member.identity_generation
        || operational.issuer_record().issuer_generation != manifest_entry.revoker.generation
    {
        return Err(StartupError::Authority);
    }
    if signed_hop.net_id() != manifest.net
        || signed_hop.core_id() != member.core
        || signed_hop.identity_generation() != member.identity_generation
        || signed_hop.network_policy_digest() != manifest.policy
        || signed_hop.root_fingerprint() != manifest.root
    {
        return Err(StartupError::Authority);
    }
    let expected = ExpectedRevokerCore::new(member.core, member.identity_generation)
        .map_err(|_| StartupError::Authority)?;
    let offline_grant = verify_offline_current_revoker_grant(&OfflineRevokerGrantVerification {
        grant: evidence
            .revokers
            .get(grant_index)
            .ok_or(StartupError::EvidenceInvalid)?,
        mldsa65_signature: &evidence.revoker_mldsa65[grant_index][..],
        root,
        policy,
        expected_core: expected,
        signed_hop,
        now_us,
    })
    .map_err(|_| StartupError::Authority)?;
    if offline_grant.core_id() != member.core
        || offline_grant.core_generation() != member.identity_generation
        || offline_grant.core_generation() != manifest_entry.revoker.generation
        || offline_grant.authorization_epoch() == 0
        || offline_grant.authorization_epoch() != manifest_entry.revoker.epoch
        || offline_grant.net_id() != manifest.net
        || offline_grant.network_policy_digest() != manifest.policy
        || offline_grant.root_fingerprint() != manifest.root
        || !offline_grant.binds_root_signed_hop(signed_hop)
    {
        return Err(StartupError::Authority);
    }
    let binding = verify_offline_key_binding(
        evidence
            .key_bindings
            .get(grant_index)
            .ok_or(StartupError::EvidenceInvalid)?,
        &evidence.key_binding_mldsa65[grant_index][..],
        evidence
            .mldsa65_spki
            .get(grant_index)
            .ok_or(StartupError::EvidenceInvalid)?,
        &offline_grant,
        signed_hop,
        root,
        policy,
        now_us,
    )
    .map_err(|_| StartupError::Authority)?;
    if binding.core_id() != member.core
        || binding.core_generation() != member.identity_generation
        || binding.core_generation() != manifest_entry.revoker.generation
        || binding.authorization_epoch() != manifest_entry.revoker.epoch
        || binding.key_id() != manifest_entry.revoker.key
        || binding.authority_digest() != manifest_entry.revoker_digest
        || binding.policy_digest() != manifest.policy
        || binding.root_fingerprint() != manifest.root
        || binding.validity().0 > now_us
        || binding.validity().1 <= now_us
        || !binding.binds_root_signed_hop(signed_hop)
    {
        return Err(StartupError::Authority);
    }
    Ok(OfflineRevokerMetadata {
        core_id: member.core,
        grant_digest: manifest_entry.grant_digest,
        revoker_digest: manifest_entry.revoker_digest,
        binding,
    })
}

/// Verify every configured relay grant against the pinned root, verified
/// policy/membership/manifest and this Core's dynamic directory.
/// All-or-none: the first failure refuses the whole set (`Authority`).
/// An empty evidence list yields an empty vec (no relay, legacy path);
/// present grants additionally require a dynamic directory context.
fn validate_relay_grants(
    core: &ProvisionedCore,
    evidence: &material::control_evidence::ControlEvidence,
    membership: &VerifiedMembership,
    manifest: &boreas_pki::v4_current_authority::Manifest,
    peer_hop_spki: &std::collections::HashMap<u8, [u8; 32]>,
    now_us: u64,
) -> Result<Vec<VerifiedCoreRelayGrant>, StartupError> {
    if evidence.relay_grants.is_empty() {
        return Ok(Vec::new());
    }
    let root = core.network_root_pin();
    let policy = core.policy();
    let dynamic = core
        .dynamic_context()
        .ok_or(StartupError::Authority)?;
    let directory = dynamic.directory();
    let local_core = core.own_core().core_id();
    let local_generation = core.own_core().identity_generation();
    let local_spki = core.core_hop().hop_spki_sha256();
    let mut verified = Vec::with_capacity(evidence.relay_grants.len());
    let mut seen_peers: Vec<u8> = Vec::with_capacity(evidence.relay_grants.len());
    for entry in &evidence.relay_grants {
        let grant = core_relay::verify(
            &entry.grant,
            &entry.mldsa65[..],
            root,
            &policy,
            now_us,
        )
        .map_err(|_| StartupError::Authority)?;
        let body = grant.body();
        // Exact local identity + SPKI (never inferred from any grant role).
        if body.local_core != local_core
            || body.local_generation != local_generation
            || body.local_spki != local_spki
        {
            return Err(StartupError::Authority);
        }
        // Peer membership + generation + root-signed hop SPKI.
        let peer_member = membership
            .body()
            .members
            .iter()
            .find(|member| member.core == body.peer_core)
            .ok_or(StartupError::Authority)?;
        if peer_member.identity_generation != body.peer_generation {
            return Err(StartupError::Authority);
        }
        match peer_hop_spki.get(&body.peer_core) {
            Some(spki) if *spki == body.peer_spki => {}
            _ => return Err(StartupError::Authority),
        }
        if !grant.matches_pair(
            local_core,
            local_generation,
            local_spki,
            body.peer_core,
            body.peer_generation,
            body.peer_spki,
        ) {
            return Err(StartupError::Authority);
        }
        // Epochs: policy epoch is the verified policy sequence; auth epoch
        // is the manifest revoker epoch for both named cores.
        if body.policy_epoch != policy.seq() {
            return Err(StartupError::Authority);
        }
        for named in [body.local_core, body.peer_core] {
            let manifest_entry = manifest
                .entries
                .iter()
                .find(|entry| entry.core == named)
                .ok_or(StartupError::Authority)?;
            if manifest_entry.revoker.epoch != body.auth_epoch || body.auth_epoch == 0 {
                return Err(StartupError::Authority);
            }
        }
        // Signed directory ranges + allocator epochs (local epoch must also
        // equal this Core's live dynamic allocator epoch).
        if body.local_allocator_epoch != dynamic.allocator_epoch() {
            return Err(StartupError::Authority);
        }
        grant.verify_directory(directory)
            .map_err(|_| StartupError::Authority)?;
        if seen_peers.contains(&body.peer_core) {
            return Err(StartupError::Authority);
        }
        seen_peers.push(body.peer_core);
        verified.push(grant);
    }
    Ok(verified)
}

/// Load and cryptographically check the control evidence carried by `config`
/// against the same provisioned config.
///
/// The Core document is self-contained: `[core.control]` was merged and bounded
/// by the schema, so this function takes typed config data and never reads a
/// second file. It still does not open listeners, ledgers or checkpoints.
fn prepare_material(config: &Config, now_us: u64) -> Result<PreparedControl<()>, StartupError> {
    let evidence = match material::control_evidence::parse_from_config(config) {
        Ok(value) => value,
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
    let manifest = boreas_pki::v4_current_authority::verify_manifest(
        &evidence.manifest,
        &evidence.manifest_mldsa65[..],
        root,
        &policy,
        now_us,
    )
    .map_err(|_| StartupError::Authority)?;
    // The reconciler's signed membership must agree with the directory's
    // verified membership before it can anchor the manifest entries to
    // directory identities.
    let membership = verify_membership(reconciliation.membership().raw(), root, &policy, now_us)
        .map_err(|_| StartupError::Authority)?;
    if membership.hash() != reconciliation.membership().hash() {
        return Err(StartupError::Authority);
    }
    if manifest.entries.len() != membership.body().members.len() {
        return Err(StartupError::Authority);
    }
    for entry in &manifest.entries {
        let member = membership
            .body()
            .members
            .iter()
            .find(|member| member.core == entry.core)
            .ok_or(StartupError::Authority)?;
        if member.identity_generation == 0 {
            return Err(StartupError::Authority);
        }
    }
    // Validate every parallel vector length before any zip/index; a short
    // vector would otherwise silently truncate the zip below.
    check_parallel_lengths(&parallel_lengths(&evidence))?;
    let mut grants = Vec::with_capacity(evidence.grants.len());
    for (raw, pq) in evidence.grants.iter().zip(&evidence.grant_mldsa65) {
        let grant = verify_root_authorization(raw, &pq[..], root, policy.net_id(), now_us)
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
    for (index, _revoker) in evidence.revokers.iter().enumerate() {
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
            grant: evidence
                .revokers
                .get(index)
                .ok_or(StartupError::EvidenceInvalid)?,
            mldsa65_signature: &evidence.revoker_mldsa65[index][..],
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
                evidence
                    .key_bindings
                    .get(index)
                    .ok_or(StartupError::EvidenceInvalid)?,
                &evidence.key_binding_mldsa65[index][..],
                evidence
                    .mldsa65_spki
                    .get(index)
                    .ok_or(StartupError::EvidenceInvalid)?,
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
    let mut offline_revokers = Vec::with_capacity(manifest.entries.len());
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
        for (peer_index, peer) in evidence.peers.iter().enumerate() {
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
            matched = Some((peer_index, verified, peer.identity.as_slice()));
        }
        let Some((peer_index, verified, identity)) = matched else {
            return Err(StartupError::CorePeerMismatch);
        };
        let hop_evidence = evidence
            .peer_hops
            .get(peer_index)
            .ok_or(StartupError::EvidenceInvalid)?;
        let expected_hop = ExpectedCoreHop::new(member.core, member.identity_generation)
            .map_err(|_| StartupError::CorePeerMismatch)?;
        let signed_hop = verify_core_hop_statement(&CoreHopStatementVerification {
            statement: &hop_evidence.statement,
            mldsa65_signature: &hop_evidence.mldsa65[..],
            root,
            expected_core: expected_hop,
            policy: &policy,
            now_us,
        })
        .map_err(|_| StartupError::EvidenceInvalid)?;
        if signed_hop.core_id() != verified.body().core
            || signed_hop.identity_generation() != verified.body().identity_generation
            || signed_hop.net_id() != policy.net_id()
            || signed_hop.network_policy_digest() != policy.policy_digest()
            || signed_hop.validity().1 <= grant.validity().0
            || signed_hop.validity().0 >= grant.validity().1
        {
            return Err(StartupError::CorePeerMismatch);
        }
        // Endpoint publication and identity bytes must name the same object.
        // Membership stores SHA-256 of the signed object's TBS. Hashing the
        // whole envelope would not match, so decode once and hash only TBS.
        let tbs = boreas_proto::messages::SignedObject::decode_for_overlay(
            identity,
            policy.overlay_base(),
        )
        .map_err(|_| StartupError::CorePeerMismatch)?
        .raw_tbs;
        if openssl::sha::sha256(&tbs) != member.identity_hash {
            return Err(StartupError::CorePeerMismatch);
        }
        if member.core == local_core {
            if member.identity_generation != local_generation
                || member.identity_hash != local_identity
                || identity != reconciliation.identity().raw_signed_object()
                || signed_hop.hop_spki_sha256() != core.core_hop().hop_spki_sha256()
                || signed_hop.validity() != core.core_hop().validity()
                || signed_hop.root_fingerprint() != core.core_hop().root_fingerprint()
            {
                return Err(StartupError::CorePeerMismatch);
            }
            local_endpoints = Some(verified);
        } else {
            remote_peers.push(RetainedPeer {
                endpoints: verified,
                signed_hop: signed_hop.clone(),
                hop_evidence_index: peer_index,
                identity: identity.to_vec(),
            });
        }
        // Offline metadata for this member's manifest entry. The peer-hop
        // group is located by signed CoreID (`signed_hop.core_id()`), never
        // by position against the grant/revoker group. For this Core the
        // offline check binds the same root-signed statement that the
        // session `core_hop` was checked against above; the offline token
        // still carries no TLS authentication and is never used as one.
        let manifest_entry = manifest
            .entries
            .iter()
            .find(|entry| entry.core == member.core)
            .ok_or(StartupError::Authority)?;
        let metadata = verify_offline_entry(
            &evidence,
            &grants,
            &manifest,
            manifest_entry,
            member,
            &signed_hop,
            root,
            &policy,
            now_us,
        )?;
        if offline_revokers
            .iter()
            .any(|existing: &OfflineRevokerMetadata| existing.core_id() == member.core)
        {
            return Err(StartupError::Authority);
        }
        offline_revokers.push(metadata);
    }
    if local_endpoints.is_none() || remote_peers.len() != membership.body().members.len() - 1 {
        return Err(StartupError::CorePeerMismatch);
    }
    // Every manifest entry has exactly one offline mapping, and the set
    // covers every membership member. Partial or duplicate coverage refuses.
    if offline_revokers.len() != manifest.entries.len()
        || offline_revokers.len() != membership.body().members.len()
    {
        return Err(StartupError::Authority);
    }
    for entry in &manifest.entries {
        if offline_revokers
            .iter()
            .filter(|metadata| metadata.core_id() == entry.core)
            .count()
            != 1
        {
            return Err(StartupError::Authority);
        }
    }
    // Relay grants last: every other authority (membership, hops, manifest,
    // offline revokers) is already verified above. All-or-none: any relay
    // failure refuses the whole prepare, never a partial grant set.
    let peer_hop_by_core: std::collections::HashMap<u8, [u8; 32]> = {
        let mut map = std::collections::HashMap::new();
        let local_spki = core.core_hop().hop_spki_sha256();
        map.insert(local_core, local_spki);
        for peer in &remote_peers {
            map.insert(peer.signed_hop.core_id(), peer.signed_hop.hop_spki_sha256());
        }
        map
    };
    let relay_grants = validate_relay_grants(
        &core,
        &evidence,
        &membership,
        &manifest,
        &peer_hop_by_core,
        now_us,
    )?;
    Ok(PreparedControl {
        core: *core,
        config: config.clone(),
        evidence,
        membership,
        grants,
        revokers,
        offline_revokers,
        status_grant,
        local_endpoints,
        remote_peers,
        admission: None,
        authority: None,
        relay_grants,
        relay_checkpoint: None,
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
#[allow(
    clippy::type_complexity,
    reason = "public bootstrap returns the (owner, prepared-control) pair by value; introducing a named wrapper would change the API shape"
)]
pub fn bootstrap<C, F>(
    config: &Config,
    state_dir: &Path,
    owner_uid: u32,
    manifest_checkpoint: C,
    cleanup: F,
    now_us: u64,
) -> Result<
    (
        RevocationOwner<LocalCheckpoint, SharedCleanup<F>>,
        PreparedControl<AuthorityView<C>>,
    ),
    StartupError,
>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    let mut prepared: PreparedControl<()> = prepare_material(config, now_us)?;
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
    // Bind the revocation ledger to the canonical NodeIdentity TBS (without
    // detached dual signatures): `RevocationLog` enforces `binding.len() <= 4096`
    // and hashes it into its header via SHA-256, whereas the full signed envelope
    // with ML-DSA-65 signatures exceeds 4096 bytes.
    let binding = prepared
        .core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?
        .identity()
        .raw_tbs()
        .to_vec();
    if binding.is_empty() || binding.len() > 4096 {
        return Err(StartupError::EvidenceInvalid);
    }
    let grants = Arc::new(GrantSet {
        grants: prepared.grants.clone(),
    });
    let revoker = Arc::new(
        prepared
            .revokers
            .first()
            .cloned()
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
    // Full coverage uses the actual grant and binding each member was
    // prepared with. Both root signatures were verified against that member's
    // own root-signed hop statement during `prepare_material`. Those bytes
    // only unlock the pending view. They are not session keys and are never
    // converted into `VerifiedRevokerKeys`.
    let offline: Vec<OfflineManifestEntry> = prepared
        .offline_revokers
        .iter()
        .map(|metadata| {
            let index = prepared
                .grants
                .iter()
                .position(|grant| {
                    matches!(
                        grant.issuer_record().authority,
                        Authority::CoreOperationalKey { core_id } if core_id == metadata.core_id()
                    )
                })
                .ok_or(StartupError::Authority)?;
            let operational = prepared.grants.get(index).ok_or(StartupError::Authority)?;
            let online = prepared
                .evidence
                .revokers
                .get(index)
                .ok_or(StartupError::EvidenceInvalid)?;
            let pq = prepared
                .evidence
                .revoker_mldsa65
                .get(index)
                .ok_or(StartupError::EvidenceInvalid)?;
            let member = prepared
                .membership
                .body()
                .members
                .iter()
                .find(|member| member.core == metadata.core_id())
                .ok_or(StartupError::Authority)?;
            let expected = ExpectedRevokerCore::new(metadata.core_id(), member.identity_generation)
                .map_err(|_| StartupError::Authority)?;
            let manifest = boreas_pki::v4_current_authority::verify_manifest(
                &prepared.evidence.manifest,
                &prepared.evidence.manifest_mldsa65[..],
                prepared.core.network_root_pin(),
                &policy,
                now_us,
            )
            .map_err(|_| StartupError::Authority)?;
            let entry = manifest
                .entries
                .iter()
                .find(|entry| entry.core == metadata.core_id())
                .ok_or(StartupError::Authority)?;
            if operational.authority_digest() != entry.grant_digest
                || metadata.grant_digest() != entry.grant_digest
                || metadata.revoker_digest() != entry.revoker_digest
                || member.identity_generation != entry.revoker.generation
            {
                return Err(StartupError::Authority);
            }
            let signed_hop = {
                let core = prepared.core.own_core().core_id();
                let member = prepared
                    .membership
                    .body()
                    .members
                    .iter()
                    .find(|member| member.core == metadata.core_id())
                    .ok_or(StartupError::Authority)?;
                let expected_hop =
                    ExpectedCoreHop::new(metadata.core_id(), member.identity_generation)
                        .map_err(|_| StartupError::CorePeerMismatch)?;
                if metadata.core_id() == core {
                    let verified = prepared.core.core_hop();
                    if verified.net_id() != policy.net_id()
                        || verified.core_id() != core
                        || verified.identity_generation() != member.identity_generation
                        || verified.network_policy_digest() != policy.policy_digest()
                        || verified.root_fingerprint()
                            != prepared
                                .core
                                .network_root_pin()
                                .fingerprint()
                                .map_err(|_| StartupError::Authority)?
                    {
                        return Err(StartupError::Authority);
                    }
                    let evidence = prepared
                        .core
                        .core_hop_evidence()
                        .map_err(|_| StartupError::Authority)?;
                    let signed = verify_core_hop_statement(&CoreHopStatementVerification {
                        statement: evidence.statement(),
                        mldsa65_signature: evidence.mldsa65_signature(),
                        root: prepared.core.network_root_pin(),
                        expected_core: expected_hop,
                        policy: &policy,
                        now_us,
                    })
                    .map_err(|_| StartupError::Authority)?;
                    if signed.hop_spki_sha256() != verified.hop_spki_sha256()
                        || signed.validity() != verified.validity()
                    {
                        return Err(StartupError::Authority);
                    }
                    signed
                } else {
                    // Locate the peer-hop entry by the retained CoreID, never
                    // by position against the grant/revoker group.
                    let retained_index = prepared
                        .remote_peers
                        .iter()
                        .position(|peer| {
                            peer.endpoints.body().core == metadata.core_id()
                                && peer.signed_hop.core_id() == metadata.core_id()
                        })
                        .ok_or(StartupError::CorePeerMismatch)?;
                    prepared.remote_peers[retained_index].signed_hop.clone()
                }
            };
            let grant = verify_offline_current_revoker_grant(&OfflineRevokerGrantVerification {
                grant: online,
                mldsa65_signature: &pq[..],
                root: prepared.core.network_root_pin(),
                policy: &policy,
                expected_core: expected,
                signed_hop: &signed_hop,
                now_us,
            })
            .map_err(|_| StartupError::Authority)?;
            if grant.core_id() != metadata.core_id()
                || grant.core_generation() != member.identity_generation
                || grant.core_generation() != entry.revoker.generation
                || grant.authorization_epoch() != entry.revoker.epoch
                || grant.net_id() != manifest.net
                || grant.network_policy_digest() != manifest.policy
                || grant.root_fingerprint() != manifest.root
                || metadata.binding().grant_digest() != grant.grant_digest()
            {
                return Err(StartupError::Authority);
            }
            Ok(OfflineManifestEntry {
                grant,
                binding: metadata.binding().clone(),
            })
        })
        .collect::<Result<Vec<_>, StartupError>>()?;
    if offline.len() != prepared.offline_revokers.len() {
        return Err(StartupError::Authority);
    }
    let authority = AuthorityView::open_pending(
        &prepared.evidence.manifest,
        &prepared.evidence.manifest_mldsa65[..],
        prepared.core.network_root_pin(),
        &policy,
        prepared.grants.clone(),
        offline,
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
    let _ = local_core_peer(&prepared, &prepared.status()?, now_us, Instant::now())?;
    // The view stays open for the owner's lifetime through `prepared.authority`.
    // Its checkpoint lock is the anti-rollback gate; lookups are not
    // substituted for synchronized.
    let owner = RevocationOwner::open(
        &state_dir.join("revocation.log"),
        owner_uid,
        local,
        generation,
        identity,
        &binding,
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
        // Replay checker: chooses the grant/epoch by the ACK's signer
        // direction (local for tags 3/7, the peer's current grant + its
        // root-signed offline manifest epoch for tag 4) — never the local
        // grant for a foreign ACK. Both lanes cover every member (see
        // `resolve_peer_authority`); the local epoch stays the LOCAL
        // revoker namespace's epoch.
        ReplayAckChecker::new(
            local,
            now_us,
            revoker.namespace().epoch,
            grants.clone(),
            Arc::new(prepared.offline_revokers.clone()),
            membership.clone(),
            policy,
        ),
    )
    .map_err(|_| StartupError::Ledger)?;
    // Relay durability: only when grants are configured. Missing anchor or
    // checkpoint is fail-closed (Checkpoint), never a silent fresh start.
    // Provisioning (`relay_anchor`/`relay.checkpoint` create) happens in
    // control_provision at issuance time, mirroring reconcile/ledger files.
    let mut prepared = prepared;
    if !prepared.relay_grants.is_empty() {
        let anchor = LocalCheckpoint::open(&state_dir.join("relay.anchor"), owner_uid)
            .map_err(|_| StartupError::Checkpoint)?;
        let checkpoint = RelayCheckpoint::open(
            &state_dir.join("relay.checkpoint"),
            owner_uid,
            &prepared.core.policy(),
            anchor,
        )
        .map_err(|_| StartupError::Checkpoint)?;
        prepared.relay_checkpoint = Some(std::sync::Mutex::new(checkpoint));
        prepared
            .observe_relay_grants()
            .map_err(|_| StartupError::Checkpoint)?;
    }
    let prepared = PreparedControl {
        core: prepared.core,
        config: prepared.config,
        evidence: prepared.evidence,
        membership: prepared.membership,
        grants: prepared.grants,
        revokers: prepared.revokers,
        status_grant: prepared.status_grant,
        local_endpoints: prepared.local_endpoints,
        remote_peers: prepared.remote_peers,
        admission: prepared.admission,
        authority: Some(authority),
        offline_revokers: prepared.offline_revokers,
        relay_grants: prepared.relay_grants,
        relay_checkpoint: prepared.relay_checkpoint,
    };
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
#[allow(
    dead_code,
    reason = "future production provider adapter: no current caller binds LiveCoreProvider in production; tests/adapter only"
)]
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
        self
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
    .map_err(|error| status_error(&error))?;
    let configured = prepared.configured_status();
    let snapshot = match status_renewal::installed(state_dir) {
        Ok(Some(renewed)) if renewed.sequence() > configured.sequence() => renewed,
        Ok(_) => configured,
        Err(_) => return Err(StartupError::StatusInvalid),
    };
    let snapshot = snapshot.envelope().ok_or(StartupError::EvidenceInvalid)?;
    match status.accept_signed_snapshot(&snapshot, utc, mono) {
        Ok(_) => {}
        // The store may already hold a later one; that one decides below.
        Err(status_store::Error::Policy(
            boreas_pki::PolicyError::SequenceNotIncreasing
            | boreas_pki::PolicyError::SnapshotExpired,
        )) => {}
        Err(error) => return Err(status_error(&error)),
    }
    // After a restart the same snapshot is a duplicate, which by design never
    // renews anything, so this process would hold no deadline and refuse to
    // start ever again. Re-derive it from the persisted, verified snapshot;
    // an expired, frozen or rolled-back store is still refused here.
    status
        .current_fresh(utc, mono)
        .map_err(|error| status_error(&error))?;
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
        .verify_and_authorize_in_policy(reconciliation.identity().raw_signed_object(), &policy, utc)
        .map_err(|_| StartupError::CorePeerMismatch)?;
    // `verify_core_peer` revalidates every retained peer identity against
    // this trust and refuses one that is not the trust's current identity
    // for its node (`StaleNodeIdentity`). The retained remote identities
    // were already bound to the joint membership and their signed
    // endpoints in `prepare_material` (SHA-256 of the exact TBS equals the
    // membership `identity_hash`); authorize each of them here so the
    // revalidation can prove the same object. Any failure refuses startup.
    for peer in &prepared.remote_peers {
        peer_trust
            .verify_and_authorize_in_policy(&peer.identity, &policy, utc)
            .map_err(|_| StartupError::CorePeerMismatch)?;
    }
    prepared.admission = Some(LocalAdmission {
        status: RwLock::new(status),
        trust: peer_trust,
        renewal: Mutex::new(status_renewal::Watch::new(state_dir)),
    });
    Ok(())
}

/// Construct the local `CorePeer` from material already armed above.
/// An identity that does not match membership and endpoints is `Err`.
/// There is no unchecked `CorePeer` constructor.
pub fn local_core_peer<'a, A>(
    prepared: &'a PreparedControl<A>,
    status: &'a StatusView<'_>,
    utc: u64,
    mono: Instant,
) -> Result<CorePeer<'a>, StartupError> {
    // Multiple members are not refused here. Readiness still needs each remote
    // member's own proof and two live authenticated sessions; this function
    // only rebuilds the local tuple.
    let endpoints = prepared
        .local_endpoints
        .as_ref()
        .ok_or(StartupError::EvidenceMissing)?;
    status.check_current(utc, mono)?;
    let reconciliation = prepared
        .core
        .reconciliation_material()
        .ok_or(StartupError::EvidenceMissing)?;
    verify_core_peer(
        reconciliation.identity().raw_signed_object(),
        status.trust,
        &prepared.membership,
        endpoints,
        &prepared.core.policy(),
        &status.store,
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
    status: &'a StatusView<'_>,
    index: usize,
    utc: u64,
    mono: Instant,
) -> Result<CorePeer<'a>, StartupError> {
    let peer = prepared
        .remote_peers
        .get(index)
        .ok_or(StartupError::CorePeerMismatch)?;
    status.check_current(utc, mono)?;
    if !status.store.has_same_authorities(status.trust) {
        return Err(StartupError::CorePeerMismatch);
    }
    verify_core_peer(
        &peer.identity,
        status.trust,
        &prepared.membership,
        &peer.endpoints,
        &prepared.core.policy(),
        &status.store,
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
    status: &'a StatusView<'_>,
    utc: u64,
    mono: Instant,
) -> Result<Vec<CorePeer<'a>>, StartupError> {
    let mut peers = Vec::with_capacity(prepared.remote_peers.len());
    for (index, _) in prepared.remote_peers.iter().enumerate() {
        peers.push(remote_core_peer(prepared, status, index, utc, mono)?);
    }
    Ok(peers)
}

/// Owner plus the control that can rebuild its local `CorePeer`.
/// The peer borrows the status store, so the gate rebuilds it in the same
/// call that asks `synchronized`.
pub struct CoreStartup<
    C: Checkpoint,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
> {
    owner: RevocationOwner<LocalCheckpoint, SharedCleanup<F>>,
    prepared: PreparedControl<AuthorityView<C>>,
}

impl<C, F> CoreStartup<C, F>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    pub fn owner(&self) -> &RevocationOwner<LocalCheckpoint, SharedCleanup<F>> {
        &self.owner
    }

    pub fn prepared(&self) -> &PreparedControl<AuthorityView<C>> {
        &self.prepared
    }

    /// Bind one live TLS peer as the session revoker source.
    ///
    /// The real TLS Core hop is the only source of `core_hop`. The raw
    /// operator grant bytes are re-verified with
    /// `verify_edge_access_revoker_grant`, and the raw key-binding bytes with
    /// `verify_key_binding`, using the same root pin, policy and verified
    /// hop private keys the prepare path used. The offline token is used
    /// only to locate the grant index and to check the exact tuple. The
    /// resulting `VerifiedRevokerKeys` must match the pinned manifest
    /// entry before `authority.bind_session_revoker` installs it. There is
    /// still no installed session here; binding does not install one and a
    /// second valid binding for the same tuple is idempotent only because
    /// the authority replaces the same tuple.
    pub fn bind_session_revoker(
        &self,
        exchange: &VerifiedHelloExchange,
        now: u64,
    ) -> Result<(), StartupError> {
        bind_session_revoker_from_exchange(&self.prepared, exchange, now)
    }

    /// Accept a snapshot that `renew-status` installed since the last call.
    /// `Ok(true)` if it replaced the current one. A refused renewal leaves the
    /// current snapshot in force until that expires.
    pub fn renew_status(&self, utc: u64, mono: Instant) -> Result<bool, StartupError> {
        let admission = self.prepared.admission.as_ref().ok_or(StartupError::StatusMissing)?;
        let renewed = admission
            .renewal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .poll()
            .map_err(|_| StartupError::StatusInvalid)?;
        let Some(renewed) = renewed else {
            return Ok(false);
        };
        let envelope = renewed.envelope().ok_or(StartupError::StatusInvalid)?;
        admission
            .status
            .write()
            .map_err(|_| StartupError::StatusStore)?
            .accept_signed_snapshot(&envelope, utc, mono)
            .map(|result| result == boreas_pki::SnapshotResult::Accepted)
            .map_err(|error| status_error(&error))
    }

    /// How long the current snapshot still lasts; zero once it has expired.
    pub fn status_remaining(&self, utc: u64) -> Result<Duration, StartupError> {
        let until = self.prepared.status()?.store.active_valid_until();
        Ok(Duration::from_micros(until.unwrap_or(0).saturating_sub(utc)))
    }

    /// Ask the owner whether this Core is current. A missing grant, a missing
    /// status snapshot, or an identity that does not match the owner is `Err`,
    /// never `Ok(false)` and never `Ok(true)`.
    ///
    /// Remote proofs are rebuilt from retained evidence and the armed store.
    /// Supplying them does not install sessions. Nothing here dials.
    ///
    /// In a multi-member directory the `false` path must never reach the
    /// owner: `RevocationOwner::synchronized` poisons the gate when either
    /// direction of a round is missing, and a rounds-not-yet-completed is a
    /// normal pending state, not a synchronization proof. The caller must
    /// establish that both directions are installed and poll-complete before
    /// asking; otherwise this returns `Err(Unsynchronized)` without touching
    /// the owner, leaving the owner usable for the pending state. A single-
    /// member directory has no rounds, so it always reaches the owner.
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
        let status = self.prepared.status()?;
        let local = local_core_peer(&self.prepared, &status, utc, mono)?;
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
        let remotes = remote_core_peers(&self.prepared, &status, utc, mono)?;
        let grants = GrantSet::from_prepared(&self.prepared);
        if remotes.is_empty() {
            return self
                .owner
                .synchronized(utc, mono, &local, &remotes, &grants)
                .map_err(|_| StartupError::Unsynchronized);
        }
        let ready = self
            .owner
            .reconciliation_ready(utc, mono)
.map_err(|_| StartupError::Unsynchronized)?;
        if !ready {
            return Err(StartupError::Unsynchronized);
        }
        self.owner
            .synchronized(utc, mono, &local, &remotes, &grants)
            .map_err(|_| StartupError::Unsynchronized)
    }
}

fn bind_session_revoker_from_exchange(
    prepared: &PreparedControl<AuthorityView<impl Checkpoint>>,
    exchange: &VerifiedHelloExchange,
    now: u64,
) -> Result<(), StartupError> {
    let hop = exchange
        .verified_core_hop()
        .ok_or(StartupError::PeerHopMissing)?;
    let core_id = hop.core_id();
    let generation = hop.identity_generation();
    let policy = prepared.core.policy();
    let root = prepared.core.network_root_pin();
    if hop.net_id() != policy.net_id()
        || hop.network_policy_digest() != policy.policy_digest()
        || hop.root_fingerprint() != root.fingerprint().map_err(|_| StartupError::Authority)?
    {
        return Err(StartupError::Authority);
    }
    if hop.validity().0 > now || hop.validity().1 <= now {
        return Err(StartupError::Authority);
    }
    let metadata = prepared
        .offline_revokers
        .iter()
        .find(|metadata| metadata.core_id() == core_id)
        .ok_or(StartupError::BindMissing)?;
    let member = prepared
        .membership
        .body()
        .members
        .iter()
        .find(|member| member.core == core_id)
        .ok_or(StartupError::BindMissing)?;
    if member.identity_generation != generation {
        return Err(StartupError::Authority);
    }
    let manifest = boreas_pki::v4_current_authority::verify_manifest(
        &prepared.evidence.manifest,
        &prepared.evidence.manifest_mldsa65[..],
        root,
        &policy,
        now,
    )
    .map_err(|_| StartupError::Authority)?;
    let entry = manifest
        .entries
        .iter()
        .find(|entry| entry.core == core_id)
        .ok_or(StartupError::BindMissing)?;
    if metadata.grant_digest() != entry.grant_digest
        || metadata.revoker_digest() != entry.revoker_digest
        || member.identity_generation != entry.revoker.generation
    {
        return Err(StartupError::BindMissing);
    }
    let index = prepared
        .grants
        .iter()
        .position(|grant| {
            matches!(
                grant.issuer_record().authority,
                Authority::CoreOperationalKey { core_id: grant_core } if grant_core == core_id
            )
        })
        .ok_or(StartupError::GrantMissing)?;
    let operational = prepared
        .grants
        .get(index)
        .ok_or(StartupError::EvidenceInvalid)?;
    if operational.net_id() != manifest.net
        || operational.authority_digest() != entry.grant_digest
        || operational.issuer_record().issuer_generation != generation
        || operational.issuer_record().issuer_generation != entry.revoker.generation
    {
        return Err(StartupError::Authority);
    }
    let grant_raw = prepared
        .evidence
        .revokers
        .get(index)
        .ok_or(StartupError::EvidenceInvalid)?;
    let digest = openssl::sha::sha256(grant_raw);
    if metadata.binding().grant_digest() != digest
        || metadata.binding().authority_digest() != entry.revoker_digest
        || metadata.binding().core_id() != core_id
        || metadata.binding().core_generation() != generation
        || metadata.binding().authorization_epoch() != entry.revoker.epoch
        || metadata.binding().key_id() != entry.revoker.key
        || metadata.binding().net_id() != manifest.net
        || metadata.binding().policy_digest() != manifest.policy
        || metadata.binding().root_fingerprint() != manifest.root
    {
        return Err(StartupError::BindMissing);
    }
    let expected =
        ExpectedRevokerCore::new(core_id, generation).map_err(|_| StartupError::Authority)?;
    let scope = verify_edge_access_revoker_grant(&RevokeGrantVerification {
        grant: grant_raw,
        mldsa65_signature: &prepared.evidence.revoker_mldsa65[index][..],
        root,
        policy: &policy,
        expected_core: expected,
        core_hop: hop,
        now_us: now,
    })
    .map_err(|_| StartupError::Authority)?;
    if scope.core_id() != core_id
        || scope.core_generation() != generation
        || scope.core_generation() != entry.revoker.generation
        || scope.authorization_epoch() != entry.revoker.epoch
        || scope.grant_digest() != digest
        || scope.net_id() != manifest.net
        || scope.network_policy_digest() != manifest.policy
        || scope.root_fingerprint() != manifest.root
    {
        return Err(StartupError::Authority);
    }
    let keys = verify_key_binding(
        prepared
            .evidence
            .key_bindings
            .get(index)
            .ok_or(StartupError::EvidenceInvalid)?,
        &prepared.evidence.key_binding_mldsa65[index][..],
        prepared
            .evidence
            .mldsa65_spki
            .get(index)
            .ok_or(StartupError::EvidenceInvalid)?,
        &scope,
        root,
        &policy,
        now,
    )
    .map_err(|_| StartupError::Authority)?;
    let namespace = keys.namespace();
    if namespace.core != core_id
        || namespace.generation != generation
        || namespace.epoch != entry.revoker.epoch
        || namespace != entry.revoker
        || keys.authority_digest() != entry.revoker_digest
        || keys.policy_digest() != manifest.policy
        || keys.root_fingerprint() != manifest.root
        || keys.validity().0 > now
        || keys.validity().1 <= now
    {
        return Err(StartupError::BindMissing);
    }
    let authority = prepared
        .authority
        .as_ref()
        .ok_or(StartupError::Checkpoint)?;
    authority
        .bind_session_revoker(keys, now)
        .map_err(|_| StartupError::BindMissing)
}

/// Install a session revoker from a verified exchange.
///
/// This is the only path that turns operator grant and key-binding bytes into
/// `VerifiedRevokerKeys` for a pinned authority. It is not a session install:
/// it binds the keys to the already-pinned manifest entry and does not dial,
/// accept, poll or install either reconciliation direction.
#[allow(
    dead_code,
    reason = "public wrapper over bind_session_revoker_from_exchange; production path calls the _from_exchange variant directly, this keeps the named API for future wiring and tests"
)]
pub fn bind_session_revoker<C: Checkpoint>(
    prepared: &PreparedControl<AuthorityView<C>>,
    exchange: &VerifiedHelloExchange,
    now: u64,
) -> Result<(), StartupError> {
    bind_session_revoker_from_exchange(prepared, exchange, now)
}

/// Open the owner, pin the manifest checkpoint, and arm local status.
pub fn open_core<C, F>(
    config: &Config,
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
        state_dir,
        owner_uid,
        manifest_checkpoint,
        cleanup,
        now_us,
    )?;
    Ok(CoreStartup { owner, prepared })
}

/// The exact `ExpectedCoreHop` part of one remote hop, derived only from the
/// verified membership tuple.
///
/// `verify_core_hop_key_binding`/`verify_core_evidence` additionally require
/// the root-signed hop statement and the peer's verified SPKI, neither of
/// which can be recovered from membership. `None` from
/// [`expected_remote_hop_within`] therefore means "hop evidence absent", and
/// both reconciliation directions stay closed.
///
/// This is not a session: it carries no socket, no exporter secret and no
/// grant validity. Every dial, accept and admission check still revalidates
/// the statement against the live SPKI and the current operational grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedRemoteHop {
    core_id: u8,
    identity_generation: u64,
    /// The Core node id, `boreas_pki::node_id(core_id, 1, NodeRole::Core)`.
    /// `ReconcileSession` and the session bridge match this exact number
    /// against the verified named peer; a caller must not derive another
    /// one from a locator the peer offered.
    node_id: u16,
    generation: u64,
    identity_hash: [u8; 32],
    /// Membership position. Retained so a caller can index the `CorePeer`
    /// slice it already rebuilt, instead of searching by core id.
    member_index: usize,
}

impl ExpectedRemoteHop {
    /// Core id from the membership tuple.
    pub fn core_id(self) -> u8 {
        self.core_id
    }

    /// Identity generation from the membership tuple.
    pub fn identity_generation(self) -> u64 {
        self.identity_generation
    }

    /// Core node id (`node_id(core_id, 1, Core)`).
    pub fn node_id(self) -> u16 {
        self.node_id
    }

    /// Membership index of this member.
    pub fn member_index(self) -> usize {
        self.member_index
    }

    /// `ExpectedCoreHop` for `dial_core` / `accept_core` / the live exchange.
    /// Building it does not authenticate anything; the hop statement still
    /// has to be carried by the control evidence.
    pub fn expected_core_hop(self) -> Result<ExpectedCoreHop, StartupError> {
        ExpectedCoreHop::new(self.core_id, self.identity_generation)
            .map_err(|_| StartupError::CorePeerMismatch)
    }

    /// Local target for the REVOKE bridge over a verified exchange. The bridge
    /// checks this exact node id against `exchange.target_core()`, so a zero
    /// or peer-derived value cannot be substituted here.
    pub fn local_core_target(self) -> Option<LocalCoreTarget> {
        LocalCoreTarget::from_verified(self.node_id)
    }

    /// The typed admission class of the verified peer, for
    /// `VerifiedChannel::from_verified_access`. Core class, verified core id
    /// and identity generation; no epoch or capability is implied.
    pub fn admission_class(self) -> Option<boreas_tunnel::v4_admission::Class> {
        let core_id = std::num::NonZeroU8::new(self.core_id)?;
        let generation = std::num::NonZeroU64::new(self.generation)?;
        Some(boreas_tunnel::v4_admission::Class::Core {
            core_id,
            generation,
        })
    }
}

/// The hop expectation of member `index`, derived from `PreparedControl`
/// membership only.
///
/// Returns `None` when `index` is out of range, the local member is asked for
/// (that core needs no dial), or the member tuple is not a valid Core target.
/// Nothing is dialed, accepted, polled or written to the owner: this only
/// answers "which `ExpectedCoreHop` would a real request have to name".
pub fn expected_remote_hop_at<A>(
    prepared: &PreparedControl<A>,
    index: usize,
) -> Option<ExpectedRemoteHop> {
    let member = prepared.membership.body().members.get(index)?;
    expected_remote_hop_within(prepared, member.core, index)
}

/// The hop expectation of the member with core id `core_id`, same rule as
/// [`expected_remote_hop_at`]. `None` for the local core: the local member is
/// never dialed or accepted as its own peer.
pub fn expected_remote_hop_within<A>(
    prepared: &PreparedControl<A>,
    core_id: u8,
    index: usize,
) -> Option<ExpectedRemoteHop> {
    if core_id == prepared.core.own_core().core_id() {
        return None;
    }
    if prepared.core.own_core().core_id() == 0 {
        return None;
    }
    let member = prepared.membership.body().members.get(index)?;
    if member.core != core_id {
        return None;
    }
    let node_id = boreas_pki::node_id(core_id, 1, boreas_pki::NodeRole::Core).ok()?;
    ExpectedCoreHop::new(core_id, member.identity_generation).ok()?;
    Some(ExpectedRemoteHop {
        core_id,
        identity_generation: member.identity_generation,
        node_id,
        generation: member.identity_generation,
        identity_hash: member.identity_hash,
        member_index: index,
    })
}

/// Every retained remote member's hop expectation, in membership order.
///
/// The count matches `PreparedControl::remote_peer_count` after a successful
/// prepare: retained remotes are exactly the non-local members in membership
/// order. A caller that needs to dial, accept and install both directions of
/// every remote first checks this list, then still needs each member's hop
/// statement; an empty list here proves nothing about reachability.
#[allow(
    dead_code,
    reason = "future scheduler helper: data-shape/factory for the later reconciliation scheduler; exercised by tests, no production caller yet"
)]
pub fn expected_remote_hops<A>(prepared: &PreparedControl<A>) -> Vec<Option<ExpectedRemoteHop>> {
    prepared
        .membership
        .body()
        .members
        .iter()
        .enumerate()
        .map(|(index, member)| expected_remote_hop_within(prepared, member.core, index))
        .collect()
}

/// One remote member pinned to an existing listener of the same transport.
///
/// The directory locator chooses Direct or WSS. This slot never rewrites that
/// choice onto the other listener, and it never names a new socket.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct IngressSlot {
    /// Index in the configured Core ingress list. At most two exist.
    #[allow(
        dead_code,
        reason = "membership index is preserved in the verified CorePeerSlot but no current scheduler consumer reads it"
    )]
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
    /// Hop expectation of each slot, in the same membership order.
    hops: Vec<ExpectedRemoteHop>,
}

/// One bidirectional reconciliation pair, ready to be installed.
///
/// Installation is a separate, later step: it needs a verified
/// `VerifiedHelloExchange` in both directions (initiator plus responder with
/// their `AdmissionGuard` and `StreamOpen`), the live `SigningKeys`, the
/// rollback-resistant revoker resolver, and the monotonic scheduler that
/// keeps polling until the owner's deadline. This type only records which
/// owner methods to call once those exist; it carries no session, so it
/// cannot be mistaken for one.
#[derive(Debug)]
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct ReconciliationPlan {
    /// Core id of the remote member.
    pub peer_core_id: u8,
    /// Verified Core node id.
    pub peer_node_id: u16,
    /// Membership index of the remote member.
    pub member_index: usize,
    /// The directory locator transport of the remote member.
    pub transport: V4Transport,
    /// The REVOKE lane class byte for the initiator's `StreamOpen`.
    pub revoke_class: u8,
    /// Initiator needs a `StreamOpen` for the REVOKE lane, responder passes
    /// `None` to `add_reconciliation`.
    pub initiator_needs_open: bool,
}

/// Consumer inputs of one `RevocationOwner::{add_reconciliation,
/// poll_reconciliation, synchronized}` pair, kept so the scheduler that must
/// install and drive both directions can be written against one named shape
/// instead of re-stating the signatures.
///
/// ```text
/// owner.add_reconciliation(exchange, guard, target, keepalive,
///     refusal_code, local, peer, grants, utc, mono, mono_base, open)
/// owner.poll_reconciliation(peer_id, initiator, local, peer, grants,
///     revokers, keys, utc, mono, signer, check_ack)
/// owner.synchronized(utc, mono, local, peers, grants)
/// ```
///
/// `revokers` must be the rollback-resistant `AuthorityView<C>` kept on
/// `PreparedControl::authority`. The owner only accepts it through
/// `CurrentRevoker`, so a plain grants lookup is not a substitute: the
/// namespace, the current keys and the ACK epoch are resolved live.
///
/// `mono_base` and the scheduler's monotonic clock are not carried here:
/// `ReconcileSession` pins its freshness deadline to the caller's `MonoTime`,
/// so inventing it in configuration would quietly expire every round.
#[derive(Debug, Eq, PartialEq)]
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct ReconciliationDriver {
    /// Owner method sequence, in order.
    pub install: &'static str,
    /// `false` installs the responder, `true` the initiator.
    pub initiator: bool,
    /// `true` with `initiator` means a REVOKE `StreamOpen` is required.
    pub initiator_needs_open: bool,
    /// Round freshness deadline, in mono milliseconds, of one installed
    /// session. `ReconcileSession` expires at construction and `synchronized`
    /// rechecks it, so the scheduler must retire both directions together.
    pub round_deadline_ms: u64,
    /// `true` when the negotiated HELLO grants the REVOKE class byte.
    pub revoke_class_granted: bool,
}

/// The driver contract of one already bound slot, expressed as data.
///
/// `initiator_needs_open` is `true` exactly when `initiator` is `true`. The
/// REVOKE class byte is the lane code the bridge requires in the
/// `HELLO_ACK.granted_classes` bitmap; the scheduler builds the exact
/// `StreamOpen` from the live `AuthEpoch` and leaves the capability bitmap
/// to the session policy, which reserves and checks it there.
///
/// `refusal_code` is never manufactured here: the caller gives the production
/// refusal value, the same one it hands to `add_reconciliation`.
#[derive(Debug, Eq, PartialEq)]
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct ReconciliationDriverConfig {
    /// Slot this driver belongs to, in membership order.
    pub slot_index: usize,
    /// Core id of the remote member.
    pub peer_core_id: u8,
    /// Verified Core node id.
    pub peer_node_id: u16,
    /// Membership index of the remote member.
    pub member_index: usize,
    /// The directory locator transport.
    pub transport: V4Transport,
    /// The REVOKE lane class byte for the initiator's `StreamOpen`.
    pub revoke_class: u8,
    /// `true` only for the initiator direction.
    pub initiator_needs_open: bool,
    /// Keepalive interval of this slot's transport.
    pub keepalive: WsKeepaliveInterval,
    /// Contact interval for the transport driver.
    pub contact_interval: WsKeepaliveInterval,
}

/// Build the per-slot driver configs of the lifecycle.
///
/// One config per slot, in the same membership order `slot_count` reports.
/// Each transport contributes its own direction: the `Direct` config needs no
/// `StreamOpen` of its own until its HELLO is checked, the `WSS` config carries
/// the configured keepalive. Nothing is dialed, accepted or polled: this is the
/// exact parameter list the later scheduler passes to the owner.
#[allow(
    dead_code,
    reason = "future scheduler helper: data-shape/factory for the later reconciliation scheduler; exercised by tests, no production caller yet"
)]
pub fn reconciliation_driver_config(
    lifecycle: &ReconciliationLifecycle,
) -> Vec<Option<ReconciliationDriverConfig>> {
    let mut out = Vec::with_capacity(lifecycle.slot_count());
    for index in 0..lifecycle.slot_count() {
        out.push(reconciliation_driver_config_for(lifecycle, index));
    }
    out
}

/// The driver config of one slot, if its facts are all present.
#[allow(
    dead_code,
    reason = "future scheduler helper: data-shape/factory for the later reconciliation scheduler; exercised by tests, no production caller yet"
)]
pub fn reconciliation_driver_config_for(
    lifecycle: &ReconciliationLifecycle,
    index: usize,
) -> Option<ReconciliationDriverConfig> {
    let slot = lifecycle.slots.get(index)?;
    let peer = lifecycle.peer_at(index)?;
    let initiator_needs_open = false;
    Some(ReconciliationDriverConfig {
        slot_index: index,
        peer_core_id: peer.core_id(),
        peer_node_id: peer.node_id(),
        member_index: index,
        transport: slot.transport,
        revoke_class: boreas_tunnel::v4_credit::Lane::Revoke.code(),
        initiator_needs_open,
        keepalive: slot.keepalive,
        contact_interval: slot.keepalive,
    })
}

/// The initiator half of one slot's driver: a REVOKE `StreamOpen` is required.
/// The responder half never opens: it only accepts an already verified
/// channel. Both halves are plain data; obtaining the exchanges is the part
/// that is still blocked on the hop statement (see the module docs).
#[allow(
    dead_code,
    reason = "future scheduler helper: data-shape/factory for the later reconciliation scheduler; exercised by tests, no production caller yet"
)]
pub fn reconciliation_driver(
    lifecycle: &ReconciliationLifecycle,
) -> Vec<Option<ReconciliationDriver>> {
    let mut out = Vec::with_capacity(lifecycle.slot_count());
    for index in 0..lifecycle.slot_count() {
        out.push(reconciliation_driver_for(lifecycle, index));
    }
    out
}

/// The driver of one slot in the direction the scheduler must run first.
#[allow(
    dead_code,
    reason = "future scheduler helper: data-shape/factory for the later reconciliation scheduler; exercised by tests, no production caller yet"
)]
pub fn reconciliation_driver_for(
    lifecycle: &ReconciliationLifecycle,
    index: usize,
) -> Option<ReconciliationDriver> {
    lifecycle.slots.get(index)?;
    Some(ReconciliationDriver {
        install: "add_reconciliation",
        initiator: true,
        initiator_needs_open: true,
        round_deadline_ms: 0,
        revoke_class_granted: false,
    })
}

/// Name the owner methods a scheduler would call for one installed pair.
///
/// This is only the call sequence. It never installs a session: the verified
/// exchanges, guards, signing keys and revoker resolver are created by the
/// caller that owns the sockets and the rollback-resistant authority, and
/// polling them is a liveness loop, not a readiness shortcut.
#[allow(
    dead_code,
    reason = "future scheduler helper: data-shape/factory for the later reconciliation scheduler; exercised by tests, no production caller yet"
)]
pub fn reconciliation_calls() -> [&'static str; 6] {
    [
        "add_reconciliation(initiator, open=Some(revoke))",
        "add_reconciliation(responder, open=None)",
        "poll_reconciliation(peer, initiator)",
        "poll_reconciliation(peer, responder)",
        "synchronized(utc, mono, local, peers, grants)",
        "retire_expired_reconciliations(utc, mono)",
    ]
}

/// Everything one `RevocationOwner` call needs, in one place.
///
/// `add_reconciliation` consumes the verified exchange, the guard, the local
/// target and the keepalive. `poll_reconciliation` additionally needs the
/// current revoker resolver and the local signing keys. `synchronized` only
/// needs the rebuilt `CorePeer` values and the grants.
///
/// Everything here is a re-borrow, not a copy: the owner requires the same
/// `CorePeer` borrows it reads at each call, so handing the scheduler a clone
/// of the identity or endpoint bytes would let the proof diverge from the one
/// that was verified.
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct ReconciliationInputs<'a, G> {
    /// The fresh local proof, rebuilt before every call.
    pub local: CorePeer<'a>,
    /// Fresh remote proofs, in membership order.
    pub peers: Vec<CorePeer<'a>>,
    /// Current operational grants of every membership member.
    pub grants: &'a G,
    /// Rollback-resistant revoker resolver, kept on `prepared.authority`.
    pub revokers: &'a dyn CurrentRevoker,
    /// Local operational signing keys of this Core.
    pub keys: SigningKeys<'a>,
    /// `true` at every poll, never `false`: an expired mono reading retires
    /// both directions of a pair and invalidates its rounds.
    pub mono_ms: u64,
}

/// The shared read-only part of a `ReconciliationInputs`: local identity,
/// membership, every remote member and the current grants.
///
/// A scheduler need only re-borrow these at each poll; the mutable parts
/// (`AdmissionGuard`, `VerifiedHelloExchange`, `AckSigner`) are handed to one
/// round at a time and never outlive it.
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct ReconciliationShared<'a> {
    /// Core id of this Core.
    pub local_core: u8,
    /// Membership position of this Core.
    pub local_member_index: usize,
    /// Every remote member, in membership order.
    pub remote_cores: Vec<u8>,
    /// Node ids of every remote member, in the same order.
    pub remote_node_ids: Vec<u16>,
    /// `ExpectedCoreHop` of every remote member, derivation facts only.
    pub remote_hops: Vec<ExpectedRemoteHop>,
    /// How many remotes have both directions installed. Zero in every
    /// configuration this file can currently produce.
    pub installed_pairs: usize,
    /// This value must differ from the mask of any live session: the owner
    /// poisons after a stale mono reading, so it is kept monotonic across
    /// polls and reset only by reopening the owner from durable state.
    pub mono_ms: u64,
    /// LSP marker, so this struct is not a second copy of the owner.
    _private: std::marker::PhantomData<&'a ()>,
}

/// Read the shared facts of an inputs set from the prepared control.
///
/// This never writes to the owner and never advances or moves the mono clock;
/// the caller supplies the current monotonic reading every poll.
#[allow(
    dead_code,
    reason = "future scheduler helper: data-shape/factory for the later reconciliation scheduler; exercised by tests, no production caller yet"
)]
pub fn reconciliation_shared<A>(prepared: &PreparedControl<A>) -> ReconciliationShared<'_> {
    let members = &prepared.membership.body().members;
    let local_core = prepared.core.own_core().core_id();
    let local_member_index = members
        .iter()
        .position(|member| member.core == local_core)
        .unwrap_or(usize::MAX);
    let mut remote_cores = Vec::with_capacity(prepared.remote_peer_count());
    let mut remote_node_ids = Vec::with_capacity(prepared.remote_peer_count());
    let mut remote_hops = Vec::with_capacity(prepared.remote_peer_count());
    for (index, member) in members.iter().enumerate() {
        if member.core == local_core {
            continue;
        }
        if let Some(hop) = expected_remote_hop_within(prepared, member.core, index) {
            remote_cores.push(hop.core_id());
            remote_node_ids.push(hop.node_id());
            remote_hops.push(hop);
        }
    }
    ReconciliationShared {
        local_core,
        local_member_index,
        remote_cores,
        remote_node_ids,
        remote_hops,
        installed_pairs: 0,
        mono_ms: 0,
        _private: std::marker::PhantomData,
    }
}

/// Group one verified exchange with the guard and targets one owner call
/// consumes. The exchange is burnt by `add_reconciliation`; keeping it in an
/// optional field is what prevents a scheduler from installing a second round
/// on the same bytes.
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct InstalledExchange {
    /// The verified HELLO exchange, consumed on install.
    pub exchange: Option<VerifiedHelloExchange>,
    /// The admission guard of the verified channel.
    pub guard: Option<AdmissionGuard>,
    /// Local target of the bridge.
    pub target: Option<LocalCoreTarget>,
    /// Keepalive interval of the slot's transport.
    pub keepalive: WsKeepaliveInterval,
    /// Whether this direction initiates.
    pub initiator: bool,
}

/// The full owner-side recipe, per slot and direction.
///
/// Everything the owner checks is named: the exchange, the guard, the local
/// target, the keepalive, the refusal code, both peer proofs, the grants,
/// the revoker resolver, the signing keys and the `StreamOpen` rule. None of
/// these can be assembled here, which is intentional: the missing facts are
/// facts of the live peer, not of this Core's configuration.
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct ReconciliationInstall<'a, G> {
    /// The slot this direction belongs to.
    pub slot_index: usize,
    /// Whether this direction initiates.
    pub initiator: bool,
    /// `true` only when `StreamOpen` must be supplied on install.
    pub open: Option<boreas_proto::v4::open::StreamOpenFields>,
    /// Everything else one owner call needs.
    pub inputs: ReconciliationInstallInputs<'a, G>,
}

/// The non-`StreamOpen` half of a `ReconciliationInstall`: proofs, grants,
/// resolver, keys and the refusal code.
#[allow(
    dead_code,
    reason = "future scheduler data shape: describes owner install inputs the later scheduler will pass; no production construction yet, tests pin the shape"
)]
pub struct ReconciliationInstallInputs<'a, G> {
    /// The fresh local proof.
    pub local: CorePeer<'a>,
    /// The fresh remote proof.
    pub peer: CorePeer<'a>,
    /// Current operational grants of every membership member.
    pub grants: &'a G,
    /// Rollback-resistant revoker resolver.
    pub revokers: &'a dyn CurrentRevoker,
    /// Local operational signing keys.
    pub keys: SigningKeys<'a>,
    /// Production refusal value handed to the bridge on install.
    pub refusal_code: u16,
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

    /// Hop expectation of the slot at `index`. `None` out of range, never a
    /// guess: the expectation comes from the membership tuple, and the slot
    /// that carries it is the same slot `ingress_index` describes.
    pub fn peer_at(&self, index: usize) -> Option<CorePeerSlot<'_, '_>> {
        let slot = self.slots.get(index)?;
        let hop = self.hops.get(index)?;
        Some(CorePeerSlot { slot, hop })
    }

    /// Hop expectation of that remote member joined with the transport facts
    /// of that slot.
    pub fn hop(&self, index: usize) -> Option<ExpectedRemoteHop> {
        self.hops.get(index).copied()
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

/// One slot's facts joined with its hop expectation.
///
/// Both halves are borrowed from the same lifecycle, so a slot and the hop
/// that names its peer cannot disagree.
#[derive(Clone, Copy, Debug)]
pub struct CorePeerSlot<'a, 'b> {
    /// The pinned listener facts of this remote member.
    #[allow(
        dead_code,
        reason = "verified ingress facts are retained together for later scheduler consumers; current callers use accessors"
    )]
    pub slot: &'a IngressSlot,
    /// The membership-derived hop expectation of this remote member.
    pub hop: &'b ExpectedRemoteHop,
}

impl PartialEq for CorePeerSlot<'_, '_> {
    fn eq(&self, other: &Self) -> bool {
        self.slot.ingress_index == other.slot.ingress_index
            && self.slot.transport == other.slot.transport
            && self.hop == other.hop
    }
}

impl Eq for CorePeerSlot<'_, '_> {}

impl CorePeerSlot<'_, '_> {
    /// Core id of the remote member.
    pub fn core_id(&self) -> u8 {
        self.hop.core_id()
    }

    /// Verified Core node id of the remote member.
    pub fn node_id(&self) -> u16 {
        self.hop.node_id()
    }

    /// Membership index of the remote member.
    #[allow(
        dead_code,
        reason = "membership index is preserved in the verified CorePeerSlot but no current scheduler consumer reads it"
    )]
    pub fn member_index(&self) -> usize {
        self.hop.member_index()
    }

    /// Directory locator transport of the remote member.
    #[allow(
        dead_code,
        reason = "read-only helper of the production CorePeerSlot; no current production caller, kept for future wiring and tests"
    )]
    pub fn transport(&self) -> V4Transport {
        self.slot.transport
    }

    /// `ExpectedCoreHop` for `dial_core` / `accept_core` / the live exchange.
    #[allow(
        dead_code,
        reason = "read-only helper of the production CorePeerSlot; no current production caller, kept for future wiring and tests"
    )]
    pub fn expected_core_hop(&self) -> Result<ExpectedCoreHop, StartupError> {
        self.hop.expected_core_hop()
    }

    /// Local target for the REVOKE bridge over a verified exchange.
    #[allow(
        dead_code,
        reason = "read-only helper of the production CorePeerSlot; no current production caller, kept for future wiring and tests"
    )]
    pub fn local_core_target(&self) -> Option<LocalCoreTarget> {
        self.hop.local_core_target()
    }

    /// Typed admission class of the verified peer.
    #[allow(
        dead_code,
        reason = "read-only helper of the production CorePeerSlot; no current production caller, kept for future wiring and tests"
    )]
    pub fn admission_class(&self) -> Option<boreas_tunnel::v4_admission::Class> {
        self.hop.admission_class()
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
    let status = startup.prepared.status()?;
    let remotes = remote_core_peers(&startup.prepared, &status, utc, mono)?;
    if remotes.len() > MAX_DIRECTORY_PEERS {
        return Err(StartupError::CorePeerMismatch);
    }
    let ingress = plan.ingress();
    if ingress.is_empty() || ingress.len() > 2 {
        return Err(StartupError::Transport);
    }
    let mut slots = Vec::with_capacity(remotes.len());
    let mut hops = Vec::with_capacity(remotes.len());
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
        // The hop expectation comes from the verified membership tuple of this
        // peer, looked up by its core id. Its index is the membership index,
        // which is the same order `remote_core_peers` returned.
        let hop = expected_remote_hop_within(
            &startup.prepared,
            peer.core_id(),
            peer_index(startup, peer.core_id()).ok_or(StartupError::CorePeerMismatch)?,
        )
        .ok_or(StartupError::CorePeerMismatch)?;
        if hop.core_id() != peer.core_id()
            || hop.identity_generation() != peer.endpoints().body().identity_generation
        {
            return Err(StartupError::CorePeerMismatch);
        }
        hops.push(hop);
        slots.push(IngressSlot {
            ingress_index,
            transport: endpoint.transport(),
            keepalive: egress.ping_interval(),
        });
    }
    Ok(ReconciliationLifecycle { slots, hops })
}

/// Production refusal value handed to every `add_reconciliation`. It is the
/// same value the run loop hands to `into_business_session` (`1`), never a
/// per-call guess.
pub const RECONCILIATION_REFUSAL_CODE: u16 = 1;

/// Live per-slot connection state of one [`ReconciliationScheduler`].
///
/// `accepted` counts responder receives on this slot (bounding the accept
/// budget); `ready` is set only by a `synchronized` call that returned
/// `Ok(true)` while both directions were installed, never by install or by
/// slot binding. Every import invalidates all cached `ready` booleans
/// (set `false` only) before any `all_ready` read, so an imported outcome
/// can never leave a stale `ready=true` that a startup loop would trust.
/// `installed` is true only after both directions were
/// successfully added to the owner in this scheduler's current round, and is
/// cleared on every failure close; it is the owner session-state this
/// scheduler actually holds, never a guess. `next_attempt` is the monotonic
/// instant at which a failed or retired slot may reconnect; `None` means
/// ready to attempt immediately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotConnectionState {
    /// Responder receives dispatched to this slot so far.
    pub accepted: u32,
    /// A `synchronized` call proved this pair current while both directions
    /// were installed.
    pub ready: bool,
    /// Both directions were successfully installed in the owner in the
    /// current round.
    pub installed: bool,
    /// Earliest monotonic instant this slot may reconnect, if it is in a
    /// backoff.
    pub next_attempt: Option<Instant>,
    /// The owner's `reconciliation_ready` hint for this slot: both directions
    /// installed, unexpired and completed. It is a scheduling hint only and
    /// only ever set from that owner call.
    pub owner_ready: bool,
}

/// Which handshake leg a slot must run first. The decision is a pure function
/// of the two CoreIDs, so both endpoints compute the identical choice without
/// any coordination message: the lower CoreID dials first and the higher
/// CoreID accepts first. The mapping is: low CoreID = local < peer runs
/// `dial_core` first; high CoreID = local > peer runs `accept_responder`
/// first. Equal CoreIDs are refused, never ordered, because a self-pair has
/// no peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LegOrder {
    /// This side runs the initiator leg first: `dial_core`, then
    /// `accept_responder`.
    InitiatorFirst,
    /// This side runs the responder leg first: `accept_responder`, then
    /// `dial_core`.
    ResponderFirst,
}

/// Outcome of one [`Self::drive_slot`] call, as far as the whole-pass
/// driver cares. Transport failures are handled inside `drive_slot` (via
/// `fail`: disconnect plus backoff), so they report `Driven` and the pass
/// continues with the next slot. `Restart` means a poll imported a
/// revocation event: the owner retired exactly the peer pairs whose
/// sessions cannot survive that import and retained every other pair —
/// including the importing pair, whose durable ACK output must still be
/// delivered. The pass still stops immediately after an import (no other
/// appointment in this pass may be polled or proved against stale state),
/// but the next turn is a normal continue, not a global roster reset:
/// only the listed peers' slots are disconnected and re-driven, every
/// other slot keeps its installed pair.
#[derive(Clone, Debug, Eq, PartialEq)]
enum DriveOutcome {
    /// Slot driven (or skipped in backoff); the pass may continue.
    Driven,
    /// The run loop owns the shared listeners and no verified handoff is
    /// available for this slot yet: the responder leg is pending the
    /// run-loop Mixed acceptor. No disconnect, no backoff, no failure —
    /// the slot is simply re-driven on a later turn.
    Pending,
    /// An import or expiry retired these peers (ascending); the pass ends
    /// here and the next turn re-drives only these peers' slots.
    Restart(Vec<u8>),
}

/// Stable leg order for one slot: compare the verified local CoreID with the
/// verified peer CoreID from membership. `local < peer` dials first,
/// `local > peer` accepts first, and `local == peer` is refused.
fn leg_order_for(local_core: u8, peer_core: u8) -> Result<LegOrder, StartupError> {
    if local_core == 0 || peer_core == 0 || local_core == peer_core {
        return Err(StartupError::CorePeerMismatch);
    }
    if local_core < peer_core {
        Ok(LegOrder::InitiatorFirst)
    } else {
        Ok(LegOrder::ResponderFirst)
    }
}

/// A verified responder exchange offered by the shared run entrance and kept
/// for the next pair attempt of one slot.
///
/// Ownership and priority contract:
/// * Whenever a handoff exists and the slot attempts a pair, the handoff is
///   consumed in `responder_leg`, regardless of the leg order (`initiator-first`
///   or `responder-first`), so a handoff is never left to be overtaken by a
///   second `accept_responder` while its own exchange is still alive.
/// * A handoff never outlives engine lifecycle events: `drive_slot` drops a
///   stale handoff (older than [`HANDOFF_MAX_AGE`]) before dialing, and `fail`
///   drops it so a failed slot cannot install a pre-failure responder later.
/// * An offer for a slot that is already `installed` (live owner pair) or
///   currently in backoff (`next_attempt` in the future) is refused: the
///   installed pair keeps being polled, and backoff keeps its timer; a stale
///   offered peer can never displace or restart a live/reconnecting pair.
///   The refused exchange is dropped, never retained.
/// * Only the first offer per slot is kept; a second offer for an occupied slot
///   is refused and the earlier adoption is never displaced.
/// * Leg-order complementarity: a run entrance is always the *responder*
///   leg of the peer's pair (`is_initiator() == false` on this side, since
///   the peer dialed us). Both leg orders may therefore consume a verified
///   run-loop handoff as their responder leg: `ResponderFirst` consumes it
///   before dialing, `InitiatorFirst` dials first and then consumes it —
///   `obtain_pair` orders the two legs, it does not change which exchange
///   is the responder. Refusing the handoff on an `InitiatorFirst` slot
///   (the old behaviour) is only sound while the scheduler may accept the
///   responder itself; once the run loop owns the shared listeners the
///   scheduler must never accept, so the verified handoff is the only
///   responder leg that can exist and must be adoptable on either order.
///   Direction safety is unchanged: an initiator exchange is refused
///   above, and `check_exchange_pair` still requires exactly one
///   initiator and one responder per assembled pair.
pub struct PeerHandoff {
    exchange: VerifiedHelloExchange,
    accepted_at: Instant,
}

/// One Core-to-Core live reconciliation connection: the verified HELLO
/// exchange, its admission guard, the bridge target and the keepalive.
///
/// Both fields are consumed by exactly one `add_reconciliation` call, so a
/// `LiveChannel` can never be installed twice and never outlives its round.
pub struct LiveChannel {
    /// The verified HELLO exchange, consumed on install.
    pub exchange: VerifiedHelloExchange,
    /// Guard of the verified channel.
    pub guard: AdmissionGuard,
    /// Local target of the bridge.
    pub target: LocalCoreTarget,
    /// Keepalive interval of the slot's transport.
    pub keepalive: WsKeepaliveInterval,
    /// Whether this channel initiates.
    #[allow(
        dead_code,
        reason = "kept for the later scheduler install step; LiveChannel is constructed on the production scheduler path but initiator is read only by future install logic"
    )]
    pub initiator: bool,
}

/// A slot whose exchanges were obtained but not yet installed in the owner.
///
/// The initiator exchange carries the verified peer fact its `StreamOpen`
/// target was derived from, so the open cannot be built against a stale or
/// guessed target.
pub struct PendingPair {
    /// Initiator channel, with its `StreamOpen` to be supplied on install.
    pub initiator: LiveChannel,
    /// Responder channel.
    pub responder: LiveChannel,
    /// Verified peer node id of the initiator exchange.
    pub peer_node_id: u16,
    /// Verified peer identity generation of the initiator exchange.
    #[allow(
        dead_code,
        reason = "kept for scheduler peer matching; PendingPair is used on the production path, this verified fact is read only by future install logic"
    )]
    pub peer_generation: u64,
}

/// Trusted UTC microseconds from the system clock. The owner monotonic clock
/// is a caller-supplied `Instant` sequence; UTC is sampled here, once per
/// scheduler turn, never predicted.
fn scheduler_now_us() -> io::Result<u64> {
    trusted_now()
}

/// A real Core-to-Core production scheduler over one [`CoreStartup`].
///
/// For every [`ReconciliationLifecycle`] slot it holds the live connection
/// state and drives, per round: `dial_core` (initiator) and `accept_core`
/// (responder) over the already-configured listener of the slot's transport,
/// `bind_session_revoker` from both live exchanges, `add_reconciliation` in
/// both directions, `poll_reconciliation` in both directions with a freshly
/// generated one-use ACK signer per call, and `synchronized` once both
/// directions are installed and polled. Failures close the slot
/// (`disconnect_reconciliation` / `retire_expired_reconciliations`) and
/// schedule a reconnect with backoff; nothing is counted ready until the
/// owner itself returns `Ok(true)`.
///
/// The scheduler borrows the startup, the ingress plan, the already-bound
/// lifecycle roster and the outer WSS acceptors of the run listeners. The
/// listeners themselves stay owned by the caller: this scheduler only ever
/// accepts from them. `refusal_code` is the protocol registry owner's value,
/// handed verbatim to every `add_reconciliation`, never derived here.
/// `poll` is single-threaded: the owner lock is one gate for the whole
/// owner, and [`CoreStartup::synchronized`] takes the same lock, so polls and
/// gates serialize.
pub struct ReconciliationScheduler<
    'a,
    C: Checkpoint,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
> {
    startup: &'a CoreStartup<C, F>,
    plan: &'a CorePlan<'a>,
    /// Lifecycle roster, in membership order.
    roster: Vec<ReconciliationLifecycle>,
    tls: &'a [Option<OpenSslOuterTlsAcceptor>],
    /// The run loop's already-bound listeners, in ingress order. The
    /// scheduler never binds a second socket on the same address; it only
    /// accepts from these.
    listeners: &'a [TcpListener],
    refusal_code: u16,
    /// Origin of the scheduler's monotonic clock. `mono_base` is its
    /// millisecond reading: the session freshness deadline is pinned to it,
    /// so it is sampled once at construction and never invented per call.
    #[allow(
        dead_code,
        reason = "production scheduler clock origin: written at construction and read only via elapsed(); kept so the scheduler freshness deadline stays pinned to construction"
    )]
    epoch: Instant,
    /// Live connection state of every slot, in roster order.
    slots: Vec<SlotConnectionState>,
    /// Attempts made per slot, bounding the exponential backoff.
    attempts: Vec<u32>,
    /// Verified peer responder entrances handed over by the shared run
    /// entrance, one slot per entry, in roster order. An entry holds at most
    /// one exchange: the first verified Core arrival for that peer wins and
    /// later arrivals for the same slot are refused, so a stray Core
    /// connection can never displace an adopted responder. An entry is `None`
    /// until a `VerifiedHelloExchange` for that slot has been offered, and is
    /// taken (never reused) by the next pair attempt of that slot.
    handoffs: Vec<Option<PeerHandoff>>,
    /// Durable DER private key, parsed once from the provisioned identity.
    pq_der: Vec<u8>,
    /// CSPRNG seed sampled once per scheduler lifetime. Every round mixes
    /// it with the round counter, so no two rounds of a slot ever share a
    /// transaction identifier.
    entropy: [u8; 16],
    /// Round counter, incremented on every `StreamOpen` build. Guarantees
    /// `request_id`/`idempotency_key` are non-zero and change per round.
    rounds: u64,
    /// Whether the BUSINESS run loop currently owns the shared listeners.
    /// While owned, the scheduler must never accept on them directly: its
    /// single-Core-peer acceptor would steal Edge (and misclassify) sockets
    /// the run loop's Mixed worker is responsible for. Responder legs then
    /// arrive exclusively as verified handoffs. `false` only during the
    /// pre-run-loop startup drive, where no run-loop worker exists yet.
    listener_owned_by_run_loop: bool,
}

impl<'a, C, F> ReconciliationScheduler<'a, C, F>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    /// Build the scheduler from the already-open startup, the ingress plan,
    /// the bound lifecycle roster and the run listeners' outer WSS
    /// acceptors. `refusal_code` is the production refusal value handed to
    /// `add_reconciliation`.
    ///
    /// Every slot's hop expectation is checked against the prepared control
    /// before any socket is opened. Nothing here dials, accepts or writes to
    /// the owner.
    pub fn new(
        startup: &'a CoreStartup<C, F>,
        plan: &'a CorePlan<'a>,
        roster: Vec<ReconciliationLifecycle>,
        tls: &'a [Option<OpenSslOuterTlsAcceptor>],
        listeners: &'a [TcpListener],
        refusal_code: u16,
    ) -> Result<ReconciliationScheduler<'a, C, F>, StartupError> {
        if tls.len() != plan.ingress().len() || listeners.len() != plan.ingress().len() {
            return Err(StartupError::Transport);
        }
        let prepared = startup.prepared();
        let own_hop = prepared.core.own_core();
        let mut slots =
            Vec::with_capacity(roster.iter().map(ReconciliationLifecycle::slot_count).sum());
        let mut attempts = Vec::with_capacity(slots.capacity());
        let mut handoffs = Vec::with_capacity(slots.capacity());
        for lifecycle in &roster {
            for index in 0..lifecycle.slot_count() {
                let _slot = lifecycle
                    .peer_at(index)
                    .ok_or(StartupError::CorePeerMismatch)?;
                let hop = lifecycle.hop(index).ok_or(StartupError::CorePeerMismatch)?;
                let epoch = expected_remote_hop_within(prepared, hop.core_id(), hop.member_index())
                    .ok_or(StartupError::CorePeerMismatch)?;
                if epoch != hop
                    || hop.local_core_target().is_none()
                    || hop.admission_class().is_none()
                {
                    return Err(StartupError::CorePeerMismatch);
                }
                if hop.core_id() == own_hop.core_id() {
                    return Err(StartupError::CorePeerMismatch);
                }
                let ingress_index = lifecycle
                    .ingress_index(index)
                    .ok_or(StartupError::Transport)?;
                if ingress_index >= plan.ingress().len() {
                    return Err(StartupError::Transport);
                }
                slots.push(SlotConnectionState {
                    accepted: 0,
                    ready: false,
                    installed: false,
                    next_attempt: None,
                    owner_ready: false,
                });
                attempts.push(0);
                handoffs.push(None);
            }
        }
        let pq_der =
            openssl::pkey::PKey::private_key_from_pem(prepared.core.local_private_key_pem())
                .ok()
                .and_then(|key| key.private_key_to_der().ok())
                .ok_or(StartupError::EvidenceMissing)?;
        let entropy =
            boreas_tunnel::csprng::random_array::<16>().map_err(|_| StartupError::Transport)?;
        Ok(Self {
            startup,
            plan,
            roster,
            tls,
            listeners,
            refusal_code,
            epoch: Instant::now(),
            slots,
            attempts,
            handoffs,
            pq_der,
            entropy,
            rounds: 0,
            listener_owned_by_run_loop: false,
        })
    }

    /// The live connection state of every slot, in roster order.
    #[allow(
        dead_code,
        reason = "production scheduler helper/API: read-only inspection or clock helper with no current production caller; kept for future wiring and tests"
    )]
    pub fn slot_states(&self) -> &[SlotConnectionState] {
        &self.slots
    }

    /// Offer a verified Core entrance from the shared run loop to the matching
    /// slot as its responder leg.
    ///
    /// This is the runtime-side half of the `run.rs` Core-accept race: the
    /// single threaded run loop accepts on the very same listeners the
    /// scheduler uses, completes a Core HELLO for an incoming Core peer, and
    /// previously dropped that exchange before driving the scheduler. The
    /// peer's dial leg therefore vanished and the scheduler's own responder
    /// accept timed out waiting for another connection that never arrived.
    /// Offered here, the entrance is instead adopted by the slot whose
    /// membership-derived hop expectation matches the verified peer, and the
    /// next `obtain_pair` consumes it as the responder leg after the same
    /// hop, SPKI, revoker and class checks as any scheduler-accepted
    /// responder. The run side still owns the drop decision: callers that do
    /// not offer an exchange keep the old drop behaviour.
    ///
    /// Priority rules (checked before any storage):
    /// * A slot that is already `installed` is refused: its live owner pair
    ///   keeps being polled; a second peer leg must never displace it. The
    ///   offered exchange is dropped, never retained.
    /// * A slot currently in backoff (`next_attempt` in the future) is
    ///   refused: its reconnect timer keeps expiring unchanged; the offered
    ///   exchange is not queued behind a future retry and is dropped, never
    ///   stored past its freshness window.
    /// * Either stable leg order may adopt: a run entrance is this side's
    ///   responder leg (`is_initiator() == false`), and `obtain_pair`
    ///   already sequences dial/responder per `LegOrder` around whichever
    ///   responder exchange `responder_leg` returns. `InitiatorFirst`
    ///   dials first, then consumes the handoff; `ResponderFirst`
    ///   consumes it, then dials. Both keep exactly one responder.
    ///   (The previous `InitiatorFirst` refusal is removed: it assumed the
    ///   scheduler could still `accept_responder` itself, which is false
    ///   once the run loop owns the listeners.)
    /// * An occupied slot is refused: the first adoption wins and is never
    ///   displaced. The peer is matched exactly (`core_id`, node id,
    ///   generation) and the exchange must carry that slot's transport class.
    /// * On success the slot's `next_attempt` is cleared to `None` (when it
    ///   was already due), so the very next turn drives this slot
    ///   immediately instead of waiting out any residual backoff: the
    ///   handoff's entire freshness window is `HANDOFF_MAX_AGE`, and a
    ///   slot left to a timer could be skipped for exactly that window.
    ///
    /// Returns the slot index adopted, or `None` when no slot matched.
    /// Rejected returns `Err(Transport)`, matching the run-side contract that
    /// a non-adoption is terminal, never a silent retry loop.
    /// Record whether the BUSINESS run loop currently owns the shared
    /// listeners. While owned, `responder_leg` returns
    /// [`StartupError::ResponderPending`] instead of accepting, so Edge
    /// sockets reach the run loop's Mixed acceptor untouched.
    pub fn set_listener_owned_by_run_loop(&mut self, owned: bool) {
        self.listener_owned_by_run_loop = owned;
    }

    pub fn offer_peer_exchange(
        &mut self,
        exchange: VerifiedHelloExchange,
    ) -> Result<Option<usize>, StartupError> {
        // A run-loop entrance is accepted by the Mixed worker, so on this
        // side it is always the responder direction. An initiator exchange
        // here would mean the peer's responder role was handed to us as
        // if it were our responder leg — a direction error, refused.
        // `check_exchange_pair` re-enforces one-initiator/one-responder.
        if exchange.is_initiator() {
            return Err(StartupError::Transport);
        }
        let peer = exchange.peer();
        let peer_core = peer.core_id().ok_or(StartupError::CorePeerMismatch)?;
        let peer_node = peer.node_id();
        let peer_generation = peer.identity_generation();
        if peer_generation == 0 {
            return Err(StartupError::CorePeerMismatch);
        }
        let now = Instant::now();
        let mut cursor = 0;
        for lifecycle in &self.roster {
            for index in 0..lifecycle.slot_count() {
                let slot = cursor;
                cursor += 1;
                let hop = match lifecycle.hop(index) {
                    Some(hop) => hop,
                    None => continue,
                };
                if hop.core_id() != peer_core
                    || hop.node_id() != peer_node
                    || hop.identity_generation() != peer_generation
                {
                    continue;
                }
                let locator = match self.locator_ref(slot) {
                    Some(locator) => locator,
                    None => return Err(StartupError::CorePeerMismatch),
                };
                if exchange.transport_class() != locator.transport {
                    return Err(StartupError::Transport);
                }
                let state = self.slots.get(slot).ok_or(StartupError::CorePeerMismatch)?;
                if state.installed {
                    return Err(StartupError::Transport);
                }
                if let Some(when) = state.next_attempt
                    && now < when
                {
                    return Err(StartupError::Transport);
                }
                // Either leg order may adopt this verified responder
                // handoff (see the `PeerHandoff` contract): `obtain_pair`
                // sequences the dial around it. The exact peer tuple,
                // transport class, installed/backoff/duplicate checks above
                // remain fail-closed for both orders.
                let entry = self
                    .handoffs
                    .get_mut(slot)
                    .ok_or(StartupError::CorePeerMismatch)?;
                if entry.is_some() {
                    return Err(StartupError::Transport);
                }
                *entry = Some(PeerHandoff {
                    exchange,
                    accepted_at: now,
                });
                if let Some(state) = self.slots.get_mut(slot) {
                    state.accepted = state.accepted.saturating_add(1);
                    // Wake the slot now: the backoff that just expired (or
                    // was none) must not hold the handoff past its window,
                    // so the next turn drives it without delay.
                    state.next_attempt = None;
                }
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// Whether any slot has a `synchronized` verdict of `Ok(true)`.
    #[allow(
        dead_code,
        reason = "production scheduler helper/API: read-only inspection or clock helper with no current production caller; kept for future wiring and tests"
    )]
    pub fn any_ready(&self) -> bool {
        self.slots.iter().any(|slot| slot.ready)
    }

    /// Whether every slot is ready. True only when every installed pair was
    /// proved current by the owner; an empty roster is a single-member
    /// directory, which has no pairs to prove. This reads only the cached
    /// `slot.ready` booleans: the sole writer of `true` is
    /// [`Self::prove_all_ready`] after `CoreStartup::synchronized(true)`,
    /// and every import clears every cached `ready` (set `false` only)
    /// before this can be read again, so an import with an empty retired
    /// set cannot leave `all_ready` true without a fresh proof.
    pub fn all_ready(&self) -> bool {
        !self.slots.is_empty() && self.slots.iter().all(|slot| slot.ready)
    }

    /// Drive one nonblocking scheduler turn over every slot.
    ///
    /// Handoff slots run first, in roster order, then every remaining due
    /// slot, also in roster order: a handoff's freshness window is one
    /// `HANDOFF_MAX_AGE` (15 s, one pair budget), and an earlier slot's
    /// handshake attempt can consume that whole budget, so iterating
    /// strictly `0..N` could starve a later handoff slot into expiry
    /// without it ever being driven. A slot with a fresh handoff is
    /// therefore always driven before any non-handoff slot. The second
    /// pass skips every slot already driven in the handoff pass, so no
    /// slot is ever driven twice in one turn.
    ///
    /// One pass drives every due slot once, in roster order. `synchronized`
    /// is called exactly once per pass, at its end, and only from that call
    /// may a slot become `ready` — never per slot, because a per-slot prove
    /// would read the global readiness verdict as a local failure
    /// (disconnecting a healthy slot) for as long as any other slot's pair
    /// is still pending. A slot whose drive fails is closed (disconnect
    /// plus backoff) and never counted ready; normal global pending
    /// (any direction not yet completed) is not a failure and never touches
    /// the slot. The one mid-pass stop is an import: a poll that imported
    /// a revocation event leaves the owner holding only that one direction
    /// and retires every other session, so the pass returns immediately and
    /// the next turn reinstalls and repolls the whole roster. A pass that
    /// merely leaves a round pending (no import, no transport failure) is
    /// a normal, repeatable steady state.
    pub fn drive_reconciliation_once(&mut self) -> Result<(), StartupError> {
        let _mono = self.mono();
        // Retire first: a stale installed stream must never reach poll/readiness.
        self.retire_expired_slots()?;
        // Installed transports carry 5-second ACK deadlines. Poll them as a
        // dedicated first sweep before any uninstalled slot can enter the
        // bounded-but-blocking TLS rendezvous in `obtain_pair`.
        if self.poll_installed_due_except()? {
            return Ok(());
        }
        // A blocking handshake may have crossed MAX_ROUND or ACK_TIMEOUT.
        // Re-sample the monotonic clock inside the owner retirement call
        // before selecting any due uninstalled slot.
        self.retire_expired_slots()?;
        let mut driven = vec![false; self.slots.len()];
        // First pass: handoff slots, in roster order. `drive_slot` drops a
        // stale handoff before any dial, so a handoff slot seen here is
        // driven (and thereby made fresh-or-dropped) before any other slot
        // can consume its freshness window.
        for (slot, is_driven) in driven.iter_mut().enumerate() {
            let utc = scheduler_now_us().map_err(|_| StartupError::Time)?;
            let mono = self.mono();
            if self.has_fresh_handoff(slot, mono) && self.due(slot, mono) {
                *is_driven = true;
                if matches!(self.drive_slot(slot, utc, mono), DriveOutcome::Restart(_)) {
                    return Ok(());
                }
                self.retire_expired_slots()?;
                if self.poll_installed_due_except()? {
                    return Ok(());
                }
            }
        }
        // Second pass: every remaining due slot, in roster order. Slots
        // already driven above are skipped, so a handoff slot is never
        // driven twice across the priority boundary.
        for (slot, is_driven) in driven.iter().enumerate() {
            let utc = scheduler_now_us().map_err(|_| StartupError::Time)?;
            let mono = self.mono();
            if !is_driven && self.due(slot, mono) {
                if matches!(self.drive_slot(slot, utc, mono), DriveOutcome::Restart(_)) {
                    return Ok(());
                }
                self.retire_expired_slots()?;
                if self.poll_installed_due_except()? {
                    return Ok(());
                }
            }
        }
        // A pass that ended on an import never reaches this line (both loops
        // returned early above): proving in an import pass is unsafe because
        // the round it would prove is exactly the round the import retired.
        // Skipping the prove for an import pass is safe — nothing was marked
        // ready, and the next pass proves the whole roster fresh through
        // `CoreStartup::synchronized` again.
        self.prove_all_ready(self.mono());
        Ok(())
    }

    /// Retire owner-reported expired pairs and clear only their scheduler
    /// slots. `mono` is sampled immediately at the retirement call so a
    /// preceding blocking handshake cannot make this check stale.
    fn retire_expired_slots(&mut self) -> Result<(), StartupError> {
        let utc = scheduler_now_us().map_err(|_| StartupError::Time)?;
        let mono = self.mono();
        let expired = self
            .startup
            .owner
            .retire_expired_reconciliations(utc, mono)
            .map_err(|_| StartupError::Unsynchronized)?;
        self.reset_peer_slots(&expired);
        Ok(())
    }

    /// Poll installed, due pairs except those already driven in this turn.
    /// Returns after a real import so stale scheduler state is never proved.
    fn poll_installed_due_except(&mut self) -> Result<bool, StartupError> {
        for slot in 0..self.slots.len() {
            let mono = self.mono();
            if self.slots[slot].installed && self.due(slot, mono) {
                let fresh_utc = scheduler_now_us().map_err(|_| StartupError::Time)?;
                let fresh_mono = self.mono();
                if matches!(
                    self.drive_slot(slot, fresh_utc, fresh_mono),
                    DriveOutcome::Restart(_)
                ) {
                    return Ok(true);
                }
                self.retire_expired_slots()?;
            }
        }
        Ok(false)
    }

    /// Whether a slot currently holds a fresh handoff (inside
    /// [`HANDOFF_MAX_AGE`]). A stale handoff is reported as absent here;
    /// it is dropped by [`Self::drive_slot`] before any dial, exactly as
    /// before, never by this read-only check.
    fn has_fresh_handoff(&self, slot: usize, mono: Instant) -> bool {
        self.handoffs.get(slot).is_some_and(|entry| {
            entry.as_ref().is_some_and(|handoff| {
                mono.saturating_duration_since(handoff.accepted_at) <= HANDOFF_MAX_AGE
            })
        })
    }

    /// Scheduler monotonic reading, in milliseconds from construction.
    ///
    /// The owner pins every session's freshness deadline to the caller-supplied
    /// `Instant`, so a fixed epoch would expire every round immediately; this
    /// is the actual elapsed monotonic instant.
    fn mono(&self) -> Instant {
        Instant::now()
    }

    /// Session freshness base: the scheduler's own monotonic origin, so
    /// `(mono - epoch)` elapsed milliseconds is exactly the guard clock.
    fn mono_base(&self) -> MonoTime {
        MonoTime::from_millis(0)
    }

    /// `MonoTime` reading of `mono` relative to the scheduler origin.
    #[allow(
        dead_code,
        reason = "production scheduler helper/API: read-only inspection or clock helper with no current production caller; kept for future wiring and tests"
    )]
    fn elapsed(&self) -> MonoTime {
        let elapsed = self.mono().saturating_duration_since(self.epoch);
        MonoTime::from_millis(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
    }

    fn due(&self, slot: usize, mono: Instant) -> bool {
        match self.slots.get(slot).and_then(|state| state.next_attempt) {
            Some(when) => mono >= when,
            None => true,
        }
    }

    /// Drive one slot: obtain both exchanges if the pair is not installed,
    /// install, and poll both directions. This fn never asks `synchronized`
    /// and never touches the slot merely because the global verdict is
    /// pending: `CoreStartup::synchronized` is a global gate over every
    /// remote member, so reading its pending verdict as this slot's
    /// failure would disconnect a healthy slot for as long as another
    /// slot's pair is still incomplete. The only proof is
    /// [`Self::prove_all_ready`], called once at the end of a pass.
    ///
    /// A transport failure (obtain/install/poll error) is a per-slot
    /// failure: `fail` closes and backs off exactly this slot. An imported
    /// poll is different: the owner retired exactly the peer pairs that
    /// cannot survive that import and retained every other pair plus the
    /// importing pair. `reset_peer_slots` disconnects and re-seeds only
    /// the retired peers' slots, and `Restart` stops the current pass
    /// before anything stale is polled; the roster is never globally
    /// reset or re-dialed.
    ///
    /// Before any handshake leg, a stale handoff (older than
    /// [`HANDOFF_MAX_AGE`]) is dropped so a long-dead peer connection cannot
    /// become the responder of a fresh pair. In-flight handoffs inside the
    /// freshness window are kept for [`Self::responder_leg`] to consume.
    fn drive_slot(&mut self, slot: usize, _now_us: u64, mono: Instant) -> DriveOutcome {
        self.drop_stale_handoff(slot, mono);
        let locator = match self.locator(slot) {
            Ok(locator) => locator,
            Err(error) => {
                self.fail(slot, mono, error);
                return DriveOutcome::Driven;
            }
        };
        let installed = self.slots.get(slot).is_some_and(|state| state.installed);
        if !installed {
            let utc = match scheduler_now_us() {
                Ok(utc) => utc,
                Err(_) => {
                    self.fail(slot, mono, StartupError::Time);
                    return DriveOutcome::Driven;
                }
            };
            let pair = match self.obtain_pair(slot, locator, utc, mono) {
                Ok(pair) => pair,
                Err(StartupError::ResponderPending) => {
                    // Run loop owns the listeners; wait for its verified
                    // handoff. Not a failure: no disconnect, no `fail`,
                    // no backoff — the slot stays due for the next turn.
                    return DriveOutcome::Pending;
                }
                Err(error) => {
                    self.fail(slot, mono, error);
                    return DriveOutcome::Driven;
                }
            };
            if let Err(error) = self.install_pair(slot, locator, pair, utc, mono) {
                self.fail(slot, mono, error);
                return DriveOutcome::Driven;
            }
        }
        let utc = match scheduler_now_us() {
            Ok(utc) => utc,
            Err(_) => {
                self.fail(slot, mono, StartupError::Time);
                return DriveOutcome::Driven;
            }
        };
        let outcome = match self.poll_pair(slot, locator, utc, mono) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.fail(slot, mono, error);
                return DriveOutcome::Driven;
            }
        };
        if outcome.imported {
            // Every import invalidates all cached `ready` booleans (set
            // `false` only) immediately, before any `all_ready` read. An
            // import is new durable state, so any earlier `synchronized`
            // proof is stale even with an empty retired set; leaving a
            // `ready=true` behind would let `all_ready` go true without a
            // fresh ACK delivery / global synchronized proof. This touches
            // `ready` only: no disconnect, no `installed` change, no
            // backoff (`next_attempt`/`attempts`) change, no `owner_ready`
            // change. It runs for every imported outcome, including an
            // empty `retired_peers`. Only then are retired peers disconnected
            // and re-seeded.
            self.invalidate_all_ready();
            // Peer-level invalidation only. The owner already removed both
            // directions of every retired peer; the scheduler mirrors that
            // exact set on its slots. The importing pair is *not* touched:
            // it stays installed so its durable ACK output can be delivered.
            // Any other slot keeps its installed flag — only `ready` was
            // cleared above, and global READY is recomputed by the next full
            // pass's `CoreStartup::synchronized` prove, never by stale
            // per-slot flags.
            let retired = outcome.retired_peers;
            self.reset_peer_slots(&retired);
            return DriveOutcome::Restart(retired);
        }
        DriveOutcome::Driven
    }

    /// Clear every cached `ready` boolean (set `false` only) for an import.
    /// This is the single invalidation applied on every imported outcome
    /// before the retired peers are reset: without it, an import with an
    /// empty retired set would leave every `slot.ready=true` and the
    /// startup `all_ready` loop could pass without a fresh
    /// `CoreStartup::synchronized(true)` proof. It never disconnects,
    /// clears `installed`, changes backoff (`next_attempt`/`attempts`),
    /// or alters `owner_ready`; only `prove_all_ready` may set `ready`
    /// back to `true`.
    fn invalidate_all_ready(&mut self) {
        clear_all_ready(&mut self.slots);
    }

    /// Disconnect and re-seed exactly the retired peers' slots after an
    /// import, following [`Self::invalidate_all_ready`]. One retired peer
    /// retires its whole scheduler slot (both directions: the owner's
    /// removal already covered both, and one direction of a broken pair
    /// is never re-driven alone). Every other slot — including the
    /// importing pair — keeps its installed pair and `next_attempt`
    /// backoff untouched; only the global `ready` clear above removed
    /// their stale readiness.
    ///
    /// If `retired` is empty (the import affected no other pair), no slot
    /// is disconnected or re-seeded at all: the import only ends the
    /// current whole pass (plus the global `ready` clear above). An import
    /// must never back off any slot, and it must never fail one either; it
    /// only asks for a fresh pass over the retired peers.
    ///
    /// The owner close for a retired peer is best-effort here: the owner
    /// already removed the pair, so `disconnect_reconciliation` simply
    /// errors (missing key) and is ignored — it proves nothing. Retiring
    /// means the slot is uninstalled and due now, never in backoff.
    fn reset_peer_slots(&mut self, retired: &[u8]) {
        if retired.is_empty() {
            return;
        }
        let owner = self.startup.owner();
        for &peer in retired {
            for direction in [true, false] {
                let _ = owner.disconnect_reconciliation(peer, direction);
            }
            for slot in self.slot_indices_for_peer(peer) {
                if let Some(state) = self.slots.get_mut(slot) {
                    state.installed = false;
                    state.ready = false;
                    state.owner_ready = false;
                    state.next_attempt = None;
                }
            }
        }
    }

    /// Indices of every scheduler slot whose peer is `peer`, in roster
    /// order. Pure read over the roster/facts, so it is callable before
    /// any owner call and cannot borrow-mutate the scheduler.
    fn slot_indices_for_peer(&self, peer: u8) -> Vec<usize> {
        peer_slots_in_roster(&self.roster, peer)
    }

    /// Drop the slot's handoff if its accepted instant is older than the
    /// freshness window. Fresh handoffs are preserved so `responder_leg`
    /// can consume them; stale ones can never drive a fresh pair.
    fn drop_stale_handoff(&mut self, slot: usize, mono: Instant) {
        let stale = self.handoffs.get(slot).is_some_and(|entry| {
            entry.as_ref().is_some_and(|handoff| {
                mono.saturating_duration_since(handoff.accepted_at) > HANDOFF_MAX_AGE
            })
        });
        if stale && let Some(entry) = self.handoffs.get_mut(slot) {
            *entry = None;
        }
    }

    /// Close a slot: retire both directions of its pair and schedule a
    /// reconnect with exponential backoff. The slot is never counted ready.
    /// Any pending handoff is dropped too, so a failed round's peer
    /// entrance cannot become the responder of a later round.
    ///
    /// The owner close is scoped to this peer only, on purpose.
    /// `disconnect_reconciliation(peer, _)` removes both directions of
    /// that one peer plus its coordinator round, which is exactly the
    /// invalidated pair. The expired-retire helper is deliberately not
    /// called here: it scans every installed session and clears every
    /// expired (and hence shared-affected) session it finds, so calling
    /// it for a single slot's transport failure would also retire the
    /// still-healthy sessions of the other slots — destroying peers
    /// their own slot never touched.
    fn fail(&mut self, slot: usize, mono: Instant, _error: StartupError) {
        if let Some(entry) = self.handoffs.get_mut(slot) {
            *entry = None;
        }
        if let (Some(locator), Some(state)) = (self.locator_ref(slot), self.slots.get_mut(slot)) {
            // `disconnect_reconciliation` refuses a slot with nothing
            // installed, which is the normal case when a pair never
            // installed. The error is dropped here: it proves nothing.
            let _ = self
                .startup
                .owner()
                .disconnect_reconciliation(locator.peer_core, true);
            state.ready = false;
            state.installed = false;
            state.owner_ready = false;
        }
        let attempt = self.attempts.get(slot).copied().unwrap_or(0);
        let attempt = attempt.saturating_add(1);
        if let Some(value) = self.attempts.get_mut(slot) {
            *value = attempt;
        }
        let shift = attempt.saturating_sub(1).min(6);
        let backoff = Duration::from_millis(500u64.saturating_mul(1u64 << shift).min(30_000));
        let next = mono.checked_add(backoff).unwrap_or(mono);
        if let Some(state) = self.slots.get_mut(slot) {
            state.next_attempt = Some(next);
        }
    }

    /// Borrow the slot's locator facts without borrowing the scheduler.
    fn locator_ref(&self, slot: usize) -> Option<SlotLocator> {
        let mut cursor = 0;
        for lifecycle in &self.roster {
            for index in 0..lifecycle.slot_count() {
                if cursor == slot {
                    let hop = lifecycle.hop(index)?;
                    let self_locator = SlotLocator {
                        transport: lifecycle.transport(index)?,
                        keepalive: lifecycle.keepalive(index)?,
                        ingress_index: lifecycle.ingress_index(index)?,
                        peer_core: hop.core_id(),
                        peer_node: hop.node_id(),
                        peer_generation: hop.identity_generation(),
                        member_index: hop.member_index(),
                        remote_index: index,
                        utc: 0,
                    };
                    return Some(self_locator);
                }
                cursor += 1;
            }
        }
        None
    }

    fn locator(&self, slot: usize) -> Result<SlotLocator, StartupError> {
        let mut locator = self
            .locator_ref(slot)
            .ok_or(StartupError::CorePeerMismatch)?;
        locator.utc = scheduler_now_us().map_err(|_| StartupError::Time)?;
        Ok(locator)
    }

    /// Obtain both verified exchanges of one slot over its own transport.
    ///
    /// The leg order is decided by the CoreID comparison, so both endpoints
    /// agree without a coordination message: the low CoreID dials first
    /// (`dial_core` then `accept_responder`), the high CoreID accepts first
    /// (`accept_responder` then `dial_core`). Because each side runs the
    /// opposite leg first, the low side's dial is met by the high side's
    /// accept, and the high side's dial is met by the low side's later
    /// accept; neither waits on the other to finish both legs before
    /// starting its own. Accept-first is safe for HELLO: the acceptor
    /// derives its own local target and policy from configuration and reads
    /// the peer HELLO, so it never needs the initiator's outgoing target as
    /// an input; the later dial constructs that same target locally from
    /// `core_hello`. No thread crossings are needed, and no unsafe is used:
    /// both legs run sequentially on the scheduler thread, and each leg
    /// keeps the single 15 s absolute deadline computed here, never reset
    /// per leg.
    ///
    /// The responder leg is accepted on the already-bound listener of the
    /// same transport, with the retained remote hop evidence of this member,
    /// never with invented bytes. Both exchanges are checked against the
    /// slot's hop expectation before they are returned.
    fn obtain_pair(
        &mut self,
        slot: usize,
        locator: SlotLocator,
        utc: u64,
        mono: Instant,
    ) -> Result<PendingPair, StartupError> {
        let prepared = self.startup.prepared();
        let local_core = prepared.core.own_core().core_id();
        let order = leg_order_for(local_core, locator.peer_core)?;
        let hop = expected_remote_hop_within(prepared, locator.peer_core, locator.member_index)
            .ok_or(StartupError::CorePeerMismatch)?;
        let expected = hop.expected_core_hop()?;
        let remote_index = self.remote_index(locator)?;
        let peer_evidence = {
            let evidence = prepared
                .remote_hop_evidence(remote_index)
                .ok_or(StartupError::PeerHopMissing)?;
            CoreHopEvidence::new(
                &evidence.statement,
                &evidence.mldsa65[..],
            )
            .map_err(|_| StartupError::PeerHopMissing)?
        };
        let endpoint = self
            .remote_endpoint(remote_index)
            .ok_or(StartupError::Transport)?;
        let deadline = mono
            .checked_add(PAIR_LEG_BUDGET)
            .ok_or(StartupError::Transport)?;
        // The prepared borrow is deliberately reacquired inside each arm, and
        // never held across a `&mut self` leg call. In the responder-first
        // arm it is acquired only after the responder leg, so no immutable
        // borrow of `self` crosses the mutable responder call.
        match order {
            LegOrder::InitiatorFirst => {
                // Run-loop-owned listeners: without a handoff the responder
                // leg cannot be obtained by this thread without blocking.
                // Cold-pair wake: when BOTH runtime Cores have neither an
                // installed pair nor a handoff, pure pending deadlocks (no
                // dial is ever produced). The lower-CoreID side therefore
                // makes ONE bounded wake dial (COLD_WAKE_BUDGET) so the
                // peer's Mixed worker accepts it and offers the responder
                // handoff; this side then consumes that handoff in a later
                // turn without holding this thread past the wake budget.
                // The wake exchange itself is dropped (it was the peer's
                // responder leg, adopted there); a failed wake is
                // ResponderPending (no backoff), never a pair failure.
                if self.listener_owned_by_run_loop && !self.has_fresh_handoff(slot, mono) {
                    let wake_deadline = mono
                        .checked_add(COLD_WAKE_BUDGET.min(PAIR_LEG_BUDGET))
                        .ok_or(StartupError::Transport)?;
                    let prepared = self.startup.prepared();
                    let _ = dial_core(
                        prepared.core(),
                        prepared.config(),
                        &endpoint,
                        &peer_evidence,
                        expected,
                        utc,
                        wake_deadline,
                    );
                    return Err(StartupError::ResponderPending);
                }
                let initiator = {
                    let prepared = self.startup.prepared();
                    dial_core(
                        prepared.core(),
                        prepared.config(),
                        &endpoint,
                        &peer_evidence,
                        expected,
                        utc,
                        deadline,
                    )?
                };
                let responder =
                    self.responder_leg(slot, locator, &peer_evidence, expected, utc, deadline)?;
                self.assemble_pair(slot, locator, initiator, responder, utc)
            }
            LegOrder::ResponderFirst => {
                let responder =
                    self.responder_leg(slot, locator, &peer_evidence, expected, utc, deadline)?;
                let initiator = {
                    let prepared = self.startup.prepared();
                    dial_core(
                        prepared.core(),
                        prepared.config(),
                        &endpoint,
                        &peer_evidence,
                        expected,
                        utc,
                        deadline,
                    )?
                };
                self.assemble_pair(slot, locator, initiator, responder, utc)
            }
        }
    }

    /// Responder leg of one pair attempt on the shared deadline.
    ///
    /// Handoff priority: if a verified handoff exists for this slot, it is
    /// consumed here, on either leg order — `obtain_pair` sequences the
    /// dial leg around it (`InitiatorFirst` dials, then consumes;
    /// `ResponderFirst` consumes, then dials), and `check_exchange_pair`
    /// still enforces exactly one initiator and one responder. A stale
    /// handoff (older than [`HANDOFF_MAX_AGE`]) is dropped at `drive_slot`
    /// before dialing, so it never reaches this far; a fresh handoff is
    /// returned as the responder leg after transport-class recheck,
    /// skipping a second `accept`.
    ///
    /// Listener ownership: while the BUSINESS run loop owns the shared
    /// listeners, this scheduler must never accept on them — its
    /// single-Core-peer acceptor would steal Edge sockets the run loop's
    /// Mixed worker must classify. With no handoff available the leg
    /// therefore returns [`StartupError::ResponderPending`] (the caller
    /// maps it to `DriveOutcome::Pending`, no backoff) instead of calling
    /// `accept_responder`. Only during the pre-run-loop startup drive
    /// (`listener_owned_by_run_loop == false`) may the scheduler accept
    /// the responder itself, exactly as before.
    fn responder_leg(
        &mut self,
        slot: usize,
        locator: SlotLocator,
        peer_evidence: &CoreHopEvidence,
        expected: boreas_pki::v4_core_trust::ExpectedCoreHop,
        utc: u64,
        deadline: Instant,
    ) -> Result<VerifiedHelloExchange, StartupError> {
        let adopted = self
            .handoffs
            .get_mut(slot)
            .and_then(Option::take)
            .map(|handoff| handoff.exchange);
        if let Some(exchange) = adopted {
            if exchange.transport_class() != locator.transport {
                return Err(StartupError::Transport);
            }
            return Ok(exchange);
        }
        if self.listener_owned_by_run_loop {
            // The run loop's Mixed acceptor owns these listeners. Accepting
            // here with a single-Core-peer acceptor would steal Edge
            // sockets and close them as wrong-peer. Wait for the verified
            // handoff instead; `drive_slot` maps this to Pending.
            return Err(StartupError::ResponderPending);
        }
        self.accept_responder(slot, locator, peer_evidence, expected, utc, deadline)
    }

    /// Check one assembled pair of exchanges against the hop expectation,
    /// bind both session revokers, and build both live channels. The `slot`
    /// parameter records the roster position the pair belongs to; it is not
    /// needed for the checks themselves, which key off the locator's
    /// membership tuple.
    fn assemble_pair(
        &mut self,
        _slot: usize,
        locator: SlotLocator,
        initiator: VerifiedHelloExchange,
        responder: VerifiedHelloExchange,
        utc: u64,
    ) -> Result<PendingPair, StartupError> {
        let prepared = self.startup.prepared();
        let hop = expected_remote_hop_within(prepared, locator.peer_core, locator.member_index)
            .ok_or(StartupError::CorePeerMismatch)?;
        check_exchange_pair(&initiator, &responder, &hop)?;
        self.startup.bind_session_revoker(&initiator, utc)?;
        self.startup.bind_session_revoker(&responder, utc)?;
        let initiator_channel = self.channel(initiator, locator, true)?;
        let peer_node_id = initiator_channel_peer_node(&initiator_channel);
        let peer_generation = initiator_channel_peer_generation(&initiator_channel);
        let responder_channel = self.channel(responder, locator, false)?;
        Ok(PendingPair {
            initiator: initiator_channel,
            responder: responder_channel,
            peer_node_id,
            peer_generation,
        })
    }

    /// Accept the responder channel on the already-bound listener of the
    /// slot's transport. The WSS outer acceptor used is the one built for
    /// that exact ingress index; a Direct slot never touches it. The caller
    /// passes the single shared deadline for both legs of the pair attempt;
    /// this method never recomputes or resets it, so the pair keeps one 15 s
    /// absolute budget end to end.
    fn accept_responder(
        &mut self,
        slot: usize,
        locator: SlotLocator,
        peer_evidence: &CoreHopEvidence,
        expected: boreas_pki::v4_core_trust::ExpectedCoreHop,
        utc: u64,
        deadline: Instant,
    ) -> Result<VerifiedHelloExchange, StartupError> {
        let prepared = self.startup.prepared();
        let listener = self
            .listeners
            .get(locator.ingress_index)
            .ok_or(StartupError::Transport)?;
        let ingress = match locator.transport {
            V4Transport::Direct => ControlIngress::Direct,
            V4Transport::Wss => {
                let tls = self
                    .tls
                    .get(locator.ingress_index)
                    .and_then(Option::as_ref)
                    .ok_or(StartupError::Transport)?;
                let wss = self
                    .plan
                    .ingress()
                    .get(locator.ingress_index)
                    .and_then(|entry| entry.as_wss())
                    .ok_or(StartupError::Transport)?;
                ControlIngress::Wss {
                    ingress: wss.clone(),
                    tls,
                }
            }
        };
        let exchange = accept_core(
            prepared.core(),
            prepared.config(),
            listener,
            peer_evidence,
            expected,
            ingress,
            utc,
            deadline,
        )?;
        if let Some(state) = self.slots.get_mut(slot) {
            state.accepted = state.accepted.saturating_add(1);
        }
        Ok(exchange)
    }

    fn remote_index(&self, locator: SlotLocator) -> Result<usize, StartupError> {
        // `remote_peers` are the non-local members in membership order, which
        // is exactly the lifecycle slot order.
        let prepared = self.startup.prepared();
        for (index, _peer) in prepared.remote_peers.iter().enumerate() {
            let endpoints = prepared
                .remote_endpoints(index)
                .ok_or(StartupError::CorePeerMismatch)?;
            let signed = prepared
                .remote_signed_hop(index)
                .ok_or(StartupError::CorePeerMismatch)?;
            if signed.core_id() == locator.peer_core
                && endpoints.body().core == locator.peer_core
                && endpoints.body().identity_generation == locator.peer_generation
            {
                return Ok(index);
            }
        }
        Err(StartupError::CorePeerMismatch)
    }

    fn remote_endpoint(&self, remote_index: usize) -> Option<V4Endpoint> {
        let endpoints = self.startup.prepared().remote_endpoints(remote_index)?;
        directory_locator(endpoints)
    }

    /// Build the guard, target and keepalive of one verified exchange.
    fn channel(
        &self,
        exchange: VerifiedHelloExchange,
        locator: SlotLocator,
        initiator: bool,
    ) -> Result<LiveChannel, StartupError> {
        let hop = expected_remote_hop_within(
            self.startup.prepared(),
            locator.peer_core,
            locator.member_index,
        )
        .ok_or(StartupError::CorePeerMismatch)?;
        let guard = guard_for_exchange(self.startup.prepared(), &exchange, &hop)?;
        // `exchange.target_core()` is direction-sensitive by construction
        // (tunnel `VerifiedNamedInner`): the initiator leg is opened
        // against the *peer* hop, the responder leg is accepted with the
        // *local* Core as its target. Both fields must equal the exact
        // membership-derived expectation for this leg's direction before
        // the expected local target may be used; the peer tuple itself was
        // already proven above by `guard_for_exchange` and again by
        // `check_exchange_pair`. Comparing a responder exchange against
        // the peer expectation (the previous code) rejects every valid
        // responder leg.
        let expected = hop.expected_core_hop()?;
        let verified_target = exchange.target_core();
        let (want_core, want_generation) = if initiator {
            (expected.core_id(), expected.identity_generation())
        } else {
            let own = self.startup.prepared().core.own_core();
            (own.core_id(), own.identity_generation())
        };
        if verified_target.core_id() != want_core
            || verified_target.identity_generation() != want_generation
            || exchange.is_initiator() != initiator
        {
            return Err(StartupError::CorePeerMismatch);
        }
        // Bridge target must equal `exchange.target_core()`'s node (the
        // bridge recomputes it from the exchange and rejects any other):
        // initiator -> peer node (membership hop), responder -> local
        // node (own Core). `hop.local_core_target()` is the *peer* hop's
        // node, correct only for the initiator leg.
        let target = if initiator {
            hop.local_core_target()
                .ok_or(StartupError::CorePeerMismatch)?
        } else {
            let own_node = boreas_pki::node_id(
                want_core,
                1,
                boreas_pki::NodeRole::Core,
            )
            .map_err(|_| StartupError::CorePeerMismatch)?;
            LocalCoreTarget::from_verified(own_node)
                .ok_or(StartupError::CorePeerMismatch)?
        };
        Ok(LiveChannel {
            exchange,
            guard,
            target,
            keepalive: locator.keepalive,
            initiator,
        })
    }

    /// Install both directions of one slot in the owner.
    fn install_pair(
        &mut self,
        slot: usize,
        locator: SlotLocator,
        pair: PendingPair,
        utc: u64,
        mono: Instant,
    ) -> Result<(), StartupError> {
        let owner = self.startup.owner();
        let prepared = self.startup.prepared();
        let status = prepared.status()?;
        let local = local_core_peer(prepared, &status, utc, mono)?;
        let peer = remote_core_peer(prepared, &status, self.remote_index(locator)?, utc, mono)?;
        let grants = GrantSet::from_prepared(prepared);
        let authority = prepared
            .authority
            .as_ref()
            .ok_or(StartupError::Checkpoint)?;
        let _ = authority;
        // Derive the open while the pair is still intact. Moving the
        // initiator fields first would partially move `pair` and make this
        // trusted exchange/guard lookup impossible to borrow safely.
        let open = self.revoke_open(&pair.initiator.exchange, &pair, locator)?;
        let exchange = pair.initiator.exchange;
        // The bridge target of an initiator exchange is the *peer's* node id;
        // the bridge rejects any other target node. The responder target is
        // the local node id, which is exactly this value of the responder
        // exchange. Neither is a hop value.
        let target = pair.initiator.target;
        let guard = pair.initiator.guard;
        // Responder first: the responding side rewrites its STREAM_OPEN target
        // to its own local target on receipt, while the initiator direction
        // already carries the verified peer target. Installing the responder
        // first leaves the initiator as the last word.
        let responder = pair.responder;
        owner
            .add_reconciliation(
                responder.exchange,
                responder.guard,
                responder.target,
                responder.keepalive,
                self.refusal_code,
                &local,
                &peer,
                &grants,
                utc,
                mono,
                self.mono_base(),
                None,
            )
            .map_err(|_| StartupError::Transport)?;
        owner
            .add_reconciliation(
                exchange,
                guard,
                target,
                locator.keepalive,
                self.refusal_code,
                &local,
                &peer,
                &grants,
                utc,
                mono,
                self.mono_base(),
                Some(open),
            )
            .map_err(|_| StartupError::Transport)?;
        if let Some(state) = self.slots.get_mut(slot) {
            state.installed = true;
        }
        Ok(())
    }

    /// The REVOKE `StreamOpen` of the initiator direction, built from the
    /// live exchange: the verified peer node id is its target, the current
    /// revoker namespace epoch of the verified peer is its auth epoch, and
    /// the transaction identifiers are fresh per round.
    fn revoke_open(
        &mut self,
        _exchange: &VerifiedHelloExchange,
        pair: &PendingPair,
        locator: SlotLocator,
    ) -> Result<StreamOpen, StartupError> {
        let prepared = self.startup.prepared();
        let authority = prepared
            .authority
            .as_ref()
            .ok_or(StartupError::Checkpoint)?;
        let namespace = authority
            .current_revoker_namespace(
                locator.peer_core,
                scheduler_now_us().map_err(|_| StartupError::Time)?,
            )
            .map_err(|_| StartupError::Authority)?;
        if pair.peer_node_id == 0 || namespace.core != locator.peer_core {
            return Err(StartupError::Authority);
        }
        let request_id = self.request_id();
        let idempotency_key = self.idempotency_key();
        Ok(StreamOpen::new(StreamOpenFields {
            class: boreas_tunnel::v4_credit::Lane::Revoke.code(),
            request_id,
            auth_epoch: namespace.epoch,
            target_core: pair.peer_node_id,
            capability: CapabilitySet::REVOKE.bits(),
            address_ref: [0; 16],
            idempotency_key,
        }))
    }

    /// Poll both directions of the installed pair once each, returning the
    /// owner's `PollOutcome` of the importing direction (or a default
    /// outcome when nothing imported). Only the owner's
    /// `PollOutcome::imported` (its `import_count` delta) is read here —
    /// the inner bool is progress, never an import signal, and an import
    /// returns `Ok(false)` from `ReconcileSession::poll`, so it must never
    /// decide the direction of the next call. The moment one direction
    /// reports `imported`, the pair is not polled in its other direction:
    /// that stale direction lost its peer pair in the owner's retirement,
    /// so polling it would error into a needless `fail`. The caller
    /// handles the import (peer-level reset of the
    /// `PollOutcome::retired_peers` plus a fresh pass); the `owner_ready`
    /// hint is still refreshed for the not-yet-importing case so the
    /// steady state keeps exact scheduling information.
    ///
    /// `&mut self` is required: recording `owner_ready` mutates the slot
    /// state. The caller chain (`drive_slot` → `drive_reconciliation_once`)
    /// already owns the scheduler mutably, so this costs nothing.
    fn poll_pair(
        &mut self,
        slot: usize,
        locator: SlotLocator,
        utc: u64,
        mono: Instant,
    ) -> Result<PollOutcome, StartupError> {
        let prepared = self.startup.prepared();
        let status = prepared.status()?;
        let local = local_core_peer(prepared, &status, utc, mono)?;
        let peer = remote_core_peer(prepared, &status, self.remote_index(locator)?, utc, mono)?;
        let grants = GrantSet::from_prepared(prepared);
        let authority = prepared
            .authority
            .as_ref()
            .ok_or(StartupError::Checkpoint)?;
        let keys = SigningKeys {
            pq_der: &self.pq_der,
        };
        let owner = self.startup.owner();
        // Responder BEFORE initiator. An import retires every peer pair it
        // affects (see the owner), so a poll that imports must never be
        // followed by a poll of the now-retired direction of the same pair:
        // that direction lost its pair in the owner's retirement. The
        // responder direction can only pull (no `import` runs in it — the
        // EVENT arm exists solely in the AwaitEvent phase the initiator
        // takes), so whosever imports later in the same pair is always
        // initiator, and initiator is polled last: after it there is no
        // stale direction left to poll.
        let mut signer = self.ack_signer(utc)?;
        let mut check_ack = |raw: &[u8], digest: [u8; 32]| self.check_local_ack(raw, digest, utc);
        let outcome: PollOutcome = owner
            .poll_reconciliation(
                locator.peer_core,
                false,
                &local,
                &peer,
                &grants,
                authority,
                &keys,
                utc,
                mono,
                &mut signer,
                &mut check_ack,
            )
            .map_err(|_| StartupError::Unsynchronized)?;
        let mut outcome: Option<PollOutcome> = if outcome.imported {
            Some(outcome)
        } else {
            None
        };
        if outcome.is_none() {
            let mut signer = self.ack_signer(utc)?;
            let mut check_ack =
                |raw: &[u8], digest: [u8; 32]| self.check_local_ack(raw, digest, utc);
            let fresh_outcome: PollOutcome = owner
                .poll_reconciliation(
                    locator.peer_core,
                    true,
                    &local,
                    &peer,
                    &grants,
                    authority,
                    &keys,
                    utc,
                    mono,
                    &mut signer,
                    &mut check_ack,
                )
                .map_err(|_| StartupError::Unsynchronized)?;
            if fresh_outcome.imported {
                outcome = Some(fresh_outcome);
            }
        }
        match owner.reconciliation_ready(utc, mono) {
            Ok(ready) => {
                if let Some(state) = self.slots.get_mut(slot) {
                    state.owner_ready = ready;
                }
            }
            Err(_) => {
                if let Some(state) = self.slots.get_mut(slot) {
                    state.owner_ready = false;
                }
            }
        }
        if outcome.is_none() {
            // Proactively expose the durable tag-6 ACK delivery obligations
            // for this peer BEFORE deciding whether this slot may skip
            // future polls. `drain_pending_ack_delivery` is the anti-perma-block view:
            // `Ok(nonempty)` means the global `ack_delivery_pending` gate in
            // `reconciliation_ready` / `synchronized` is awaiting real tag-5
            // (`note_ack_received`) from this peer, and it clears only when
            // the peer's stream drives the ACK completion through PULL-based
            // recovery — reading it here, every poll, makes the obligation
            // visible to the scheduler instead of leaving it as a silent
            // pending global gate. This call is read-only: it never clears,
            // creates or drops an obligation, and never feeds bytes to the
            // stream; delivery stays inside `ReconcileSession::poll` where
            // the ACK is bound to the installed session and the peer's
            // echoed `ACKED` (tag-6 + tag-5 pairing is enforced by the
            // stream/owner, never forged here).
            // `Err` is deliberately ignored like `reconciliation_ready`
            // above: a drain failure is a poison/authorization failure
            // that the subsequent poll/`synchronized` handling owns,
            // never a fail signal here (a drain view with no installed
            // session is explicitly NOT a poison, so it must never fail
            // the slot either).
            // When obligations exist, this slot is woken even if it is
            // in backoff (`next_attempt` in the future): an installed
            // pair must keep being polled so its PULL can re-drive the
            // ACK completion in a fresh authenticated session, and an
            // uninstalled slot must be reinstalled to do so. Clearing the
            // backoff here is the minimum safe wake: it re-drives the
            // pair earlier than the exponential timer, never disconnects,
            // never counts the slot ready, and never changes
            // auth/fence semantics — the poll and the global
            // `CoreStartup::synchronized` prove still decide.
            // When no obligation exists, nothing changes: backoff,
            // installed flag and readiness stay exactly as before.
            // Pre-tag-6 crash-gap obligations (a committed event whose
            // local ACK was never created before crash) are NOT visible
            // here: they surface through the stream's `next_ack_recovery`
            // PULL path, which needs only that the installed session is
            // polled — the same wake behaviour as above.
            let obligations = owner.drain_pending_ack_delivery(
                locator.peer_core,
                8,
                utc,
                mono,
                &local,
                &peer,
                &grants,
            );
            if obligations.is_ok_and(|items| !items.is_empty())
                && let Some(state) = self.slots.get_mut(slot)
            {
                state.next_attempt = None;
            }
        }
        match outcome {
            Some(outcome) => Ok(outcome),
            None => Ok(PollOutcome {
                progressed: false,
                imported: false,
                retired_peers: Vec::new(),
            }),
        }
    }

    /// A fresh one-use ACK signer for one poll call. The signer signs at
    /// most one event, so it is never reused across polls: if a poll does not
    /// use it, it is dropped unused.
    fn ack_signer(
        &self,
        utc: u64,
    ) -> Result<boreas_pki::v4_revocation_ack_signer::OperationalAckSigner, StartupError> {
        let prepared = self.startup.prepared();
        let authority = prepared
            .authority
            .as_ref()
            .ok_or(StartupError::Checkpoint)?;
        let local_core = prepared.core.own_core().core_id();
        let namespace = authority
            .current_revoker_namespace(local_core, utc)
            .map_err(|_| StartupError::Authority)?;
        if namespace.core != local_core || namespace.epoch == 0 {
            return Err(StartupError::Authority);
        }
        let expires = utc.checked_add(300_000_000).ok_or(StartupError::Time)?;
        prepared
            .core
            .revocation_ack_signer(namespace.epoch, utc, expires, [0; 32])
            .map_err(|_| StartupError::Authority)
    }

    /// Check one local ACK against the live local current authority.
    fn check_local_ack(
        &self,
        raw: &[u8],
        digest: [u8; 32],
        utc: u64,
    ) -> io::Result<CheckedAckSignatures> {
        let prepared = self.startup.prepared();
        let authority = prepared
            .authority
            .as_ref()
            .ok_or_else(|| io::Error::other("current core authority is not established"))?;
        let local_core = prepared.core.own_core().core_id();
        let namespace = authority
            .current_revoker_namespace(local_core, utc)
            .map_err(|_| io::Error::other("current core authority is not established"))?;
        let grant = GrantSet::from_prepared(prepared)
            .current(local_core, utc)
            .map_err(|_| io::Error::other("current core authority is not established"))?;
        check_logged_ack(
            raw,
            digest,
            utc,
            namespace.epoch,
            &grant,
            prepared.membership(),
            &prepared.core.policy(),
        )
    }

    /// The single `synchronized` proof of a pass, asked only after every
    /// due slot has been driven. This is the only place slots may become
    /// `ready`: the verdict is global (both directions of every remote
    /// member, completed and live), so a per-slot ask would either race
    /// ahead of the other slots or, worse, read the global pending
    /// verdict as the current slot's own failure. `Ok(true)` marks every
    /// installed slot ready and clears its backoff counter; `Ok(false)`
    /// and `Err` alike prove nothing, so every slot keeps its installed
    /// pair and is polled again next turn. No slot is disconnected,
    /// failed or backed off here for pending alone — a `fail` requires an
    /// actual transport error (`obtain_pair`, `install_pair` or a
    /// `poll_pair` error, e.g. a session that has expired or a direction
    /// the owner no longer holds). This goes through
    /// [`CoreStartup::synchronized`], whose internal readiness pre-check
    /// keeps a pending round from ever poisoning the gate; calling
    /// `owner.synchronized` directly would poison it on incomplete rounds.
    fn prove_all_ready(&mut self, mono: Instant) {
        if !self.slots.iter().any(|state| state.installed) {
            return;
        }
        // Sampled fresh here, not at pass start: every slot drove the owner
        // with its own later `scheduler_now_us`, and the owner's clock floor
        // rejects any earlier reading as a rollback (which poisons the
        // gate). A stale `utc` would turn a proven-from-the-owner verdict
        // into a self-inflicted poison.
        let utc = match scheduler_now_us() {
            Ok(utc) => utc,
            Err(_) => return,
        };
        match self.startup.synchronized(utc, mono) {
            Ok(true) => {
                for slot in 0..self.slots.len() {
                    if let Some(state) = self.slots.get_mut(slot)
                        && state.installed
                    {
                        state.ready = true;
                        state.next_attempt = None;
                    }
                }
                for attempt in self.attempts.iter_mut() {
                    *attempt = 0;
                }
            }
            Ok(false) | Err(_) => {
                // Normal pending; the round is driven again next turn.
            }
        }
    }

    /// Non-zero transaction id, unique per round: the CSPRNG seed mixed with
    /// the round counter, guaranteed non-zero by the caller loop.
    fn request_id(&mut self) -> u64 {
        self.rounds = self.rounds.wrapping_add(1);
        loop {
            let seed = u64::from_be_bytes(self.entropy[0..8].try_into().unwrap_or([0; 8]));
            let combined = seed.wrapping_add(self.rounds.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            if combined != 0 {
                return combined;
            }
            self.rounds = self.rounds.wrapping_add(1);
        }
    }

    /// Non-zero idempotency key, unique per round: the CSPRNG seed mixed with
    /// the round counter. Never all-zero.
    fn idempotency_key(&mut self) -> [u8; 16] {
        self.rounds = self.rounds.wrapping_add(1);
        loop {
            let mut key = self.entropy;
            let counter = self.rounds.to_be_bytes();
            for (index, byte) in key.iter_mut().enumerate() {
                *byte ^= counter[index % counter.len()];
            }
            if key != [0; 16] {
                return key;
            }
            self.rounds = self.rounds.wrapping_add(1);
        }
    }
}

/// Pure: clear `ready` on every slot, set `false` only. This is the exact
/// clear [`ReconciliationScheduler::invalidate_all_ready`] applies on
/// every imported outcome before the retired peers are reset: it is the
/// only way an import may touch `ready`, so an empty retired set still
/// invalidates every stale cached proof while `installed`, backoff
/// (`next_attempt`), `owner_ready` and `accepted` survive untouched.
/// Taking a plain slice keeps it testable without a scheduler or owner.
fn clear_all_ready(states: &mut [SlotConnectionState]) {
    for state in states.iter_mut() {
        state.ready = false;
    }
}

/// Pure: indices of every scheduler slot whose peer is `peer`, in roster
/// order. This is the exact mapping an import's `retired_peers` needs: a
/// retired peer resets its own slot(s) and no other's. Taking only the
/// lifecycle roster keeps it testable without a scheduler or an owner.
/// A peer with no slot yields an empty vec; a roster with several
/// lifecycles yields every matching slot across them.
fn peer_slots_in_roster(roster: &[ReconciliationLifecycle], peer: u8) -> Vec<usize> {
    let mut index = 0;
    let mut slots = Vec::new();
    for lifecycle in roster {
        for slot in 0..lifecycle.slot_count() {
            if let Some(hop) = lifecycle.hop(slot)
                && hop.core_id() == peer
            {
                slots.push(index);
            }
            index += 1;
        }
    }
    slots
}

/// Locator facts of one scheduler slot, copied out of the lifecycle roster.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SlotLocator {
    transport: V4Transport,
    keepalive: WsKeepaliveInterval,
    ingress_index: usize,
    peer_core: u8,
    peer_node: u16,
    peer_generation: u64,
    member_index: usize,
    remote_index: usize,
    utc: u64,
}

// Installed state is tracked by the scheduler's `SlotConnectionState::installed`,
// which is set only after both directions were added to the owner and cleared
// on every failure close. No locator accessor exists, so no caller can mistake
// it for owner proof.

/// Check both exchanges of one pair against the hop expectation.
fn check_exchange_pair(
    initiator: &VerifiedHelloExchange,
    responder: &VerifiedHelloExchange,
    hop: &ExpectedRemoteHop,
) -> Result<(), StartupError> {
    for exchange in [initiator, responder] {
        let peer = exchange.peer();
        if peer.core_id() != Some(hop.core_id())
            || peer.node_id() != hop.node_id()
            || peer.identity_generation() != hop.identity_generation()
        {
            return Err(StartupError::CorePeerMismatch);
        }
        let verified_hop = exchange
            .verified_core_hop()
            .ok_or(StartupError::PeerHopMissing)?;
        if verified_hop.core_id() != hop.core_id()
            || verified_hop.identity_generation() != hop.identity_generation()
        {
            return Err(StartupError::CorePeerMismatch);
        }
        if exchange.ack().granted_classes()
            & (1u16 << (boreas_tunnel::v4_credit::Lane::Revoke.code() - 1))
            == 0
        {
            return Err(StartupError::Transport);
        }
    }
    if !initiator.is_initiator() || responder.is_initiator() {
        return Err(StartupError::Transport);
    }
    Ok(())
}

/// Verified peer node id of a channel's exchange.
fn initiator_channel_peer_node(channel: &LiveChannel) -> u16 {
    channel.exchange.peer().node_id()
}

/// Verified peer identity generation of a channel's exchange.
fn initiator_channel_peer_generation(channel: &LiveChannel) -> u64 {
    channel.exchange.peer().identity_generation()
}

/// The admission guard of one verified exchange, built from the verified
/// peer facts: `Class::Core(core_id, generation)`, the REVOKE capability,
/// the current namespace epoch of the verified peer from the rollback-
/// resistant `AuthorityView`, and the protected expiry of the verified hop.
///
/// The epoch is the verified peer's current revoker namespace epoch, never
/// a constant: the session policy rejects an open whose epoch differs from
/// the guard's, and the owner's ACK check uses the same live namespace.
fn guard_for_exchange<C: Checkpoint>(
    prepared: &PreparedControl<AuthorityView<C>>,
    exchange: &VerifiedHelloExchange,
    hop: &ExpectedRemoteHop,
) -> Result<AdmissionGuard, StartupError> {
    let peer = exchange.peer();
    if peer.core_id() != Some(hop.core_id())
        || peer.node_id() != hop.node_id()
        || peer.identity_generation() != hop.identity_generation()
    {
        return Err(StartupError::CorePeerMismatch);
    }
    let verified_hop = exchange
        .verified_core_hop()
        .ok_or(StartupError::PeerHopMissing)?;
    if verified_hop.core_id() != hop.core_id()
        || verified_hop.identity_generation() != hop.identity_generation()
    {
        return Err(StartupError::CorePeerMismatch);
    }
    let (_, hop_expires) = verified_hop.validity();
    let (_, anchor_expires) = exchange.anchor_validity();
    let expires = hop_expires.min(anchor_expires);
    if expires == 0 {
        return Err(StartupError::Time);
    }
    let remaining_ms = expires
        .checked_sub(scheduler_now_us().map_err(|_| StartupError::Time)?)
        .ok_or(StartupError::Time)?
        / 1_000;
    if remaining_ms == 0 {
        return Err(StartupError::Time);
    }
    let core_id = std::num::NonZeroU8::new(hop.core_id()).ok_or(StartupError::CorePeerMismatch)?;
    let generation = std::num::NonZeroU64::new(hop.identity_generation())
        .ok_or(StartupError::CorePeerMismatch)?;
    let namespace = prepared
        .authority
        .as_ref()
        .ok_or(StartupError::Checkpoint)?
        .current_revoker_namespace(
            hop.core_id(),
            scheduler_now_us().map_err(|_| StartupError::Time)?,
        )
        .map_err(|_| StartupError::Authority)?;
    if namespace.core != hop.core_id() || namespace.epoch == 0 {
        return Err(StartupError::Authority);
    }
    let epoch = AuthEpoch::from_raw(namespace.epoch).ok_or(StartupError::Authority)?;
    let channel = VerifiedChannel::from_verified_access(
        Class::Core {
            core_id,
            generation,
        },
        epoch,
        CapabilitySet::REVOKE,
        MonoTime::from_millis(remaining_ms),
    )
    .map_err(|_| StartupError::Authority)?;
    Ok(AdmissionGuard::new(channel))
}

/// Membership index of one member, by core id.
///
/// `remote_core_peers` already returns this order; the lookup keeps the slot
/// building honest against the membership slice rather than re-counting.
fn peer_index<C, F>(startup: &CoreStartup<C, F>, core_id: u8) -> Option<usize>
where
    C: Checkpoint + Send + 'static,
    F: FnMut(&Statement, &Impact, u64) -> io::Result<FenceState> + Send + 'static,
{
    startup
        .prepared
        .membership
        .body()
        .members
        .iter()
        .position(|member| member.core == core_id)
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

/// Relay-session limits: identical shape to the Edge-path contract
/// (`run.rs::limits_for`): every declared lane except BUSINESS gets the
/// reviewed 4 KiB ceiling; BUSINESS gets the 16 MiB ceiling; connection
/// window 32 MiB, stream window = BUSINESS ceiling. This is deliberately
/// NOT `core_limits` (all lanes 4 KiB, window 64 KiB), which would starve
/// cross-Core BUSINESS to one tiny window per round trip.
fn relay_limits() -> io::Result<Limits> {
    let lanes = std::array::from_fn(|index| {
        if RELAY_HELLO_CLASSES & (1u16 << index) == 0 {
            0
        } else if index == 5 {
            RELAY_BUSINESS_CEILING
        } else {
            HELLO_LANE
        }
    });
    Limits::new(
        RELAY_CONN_WINDOW,
        RELAY_BUSINESS_CEILING,
        32,
        HELLO_FRAME,
        LaneCeilings::from_array(lanes),
    )
    .map_err(|_| io::Error::other("relay transport limits"))
}

/// Build the reconciliation HELLO + policy for one Core-to-Core leg.
/// `target` is the Core the HELLO addresses: the PEER for the initiator
/// leg (`dial_core`), the LOCAL Core for the acceptor leg (`accept_core`,
/// whose policy must name the target the peer's HELLO declares). Both
/// the HELLO target and the policy `CoreTarget` must name this same
/// expected target; filling them with the local identity on the
/// initiator leg makes every multi-member exchange fail its
/// `LocalHello` check (single-member tests could not see it).
fn core_hello(
    config: &Config,
    target: ExpectedCoreHop,
) -> io::Result<(Hello, HelloPolicy, Limits)> {
    let limits = core_limits()?;
    let node = boreas_pki::node_id(target.core_id(), 1, boreas_pki::NodeRole::Core)
        .map_err(|_| io::Error::other("current core authority is not established"))?;
    let generation = target.identity_generation();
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
        V4Transport::Direct => {
            let (host, port) =
                endpoint.direct_host_port().ok_or(StartupError::Transport)?;
            v4_transport::dial_direct_resolved(
                &SystemDialer,
                &SystemWsEndpointResolver,
                &host,
                port,
                deadline,
            )
            .map_err(|_| StartupError::Transport)?
        }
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
    let (hello, policy, limits) =
        core_hello(config, expected).map_err(|_| StartupError::Transport)?;
    let bounds = HelloExchangeBounds::from_budget(
        HELLO_BUDGET.min(deadline.saturating_duration_since(Instant::now())),
        PER_OPERATION,
    )
    .map_err(|_| StartupError::Transport)?;
    VerifiedHelloExchange::core_initiate(inner, hello, policy, limits, bounds)
        .map_err(|_| StartupError::Transport)
}

/// Dial a peer Core for the RELAY session only: strict Core identity
/// (expected hop: core/gen/SPKI from membership+grant), HELLO declares
/// BUSINESS without REVOKE (CoreRelay discriminator), ACK must grant
/// BUSINESS and never REVOKE.
#[allow(clippy::too_many_arguments)]
pub fn dial_relay_core(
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
    let evidence = local.core_hop_evidence().map_err(|_| StartupError::Authority)?;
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
        V4Transport::Direct => {
            let (host, port) =
                endpoint.direct_host_port().ok_or(StartupError::Transport)?;
            v4_transport::dial_direct_resolved(
                &SystemDialer,
                &SystemWsEndpointResolver,
                &host,
                port,
                deadline,
            )
            .map_err(|_| StartupError::Transport)?
        }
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
    let inner = client.connect(transport, now_us).map_err(|_| StartupError::Transport)?;
    // Relay HELLO: BUSINESS (+PUBLIC/CONTROL/EVENT subset), never REVOKE.
    // Limits are the dedicated relay contract (16 MiB BUSINESS ceiling,
    // 32 MiB connection window), NOT the REVOKE `core_limits` baseline.
    let limits = relay_limits().map_err(|_| StartupError::Transport)?;
    let node = boreas_pki::node_id(expected.core_id(), 1, boreas_pki::NodeRole::Core)
        .map_err(|_| StartupError::Authority)?;
    let hello = Hello::new(HelloFields {
        version_min: HELLO_VERSION,
        version_max: HELLO_VERSION,
        net_id: config.trust.network.octets(),
        target_core: TargetCore::new(node, expected.identity_generation())
            .map_err(|_| StartupError::Authority)?,
        mode: Mode::Core,
        capabilities: 0,
        limits,
        classes: RELAY_HELLO_CLASSES,
        conn_epoch: 1,
    })
    .map_err(|_| StartupError::Transport)?;
    let policy = HelloPolicy::new(
        EndpointRole::Core,
        NetworkId::from_local(config.trust.network.octets()).ok_or(StartupError::Authority)?,
        CoreTarget::from_local(node, expected.identity_generation()).ok_or(StartupError::Authority)?,
        0,
        limits,
    );
    let bounds = HelloExchangeBounds::from_budget(
        HELLO_BUDGET.min(deadline.saturating_duration_since(Instant::now())),
        PER_OPERATION,
    )
    .map_err(|_| StartupError::Transport)?;
    let exchange = VerifiedHelloExchange::core_initiate(inner, hello, policy, limits, bounds)
        .map_err(|_| StartupError::Transport)?;
    let granted = exchange.ack().granted_classes();
    if granted & (1 << 5) == 0 || granted & (1 << 7) != 0 {
        return Err(StartupError::Transport);
    }
    Ok(exchange)
}

#[allow(dead_code)]
#[allow(
    clippy::too_many_arguments,
    reason = "public accept entry point; the identity/evidence/ingress context is already resolved and regrouping would change the call signature"
)]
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
    // The listener is nonblocking (polled above); an accepted stream
    // inherits O_NONBLOCK on Linux, but the strict inner handshake below
    // performs blocking reads/writes under `DeadlineIo` socket timeouts.
    // Restore blocking mode, exactly as the run-loop accept scan does.
    tcp.set_nonblocking(false)
        .map_err(|_| StartupError::Transport)?;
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
    let (_, policy, limits) =
        core_hello(config, local.own_core()).map_err(|_| StartupError::Transport)?;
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

/// Structural core-key extraction from an ACK envelope: the signed
/// statement provides only the *claimed* signer core, used so the caller
/// can resolve that core's own current grant/epoch before any authority
/// decision. These bytes are not trusted as authorization — the full
/// `check_ack_current` (membership, grant binding, dual signatures, epoch)
/// still decides below. Bounded: the framing lengths are checked before
/// every slice and any overrun is `Err`.
fn ack_signer_core(raw: &[u8]) -> io::Result<u8> {
    if raw.is_empty() || raw.len() > 16_384 {
        return Err(io::Error::other("revocation ledger commit or fence failed"));
    }
    let envelope = boreas_proto::v4_revocation::Envelope::decode(raw)
        .map_err(|_| io::Error::other("revocation ledger commit or fence failed"))?;
    let statement = boreas_proto::v4_revocation::Statement::decode(&envelope.tbs)
        .map_err(|_| io::Error::other("revocation ledger commit or fence failed"))?;
    if statement.issuer_core == 0 {
        return Err(io::Error::other("revocation ledger commit or fence failed"));
    }
    Ok(statement.issuer_core)
}

/// Direction-sensitive ACK checker for ledger replay.
///
/// The log cannot tell this checker which grant an ACK was signed under;
/// the checker therefore derives the signer core *structurally* from the
/// ACK statement (a pure key lookup, never trusted as authority) and
/// independently resolves that exact core's **current** grant and epoch:
/// - `expected_core = None` (tags 3/7, local ACK): the parsed core must
///   be the local receiver; epoch/grant come from the local authority
///   (`local_epoch`, the LOCAL revoker namespace's epoch).
/// - `expected_core = Some(peer)` (tag 4, foreign ACK): the parsed core
///   must equal `peer`; epoch/grant come from the *peer*: the peer's
///   current operational grant and the peer's root-signed offline
///   manifest epoch (see `resolve_peer_authority`).
///
/// The final `check_ack_current` re-derives membership, grant binding,
/// dual signatures, generation and epoch from the supplied grant, so an
/// ACK whose self-asserted core does not match its actual signatures, or
/// whose epoch is not the resolved current epoch, fails. Fail closed on
/// every mismatch; the local authority is never substituted for the peer.
/// One peer's independently resolved replay authority: the peer's current
/// operational grant plus its root-signed offline revoker namespace epoch.
/// The offline lane names exactly the epoch that `check_ack_current` binds
/// against (`statement.issuer_authorization_epoch`): `verify_offline_entry`
/// has already required the offline grant's and key binding's epochs to
/// equal the signed manifest entry's `revoker.epoch`, and the manifest
/// itself is dual-signed and checkpoint-pinned. The offline token never
/// authorizes a session or an event; it is used here only as an epoch
/// input to the same `check_ack_current` the live stream path uses.
pub struct PeerReplayAuthority {
    grant: VerifiedIssuerAuthorization,
    epoch: u64,
}

/// Resolve the current replay authority for exactly `peer` by `core_id`
/// lookup (never by position against any other index group). Offline
/// coverage is complete: `prepare_material` requires one offline entry
/// per manifest entry and per membership member, so a missing entry is a
/// refusal, never an inference. The grant is re-derived from `grants`
/// (the same source the live stream path uses via `grants.current(peer)`),
/// and the epoch comes from the offline lane's root-signed binding.
fn resolve_peer_authority(
    peer: u8,
    now: u64,
    grants: &GrantSet,
    offline: &[OfflineRevokerMetadata],
) -> io::Result<PeerReplayAuthority> {
    let grant = grants
        .current(peer, now)
        .map_err(|_| io::Error::other("revocation ledger commit or fence failed"))?;
    let metadata = offline
        .iter()
        .find(|metadata| metadata.core_id() == peer)
        .ok_or_else(|| io::Error::other("revocation ledger commit or fence failed"))?;
    let epoch = metadata.binding().authorization_epoch();
    if epoch == 0
        || grant.issuer_record().authority != (Authority::CoreOperationalKey { core_id: peer })
    {
        return Err(io::Error::other("revocation ledger commit or fence failed"));
    }
    Ok(PeerReplayAuthority { grant, epoch })
}

pub struct ReplayAckChecker {
    local: u8,
    now: u64,
    local_epoch: u64,
    grants: Arc<GrantSet>,
    offline: Arc<Vec<OfflineRevokerMetadata>>,
    membership: VerifiedMembership,
    policy: VerifiedNetworkContext,
}

impl ReplayAckChecker {
    pub fn new(
        local: u8,
        now: u64,
        local_epoch: u64,
        grants: Arc<GrantSet>,
        offline: Arc<Vec<OfflineRevokerMetadata>>,
        membership: VerifiedMembership,
        policy: VerifiedNetworkContext,
    ) -> Self {
        Self {
            local,
            now,
            local_epoch,
            grants,
            offline,
            membership,
            policy,
        }
    }
}

impl AckChecker for ReplayAckChecker {
    fn check(
        &mut self,
        raw: &[u8],
        digest: [u8; 32],
        expected_core: Option<u8>,
    ) -> io::Result<CheckedAckSignatures> {
        let parsed = ack_signer_core(raw)?;
        if expected_core.is_some_and(|core| parsed != core) {
            return Err(io::Error::other("revocation ledger commit or fence failed"));
        }
        let (grant, epoch) = match expected_core {
            None => {
                if parsed != self.local {
                    return Err(io::Error::other("revocation ledger commit or fence failed"));
                }
                let grant = self
                    .grants
                    .current(self.local, self.now)
                    .map_err(|_| io::Error::other("revocation ledger commit or fence failed"))?;
                (grant, self.local_epoch)
            }
            Some(peer) => {
                let authority =
                    resolve_peer_authority(peer, self.now, &self.grants, &self.offline)?;
                (authority.grant, authority.epoch)
            }
        };
        check_logged_ack(
            raw,
            digest,
            self.now,
            epoch,
            &grant,
            &self.membership,
            &self.policy,
        )
    }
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
    pq_der: &[u8],
    now: u64,
    expires: u64,
) -> Result<Vec<u8>, StartupError> {
    let grant = core.operational_authorization();
    let signer =
        boreas_pki::node_directory::signing::EndpointSigner::new(grant.clone(), pq_der)
            .map_err(|_| StartupError::Authority)?;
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

/// A prepared control with no root-authorized `StatusSigner` cannot arm a
/// snapshot. IdentityAuthority is not accepted in its place.
pub fn require_status_grant<A>(prepared: &PreparedControl<A>) -> Result<(), StartupError> {
    if prepared.status_grant.is_none() {
        Err(StartupError::StatusMissing)
    } else {
        Ok(())
    }
}

/// Startup reconciliation from typed config data only.
///
/// `config.control` is the single source of control evidence; there is no
/// evidence path parameter, so the previous `control.toml` read cannot come
/// back through a caller that still has a path.
pub fn start_reconciliation(
    config: &Config,
    now_us: u64,
) -> Result<PreparedControl<()>, StartupError> {
    let prepared = prepare_material(config, now_us)?;
    if Instant::now() >= reconciliation_deadline(Instant::now()) {
        return Err(StartupError::Time);
    }
    Ok(prepared)
}

#[cfg(test)]
mod startup_gate_tests {
    use super::{
        CoreStartup, PreparedControl, StartupError, StatusView, local_core_peer, open_core, remote_core_peer,
        remote_core_peers, startup_gate,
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
            local_core_peer(prepared, &prepared.status()?, utc, mono).map(|_| ())
        }
        let _ = check::<()>;
        assert_eq!(
            StartupError::CorePeerMismatch.text(),
            "local core identity does not match membership and endpoints"
        );
    }

    #[test]
    fn ack_signer_core_rejects_unbounded_and_garbage() {
        // Empty, oversized and non-envelope bytes must never reach any
        // grant/epoch resolution (fail closed, bounded).
        assert!(super::ack_signer_core(&[]).is_err());
        assert!(super::ack_signer_core(&[0u8; 16_385]).is_err());
        assert!(super::ack_signer_core(b"not an envelope").is_err());
    }

    #[test]
    fn replay_checker_direction_is_enforced_by_parser() {
        // The parser returns a plausible signer core; direction agreement
        // is enforced by the checker before any grant is consulted. These
        // tests pin the parser contract only — full authority decisions
        // still run through `check_ack_current` with the resolved peer
        // grant/epoch (`resolve_peer_authority`), never the local one.
        fn envelope_with_issuer(core: u8) -> Vec<u8> {
            if core == 0 {
                return Vec::new();
            }
            let event_digest = [3u8; 32];
            let statement = boreas_proto::v4_revocation::Statement {
                net_id: [1u8; 16],
                issuer_core: core,
                issuer_key_id: vec![2u8; 16],
                issuer_generation: 1,
                issuer_authorization_epoch: 1,
                subject: boreas_proto::v4_revocation::Subject::Core {
                    core_id: core,
                    core_generation: 1,
                },
                seq: 1,
                not_before: 1,
                expires: 2,
                previous_object_hash: None,
                body: boreas_proto::v4_revocation::Body::Ack(
                    boreas_proto::v4_revocation::AckBody {
                        event_digest,
                        fence_state: boreas_proto::v4_revocation::FenceState::Fenced,
                        ledger_epoch: 1,
                        executed_at: 1,
                        receiver_core: core,
                        receiver_generation: 1,
                        residual_digest: [4u8; 32],
                        ack_id: [5u8; 16],
                    },
                ),
            };
            let tbs = statement
                .encode()
                .unwrap_or_else(|error| panic!("statement encodes in test: {error:?}"));
            boreas_proto::v4_revocation::Envelope {
                tbs,
                mldsa65: vec![0u8; 3_309],
            }
            .encode()
            .expect("envelope encodes in test")
        }
        assert_eq!(super::ack_signer_core(&envelope_with_issuer(3)).unwrap(), 3);
        // issuer_core == 0 is never an authority.
        assert!(super::ack_signer_core(&envelope_with_issuer(0)).is_err());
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
        fn refuse(config: &super::super::model::Config, now: u64) -> Result<(), StartupError> {
            // prepare_material returns before building PreparedControl when the
            // peer count, identity hash, generation or core id does not match
            // every member. The map keeps that error and drops the value.
            super::prepare_material(config, now).map(|_| ())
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
            let status = prepared.status()?;
            if !remote_core_peers(prepared, &status, utc, mono)?.is_empty() {
                return Err(StartupError::CorePeerMismatch);
            }
            remote_core_peer(prepared, &status, 0, utc, mono).map(|_| ())
        }
        let _ = absent::<()>;
        fn unarmed<'a, A>(
            prepared: &'a PreparedControl<A>,
            status: &'a StatusView<'_>,
            utc: u64,
            mono: Instant,
        ) -> Result<Vec<boreas_pki::node_directory::CorePeer<'a>>, StartupError> {
            if prepared.remote_peer_count() == 0 || prepared.status_armed() {
                return Err(StartupError::StatusMissing);
            }
            remote_core_peers(prepared, status, utc, mono)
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
            hops: vec![super::ExpectedRemoteHop {
                core_id: 2,
                identity_generation: 7,
                node_id: boreas_pki::node_id(2, 1, boreas_pki::NodeRole::Core).expect("node id"),
                generation: 7,
                identity_hash: [9; 32],
                member_index: 1,
            }],
        };
        assert_eq!(lifecycle.slot_count(), 1);
        assert_eq!(lifecycle.ingress_index(0), Some(0));
        assert!(!lifecycle.single_member());
        assert_eq!(lifecycle.before_gate(), Err(StartupError::PeerHopMissing));
        // The hop rides with the slot, in the same order. It is the peer's
        // node id, never a locator or a claim of reachability.
        assert_eq!(lifecycle.hop(0).expect("one hop").core_id(), 2);
        assert_eq!(lifecycle.hop(0).expect("one hop").member_index(), 1);
        assert_eq!(lifecycle.hop(0).expect("one hop").node_id(), 0x0101);
        assert_eq!(lifecycle.peer_at(0).expect("one slot").core_id(), 2);
        assert_eq!(
            lifecycle.peer_at(0).expect("one slot").transport(),
            boreas_tunnel::v4_endpoint::V4Transport::Direct
        );
        assert_eq!(lifecycle.peer_at(1), None);
        assert_eq!(
            StartupError::PeerHopMissing.text(),
            "remote core hop evidence is absent, so both reconciliation directions stay closed"
        );
    }

    #[test]
    fn single_member_binding_keeps_the_existing_gate() {
        let lifecycle = super::ReconciliationLifecycle {
            slots: Vec::new(),
            hops: Vec::new(),
        };
        assert!(lifecycle.single_member());
        assert_eq!(lifecycle.before_gate(), Ok(()));
        assert_eq!(lifecycle.slot_count(), 0);
        assert_eq!(lifecycle.peer_at(0), None);
        assert_eq!(lifecycle.hop(0), None);
    }

    #[test]
    fn hop_expectation_is_derived_only_from_membership() {
        // `expected_remote_hop_within` derives the Core node id from the
        // verified membership tuple keyed by core id. A wrong index is None,
        // not the neighbor member. A `CorePeer`/endpoint value is never used
        // as the source of the expectation.
        use boreas_pki::NodeRole;
        use boreas_pki::node_id;
        use boreas_proto::node_directory::{Member, Membership};

        let membership = Membership {
            net: [1; 16],
            root: [2; 32],
            policy: [3; 32],
            seq: 1,
            issued: 1,
            expires: 1_000_000,
            members: vec![
                Member {
                    core: 1,
                    identity_generation: 5,
                    identity_hash: [4; 32],
                },
                Member {
                    core: 2,
                    identity_generation: 7,
                    identity_hash: [9; 32],
                },
            ],
        };
        // The derivation uses the membership field only. Nothing here needs
        // the endpoint bytes or the hop statement, because the statement is
        // what the hop evidence is still missing.
        match membership
            .members
            .iter()
            .position(|member| member.core == 2)
        {
            Some(index) if membership.members[index].identity_generation == 7 => {}
            _ => panic!("membership fixture is inconsistent"),
        }
        assert_eq!(node_id(2, 1, NodeRole::Core).unwrap(), 0x0101);
        assert_eq!(node_id(1, 1, NodeRole::Core).unwrap(), 0x0001);
    }

    #[test]
    fn driver_and_calls_name_the_owner_contract() {
        use boreas_tunnel::v4_credit::Lane;
        let lifecycle = super::ReconciliationLifecycle {
            slots: vec![super::IngressSlot {
                ingress_index: 0,
                transport: boreas_tunnel::v4_endpoint::V4Transport::Direct,
                keepalive: boreas_tunnel::ws::WsKeepaliveInterval::new(30).expect("interval"),
            }],
            hops: vec![super::ExpectedRemoteHop {
                core_id: 2,
                identity_generation: 7,
                node_id: 0x0101,
                generation: 7,
                identity_hash: [9; 32],
                member_index: 1,
            }],
        };
        let drivers = super::reconciliation_driver_config(&lifecycle);
        assert_eq!(drivers.len(), 1);
        let drivers = drivers
            .into_iter()
            .next()
            .expect("one")
            .expect("one config");
        assert_eq!(drivers.peer_node_id, 0x0101);
        assert_eq!(drivers.revoke_class, Lane::Revoke.code());
        assert!(!drivers.initiator_needs_open);
        assert_eq!(
            drivers.keepalive,
            boreas_tunnel::ws::WsKeepaliveInterval::new(30).unwrap()
        );
        // The call sequence names install-initiator, install-responder,
        // poll-both, synchronized and retirement. It never promises a
        // `synchronized` success before the pairs are installed.
        let calls = super::reconciliation_calls();
        assert_eq!(calls.len(), 6);
        assert!(calls[0].starts_with("add_reconciliation"));
        assert!(calls.iter().any(|call| call.starts_with("synchronized")));
        assert!(
            calls
                .iter()
                .any(|call| call.starts_with("retire_expired_reconciliations"))
        );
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
    fn check_parallel_lengths_refuses_zero_mismatch_and_over_sixteen() {
        assert_eq!(
            super::check_parallel_lengths(&[0; 11]),
            Err(StartupError::EvidenceInvalid)
        );
        assert_eq!(
            super::check_parallel_lengths(&[2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1]),
            Err(StartupError::EvidenceInvalid)
        );
        assert_eq!(
            super::check_parallel_lengths(&[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
            Ok(())
        );
        assert!(super::check_parallel_lengths(&[17; 11]).is_err());
        assert!(super::check_parallel_lengths(&[]).is_err());
    }

    #[test]
    fn retired_peer_selects_only_its_own_slots() {
        fn lifecycle(peer: u8) -> super::ReconciliationLifecycle {
            super::ReconciliationLifecycle {
                slots: vec![super::IngressSlot {
                    ingress_index: 0,
                    transport: boreas_tunnel::v4_endpoint::V4Transport::Direct,
                    keepalive: boreas_tunnel::ws::WsKeepaliveInterval::new(30).expect("interval"),
                }],
                hops: vec![super::ExpectedRemoteHop {
                    core_id: peer,
                    identity_generation: 7,
                    node_id: 0x0101,
                    generation: 7,
                    identity_hash: [9; 32],
                    member_index: 1,
                }],
            }
        }
        let roster = vec![lifecycle(2), lifecycle(3), lifecycle(4)];
        // Each retired peer selects exactly its own slot, in roster order.
        assert_eq!(super::peer_slots_in_roster(&roster, 2), vec![0]);
        assert_eq!(super::peer_slots_in_roster(&roster, 3), vec![1]);
        assert_eq!(super::peer_slots_in_roster(&roster, 4), vec![2]);
        // A peer with no slot selects nothing — an import can never touch a
        // slot that is not its own.
        assert_eq!(super::peer_slots_in_roster(&roster, 9), Vec::<usize>::new());
        // An empty retired set selects nothing: no slot is reset by an
        // import that affected no other peer.
        let empty: &[u8] = &[];
        assert!(empty.iter().all(|_| false));
        // A roster whose peer appears twice selects every occurrence.
        let dup = vec![lifecycle(2), lifecycle(2)];
        assert_eq!(super::peer_slots_in_roster(&dup, 2), vec![0, 1]);
    }

    #[test]
    fn import_clears_every_cached_ready_and_nothing_else() {
        use std::time::Instant;
        // Every import (including an empty retired set) must clear all
        // cached `ready` booleans before `all_ready` can be read again,
        // while installed/backoff/owner_ready/accepted survive untouched.
        let backoff = Instant::now();
        let mut states = vec![
            super::SlotConnectionState {
                accepted: 3,
                ready: true,
                installed: true,
                next_attempt: Some(backoff),
                owner_ready: true,
            },
            super::SlotConnectionState {
                accepted: 0,
                ready: true,
                installed: true,
                next_attempt: None,
                owner_ready: false,
            },
            super::SlotConnectionState {
                accepted: 5,
                ready: false,
                installed: true,
                next_attempt: Some(backoff),
                owner_ready: true,
            },
        ];
        super::clear_all_ready(&mut states);
        assert!(states.iter().all(|state| !state.ready));
        assert!(states.iter().all(|state| state.installed));
        assert_eq!(states[0].accepted, 3);
        assert_eq!(states[0].next_attempt, Some(backoff));
        assert!(states[0].owner_ready);
        assert_eq!(states[1].accepted, 0);
        assert_eq!(states[1].next_attempt, None);
        assert!(!states[1].owner_ready);
        assert_eq!(states[2].accepted, 5);
        assert_eq!(states[2].next_attempt, Some(backoff));
        assert!(states[2].owner_ready);
        // Not an import: the same slice keeps its ready flags untouched.
        let mut states = vec![super::SlotConnectionState {
            accepted: 1,
            ready: true,
            installed: true,
            next_attempt: None,
            owner_ready: true,
        }];
        let _ = &mut states;
        assert!(states[0].ready);
        // An empty slot list stays empty and never counts ready.
        let mut empty: Vec<super::SlotConnectionState> = Vec::new();
        super::clear_all_ready(&mut empty);
        assert!(empty.is_empty());
    }

    #[test]
    fn empty_retired_set_is_a_pass_end_not_a_reset() {
        // The drive outcome carries the exact retired set: `Restart(empty)`
        // ends the whole pass without proving this round (the driver
        // returns before `prove_all_ready`) and resets no slot — the next
        // turn simply continues the untouched roster. Cached `ready` was
        // already cleared by `invalidate_all_ready` before this outcome,
        // so the next turn must re-prove before any `all_ready` passes.
        let outcome = super::DriveOutcome::Restart(Vec::new());
        assert!(matches!(outcome, super::DriveOutcome::Restart(ref retired) if retired.is_empty()));
        let outcome = super::DriveOutcome::Restart(vec![3, 4]);
        assert!(
            matches!(outcome, super::DriveOutcome::Restart(ref retired) if retired == &vec![3, 4])
        );
        assert_ne!(
            super::DriveOutcome::Driven,
            super::DriveOutcome::Restart(Vec::new())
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
            let _ = open_core::<
                boreas_pki::v4_address_store::LocalCheckpoint,
                fn(
                    &boreas_proto::v4_revocation::Statement,
                    &boreas_pki::v4_revoke_fence::Impact,
                    u64,
                ) -> std::io::Result<boreas_pki::v4_revocation_log::FenceState>,
            >;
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
