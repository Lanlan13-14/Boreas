//! Narrow, real Linux TUN/address/route application for native v4 startup.
//!
//! This module is deliberately a *last step* after a verified attach. It takes
//! a typed [`VerifiedStaticUsePermit`] (or [`VerifiedDynamicUsePermit`]), the
//! matching [`VerifiedAttachmentGrant`], the validated local [`Routing`] intent,
//! and an authorized typed [`RoutePlan`]. It then:
//!
//! 1. opens exactly one real Linux TUN with a 1280..=1400 MTU;
//! 2. obtains a fresh route snapshot and authorizes the exact plan through
//!    [`execute_route_plan`];
//! 3. assigns only `permit.address()/32` to that TUN;
//! 4. installs only the authorized additions, then removes only exact-owned
//!    routes from the plan, in the executor's safe order;
//! 5. keeps the returned [`LinuxNetGuard`] as the unique owner of the address
//!    and of every route object created by this transaction. Dropping or
//!    [`LinuxNetGuard::shutdown`] attempts exact reverse-order cleanup.
//!
//! No shell is used. Mutating calls invoke an absolute `ip` binary with typed
//! argument vectors (`std::process::Command`, never `sh -c`). Text output is
//! bounded and parsed only for route metadata. There is no default route, no
//! `ip route replace`, and no deletion by prefix alone: the adapter only deletes
//! its own objects, matched by exact instance, install id, owner, epoch, cookie,
//! protocol, metric, realm marker, and TUN device.
//!
//! **Restart boundary:** on a fresh process, routes carrying our route
//! protocol (207) on a Boreas TUN are observed as `Foreign` unless this
//! process created them (ledger identity below). They are never deleted or
//! adopted. A plan that would need to remove such a route is refused before
//! mutation. This is intentional: shutdown/restart reconciliation must leave
//! another instance's routes alone, and must not guess ownership from a
//! shared subnet.
//!
//! The `realm` value passed to `ip route add` is a kernel-side marker only:
//! on Linux, `ip route show -details` does not echo `realm:` for a route
//! (verified in CI: the just-added route parses back with `realm: None`
//! while dev/proto/metric match exactly). Observation therefore never keys
//! identity on the parsed realm; ownership identity is the in-process
//! ledger keyed by (prefix, device, protocol, metric), and the realm is a
//! write-side discriminator retained for `ip route del` matching.
//!
//! The adapter refuses atomic replacement. A plan requiring a replace operation
//! fails before any route mutation rather than deleting the old working route
//! first or using an unreviewed `ip route replace`.
//!
//! This module does not read route configuration from a state directory. The
//! caller supplies the authorized plan and validated local intent; missing
//! signed peer/core routes are refused, never fabricated.

#![allow(
    dead_code,
    reason = "run.rs wiring consumes this narrow applier in the next integration step"
)]

use std::{
    collections::BTreeMap,
    error, fmt,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
};

use boreas_pki::{
    v4_attach::VerifiedAttachmentGrant, v4_dynamic_lease::VerifiedDynamicUsePermit,
    v4_static_permit::VerifiedStaticUsePermit,
};
use boreas_tun::v4_route_plan::ProtectedKind;
use boreas_tun::{
    linux::{LinuxTunDevice, LinuxTunQueue, TunConfig},
    v4_route_apply::{
        AdapterError, AtomicReplaceCapability, AuthenticatedSession, ExactOwnedRoute,
        ExecutionAuthorization, RouteGeneration, RouteInstallSpec, RouteOsAdapter, RouteSnapshot,
        SessionGuard, TransactionFailure, TransactionId, TransactionOutcome, execute_route_plan,
    },
    v4_route_plan::{
        AddressPermit, InstalledOwner, InstalledRoute, LocalIntent, PlanInput, ProtectedPrefix,
        Removal, RouteGrant, RouteOwnership, RoutePlan, RoutePolicy, SessionAccess, V4Prefix,
        plan_route_changes,
    },
};

use super::model::{Cidr, Routing};

/// Smallest MTU accepted by the native v4 Linux applier.
pub const MIN_LINUX_TUN_MTU: usize = 1280;
/// Largest MTU accepted by the native v4 Linux applier.
pub const MAX_LINUX_TUN_MTU: usize = 1400;
/// Route protocol used only for Boreas-owned routes in the main table.
pub const BOREAS_ROUTE_PROTOCOL: u8 = 207;

const MAX_IP_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_IP_STDERR_BYTES: usize = 16 * 1024;
const IFNAMSIZ: usize = 16;
const IP_CANDIDATES: &[&str] = &[
    "/usr/sbin/ip",
    "/sbin/ip",
    "/usr/bin/ip",
    "/bin/ip",
    "/usr/local/sbin/ip",
    "/usr/local/bin/ip",
];

/// TUN creation settings. `provisioned` selects
/// [`LinuxTunDevice::open_provisioned`] for CI; otherwise
/// [`LinuxTunDevice::create`] is used. `name = None` asks the kernel for a
/// `boreas%d` name on the create path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxTunSettings {
    pub name: Option<String>,
    pub mtu: usize,
    pub provisioned: bool,
    /// Allow [`LinuxTunDevice::attach_queue`]: one interface, several queues
    /// that different threads may read and write independently.
    pub multi_queue: bool,
}

impl LinuxTunSettings {
    pub fn create(name: Option<String>, mtu: usize) -> Self {
        Self {
            name,
            mtu,
            provisioned: false,
            multi_queue: false,
        }
    }

    pub fn provisioned(name: String, mtu: usize) -> Self {
        Self {
            name: Some(name),
            mtu,
            provisioned: true,
            multi_queue: false,
        }
    }
}

/// Typed `ip` operation for error reporting. No command text is exposed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpOperation {
    RouteShow,
    RouteAdd,
    RouteDelete,
    AddressShow,
    AddressAdd,
    AddressDelete,
    LinkUp,
}

/// One independently verified planning input that must exist before a caller
/// may build the [`RoutePlan`] handed to [`apply_static_network`].
///
/// These are planning inputs, not apply inputs: `apply_static_network` takes
/// its own fresh OS snapshot, rechecks the permit/attachment generation, and
/// reauthorizes the exact plan before any mutation. A plan built without them
/// would be fabricated route authority, so callers must fail closed until
/// every one of these has a real verified source. `run.rs` now builds the
/// plan from a root-authorized `RouteGrant` via
/// `route_authority::build_verified_route_plan_checked`, which supplies the
/// verified grants/ownerships, the live policy/session state, and the
/// caller-proven protected prefixes, so this enum survives only as the
/// diagnostic vocabulary of [`LinuxNetError::RouteAuthorityUnavailable`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteAuthorityPrerequisite {
    /// Caller-verified, still-valid signed `RouteGrant` evidence covering the
    /// local `Routing.accept` prefixes, bound to this network and session.
    VerifiedRouteGrants,
    /// Caller-verified `RouteOwnership` evidence whose `ownership_hash`
    /// matches each grant. No hash may be invented by the caller.
    VerifiedRouteOwnerships,
    /// The current network policy (policy epoch plus allowlist) and the
    /// current session/access state, read from the live authority owner on
    /// every apply, never from a cached plan-time copy.
    CurrentPolicyAndSessionAccess,
    /// The caller-proven complete protected-prefix list (management, LAN,
    /// host, and policy routes). No protected range is implicit.
    ProtectedPrefixes,
    /// A pre-planning OS route snapshot used as `PlanInput.existing_routes`,
    /// so the planner can refuse foreign-route conflicts before any mutation.
    /// `apply_static_network` still takes a second fresh snapshot at apply.
    PrePlanningRouteSnapshot,
}

/// Why the narrow Linux TUN/route application refused or failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinuxNetError {
    InvalidTunSettings,
    Tun,
    IpToolMissing,
    IpOutputTooLarge,
    IpCommand {
        operation: IpOperation,
    },
    InvalidPermit,
    AttachmentMismatch,
    InvalidAddress,
    ForeignAddress,
    AddressPostconditionFailed,
    InvalidIntent,
    DefaultRouteRefused,
    PlanNetworkMismatch,
    PlanInstanceInvalid,
    PlanInputTooLarge,
    IntentNotAuthorized {
        prefix: V4Prefix,
    },
    AdvertiseNotAuthorized {
        prefix: V4Prefix,
    },
    OverlayRouteMissing,
    RemovalConflict {
        prefix: V4Prefix,
    },
    Adapter(AdapterError),
    Authorization(boreas_tun::v4_route_apply::AuthorizationError),
    Transaction(Box<TransactionFailure>),
    /// A production caller tried to reach real route apply without the
    /// independently verified planning inputs in
    /// [`RouteAuthorityPrerequisite`]. This is fail-close evidence, not a
    /// Linux/TUN failure: neither the grants nor the ownerships were
    /// fabricated, and `run.rs` must surface it as a requirement instead of
    /// passing an empty or hand-built [`RoutePlan`]. With a verified
    /// `RouteGrant` present, `run.rs` builds the plan before apply and this
    /// error is unreachable on that path.
    RouteAuthorityUnavailable {
        missing: RouteAuthorityPrerequisite,
    },
}

impl LinuxNetError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidTunSettings => "E_LINUX_NET_TUN_SETTINGS",
            Self::Tun => "E_LINUX_NET_TUN",
            Self::IpToolMissing => "E_LINUX_NET_IP_TOOL_MISSING",
            Self::IpOutputTooLarge => "E_LINUX_NET_IP_OUTPUT",
            Self::IpCommand { .. } => "E_LINUX_NET_IP_COMMAND",
            Self::InvalidPermit => "E_LINUX_NET_PERMIT",
            Self::AttachmentMismatch => "E_LINUX_NET_ATTACHMENT",
            Self::InvalidAddress | Self::ForeignAddress | Self::AddressPostconditionFailed => {
                "E_LINUX_NET_ADDRESS"
            }
            Self::InvalidIntent => "E_LINUX_NET_INTENT_INVALID",
            Self::DefaultRouteRefused => "E_LINUX_NET_DEFAULT_ROUTE",
            Self::PlanNetworkMismatch | Self::PlanInstanceInvalid => "E_LINUX_NET_PLAN_OWNER",
            Self::PlanInputTooLarge => "E_LINUX_NET_PLAN_TOO_LARGE",
            Self::IntentNotAuthorized { .. } => "E_LINUX_NET_INTENT",
            Self::AdvertiseNotAuthorized { .. } => "E_LINUX_NET_ADVERTISE",
            Self::OverlayRouteMissing => "E_LINUX_NET_OVERLAY_MISSING",
            Self::RemovalConflict { .. } => "E_LINUX_NET_REMOVAL_CONFLICT",
            Self::Adapter(_) => "E_LINUX_NET_ADAPTER",
            Self::Authorization(_) => "E_LINUX_NET_AUTH",
            Self::Transaction(_) => "E_LINUX_NET_TRANSACTION",
            Self::RouteAuthorityUnavailable { .. } => "E_LINUX_NET_ROUTE_AUTHORITY",
        }
    }
}

impl fmt::Display for LinuxNetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl error::Error for LinuxNetError {}

/// Exact cleanup result. `not_cleaned` contains only route objects this process
/// created and failed to delete; no foreign route is ever listed or removed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LinuxCleanupReport {
    pub removed_routes: usize,
    pub not_cleaned: Vec<RouteInstallSpec>,
    pub address_removed: bool,
    pub address_failed: bool,
}

impl LinuxCleanupReport {
    pub fn is_clean(&self) -> bool {
        self.not_cleaned.is_empty() && !self.address_failed
    }
}

/// Records whether all owned network resources have been verified clean.
/// Failed cleanup is deliberately not memoized: a later shutdown/Drop attempt
/// retries only resources that are still tracked as owned.
#[derive(Default)]
struct CleanupState {
    completed_report: Option<LinuxCleanupReport>,
}

impl CleanupState {
    fn run(&mut self, cleanup: impl FnOnce() -> LinuxCleanupReport) -> LinuxCleanupReport {
        if let Some(report) = &self.completed_report {
            return report.clone();
        }
        let report = cleanup();
        if report.is_clean() {
            self.completed_report = Some(report.clone());
        }
        report
    }
}

/// Typed failure returned after all safe cleanup has been attempted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxNetFailure {
    pub error: LinuxNetError,
    pub cleanup: LinuxCleanupReport,
}

impl LinuxNetFailure {
    pub fn code(&self) -> &'static str {
        self.error.code()
    }

    pub fn is_clean(&self) -> bool {
        self.cleanup.is_clean()
    }
}

impl fmt::Display for LinuxNetFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The error code stays first for any machine consumers; the typed
        // detail follows so a fail-closed refusal remains diagnosable from
        // production logs (e.g. which route-plan preflight failed) without
        // ever downgrading the failure to a warning.
        match &self.error {
            LinuxNetError::Transaction(failure) => {
                write!(f, "{}: {:?}", self.error.code(), failure.error)
            }
            LinuxNetError::Authorization(error) => {
                write!(f, "{}: {:?}", self.error.code(), error)
            }
            LinuxNetError::Adapter(error) => {
                write!(f, "{}: {:?}", self.error.code(), error)
            }
            _ => f.write_str(self.error.code()),
        }
    }
}

impl error::Error for LinuxNetFailure {}

/// Owner of one TUN/address/route transaction.
///
/// The queue is retained here until the caller takes it with
/// [`Self::take_queue`]. The guard keeps the device manager alive, and remains
/// responsible for exact address/route cleanup even after the queue is taken.
pub struct LinuxNetGuard {
    device: Arc<LinuxTunDevice>,
    queue: Option<LinuxTunQueue>,
    adapter: IpRouteAdapter,
    address: Ipv4Addr,
    address_owned: bool,
    cleanup: CleanupState,
}

impl LinuxNetGuard {
    pub fn device(&self) -> &Arc<LinuxTunDevice> {
        &self.device
    }

    pub fn tun_name(&self) -> &str {
        &self.adapter.tun_name
    }

    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// Number of route objects created by this process and still owned by this
    /// guard. This is the live retention ledger, so a partial cleanup and a
    /// partial rollback are reflected immediately instead of reporting the
    /// committed peak. This is not a count of foreign routes in the table.
    pub fn installed_routes(&self) -> usize {
        self.adapter.created_count()
    }

    /// Move the packet queue to the caller while retaining ownership of the
    /// interface descriptor and cleanup ledger.
    pub fn take_queue(&mut self) -> Option<LinuxTunQueue> {
        self.queue.take()
    }

    /// Remove exactly the routes and address this transaction created, routes
    /// first in reverse creation order and then the address. Foreign routes and
    /// a pre-existing matching address are never removed.
    pub fn shutdown(&mut self) -> LinuxCleanupReport {
        let adapter = &mut self.adapter;
        let address = self.address;
        let address_owned = self.address_owned;
        self.cleanup.run(|| {
            let mut report = adapter.cleanup_created();
            if address_owned {
                let _ = adapter.runner.delete_address(address, &adapter.tun_name);
                match adapter.runner.read_addresses() {
                    Ok(addresses) => {
                        let still_present = addresses.iter().any(|item| {
                            item.ifname == adapter.tun_name
                                && item.address == address
                                && item.prefix_len == 32
                        });
                        report.address_removed = !still_present;
                        report.address_failed = still_present;
                    }
                    Err(_) => report.address_failed = true,
                }
            }
            report
        })
    }
}

impl Drop for LinuxNetGuard {
    fn drop(&mut self) {
        if self.cleanup.completed_report.is_none() {
            let _ = self.shutdown();
        }
    }
}

/// Everything the caller must have independently verified before it may
/// build the [`RoutePlan`] handed to [`apply_static_network`].
///
/// `apply_static_network` takes its own fresh OS snapshot a second time,
/// rechecks the permit/attachment generation, and reauthorizes the exact
/// plan before any mutation, so `existing_routes` here is only the
/// pre-planning snapshot the planner uses for foreign-route refusal; it is
/// never the apply-time authorization snapshot. No field may be fabricated:
/// `grants` and `ownerships` must come from signed objects verified with the
/// network's `ManagementTrust`, and `policy`, `session`, and `address` must
/// come from the live authority owner on this call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedRouteBuildInput {
    /// The caller's local intent translation: `accept` plus `accept_overlay`
    /// (from this `Routing`) become `LocalIntent.accept`; `advertise` is
    /// carried only as a rejected export candidate. A default addition is
    /// never implied.
    pub intent: LocalIntent,
    /// Current network policy allowlist and epoch.
    pub policy: RoutePolicy,
    /// Independently verified, still-valid signed grants.
    pub grants: Vec<RouteGrant>,
    /// Independently verified ownerships matching those grants.
    pub ownerships: Vec<RouteOwnership>,
    /// Current session/access state for this exact session.
    pub session: SessionAccess,
    /// Whether this exact `StaticUsePermit` is still valid.
    pub address: AddressPermit,
    /// Pre-planning OS route snapshot; see the type doc above.
    pub existing_routes: Vec<InstalledRoute>,
    /// Caller-proven complete protected-prefix list.
    pub protected_prefixes: Vec<ProtectedPrefix>,
}

/// Pure planning bridge from independently verified inputs to the exact
/// [`RoutePlan`] consumed by [`apply_static_network`].
///
/// This constructs no grant or ownership and performs no snapshot: the
/// caller supplies all of those, so any missing authority is the caller's
/// fail-close refusal, never an invented default here. `instance_id` is the
/// caller's assignment scope already validated by [`apply_static_network`];
/// zero is refused.
pub fn plan_local_routes(
    network_id: [u8; 16],
    instance_id: [u8; 16],
    input: &VerifiedRouteBuildInput,
) -> Result<RoutePlan, LinuxNetError> {
    if network_id == [0; 16] || instance_id == [0; 16] {
        return Err(LinuxNetError::PlanInstanceInvalid);
    }
    plan_route_changes(&PlanInput {
        network_id,
        instance_id,
        intent: input.intent.clone(),
        policy: input.policy.clone(),
        grants: input.grants.clone(),
        ownerships: input.ownerships.clone(),
        session: input.session.clone(),
        address: input.address,
        existing_routes: input.existing_routes.clone(),
        protected_prefixes: input.protected_prefixes.clone(),
    })
    .map_err(|error| match error {
        boreas_tun::v4_route_plan::PlanError::ZeroInstanceId => LinuxNetError::PlanInstanceInvalid,
        boreas_tun::v4_route_plan::PlanError::InputTooLarge { .. } => {
            LinuxNetError::PlanInputTooLarge
        }
    })
}

/// Apply one verified static Edge network transaction.
///
/// This function is reached only after a real attach handoff. It performs no
/// network dialing, no trust verification, and no dynamic address allocation.
///
/// `plan` must be the caller's authorized typed plan. The function reauthorizes
/// it against the live OS snapshot, the verified permit/attachment generation,
/// and the current caller guard before any route mutation.
pub fn apply_static_network(
    permit: &VerifiedStaticUsePermit,
    attachment: &VerifiedAttachmentGrant,
    routing: &Routing,
    plan: &RoutePlan,
    tun: LinuxTunSettings,
    now_us: u64,
) -> Result<LinuxNetGuard, LinuxNetFailure> {
    let accepted = validate_inputs(permit, attachment, routing, plan, now_us)
        .map_err(failure_without_cleanup)?;
    validate_tun_settings(&tun).map_err(failure_without_cleanup)?;
    let runner =
        IpRunner::locate().ok_or_else(|| failure_without_cleanup(LinuxNetError::IpToolMissing))?;
    let (device, queue) = open_tun(&tun).map_err(failure_without_cleanup)?;
    let tun_name = device.name().to_owned();
    let adapter = IpRouteAdapter::new(runner, tun_name);
    let mut guard = LinuxNetGuard {
        device,
        queue: Some(queue),
        adapter,
        address: accepted.address,
        address_owned: false,
        cleanup: CleanupState::default(),
    };

    let snapshot = match guard.adapter.observe_routes() {
        Ok(snapshot) => snapshot,
        Err(error) => return Err(fail_guard(guard, LinuxNetError::Adapter(error))),
    };
    if let Err(error) = check_removal_ownership(plan, &snapshot) {
        return Err(fail_guard(guard, error));
    }

    let session = PermitSession {
        input: accepted,
        now_us,
    };
    let guard_borrow = SessionGuard::new(&session);
    let authorization = match ExecutionAuthorization::authorize(
        plan,
        accepted.generation,
        accepted.transaction_id,
        &guard_borrow,
        snapshot,
    ) {
        Ok(authorization) => authorization,
        Err(error) => return Err(fail_guard(guard, LinuxNetError::Authorization(error))),
    };

    if let Err(error) = guard.install_address() {
        return Err(fail_guard(guard, error));
    }

    match execute_route_plan(plan, &authorization, &guard_borrow, &mut guard.adapter) {
        TransactionOutcome::Committed(_) | TransactionOutcome::Noop(_) => {
            let _ = guard.installed_routes();
            Ok(guard)
        }
        TransactionOutcome::Failed(failure) => Err(fail_guard(
            guard,
            LinuxNetError::Transaction(Box::new(failure)),
        )),
    }
}

/// Install an Edge's lease address TUN (already configured by `apply_*_network`)
/// or a Core's protocol-defined overlay VIP (`expected_vip(core_id, 1, Core)`)
/// on a fresh TUN, returning a `LinuxNetGuard` owning its address for cleanup.
/// No forwarding routes are added by this helper.
pub fn install_overlay_vip_tun(
    vip: Ipv4Addr,
    tun: LinuxTunSettings,
) -> Result<LinuxNetGuard, LinuxNetFailure> {
    validate_tun_settings(&tun).map_err(failure_without_cleanup)?;
    if vip.is_multicast() || vip.is_broadcast() || vip.is_unspecified() || vip.is_loopback() {
        return Err(failure_without_cleanup(LinuxNetError::InvalidIntent));
    }
    let runner =
        IpRunner::locate().ok_or_else(|| failure_without_cleanup(LinuxNetError::IpToolMissing))?;
    let (device, queue) = open_tun(&tun).map_err(failure_without_cleanup)?;
    let tun_name = device.name().to_owned();
    let adapter = IpRouteAdapter::new(runner, tun_name);
    let mut guard = LinuxNetGuard {
        device,
        queue: Some(queue),
        adapter,
        address: vip,
        address_owned: false,
        cleanup: CleanupState::default(),
    };
    if let Err(error) = guard.install_address() {
        return Err(fail_guard(guard, error));
    }
    Ok(guard)
}


struct CoreAuthenticatedSession {
    generation: boreas_tun::v4_route_apply::RouteGeneration,
}
impl boreas_tun::v4_route_apply::AuthenticatedSession for CoreAuthenticatedSession {
    fn is_current(&self) -> bool { true }
    fn generation(&self) -> boreas_tun::v4_route_apply::RouteGeneration { self.generation }
}

/// Install a Core's overlay VIP on its TUN and apply a verified `RoutePlan`
/// (built from root-authorized `RouteGrant`s) to `CoreTunHub` for packet forwarding.
/// All created routes and the address are tracked by `LinuxNetGuard` for cleanup.
#[allow(clippy::too_many_arguments)]
pub fn apply_core_overlay_network(
    core_vip: Ipv4Addr,
    plan: &RoutePlan,
    network_id: [u8; 16],
    instance_id: [u8; 16],
    session_id: [u8; 16],
    policy_epoch: u64,
    access_epoch: u64,
    tun: LinuxTunSettings,
) -> Result<LinuxNetGuard, LinuxNetFailure> {
    use boreas_tun::v4_route_apply::{
        ExecutionAuthorization, RouteGeneration, SessionGuard, TransactionId, execute_route_plan,
    };
    validate_tun_settings(&tun).map_err(failure_without_cleanup)?;
    let runner =
        IpRunner::locate().ok_or_else(|| failure_without_cleanup(LinuxNetError::IpToolMissing))?;
    let (device, queue) = open_tun(&tun).map_err(failure_without_cleanup)?;
    let tun_name = device.name().to_owned();
    let adapter = IpRouteAdapter::new(runner, tun_name);
    let mut guard = LinuxNetGuard {
        device,
        queue: Some(queue),
        adapter,
        address: core_vip,
        address_owned: false,
        cleanup: CleanupState::default(),
    };
    let snapshot = match guard.adapter.observe_routes() {
        Ok(s) => s,
        Err(e) => return Err(fail_guard(guard, LinuxNetError::Adapter(e))),
    };
    let generation = RouteGeneration {
        network_id,
        instance_id,
        session_id,
        policy_epoch,
        access_epoch,
        authorization_epoch: 1,
    };
    let caller = CoreAuthenticatedSession { generation };
    let session_guard = SessionGuard::new(&caller);
    let tx_id = TransactionId::new(session_id).unwrap_or_else(|| {
        TransactionId::new([1u8; 16]).expect("non-zero transaction id")
    });
    let authorization = match ExecutionAuthorization::authorize(
        plan, generation, tx_id, &session_guard, snapshot,
    ) {
        Ok(a) => a,
        Err(e) => return Err(fail_guard(guard, LinuxNetError::Authorization(e))),
    };
    if let Err(e) = guard.install_address() {
        return Err(fail_guard(guard, e));
    }
    match execute_route_plan(plan, &authorization, &session_guard, &mut guard.adapter) {
        TransactionOutcome::Committed(_) | TransactionOutcome::Noop(_) => Ok(guard),
        TransactionOutcome::Failed(f) => Err(fail_guard(guard, LinuxNetError::Transaction(Box::new(f)))),
    }
}

/// Apply one verified dynamic-lease Edge network transaction.
///
/// Reached only after a real dynamic attach/lease handoff. This is the
/// dynamic twin of [`apply_static_network`], but its identity is a
/// [`VerifiedDynamicUsePermit`] built solely from a `verify_envelope`-verified
/// lease plus the verified attachment; it is never a
/// `VerifiedStaticUsePermit`, and the lease must not be treated as the static
/// permit or its database.
///
/// `instance_id` is the caller-owned local instance scope (for example the
/// enrollment/instance id of the attached Edge), supplied explicitly by the
/// caller. It must be non-zero. It is deliberately *not* derived here: it
/// must never be the lease id, because the lease id identifies the allocator
/// object, not this local configuration scope, and conflating the two would
/// let the network move the instance identity between installs.
///
/// `plan` drives the exact same route transaction as
/// [`apply_static_network`]. A non-empty plan is authorized through
/// [`execute_route_plan`] and mutates routes; an empty plan installs only the
/// TUN and the lease address and creates no output route, so no signed
/// [`RouteGrant`]/[`RouteOwnership`] evidence is needed for it. Non-empty
/// plans reach this function only after `run.rs` built them from a
/// root-authorized `RouteGrant` bound to the attached node
/// (`build_verified_route_plan_checked`); the apply layer still reauthorizes
/// the exact plan against a fresh snapshot, and `validate_intent` rechecks
/// every addition against the local `routing.accept` covers-semantics (or,
/// for an empty local intent, accepts the already-verified additions).
/// Never trim a non-empty plan to empty to "make it install" — that would
/// drop part of the local intent.
///
/// Validity: the permit/attachment window check reuses the effective window
/// the PKI computed (the lease ∩ attachment intersection), so an expired
/// lease or an expired attachment can never install. `now_us` is the trusted
/// clock sample for this call.
pub fn apply_dynamic_network(
    permit: &VerifiedDynamicUsePermit,
    attachment: &VerifiedAttachmentGrant,
    routing: &Routing,
    plan: &RoutePlan,
    instance_id: [u8; 16],
    tun: LinuxTunSettings,
    now_us: u64,
) -> Result<LinuxNetGuard, LinuxNetFailure> {
    let accepted =
        validate_dynamic_inputs(permit, attachment, routing, plan, instance_id, now_us)
            .map_err(failure_without_cleanup)?;
    validate_tun_settings(&tun).map_err(failure_without_cleanup)?;
    let runner =
        IpRunner::locate().ok_or_else(|| failure_without_cleanup(LinuxNetError::IpToolMissing))?;
    let (device, queue) = open_tun(&tun).map_err(failure_without_cleanup)?;
    let tun_name = device.name().to_owned();
    let adapter = IpRouteAdapter::new(runner, tun_name);
    let mut guard = LinuxNetGuard {
        device,
        queue: Some(queue),
        adapter,
        address: accepted.address,
        address_owned: false,
        cleanup: CleanupState::default(),
    };

    let snapshot = match guard.adapter.observe_routes() {
        Ok(snapshot) => snapshot,
        Err(error) => return Err(fail_guard(guard, LinuxNetError::Adapter(error))),
    };
    if let Err(error) = check_removal_ownership(plan, &snapshot) {
        return Err(fail_guard(guard, error));
    }

    let session = PermitSession {
        input: accepted,
        now_us,
    };
    let guard_borrow = SessionGuard::new(&session);
    let authorization = match ExecutionAuthorization::authorize(
        plan,
        accepted.generation,
        accepted.transaction_id,
        &guard_borrow,
        snapshot,
    ) {
        Ok(authorization) => authorization,
        Err(error) => return Err(fail_guard(guard, LinuxNetError::Authorization(error))),
    };

    if let Err(error) = guard.install_address() {
        return Err(fail_guard(guard, error));
    }

    match execute_route_plan(plan, &authorization, &guard_borrow, &mut guard.adapter) {
        TransactionOutcome::Committed(_) | TransactionOutcome::Noop(_) => {
            let _ = guard.installed_routes();
            Ok(guard)
        }
        TransactionOutcome::Failed(failure) => Err(fail_guard(
            guard,
            LinuxNetError::Transaction(Box::new(failure)),
        )),
    }
}

fn validate_dynamic_inputs(
    permit: &VerifiedDynamicUsePermit,
    attachment: &VerifiedAttachmentGrant,
    routing: &Routing,
    plan: &RoutePlan,
    instance_id: [u8; 16],
    now_us: u64,
) -> Result<AcceptedInput, LinuxNetError> {
    let facts = DynamicInstallFacts {
        net_id: permit.net_id(),
        lease_id: permit.lease_id(),
        session_id: permit.session_id(),
        address: permit.address(),
        subject_hash: permit.subject_hash(),
        target_core_id: permit.target_core_id(),
        target_core_generation: permit.target_core_generation(),
        identity_generation: permit.identity_generation(),
        access_epoch: permit.access_epoch(),
        attach_epoch: permit.attach_epoch(),
        allocator_epoch: permit.allocator_epoch(),
        lease_epoch: permit.lease_epoch(),
        permit_validity: permit.validity(),
        attachment_net_id: attachment.net_id(),
        attachment_subject_hash: attachment.subject_hash(),
        attachment_session_id: attachment.session_id().as_bytes(),
        attachment_identity_generation: attachment.identity_generation(),
        attachment_access_epoch: attachment.access_epoch(),
        attachment_attach_epoch: attachment.attach_epoch(),
        attachment_target_core_id: attachment.target_core_id(),
        attachment_target_core_generation: attachment.target_core_generation(),
        attachment_validity: attachment.validity(),
    };
    let (permit_not_before, permit_expires, attachment_not_before, attachment_expires) =
        check_dynamic_install_facts(&facts, instance_id, now_us)?;
    let address = Ipv4Addr::from(facts.address);
    let network_id = facts.net_id;
    let (owner_network, owner_instance) = plan_owner_for_ids(plan, network_id, instance_id)?;
    if owner_instance != instance_id {
        return Err(LinuxNetError::PlanInstanceInvalid);
    }
    let policy_epoch = plan
        .additions
        .iter()
        .map(|route| route.policy_epoch)
        .max()
        .unwrap_or(0);
    let generation = RouteGeneration {
        network_id: owner_network,
        instance_id: owner_instance,
        session_id: facts.session_id,
        policy_epoch,
        access_epoch: facts.access_epoch,
        authorization_epoch: facts.lease_epoch,
    };
    let transaction_id =
        TransactionId::new(facts.lease_id).ok_or(LinuxNetError::InvalidPermit)?;

    refuse_default_routes(plan)?;
    validate_intent(routing, address, plan)?;

    Ok(AcceptedInput {
        address,
        generation,
        transaction_id,
        permit_not_before,
        permit_expires,
        attachment_not_before,
        attachment_expires,
        network_id,
        permit_session_id: facts.session_id,
    })
}

/// Pure facts of a dynamic use permit plus its attachment, enough for the
/// install gate's binding checks without either verified token. This is
/// the exact projection [`validate_dynamic_inputs`] validates; tests use
/// it to exercise the refusal matrix without needing ML-DSA key material,
/// which is unavailable on hosts whose OpenSSL lacks ML-DSA-65.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DynamicInstallFacts {
    net_id: [u8; 16],
    lease_id: [u8; 16],
    session_id: [u8; 16],
    address: [u8; 4],
    subject_hash: [u8; 32],
    target_core_id: u8,
    target_core_generation: u64,
    identity_generation: u64,
    access_epoch: u64,
    attach_epoch: u64,
    allocator_epoch: u64,
    lease_epoch: u64,
    permit_validity: (u64, u64),
    attachment_net_id: [u8; 16],
    attachment_subject_hash: [u8; 32],
    attachment_session_id: [u8; 16],
    attachment_identity_generation: u64,
    attachment_access_epoch: u64,
    attachment_attach_epoch: u64,
    attachment_target_core_id: u8,
    attachment_target_core_generation: u64,
    attachment_validity: (u64, u64),
}

/// The refusal matrix of [`validate_dynamic_inputs`] over pure facts.
/// Returns the two validity windows on success.
/// `instance_id` is the caller-supplied local instance scope; it is never
/// derived here, and it must never be the lease id.
fn check_dynamic_install_facts(
    facts: &DynamicInstallFacts,
    instance_id: [u8; 16],
    now_us: u64,
) -> Result<(u64, u64, u64, u64), LinuxNetError> {
    if instance_id == [0; 16] {
        return Err(LinuxNetError::PlanInstanceInvalid);
    }
    if facts.net_id == [0; 16]
        || facts.lease_id == [0; 16]
        || facts.session_id == [0; 16]
        || facts.lease_epoch == 0
        || facts.allocator_epoch == 0
        || facts.identity_generation == 0
        || facts.access_epoch == 0
        || facts.attach_epoch == 0
        || facts.target_core_generation == 0
    {
        return Err(LinuxNetError::InvalidPermit);
    }
    if facts.attachment_net_id != facts.net_id
        || facts.attachment_subject_hash != facts.subject_hash
        || facts.attachment_session_id != facts.session_id
        || facts.attachment_identity_generation != facts.identity_generation
        || facts.attachment_access_epoch != facts.access_epoch
        || facts.attachment_attach_epoch != facts.attach_epoch
        || facts.attachment_target_core_id != facts.target_core_id
        || facts.attachment_target_core_generation != facts.target_core_generation
    {
        return Err(LinuxNetError::AttachmentMismatch);
    }
    if facts.lease_id == instance_id {
        return Err(LinuxNetError::InvalidPermit);
    }
    let (permit_not_before, permit_expires) = facts.permit_validity;
    let (attachment_not_before, attachment_expires) = facts.attachment_validity;
    if now_us < permit_not_before
        || now_us >= permit_expires
        || now_us < attachment_not_before
        || now_us >= attachment_expires
    {
        return Err(LinuxNetError::InvalidPermit);
    }
    let address = Ipv4Addr::from(facts.address);
    if address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_loopback()
    {
        return Err(LinuxNetError::InvalidAddress);
    }
    Ok((
        permit_not_before,
        permit_expires,
        attachment_not_before,
        attachment_expires,
    ))
}

/// Expect plan owner to match the (network, instance) pair the caller
/// authorizes. When the plan carries no audit key (the no-route case), the
/// caller's explicit `instance_id` — already validated non-zero by
/// [`validate_dynamic_inputs`] — is the owner, never a value borrowed from
/// the lease.
fn plan_owner_for_ids(
    plan: &RoutePlan,
    network_id: [u8; 16],
    instance_id: [u8; 16],
) -> Result<([u8; 16], [u8; 16]), LinuxNetError> {
    let mut owner: Option<([u8; 16], [u8; 16])> = None;
    let keys = plan
        .additions
        .iter()
        .map(|route| route.audit_key)
        .chain(plan.removals.iter().map(|removal| removal.audit_key))
        .chain(plan.unchanged.iter().map(|route| route.audit_key));
    for key in keys {
        if key.instance_id == [0; 16] {
            return Err(LinuxNetError::PlanInstanceInvalid);
        }
        match owner {
            None => owner = Some((key.network_id, key.instance_id)),
            Some((network, instance))
                if network == key.network_id && instance == key.instance_id => {}
            Some(_) => return Err(LinuxNetError::PlanInstanceInvalid),
        }
    }

    let (network, instance) = owner.unwrap_or((network_id, instance_id));
    if network != network_id {
        return Err(LinuxNetError::PlanNetworkMismatch);
    }
    if instance == [0; 16] {
        return Err(LinuxNetError::PlanInstanceInvalid);
    }
    Ok((network, instance))
}

fn failure_without_cleanup(error: LinuxNetError) -> LinuxNetFailure {
    LinuxNetFailure {
        error,
        cleanup: LinuxCleanupReport::default(),
    }
}

fn fail_guard(mut guard: LinuxNetGuard, error: LinuxNetError) -> LinuxNetFailure {
    let cleanup = guard.shutdown();
    LinuxNetFailure { error, cleanup }
}

impl LinuxNetGuard {
    fn install_address(&mut self) -> Result<(), LinuxNetError> {
        let addresses = self.adapter.runner.read_addresses()?;
        let mut exact_on_tun = false;
        for address in &addresses {
            if address.address == self.address {
                if address.ifname == self.adapter.tun_name && address.prefix_len == 32 {
                    exact_on_tun = true;
                } else {
                    return Err(LinuxNetError::ForeignAddress);
                }
            } else if address.ifname == self.adapter.tun_name {
                return Err(LinuxNetError::ForeignAddress);
            }
        }

        self.adapter.runner.link_up(&self.adapter.tun_name)?;
        if exact_on_tun {
            return Ok(());
        }

        // Treat this as ours before the command so later failure cleanup
        // attempts an exact delete even if the command's result is ambiguous.
        self.address_owned = true;
        self.adapter
            .runner
            .add_address(self.address, &self.adapter.tun_name)?;

        let after = self.adapter.runner.read_addresses()?;
        let mut exact_after = false;
        for address in &after {
            if address.address == self.address
                && address.ifname == self.adapter.tun_name
                && address.prefix_len == 32
            {
                exact_after = true;
            } else if address.ifname == self.adapter.tun_name {
                return Err(LinuxNetError::AddressPostconditionFailed);
            }
        }
        if !exact_after {
            return Err(LinuxNetError::AddressPostconditionFailed);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AcceptedInput {
    address: Ipv4Addr,
    generation: RouteGeneration,
    transaction_id: TransactionId,
    permit_not_before: u64,
    permit_expires: u64,
    attachment_not_before: u64,
    attachment_expires: u64,
    network_id: [u8; 16],
    permit_session_id: [u8; 16],
}

struct PermitSession {
    input: AcceptedInput,
    now_us: u64,
}

impl AuthenticatedSession for PermitSession {
    fn is_current(&self) -> bool {
        self.now_us >= self.input.permit_not_before
            && self.now_us < self.input.permit_expires
            && self.now_us >= self.input.attachment_not_before
            && self.now_us < self.input.attachment_expires
            && self.input.network_id == self.input.generation.network_id
            && self.input.permit_session_id == self.input.generation.session_id
    }

    fn generation(&self) -> RouteGeneration {
        self.input.generation
    }
}

fn validate_inputs(
    permit: &VerifiedStaticUsePermit,
    attachment: &VerifiedAttachmentGrant,
    routing: &Routing,
    plan: &RoutePlan,
    now_us: u64,
) -> Result<AcceptedInput, LinuxNetError> {
    let network_id = permit.net_id();
    if network_id == [0; 16]
        || permit.session_id() == [0; 16]
        || permit.permit_id() == [0; 16]
        || permit.permit_seq() == 0
        || permit.attach_epoch() == 0
    {
        return Err(LinuxNetError::InvalidPermit);
    }
    let (permit_not_before, permit_expires) = permit.validity();
    let (attachment_not_before, attachment_expires) = attachment.validity();
    if now_us < permit_not_before
        || now_us >= permit_expires
        || now_us < attachment_not_before
        || now_us >= attachment_expires
    {
        return Err(LinuxNetError::InvalidPermit);
    }
    if attachment.net_id() != network_id
        || attachment.subject_hash() != permit.subject_hash()
        || attachment.session_id().as_bytes() != permit.session_id()
        || attachment.identity_generation() != permit.identity_generation()
        || attachment.access_epoch() != permit.access_epoch()
        || attachment.attach_epoch() != permit.attach_epoch()
    {
        return Err(LinuxNetError::AttachmentMismatch);
    }

    let address = Ipv4Addr::from(permit.address());
    if address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_loopback()
    {
        return Err(LinuxNetError::InvalidAddress);
    }

    let (owner_network, owner_instance) = plan_owner(plan, permit)?;
    let policy_epoch = plan
        .additions
        .iter()
        .map(|route| route.policy_epoch)
        .max()
        .unwrap_or(0);
    let generation = RouteGeneration {
        network_id: owner_network,
        instance_id: owner_instance,
        session_id: permit.session_id(),
        policy_epoch,
        access_epoch: permit.access_epoch(),
        authorization_epoch: permit.permit_seq(),
    };
    let transaction_id =
        TransactionId::new(permit.permit_id()).ok_or(LinuxNetError::InvalidPermit)?;

    refuse_default_routes(plan)?;
    validate_intent(routing, address, plan)?;

    Ok(AcceptedInput {
        address,
        generation,
        transaction_id,
        permit_not_before,
        permit_expires,
        attachment_not_before,
        attachment_expires,
        network_id,
        permit_session_id: permit.session_id(),
    })
}

fn plan_owner(
    plan: &RoutePlan,
    permit: &VerifiedStaticUsePermit,
) -> Result<([u8; 16], [u8; 16]), LinuxNetError> {
    let mut owner: Option<([u8; 16], [u8; 16])> = None;
    let keys = plan
        .additions
        .iter()
        .map(|route| route.audit_key)
        .chain(plan.removals.iter().map(|removal| removal.audit_key))
        .chain(plan.unchanged.iter().map(|route| route.audit_key));
    for key in keys {
        if key.instance_id == [0; 16] {
            return Err(LinuxNetError::PlanInstanceInvalid);
        }
        match owner {
            None => owner = Some((key.network_id, key.instance_id)),
            Some((network, instance))
                if network == key.network_id && instance == key.instance_id => {}
            Some(_) => return Err(LinuxNetError::PlanInstanceInvalid),
        }
    }

    let (network, instance) = owner.unwrap_or((permit.net_id(), permit.assignment_id()));
    if network != permit.net_id() {
        return Err(LinuxNetError::PlanNetworkMismatch);
    }
    if instance == [0; 16] {
        return Err(LinuxNetError::PlanInstanceInvalid);
    }
    Ok((network, instance))
}

fn refuse_default_routes(plan: &RoutePlan) -> Result<(), LinuxNetError> {
    if plan
        .additions
        .iter()
        .any(|route| route.audit_key.prefix.is_default())
        || plan
            .removals
            .iter()
            .any(|removal| removal.audit_key.prefix.is_default())
    {
        return Err(LinuxNetError::DefaultRouteRefused);
    }
    Ok(())
}

fn validate_intent(
    routing: &Routing,
    permit_address: Ipv4Addr,
    plan: &RoutePlan,
) -> Result<(), LinuxNetError> {
    let accept: Vec<V4Prefix> = routing
        .accept
        .iter()
        .map(cidr_prefix)
        .collect::<Result<_, _>>()?;
    let advertise: Vec<V4Prefix> = routing
        .advertise
        .iter()
        .map(cidr_prefix)
        .collect::<Result<_, _>>()?;

    let permit_host =
        V4Prefix::new(permit_address, 32).map_err(|_| LinuxNetError::InvalidIntent)?;
    // Empty local intent + no overlay flag: the plan can only have been built
    // from a verified RouteGrant (signed grant intersected with an empty
    // intent defaults to the grant prefix itself), so its non-default
    // additions are accepted as authorized already-verified routes. A
    // non-empty `accept` is always enforced by coverage below, and an
    // `advertise` match is still refused even on this path.
    let verified_grant_fallback = accept.is_empty() && !routing.accept_overlay;
    for route in &plan.additions {
        let prefix = route.audit_key.prefix;
        if prefix.is_default() {
            return Err(LinuxNetError::DefaultRouteRefused);
        }
        // Covers-semantics: any local `accept` prefix that contains (covers)
        // the planned prefix authorizes it, so a wide local intent such as
        // `10.20.0.0/16` authorizes the narrower verified `10.20.1.0/24`.
        if accept.iter().any(|a| a.contains(prefix)) {
            continue;
        }
        if routing.accept_overlay && prefix.contains(permit_host) {
            continue;
        }
        if advertise.contains(&prefix) {
            return Err(LinuxNetError::AdvertiseNotAuthorized { prefix });
        }
        if verified_grant_fallback {
            continue;
        }
        return Err(LinuxNetError::IntentNotAuthorized { prefix });
    }

    if routing.accept_overlay {
        let overlay_covered = plan
            .additions
            .iter()
            .any(|route| route.audit_key.prefix.contains(permit_host));
        if !overlay_covered {
            return Err(LinuxNetError::OverlayRouteMissing);
        }
    }

    Ok(())
}

fn cidr_prefix(cidr: &Cidr) -> Result<V4Prefix, LinuxNetError> {
    V4Prefix::new(cidr.base(), cidr.prefix()).map_err(|_| LinuxNetError::InvalidIntent)
}

/// Protect the host's own non-overlay IPv4 prefixes from route planning.
///
/// Each `(ip, prefix_len)` entry becomes a canonical
/// `ProtectedKind::Lan` prefix (the physical management/LAN network the
/// address belongs to); the address is masked down to its network base
/// (host bits are never an error here — this is `ip addr` output, not a
/// configured CIDR), and a `/0` entry is skipped rather than widened.
/// Callers pass every non-overlay local
/// address (`ip addr` on physical interfaces, excluding the Boreas TUN);
/// the overlay permit address must never be listed, because the planner
/// refuses to install any route overlapping a protected prefix. Pure
/// function: no OS query, no mutation.
pub fn protected_prefixes_for_host(addresses: &[(Ipv4Addr, u8)]) -> Vec<ProtectedPrefix> {
    let mut out: Vec<ProtectedPrefix> = Vec::new();
    for &(ip, prefix_len) in addresses {
        if prefix_len == 0 || prefix_len > 32 {
            continue;
        }
        let network_mask: u32 = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let network = Ipv4Addr::from(u32::from(ip) & network_mask);
        let Ok(prefix) = V4Prefix::new(network, prefix_len) else {
            continue;
        };
        let entry = ProtectedPrefix {
            prefix,
            kind: ProtectedKind::Lan,
        };
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    out
}

fn validate_tun_settings(settings: &LinuxTunSettings) -> Result<(), LinuxNetError> {
    if !(MIN_LINUX_TUN_MTU..=MAX_LINUX_TUN_MTU).contains(&settings.mtu) {
        return Err(LinuxNetError::InvalidTunSettings);
    }
    if settings.provisioned && settings.name.is_none() {
        return Err(LinuxNetError::InvalidTunSettings);
    }
    if let Some(name) = settings.name.as_deref()
        && !valid_ifname(name)
    {
        return Err(LinuxNetError::InvalidTunSettings);
    }
    Ok(())
}

fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < IFNAMSIZ
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn open_tun(
    settings: &LinuxTunSettings,
) -> Result<(Arc<LinuxTunDevice>, LinuxTunQueue), LinuxNetError> {
    let result = if settings.provisioned {
        let name = settings
            .name
            .as_deref()
            .ok_or(LinuxNetError::InvalidTunSettings)?;
        LinuxTunDevice::open_provisioned(name, settings.mtu)
    } else {
        LinuxTunDevice::create(TunConfig {
            name: settings.name.clone(),
            mtu: settings.mtu,
            multi_queue: settings.multi_queue,
            vnet_header: false,
        })
    };
    let (device, queue) = result.map_err(|err| {
        eprintln!("Boreas Linux TUN creation failed: {err:?}");
        LinuxNetError::Tun
    })?;
    if device.mtu() != settings.mtu {
        return Err(LinuxNetError::Tun);
    }
    Ok((device, queue))
}

fn check_removal_ownership(
    plan: &RoutePlan,
    snapshot: &RouteSnapshot,
) -> Result<(), LinuxNetError> {
    for removal in &plan.removals {
        let exact = snapshot
            .routes()
            .iter()
            .any(|route| route_matches_removal(route, removal));
        if exact {
            continue;
        }
        if snapshot
            .routes()
            .iter()
            .any(|route| route.prefix == removal.audit_key.prefix)
        {
            return Err(LinuxNetError::RemovalConflict {
                prefix: removal.audit_key.prefix,
            });
        }
    }
    Ok(())
}

fn route_matches_removal(route: &InstalledRoute, removal: &Removal) -> bool {
    if route.prefix != removal.audit_key.prefix {
        return false;
    }
    let InstalledOwner::Boreas(owned) = &route.owner else {
        return false;
    };
    owned.network_id == removal.audit_key.network_id
        && owned.instance_id == removal.audit_key.instance_id
        && owned.direction == removal.audit_key.direction
        && owned.grant_id == removal.audit_key.grant_id
        && owned.install_id == removal.install_id
        && owned.owner_core == removal.owner_core
        && owned.route_epoch == removal.route_epoch
        && owned.cookie == removal.cookie
}

#[derive(Clone, Debug)]
struct IpRunner {
    path: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IpFailure {
    Unavailable,
    OutputTooLarge,
    Command(IpOperation),
    Parse(IpOperation),
}

impl From<IpFailure> for LinuxNetError {
    fn from(failure: IpFailure) -> Self {
        match failure {
            IpFailure::Unavailable => Self::IpToolMissing,
            IpFailure::OutputTooLarge => Self::IpOutputTooLarge,
            IpFailure::Command(operation) | IpFailure::Parse(operation) => {
                Self::IpCommand { operation }
            }
        }
    }
}

impl IpRunner {
    fn locate() -> Option<Self> {
        IP_CANDIDATES
            .iter()
            .copied()
            .find(|candidate| Path::new(candidate).is_file())
            .map(|candidate| Self {
                path: candidate.to_owned(),
            })
    }

    fn run(&self, arguments: &[String], operation: IpOperation) -> Result<String, IpFailure> {
        let output = Command::new(&self.path)
            .args(arguments)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .output()
            .map_err(|_| IpFailure::Unavailable)?;
        if output.stdout.len() > MAX_IP_OUTPUT_BYTES || output.stderr.len() > MAX_IP_STDERR_BYTES {
            return Err(IpFailure::OutputTooLarge);
        }
        if !output.status.success() {
            return Err(IpFailure::Command(operation));
        }
        String::from_utf8(output.stdout).map_err(|_| IpFailure::Parse(operation))
    }

    fn read_routes(&self) -> Result<Vec<ParsedRoute>, IpFailure> {
        let output = self.run(&show_route_args(), IpOperation::RouteShow)?;
        parse_routes(&output).map_err(|_| IpFailure::Parse(IpOperation::RouteShow))
    }

    fn route_add(
        &self,
        prefix: V4Prefix,
        tun_name: &str,
        metric: u16,
        marker: u32,
    ) -> Result<(), IpFailure> {
        self.run(
            &route_args("add", prefix, tun_name, metric, marker),
            IpOperation::RouteAdd,
        )?;
        Ok(())
    }

    fn route_delete(
        &self,
        prefix: V4Prefix,
        tun_name: &str,
        metric: u16,
        marker: u32,
    ) -> Result<(), IpFailure> {
        self.run(
            &route_args("del", prefix, tun_name, metric, marker),
            IpOperation::RouteDelete,
        )?;
        Ok(())
    }

    fn read_addresses(&self) -> Result<Vec<ParsedAddress>, IpFailure> {
        let output = self.run(&show_address_args(), IpOperation::AddressShow)?;
        parse_addresses(&output).map_err(|_| IpFailure::Parse(IpOperation::AddressShow))
    }

    fn add_address(&self, address: Ipv4Addr, tun_name: &str) -> Result<(), IpFailure> {
        self.run(
            &address_args("add", address, tun_name),
            IpOperation::AddressAdd,
        )?;
        Ok(())
    }

    fn delete_address(&self, address: Ipv4Addr, tun_name: &str) -> Result<(), IpFailure> {
        self.run(
            &address_args("del", address, tun_name),
            IpOperation::AddressDelete,
        )?;
        Ok(())
    }

    fn link_up(&self, tun_name: &str) -> Result<(), IpFailure> {
        self.run(
            &[
                "link".to_owned(),
                "set".to_owned(),
                "dev".to_owned(),
                tun_name.to_owned(),
                "up".to_owned(),
            ],
            IpOperation::LinkUp,
        )?;
        Ok(())
    }
}

fn show_route_args() -> Vec<String> {
    ["-4", "-details", "route", "show", "table", "main"]
        .into_iter()
        .map(|argument| argument.to_owned())
        .collect()
}

fn show_address_args() -> Vec<String> {
    ["-4", "-o", "address", "show"]
        .into_iter()
        .map(|argument| argument.to_owned())
        .collect()
}

fn route_args(
    verb: &str,
    prefix: V4Prefix,
    tun_name: &str,
    metric: u16,
    marker: u32,
) -> Vec<String> {
    vec![
        "-4".to_owned(),
        "route".to_owned(),
        verb.to_owned(),
        format!("{}/{}", prefix.network(), prefix.prefix_len()),
        "dev".to_owned(),
        tun_name.to_owned(),
        "proto".to_owned(),
        BOREAS_ROUTE_PROTOCOL.to_string(),
        "metric".to_owned(),
        metric.to_string(),
        "realm".to_owned(),
        marker.to_string(),
        "table".to_owned(),
        "main".to_owned(),
    ]
}

fn address_args(verb: &str, address: Ipv4Addr, tun_name: &str) -> Vec<String> {
    vec![
        "-4".to_owned(),
        "address".to_owned(),
        verb.to_owned(),
        format!("{address}/32"),
        "dev".to_owned(),
        tun_name.to_owned(),
    ]
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedRoute {
    prefix: V4Prefix,
    dev: Option<String>,
    protocol: Option<u8>,
    metric: Option<u16>,
    realm: Option<u32>,
}

fn parse_routes(output: &str) -> Result<Vec<ParsedRoute>, ()> {
    let mut routes = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if line.len() != line.trim_start().len() {
            // Multipath continuation lines are represented by their first
            // prefix line as a foreign route. Never interpret a nexthop as a
            // route prefix of its own.
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let prefix = find_prefix(&tokens).ok_or(())?;
        let dev = token_after(&tokens, "dev").map(|value| value.to_owned());
        let protocol = token_after(&tokens, "proto").and_then(parse_u8_token);
        let metric = token_after(&tokens, "metric").and_then(parse_u16_token);
        let realm = token_after(&tokens, "realm").and_then(parse_u32_token);
        routes.push(ParsedRoute {
            prefix,
            dev,
            protocol,
            metric,
            realm,
        });
    }
    Ok(routes)
}

fn find_prefix(tokens: &[&str]) -> Option<V4Prefix> {
    if let Some(token) = tokens
        .iter()
        .copied()
        .find(|token| *token == "default" || (*token).contains('/'))
    {
        return parse_prefix_token(token);
    }
    tokens
        .iter()
        .copied()
        .find_map(|token| token.parse::<Ipv4Addr>().ok())
        .and_then(|address| V4Prefix::new(address, 32).ok())
}

fn parse_prefix_token(token: &str) -> Option<V4Prefix> {
    if token == "default" {
        return V4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).ok();
    }
    let (address, length) = token.split_once('/')?;
    let address = address.parse::<Ipv4Addr>().ok()?;
    let length = length.parse::<u8>().ok()?;
    V4Prefix::new(address, length).ok()
}

fn token_after<'a>(tokens: &[&'a str], key: &str) -> Option<&'a str> {
    tokens
        .windows(2)
        .find(|pair| pair[0] == key)
        .map(|pair| pair[1])
}

fn parse_u8_token(token: &str) -> Option<u8> {
    if let Some(hex) = token.strip_prefix("0x") {
        u8::from_str_radix(hex, 16).ok()
    } else {
        token.parse::<u8>().ok()
    }
}

fn parse_u16_token(token: &str) -> Option<u16> {
    if let Some(hex) = token.strip_prefix("0x") {
        u16::from_str_radix(hex, 16).ok()
    } else {
        token.parse::<u16>().ok()
    }
}

fn parse_u32_token(token: &str) -> Option<u32> {
    if let Some(hex) = token.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        token.parse::<u32>().ok()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedAddress {
    ifname: String,
    address: Ipv4Addr,
    prefix_len: u8,
}

fn parse_addresses(output: &str) -> Result<Vec<ParsedAddress>, ()> {
    let mut addresses = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(inet) = tokens.iter().position(|token| *token == "inet") else {
            continue;
        };
        let ifname = tokens
            .get(inet.checked_sub(1).ok_or(())?)
            .ok_or(())?
            .trim_end_matches(':');
        let value = tokens.get(inet + 1).ok_or(())?;
        let (address, prefix_len) = value.split_once('/').ok_or(())?;
        let address = address.parse::<Ipv4Addr>().map_err(|_| ())?;
        let prefix_len = prefix_len.parse::<u8>().map_err(|_| ())?;
        if ifname.is_empty() {
            return Err(());
        }
        addresses.push(ParsedAddress {
            ifname: ifname.to_owned(),
            address,
            prefix_len,
        });
    }
    Ok(addresses)
}

struct IpRouteAdapter {
    runner: IpRunner,
    tun_name: String,
    entries: BTreeMap<u32, CreatedRoute>,
    order: Vec<u32>,
}

struct CreatedRoute {
    spec: RouteInstallSpec,
    marker: u32,
}

impl IpRouteAdapter {
    fn new(runner: IpRunner, tun_name: String) -> Self {
        Self {
            runner,
            tun_name,
            entries: BTreeMap::new(),
            order: Vec::new(),
        }
    }

    fn created_count(&self) -> usize {
        self.entries.len()
    }

    fn reserve_marker(&self, install_id: [u8; 16]) -> u32 {
        let mut marker =
            u32::from_be_bytes([install_id[0], install_id[1], install_id[2], install_id[3]]);
        if marker == 0 {
            marker = 1;
        }
        while self.entries.contains_key(&marker) {
            marker = marker.wrapping_add(1);
            if marker == 0 {
                marker = 1;
            }
        }
        marker
    }

    fn route_present(&self, spec: &RouteInstallSpec, marker: u32) -> Result<bool, AdapterError> {
        let routes = self
            .runner
            .read_routes()
            .map_err(|_| AdapterError::ObservationFailed)?;
        let _ = marker; // realm is write-side only; see module docs.
        Ok(routes.iter().any(|route| {
            route.prefix == spec.route.audit_key.prefix
                && route.dev.as_deref() == Some(self.tun_name.as_str())
                && route.protocol == Some(BOREAS_ROUTE_PROTOCOL)
                && metric_matches(route.metric, spec.route.metric)
        }))
    }

    fn find_marker(&self, exact: &ExactOwnedRoute) -> Option<u32> {
        self.entries
            .iter()
            .find(|(_, entry)| exact.matches_installed(&entry.spec.installed_route()))
            .map(|(marker, _)| *marker)
    }

    fn remove_entry(&mut self, marker: u32) {
        self.entries.remove(&marker);
    }

    fn cleanup_one(&mut self, marker: u32) -> Result<bool, AdapterError> {
        let Some(entry) = self.entries.get(&marker) else {
            return Ok(false);
        };
        let spec = entry.spec.clone();
        let routes = self
            .runner
            .read_routes()
            .map_err(|_| AdapterError::ObservationFailed)?;
        let present = routes.iter().any(|route| {
            route.prefix == spec.route.audit_key.prefix
                && route.dev.as_deref() == Some(self.tun_name.as_str())
                && route.protocol == Some(BOREAS_ROUTE_PROTOCOL)
                && metric_matches(route.metric, spec.route.metric)
        });
        if !present {
            self.remove_entry(marker);
            return Ok(true);
        }
        let _ = self.runner.route_delete(
            spec.route.audit_key.prefix,
            &self.tun_name,
            spec.route.metric,
            marker,
        );
        let after = self
            .runner
            .read_routes()
            .map_err(|_| AdapterError::ObservationFailed)?;
        let still_present = after.iter().any(|route| {
            route.prefix == spec.route.audit_key.prefix
                && route.dev.as_deref() == Some(self.tun_name.as_str())
                && route.protocol == Some(BOREAS_ROUTE_PROTOCOL)
                && metric_matches(route.metric, spec.route.metric)
        });
        if still_present {
            return Err(AdapterError::MutationFailed);
        }
        self.remove_entry(marker);
        Ok(true)
    }

    fn cleanup_created(&mut self) -> LinuxCleanupReport {
        let mut report = LinuxCleanupReport::default();
        let markers: Vec<u32> = self.order.iter().rev().copied().collect();
        for marker in markers {
            if !self.entries.contains_key(&marker) {
                continue;
            }
            match self.cleanup_one(marker) {
                Ok(true) => report.removed_routes += 1,
                Ok(false) => {}
                Err(_) => {
                    if let Some(entry) = self.entries.get(&marker) {
                        report.not_cleaned.push(entry.spec.clone());
                    }
                }
            }
        }
        report
    }
}

impl RouteOsAdapter for IpRouteAdapter {
    fn observe_routes(&mut self) -> Result<RouteSnapshot, AdapterError> {
        let routes = self
            .runner
            .read_routes()
            .map_err(|_| AdapterError::ObservationFailed)?;
        let mut installed = Vec::with_capacity(routes.len());
        for route in routes {
            // Realm is not echoed by `ip route show` on Linux (route parses
            // back with realm=None), so owned identity is resolved through
            // the in-process ledger by (prefix, device, protocol, metric).
            // A route this process did not create has no ledger entry and
            // stays Foreign — never adopted, never deleted.
            let own = if route.dev.as_deref() == Some(self.tun_name.as_str())
                && route.protocol == Some(BOREAS_ROUTE_PROTOCOL)
            {
                self.entries.values().find_map(|entry| {
                    if entry.spec.route.audit_key.prefix == route.prefix
                        && metric_matches(route.metric, entry.spec.route.metric)
                    {
                        Some(entry.spec.installed_route())
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            installed.push(own.unwrap_or(InstalledRoute {
                prefix: route.prefix,
                owner: InstalledOwner::Foreign,
            }));
        }
        RouteSnapshot::try_new(installed).map_err(|_| AdapterError::ObservationFailed)
    }

    fn add_route(&mut self, route: &RouteInstallSpec) -> Result<(), AdapterError> {
        let prefix = route.route.audit_key.prefix;
        if prefix.is_default() {
            return Err(AdapterError::MutationFailed);
        }
        let existing = self
            .runner
            .read_routes()
            .map_err(|_| AdapterError::ObservationFailed)?;
        if existing.iter().any(|candidate| candidate.prefix == prefix) {
            return Err(AdapterError::MutationFailed);
        }
        let marker = self.reserve_marker(route.install_id);
        let entry = CreatedRoute {
            spec: route.clone(),
            marker,
        };
        // Keep the ledger entry before the command so an ambiguous command
        // failure still leaves an exact cleanup candidate for guard shutdown.
        self.entries.insert(marker, entry);
        self.order.push(marker);

        if self
            .runner
            .route_add(prefix, &self.tun_name, route.route.metric, marker)
            .is_err()
        {
            return Err(AdapterError::MutationFailed);
        }
        match self.route_present(route, marker) {
            Ok(true) => Ok(()),
            Ok(false) => {
                // Diagnostic only (fail-closed behavior unchanged): dump the
                // observed route rows for this prefix so a realm/metric/proto
                // presentation mismatch is visible in CI logs.
                if let Ok(routes) = self.runner.read_routes() {
                    for row in routes
                        .iter()
                        .filter(|row| row.prefix == prefix || row.dev.as_deref() == Some(self.tun_name.as_str()))
                    {
                        eprintln!(
                            "Boreas route_add postcondition miss: tun={} wanted_metric={} marker={} observed={:?}",
                            self.tun_name, route.route.metric, marker, row
                        );
                    }
                }
                Err(AdapterError::PostconditionFailed)
            }
            Err(error) => Err(error),
        }
    }

    fn remove_route(&mut self, route: &ExactOwnedRoute) -> Result<(), AdapterError> {
        let Some(marker) = self.find_marker(route) else {
            return Err(AdapterError::ExactObjectMismatch);
        };
        let spec = self
            .entries
            .get(&marker)
            .map(|entry| entry.spec.clone())
            .ok_or(AdapterError::ExactObjectMismatch)?;
        match self.route_present(&spec, marker) {
            Ok(true) => {}
            Ok(false) => return Err(AdapterError::ExactObjectMismatch),
            Err(error) => return Err(error),
        }
        let _ = self.runner.route_delete(
            spec.route.audit_key.prefix,
            &self.tun_name,
            spec.route.metric,
            marker,
        );
        match self.route_present(&spec, marker) {
            Ok(false) => {
                self.remove_entry(marker);
                Ok(())
            }
            Ok(true) => Err(AdapterError::MutationFailed),
            Err(error) => Err(error),
        }
    }

    fn atomic_replace_capability(&self) -> AtomicReplaceCapability {
        // `ip route replace` is not used: it can replace a route selected only
        // by prefix and is not reviewed as an exact-object operation here.
        AtomicReplaceCapability::Unavailable
    }
}

fn metric_matches(observed: Option<u16>, expected: u16) -> bool {
    match observed {
        Some(metric) => metric == expected,
        None => expected == 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_tun::v4_route_plan::{
        PlanBoundaries, PlannedRoute, RollbackAction, RouteAuditKey, RouteDirection, RoutePlan,
    };

    fn prefix(a: u8, b: u8, c: u8, d: u8, length: u8) -> V4Prefix {
        V4Prefix::new(Ipv4Addr::new(a, b, c, d), length).unwrap()
    }

    fn planned(prefix: V4Prefix) -> PlannedRoute {
        PlannedRoute {
            audit_key: RouteAuditKey {
                network_id: [0x11; 16],
                instance_id: [0x22; 16],
                prefix,
                direction: RouteDirection::Accept,
                grant_id: [0x33; 16],
            },
            owner_core: 1,
            route_epoch: 5,
            policy_epoch: 9,
            ownership_id: [0x44; 16],
            ownership_hash: [0x55; 32],
            metric: 100,
        }
    }

    fn permit_network() -> [u8; 16] {
        [0x11; 16]
    }

    fn permit_assignment() -> [u8; 16] {
        [0x22; 16]
    }

    fn empty_route_build_input() -> VerifiedRouteBuildInput {
        VerifiedRouteBuildInput {
            intent: LocalIntent {
                accept: Vec::new(),
                advertise: Vec::new(),
                allow_default: false,
            },
            policy: RoutePolicy {
                policy_epoch: 9,
                allowed_prefixes: Vec::new(),
            },
            grants: vec![RouteGrant {
                grant_id: [0x33; 16],
                prefix: prefix(192, 168, 10, 0, 24),
                direction: RouteDirection::Accept,
                owner_core: 1,
                ownership_hash: [0x55; 32],
                route_epoch: 5,
                policy_epoch: 9,
                metric: 100,
            }],
            ownerships: vec![RouteOwnership {
                ownership_id: [0x44; 16],
                prefix: prefix(192, 168, 10, 0, 24),
                owner_core: 1,
                route_epoch: 5,
                ownership_hash: [0x55; 32],
            }],
            session: SessionAccess {
                session_valid: true,
                access_valid: true,
                access_epoch: 9,
                allowed_prefixes: Vec::new(),
            },
            address: AddressPermit { valid: true },
            existing_routes: Vec::new(),
            protected_prefixes: Vec::new(),
        }
    }

    fn plan_with(additions: Vec<PlannedRoute>) -> RoutePlan {
        let rollback = additions
            .iter()
            .rev()
            .map(|route| RollbackAction::RemoveCreated {
                audit_key: route.audit_key,
            })
            .collect();
        RoutePlan {
            additions,
            removals: Vec::new(),
            unchanged: Vec::new(),
            rejected: Vec::new(),
            rollback,
            boundaries: PlanBoundaries::after_plan(),
        }
    }

    fn routing(accept_overlay: bool, accept: &[Cidr], advertise: &[Cidr]) -> Routing {
        Routing {
            accept_overlay,
            accept: accept.to_vec(),
            advertise: advertise.to_vec(),
        }
    }

    #[test]
    fn failed_cleanup_can_be_retried_and_clean_state_is_idempotent() {
        let mut state = CleanupState::default();
        let failed = LinuxCleanupReport {
            address_failed: true,
            ..Default::default()
        };
        assert_eq!(state.run(|| failed.clone()), failed);
        assert!(state.completed_report.is_none());

        let cleaned = LinuxCleanupReport {
            removed_routes: 1,
            address_removed: true,
            ..Default::default()
        };
        assert_eq!(state.run(|| cleaned.clone()), cleaned);
        assert!(state.completed_report.is_some());
        assert_eq!(
            state.run(|| panic!("verified cleanup must not run twice")),
            cleaned
        );
    }

    #[test]
    fn explicit_accept_authorizes_exact_addition() {
        let prefix = prefix(192, 168, 10, 0, 24);
        let routing = routing(
            false,
            &[Cidr::from_canonical(Ipv4Addr::new(192, 168, 10, 0), 24)],
            &[],
        );
        let plan = plan_with(vec![planned(prefix)]);
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Ok(())
        );
    }

    #[test]
    fn overlay_route_must_cover_the_permit_address() {
        let overlay = prefix(10, 20, 0, 0, 24);
        let routing = routing(true, &[], &[]);
        let plan = plan_with(vec![planned(overlay)]);
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Ok(())
        );

        let remote = prefix(192, 168, 10, 0, 24);
        let plan = plan_with(vec![planned(remote)]);
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Err(LinuxNetError::IntentNotAuthorized { prefix: remote })
        );
    }

    #[test]
    fn overlay_enabled_without_a_covering_route_is_refused() {
        let routing = routing(true, &[], &[]);
        let plan = plan_with(Vec::new());
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Err(LinuxNetError::OverlayRouteMissing)
        );
    }

    #[test]
    fn advertise_is_not_an_install_authorization() {
        let prefix = prefix(192, 168, 10, 0, 24);
        let routing = routing(
            false,
            &[],
            &[Cidr::from_canonical(Ipv4Addr::new(192, 168, 10, 0), 24)],
        );
        let plan = plan_with(vec![planned(prefix)]);
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Err(LinuxNetError::AdvertiseNotAuthorized { prefix })
        );
    }

    #[test]
    fn default_route_is_refused_before_any_os_call() {
        let default = prefix(0, 0, 0, 0, 0);
        let plan = plan_with(vec![planned(default)]);
        assert_eq!(
            refuse_default_routes(&plan),
            Err(LinuxNetError::DefaultRouteRefused)
        );
    }

    #[test]
    fn route_parser_reads_canonical_route_metadata() {
        let routes = parse_routes(
            "10.20.0.0/24 dev boreas0 proto 207 metric 100 realm 305419896\n\
             default via 192.0.2.1 dev eth0 proto dhcp metric 100\n",
        )
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].prefix, prefix(10, 20, 0, 0, 24));
        assert_eq!(routes[0].dev.as_deref(), Some("boreas0"));
        assert_eq!(routes[0].protocol, Some(BOREAS_ROUTE_PROTOCOL));
        assert_eq!(routes[0].metric, Some(100));
        assert_eq!(routes[0].realm, Some(305_419_896));
        assert_eq!(routes[1].prefix, prefix(0, 0, 0, 0, 0));
        assert_eq!(routes[1].protocol, None);
    }

    #[test]
    fn route_parser_ignores_multipath_continuations_but_keeps_prefix() {
        let routes = parse_routes(
            "10.20.0.0/24 proto 207\n\
             \tnexthop via 192.0.2.1 dev eth0 weight 1\n",
        )
        .unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix, prefix(10, 20, 0, 0, 24));
        assert_eq!(routes[0].dev, None);
    }

    #[test]
    fn address_parser_reads_interface_and_prefix_length() {
        let addresses = parse_addresses(
            "2: boreas0    inet 10.20.0.5/32 scope global boreas0\\       valid_lft forever\n\
             1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n",
        )
        .unwrap();
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].ifname, "boreas0");
        assert_eq!(addresses[0].address, Ipv4Addr::new(10, 20, 0, 5));
        assert_eq!(addresses[0].prefix_len, 32);
        assert_eq!(addresses[1].ifname, "lo");
    }

    #[test]
    fn route_authority_unavailable_code_is_stable() {
        // The fail-close diagnostic enum stays (RouteAuthorityUnavailable is
        // still reachable for unauthenticated callers); only the two
        // always-refusing prerequisite constructors were removed.
        let error = LinuxNetError::RouteAuthorityUnavailable {
            missing: RouteAuthorityPrerequisite::VerifiedRouteGrants,
        };
        assert_eq!(error.code(), "E_LINUX_NET_ROUTE_AUTHORITY");
    }

    #[test]
    fn parent_accept_prefix_covers_child_addition() {
        // Covers-semantics: a wide local `accept` authorizes the narrower
        // verified addition inside it.
        let child = prefix(192, 168, 10, 0, 24);
        let routing = routing(
            false,
            &[Cidr::from_canonical(Ipv4Addr::new(192, 168, 0, 0), 16)],
            &[],
        );
        let plan = plan_with(vec![planned(child)]);
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Ok(())
        );
    }

    #[test]
    fn empty_routing_accepts_verified_grant_additions_and_still_refuses_default() {
        // CI compatibility: no local intent at all + a verified grant plan
        // (10.20.0.0/16) installs. The /0 refusal still wins, and a disjoint
        // addition under a non-empty accept is still IntentNotAuthorized.
        let routing = routing(false, &[], &[]);
        let grant_prefix = prefix(10, 20, 0, 0, 16);
        let plan = plan_with(vec![planned(grant_prefix)]);
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Ok(())
        );

        let default = prefix(0, 0, 0, 0, 0);
        let plan = plan_with(vec![planned(default)]);
        assert_eq!(
            validate_intent(&routing, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Err(LinuxNetError::DefaultRouteRefused)
        );

        let narrow = super::tests::routing(
            false,
            &[Cidr::from_canonical(Ipv4Addr::new(10, 30, 0, 0), 16)],
            &[],
        );
        let plan = plan_with(vec![planned(grant_prefix)]);
        assert_eq!(
            validate_intent(&narrow, Ipv4Addr::new(10, 20, 0, 5), &plan),
            Err(LinuxNetError::IntentNotAuthorized { prefix: grant_prefix })
        );
    }

    #[test]
    fn protected_prefixes_for_host_canonicalizes_and_dedups() {
        let protected = protected_prefixes_for_host(&[
            (Ipv4Addr::new(192, 168, 1, 7), 24),
            (Ipv4Addr::new(192, 168, 1, 7), 24),
            (Ipv4Addr::new(10, 0, 0, 5), 8),
            (Ipv4Addr::new(0, 0, 0, 0), 0),
            (Ipv4Addr::new(192, 168, 9, 3), 24),
        ]);
        assert_eq!(
            protected,
            vec![
                ProtectedPrefix {
                    prefix: prefix(192, 168, 1, 0, 24),
                    kind: ProtectedKind::Lan,
                },
                ProtectedPrefix {
                    prefix: prefix(10, 0, 0, 0, 8),
                    kind: ProtectedKind::Lan,
                },
                ProtectedPrefix {
                    prefix: prefix(192, 168, 9, 0, 24),
                    kind: ProtectedKind::Lan,
                },
            ]
        );
    }

    #[test]
    fn plan_local_routes_rejects_zero_instance_only() {
        let input = empty_route_build_input();
        assert_eq!(input.grants.len(), 1);
        assert_eq!(
            plan_local_routes(permit_network(), [0; 16], &input),
            Err(LinuxNetError::PlanInstanceInvalid)
        );
    }

    #[test]
    fn plan_local_routes_rejects_input_overflow_with_typed_error() {
        let mut input = empty_route_build_input();
        input.intent.accept = (0..4100)
            .map(|third| prefix(10, 0, (third / 256) as u8, third as u8, 32))
            .collect();
        assert_eq!(
            plan_local_routes(permit_network(), permit_assignment(), &input),
            Err(LinuxNetError::PlanInputTooLarge)
        );
        assert_eq!(
            LinuxNetError::PlanInputTooLarge.code(),
            "E_LINUX_NET_PLAN_TOO_LARGE"
        );
    }

    #[test]
    fn plan_local_routes_maps_empty_verified_input_to_noadd_plan() {
        let input = empty_route_build_input();
        let plan = plan_local_routes(permit_network(), permit_assignment(), &input).unwrap();
        assert!(plan.additions.is_empty());
        assert!(plan.removals.is_empty());
        assert!(plan.rejected.is_empty());
        assert!(plan.rollback.is_empty());
        assert!(plan.is_noop());
        assert_eq!(plan.boundaries, PlanBoundaries::after_plan());
        assert!(plan.additions.iter().all(|route| {
            input
                .grants
                .iter()
                .any(|grant| grant.grant_id == route.audit_key.grant_id)
        }));
    }

    #[test]
    fn advertised_prefix_stays_rejected_not_installed() {
        let advertised = prefix(192, 168, 10, 0, 24);
        let mut input = empty_route_build_input();
        input.intent.advertise = vec![advertised];
        let plan = plan_local_routes(permit_network(), permit_assignment(), &input).unwrap();
        assert!(plan.additions.is_empty());
        assert!(plan.removals.is_empty());
        assert!(plan.rejected.iter().any(|item| item.prefix == advertised));
    }

    #[test]
    fn marker_derivation_never_uses_zero_realm() {
        assert_eq!(
            IpRouteAdapter::new(
                IpRunner {
                    path: String::new()
                },
                "boreas0".to_owned()
            )
            .reserve_marker([0; 16]),
            1
        );
    }

    // --- Dynamic lease no-route path: pure validation only, no root needed. ---

    fn dynamic_facts() -> DynamicInstallFacts {
        DynamicInstallFacts {
            net_id: permit_network(),
            lease_id: [0x71; 16],
            session_id: [0x55; 16],
            address: [10, 20, 1, 1],
            subject_hash: [0xaa; 32],
            target_core_id: 2,
            target_core_generation: 11,
            identity_generation: 13,
            access_epoch: 4,
            attach_epoch: 9,
            allocator_epoch: 1,
            lease_epoch: 1,
            permit_validity: (1_500, 10_000),
            attachment_net_id: permit_network(),
            attachment_subject_hash: [0xaa; 32],
            attachment_session_id: [0x55; 16],
            attachment_identity_generation: 13,
            attachment_access_epoch: 4,
            attachment_attach_epoch: 9,
            attachment_target_core_id: 2,
            attachment_target_core_generation: 11,
            attachment_validity: (1_000, 20_000),
        }
    }

    #[test]
    fn dynamic_validation_accepts_matching_facts() {
        let windows =
            check_dynamic_install_facts(&dynamic_facts(), [0x22; 16], 5_000).expect("valid");
        assert_eq!(windows, (1_500, 10_000, 1_000, 20_000));
    }

    #[test]
    fn dynamic_validation_rejects_zero_lease_id() {
        let mut facts = dynamic_facts();
        facts.lease_id = [0; 16];
        assert_eq!(
            check_dynamic_install_facts(&facts, [0x22; 16], 5_000),
            Err(LinuxNetError::InvalidPermit)
        );
    }

    #[test]
    fn dynamic_validation_rejects_wrong_session() {
        let mut facts = dynamic_facts();
        facts.attachment_session_id = [0x66; 16];
        assert_eq!(
            check_dynamic_install_facts(&facts, [0x22; 16], 5_000),
            Err(LinuxNetError::AttachmentMismatch)
        );
    }

    #[test]
    fn dynamic_validation_rejects_wrong_attach_epoch() {
        let mut facts = dynamic_facts();
        facts.attachment_attach_epoch = 10;
        assert_eq!(
            check_dynamic_install_facts(&facts, [0x22; 16], 5_000),
            Err(LinuxNetError::AttachmentMismatch)
        );
    }

    #[test]
    fn dynamic_validation_rejects_instance_id_from_lease() {
        // The lease id may never be passed as the instance id: the allocator
        // object is not the local configuration scope.
        assert_eq!(
            check_dynamic_install_facts(&dynamic_facts(), [0x71; 16], 5_000),
            Err(LinuxNetError::InvalidPermit)
        );
    }

    #[test]
    fn dynamic_validation_rejects_zero_instance_id() {
        assert_eq!(
            check_dynamic_install_facts(&dynamic_facts(), [0; 16], 5_000),
            Err(LinuxNetError::PlanInstanceInvalid)
        );
    }

    #[test]
    fn dynamic_validation_rejects_expired_lease() {
        assert_eq!(
            check_dynamic_install_facts(&dynamic_facts(), [0x22; 16], 10_000),
            Err(LinuxNetError::InvalidPermit)
        );
    }

    #[test]
    fn dynamic_validation_rejects_expired_attachment() {
        assert_eq!(
            check_dynamic_install_facts(&dynamic_facts(), [0x22; 16], 20_000),
            Err(LinuxNetError::InvalidPermit)
        );
    }

    #[test]
    fn dynamic_validation_rejects_unspecified_address() {
        let mut facts = dynamic_facts();
        facts.address = [0, 0, 0, 0];
        assert_eq!(
            check_dynamic_install_facts(&facts, [0x22; 16], 5_000),
            Err(LinuxNetError::InvalidAddress)
        );
    }

}
