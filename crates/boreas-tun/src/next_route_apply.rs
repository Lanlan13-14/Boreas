//! Phase E route transaction orchestration over typed IPv4 route plans.
//!
//! This module is the execution seam between [`crate::next_route_plan`] and a
//! real operating-system route adapter. It does not call `ip`, a shell, a
//! helper process, netlink, or any privileged API itself. A caller supplies a
//! typed [`RouteOsAdapter`] implementation; all route mutation is expressed as
//! typed create, exact-remove, and atomic-replace calls.
//!
//! Before any destructive operation the executor proves that:
//!
//! - the exact plan is the one covered by an [`ExecutionAuthorization`] (plan
//!   digest, expected policy/session/authorization generation, transaction id);
//! - the authenticated caller/session guard is still current and still reports
//!   the expected generation;
//! - a fresh adapter observation matches the expected current-instance
//!   ownership fingerprint, or differs only by the exact plan additions and
//!   removals;
//! - every target prefix still matches the authorized route-table state, with
//!   no newly appeared user, foreign, or other-instance object;
//! - every observed object outside the target prefixes is exactly unchanged;
//! - every removal names an exact observed cookie/install id/instance object.
//!
//! Ordering and failure semantics are fixed:
//!
//! 1. Non-replacement additions are installed first.
//! 2. Replacements use one adapter atomic-replace call. An adapter that cannot
//!    prove both atomic success and no-change on failure is refused before any
//!    mutation. Delete-then-add is never used to simulate replacement.
//! 3. Unrelated removals run as a separate, non-atomic phase after additions.
//!    A later failure never restores those pre-existing routes; the failure
//!    report lists them as unrestored.
//! 4. On partial failure, rollback removes only the exact objects created by
//!    this transaction, in reverse apply order. A rollback that cannot remove
//!    an object reports it in [`RollbackReport::not_cleaned`]; the transaction
//!    is never reported as committed.
//! 5. Success requires a second fresh observation proving the exact OS
//!    postconditions: every planned addition present with its exact cookie,
//!    every planned removal absent, no target conflict, and no unrelated route
//!    change.
//!
//! The module is deliberately free of production wiring, status capability
//! messages, persistence, and platform-specific adapters. The stable seam is
//! [`execute_route_plan`] plus [`RouteOsAdapter`], [`ExecutionAuthorization`],
//! and [`SessionGuard`]. A later Linux netlink adapter can implement the trait
//! without changing the transaction logic.

use crate::next_route_plan::{
    InstalledOwner, InstalledRoute, OwnedRoute, PlanBoundaries, PlannedRoute, Removal,
    RemovalReason, RollbackAction, RouteAuditKey, RouteDirection, RoutePlan, V4Prefix,
};
use std::collections::{BTreeMap, BTreeSet};
use std::{error, fmt};

/// Maximum number of add/remove entries one transaction may carry. The plan
/// input bound is larger because it also contains policy, grants, and rejected
/// candidates; the execution table is intentionally smaller.
pub const MAX_TRANSACTION_OPERATIONS: usize = 256;

/// Maximum number of routes accepted from one fresh adapter observation.
pub const MAX_OBSERVED_ROUTES: usize = 4096;

/// Maximum cookie length accepted from an observation or a removal plan.
pub const MAX_COOKIE_LEN: usize = 128;

/// Caller-supplied, non-zero transaction identity. The executor derives
/// deterministic install ids from this value; it must not be reused for a
/// different plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionId([u8; 16]);

impl TransactionId {
    /// Construct a transaction id. All-zero is rejected so that an accidental
    /// default value cannot become an install identity.
    pub fn new(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }

    pub const fn as_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// Expected, already-authenticated policy/session/access generation.
///
/// Constructing this value is the runtime's authentication decision. It is not
/// derived from a wire message, a route locator, or a caller boolean.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteGeneration {
    pub network_id: [u8; 16],
    pub instance_id: [u8; 16],
    pub session_id: [u8; 16],
    pub policy_epoch: u64,
    pub access_epoch: u64,
    /// Monotonic policy/grant authorization generation.
    pub authorization_epoch: u64,
}

/// Authenticated caller/session source. Implementations are supplied by the
/// runtime and must report live state, not a cached plan-time bool.
pub trait AuthenticatedSession {
    fn is_current(&self) -> bool;
    fn generation(&self) -> RouteGeneration;
}

/// A borrowed, current caller/session guard. The executor rechecks it before
/// every mutation and again before commit. The borrow prevents this module from
/// replacing the authentication source during a transaction.
pub struct SessionGuard<'a> {
    caller: &'a dyn AuthenticatedSession,
}

impl<'a> SessionGuard<'a> {
    pub fn new(caller: &'a dyn AuthenticatedSession) -> Self {
        Self { caller }
    }

    pub fn is_current(&self) -> bool {
        self.caller.is_current()
    }

    pub fn generation(&self) -> RouteGeneration {
        self.caller.generation()
    }

    fn still_authorized(&self, expected: RouteGeneration) -> bool {
        self.is_current() && self.generation() == expected
    }
}

/// Observed OS ownership cookie, normalized as
/// `boreas:<net_id>:<owner_core>:<route_epoch>:<install_id>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteCookie(String);

impl RouteCookie {
    fn new(network_id: [u8; 16], owner_core: u8, route_epoch: u64, install_id: [u8; 16]) -> Self {
        let mut value = String::with_capacity(MAX_COOKIE_LEN);
        value.push_str("boreas:");
        push_hex(&mut value, &network_id);
        value.push(':');
        value.push_str(&owner_core.to_string());
        value.push(':');
        value.push_str(&route_epoch.to_string());
        value.push(':');
        push_hex(&mut value, &install_id);
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parse an observed cookie. Only the canonical lowercase hexadecimal /
    /// decimal shape is accepted. The exact string remains the comparison unit.
    pub fn parse_observed(value: &str) -> Option<Self> {
        if value.len() > MAX_COOKIE_LEN {
            return None;
        }
        let rest = value.strip_prefix("boreas:")?;
        let mut parts = rest.split(':');
        let network = parts.next()?;
        let owner = parts.next()?;
        let epoch = parts.next()?;
        let install = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if !is_lower_hex(network, 32)
            || !is_lower_hex(install, 32)
            || !is_canonical_decimal(owner)
            || !is_canonical_decimal(epoch)
        {
            return None;
        }
        owner.parse::<u8>().ok()?;
        epoch.parse::<u64>().ok()?;
        Some(Self(value.to_owned()))
    }

    fn matches(
        &self,
        network_id: [u8; 16],
        owner_core: u8,
        route_epoch: u64,
        install_id: [u8; 16],
    ) -> bool {
        let Some(rest) = self.0.strip_prefix("boreas:") else {
            return false;
        };
        let mut parts = rest.split(':');
        let (Some(network), Some(owner), Some(epoch), Some(install)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if parts.next().is_some() || !is_canonical_decimal(owner) || !is_canonical_decimal(epoch) {
            return false;
        }
        let (Some(parsed_network), Some(parsed_install)) =
            (parse_hex_16(network), parse_hex_16(install))
        else {
            return false;
        };
        let (Ok(parsed_owner), Ok(parsed_epoch)) = (owner.parse::<u8>(), epoch.parse::<u64>())
        else {
            return false;
        };
        parsed_network == network_id
            && parsed_owner == owner_core
            && parsed_epoch == route_epoch
            && parsed_install == install_id
    }
}

impl fmt::Display for RouteCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Non-cryptographic, deterministic 256-bit freshness fingerprint over the
/// current instance's exact owned routes. Exact route identity is still checked
/// separately; this value detects a changed observation before mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnershipFingerprint([u8; 32]);

impl OwnershipFingerprint {
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

/// Deterministic digest of the execution-relevant plan fields. It binds an
/// authorization token to one exact plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanDigest([u8; 32]);

impl PlanDigest {
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

/// Fresh, bounded route-table observation returned by an adapter. Entries are
/// canonically sorted and deduplicated. Owned cookies are validated for length;
/// exact cookie syntax is validated when a removal is prepared.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteSnapshot {
    routes: Vec<InstalledRoute>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotError {
    TooManyRoutes { entries: usize, max: usize },
    CookieTooLong { prefix: V4Prefix },
}

impl RouteSnapshot {
    pub fn try_new(mut routes: Vec<InstalledRoute>) -> Result<Self, SnapshotError> {
        if routes.len() > MAX_OBSERVED_ROUTES {
            return Err(SnapshotError::TooManyRoutes {
                entries: routes.len(),
                max: MAX_OBSERVED_ROUTES,
            });
        }
        for route in &routes {
            if let InstalledOwner::Boreas(owned) = &route.owner {
                if owned.cookie.len() > MAX_COOKIE_LEN {
                    return Err(SnapshotError::CookieTooLong {
                        prefix: route.prefix,
                    });
                }
            }
        }
        routes.sort();
        routes.dedup();
        Ok(Self { routes })
    }

    pub fn routes(&self) -> &[InstalledRoute] {
        &self.routes
    }

    /// Fingerprint of routes owned by exactly this network and instance. Routes
    /// from another instance or a non-Boreas owner are excluded.
    pub fn ownership_fingerprint(
        &self,
        network_id: [u8; 16],
        instance_id: [u8; 16],
    ) -> OwnershipFingerprint {
        let entries = self.owned_entries(network_id, instance_id);
        let mut digest = Digest256::new(2);
        digest.write(b"boreas-owned-routes-v1");
        digest.write(&network_id);
        digest.write(&instance_id);
        digest.write_len(entries.len());
        for (prefix, owned) in entries {
            write_owned(&mut digest, prefix, owned);
        }
        OwnershipFingerprint(digest.finish())
    }

    fn owned_entries(
        &self,
        network_id: [u8; 16],
        instance_id: [u8; 16],
    ) -> Vec<(V4Prefix, &OwnedRoute)> {
        let mut entries: Vec<(V4Prefix, &OwnedRoute)> = self
            .routes
            .iter()
            .filter_map(|route| match &route.owner {
                InstalledOwner::Boreas(owned)
                    if owned.network_id == network_id && owned.instance_id == instance_id =>
                {
                    Some((route.prefix, owned))
                }
                InstalledOwner::Boreas(_) | InstalledOwner::Foreign => None,
            })
            .collect();
        entries.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(right.1)));
        entries
    }

    fn routes_at_prefix(&self, prefix: V4Prefix) -> Vec<&InstalledRoute> {
        self.routes
            .iter()
            .filter(|route| route.prefix == prefix)
            .collect()
    }
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl error::Error for SnapshotError {}

/// One typed route installation. The transaction, not the adapter, owns the
/// install id and cookie identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteInstallSpec {
    pub route: PlannedRoute,
    pub install_id: [u8; 16],
    pub cookie: RouteCookie,
}

impl RouteInstallSpec {
    pub fn audit_key(&self) -> RouteAuditKey {
        self.route.audit_key
    }

    /// Typed installed representation for a mock adapter or an audit report.
    pub fn installed_route(&self) -> InstalledRoute {
        InstalledRoute {
            prefix: self.route.audit_key.prefix,
            owner: InstalledOwner::Boreas(OwnedRoute {
                network_id: self.route.audit_key.network_id,
                instance_id: self.route.audit_key.instance_id,
                direction: self.route.audit_key.direction,
                install_id: self.install_id,
                owner_core: self.route.owner_core,
                route_epoch: self.route.route_epoch,
                grant_id: self.route.audit_key.grant_id,
                ownership_id: self.route.ownership_id,
                ownership_hash: self.route.ownership_hash,
                metric: self.route.metric,
                cookie: self.cookie.as_str().to_owned(),
            }),
        }
    }

    /// Exact postcondition matcher for an adapter observation: every identity
    /// field, install id, and cookie string must match.
    pub fn matches_installed(&self, route: &InstalledRoute) -> bool {
        route == &self.installed_route()
    }
}

/// Exact pre-existing object the transaction is allowed to remove. An adapter
/// must compare every field, including the instance-scoped audit key and the
/// exact cookie, and must never remove merely by prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExactOwnedRoute {
    pub audit_key: RouteAuditKey,
    pub install_id: [u8; 16],
    pub owner_core: u8,
    pub route_epoch: u64,
    pub cookie: RouteCookie,
}

impl ExactOwnedRoute {
    fn from_removal(removal: &Removal, cookie: RouteCookie) -> Self {
        Self {
            audit_key: removal.audit_key,
            install_id: removal.install_id,
            owner_core: removal.owner_core,
            route_epoch: removal.route_epoch,
            cookie,
        }
    }

    pub fn matches_installed(&self, route: &InstalledRoute) -> bool {
        if route.prefix != self.audit_key.prefix {
            return false;
        }
        let InstalledOwner::Boreas(owned) = &route.owner else {
            return false;
        };
        owned.network_id == self.audit_key.network_id
            && owned.instance_id == self.audit_key.instance_id
            && owned.direction == self.audit_key.direction
            && owned.grant_id == self.audit_key.grant_id
            && owned.install_id == self.install_id
            && owned.owner_core == self.owner_core
            && owned.route_epoch == self.route_epoch
            && RouteCookie::parse_observed(&owned.cookie)
                .is_some_and(|cookie| cookie == self.cookie)
    }
}

/// Runtime state mirrored from the specification's RouteInstall lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteInstallState {
    Planned,
    Applied,
    Committed,
    RolledBack,
    Residual,
}

/// One applied route record. The caller may use this typed report as the input
/// to a later durable RouteInstall commit; this module performs no persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteInstallRecord {
    pub audit_key: RouteAuditKey,
    pub install_id: [u8; 16],
    pub owner_core: u8,
    pub route_epoch: u64,
    pub policy_epoch: u64,
    pub session_id: [u8; 16],
    pub access_epoch: u64,
    pub authorization_epoch: u64,
    pub ownership_id: [u8; 16],
    pub ownership_hash: [u8; 32],
    pub metric: u16,
    pub cookie: RouteCookie,
    pub state: RouteInstallState,
}

impl RouteInstallRecord {
    fn from_spec(
        spec: &RouteInstallSpec,
        generation: RouteGeneration,
        state: RouteInstallState,
    ) -> Self {
        Self {
            audit_key: spec.route.audit_key,
            install_id: spec.install_id,
            owner_core: spec.route.owner_core,
            route_epoch: spec.route.route_epoch,
            policy_epoch: spec.route.policy_epoch,
            session_id: generation.session_id,
            access_epoch: generation.access_epoch,
            authorization_epoch: generation.authorization_epoch,
            ownership_id: spec.route.ownership_id,
            ownership_hash: spec.route.ownership_hash,
            metric: spec.route.metric,
            cookie: spec.cookie.clone(),
            state,
        }
    }

    fn exact(&self) -> ExactOwnedRoute {
        ExactOwnedRoute {
            audit_key: self.audit_key,
            install_id: self.install_id,
            owner_core: self.owner_core,
            route_epoch: self.route_epoch,
            cookie: self.cookie.clone(),
        }
    }
}

/// One completed atomic replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplacementRecord {
    pub old: Removal,
    pub new: RouteInstallRecord,
}

/// Adapter capability for a single all-or-nothing replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AtomicReplaceCapability {
    /// No atomic replacement operation exists.
    Unavailable,
    /// A replace call exists, but the adapter cannot prove that failure leaves
    /// the old and new objects exactly unchanged. The transaction refuses it.
    Unproven,
    /// One OS operation either installs the new exact object and removes the
    /// old exact object, or leaves both untouched on failure.
    Atomic,
}

/// Typed adapter failure. No arbitrary message, command line, or root request
/// crosses this interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterError {
    ObservationFailed,
    MutationFailed,
    ExactObjectMismatch,
    AtomicReplaceUnsupported,
    AtomicReplaceFailed,
    PostconditionFailed,
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl error::Error for AdapterError {}

/// Mockable operating-system route adapter.
///
/// Contract:
///
/// - `observe_routes` returns a fresh bounded observation, never a cached plan
///   snapshot. Owned entries must carry the exact persisted cookie string.
/// - `add_route` creates exactly the supplied route/cookie object and changes
///   no other object. On `Ok`, a subsequent observation must contain exactly one
///   [`RouteInstallSpec::matches_installed`] object. On `Err`, the route table
///   must be exactly as before the call.
/// - `remove_route` removes exactly one object matching every field of
///   [`ExactOwnedRoute::matches_installed`]. If nothing matches, it returns
///   [`AdapterError::ExactObjectMismatch`] and changes nothing. It must never
///   delete by prefix alone, clear a table, or touch another instance.
/// - `replace_route` is called only when the capability is
///   [`AtomicReplaceCapability::Atomic`]. On `Ok`, the old exact object is gone
///   and the new exact object is present. On `Err`, both are exactly unchanged.
///   It must not be implemented as add-then-remove or remove-then-add.
pub trait RouteOsAdapter {
    fn observe_routes(&mut self) -> Result<RouteSnapshot, AdapterError>;

    fn add_route(&mut self, route: &RouteInstallSpec) -> Result<(), AdapterError>;

    fn remove_route(&mut self, route: &ExactOwnedRoute) -> Result<(), AdapterError>;

    fn atomic_replace_capability(&self) -> AtomicReplaceCapability {
        AtomicReplaceCapability::Unavailable
    }

    fn replace_route(
        &mut self,
        old: &ExactOwnedRoute,
        new: &RouteInstallSpec,
    ) -> Result<(), AdapterError> {
        let _ = (old, new);
        Err(AdapterError::AtomicReplaceUnsupported)
    }
}

/// Plan/authorization scope validation errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlanValidationError {
    TooManyOperations {
        operations: usize,
        max: usize,
    },
    ZeroInstanceId,
    BoundariesNotAdopted,
    AdditionsNotCanonical,
    RemovalsNotCanonical,
    DuplicateAdditionPrefix {
        prefix: V4Prefix,
    },
    NonAcceptAddition {
        prefix: V4Prefix,
    },
    NonAcceptRemoval {
        prefix: V4Prefix,
    },
    DefaultPrefix {
        prefix: V4Prefix,
    },
    NetworkOutOfScope {
        prefix: V4Prefix,
    },
    InstanceOutOfScope {
        prefix: V4Prefix,
    },
    PolicyEpochOutOfScope {
        prefix: V4Prefix,
        expected: u64,
        observed: u64,
    },
    ZeroInstallId {
        prefix: V4Prefix,
    },
    CookieInvalid {
        prefix: V4Prefix,
    },
    CookieMismatch {
        prefix: V4Prefix,
    },
    RollbackMismatch,
}

impl fmt::Display for PlanValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl error::Error for PlanValidationError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizationError {
    SessionNotCurrent,
    GenerationMismatch {
        expected: Box<RouteGeneration>,
        observed: Box<RouteGeneration>,
    },
    InvalidPlan(PlanValidationError),
}

impl From<PlanValidationError> for AuthorizationError {
    fn from(error: PlanValidationError) -> Self {
        Self::InvalidPlan(error)
    }
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl error::Error for AuthorizationError {}

/// Preflight authorization token. It binds one exact plan execution to the
/// expected generation, a transaction id, and the expected ownership snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionAuthorization {
    generation: RouteGeneration,
    transaction_id: TransactionId,
    approved_plan: RoutePlan,
    plan_digest: PlanDigest,
    expected_snapshot: RouteSnapshot,
    expected_owned_fingerprint: OwnershipFingerprint,
}

impl ExecutionAuthorization {
    /// Prove that `plan` is still covered by the authenticated generation and
    /// record the current ownership snapshot. No OS mutation occurs here.
    pub fn authorize(
        plan: &RoutePlan,
        generation: RouteGeneration,
        transaction_id: TransactionId,
        session: &SessionGuard<'_>,
        expected_snapshot: RouteSnapshot,
    ) -> Result<Self, AuthorizationError> {
        if !session.is_current() {
            return Err(AuthorizationError::SessionNotCurrent);
        }
        let observed_generation = session.generation();
        if observed_generation != generation {
            return Err(AuthorizationError::GenerationMismatch {
                expected: Box::new(generation),
                observed: Box::new(observed_generation),
            });
        }
        validate_plan(plan, generation)?;
        let expected_owned_fingerprint =
            expected_snapshot.ownership_fingerprint(generation.network_id, generation.instance_id);
        Ok(Self {
            generation,
            transaction_id,
            approved_plan: plan.clone(),
            plan_digest: plan_digest(plan),
            expected_snapshot,
            expected_owned_fingerprint,
        })
    }

    pub fn generation(&self) -> RouteGeneration {
        self.generation
    }

    pub fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    pub fn plan_digest(&self) -> PlanDigest {
        self.plan_digest
    }

    pub fn expected_snapshot(&self) -> &RouteSnapshot {
        &self.expected_snapshot
    }

    fn expected_owned_entries(&self) -> Vec<(V4Prefix, &OwnedRoute)> {
        self.expected_snapshot
            .owned_entries(self.generation.network_id, self.generation.instance_id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdapterOperation {
    Observe,
    Add,
    Remove,
    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OsPostcondition {
    AdditionPresent,
    AdditionConflict,
    RemovalAbsent,
    UnrelatedUnchanged,
    UnexpectedObject,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PostconditionFailure {
    pub prefix: V4Prefix,
    pub expected: OsPostcondition,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionError {
    AuthorizedPlanChanged,
    InvalidPlan(PlanValidationError),
    SessionNotCurrent,
    OwnershipChanged {
        prefix: V4Prefix,
    },
    PlanStale {
        prefix: V4Prefix,
    },
    ForeignRoutePresent {
        prefix: V4Prefix,
    },
    OtherInstanceRoutePresent {
        prefix: V4Prefix,
    },
    AmbiguousReplacement {
        prefix: V4Prefix,
    },
    AtomicReplaceUnsupported {
        prefix: V4Prefix,
    },
    AtomicReplaceUnproven {
        prefix: V4Prefix,
    },
    Adapter {
        operation: AdapterOperation,
        error: AdapterError,
    },
    Postcondition(PostconditionFailure),
}

impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl error::Error for TransactionError {}

/// Exact object that rollback could not remove.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidualRoute {
    pub record: RouteInstallRecord,
    pub error: AdapterError,
}

/// Rollback is additive-only: it never restores a pre-existing route. Any
/// successful removal or replacement predecessor that cannot be restored is
/// listed explicitly in [`Self::unrestored_removals`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollbackReport {
    pub removed_created: Vec<RouteInstallRecord>,
    pub not_cleaned: Vec<ResidualRoute>,
    pub unrestored_removals: Vec<Removal>,
}

impl RollbackReport {
    fn empty() -> Self {
        Self {
            removed_created: Vec::new(),
            not_cleaned: Vec::new(),
            unrestored_removals: Vec::new(),
        }
    }

    pub fn is_clean(&self) -> bool {
        self.not_cleaned.is_empty() && self.unrestored_removals.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionFailure {
    pub error: TransactionError,
    pub applied_before_failure: Vec<RouteInstallRecord>,
    pub removed_before_failure: Vec<Removal>,
    pub replaced_before_failure: Vec<ReplacementRecord>,
    pub rollback: RollbackReport,
}

impl TransactionFailure {
    pub fn not_cleaned(&self) -> &[ResidualRoute] {
        &self.rollback.not_cleaned
    }

    pub fn is_clean(&self) -> bool {
        self.rollback.is_clean()
    }
}

/// Successful transaction evidence. The caller may persist these typed records
/// in a later durable commit step; this module commits only after the exact OS
/// postconditions have been reobserved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionReport {
    pub applied: Vec<RouteInstallRecord>,
    pub replaced: Vec<ReplacementRecord>,
    pub removed: Vec<Removal>,
    pub already_satisfied: Vec<RouteAuditKey>,
    pub already_absent: Vec<RouteAuditKey>,
    pub unchanged: Vec<RouteAuditKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionOutcome {
    /// At least one route object was added, replaced, or removed and the exact
    /// OS postconditions were observed.
    Committed(TransactionReport),
    /// Every plan item was already satisfied or already absent; no mutation was
    /// issued.
    Noop(TransactionReport),
    /// The transaction did not commit. Check `rollback.not_cleaned` and
    /// `rollback.unrestored_removals`; a failed/clean rollback is still failure.
    Failed(TransactionFailure),
}

/// Execute one authorized route plan against a typed OS adapter.
///
/// Non-replacement additions happen first, then atomic replacements, then
/// unrelated removals. Rollback on failure removes only this transaction's
/// created objects and reports any residual as not cleaned.
pub fn execute_route_plan(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    session: &SessionGuard<'_>,
    adapter: &mut dyn RouteOsAdapter,
) -> TransactionOutcome {
    let prepared = match preflight(plan, authorization, session, adapter) {
        Ok(prepared) => prepared,
        Err(error) => return failure_without_mutation(error),
    };
    apply_prepared(plan, authorization, session, adapter, &prepared)
}

fn preflight(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    session: &SessionGuard<'_>,
    adapter: &mut dyn RouteOsAdapter,
) -> Result<Prepared, TransactionError> {
    // The digest is a local diagnostic, not a cryptographic authorization
    // boundary. Compare the complete bounded plan before allowing mutations.
    if *plan != authorization.approved_plan {
        return Err(TransactionError::AuthorizedPlanChanged);
    }
    validate_plan(plan, authorization.generation).map_err(TransactionError::InvalidPlan)?;
    if !session.still_authorized(authorization.generation) {
        return Err(TransactionError::SessionNotCurrent);
    }

    let fresh = adapter
        .observe_routes()
        .map_err(|error| TransactionError::Adapter {
            operation: AdapterOperation::Observe,
            error,
        })?;

    // The authentication source may have been invalidated while the adapter
    // was observing. Recheck before any destructive call.
    if !session.still_authorized(authorization.generation) {
        return Err(TransactionError::SessionNotCurrent);
    }

    let fresh_fingerprint = fresh.ownership_fingerprint(
        authorization.generation.network_id,
        authorization.generation.instance_id,
    );
    if fresh_fingerprint != authorization.expected_owned_fingerprint
        || fresh.owned_entries(
            authorization.generation.network_id,
            authorization.generation.instance_id,
        ) != authorization.expected_owned_entries()
    {
        reconcile_owned(plan, authorization, &fresh)?;
    }

    check_addition_conflicts(plan, authorization.generation, &fresh)?;
    check_target_drift(plan, authorization, &fresh)?;
    check_unrelated_drift(plan, authorization, &fresh)?;
    let prepared = prepare_actions(plan, authorization, &fresh)?;

    if let Some(pair) = prepared.replacement_pairs.first() {
        let prefix = plan.additions[pair.addition].audit_key.prefix;
        match adapter.atomic_replace_capability() {
            AtomicReplaceCapability::Atomic => {}
            AtomicReplaceCapability::Unavailable => {
                return Err(TransactionError::AtomicReplaceUnsupported { prefix });
            }
            AtomicReplaceCapability::Unproven => {
                return Err(TransactionError::AtomicReplaceUnproven { prefix });
            }
        }
    }

    Ok(prepared)
}

fn apply_prepared(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    session: &SessionGuard<'_>,
    adapter: &mut dyn RouteOsAdapter,
    prepared: &Prepared,
) -> TransactionOutcome {
    let mut journal = Journal::default();

    for &index in &prepared.single_install_order {
        let ReadyAddition::Install(spec) = &prepared.additions[index] else {
            continue;
        };
        if !session.still_authorized(authorization.generation) {
            return fail_with_rollback(adapter, TransactionError::SessionNotCurrent, journal);
        }
        if let Err(error) = adapter.add_route(spec) {
            return fail_with_rollback(
                adapter,
                TransactionError::Adapter {
                    operation: AdapterOperation::Add,
                    error,
                },
                journal,
            );
        }
        let record = RouteInstallRecord::from_spec(
            spec,
            authorization.generation,
            RouteInstallState::Applied,
        );
        journal.created.push(record.clone());
        journal.applied.push(record);
    }

    for pair in &prepared.replacement_pairs {
        let ReadyAddition::Install(spec) = &prepared.additions[pair.addition] else {
            continue;
        };
        let removal = &prepared.removals[pair.removal];
        if !session.still_authorized(authorization.generation) {
            return fail_with_rollback(adapter, TransactionError::SessionNotCurrent, journal);
        }
        if let Err(error) = adapter.replace_route(&removal.exact, spec) {
            return fail_with_rollback(
                adapter,
                TransactionError::Adapter {
                    operation: AdapterOperation::Replace,
                    error,
                },
                journal,
            );
        }
        let record = RouteInstallRecord::from_spec(
            spec,
            authorization.generation,
            RouteInstallState::Applied,
        );
        journal.created.push(record.clone());
        journal.replaced.push(ReplacementRecord {
            old: removal.removal.clone(),
            new: record,
        });
    }

    // Removal is a separate, deliberately non-atomic phase. It runs only after
    // every addition/replacement that can be installed has succeeded, and it is
    // never undone by rollback.
    for &index in &prepared.unrelated_removal_order {
        let removal = &prepared.removals[index];
        if !removal.present {
            continue;
        }
        if !session.still_authorized(authorization.generation) {
            return fail_with_rollback(adapter, TransactionError::SessionNotCurrent, journal);
        }
        if let Err(error) = adapter.remove_route(&removal.exact) {
            return fail_with_rollback(
                adapter,
                TransactionError::Adapter {
                    operation: AdapterOperation::Remove,
                    error,
                },
                journal,
            );
        }
        journal.removed.push(removal.removal.clone());
    }

    if !session.still_authorized(authorization.generation) {
        return fail_with_rollback(adapter, TransactionError::SessionNotCurrent, journal);
    }

    let final_snapshot = match adapter.observe_routes() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            return fail_with_rollback(
                adapter,
                TransactionError::Adapter {
                    operation: AdapterOperation::Observe,
                    error,
                },
                journal,
            );
        }
    };

    // Do not commit if the caller/session was invalidated during the final
    // observation.
    if !session.still_authorized(authorization.generation) {
        return fail_with_rollback(adapter, TransactionError::SessionNotCurrent, journal);
    }

    if let Err(failure) = verify_postconditions(plan, authorization, prepared, &final_snapshot) {
        return fail_with_rollback(adapter, TransactionError::Postcondition(failure), journal);
    }

    for record in &mut journal.applied {
        record.state = RouteInstallState::Committed;
    }
    for replacement in &mut journal.replaced {
        replacement.new.state = RouteInstallState::Committed;
    }

    let report = TransactionReport {
        applied: journal.applied,
        replaced: journal.replaced,
        removed: journal.removed,
        already_satisfied: prepared.already_satisfied.clone(),
        already_absent: prepared.already_absent.clone(),
        unchanged: plan.unchanged.iter().map(|route| route.audit_key).collect(),
    };

    if report.applied.is_empty() && report.replaced.is_empty() && report.removed.is_empty() {
        TransactionOutcome::Noop(report)
    } else {
        TransactionOutcome::Committed(report)
    }
}

fn failure_without_mutation(error: TransactionError) -> TransactionOutcome {
    TransactionOutcome::Failed(TransactionFailure {
        error,
        applied_before_failure: Vec::new(),
        removed_before_failure: Vec::new(),
        replaced_before_failure: Vec::new(),
        rollback: RollbackReport::empty(),
    })
}

fn fail_with_rollback(
    adapter: &mut dyn RouteOsAdapter,
    error: TransactionError,
    journal: Journal,
) -> TransactionOutcome {
    let rollback = rollback_created(adapter, &journal);
    TransactionOutcome::Failed(TransactionFailure {
        error,
        applied_before_failure: journal.applied,
        removed_before_failure: journal.removed,
        replaced_before_failure: journal.replaced,
        rollback,
    })
}

fn rollback_created(adapter: &mut dyn RouteOsAdapter, journal: &Journal) -> RollbackReport {
    let mut report = RollbackReport {
        removed_created: Vec::new(),
        not_cleaned: Vec::new(),
        unrestored_removals: journal.removed.clone(),
    };
    for replacement in &journal.replaced {
        report.unrestored_removals.push(replacement.old.clone());
    }

    for record in journal.created.iter().rev() {
        match adapter.remove_route(&record.exact()) {
            Ok(()) => {
                let mut cleaned = record.clone();
                cleaned.state = RouteInstallState::RolledBack;
                report.removed_created.push(cleaned);
            }
            Err(error) => {
                let mut residual = record.clone();
                residual.state = RouteInstallState::Residual;
                report.not_cleaned.push(ResidualRoute {
                    record: residual,
                    error,
                });
            }
        }
    }
    report
}

#[derive(Default)]
struct Journal {
    applied: Vec<RouteInstallRecord>,
    created: Vec<RouteInstallRecord>,
    removed: Vec<Removal>,
    replaced: Vec<ReplacementRecord>,
}

#[derive(Default)]
struct Prepared {
    additions: Vec<ReadyAddition>,
    removals: Vec<ReadyRemoval>,
    single_install_order: Vec<usize>,
    replacement_pairs: Vec<ReplacementPair>,
    unrelated_removal_order: Vec<usize>,
    already_satisfied: Vec<RouteAuditKey>,
    already_absent: Vec<RouteAuditKey>,
}

enum ReadyAddition {
    Install(RouteInstallSpec),
    Satisfied(PlannedRoute),
}

struct ReadyRemoval {
    removal: Removal,
    exact: ExactOwnedRoute,
    present: bool,
}

#[derive(Clone, Copy)]
struct ReplacementPair {
    addition: usize,
    removal: usize,
}

fn prepare_actions(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    fresh: &RouteSnapshot,
) -> Result<Prepared, TransactionError> {
    let mut prepared = Prepared::default();
    for planned in &plan.additions {
        let satisfied = fresh
            .routes()
            .iter()
            .any(|route| route_satisfies_planned(route, planned));
        prepared.additions.push(if satisfied {
            ReadyAddition::Satisfied(planned.clone())
        } else {
            ReadyAddition::Install(install_spec(planned, authorization))
        });
    }

    for removal in &plan.removals {
        let cookie = RouteCookie::parse_observed(&removal.cookie).ok_or_else(|| {
            TransactionError::InvalidPlan(PlanValidationError::CookieInvalid {
                prefix: removal.audit_key.prefix,
            })
        })?;
        let present = fresh
            .routes()
            .iter()
            .any(|route| route_matches_removal(route, removal));
        prepared.removals.push(ReadyRemoval {
            removal: removal.clone(),
            exact: ExactOwnedRoute::from_removal(removal, cookie),
            present,
        });
        if !present {
            prepared.already_absent.push(removal.audit_key);
        }
    }

    let mut removals_by_prefix: BTreeMap<V4Prefix, Vec<usize>> = BTreeMap::new();
    for (index, removal) in prepared.removals.iter().enumerate() {
        removals_by_prefix
            .entry(removal.removal.audit_key.prefix)
            .or_default()
            .push(index);
    }

    let mut replacement_removals = BTreeSet::new();
    for (addition_index, addition) in prepared.additions.iter().enumerate() {
        match addition {
            ReadyAddition::Install(_) => {
                let prefix = plan.additions[addition_index].audit_key.prefix;
                let present: Vec<usize> = removals_by_prefix
                    .get(&prefix)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|index| prepared.removals[*index].present)
                    .collect();
                if present.len() > 1 {
                    return Err(TransactionError::AmbiguousReplacement { prefix });
                }
                if let Some(removal) = present.first().copied() {
                    replacement_removals.insert(removal);
                    prepared.replacement_pairs.push(ReplacementPair {
                        addition: addition_index,
                        removal,
                    });
                } else {
                    prepared.single_install_order.push(addition_index);
                }
            }
            ReadyAddition::Satisfied(planned) => {
                prepared.already_satisfied.push(planned.audit_key);
            }
        }
    }

    // Removals at a prefix whose new object is already exactly installed are
    // completed only after that observation; they are not treated as a
    // delete-then-add replacement.
    for index in 0..prepared.removals.len() {
        if !replacement_removals.contains(&index) {
            prepared.unrelated_removal_order.push(index);
        }
    }

    Ok(prepared)
}

fn reconcile_owned(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    fresh: &RouteSnapshot,
) -> Result<(), TransactionError> {
    let mut fresh_owned = fresh.owned_entries(
        authorization.generation.network_id,
        authorization.generation.instance_id,
    );

    for (prefix, expected) in authorization.expected_owned_entries() {
        let position = fresh_owned.iter().position(|(fresh_prefix, fresh_owned)| {
            *fresh_prefix == prefix && *fresh_owned == expected
        });
        if let Some(position) = position {
            fresh_owned.remove(position);
            continue;
        }
        let expected_removal = plan
            .removals
            .iter()
            .any(|removal| owned_matches_removal(prefix, expected, removal));
        if !expected_removal {
            return Err(TransactionError::OwnershipChanged { prefix });
        }
    }

    for (prefix, fresh_route) in fresh_owned {
        let planned_addition = plan
            .additions
            .iter()
            .any(|planned| owned_satisfies_planned(prefix, fresh_route, planned));
        if !planned_addition {
            return Err(TransactionError::OwnershipChanged { prefix });
        }
    }
    Ok(())
}

fn check_addition_conflicts(
    plan: &RoutePlan,
    generation: RouteGeneration,
    fresh: &RouteSnapshot,
) -> Result<(), TransactionError> {
    for planned in &plan.additions {
        let prefix = planned.audit_key.prefix;
        for route in fresh.routes() {
            if route.prefix == prefix {
                match &route.owner {
                    InstalledOwner::Foreign => {
                        return Err(TransactionError::ForeignRoutePresent { prefix });
                    }
                    InstalledOwner::Boreas(owned)
                        if owned.network_id != generation.network_id
                            || owned.instance_id != generation.instance_id =>
                    {
                        return Err(TransactionError::OtherInstanceRoutePresent { prefix });
                    }
                    InstalledOwner::Boreas(_) => {
                        let allowed = route_satisfies_planned(route, planned)
                            || plan
                                .removals
                                .iter()
                                .any(|removal| route_matches_removal(route, removal));
                        if !allowed {
                            return Err(TransactionError::PlanStale { prefix });
                        }
                    }
                }
            } else if !route.prefix.is_default()
                && route.prefix.contains(prefix)
                && is_foreign_route(route, generation)
            {
                return Err(TransactionError::ForeignRoutePresent { prefix });
            }
        }
    }
    Ok(())
}

fn check_target_drift(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    fresh: &RouteSnapshot,
) -> Result<(), TransactionError> {
    let mut targets = BTreeSet::new();
    for planned in &plan.additions {
        targets.insert(planned.audit_key.prefix);
    }
    for removal in &plan.removals {
        targets.insert(removal.audit_key.prefix);
    }

    for &prefix in &targets {
        let mut fresh_at_prefix = fresh.routes_at_prefix(prefix);
        let expected_at_prefix = authorization.expected_snapshot.routes_at_prefix(prefix);
        let additions_at_prefix: Vec<&PlannedRoute> = plan
            .additions
            .iter()
            .filter(|planned| planned.audit_key.prefix == prefix)
            .collect();
        let removals_at_prefix: Vec<&Removal> = plan
            .removals
            .iter()
            .filter(|removal| removal.audit_key.prefix == prefix)
            .collect();

        for expected in expected_at_prefix {
            if removals_at_prefix
                .iter()
                .any(|removal| route_matches_removal(expected, removal))
            {
                if let Some(position) = fresh_at_prefix.iter().position(|route| *route == expected)
                {
                    fresh_at_prefix.remove(position);
                }
                continue;
            }

            let Some(position) = fresh_at_prefix.iter().position(|route| *route == expected) else {
                return Err(TransactionError::PlanStale { prefix });
            };
            fresh_at_prefix.remove(position);
        }

        for route in fresh_at_prefix {
            let planned_addition = additions_at_prefix
                .iter()
                .any(|planned| route_satisfies_planned(route, planned));
            if !planned_addition {
                return Err(TransactionError::PlanStale { prefix });
            }
        }
    }
    Ok(())
}

fn check_unrelated_drift(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    fresh: &RouteSnapshot,
) -> Result<(), TransactionError> {
    let mut targets = BTreeSet::new();
    for planned in &plan.additions {
        targets.insert(planned.audit_key.prefix);
    }
    for removal in &plan.removals {
        targets.insert(removal.audit_key.prefix);
    }

    let expected: Vec<&InstalledRoute> = authorization
        .expected_snapshot
        .routes()
        .iter()
        .filter(|route| !targets.contains(&route.prefix))
        .collect();
    let actual: Vec<&InstalledRoute> = fresh
        .routes()
        .iter()
        .filter(|route| !targets.contains(&route.prefix))
        .collect();

    let mut expected_iter = expected.into_iter();
    let mut actual_iter = actual.into_iter();
    loop {
        match (expected_iter.next(), actual_iter.next()) {
            (Some(left), Some(right)) if left == right => {}
            (Some(left), Some(right)) => {
                return Err(TransactionError::PlanStale {
                    prefix: if left.prefix <= right.prefix {
                        left.prefix
                    } else {
                        right.prefix
                    },
                });
            }
            (Some(route), None) | (None, Some(route)) => {
                return Err(TransactionError::PlanStale {
                    prefix: route.prefix,
                });
            }
            (None, None) => break,
        }
    }
    Ok(())
}

fn verify_postconditions(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    prepared: &Prepared,
    final_snapshot: &RouteSnapshot,
) -> Result<(), PostconditionFailure> {
    for (planned, ready) in plan.additions.iter().zip(prepared.additions.iter()) {
        let prefix = planned.audit_key.prefix;
        let at_prefix = final_snapshot.routes_at_prefix(prefix);
        if !at_prefix
            .iter()
            .any(|route| ready_addition_matches(ready, *route))
        {
            return Err(PostconditionFailure {
                prefix,
                expected: OsPostcondition::AdditionPresent,
            });
        }
        if at_prefix
            .iter()
            .any(|route| !ready_addition_matches(ready, *route))
        {
            return Err(PostconditionFailure {
                prefix,
                expected: OsPostcondition::AdditionConflict,
            });
        }
    }

    for removal in &prepared.removals {
        if final_snapshot
            .routes()
            .iter()
            .any(|route| removal.exact.matches_installed(route))
        {
            return Err(PostconditionFailure {
                prefix: removal.removal.audit_key.prefix,
                expected: OsPostcondition::RemovalAbsent,
            });
        }
    }

    let mut targets = BTreeSet::new();
    for planned in &plan.additions {
        targets.insert(planned.audit_key.prefix);
    }
    for removal in &plan.removals {
        targets.insert(removal.audit_key.prefix);
    }

    for expected in authorization.expected_snapshot.routes() {
        if !targets.contains(&expected.prefix) {
            if !final_snapshot
                .routes()
                .iter()
                .any(|route| route == expected)
            {
                return Err(PostconditionFailure {
                    prefix: expected.prefix,
                    expected: OsPostcondition::UnrelatedUnchanged,
                });
            }
            continue;
        }
        if plan
            .removals
            .iter()
            .any(|removal| route_matches_removal(expected, removal))
        {
            continue;
        }
        if !final_snapshot
            .routes()
            .iter()
            .any(|route| route == expected)
        {
            return Err(PostconditionFailure {
                prefix: expected.prefix,
                expected: OsPostcondition::UnrelatedUnchanged,
            });
        }
    }

    for route in final_snapshot.routes() {
        if !targets.contains(&route.prefix) {
            if !authorization
                .expected_snapshot
                .routes()
                .iter()
                .any(|expected| expected == route)
            {
                return Err(PostconditionFailure {
                    prefix: route.prefix,
                    expected: OsPostcondition::UnrelatedUnchanged,
                });
            }
            continue;
        }

        let planned_addition = plan
            .additions
            .iter()
            .zip(prepared.additions.iter())
            .any(|(_, ready)| ready_addition_matches(ready, route));
        if planned_addition {
            continue;
        }
        if authorization
            .expected_snapshot
            .routes()
            .iter()
            .any(|expected| expected == route)
        {
            continue;
        }
        return Err(PostconditionFailure {
            prefix: route.prefix,
            expected: OsPostcondition::UnexpectedObject,
        });
    }

    Ok(())
}

fn ready_addition_matches(ready: &ReadyAddition, route: &InstalledRoute) -> bool {
    match ready {
        ReadyAddition::Install(spec) => spec.matches_installed(route),
        ReadyAddition::Satisfied(planned) => route_satisfies_planned(route, planned),
    }
}

fn install_spec(
    planned: &PlannedRoute,
    authorization: &ExecutionAuthorization,
) -> RouteInstallSpec {
    let install_id = install_id_for(authorization.transaction_id, planned);
    let cookie = RouteCookie::new(
        planned.audit_key.network_id,
        planned.owner_core,
        planned.route_epoch,
        install_id,
    );
    RouteInstallSpec {
        route: planned.clone(),
        install_id,
        cookie,
    }
}

fn install_id_for(transaction_id: TransactionId, planned: &PlannedRoute) -> [u8; 16] {
    let mut digest = Digest256::new(3);
    digest.write(b"boreas-install-id-v1");
    digest.write(&transaction_id.as_bytes());
    write_planned(&mut digest, planned);
    let digest = digest.finish();
    let mut install_id = [0u8; 16];
    install_id.copy_from_slice(&digest[..16]);
    if install_id == [0; 16] {
        install_id[0] = 1;
    }
    install_id
}

fn is_foreign_route(route: &InstalledRoute, generation: RouteGeneration) -> bool {
    match &route.owner {
        InstalledOwner::Foreign => true,
        InstalledOwner::Boreas(owned) => {
            owned.network_id != generation.network_id || owned.instance_id != generation.instance_id
        }
    }
}

fn route_satisfies_planned(route: &InstalledRoute, planned: &PlannedRoute) -> bool {
    let InstalledOwner::Boreas(owned) = &route.owner else {
        return false;
    };
    owned_satisfies_planned(route.prefix, owned, planned)
}

fn owned_satisfies_planned(prefix: V4Prefix, owned: &OwnedRoute, planned: &PlannedRoute) -> bool {
    prefix == planned.audit_key.prefix
        && owned.network_id == planned.audit_key.network_id
        && owned.instance_id == planned.audit_key.instance_id
        && owned.direction == planned.audit_key.direction
        && owned.grant_id == planned.audit_key.grant_id
        && owned.owner_core == planned.owner_core
        && owned.route_epoch == planned.route_epoch
        && owned.ownership_id == planned.ownership_id
        && owned.ownership_hash == planned.ownership_hash
        && owned.metric == planned.metric
}

fn route_matches_removal(route: &InstalledRoute, removal: &Removal) -> bool {
    if route.prefix != removal.audit_key.prefix {
        return false;
    }
    let InstalledOwner::Boreas(owned) = &route.owner else {
        return false;
    };
    owned_matches_removal(route.prefix, owned, removal)
}

fn owned_matches_removal(prefix: V4Prefix, owned: &OwnedRoute, removal: &Removal) -> bool {
    prefix == removal.audit_key.prefix
        && owned.network_id == removal.audit_key.network_id
        && owned.instance_id == removal.audit_key.instance_id
        && owned.direction == removal.audit_key.direction
        && owned.grant_id == removal.audit_key.grant_id
        && owned.install_id == removal.install_id
        && owned.owner_core == removal.owner_core
        && owned.route_epoch == removal.route_epoch
        && owned.cookie == removal.cookie
}

fn validate_plan(plan: &RoutePlan, generation: RouteGeneration) -> Result<(), PlanValidationError> {
    if generation.instance_id == [0; 16] {
        return Err(PlanValidationError::ZeroInstanceId);
    }
    let operations = plan.additions.len().saturating_add(plan.removals.len());
    if operations > MAX_TRANSACTION_OPERATIONS {
        return Err(PlanValidationError::TooManyOperations {
            operations,
            max: MAX_TRANSACTION_OPERATIONS,
        });
    }
    if plan.boundaries != PlanBoundaries::after_plan() {
        return Err(PlanValidationError::BoundariesNotAdopted);
    }
    if !plan.additions.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(PlanValidationError::AdditionsNotCanonical);
    }
    if !plan.removals.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(PlanValidationError::RemovalsNotCanonical);
    }

    let mut addition_prefixes = BTreeSet::new();
    for planned in &plan.additions {
        let prefix = planned.audit_key.prefix;
        if prefix.is_default() {
            return Err(PlanValidationError::DefaultPrefix { prefix });
        }
        if planned.audit_key.direction != RouteDirection::Accept {
            return Err(PlanValidationError::NonAcceptAddition { prefix });
        }
        if planned.audit_key.network_id != generation.network_id {
            return Err(PlanValidationError::NetworkOutOfScope { prefix });
        }
        if planned.audit_key.instance_id != generation.instance_id {
            return Err(PlanValidationError::InstanceOutOfScope { prefix });
        }
        if planned.policy_epoch != generation.policy_epoch {
            return Err(PlanValidationError::PolicyEpochOutOfScope {
                prefix,
                expected: generation.policy_epoch,
                observed: planned.policy_epoch,
            });
        }
        if !addition_prefixes.insert(prefix) {
            return Err(PlanValidationError::DuplicateAdditionPrefix { prefix });
        }
    }

    for removal in &plan.removals {
        let prefix = removal.audit_key.prefix;
        if prefix.is_default() {
            return Err(PlanValidationError::DefaultPrefix { prefix });
        }
        if removal.audit_key.direction != RouteDirection::Accept {
            return Err(PlanValidationError::NonAcceptRemoval { prefix });
        }
        if removal.audit_key.network_id != generation.network_id {
            return Err(PlanValidationError::NetworkOutOfScope { prefix });
        }
        if removal.audit_key.instance_id != generation.instance_id {
            return Err(PlanValidationError::InstanceOutOfScope { prefix });
        }
        if removal.install_id == [0; 16] {
            return Err(PlanValidationError::ZeroInstallId { prefix });
        }
        let Some(cookie) = RouteCookie::parse_observed(&removal.cookie) else {
            return Err(PlanValidationError::CookieInvalid { prefix });
        };
        if !cookie.matches(
            removal.audit_key.network_id,
            removal.owner_core,
            removal.route_epoch,
            removal.install_id,
        ) {
            return Err(PlanValidationError::CookieMismatch { prefix });
        }
    }

    for planned in &plan.unchanged {
        let prefix = planned.audit_key.prefix;
        if planned.audit_key.network_id != generation.network_id {
            return Err(PlanValidationError::NetworkOutOfScope { prefix });
        }
        if planned.audit_key.instance_id != generation.instance_id {
            return Err(PlanValidationError::InstanceOutOfScope { prefix });
        }
        if planned.audit_key.direction != RouteDirection::Accept {
            return Err(PlanValidationError::NonAcceptAddition { prefix });
        }
    }

    if plan.rollback.len() != plan.additions.len() {
        return Err(PlanValidationError::RollbackMismatch);
    }
    for (action, addition) in plan.rollback.iter().zip(plan.additions.iter().rev()) {
        let RollbackAction::RemoveCreated { audit_key } = action;
        if *audit_key != addition.audit_key {
            return Err(PlanValidationError::RollbackMismatch);
        }
    }

    Ok(())
}

/// Deterministic digest over the execution-relevant plan, including additions,
/// removals, rollback order, unchanged entries, and adopted boundaries.
pub fn plan_digest(plan: &RoutePlan) -> PlanDigest {
    let mut digest = Digest256::new(1);
    digest.write(b"boreas-route-plan-exec-v1");
    digest.write_u8(u8::from(plan.boundaries.os_snapshot_comparison_required));
    digest.write_u8(u8::from(plan.boundaries.authorization_recheck_required));
    digest.write_u8(u8::from(plan.boundaries.cookie_match_required));
    digest.write_u8(u8::from(
        plan.boundaries.protected_prefix_completeness_required,
    ));
    digest.write_u8(u8::from(
        plan.boundaries.parent_prefix_authorization_implied,
    ));

    digest.write_len(plan.additions.len());
    for planned in &plan.additions {
        write_planned(&mut digest, planned);
    }
    digest.write_len(plan.removals.len());
    for removal in &plan.removals {
        write_removal(&mut digest, removal);
    }
    digest.write_len(plan.unchanged.len());
    for planned in &plan.unchanged {
        write_planned(&mut digest, planned);
    }
    digest.write_len(plan.rollback.len());
    for action in &plan.rollback {
        let RollbackAction::RemoveCreated { audit_key } = action;
        digest.write_u8(1);
        write_audit_key(&mut digest, audit_key);
    }
    PlanDigest(digest.finish())
}

fn write_planned(digest: &mut Digest256, planned: &PlannedRoute) {
    write_audit_key(digest, &planned.audit_key);
    digest.write_u8(planned.owner_core);
    digest.write_u64(planned.route_epoch);
    digest.write_u64(planned.policy_epoch);
    digest.write(&planned.ownership_id);
    digest.write(&planned.ownership_hash);
    digest.write_u64(u64::from(planned.metric));
}

fn write_owned(digest: &mut Digest256, prefix: V4Prefix, owned: &OwnedRoute) {
    write_prefix(digest, prefix);
    digest.write(&owned.network_id);
    digest.write(&owned.instance_id);
    digest.write_u8(direction_code(owned.direction));
    digest.write(&owned.install_id);
    digest.write_u8(owned.owner_core);
    digest.write_u64(owned.route_epoch);
    digest.write(&owned.grant_id);
    digest.write(&owned.ownership_id);
    digest.write(&owned.ownership_hash);
    digest.write_u64(u64::from(owned.metric));
    let cookie = owned.cookie.as_bytes();
    digest.write_len(cookie.len());
    digest.write(cookie);
}

fn write_removal(digest: &mut Digest256, removal: &Removal) {
    write_audit_key(digest, &removal.audit_key);
    digest.write(&removal.install_id);
    digest.write_u8(removal.owner_core);
    digest.write_u64(removal.route_epoch);
    let cookie = removal.cookie.as_bytes();
    digest.write_len(cookie.len());
    digest.write(cookie);
    digest.write_u8(removal_reason_code(removal.reason));
}

fn write_audit_key(digest: &mut Digest256, key: &RouteAuditKey) {
    digest.write(&key.network_id);
    digest.write(&key.instance_id);
    write_prefix(digest, key.prefix);
    digest.write_u8(direction_code(key.direction));
    digest.write(&key.grant_id);
}

fn write_prefix(digest: &mut Digest256, prefix: V4Prefix) {
    digest.write(&prefix.network().octets());
    digest.write_u8(prefix.prefix_len());
}

fn direction_code(direction: RouteDirection) -> u8 {
    match direction {
        RouteDirection::Accept => 1,
        RouteDirection::Advertise => 2,
    }
}

fn removal_reason_code(reason: RemovalReason) -> u8 {
    match reason {
        RemovalReason::IntentWithdrawn => 1,
        RemovalReason::Replaced => 2,
        RemovalReason::StaleRouteEpoch => 3,
        RemovalReason::AuthorizationInvalid => 4,
        RemovalReason::AccessWithdrawn => 5,
        RemovalReason::AddressWithdrawn => 6,
        RemovalReason::ProtectedConflict => 7,
        RemovalReason::UserReplaced => 8,
        RemovalReason::DirectionConflict => 9,
    }
}

struct Digest256 {
    lanes: [u64; 4],
}

impl Digest256 {
    fn new(domain: u8) -> Self {
        let mut state = Self { lanes: [0; 4] };
        for (index, lane) in state.lanes.iter_mut().enumerate() {
            *lane = 0xcbf2_9ce4_8422_2325
                ^ (u64::from(domain) << 56)
                ^ (u64::try_from(index).unwrap_or(u64::MAX) & 0x0000_0100_0000_01b3);
        }
        state.write(b"boreas-route-apply-v1");
        state
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            for (index, lane) in self.lanes.iter_mut().enumerate() {
                *lane ^= u64::from(*byte).wrapping_add((u64::try_from(index).unwrap_or(0)) << 8);
                *lane = lane.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }

    fn write_u8(&mut self, value: u8) {
        self.write(&[value]);
    }

    fn write_u64(&mut self, value: u64) {
        self.write(&value.to_le_bytes());
    }

    fn write_len(&mut self, value: usize) {
        self.write_u64(u64::try_from(value).unwrap_or(u64::MAX));
    }

    fn finish(self) -> [u8; 32] {
        let mut output = [0u8; 32];
        for (index, lane) in self.lanes.iter().enumerate() {
            let start = index * 8;
            output[start..start + 8].copy_from_slice(&lane.to_le_bytes());
        }
        output
    }
}

fn push_hex(output: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        output.push(HEX[usize::from(byte >> 4)] as char);
        output.push(HEX[usize::from(byte & 0x0f)] as char);
    }
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_hex_16(value: &str) -> Option<[u8; 16]> {
    if !is_lower_hex(value, 32) {
        return None;
    }
    let bytes = value.as_bytes();
    let mut output = [0u8; 16];
    for (index, slot) in output.iter_mut().enumerate() {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Some(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn is_canonical_decimal(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

#[cfg(test)]
mod tests;
