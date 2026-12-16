//! Pure, deterministic IPv4 route-change planning for the next route layer.
//!
//! The input is an already-authenticated observation: local intent, current
//! signed `RouteGrant`/`RouteOwnership` evidence, the caller's session/access
//! and address-permit state, the observed route table, and protected prefixes.
//! Signature verification, epoch freshness, and OS snapshot collection happen
//! before this module is called. This module does not open sockets, call
//! netlink, run commands, or install/remove anything.
//!
//! Scope boundaries:
//!
//! - IPv4 only, with canonical CIDR: host bits set or a prefix length above 32
//!   is rejected by [`V4Prefix::new`].
//! - This slice plans only non-default routes. An existing `0.0.0.0/0` is a
//!   normal, more-broad route and does **not** block a more-specific overlay
//!   route; a request to add a default route is always refused.
//! - A local intent prefix must be covered by a current grant, the current
//!   policy, and the current session scope. A grant for a child prefix never
//!   authorizes its parent; the plan never widens an authorization.
//! - A foreign route with the same prefix is never overwritten. A non-default
//!   foreign supernet also blocks a more-specific candidate, because that
//!   candidate would take traffic away from the observed route. A foreign
//!   default supernet is the one exception: it must not block every
//!   more-specific overlay route. A candidate broader than a foreign route is
//!   additive and leaves the more-specific foreign route in place.
//! - An opaque local `instance_id` (persisted OS-owner identity, never derived
//!   from a locator or the network id) scopes a Boreas instance together with
//!   `network_id`. Any route from another instance is foreign, even when the
//!   network id is the same: it is never removed or claimed as exact. A zero
//!   `instance_id` fails closed.
//! - Protected prefixes (management, LAN, host, or policy routes) are **only**
//!   the caller-supplied list. This module hardcodes no private or management
//!   range; the OS adapter must prove the protected list complete before apply.
//!   A `/0` protected entry is ignored, and an existing default route is not
//!   itself an overlap for a more-specific candidate.
//! - Only `Accept` intent is installable. `Advertise` intent is reported as a
//!   rejected audit candidate and never becomes an OS forwarding addition.
//! - The plan is finite, sorted, and deduplicated. Input order and exact
//!   duplicate entries do not change the result. A planned route carries the
//!   composite audit key `(network_id, instance_id, prefix, direction,
//!   grant_id)`; that key is not proof of OS ownership. The adapter creates the
//!   actual unique install id/cookie and observes the cookie on removal.
//! - Rollback steps describe deletion of objects created by this transaction
//!   only, in reverse apply order. Removal of a pre-existing owned route is not
//!   undone by this plan; a replacement must keep the old route protected by
//!   the adapter's atomic replace path until the new object is ready.
//!
//! The result is still advisory. [`PlanBoundaries::after_plan`] marks that the
//! OS adapter must take a fresh snapshot, compare the exact objects and
//! cookies, and re-check authorization immediately before applying anything.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::{error, fmt};

/// Upper bound on the total number of caller-supplied entries examined by one
/// plan. A plan is finite by construction; this also bounds allocation work.
pub const MAX_PLAN_INPUT_ENTRIES: usize = 4096;

/// Rejected prefix construction. Prefixes are never silently normalized.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixError {
    /// The prefix length is outside `0..=32`.
    PrefixLenOutOfRange { prefix_len: u8 },
    /// The address has bits set below `/prefix_len`.
    HostBitsSet { network: Ipv4Addr, prefix_len: u8 },
}

impl fmt::Display for PrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrefixLenOutOfRange { prefix_len } => {
                write!(f, "IPv4 prefix length {prefix_len} is outside 0..=32")
            }
            Self::HostBitsSet {
                network,
                prefix_len,
            } => write!(
                f,
                "IPv4 prefix {network}/{prefix_len} is not canonical (host bits set)"
            ),
        }
    }
}

impl error::Error for PrefixError {}

/// A canonical IPv4 CIDR prefix.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct V4Prefix {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl V4Prefix {
    /// Construct a canonical prefix. Host bits and lengths above 32 are errors.
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Result<Self, PrefixError> {
        if prefix_len > 32 {
            return Err(PrefixError::PrefixLenOutOfRange { prefix_len });
        }
        if u32::from(network) & host_mask(prefix_len) != 0 {
            return Err(PrefixError::HostBitsSet {
                network,
                prefix_len,
            });
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Network address, exactly as supplied and validated.
    pub fn network(self) -> Ipv4Addr {
        self.network
    }

    /// Prefix length in `0..=32`.
    pub fn prefix_len(self) -> u8 {
        self.prefix_len
    }

    /// `0.0.0.0/0`.
    pub fn is_default(self) -> bool {
        self.prefix_len == 0
    }

    /// Whether `other` is equal to or more specific than this prefix.
    pub fn contains(self, other: Self) -> bool {
        self.prefix_len <= other.prefix_len
            && same_prefix_bits(
                u32::from(self.network),
                u32::from(other.network),
                self.prefix_len,
            )
    }

    /// Whether the two prefixes share any address.
    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other) || other.contains(self)
    }
}

fn host_mask(prefix_len: u8) -> u32 {
    if prefix_len >= 32 {
        0
    } else {
        u32::MAX >> prefix_len
    }
}

fn same_prefix_bits(left: u32, right: u32, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        true
    } else {
        let shift = 32 - u32::from(prefix_len);
        (left >> shift) == (right >> shift)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RouteDirection {
    /// Installable local OS forwarding route.
    Accept,
    /// Export/advertisement candidate. This slice fails closed and never adds
    /// an OS forwarding route for it.
    Advertise,
}

/// Composite audit key for one planned or observed route.
///
/// One grant may cover several accepted subnets, so `grant_id` alone is not a
/// unique route id. The key is
/// `(network_id, instance_id, prefix, direction, grant_id)`, used for planning,
/// idempotence, and audit. It says nothing about OS ownership: the adapter
/// creates the actual install id/cookie and verifies the observed cookie before
/// removal. Both `network_id` and the opaque local `instance_id` identify the
/// owner.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RouteAuditKey {
    pub network_id: [u8; 16],
    pub instance_id: [u8; 16],
    pub prefix: V4Prefix,
    pub direction: RouteDirection,
    pub grant_id: [u8; 16],
}

/// Why a prefix is protected from automatic installation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ProtectedKind {
    /// A management-plane prefix identified by the caller.
    Management,
    /// A physical/LAN interface prefix supplied by the caller.
    Lan,
    /// A caller-supplied policy-route prefix.
    PolicyRoute,
    /// A management host address supplied by the caller.
    HostAddress,
}

/// A caller-supplied protected prefix. The caller (and the OS adapter's
/// preflight) is responsible for proving this list complete; no private range
/// is added implicitly. A `/0` entry is ignored: an existing default route must
/// not block every more-specific overlay route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectedPrefix {
    pub prefix: V4Prefix,
    pub kind: ProtectedKind,
}

/// Caller-verified `RouteOwnership` evidence. `ownership_hash` is supplied by
/// the caller because this module performs no cryptographic hashing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteOwnership {
    pub ownership_id: [u8; 16],
    pub prefix: V4Prefix,
    pub owner_core: u8,
    pub route_epoch: u64,
    pub ownership_hash: [u8; 32],
}

/// Caller-verified, still-valid `RouteGrant` evidence. The prefix is a single
/// canonical IPv4 CIDR; a grant is not proof that the current session or
/// address permit is valid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteGrant {
    pub grant_id: [u8; 16],
    pub prefix: V4Prefix,
    pub direction: RouteDirection,
    pub owner_core: u8,
    pub ownership_hash: [u8; 32],
    pub route_epoch: u64,
    pub policy_epoch: u64,
    pub metric: u16,
}

/// Local explicit intent. Both lists are exact prefixes; the planner never
/// synthesizes a missing, broader, or narrower intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalIntent {
    /// Prefixes the local node wants to accept as OS forwarding routes.
    pub accept: Vec<V4Prefix>,
    /// Export candidates. This slice reports these as
    /// `AdvertiseNotInstallable`; they never become OS forwarding additions.
    pub advertise: Vec<V4Prefix>,
    /// Recorded local preference only. Default additions remain outside this
    /// slice even when this is true.
    pub allow_default: bool,
}

/// Current network-policy allowlist. Empty allows nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutePolicy {
    pub policy_epoch: u64,
    pub allowed_prefixes: Vec<V4Prefix>,
}

/// Current session/access state used as a prefix-scope intersection. Empty
/// `allowed_prefixes` allows nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionAccess {
    pub session_valid: bool,
    pub access_valid: bool,
    pub access_epoch: u64,
    pub allowed_prefixes: Vec<V4Prefix>,
}

/// Current source-address permission. `valid` means the session's
/// `StaticUsePermit`/`AddressLease` is still valid. The source address does not
/// authorize a destination prefix; it is a separate installation gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressPermit {
    pub valid: bool,
}

/// A route observed in the caller's table snapshot.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct InstalledRoute {
    pub prefix: V4Prefix,
    pub owner: InstalledOwner,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum InstalledOwner {
    /// Not owned by the current Boreas instance; never plan a removal for it.
    Foreign,
    /// Created by a Boreas instance and carrying an observed OS cookie. Only a
    /// route whose `network_id` equals the current instance is ours to remove.
    Boreas(OwnedRoute),
}

/// The identity parts of an installed Boreas route. `cookie` is the value
/// observed on the OS object and is required for a safe removal. `network_id`
/// scopes this object to one Boreas instance; another instance's route is
/// treated as foreign by the planner.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct OwnedRoute {
    /// Instance scope from persisted install metadata.
    pub network_id: [u8; 16],
    /// Opaque local instance identity from persisted install metadata. This is
    /// never inferred from the network id or an endpoint locator.
    pub instance_id: [u8; 16],
    /// Direction from persisted install metadata; an OS route alone does not
    /// encode accept versus advertise.
    pub direction: RouteDirection,
    /// Adapter-created unique id observed on the OS object.
    pub install_id: [u8; 16],
    pub owner_core: u8,
    pub route_epoch: u64,
    pub grant_id: [u8; 16],
    pub ownership_id: [u8; 16],
    pub ownership_hash: [u8; 32],
    pub metric: u16,
    pub cookie: String,
}

impl OwnedRoute {
    fn audit_key(&self, prefix: V4Prefix) -> RouteAuditKey {
        RouteAuditKey {
            network_id: self.network_id,
            instance_id: self.instance_id,
            prefix,
            direction: self.direction,
            grant_id: self.grant_id,
        }
    }

    fn belongs_to(&self, network_id: [u8; 16], instance_id: [u8; 16]) -> bool {
        self.network_id == network_id && self.instance_id == instance_id
    }

    fn matches(&self, prefix: V4Prefix, desired: &PlannedRoute) -> bool {
        self.audit_key(prefix) == desired.audit_key
            && self.owner_core == desired.owner_core
            && self.route_epoch == desired.route_epoch
            && self.ownership_id == desired.ownership_id
            && self.ownership_hash == desired.ownership_hash
            && self.metric == desired.metric
    }
}

/// Complete input to one pure planning pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanInput {
    /// Current Boreas instance/network scope. Routes observed under another
    /// `network_id` are foreign to this plan.
    pub network_id: [u8; 16],
    /// Opaque local instance identity. Routes under the same `network_id` but a
    /// different `instance_id` are also foreign. All-zero is rejected.
    pub instance_id: [u8; 16],
    pub intent: LocalIntent,
    pub policy: RoutePolicy,
    pub grants: Vec<RouteGrant>,
    pub ownerships: Vec<RouteOwnership>,
    pub session: SessionAccess,
    pub address: AddressPermit,
    /// Snapshot observed before planning. The adapter must compare a fresh
    /// snapshot again immediately before apply.
    pub existing_routes: Vec<InstalledRoute>,
    /// Caller-supplied complete protected list. The adapter must prove this
    /// list complete; no private range is implicit.
    pub protected_prefixes: Vec<ProtectedPrefix>,
}

/// One route the caller may install after its own preflight.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PlannedRoute {
    /// Composite planning/audit key. It is not an OS ownership cookie.
    pub audit_key: RouteAuditKey,
    pub owner_core: u8,
    pub route_epoch: u64,
    pub policy_epoch: u64,
    pub ownership_id: [u8; 16],
    pub ownership_hash: [u8; 32],
    pub metric: u16,
}

/// A pre-existing owned route the caller may remove after cookie comparison.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Removal {
    pub audit_key: RouteAuditKey,
    /// Observed adapter-created install id, not a planner identity.
    pub install_id: [u8; 16],
    pub owner_core: u8,
    pub route_epoch: u64,
    /// Observed OS cookie; removal requires matching this value again.
    pub cookie: String,
    pub reason: RemovalReason,
}

impl Removal {
    fn from_owned(prefix: V4Prefix, old: &OwnedRoute, reason: RemovalReason) -> Self {
        Self {
            audit_key: old.audit_key(prefix),
            install_id: old.install_id,
            owner_core: old.owner_core,
            route_epoch: old.route_epoch,
            cookie: old.cookie.clone(),
            reason,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RemovalReason {
    /// The local intent no longer lists the prefix.
    IntentWithdrawn,
    /// A current desired route has a different identity at the same epoch.
    Replaced,
    /// The installed epoch is older than the desired epoch.
    StaleRouteEpoch,
    /// Grant, ownership, policy, or direction no longer authorizes it.
    AuthorizationInvalid,
    /// The session/access scope no longer covers it.
    AccessWithdrawn,
    /// The source-address permit is no longer valid.
    AddressWithdrawn,
    /// A protected prefix now overlaps it.
    ProtectedConflict,
    /// A foreign or other-instance route now occupies or covers the prefix;
    /// only the current instance's owned route is removed.
    UserReplaced,
    /// The prefix appears in both local directions.
    DirectionConflict,
}

/// A local intent that produced no addition.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Rejection {
    pub prefix: V4Prefix,
    pub direction: RouteDirection,
    pub reason: RejectionReason,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RejectionReason {
    /// `advertise` intent is not an OS forwarding route in this slice.
    AdvertiseNotInstallable,
    /// A default route was requested while `allow_default` was false.
    DefaultRouteNotAllowed,
    /// `allow_default` is true, but default routes are outside this slice.
    DefaultRouteOutOfScope,
    /// A caller-supplied protected prefix overlaps the candidate.
    ProtectedPrefix { kind: ProtectedKind },
    /// The same prefix is present in both accept and advertise intent.
    DirectionConflict,
    /// The grant was issued for another policy epoch.
    PolicyEpochMismatch,
    /// The current policy allowlist does not cover the intent prefix.
    PolicyPrefixDenied,
    /// No current grant for this prefix and direction.
    GrantMissing,
    /// A grant exists for the prefix, but for the other direction.
    GrantDirectionMismatch,
    /// Only child grants exist; the parent intent is not authorized.
    ParentPrefixNotGranted,
    /// Multiple distinct grants at the same specificity and epoch.
    GrantConflict,
    /// No current ownership matches the grant.
    OwnershipMissing,
    /// The grant's ownership hash points at a different prefix/owner.
    OwnershipMismatch,
    /// Multiple owners claim the prefix.
    OwnershipConflict,
    /// Session or access is not valid.
    SessionInvalid,
    /// The session scope does not cover the intent prefix.
    SessionPrefixDenied,
    /// No valid source-address permit/lease.
    AddressPermitInvalid,
    /// Another instance or non-Boreas route already occupies the prefix, or is
    /// a non-default supernet of it.
    ForeignRoutePresent,
    /// An installed route from this instance has a higher route epoch. The
    /// plan never downgrades it to an older grant.
    RouteEpochRegression,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RollbackAction {
    /// Delete only the object this transaction created for `audit_key`. The
    /// adapter supplies and verifies the actual cookie it wrote; this is never
    /// a pre-existing route.
    RemoveCreated { audit_key: RouteAuditKey },
}

/// Mandatory checks that remain after the pure plan is produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlanBoundaries {
    /// The adapter must compare a fresh OS snapshot with each plan item.
    pub os_snapshot_comparison_required: bool,
    /// The adapter must re-check grants, policy, session, and address permit.
    pub authorization_recheck_required: bool,
    /// The adapter creates the actual OS cookie, observes it on snapshot, and
    /// requires an exact match for removals. An audit key is not a cookie.
    pub cookie_match_required: bool,
    /// The caller/adapter must prove the protected-prefix list includes all
    /// management, LAN, host, and policy ranges; this module adds none.
    pub protected_prefix_completeness_required: bool,
    /// This plan never implies authorization for a parent prefix.
    pub parent_prefix_authorization_implied: bool,
}

impl PlanBoundaries {
    pub const fn after_plan() -> Self {
        Self {
            os_snapshot_comparison_required: true,
            authorization_recheck_required: true,
            cookie_match_required: true,
            protected_prefix_completeness_required: true,
            parent_prefix_authorization_implied: false,
        }
    }
}

/// Deterministic, finite add/remove proposal.
///
/// The adapter must use a fresh snapshot to choose transaction order. A prefix
/// present in both `additions` and `removals` is a replacement and needs the
/// adapter's atomic replace/preflight path. The old route must stay protected
/// until the new object is ready; deleting the only working route first is not
/// implied here. Additions that are not replacements should be applied before
/// unrelated removals. On failure, execute `rollback` in listed order, deleting
/// only new objects created by this transaction. This plan cannot restore a
/// pre-existing route that it removed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutePlan {
    pub additions: Vec<PlannedRoute>,
    pub removals: Vec<Removal>,
    /// Owned routes that exactly match a desired route; no action needed.
    pub unchanged: Vec<PlannedRoute>,
    pub rejected: Vec<Rejection>,
    /// Reverse-order rollback for additions only.
    pub rollback: Vec<RollbackAction>,
    pub boundaries: PlanBoundaries,
}

impl RoutePlan {
    pub fn is_noop(&self) -> bool {
        self.additions.is_empty() && self.removals.is_empty()
    }

    /// Both an addition and a removal exist for `prefix`. The adapter must use
    /// its atomic replace path rather than treating this as two independent
    /// operations.
    pub fn is_replacement(&self, prefix: V4Prefix) -> bool {
        self.additions
            .iter()
            .any(|route| route.audit_key.prefix == prefix)
            && self
                .removals
                .iter()
                .any(|removal| removal.audit_key.prefix == prefix)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    /// The opaque local instance identity must not be all zero.
    ZeroInstanceId,
    InputTooLarge {
        entries: usize,
        max: usize,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroInstanceId => f.write_str("route plan instance_id must not be all zero"),
            Self::InputTooLarge { entries, max } => {
                write!(
                    f,
                    "route plan input has {entries} entries; maximum is {max}"
                )
            }
        }
    }
}

impl error::Error for PlanError {}

/// Compute one deterministic plan. The input is immutable and no OS state is
/// observed or changed.
pub fn plan_route_changes(input: &PlanInput) -> Result<RoutePlan, PlanError> {
    if input.instance_id == [0; 16] {
        return Err(PlanError::ZeroInstanceId);
    }
    let entries = input_entries(input);
    if entries > MAX_PLAN_INPUT_ENTRIES {
        return Err(PlanError::InputTooLarge {
            entries,
            max: MAX_PLAN_INPUT_ENTRIES,
        });
    }

    let existing = existing_by_prefix(input);
    let entries = intent_entries(&input.intent);
    let both_directions = both_direction_prefixes(&entries);
    let mut desired = BTreeMap::new();
    let mut rejected = Vec::with_capacity(entries.len());

    for (prefix, direction) in entries {
        if both_directions.contains(&prefix) {
            rejected.push(Rejection {
                prefix,
                direction,
                reason: RejectionReason::DirectionConflict,
            });
            continue;
        }
        match evaluate_candidate(prefix, direction, input, &existing) {
            Ok(route) => {
                desired.insert(prefix, route);
            }
            Err(reason) => rejected.push(Rejection {
                prefix,
                direction,
                reason,
            }),
        }
    }
    rejected.sort();
    rejected.dedup();

    let mut additions = Vec::with_capacity(desired.len());
    let mut removals = Vec::new();
    let mut unchanged = Vec::new();

    for (prefix, routes) in &existing {
        if let Some(wanted) = desired.get(prefix) {
            let mut exact = false;
            for route in routes {
                let InstalledOwner::Boreas(old) = &route.owner else {
                    continue;
                };
                if !old.belongs_to(input.network_id, input.instance_id) {
                    continue;
                }
                if old.matches(*prefix, wanted) {
                    exact = true;
                } else {
                    let reason = if old.route_epoch < wanted.route_epoch {
                        RemovalReason::StaleRouteEpoch
                    } else {
                        RemovalReason::Replaced
                    };
                    removals.push(Removal::from_owned(*prefix, old, reason));
                }
            }
            if exact {
                unchanged.push(wanted.clone());
            } else {
                additions.push(wanted.clone());
            }
        } else {
            let rejection = rejection_reason_for(&rejected, *prefix);
            if matches!(
                rejection,
                Some(
                    RejectionReason::RouteEpochRegression
                        | RejectionReason::AdvertiseNotInstallable
                )
            ) {
                // An advertise candidate is not an OS install, and a newer
                // installed generation is never downgraded. Leave both
                // existing objects untouched and report the rejected candidate.
                continue;
            }
            let reason = removal_reason(rejection);
            for route in routes {
                let InstalledOwner::Boreas(old) = &route.owner else {
                    continue;
                };
                if old.belongs_to(input.network_id, input.instance_id) {
                    removals.push(Removal::from_owned(*prefix, old, reason));
                }
            }
        }
    }

    for (prefix, wanted) in &desired {
        if !existing.contains_key(prefix) {
            additions.push(wanted.clone());
        }
    }

    additions.sort();
    additions.dedup();
    removals.sort();
    removals.dedup();
    unchanged.sort();
    unchanged.dedup();

    let rollback = additions
        .iter()
        .rev()
        .map(|route| RollbackAction::RemoveCreated {
            audit_key: route.audit_key,
        })
        .collect();

    Ok(RoutePlan {
        additions,
        removals,
        unchanged,
        rejected,
        rollback,
        boundaries: PlanBoundaries::after_plan(),
    })
}

fn input_entries(input: &PlanInput) -> usize {
    input
        .intent
        .accept
        .len()
        .saturating_add(input.intent.advertise.len())
        .saturating_add(input.policy.allowed_prefixes.len())
        .saturating_add(input.grants.len())
        .saturating_add(input.ownerships.len())
        .saturating_add(input.session.allowed_prefixes.len())
        .saturating_add(input.existing_routes.len())
        .saturating_add(input.protected_prefixes.len())
}

fn existing_by_prefix(input: &PlanInput) -> BTreeMap<V4Prefix, Vec<InstalledRoute>> {
    let mut routes = input.existing_routes.clone();
    routes.sort();
    routes.dedup();

    let mut by_prefix: BTreeMap<V4Prefix, Vec<InstalledRoute>> = BTreeMap::new();
    for route in routes {
        by_prefix.entry(route.prefix).or_default().push(route);
    }
    by_prefix
}

fn intent_entries(intent: &LocalIntent) -> Vec<(V4Prefix, RouteDirection)> {
    let mut entries = Vec::with_capacity(intent.accept.len() + intent.advertise.len());
    entries.extend(
        intent
            .accept
            .iter()
            .copied()
            .map(|prefix| (prefix, RouteDirection::Accept)),
    );
    entries.extend(
        intent
            .advertise
            .iter()
            .copied()
            .map(|prefix| (prefix, RouteDirection::Advertise)),
    );
    entries.sort();
    entries.dedup();
    entries
}

fn both_direction_prefixes(entries: &[(V4Prefix, RouteDirection)]) -> BTreeSet<V4Prefix> {
    let accept: BTreeSet<_> = entries
        .iter()
        .copied()
        .filter(|(_, direction)| *direction == RouteDirection::Accept)
        .map(|(prefix, _)| prefix)
        .collect();
    entries
        .iter()
        .copied()
        .filter(|(_, direction)| *direction == RouteDirection::Advertise)
        .map(|(prefix, _)| prefix)
        .filter(|prefix| accept.contains(prefix))
        .collect()
}

fn evaluate_candidate(
    prefix: V4Prefix,
    direction: RouteDirection,
    input: &PlanInput,
    existing: &BTreeMap<V4Prefix, Vec<InstalledRoute>>,
) -> Result<PlannedRoute, RejectionReason> {
    if direction == RouteDirection::Advertise {
        // An advertise intent describes an export/candidate, not a local OS
        // forwarding route toward a remote prefix. Fail closed for this slice.
        return Err(RejectionReason::AdvertiseNotInstallable);
    }
    if prefix.is_default() {
        return Err(if input.intent.allow_default {
            RejectionReason::DefaultRouteOutOfScope
        } else {
            RejectionReason::DefaultRouteNotAllowed
        });
    }
    if let Some(kind) = protected_conflict(prefix, &input.protected_prefixes) {
        return Err(RejectionReason::ProtectedPrefix { kind });
    }

    let grant = select_grant(prefix, direction, &input.grants)?;
    let ownership = select_ownership(grant, &input.ownerships)?;

    if grant.policy_epoch != input.policy.policy_epoch {
        return Err(RejectionReason::PolicyEpochMismatch);
    }
    if !input
        .policy
        .allowed_prefixes
        .iter()
        .any(|allowed| allowed.contains(prefix))
    {
        return Err(RejectionReason::PolicyPrefixDenied);
    }
    if !input.session.session_valid || !input.session.access_valid {
        return Err(RejectionReason::SessionInvalid);
    }
    if !input
        .session
        .allowed_prefixes
        .iter()
        .any(|allowed| allowed.contains(prefix))
    {
        return Err(RejectionReason::SessionPrefixDenied);
    }
    if !input.address.valid {
        return Err(RejectionReason::AddressPermitInvalid);
    }
    if existing.get(&prefix).is_some_and(|routes| {
        routes.iter().any(|route| match &route.owner {
            InstalledOwner::Boreas(owned) => {
                owned.belongs_to(input.network_id, input.instance_id)
                    && owned.route_epoch > grant.route_epoch
            }
            InstalledOwner::Foreign => false,
        })
    }) {
        return Err(RejectionReason::RouteEpochRegression);
    }
    if foreign_route_conflict(prefix, existing, input.network_id, input.instance_id) {
        return Err(RejectionReason::ForeignRoutePresent);
    }

    let audit_key = RouteAuditKey {
        network_id: input.network_id,
        instance_id: input.instance_id,
        prefix,
        direction,
        grant_id: grant.grant_id,
    };
    Ok(PlannedRoute {
        audit_key,
        owner_core: grant.owner_core,
        route_epoch: grant.route_epoch,
        policy_epoch: grant.policy_epoch,
        ownership_id: ownership.ownership_id,
        ownership_hash: ownership.ownership_hash,
        metric: grant.metric,
    })
}

fn protected_conflict(prefix: V4Prefix, protected: &[ProtectedPrefix]) -> Option<ProtectedKind> {
    // Deterministic smallest-kind tie-break without allocating a kind list.
    protected
        .iter()
        .filter(|entry| !entry.prefix.is_default() && entry.prefix.overlaps(prefix))
        .map(|entry| entry.kind)
        .min()
}

fn foreign_route_conflict(
    prefix: V4Prefix,
    existing: &BTreeMap<V4Prefix, Vec<InstalledRoute>>,
    network_id: [u8; 16],
    instance_id: [u8; 16],
) -> bool {
    existing.values().flatten().any(|route| {
        let foreign = match &route.owner {
            InstalledOwner::Foreign => true,
            InstalledOwner::Boreas(owned) => !owned.belongs_to(network_id, instance_id),
        };
        if !foreign {
            return false;
        }
        route.prefix == prefix || (route.prefix.contains(prefix) && !route.prefix.is_default())
    })
}

fn select_grant(
    prefix: V4Prefix,
    direction: RouteDirection,
    grants: &[RouteGrant],
) -> Result<&RouteGrant, RejectionReason> {
    let mut covering: Vec<&RouteGrant> = Vec::new();
    let mut child_only = false;
    let mut wrong_direction = false;

    for grant in grants {
        if grant.direction == direction {
            if grant.prefix.contains(prefix) {
                covering.push(grant);
            } else if prefix.contains(grant.prefix) {
                child_only = true;
            }
        } else if grant.prefix == prefix {
            wrong_direction = true;
        }
    }

    if covering.is_empty() {
        if child_only {
            return Err(RejectionReason::ParentPrefixNotGranted);
        }
        if wrong_direction {
            return Err(RejectionReason::GrantDirectionMismatch);
        }
        return Err(RejectionReason::GrantMissing);
    }

    let longest = covering
        .iter()
        .map(|grant| grant.prefix.prefix_len())
        .max()
        .unwrap_or(0);
    covering.retain(|grant| grant.prefix.prefix_len() == longest);

    let newest = covering
        .iter()
        .map(|grant| grant.route_epoch)
        .max()
        .unwrap_or(0);
    covering.retain(|grant| grant.route_epoch == newest);

    // Deduplicate by identity into representatives; inspect every
    // representative before classifying the conflict, because an early
    // break could misclassify a later multi-owner conflict.
    let mut distinct: Vec<&RouteGrant> = Vec::new();
    for grant in covering {
        if !distinct.iter().any(|other| grant_identity_eq(other, grant)) {
            distinct.push(grant);
        }
    }

    if distinct.len() == 1 {
        return Ok(distinct[0]);
    }
    let owners: BTreeSet<u8> = distinct.iter().map(|grant| grant.owner_core).collect();
    if owners.len() > 1 {
        Err(RejectionReason::OwnershipConflict)
    } else {
        Err(RejectionReason::GrantConflict)
    }
}

fn grant_identity_eq(left: &RouteGrant, right: &RouteGrant) -> bool {
    left.grant_id == right.grant_id
        && left.owner_core == right.owner_core
        && left.ownership_hash == right.ownership_hash
        && left.policy_epoch == right.policy_epoch
        && left.metric == right.metric
}

fn select_ownership<'a>(
    grant: &RouteGrant,
    ownerships: &'a [RouteOwnership],
) -> Result<&'a RouteOwnership, RejectionReason> {
    let mut same_prefix: Vec<&RouteOwnership> = Vec::new();
    let mut any_hash = false;
    for ownership in ownerships {
        if ownership.prefix == grant.prefix {
            same_prefix.push(ownership);
        }
        if ownership.ownership_hash == grant.ownership_hash {
            any_hash = true;
        }
    }

    if same_prefix.is_empty() {
        if any_hash {
            return Err(RejectionReason::OwnershipMismatch);
        }
        return Err(RejectionReason::OwnershipMissing);
    }

    // All same-prefix owners must agree; report a single conflict without
    // allocating a BTreeSet of owner cores.
    let owner = same_prefix[0].owner_core;
    if same_prefix
        .iter()
        .any(|ownership| ownership.owner_core != owner)
    {
        return Err(RejectionReason::OwnershipConflict);
    }
    if owner != grant.owner_core {
        return Err(
            if same_prefix
                .iter()
                .any(|ownership| ownership.ownership_hash == grant.ownership_hash)
            {
                RejectionReason::OwnershipMismatch
            } else {
                RejectionReason::OwnershipConflict
            },
        );
    }

    let mut matching: Vec<&RouteOwnership> = Vec::new();
    let mut hash_conflict = false;
    for ownership in &same_prefix {
        if ownership.ownership_hash == grant.ownership_hash {
            matching.push(ownership);
        } else {
            hash_conflict = true;
        }
    }
    if matching.is_empty() {
        return Err(RejectionReason::OwnershipMismatch);
    }
    if matching
        .iter()
        .any(|ownership| ownership.ownership_id != matching[0].ownership_id)
    {
        return Err(RejectionReason::OwnershipConflict);
    }
    if hash_conflict {
        return Err(RejectionReason::OwnershipConflict);
    }

    Ok(matching[0])
}

fn rejection_reason_for(rejected: &[Rejection], prefix: V4Prefix) -> Option<RejectionReason> {
    rejected
        .iter()
        .find(|rejection| rejection.prefix == prefix)
        .map(|rejection| rejection.reason)
}

fn removal_reason(reason: Option<RejectionReason>) -> RemovalReason {
    match reason {
        Some(RejectionReason::ForeignRoutePresent) => RemovalReason::UserReplaced,
        Some(RejectionReason::ProtectedPrefix { .. }) => RemovalReason::ProtectedConflict,
        Some(RejectionReason::DirectionConflict) => RemovalReason::DirectionConflict,
        Some(RejectionReason::SessionInvalid | RejectionReason::SessionPrefixDenied) => {
            RemovalReason::AccessWithdrawn
        }
        Some(RejectionReason::AddressPermitInvalid) => RemovalReason::AddressWithdrawn,
        Some(_) => RemovalReason::AuthorizationInvalid,
        None => RemovalReason::IntentWithdrawn,
    }
}

#[cfg(test)]
mod tests;
