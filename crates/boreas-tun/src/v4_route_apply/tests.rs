use super::{
    execute_route_plan, AdapterError, AdapterOperation, AtomicReplaceCapability,
    AuthenticatedSession, ExecutionAuthorization, RouteGeneration, RouteInstallSpec,
    RouteInstallState, RouteOsAdapter, RouteSnapshot, SessionGuard, TransactionError,
    TransactionId, TransactionOutcome,
};
use crate::v4_route_plan::{
    plan_route_changes, AddressPermit, InstalledOwner, InstalledRoute, LocalIntent, OwnedRoute,
    PlanBoundaries, PlanInput, PlannedRoute, ProtectedKind, ProtectedPrefix, Rejection,
    RejectionReason, Removal, RemovalReason, RollbackAction, RouteAuditKey, RouteDirection,
    RouteGrant, RouteOwnership, RoutePlan, RoutePolicy, SessionAccess, V4Prefix,
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::rc::Rc;

const NET: [u8; 16] = [0x11; 16];
const INSTANCE: [u8; 16] = [0x12; 16];
const OTHER_INSTANCE: [u8; 16] = [0x34; 16];
const SESSION_ID: [u8; 16] = [0x56; 16];
const TRANSACTION_ID: [u8; 16] = [0x77; 16];
const OWNERSHIP_ID: [u8; 16] = [0x33; 16];
const OWNERSHIP_HASH: [u8; 32] = [0x44; 32];
const OLD_OWNERSHIP_HASH: [u8; 32] = [0x22; 32];
const OLD_GRANT_ID: [u8; 16] = [0x21; 16];
const OLD_INSTALL_ID: [u8; 16] = [0x61; 16];
const OTHER_INSTALL_ID: [u8; 16] = [0x99; 16];
const POLICY_EPOCH: u64 = 9;
const ACCESS_EPOCH: u64 = 3;
const AUTHORIZATION_EPOCH: u64 = 4;
const ROUTE_EPOCH: u64 = 5;

fn p(a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> V4Prefix {
    V4Prefix::new(Ipv4Addr::new(a, b, c, d), prefix_len).unwrap()
}

fn generation() -> RouteGeneration {
    RouteGeneration {
        network_id: NET,
        instance_id: INSTANCE,
        session_id: SESSION_ID,
        policy_epoch: POLICY_EPOCH,
        access_epoch: ACCESS_EPOCH,
        authorization_epoch: AUTHORIZATION_EPOCH,
    }
}

fn transaction_id() -> TransactionId {
    TransactionId::new(TRANSACTION_ID).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::new();
    for &byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn cookie_for(route_epoch: u64, install_id: [u8; 16]) -> String {
    format!("boreas:{}:1:{route_epoch}:{}", hex(&NET), hex(&install_id))
}

fn grant_id_for(prefix: V4Prefix) -> [u8; 16] {
    let [a, b, c, d] = prefix.network().octets();
    [
        a,
        b,
        c,
        d,
        prefix.prefix_len(),
        0x22,
        0x22,
        0x22,
        0x22,
        0x22,
        0x22,
        0x22,
        0x22,
        0x22,
        0x22,
        0x22,
    ]
}

fn grant_for(
    prefix: V4Prefix,
    grant_id: [u8; 16],
    ownership_hash: [u8; 32],
    route_epoch: u64,
) -> RouteGrant {
    RouteGrant {
        grant_id,
        prefix,
        direction: RouteDirection::Accept,
        owner_core: 1,
        ownership_hash,
        route_epoch,
        policy_epoch: POLICY_EPOCH,
        metric: 100,
    }
}

fn ownership_for(prefix: V4Prefix, ownership_hash: [u8; 32]) -> RouteOwnership {
    RouteOwnership {
        ownership_id: OWNERSHIP_ID,
        prefix,
        owner_core: 1,
        route_epoch: ROUTE_EPOCH,
        ownership_hash,
    }
}

fn plan_input(
    accept: Vec<V4Prefix>,
    grants: Vec<RouteGrant>,
    ownerships: Vec<RouteOwnership>,
    existing_routes: Vec<InstalledRoute>,
) -> PlanInput {
    let allowed: Vec<V4Prefix> = grants.iter().map(|grant| grant.prefix).collect();
    PlanInput {
        network_id: NET,
        instance_id: INSTANCE,
        intent: LocalIntent {
            accept,
            advertise: Vec::new(),
            allow_default: false,
        },
        policy: RoutePolicy {
            policy_epoch: POLICY_EPOCH,
            allowed_prefixes: allowed.clone(),
        },
        grants,
        ownerships,
        session: SessionAccess {
            session_valid: true,
            access_valid: true,
            access_epoch: ACCESS_EPOCH,
            allowed_prefixes: allowed,
        },
        address: AddressPermit { valid: true },
        existing_routes,
        protected_prefixes: Vec::new(),
    }
}

fn one_plan(prefix: V4Prefix) -> RoutePlan {
    let grant = grant_for(prefix, grant_id_for(prefix), OWNERSHIP_HASH, ROUTE_EPOCH);
    plan_route_changes(&plan_input(
        vec![prefix],
        vec![grant],
        vec![ownership_for(prefix, OWNERSHIP_HASH)],
        Vec::new(),
    ))
    .unwrap()
}

fn additions_plan(prefixes: &[V4Prefix]) -> RoutePlan {
    let grants: Vec<RouteGrant> = prefixes
        .iter()
        .copied()
        .map(|prefix| grant_for(prefix, grant_id_for(prefix), OWNERSHIP_HASH, ROUTE_EPOCH))
        .collect();
    let ownerships: Vec<RouteOwnership> = prefixes
        .iter()
        .copied()
        .map(|prefix| ownership_for(prefix, OWNERSHIP_HASH))
        .collect();
    plan_route_changes(&plan_input(
        prefixes.to_vec(),
        grants,
        ownerships,
        Vec::new(),
    ))
    .unwrap()
}

fn installed_owned(
    prefix: V4Prefix,
    instance_id: [u8; 16],
    route_epoch: u64,
    grant_id: [u8; 16],
    ownership_hash: [u8; 32],
    install_id: [u8; 16],
) -> InstalledRoute {
    InstalledRoute {
        prefix,
        owner: InstalledOwner::Boreas(OwnedRoute {
            network_id: NET,
            instance_id,
            direction: RouteDirection::Accept,
            install_id,
            owner_core: 1,
            route_epoch,
            grant_id,
            ownership_id: OWNERSHIP_ID,
            ownership_hash,
            metric: 100,
            cookie: cookie_for(route_epoch, install_id),
        }),
    }
}

fn old_route(prefix: V4Prefix) -> InstalledRoute {
    installed_owned(
        prefix,
        INSTANCE,
        ROUTE_EPOCH,
        OLD_GRANT_ID,
        OLD_OWNERSHIP_HASH,
        OLD_INSTALL_ID,
    )
}

fn removal_plan(prefix: V4Prefix) -> RoutePlan {
    plan_route_changes(&plan_input(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![old_route(prefix)],
    ))
    .unwrap()
}

fn add_and_removal_plan(new_prefix: V4Prefix, old_prefix: V4Prefix) -> RoutePlan {
    let grant = grant_for(
        new_prefix,
        grant_id_for(new_prefix),
        OWNERSHIP_HASH,
        ROUTE_EPOCH,
    );
    plan_route_changes(&plan_input(
        vec![new_prefix],
        vec![grant],
        vec![ownership_for(new_prefix, OWNERSHIP_HASH)],
        vec![old_route(old_prefix)],
    ))
    .unwrap()
}

fn replacement_plan(prefix: V4Prefix, old_epoch: u64, new_epoch: u64) -> RoutePlan {
    let old = installed_owned(
        prefix,
        INSTANCE,
        old_epoch,
        OLD_GRANT_ID,
        OLD_OWNERSHIP_HASH,
        OLD_INSTALL_ID,
    );
    let grant = grant_for(prefix, grant_id_for(prefix), OWNERSHIP_HASH, new_epoch);
    plan_route_changes(&plan_input(
        vec![prefix],
        vec![grant],
        vec![ownership_for(prefix, OWNERSHIP_HASH)],
        vec![old],
    ))
    .unwrap()
}

fn foreign_route(prefix: V4Prefix) -> InstalledRoute {
    InstalledRoute {
        prefix,
        owner: InstalledOwner::Foreign,
    }
}

fn snapshot(routes: Vec<InstalledRoute>) -> RouteSnapshot {
    RouteSnapshot::try_new(routes).unwrap()
}

struct MockSession {
    generation: RouteGeneration,
    current: Rc<Cell<bool>>,
}

impl MockSession {
    fn new() -> Self {
        Self {
            generation: generation(),
            current: Rc::new(Cell::new(true)),
        }
    }

    fn revoker(&self) -> Rc<Cell<bool>> {
        Rc::clone(&self.current)
    }
}

impl AuthenticatedSession for MockSession {
    fn is_current(&self) -> bool {
        self.current.get()
    }

    fn generation(&self) -> RouteGeneration {
        self.generation
    }
}

fn authorization(
    plan: &RoutePlan,
    session: &MockSession,
    expected: RouteSnapshot,
) -> ExecutionAuthorization {
    let guard = SessionGuard::new(session);
    ExecutionAuthorization::authorize(plan, generation(), transaction_id(), &guard, expected)
        .unwrap()
}

fn execute(
    plan: &RoutePlan,
    authorization: &ExecutionAuthorization,
    session: &MockSession,
    adapter: &mut MockAdapter,
) -> TransactionOutcome {
    let guard = SessionGuard::new(session);
    execute_route_plan(plan, authorization, &guard, adapter)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Add(V4Prefix),
    Remove(V4Prefix),
    Replace(V4Prefix),
}

struct MockAdapter {
    routes: Vec<InstalledRoute>,
    events: Vec<Event>,
    capability: AtomicReplaceCapability,
    add_calls: usize,
    remove_calls: usize,
    replace_calls: usize,
    fail_add_calls: Vec<usize>,
    fail_remove_calls: Vec<usize>,
    fail_replace: bool,
    pretend_add: bool,
    after_observe: Option<Rc<Cell<bool>>>,
}

impl MockAdapter {
    fn new(capability: AtomicReplaceCapability) -> Self {
        Self {
            routes: Vec::new(),
            events: Vec::new(),
            capability,
            add_calls: 0,
            remove_calls: 0,
            replace_calls: 0,
            fail_add_calls: Vec::new(),
            fail_remove_calls: Vec::new(),
            fail_replace: false,
            pretend_add: false,
            after_observe: None,
        }
    }

    fn with_routes(capability: AtomicReplaceCapability, routes: Vec<InstalledRoute>) -> Self {
        let mut adapter = Self::new(capability);
        adapter.routes = routes;
        adapter.routes.sort();
        adapter
    }

    fn routes(&self) -> &[InstalledRoute] {
        &self.routes
    }
}

impl RouteOsAdapter for MockAdapter {
    fn observe_routes(&mut self) -> Result<RouteSnapshot, AdapterError> {
        if let Some(current) = &self.after_observe {
            current.set(false);
        }
        RouteSnapshot::try_new(self.routes.clone()).map_err(|_| AdapterError::ObservationFailed)
    }

    fn add_route(&mut self, route: &RouteInstallSpec) -> Result<(), AdapterError> {
        self.add_calls += 1;
        self.events.push(Event::Add(route.audit_key().prefix));
        if self.fail_add_calls.contains(&self.add_calls) {
            return Err(AdapterError::MutationFailed);
        }
        if !self.pretend_add {
            self.routes.push(route.installed_route());
            self.routes.sort();
        }
        Ok(())
    }

    fn remove_route(&mut self, route: &super::ExactOwnedRoute) -> Result<(), AdapterError> {
        self.remove_calls += 1;
        self.events.push(Event::Remove(route.audit_key.prefix));
        if self.fail_remove_calls.contains(&self.remove_calls) {
            return Err(AdapterError::MutationFailed);
        }
        let Some(position) = self
            .routes
            .iter()
            .position(|installed| route.matches_installed(installed))
        else {
            return Err(AdapterError::ExactObjectMismatch);
        };
        self.routes.remove(position);
        Ok(())
    }

    fn atomic_replace_capability(&self) -> AtomicReplaceCapability {
        self.capability
    }

    fn replace_route(
        &mut self,
        old: &super::ExactOwnedRoute,
        new: &RouteInstallSpec,
    ) -> Result<(), AdapterError> {
        self.replace_calls += 1;
        self.events.push(Event::Replace(old.audit_key.prefix));
        if self.capability != AtomicReplaceCapability::Atomic {
            return Err(AdapterError::AtomicReplaceUnsupported);
        }
        if self.fail_replace {
            return Err(AdapterError::AtomicReplaceFailed);
        }
        let Some(position) = self
            .routes
            .iter()
            .position(|installed| old.matches_installed(installed))
        else {
            return Err(AdapterError::ExactObjectMismatch);
        };
        self.routes.remove(position);
        self.routes.push(new.installed_route());
        self.routes.sort();
        Ok(())
    }
}

#[test]
fn fails_halfway_and_rolls_back_only_created_routes() {
    let first = p(10, 40, 0, 0, 16);
    let second = p(10, 41, 0, 0, 16);
    let third = p(10, 42, 0, 0, 16);
    let plan = additions_plan(&[first, second, third]);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(Vec::new()));
    let mut adapter = MockAdapter::new(AtomicReplaceCapability::Unavailable);
    adapter.fail_add_calls = vec![2];

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("halfway failure must not commit");
    };

    assert!(matches!(
        failure.error,
        TransactionError::Adapter {
            operation: AdapterOperation::Add,
            error: AdapterError::MutationFailed
        }
    ));
    assert_eq!(failure.applied_before_failure.len(), 1);
    assert_eq!(failure.applied_before_failure[0].audit_key.prefix, first);
    assert_eq!(failure.rollback.removed_created.len(), 1);
    assert_eq!(
        failure.rollback.removed_created[0].state,
        RouteInstallState::RolledBack
    );
    assert_eq!(
        failure.rollback.removed_created[0].install_id,
        failure.applied_before_failure[0].install_id
    );
    assert_eq!(
        failure.rollback.removed_created[0].cookie,
        failure.applied_before_failure[0].cookie
    );
    assert!(failure.is_clean());
    assert!(failure.rollback.unrestored_removals.is_empty());
    assert!(adapter.routes().is_empty());
    assert_eq!(adapter.add_calls, 2);
    assert_eq!(adapter.remove_calls, 1);
}

#[test]
fn additions_are_executed_before_unrelated_removals() {
    let new_prefix = p(10, 50, 0, 0, 16);
    let old_prefix = p(10, 51, 0, 0, 16);
    let plan = add_and_removal_plan(new_prefix, old_prefix);
    let old = old_route(old_prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![old.clone()]));
    let mut adapter = MockAdapter::with_routes(AtomicReplaceCapability::Unavailable, vec![old]);

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Committed(report) = outcome else {
        panic!("safe add/remove transaction should commit");
    };

    assert_eq!(report.applied.len(), 1);
    assert_eq!(report.removed.len(), 1);
    assert_eq!(
        adapter.events,
        vec![Event::Add(new_prefix), Event::Remove(old_prefix),]
    );
    assert_eq!(adapter.routes().len(), 1);
    assert_eq!(adapter.routes()[0].prefix, new_prefix);
}

#[test]
fn changed_user_route_at_addition_prefix_aborts_before_mutation() {
    let prefix = p(10, 52, 0, 0, 16);
    let plan = one_plan(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(Vec::new()));
    let mut adapter = MockAdapter::with_routes(
        AtomicReplaceCapability::Unavailable,
        vec![foreign_route(prefix)],
    );

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("foreign route must block the addition");
    };

    assert!(matches!(
        failure.error,
        TransactionError::ForeignRoutePresent { prefix: observed } if observed == prefix
    ));
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
    assert_eq!(adapter.replace_calls, 0);
    assert!(adapter.events.is_empty());
}

#[test]
fn unrelated_route_change_aborts_before_mutation() {
    let plan_prefix = p(10, 66, 0, 0, 16);
    let unrelated = p(192, 0, 2, 0, 24);
    let plan = one_plan(plan_prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(Vec::new()));
    let mut adapter = MockAdapter::with_routes(
        AtomicReplaceCapability::Unavailable,
        vec![foreign_route(unrelated)],
    );

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("unrelated route churn must abort before apply");
    };

    assert!(matches!(
        failure.error,
        TransactionError::PlanStale { prefix: observed } if observed == unrelated
    ));
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
}

#[test]
fn changed_user_route_replacing_planned_removal_aborts() {
    let prefix = p(10, 53, 0, 0, 16);
    let plan = removal_plan(prefix);
    let old = old_route(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![old]));
    let mut adapter = MockAdapter::with_routes(
        AtomicReplaceCapability::Unavailable,
        vec![foreign_route(prefix)],
    );

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("changed user route must make the plan stale");
    };

    assert!(matches!(
        failure.error,
        TransactionError::PlanStale { prefix: observed } if observed == prefix
    ));
    assert_eq!(adapter.remove_calls, 0);
    assert!(adapter.events.is_empty());
    assert_eq!(adapter.routes().len(), 1);
    assert_eq!(adapter.routes()[0].owner, InstalledOwner::Foreign);
}

#[test]
fn same_subnet_other_instance_route_is_never_removed() {
    let prefix = p(10, 54, 0, 0, 16);
    let own = old_route(prefix);
    let other = installed_owned(
        prefix,
        OTHER_INSTANCE,
        ROUTE_EPOCH,
        grant_id_for(prefix),
        OWNERSHIP_HASH,
        OTHER_INSTALL_ID,
    );
    let plan = removal_plan(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![own.clone(), other.clone()]));
    let mut adapter =
        MockAdapter::with_routes(AtomicReplaceCapability::Unavailable, vec![own, other]);

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Committed(report) = outcome else {
        panic!("own exact route should be removable");
    };

    assert_eq!(report.removed.len(), 1);
    assert_eq!(adapter.remove_calls, 1);
    assert_eq!(adapter.routes().len(), 1);
    let remaining = &adapter.routes()[0];
    let InstalledOwner::Boreas(owned) = &remaining.owner else {
        panic!("other route must remain owned");
    };
    assert_eq!(owned.instance_id, OTHER_INSTANCE);
    assert_eq!(owned.install_id, OTHER_INSTALL_ID);
}

#[test]
fn same_subnet_other_instance_blocks_addition() {
    let prefix = p(10, 55, 0, 0, 16);
    let plan = one_plan(prefix);
    let other = installed_owned(
        prefix,
        OTHER_INSTANCE,
        ROUTE_EPOCH,
        grant_id_for(prefix),
        OWNERSHIP_HASH,
        OTHER_INSTALL_ID,
    );
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(Vec::new()));
    let mut adapter = MockAdapter::with_routes(AtomicReplaceCapability::Unavailable, vec![other]);

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("another instance's route must block the addition");
    };

    assert!(matches!(
        failure.error,
        TransactionError::OtherInstanceRoutePresent { prefix: observed } if observed == prefix
    ));
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
}

#[test]
fn session_invalidated_during_observation_prevents_mutation() {
    let prefix = p(10, 56, 0, 0, 16);
    let plan = one_plan(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(Vec::new()));
    let mut adapter = MockAdapter::new(AtomicReplaceCapability::Unavailable);
    adapter.after_observe = Some(session.revoker());

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("invalidated session must not commit");
    };

    assert!(matches!(failure.error, TransactionError::SessionNotCurrent));
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
    assert!(adapter.events.is_empty());
}

#[test]
fn changed_plan_after_authorization_is_refused_before_mutation() {
    let prefix = p(10, 65, 0, 0, 16);
    let plan = one_plan(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(Vec::new()));
    let mut changed = plan.clone();
    changed.additions.clear();
    let mut adapter = MockAdapter::new(AtomicReplaceCapability::Unavailable);

    let outcome = execute(&changed, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("a plan changed after authorization must be refused");
    };

    assert!(matches!(
        failure.error,
        TransactionError::AuthorizedPlanChanged
    ));
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
    assert!(adapter.events.is_empty());
}

#[test]
fn unproven_atomic_replace_is_refused_before_mutation() {
    let prefix = p(10, 57, 0, 0, 16);
    let plan = replacement_plan(prefix, ROUTE_EPOCH, ROUTE_EPOCH + 1);
    let old = old_route(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![old.clone()]));
    let mut adapter = MockAdapter::with_routes(AtomicReplaceCapability::Unproven, vec![old]);

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("unproven replacement must be refused");
    };

    assert!(matches!(
        failure.error,
        TransactionError::AtomicReplaceUnproven { prefix: observed } if observed == prefix
    ));
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
    assert_eq!(adapter.replace_calls, 0);
    assert_eq!(adapter.routes().len(), 1);
}

#[test]
fn atomic_replace_failure_never_falls_back_to_delete_then_add() {
    let prefix = p(10, 58, 0, 0, 16);
    let plan = replacement_plan(prefix, ROUTE_EPOCH, ROUTE_EPOCH + 1);
    let old = old_route(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![old.clone()]));
    let mut adapter = MockAdapter::with_routes(AtomicReplaceCapability::Atomic, vec![old]);
    adapter.fail_replace = true;

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("failed atomic replace must fail the transaction");
    };

    assert!(matches!(
        failure.error,
        TransactionError::Adapter {
            operation: AdapterOperation::Replace,
            error: AdapterError::AtomicReplaceFailed
        }
    ));
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
    assert_eq!(adapter.replace_calls, 1);
    assert_eq!(adapter.events, vec![Event::Replace(prefix)]);
    assert_eq!(adapter.routes().len(), 1);
    assert!(failure.rollback.not_cleaned.is_empty());
}

#[test]
fn atomic_replacement_uses_one_adapter_replace_call() {
    let prefix = p(10, 64, 0, 0, 16);
    let plan = replacement_plan(prefix, ROUTE_EPOCH, ROUTE_EPOCH + 1);
    let old = old_route(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![old.clone()]));
    let mut adapter = MockAdapter::with_routes(AtomicReplaceCapability::Atomic, vec![old]);

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Committed(report) = outcome else {
        panic!("proven atomic replacement should commit");
    };

    assert_eq!(adapter.events, vec![Event::Replace(prefix)]);
    assert_eq!(adapter.add_calls, 0);
    assert_eq!(adapter.remove_calls, 0);
    assert_eq!(adapter.replace_calls, 1);
    assert_eq!(report.applied.len(), 0);
    assert_eq!(report.removed.len(), 0);
    assert_eq!(report.replaced.len(), 1);
    assert_eq!(report.replaced[0].old.audit_key.prefix, prefix);
    assert_eq!(adapter.routes().len(), 1);
    let InstalledOwner::Boreas(owned) = &adapter.routes()[0].owner else {
        panic!("replacement result must be owned");
    };
    assert_eq!(owned.route_epoch, ROUTE_EPOCH + 1);
    assert_eq!(owned.install_id, report.replaced[0].new.install_id);
}

#[test]
fn repeated_execution_of_the_same_authorized_plan_is_idempotent() {
    let new_prefix = p(10, 59, 0, 0, 16);
    let old_prefix = p(10, 60, 0, 0, 16);
    let plan = add_and_removal_plan(new_prefix, old_prefix);
    let old = old_route(old_prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![old.clone()]));
    let mut adapter = MockAdapter::with_routes(AtomicReplaceCapability::Unavailable, vec![old]);

    let first = execute(&plan, &authorization, &session, &mut adapter);
    assert!(matches!(first, TransactionOutcome::Committed(_)));
    let events_after_first = adapter.events.clone();

    let second = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Noop(report) = second else {
        panic!("a fully applied plan must become a no-op");
    };

    assert!(report.applied.is_empty());
    assert!(report.replaced.is_empty());
    assert!(report.removed.is_empty());
    assert_eq!(report.already_satisfied.len(), 1);
    assert_eq!(report.already_satisfied[0].prefix, new_prefix);
    assert_eq!(report.already_absent.len(), 1);
    assert_eq!(report.already_absent[0].prefix, old_prefix);
    assert_eq!(adapter.events, events_after_first);
    assert_eq!(adapter.routes().len(), 1);
    assert_eq!(adapter.routes()[0].prefix, new_prefix);
}

#[test]
fn rollback_failure_is_reported_as_not_cleaned() {
    let new_prefix = p(10, 61, 0, 0, 16);
    let old_prefix = p(10, 62, 0, 0, 16);
    let plan = add_and_removal_plan(new_prefix, old_prefix);
    let old = old_route(old_prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(vec![old.clone()]));
    let mut adapter = MockAdapter::with_routes(AtomicReplaceCapability::Unavailable, vec![old]);
    adapter.fail_remove_calls = vec![1, 2];

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("failed rollback must not commit");
    };

    assert!(matches!(
        failure.error,
        TransactionError::Adapter {
            operation: AdapterOperation::Remove,
            error: AdapterError::MutationFailed
        }
    ));
    assert!(!failure.is_clean());
    assert_eq!(failure.not_cleaned().len(), 1);
    let residual = &failure.not_cleaned()[0];
    assert_eq!(residual.record.audit_key.prefix, new_prefix);
    assert_eq!(residual.record.state, RouteInstallState::Residual);
    assert_eq!(residual.error, AdapterError::MutationFailed);
    assert!(failure.removed_before_failure.is_empty());
    assert_eq!(adapter.routes().len(), 2);
}

#[test]
fn missing_os_postcondition_is_a_failure_not_a_commit() {
    let prefix = p(10, 63, 0, 0, 16);
    let plan = one_plan(prefix);
    let session = MockSession::new();
    let authorization = authorization(&plan, &session, snapshot(Vec::new()));
    let mut adapter = MockAdapter::new(AtomicReplaceCapability::Unavailable);
    adapter.pretend_add = true;

    let outcome = execute(&plan, &authorization, &session, &mut adapter);
    let TransactionOutcome::Failed(failure) = outcome else {
        panic!("missing OS postcondition must not commit");
    };

    assert!(matches!(
        failure.error,
        TransactionError::Postcondition(super::PostconditionFailure {
            expected: super::OsPostcondition::AdditionPresent,
            ..
        })
    ));
    assert_eq!(adapter.add_calls, 1);
    assert_eq!(adapter.remove_calls, 1);
    assert!(!failure.is_clean());
    assert_eq!(failure.not_cleaned().len(), 1);
}

#[allow(dead_code)]
mod reference_model_tests {
    use super::*;

    // Bounded deterministic generation domain. /8, /16 and /24 only, with
    // per-case octets restricted so prefixes are canonical and contained in
    // the corresponding /8. This keeps host-bit errors out of generation.
    fn pool() -> Vec<V4Prefix> {
        let mut out = Vec::new();
        for &a in &[10u8, 172, 192] {
            for &b in &[20u8, 40, 41, 42] {
                for &c in &[0u8, 1, 2, 5] {
                    out.push(p(a, b, 0, 0, 16));
                    out.push(p(a, b, c, 0, 24));
                    out.push(p(a, 0, 0, 0, 8));
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 11
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % (n as u64)) as usize
        }
        fn chance(&mut self, num: u64, den: u64) -> bool {
            self.next() % den < num
        }
    }

    fn key(net: [u8; 16], inst: [u8; 16], prefix: V4Prefix, gid: [u8; 16]) -> RouteAuditKey {
        RouteAuditKey {
            network_id: net,
            instance_id: inst,
            prefix,
            direction: RouteDirection::Accept,
            grant_id: gid,
        }
    }

    fn owned(prefix: V4Prefix, net: [u8; 16], inst: [u8; 16], epoch: u64) -> InstalledRoute {
        InstalledRoute {
            prefix,
            owner: InstalledOwner::Boreas(OwnedRoute {
                network_id: net,
                instance_id: inst,
                direction: RouteDirection::Accept,
                install_id: [prefix.network().octets()[0]; 16],
                owner_core: 1,
                route_epoch: epoch,
                grant_id: grant_id_for(prefix),
                ownership_id: OWNERSHIP_ID,
                ownership_hash: OWNERSHIP_HASH,
                metric: 100,
                cookie: cookie_for(epoch, [prefix.network().octets()[0]; 16]),
            }),
        }
    }

    fn overlaps(a: V4Prefix, b: V4Prefix) -> bool {
        a.contains(b) || b.contains(a)
    }

    fn foreign_conflict(candidate: V4Prefix, input: &PlanInput) -> bool {
        input.existing_routes.iter().any(|route| {
            let foreign = match &route.owner {
                InstalledOwner::Foreign => true,
                InstalledOwner::Boreas(o) => {
                    o.network_id != input.network_id || o.instance_id != input.instance_id
                }
            };
            foreign
                && (route.prefix == candidate
                    || (route.prefix.contains(candidate) && !route.prefix.is_default()))
        })
    }

    fn protected_hit(candidate: V4Prefix, input: &PlanInput) -> Option<ProtectedKind> {
        input
            .protected_prefixes
            .iter()
            .filter(|e| !e.prefix.is_default() && overlaps(e.prefix, candidate))
            .map(|e| e.kind)
            .min()
    }

    fn covered(prefix: V4Prefix, allowed: &[V4Prefix]) -> bool {
        allowed.iter().any(|a| a.contains(prefix))
    }

    fn grant_select<'a>(
        prefix: V4Prefix,
        grants: &'a [RouteGrant],
    ) -> Result<&'a RouteGrant, RejectionReason> {
        let mut cov: Vec<&RouteGrant> = grants
            .iter()
            .filter(|g| g.direction == RouteDirection::Accept && g.prefix.contains(prefix))
            .collect();
        if cov.is_empty() {
            if grants
                .iter()
                .any(|g| g.direction == RouteDirection::Accept && prefix.contains(g.prefix))
            {
                return Err(RejectionReason::ParentPrefixNotGranted);
            }
            if grants
                .iter()
                .any(|g| g.direction != RouteDirection::Accept && g.prefix == prefix)
            {
                return Err(RejectionReason::GrantDirectionMismatch);
            }
            return Err(RejectionReason::GrantMissing);
        }
        let longest = cov.iter().map(|g| g.prefix.prefix_len()).max().unwrap();
        cov.retain(|g| g.prefix.prefix_len() == longest);
        let newest = cov.iter().map(|g| g.route_epoch).max().unwrap();
        cov.retain(|g| g.route_epoch == newest);
        // distinct by full fields except prefix (prefix same length, keep id)
        let mut distinct: Vec<&RouteGrant> = Vec::new();
        for g in cov {
            if !distinct.iter().any(|o| {
                o.grant_id == g.grant_id
                    && o.owner_core == g.owner_core
                    && o.ownership_hash == g.ownership_hash
                    && o.policy_epoch == g.policy_epoch
                    && o.metric == g.metric
            }) {
                distinct.push(g);
            }
        }
        if distinct.len() == 1 {
            return Ok(distinct[0]);
        }
        let owners: BTreeSet<u8> = distinct.iter().map(|g| g.owner_core).collect();
        if owners.len() > 1 {
            Err(RejectionReason::OwnershipConflict)
        } else {
            Err(RejectionReason::GrantConflict)
        }
    }

    fn ownership_select<'a>(
        grant: &RouteGrant,
        ownerships: &'a [RouteOwnership],
    ) -> Result<&'a RouteOwnership, RejectionReason> {
        let same: Vec<&RouteOwnership> = ownerships
            .iter()
            .filter(|o| o.prefix == grant.prefix)
            .collect();
        if same.is_empty() {
            if ownerships
                .iter()
                .any(|o| o.ownership_hash == grant.ownership_hash)
            {
                return Err(RejectionReason::OwnershipMismatch);
            }
            return Err(RejectionReason::OwnershipMissing);
        }
        let owner = same[0].owner_core;
        if same.iter().any(|o| o.owner_core != owner) {
            return Err(RejectionReason::OwnershipConflict);
        }
        if owner != grant.owner_core {
            return Err(
                if same
                    .iter()
                    .any(|o| o.ownership_hash == grant.ownership_hash)
                {
                    RejectionReason::OwnershipMismatch
                } else {
                    RejectionReason::OwnershipConflict
                },
            );
        }
        let matching: Vec<&RouteOwnership> = same
            .iter()
            .copied()
            .filter(|o| o.ownership_hash == grant.ownership_hash)
            .collect();
        if matching.is_empty() {
            return Err(RejectionReason::OwnershipMismatch);
        }
        if matching
            .iter()
            .any(|o| o.ownership_id != matching[0].ownership_id)
        {
            return Err(RejectionReason::OwnershipConflict);
        }
        if same
            .iter()
            .any(|o| o.ownership_hash != grant.ownership_hash)
        {
            return Err(RejectionReason::OwnershipConflict);
        }
        Ok(matching[0])
    }

    fn remov_reason(r: Option<RejectionReason>) -> RemovalReason {
        match r {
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

    fn legacy_plan(input: &PlanInput) -> Result<RoutePlan, crate::v4_route_plan::PlanError> {
        if input.instance_id == [0; 16] {
            return Err(crate::v4_route_plan::PlanError::ZeroInstanceId);
        }
        let mut existing: BTreeMap<V4Prefix, Vec<InstalledRoute>> = BTreeMap::new();
        let mut sorted = input.existing_routes.clone();
        sorted.sort();
        sorted.dedup();
        for r in &sorted {
            existing.entry(r.prefix).or_default().push(r.clone());
        }
        let mut entries: Vec<(V4Prefix, RouteDirection)> = Vec::new();
        for &pf in &input.intent.accept {
            entries.push((pf, RouteDirection::Accept));
        }
        for &pf in &input.intent.advertise {
            entries.push((pf, RouteDirection::Advertise));
        }
        entries.sort();
        entries.dedup();
        let accept_set: BTreeSet<V4Prefix> = entries
            .iter()
            .filter(|(_, d)| *d == RouteDirection::Accept)
            .map(|(pf, _)| *pf)
            .collect();
        let both: BTreeSet<V4Prefix> = entries
            .iter()
            .filter(|(_, d)| *d == RouteDirection::Advertise)
            .map(|(pf, _)| *pf)
            .filter(|pf| accept_set.contains(pf))
            .collect();
        let mut desired: BTreeMap<V4Prefix, PlannedRoute> = BTreeMap::new();
        let mut rejected: Vec<Rejection> = Vec::new();
        for (prefix, direction) in &entries {
            let (prefix, direction) = (*prefix, *direction);
            if both.contains(&prefix) {
                rejected.push(Rejection {
                    prefix,
                    direction,
                    reason: RejectionReason::DirectionConflict,
                });
                continue;
            }
            let eval = evaluate_legacy(prefix, direction, input, &existing);
            match eval {
                Ok(r) => {
                    desired.insert(prefix, r);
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
        let mut additions: Vec<PlannedRoute> = Vec::new();
        let mut removals: Vec<Removal> = Vec::new();
        let mut unchanged: Vec<PlannedRoute> = Vec::new();
        for (prefix, routes) in &existing {
            if let Some(wanted) = desired.get(prefix) {
                let mut exact = false;
                for route in routes {
                    let InstalledOwner::Boreas(old) = &route.owner else {
                        continue;
                    };
                    if old.network_id != input.network_id || old.instance_id != input.instance_id {
                        continue;
                    }
                    let oldkey = key(old.network_id, old.instance_id, *prefix, old.grant_id);
                    let matches = oldkey == wanted.audit_key
                        && old.owner_core == wanted.owner_core
                        && old.route_epoch == wanted.route_epoch
                        && old.ownership_id == wanted.ownership_id
                        && old.ownership_hash == wanted.ownership_hash
                        && old.metric == wanted.metric;
                    if matches {
                        exact = true;
                    } else {
                        let reason = if old.route_epoch < wanted.route_epoch {
                            RemovalReason::StaleRouteEpoch
                        } else {
                            RemovalReason::Replaced
                        };
                        removals.push(Removal {
                            audit_key: oldkey,
                            install_id: old.install_id,
                            owner_core: old.owner_core,
                            route_epoch: old.route_epoch,
                            cookie: old.cookie.clone(),
                            reason,
                        });
                    }
                }
                if exact {
                    unchanged.push(wanted.clone());
                } else {
                    additions.push(wanted.clone());
                }
            } else {
                let rejection = rejected
                    .iter()
                    .find(|r| r.prefix == *prefix)
                    .map(|r| r.reason);
                if matches!(
                    rejection,
                    Some(
                        RejectionReason::RouteEpochRegression
                            | RejectionReason::AdvertiseNotInstallable
                    )
                ) {
                    continue;
                }
                let reason = remov_reason(rejection);
                for route in routes {
                    let InstalledOwner::Boreas(old) = &route.owner else {
                        continue;
                    };
                    if old.network_id == input.network_id && old.instance_id == input.instance_id {
                        removals.push(Removal {
                            audit_key: key(old.network_id, old.instance_id, *prefix, old.grant_id),
                            install_id: old.install_id,
                            owner_core: old.owner_core,
                            route_epoch: old.route_epoch,
                            cookie: old.cookie.clone(),
                            reason,
                        });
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
        let rollback: Vec<RollbackAction> = additions
            .iter()
            .rev()
            .map(|r| RollbackAction::RemoveCreated {
                audit_key: r.audit_key,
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

    fn evaluate_legacy(
        prefix: V4Prefix,
        direction: RouteDirection,
        input: &PlanInput,
        existing: &BTreeMap<V4Prefix, Vec<InstalledRoute>>,
    ) -> Result<PlannedRoute, RejectionReason> {
        if direction == RouteDirection::Advertise {
            return Err(RejectionReason::AdvertiseNotInstallable);
        }
        if prefix.is_default() {
            return Err(if input.intent.allow_default {
                RejectionReason::DefaultRouteOutOfScope
            } else {
                RejectionReason::DefaultRouteNotAllowed
            });
        }
        if let Some(kind) = protected_hit(prefix, input) {
            return Err(RejectionReason::ProtectedPrefix { kind });
        }
        let grant = grant_select(prefix, &input.grants)?;
        let ownership = ownership_select(grant, &input.ownerships)?;
        if grant.policy_epoch != input.policy.policy_epoch {
            return Err(RejectionReason::PolicyEpochMismatch);
        }
        if !covered(prefix, &input.policy.allowed_prefixes) {
            return Err(RejectionReason::PolicyPrefixDenied);
        }
        if !input.session.session_valid || !input.session.access_valid {
            return Err(RejectionReason::SessionInvalid);
        }
        if !covered(prefix, &input.session.allowed_prefixes) {
            return Err(RejectionReason::SessionPrefixDenied);
        }
        if !input.address.valid {
            return Err(RejectionReason::AddressPermitInvalid);
        }
        let regression = existing.get(&prefix).is_some_and(|routes| {
            routes.iter().any(|route| match &route.owner {
                InstalledOwner::Boreas(o) => {
                    o.network_id == input.network_id
                        && o.instance_id == input.instance_id
                        && o.route_epoch > grant.route_epoch
                }
                InstalledOwner::Foreign => false,
            })
        });
        if regression {
            return Err(RejectionReason::RouteEpochRegression);
        }
        if foreign_conflict(prefix, input) {
            return Err(RejectionReason::ForeignRoutePresent);
        }
        Ok(PlannedRoute {
            audit_key: key(input.network_id, input.instance_id, prefix, grant.grant_id),
            owner_core: grant.owner_core,
            route_epoch: grant.route_epoch,
            policy_epoch: grant.policy_epoch,
            ownership_id: ownership.ownership_id,
            ownership_hash: ownership.ownership_hash,
            metric: grant.metric,
        })
    }

    fn assert_invariants(input: &PlanInput, plan: &RoutePlan) {
        // Sorted/deduped outputs, no default ever added.
        for w in plan.additions.windows(2) {
            assert!(w[0] <= w[1], "additions not sorted");
        }
        for w in plan.removals.windows(2) {
            assert!(w[0] <= w[1], "removals not sorted");
        }
        for w in plan.rejected.windows(2) {
            assert!(w[0] <= w[1], "rejected not sorted");
        }
        for a in &plan.additions {
            assert!(
                !a.audit_key.prefix.is_default(),
                "default must never be added"
            );
            assert_eq!(a.audit_key.network_id, input.network_id);
            assert_eq!(a.audit_key.instance_id, input.instance_id);
        }
        // rollback is exact reverse of additions
        assert_eq!(plan.rollback.len(), plan.additions.len());
        for (rb, ad) in plan.rollback.iter().zip(plan.additions.iter().rev()) {
            let RollbackAction::RemoveCreated { audit_key } = rb;
            assert_eq!(*audit_key, ad.audit_key);
        }
        // additions and unchanged disjoint by audit key; removals only owned current instance
        let add_keys: BTreeSet<_> = plan.additions.iter().map(|r| r.audit_key).collect();
        for u in &plan.unchanged {
            assert!(!add_keys.contains(&u.audit_key));
        }
        let existing = &input.existing_routes;
        for rem in &plan.removals {
            assert_eq!(rem.audit_key.network_id, input.network_id);
            assert_eq!(rem.audit_key.instance_id, input.instance_id);
            // removal must correspond to an observed owned route with exact cookie
            let found = existing.iter().any(|r| {
                r.prefix == rem.audit_key.prefix
                    && matches!(&r.owner, InstalledOwner::Boreas(o)
                        if o.network_id == rem.audit_key.network_id
                        && o.instance_id == rem.audit_key.instance_id
                        && o.grant_id == rem.audit_key.grant_id
                        && o.install_id == rem.install_id
                        && o.cookie == rem.cookie)
            });
            assert!(found, "removal without exact observed object");
        }
        // no addition blocked by protected / foreign in the model sense is present
        // (checked by model equality in callers; here protected-prefix safety)
        for a in &plan.additions {
            assert!(protected_hit(a.audit_key.prefix, input).is_none());
        }
        // boundaries
        assert_eq!(plan.boundaries, PlanBoundaries::after_plan());
    }

    fn gen_input(rng: &mut Lcg, pool: &[V4Prefix]) -> PlanInput {
        let pick = |rng: &mut Lcg| pool[rng.below(pool.len())];
        // intent: 0..=4 prefixes
        let n_intent = rng.below(5);
        let mut accept: Vec<V4Prefix> = Vec::new();
        for _ in 0..n_intent {
            accept.push(pick(rng));
        }
        if rng.chance(1, 8) {
            accept.push(p(0, 0, 0, 0, 0));
        }
        let mut advertise: Vec<V4Prefix> = Vec::new();
        if rng.chance(1, 5) && !accept.is_empty() {
            advertise.push(accept[rng.below(accept.len())]);
        }
        // grants: for each distinct intent prefix, usually a covering grant
        let mut grants: Vec<RouteGrant> = Vec::new();
        let mut ownerships: Vec<RouteOwnership> = Vec::new();
        let mut uniq = accept.clone();
        uniq.sort();
        uniq.dedup();
        for &pf in &uniq {
            if pf.is_default() {
                continue;
            }
            // grant prefix: itself, a /16 or /8 cover, or a child (parent-denied)
            let gpf = match rng.below(6) {
                0 => pf,
                1 => pf,
                2 => pf,
                3 if pf.prefix_len() > 16 => {
                    p(pf.network().octets()[0], pf.network().octets()[1], 0, 0, 16)
                }
                4 if pf.prefix_len() > 8 => p(pf.network().octets()[0], 0, 0, 0, 8),
                _ => {
                    // child grant: more specific if /16, else itself
                    if pf.prefix_len() < 24 {
                        p(pf.network().octets()[0], pf.network().octets()[1], 7, 0, 24)
                    } else {
                        pf
                    }
                }
            };
            if rng.chance(1, 10) {
                // missing grant
            } else {
                let core: u8 = if rng.chance(1, 4) { 2 } else { 1 };
                let hash = if rng.chance(1, 10) {
                    [0x99; 32]
                } else {
                    OWNERSHIP_HASH
                };
                let epoch = [4, 5, 6][rng.below(3)];
                grants.push(RouteGrant {
                    grant_id: grant_id_for(gpf),
                    prefix: gpf,
                    direction: RouteDirection::Accept,
                    owner_core: core,
                    ownership_hash: hash,
                    route_epoch: epoch,
                    policy_epoch: POLICY_EPOCH,
                    metric: 100,
                });
                ownerships.push(RouteOwnership {
                    ownership_id: OWNERSHIP_ID,
                    prefix: gpf,
                    owner_core: core,
                    route_epoch: epoch,
                    ownership_hash: hash,
                });
                if rng.chance(1, 12) {
                    // conflicting extra grant at same prefix
                    grants.push(RouteGrant {
                        grant_id: [0xAB; 16],
                        prefix: gpf,
                        direction: RouteDirection::Accept,
                        owner_core: if core == 1 { 2 } else { 1 },
                        ownership_hash: [0x77; 32],
                        route_epoch: epoch,
                        policy_epoch: POLICY_EPOCH,
                        metric: 100,
                    });
                }
            }
        }
        // policy / session allowed: usually /0 cover, sometimes narrow/missing
        let narrow = if rng.chance(1, 5) {
            pick(rng)
        } else {
            p(0, 0, 0, 0, 0)
        };
        let mut allowed: Vec<V4Prefix> = vec![narrow];
        for &pf in &pool {
            if rng.chance(1, 16) {
                allowed.push(pf);
            }
        }
        let session_valid = !rng.chance(1, 12);
        let access_valid = !rng.chance(1, 12);
        let address_valid = !rng.chance(1, 12);
        // existing routes
        let mut existing: Vec<InstalledRoute> = Vec::new();
        let n_exist = rng.below(5);
        for _ in 0..n_exist {
            let epf = pick(rng);
            match rng.below(6) {
                0 => existing.push(foreign_route(epf)),
                1 => existing.push(foreign_route(p(0, 0, 0, 0, 0))),
                2 => existing.push(owned(epf, NET, INSTANCE, [4, 5, 6][rng.below(3)])),
                3 => existing.push(owned(epf, NET, OTHER_INSTANCE, 5)),
                4 => existing.push(owned(epf, [0x66; 16], INSTANCE, 5)),
                _ => existing.push(owned(epf, NET, INSTANCE, 5)),
            }
        }
        // occasionally an owned route exactly at an intent prefix (idempotence path)
        if !uniq.is_empty() && rng.chance(1, 2) {
            let pf = uniq[rng.below(uniq.len())];
            if !pf.is_default() {
                existing.push(owned(pf, NET, INSTANCE, 5));
            }
        }
        // protected
        let mut protected: Vec<ProtectedPrefix> = Vec::new();
        if rng.chance(1, 3) {
            let pp = pick(rng);
            protected.push(ProtectedPrefix {
                prefix: pp,
                kind: [
                    ProtectedKind::Management,
                    ProtectedKind::Lan,
                    ProtectedKind::PolicyRoute,
                    ProtectedKind::HostAddress,
                ][rng.below(4)],
            });
        }
        if rng.chance(1, 10) {
            protected.push(ProtectedPrefix {
                prefix: p(0, 0, 0, 0, 0),
                kind: ProtectedKind::Management,
            });
        }
        PlanInput {
            network_id: NET,
            instance_id: INSTANCE,
            intent: LocalIntent {
                accept,
                advertise,
                allow_default: rng.chance(1, 2),
            },
            policy: RoutePolicy {
                policy_epoch: POLICY_EPOCH,
                allowed_prefixes: allowed.clone(),
            },
            grants,
            ownerships,
            session: SessionAccess {
                session_valid,
                access_valid,
                access_epoch: ACCESS_EPOCH,
                allowed_prefixes: allowed,
            },
            address: AddressPermit {
                valid: address_valid,
            },
            existing_routes: existing,
            protected_prefixes: protected,
        }
    }

    #[test]
    fn reference_model_matches_planner_over_bounded_generated_cases() {
        let pool = pool();
        let mut rng = Lcg(0xC0FFEE12345678);
        for case in 0..400 {
            let input = gen_input(&mut rng, &pool);
            let optimized = plan_route_changes(&input);
            let legacy = legacy_plan(&input);
            assert_eq!(optimized, legacy, "reference divergence at case {case}");
            let plan = optimized.unwrap();
            assert_invariants(&input, &plan);
            // determinism: reversed inputs give identical plan (except duplicate
            // order already normalized by planner; reversed vectors must match)
            let mut rev = input.clone();
            rev.intent.accept.reverse();
            rev.intent.advertise.reverse();
            rev.grants.reverse();
            rev.ownerships.reverse();
            rev.existing_routes.reverse();
            rev.protected_prefixes.reverse();
            rev.policy.allowed_prefixes.reverse();
            rev.session.allowed_prefixes.reverse();
            let again = plan_route_changes(&rev).unwrap();
            assert_eq!(
                again, plan,
                "nondeterministic/order-dependent at case {case}"
            );
        }
    }

    #[test]
    fn overlapping_grants_longest_and_newest_wins_deterministically() {
        let target = p(10, 40, 5, 0, 24);
        let broad = p(10, 40, 0, 0, 16);
        let mid = p(10, 40, 0, 0, 16);
        let mut input = plan_input(
            vec![target],
            vec![
                grant_for(broad, grant_id_for(broad), OWNERSHIP_HASH, ROUTE_EPOCH),
                grant_for(mid, [0x42; 16], OWNERSHIP_HASH, ROUTE_EPOCH),
            ],
            vec![
                ownership_for(broad, OWNERSHIP_HASH),
                ownership_for(mid, OWNERSHIP_HASH),
            ],
            vec![],
        );
        // Two covering grants at same length/epoch with different owners must
        // conflict; identical-owner distinct grants must be a grant conflict.
        // Use same-owner distinct ids to pin GrantConflict via reference.
        input.grants = vec![
            grant_for(broad, grant_id_for(broad), OWNERSHIP_HASH, ROUTE_EPOCH),
            grant_for(mid, [0x42; 16], OWNERSHIP_HASH, ROUTE_EPOCH),
        ];
        assert_eq!(
            plan_route_changes(&input).unwrap(),
            legacy_plan(&input).unwrap()
        );
        // Reversed grant order yields the same outcome.
        input.grants.reverse();
        input.ownerships.reverse();
        assert_eq!(
            plan_route_changes(&input).unwrap(),
            legacy_plan(&input).unwrap()
        );
    }

    #[test]
    fn overlapping_grants_longest_match_and_newest_epoch_win() {
        let target = p(10, 40, 5, 0, 24);
        let broad = p(10, 40, 0, 0, 16);
        let exact = target;
        // Broad older grant vs exact newer grant: exact must win.
        let input = plan_input(
            vec![target],
            vec![
                grant_for(broad, grant_id_for(broad), OWNERSHIP_HASH, 4),
                grant_for(exact, grant_id_for(exact), OWNERSHIP_HASH, 6),
            ],
            vec![
                ownership_for(broad, OWNERSHIP_HASH),
                ownership_for(exact, OWNERSHIP_HASH),
            ],
            vec![],
        );
        let plan = plan_route_changes(&input).unwrap();
        assert_eq!(plan.additions.len(), 1);
        assert_eq!(plan.additions[0].route_epoch, 6);
        assert_eq!(plan.additions[0].audit_key.grant_id, grant_id_for(exact));
        assert_eq!(plan, legacy_plan(&input).unwrap());
        // Same length, newer epoch wins over older.
        let input2 = plan_input(
            vec![target],
            vec![
                grant_for(exact, grant_id_for(exact), OWNERSHIP_HASH, 4),
                grant_for(exact, grant_id_for(exact), OWNERSHIP_HASH, 6),
            ],
            vec![ownership_for(exact, OWNERSHIP_HASH)],
            vec![],
        );
        let plan2 = plan_route_changes(&input2).unwrap();
        assert_eq!(plan2.additions.len(), 1);
        assert_eq!(plan2.additions[0].route_epoch, 6);
        assert_eq!(plan2, legacy_plan(&input2).unwrap());
    }

    #[test]
    fn foreign_same_prefix_and_supernet_conflicts_have_no_additions_or_default() {
        let target = p(10, 40, 5, 0, 24);
        let supernet = p(10, 40, 0, 0, 16);
        for existing in [
            foreign_route(target),
            foreign_route(supernet),
            foreign_route(p(0, 0, 0, 0, 0)),
            owned(target, NET, OTHER_INSTANCE, 5),
            owned(supernet, NET, OTHER_INSTANCE, 5),
            owned(supernet, [0x66; 16], INSTANCE, 5),
        ] {
            let input = plan_input(
                vec![target],
                vec![grant_for(
                    target,
                    grant_id_for(target),
                    OWNERSHIP_HASH,
                    ROUTE_EPOCH,
                )],
                vec![ownership_for(target, OWNERSHIP_HASH)],
                vec![existing.clone()],
            );
            let plan = plan_route_changes(&input).unwrap();
            assert_eq!(plan, legacy_plan(&input).unwrap());
            assert!(plan
                .additions
                .iter()
                .all(|a| !a.audit_key.prefix.is_default()));
            if existing.prefix != p(0, 0, 0, 0, 0) {
                assert!(plan.additions.is_empty(), "foreign conflict must block");
                assert!(plan
                    .rejected
                    .iter()
                    .any(|r| r.reason == RejectionReason::ForeignRoutePresent));
            } else {
                assert_eq!(plan.additions.len(), 1, "foreign default must not block");
            }
            // Foreign/other-instance objects are never removed.
            assert!(plan.removals.iter().all(|r| {
                let has_owned = input.existing_routes.iter().any(|e| {
                    e.prefix == r.audit_key.prefix
                        && matches!(&e.owner, InstalledOwner::Boreas(o)
                            if o.network_id == NET && o.instance_id == INSTANCE)
                });
                has_owned
            }));
        }
        // Broader candidate over a foreign more-specific route is additive.
        let broad = p(10, 40, 0, 0, 16);
        let input = plan_input(
            vec![broad],
            vec![grant_for(
                broad,
                grant_id_for(broad),
                OWNERSHIP_HASH,
                ROUTE_EPOCH,
            )],
            vec![ownership_for(broad, OWNERSHIP_HASH)],
            vec![foreign_route(target)],
        );
        let plan = plan_route_changes(&input).unwrap();
        assert_eq!(plan.additions.len(), 1);
        assert_eq!(plan, legacy_plan(&input).unwrap());
    }

    #[test]
    fn protected_supernets_and_subnets_block_without_default_additions() {
        let target = p(10, 40, 5, 0, 24);
        for protected_prefix in [
            p(10, 40, 0, 0, 16),
            p(10, 40, 5, 0, 24),
            p(10, 40, 5, 128, 25),
            p(10, 0, 0, 0, 8),
        ] {
            let mut input = plan_input(
                vec![target],
                vec![grant_for(
                    target,
                    grant_id_for(target),
                    OWNERSHIP_HASH,
                    ROUTE_EPOCH,
                )],
                vec![ownership_for(target, OWNERSHIP_HASH)],
                vec![],
            );
            input.protected_prefixes = vec![ProtectedPrefix {
                prefix: protected_prefix,
                kind: ProtectedKind::Management,
            }];
            let plan = plan_route_changes(&input).unwrap();
            assert_eq!(plan, legacy_plan(&input).unwrap());
            assert!(plan.additions.is_empty());
            assert!(plan
                .additions
                .iter()
                .all(|a| !a.audit_key.prefix.is_default()));
            assert!(plan
                .rejected
                .iter()
                .any(|r| matches!(r.reason, RejectionReason::ProtectedPrefix { .. })));
        }
        // /0 protected entry is ignored; default request is still never added.
        let mut input = plan_input(
            vec![p(0, 0, 0, 0, 0)],
            vec![grant_for(
                p(0, 0, 0, 0, 0),
                grant_id_for(p(0, 0, 0, 0, 0)),
                OWNERSHIP_HASH,
                ROUTE_EPOCH,
            )],
            vec![ownership_for(p(0, 0, 0, 0, 0), OWNERSHIP_HASH)],
            vec![],
        );
        input.protected_prefixes = vec![ProtectedPrefix {
            prefix: p(0, 0, 0, 0, 0),
            kind: ProtectedKind::Management,
        }];
        input.intent.allow_default = true;
        let plan = plan_route_changes(&input).unwrap();
        assert_eq!(plan, legacy_plan(&input).unwrap());
        assert!(plan.additions.is_empty());
        assert!(plan
            .additions
            .iter()
            .all(|a| !a.audit_key.prefix.is_default()));
    }

    #[test]
    fn deterministic_ordering_under_shuffled_inputs() {
        let prefixes = vec![
            p(172, 20, 0, 0, 16),
            p(10, 40, 0, 0, 16),
            p(192, 168, 0, 0, 16),
        ];
        let base = additions_plan(&prefixes);
        let mut shuffled = prefixes.clone();
        shuffled.reverse();
        let shuffled_plan = additions_plan(&shuffled);
        assert_eq!(base, shuffled_plan);
        assert_eq!(base.additions.len(), 3);
        for w in base.additions.windows(2) {
            assert!(w[0] < w[1], "additions must be strictly sorted");
        }
        // Rollback is reverse apply order and targets only additions.
        for (rb, ad) in base.rollback.iter().zip(base.additions.iter().rev()) {
            let RollbackAction::RemoveCreated { audit_key } = rb;
            assert_eq!(*audit_key, ad.audit_key);
        }
        // Shuffling existing routes, grants and ownerships does not change it.
        let mut input = plan_input(
            shuffled.clone(),
            shuffled
                .iter()
                .copied()
                .map(|pf| grant_for(pf, grant_id_for(pf), OWNERSHIP_HASH, ROUTE_EPOCH))
                .collect(),
            shuffled
                .iter()
                .copied()
                .map(|pf| ownership_for(pf, OWNERSHIP_HASH))
                .collect(),
            vec![],
        );
        input.grants.reverse();
        input.ownerships.reverse();
        input.intent.accept.reverse();
        assert_eq!(plan_route_changes(&input).unwrap(), base);
        assert_eq!(base, legacy_plan(&input).unwrap());
    }
}
