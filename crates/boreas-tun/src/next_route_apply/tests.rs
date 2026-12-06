use super::{
    AdapterError, AdapterOperation, AtomicReplaceCapability, AuthenticatedSession,
    ExecutionAuthorization, RouteGeneration, RouteInstallSpec, RouteInstallState, RouteOsAdapter,
    RouteSnapshot, SessionGuard, TransactionError, TransactionId, TransactionOutcome,
    execute_route_plan,
};
use crate::next_route_plan::{
    AddressPermit, InstalledOwner, InstalledRoute, LocalIntent, OwnedRoute, PlanInput,
    RouteDirection, RouteGrant, RouteOwnership, RoutePlan, RoutePolicy, SessionAccess, V4Prefix,
    plan_route_changes,
};
use std::cell::Cell;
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
