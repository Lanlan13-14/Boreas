use super::{
    AddressPermit, InstalledOwner, InstalledRoute, LocalIntent, MAX_PLAN_INPUT_ENTRIES, OwnedRoute,
    PlanError, PlanInput, PlannedRoute, ProtectedKind, ProtectedPrefix, RejectionReason,
    RemovalReason, RollbackAction, RouteAuditKey, RouteDirection, RouteGrant, RouteOwnership,
    RoutePlan, RoutePolicy, SessionAccess, V4Prefix, plan_route_changes,
};
use std::net::Ipv4Addr;

const NET_ID: [u8; 16] = [0x11; 16];
const INSTANCE_ID: [u8; 16] = [0x12; 16];
const OTHER_NET_ID: [u8; 16] = [0x77; 16];
const OTHER_INSTANCE_ID: [u8; 16] = [0x34; 16];
const OLD_GRANT_ID: [u8; 16] = [0x78; 16];
const OWNERSHIP_ID: [u8; 16] = [0x33; 16];
const OWNERSHIP_HASH: [u8; 32] = [0x44; 32];
const OTHER_OWNERSHIP_ID: [u8; 16] = [0x55; 16];
const OTHER_OWNERSHIP_HASH: [u8; 32] = [0x66; 32];
const POLICY_EPOCH: u64 = 9;

fn p(a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> V4Prefix {
    V4Prefix::new(Ipv4Addr::new(a, b, c, d), prefix_len).unwrap()
}

fn grant_id_for(prefix: V4Prefix, owner_core: u8) -> [u8; 16] {
    let [a, b, c, d] = prefix.network().octets();
    [
        a,
        b,
        c,
        d,
        prefix.prefix_len(),
        owner_core,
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

fn install_id_for(prefix: V4Prefix) -> [u8; 16] {
    let [a, b, c, d] = prefix.network().octets();
    [
        a,
        b,
        c,
        d,
        prefix.prefix_len(),
        0x99,
        0x99,
        0x99,
        0x99,
        0x99,
        0x99,
        0x99,
        0x99,
        0x99,
        0x99,
        0x99,
    ]
}

// Fixture only: the real adapter creates and records the OS cookie.
fn observed_cookie(prefix: V4Prefix, route_epoch: u64) -> String {
    format!("adapter-cookie:{}:{route_epoch}", prefix.network())
}

fn grant(prefix: V4Prefix) -> RouteGrant {
    grant_for(prefix, 1, OWNERSHIP_HASH, RouteDirection::Accept)
}

fn grant_for(
    prefix: V4Prefix,
    owner_core: u8,
    ownership_hash: [u8; 32],
    direction: RouteDirection,
) -> RouteGrant {
    RouteGrant {
        grant_id: grant_id_for(prefix, owner_core),
        prefix,
        direction,
        owner_core,
        ownership_hash,
        route_epoch: 5,
        policy_epoch: POLICY_EPOCH,
        metric: 100,
    }
}

fn ownership(prefix: V4Prefix) -> RouteOwnership {
    ownership_for(prefix, 1, OWNERSHIP_ID, OWNERSHIP_HASH)
}

fn ownership_for(
    prefix: V4Prefix,
    owner_core: u8,
    ownership_id: [u8; 16],
    ownership_hash: [u8; 32],
) -> RouteOwnership {
    RouteOwnership {
        ownership_id,
        prefix,
        owner_core,
        route_epoch: 5,
        ownership_hash,
    }
}

fn input_with(intent_prefix: V4Prefix, grant_prefix: V4Prefix) -> PlanInput {
    PlanInput {
        network_id: NET_ID,
        instance_id: INSTANCE_ID,
        intent: LocalIntent {
            accept: vec![intent_prefix],
            advertise: Vec::new(),
            allow_default: false,
        },
        policy: RoutePolicy {
            policy_epoch: POLICY_EPOCH,
            allowed_prefixes: vec![grant_prefix],
        },
        grants: vec![grant(grant_prefix)],
        ownerships: vec![ownership(grant_prefix)],
        session: SessionAccess {
            session_valid: true,
            access_valid: true,
            access_epoch: 3,
            allowed_prefixes: vec![grant_prefix],
        },
        address: AddressPermit { valid: true },
        existing_routes: Vec::new(),
        protected_prefixes: Vec::new(),
    }
}

fn input_for(prefix: V4Prefix) -> PlanInput {
    input_with(prefix, prefix)
}

fn installed_owned(
    prefix: V4Prefix,
    route_epoch: u64,
    network_id: [u8; 16],
    instance_id: [u8; 16],
    direction: RouteDirection,
    grant_id: [u8; 16],
) -> InstalledRoute {
    InstalledRoute {
        prefix,
        owner: InstalledOwner::Boreas(OwnedRoute {
            network_id,
            instance_id,
            direction,
            install_id: install_id_for(prefix),
            owner_core: 1,
            route_epoch,
            grant_id,
            ownership_id: OWNERSHIP_ID,
            ownership_hash: OWNERSHIP_HASH,
            metric: 100,
            cookie: observed_cookie(prefix, route_epoch),
        }),
    }
}

fn owned_route(prefix: V4Prefix, route_epoch: u64) -> InstalledRoute {
    installed_owned(
        prefix,
        route_epoch,
        NET_ID,
        INSTANCE_ID,
        RouteDirection::Accept,
        grant_id_for(prefix, 1),
    )
}

fn foreign_route(prefix: V4Prefix) -> InstalledRoute {
    InstalledRoute {
        prefix,
        owner: InstalledOwner::Foreign,
    }
}

fn applied(route: &PlannedRoute, install_id: [u8; 16]) -> InstalledRoute {
    let prefix = route.audit_key.prefix;
    InstalledRoute {
        prefix,
        owner: InstalledOwner::Boreas(OwnedRoute {
            network_id: route.audit_key.network_id,
            instance_id: route.audit_key.instance_id,
            direction: route.audit_key.direction,
            install_id,
            owner_core: route.owner_core,
            route_epoch: route.route_epoch,
            grant_id: route.audit_key.grant_id,
            ownership_id: route.ownership_id,
            ownership_hash: route.ownership_hash,
            metric: route.metric,
            cookie: observed_cookie(prefix, route.route_epoch),
        }),
    }
}

fn plan(input: &PlanInput) -> RoutePlan {
    plan_route_changes(input).unwrap()
}

fn reasons(plan: &RoutePlan) -> Vec<RejectionReason> {
    plan.rejected
        .iter()
        .map(|rejection| rejection.reason)
        .collect()
}

fn removal_reasons(plan: &RoutePlan) -> Vec<RemovalReason> {
    plan.removals.iter().map(|removal| removal.reason).collect()
}

fn assert_only_rejection(plan: &RoutePlan, expected: RejectionReason) {
    assert_eq!(plan.additions, Vec::<PlannedRoute>::new());
    assert_eq!(reasons(plan), vec![expected]);
}

#[test]
fn rejects_non_canonical_prefixes() {
    assert_eq!(
        V4Prefix::new(Ipv4Addr::new(192, 168, 1, 1), 24),
        Err(super::PrefixError::HostBitsSet {
            network: Ipv4Addr::new(192, 168, 1, 1),
            prefix_len: 24,
        })
    );
    assert_eq!(
        V4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 33),
        Err(super::PrefixError::PrefixLenOutOfRange { prefix_len: 33 })
    );
    assert!(
        V4Prefix::new(Ipv4Addr::new(0, 0, 0, 0), 0)
            .unwrap()
            .is_default()
    );
}

#[test]
fn zero_instance_id_fails_closed() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.instance_id = [0; 16];

    assert!(matches!(
        plan_route_changes(&input),
        Err(PlanError::ZeroInstanceId)
    ));
}

#[test]
fn adds_intent_with_composite_audit_key() {
    let prefix = p(192, 168, 10, 0, 24);
    let plan = plan(&input_for(prefix));
    let expected_key = RouteAuditKey {
        network_id: NET_ID,
        instance_id: INSTANCE_ID,
        prefix,
        direction: RouteDirection::Accept,
        grant_id: grant_id_for(prefix, 1),
    };

    assert_eq!(plan.additions.len(), 1);
    assert_eq!(plan.additions[0].audit_key, expected_key);
    assert_eq!(plan.additions[0].owner_core, 1);
    assert_eq!(plan.additions[0].route_epoch, 5);
    assert_eq!(plan.additions[0].ownership_id, OWNERSHIP_ID);
    assert_eq!(
        plan.rollback,
        vec![RollbackAction::RemoveCreated {
            audit_key: expected_key,
        }]
    );
    assert!(plan.removals.is_empty());
    assert!(plan.unchanged.is_empty());
    assert!(plan.rejected.is_empty());
    assert_eq!(
        plan.boundaries,
        super::PlanBoundaries {
            os_snapshot_comparison_required: true,
            authorization_recheck_required: true,
            cookie_match_required: true,
            protected_prefix_completeness_required: true,
            parent_prefix_authorization_implied: false,
        }
    );
}

#[test]
fn child_grant_does_not_authorize_parent_intent() {
    let parent = p(10, 40, 0, 0, 16);
    let child = p(10, 40, 5, 0, 24);
    let plan = plan(&input_with(parent, child));

    assert_only_rejection(&plan, RejectionReason::ParentPrefixNotGranted);
    assert!(!plan.boundaries.parent_prefix_authorization_implied);
}

#[test]
fn narrow_intent_inside_broader_grant_is_added() {
    let parent = p(10, 40, 0, 0, 16);
    let child = p(10, 40, 5, 0, 24);
    let plan = plan(&input_with(child, parent));

    assert_eq!(plan.additions.len(), 1);
    assert_eq!(plan.additions[0].audit_key.prefix, child);
    assert!(plan.rejected.is_empty());
}

#[test]
fn one_grant_can_cover_two_subnets_with_distinct_audit_keys() {
    let grant_prefix = p(10, 40, 0, 0, 16);
    let a = p(10, 40, 1, 0, 24);
    let b = p(10, 40, 2, 0, 24);
    let mut input = input_with(a, grant_prefix);
    input.intent.accept = vec![a, b];

    let plan = plan(&input);
    assert_eq!(plan.additions.len(), 2);
    assert_eq!(plan.additions[0].audit_key.prefix, a);
    assert_eq!(plan.additions[1].audit_key.prefix, b);
    assert_eq!(
        plan.additions[0].audit_key.grant_id,
        plan.additions[1].audit_key.grant_id
    );
    assert_ne!(plan.additions[0].audit_key, plan.additions[1].audit_key);
    assert_ne!(plan.rollback[0].clone(), plan.rollback[1].clone());
}

#[test]
fn policy_epoch_and_scope_are_required() {
    let prefix = p(10, 40, 0, 0, 16);

    let mut epoch_mismatch = input_for(prefix);
    epoch_mismatch.policy.policy_epoch += 1;
    assert_only_rejection(&plan(&epoch_mismatch), RejectionReason::PolicyEpochMismatch);

    let mut denied = input_for(prefix);
    denied.policy.allowed_prefixes = vec![p(10, 41, 0, 0, 16)];
    assert_only_rejection(&plan(&denied), RejectionReason::PolicyPrefixDenied);
}

#[test]
fn session_and_address_permission_are_required() {
    let prefix = p(10, 40, 0, 0, 16);

    let mut session_invalid = input_for(prefix);
    session_invalid.session.session_valid = false;
    assert_only_rejection(&plan(&session_invalid), RejectionReason::SessionInvalid);

    let mut session_narrower = input_for(prefix);
    session_narrower.session.allowed_prefixes = vec![p(10, 40, 1, 0, 24)];
    assert_only_rejection(
        &plan(&session_narrower),
        RejectionReason::SessionPrefixDenied,
    );

    let mut address_invalid = input_for(prefix);
    address_invalid.address.valid = false;
    assert_only_rejection(
        &plan(&address_invalid),
        RejectionReason::AddressPermitInvalid,
    );
}

#[test]
fn ownership_hash_must_match_owner_and_prefix() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.grants = vec![grant_for(
        prefix,
        1,
        OTHER_OWNERSHIP_HASH,
        RouteDirection::Accept,
    )];
    input.ownerships = vec![ownership_for(
        prefix,
        2,
        OTHER_OWNERSHIP_ID,
        OTHER_OWNERSHIP_HASH,
    )];

    assert_only_rejection(&plan(&input), RejectionReason::OwnershipMismatch);
}

#[test]
fn ownership_conflict_installs_neither_side() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.grants = vec![
        grant_for(prefix, 1, OWNERSHIP_HASH, RouteDirection::Accept),
        grant_for(prefix, 2, OTHER_OWNERSHIP_HASH, RouteDirection::Accept),
    ];
    input.ownerships = vec![
        ownership_for(prefix, 1, OWNERSHIP_ID, OWNERSHIP_HASH),
        ownership_for(prefix, 2, OTHER_OWNERSHIP_ID, OTHER_OWNERSHIP_HASH),
    ];

    assert_only_rejection(&plan(&input), RejectionReason::OwnershipConflict);
}

#[test]
fn missing_grant_or_ownership_is_rejected() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut missing_grant = input_for(prefix);
    missing_grant.grants.clear();
    assert_only_rejection(&plan(&missing_grant), RejectionReason::GrantMissing);

    let mut missing_ownership = input_for(prefix);
    missing_ownership.ownerships.clear();
    assert_only_rejection(&plan(&missing_ownership), RejectionReason::OwnershipMissing);
}

#[test]
fn default_request_is_never_added() {
    let default = p(0, 0, 0, 0, 0);
    let mut input = input_for(default);

    assert_only_rejection(&plan(&input), RejectionReason::DefaultRouteNotAllowed);

    input.intent.allow_default = true;
    assert_only_rejection(&plan(&input), RejectionReason::DefaultRouteOutOfScope);
}

#[test]
fn caller_supplied_management_is_protected() {
    let management = p(10, 20, 5, 0, 24);
    let mut input = input_for(management);
    input.protected_prefixes = vec![ProtectedPrefix {
        prefix: p(10, 20, 0, 0, 16),
        kind: ProtectedKind::Management,
    }];

    assert_only_rejection(
        &plan(&input),
        RejectionReason::ProtectedPrefix {
            kind: ProtectedKind::Management,
        },
    );
}

#[test]
fn caller_supplied_lan_is_protected() {
    let lan = p(192, 168, 1, 0, 24);
    let mut input = input_for(lan);
    input.protected_prefixes = vec![ProtectedPrefix {
        prefix: p(192, 168, 0, 0, 16),
        kind: ProtectedKind::Lan,
    }];

    assert_only_rejection(
        &plan(&input),
        RejectionReason::ProtectedPrefix {
            kind: ProtectedKind::Lan,
        },
    );
}

#[test]
fn private_ranges_are_not_hardcoded_protected() {
    for prefix in [p(10, 20, 5, 0, 24), p(192, 168, 1, 0, 24)] {
        let result = plan(&input_for(prefix));
        assert_eq!(result.additions.len(), 1);
        assert_eq!(result.additions[0].audit_key.prefix, prefix);
        assert!(result.rejected.is_empty());
    }
}

#[test]
fn protected_default_entry_does_not_block_specific_routes() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.protected_prefixes = vec![ProtectedPrefix {
        prefix: p(0, 0, 0, 0, 0),
        kind: ProtectedKind::Management,
    }];

    let result = plan(&input);
    assert_eq!(result.additions.len(), 1);
    assert_eq!(result.additions[0].audit_key.prefix, prefix);
    assert!(result.rejected.is_empty());
}

#[test]
fn existing_default_does_not_block_more_specific_overlay() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.existing_routes = vec![foreign_route(p(0, 0, 0, 0, 0))];

    let plan = plan(&input);
    assert_eq!(plan.additions.len(), 1);
    assert_eq!(plan.additions[0].audit_key.prefix, prefix);
    assert!(plan.removals.is_empty());
    assert!(plan.rejected.is_empty());
}

#[test]
fn foreign_non_default_supernet_blocks_but_broader_candidate_is_additive() {
    let specific = p(10, 40, 5, 0, 24);
    let mut narrower = input_for(specific);
    narrower.existing_routes = vec![foreign_route(p(10, 40, 0, 0, 16))];
    assert_only_rejection(&plan(&narrower), RejectionReason::ForeignRoutePresent);

    let broad = p(10, 40, 0, 0, 16);
    let mut broader = input_for(broad);
    broader.existing_routes = vec![foreign_route(specific)];
    let plan = plan(&broader);
    assert_eq!(plan.additions.len(), 1);
    assert_eq!(plan.additions[0].audit_key.prefix, broad);
    assert!(plan.removals.is_empty());
    assert!(plan.rejected.is_empty());
}

#[test]
fn foreign_route_on_exact_prefix_is_never_overwritten() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.existing_routes = vec![foreign_route(prefix)];

    let plan = plan(&input);
    assert_only_rejection(&plan, RejectionReason::ForeignRoutePresent);
    assert!(plan.removals.is_empty());
}

#[test]
fn other_boreas_instance_route_is_foreign() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut candidate = input_for(prefix);
    candidate.existing_routes = vec![installed_owned(
        prefix,
        5,
        OTHER_NET_ID,
        OTHER_INSTANCE_ID,
        RouteDirection::Accept,
        grant_id_for(prefix, 1),
    )];
    let candidate_plan = plan(&candidate);
    assert_only_rejection(&candidate_plan, RejectionReason::ForeignRoutePresent);
    assert!(candidate_plan.removals.is_empty());

    let mut withdrawn = input_for(prefix);
    withdrawn.intent.accept.clear();
    withdrawn.existing_routes = vec![installed_owned(
        prefix,
        5,
        OTHER_NET_ID,
        OTHER_INSTANCE_ID,
        RouteDirection::Accept,
        grant_id_for(prefix, 1),
    )];
    let withdrawn_plan = plan(&withdrawn);
    assert!(withdrawn_plan.additions.is_empty());
    assert!(withdrawn_plan.removals.is_empty());

    let mut mixed = input_for(prefix);
    mixed.existing_routes = vec![
        installed_owned(
            prefix,
            5,
            OTHER_NET_ID,
            OTHER_INSTANCE_ID,
            RouteDirection::Accept,
            grant_id_for(prefix, 1),
        ),
        owned_route(prefix, 4),
    ];
    let mixed_plan = plan(&mixed);
    assert_only_rejection(&mixed_plan, RejectionReason::ForeignRoutePresent);
    assert_eq!(mixed_plan.removals.len(), 1);
    assert_eq!(mixed_plan.removals[0].audit_key.network_id, NET_ID);
    assert_eq!(mixed_plan.removals[0].audit_key.instance_id, INSTANCE_ID);
    assert_eq!(mixed_plan.removals[0].cookie, observed_cookie(prefix, 4));
}

#[test]
fn same_network_other_instance_route_is_foreign() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut candidate = input_for(prefix);
    candidate.existing_routes = vec![installed_owned(
        prefix,
        5,
        NET_ID,
        OTHER_INSTANCE_ID,
        RouteDirection::Accept,
        grant_id_for(prefix, 1),
    )];
    let candidate_plan = plan(&candidate);
    assert_only_rejection(&candidate_plan, RejectionReason::ForeignRoutePresent);
    assert!(candidate_plan.removals.is_empty());

    let mut withdrawn = input_for(prefix);
    withdrawn.intent.accept.clear();
    withdrawn.existing_routes = vec![installed_owned(
        prefix,
        5,
        NET_ID,
        OTHER_INSTANCE_ID,
        RouteDirection::Accept,
        grant_id_for(prefix, 1),
    )];
    let withdrawn_plan = plan(&withdrawn);
    assert!(withdrawn_plan.additions.is_empty());
    assert!(withdrawn_plan.removals.is_empty());

    let mut mixed = input_for(prefix);
    mixed.existing_routes = vec![
        installed_owned(
            prefix,
            5,
            NET_ID,
            OTHER_INSTANCE_ID,
            RouteDirection::Accept,
            grant_id_for(prefix, 1),
        ),
        owned_route(prefix, 4),
    ];
    let mixed_plan = plan(&mixed);
    assert_only_rejection(&mixed_plan, RejectionReason::ForeignRoutePresent);
    assert_eq!(mixed_plan.removals.len(), 1);
    assert_eq!(mixed_plan.removals[0].audit_key.instance_id, INSTANCE_ID);
    assert_eq!(mixed_plan.removals[0].cookie, observed_cookie(prefix, 4));
}

#[test]
fn user_replacement_removes_only_the_owned_route() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.existing_routes = vec![foreign_route(prefix), owned_route(prefix, 4)];

    let plan = plan(&input);
    assert_only_rejection(&plan, RejectionReason::ForeignRoutePresent);
    assert_eq!(plan.removals.len(), 1);
    assert_eq!(plan.removals[0].audit_key.prefix, prefix);
    assert_eq!(plan.removals[0].cookie, observed_cookie(prefix, 4));
    assert_eq!(removal_reasons(&plan), vec![RemovalReason::UserReplaced]);
}

#[test]
fn stale_owned_epoch_is_replaced() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.existing_routes = vec![owned_route(prefix, 4)];

    let plan = plan(&input);
    assert_eq!(plan.additions.len(), 1);
    assert_eq!(plan.removals.len(), 1);
    assert!(plan.is_replacement(prefix));
    assert_eq!(removal_reasons(&plan), vec![RemovalReason::StaleRouteEpoch]);
    assert_eq!(plan.additions[0].route_epoch, 5);
    assert_eq!(plan.rollback.len(), 1);
}

#[test]
fn replacement_rollback_only_targets_new_object() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.existing_routes = vec![installed_owned(
        prefix,
        4,
        NET_ID,
        INSTANCE_ID,
        RouteDirection::Accept,
        OLD_GRANT_ID,
    )];

    let plan = plan(&input);
    assert_eq!(plan.additions.len(), 1);
    assert_eq!(plan.removals.len(), 1);
    assert!(plan.is_replacement(prefix));
    assert_ne!(plan.removals[0].audit_key, plan.additions[0].audit_key);
    assert_eq!(plan.rollback.len(), 1);
    let RollbackAction::RemoveCreated { audit_key } = &plan.rollback[0];
    assert_eq!(*audit_key, plan.additions[0].audit_key);
    assert_ne!(*audit_key, plan.removals[0].audit_key);
    assert_eq!(plan.removals[0].cookie, observed_cookie(prefix, 4));
}

#[test]
fn route_epoch_regression_is_never_downgraded() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.existing_routes = vec![installed_owned(
        prefix,
        6,
        NET_ID,
        INSTANCE_ID,
        RouteDirection::Accept,
        grant_id_for(prefix, 1),
    )];

    let plan = plan(&input);
    assert!(plan.additions.is_empty());
    assert!(plan.removals.is_empty());
    assert!(plan.rollback.is_empty());
    assert_eq!(reasons(&plan), vec![RejectionReason::RouteEpochRegression]);
}

#[test]
fn exact_match_is_idempotent_after_apply() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    let first = plan(&input);
    assert_eq!(first.additions.len(), 1);

    input.existing_routes = vec![applied(&first.additions[0], install_id_for(prefix))];
    let second = plan(&input);

    assert!(second.additions.is_empty());
    assert!(second.removals.is_empty());
    assert_eq!(second.unchanged, first.additions);
    assert!(second.rollback.is_empty());
    assert!(second.is_noop());
}

#[test]
fn input_order_and_duplicates_do_not_change_the_plan() {
    let a = p(10, 40, 0, 0, 16);
    let b = p(172, 20, 0, 0, 16);
    let mut input = input_for(a);
    input.intent.accept = vec![b, a, a, b];
    input.policy.allowed_prefixes = vec![p(0, 0, 0, 0, 0)];
    input.session.allowed_prefixes = vec![p(0, 0, 0, 0, 0)];
    input.grants = vec![grant(b), grant(a), grant(a), grant(b)];
    input.ownerships = vec![ownership(a), ownership(b), ownership(a), ownership(b)];
    input.existing_routes = vec![owned_route(a, 5), owned_route(a, 5)];

    let mut reversed = input.clone();
    reversed.intent.accept.reverse();
    reversed.policy.allowed_prefixes.reverse();
    reversed.session.allowed_prefixes.reverse();
    reversed.grants.reverse();
    reversed.ownerships.reverse();
    reversed.existing_routes.reverse();

    let first = plan(&input);
    let second = plan(&reversed);
    assert_eq!(first, second);
    assert_eq!(first.additions.len(), 1);
    assert_eq!(first.additions[0].audit_key.prefix, b);
    assert_eq!(first.unchanged.len(), 1);
    assert_eq!(first.unchanged[0].audit_key.prefix, a);
    assert!(first.removals.is_empty());
}

#[test]
fn withdrawn_intent_removes_owned_routes_but_not_foreign_routes() {
    let prefix = p(10, 40, 0, 0, 16);
    let foreign_prefix = p(172, 20, 0, 0, 16);
    let mut input = input_for(prefix);
    input.intent.accept.clear();
    input.existing_routes = vec![owned_route(prefix, 5), foreign_route(foreign_prefix)];

    let plan = plan(&input);
    assert!(plan.additions.is_empty());
    assert_eq!(plan.removals.len(), 1);
    assert_eq!(plan.removals[0].audit_key.prefix, prefix);
    assert_eq!(removal_reasons(&plan), vec![RemovalReason::IntentWithdrawn]);
}

#[test]
fn invalid_session_or_address_denies_adds_and_cleans_owned_routes() {
    let prefix = p(10, 40, 0, 0, 16);

    let mut session_invalid = input_for(prefix);
    session_invalid.session.access_valid = false;
    session_invalid.existing_routes = vec![owned_route(prefix, 5)];
    let session_plan = plan(&session_invalid);
    assert!(session_plan.additions.is_empty());
    assert_eq!(
        removal_reasons(&session_plan),
        vec![RemovalReason::AccessWithdrawn]
    );

    let mut address_invalid = input_for(prefix);
    address_invalid.address.valid = false;
    address_invalid.existing_routes = vec![owned_route(prefix, 5)];
    let address_plan = plan(&address_invalid);
    assert!(address_plan.additions.is_empty());
    assert_eq!(
        removal_reasons(&address_plan),
        vec![RemovalReason::AddressWithdrawn]
    );
}

#[test]
fn protected_conflict_removes_only_owned_route() {
    let prefix = p(192, 168, 1, 0, 24);
    let mut input = input_for(prefix);
    input.existing_routes = vec![owned_route(prefix, 5)];
    input.protected_prefixes = vec![ProtectedPrefix {
        prefix: p(192, 168, 0, 0, 16),
        kind: ProtectedKind::Lan,
    }];

    let plan = plan(&input);
    assert!(plan.additions.is_empty());
    assert_eq!(
        removal_reasons(&plan),
        vec![RemovalReason::ProtectedConflict]
    );
}

#[test]
fn direction_conflict_and_mismatch_are_rejected() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut both = input_for(prefix);
    both.intent.advertise = vec![prefix];

    let both_plan = plan(&both);
    assert!(both_plan.additions.is_empty());
    assert_eq!(
        reasons(&both_plan),
        vec![
            RejectionReason::DirectionConflict,
            RejectionReason::DirectionConflict,
        ]
    );

    let mut mismatch = input_for(prefix);
    mismatch.grants = vec![grant_for(
        prefix,
        1,
        OWNERSHIP_HASH,
        RouteDirection::Advertise,
    )];
    assert_only_rejection(&plan(&mismatch), RejectionReason::GrantDirectionMismatch);
}

#[test]
fn advertise_intent_is_fail_closed() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.intent.accept.clear();
    input.intent.advertise = vec![prefix];
    input.grants = vec![grant_for(
        prefix,
        1,
        OWNERSHIP_HASH,
        RouteDirection::Advertise,
    )];

    let advertise_plan = plan(&input);
    assert_only_rejection(&advertise_plan, RejectionReason::AdvertiseNotInstallable);
    assert!(advertise_plan.removals.is_empty());

    let mut with_existing = input.clone();
    with_existing.existing_routes = vec![installed_owned(
        prefix,
        5,
        NET_ID,
        INSTANCE_ID,
        RouteDirection::Advertise,
        grant_id_for(prefix, 1),
    )];
    let existing_plan = plan(&with_existing);
    assert_only_rejection(&existing_plan, RejectionReason::AdvertiseNotInstallable);
    assert!(existing_plan.removals.is_empty());
}

#[test]
fn rollback_contains_only_created_routes_in_reverse_order() {
    let a = p(10, 40, 0, 0, 16);
    let b = p(172, 20, 0, 0, 16);
    let withdrawn = p(192, 168, 50, 0, 24);
    let mut input = input_for(a);
    input.intent.accept = vec![a, b];
    input.policy.allowed_prefixes = vec![p(0, 0, 0, 0, 0)];
    input.session.allowed_prefixes = vec![p(0, 0, 0, 0, 0)];
    input.grants = vec![grant(a), grant(b)];
    input.ownerships = vec![ownership(a), ownership(b)];
    input.existing_routes = vec![owned_route(withdrawn, 5)];

    let plan = plan(&input);
    assert_eq!(plan.additions.len(), 2);
    assert_eq!(plan.removals.len(), 1);
    assert_eq!(plan.removals[0].audit_key.prefix, withdrawn);
    assert_eq!(plan.rollback.len(), plan.additions.len());

    for (action, created) in plan.rollback.iter().zip(plan.additions.iter().rev()) {
        let RollbackAction::RemoveCreated { audit_key } = action;
        assert_eq!(*audit_key, created.audit_key);
    }
    assert!(plan
        .rollback
        .iter()
        .all(|action| matches!(action, RollbackAction::RemoveCreated { audit_key } if audit_key.prefix != withdrawn)));
}

#[test]
fn oversized_input_is_rejected_before_planning() {
    let prefix = p(10, 40, 0, 0, 16);
    let mut input = input_for(prefix);
    input.grants = vec![grant(prefix); MAX_PLAN_INPUT_ENTRIES];

    assert!(matches!(
        plan_route_changes(&input),
        Err(PlanError::InputTooLarge {
            entries,
            max: MAX_PLAN_INPUT_ENTRIES,
        }) if entries > MAX_PLAN_INPUT_ENTRIES
    ));
}
