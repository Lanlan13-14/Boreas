//! Verified `RouteGrant` offline issuance and runtime verification for
//! `plan_local_routes` (v4). No hand-built or unverified route grants.

#![cfg(feature = "openssl-inner-tls")]

use std::net::Ipv4Addr;

use boreas_pki::management::ManagementTrust;
use boreas_pki::root_authorization::{Purpose, VerifiedIssuerAuthorization};
use boreas_proto::messages::{SignedObject, SignerRole, SignerSignatures};
use boreas_proto::objects::{
    MldsaParameterSet, ObjectBody, ObjectType, SubjectIdentity, signature_input,
};
use boreas_tun::v4_route_plan::{
    InstalledRoute, ProtectedPrefix, RouteDirection, RouteGrant, RouteOwnership, V4Prefix,
};
use openssl::pkey::{PKey, Private};

use super::control_provision::{gen_mldsa65, root_authorize};

fn sign_one(key: &PKey<Private>, msg: &[u8]) -> Result<Vec<u8>, String> {
    openssl::sign::Signer::new_without_digest(key)
        .map_err(|e| e.to_string())?
        .sign_oneshot_to_vec(msg)
        .map_err(|e| e.to_string())
}

/// Root-authorize a `RouteAuthority` issuer and produce one signed
/// `RouteGrant` management object covering `prefix_ip/prefix_len` for
/// `subject_node_id`. Returns `(root_authorization, raw_candidate, root_ml_sig, route_grant_envelope)`.
pub type IssuedRouteGrant = (VerifiedIssuerAuthorization, Vec<u8>, Vec<u8>, Vec<u8>);

#[allow(clippy::too_many_arguments)]
pub fn issue_route_authority_and_grant(
    net_id: [u8; 16],
    subject_node_id: u16,
    prefix_ip: Ipv4Addr,
    prefix_len: u8,
    now_us: u64,
    expires_us: u64,
    root_pq: &PKey<Private>,
    pin: &boreas_pki::NetworkRootPin,
) -> Result<IssuedRouteGrant, String> {
    let raw = prefix_ip.octets();
    issue_route_authority_and_grant_in_overlay(
        net_id,
        subject_node_id,
        prefix_ip,
        prefix_len,
        [raw[0], raw[1], 0, 0],
        now_us,
        expires_us,
        root_pq,
        pin,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn issue_route_authority_and_grant_in_overlay(
    net_id: [u8; 16],
    subject_node_id: u16,
    prefix_ip: Ipv4Addr,
    prefix_len: u8,
    scope_base: [u8; 4],
    now_us: u64,
    expires_us: u64,
    root_pq: &PKey<Private>,
    pin: &boreas_pki::NetworkRootPin,
) -> Result<IssuedRouteGrant, String> {
    use boreas_pki::management::AllowedPrefix;
    use boreas_pki::root_authorization::{RootAuthorizationCandidate, Scope};
    use boreas_proto::objects::ManagementObject;

    let scope_prefix = AllowedPrefix::new(scope_base.to_vec(), 16)
        .map_err(|e| format!("allowed prefix: {e:?}"))?;
    let scope_mask = u32::MAX << (32 - 16);
    if prefix_len < 16 || u32::from_be_bytes(scope_base) & scope_mask != u32::from(prefix_ip) & scope_mask {
        return Err("E_ISSUE_ROUTE_PREFIX_OUTSIDE_OVERLAY".into());
    }
    let route_pq = gen_mldsa65();
    let route_pq_der = route_pq.public_key_to_der().map_err(|e| e.to_string())?;
    let cand = RootAuthorizationCandidate {
        net_id,
        issuer_key_id: openssl::sha::sha256(&route_pq_der).to_vec(),
        issuer_generation: 1,
        purpose: Purpose::Route,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: route_pq_der,
        scope: Scope::Route {
            prefixes: vec![scope_prefix],
        },
        not_before: now_us.saturating_sub(120_000_000).max(1),
        expires: expires_us,
        chain_depth: 1,
        may_delegate: false,
    };
    let (raw_ra, pq_ra) = root_authorize(root_pq, &cand);
    let root_auth = boreas_pki::root_authorization::verify(
        &cand, &raw_ra, &pq_ra, pin, net_id, now_us,
    )
    .map_err(|e| format!("route root auth verify: {e:?}"))?;

    let issuer_key_id = root_auth.issuer_record().issuer_key_id;
    let rg = boreas_proto::objects::RouteGrant {
        subject_node_id,
        prefix: prefix_ip.octets().to_vec(),
        prefix_len,
        metric: 10,
        ha_group: Vec::new(),
        seq: 1,
        expires: expires_us,
    };
    let mo = ManagementObject {
        net_id,
        issuer_key_id,
        issuer_generation: 1,
        subject_identity: SubjectIdentity::Node(subject_node_id),
        seq: 1,
        issued_at: now_us.saturating_sub(30_000_000).max(1),
        expires: expires_us,
        extensions: Vec::new(),
        body: ObjectBody::RouteGrant(rg),
    };
    let raw_tbs = boreas_proto::objects::encode_tbs(&mo)
        .map_err(|e| format!("route grant tbs: {e:?}"))?;
    let msg = signature_input(&raw_tbs, ObjectType::RouteGrant, boreas_pki::management::MANAGEMENT_SCHEMA_VERSION)
        .map_err(|e| format!("route grant sig input: {e:?}"))?;
    let mldsa = sign_one(&route_pq, &msg)?;
    let signed_obj = SignedObject {
        object_type: ObjectType::RouteGrant,
        raw_tbs,
        signers: vec![SignerSignatures {
            role: SignerRole::Primary,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa,
        }],
    };
    let envelope = signed_obj
        .encode()
        .map_err(|e| format!("route grant envelope: {e:?}"))?;
    Ok((root_auth, raw_ra, pq_ra, envelope))
}

/// Verify a signed `RouteGrant` envelope via `ManagementTrust` (root-authorized
/// `RouteAuthority` issuer) and convert it into `plan_local_routes` inputs.
///
/// The wire contract carries no independent `RouteOwnership` object, so the
/// planner's `(RouteGrant, RouteOwnership)` pair is a *self-mapping* of the one
/// verified grant: `ownership_hash` is the SHA-256 of the exact grant envelope
/// and `ownership_id` is derived from the grant's object id. Both sides
/// therefore always agree; this is a representation of the current wire
/// contract, not proof of a separately signed ownership record.
///
/// Unbound-input compatibility entry point: production planning goes through
/// [`verify_route_grant_for_plan_bound`] (with the attached node's expected
/// subject id) and [`build_verified_route_plan_checked`]; this wrapper keeps
/// the original signature available for callers that already hold a verified
/// subject binding elsewhere.
#[allow(
    clippy::too_many_arguments,
    dead_code,
    reason = "retained unbound compatibility API; bound variant is the production entry point"
)]
pub fn verify_route_grant_for_plan(
    root_auth: &VerifiedIssuerAuthorization,
    route_grant_envelope: &[u8],
    policy: &boreas_pki::VerifiedNetworkContext,
    owner_core: u8,
    now_us: u64,
) -> Result<(RouteGrant, RouteOwnership), String> {
    verify_route_grant_for_plan_bound(
        root_auth,
        route_grant_envelope,
        policy,
        owner_core,
        None,
        now_us,
    )
}

/// Same verification, plus an optional subject binding: when
/// `expected_subject_node_id` is `Some`, the grant must be issued *to that
/// node* (`RouteGrant.subject_node_id` and the object's `subject_identity`),
/// so a grant signed for another Edge can never be replayed into this
/// session.
#[allow(clippy::too_many_arguments)]
pub fn verify_route_grant_for_plan_bound(
    root_auth: &VerifiedIssuerAuthorization,
    route_grant_envelope: &[u8],
    policy: &boreas_pki::VerifiedNetworkContext,
    owner_core: u8,
    expected_subject_node_id: Option<u16>,
    now_us: u64,
) -> Result<(RouteGrant, RouteOwnership), String> {
    if owner_core == 0 {
        // A zero owner core is never a valid Core id (`1..=16`); silently
        // promoting it to 1 would attribute the route to the wrong Core.
        return Err("route grant owner core id must be non-zero".into());
    }
    let mut trust = ManagementTrust::new(policy.net_id());
    trust
        .add_verified_issuer(root_auth)
        .map_err(|e| format!("add issuer: {e:?}"))?;
    let verified = trust
        .verify_and_authorize(route_grant_envelope, now_us)
        .map_err(|e| format!("verify_and_authorize route grant: {e:?}"))?;
    if verified.issuer_authority() != boreas_pki::Authority::RouteAuthority {
        return Err("route grant issuer is not RouteAuthority".into());
    }
    let object = verified.object();
    let ObjectBody::RouteGrant(rg) = &object.body else {
        return Err("route grant body mismatch".into());
    };
    let SubjectIdentity::Node(subject) = object.subject_identity else {
        return Err("route grant subject identity is not a node".into());
    };
    if subject != rg.subject_node_id {
        return Err("route grant subject_node_id does not match its subject identity".into());
    }
    if let Some(expected) = expected_subject_node_id
        && subject != expected
    {
        return Err(format!(
            "route grant is bound to node {subject}, not to the attached node {expected}"
        ));
    }
    if rg.prefix.len() != 4 {
        return Err("route grant prefix must be IPv4".into());
    }
    let prefix = V4Prefix::new(
        Ipv4Addr::new(rg.prefix[0], rg.prefix[1], rg.prefix[2], rg.prefix[3]),
        rg.prefix_len,
    )
    .map_err(|e| format!("prefix: {e:?}"))?;
    let ownership_hash = openssl::sha::sha256(route_grant_envelope);
    let object_id = verified.object_id();
    let grant_id: [u8; 16] = object_id[..16].try_into().map_err(|_| "id")?;
    let oid_full = openssl::sha::sha256(&grant_id);
    let ownership_id: [u8; 16] = oid_full[..16].try_into().map_err(|_| "oid")?;
    let policy_epoch = policy.seq();

    Ok((
        RouteGrant {
            grant_id,
            prefix,
            direction: RouteDirection::Accept,
            owner_core,
            ownership_hash,
            route_epoch: rg.seq.max(1),
            policy_epoch,
            metric: rg.metric,
        },
        RouteOwnership {
            ownership_id,
            prefix,
            owner_core,
            route_epoch: rg.seq.max(1),
            ownership_hash,
        },
    ))
}

/// The overlay route authorized by the root-signed network policy itself.
///
/// The policy names the one overlay prefix every member address comes from, so
/// reaching it needs no separate `RouteGrant`. The prefix and epoch are taken
/// from the verified policy token and from nothing configured; any prefix
/// outside the overlay still requires a signed grant.
fn overlay_route_from_policy(
    policy: &boreas_pki::VerifiedNetworkContext,
    owner_core: u8,
) -> Result<(RouteGrant, RouteOwnership), String> {
    let prefix = V4Prefix::new(
        Ipv4Addr::from(policy.overlay_base()),
        boreas_pki::OverlayPrefix::PREFIX_LEN,
    )
    .map_err(|e| format!("overlay prefix: {e:?}"))?;
    let ownership_hash = policy.policy_digest();
    let id = |label: &[u8]| -> [u8; 16] {
        let digest = openssl::sha::sha256(&[label, &ownership_hash[..]].concat());
        std::array::from_fn(|i| digest[i])
    };
    let route_epoch = policy.seq().max(1);
    Ok((
        RouteGrant {
            grant_id: id(b"boreas-policy-overlay-grant"),
            prefix,
            direction: RouteDirection::Accept,
            owner_core,
            ownership_hash,
            route_epoch,
            policy_epoch: policy.seq(),
            metric: 0,
        },
        RouteOwnership {
            ownership_id: id(b"boreas-policy-overlay-ownership"),
            prefix,
            owner_core,
            route_epoch,
            ownership_hash,
        },
    ))
}

/// Caller-verified context for one planning pass. Nothing here is defaulted
/// to "valid": the caller must state the real session/access/address state and
/// the observed route table plus protected prefixes.
#[derive(Clone, Debug)]
pub struct RoutePlanContext {
    /// Node id the grant must be issued to (the attached Edge's device id).
    /// `None` skips the subject binding (Core-side planning of a grant that
    /// was issued for a named Edge).
    pub expected_subject_node_id: Option<u16>,
    /// Whether the attachment session is still inside its validity window.
    pub session_valid: bool,
    /// Whether the address permit/lease is still inside its validity window.
    pub access_valid: bool,
    /// Whether the local source address permit is still valid.
    pub address_valid: bool,
    /// Route table observed before planning. May be empty: the apply layer
    /// takes a second fresh snapshot and re-authorizes the exact plan.
    pub existing_routes: Vec<InstalledRoute>,
    /// Caller-proven protected prefixes (management/LAN/host/policy).
    pub protected_prefixes: Vec<ProtectedPrefix>,
}

/// Sub-prefix intersection of local `accept` intent with one verified grant.
///
/// The planner never synthesizes prefixes, so the intersection is computed
/// here: for every local intent `i`, the narrower of `i` and `grant` is kept
/// when one contains the other; disjoint pairs contribute nothing.
fn intersect_with_grant(intent: &[V4Prefix], grant: V4Prefix) -> Vec<V4Prefix> {
    let mut out: Vec<V4Prefix> = Vec::new();
    for candidate in intent {
        if grant.contains(*candidate) {
            out.push(*candidate);
        } else if candidate.contains(grant) {
            out.push(grant);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Build a verified `RoutePlan` from a root-authorized `RouteGrant` in
/// `[business]` config: re-verifies the root authorization and the signed
/// grant via `ManagementTrust`, intersects the grant with the local `Routing`
/// intent, and calls `plan_route_changes` — no unverified routes.
///
/// `routing.accept` (when non-empty) is the local intent and is never widened:
/// only prefixes inside `grant ∩ accept` are planned. When the configuration
/// carries no `accept` list at all (the default), the verified grant prefix
/// itself is the local intent — that keeps the existing "route-grant without
/// `[routing]`" deployments (and the two-namespace CI test) working while
/// still installing nothing that the signed grant does not authorize.
#[allow(clippy::too_many_arguments)]
pub fn build_verified_route_plan(
    biz: &super::model::BusinessConfig,
    routing: &super::model::Routing,
    policy: &boreas_pki::VerifiedNetworkContext,
    pin: &boreas_pki::NetworkRootPin,
    net_id: [u8; 16],
    local_core_id: u8,
    local_ip: Ipv4Addr,
    instance_id: [u8; 16],
    access_epoch: u64,
    now_us: u64,
) -> Result<boreas_tun::v4_route_plan::RoutePlan, String> {
    // Compatibility entry point: the original signature (used by the Core-side
    // business driver) delegates with no subject binding and with the session
    // state the caller already verified before reaching this point.
    let context = RoutePlanContext {
        expected_subject_node_id: None,
        session_valid: true,
        access_valid: true,
        address_valid: true,
        existing_routes: Vec::new(),
        protected_prefixes: Vec::new(),
    };
    build_verified_route_plan_checked(
        biz,
        routing,
        policy,
        pin,
        net_id,
        local_core_id,
        local_ip,
        instance_id,
        access_epoch,
        now_us,
        &context,
    )
}

/// Checked variant of [`build_verified_route_plan`] with the full caller
/// context: subject binding, real session/access/address validity, the observed
/// route table and the protected-prefix list.
#[allow(clippy::too_many_arguments)]
pub fn build_verified_route_plan_checked(
    biz: &super::model::BusinessConfig,
    routing: &super::model::Routing,
    policy: &boreas_pki::VerifiedNetworkContext,
    pin: &boreas_pki::NetworkRootPin,
    net_id: [u8; 16],
    local_core_id: u8,
    local_ip: Ipv4Addr,
    instance_id: [u8; 16],
    access_epoch: u64,
    now_us: u64,
    context: &RoutePlanContext,
) -> Result<boreas_tun::v4_route_plan::RoutePlan, String> {
    use boreas_tun::v4_route_plan::{
        AddressPermit, LocalIntent, PlanInput, RoutePolicy, SessionAccess, plan_route_changes,
    };
    if local_core_id == 0 {
        return Err("route plan owner core id must be non-zero".into());
    }
    let (grant, ownership) = match biz.route_grant.as_ref() {
        Some(rg_cfg) => {
            // Re-verify root authorization signature (never trust cached parse):
            let cand = boreas_pki::root_authorization::RootAuthorizationCandidate::decode_candidate(
                &rg_cfg.root_auth_raw,
            )
            .map_err(|e| format!("decode root auth candidate: {e:?}"))?;
            let root_auth = boreas_pki::root_authorization::verify(
                &cand,
                &rg_cfg.root_auth_raw,
                &rg_cfg.root_auth_pq,
                pin,
                net_id,
                now_us,
            )
            .map_err(|e| format!("verify root route authorization: {e:?}"))?;

            verify_route_grant_for_plan_bound(
                &root_auth,
                &rg_cfg.envelope,
                policy,
                local_core_id,
                context.expected_subject_node_id,
                now_us,
            )?
        }
        None => overlay_route_from_policy(policy, local_core_id)?,
    };
    let grant_prefix = grant.prefix;
    if grant_prefix.is_default() {
        return Err("refusing default route grant (/0) for local forwarding".into());
    }

    let accept_intent: Vec<V4Prefix> = routing
        .accept
        .iter()
        .map(|c| V4Prefix::new(c.base(), c.prefix()).map_err(|e| format!("{e:?}")))
        .collect::<Result<Vec<_>, _>>()?;

    let plan_prefixes: Vec<V4Prefix> = if !accept_intent.is_empty() {
        // Explicit local intent: never widen it, never install outside it.
        let intersection = intersect_with_grant(&accept_intent, grant_prefix);
        if intersection.is_empty() {
            return Err(format!(
                "route grant {}/{} does not cover any local routing.accept prefix",
                grant_prefix.network(),
                grant_prefix.prefix_len()
            ));
        }
        intersection
    } else if routing.accept_overlay || routing.advertise.is_empty() {
        // No explicit `accept` list: the verified grant prefix itself is the
        // local intent (default overlay deployments and the two-namespace CI
        // test rely on this).
        vec![grant_prefix]
    } else {
        // Advertise-only intent exports prefixes; it authorizes no local
        // forwarding route at all.
        Vec::new()
    };

    if routing.accept_overlay {
        let local_host =
            V4Prefix::new(local_ip, 32).map_err(|e| format!("local address: {e:?}"))?;
        if !plan_prefixes.iter().any(|p| p.contains(local_host)) {
            return Err(format!(
                "route grant {}/{} does not cover the local overlay address {local_ip}",
                grant_prefix.network(),
                grant_prefix.prefix_len()
            ));
        }
    }

    let input = PlanInput {
        network_id: net_id,
        instance_id,
        intent: LocalIntent {
            accept: plan_prefixes.clone(),
            // `advertise` is an export intent: the planner reports it as a
            // rejected candidate and it must never become a local OS route,
            // so it is not handed to the planner as installable intent.
            advertise: Vec::new(),
            allow_default: false,
        },
        policy: RoutePolicy {
            policy_epoch: policy.seq(),
            allowed_prefixes: vec![grant_prefix],
        },
        grants: vec![grant],
        ownerships: vec![ownership],
        session: SessionAccess {
            session_valid: context.session_valid,
            access_valid: context.access_valid,
            access_epoch,
            allowed_prefixes: plan_prefixes.clone(),
        },
        address: AddressPermit {
            valid: context.address_valid,
        },
        existing_routes: context.existing_routes.clone(),
        protected_prefixes: context.protected_prefixes.clone(),
    };
    let plan = plan_route_changes(&input).map_err(|e| format!("plan_route_changes: {e:?}"))?;
    if !plan_prefixes.is_empty() && plan.additions.is_empty() && plan.unchanged.is_empty() {
        // Every authorized prefix was refused (protected prefix, foreign route,
        // epoch regression, ...). Installing nothing would silently drop the
        // local intent, so this is an error rather than an empty plan.
        return Err(format!(
            "route plan rejected every authorized prefix: {:?}",
            plan.rejected
        ));
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_tun::v4_route_plan::ProtectedKind;
    use std::time::{SystemTime, UNIX_EPOCH};

    const SUBJECT: u16 = 7;
    const CORE_ID: u8 = 1;

    struct Fixture {
        biz: super::super::model::BusinessConfig,
        policy: boreas_pki::VerifiedNetworkContext,
        pin: boreas_pki::NetworkRootPin,
        net_id: [u8; 16],
        now_us: u64,
    }

    fn now_us() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_micros() as u64
    }

    fn cidr(octets: [u8; 4], prefix: u8) -> super::super::model::Cidr {
        super::super::model::Cidr::from_canonical(Ipv4Addr::from(octets), prefix)
    }

    fn v4(octets: [u8; 4], prefix: u8) -> V4Prefix {
        V4Prefix::new(Ipv4Addr::from(octets), prefix).expect("canonical test prefix")
    }

    /// Real signed material: ML-DSA-65 must exist in the sandbox OpenSSL;
    /// fail loudly (never silently skip) when it does not.
    fn fixture(grant_ip: [u8; 4], grant_len: u8) -> Fixture {
        let now = now_us();
        let root_pq = super::super::control_provision::gen_mldsa65();
        assert!(
            PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32])
                .is_ok(),
            "sandbox OpenSSL must support ML-DSA-65 for route authority tests"
        );
        let net_id = [0x52; 16];
        let dir = std::env::temp_dir().join(format!(
            "boreas-route-authority-{}-{now}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp state dir");
        let spec = super::super::control_provision::SingleCoreSpec {
            net_id,
            overlay_base: [10, 20, 0, 0],
            core_id: CORE_ID,
            core_generation: 1,
            advertise: "direct://127.0.0.1:19443".to_owned(),
            state_dir: dir.join("core-state"),
            now_us: now,
            validity_us: 86_400 * 1_000_000,
            advertise_aliases: Vec::new(),
    };
        let pc = super::super::control_provision::provision_single_member(
            &spec,
            root_pq.clone(),
        )
        .expect("provision single member for route authority tests");
        let expires = now + 86_400 * 1_000_000;
        let (_root_auth, ra_raw, ra_pq, env) = issue_route_authority_and_grant(
            net_id,
            SUBJECT,
            Ipv4Addr::from(grant_ip),
            grant_len,
            now,
            expires,
            &root_pq,
            &pc.root_pin,
        )
        .expect("issue route authority and grant");
        let biz = super::super::model::BusinessConfig {
            enabled: true,
            route_grant: Some(super::super::model::RouteGrantConfig {
                envelope: env,
                root_auth_raw: ra_raw,
                root_auth_pq: ra_pq,
            }),
            ..Default::default()
        };
        Fixture {
            biz,
            policy: pc.policy,
            pin: pc.root_pin,
            net_id,
            now_us: now,
        }
    }

    fn checked_context(subject: Option<u16>) -> RoutePlanContext {
        RoutePlanContext {
            expected_subject_node_id: subject,
            session_valid: true,
            access_valid: true,
            address_valid: true,
            existing_routes: Vec::new(),
            protected_prefixes: Vec::new(),
        }
    }

    fn additions(fx: &Fixture, routing: &super::super::model::Routing) -> Vec<V4Prefix> {
        let plan = build_verified_route_plan(
            &fx.biz,
            routing,
            &fx.policy,
            &fx.pin,
            fx.net_id,
            CORE_ID,
            Ipv4Addr::new(10, 20, 0, 5),
            [0x44; 16],
            1,
            fx.now_us,
        )
        .expect("build verified route plan");
        plan.additions.iter().map(|r| r.audit_key.prefix).collect()
    }

    #[test]
    fn wide_grant_narrows_to_local_accept_prefix() {
        let fx = fixture([10, 20, 0, 0], 16);
        let routing = super::super::model::Routing {
            accept_overlay: false,
            accept: vec![cidr([10, 20, 1, 0], 24)],
            advertise: Vec::new(),
        };
        assert_eq!(additions(&fx, &routing), vec![v4([10, 20, 1, 0], 24)]);
    }

    #[test]
    fn wide_accept_narrows_to_grant_prefix() {
        let fx = fixture([10, 20, 1, 0], 24);
        let routing = super::super::model::Routing {
            accept_overlay: false,
            accept: vec![cidr([10, 20, 0, 0], 16)],
            advertise: Vec::new(),
        };
        assert_eq!(additions(&fx, &routing), vec![v4([10, 20, 1, 0], 24)]);
    }

    #[test]
    fn disjoint_accept_is_refused() {
        let fx = fixture([10, 20, 0, 0], 16);
        let routing = super::super::model::Routing {
            accept_overlay: false,
            accept: vec![cidr([10, 30, 0, 0], 16)],
            advertise: Vec::new(),
        };
        let err = build_verified_route_plan(
            &fx.biz,
            &routing,
            &fx.policy,
            &fx.pin,
            fx.net_id,
            CORE_ID,
            Ipv4Addr::new(10, 20, 0, 5),
            [0x44; 16],
            1,
            fx.now_us,
        )
        .expect_err("disjoint accept must be refused");
        assert!(err.contains("does not cover any local routing.accept"), "{err}");
    }

    #[test]
    fn mismatched_subject_binding_is_refused() {
        let fx = fixture([10, 20, 0, 0], 16);
        let routing = super::super::model::Routing::default();
        let wrong = SUBJECT + 1;
        let context = checked_context(Some(wrong));
        let err = build_verified_route_plan_checked(
            &fx.biz,
            &routing,
            &fx.policy,
            &fx.pin,
            fx.net_id,
            CORE_ID,
            Ipv4Addr::new(10, 20, 0, 5),
            [0x44; 16],
            1,
            fx.now_us,
            &context,
        )
        .expect_err("grant bound to another node must be refused");
        assert!(err.contains("not to the attached node"), "{err}");

        let context = checked_context(Some(SUBJECT));
        let plan = build_verified_route_plan_checked(
            &fx.biz,
            &routing,
            &fx.policy,
            &fx.pin,
            fx.net_id,
            CORE_ID,
            Ipv4Addr::new(10, 20, 0, 5),
            [0x44; 16],
            1,
            fx.now_us,
            &context,
        )
        .expect("correct subject binding must verify");
        assert!(plan
            .additions
            .iter()
            .any(|r| r.audit_key.prefix == v4([10, 20, 0, 0], 16)));
    }

    #[test]
    fn empty_routing_installs_grant_prefix() {
        let fx = fixture([10, 20, 0, 0], 16);
        let routing = super::super::model::Routing::default();
        assert_eq!(additions(&fx, &routing), vec![v4([10, 20, 0, 0], 16)]);
    }

    #[test]
    fn protected_prefix_blocks_installation() {
        let fx = fixture([10, 20, 0, 0], 16);
        let routing = super::super::model::Routing {
            accept_overlay: false,
            accept: vec![cidr([10, 20, 1, 0], 24)],
            advertise: Vec::new(),
        };
        let mut context = checked_context(Some(SUBJECT));
        context.protected_prefixes = vec![ProtectedPrefix {
            prefix: v4([10, 20, 1, 0], 24),
            kind: ProtectedKind::Lan,
        }];
        let err = build_verified_route_plan_checked(
            &fx.biz,
            &routing,
            &fx.policy,
            &fx.pin,
            fx.net_id,
            CORE_ID,
            Ipv4Addr::new(10, 20, 0, 5),
            [0x44; 16],
            1,
            fx.now_us,
            &context,
        )
        .expect_err("protected prefix must never appear in plan.additions");
        assert!(err.contains("rejected every authorized prefix"), "{err}");
    }
}
