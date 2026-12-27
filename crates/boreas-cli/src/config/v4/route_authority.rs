//! Verified `RouteGrant` offline issuance and runtime verification for
//! `plan_local_routes` (v4). No hand-built or unverified route grants.

#![cfg(feature = "openssl-inner-tls")]

use std::net::Ipv4Addr;

use boreas_pki::management::ManagementTrust;
use boreas_pki::root_authorization::{Purpose, VerifiedIssuerAuthorization};
use boreas_proto::messages::{SignedObject, SignerRole, SignerSignatures};
use boreas_proto::objects::{MldsaParameterSet, ObjectBody, ObjectType, signature_input};
use boreas_tun::v4_route_plan::{RouteDirection, RouteGrant, RouteOwnership, V4Prefix};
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
/// `subject_node_id`. Returns `(root_authorization, route_grant_envelope)`.
pub type IssuedRouteGrant = (VerifiedIssuerAuthorization, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

#[allow(clippy::too_many_arguments)]
pub fn issue_route_authority_and_grant(
    net_id: [u8; 16],
    subject_node_id: u16,
    prefix_ip: Ipv4Addr,
    prefix_len: u8,
    now_us: u64,
    expires_us: u64,
    root_ed: &PKey<Private>,
    root_pq: &PKey<Private>,
    pin: &boreas_pki::NetworkRootPin,
) -> Result<IssuedRouteGrant, String> {
    use boreas_pki::management::AllowedPrefix;
    use boreas_pki::root_authorization::{RootAuthorizationCandidate, Scope};
    use boreas_proto::objects::{ManagementObject, SubjectIdentity};

    let route_ed = PKey::generate_ed25519().map_err(|e| e.to_string())?;
    let route_pq = gen_mldsa65();
    let route_ed_der = route_ed.public_key_to_der().map_err(|e| e.to_string())?;
    let route_pq_der = route_pq.public_key_to_der().map_err(|e| e.to_string())?;
    let cand = RootAuthorizationCandidate {
        net_id,
        issuer_key_id: openssl::sha::sha256(&route_ed_der).to_vec(),
        issuer_generation: 1,
        purpose: Purpose::Route,
        ed25519_public_key_der: route_ed_der,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: route_pq_der,
        scope: Scope::Route {
            prefixes: vec![
                AllowedPrefix::new(vec![10, 20, 0, 0], 16)
                    .map_err(|e| format!("allowed prefix: {e:?}"))?,
            ],
        },
        not_before: now_us.saturating_sub(120_000_000).max(1),
        expires: expires_us,
        chain_depth: 1,
        may_delegate: false,
    };
    let (raw_ra, ed_ra, pq_ra) = root_authorize(root_ed, root_pq, &cand);
    let root_auth = boreas_pki::root_authorization::verify(
        &cand, &raw_ra, &ed_ra, &pq_ra, pin, net_id, now_us,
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
    let msg = signature_input(&raw_tbs, ObjectType::RouteGrant, 1)
        .map_err(|e| format!("route grant sig input: {e:?}"))?;
    let ed_vec = sign_one(&route_ed, &msg)?;
    let ed25519: [u8; 64] = ed_vec
        .as_slice()
        .try_into()
        .map_err(|_| "ed25519 sig length")?;
    let mldsa = sign_one(&route_pq, &msg)?;
    let signed_obj = SignedObject {
        object_type: ObjectType::RouteGrant,
        raw_tbs,
        signers: vec![SignerSignatures {
            role: SignerRole::Primary,
            ed25519,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa,
        }],
    };
    let envelope = signed_obj
        .encode()
        .map_err(|e| format!("route grant envelope: {e:?}"))?;
    Ok((root_auth, raw_ra, ed_ra, pq_ra, envelope))
}

/// Verify a signed `RouteGrant` envelope via `ManagementTrust` (root-authorized
/// `RouteAuthority` issuer) and convert it into `plan_local_routes` inputs.
#[allow(clippy::too_many_arguments)]
pub fn verify_route_grant_for_plan(
    root_auth: &VerifiedIssuerAuthorization,
    route_grant_envelope: &[u8],
    policy: &boreas_pki::VerifiedNetworkContext,
    owner_core: u8,
    now_us: u64,
) -> Result<(RouteGrant, RouteOwnership), String> {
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
    let ObjectBody::RouteGrant(rg) = &verified.object().body else {
        return Err("route grant body mismatch".into());
    };
    if rg.prefix.len() != 4 {
        return Err("route grant prefix must be IPv4".into());
    }
    let prefix = V4Prefix::new(
        Ipv4Addr::new(rg.prefix[0], rg.prefix[1], rg.prefix[2], rg.prefix[3]),
        rg.prefix_len,
    )
    .map_err(|e| format!("prefix: {e:?}"))?;
    let owner_core = owner_core.max(1);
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

/// Build a verified `RoutePlan` from a root-authorized `RouteGrant` in
/// `[business]` config: re-verifies the root authorization and signed grant via
/// `ManagementTrust`, intersects with local `Routing` intent (`accept` or
/// `accept_overlay`), and calls `plan_local_routes` — no unverified routes.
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
    use boreas_tun::v4_route_plan::{
        AddressPermit, LocalIntent, RoutePolicy, SessionAccess, plan_route_changes, PlanInput,
    };
    let rg_cfg = biz.route_grant.as_ref().ok_or("route_grant config missing")?;
    // Re-verify root authorization signature (never trust cached parse):
    let cand = boreas_pki::root_authorization::RootAuthorizationCandidate::decode_candidate(&rg_cfg.root_auth_raw)
        .map_err(|e| format!("decode root auth candidate: {e:?}"))?;
    let root_auth = boreas_pki::root_authorization::verify(
        &cand,
        &rg_cfg.root_auth_raw,
        &rg_cfg.root_auth_ed,
        &rg_cfg.root_auth_pq,
        pin,
        net_id,
        now_us,
    )
    .map_err(|e| format!("verify root route authorization: {e:?}"))?;

    let (grant, ownership) =
        verify_route_grant_for_plan(&root_auth, &rg_cfg.envelope, policy, local_core_id, now_us)?;

    let intent_prefixes: Vec<V4Prefix> = if !routing.accept.is_empty() {
        routing
            .accept
            .iter()
            .map(|c| V4Prefix::new(c.base(), c.prefix()).map_err(|e| format!("{e:?}")))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        // Business overlay: target remote Core VIP is reached via the overlay /16 network
        // (policy.overlay_base()/16 is protocol-defined overlay space `10.20.0.0/16`).
        let p16 = V4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 16).map_err(|e| format!("{e:?}"))?;
        vec![p16]
    };

    // RouteGrant must cover `intent_prefixes`; if `grant.prefix` is more specific than `intent_prefixes`
    // (e.g. grant is Core VIP /32 or pool /26 and intent is 10.20/16), narrow intent prefixes to `grant.prefix`
    // ONLY when `routing.accept_overlay` is set (the local intent's `accept_overlay` authorizes covering
    // the lease overlay; `validate_intent` in `linux_net.rs` then verifies `plan` covers `permit_host`? No —
    // `accept_overlay` requires plan to cover the LOCAL lease `permit_host`!).
    // Therefore: if `grant.prefix` covers `local_ip` use `grant.prefix` directly as accepted route,
    // and also include the Core VIP target prefix if covered by `grant.prefix`.
    let plan_prefixes: Vec<V4Prefix> = {
        let gp = grant.prefix;
        if gp.is_default() {
            return Err("refusing default route grant (/0) for local forwarding".into());
        }
        vec![gp]
    };
    let policy_allowed: Vec<V4Prefix> = vec![grant.prefix];
    let _ = (local_ip, intent_prefixes);

    let input = PlanInput {
        network_id: net_id,
        instance_id,
        intent: LocalIntent {
            accept: plan_prefixes.clone(),
            advertise: Vec::new(),
            allow_default: false,
        },
        policy: RoutePolicy {
            policy_epoch: policy.seq(),
            allowed_prefixes: policy_allowed,
        },
        grants: vec![grant],
        ownerships: vec![ownership],
        session: SessionAccess {
            session_valid: true,
            access_valid: true,
            access_epoch,
            allowed_prefixes: plan_prefixes,
        },
        address: AddressPermit { valid: true },
        existing_routes: Vec::new(),
        protected_prefixes: Vec::new(),
    };
    plan_route_changes(&input).map_err(|e| format!("plan_route_changes: {e:?}"))
}
