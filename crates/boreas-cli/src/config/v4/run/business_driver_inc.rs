// Included inside `mod native` in `run.rs` (shares `native` scope and imports).

fn dynamic_pool_for_core_role(
    provisioned: &super::super::material::ProvisionedMaterial,
) -> Option<&super::super::material::ProvisionedDynamic> {
    match provisioned {
        super::super::material::ProvisionedMaterial::Core(c) => c.dynamic_context(),
        super::super::material::ProvisionedMaterial::Edge(e) => e.dynamic_context(),
    }
}

fn root_pin_and_policy_at(
    config: &Config,
    net_id: [u8; 16],
    now_us: u64,
) -> Result<(boreas_pki::NetworkRootPin, boreas_pki::VerifiedNetworkContext), RunError> {
    let hop = config.hop.as_ref().ok_or(RunError::Permit("unspecified"))?;
    let roots_b64 = hop.get("roots").and_then(|v| v.as_str()).ok_or(RunError::Permit("unspecified"))?;
    let raw = base64_decode_std(roots_b64).ok_or(RunError::Permit("unspecified"))?;
    let roots = boreas_pki::provisioning::RootsBundle::decode(&raw).map_err(|_| RunError::Permit("unspecified"))?;
    let pin = roots.network_root_pin().map_err(|_| RunError::Permit("unspecified"))?;
    let raw_policy = base64_decode_std(config.trust.policy.as_str()).ok_or(RunError::Permit("unspecified"))?;
    let ed_hex = hop.get("policy-ed25519").and_then(|v| v.as_str()).ok_or(RunError::Permit("unspecified"))?;
    let pq_hex = hop.get("policy-mldsa65").and_then(|v| v.as_str()).ok_or(RunError::Permit("unspecified"))?;
    let ed_sig = hex_decode_lower(ed_hex).ok_or(RunError::Permit("unspecified"))?;
    let pq_sig = hex_decode_lower(pq_hex).ok_or(RunError::Permit("unspecified"))?;
    let policy = boreas_pki::verify_network_policy(&raw_policy, &ed_sig, &pq_sig, &pin, net_id, now_us)
        .and_then(|p| p.require_default_runtime())
        .map_err(|_| RunError::Permit("unspecified"))?;
    Ok((pin, policy))
}

fn base64_decode_std(s: &str) -> Option<Vec<u8>> {
    let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let idx = alpha.iter().position(|&c| c == b)?;
        buf = (buf << 6) | idx as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn hex_decode_lower(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(2) {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push((hi << 4 | lo) as u8);
    }
    Some(out)
}

fn business_test_max_duration() -> Option<Duration> {
    std::env::var("BOREAS_BUSINESS_TEST_DURATION_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
}

#[allow(clippy::too_many_arguments)]
fn drive_business_live<C, F>(
    business: BusinessSession,
    outcome: &mut AttachedSession,
    config: &Config,
    provisioned: &super::super::material::ProvisionedMaterial,
    dynamic_pool: Option<&DynamicPoolRuntime>,
    startup: Option<&super::super::revocation_runtime::CoreStartup<C, F>>,
    scheduler: &mut Option<&mut dyn ReconciliationDriver>,
) -> Result<String, RunError>
where
    C: boreas_pki::v4_address_store::Checkpoint + Send + 'static,
    F: FnMut(
            &boreas_proto::v4_revocation::Statement,
            &boreas_pki::v4_revoke_fence::Impact,
            u64,
        ) -> io::Result<boreas_pki::v4_revocation_log::FenceState>
        + Send
        + 'static,
{
    use super::super::business_live as bl;

    let is_edge = outcome.core_hop.is_some();
    let policy = match provisioned {
        super::super::material::ProvisionedMaterial::Edge(e) => e.policy(),
        super::super::material::ProvisionedMaterial::Core(c) => c.policy(),
    };
    let seal = business.attachment_evidence().ok_or(RunError::Permit("unspecified"))?;
    let peer_identity = seal.peer().identity();
    let peer_spki = outcome.peer_spki_der.clone().ok_or(RunError::Permit("unspecified"))?;
    let business_address_ref = seal.address().address_ref.as_bytes();

    if is_edge {
        let pq_pem = match provisioned {
            super::super::material::ProvisionedMaterial::Edge(e) => e.local_private_key_pem().to_vec(),
            _ => return Err(RunError::RoleMismatch),
        };
        let local_identity = boreas_tunnel::PeerIdentity::policy_bound(
            outcome.grant.net_id(),
            outcome.grant.device_id(),
            outcome.grant.identity_generation(),
            boreas_crypto::NodeRole::Edge,
            policy,
        )
        .ok_or(RunError::Permit("unspecified"))?;

        let dyn_permit_info = outcome.dynamic_use_permit().map(|dp| (dp.address(), dp.validity().1));
        let edge_ip = if let Some((addr, _)) = dyn_permit_info {
            std::net::Ipv4Addr::from(addr)
        } else {
            std::net::Ipv4Addr::from(outcome.permit.as_ref().ok_or(RunError::Permit("unspecified"))?.address())
        };
        let core_id_u8 = outcome.grant.target_core_id();
        let core_vip_octets = boreas_pki::expected_vip(core_id_u8, 1, boreas_pki::NodeRole::Core)
            .map_err(|_| RunError::Permit("unspecified"))?;
        let core_vip = std::net::Ipv4Addr::from(core_vip_octets);

        let queue = outcome
            ._network
            .as_mut()
            .and_then(LinuxNetGuard::take_queue)
            .ok_or(RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;
        let tun = bl::linux_tun_from_queue(queue)
            .map_err(|_| RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;
        let hub = bl::CoreTunHub::new(tun, MAX_LINUX_TUN_MTU);

        let acl = bl::build_acl(
            edge_ip,
            core_vip,
            &config.business.allowed_udp_ports,
            &config.business.allowed_tcp_ports,
        )
        .map_err(RunError::BusinessText)?;

        let access = match provisioned {
            super::super::material::ProvisionedMaterial::Edge(e) => e.initial_access().clone(),
            _ => return Err(RunError::RoleMismatch),
        };
        let initial_expires_us = dyn_permit_info.map_or_else(
            || {
                outcome
                    .permit
                    .as_ref()
                    .map(|p| p.validity().1)
                    .unwrap_or(outcome.trusted_until_us)
            },
            |(_, exp)| exp,
        );

        let mut renew_ctx = None;
        let mut renew_store = None;
        if let (Some(holder), super::super::material::ProvisionedMaterial::Edge(e)) =
            (outcome.edge_renew_state.take(), provisioned)
            && let Some(dyn_prov) = e.dynamic_context()
        {
                    let store_for_save = holder.client_store.fork()?;
                    let store_for_clear = holder.client_store.fork()?;
                    renew_store = Some(bl::RenewStore {
                        mirror: Some(boreas_tunnel::v4_address_client::Durable {
                            binding: holder.active_client.binding().ok_or(RunError::Permit("unspecified"))?,
                            phase: boreas_tunnel::v4_address_client::Phase::Active,
                        }),
                        persist_external: Box::new(move |img| {
                            let bytes = super::super::address_owner::encode_durable(img)
                                .map_err(|_| "encode durable failed".to_owned())?;
                            store_for_save
                                .write_raw_atomic_public("address-client-image", &bytes)
                                .map_err(|e| format!("persist: {e:?}"))
                        }),
                        clear_external: Box::new(move || {
                            store_for_clear
                                .remove_raw_public("address-client-image")
                                .map_err(|e| format!("clear: {e:?}"))
                        }),
                    });
                    renew_ctx = Some(bl::EdgeRenewContext {
                        core: holder.core,
                        directory: dyn_prov.directory().clone(),
                        identity: dyn_prov.identity().clone(),
                        device_ed_der: holder.device_ed_der,
                        device_pq_der: holder.device_pq_der,
                        renew_before_us: config.business.renew_before_seconds.saturating_mul(1_000_000),
                        active_client: holder.active_client,
                    });
        }

        let spec = bl::SessionLoopSpec {
            is_edge: true,
            is_dynamic: dyn_permit_info.is_some(),
            destination: core_vip,
            local_src_ip: edge_ip,
            remote_dst_ip: core_vip,
            local_identity,
            peer_identity,
            peer_spki,
            pq_pem,
            acl,
            grant: outcome.grant.clone(),
            access,
            trusted_until_us: outcome.trusted_until_us,
            initial_expires_us,
            max_duration: business_test_max_duration(),
            business_address_ref,
            epoch: outcome.started,
        };
        let mut sched_fn = || -> Result<(), String> {
            drive_scheduler_turn(scheduler).map_err(|e| format!("scheduler: {e:?}"))
        };
        return bl::run_session_loop(
            business, &hub, &config.business, spec, renew_ctx, renew_store, None,
            Some(&mut sched_fn), None, None,
        )
        .map_err(RunError::BusinessText);
    }

    // Core side:
    let (pq_pem, core_vip_octets, core_local_identity, own_core_gen) = match provisioned {
        super::super::material::ProvisionedMaterial::Core(c) => {
            let own = c.own_core();
            let core_id = own.core_id();
            let vip = boreas_pki::expected_vip(core_id, 1, boreas_pki::NodeRole::Core)
                .map_err(|_| RunError::Permit("unspecified"))?;
            let core_node_id = boreas_pki::node_id(core_id, 1, boreas_pki::NodeRole::Core)
                .map_err(|_| RunError::Permit("unspecified"))?;
            let local_id = boreas_tunnel::PeerIdentity::policy_bound(
                c.operational_grant().verified().net_id(),
                core_node_id,
                own.identity_generation(),
                boreas_crypto::NodeRole::Core,
                policy,
            )
            .ok_or(RunError::Permit("unspecified"))?;
            (
                c.local_private_key_pem().to_vec(),
                vip,
                local_id,
                own.identity_generation(),
            )
        }
        _ => return Err(RunError::RoleMismatch),
    };
    let _ = own_core_gen;
    let core_vip = std::net::Ipv4Addr::from(core_vip_octets);
    let edge_ip = seal
        .dynamic_permit()
        .map(|dp| std::net::Ipv4Addr::from(dp.address()))
        .or_else(|| outcome.permit.as_ref().map(|p| std::net::Ipv4Addr::from(p.address())))
        .ok_or(RunError::Permit("unspecified"))?;

    if outcome._network.is_none() {
        let guard = if config.business.route_grant.is_some() {
            let net_id = config.trust.network.octets();
            let (pin, pol) = root_pin_and_policy_at(config, net_id, observe_time(&mut 0)?)?;
            let instance_id = route_instance_id(config, outcome);
            let core_id_u8 = outcome.grant.target_core_id();
            let plan = super::super::route_authority::build_verified_route_plan(
                &config.business, &config.routing, &pol, &pin, net_id,
                core_id_u8, core_vip, instance_id, outcome.grant.access_epoch(), observe_time(&mut 0)?,
            ).map_err(RunError::BusinessText)?;
            super::super::linux_net::apply_core_overlay_network(
                core_vip,
                &plan,
                net_id,
                instance_id,
                outcome.grant.session_id().as_bytes(),
                pol.seq(),
                outcome.grant.access_epoch(),
                LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU),
            )
            .map_err(RunError::LinuxNet)?
        } else {
            super::super::linux_net::install_overlay_vip_tun(
                core_vip,
                LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU),
            )
            .map_err(RunError::LinuxNet)?
        };
        outcome.install_network(guard);
    }
    let queue = outcome
        ._network
        .as_mut()
        .and_then(LinuxNetGuard::take_queue)
        .ok_or(RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;
    let tun = bl::linux_tun_from_queue(queue)
        .map_err(|_| RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;
    let hub = bl::CoreTunHub::new(tun, MAX_LINUX_TUN_MTU);

    let acl = bl::build_acl(
        core_vip,
        edge_ip,
        &config.business.allowed_udp_ports,
        &config.business.allowed_tcp_ports,
    )
    .map_err(RunError::BusinessText)?;

    let access = match provisioned {
        super::super::material::ProvisionedMaterial::Core(c) => c.initial_access().clone(),
        _ => return Err(RunError::RoleMismatch),
    };
    let initial_expires_us = seal
        .dynamic_permit()
        .map(|dp| dp.validity().1)
        .or_else(|| seal.permit().map(|p| p.validity().1))
        .unwrap_or(outcome.trusted_until_us);

    let mut pool_handler = match (dynamic_pool, dynamic_pool_for_core_role(provisioned), startup) {
        (Some(pool_rt), Some(dyn_prov), Some(st)) => Some(CoreBusinessPoolHandler {
            pool: pool_rt,
            startup: st,
            access: access.clone(),
            directory: dyn_prov.directory().clone(),
            identity: dyn_prov.identity().clone(),
        }),
        _ => None,
    };

    let spec = bl::SessionLoopSpec {
        is_edge: false,
        is_dynamic: dynamic_pool.is_some(),
        destination: edge_ip,
        local_src_ip: core_vip,
        remote_dst_ip: edge_ip,
        local_identity: core_local_identity,
        peer_identity,
        peer_spki,
        pq_pem,
        acl,
        grant: outcome.grant.clone(),
        access,
        trusted_until_us: outcome.trusted_until_us,
        initial_expires_us,
        max_duration: business_test_max_duration(),
        business_address_ref,
        epoch: outcome.started,
    };
    let mut sched_fn = || -> Result<(), String> {
        drive_scheduler_turn(scheduler).map_err(|e| format!("scheduler: {e:?}"))
    };
    let (halt, registration) = bl::register_business_revoke(
        outcome.grant.device_id(), outcome.grant.identity_generation(),
        outcome.grant.session_id().as_bytes(),
    );
    let revoke_options = bl::LiveAuthorityOptions { halt, registration: Some(Box::new(registration)) };
    let st = startup.ok_or(RunError::BusinessText("Core freshness owner missing".into()))?;
    let grant_probe = outcome.grant.clone();
    let mut freshness_probe = move |utc: u64| -> bool {
        if !st.synchronized(utc, std::time::Instant::now()).unwrap_or(false) { return false; }
        let principal = boreas_pki::v4_revoke_fence::Principal::Device {
            id: grant_probe.device_id(), generation: grant_probe.identity_generation(),
        };
        let sid = grant_probe.session_id().as_bytes();
        let mut check = |index: &boreas_pki::v4_revoke_fence::FenceIndex, log: &boreas_pki::v4_revocation_log::RevocationLog, _head: &boreas_pki::v4_address_store::Head| {
            Ok(!log.local_gap_or_conflict() && index.check(&principal, sid, grant_probe.access_epoch(), &[]).is_ok())
        };
        super::super::dynamic_runtime::DynamicAddressGate::with_address_gate(
            st, utc, &principal, sid, grant_probe.access_epoch(), &mut check,
        ).unwrap_or(false)
    };
    bl::run_session_loop(
        business, &hub, &config.business, spec, None, None,
        pool_handler.as_mut().map(|h| h as &mut (dyn bl::CorePoolHandler + '_)),
        Some(&mut sched_fn), Some(&mut freshness_probe), Some(revoke_options),
    )
    .map_err(RunError::BusinessText)
}

struct CoreBusinessPoolHandler<'a, C, F>
where
    C: boreas_pki::v4_address_store::Checkpoint + Send + 'static,
    F: FnMut(
            &boreas_proto::v4_revocation::Statement,
            &boreas_pki::v4_revoke_fence::Impact,
            u64,
        ) -> io::Result<boreas_pki::v4_revocation_log::FenceState>
        + Send
        + 'static,
{
    pool: &'a DynamicPoolRuntime,
    startup: &'a super::super::revocation_runtime::CoreStartup<C, F>,
    access: boreas_pki::v4_access::VerifiedInitialAccess,
    directory: boreas_pki::v4_address_directory::VerifiedDirectory,
    identity: boreas_pki::v4_device_identity::VerifiedDeviceIdentity,
}

impl<C, F> super::super::business_live::CorePoolHandler for CoreBusinessPoolHandler<'_, C, F>
where
    C: boreas_pki::v4_address_store::Checkpoint + Send + 'static,
    F: FnMut(
            &boreas_proto::v4_revocation::Statement,
            &boreas_pki::v4_revoke_fence::Impact,
            u64,
        ) -> io::Result<boreas_pki::v4_revocation_log::FenceState>
        + Send
        + 'static,
{
    fn handle_address(
        &mut self,
        grant: &VerifiedAttachmentGrant,
        msg: &boreas_proto::v4::address::Message,
        now_us: u64,
    ) -> Result<Option<boreas_proto::v4::address::Message>, String> {
        use super::super::address_owner::{ServerDeps, ServerSession};
        use super::super::dynamic_runtime::{
            DynamicAddressCurrentState, with_dynamic_address_transaction,
        };
        let principal = boreas_pki::v4_revoke_fence::Principal::Device {
            id: grant.device_id(),
            generation: grant.identity_generation(),
        };
        let slot = self.pool.snapshot_slot.clone();
        let current_rc = std::rc::Rc::new(std::cell::RefCell::new(
            DynamicAddressCurrentState::new(
                &self.pool.pool,
                slot.clone(),
                self.pool.core.core_id(),
                self.pool.core.identity_generation(),
            )
            .map_err(|e| format!("current state: {e:?}"))?,
        ));
        let owner = &self.pool.owner;
        let directory = self.directory.clone();
        let identity = self.identity.clone();
        let access = self.access.clone();
        let pool_ref = &self.pool.pool;
        let pool_fence = &self.pool.fence;
        let pool_core = &self.pool.core;
        let ed_ref = self.pool.ed_der.as_slice();
        let pq_ref = self.pool.pq_der.as_slice();
        let request = msg.clone();
        let res = with_dynamic_address_transaction(
            self.startup,
            &slot,
            &principal,
            grant.session_id().as_bytes(),
            grant.access_epoch(),
            now_us,
            || {
                let deps = ServerDeps {
                    directory: &directory,
                    fence: pool_fence,
                    pool: pool_ref,
                    core: pool_core,
                    ed_der: ed_ref,
                    pq_der: pq_ref,
                    current: &current_rc,
                };
                let mut guard = owner.lock().map_err(|_| "pool owner poisoned".to_owned())?;
                guard.drive_wire_message(
                    &deps,
                    ServerSession {
                        access: &access,
                        attachment: grant,
                        identity: &identity,
                    },
                    request,
                    now_us,
                )
                .map_err(|e| format!("drive_wire: {e:?}"))
            },
        )
        .map_err(|e| format!("owner gate denied: {e:?}"))??;

        match res {
            Some(frame_bytes) => {
                if frame_bytes.len() < 2 {
                    return Err("short framed response".into());
                }
                boreas_proto::v4::address::Message::decode(&frame_bytes[2..])
                    .map(Some)
                    .map_err(|_| "decode framed response failed".to_owned())
            }
            None => Ok(None),
        }
    }

    fn is_quarantined_or_expired(
        &mut self,
        edge_ip: std::net::Ipv4Addr,
        _grant: &VerifiedAttachmentGrant,
        now_us: u64,
    ) -> Result<bool, String> {
        use boreas_pki::v4_lease::LeaseState;
        let Ok(addr) = boreas_pki::v4_lease::LeaseAddress::new(edge_ip) else {
            return Ok(true);
        };
        let mut guard = self
            .pool
            .owner
            .lock()
            .map_err(|_| "mutex poisoned".to_owned())?;
        let st = guard.lease_state_of(addr).map_err(|e| format!("state: {e:?}"))?;
        Ok(match st {
            LeaseState::Quarantined { .. } | LeaseState::Free => true,
            LeaseState::Active { expires, .. } => now_us >= expires.micros(),
            LeaseState::Committed { ack_deadline, .. } => now_us >= ack_deadline.micros(),
        })
    }

    fn tick_pool(&mut self, addresses: &[std::net::Ipv4Addr], now_us: u64) {
        if let Ok(mut guard) = self.pool.owner.lock() {
            for ip in addresses {
                if let Ok(addr) = boreas_pki::v4_lease::LeaseAddress::new(*ip) {
                    let _ = guard.tick_address(addr, now_us);
                }
            }
        }
    }

    fn committed_lease_expiry_us(&mut self, edge_ip: std::net::Ipv4Addr) -> Option<u64> {
        let address = boreas_pki::v4_lease::LeaseAddress::new(edge_ip).ok()?;
        let mut guard = self.pool.owner.lock().ok()?;
        match guard.lease_state_of(address).ok()? {
            boreas_pki::v4_lease::LeaseState::Active { expires, acknowledged: true, .. } => Some(expires.micros()),
            _ => None,
        }
    }
}

fn routing_from_plan(plan: &boreas_tun::v4_route_plan::RoutePlan) -> super::super::model::Routing {
    let mut accept = Vec::new();
    for r in &plan.additions {
        let p = r.audit_key.prefix;
        if !p.is_default() {
            let net = p.network().octets();
            accept.push(super::super::model::Cidr::from_canonical(std::net::Ipv4Addr::from(net), p.prefix_len()));
        }
    }
    super::super::model::Routing {
        accept_overlay: false,
        accept,
        advertise: Vec::new(),
    }
}
