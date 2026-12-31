// Included inside `mod native` in `run.rs` (shares `native` scope and imports).

fn root_pin_and_policy_at(
    config: &Config,
    net_id: [u8; 16],
    now_us: u64,
) -> Result<(boreas_pki::NetworkRootPin, boreas_pki::VerifiedNetworkContext), RunError> {
    let hop = config.hop.as_ref().ok_or(RunError::Permit("rootpin-hop-missing"))?;
    let roots_b64 = hop.get("roots").and_then(|v| v.as_str()).ok_or(RunError::Permit("rootpin-roots-missing"))?;
    let raw = base64_decode_std(roots_b64).ok_or(RunError::Permit("rootpin-roots-b64"))?;
    let roots = boreas_pki::provisioning::RootsBundle::decode(&raw).map_err(|_| RunError::Permit("rootpin-roots-decode"))?;
    let pin = roots.network_root_pin().map_err(|_| RunError::Permit("rootpin-pin"))?;
    let raw_policy = base64_decode_std(config.trust.policy.as_str()).ok_or(RunError::Permit("rootpin-policy-b64"))?;
    let ed_hex = hop.get("policy-ed25519").and_then(|v| v.as_str()).ok_or(RunError::Permit("rootpin-policy-ed-missing"))?;
    let pq_hex = hop.get("policy-mldsa65").and_then(|v| v.as_str()).ok_or(RunError::Permit("rootpin-policy-pq-missing"))?;
    let ed_sig = hex_decode_lower(ed_hex).ok_or(RunError::Permit("rootpin-policy-ed-hex"))?;
    // ML-DSA-65 policy signatures are rendered with the compact
    // `base64:`-prefixed spelling (see `material::encode_signature_compact`);
    // the hex-only path must not be the sole decoder here or every
    // multi-Core document fails closed at startup. Accept exactly the
    // two strict spellings `material::decode_signature_box` accepts
    // (legacy exact-length lowercase hex, or canonical padded Base64 of
    // exactly 3309 bytes) and nothing else — verification below is
    // unchanged.
    let pq_sig = decode_policy_pq_sig(pq_hex).ok_or(RunError::Permit("rootpin-policy-signature"))?;
    let policy = boreas_pki::verify_network_policy(&raw_policy, &ed_sig, &pq_sig, &pin, net_id, now_us)
        .and_then(|p| p.require_default_runtime())
        .map_err(|_| RunError::Permit("rootpin-policy-verify"))?;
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

/// Strict ML-DSA-65 signature-box decode for the policy signature leaf:
/// legacy exact-length (3309-byte) lowercase hex, or `base64:` + canonical
/// standard padded Base64 of exactly 3309 bytes. Mirrors
/// `material::decode_signature_box` (same lengths, same pad-bit rules) so
/// this startup path and material provisioning decode identical bytes.
fn decode_policy_pq_sig(s: &str) -> Option<Vec<u8>> {
    const PQ_LEN: usize = 3309;
    if let Some(payload) = s.strip_prefix(super::super::material::SIG_BASE64_PREFIX) {
        if payload.len() != PQ_LEN.div_ceil(3) * 4 {
            return None;
        }
        let bytes = payload.as_bytes();
        let mut out = Vec::with_capacity(PQ_LEN);
        let chunks = bytes.len() / 4;
        if chunks == 0 || !bytes.len().is_multiple_of(4) {
            return None;
        }
        let val = |b: u8| -> Option<u32> {
            match b {
                b'A'..=b'Z' => Some(u32::from(b - b'A')),
                b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
                b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let last = index + 1 == chunks;
            let a = val(chunk[0])?;
            let b = val(chunk[1])?;
            let (c, d, pad) = if chunk[2] == b'=' {
                if !last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                    return None;
                }
                (0, 0, 2)
            } else if chunk[3] == b'=' {
                if !last {
                    return None;
                }
                let c = val(chunk[2])?;
                if (c & 0x03) != 0 {
                    return None;
                }
                (c, 0, 1)
            } else {
                (val(chunk[2])?, val(chunk[3])?, 0)
            };
            out.push(((a << 2) | (b >> 4)) as u8);
            if pad < 2 {
                out.push(((b << 4) | (c >> 2)) as u8);
            }
            if pad < 1 {
                out.push(((c << 6) | d) as u8);
            }
        }
        (out.len() == PQ_LEN).then_some(out)
    } else {
        let decoded = hex_decode_lower(s)?;
        (decoded.len() == PQ_LEN).then_some(decoded)
    }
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

/// What one attached Edge runs its BUSINESS session with, apart from its TUN.
struct EdgeSessionStart {
    spec: super::super::business_live::SessionLoopSpec,
    renew: Option<super::super::business_live::EdgeRenewContext>,
    store: Option<super::super::business_live::RenewStore>,
}

fn edge_session_start(
    business: &BusinessSession,
    outcome: &mut AttachedSession,
    config: &Config,
    provisioned: &super::super::material::ProvisionedEdge,
) -> Result<EdgeSessionStart, RunError> {
    use super::super::business_live as bl;

    let policy = provisioned.policy();
    let seal = business.attachment_evidence().ok_or(RunError::Permit("unspecified"))?;
    let peer_identity = seal.peer().identity();
    let peer_spki = outcome.peer_spki_der.clone().ok_or(RunError::Permit("unspecified"))?;
    let business_address_ref = seal.address().address_ref.as_bytes();
    let local_identity = boreas_tunnel::PeerIdentity::policy_bound(
        outcome.grant.net_id(),
        outcome.grant.device_id(),
        outcome.grant.identity_generation(),
        boreas_crypto::NodeRole::Edge,
        policy,
    )
    .ok_or(RunError::Permit("unspecified"))?;
    let lease = outcome.dynamic_use_permit().map(|permit| (permit.address(), permit.validity().1));
    let (address, initial_expires_us) = match (lease, outcome.permit.as_ref()) {
        (Some(lease), _) => lease,
        (None, Some(permit)) => (permit.address(), permit.validity().1),
        (None, None) => return Err(RunError::Permit("unspecified")),
    };
    let edge_ip = std::net::Ipv4Addr::from(address);
    let core_vip = std::net::Ipv4Addr::from(
        boreas_pki::expected_vip(outcome.grant.target_core_id(), 1, boreas_pki::NodeRole::Core)
            .map_err(|_| RunError::Permit("unspecified"))?,
    );
    // An Edge reaches every overlay member through its Core; the Core binds
    // each relayed packet to the sending member's own address.
    let overlay = bl::overlay_from_policy(&policy).ok_or(RunError::Permit("overlay-prefix"))?;
    let acl = bl::build_session_acl(
        edge_ip,
        core_vip,
        &config.business.allowed_udp_ports,
        &config.business.allowed_tcp_ports,
        true,
    )
    .map_err(RunError::BusinessText)?;
    let mut renew_ctx = None;
    let mut renew_store = None;
    if let Some(holder) = outcome.edge_renew_state.take()
        && let Some(dyn_prov) = provisioned.dynamic_context()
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
        is_dynamic: lease.is_some(),
        destination: core_vip,
        local_src_ip: edge_ip,
        remote_dst_ip: core_vip,
        local_identity,
        peer_identity,
        peer_spki,
        pq_pem: provisioned.local_private_key_pem().to_vec(),
        acl,
        grant: outcome.grant.clone(),
        access: provisioned.initial_access().clone(),
        trusted_until_us: outcome.trusted_until_us,
        initial_expires_us,
        max_duration: business_test_max_duration(),
        business_address_ref,
        epoch: outcome.started,
        relay: Some(bl::RelayScope::EdgeMember { overlay }),
        mtu: MAX_LINUX_TUN_MTU,
    };
    Ok(EdgeSessionStart { spec, renew: renew_ctx, store: renew_store })
}

/// Run one attached Edge's BUSINESS session on its own TUN until it ends.
fn drive_business_live(
    business: BusinessSession,
    outcome: &mut AttachedSession,
    config: &Config,
    provisioned: &super::super::material::ProvisionedMaterial,
    scheduler: &mut Option<&mut dyn ReconciliationDriver>,
) -> Result<String, RunError> {
    use super::super::business_live as bl;
    // A BUSINESS Core never drives a session here: `run_core_multi` owns every
    // Edge session together with the one shared TUN.
    let super::super::material::ProvisionedMaterial::Edge(provisioned) = provisioned else {
        return Err(RunError::RoleMismatch);
    };
    let queue = outcome
        ._network
        .as_mut()
        .and_then(LinuxNetGuard::take_queue)
        .ok_or(RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;
    let tun = bl::linux_tun_from_queue(queue)
        .map_err(|_| RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;
    let EdgeSessionStart { spec, renew, store } =
        edge_session_start(&business, outcome, config, provisioned)?;
    let mut sched_fn = || -> Result<(), String> {
        drive_scheduler_turn(scheduler).map_err(|e| format!("scheduler: {e:?}"))
    };
    bl::run_session_loop(
        business,
        bl::TunView::linux(tun),
        spec,
        renew,
        store,
        None,
        Some(&mut sched_fn),
        None,
        None,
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
        let lapsed = match st {
            LeaseState::Quarantined { .. } | LeaseState::Free => return Ok(true),
            LeaseState::Active { expires, .. } => now_us >= expires.micros(),
            LeaseState::Committed { ack_deadline, .. } => now_us >= ack_deadline.micros(),
        };
        if lapsed {
            // A tick durably commits even when nothing changed, so only move
            // the state machine once a deadline has really passed.
            let _ = guard.tick_address(addr, now_us);
        }
        Ok(lapsed)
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

