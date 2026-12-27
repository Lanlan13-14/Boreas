// Included inside `mod native` in `run.rs` (shares `native` scope and imports).
//
// Multi-session Core runtime (Next §4.5, §9.1, §18).
//
// Thread model:
//
// * main thread — the control plane. It owns everything that is `!Send` or
//   must stay strictly serialized: the dynamic ADDRESS pool, the durable
//   attachment store, ATTACH and pre-handoff ADDRESS on each new connection,
//   the reconciliation scheduler and every pool request coming back from the
//   data plane.
// * handshake workers — one per accepted socket (bounded): outer TLS/WSS,
//   named inner TLS and HELLO. A slow or hostile peer can only stall its own
//   worker, never the live sessions or the accept loop.
// * data-plane thread — the only owner of the shared Core TUN. It drives
//   every sealed BUSINESS session with the batch pump and routes packets
//   between the Core host stack and the sessions, including Edge <-> Edge.
//
// Nothing here relaxes an authorization rule: each session keeps its own
// `LivePacketAuthority`, revocation halt flag, lease expiry and freshness
// probe exactly as in the single-session runtime.

/// Concurrent unauthenticated handshakes; further sockets wait in the kernel
/// accept queue until a worker finishes.
const MAX_PENDING_HANDSHAKES: usize = 16;
/// Cadence of the pool owner's own look at each live lease. The data plane
/// already stops at the committed expiry by itself, and releases and
/// revocations arrive on their own paths; this is the independent backstop.
const POOL_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Cadence of the control plane's per-session revocation/ownership check;
/// well inside `SHARED_FRESHNESS_WINDOW_US`.
const FRESHNESS_INTERVAL: Duration = Duration::from_millis(100);

/// A session handed from the control plane to the data plane.
struct CoreSessionStart {
    session_id: [u8; 16],
    business: BusinessSession,
    spec: super::super::business_live::SessionLoopSpec,
    authority: super::super::business_live::LiveAuthorityOptions,
    stop: super::super::business_live::StopFlag,
    freshness: Arc<super::super::business_live::SharedFreshness>,
}

enum DataPlaneCommand {
    Add(Box<CoreSessionStart>),
}

enum DataPlaneEvent {
    /// The data plane bound the session; `expiry` is its live lease cell.
    Started { session_id: [u8; 16], expiry: Arc<AtomicU64> },
    /// The session ended (peer close, lease end, revocation or error); only
    /// that session is retired.
    Ended { session_id: [u8; 16] },
    Fatal(String),
}

/// Control-plane record of one live Edge session.
struct CoreSessionRecord {
    outcome: AttachedSession,
    edge_ip: std::net::Ipv4Addr,
    grant: VerifiedAttachmentGrant,
    dynamic: bool,
    stop: super::super::business_live::StopFlag,
    freshness: Arc<super::super::business_live::SharedFreshness>,
    /// This Edge's own evidence; see [`CoreHandshake::admitted`].
    admitted: Option<Box<super::super::material::ProvisionedCore>>,
}

/// The single-session runtime's owner probe, as one function: the trusted
/// revocation feed is synchronized and this exact device/session/epoch is
/// not fenced. Runs only on the thread that owns `startup`.
fn core_session_current<C, F>(
    startup: &super::super::revocation_runtime::CoreStartup<C, F>,
    grant: &VerifiedAttachmentGrant,
    utc: u64,
) -> bool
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
    if !startup.synchronized(utc, Instant::now()).unwrap_or(false) {
        return false;
    }
    let principal = core_session_principal(grant);
    let sid = grant.session_id().as_bytes();
    let mut check = |index: &boreas_pki::v4_revoke_fence::FenceIndex,
                     log: &boreas_pki::v4_revocation_log::RevocationLog,
                     _head: &boreas_pki::v4_address_store::Head| {
        Ok(super::super::business_live::core_revocation_current(
            index,
            log,
            &principal,
            sid,
            grant.access_epoch(),
        ))
    };
    super::super::dynamic_runtime::DynamicAddressGate::with_address_gate(
        startup,
        utc,
        &principal,
        sid,
        grant.access_epoch(),
        &mut check,
    )
    .unwrap_or(false)
}

/// Refresh every live session's shared freshness from the owner thread.
fn refresh_core_freshness<C, F>(
    startup: &super::super::revocation_runtime::CoreStartup<C, F>,
    sessions: &std::collections::HashMap<[u8; 16], CoreSessionRecord>,
    utc_floor: &mut u64,
) -> Result<(), RunError>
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
    if sessions.is_empty() {
        return Ok(());
    }
    let utc = observe_time(utc_floor)?;
    if !startup.synchronized(utc, Instant::now()).unwrap_or(false) {
        for record in sessions.values() {
            record.freshness.publish(utc, false);
        }
        return Ok(());
    }
    // Opening the owner's authorized view re-verifies and commits its durable
    // state, so its cost must not grow with the number of sessions: one view
    // answers for all of them. The owner refuses a view to a denied subject;
    // that session alone is ended and the next one opens the view.
    for (anchor_id, anchor) in sessions {
        let principal = core_session_principal(&anchor.grant);
        let mut check_all = |index: &boreas_pki::v4_revoke_fence::FenceIndex,
                             log: &boreas_pki::v4_revocation_log::RevocationLog,
                             _head: &boreas_pki::v4_address_store::Head| {
            for (session_id, record) in sessions {
                let current = super::super::business_live::core_revocation_current(
                    index,
                    log,
                    &core_session_principal(&record.grant),
                    *session_id,
                    record.grant.access_epoch(),
                );
                record.freshness.publish(utc, current);
            }
            Ok(())
        };
        let opened = super::super::dynamic_runtime::DynamicAddressGate::with_address_gate(
            startup,
            utc,
            &principal,
            *anchor_id,
            anchor.grant.access_epoch(),
            &mut check_all,
        );
        if opened.is_ok() {
            return Ok(());
        }
        anchor.freshness.publish(utc, false);
    }
    Ok(())
}

fn core_session_principal(grant: &VerifiedAttachmentGrant) -> boreas_pki::v4_revoke_fence::Principal {
    boreas_pki::v4_revoke_fence::Principal::Device {
        id: grant.device_id(),
        generation: grant.identity_generation(),
    }
}

/// Scheduler wrapper used while the control plane is busy with one new
/// connection's handoff: each idle turn also refreshes live sessions, so a
/// slow handoff does not pause everyone else's forwarding.
struct HousekeepingDriver<'r, 's, C, F>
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
    inner: &'r mut Option<&'s mut dyn ReconciliationDriver>,
    startup: &'r super::super::revocation_runtime::CoreStartup<C, F>,
    sessions: &'r std::collections::HashMap<[u8; 16], CoreSessionRecord>,
    utc_floor: u64,
}

impl<C, F> ReconciliationDriver for HousekeepingDriver<'_, '_, C, F>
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
    fn drive_once(&mut self) -> Result<(), RunError> {
        refresh_core_freshness(self.startup, self.sessions, &mut self.utc_floor)?;
        drive_scheduler_turn(self.inner)
    }

    fn offer_peer_exchange(&mut self, exchange: VerifiedHelloExchange) -> Result<bool, RunError> {
        match self.inner.as_mut() {
            Some(inner) => inner.offer_peer_exchange(exchange),
            None => Err(RunError::RevocationStartup(
                super::super::revocation_runtime::StartupError::CorePeerMismatch,
            )),
        }
    }
}

/// One peer that finished TLS and HELLO on a worker.
struct CoreHandshake {
    exchange: VerifiedHelloExchange,
    class: V4Transport,
    entrance: PeerEntrance,
    /// Material verified for this Edge when it was admitted by record; `None`
    /// for the Edge named in the Core document and for Core peers.
    admitted: Option<Box<super::super::material::ProvisionedCore>>,
}

type HandshakeResult = Result<CoreHandshake, RunError>;

/// Peer-caused handshake failures. They drop that socket only; every other
/// failure is local and stops the Core, exactly like the single-session path.
fn handshake_failure_is_peer(error: &RunError) -> bool {
    match error {
        RunError::HttpComplete => true,
        RunError::Named(error) => peer_named_rejection(*error),
        RunError::Hello(_) => true,
        other => peer_ingress_rejection(other),
    }
}

/// Peer-caused ATTACH/handoff failures for one connection. The Core keeps
/// serving everyone else; local state, ledger and time failures stay fatal.
fn admission_failure_is_peer(error: &RunError) -> bool {
    matches!(
        error,
        RunError::Attach(_)
            | RunError::AttachProtocol
            | RunError::AttachTimeout
            | RunError::AttachExpiry
            | RunError::Business(_)
            | RunError::BusinessProtocol
            | RunError::Admission(_)
            | RunError::AdmissionInput
    ) || handshake_failure_is_peer(error)
}

/// Outer transport, named inner TLS and HELLO for one accepted socket.
#[allow(clippy::too_many_arguments)]
fn core_handshake_worker(
    plan: &super::super::plan::CorePlan<'_>,
    acceptor: &NamedCoreAcceptor,
    outer: &[Option<OpenSslOuterTlsAcceptor>],
    config: &Config,
    core: &CoreBody,
    provisioned: &super::super::material::ProvisionedCore,
    admissions: &Path,
    index: usize,
    tcp: TcpStream,
) -> HandshakeResult {
    let deadline = Instant::now()
        .checked_add(DIAL_BUDGET)
        .ok_or(RunError::Deadline)?;
    let watch = HandshakeWatch::arm(&tcp, deadline)?;
    let ingress = plan.ingress().get(index).ok_or(RunError::MultiListenerUnsupported)?;
    let (class, transport) = match ingress {
        CoreIngress::Direct { ingress, .. } => ingress
            .accept(tcp, deadline)
            .map(|transport| (V4Transport::Direct, transport))
            .map_err(RunError::Dial)?,
        CoreIngress::Wss { ingress, .. } => {
            let tls = outer
                .get(index)
                .and_then(Option::as_ref)
                .ok_or(RunError::HelloProfile)?;
            ingress
                .clone()
                .accept(tcp, tls, deadline)
                .map(|transport| (V4Transport::Wss, transport))
                .map_err(|error| {
                    if matches!(error, boreas_tunnel::v4_transport::V4TransportError::HttpComplete) {
                        RunError::HttpComplete
                    } else {
                        RunError::Dial(error)
                    }
                })?
        }
    };
    // Consulted only for a key that completed mTLS and that the Core document
    // does not name. The record is fully re-verified at this instant, and the
    // acceptor then binds it to the real handshake key.
    let now_us = trusted_now_us()?;
    let admitted = std::cell::RefCell::new(None);
    let lookup = |key: [u8; 32]| {
        let record = super::super::edge_admission::lookup(admissions, key)?;
        let material = record.provision(config, now_us).ok()?;
        let evidence = material.edge_hop_evidence().ok()?;
        *admitted.borrow_mut() = Some(material);
        Some(evidence)
    };
    let inner = acceptor
        .accept_with_admitted_edges(transport, now_us, &lookup)
        .map_err(RunError::Named)?;
    let admitted = admitted.into_inner();
    // HELLO has its own absolute budget; detach the socket watchdog first.
    drop(watch);
    let entrance = classify_peer_role(inner.peer().role());
    let exchange = core_hello(inner, config, core, provisioned, trusted_now_us()?, deadline)?;
    Ok(CoreHandshake { exchange, class, entrance, admitted })
}

/// One Core process-wide TUN carrying the Core VIP and, with a signed
/// RouteGrant, the overlay routes. Sessions never create their own device.
fn core_shared_network(
    config: &Config,
    provisioned: &super::super::material::ProvisionedCore,
    core_vip: std::net::Ipv4Addr,
) -> Result<LinuxNetGuard, RunError> {
    let tun = LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU);
    if config.business.route_grant.is_none() {
        return super::super::linux_net::install_overlay_vip_tun(core_vip, tun).map_err(RunError::LinuxNet);
    }
    let net_id = config.trust.network.octets();
    let now_us = trusted_now_us()?;
    let (pin, policy) = root_pin_and_policy_at(config, net_id, now_us)?;
    let mut material = Vec::with_capacity(48);
    material.extend_from_slice(config.instance.as_bytes());
    material.extend_from_slice(b"core-shared-tun");
    let digest = openssl::sha::sha256(&material);
    let mut instance_id = [0u8; 16];
    instance_id.copy_from_slice(&digest[..16]);
    let generation_id = random16()?;
    let core_id = provisioned.own_core().core_id();
    let plan = super::super::route_authority::build_verified_route_plan(
        &config.business,
        &config.routing,
        &policy,
        &pin,
        net_id,
        core_id,
        core_vip,
        instance_id,
        provisioned.initial_access().auth_epoch(),
        now_us,
    )
    .map_err(RunError::BusinessText)?;
    super::super::linux_net::apply_core_overlay_network(
        core_vip,
        &plan,
        net_id,
        instance_id,
        generation_id,
        policy.seq(),
        provisioned.initial_access().auth_epoch(),
        tun,
    )
    .map_err(RunError::LinuxNet)
}

/// Build the data-plane start record for one attached Edge.
#[allow(clippy::too_many_arguments)]
fn core_session_start(
    business: BusinessSession,
    outcome: &AttachedSession,
    config: &Config,
    provisioned: &super::super::material::ProvisionedCore,
    core_vip: std::net::Ipv4Addr,
    overlay: super::super::business_live::OverlayPrefix,
) -> Result<(Box<CoreSessionStart>, std::net::Ipv4Addr), RunError> {
    use super::super::business_live as bl;
    let policy = provisioned.policy();
    let seal = business.attachment_evidence().ok_or(RunError::Permit("unspecified"))?;
    let peer_identity = seal.peer().identity();
    let peer_spki = outcome.peer_spki_der.clone().ok_or(RunError::Permit("unspecified"))?;
    let business_address_ref = seal.address().address_ref.as_bytes();
    let edge_ip = seal
        .dynamic_permit()
        .map(|dp| std::net::Ipv4Addr::from(dp.address()))
        .or_else(|| outcome.permit.as_ref().map(|p| std::net::Ipv4Addr::from(p.address())))
        .ok_or(RunError::Permit("unspecified"))?;
    if edge_ip == core_vip || !overlay.contains(edge_ip) {
        return Err(RunError::Permit("edge-address-outside-overlay"));
    }
    let initial_expires_us = seal
        .dynamic_permit()
        .map(|dp| dp.validity().1)
        .or_else(|| seal.permit().map(|p| p.validity().1))
        .unwrap_or(outcome.trusted_until_us);
    let own = provisioned.own_core();
    let core_node_id = boreas_pki::node_id(own.core_id(), 1, boreas_pki::NodeRole::Core)
        .map_err(|_| RunError::Permit("unspecified"))?;
    let local_identity = boreas_tunnel::PeerIdentity::policy_bound(
        provisioned.operational_grant().verified().net_id(),
        core_node_id,
        own.identity_generation(),
        boreas_crypto::NodeRole::Core,
        policy,
    )
    .ok_or(RunError::Permit("unspecified"))?;
    let acl = bl::build_session_acl(
        core_vip,
        edge_ip,
        &config.business.allowed_udp_ports,
        &config.business.allowed_tcp_ports,
        true,
    )
    .map_err(RunError::BusinessText)?;
    let spec = bl::SessionLoopSpec {
        is_edge: false,
        is_dynamic: seal.dynamic_permit().is_some(),
        destination: edge_ip,
        local_src_ip: core_vip,
        remote_dst_ip: edge_ip,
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
        relay: Some(bl::RelayScope::CoreRelay { overlay }),
        mtu: MAX_LINUX_TUN_MTU,
    };
    let (halt, registration) = bl::register_business_revoke(
        outcome.grant.device_id(),
        outcome.grant.identity_generation(),
        outcome.grant.session_id().as_bytes(),
    );
    let start = CoreSessionStart {
        session_id: outcome.grant.session_id().as_bytes(),
        business,
        spec,
        authority: bl::LiveAuthorityOptions { halt, registration: Some(Box::new(registration)) },
        stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        freshness: bl::SharedFreshness::new(),
    };
    Ok((Box::new(start), edge_ip))
}

/// The data-plane thread: shared TUN router plus every live session pump.
/// Owns nothing `!Send` from the control plane: freshness, pool requests and
/// stop requests all cross through atomics and channels.
fn core_data_plane(
    tun: boreas_tunnel::v4_business_tun::LinuxTun,
    core_vip: std::net::Ipv4Addr,
    commands: mpsc::Receiver<DataPlaneCommand>,
    events: mpsc::Sender<DataPlaneEvent>,
    pool: super::super::business_live::PoolSender,
    waker: std::os::unix::net::UnixStream,
) {
    use super::super::business_live as bl;
    let tun_fd = tun.0.as_raw_fd();
    let mut router = bl::CoreRouter::new(tun, core_vip);
    let mut pumps: Vec<LivePump> = Vec::new();
    let mut waiter = bl::Waiter::default();
    loop {
        loop {
            match commands.try_recv() {
                Ok(DataPlaneCommand::Add(start)) => {
                    let start = *start;
                    let session_id = start.session_id;
                    let edge_ip = start.spec.remote_dst_ip;
                    let Some(view) = router.attach(edge_ip) else {
                        // Address already bound to a live session.
                        let _ = events.send(DataPlaneEvent::Ended { session_id });
                        continue;
                    };
                    match bl::SessionPump::new(
                        start.business,
                        view,
                        start.spec,
                        None,
                        None,
                        bl::Freshness::Shared(start.freshness),
                        Some(start.authority),
                        Some(start.stop),
                        Some(bl::PoolPort::new(pool.clone())),
                    ) {
                        Ok(pump) => {
                            let _ = events.send(DataPlaneEvent::Started { session_id, expiry: pump.expiry_cell() });
                            pumps.push(LivePump { session_id, pump, due: Instant::now(), slot: None });
                        }
                        Err(_) => {
                            router.detach(edge_ip);
                            let _ = events.send(DataPlaneEvent::Ended { session_id });
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }
        let mut progressed = match router.turn() {
            Ok(progressed) => progressed,
            Err(error) => {
                let _ = events.send(DataPlaneEvent::Fatal(format!("shared TUN failed: {error:?}")));
                return;
            }
        };
        // Step only sessions with something to do, so idle ones cost nothing
        // while another is busy.
        let now = Instant::now();
        let mut index = 0;
        while index < pumps.len() {
            let live = &mut pumps[index];
            let ready = live.slot.take().is_some_and(|slot| waiter.is_ready(slot));
            if !ready && now < live.due && !router.has_queued(live.pump.edge_ip()) {
                index += 1;
                continue;
            }
            match live.pump.step(None) {
                bl::Step::Alive(moved) => {
                    progressed |= moved;
                    live.due = if moved { now } else { now + bl::IDLE_WAIT };
                    index += 1;
                }
                bl::Step::Finished(_) => {
                    let live = pumps.swap_remove(index);
                    router.detach(live.pump.edge_ip());
                    progressed = true;
                    let _ = events.send(DataPlaneEvent::Ended { session_id: live.session_id });
                }
            }
        }
        match router.turn() {
            Ok(moved) => progressed |= moved,
            Err(error) => {
                let _ = events.send(DataPlaneEvent::Fatal(format!("shared TUN failed: {error:?}")));
                return;
            }
        }
        // One readiness check over the device, every session socket and the
        // control plane's waker; it only blocks after a turn without work.
        let now = Instant::now();
        let mut limit = if progressed { Duration::ZERO } else { bl::IDLE_WAIT };
        waiter.clear();
        waiter.add(tun_fd, false);
        waiter.add(waker.as_raw_fd(), false);
        for live in &mut pumps {
            let readiness = live.pump.readiness(now);
            let wait = bl::wait_limit(readiness, now, bl::IDLE_WAIT);
            live.due = live.due.min(now + wait);
            limit = limit.min(live.due.saturating_duration_since(now));
            live.slot = readiness.fd.map(|fd| waiter.add(fd, readiness.write));
        }
        waiter.wait(limit, progressed);
        let mut drained = [0u8; 64];
        while matches!((&waker).read(&mut drained), Ok(n) if n > 0) {}
    }
}

/// One session on the data-plane thread.
struct LivePump {
    session_id: [u8; 16],
    pump: super::super::business_live::SessionPump<'static>,
    /// Step no later than this even without an event.
    due: Instant,
    /// Socket slot in the last readiness check.
    slot: Option<usize>,
}

/// Multi-session Core run loop. Reached for a Core with BUSINESS enabled;
/// the business-disabled Core keeps the single-session refusal path.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_core_multi<C, F>(
    path: &Path,
    utc_floor: &mut u64,
    provider: Option<&StartupProvider<'_>>,
    startup: &super::super::revocation_runtime::CoreStartup<C, F>,
    dynamic_pool: Option<&DynamicPoolRuntime>,
    acceptor: &NamedCoreAcceptor,
    listeners: &[TcpListener],
    outer: &[Option<OpenSslOuterTlsAcceptor>],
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
    let loaded = load::load(path).map_err(RunError::Load)?;
    let config = loaded.config;
    gate(&config)?;
    // Same fail-closed startup gate as `run_path`, before any socket work.
    match provider.map(StartupProvider::check) {
        Some(Ok(true)) => {}
        Some(Ok(false)) => {
            return Err(RunError::RevocationFence(
                super::super::revocation_fence::FenceError::Unsynchronized,
            ));
        }
        Some(Err(error)) => {
            return Err(RunError::RevocationFence(
                super::super::revocation_fence::FenceError::Provider(error),
            ));
        }
        None => {
            return Err(RunError::RevocationFence(
                super::super::revocation_fence::FenceError::ProviderUnavailable,
            ));
        }
    }
    let now_us = observe_time(utc_floor)?;
    let material = super::super::material::Material::from_config(&config).map_err(RunError::Material)?;
    let provisioned = material.provision(now_us).map_err(RunError::Material)?;
    if provisioned.role() != config.role {
        return Err(RunError::RoleMismatch);
    }
    let super::super::material::ProvisionedMaterial::Core(provisioned) = provisioned else {
        return Err(RunError::RoleMismatch);
    };
    let Body::Core(core) = &config.body else {
        return Err(RunError::RoleMismatch);
    };
    let runtime_plan = RuntimePlan::new(&config).map_err(RunError::Plan)?;
    let plan = runtime_plan.as_core().ok_or(RunError::RoleMismatch)?;
    if listeners.is_empty() || listeners.len() > 2 || listeners.len() != plan.ingress().len() {
        return Err(RunError::MultiListenerUnsupported);
    }
    if outer.len() != listeners.len() {
        return Err(RunError::HelloProfile);
    }
    let root = StateRoot::derive(&config)?;
    root.ensure()?;
    let admissions = root.admitted_edges();
    let store = DurableStore::open(&root)?;

    let policy = provisioned.policy();
    let overlay = bl::overlay_from_policy(&policy).ok_or(RunError::Permit("overlay-prefix"))?;
    let core_vip = std::net::Ipv4Addr::from(
        boreas_pki::expected_vip(provisioned.own_core().core_id(), 1, boreas_pki::NodeRole::Core)
            .map_err(|_| RunError::Permit("unspecified"))?,
    );
    let mut network = core_shared_network(&config, &provisioned, core_vip)?;
    let queue = network
        .take_queue()
        .ok_or(RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;
    let tun = bl::linux_tun_from_queue(queue)
        .map_err(|_| RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute))?;

    let mut pool_handler = match (dynamic_pool, provisioned.dynamic_context()) {
        (Some(pool), Some(dynamic)) => Some(CoreBusinessPoolHandler {
            pool,
            startup,
            access: provisioned.initial_access().clone(),
            directory: dynamic.directory().clone(),
            identity: dynamic.identity().clone(),
        }),
        _ => None,
    };

    let (command_tx, command_rx) = mpsc::channel::<DataPlaneCommand>();
    let (event_tx, event_rx) = mpsc::channel::<DataPlaneEvent>();
    let (pool_tx, pool_rx) = mpsc::channel::<(bl::PoolRequest, mpsc::Sender<bl::PoolReply>)>();
    let (handshake_tx, handshake_rx) = mpsc::channel::<HandshakeResult>();
    // Wakes the data plane out of its readiness wait after a channel send. A
    // full pipe already means a wake-up is pending, so errors are ignored.
    let (wake_tx, wake_rx) = std::os::unix::net::UnixStream::pair().map_err(|_| RunError::StateIo)?;
    for end in [&wake_tx, &wake_rx] {
        end.set_nonblocking(true).map_err(|_| RunError::StateIo)?;
    }
    let wake = || _ = (&wake_tx).write(&[1]);

    let result = thread::scope(|scope| -> Result<String, RunError> {
        let data_plane = thread::Builder::new()
            .name("boreas-core-dataplane".into())
            .spawn_scoped(scope, move || core_data_plane(tun, core_vip, command_rx, event_tx, pool_tx, wake_rx))
            .map_err(|_| RunError::BusinessText("cannot start data plane".into()))?;

        let mut sessions: std::collections::HashMap<[u8; 16], CoreSessionRecord> = std::collections::HashMap::new();
        let mut expiries: std::collections::HashMap<[u8; 16], Arc<AtomicU64>> = std::collections::HashMap::new();
        let mut pending_handshakes = 0usize;
        let mut cursor = 0usize;
        let mut ever_served = false;
        let mut idle_since = Instant::now();
        let mut last_pool_tick = Instant::now();
        let mut last_freshness = Instant::now();
        let mut last_control = Instant::now();
        let outcome = 'run_core: loop {
            let mut progressed = false;

            // 1. Accept: every socket goes to its own bounded worker.
            while pending_handshakes < MAX_PENDING_HANDSHAKES {
                match accept_scan(listeners, cursor) {
                    Ok((index, tcp)) => {
                        cursor = index.saturating_add(1);
                        pending_handshakes += 1;
                        progressed = true;
                        let sender = handshake_tx.clone();
                        let (config, core, provisioned) = (&config, core, &provisioned);
                        let admissions = admissions.as_path();
                        let spawned = thread::Builder::new()
                            .name("boreas-core-handshake".into())
                            .spawn_scoped(scope, move || {
                                let result = core_handshake_worker(plan, acceptor, outer, config, core, provisioned, admissions, index, tcp);
                                let _ = sender.send(result);
                            });
                        if spawned.is_err() {
                            pending_handshakes -= 1;
                        }
                    }
                    Err(AcceptScan::Idle) => break,
                    Err(AcceptScan::Bind) => break 'run_core Err(RunError::Bind),
                }
            }

            // 2. Finished handshakes: ATTACH on this thread, then hand off.
            while let Ok(result) = handshake_rx.try_recv() {
                pending_handshakes = pending_handshakes.saturating_sub(1);
                progressed = true;
                let CoreHandshake { exchange, class, entrance, admitted } = match result {
                    Ok(done) => done,
                    Err(error) if handshake_failure_is_peer(&error) => continue,
                    Err(error) => break 'run_core Err(error),
                };
                match entrance {
                    PeerEntrance::Core => {
                        let adopted = match scheduler.as_mut() {
                            Some(scheduler) => match scheduler.offer_peer_exchange(exchange) {
                                Ok(adopted) => adopted,
                                Err(error) => break 'run_core Err(error),
                            },
                            None => false,
                        };
                        if !adopted {
                            break 'run_core Err(RunError::RevocationStartup(
                                super::super::revocation_runtime::StartupError::CorePeerMismatch,
                            ));
                        }
                        continue;
                    }
                    PeerEntrance::Unsupported => continue,
                    PeerEntrance::Edge => {}
                }
                // Same startup gate as the single-session path, per Edge.
                match provider.map(StartupProvider::check) {
                    Some(Ok(true)) => {}
                    Some(Ok(false)) => {
                        break 'run_core Err(RunError::RevocationFence(
                            super::super::revocation_fence::FenceError::Unsynchronized,
                        ));
                    }
                    Some(Err(error)) => {
                        break 'run_core Err(RunError::RevocationFence(
                            super::super::revocation_fence::FenceError::Provider(error),
                        ));
                    }
                    None => {
                        break 'run_core Err(RunError::RevocationFence(
                            super::super::revocation_fence::FenceError::ProviderUnavailable,
                        ));
                    }
                }
                let keepalive = match class {
                    V4Transport::Direct => plan.direct_ping_interval(),
                    V4Transport::Wss => plan.wss_ping_interval(),
                };
                let edge_material = admitted.as_deref().unwrap_or(&provisioned);
                let attached = (|| -> Result<(AttachedSession, Box<CoreSessionStart>, std::net::Ipv4Addr), RunError> {
                    let mut outcome = attach_core(
                        exchange,
                        &config,
                        core,
                        edge_material,
                        class,
                        keepalive,
                        &store,
                        utc_floor,
                        dynamic_pool,
                        Some(startup),
                    )?;
                    if !outcome._session.is_present() {
                        return Err(RunError::Permit("session-not-present"));
                    }
                    let install_now_us = observe_at_least(utc_floor, outcome.utc_floor)?;
                    time_before_expiry(install_now_us, outcome.trusted_until_us)?;
                    let _applied = apply_after_attach(&mut outcome, &config, install_now_us, &store)?;
                    let mut housekeeping = HousekeepingDriver {
                        inner: &mut *scheduler,
                        startup,
                        sessions: &sessions,
                        utc_floor: *utc_floor,
                    };
                    let mut housekeeping_slot: Option<&mut dyn ReconciliationDriver> = Some(&mut housekeeping);
                    let business = handoff_session(&mut outcome, utc_floor, install_now_us, &mut housekeeping_slot)?;
                    let (start, edge_ip) =
                        core_session_start(business, &outcome, &config, edge_material, core_vip, overlay)?;
                    Ok((outcome, start, edge_ip))
                })();
                match attached {
                    Ok((outcome, start, edge_ip)) => {
                        let session_id = start.session_id;
                        let utc = match observe_time(utc_floor) {
                            Ok(now) => now,
                            Err(error) => break 'run_core Err(error),
                        };
                        start.freshness.publish(utc, core_session_current(startup, &outcome.grant, utc));
                        let record = CoreSessionRecord {
                            dynamic: start.spec.is_dynamic,
                            grant: outcome.grant.clone(),
                            stop: start.stop.clone(),
                            freshness: start.freshness.clone(),
                            outcome,
                            edge_ip,
                            admitted,
                        };
                        if command_tx.send(DataPlaneCommand::Add(start)).is_err() {
                            break 'run_core Err(RunError::BusinessText("data plane stopped".into()));
                        }
                        wake();
                        sessions.insert(session_id, record);
                        ever_served = true;
                    }
                    Err(error) if admission_failure_is_peer(&error) => {}
                    Err(error) => break 'run_core Err(error),
                }
            }

            // 3. Pool requests from live sessions (Renew / Release / ...).
            while let Ok((request, reply)) = pool_rx.try_recv() {
                progressed = true;
                let now_us = match observe_time(utc_floor) {
                    Ok(now) => now,
                    Err(error) => break 'run_core Err(error),
                };
                // Each device signs its lease messages with its own identity, so
                // the pool must check them against that session's evidence.
                let evidence = sessions.get(&request.grant.session_id().as_bytes()).and_then(|record| {
                    let material = record.admitted.as_deref().unwrap_or(&provisioned);
                    Some((material.initial_access(), material.dynamic_context()?.identity()))
                });
                let answer = match pool_handler.as_mut().zip(evidence) {
                    Some((handler, (access, identity))) => {
                        handler.access = access.clone();
                        handler.identity = identity.clone();
                        let result = bl::CorePoolHandler::handle_address(handler, &request.grant, &request.msg, now_us);
                        let committed_expiry_us = bl::CorePoolHandler::committed_lease_expiry_us(handler, request.edge_ip);
                        bl::PoolReply { reply: result, committed_expiry_us }
                    }
                    None => bl::PoolReply { reply: Err("no dynamic ADDRESS owner for this session".into()), committed_expiry_us: None },
                };
                let _ = reply.send(answer);
                wake();
            }

            // 4. Data-plane lifecycle events.
            while let Ok(event) = event_rx.try_recv() {
                progressed = true;
                match event {
                    DataPlaneEvent::Started { session_id, expiry } => {
                        expiries.insert(session_id, expiry);
                    }
                    DataPlaneEvent::Ended { session_id } => {
                        expiries.remove(&session_id);
                        if let Some(mut record) = sessions.remove(&session_id)
                            && let Err(error) = record.outcome.retire()
                        {
                            break 'run_core Err(error);
                        }
                    }
                    DataPlaneEvent::Fatal(reason) => break 'run_core Err(RunError::BusinessText(reason)),
                }
            }

            // 5. Revocation/ownership freshness for every live session.
            if last_freshness.elapsed() >= FRESHNESS_INTERVAL {
                last_freshness = Instant::now();
                if let Err(error) = refresh_core_freshness(startup, &sessions, utc_floor) {
                    break 'run_core Err(error);
                }
            }

            // 6. Pool owner lifecycle: a lease that stopped being routable
            // stops its session, fail closed.
            if last_pool_tick.elapsed() >= POOL_CHECK_INTERVAL {
                last_pool_tick = Instant::now();
                if let Some(handler) = pool_handler.as_mut() {
                    let now_us = match observe_time(utc_floor) {
                        Ok(now) => now,
                        Err(error) => break 'run_core Err(error),
                    };
                    for record in sessions.values().filter(|record| record.dynamic) {
                        if bl::CorePoolHandler::is_quarantined_or_expired(handler, record.edge_ip, &record.grant, now_us)
                            .unwrap_or(true)
                        {
                            record.stop.store(true, Ordering::Release);
                        }
                    }
                }
            }

            if ever_served || !sessions.is_empty() || pending_handshakes > 0 {
                idle_since = Instant::now();
            } else if idle_since.elapsed() >= ACCEPT_BUDGET {
                // Same first-peer contract as the single-session listener.
                // Once it has served an Edge the Core keeps listening when
                // sessions end, so Edges can leave and rejoin at any time.
                break 'run_core Err(RunError::AcceptTimeout);
            }
            if !progressed {
                if let Err(error) = drive_scheduler_turn(scheduler) {
                    break 'run_core Err(error);
                }
                // Control-plane idle only; the data plane never waits on it.
                let quiet = pending_handshakes == 0 && last_control.elapsed() > Duration::from_secs(1);
                std::thread::sleep(Duration::from_millis(if quiet { 20 } else { 2 }));
            } else {
                last_control = Instant::now();
            }
        };
        drop(command_tx);
        wake();
        let _ = data_plane.join();
        for (_, mut record) in sessions.drain() {
            let _ = record.outcome.retire();
        }
        outcome
    });
    use boreas_tunnel::v4_link_owner::static_recovery::GenerationResources;
    let cleanup = network.shutdown_verified().map_err(|_| RunError::NetworkCleanup);
    let summary = result?;
    cleanup?;
    Ok(summary)
}
