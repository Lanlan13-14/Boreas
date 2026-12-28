// Included inside `mod native` in `run.rs` (shares `native` scope and imports).
//
// Multi-session Core runtime (Next §4.5, §9.1, §18).
//
// Thread model:
//
// * main thread — the control plane. It owns everything that is `!Send` or
//   must stay strictly serialized: the dynamic ADDRESS pool, revocation state
//   and the reconciliation scheduler. It never waits for one peer.
// * connection workers — one per connection in progress (bounded). TLS/WSS and
//   HELLO first, then, once the main thread has cleared the device, ATTACH,
//   pre-handoff ADDRESS and handoff. Pool operations go back to the main
//   thread. A slow or hostile peer stalls only its own worker.
// * data-plane threads — each owns one queue of the single shared TUN and the
//   sessions assigned to it, and routes packets between the Core host stack
//   and the sessions, including Edge <-> Edge across threads.
//
// Nothing here relaxes an authorization rule: each session keeps its own
// `LivePacketAuthority`, revocation halt flag, lease expiry and freshness
// probe exactly as in the single-session runtime.

thread_local! {
    static CORE_LOCAL_STATE_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn set_core_local_state_dir(p: &Path) {
    CORE_LOCAL_STATE_DIR.with(|cell| *cell.borrow_mut() = Some(p.to_path_buf()));
}

fn core_local_state_dir() -> Option<PathBuf> {
    CORE_LOCAL_STATE_DIR.with(|cell| cell.borrow().clone())
}

/// Concurrent unauthenticated handshakes; further sockets wait in the kernel
/// accept queue until a worker finishes.
const MAX_PENDING_HANDSHAKES: usize = 16;
/// Authenticated devices attaching at the same time, waiting ones included.
const MAX_PENDING_ATTACHES: usize = 64;
/// How long a device waits for its own previous session to be torn down.
const SUPERSEDE_BUDGET: Duration = Duration::from_secs(5);
/// How long an attachment waits for the pool owner's answer.
const POOL_ANSWER_BUDGET: Duration = Duration::from_secs(15);
/// Data-plane threads; more would only add wake-ups on common hosts.
const MAX_DATA_PLANE_THREADS: usize = 8;
/// Longest control-plane wait without an event, and with a Core-to-Core
/// scheduler to drive.
const CONTROL_IDLE: Duration = Duration::from_millis(100);
const SCHEDULER_IDLE: Duration = Duration::from_millis(20);
/// Repeated refusals of one kind are reported at most this often.
const REFUSAL_REPORT_INTERVAL: Duration = Duration::from_secs(10);
/// Cadence of the pool owner's own look at each live lease. The data plane
/// already stops at the committed expiry by itself, and releases and
/// revocations arrive on their own paths; this is the independent backstop.
const POOL_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Cadence of the control plane's per-session revocation/ownership check;
/// well inside `SHARED_FRESHNESS_WINDOW_US`.
const FRESHNESS_INTERVAL: Duration = Duration::from_millis(100);

/// Set by the first SIGTERM or SIGINT; see [`StopSignals`].
static STOP_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Lets a Core finish the durable commit it is in before it stops.
///
/// State stores refuse a half-written commit on the next start, on purpose, so
/// an ordinary service stop must never interrupt one. The handler only records
/// the request; a second signal has its default effect and ends the process at
/// once. Dropping this restores the previous handlers.
struct StopSignals {
    previous: [(libc::c_int, libc::sighandler_t); 2],
}

impl StopSignals {
    fn install() -> Self {
        extern "C" fn request(signal: libc::c_int) {
            STOP_REQUESTED.store(true, Ordering::Release);
            // SAFETY: `signal` is async-signal-safe and restores the default
            // disposition of the signal being handled.
            unsafe { libc::signal(signal, libc::SIG_DFL) };
        }
        STOP_REQUESTED.store(false, Ordering::Release);
        let previous = [libc::SIGTERM, libc::SIGINT].map(|signal| {
            // SAFETY: the handler is async-signal-safe (one atomic store and
            // `signal`) and stays valid for the whole program.
            (signal, unsafe { libc::signal(signal, request as *const () as libc::sighandler_t) })
        });
        Self { previous }
    }

    fn requested() -> bool {
        STOP_REQUESTED.load(Ordering::Acquire)
    }
}

impl Drop for StopSignals {
    fn drop(&mut self) {
        for (signal, handler) in self.previous {
            if handler != libc::SIG_ERR {
                // SAFETY: reinstalls a disposition this process had before.
                unsafe { libc::signal(signal, handler) };
            }
        }
    }
}

/// Final summary of a Core that was asked to stop.
const CORE_STOPPED: &str = "core-stopped";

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
    /// The session ended (peer close, lease end, revocation or error); only
    /// that session is retired.
    Ended { session_id: [u8; 16] },
    Fatal(String),
}

/// Control-plane record of one live Edge session.
struct CoreSessionRecord {
    /// Index of the data-plane thread that owns the session.
    thread: usize,
    edge_ip: std::net::Ipv4Addr,
    grant: VerifiedAttachmentGrant,
    dynamic: bool,
    stop: super::super::business_live::StopFlag,
    freshness: Arc<super::super::business_live::SharedFreshness>,
    /// This Edge's own evidence; see [`CoreHandshake::admitted`].
    admitted: Option<Arc<super::super::material::ProvisionedCore>>,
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
    let utc = observe_time(utc_floor)?;
    // Local operator revocation list: halt matching online sessions on each freshness tick.
    if let Some(state_dir) = core_local_state_dir() {
        for record in sessions.values() {
            let device_id = record.grant.device_id() as u64;
            let generation = record.grant.identity_generation();
            if crate::next_p2::local_ban_list::is_banned(&state_dir, device_id, generation) {
                record.freshness.publish(utc, false);
            }
        }
    }
    if sessions.is_empty() {
        return Ok(());
    }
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

/// One peer that finished TLS and HELLO on a worker.
struct CoreHandshake {
    connection: ConnectionId,
    exchange: VerifiedHelloExchange,
    class: V4Transport,
    entrance: PeerEntrance,
    /// Material verified for this Edge when it was admitted by record; `None`
    /// for the Edge named in the Core document and for Core peers.
    admitted: Option<Arc<super::super::material::ProvisionedCore>>,
}

/// Names one accepted socket while a worker is still busy with it.
type ConnectionId = u64;
type HandshakeResult = (ConnectionId, Result<CoreHandshake, RunError>);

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

/// Reports why connections are refused, without peer data and rate limited:
/// an operator can tell a revoked or expired device from a network problem.
#[derive(Default)]
struct RefusalLog {
    last: std::collections::HashMap<(&'static str, &'static str), Instant>,
}

impl RefusalLog {
    fn report(&mut self, stage: &'static str, error: &RunError) {
        let now = Instant::now();
        let last = self.last.entry((stage, error.code())).or_insert(now);
        if *last == now || now.duration_since(*last) >= REFUSAL_REPORT_INTERVAL {
            *last = now;
            eprintln!("boreas: connection refused at {stage}: {}", error.code());
        }
    }
}

/// Pool operations of one attachment, carried out by the main thread.
type AttachPoolMessage = (AttachAddressRequest, mpsc::Sender<Result<Option<Vec<u8>>, RunError>>);

struct RemoteAddressDispatch {
    tx: mpsc::Sender<AttachPoolMessage>,
    owner: Arc<super::super::business_live::Wake>,
}

impl AddressDispatch for RemoteAddressDispatch {
    fn dispatch(&mut self, request: AttachAddressRequest) -> Result<Option<Vec<u8>>, RunError> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send((request, reply_tx))
            .map_err(|_| RunError::DynamicAddressLiveOwnerMissing)?;
        self.owner.notify();
        reply_rx
            .recv_timeout(POOL_ANSWER_BUDGET)
            .map_err(|_| RunError::DynamicAddressLiveOwnerMissing)?
    }
}

/// Identity a device proved in TLS: `(device id, identity generation)`.
type DeviceKey = (u16, u64);

/// A device whose attachment is complete and sealed.
struct ReadyEdge {
    start: Box<CoreSessionStart>,
    edge_ip: std::net::Ipv4Addr,
    grant: VerifiedAttachmentGrant,
    admitted: Option<Arc<super::super::material::ProvisionedCore>>,
}

/// Facts shared by every attachment of this Core.
#[derive(Clone, Copy)]
struct AttachScope<'a> {
    config: &'a Config,
    named: &'a super::super::material::ProvisionedCore,
    store: &'a DurableStore,
    core_vip: std::net::Ipv4Addr,
    overlay: super::super::business_live::OverlayPrefix,
}

/// ATTACH, pre-handoff ADDRESS and handoff of one cleared device.
fn core_attach_worker(
    scope: AttachScope<'_>,
    handshake: CoreHandshake,
    keepalive: WsKeepaliveInterval,
    mut dispatch: Option<RemoteAddressDispatch>,
) -> Result<ReadyEdge, RunError> {
    let CoreHandshake { exchange, class, admitted, .. } = handshake;
    let material = admitted.as_deref().unwrap_or(scope.named);
    let mut utc_floor = trusted_now_us()?;
    let mut outcome = attach_core_with(
        exchange,
        scope.config,
        material,
        class,
        keepalive,
        scope.store,
        &mut utc_floor,
        dispatch.as_mut().map(|dispatch| dispatch as &mut dyn AddressDispatch),
        StaticAddressState::Released,
    )?;
    if !outcome._session.is_present() {
        return Err(RunError::Permit("session-not-present"));
    }
    let now_us = observe_at_least(&mut utc_floor, outcome.utc_floor)?;
    time_before_expiry(now_us, outcome.trusted_until_us)?;
    let _applied = apply_after_attach(&mut outcome, scope.config, now_us, scope.store)?;
    let business = handoff_session(&mut outcome, &mut utc_floor, now_us, &mut None)?;
    let (start, edge_ip) =
        core_session_start(business, &outcome, scope.config, material, scope.core_vip, scope.overlay)?;
    let grant = outcome.grant.clone();
    outcome.retire()?;
    Ok(ReadyEdge { start, edge_ip, grant, admitted })
}

/// What the main thread decided about one authenticated device.
enum Clearance {
    Attach,
    /// Its own earlier attachment or session is still being torn down.
    Wait,
    Refuse,
}

/// Decide whether `device` may attach now. Two rules keep one address with one
/// holder: a device attaches once at a time, and a static address whose
/// previous session is still live is released first. Only the same device can
/// supersede a session; an address held by another one is refused.
fn clear_device(
    device: DeviceKey,
    static_address: Option<std::net::Ipv4Addr>,
    attaching: &std::collections::HashSet<DeviceKey>,
    sessions: &std::collections::HashMap<[u8; 16], CoreSessionRecord>,
    wake: impl Fn(usize),
) -> Clearance {
    if attaching.contains(&device) {
        return Clearance::Wait;
    }
    let holder = static_address
        .and_then(|address| sessions.values().find(|record| record.edge_ip == address));
    match holder {
        None => Clearance::Attach,
        Some(record) if (record.grant.device_id(), record.grant.identity_generation()) == device => {
            record.stop.store(true, Ordering::Release);
            wake(record.thread);
            Clearance::Wait
        }
        Some(_) => Clearance::Refuse,
    }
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
    connection: ConnectionId,
    tcp: TcpStream,
) -> Result<CoreHandshake, RunError> {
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
    // Online invitation multiplexing over WSS (after outer TLS + WebSocket upgrade):
    // Clients on wss:// links run PskStream inside the WebSocket byte stream; the first
    // application byte is 0x42 ('B'). Normal tunnel clients start inner TLS with 0x16.
    let transport = if class == V4Transport::Wss {
        let keepalive = transport.keepalive();
        let mut raw = transport.into_stream();
        let mut first = [0u8; 1];
        let mut read_n = 0usize;
        let deadline_read = Instant::now() + std::time::Duration::from_secs(3);
        while Instant::now() < deadline_read {
            match raw.read(&mut first) {
                Ok(1) => { read_n = 1; break; }
                Ok(0) => break,
                Ok(_) => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::Interrupted => {
                    std::thread::sleep(std::time::Duration::from_millis(30));
                }
                Err(_) => break,
            }
        }
        let adapter = crate::next_p2::online_invite_runtime::DuplexStreamAdapter {
            inner: raw,
            prefix: if read_n == 1 { first.to_vec() } else { Vec::new() },
            prefix_pos: 0,
        };
        if read_n == 1 && first[0] == crate::next_p2::psk_transport::PSK_MAGIC_BYTE {
            let io = crate::next_p2::online_invite_runtime::InviteIo(Box::new(adapter));
            let invite_root = StateRoot::derive(config).map(|r| r.path).unwrap_or_default();
            let _ = crate::next_p2::online_invite_runtime::serve_invitation_io(io, &invite_root);
            return Err(RunError::HttpComplete);
        }
        let boxed: Box<dyn boreas_tunnel::stream::Duplex> = Box::new(adapter);
        boreas_tunnel::v4_transport::TransportSession::wrap_stream(boxed, class, keepalive)
    } else {
        transport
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
        *admitted.borrow_mut() = Some(Arc::from(material));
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
    Ok(CoreHandshake { connection, exchange, class, entrance, admitted })
}

/// One Core process-wide TUN carrying the Core VIP and the overlay route, which
/// a signed RouteGrant or else the root-signed network policy authorizes. Sessions never create their own device.
fn core_shared_network(
    config: &Config,
    provisioned: &super::super::material::ProvisionedCore,
    core_vip: std::net::Ipv4Addr,
) -> Result<LinuxNetGuard, RunError> {
    let mut tun = LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU);
    tun.multi_queue = true;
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

/// Everything one data-plane thread is started with.
struct DataPlaneSetup {
    tun: boreas_tunnel::v4_business_tun::LinuxTun,
    core_vip: std::net::Ipv4Addr,
    commands: mpsc::Receiver<DataPlaneCommand>,
    events: mpsc::Sender<DataPlaneEvent>,
    pool: super::super::business_live::PoolSender,
    table: Arc<super::super::business_live::RouteTable>,
    waker: super::super::business_live::WakeReceiver,
    /// The sending side of `waker`, for other threads.
    wake: Arc<super::super::business_live::Wake>,
    control: Arc<super::super::business_live::Wake>,
}

/// One data-plane thread: its TUN queue, router and the sessions it owns.
/// Owns nothing `!Send` from the control plane: freshness, pool requests and
/// stop requests all cross through atomics and channels.
fn core_data_plane(setup: DataPlaneSetup) {
    let DataPlaneSetup { tun, core_vip, commands, events, pool, table, waker, wake, control } = setup;
    use super::super::business_live as bl;
    let tun_fd = tun.0.as_raw_fd();
    let mut router = bl::CoreRouter::new(tun, core_vip, table, wake);
    let mut pumps: Vec<LivePump> = Vec::new();
    let mut waiter = bl::Waiter::default();
    let report = |event| {
        let _ = events.send(event);
        control.notify();
    };
    loop {
        loop {
            match commands.try_recv() {
                Ok(DataPlaneCommand::Add(start)) => {
                    let start = *start;
                    let session_id = start.session_id;
                    let edge_ip = start.spec.remote_dst_ip;
                    let Some(view) = router.attach(edge_ip) else {
                        // Address already bound to a live session.
                        report(DataPlaneEvent::Ended { session_id });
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
                        Some(bl::PoolPort::new(pool.clone(), control.clone())),
                    ) {
                        Ok(pump) => {
                            pumps.push(LivePump { session_id, pump, due: Instant::now(), slot: None });
                        }
                        Err(_) => {
                            router.detach(edge_ip);
                            report(DataPlaneEvent::Ended { session_id });
                        }
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }
        // Busy-drain pipeline: run up to 8 router+session passes per poll wakeup so
        // relayed traffic (session A -> router -> session B) completes inside one
        // scheduling quantum without rebuilding the pollfd set on every 16 KiB chunk.
        let mut progressed = false;
        for _pass in 0..8 {
            match router.turn() {
                Ok(moved) => progressed |= moved,
                Err(error) => {
                    report(DataPlaneEvent::Fatal(format!("shared TUN failed: {error:?}")));
                    return;
                }
            }
            let mut pass_moved = false;
            let now = Instant::now();
            let mut index = 0;
            while index < pumps.len() {
                let live = &mut pumps[index];
                let ready = live.slot.take().is_some_and(|slot| waiter.is_ready(slot));
                if _pass > 0 && !ready && !router.has_queued(live.pump.edge_ip()) {
                    index += 1;
                    continue;
                }
                if _pass == 0 && !ready && now < live.due && !router.has_queued(live.pump.edge_ip()) {
                    index += 1;
                    continue;
                }
                match live.pump.step(None) {
                    bl::Step::Alive(moved) => {
                        pass_moved |= moved;
                        live.due = if moved { Instant::now() } else { Instant::now() + bl::IDLE_WAIT };
                        index += 1;
                    }
                    bl::Step::Finished(_) => {
                        let live = pumps.swap_remove(index);
                        router.detach(live.pump.edge_ip());
                        pass_moved = true;
                        report(DataPlaneEvent::Ended { session_id: live.session_id });
                    }
                }
            }
            match router.turn() {
                Ok(moved) => { pass_moved |= moved; progressed |= moved; }
                Err(error) => {
                    report(DataPlaneEvent::Fatal(format!("shared TUN failed: {error:?}")));
                    return;
                }
            }
            if !pass_moved {
                break;
            }
        }
        // One readiness check over the device, every session socket and the
        // control plane's waker; it only blocks after a turn without work.
        let now = Instant::now();
        let mut limit = if progressed { Duration::ZERO } else { bl::IDLE_WAIT };
        waiter.clear();
        waiter.add(tun_fd, false);
        waiter.add(waker.fd(), false);
        for live in &mut pumps {
            let readiness = live.pump.readiness(now);
            let wait = bl::wait_limit(readiness, now, bl::IDLE_WAIT);
            live.due = live.due.min(now + wait);
            limit = limit.min(live.due.saturating_duration_since(now));
            live.slot = readiness.fd.map(|fd| waiter.add(fd, readiness.write));
        }
        // Another thread may have queued packets or a command for this one
        // since the turn above; then the wait must not block.
        let blocking = !limit.is_zero();
        if blocking && !waker.may_sleep() {
            limit = Duration::ZERO;
        }
        waiter.wait(limit, progressed);
        if blocking {
            waker.awake();
        }
    }
}

/// The control plane's handle on one data-plane thread.
struct DataPlaneThread {
    commands: mpsc::Sender<DataPlaneCommand>,
    wake: Arc<super::super::business_live::Wake>,
    sessions: usize,
}

/// One session on its data-plane thread.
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
    let config = load::load(path).map_err(RunError::Load)?.into_runtime();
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
    set_core_local_state_dir(&root.path);
    let admissions = root.admitted_edges();
    let store = DurableStore::open(&root)?;

    let policy = provisioned.policy();
    let overlay = bl::overlay_from_policy(&policy).ok_or(RunError::Permit("overlay-prefix"))?;
    let core_vip = std::net::Ipv4Addr::from(
        boreas_pki::expected_vip(provisioned.own_core().core_id(), 1, boreas_pki::NodeRole::Core)
            .map_err(|_| RunError::Permit("unspecified"))?,
    );
    let mut network = core_shared_network(&config, &provisioned, core_vip)?;
    let threads = thread::available_parallelism().map_or(1, usize::from).min(MAX_DATA_PLANE_THREADS);
    let prerequisite = |_| RunError::BusinessPrerequisite(BusinessPrerequisite::TunAndRoute);
    let first = network.take_queue().ok_or(()).map_err(prerequisite)?;
    let mut tuns = vec![bl::linux_tun_from_queue(first).map_err(|_| prerequisite(()))?];
    while tuns.len() < threads {
        let queue = network.device().attach_queue().map_err(|_| prerequisite(()))?;
        tuns.push(bl::linux_tun_from_queue(queue).map_err(|_| prerequisite(()))?);
    }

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

    let (event_tx, event_rx) = mpsc::channel::<DataPlaneEvent>();
    let (pool_tx, pool_rx) = mpsc::channel::<(bl::PoolRequest, mpsc::Sender<bl::PoolReply>)>();
    let (attach_pool_tx, attach_pool_rx) = mpsc::channel::<AttachPoolMessage>();
    let (handshake_tx, handshake_rx) = mpsc::channel::<HandshakeResult>();
    let (ready_tx, ready_rx) = mpsc::channel::<(ConnectionId, DeviceKey, Result<ReadyEdge, RunError>)>();
    let (control, control_rx) = bl::Wake::pair().map_err(|_| RunError::StateIo)?;
    let table = Arc::new(bl::RouteTable::default());
    let attach_scope = AttachScope {
        config: &config,
        named: &provisioned,
        store: &store,
        core_vip,
        overlay,
    };

    let _stop_signals = StopSignals::install();
    let result = thread::scope(|scope| -> Result<String, RunError> {
        // Sockets workers are busy with, so that stopping need not wait for
        // their peers. An entry leaves when its worker is done: a duplicate
        // descriptor would otherwise keep a finished connection open.
        let mut connections: std::collections::HashMap<ConnectionId, TcpStream> = std::collections::HashMap::new();
        let mut next_connection: ConnectionId = 0;
        let mut data_plane: Vec<DataPlaneThread> = Vec::with_capacity(tuns.len());
        for (index, tun) in tuns.into_iter().enumerate() {
            let (commands, command_rx) = mpsc::channel::<DataPlaneCommand>();
            let (wake, wake_rx) = bl::Wake::pair().map_err(|_| RunError::StateIo)?;
            let setup = DataPlaneSetup {
                tun,
                core_vip,
                commands: command_rx,
                events: event_tx.clone(),
                pool: pool_tx.clone(),
                table: table.clone(),
                waker: wake_rx,
                wake: wake.clone(),
                control: control.clone(),
            };
            thread::Builder::new()
                .name(format!("boreas-core-data{index}"))
                .spawn_scoped(scope, move || {
                    core_data_plane(setup);
                })
                .map_err(|_| RunError::BusinessText("cannot start data plane".into()))?;
            data_plane.push(DataPlaneThread { commands, wake, sessions: 0 });
        }

        let mut sessions: std::collections::HashMap<[u8; 16], CoreSessionRecord> = std::collections::HashMap::new();
        let mut pending_handshakes = 0usize;
        let mut attaching: std::collections::HashSet<DeviceKey> = std::collections::HashSet::new();
        let mut waiting: Vec<(CoreHandshake, Instant)> = Vec::new();
        let mut refusals = RefusalLog::default();
        let mut waiter = bl::Waiter::default();
        let mut cursor = 0usize;
        let mut ever_served = false;
        let mut idle_since = Instant::now();
        let mut last_pool_tick = Instant::now();
        let mut last_freshness = Instant::now();
        let outcome = 'run_core: loop {
            let mut progressed = false;
            if StopSignals::requested() {
                break 'run_core Ok(CORE_STOPPED.to_owned());
            }

            // 1. Accept: every socket goes to its own bounded worker.
            while pending_handshakes < MAX_PENDING_HANDSHAKES {
                match accept_scan(listeners, cursor) {
                    Ok((index, tcp)) => {
                        cursor = index.saturating_add(1);
                        let Ok(socket) = tcp.try_clone() else {
                            continue;
                        };
                        let connection = next_connection;
                        next_connection += 1;
                        connections.insert(connection, socket);
                        pending_handshakes += 1;
                        progressed = true;
                        let sender = handshake_tx.clone();
                        let (config, core, provisioned) = (&config, core, &provisioned);
                        let admissions = admissions.as_path();
                        let control = control.clone();
                        let invite_state = root.path.clone();
                        let spawned = thread::Builder::new()
                            .name("boreas-core-handshake".into())
                            .spawn_scoped(scope, move || {
                                // Online invitation multiplexing on the SAME listener:
                                // TLS ClientHello starts with 0x16, invitation PSK starts with 0x42.
                                if plan.ingress().get(index).is_some_and(|i| matches!(i, CoreIngress::Direct { .. }))
                                    && let Ok(first) = crate::next_p2::psk_transport::tcp_first_byte_peek(&tcp)
                                    && first == crate::next_p2::psk_transport::PSK_MAGIC_BYTE
                                {
                                    let _ = crate::next_p2::online_invite_runtime::serve_invitation_socket(tcp, &invite_state);
                                    let _ = sender.send((connection, Err(RunError::HttpComplete)));
                                    control.notify();
                                    return;
                                }
                                let result = core_handshake_worker(plan, acceptor, outer, config, core, provisioned, admissions, index, connection, tcp);
                                let _ = sender.send((connection, result));
                                control.notify();
                            });
                        if spawned.is_err() {
                            connections.remove(&connection);
                            pending_handshakes -= 1;
                        }
                    }
                    Err(AcceptScan::Idle) => break,
                    Err(AcceptScan::Bind) => break 'run_core Err(RunError::Bind),
                }
            }

            // 2. Finished handshakes: adopt Core peers, queue Edges.
            while let Ok((connection, result)) = handshake_rx.try_recv() {
                pending_handshakes = pending_handshakes.saturating_sub(1);
                progressed = true;
                if !matches!(&result, Ok(done) if done.entrance == PeerEntrance::Edge) {
                    connections.remove(&connection);
                }
                let handshake = match result {
                    Ok(done) => done,
                    Err(error) if handshake_failure_is_peer(&error) => {
                        refusals.report("handshake", &error);
                        continue;
                    }
                    Err(error) => break 'run_core Err(error),
                };
                match handshake.entrance {
                    PeerEntrance::Core => {
                        let adopted = match scheduler.as_mut() {
                            Some(scheduler) => match scheduler.offer_peer_exchange(handshake.exchange) {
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
                    }
                    PeerEntrance::Unsupported => {}
                    PeerEntrance::Edge if attaching.len() + waiting.len() < MAX_PENDING_ATTACHES => {
                        waiting.push((handshake, Instant::now()));
                    }
                    PeerEntrance::Edge => _ = connections.remove(&connection),
                }
            }

            // 3. Start every attachment whose device and address are free.
            for (handshake, since) in std::mem::take(&mut waiting) {
                let peer = handshake.exchange.peer().identity();
                let device = (peer.node_id, peer.identity_generation);
                let material = handshake.admitted.as_deref().unwrap_or(&provisioned);
                let address = material
                    .static_assignment()
                    .map(|assignment| std::net::Ipv4Addr::from(assignment.address().octets()));
                if crate::next_p2::local_ban_list::is_banned(&root.path, device.0 as u64, peer.identity_generation) {
                    let _ = connections.remove(&handshake.connection);
                    continue;
                }
                match clear_device(device, address, &attaching, &sessions, |thread| data_plane[thread].wake.notify()) {
                    Clearance::Attach => {}
                    Clearance::Wait if since.elapsed() < SUPERSEDE_BUDGET => {
                        waiting.push((handshake, since));
                        continue;
                    }
                    Clearance::Wait | Clearance::Refuse => {
                        connections.remove(&handshake.connection);
                        refusals.report("attach", &RunError::Ledger(boreas_pki::v4_static::Error::AddressHeld));
                        continue;
                    }
                }
                progressed = true;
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
                let keepalive = match handshake.class {
                    V4Transport::Direct => plan.direct_ping_interval(),
                    V4Transport::Wss => plan.wss_ping_interval(),
                };
                let dispatch = dynamic_pool.map(|_| RemoteAddressDispatch {
                    tx: attach_pool_tx.clone(),
                    owner: control.clone(),
                });
                let (sender, control) = (ready_tx.clone(), control.clone());
                let connection = handshake.connection;
                let spawned = thread::Builder::new()
                    .name("boreas-core-attach".into())
                    .spawn_scoped(scope, move || {
                        let result = core_attach_worker(attach_scope, handshake, keepalive, dispatch);
                        let _ = sender.send((connection, device, result));
                        control.notify();
                    });
                if spawned.is_ok() {
                    attaching.insert(device);
                } else {
                    connections.remove(&connection);
                }
            }

            // 4. Pool operations of attachments in progress.
            while let Ok((request, reply)) = attach_pool_rx.try_recv() {
                progressed = true;
                let answer = match dynamic_pool {
                    Some(pool) => DirectAddressDispatch { pool, startup }.dispatch(request),
                    None => Err(RunError::DynamicAddressLiveOwnerMissing),
                };
                let _ = reply.send(answer);
            }

            // 5. Sealed attachments become live sessions. Whatever went wrong
            // for one device ends that connection only: the Core's own health
            // is checked by the steps below, never inferred from a peer.
            while let Ok((connection, device, result)) = ready_rx.try_recv() {
                progressed = true;
                connections.remove(&connection);
                attaching.remove(&device);
                let ReadyEdge { start, edge_ip, grant, admitted } = match result {
                    Ok(ready) => ready,
                    Err(error) => {
                        refusals.report("attach", &error);
                        continue;
                    }
                };
                let utc = match observe_time(utc_floor) {
                    Ok(now) => now,
                    Err(error) => break 'run_core Err(error),
                };
                start.freshness.publish(utc, core_session_current(startup, &grant, utc));
                let thread = (0..data_plane.len())
                    .min_by_key(|index| data_plane[*index].sessions)
                    .unwrap_or(0);
                let session_id = start.session_id;
                let record = CoreSessionRecord {
                    thread,
                    dynamic: start.spec.is_dynamic,
                    grant,
                    stop: start.stop.clone(),
                    freshness: start.freshness.clone(),
                    edge_ip,
                    admitted,
                };
                let target = &mut data_plane[thread];
                if target.commands.send(DataPlaneCommand::Add(start)).is_err() {
                    break 'run_core Err(RunError::BusinessText("data plane stopped".into()));
                }
                target.sessions += 1;
                target.wake.notify();
                sessions.insert(session_id, record);
                ever_served = true;
            }

            // 6. Pool requests from live sessions (Renew / Release / ...).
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
                if let Some(record) = sessions.get(&request.grant.session_id().as_bytes()) {
                    data_plane[record.thread].wake.notify();
                }
            }

            // 7. Data-plane lifecycle events.
            while let Ok(event) = event_rx.try_recv() {
                progressed = true;
                match event {
                    DataPlaneEvent::Ended { session_id } => {
                        if let Some(record) = sessions.remove(&session_id) {
                            let thread = &mut data_plane[record.thread];
                            thread.sessions = thread.sessions.saturating_sub(1);
                        }
                    }
                    DataPlaneEvent::Fatal(reason) => break 'run_core Err(RunError::BusinessText(reason)),
                }
            }

            // 8. Revocation/ownership freshness for every live session.
            if last_freshness.elapsed() >= FRESHNESS_INTERVAL {
                last_freshness = Instant::now();
                if let Err(error) = refresh_core_freshness(startup, &sessions, utc_floor) {
                    break 'run_core Err(error);
                }
            }

            // 9. Pool owner lifecycle: a lease that stopped being routable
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

            if ever_served || pending_handshakes + attaching.len() + waiting.len() > 0 {
                idle_since = Instant::now();
            } else if idle_since.elapsed() >= ACCEPT_BUDGET {
                // Same first-peer contract as the single-session listener.
                // Once it has served an Edge the Core keeps listening when
                // sessions end, so Edges can leave and rejoin at any time.
                break 'run_core Err(RunError::AcceptTimeout);
            }
            if progressed {
                continue;
            }
            if let Err(error) = drive_scheduler_turn(scheduler) {
                break 'run_core Err(error);
            }
            // Wait for a connection or for any worker's notification.
            waiter.clear();
            waiter.add(control_rx.fd(), false);
            if pending_handshakes < MAX_PENDING_HANDSHAKES {
                for listener in listeners {
                    waiter.add(listener.as_raw_fd(), false);
                }
            }
            let mut limit = if scheduler.is_some() { SCHEDULER_IDLE } else { CONTROL_IDLE };
            if !sessions.is_empty() {
                limit = limit.min(FRESHNESS_INTERVAL.saturating_sub(last_freshness.elapsed()));
            }
            if !control_rx.may_sleep() {
                continue;
            }
            waiter.wait(limit, true);
            control_rx.awake();
        };
        // Data-plane threads end with their command channel. Workers still busy
        // with a peer lose its socket and the pool owner, so the scope below
        // joins them promptly.
        for socket in connections.values() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        for DataPlaneThread { commands, wake, .. } in data_plane {
            drop(commands);
            wake.notify();
        }
        drop(attach_pool_rx);
        outcome
    });
    use boreas_tunnel::v4_link_owner::static_recovery::GenerationResources;
    let cleanup = network.shutdown_verified().map_err(|_| RunError::NetworkCleanup);
    let summary = result?;
    cleanup?;
    Ok(summary)
}
