//! Native `boreas <config>` v4 startup.
//!
//! There is exactly one accepted command shape: one configuration path. The
//! document is opened and merged by the guarded v4 source/merge/schema path;
//! no old daemon, v3 converter, material directory, environment-derived
//! configuration or anonymous default is reachable from here.
//!
//! **Production startup remains closed for more than one Core:** the owner is
//! opened, but both reconciliation directions stay closed. Operator evidence
//! has no remote hop statement, so startup does not dial, accept, or poll.
//! The session driver also refuses unsupported BUSINESS events rather than
//! forwarding without packet/E2E authorization.
//! Component tests do not open this gate.
//! The code below describes the currently implemented narrow candidate path,
//! not a claim that a usable node can be started.
//!
//! This milestone admits at the structural gate:
//!
//! * a Linux build with `openssl-inner-tls`;
//! * one named static Edge (`[edge].address` present), or a Core with one or
//!   two listeners and enrollment disabled;
//! * each listener is exactly one transport on its own socket (Direct or WSS).
//!   Direct and WSS may both be open; they are never sniffed on one socket.
//!   An Edge still dials exactly one endpoint.
//!
//! Dynamic address allocation, group credentials, a third listener, two
//! listeners of the same transport, multiple Cores and Core-to-Core startup
//! are refused with static codes. They are not silently mapped onto anything.
//!
//! # Ordering that is part of the authorization
//!
//! 1. Guarded load, schema validation and role gate.
//! 2. `[hop]` material decode and provisioning against trusted UTC time.
//! 3. Pure transport plan projection from the *same* `Config`.
//! 4. Secure derived state root; no caller path and no production override.
//! 5. One transport with absolute deadline: bind+accept/ dial.
//! 6. Named inner TLS (real `NamedEdgeClient` / `NamedCoreAcceptor`).
//! 7. Bounded `HELLO` / `HELLO_ACK`.
//! 8. Real `v4_attach_session` handoff, which must return both a durable
//!    commit proof and the verified static permit.
//! 9. TUN / routing only after that permit; refusal and cleanup are explicit.
//!
//! The private `AttachedSession` constructor in this module is the only place
//! that can turn a handoff result into a value accepted by step 9, so a caller
//! cannot skip the real attach session by constructing a permit locally.

/// Usage text for the single accepted runtime shape.
pub(crate) const USAGE: &str = "usage: boreas <config>";

/// Entry point used by `main` for one positional path-shaped argument.
///
/// The caller has already excluded known subcommands. This function still
/// refuses every shape except the single configuration path, for every
/// platform and feature combination.
pub(crate) fn start(args: &[String]) -> (u8, String, String) {
    let Some(path) = path_argument(args) else {
        return (2, String::new(), format!("E_RUNTIME_USAGE\n{USAGE}"));
    };
    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    {
        native::start(path)
    }
    #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
    {
        let _ = path;
        (
            2,
            String::new(),
            "E_RUNTIME_PLATFORM_UNSUPPORTED: native v4 startup requires Linux with openssl-inner-tls".into(),
        )
    }
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) fn start_with_provider(
    args: &[String],
    provider: &dyn revocation_fence::LiveRevocationProvider,
) -> (u8, String, String) {
    let Some(path) = path_argument(args) else {
        return (2, String::new(), format!("E_RUNTIME_USAGE\n{USAGE}"));
    };
    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    {
        native::start_with_provider(path, provider)
    }
    #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
    {
        let _ = (path, provider);
        (
            2,
            String::new(),
            "E_RUNTIME_PLATFORM_UNSUPPORTED: native v4 startup requires Linux with openssl-inner-tls".into(),
        )
    }
}

/// Decide whether one argument has the v4 configuration path *shape*.
///
/// This is intentionally a grammar check, not a filesystem probe: an unknown
/// bare word stays an unknown subcommand and is never `stat`ed. Accepted
/// shapes are an absolute path, anything containing a separator (including
/// `./`), or a lower-case `.toml` file name. The guarded source layer still
/// rejects parent components, the bare root and an empty path.
pub(crate) fn path_argument(args: &[String]) -> Option<&str> {
    let [argument] = args else {
        return None;
    };
    if argument.is_empty() || argument.starts_with('-') || argument.chars().any(char::is_control) {
        return None;
    }
    let path_shaped =
        argument.starts_with('/') || argument.contains('/') || argument.ends_with(".toml");
    path_shaped.then_some(argument.as_str())
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
mod native {
    use std::{
        fmt,
        fs::{self, DirBuilder, File, OpenOptions},
        io::{self, Read, Write},
        net::{Shutdown, SocketAddr, TcpListener, TcpStream},
        num::{NonZeroU16, NonZeroU64},
        os::unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            io::{AsRawFd, FromRawFd},
        },
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
        sync::mpsc,
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    struct BorrowedProvider<'a>(&'a dyn super::super::revocation_fence::LiveRevocationProvider);

    impl super::super::revocation_fence::LiveRevocationProvider for BorrowedProvider<'_> {
        fn synchronized(&self, action: super::super::revocation_fence::Action) -> io::Result<bool> {
            self.0.synchronized(action)
        }
    }

    use boreas_pki::{
        NodeRole as PkiNodeRole,
        v4_access::VerifiedInitialAccess,
        v4_attach::{ChannelBinding, SignedAttachmentGrant, VerifiedAttachmentGrant},
        v4_core_trust::VerifiedCoreHopKey,
        v4_static::StaticPermitLedger,
        v4_static_permit::{PermitPosition, SignedStaticUsePermit, VerifiedStaticUsePermit},
        v4_static_trust::VerifiedStaticAssignment,
    };
    use boreas_proto::v4::hello::{
        HELLO_VERSION, Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode,
        TargetCore,
    };
    use boreas_tun::v4_route_plan::{PlanBoundaries, RoutePlan};
    use boreas_tunnel::{
        csprng,
        openssl_inner_tls::{OpenSslOuterTlsAcceptor, OpenSslOuterTlsConnector},
        v4_admission::{
            AdmissionGuard, AuthEpoch, CapabilitySet, Class, MonoTime, VerifiedChannel,
        },
        v4_attach_session::{
            AttachCommitError, AttachCommitted, AttachError, AttachRequest, CoreAttachCommit,
            CoreAttachCommitRequest, CoreAttachEvent, CoreAttachInput, CoreAttachSession,
            CoreAttached, EdgeAttachEvent, EdgeAttachIngest, EdgeAttachIngestRequest,
            EdgeAttachInput, EdgeAttachSession, EdgeAttached,
        },
        v4_business_session::{BusinessSession, SessionError},
        v4_endpoint::V4Transport,
        v4_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange},
        v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
        v4_inner_named::{NamedCoreAcceptor, NamedEdgeClient, VerifiedNamedInner},
        v4_session_policy::LocalCoreTarget,
        v4_transport::{SystemDialer, dial_direct, dial_wss},
        ws::WsKeepaliveInterval,
        ws_endpoint::SystemWsEndpointResolver,
    };

    use super::super::{
        linux_net::{LinuxNetGuard, LinuxTunSettings, MAX_LINUX_TUN_MTU, apply_static_network},
        load::{self, LoadError},
        model::{
            Body, Config, Core as CoreBody, DEFAULT_STREAMS_PER_SESSION, Edge as EdgeBody,
            INSTANCE_MAX, Role, Transport,
        },
        plan::{CoreIngress, Egress, PlanError, RuntimePlan},
    };
    /// Absolute install root. There is deliberately no flag and no environment
    /// variable that can replace it.
    const INSTALL_BASE: &str = "/var/lib/boreas";
    /// Derived state root prefix.
    const STATE_PREFIX: &str = "v4";

    /// Bound on one TCP connect/accept and the following named handshake.
    const START_BUDGET: Duration = Duration::from_secs(30);
    /// Bound on one core accept wait. A Core with no Edge exits, it does not
    /// wait forever outside a service manager. Rejected peers do not extend it.
    const ACCEPT_BUDGET: Duration = Duration::from_secs(60);
    /// Absolute ceiling for one unauthenticated ingress attempt: outer TLS,
    /// upgrade, and named inner TLS. It is never refreshed per byte, and it is
    /// clipped by whatever remains of `ACCEPT_BUDGET`.
    const DIAL_BUDGET: Duration = Duration::from_secs(15);
    /// Bound on one blocking HELLO read/write. The exchange itself also refuses
    /// work past one absolute deadline; short reads do not grant a new budget.
    const HELLO_BUDGET: Duration = Duration::from_secs(20);
    /// Per-operation socket cap inside the HELLO exchange.
    const HELLO_PER_OPERATION: Duration = Duration::from_secs(5);
    /// Idle pause after a rejected peer, and the cap on consecutive rejections
    /// before that pause grows. This is one listener thread, not a worker pool.
    const REJECT_BACKOFF: Duration = Duration::from_millis(20);
    const REJECT_BACKOFF_CAP: Duration = Duration::from_millis(250);
    const REJECT_BACKOFF_AFTER: u32 = 8;
    /// Bound on driving ATTACH to its first Attached/Committed event.
    const ATTACH_DRIVE_BUDGET: Duration = Duration::from_secs(60);
    /// Longest idle wait between ATTACH polls.
    const ATTACH_IDLE_CAP: Duration = Duration::from_millis(50);
    /// Requested attachment lifetime when the signed grant allows it.
    const ATTACH_TTL_US: u64 = 300_000_000;

    /// Session-contract windows. Configuration deliberately does not own these.
    const HELLO_CONN_WINDOW: u32 = 131_072;
    const HELLO_STREAM_WINDOW: u32 = 16_384;
    const HELLO_MAX_FRAME: u32 = 16_384;
    const HELLO_LANE_CEILING: u32 = 4_096;
    /// Bound on any one durable attachment record.
    const MAX_DURABLE_RECORD: usize = 128 * 1024;
    /// Distinguishes concurrent temp files in this process.
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    /// Classes a named Edge may use; mirrors the named-Edge session contract.
    const EDGE_CLASSES: u16 = 0x007D;
    /// Classes a Core may itself use; the Core accepts an Edge's class set only
    /// inside `HELLO` validation, not by relabelling its own role.
    const CORE_CLASSES: u16 = 0x00E5;

    pub(super) fn start(path: &str) -> (u8, String, String) {
        // Core must pass revocation startup before any listener. Edge still
        // retries with no provider until its own attachment owner exists.
        finish(start_configured(Path::new(path)))
    }

    /// Core: reconcile, open the owner, then the startup gate, then listen.
    /// Edge: unchanged `run_with_retry(path, None)`.
    fn start_configured(path: &Path) -> Result<String, RunError> {
        let loaded = load::load(path).map_err(RunError::Load)?;
        if loaded.config.role != Role::Core {
            return run_with_retry(path, None);
        }
        let mut floor = trusted_now_us()?;
        let now = observe_time(&mut floor)?;
        let root = StateRoot::derive(&loaded.config)?;
        root.ensure()?;
        let _store = DurableStore::open(&root)?;
        let evidence = root.path.join("control.toml");
        let text = std::fs::read_to_string(&evidence).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                RunError::RevocationStartup(
                    super::super::revocation_runtime::StartupError::EvidenceMissing,
                )
            } else {
                RunError::RevocationStartup(
                    super::super::revocation_runtime::StartupError::EvidenceInvalid,
                )
            }
        })?;
        // The manifest checkpoint is opened here and moved into the owner.
        // It is not discarded: bootstrap pins the current manifest on it.
        let manifest = boreas_pki::v4_address_store::LocalCheckpoint::open(
            &root.path.join("manifest.checkpoint"),
            current_uid(),
        )
        .map_err(|_| {
            RunError::RevocationStartup(super::super::revocation_runtime::StartupError::Checkpoint)
        })?;
        super::super::revocation_runtime::start_reconciliation(&loaded.config, &evidence, now)
            .map_err(RunError::RevocationStartup)?;
        let startup = super::super::revocation_runtime::open_core(
            &loaded.config,
            &text,
            &root.path,
            current_uid(),
            manifest,
            core_cleanup(),
            now,
        )
        .map_err(RunError::RevocationStartup)?;
        // The plan's listeners are the only sockets. Binding records which of
        // them matches each remote directory locator and does not bind again.
        // One member continues. More than one stays closed: hop evidence is
        // not in the operator file, so neither direction is dialed or accepted.
        let plan = RuntimePlan::new(&loaded.config).map_err(RunError::Plan)?;
        let core_plan = plan.as_core().ok_or(RunError::RoleMismatch)?;
        let lifecycle = super::super::revocation_runtime::bind_reconciliation_ingress(
            &startup,
            core_plan,
            now,
            Instant::now(),
        )
        .map_err(RunError::RevocationStartup)?;
        lifecycle
            .before_gate()
            .map_err(RunError::RevocationStartup)?;
        let provider =
            super::super::revocation_runtime::LiveCoreProvider::from_check(move |utc, mono| {
                // startup_gate calls synchronized and accepts only Ok(true).
                // Every fence check, including the one before the listener,
                // rebuilds the local CorePeer. A missing proof is an error.
                super::super::revocation_runtime::startup_gate(&startup, utc, mono)
                    .map(|_| true)
                    .map_err(|error| error.io())
            });
        // Core never reaches the listener with a missing provider. The fence
        // inside run_with_retry is this gate.
        run_with_retry(path, Some(&provider))
    }

    fn current_uid() -> u32 {
        // SAFETY: geteuid is a pure getter with no arguments or preconditions.
        unsafe { libc::geteuid() }
    }

    fn core_cleanup() -> impl FnMut(
        &boreas_proto::v4_revocation::Statement,
        &boreas_pki::v4_revoke_fence::Impact,
        u64,
    ) -> io::Result<boreas_pki::v4_revocation_log::FenceState>
    + Send
    + 'static {
        |_statement, impact, generation| {
            // BUSINESS owns denial of a live session. An empty impact is the
            // only result this startup cleanup can acknowledge; any principal
            // or session still fails closed.
            if impact.principal.is_none() && impact.session.is_none() {
                let _ = generation;
                Ok(boreas_pki::v4_revocation_log::FenceState::Fenced)
            } else {
                Err(io::Error::other("revocation ledger commit or fence failed"))
            }
        }
    }

    pub(super) fn start_with_provider(
        path: &str,
        provider: &dyn super::super::revocation_fence::LiveRevocationProvider,
    ) -> (u8, String, String) {
        finish(run_with_retry(Path::new(path), Some(provider)))
    }

    fn finish(result: Result<String, RunError>) -> (u8, String, String) {
        match result {
            Ok(summary) => (0, summary, String::new()),
            Err(error) => (2, String::new(), error.render()),
        }
    }

    /// Only outbound Edges retry transient establishment failures. Each turn
    /// reloads and revalidates config/material and drops all previous resources;
    /// authority failures and ambiguous post-ATTACH I/O remain terminal.
    fn run_with_retry(
        path: &Path,
        provider: Option<&dyn super::super::revocation_fence::LiveRevocationProvider>,
    ) -> Result<String, RunError> {
        let mut utc_floor = trusted_now_us()?;
        let mut retry_round = 0u32;
        loop {
            let now = time_not_before(trusted_now_us()?, utc_floor)?;
            utc_floor = now;
            let role = load::load(path).map_err(RunError::Load)?.config.role;
            // A Core listener is reachable only through start_configured, which
            // always installs the startup gate. None is the Edge path.
            if role == Role::Core && provider.is_none() {
                return Err(RunError::RevocationStartup(
                    super::super::revocation_runtime::StartupError::Unsynchronized,
                ));
            }
            let owned = provider.map(|provider| {
                Box::new(BorrowedProvider(provider))
                    as Box<dyn super::super::revocation_fence::LiveRevocationProvider>
            });
            match run_path(path, &mut utc_floor, owned) {
                Err(error) if role == Role::Edge && retryable_establishment(&error) => {
                    retry_wait(&mut retry_round)?;
                }
                result => return result,
            }
        }
    }

    fn retry_wait(retry_round: &mut u32) -> Result<(), RunError> {
        use boreas_tunnel::v4_link_retry::{JitterSample, ReconnectPolicy};
        let mut sample = None;
        for _ in 0..16 {
            let bytes = csprng::random_array::<2>().map_err(|_| RunError::Entropy)?;
            let value = u16::from_be_bytes(bytes);
            if value < 65_065 {
                sample = JitterSample::new(value % 1001);
                break;
            }
        }
        let sample = sample.ok_or(RunError::Entropy)?;
        let delay = ReconnectPolicy::DEFAULT.delay(*retry_round, sample);
        *retry_round = retry_round.saturating_add(1);
        std::thread::sleep(delay);
        Ok(())
    }

    /// Security, protocol, revocation, state and ambiguous transport failures
    /// are intentionally terminal; never turn a trust failure into a retry.
    fn retryable_establishment(error: &RunError) -> bool {
        use boreas_tunnel::v4_hello_exchange::HelloExchangeError;
        use boreas_tunnel::v4_inner_named::NamedInnerError;
        use boreas_tunnel::v4_transport::V4TransportError;
        fn transient_io(kind: io::ErrorKind) -> bool {
            matches!(
                kind,
                io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::AddrNotAvailable
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::NotFound
                    | io::ErrorKind::WouldBlock
            )
        }
        match error {
            RunError::Dial(V4TransportError::Deadline) => true,
            RunError::Dial(
                V4TransportError::Dial(kind)
                | V4TransportError::Resolve(kind)
                | V4TransportError::Io(kind),
            ) => transient_io(*kind),
            RunError::Named(NamedInnerError::Deadline) => true,
            RunError::Hello(
                HelloExchangeError::Deadline
                | HelloExchangeError::Closed
                | HelloExchangeError::WriteZero,
            ) => true,
            RunError::Hello(HelloExchangeError::Io(kind)) => transient_io(*kind),
            _ => false,
        }
    }

    fn run_path(
        path: &Path,
        utc_floor: &mut u64,
        provider: Option<Box<dyn super::super::revocation_fence::LiveRevocationProvider>>,
    ) -> Result<String, RunError> {
        let loaded = load::load(path).map_err(RunError::Load)?;
        let config = loaded.config;
        gate(&config)?;
        let fence = match provider {
            Some(provider) => {
                super::super::revocation_fence::RevocationFence::with_provider(provider)
            }
            None => super::super::revocation_fence::RevocationFence::unavailable(),
        };
        fence
            .check(super::super::revocation_fence::Action::Startup)
            .map_err(RunError::RevocationFence)?;
        let now_us = observe_time(utc_floor)?;

        let material =
            super::super::material::Material::from_config(&config).map_err(RunError::Material)?;
        let provisioned = material.provision(now_us).map_err(RunError::Material)?;
        if provisioned.role() != config.role {
            return Err(RunError::RoleMismatch);
        }
        let plan = RuntimePlan::new(&config).map_err(RunError::Plan)?;

        let root = StateRoot::derive(&config)?;
        root.ensure()?;
        let store = DurableStore::open(&root)?;

        let mut outcome = match (&config.body, &plan, &provisioned) {
            (
                Body::Edge(edge),
                RuntimePlan::Edge(plan),
                super::super::material::ProvisionedMaterial::Edge(provisioned),
            ) => {
                let client = provisioned.edge_client().map_err(RunError::Material)?;
                let (inner, class) = dial_edge(plan.outgoing(), &client, utc_floor)?;
                let keepalive = plan.outgoing().ping_interval();
                let (exchange, core_hop) = edge_hello(inner, &config, provisioned)?;
                observe_time(utc_floor)?;
                attach_edge(
                    exchange,
                    core_hop,
                    &config,
                    edge,
                    provisioned,
                    class,
                    keepalive,
                    &store,
                    utc_floor,
                )?
            }
            (
                Body::Core(core),
                RuntimePlan::Core(plan),
                super::super::material::ProvisionedMaterial::Core(provisioned),
            ) => {
                let acceptor = provisioned.core_acceptor().map_err(RunError::Material)?;
                let (inner, class, handshake_deadline) = accept_core(plan, &acceptor, utc_floor)?;
                let keepalive = match class {
                    V4Transport::Direct => plan.direct_ping_interval(),
                    V4Transport::Wss => plan.wss_ping_interval(),
                };
                let hello_now = observe_time(utc_floor)?;
                let exchange = core_hello(
                    inner,
                    &config,
                    core,
                    provisioned,
                    hello_now,
                    handshake_deadline,
                )?;
                observe_time(utc_floor)?;
                attach_core(
                    exchange,
                    &config,
                    core,
                    provisioned,
                    class,
                    keepalive,
                    &store,
                    utc_floor,
                )?
            }
            _ => return Err(RunError::RoleMismatch),
        };

        if !outcome._session.is_present() {
            return Err(RunError::Permit);
        }
        let install_now_us = observe_at_least(utc_floor, outcome.utc_floor)?;
        time_before_expiry(install_now_us, outcome.trusted_until_us)?;
        let applied = apply_after_attach(&mut outcome, &config, install_now_us, &store)?;
        let _summary = outcome.report(&config, applied);
        // The guard and session remain owned for the whole pump. Until a
        // business dispatcher with E2E/ACL/revocation is wired, any business
        // frame is terminal rather than forwarded without authorization.
        drive_live(outcome, utc_floor, install_now_us)
    }

    fn time_before_expiry(now: u64, expires: u64) -> Result<(), RunError> {
        if now >= expires {
            return Err(RunError::AttachExpiry);
        }
        Ok(())
    }

    fn is_attach_fin(frame: &boreas_proto::v4::frame::Frame, stream: u32) -> bool {
        frame.header().kind() == boreas_proto::v4::frame::FrameKind::StreamFin
            && frame.header().stream_id() == stream
    }

    fn is_core_attach_fin(
        id: boreas_tunnel::v4_stream::StreamId,
        outcome: boreas_tunnel::v4_stream::FinOutcome,
        attach: Option<boreas_tunnel::v4_stream::StreamId>,
    ) -> bool {
        attach == Some(id)
            && matches!(
                outcome,
                boreas_tunnel::v4_stream::FinOutcome::HalfClosedRemote
                    | boreas_tunnel::v4_stream::FinOutcome::Closed
            )
    }

    /// Complete bilateral FIN and transfer the original transport, dispatch and
    /// credit ledger. Unsupported post-ATTACH frames fail closed; no business
    /// packets may escape without the missing production authority owner.
    fn drive_live(
        mut outcome: AttachedSession,
        utc_floor: &mut u64,
        time_floor: u64,
    ) -> Result<String, RunError> {
        let result = handoff_and_drive(&mut outcome, utc_floor, time_floor);
        outcome.retire()?;
        result
    }

    fn handoff_and_drive(
        outcome: &mut AttachedSession,
        utc_floor: &mut u64,
        time_floor: u64,
    ) -> Result<String, RunError> {
        let started = outcome.started;
        match &mut outcome._session {
            LiveAttach::Edge(session) => session.finish_attach().map_err(RunError::Attach)?,
            LiveAttach::Core(session) => session.finish_attach().map_err(RunError::Attach)?,
            LiveAttach::Handoff => return Err(RunError::RuntimeNotReady),
        }
        let deadline = Instant::now()
            .checked_add(ATTACH_DRIVE_BUDGET)
            .ok_or(RunError::Deadline)?;
        let mut business: BusinessSession = loop {
            let now_us = observe_at_least(utc_floor, time_floor)?;
            time_before_expiry(now_us, outcome.trusted_until_us)?;
            let now = MonoTime::from_millis(elapsed_millis(started));
            let previous = std::mem::replace(&mut outcome._session, LiveAttach::Handoff);
            outcome._session = match previous {
                LiveAttach::Edge(session) => {
                    match (*session).into_business_session(now_us, now, 1, 2) {
                        Ok(session) => break session,
                        Err((SessionError::Busy, session)) => LiveAttach::Edge(session),
                        Err((error, session)) => {
                            drop(session);
                            return Err(RunError::Business(error));
                        }
                    }
                }
                LiveAttach::Core(session) => match session.into_business_session(now_us, now, 1, 2)
                {
                    Ok(session) => break session,
                    Err((SessionError::Busy, session)) => LiveAttach::Core(session),
                    Err((error, session)) => {
                        drop(session);
                        return Err(RunError::Business(error));
                    }
                },
                LiveAttach::Handoff => return Err(RunError::RuntimeNotReady),
            };
            let idle = match &mut outcome._session {
                LiveAttach::Edge(session) => match session.poll(now_us, now) {
                    Ok(EdgeAttachEvent::Idle) => true,
                    Ok(EdgeAttachEvent::Frame(frame))
                        if is_attach_fin(&frame, session.stream_id().raw()) =>
                    {
                        true
                    }
                    Ok(_) => return Err(RunError::RuntimeNotReady),
                    Err(error) => return Err(RunError::Attach(error)),
                },
                LiveAttach::Core(session) => match session.poll(now_us, now) {
                    Ok(CoreAttachEvent::Idle) => true,
                    Ok(CoreAttachEvent::Fin { id, outcome })
                        if is_core_attach_fin(id, outcome, session.stream_id()) =>
                    {
                        true
                    }
                    Ok(_) => return Err(RunError::RuntimeNotReady),
                    Err(error) => return Err(RunError::Attach(error)),
                },
                LiveAttach::Handoff => return Err(RunError::RuntimeNotReady),
            };
            if Instant::now() >= deadline {
                return Err(RunError::AttachTimeout);
            }
            if idle {
                let wake = match &outcome._session {
                    LiveAttach::Edge(session) => session.next_wake(Instant::now()),
                    LiveAttach::Core(session) => session.next_wake(Instant::now()),
                    LiveAttach::Handoff => return Err(RunError::RuntimeNotReady),
                };
                sleep_attach_wake(wake);
            }
        };
        let result = drive_business(&mut business, outcome, utc_floor, time_floor);
        business.shutdown();
        drop(business);
        result
    }

    fn drive_business(
        business: &mut BusinessSession,
        outcome: &AttachedSession,
        utc_floor: &mut u64,
        time_floor: u64,
    ) -> Result<String, RunError> {
        loop {
            let now_us = observe_at_least(utc_floor, time_floor)?;
            time_before_expiry(now_us, outcome.trusted_until_us)?;
            // Control, enrollment, address and revoke frames have no production
            // owner in this process: dropping them would hide a revocation or
            // invent an address. BUSINESS ciphertext is not packet authority.
            // Both stop the node. Idle is the only continuable outcome.
            match business
                .poll(MonoTime::from_millis(elapsed_millis(outcome.started)))
                .map_err(RunError::Business)?
            {
                None => {}
                Some(boreas_tunnel::v4_business_session::SessionEvent::Open { lane, .. })
                    if lane == boreas_tunnel::v4_credit::Lane::Event => {}
                Some(_) => return Err(RunError::RuntimeNotReady),
            }
            business.wait(ATTACH_IDLE_CAP).map_err(RunError::Business)?;
        }
    }

    /// Role and milestone gate. Every refusal is static and starts no socket.
    fn gate(config: &Config) -> Result<(), RunError> {
        match (&config.body, config.role) {
            (Body::Edge(edge), Role::Edge) => {
                if edge.address.is_none() {
                    return Err(RunError::DynamicEdgeUnsupported);
                }
                Ok(())
            }
            (Body::Core(core), Role::Core) => {
                if core.enrollment.is_online() {
                    // Policy can be parsed, but this startup owns neither the
                    // journal nor a verified issuer, so it must not claim the
                    // service is listening. Callers use the enrollment module.
                    return Err(RunError::EnrollmentNotProvisioned);
                }
                if core.enrollment.enabled {
                    return Err(RunError::EnrollmentUnsupported);
                }
                // Proposal §2.2 / §4.1: at most two listeners, each socket one
                // transport. Schema already rejects 0, >2, a repeated
                // transport and an unproven same-port overlap. Re-check here
                // so a hand-built config cannot bind two classes to one fd.
                if core.listeners.is_empty() || core.listeners.len() > 2 {
                    return Err(RunError::MultiListenerUnsupported);
                }
                let mut seen_direct = false;
                let mut seen_wss = false;
                let mut binds = Vec::with_capacity(core.listeners.len());
                for listener in &core.listeners {
                    match listener.transport {
                        Transport::Direct => {
                            if seen_direct {
                                return Err(RunError::ListenerTransport);
                            }
                            seen_direct = true;
                        }
                        Transport::Wss => {
                            if seen_wss {
                                return Err(RunError::ListenerTransport);
                            }
                            seen_wss = true;
                        }
                    }
                    let socket = listener.bind.socket();
                    if binds
                        .iter()
                        .any(|previous| sockets_overlap(*previous, socket))
                    {
                        return Err(RunError::ListenerTransport);
                    }
                    binds.push(socket);
                }
                Ok(())
            }
            _ => Err(RunError::RoleMismatch),
        }
    }

    /// True when two binds are the same socket or cannot be proven disjoint.
    ///
    /// This is [`super::super::schema::bind_conflict`], not a second classifier.
    /// IPv4-mapped forms collapse onto the IPv4 address, and `::ffff:0.0.0.0`
    /// stays a wildcard: mapping it to `0.0.0.0` and treating equality as the
    /// only overlap would accept `[::]` together with `::ffff:0.0.0.0` on one
    /// port. Unspecified overlap is refused rather than probed. Distinct
    /// specified addresses on one port stay distinct.
    fn sockets_overlap(left: SocketAddr, right: SocketAddr) -> bool {
        !matches!(
            super::super::schema::bind_conflict(left, right),
            super::super::schema::BindConflict::None
        )
    }

    fn trusted_now_us() -> Result<u64, RunError> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RunError::Time)?;
        u64::try_from(elapsed.as_micros()).map_err(|_| RunError::Time)
    }

    fn advance_time(floor: &mut u64, now: u64, minimum: u64) -> Result<u64, RunError> {
        let now = time_not_before(now, (*floor).max(minimum))?;
        *floor = now;
        Ok(now)
    }

    fn observe_at_least(floor: &mut u64, minimum: u64) -> Result<u64, RunError> {
        advance_time(floor, trusted_now_us()?, minimum)
    }

    fn observe_time(floor: &mut u64) -> Result<u64, RunError> {
        observe_at_least(floor, 0)
    }

    fn time_not_before(now: u64, floor: u64) -> Result<u64, RunError> {
        if now < floor {
            return Err(RunError::Time);
        }
        Ok(now)
    }

    /// Fixed, derived, owner-bound state root.
    ///
    /// Production accepts only [`INSTALL_BASE`] plus
    /// `v4/<network-hex>/<core|edge>/<instance>`. `derive_under` exists for
    /// process-level tests that provision a root-owned temporary directory; it
    /// is not a production flag.
    struct StateRoot {
        path: PathBuf,
        base: PathBuf,
    }

    impl StateRoot {
        fn derive(config: &Config) -> Result<Self, RunError> {
            Self::derive_under(Path::new(INSTALL_BASE), config)
        }

        fn derive_under(base: &Path, config: &Config) -> Result<Self, RunError> {
            if !base.is_absolute() {
                return Err(RunError::StateRoot);
            }
            let instance = config.instance.as_str();
            if instance.is_empty()
                || instance.len() > INSTANCE_MAX
                || !instance
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                return Err(RunError::StateRoot);
            }
            let role = match config.role {
                Role::Core => "core",
                Role::Edge => "edge",
            };
            let network = config.trust.network.to_hex();
            let path = base
                .join(STATE_PREFIX)
                .join(network)
                .join(role)
                .join(instance);
            Ok(Self {
                path,
                base: base.to_path_buf(),
            })
        }

        #[cfg(target_os = "linux")]
        fn ensure(&self) -> Result<(), RunError> {
            ensure_dir(&self.path, &self.base, true)?;
            Ok(())
        }
    }

    /// Create or verify every component. Components outside `base` must
    /// already exist; nothing above the install root is created.
    #[cfg(target_os = "linux")]
    fn ensure_dir(path: &Path, base: &Path, leaf: bool) -> Result<(), RunError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if path != Path::new("/") {
                    let parent = path.parent().ok_or(RunError::StateRoot)?;
                    ensure_dir(parent, base, false)?;
                }
                verify_dir(path, &meta, path.starts_with(base) && path != base, leaf)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !path.starts_with(base) {
                    return Err(RunError::StateRoot);
                }
                let parent = path.parent().ok_or(RunError::StateRoot)?;
                ensure_dir(parent, base, false)?;
                DirBuilder::new()
                    .recursive(false)
                    .mode(0o700)
                    .create(path)
                    .map_err(|_| RunError::StateIo)?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| RunError::StateIo)?;
                let meta = fs::symlink_metadata(path).map_err(|_| RunError::StateIo)?;
                verify_dir(path, &meta, path.starts_with(base) && path != base, leaf)
            }
            Err(_) => Err(RunError::StateIo),
        }
    }

    #[cfg(target_os = "linux")]
    fn verify_dir(
        path: &Path,
        meta: &fs::Metadata,
        private: bool,
        leaf: bool,
    ) -> Result<(), RunError> {
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(RunError::StateShape);
        }
        let mode = meta.mode() & 0o7777;
        // SAFETY: `geteuid` is a pure getter with no arguments or preconditions.
        let euid = unsafe { libc::geteuid() };
        let sticky_temp = matches!(path.to_str(), Some("/tmp" | "/var/tmp"))
            && meta.uid() == 0
            && mode & libc::S_ISVTX != 0;
        if !sticky_temp && meta.uid() != 0 && meta.uid() != euid {
            return Err(RunError::StateOwner);
        }
        if !sticky_temp && mode & 0o022 != 0 {
            return Err(RunError::StateMode);
        }
        if private || leaf {
            if meta.uid() != euid {
                return Err(RunError::StateOwner);
            }
            if mode & 0o777 != 0o700 {
                return Err(RunError::StateMode);
            }
        }
        Ok(())
    }

    /// Durable, directory-fd-relative store under the verified state root.
    ///
    /// File names are fixed ASCII tokens chosen by this module. Every open uses
    /// `O_NOFOLLOW`; every write is a bounded, fsynced temp file renamed over
    /// the target and followed by a directory fsync. The real attach session
    /// wraps this store in its own durable-adapter interface.
    struct DurableStore {
        dir: File,
        // Duplicated descriptors share this flock's open-file description.
        _lock: File,
        transaction: std::sync::Arc<std::sync::Mutex<()>>,
    }

    impl DurableStore {
        fn open(root: &StateRoot) -> Result<Self, RunError> {
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&root.path)
                .map_err(|_| RunError::StateIo)?;
            let meta = dir.metadata().map_err(|_| RunError::StateIo)?;
            verify_dir(&root.path, &meta, true, true)?;
            let name = c_name("runtime.lock")?;
            // SAFETY: the directory descriptor and fixed NUL-terminated name
            // are valid. O_NOFOLLOW prevents following an attacker-supplied link.
            let fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDWR
                        | libc::O_CREAT
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_NONBLOCK,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(RunError::StateIo);
            }
            // SAFETY: fd is newly opened and is owned here.
            let lock = unsafe { File::from_raw_fd(fd) };
            let lock_meta = lock.metadata().map_err(|_| RunError::StateIo)?;
            if !lock_meta.is_file()
                || lock_meta.uid() != meta.uid()
                || lock_meta.nlink() != 1
                || lock_meta.mode() & 0o077 != 0
            {
                return Err(RunError::StateShape);
            }
            // SAFETY: flock operates on a valid owned descriptor.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(RunError::StateBusy);
            }
            Ok(Self {
                dir,
                _lock: lock,
                transaction: std::sync::Arc::new(std::sync::Mutex::new(())),
            })
        }

        /// An independently owned descriptor for the same verified directory.
        fn fork(&self) -> Result<Self, RunError> {
            let dir = self.dir.try_clone().map_err(|_| RunError::StateIo)?;
            let lock = self._lock.try_clone().map_err(|_| RunError::StateIo)?;
            Ok(Self {
                dir,
                _lock: lock,
                transaction: self.transaction.clone(),
            })
        }

        fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), RunError> {
            let name = checked_name(name)?;
            let temp = temp_name(name);
            let temp_c = c_name(&temp)?;
            let name_c = c_name(name)?;
            let dir_fd = self.dir.as_raw_fd();
            // SAFETY: `openat` is called with a live directory descriptor, a
            // validated NUL-terminated single-component name, and an explicit
            // mode. O_NOFOLLOW keeps a pre-created symlink out of the open.
            let fd = unsafe {
                libc::openat(
                    dir_fd,
                    temp_c.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(RunError::DurableIo);
            }
            // SAFETY: `fd` was returned by `openat` above and is owned here.
            let mut file = unsafe { File::from_raw_fd(fd) };
            if file.write_all(bytes).is_err() || file.sync_all().is_err() {
                // SAFETY: unlinking the validated temp name in this directory
                // cannot follow a component outside it.
                let _ = unsafe { libc::unlinkat(dir_fd, temp_c.as_ptr(), 0) };
                return Err(RunError::DurableIo);
            }
            drop(file);
            // SAFETY: both names are validated single components and the
            // directory descriptor is live. `renameat` atomically replaces the
            // target within this directory.
            if unsafe { libc::renameat(dir_fd, temp_c.as_ptr(), dir_fd, name_c.as_ptr()) } != 0 {
                let _ = unsafe { libc::unlinkat(dir_fd, temp_c.as_ptr(), 0) };
                return Err(RunError::DurableIo);
            }
            // SAFETY: fsync on the live directory descriptor persists the
            // rename itself; failure means the record is not durably committed.
            if unsafe { libc::fsync(dir_fd) } != 0 {
                return Err(RunError::DurableIo);
            }
            Ok(())
        }

        #[allow(
            dead_code,
            reason = "durable-attachment adapters read committed records through this bounded reader"
        )]
        fn read_bounded(&self, name: &str, max: usize) -> Result<Vec<u8>, RunError> {
            self.read_if_present(name, max)?.ok_or(RunError::DurableIo)
        }

        /// Read a committed record, distinguishing "absent" from a refusal.
        ///
        /// `O_NOFOLLOW` and the fstat checks are identical to `read_bounded`;
        /// an absent file is the only accepted `None`.
        #[allow(
            dead_code,
            reason = "durable-attachment adapters compare an existing commit before writing"
        )]
        fn read_if_present(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, RunError> {
            let name = checked_name(name)?;
            let name_c = c_name(name)?;
            let dir_fd = self.dir.as_raw_fd();
            // SAFETY: validated single-component name, live directory fd.
            let fd = unsafe {
                libc::openat(
                    dir_fd,
                    name_c.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::NotFound {
                    return Ok(None);
                }
                return Err(RunError::DurableIo);
            }
            // SAFETY: `fd` is owned by this function after a successful open.
            let file = unsafe { File::from_raw_fd(fd) };
            let meta = file.metadata().map_err(|_| RunError::DurableIo)?;
            // SAFETY: `geteuid` is a pure getter.
            let euid = unsafe { libc::geteuid() };
            if !meta.is_file()
                || meta.uid() != euid
                || meta.mode() & 0o077 != 0
                || meta.nlink() != 1
                || meta.len() > max as u64
            {
                return Err(RunError::DurableShape);
            }
            let metadata_len = usize::try_from(meta.len()).map_err(|_| RunError::DurableShape)?;
            let mut out = Vec::with_capacity(metadata_len.min(max));
            file.take(
                u64::try_from(max)
                    .map_err(|_| RunError::DurableShape)?
                    .saturating_add(1),
            )
            .read_to_end(&mut out)
            .map_err(|_| RunError::DurableIo)?;
            if out.len() > max {
                return Err(RunError::DurableShape);
            }
            Ok(Some(out))
        }

        /// Idempotent durable commit.
        ///
        /// An absent record is written with the exact idempotency key and
        /// payload. An existing record with byte-equal key and payload is the
        /// same commit and succeeds; any other existing content is a conflict,
        /// never an overwrite. The adapter surfaces only the attach module's
        /// `Rejected`/`Unavailable` classes.
        #[allow(
            dead_code,
            reason = "EdgeAttachIngest / CoreAttachCommit call this once the module is registered"
        )]
        fn commit_idempotent(
            &self,
            name: &str,
            idempotency_key: [u8; 16],
            payload: &[u8],
        ) -> Result<(), RunError> {
            const HEADER: usize = 8 + 16 + 4;
            if payload.len() > MAX_DURABLE_RECORD - HEADER {
                return Err(RunError::DurableShape);
            }
            let _guard = self.transaction.lock().map_err(|_| RunError::DurableIo)?;
            let mut record = Vec::with_capacity(HEADER + payload.len());
            record.extend_from_slice(b"BRV4ATT\0");
            record.extend_from_slice(&idempotency_key);
            record.extend_from_slice(
                &u32::try_from(payload.len())
                    .map_err(|_| RunError::DurableShape)?
                    .to_be_bytes(),
            );
            record.extend_from_slice(payload);
            if record.len() > MAX_DURABLE_RECORD {
                return Err(RunError::DurableShape);
            }
            match self.read_if_present(name, MAX_DURABLE_RECORD)? {
                None => self.write_atomic(name, &record),
                Some(existing) if existing == record => Ok(()),
                Some(_) => Err(RunError::DurableConflict),
            }
        }

        /// One fsynced snapshot contains the signed objects and all replay
        /// counters. Readers never combine different transaction generations.
        fn read_attachment_state(&self) -> Result<Option<AttachmentState>, RunError> {
            let bytes = self.read_if_present("attachment-state", MAX_DURABLE_RECORD)?;
            let Some(bytes) = bytes else {
                // Earlier milestone wrote three independent files. Never guess
                // which ones survived a crash or silently roll back counters.
                for name in [
                    "core-attachment",
                    "edge-attachment",
                    "attach-epoch",
                    "permit-position",
                ] {
                    if self.read_if_present(name, MAX_DURABLE_RECORD)?.is_some() {
                        return Err(RunError::DurableConflict);
                    }
                }
                return Ok(None);
            };
            AttachmentState::decode(&bytes).map(Some)
        }

        fn commit_attachment(
            &self,
            key: [u8; 16],
            epoch: u64,
            position: PermitPosition,
            payload: &[u8],
        ) -> Result<(), RunError> {
            if payload.is_empty() || payload.len() > MAX_DURABLE_RECORD - AttachmentState::HEADER {
                return Err(RunError::DurableShape);
            }
            let _guard = self.transaction.lock().map_err(|_| RunError::DurableIo)?;
            let next = AttachmentState {
                key,
                epoch,
                position,
                payload: payload.to_vec(),
            };
            next.validate()?;
            if let Some(previous) = self.read_attachment_state()? {
                if previous.key == next.key {
                    return if previous == next {
                        Ok(())
                    } else {
                        Err(RunError::DurableConflict)
                    };
                }
                if next.epoch <= previous.epoch {
                    return Err(RunError::DurableConflict);
                }
                if next.position.assignment_id == previous.position.assignment_id {
                    if next.position.assignment_epoch < previous.position.assignment_epoch
                        || (next.position.assignment_epoch == previous.position.assignment_epoch
                            && next.position.permit_seq <= previous.position.permit_seq)
                    {
                        return Err(RunError::DurableConflict);
                    }
                    if next.position.permit_id == previous.position.permit_id {
                        return Err(RunError::DurableConflict);
                    }
                }
            }
            self.write_atomic("attachment-state", &next.encode()?)
        }

        fn read_attach_epoch(&self) -> Result<Option<u64>, RunError> {
            Ok(self.read_attachment_state()?.map(|state| state.epoch))
        }

        fn read_permit_position(&self) -> Result<Option<PermitPosition>, RunError> {
            Ok(self.read_attachment_state()?.map(|state| state.position))
        }
    }

    /// Versioned, length-bounded record. Do not accept partial/trailing data.
    #[derive(Debug, Eq, PartialEq)]
    struct AttachmentState {
        key: [u8; 16],
        epoch: u64,
        position: PermitPosition,
        payload: Vec<u8>,
    }

    impl AttachmentState {
        const HEADER: usize = 8 + 16 + 8 + 16 + 8 + 16 + 8 + 4;
        fn validate(&self) -> Result<(), RunError> {
            if self.key == [0; 16]
                || self.epoch == 0
                || self.position.assignment_id == [0; 16]
                || self.position.assignment_epoch == 0
                || self.position.permit_id == [0; 16]
                || self.position.permit_seq == 0
                || self.payload.is_empty()
                || self.payload.len() > MAX_DURABLE_RECORD - Self::HEADER
            {
                return Err(RunError::DurableShape);
            }
            Ok(())
        }
        fn encode(&self) -> Result<Vec<u8>, RunError> {
            self.validate()?;
            let mut out = Vec::with_capacity(Self::HEADER + self.payload.len());
            out.extend_from_slice(b"BNXAT01\0");
            out.extend_from_slice(&self.key);
            out.extend_from_slice(&self.epoch.to_be_bytes());
            out.extend_from_slice(&self.position.assignment_id);
            out.extend_from_slice(&self.position.assignment_epoch.to_be_bytes());
            out.extend_from_slice(&self.position.permit_id);
            out.extend_from_slice(&self.position.permit_seq.to_be_bytes());
            let len = u32::try_from(self.payload.len()).map_err(|_| RunError::DurableShape)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&self.payload);
            Ok(out)
        }
        fn decode(bytes: &[u8]) -> Result<Self, RunError> {
            if bytes.len() < Self::HEADER
                || bytes.len() > MAX_DURABLE_RECORD
                || &bytes[..8] != b"BNXAT01\0"
            {
                return Err(RunError::DurableShape);
            }
            let number = |range: std::ops::Range<usize>| -> Result<u64, RunError> {
                Ok(u64::from_be_bytes(
                    bytes[range]
                        .try_into()
                        .map_err(|_| RunError::DurableShape)?,
                ))
            };
            let len = u32::from_be_bytes(
                bytes[80..84]
                    .try_into()
                    .map_err(|_| RunError::DurableShape)?,
            ) as usize;
            if Self::HEADER.checked_add(len) != Some(bytes.len()) {
                return Err(RunError::DurableShape);
            }
            let state = Self {
                key: bytes[8..24]
                    .try_into()
                    .map_err(|_| RunError::DurableShape)?,
                epoch: number(24..32)?,
                position: PermitPosition {
                    assignment_id: bytes[32..48]
                        .try_into()
                        .map_err(|_| RunError::DurableShape)?,
                    assignment_epoch: number(48..56)?,
                    permit_id: bytes[56..72]
                        .try_into()
                        .map_err(|_| RunError::DurableShape)?,
                    permit_seq: number(72..80)?,
                },
                payload: bytes[Self::HEADER..].to_vec(),
            };
            state.validate()?;
            Ok(state)
        }
    }

    fn checked_name(name: &str) -> Result<&str, RunError> {
        if name.is_empty()
            || name.len() > 64
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(RunError::DurableShape);
        }
        Ok(name)
    }

    fn temp_name(name: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(".{name}.{}.{nanos}.{counter}.tmp", std::process::id())
    }

    fn c_name(name: &str) -> Result<std::ffi::CString, RunError> {
        std::ffi::CString::new(name.as_bytes()).map_err(|_| RunError::DurableShape)
    }

    /// One Dial path. Direct and WSS share one deadline and never fall back to
    /// the other class.
    fn dial_edge(
        egress: &Egress,
        client: &NamedEdgeClient,
        utc_floor: &mut u64,
    ) -> Result<(VerifiedNamedInner, V4Transport), RunError> {
        let deadline = Instant::now()
            .checked_add(START_BUDGET)
            .ok_or(RunError::Deadline)?;
        let transport = match egress {
            Egress::Direct { address, .. } => {
                dial_direct(&SystemDialer, *address, deadline).map_err(RunError::Dial)?
            }
            Egress::Wss {
                endpoint,
                ping_interval,
            } => {
                let connector = OpenSslOuterTlsConnector::web_pki().map_err(RunError::OuterTls)?;
                dial_wss(
                    &SystemDialer,
                    &SystemWsEndpointResolver,
                    endpoint,
                    &connector,
                    *ping_interval,
                    deadline,
                )
                .map_err(RunError::Dial)?
            }
        };
        let class = transport.class();
        // Dialling can take seconds; stale pre-dial time must not extend a
        // signed identity's validity during the actual handshake.
        let handshake_now = observe_time(utc_floor)?;
        let inner = client
            .connect(transport, handshake_now)
            .map_err(RunError::Named)?;
        Ok((inner, class))
    }

    /// Bind every configured ingress, then keep those listeners until one peer
    /// completes named inner TLS or the original accept deadline elapses.
    ///
    /// Each listener is one transport on its own socket. Direct and WSS are
    /// never accepted from the same fd, and a byte is never sniffed to choose
    /// a class. An unauthenticated scanner, a failed outer handshake, or a
    /// named-peer refusal closes only that socket. The listeners stay open and
    /// the global
    /// deadline is not restarted. Local certificate, key, clock, or listener
    /// failures are terminal: they are not retried and they never grant an
    /// identity. At most two listeners are admitted; this loop does not add
    /// concurrent sessions or extra threads.
    fn accept_core(
        plan: &super::super::plan::CorePlan<'_>,
        acceptor: &NamedCoreAcceptor,
        utc_floor: &mut u64,
    ) -> Result<(VerifiedNamedInner, V4Transport, Instant), RunError> {
        if plan.ingress().is_empty() || plan.ingress().len() > 2 {
            return Err(RunError::MultiListenerUnsupported);
        }
        let listeners: Vec<TcpListener> = plan
            .ingress()
            .iter()
            .map(|ingress| {
                let listener = TcpListener::bind(ingress.bind()).map_err(|_| RunError::Bind)?;
                listener.set_nonblocking(true).map_err(|_| RunError::Bind)?;
                Ok(listener)
            })
            .collect::<Result<_, RunError>>()?;
        if listeners.is_empty() {
            return Err(RunError::MultiListenerUnsupported);
        }
        // Parsed once, before any peer is accepted. A hostile connection must
        // not force PEM reparsing, and a bad local chain fails closed. Each
        // WSS listener gets its own acceptor at its configuration index:
        // sharing one context by PEM bytes would let a later credential edit
        // on one entry silently change the other. Direct slots stay `None`.
        let outer = prebuild_outer_acceptors(plan.ingress())?;
        if outer.len() != listeners.len() {
            return Err(RunError::HelloProfile);
        }
        let deadline = Instant::now()
            .checked_add(ACCEPT_BUDGET)
            .ok_or(RunError::Deadline)?;
        let mut rejected = 0u32;
        // Rotating the start index keeps a busy listener from starving the
        // other. The scan itself is still one pass over every socket, and the
        // handshake that follows stays on this thread.
        let mut cursor = 0usize;
        loop {
            let (index, tcp) = accept_bounded(&listeners, cursor, deadline)?;
            cursor = index.saturating_add(1);
            let handshake_deadline = handshake_deadline(deadline)?;
            // Outer and inner TLS install a fresh socket timeout on each read.
            // This watchdog keeps the original absolute deadline: one byte does
            // not buy another `DIAL_BUDGET`, and the thread is joined before
            // the next attempt. Core HELLO then uses the same deadline, clipped
            // again by its own absolute read loop.
            let watch = HandshakeWatch::arm(&tcp, handshake_deadline)?;
            let ingress = &plan.ingress()[index];
            let admitted = match ingress {
                CoreIngress::Direct { ingress, .. } => ingress
                    .accept(tcp, handshake_deadline)
                    .map(|transport| (V4Transport::Direct, transport))
                    .map_err(RunError::Dial),
                CoreIngress::Wss { ingress, .. } => {
                    let tls = outer
                        .get(index)
                        .and_then(Option::as_ref)
                        .ok_or(RunError::HelloProfile)?;
                    ingress
                        .clone()
                        .accept(tcp, tls, handshake_deadline)
                        .map(|transport| (V4Transport::Wss, transport))
                        .map_err(RunError::Dial)
                }
            };
            let (class, transport) = match admitted {
                Ok(admitted) => admitted,
                Err(error) if peer_ingress_rejection(&error) => {
                    reject_pause(&mut rejected, deadline);
                    continue;
                }
                Err(error) => return Err(error),
            };
            // The accept deadline may be much longer than an authorization's
            // remaining validity, so do not authenticate against bind-time UTC.
            // A rejected peer is not an identity and does not move the floor.
            let handshake_now = match observe_time(utc_floor) {
                Ok(now) => now,
                Err(error) => return Err(error),
            };
            match acceptor.accept(transport, handshake_now) {
                Ok(inner) => {
                    // HELLO has its own absolute budget. Do not leave this
                    // attempt's shutdown thread attached to the live socket.
                    drop(watch);
                    return Ok((inner, class, handshake_deadline));
                }
                Err(error) if peer_named_rejection(error) => {
                    reject_pause(&mut rejected, deadline);
                }
                Err(error) => return Err(RunError::Named(error)),
            }
        }
    }

    /// One outer acceptor per ingress slot, built before the accept loop.
    /// Direct slots stay `None`. A WSS slot is parsed from that listener's own
    /// borrowed chain and key. Identical PEM bytes still produce a distinct
    /// acceptor, so material stays bound to the socket that declared it.
    fn prebuild_outer_acceptors(
        ingress: &[CoreIngress<'_>],
    ) -> Result<Vec<Option<OpenSslOuterTlsAcceptor>>, RunError> {
        let mut acceptors = Vec::with_capacity(ingress.len());
        for entry in ingress {
            let Some(tls) = entry.tls() else {
                if entry.transport() != Transport::Direct {
                    return Err(RunError::HelloProfile);
                }
                acceptors.push(None);
                continue;
            };
            if entry.transport() != Transport::Wss {
                return Err(RunError::HelloProfile);
            }
            let acceptor = OpenSslOuterTlsAcceptor::from_pem(
                tls.certificate_chain().as_bytes(),
                tls.private_key().as_bytes(),
            )
            .map_err(RunError::OuterTls)?;
            acceptors.push(Some(acceptor));
        }
        Ok(acceptors)
    }

    /// Short absolute budget for this socket, never past the global deadline.
    pub(crate) fn handshake_deadline(global: Instant) -> Result<Instant, RunError> {
        let now = Instant::now();
        if now >= global {
            return Err(RunError::AcceptTimeout);
        }
        let remaining = global.saturating_duration_since(now);
        if remaining.is_zero() {
            return Err(RunError::AcceptTimeout);
        }
        Ok(now + remaining.min(DIAL_BUDGET))
    }

    /// Back off only the retry, and only inside the original accept deadline.
    pub(crate) fn reject_pause(rejected: &mut u32, deadline: Instant) {
        *rejected = rejected.saturating_add(1);
        let steps = rejected.saturating_sub(REJECT_BACKOFF_AFTER);
        let mut pause = REJECT_BACKOFF;
        for _ in 0..steps.min(4) {
            pause = pause.saturating_mul(2).min(REJECT_BACKOFF_CAP);
        }
        let pause = pause.min(deadline.saturating_duration_since(Instant::now()));
        if !pause.is_zero() {
            std::thread::sleep(pause);
        }
    }

    /// Peer/scanner failures of the outer accept. Local path, budget, and
    /// context failures stay terminal so a bad configuration cannot loop.
    pub(crate) fn peer_ingress_rejection(error: &RunError) -> bool {
        use boreas_tunnel::v4_transport::V4TransportError;
        match error {
            RunError::Dial(
                V4TransportError::Deadline
                | V4TransportError::Io(_)
                | V4TransportError::OuterTls(_)
                | V4TransportError::Upgrade(_),
            ) => true,
            _ => false,
        }
    }

    /// Named-inner refusals that prove nothing about the peer. Local identity,
    /// trust-anchor, policy, exporter, and validity failures stop the listener:
    /// `Validity` is also how the local anchor and policy clock fail, and the
    /// scope variants stay terminal because a stable local scope mismatch would
    /// otherwise retry until the accept deadline. No variant grants an identity.
    pub(crate) fn peer_named_rejection(error: NamedInnerError) -> bool {
        matches!(
            error,
            NamedInnerError::Transport
                | NamedInnerError::Deadline
                | NamedInnerError::Handshake
                | NamedInnerError::Profile
                | NamedInnerError::PeerKey
                | NamedInnerError::CoreBinding
                | NamedInnerError::EdgeBinding
        )
    }

    /// Joinable deadline for one accepted socket. Drop always signals and joins,
    /// so a rejected peer cannot leave a thread behind.
    struct HandshakeWatch {
        done: Option<mpsc::Sender<()>>,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl HandshakeWatch {
        fn arm(tcp: &TcpStream, deadline: Instant) -> Result<Self, RunError> {
            let cancel = tcp.try_clone().map_err(|_| RunError::Bind)?;
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            // One syscall still cannot outlive this attempt. The watchdog is
            // what keeps a trickle of bytes from refreshing that timeout.
            tcp.set_read_timeout(Some(budget))
                .map_err(|_| RunError::Bind)?;
            tcp.set_write_timeout(Some(budget))
                .map_err(|_| RunError::Bind)?;
            let (done, wake) = mpsc::channel();
            let worker = thread::Builder::new()
                .name("boreas-v4-handshake".into())
                .spawn(move || {
                    let wait = deadline.saturating_duration_since(Instant::now());
                    if wake.recv_timeout(wait).is_err() {
                        let _ = cancel.shutdown(Shutdown::Both);
                    }
                })
                .map_err(|_| RunError::Bind)?;
            Ok(Self {
                done: Some(done),
                worker: Some(worker),
            })
        }
    }

    impl Drop for HandshakeWatch {
        fn drop(&mut self) {
            if let Some(done) = self.done.take() {
                let _ = done.send(());
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    /// One non-blocking pass, then a short sleep, until `deadline`.
    ///
    /// `start` is the first listener examined. A full queue on listener 0 must
    /// not hide a peer already waiting on listener 1: each call begins one slot
    /// later, and every WouldBlock listener is still visited in the same pass.
    /// The returned socket is taken only while the absolute deadline is still
    /// in the future; a late accept is closed and reported as a timeout. The
    /// deadline is never refreshed by a byte or by another listener.
    fn accept_bounded(
        listeners: &[TcpListener],
        start: usize,
        deadline: Instant,
    ) -> Result<(usize, TcpStream), RunError> {
        if listeners.is_empty() {
            return Err(RunError::Bind);
        }
        let start = start % listeners.len();
        loop {
            if Instant::now() >= deadline {
                return Err(RunError::AcceptTimeout);
            }
            for step in 0..listeners.len() {
                let index = (start + step) % listeners.len();
                match listeners[index].accept() {
                    Ok((tcp, _peer)) => {
                        if Instant::now() >= deadline {
                            drop(tcp);
                            return Err(RunError::AcceptTimeout);
                        }
                        tcp.set_nonblocking(false).map_err(|_| RunError::Bind)?;
                        return Ok((index, tcp));
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => return Err(RunError::Bind),
                }
            }
            let pause =
                Duration::from_millis(20).min(deadline.saturating_duration_since(Instant::now()));
            if pause.is_zero() {
                return Err(RunError::AcceptTimeout);
            }
            std::thread::sleep(pause);
        }
    }

    /// Edge `HELLO` is built from the verified Core target and the same local
    /// configuration used for the TLS client.
    fn edge_hello(
        inner: VerifiedNamedInner,
        config: &Config,
        provisioned: &super::super::material::ProvisionedEdge,
    ) -> Result<(VerifiedHelloExchange, VerifiedCoreHopKey), RunError> {
        let core_hop = inner
            .verified_core_hop()
            .cloned()
            .ok_or(RunError::NamedCoreHop)?;
        let net = config.trust.network.octets();
        let expected_core = provisioned.expected_core();
        let core_node = core_node_id(expected_core.core_id())?;
        let core_generation = expected_core.identity_generation();
        let limits = local_limits(EDGE_CLASSES)?;
        let hello = Hello::new(HelloFields {
            version_min: HELLO_VERSION,
            version_max: HELLO_VERSION,
            net_id: net,
            target_core: TargetCore::new(core_node, core_generation)
                .map_err(|_| RunError::HelloProfile)?,
            mode: Mode::Device,
            capabilities: 0,
            limits,
            classes: EDGE_CLASSES,
            conn_epoch: nonzero_epoch()?,
        })
        .map_err(|_| RunError::HelloProfile)?;
        let policy = HelloPolicy::new(
            EndpointRole::Edge,
            NetworkId::from_local(net).ok_or(RunError::HelloProfile)?,
            CoreTarget::from_local(core_node, core_generation).ok_or(RunError::HelloProfile)?,
            0,
            limits,
        );
        let bounds = HelloExchangeBounds::from_budget(HELLO_BUDGET, HELLO_PER_OPERATION)
            .map_err(RunError::Hello)?;
        let exchange = VerifiedHelloExchange::edge_initiate(inner, hello, policy, limits, bounds)
            .map_err(RunError::Hello)?;
        Ok((exchange, core_hop))
    }

    /// Core `HELLO` validation and caller-owned `HELLO_ACK`.
    ///
    /// The ACK grants only a subset of the validated `HELLO` class set, echoes
    /// the exact epoch, and never mirrors a lane the caller did not request.
    fn core_hello(
        inner: VerifiedNamedInner,
        config: &Config,
        _core: &CoreBody,
        provisioned: &super::super::material::ProvisionedCore,
        now_us: u64,
        handshake_deadline: Instant,
    ) -> Result<VerifiedHelloExchange, RunError> {
        let net = config.trust.network.octets();
        let own_core = provisioned.own_core();
        let core_node = core_node_id(own_core.core_id())?;
        let core_generation = own_core.identity_generation();
        let local = local_limits(EDGE_CLASSES | CORE_CLASSES)?;
        let policy = HelloPolicy::new(
            EndpointRole::Core,
            NetworkId::from_local(net).ok_or(RunError::HelloProfile)?,
            CoreTarget::from_local(core_node, core_generation).ok_or(RunError::HelloProfile)?,
            0,
            local,
        );
        let bounds = hello_bounds_within(handshake_deadline)?;
        VerifiedHelloExchange::core_accept(inner, policy, local, bounds, |hello, _peer| {
            let granted = hello.classes() & EDGE_CLASSES;
            if granted == 0 {
                return Err(boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild);
            }
            let limits = limits_for(granted)
                .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)?;
            HelloAck::new(HelloAckFields {
                version: HELLO_VERSION,
                net_id: net,
                transport_id: csprng::random_array::<16>()
                    .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)?,
                limits,
                granted_classes: granted,
                conn_epoch: hello.conn_epoch(),
                server_time: now_us,
            })
            .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)
        })
        .map_err(RunError::Hello)
    }

    /// HELLO keeps its own absolute deadline. It cannot outlive the handshake
    /// budget, and a short read inside the exchange does not start a new one.
    fn hello_bounds_within(handshake_deadline: Instant) -> Result<HelloExchangeBounds, RunError> {
        let now = Instant::now();
        if now >= handshake_deadline {
            return Err(RunError::Hello(
                boreas_tunnel::v4_hello_exchange::HelloExchangeError::Deadline,
            ));
        }
        let remaining = handshake_deadline
            .saturating_duration_since(now)
            .min(HELLO_BUDGET);
        if remaining < Duration::from_millis(1) {
            return Err(RunError::Hello(
                boreas_tunnel::v4_hello_exchange::HelloExchangeError::Deadline,
            ));
        }
        let per_operation = HELLO_PER_OPERATION.min(remaining);
        HelloExchangeBounds::from_budget(remaining, per_operation).map_err(RunError::Hello)
    }

    fn core_node_id(core_id: u8) -> Result<u16, RunError> {
        boreas_pki::node_id(core_id, 1, PkiNodeRole::Core).map_err(|_| RunError::HelloProfile)
    }

    fn nonzero_epoch() -> Result<u64, RunError> {
        Ok(u64::from_be_bytes(random_nonzero()?))
    }

    fn local_limits(classes: u16) -> Result<Limits, RunError> {
        limits_for(classes)
    }

    /// One canonical lane array: every enabled class gets the same reviewed
    /// ceiling, every other lane is exactly zero. The lane mask therefore equals
    /// the class bitmap by construction.
    fn limits_for(classes: u16) -> Result<Limits, RunError> {
        let lanes: [u32; 8] = std::array::from_fn(|index| {
            if classes & (1u16 << index) == 0 {
                0
            } else if index == 3 {
                // The signed ATTACH response is ~7 KiB; a 4 KiB receive
                // window would make a conforming peer refuse it.
                8_192
            } else {
                HELLO_LANE_CEILING
            }
        });
        Limits::new(
            HELLO_CONN_WINDOW,
            HELLO_STREAM_WINDOW,
            DEFAULT_STREAMS_PER_SESSION,
            HELLO_MAX_FRAME,
            LaneCeilings::from_array(lanes),
        )
        .map_err(|_| RunError::HelloProfile)
    }

    /// A verified handoff result. The constructor requires the attach module's
    /// private `AttachCommitted` ordering marker, so no caller can reach TUN or
    /// routing without a real, durably committed attachment.
    struct AttachedSession {
        permit: VerifiedStaticUsePermit,
        grant: VerifiedAttachmentGrant,
        transport: &'static str,
        _committed: AttachCommitted,
        _session: LiveAttach,
        _network: Option<LinuxNetGuard>,
        started: Instant,
        trusted_until_us: u64,
        utc_floor: u64,
    }

    // These own the live connection until the runtime is stopped.
    enum LiveAttach {
        Edge(Box<EdgeAttachSession>),
        Core(Box<CoreAttachSession>),
        Handoff,
    }

    impl LiveAttach {
        fn is_present(&self) -> bool {
            match self {
                Self::Edge(session) => session.attached().is_some(),
                Self::Core(session) => session.committed().is_some(),
                Self::Handoff => false,
            }
        }
    }

    impl AttachedSession {
        fn new(
            permit: VerifiedStaticUsePermit,
            grant: VerifiedAttachmentGrant,
            transport: V4Transport,
            committed: AttachCommitted,
            session: LiveAttach,
            started: Instant,
            clock: (u64, u64),
        ) -> Self {
            let (trusted_until_us, utc_floor) = clock;
            Self {
                permit,
                grant,
                transport: transport_name(transport),
                _committed: committed,
                _session: session,
                _network: None,
                started,
                trusted_until_us,
                utc_floor,
            }
        }

        fn install_network(&mut self, guard: LinuxNetGuard) {
            self._network = Some(guard);
        }

        /// Stop the authenticated transport before removing generation-owned
        /// network objects. Failure must prevent a successor from publishing.
        fn retire(&mut self) -> Result<(), RunError> {
            let transport = std::mem::replace(&mut self._session, LiveAttach::Handoff);
            drop(transport);
            use boreas_tunnel::v4_link_owner::static_recovery::GenerationResources;
            if let Some(network) = self._network.take() {
                network
                    .shutdown_verified()
                    .map_err(|_| RunError::NetworkCleanup)?;
            }
            Ok(())
        }

        fn report(&self, config: &Config, applied: Applied) -> String {
            let role = match config.role {
                Role::Core => "core",
                Role::Edge => "edge",
            };
            format!(
                concat!(
                    "{{\"schema\":\"boreas-runtime-v4\",\"version\":4,",
                    "\"role\":\"{}\",\"network\":\"{}\",\"instance\":\"{}\",",
                    "\"transport\":\"{}\",\"named_tls\":\"verified\",",
                    "\"hello\":\"verified\",\"attach\":\"committed\",",
                    "\"tun\":\"{}\",\"routes\":{}}}"
                ),
                role,
                config.trust.network.to_hex(),
                config.instance,
                self.transport,
                applied.state,
                applied.routes,
            )
        }
    }

    impl boreas_tunnel::v4_link_owner::static_recovery::GenerationResources for LinuxNetGuard {
        fn shutdown_verified(
            mut self,
        ) -> Result<(), boreas_tunnel::v4_link_owner::RetirementError> {
            self.shutdown()
                .is_clean()
                .then_some(())
                .ok_or(boreas_tunnel::v4_link_owner::RetirementError)
        }
    }

    fn transport_name(transport: V4Transport) -> &'static str {
        match transport {
            V4Transport::Direct => "direct",
            V4Transport::Wss => "wss",
        }
    }

    /// Real named-Edge ATTACH handoff.
    ///
    /// The request, admission guard and every input are derived only from the
    /// verified initial access, the freshly verified Core operational token and
    /// the same session's exporter binding. Ingest happens before the guard
    /// installs state; TUN is not reachable until `Attached`.
    #[allow(clippy::too_many_arguments)]
    fn attach_edge(
        exchange: VerifiedHelloExchange,
        core_hop: VerifiedCoreHopKey,
        config: &Config,
        edge: &EdgeBody,
        provisioned: &super::super::material::ProvisionedEdge,
        class: V4Transport,
        keepalive: WsKeepaliveInterval,
        store: &DurableStore,
        utc_floor: &mut u64,
    ) -> Result<AttachedSession, RunError> {
        let initial_access = provisioned.initial_access().clone();
        if initial_access.net_id() != config.trust.network.octets() {
            return Err(RunError::AttachMaterial);
        }
        let assignment = provisioned
            .static_assignment()
            .cloned()
            .ok_or(RunError::AttachMaterial)?;
        let Some(configured_address) = edge.address else {
            return Err(RunError::DynamicEdgeUnsupported);
        };
        if assignment.address().octets() != configured_address.octets() {
            return Err(RunError::AttachMaterial);
        }
        let started = Instant::now();
        let now_us = observe_time(utc_floor)?;
        let core = provisioned
            .verify_core_operational(&core_hop, now_us)
            .map_err(RunError::Material)?;

        let device_class = Class::Device {
            node_id: NonZeroU16::new(initial_access.device_id()).ok_or(RunError::AdmissionInput)?,
            generation: NonZeroU64::new(initial_access.identity_generation())
                .ok_or(RunError::AdmissionInput)?,
        };
        let auth_epoch =
            AuthEpoch::from_raw(initial_access.auth_epoch()).ok_or(RunError::AdmissionInput)?;
        let granted = CapabilitySet::from_bits(u32::from(initial_access.capabilities().bits()))
            .map_err(RunError::Admission)?;
        let trusted_until_us = initial_access
            .expires()
            .min(exchange.policy().validity().1)
            .min(exchange.anchor_validity().1)
            .min(provisioned.local_hop_validity().1)
            .min(core.authorization_validity().1)
            .min(core.hop_validity().1);
        let channel = VerifiedChannel::from_verified_access(
            device_class,
            auth_epoch,
            granted,
            admission_expiry(trusted_until_us, now_us)?,
        )
        .map_err(RunError::Admission)?;
        let admission = AdmissionGuard::new(channel);

        let target_node = core_node_id(provisioned.expected_core().core_id())?;
        let local_target =
            LocalCoreTarget::from_verified(target_node).ok_or(RunError::AdmissionInput)?;
        let previous_attach_epoch = store.read_attach_epoch()?;
        let previous_permit = store.read_permit_position()?;
        let requested_attach_epoch = next_attach_epoch(previous_attach_epoch)?;
        let requested_expires = requested_expiry(&initial_access, now_us)?;
        let client_nonce = random32()?;
        let request = AttachRequest::from_initial_access(
            &initial_access,
            target_node,
            requested_attach_epoch,
            client_nonce,
            requested_expires,
        )
        .map_err(RunError::Attach)?;
        let input = EdgeAttachInput {
            initial_access,
            core,
            assignment,
            admission,
            local_target,
            previous_attach_epoch,
            previous_permit,
        };

        let mut session = boreas_tunnel::v4_attach_session::attach_edge(
            exchange,
            keepalive,
            input,
            request,
            nonzero_epoch()?,
            random16()?,
            now_us,
            MonoTime::from_millis(0),
            Box::new(store.fork()?),
        )
        .map_err(RunError::Attach)?;
        let (attached, observed_utc) = drive_edge(&mut session, utc_floor, started)?;
        let trusted_until_us = trusted_until_us
            .min(attached.grant.validity().1)
            .min(attached.permit.validity().1);
        Ok(AttachedSession::new(
            attached.permit,
            attached.grant,
            class,
            attached.committed,
            LiveAttach::Edge(Box::new(session)),
            started,
            (trusted_until_us, observed_utc),
        ))
    }

    /// Real named-Core ATTACH handoff for exactly one named static Edge.
    #[allow(clippy::too_many_arguments)]
    fn attach_core(
        exchange: VerifiedHelloExchange,
        config: &Config,
        _core: &CoreBody,
        provisioned: &super::super::material::ProvisionedCore,
        class: V4Transport,
        keepalive: WsKeepaliveInterval,
        store: &DurableStore,
        utc_floor: &mut u64,
    ) -> Result<AttachedSession, RunError> {
        let initial_access = provisioned.initial_access().clone();
        let assignment = provisioned.static_assignment().clone();
        let core = provisioned.operational_grant().verified().clone();
        let binding = ChannelBinding::from_exporter(exchange.channel_binding());
        let attachment_signer = provisioned
            .attachment_signer(binding)
            .map_err(RunError::Material)?;
        let permit_signer = provisioned
            .static_permit_signer()
            .map_err(RunError::Material)?;
        let ledger =
            StaticPermitLedger::new(config.trust.network.octets()).map_err(RunError::Ledger)?;
        let target_node = core_node_id(provisioned.own_core().core_id())?;
        let local_target =
            LocalCoreTarget::from_verified(target_node).ok_or(RunError::AdmissionInput)?;
        let previous_attach_epoch = store.read_attach_epoch()?;
        let previous_permit = store.read_permit_position()?;
        // The snapshot preserves replay counters, not release/expiry fencing.
        // A freshly-created ledger cannot prove that an earlier session has
        // stopped using this address; never issue a second active permit.
        if previous_permit.is_some() {
            return Err(RunError::Ledger(
                boreas_pki::v4_static::Error::AddressFenced,
            ));
        }
        // Sample UTC after starting the monotonic origin; this makes the
        // conversion conservative even if trusted_now_us takes time.
        let started = Instant::now();
        let now_us = observe_time(utc_floor)?;
        // The guard represents the verified Edge peer, not the local Core.
        // Never extend any signed authorization/policy validity window.
        let edge_hop_expiry = exchange
            .verified_edge_hop()
            .ok_or(RunError::AdmissionInput)?
            .validity()
            .1;
        let expires = initial_access
            .expires()
            .min(exchange.policy().validity().1)
            .min(exchange.anchor_validity().1)
            .min(edge_hop_expiry)
            .min(core.authorization_validity().1)
            .min(core.hop_validity().1);
        let remaining_ms = expires.checked_sub(now_us).ok_or(RunError::AttachExpiry)? / 1_000;
        if remaining_ms == 0 {
            return Err(RunError::AttachExpiry);
        }
        let peer_class = Class::Device {
            node_id: NonZeroU16::new(initial_access.device_id()).ok_or(RunError::AdmissionInput)?,
            generation: NonZeroU64::new(initial_access.identity_generation())
                .ok_or(RunError::AdmissionInput)?,
        };
        let admission = AdmissionGuard::new(
            VerifiedChannel::from_verified_access(
                peer_class,
                AuthEpoch::from_raw(initial_access.auth_epoch()).ok_or(RunError::AdmissionInput)?,
                CapabilitySet::from_bits(u32::from(initial_access.capabilities().bits()))
                    .map_err(RunError::Admission)?,
                MonoTime::from_millis(remaining_ms),
            )
            .map_err(RunError::Admission)?,
        );
        let input = CoreAttachInput {
            admission,
            initial_access,
            assignment,
            core,
            attachment_signer,
            permit_signer,
            ledger,
            local_target,
            previous_attach_epoch,
            previous_permit,
        };

        let mut session = boreas_tunnel::v4_attach_session::attach_core(
            exchange,
            keepalive,
            input,
            Box::new(store.fork()?),
            now_us,
            MonoTime::from_millis(0),
        )
        .map_err(RunError::Attach)?;
        let (attached, observed_utc) = drive_core(&mut session, utc_floor, started)?;
        let trusted_until_us = expires
            .min(attached.grant.validity().1)
            .min(attached.permit.validity().1);
        Ok(AttachedSession::new(
            attached.permit,
            attached.grant,
            class,
            attached.committed,
            LiveAttach::Core(Box::new(session)),
            started,
            (trusted_until_us, observed_utc),
        ))
    }

    fn drive_edge(
        session: &mut EdgeAttachSession,
        utc_floor: &mut u64,
        started: Instant,
    ) -> Result<(EdgeAttached, u64), RunError> {
        let deadline = started
            .checked_add(ATTACH_DRIVE_BUDGET)
            .ok_or(RunError::Deadline)?;
        loop {
            let now_us = observe_time(utc_floor)?;
            let mono = MonoTime::from_millis(elapsed_millis(started));
            match session.poll(now_us, mono) {
                Ok(EdgeAttachEvent::Attached(attached)) => return Ok((*attached, now_us)),
                Ok(EdgeAttachEvent::Idle) => sleep_attach_wake(session.next_wake(Instant::now())),
                Ok(_) => {}
                Err(error) => return Err(RunError::Attach(error)),
            }
            if Instant::now() >= deadline {
                return Err(RunError::AttachTimeout);
            }
        }
    }

    fn drive_core(
        session: &mut CoreAttachSession,
        utc_floor: &mut u64,
        started: Instant,
    ) -> Result<(CoreAttached, u64), RunError> {
        let deadline = started
            .checked_add(ATTACH_DRIVE_BUDGET)
            .ok_or(RunError::Deadline)?;
        loop {
            let now_us = observe_time(utc_floor)?;
            match session.poll(now_us, MonoTime::from_millis(elapsed_millis(started))) {
                Ok(CoreAttachEvent::Committed(attached)) => return Ok((*attached, now_us)),
                Ok(CoreAttachEvent::Idle) => sleep_attach_wake(session.next_wake(Instant::now())),
                Ok(_) => {}
                Err(error) => return Err(RunError::Attach(error)),
            }
            if Instant::now() >= deadline {
                return Err(RunError::AttachTimeout);
            }
        }
    }

    fn sleep_attach_wake(wake: Option<Instant>) {
        let wait = wake.map_or(ATTACH_IDLE_CAP, |wake| {
            wake.saturating_duration_since(Instant::now())
                .min(ATTACH_IDLE_CAP)
        });
        std::thread::sleep(wait.max(Duration::from_millis(1)));
    }

    fn elapsed_millis(started: Instant) -> u64 {
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn admission_expiry(expires: u64, now_us: u64) -> Result<MonoTime, RunError> {
        if expires <= now_us {
            return Err(RunError::AttachExpiry);
        }
        let millis = (expires - now_us) / 1_000;
        if millis == 0 {
            return Err(RunError::AttachExpiry);
        }
        Ok(MonoTime::from_millis(millis))
    }

    fn requested_expiry(
        initial_access: &VerifiedInitialAccess,
        now_us: u64,
    ) -> Result<u64, RunError> {
        let requested = now_us
            .checked_add(ATTACH_TTL_US)
            .ok_or(RunError::AttachExpiry)?;
        let expires = requested.min(initial_access.validity().1);
        if expires <= now_us {
            return Err(RunError::AttachExpiry);
        }
        Ok(expires)
    }

    fn next_attach_epoch(previous: Option<u64>) -> Result<u64, RunError> {
        match previous {
            None => Ok(1),
            Some(previous) => previous.checked_add(1).ok_or(RunError::AttachExpiry),
        }
    }

    fn random_nonzero<const N: usize>() -> Result<[u8; N], RunError> {
        for _ in 0..8 {
            let bytes = csprng::random_array::<N>().map_err(|_| RunError::Entropy)?;
            if bytes != [0; N] {
                return Ok(bytes);
            }
        }
        Err(RunError::Entropy)
    }

    fn random16() -> Result<[u8; 16], RunError> {
        random_nonzero()
    }

    fn random32() -> Result<[u8; 32], RunError> {
        random_nonzero()
    }

    /// The Edge persists both exact signed objects before installing admission
    /// state. The idempotency key is the verified attachment id.
    impl EdgeAttachIngest for DurableStore {
        fn ingest(
            &mut self,
            request: EdgeAttachIngestRequest<'_>,
        ) -> Result<(), AttachCommitError> {
            let payload = encode_attachment(
                request.signed_grant,
                request.signed_permit,
                request.assignment,
                request.verified_grant.validity().1,
                request.verified_permit.validity().1,
                None,
            )?;
            self.commit_attachment(
                request.verified_grant.attachment_id(),
                request.verified_permit.attach_epoch(),
                request.verified_permit.position(),
                &payload,
            )
            .map_err(map_commit)
        }
    }

    /// The Core commits both exact signed objects after both signatures verify
    /// and the staged ledger acquired the permit, before any response is queued.
    impl CoreAttachCommit for DurableStore {
        fn commit(
            &mut self,
            request: CoreAttachCommitRequest<'_>,
        ) -> Result<(), AttachCommitError> {
            let payload = encode_attachment(
                request.signed_grant,
                request.signed_permit,
                request.assignment,
                request.attachment_expires_us,
                request.permit_expires_us,
                Some(request.request_id),
            )?;
            self.commit_attachment(
                request.idempotency_key,
                request.verified_permit.attach_epoch(),
                request.verified_permit.position(),
                &payload,
            )
            .map_err(map_commit)
        }
    }

    fn map_commit(error: RunError) -> AttachCommitError {
        match error {
            RunError::DurableConflict | RunError::DurableShape => AttachCommitError::Rejected,
            _ => AttachCommitError::Unavailable,
        }
    }

    /// Exact durable payload: both signed objects byte-for-byte plus the
    /// verified assignment facts and the caller's expiry/request context.
    fn encode_attachment(
        grant: &SignedAttachmentGrant,
        permit: &SignedStaticUsePermit,
        assignment: &VerifiedStaticAssignment,
        attachment_expires_us: u64,
        permit_expires_us: u64,
        request_id: Option<u64>,
    ) -> Result<Vec<u8>, AttachCommitError> {
        let mut out = Vec::with_capacity(16 * 1024);
        out.extend_from_slice(b"BOREAS-V4-DURABLE-ATTACH\0");
        if let Some(request_id) = request_id {
            out.extend_from_slice(&request_id.to_be_bytes());
        }
        push_blob(&mut out, grant.tbs())?;
        push_blob(&mut out, grant.ed25519_signature())?;
        push_blob(&mut out, grant.mldsa65_signature())?;
        push_blob(&mut out, permit.tbs())?;
        push_blob(&mut out, permit.ed25519_signature())?;
        push_blob(&mut out, permit.mldsa65_signature())?;
        out.extend_from_slice(&assignment.net_id());
        out.extend_from_slice(&assignment.assignment_id());
        out.extend_from_slice(&assignment.address().octets());
        out.extend_from_slice(&assignment.assignment_epoch().to_be_bytes());
        out.extend_from_slice(&assignment.subject_hash());
        let (not_before, expires) = assignment.validity();
        out.extend_from_slice(&not_before.to_be_bytes());
        out.extend_from_slice(&expires.to_be_bytes());
        out.extend_from_slice(&attachment_expires_us.to_be_bytes());
        out.extend_from_slice(&permit_expires_us.to_be_bytes());
        Ok(out)
    }

    fn push_blob(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), AttachCommitError> {
        let length = u32::try_from(bytes.len()).map_err(|_| AttachCommitError::Rejected)?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(bytes);
        Ok(())
    }

    /// TUN/routing is reached only with an `AttachedSession`, i.e. only after
    /// the real attach session returned a durable commit proof and a verified
    /// static permit.
    fn apply_after_attach(
        attached: &mut AttachedSession,
        config: &Config,
        now_us: u64,
        store: &DurableStore,
    ) -> Result<Applied, RunError> {
        validate_permit(&attached.permit, config, now_us)?;
        if config.role == Role::Edge {
            store.write_atomic("runtime-permit", &permit_record(&attached.permit))?;
        }
        install_tun_and_routes(attached, config, now_us)
    }

    fn validate_permit(
        permit: &VerifiedStaticUsePermit,
        config: &Config,
        now_us: u64,
    ) -> Result<(), RunError> {
        let (not_before, expires) = permit.validity();
        if permit.net_id() != config.trust.network.octets()
            || now_us < not_before
            || now_us >= expires
            || permit.session_id().iter().all(|byte| *byte == 0)
            || permit.attach_epoch() == 0
            || permit.permit_seq() == 0
        {
            return Err(RunError::Permit);
        }
        match (&config.body, config.role) {
            (Body::Edge(edge), Role::Edge) => {
                let Some(address) = edge.address else {
                    return Err(RunError::DynamicEdgeUnsupported);
                };
                if permit.address() != address.octets() {
                    return Err(RunError::Permit);
                }
            }
            (Body::Core(_), Role::Core) => {}
            _ => return Err(RunError::RoleMismatch),
        }
        Ok(())
    }

    fn permit_record(permit: &VerifiedStaticUsePermit) -> Vec<u8> {
        let mut out = Vec::with_capacity(100);
        out.extend_from_slice(&permit.net_id());
        out.extend_from_slice(&permit.address());
        out.extend_from_slice(&permit.assignment_id());
        out.extend_from_slice(&permit.permit_id());
        out.extend_from_slice(&permit.permit_seq().to_be_bytes());
        out.extend_from_slice(&permit.attach_epoch().to_be_bytes());
        out.extend_from_slice(&permit.session_id());
        let (not_before, expires) = permit.validity();
        out.extend_from_slice(&not_before.to_be_bytes());
        out.extend_from_slice(&expires.to_be_bytes());
        out
    }

    #[allow(
        dead_code,
        reason = "constructed by the narrow TUN/route helper once it lands"
    )]
    struct Applied {
        state: &'static str,
        routes: usize,
    }

    /// Real TUN/route application is the narrow helper owned by the route
    /// transaction slice. This seam refuses rather than partially applying a
    /// route, masking a conflict, or claiming a device that was not installed.
    fn install_tun_and_routes(
        attached: &mut AttachedSession,
        config: &Config,
        now_us: u64,
    ) -> Result<Applied, RunError> {
        if config.role == Role::Core {
            return Ok(Applied {
                state: "not-applicable",
                routes: 0,
            });
        }
        // Local routing intent needs independently verified RouteGrant and
        // RouteOwnership objects; the static assignment/permit does not carry
        // them. Refuse rather than silently installing only part of the intent.
        if !config.routing.accept.is_empty()
            || !config.routing.advertise.is_empty()
            || config.routing.accept_overlay
        {
            return Err(RunError::RouteAuthorityUnavailable);
        }
        let plan = RoutePlan {
            additions: Vec::new(),
            removals: Vec::new(),
            unchanged: Vec::new(),
            rejected: Vec::new(),
            rollback: Vec::new(),
            boundaries: PlanBoundaries::after_plan(),
        };
        let tun = LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU);
        let guard = apply_static_network(
            &attached.permit,
            &attached.grant,
            &config.routing,
            &plan,
            tun,
            now_us,
        )
        .map_err(RunError::LinuxNet)?;
        let routes = guard.installed_routes();
        attached.install_network(guard);
        Ok(Applied {
            state: "applied",
            routes,
        })
    }

    #[derive(Debug)]
    enum RunError {
        Load(LoadError),
        Time,
        RoleMismatch,
        RuntimeNotReady,
        RevocationFence(super::super::revocation_fence::FenceError),
        RevocationStartup(super::super::revocation_runtime::StartupError),
        DynamicEdgeUnsupported,
        EnrollmentUnsupported,
        EnrollmentNotProvisioned,
        MultiListenerUnsupported,
        /// Two listeners claim one transport, or two binds name one socket.
        /// Direct and WSS are never multiplexed by sniffing a single fd.
        ListenerTransport,
        Material(super::super::material::MaterialError),
        Plan(PlanError),
        StateRoot,
        StateShape,
        StateOwner,
        StateMode,
        StateIo,
        StateBusy,
        DurableShape,
        DurableIo,
        DurableConflict,
        Entropy,
        Bind,
        AcceptTimeout,
        Deadline,
        Dial(boreas_tunnel::v4_transport::V4TransportError),
        OuterTls(boreas_tunnel::TunnelError),
        Named(boreas_tunnel::v4_inner_named::NamedInnerError),
        NamedCoreHop,
        HelloProfile,
        Hello(boreas_tunnel::v4_hello_exchange::HelloExchangeError),
        AttachMaterial,
        AdmissionInput,
        Admission(boreas_tunnel::v4_admission::AdmissionError),
        Ledger(boreas_pki::v4_static::Error),
        Attach(AttachError),
        Business(SessionError),
        AttachExpiry,
        AttachTimeout,
        Permit,
        LinuxNet(super::super::linux_net::LinuxNetFailure),
        NetworkCleanup,
        RouteAuthorityUnavailable,
    }

    impl RunError {
        fn code(&self) -> &'static str {
            match self {
                Self::Load(_) => "E_RUNTIME_CONFIG",
                Self::Time => "E_RUNTIME_TIME",
                Self::RoleMismatch => "E_RUNTIME_ROLE_BODY_MISMATCH",
                Self::RuntimeNotReady => "E_RUNTIME_NOT_WIRED",
                Self::RevocationFence(_) => "E_RUNTIME_REVOCATION_RECONCILIATION_UNAVAILABLE",
                Self::RevocationStartup(_) => "E_RUNTIME_REVOCATION_STARTUP",
                Self::DynamicEdgeUnsupported => "E_RUNTIME_DYNAMIC_UNSUPPORTED",
                Self::EnrollmentUnsupported => "E_RUNTIME_ENROLLMENT_UNSUPPORTED",
                Self::EnrollmentNotProvisioned => "E_RUNTIME_ENROLLMENT_NOT_PROVISIONED",
                Self::MultiListenerUnsupported => "E_RUNTIME_MULTI_LISTENER_UNSUPPORTED",
                Self::ListenerTransport => "E_RUNTIME_LISTENER_TRANSPORT",
                Self::Material(_) => "E_RUNTIME_MATERIAL",
                Self::Plan(_) => "E_RUNTIME_PLAN",
                Self::StateRoot => "E_RUNTIME_STATE_ROOT",
                Self::StateShape => "E_RUNTIME_STATE_SHAPE",
                Self::StateOwner => "E_RUNTIME_STATE_OWNER",
                Self::StateMode => "E_RUNTIME_STATE_MODE",
                Self::StateIo => "E_RUNTIME_STATE_IO",
                Self::StateBusy => "E_RUNTIME_STATE_BUSY",
                Self::DurableShape => "E_RUNTIME_DURABLE_SHAPE",
                Self::DurableIo => "E_RUNTIME_DURABLE_IO",
                Self::DurableConflict => "E_RUNTIME_DURABLE_CONFLICT",
                Self::Entropy => "E_RUNTIME_ENTROPY",
                Self::Bind => "E_RUNTIME_BIND",
                Self::AcceptTimeout => "E_RUNTIME_ACCEPT_TIMEOUT",
                Self::Deadline => "E_RUNTIME_DEADLINE",
                Self::Dial(_) => "E_RUNTIME_TRANSPORT",
                Self::OuterTls(_) => "E_RUNTIME_OUTER_TLS",
                Self::Named(_) => "E_RUNTIME_NAMED_INNER",
                Self::NamedCoreHop => "E_RUNTIME_NAMED_CORE_HOP",
                Self::HelloProfile => "E_RUNTIME_HELLO_PROFILE",
                Self::Hello(_) => "E_RUNTIME_HELLO",
                Self::AttachMaterial => "E_RUNTIME_ATTACH_MATERIAL",
                Self::AdmissionInput => "E_RUNTIME_ADMISSION_INPUT",
                Self::Admission(_) => "E_RUNTIME_ADMISSION",
                Self::Ledger(_) => "E_RUNTIME_LEDGER",
                Self::Attach(_) => "E_RUNTIME_ATTACH",
                Self::Business(_) => "E_RUNTIME_BUSINESS",
                Self::AttachExpiry => "E_RUNTIME_ATTACH_EXPIRY",
                Self::AttachTimeout => "E_RUNTIME_ATTACH_TIMEOUT",
                Self::Permit => "E_RUNTIME_PERMIT",
                Self::LinuxNet(_) => "E_RUNTIME_LINUX_NET",
                Self::NetworkCleanup => "E_RUNTIME_NETWORK_CLEANUP",
                Self::RouteAuthorityUnavailable => "E_RUNTIME_ROUTE_AUTHORITY",
            }
        }

        fn render(&self) -> String {
            format!("{}: {}", self.code(), self)
        }
    }

    impl fmt::Display for RunError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Load(error) => fmt::Display::fmt(error, formatter),
                Self::RevocationFence(error) => fmt::Display::fmt(error, formatter),
                Self::RevocationStartup(error) => formatter.write_str(error.text()),
                Self::Material(error) => fmt::Display::fmt(error, formatter),
                Self::Plan(error) => fmt::Display::fmt(error, formatter),
                Self::Dial(error) => fmt::Display::fmt(error, formatter),
                Self::OuterTls(error) => fmt::Display::fmt(error, formatter),
                Self::Named(error) => fmt::Display::fmt(error, formatter),
                Self::Hello(error) => fmt::Display::fmt(error, formatter),
                Self::Admission(error) => fmt::Display::fmt(error, formatter),
                Self::Ledger(error) => fmt::Display::fmt(error, formatter),
                Self::Attach(error) => fmt::Display::fmt(error, formatter),
                Self::Business(error) => write!(formatter, "business session failed: {error:?}"),
                Self::LinuxNet(error) => fmt::Display::fmt(error, formatter),
                Self::NetworkCleanup => {
                    formatter.write_str("previous network generation could not be fully retired")
                }
                Self::Time => formatter.write_str("trusted wall clock is unavailable"),
                Self::RoleMismatch => formatter.write_str("configuration role and body disagree"),
                Self::RuntimeNotReady => {
                    formatter.write_str("business runtime is not wired; no node was started")
                }
                Self::DynamicEdgeUnsupported => {
                    formatter.write_str("dynamic Edge address allocation is not implemented")
                }
                Self::EnrollmentUnsupported => {
                    formatter.write_str("enrollment is outside this native startup milestone")
                }
                Self::EnrollmentNotProvisioned => formatter.write_str(
                    "online enrollment policy is present but no live issuer or journal is bound",
                ),
                Self::MultiListenerUnsupported => formatter.write_str(
                    "a Core listener set must be one or two sockets, each a single transport",
                ),
                Self::ListenerTransport => formatter.write_str(
                    "Direct and WSS cannot share one socket; each listener is one transport",
                ),
                Self::StateRoot => formatter.write_str("state root is not the derived path"),
                Self::StateShape => formatter.write_str("state path is not a real directory"),
                Self::StateOwner => {
                    formatter.write_str("state directory owner is not this process")
                }
                Self::StateMode => {
                    formatter.write_str("state directory permissions are not 0700 / too open")
                }
                Self::StateIo => formatter.write_str("state directory could not be opened"),
                Self::StateBusy => formatter.write_str("another process owns this instance state"),
                Self::DurableShape => {
                    formatter.write_str("durable record name or shape is invalid")
                }
                Self::DurableIo => formatter.write_str("durable record I/O failed"),
                Self::DurableConflict => {
                    formatter.write_str("durable record already exists with different content")
                }
                Self::Entropy => formatter.write_str("system entropy is unavailable"),
                Self::Bind => formatter.write_str("listener bind or accept failed"),
                Self::AcceptTimeout => {
                    formatter.write_str("no peer arrived within the accept deadline")
                }
                Self::Deadline => formatter.write_str("startup deadline could not be represented"),
                Self::HelloProfile => formatter.write_str("native v4 HELLO profile is unavailable"),
                Self::NamedCoreHop => {
                    formatter.write_str("named inner session lacks its verified Core hop token")
                }
                Self::AttachMaterial => {
                    formatter.write_str("verified static attachment material is unavailable")
                }
                Self::AdmissionInput => formatter.write_str("verified admission input is unusable"),
                Self::AttachExpiry => {
                    formatter.write_str("verified attachment validity is too short")
                }
                Self::AttachTimeout => formatter
                    .write_str("ATTACH did not reach its committed event before the deadline"),
                Self::Permit => formatter.write_str("static permit did not match this session"),
                Self::RouteAuthorityUnavailable => {
                    formatter.write_str("configured routes have no independent grant authority")
                }
            }
        }
    }

    impl std::error::Error for RunError {}

    #[cfg(test)]
    mod tests {
        include!("run/tests.rs");
    }
}
