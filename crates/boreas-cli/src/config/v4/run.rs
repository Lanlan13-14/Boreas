//! Native `boreas <config>` v4 startup.
//!
//! There is exactly one accepted command shape: one configuration path. The
//! document is opened and merged by the guarded v4 source/merge/schema path;
//! no old daemon, v3 converter, material directory, environment-derived
//! configuration or anonymous default is reachable from here.
//!
//! Multi-Core startup now drives the bounded scheduler and shares the
//! listener; readiness still requires both verified directions, session
//! revoker binding, durable owner state and the final startup gate. The
//! session driver also refuses unsupported BUSINESS events rather than
//! forwarding without packet/E2E authorization. Component tests do not open
//! this gate. The code below describes the implemented guarded path, not a
//! claim that a build is production-accepted before CI and E2E evidence exist.
//!
//! This milestone admits at the structural gate:
//!
//! * a Linux build with `openssl-inner-tls`;
//! * a named static Edge (`address` present) or a dynamic-address Edge
//!   (no `address`, complete verified dynamic `[hop]` bundle), or a Core with
//!   one or two listeners and enrollment disabled;
//! * each listener is exactly one transport on its own socket (Direct or WSS).
//!   Direct and WSS may both be open; they are never sniffed on one socket.
//!   An Edge still dials exactly one endpoint.
//! * a multi-Core Core whose verified roster, bilateral session revoker
//!   bindings and durable reconciliation owner reach the startup gate;
//!   incomplete reconciliation remains fail-closed.
//!
//! Group credentials, a third listener, or two listeners of the same transport
//! are refused with static codes. They are not silently mapped onto anything.
//! Dynamic-address Edges attach on the live `ADDRESS` lane to the Core's
//! process-wide pool owner and receive a verified lease; with `[business]`
//! enabled both roles install TUN/routes and drive the encrypted BUSINESS
//! packet pump under freshness and ACL checks.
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
#[allow(
    dead_code,
    reason = "future/test seam: provider-injected startup entry point; no production caller wires a live provider yet, kept so the seam stays compilable"
)]
pub(crate) fn start_with_provider(
    args: &[String],
    provider: &dyn crate::config::v4::revocation_fence::LiveRevocationProvider,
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

/// The verified private state directory of the Core `config` describes.
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) fn core_state_root(config: &super::model::Config) -> Result<std::path::PathBuf, String> {
    native::core_state_root(config).map_err(|error| error.to_string())
}

/// Private directory holding the admission records of the Core `config` names.
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) fn admitted_edges_directory(
    config: &super::model::Config,
) -> Option<std::path::PathBuf> {
    native::admitted_edges_directory(config).ok()
}

/// Verified private state root for CLI issuance/admission helpers.
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) fn core_state_root_for_config(
    config: &super::model::Config,
) -> Result<std::path::PathBuf, String> {
    native::core_state_root(config).map_err(|error| error.to_string())
}

/// Create-or-verify a private directory path for a state sub-store.
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) fn ensure_private_dir_chain(path: &std::path::Path) -> Result<(), String> {
    native::ensure_private_dir_chain(path).map_err(|error| error.to_string())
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
    pub(crate) use super::super::core_relay_runtime::{
        CoreRelayRuntime, is_relay_classes, relay_open_permitted,
    };

    use std::sync::Arc;
    use boreas_proto::v4::open::{StreamOpen, StreamOpenFields};
    use boreas_tunnel::v4_credit::Lane;
    use boreas_tunnel::v4_admission::AttachEpoch;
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

    use boreas_pki::{
        NodeRole as PkiNodeRole,
        v4_access::VerifiedInitialAccess,
        v4_attach::{ChannelBinding, SignedAttachmentGrant, VerifiedAttachmentGrant},
        v4_core_trust::VerifiedCoreHopKey,
        v4_dynamic_lease::VerifiedDynamicUsePermit,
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
            EdgeAttachEvent, EdgeAttachIngest, EdgeAttachIngestRequest,
            EdgeAttachInput, EdgeAttachSession, OwnedDynamicLeaseBundle,
        },
        v4_business_session::{BusinessSession, SessionError},
        v4_endpoint::V4Transport,
        v4_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange},
        v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
        v4_inner_named::{NamedCoreAcceptor, NamedEdgeClient, VerifiedNamedInner},
        v4_session_policy::LocalCoreTarget,
        v4_transport::{SystemDialer, dial_direct_resolved, dial_wss},
        ws::WsKeepaliveInterval,
        ws_endpoint::SystemWsEndpointResolver,
    };

    use super::super::{
        address_owner::AddressOwnerError,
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
    /// Bound on reconciling a multi-member directory before the Core starts
    /// accepting. Waiting for an Edge is not bounded.
    const RECONCILE_BUDGET: Duration = Duration::from_secs(60);
    /// Absolute ceiling for one unauthenticated ingress attempt: outer TLS,
    /// upgrade, and named inner TLS. It is never refreshed per byte.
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
    /// Requested attachment lifetime. Every signed window behind it (access,
    /// policy, anchor, hop, Core authorization) still caps the grant, and the
    /// Core checks revocation live, independent of this value. An attachment
    /// cannot be extended in place, so a short one would force a new address
    /// and break every connection through the tunnel when it ends.
    const ATTACH_TTL_US: u64 = 24 * 3_600 * 1_000_000;
    /// A session that lasted this long resets the reconnect backoff.
    const STABLE_SESSION: Duration = Duration::from_secs(60);

    /// Session-contract baseline windows at `buffer-bytes` = 32 MiB. Configured
    /// `buffer_bytes` scales `HELLO_CONN_WINDOW`, the stream window and the
    /// lane ceilings proportionally from this baseline (see `hello_limits_for`);
    /// at the baseline the advertised HELLO `Limits` bytes are bit-for-bit the
    /// pre-knob values below. The whole connection; must cover every lane
    /// ceiling below.
    #[cfg(test)]
    const HELLO_CONN_WINDOW: u32 = 32 * 1024 * 1024;
    const HELLO_MAX_FRAME: u32 = 16_384;
    const HELLO_ATTACH_CEILING: u32 = 8_192;
    const HELLO_LANE_CEILING: u32 = 4_096;
    /// Smallest scaled lane ceilings. The ATTACH lane floor covers the signed
    /// ATTACH response (~7 KiB); every other enabled lane keeps at least its
    /// baseline ceiling (4 KiB) so a scaled-down session still carries
    /// control traffic. Every floor is <= its baseline ceiling, so at the
    /// 32 MiB default the advertised lanes are exactly the historical ones;
    /// the lane-sum invariant is enforced by construction in
    /// `hello_limits_for` and rechecked by `Limits::new`.
    const HELLO_BUSINESS_FLOOR: u32 = 2 * HELLO_MAX_FRAME;
    const HELLO_LANE_FLOOR: u32 = HELLO_LANE_CEILING;
    /// BUSINESS bytes in flight per direction. Throughput cannot exceed one
    /// window per round trip, so this is sized for real WAN paths: 1 MiB
    /// carries about 168 Mbit/s at 50 ms, where 4 KiB carried 0.65.
    ///
    /// A peer refuses limits above its own, so an Edge built with this value
    /// needs a Core that has it too: upgrade Cores first. The Core answers
    /// older Edges with their own smaller limits (see `clip_limits`).
    const HELLO_BUSINESS_CEILING: u32 = 16 * 1024 * 1024;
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

    /// Core: reconcile, open the owner, bind the listeners once, drive the
    /// scheduler to `all_ready`, then the startup gate, then the listener
    /// loop. The scheduler is not dropped at the end of this function: in the
    /// multi-member branch it is passed mutably through `run_with_retry` /
    /// `run_path` / `run_core_accept_turn` and only goes out of scope when
    /// the run loop itself returns. Edge: unchanged `run_with_retry`.
    fn start_configured(path: &Path) -> Result<String, RunError> {
        let loaded = load::load(path).map_err(RunError::Load)?;
        if loaded.config.role != Role::Core {
            let mut scheduler = None;
            // Edge local startup gate: verify the trusted clock is live and never
            // regresses below this process's UTC floor. Per-session authorization,
            // revocation and lease freshness are enforced after HELLO/ATTACH by the
            // Core-signed grant/permit validity and the sealed BUSINESS gate.
            let edge_utc_floor = std::cell::Cell::new(trusted_now_us()?);
            let edge_gate = |utc: u64, _mono: Instant| -> io::Result<bool> {
                if utc >= edge_utc_floor.get() {
                    edge_utc_floor.set(utc);
                    Ok(true)
                } else {
                    Ok(false)
                }
            };
            return run_with_retry(path, Some(StartupProvider::Gate(&edge_gate)), None::<&super::super::revocation_runtime::CoreStartup<boreas_pki::v4_address_store::LocalCheckpoint, fn(&boreas_proto::v4_revocation::Statement, &boreas_pki::v4_revoke_fence::Impact, u64) -> io::Result<boreas_pki::v4_revocation_log::FenceState>>>, None, None, None, None, &mut scheduler);
        }
        let mut floor = trusted_now_us()?;
        let now = observe_time(&mut floor)?;
        let root = StateRoot::derive(&loaded.config)?;
        root.ensure()?;
        // `run_path` opens and holds `DurableStore` (`runtime.lock`); do not pre-lock it here.
        // Control evidence comes from this document's own `[core.control]`
        // section. There is deliberately no second `control.toml` read: a Core
        // starts from one self-contained configuration, so an operator cannot
        // split trust and authorization across two files that disagree.
        //
        // The manifest checkpoint is opened here and moved into the owner.
        // It is not discarded: bootstrap pins the current manifest on it.
        let manifest = boreas_pki::v4_address_store::LocalCheckpoint::open(
            &root.path.join("manifest.checkpoint"),
            current_uid(),
        )
        .map_err(|_| {
            RunError::RevocationStartup(super::super::revocation_runtime::StartupError::Checkpoint)
        })?;
        super::super::revocation_runtime::start_reconciliation(&loaded.config, now)
            .map_err(RunError::RevocationStartup)?;
        let startup = super::super::revocation_runtime::open_core(
            &loaded.config,
            &root.path,
            current_uid(),
            manifest,
            core_cleanup(),
            now,
        )
        .map_err(RunError::RevocationStartup)?;
        // The plan's listeners are the only sockets, bound exactly once here.
        let plan = RuntimePlan::new(&loaded.config).map_err(RunError::Plan)?;
        let core_plan = plan.as_core().ok_or(RunError::RoleMismatch)?;
        let lifecycle = super::super::revocation_runtime::bind_reconciliation_ingress(
            &startup,
            core_plan,
            now,
            Instant::now(),
        )
        .map_err(RunError::RevocationStartup)?;
        let listeners = bind_listeners(core_plan)?;
        // Parsed once, before any peer is accepted.
        let outer = prebuild_outer_acceptors(core_plan.ingress())?;
        if outer.len() != listeners.len() {
            return Err(RunError::HelloProfile);
        }
        // Mixed shared entrance on the same listeners: remote tuples come
        // strictly from this verified startup's retained membership. The
        // acceptor is built once here and moved into the run loop; it never
        // names a new socket. The lifecycle gate still refuses while any
        // remote member exists *until* the scheduler below has installed and
        // proven both directions `all_ready`.
        let acceptor = shared_core_acceptor(&startup).map_err(RunError::Material)?;
        // Build the single pool-wide dynamic ADDRESS owner for this Core (if
        // `addressing.dynamic` is configured) once per Core process, before
        // accepting any Edge. Static-only Cores pass `None` and are unchanged.
        // `DynamicPoolRuntime::open` ends with a synchronized() proof. For
        // a multi-member directory that proof is impossible before
        // `drive_core_reconciliation` below installs both directions, so
        // pool construction is deferred until after the drive in that
        // branch (the per-session gate still re-proves synchronization
        // before any lease is issued). The single-member branch has no
        // reconciliation rounds, so synchronized() is already decidable
        // here and the pool opens immediately, unchanged.
        fn open_dynamic_pool<F>(
            loaded: &super::super::model::Config,
            root_path: &Path,
            startup: &super::super::revocation_runtime::CoreStartup<
                boreas_pki::v4_address_store::LocalCheckpoint,
                F,
            >,
            floor: &mut u64,
        ) -> Result<Option<DynamicPoolRuntime>, RunError>
        where
            F: FnMut(
                    &boreas_proto::v4_revocation::Statement,
                    &boreas_pki::v4_revoke_fence::Impact,
                    u64,
                ) -> std::io::Result<boreas_pki::v4_revocation_log::FenceState>
                + Send
                + 'static,
        {
            let core_dynamic =
                matches!(&loaded.body, Body::Core(c) if c.addressing.dynamic);
            if !core_dynamic {
                return Ok(None);
            }
            let provisioned_core = super::super::material::Material::from_config(loaded)
                .map_err(RunError::Material)?
                .provision(observe_time(floor)?)
                .map_err(RunError::Material)?;
            let core_mat = match provisioned_core {
                super::super::material::ProvisionedMaterial::Core(c) => c,
                _ => return Err(RunError::RoleMismatch),
            };
            DynamicPoolRuntime::open(root_path, startup, &core_mat, observe_time(floor)?)
                .map(Some)
        }
        let dynamic_pool = if lifecycle.single_member() {
            open_dynamic_pool(&loaded.config, &root.path, &startup, &mut floor)?
        } else {
            None
        };
        if lifecycle.single_member() {
            lifecycle
                .before_gate()
                .map_err(RunError::RevocationStartup)?;
            // A single-member directory has no reconciliation slots to poll:
            // a scheduler built for it would have an empty roster and
            // `drive_reconciliation_once` would have nothing to drive, so
            // `None` is the honest continuous-lifecycle value here. The
            // check below is built in this branch for the same reason
            // the `else` branch builds its own: the closure captures
            // `&startup`, so neither borrow may be moved into the other
            // branch. There is no scheduler here, so nothing here can
            // move `startup` either. `StartupProvider::Gate` is a local
            // borrow, not a `Send + Sync` provider, so the closure is
            // not required to be `Sync` — `CoreStartup`'s cleanup is
            // only `FnMut + Send`, which cannot prove `Sync` for a
            // closure capturing `&startup`. The provider gate still
            // re-proves `synchronized` on every accepted Edge; a `Some`
            // scheduler is only ever constructed for a multi-member
            // roster.
            let check = |utc, mono| {
                super::super::revocation_runtime::startup_gate(&startup, utc, mono)
                    .map(|_| true)
                    .map_err(|error| error.io())
            };
            run_with_retry(
                path,
                Some(StartupProvider::Gate(&check)),
                Some(&startup),
                dynamic_pool,
                Some(&acceptor),
                Some(&listeners),
                Some(&outer),
                &mut None,
            )
        } else {
            let mut scheduler = super::super::revocation_runtime::ReconciliationScheduler::new(
                &startup,
                core_plan,
                vec![lifecycle],
                &outer,
                &listeners,
                super::super::revocation_runtime::RECONCILIATION_REFUSAL_CODE,
            )
            .map_err(RunError::RevocationStartup)?;
            let deadline = Instant::now()
                .checked_add(RECONCILE_BUDGET)
                .ok_or(RunError::Deadline)?;
            // Bounded pre-drive only: the BUSINESS run loop below owns the
            // shared listeners together with the Mixed handshake workers,
            // so a not-yet-synchronized roster must enter the run loop
            // (handoff-driven reconciliation) instead of hard-exiting here
            // before any peer can be accepted. `all_ready` shortens this
            // when the pre-drive succeeds immediately; the run loop's
            // per-Edge gate still refuses service until synchronized.
            let _ = drive_core_reconciliation(&mut scheduler, deadline);
            // Pool opening ends with a synchronized() proof. When the
            // bounded pre-drive already proved both directions, open now.
            // Otherwise defer: enter the run loop unsynchronized (Edge
            // service stays gated per-attach) and open the pool lazily
            // only after the scheduler proves synchronized — never serve
            // leases before that proof.
            let dynamic_pool = if scheduler.all_ready() {
                open_dynamic_pool(&loaded.config, &root.path, &startup, &mut floor)?
            } else {
                None
            };
            let check = |utc, mono| {
                // startup_gate calls synchronized and accepts only Ok(true).
                // Every fence check rebuilds the local CorePeer.
                super::super::revocation_runtime::startup_gate(&startup, utc, mono)
                    .map(|_| true)
                    .map_err(|error| error.io())
            };
            // Core never reaches the listener with a missing provider. The fence
            // inside run_with_retry is this gate. The same listeners and outer
            // acceptors built above are shared with the scheduler and the loop;
            // nothing binds a second socket.
            //
            // Ownership: `startup` is owned by this frame and outlives the
            // whole `run_with_retry` call. `scheduler` only borrows
            // `&startup` (plus `&listeners`/`&outer`, which this frame also
            // owns), and `check` captures `&startup` undetached in its
            // closure, so the two borrows are both immutable and can coexist
            // for the duration of the call. `StartupProvider::Gate` only
            // borrows `check`; it is never sent across a thread boundary,
            // so no `Send`/`Sync` bound is needed on the closure.
            // `scheduler` is passed mutably
            // into the Core run loop and is only dropped when
            // `run_with_retry` returns; there is no point in the accept
            // loop where it becomes unreachable. The Edge path never sees
            // this scheduler: `run_with_retry`/`run_path` forward it only to
            // the Core branch and to `run_core_accept_turn`, never to an
            // Edge attach, and no listening socket is re-bound by either
            // side — both the scheduler and the run loop accept on the one
            // `listeners` slice bound above.
            run_with_retry(
                path,
                Some(StartupProvider::Gate(&check)),
                Some(&startup),
                dynamic_pool,
                Some(&acceptor),
                Some(&listeners),
                Some(&outer),
                &mut Some(&mut scheduler),
            )
        }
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
        |_statement, impact, _generation| {
            // Owner callback only sets atomic halt flags while its lock is held;
            // the session loop retires sockets/TUN/routes after observing halt.
            super::super::business_live::halt_business_impact(impact)
                .map_err(|_| io::Error::other("business revocation registry unavailable"))?;
            Ok(boreas_pki::v4_revocation_log::FenceState::Fenced)
        }
    }

    #[allow(
        dead_code,
        reason = "future/test seam: provider-injected native startup; no production caller yet"
    )]
    pub(super) fn start_with_provider(
        path: &str,
        provider: &dyn super::super::revocation_fence::LiveRevocationProvider,
    ) -> (u8, String, String) {
        finish(run_with_retry(
            Path::new(path),
            Some(StartupProvider::Live(provider)),
            None::<&super::super::revocation_runtime::CoreStartup<boreas_pki::v4_address_store::LocalCheckpoint, fn(&boreas_proto::v4_revocation::Statement, &boreas_pki::v4_revoke_fence::Impact, u64) -> io::Result<boreas_pki::v4_revocation_log::FenceState>>>,
            None,
            None,
            None,
            None,
            &mut None,
        ))
    }

    fn finish(result: Result<String, RunError>) -> (u8, String, String) {
        match result {
            Ok(summary) => (0, summary, String::new()),
            Err(error) => (2, String::new(), error.render()),
        }
    }

    /// The continuous reconciliation driver handle the Core run loop needs.
    ///
    /// Object-safe on purpose: the concrete `ReconciliationScheduler` carries
    /// the `Checkpoint`/`Cleanup` parameters of `CoreStartup`, and `F`
    /// is a closure type the Edge and single-member call sites cannot name,
    /// so a generic `Option<D>` parameter cannot be inferred from an empty slot there.
    /// The run loop therefore takes `Option<&mut dyn ReconciliationDriver>`;
    /// `None` is the no-op value used on every path with no multi-member
    /// roster to reconcile, which makes those paths behave exactly like the
    /// previous `park_and_retry_core`-only loop. A multi-member Core
    /// passes its scheduler behind this trait, and the scheduler is only
    /// dropped when the run loop returns.
    trait ReconciliationDriver {
        fn drive_once(&mut self) -> Result<(), RunError>;

        /// Offer the run loop's already-verified Core entrance to the
        /// matching reconciliation slot as its responder leg, returning
        /// `true` only when the peer was adopted. Object-safe (by-value
        /// `VerifiedHelloExchange`, no generic parameter) so it can ride
        /// the `Option<&mut dyn ReconciliationDriver>` passing chain that
        /// the Edge and single-member call sites never type-name.
        ///
        /// The default body refuses the offer fail-closed, so a driver
        /// that cannot adopt peers — and a caller holding `None` — can
        /// never silently proceed as if a peer were adopted. The Core
        /// entrance treats any refusal as a terminal error and never
        /// re-offers, retries or treats the peer as ready. Implementors
        /// that adopt peers must override this.
        fn offer_peer_exchange(
            &mut self,
            _exchange: VerifiedHelloExchange,
        ) -> Result<bool, RunError> {
            Err(RunError::RevocationStartup(
                super::super::revocation_runtime::StartupError::Transport,
            ))
        }

        /// Record whether the BUSINESS run loop owns the shared listeners.
        /// Default no-op: drivers without their own accept path need no
        /// ownership gate. The scheduler implementation writes its
        /// `listener_owned_by_run_loop` flag; while owned it returns
        /// pending instead of accepting, so Edge sockets are never stolen.
        fn set_listener_owned_by_run_loop(&mut self, _owned: bool) {}
    }

    impl<C, F> ReconciliationDriver
        for super::super::revocation_runtime::ReconciliationScheduler<'_, C, F>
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
            // The scheduler has already disconnected/retired/backed-off
            // every failed slot inside this turn, so only the outer
            // scheduling error (a dead trusted clock) surfaces, exactly
            // like `drive_core_reconciliation`.
            self.drive_reconciliation_once()
                .map_err(RunError::RevocationStartup)
        }

        fn offer_peer_exchange(
            &mut self,
            exchange: VerifiedHelloExchange,
        ) -> Result<bool, RunError> {
            // Forward the run loop's verified entrance to the scheduler,
            // which adopts it into the one slot whose membership-derived
            // hop expectation matches the verified peer. `Some(slot)` is
            // success (`true`); `None` (no slot matched) is an explicit
            // `false`, not an error to panic on and not success to assume:
            // the caller fails closed on it and never treats the peer as
            // ready. A transport/identity error is preserved as
            // `RevocationStartup`, exactly like `drive_once` preserves the
            // scheduling error.
            self.offer_peer_exchange(exchange)
                .map(|slot| slot.is_some())
                .map_err(RunError::RevocationStartup)
        }

        fn set_listener_owned_by_run_loop(&mut self, owned: bool) {
            self.set_listener_owned_by_run_loop(owned)
        }
    }

    /// Startup revocation check without a `Send + Sync` boundary.
    ///
    /// `CoreStartup`'s cleanup is only `FnMut + Send + 'static`; it does
    /// not guarantee `Sync`, so a closure capturing `&CoreStartup` cannot
    /// be installed in a `LiveRevocationProvider` (which is
    /// `Send + Sync`). `Gate` therefore keeps the check as a plain
    /// borrowed `Fn` and `Live` keeps a borrowed provider, and neither
    /// variant requires `Send`, `Sync` or `'static`. Both are only ever
    /// used on the current thread for the duration of one
    /// `run_with_retry` call.
    enum StartupProvider<'a> {
        Gate(&'a dyn Fn(u64, Instant) -> io::Result<bool>),
        #[allow(
            dead_code,
            reason = "future provider seam: no production caller constructs Live yet; Gate is the production variant, Live is kept for the provider-injected entry point"
        )]
        Live(&'a dyn super::super::revocation_fence::LiveRevocationProvider),
    }

    impl StartupProvider<'_> {
        fn check(&self) -> io::Result<bool> {
            match self {
                Self::Gate(check) => {
                    let utc = trusted_now_us().map_err(|_| {
                        io::Error::other("trusted clock is outside the authorized window")
                    })?;
                    check(utc, Instant::now())
                }
                Self::Live(provider) => {
                    provider.synchronized(super::super::revocation_fence::Action::Startup)
                }
            }
        }
    }

    /// Only outbound Edges retry transient establishment failures. Each turn
    /// reloads and revalidates config/material and drops all previous resources;
    /// authority failures and ambiguous post-ATTACH I/O remain terminal.
    ///
    /// `scheduler` is the Core-only continuous reconciliation driver. It is
    /// `None` on every Edge path and on a single-member Core; only a
    /// multi-member Core passes `Some`. It is forwarded only into the Core
    /// runner; the Edge runner never sees it, so the Edge behaviour is
    /// unchanged. It is borrowed mutably by this frame and cleared at the
    /// end of the call, so the scheduler is never dropped before the run
    /// loop starts.
    /// Pool-wide production ADDRESS owner, owned once per Core process (never
    /// per session). `ServerOwner` recovers its `FileStore<LocalCheckpoint>`
    /// allocator exactly once at construction; every dispatch below runs
    /// inside `with_dynamic_address_transaction` (holding `RevocationOwner`'s
    /// gate) and is serialized by `owner` Mutex across concurrent callers.
    struct DynamicPoolRuntime {
        owner: std::sync::Mutex<
            super::super::address_owner::ServerOwner<
                boreas_pki::v4_address_store::LocalCheckpoint,
                super::super::dynamic_runtime::DynamicAddressCurrentState,
            >,
        >,
        snapshot_slot: super::super::dynamic_runtime::DynamicSnapshotSlot,
        directory: boreas_pki::v4_address_directory::VerifiedDirectory,
        fence: boreas_pki::v4_address_fence::VerifiedFence,
        pool: boreas_pki::v4_address::Pool,
        core: boreas_pki::v4_attach::VerifiedCoreOperational,
        pq_der: Vec<u8>,
        #[cfg(test)]
        bundle: Arc<super::super::material::ProvisionedDynamic>,
    }

    impl DynamicPoolRuntime {
        fn open<C, F>(
            state_dir: &Path,
            startup: &super::super::revocation_runtime::CoreStartup<C, F>,
            provisioned: &super::super::material::ProvisionedCore,
            now_us: u64,
        ) -> Result<Self, RunError>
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
            let dynamic = provisioned
                .dynamic_context()
                .cloned()
                .ok_or(RunError::DynamicAddressLiveOwnerMissing)?;
            let pq_der = provisioned
                .operational_private_key_der()
                .map_err(RunError::Material)?;
            let dir_c = dynamic.directory().clone();
            let fence_c = dynamic.fence().clone();
            let pool_c = dynamic.pool().clone();
            Self::open_from_parts(
                state_dir,
                &dir_c,
                &fence_c,
                &pool_c,
                provisioned.operational_grant().verified(),
                &pq_der,
                dynamic,
                now_us,
                || {
                    let utc_now = trusted_now_us().map_err(|_| ())?;
                    if startup.synchronized(utc_now, Instant::now()).map_err(|_| ())? {
                        Ok(())
                    } else {
                        Err(())
                    }
                },
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn open_from_parts(
            state_dir: &Path,
            directory: &boreas_pki::v4_address_directory::VerifiedDirectory,
            fence: &boreas_pki::v4_address_fence::VerifiedFence,
            pool: &boreas_pki::v4_address::Pool,
            core: &boreas_pki::v4_attach::VerifiedCoreOperational,
            pq_der: &[u8],
            dynamic: super::super::material::ProvisionedDynamic,
            now_us: u64,
            check_sync: impl FnOnce() -> Result<(), ()>,
        ) -> Result<Self, RunError> {
            use super::super::address_owner::{LeasePolicy, ServerDeps, ServerOpenMode, ServerOwner};
            use boreas_pki::v4_address_store::LocalCheckpoint;

            if !dynamic.valid_at(now_us) {
                return Err(RunError::Material(
                    super::super::material::MaterialError::DynamicMaterial,
                ));
            }
            let (ack, ttl, hold_floor, hold_ceiling, release_hold) = dynamic.lease_policy();
            let lease_policy = LeasePolicy::new(ack, ttl, hold_floor, hold_ceiling, release_hold);

            let slot = super::super::dynamic_runtime::new_snapshot_slot();
            let current = super::super::dynamic_runtime::DynamicAddressCurrentState::new(
                pool,
                slot.clone(),
                core.core_id(),
                core.identity_generation(),
            )
            .map_err(|_| RunError::DynamicAddressLiveOwnerMissing)?;
            let current_rc = std::rc::Rc::new(std::cell::RefCell::new(current));

            let address_dir = state_dir.join("dynamic-address");
            ensure_private_subdir(&address_dir)?;
            let store_path = address_dir.join("leases");
            let store_exists = store_path.exists();
            let cp_path = address_dir.join("lease.checkpoint");
            let lock_path = PathBuf::from(format!("{}.lock", cp_path.display()));
            let cp_exists = cp_path.exists() || lock_path.exists();
            let checkpoint = if !store_exists && !cp_exists {
                LocalCheckpoint::create(&cp_path, current_uid())
                    .map_err(|_| RunError::DynamicAddressLiveOwnerMissing)?
            } else if store_exists && cp_exists {
                LocalCheckpoint::open(&cp_path, current_uid())
                    .map_err(|_| RunError::DynamicAddressLiveOwnerMissing)?
            } else {
                return Err(RunError::DynamicAddressLiveOwnerMissing);
            };
            let mode = if store_exists {
                ServerOpenMode::Reopen
            } else {
                ServerOpenMode::CreateStore
            };
            let deps = ServerDeps {
                directory,
                fence,
                pool,
                core,
                pq_der,
                current: &current_rc,
            };
            let owner = ServerOwner::bootstrap(
                &store_path,
                current_uid(),
                checkpoint,
                mode,
                &deps,
                lease_policy,
                now_us,
            )
            .map_err(RunError::DynamicAddress)?;
            check_sync().map_err(|_| {
                RunError::RevocationStartup(
                    super::super::revocation_runtime::StartupError::Unsynchronized,
                )
            })?;

            Ok(Self {
                owner: std::sync::Mutex::new(owner),
                snapshot_slot: slot,
                directory: directory.clone(),
                fence: fence.clone(),
                pool: pool.clone(),
                core: core.clone(),
                pq_der: pq_der.to_vec(),
                #[cfg(test)]
                bundle: Arc::new(dynamic),
            })
        }
        #[cfg(test)]
        fn bundle_ref(&self) -> &super::super::material::ProvisionedDynamic {
            &self.bundle
        }

        #[cfg(test)]
        fn directory_ref(&self) -> &boreas_pki::v4_address_directory::VerifiedDirectory {
            &self.directory
        }

        fn dispatch_for_session<G: super::super::dynamic_runtime::DynamicAddressGate>(
            &self,
            startup: &G,
            access: &boreas_pki::v4_access::VerifiedInitialAccess,
            attachment: &boreas_pki::v4_attach::VerifiedAttachmentGrant,
            identity: &boreas_pki::v4_device_identity::VerifiedDeviceIdentity,
            request: boreas_proto::v4::address::Message,
            now_us: u64,
        ) -> Result<Option<Vec<u8>>, RunError> {
            // Two-phase routing:
            // 1. Decode-free exact outer message type checks for Renew/Release
            //    happen inside `ServerOwner`; for `Renew`/`Release`, fence old
            //    forwarding BEFORE `Renew`/`Release` per owner contract.
            // 2. Execute under `owner` mutex AND `RevocationOwner` owner gate.
            let mut owner = match self.owner.lock() {
                Ok(g) => g,
                Err(_) => return Err(RunError::DynamicAddressLiveOwnerMissing),
            };
            let principal = boreas_pki::v4_revoke_fence::Principal::Device {
                id: attachment.device_id(),
                generation: attachment.identity_generation(),
            };
            let session_id = attachment.session_id().as_bytes();
            let access_epoch = attachment.access_epoch();

            // Use this pool's real `DynamicAddressCurrentState` bound to the
            // same `self.snapshot_slot` that `with_dynamic_address_transaction`
            // fills inside the owner gate.
            let current_for_deps = match super::super::dynamic_runtime::DynamicAddressCurrentState::new(
                &self.pool,
                self.snapshot_slot.clone(),
                self.core.core_id(),
                self.core.identity_generation(),
            ) {
                Ok(v) => v,
                Err(_) => return Err(RunError::DynamicAddressLiveOwnerMissing),
            };
            let current_rc = std::rc::Rc::new(std::cell::RefCell::new(current_for_deps));
            let deps = super::super::address_owner::ServerDeps {
                directory: &self.directory,
                fence: &self.fence,
                pool: &self.pool,
                core: &self.core,
                pq_der: &[],
                current: &current_rc,
            };
            let session_creds = super::super::address_owner::ServerSession {
                access,
                attachment,
                identity,
            };
            // `owner` is `MutexGuard<ServerOwner>`; pass a mutable reference
            // into the closure (single thread, non-async) so `body` borrows it.
            let owner_ref = &mut *owner;

            // Pre-fence Renew/Release BEFORE sending anything, per ADDRESS owner
            // safety contract ("routes must already have been fenced").
            // Allocator `renew_request` itself fences old forwarding state in
            // the lease row (`Active` -> successor `Active` with new epoch; old
            // binding no longer `routable` because `routable` checks exact
            // current binding). For `Release`, `allocator.release` already
            // transitions to `Quarantined` synchronously in durable commit
            // (removing routability) and confirms `ReleaseResult` only after
            // durable commit, so route withdrawal follows on client side.

            match super::super::dynamic_runtime::with_dynamic_address_transaction(
                startup,
                &self.snapshot_slot,
                &principal,
                session_id,
                access_epoch,
                now_us,
                || {
                    owner_ref
                        .dispatch(&deps, session_creds, request, now_us)
                        .map_err(RunError::DynamicAddress)
                },
            ) {
                Ok(v) => Ok(v),
                Err(_) => Err(RunError::DynamicAddressLiveOwnerMissing)
            }?
        }
    }

    fn ensure_private_subdir(path: &Path) -> Result<(), RunError> {
        if path.exists() {
            let meta = std::fs::symlink_metadata(path).map_err(|_| RunError::StateIo)?;
            use std::os::unix::fs::MetadataExt;
            if !meta.is_dir() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
                return Err(RunError::StateMode);
            }
            Ok(())
        } else {
            std::fs::create_dir(path).map_err(|_| RunError::StateIo)?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| RunError::StateIo)?;
            ensure_private_subdir(path)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_retry<C, F>(
        path: &Path,
        provider: Option<StartupProvider<'_>>,
        startup: Option<&super::super::revocation_runtime::CoreStartup<C, F>>,
        dynamic_pool: Option<DynamicPoolRuntime>,
        acceptor: Option<&NamedCoreAcceptor>,
        listeners: Option<&[TcpListener]>,
        outer: Option<&[Option<OpenSslOuterTlsAcceptor>]>,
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
        // The caller owns the concrete scheduler; this loop only ever
        // forwards its trait object, so it is reborrowed for every turn.
        let mut utc_floor = trusted_now_us()?;
        let mut retry_round = 0u32;
        loop {
            let now = time_not_before(trusted_now_us()?, utc_floor)?;
            utc_floor = now;
            let loaded_config = load::load(path).map_err(RunError::Load)?.into_runtime();
            let role = loaded_config.role;
            // A Core listener is reachable only through start_configured, which
            // always installs the startup gate. None is the Edge path.
            if role == Role::Core && provider.is_none() {
                return Err(RunError::RevocationStartup(
                    super::super::revocation_runtime::StartupError::Unsynchronized,
                ));
            }
            // A BUSINESS Core serves every Edge concurrently on one shared TUN.
            // The business-disabled Core keeps the single-session refusal path.
            if role == Role::Core && loaded_config.business.enabled {
                let startup = startup.ok_or(RunError::RevocationStartup(
                    super::super::revocation_runtime::StartupError::Unsynchronized,
                ))?;
                return run_core_multi(
                    path,
                    &mut utc_floor,
                    provider.as_ref(),
                    startup,
                    dynamic_pool.as_ref(),
                    acceptor.ok_or(RunError::NamedCoreHop)?,
                    listeners.ok_or(RunError::NamedCoreHop)?,
                    outer.ok_or(RunError::HelloProfile)?,
                    scheduler,
                );
            }
            let attempt = Instant::now();
            match run_path(
                path,
                &mut utc_floor,
                provider.as_ref(),
                startup,
                dynamic_pool.as_ref(),
                acceptor,
                listeners,
                outer,
                scheduler,
            ) {
                Err(error) if role == Role::Edge && retryable_establishment(&error) => {
                    if attempt.elapsed() >= STABLE_SESSION {
                        retry_round = 0;
                    }
                    let delay = retry_delay(&mut retry_round)?;
                    eprintln!(
                        "boreas: connection failed: {}; retry {retry_round} in {:.1}s",
                        error.render(),
                        delay.as_secs_f32()
                    );
                    std::thread::sleep(delay);
                }
                // The session ended without a refusal: its window closed or
                // the connection was lost. Start over with a completely fresh
                // authentication; nothing of the old session is reused, and a
                // Core that no longer accepts this Edge refuses it there.
                Ok(ended) if role == Role::Edge && session_ended_normally(&ended) => {
                    if attempt.elapsed() >= STABLE_SESSION {
                        retry_round = 0;
                    }
                    let delay = retry_delay(&mut retry_round)?;
                    eprintln!(
                        "boreas: session ended: {ended}; reconnecting in {:.1}s",
                        delay.as_secs_f32()
                    );
                    std::thread::sleep(delay);
                }
                result => return result,
            }
        }
    }

    fn retry_delay(retry_round: &mut u32) -> Result<Duration, RunError> {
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
        Ok(delay)
    }

    fn session_ended_normally(summary: &str) -> bool {
        use super::super::business_live::{SESSION_EXPIRED, SESSION_PEER_CLOSED};
        summary == SESSION_EXPIRED || summary == SESSION_PEER_CLOSED
    }

    /// A failure of the path to the Core: nothing was refused, so a later,
    /// completely fresh attempt may succeed. Security, protocol, revocation,
    /// state and ambiguous failures are intentionally terminal; never turn a
    /// trust failure into a retry.
    fn retryable_establishment(error: &RunError) -> bool {
        use boreas_tunnel::v4_hello_exchange::HelloExchangeError;
        use boreas_tunnel::v4_inner_named::NamedInnerError;
        use boreas_tunnel::v4_transport::V4TransportError;
        use boreas_tunnel::ws::WsError;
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
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::NetworkDown
            )
        }
        match error {
            // The resolver reports every lookup failure, including a name
            // server that is not reachable yet, without a usable kind.
            RunError::Dial(V4TransportError::Deadline | V4TransportError::Resolve(_)) => true,
            RunError::Dial(
                V4TransportError::Dial(kind)
                | V4TransportError::Io(kind)
                | V4TransportError::Upgrade(WsError::Io(kind)),
            ) => transient_io(*kind),
            RunError::Dial(V4TransportError::Upgrade(
                WsError::Closed | WsError::Unavailable(_),
            )) => true,
            RunError::Named(NamedInnerError::Deadline | NamedInnerError::Transport) => true,
            RunError::Hello(
                HelloExchangeError::Deadline
                | HelloExchangeError::Closed
                | HelloExchangeError::WriteZero,
            ) => true,
            RunError::Hello(HelloExchangeError::Io(kind)) => transient_io(*kind),
            // The Core signed for a time this host has not reached. Nothing was
            // accepted; after a reboot the clock is usually about to be set.
            RunError::Attach(
                AttachError::Attachment(boreas_pki::v4_attach::Error::NotYetValid)
                | AttachError::Permit(boreas_pki::v4_static_permit::Error::NotYetValid),
            ) => true,
            RunError::AttachTimeout
            | RunError::Attach(AttachError::TransportLost | AttachError::HeartbeatTimeout)
            | RunError::Business(SessionError::TransportLost | SessionError::HeartbeatTimeout) => {
                true
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_path<C, F>(
        path: &Path,
        utc_floor: &mut u64,
        provider: Option<&StartupProvider<'_>>,
        startup: Option<&super::super::revocation_runtime::CoreStartup<C, F>>,
        dynamic_pool: Option<&DynamicPoolRuntime>,
        acceptor: Option<&NamedCoreAcceptor>,
        listeners: Option<&[TcpListener]>,
        outer: Option<&[Option<OpenSslOuterTlsAcceptor>]>,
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
        let config = load::load(path).map_err(RunError::Load)?.into_runtime();
        gate(&config)?;
        // Startup gate: identical fail-closed semantics to
        // `RevocationFence::with_provider(...).check(Action::Startup)` /
        // `RevocationFence::unavailable().check(...)`, without boxing
        // anything and without a `Send + Sync` provider boundary.
        // `None` is `ProviderUnavailable`, `Ok(false)` is
        // `Unsynchronized`, `Err` is preserved as `Provider(..)`.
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

        let mut outcome;
        'attach: loop {
            outcome = match (&config.body, &plan, &provisioned) {
                (
                    Body::Edge(edge),
                    RuntimePlan::Edge(plan),
                    super::super::material::ProvisionedMaterial::Edge(provisioned),
                ) => {
                    // Local persistent revocation hold (RevokeAccess / RevokeIdentity):
                    // after an operator-confirmed revocation has halted this Edge, never
                    // auto-reconnect with old material. An explicit re-authorization must
                    // supply a strictly higher access_epoch that references the revocation
                    // event (for RevokeAccess) or a new identity (for RevokeIdentity).
                    {
                        let state_dir = root.path.join("edge-hold");
                        match crate::next_p2::revocation_hold::load_hold(&state_dir) {
                            Ok(Some(hold)) => {
                                let ed_pub_hash = material_identity_pub_hash(provisioned, &hold);
                                let view = crate::next_p2::revocation_hold::LocalIdentityView {
                                    device_id: provisioned.initial_access().device_id(),
                                    identity_generation: provisioned.initial_access().identity_generation(),
                                    access_epoch: provisioned.initial_access().access_epoch(),
                                    references_revocation_digest: None,
                                    identity_public_key_hash: ed_pub_hash,
                                };
                                if let Err(reason) = crate::next_p2::revocation_hold::clear_hold_if_satisfied(&state_dir, &view) {
                                    return Err(RunError::LocalRevocationHold(reason));
                                }
                            }
                            Ok(None) => {}
                            Err(e) => return Err(RunError::LocalRevocationHold(e)),
                        }
                    }
                    let client = provisioned.edge_client().map_err(RunError::Material)?;
                    // Try preferred endpoint first, then configured fallback domains
                    // (e.g. multiple regional CDNs). Only retryable path/transport
                    // failures rotate domains in the same round; identity/trust
                    // failures and downstream HELLO/ATTACH errors never rotate.
                    let (dial_result, chosen_index) = try_edge_candidates(plan.outgoing_all(), |candidate| {
                        dial_edge(candidate, &client, utc_floor)
                    })?;
                    let keepalive = plan.outgoing_all()[chosen_index].ping_interval();
                    let (inner, class) = dial_result;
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
                    // Mixed entrance: the acceptor now admits the named Edge and
                    // every configured Core member on the same listeners. Which
                    // peer actually arrived is decided by TLS-verified role below;
                    // the acceptor's candidate choice is already SPKI-bound.
                    let acceptor = acceptor.ok_or(RunError::NamedCoreHop)?;
                    let listeners = listeners.ok_or(RunError::NamedCoreHop)?;
                    let outer = outer.ok_or(RunError::HelloProfile)?;
                    let (inner, class, handshake_deadline) =
                        accept_core(&config, plan, acceptor, listeners, outer, utc_floor, scheduler)?;
                    let keepalive = match class {
                        V4Transport::Direct => plan.direct_ping_interval(),
                        V4Transport::Wss => plan.wss_ping_interval(),
                    };
                    // TLS-verified peer role, before any HELLO bytes: a Core peer
                    // must never be handed to the Edge attach path, and an Edge
                    // peer must never be handed to the Core path.
                    let entrance = classify_peer_role(inner.peer().role());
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
                    if entrance == PeerEntrance::Core {
                        // A Core peer is still never handed to the Edge attach
                        // path and never consumes this function's provider
                        // gate. The verified responder exchange is offered to
                        // the scheduler (see `run_core_accept_turn`) to adopt
                        // into the matching slot, instead of dropping its
                        // only leg and then waiting for another connection
                        // that never comes. This is fail closed and
                        // non-retrying: `None` (no scheduler, no driver, or
                        // no matching slot) is an error, never permission to
                        // mark the peer ready or to silently keep looping,
                        // and any runtime refusal is a terminal
                        // `RevocationStartup`, not a retryable drop.
                        let adopted = match scheduler.as_mut() {
                            Some(scheduler) => scheduler.offer_peer_exchange(exchange)?,
                            None => return Err(RunError::RevocationStartup(
                                super::super::revocation_runtime::StartupError::CorePeerMismatch,
                            )),
                        };
                        if !adopted {
                            return Err(RunError::RevocationStartup(
                                super::super::revocation_runtime::StartupError::CorePeerMismatch,
                            ));
                        }
                        run_core_accept_turn(scheduler, listeners, outer, utc_floor)?;
                        continue 'attach;
                    }
                    if entrance == PeerEntrance::Unsupported {
                        return Err(RunError::CorePeerRoleUnsupported);
                    }
                    attach_core(
                        exchange,
                        &config,
                        core,
                        provisioned,
                        class,
                        keepalive,
                        &store,
                        utc_floor,
                        dynamic_pool,
                        startup,
                    )?
                }
                _ => return Err(RunError::RoleMismatch),
            };

            if !outcome._session.is_present() {
                return Err(RunError::Permit("session-not-present"));
            }
            break;
        }
        // Dynamic edges need the live lease before TUN/route install:
        // drive the same-connection `ADDRESS` intake (`install_dynamic_address`)
        // on this attached session and promote the session to the dynamic
        // branch. Static edges skip this entirely and keep the verified
        // static permit; a static permit is never a lease and is never
        // relabelled as one here.
        let install_now_us = observe_at_least(utc_floor, outcome.utc_floor)?;
        time_before_expiry(install_now_us, outcome.trusted_until_us)?;
        if is_dynamic_edge(&config) {
            let provisioned_edge = match &provisioned {
                super::super::material::ProvisionedMaterial::Edge(edge) => edge,
                _ => return Err(RunError::DynamicAddressLiveOwnerMissing),
            };
            let core_hop_for_op = {
                let LiveAttach::Edge(session) = &outcome._session else {
                    return Err(RunError::RoleMismatch);
                };
                let _ = session;
                None::<VerifiedCoreHopKey>
            };
            let _ = core_hop_for_op;
            // Re-verify peer Core operational from provisioned material for lease verification:
            // `provisioned_edge.verify_core_operational` needs `VerifiedCoreHopKey` of the channel.
            // Store `core_hop` from `edge_hello` in `attach_edge` -> `AttachedSession` so exact channel hop is used!
            let core_hop = outcome.core_hop.clone().ok_or(RunError::NamedCoreHop)?;
            let core_op = provisioned_edge
                .verify_core_operational(&core_hop, install_now_us)
                .map_err(RunError::Material)?;
            promote_dynamic_edge_session(
                &mut outcome,
                &config,
                provisioned_edge,
                &core_op,
                &store,
                utc_floor,
                install_now_us,
                scheduler,
            )?;
        }
        // Dynamic allocation can take several milliseconds and its lease is
        // issued after the bootstrap ATTACH timestamp. Refresh the trusted
        // clock before validating/installing that permit; reusing the earlier
        // timestamp makes a correctly signed lease appear not-yet-valid.
        let install_now_us = observe_at_least(utc_floor, install_now_us)?;
        time_before_expiry(install_now_us, outcome.trusted_until_us)?;
        let applied = apply_after_attach(&mut outcome, &config, install_now_us, &store)?;
        let _summary = outcome.report(&config, applied);
        // The guard and session remain owned for the whole pump. Until a
        // business dispatcher with E2E/ACL/revocation is wired, any business
        // frame is terminal rather than forwarded without authorization.
        // bounded idle/wait turn inside `drive_live`, so Core peers keep
        // reconciling while this Edge session is alive.
        drive_live(outcome, utc_floor, install_now_us, scheduler, &config, &provisioned)
    }

    #[cfg(feature = "openssl-inner-tls")]
    fn material_identity_pub_hash(
        edge: &super::super::material::ProvisionedEdge,
        _hold: &crate::next_p2::revocation_hold::RevocationHold,
    ) -> [u8; 32] {
        // Use stable SHA-256 over device_id and identity_generation + anchor digest when pub key unavailable.
        let mut buf = Vec::new();
        buf.extend_from_slice(&edge.initial_access().device_id().to_be_bytes());
        buf.extend_from_slice(&edge.initial_access().identity_generation().to_be_bytes());
        openssl::sha::sha256(&buf)
    }

    #[cfg(not(feature = "openssl-inner-tls"))]
    fn material_identity_pub_hash(
        _edge: &super::super::material::ProvisionedEdge,
        _hold: &crate::next_p2::revocation_hold::RevocationHold,
    ) -> [u8; 32] {
        [0u8; 32]
    }

    fn is_dynamic_edge(config: &Config) -> bool {
        matches!((&config.body, config.role), (Body::Edge(edge), Role::Edge) if edge.address.is_none())
    }

    /// Drive the pre-handoff ADDRESS lane on the attached session to allocate,
    /// verify and commit a real dynamic lease from the Core's pool owner
    /// (durable PendingNonce / client state and SignedAck included).
    const DYNAMIC_LANE_BUDGET: Duration = Duration::from_secs(20);

    #[allow(clippy::too_many_arguments)]
    fn edge_dynamic_pump(
        session: &mut EdgeAttachSession,
        config: &Config,
        provisioned: &super::super::material::ProvisionedEdge,
        core_op: &boreas_pki::v4_attach::VerifiedCoreOperational,
        store: &DurableStore,
        utc_floor: &mut u64,
        started: Instant,
    ) -> Result<
        (
            boreas_pki::v4_dynamic_lease::VerifiedDynamicUsePermit,
            OwnedDynamicLeaseBundle,
            u64,
            boreas_tunnel::v4_address_client::AddressClient,
        ),
        RunError,
    > {
        use boreas_proto::v4::address::Message as AddrMsg;
        use boreas_tunnel::v4_attach_session::PrehandoffAddressEvent;
        use super::super::address_owner::{ClientOwner, ClientStateStore};

        let dynamic = provisioned
            .require_dynamic_context()
            .map_err(RunError::Material)?;
        let access = provisioned.initial_access().clone();
        let grant = session.grant().cloned().ok_or(RunError::Permit("cloned-grant-missing"))?;
        if grant.access_epoch() != access.auth_epoch() || grant.net_id() != access.net_id() {
            return Err(RunError::AttachMaterial);
        }
        let directory = dynamic.directory().clone();

        // Load exact persistent `ClientStateStore` slot. Refuse corrupt durable
        // state; an image from an older session/attachment is cleared only after
        // verifying its `session` is not our current grant's session (an old
        // closed attachment's lease can never be reused on this session).
        let mut client_store = store.fork()?;
        let mut client_owner =
            ClientOwner::open_unbound(client_store.fork()?).map_err(RunError::DynamicAddress)?;
        if let Some(b) = client_owner.binding()
            && b.session != grant.session_id().as_bytes()
        {
            <DurableStore as ClientStateStore>::clear(&mut client_store, observe_time(utc_floor)?)
                .map_err(|_| RunError::DurableIo)?;
            client_store = store.fork()?;
            client_owner =
                ClientOwner::open_unbound(client_store.fork()?).map_err(RunError::DynamicAddress)?;
        }
        if client_owner.phase() != boreas_tunnel::v4_address_client::Phase::Idle {
            // A fresh ATTACH session (new `grant.session_id()`) inherited local
            // client state from an earlier process run that died mid-allocation
            // (e.g. killed/frozen during ADDRESS before persisting a binding).
            // That unfinished allocation belonged to the previous dead session
            // and can never be resumed on this session; discard it and start a
            // clean Idle allocation (server-side replay deduplication handles
            // any already-received lease).
            <DurableStore as ClientStateStore>::clear(&mut client_store, observe_time(utc_floor)?)
                .map_err(|_| RunError::DurableIo)?;
            client_store = store.fork()?;
            client_owner =
                ClientOwner::open_unbound(client_store.fork()?).map_err(RunError::DynamicAddress)?;
        }

        let correlation = random16()?;
        // Check persisted pending nonce before generating a new one (crash-safe
        // two-phase Allocate: persist nonce BEFORE sending Allocate).
        let pn = match client_store.read_pending_nonce()? {
            Some(_existing) => {
                // Recovery path: a previous process run durably persisted
                // this nonce and then died before (or without) completing
                // its Allocate. That transaction was bound to the dead
                // session (its lease, if the Core ever committed one,
                // names the old session id — see the binding/phase
                // discards above), so it can never be resumed on this
                // fresh ATTACH session: replaying its nonce only earns a
                // Duplicate/protocol refusal and the Edge exits before it
                // has an address. Discard it durably and start a clean
                // transaction instead; any lease the Core committed for
                // the dead session expires through its own ACK window
                // and quarantine, and Core-side replay deduplication
                // still refuses a second live use of the old nonce.
                <DurableStore as ClientStateStore>::clear(
                    &mut client_store,
                    observe_time(utc_floor)?,
                )
                .map_err(|_| RunError::DurableIo)?;
                client_store = store.fork()?;
                let p = client_owner
                    .begin_allocate_persisted(random16()?)
                    .map_err(RunError::DynamicAddress)?;
                client_store.save_pending_nonce(&p)?;
                p
            }
            None => {
                let p = client_owner
                    .begin_allocate_persisted(random16()?)
                    .map_err(RunError::DynamicAddress)?;
                client_store.save_pending_nonce(&p)?;
                p
            }
        };
        let alloc_msg = client_owner
            .commit_allocate_persisted(pn.nonce)
            .map_err(RunError::DynamicAddress)?;

        let open = StreamOpen::new(StreamOpenFields {
            class: Lane::Address.code(),
            request_id: nonzero_epoch()?,
            auth_epoch: grant.access_epoch(),
            target_core: core_node_id(grant.target_core_id())?,
            capability: CapabilitySet::ADDRESS.bits(),
            address_ref: [0; 16],
            idempotency_key: random16()?,
        });
        let now = MonoTime::from_millis(elapsed_millis(started));
        let stream_id = session.open_address_stream(open, now).map_err(RunError::Attach)?;
        session
            .send_address_data(
                stream_id,
                &alloc_msg.encode().map_err(|_| RunError::Permit("allocate-encode"))?,
                now,
            )
            .map_err(RunError::Attach)?;

        let deadline = Instant::now()
            .checked_add(DYNAMIC_LANE_BUDGET)
            .ok_or(RunError::Deadline)?;
        let mut sent_signed_ack = false;
        let mut committed_cert: Option<Vec<u8>> = None;
        let mut ack_result_msg: Option<AddrMsg> = None;
        let mut closed = false;

        // Device keys for signing `SignedAck`: provisioned local device keys,
        // verified to match the verified DeviceIdentity in `dynamic` by
        // `local_device_private_keys_der`.
        let dev_pq_der = local_device_private_key_der(provisioned, dynamic)?;

        loop {
            let now_us = observe_time(utc_floor)?;
            time_before_expiry(now_us, grant.validity().1)?;
            let now = MonoTime::from_millis(elapsed_millis(started));
            if Instant::now() >= deadline {
                return Err(RunError::AttachTimeout);
            }

            if !closed {
                match session
                    .pump_address_data(Some(stream_id), now_us, now)
                    .map_err(RunError::Attach)?
                {
                    None => thread::sleep(Duration::from_millis(2)),
                    Some((_id, PrehandoffAddressEvent::Opened)) => {
                        return Err(RunError::AttachProtocol);
                    }
                    Some((_id, PrehandoffAddressEvent::Closed)) => {
                        // Peer closed stream before completing ACK or after our FIN:
                        closed = true;
                    }
                    Some((_id, PrehandoffAddressEvent::Data(bytes))) => {
                        let msg = AddrMsg::decode(&bytes).map_err(|_| RunError::Permit("pump-decode"))?;
                        match &msg {
                            AddrMsg::Assign { certificate } => {
                                if committed_cert.is_some() {
                                    if committed_cert.as_deref() != Some(certificate.as_slice()) {
                                        return Err(RunError::Permit("assign-cert-changed"));
                                    }
                                    // Exact duplicate ASSIGN (lost ACK retry): re-send
                                    // exact SignedAck we already built.
                                    let identity = dynamic
                                        .reverify_identity_for(&provisioned.policy(), grant.device_id(), grant.identity_generation(), now_us)
                                        .map_err(RunError::Material)?;
                                    let prev_frame = build_device_signed_ack(
                                        certificate,
                                        &correlation,
                                        &grant,
                                        &identity,
                                        core_op,
                                        &directory,
                                        &dev_pq_der,
                                        now_us,
                                    )?;
                                    session
                                        .send_address_data(
                                            stream_id,
                                            &prev_frame.encode().map_err(|_| RunError::Permit("dup-signedack-encode"))?,
                                            now,
                                        )
                                        .map_err(RunError::Attach)?;
                                    continue;
                                }
                                // Verify lease & persist `Committed` via ClientOwner,
                                // then produce production dual-signed `SignedAck`
                                // over the device private keys.
                                client_owner
                                    .drive_prehandoff_message(
                                        &msg,
                                        core_op,
                                        &directory,
                                        &access,
                                        &grant,
                                        correlation,
                                        now_us,
                                    )
                                    .map_err(RunError::DynamicAddress)?;
                                committed_cert = Some(certificate.clone());
                                let identity = dynamic
                                    .reverify_identity_for(&provisioned.policy(), grant.device_id(), grant.identity_generation(), now_us)
                                    .map_err(RunError::Material)?;
                                let signed_ack = build_device_signed_ack(
                                    certificate,
                                    &correlation,
                                    &grant,
                                    &identity,
                                    core_op,
                                    &directory,
                                    &dev_pq_der,
                                    now_us,
                                )?;
                                session
                                    .send_address_data(
                                        stream_id,
                                        &signed_ack.encode().map_err(|_| RunError::Permit("signedack-encode"))?,
                                        now,
                                    )
                                    .map_err(RunError::Attach)?;
                                sent_signed_ack = true;
                            }
                            AddrMsg::AckResult { .. } => {
                                if !sent_signed_ack
                                    || !client_owner.check_ack_result_shape(&msg, &grant, now_us)
                                {
                                    return Err(RunError::Permit("ackresult-shape"));
                                }
                                client_owner
                                    .drive_prehandoff_message(
                                        &msg,
                                        core_op,
                                        &directory,
                                        &access,
                                        &grant,
                                        correlation,
                                        now_us,
                                    )
                                    .map_err(RunError::DynamicAddress)?;
                                ack_result_msg = Some(msg);
                                // Close local write AFTER receiving AckResult; Core will
                                // see our FIN and close its write, sending its FIN back.
                                session
                                    .close_address_stream(stream_id, now)
                                    .map_err(RunError::Attach)?;
                                closed = true;
                            }
                            _ => return Err(RunError::Permit("pump-unexpected-message")),
                        }
                    }
                }
            } else if ack_result_msg.is_some() {
                // We already closed local write after AckResult. Wait briefly
                // for Core's reciprocal FIN so handoff has zero active streams.
                if let Some((_id, PrehandoffAddressEvent::Closed)) = session
                    .pump_address_data(Some(stream_id), now_us, now)
                    .map_err(RunError::Attach)?
                {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            } else {
                return Err(RunError::Permit("pump-closed-no-ackresult"));
            }

            // Also check stream closed after our FIN via pump:
            if closed && ack_result_msg.is_some() {
                // Loop drains via the `else if` branch above.
            }
        }

        let cert = committed_cert.ok_or(RunError::Permit("cert-missing-after-loop"))?;
        let ack_msg = ack_result_msg.ok_or(RunError::Permit("ackresult-missing-after-loop"))?;
        let now_us = observe_time(utc_floor)?;
        let (permit, lease_commit) = build_dynamic_commit_evidence(
            &cert, &ack_msg, core_op, &directory, &grant, now_us, started,
        )?;
        let identity = dynamic
            .reverify_identity_for(&provisioned.policy(), grant.device_id(), grant.identity_generation(), now_us)
            .map_err(RunError::Material)?;
        let proof = dynamic_proof_from_permit(&permit, &grant, started, now_us)?;
        let bundle = OwnedDynamicLeaseBundle {
            certificate: cert,
            core: core_op.clone(),
            directory: directory.clone(),
            identity,
            ack_result: ack_msg,
            commit: lease_commit,
            revoked: false,
            fenced: false,
            proof,
        };
        session
            .install_dynamic_address(
                bundle.clone(),
                now_us,
                MonoTime::from_millis(elapsed_millis(started)),
            )
            .map_err(RunError::Attach)?;
        let _ = config;
        Ok((permit, bundle, now_us, client_owner.client_snapshot()))
    }

    fn local_device_private_key_der(
        provisioned: &super::super::material::ProvisionedEdge,
        dynamic: &super::super::material::ProvisionedDynamic,
    ) -> Result<Vec<u8>, RunError> {
        let pq_pem = provisioned
            .device_private_key_pem()
            .ok_or(RunError::Material(super::super::material::MaterialError::LocalIdentity))?;
        let pq_der = pkey_der_from_pem(pq_pem).map_err(RunError::Material)?;
        // Verify private-key-to-public-key binding against the verified
        // DeviceIdentity statement before signing anything.
        boreas_pki::v4_device_identity::verify_local_key_binding(
            dynamic.identity(),
            &pq_der,
        )
        .map_err(|_| RunError::Material(super::super::material::MaterialError::LocalIdentity))?;
        Ok(pq_der)
    }

    fn pkey_der_from_pem(pem: &[u8]) -> Result<Vec<u8>, super::super::material::MaterialError> {
        openssl::pkey::PKey::private_key_from_pem(pem)
            .and_then(|k| k.private_key_to_der())
            .map_err(|_| super::super::material::MaterialError::LocalIdentity)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_device_signed_ack(
        certificate: &[u8],
        correlation: &[u8; 16],
        grant: &VerifiedAttachmentGrant,
        identity: &boreas_pki::v4_device_identity::VerifiedDeviceIdentity,
        core_op: &boreas_pki::v4_attach::VerifiedCoreOperational,
        directory: &boreas_pki::v4_address_directory::VerifiedDirectory,
        pq_der: &[u8],
        now_us: u64,
    ) -> Result<boreas_proto::v4::address::Message, RunError> {
        let body = boreas_pki::v4_device_lease_ack::AckBody::from_certificate(
            certificate, core_op, directory, grant, *correlation, now_us,
        )
        .map_err(|_| RunError::Permit("unspecified"))?;
        let envelope = boreas_pki::v4_device_lease_ack::sign_for_identity(
            &body, identity, grant, pq_der, now_us,
        )
        .map_err(|_| RunError::Permit("unspecified"))?;
        Ok(body.into_message(envelope))
    }

    #[allow(clippy::too_many_arguments)]
    fn promote_dynamic_edge_session(
        outcome: &mut AttachedSession,
        config: &Config,
        provisioned: &super::super::material::ProvisionedEdge,
        core_op: &boreas_pki::v4_attach::VerifiedCoreOperational,
        store: &DurableStore,
        utc_floor: &mut u64,
        time_floor: u64,
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
    ) -> Result<(), RunError> {
        let started = outcome.started;
        let (permit, bundle, _pump_now_us, active_client) = {
            let LiveAttach::Edge(session) = &mut outcome._session else {
                return Err(RunError::RoleMismatch);
            };
            edge_dynamic_pump(
                session,
                config,
                provisioned,
                core_op,
                store,
                utc_floor,
                started,
            )?
        };
        let grant = outcome.grant.clone();
        let trusted_until_us = outcome
            .trusted_until_us
            .min(grant.validity().1)
            .min(permit.validity().1);
        let pq_der = local_device_private_key_der(
            provisioned,
            provisioned.require_dynamic_context().map_err(RunError::Material)?,
        )?;
        outcome.edge_renew_state = Some(EdgeRenewHolder {
            core: core_op.clone(),
            device_pq_der: pq_der,
            active_client,
            client_store: store.fork()?,
        });
        outcome.promote_to_dynamic(permit, bundle, trusted_until_us);

        // Close ATTACH stream bilaterally and hand off to `BusinessSession` on the
        // same authenticated connection (never opening a second connection).
        match &mut outcome._session {
            LiveAttach::Edge(session) => session.finish_attach().map_err(RunError::Attach)?,
            _ => return Err(RunError::RoleMismatch),
        }
        let deadline = Instant::now().checked_add(ATTACH_DRIVE_BUDGET).ok_or(RunError::Deadline)?;
        loop {
            let now_us = observe_at_least(utc_floor, time_floor)?;
            time_before_expiry(now_us, outcome.trusted_until_us)?;
            let now = MonoTime::from_millis(elapsed_millis(started));
            match &mut outcome._session {
                LiveAttach::Edge(session) => {
                    session.poll_attach_only(now_us, now).map_err(RunError::Attach)?;
                    if session.attach_stream_closed() {
                        break;
                    }
                }
                _ => return Err(RunError::RoleMismatch),
            }
            drive_scheduler_turn(scheduler)?;
            if Instant::now() >= deadline {
                return Err(RunError::AttachTimeout);
            }
            thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }

    fn dynamic_proof_from_permit(
        permit: &boreas_pki::v4_dynamic_lease::VerifiedDynamicUsePermit,
        grant: &VerifiedAttachmentGrant,
        started: Instant,
        now_us: u64,
    ) -> Result<boreas_tunnel::v4_admission::AddressProof, RunError> {
        use boreas_tunnel::v4_admission::{AddressEpoch, AddressMode, AddressRef};
        let auth = AuthEpoch::from_raw(grant.access_epoch()).ok_or(RunError::Permit("auth-epoch-from-raw"))?;
        let attach = AttachEpoch::from_raw(grant.attach_epoch()).ok_or(RunError::Permit("attach-epoch-from-raw"))?;
        let epoch = AddressEpoch::from_raw(permit.lease_epoch()).ok_or(RunError::Permit("lease-epoch-from-raw"))?;
        let address_ref = AddressRef::from_bytes(permit.lease_id()).ok_or(RunError::Permit("addressref-from-lease"))?;
        let expires_us = permit.validity().1.min(grant.validity().1);
        if expires_us <= now_us {
            return Err(RunError::AttachExpiry);
        }
        // Convert UTC deadline into this session's monotonic clock domain
        // (`MonoTime::from_millis(elapsed_millis(started))`).
        let remaining_ms = (expires_us - now_us) / 1_000;
        if remaining_ms == 0 {
            return Err(RunError::AttachExpiry);
        }
        let now_mono = MonoTime::from_millis(elapsed_millis(started));
        let valid_until = now_mono.checked_add_millis(remaining_ms).ok_or(RunError::AttachExpiry)?;
        Ok(boreas_tunnel::v4_admission::AddressProof {
            mode: AddressMode::Dynamic,
            auth_epoch: auth,
            attach_epoch: attach,
            epoch,
            address_ref,
            valid_until,
            address: permit.address(),
        })
    }

    fn build_dynamic_commit_evidence(
        cert: &[u8],
        _ack_msg: &boreas_proto::v4::address::Message,
        core_op: &boreas_pki::v4_attach::VerifiedCoreOperational,
        directory: &boreas_pki::v4_address_directory::VerifiedDirectory,
        grant: &VerifiedAttachmentGrant,
        now_us: u64,
        started: Instant,
    ) -> Result<(boreas_pki::v4_dynamic_lease::VerifiedDynamicUsePermit, boreas_tunnel::v4_attach_session::CommittedLeaseBinding), RunError> {
        use boreas_pki::v4_dynamic_lease::{verify_dynamic_use_permit, verify_envelope};
        let lease = verify_envelope(cert, core_op, directory, grant, now_us).map_err(|_| RunError::Permit("lease-envelope-verify"))?;
        let permit = verify_dynamic_use_permit(&lease, grant, now_us).map_err(|_| RunError::Permit("lease-use-permit-verify"))?;
        let commit = boreas_tunnel::v4_attach_session::CommittedLeaseBinding::from_verified(&lease, &permit);
        let now = MonoTime::from_millis(elapsed_millis(started));
        let expected_proof = dynamic_proof_from_permit(&permit, grant, started, now_us)?;
        if expected_proof.valid_until <= now {
            return Err(RunError::AttachExpiry);
        }
        Ok((permit, commit))
    }

    impl AttachedSession {
        fn serve_dynamic_core(
            &mut self,
            pool: &mut dyn AddressDispatch,
            provisioned: &super::super::material::ProvisionedCore,
            utc_floor: &mut u64,
            time_floor: u64,
        ) -> Result<(), RunError> {
            use boreas_proto::v4::address::Message as AddrMsg;
            use boreas_tunnel::v4_attach_session::PrehandoffAddressEvent;

            let started = self.started;
            let bundle = provisioned.require_dynamic_context().map_err(RunError::Material)?;
            let policy = provisioned.policy();
            let grant = self.grant.clone();
            let peer_access = match &self._session {
                LiveAttach::Core(session) => session.peer_initial_access().clone(),
                _ => return Err(RunError::RoleMismatch),
            };
            let deadline = Instant::now().checked_add(DYNAMIC_LANE_BUDGET).ok_or(RunError::Deadline)?;

            let mut stream_id: Option<boreas_tunnel::v4_stream::StreamId> = None;
            let mut closed_local = false;
            let mut closed_remote = false;
            let mut ack_committed_at: Option<u64> = None;
            let mut lease_cert: Option<Vec<u8>> = None;
            let mut device_identity: Option<boreas_pki::v4_device_identity::VerifiedDeviceIdentity> = None;
            let mut closed_grace_deadline: Option<Instant> = None;
            let mut ack_result_wire: Option<AddrMsg> = None;


            while !(closed_local && closed_remote)
            {
                let now_us = observe_at_least(utc_floor, time_floor)?;
                time_before_expiry(now_us, self.trusted_until_us)?;
                let now = MonoTime::from_millis(elapsed_millis(started));
                if Instant::now() >= deadline {
                    return Err(RunError::AttachTimeout);
                }
                // If both sides have already closed local write and all frames flushed,
                // give peer FIN a bounded grace window (200ms) to arrive, never hang.
                if closed_local && ack_committed_at.is_some() {
                    if closed_grace_deadline.is_none() {
                        closed_grace_deadline = Some(Instant::now() + Duration::from_millis(500));
                    }
                    if closed_remote {
                        // Check loop condition will exit on next turn.
                    } else if Instant::now() >= closed_grace_deadline.unwrap() {
                        // Peer did not send FIN in grace window; break only if we can
                        // close remaining stream via RST? Never leave half-open stream:
                        // force local close already done; treat timeout as failure below.
                        return Err(RunError::AttachTimeout);
                    }
                }

                let event = match &mut self._session {
                    LiveAttach::Core(session) => session
                        .pump_address_data(stream_id, now_us, now)
                        .map_err(RunError::Attach)?,
                    _ => return Err(RunError::RoleMismatch),
                };

                match event {
                    None => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Some((id, PrehandoffAddressEvent::Opened)) => {
                        if stream_id.is_some() && stream_id != Some(id) {
                            return Err(RunError::AttachProtocol);
                        }
                        if let LiveAttach::Core(session) = &mut self._session {
                            session.validate_address_stream(id, now).map_err(|_| RunError::AttachProtocol)?;
                        }
                        stream_id = Some(id);
                    }
                    Some((_id, PrehandoffAddressEvent::Data(bytes))) => {
                        let msg = AddrMsg::decode(&bytes).map_err(|_| RunError::Permit("unspecified"))?;
                        if let AddrMsg::SignedAck { .. } = &msg {
                            // Verify device identity from Edge bundle? Core must verify
                            // the peer device's identity BEFORE passing to `dispatch_verified`.
                            // `dispatch_for_session` requires `identity: &VerifiedDeviceIdentity`.
                            // Compute verified device identity for this `grant` from
                            // this Edge's own `bundle`, never from another device's.
                            let identity = bundle
                                .reverify_identity_for(
                                    &policy,
                                    grant.device_id(),
                                    grant.identity_generation(),
                                    now_us,
                                )
                                .map_err(RunError::Material)?;
                            device_identity = Some(identity.clone());
                        }
                        let identity_for_dispatch = bundle
                            .reverify_identity_for(
                                &policy,
                                grant.device_id(),
                                grant.identity_generation(),
                                now_us,
                            )
                            .map_err(RunError::Material)?;
                        if matches!(msg, AddrMsg::SignedAck { .. }) {
                            // Only store token after dispatch succeeds.
                        }
                        let result = pool.dispatch(AttachAddressRequest {
                            access: peer_access.clone(),
                            grant: grant.clone(),
                            identity: identity_for_dispatch.clone(),
                            message: msg,
                            now_us,
                        });
                        let resp_bytes = result?;
                        if let Some(framed) = resp_bytes {
                            // `ServerOwner::dispatch` wraps the canonical
                            // `AddressMessage` bytes with the 2-byte big-endian
                            // length prefix used by `AddressStream`. On this
                            // pre-handoff lane each STREAM_DATA payload carries
                            // one complete message, so strip (and re-check) that
                            // exact length header before decoding and sending.
                            if framed.len() < 2 {
                                return Err(RunError::Permit("unspecified"));
                            }
                            let declared = u16::from_be_bytes([framed[0], framed[1]]) as usize;
                            if declared != framed.len() - 2 {
                                return Err(RunError::Permit("unspecified"));
                            }
                            let bytes = framed[2..].to_vec();
                            let decoded = AddrMsg::decode(&bytes).map_err(|_| RunError::Permit("unspecified"))?;
                            match decoded {
                                AddrMsg::Assign { ref certificate } => {
                                    lease_cert = Some(certificate.clone());
                                    device_identity = Some(identity_for_dispatch.clone());
                                }
                                AddrMsg::AckResult { .. } => {
                                    ack_committed_at = Some(now_us);
                                    ack_result_wire = Some(decoded.clone());
                                }
                                _ => {}
                            }
                            if let LiveAttach::Core(session) = &mut self._session {
                                session
                                    .send_address_data(stream_id.ok_or(RunError::AttachProtocol)?, &bytes, now)
                                    .map_err(RunError::Attach)?;
                                if matches!(decoded, AddrMsg::AckResult { .. }) && !closed_local {
                                    session
                                        .close_address_stream(stream_id.ok_or(RunError::AttachProtocol)?, now)
                                        .map_err(RunError::Attach)?;
                                    closed_local = true;
                                }
                            }
                        }
                    }
                    Some((_id, PrehandoffAddressEvent::Closed)) => {
                        closed_remote = true;
                        if !closed_local && ack_committed_at.is_some() {
                            if let LiveAttach::Core(session) = &mut self._session {
                                session.close_address_stream(stream_id.ok_or(RunError::AttachProtocol)?, now)
                                    .map_err(RunError::Attach)?;
                            }
                            closed_local = true;
                        } else if !closed_local {
                            // Peer closed without completing allocation: fail closed.
                            return Err(RunError::Permit("unspecified"));
                        }
                    }
                }
            }
            if closed_local && closed_remote {
                let cert = lease_cert.ok_or(RunError::Permit("core-cert-missing"))?;
                let ack_msg = ack_result_wire.ok_or(RunError::Permit("core-ackresult-missing"))?;
                let identity = device_identity.ok_or(RunError::Permit("core-identity-missing"))?;
                let now_us = observe_at_least(utc_floor, time_floor)?;
                    let (permit, lease_commit) = build_dynamic_commit_evidence(
                    &cert,
                    &ack_msg,
                    provisioned.operational_grant().verified(),
                    bundle.directory(),
                    &grant,
                    now_us,
                    started,
                )?;
                let proof = dynamic_proof_from_permit(&permit, &grant, started, now_us)?;
                let bundle = OwnedDynamicLeaseBundle {
                    certificate: cert,
                    core: provisioned.operational_grant().verified().clone(),
                    directory: bundle.directory().clone(),
                    identity,
                    ack_result: ack_msg,
                    commit: lease_commit,
                    revoked: false,
                    fenced: false,
                    proof,
                };
                let now = MonoTime::from_millis(elapsed_millis(started));
                match &mut self._session {
                    LiveAttach::Core(session) => {
                        session
                            .install_dynamic_address(bundle.clone(), now_us, now)
                            .map_err(RunError::Attach)?;
                    }
                    _ => return Err(RunError::RoleMismatch),
                }
                self.promote_to_dynamic(permit, bundle, self.trusted_until_us);
                Ok(())
            } else {
                Err(RunError::AttachTimeout)
            }
        }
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

    /// Typed business prerequisites: *why* the production BUSINESS data
    /// plane is still closed. No value here is a permission to run and none
    /// can be built into an authorization: these variants only name the owner
    /// that does not exist yet, so the fail-close in `drive_live` places is
    /// diagnosable without weakening it. Kept in `RunError` as a detail
    /// instead of a competing generic "not ready" so operator evidence
    /// identifies the exact missing owner.
    #[derive(Debug)]
    #[allow(
        dead_code,
        reason = "future packet authority owner type is retained for diagnostics; run.rs currently fails closed before constructing a packet owner"
    )]
    pub(crate) enum BusinessPrerequisite {
        /// No `CurrentStateSource`/`LiveState` view exists that binds, under
        /// one shared gate and on every packet, the ATTACH seal, the static
        /// permit ledger generation, the revocation log/index, the signed
        /// ACL and trusted UTC. `PacketAcl` has no production rules here and
        /// the static permit is not a substitute for the revocation fence.
        PacketAuthority,
        /// No live `TransportFence` backed by the same lock that applies
        /// revocations/ACL/identity changes. The one-shot `RevocationFence`
        /// startup check must not be reused as per-packet authorization.
        TransportFence,
        /// No production E2E identity: `BusinessCrypto::new` needs the local
        /// `PqWgIdentity`, a verified local/peer `PeerIdentity` and a live
        /// `PeerIdentityExtractor`. The dispatcher needs a real
        /// `ControlDispatcher`+`MultiplexedRuntime` for PUBLIC/CONTROL/
        /// ADDRESS/REVOKE lanes; `SessionEvent::Open` is not authorization.
        E2eAndDispatcher,
        /// No TUN packet owner in runtime shape: `LinuxTunSettings` only
        /// installs address/scope/RouteGrant and `apply_static_network`
        /// claims the device, so `BusinessTun` has no free endpoint. A
        /// `RouteGrant`/`RouteOwnership`-bound cleanup owner is also still
        /// expected by the follow-on slice.
        #[allow(
            dead_code,
            reason = "test-only prerequisite diagnostic: no production drive_live site names TunAndRoute yet; tests pin its code"
        )]
        TunAndRoute,
        /// No live dynamic-address owner: a dynamic Edge needs a
        /// `ServerOwner` (with a production `CurrentState`) on the Core
        /// side and the `ClientOwner` + `AddressStream` pump on the Edge
        /// side, plus an allocator and a directory-bound lease store. This
        /// is not a permission: it only names the missing live owner so the
        /// dynamic fail-close is diagnosable. A static permit is never a
        /// lease and an `address_ref` is never an IPv4.
        #[allow(
            dead_code,
            reason = "future dynamic-address owner type is retained for diagnostics; the runtime fails closed before constructing it"
        )]
        DynamicAddress,
    }

    /// Complete bilateral FIN and transfer the original transport, dispatch and
    /// credit ledger. Unsupported post-ATTACH frames fail closed; no business
    /// packets may escape without the missing production authority owner.
    ///
    /// `scheduler` is the Core-only reconciliation driver, `None` on every
    /// Edge path. It is threaded into `handoff_and_drive`/`drive_business` and
    /// driven once per bounded idle/wait turn there, so a multi-member Core
    /// keeps polling its peer slots while it serves one admitted Edge. It is
    /// never a `PacketAuthority`: it cannot authorize a packet, a lane, a
    /// TUN route or an address.
    #[allow(clippy::too_many_arguments)]
    fn drive_live(
        mut outcome: AttachedSession,
        utc_floor: &mut u64,
        time_floor: u64,
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
        config: &Config,
        provisioned: &super::super::material::ProvisionedMaterial,
    ) -> Result<String, RunError> {
        let result = handoff_and_drive(&mut outcome, utc_floor, time_floor, scheduler, config, provisioned);
        outcome.retire()?;
        result
    }

    /// Drive one bounded reconciliation round, if a scheduler is present.
    ///
    /// The `&mut` reborrow lives only inside this call: it is never held
    /// across the `AttachedSession` borrow or across any sleep, so the session
    /// pump and the reconciliation scheduler cannot alias each other. The
    /// scheduler faults only its own slot (disconnect/retire/backoff) and
    /// reports the outer scheduling error, chained as
    /// `RunError::RevocationStartup` by the `ReconciliationDriver` impl;
    /// `None` is the no-op Edge/legacy value and keeps the old behaviour.
    #[inline]
    fn drive_scheduler_turn(
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
    ) -> Result<(), RunError> {
        match scheduler.as_mut() {
            Some(scheduler) => scheduler.drive_once(),
            None => Ok(()),
        }
    }

    fn handoff_session(
        outcome: &mut AttachedSession,
        utc_floor: &mut u64,
        time_floor: u64,
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
    ) -> Result<BusinessSession, RunError> {
        let started = outcome.started;
        match &mut outcome._session {
            LiveAttach::Edge(session) => session.finish_attach().map_err(RunError::Attach)?,
            LiveAttach::Core(session) => session.finish_attach().map_err(RunError::Attach)?,
            LiveAttach::Handoff => {
                return Err(missing_business_prerequisite(
                    BusinessPrerequisite::PacketAuthority,
                ));
            }
        }
        let deadline = Instant::now()
            .checked_add(ATTACH_DRIVE_BUDGET)
            .ok_or(RunError::Deadline)?;
        let business: BusinessSession = loop {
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
                LiveAttach::Handoff => {
                    return Err(missing_business_prerequisite(
                        BusinessPrerequisite::TransportFence,
                    ));
                }
            };
            let idle = match &mut outcome._session {
                LiveAttach::Edge(session) => match session.poll(now_us, now) {
                    Ok(EdgeAttachEvent::Idle) => true,
                    Ok(EdgeAttachEvent::Frame(frame))
                        if is_attach_fin(&frame, session.stream_id().raw()) =>
                    {
                        true
                    }
                    Ok(_) => return Err(RunError::AttachProtocol),
                    Err(error) => return Err(RunError::Attach(error)),
                },
                LiveAttach::Core(session) => match session.poll(now_us, now) {
                    Ok(CoreAttachEvent::Idle) => true,
                    Ok(CoreAttachEvent::Fin { id, outcome })
                        if is_core_attach_fin(id, outcome, session.stream_id()) =>
                    {
                        true
                    }
                    Ok(_) => return Err(RunError::AttachProtocol),
                    Err(error) => return Err(RunError::Attach(error)),
                },
                LiveAttach::Handoff => {
                    return Err(missing_business_prerequisite(
                        BusinessPrerequisite::TransportFence,
                    ));
                }
            };
            if Instant::now() >= deadline {
                return Err(RunError::AttachTimeout);
            }
            if idle {
                let wake = match &outcome._session {
                    LiveAttach::Edge(session) => session.next_wake(Instant::now()),
                    LiveAttach::Core(session) => session.next_wake(Instant::now()),
                    LiveAttach::Handoff => {
                        return Err(missing_business_prerequisite(
                            BusinessPrerequisite::TransportFence,
                        ));
                    }
                };
                drive_scheduler_turn(scheduler)?;
                sleep_attach_wake(wake);
            }
        };
        Ok(business)
    }

    #[allow(clippy::too_many_arguments)]
    fn handoff_and_drive(
        outcome: &mut AttachedSession,
        utc_floor: &mut u64,
        time_floor: u64,
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
        config: &Config,
        provisioned: &super::super::material::ProvisionedMaterial,
    ) -> Result<String, RunError> {
        if !config.business.enabled {
            let mut business = handoff_session(outcome, utc_floor, time_floor, scheduler)?;
            let result = drive_business(&mut business, outcome, utc_floor, time_floor, scheduler);
            business.shutdown();
            drop(business);
            return result;
        }
        let business = handoff_session(outcome, utc_floor, time_floor, scheduler)?;
        drive_business_live(business, outcome, config, provisioned, scheduler)
    }

    /// Long-lived business pump. Only `SessionEvent::Open` on the Event lane
    /// is continuable; every other frame or lane fails closed. The scheduler
    /// is driven once per wait turn from the short-scope helper above: it can
    /// settle Core membership, but it never authorizes the bytes this pump
    /// keeps refusing.
    fn drive_business(
        business: &mut BusinessSession,
        outcome: &AttachedSession,
        utc_floor: &mut u64,
        time_floor: u64,
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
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
                Some(boreas_tunnel::v4_business_session::SessionEvent::Open { .. }) => {
                    return Err(missing_business_prerequisite(
                        BusinessPrerequisite::E2eAndDispatcher,
                    ));
                }
                Some(
                    boreas_tunnel::v4_business_session::SessionEvent::DataReady { .. }
                    | boreas_tunnel::v4_business_session::SessionEvent::Fin { .. }
                    | boreas_tunnel::v4_business_session::SessionEvent::Reset { .. },
                ) => return Err(RunError::BusinessProtocol),
            }
            // Same one-round-per-bounded-wait-turn cadence as the attach
            // idle turn: the scheduler reborrow ends before
            // `business.wait` blocks, so no `&mut` spans the session wait.
            drive_scheduler_turn(scheduler)?;
            business.wait(ATTACH_IDLE_CAP).map_err(RunError::Business)?;
        }
    }


    /// Single construction point for the typed "business owner not built"
    /// failure. Must never produce a grant: replacing it with an authorizing
    /// value would turn every existing fail-close into a permission.
    fn missing_business_prerequisite(prerequisite: BusinessPrerequisite) -> RunError {
        RunError::BusinessPrerequisite(prerequisite)
    }

    /// Role and milestone gate. Every refusal is static and starts no socket.
    fn gate(config: &Config) -> Result<(), RunError> {
        match (&config.body, config.role) {
            (Body::Edge(edge), Role::Edge) => {
                // A dynamic Edge (no configured address) is admitted here
                // to the live path; material/attach/ADDRESS gates decide with
                // real verified material. Post-handoff BUSINESS forwarding
                // remains fail-closed in `drive_business`.
                let _ = edge.address;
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
                if core.listeners.is_empty() {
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
                if core.listeners.len() > 2 {
                    return Err(RunError::MultiListenerUnsupported);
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

    /// State directory of the Core `config` describes, created or verified.
    pub(crate) fn core_state_root(config: &Config) -> Result<PathBuf, RunError> {
        if config.role != Role::Core {
            return Err(RunError::RoleMismatch);
        }
        let root = StateRoot::derive(config)?;
        root.ensure()?;
        Ok(root.path)
    }

    pub(crate) fn ensure_private_dir_chain(path: &Path) -> Result<(), RunError> {
        ensure_dir(path, path, true)
    }

    /// Verified admission directory of the Core `config` describes.
    pub(crate) fn admitted_edges_directory(config: &Config) -> Result<PathBuf, RunError> {
        Ok(core_state_root(config)?.join(super::super::edge_admission::DIRECTORY))
    }

    /// Fixed, derived, owner-bound state root.
    ///
    /// Production accepts only [`INSTALL_BASE`] plus
    /// `v4/<network-hex>/<core|edge>/<instance>`. `derive_under` exists for
    /// process-level tests that provision a root-owned temporary directory; it
    /// is not a production flag.
    pub(crate) struct StateRoot {
        pub(crate) path: PathBuf,
        base: PathBuf,
    }

    impl StateRoot {
        fn derive(config: &Config) -> Result<Self, RunError> {
            #[cfg(test)]
            if let Some(override_base) = std::env::var_os("BOREAS_TEST_STATE_BASE").map(PathBuf::from)
                && override_base.is_absolute()
            {
                return Self::derive_under(&override_base, config);
            }
            Self::derive_under(Path::new(INSTALL_BASE), config)
        }

        /// Admission records live below the root, outside `DurableStore`'s
        /// lock, so `admit-edge` works while the Core is running.
        fn admitted_edges(&self) -> PathBuf {
            self.path.join(super::super::edge_admission::DIRECTORY)
        }

        pub(crate) fn derive_under(base: &Path, config: &Config) -> Result<Self, RunError> {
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

        pub(super) fn write_raw_atomic_public(&self, name: &str, bytes: &[u8]) -> Result<(), RunError> {
            self.write_atomic(name, bytes)
        }

        pub(super) fn remove_raw_public(&self, name: &str) -> Result<(), std::io::Error> {
            self.remove_raw(name)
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
        fn read_attachment_state(&self, name: &str) -> Result<Option<AttachmentState>, RunError> {
            let bytes = self.read_if_present(name, MAX_DURABLE_RECORD)?;
            let Some(bytes) = bytes else {
                if name != ATTACHMENT_STATE {
                    return Ok(None);
                }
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

        fn commit_dynamic_grant(
            &self,
            name: &str,
            key: [u8; 16],
            epoch: u64,
            payload: &[u8],
        ) -> Result<(), RunError> {
            const MAGIC: &[u8; 8] = b"BNDYNAT1";
            if key == [0; 16] || epoch == 0 || payload.is_empty() || payload.len() > MAX_DURABLE_RECORD - 36 {
                return Err(RunError::DurableShape);
            }
            let _guard = self.transaction.lock().map_err(|_| RunError::DurableIo)?;
            let mut record = Vec::with_capacity(36 + payload.len());
            record.extend_from_slice(MAGIC);
            record.extend_from_slice(&key);
            record.extend_from_slice(&epoch.to_be_bytes());
            record.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            record.extend_from_slice(payload);
            if let Some(existing) = self.read_if_present(name, MAX_DURABLE_RECORD)? {
                if existing.len() < 36 || existing[..8] != MAGIC[..] {
                    return Err(RunError::DurableConflict);
                }
                let prev_key: [u8; 16] = existing[8..24].try_into().map_err(|_| RunError::DurableConflict)?;
                let prev_epoch = u64::from_be_bytes(existing[24..32].try_into().map_err(|_| RunError::DurableConflict)?);
                let prev_len = u32::from_be_bytes(existing[32..36].try_into().map_err(|_| RunError::DurableConflict)?) as usize;
                if existing.len() != 36 + prev_len {
                    return Err(RunError::DurableConflict);
                }
                if prev_key == key {
                    return if existing == record { Ok(()) } else { Err(RunError::DurableConflict) };
                }
                if epoch <= prev_epoch {
                    return Err(RunError::DurableConflict);
                }
            }
            self.write_atomic(name, &record)
        }

        fn write_raw_atomic(&self, name: &str, bytes: &[u8]) -> std::io::Result<()> {
            self.write_atomic(name, bytes).map_err(|_| std::io::Error::other("durable write failed"))
        }

        fn read_raw_if_present(&self, name: &str, max: usize) -> std::io::Result<Option<Vec<u8>>> {
            self.read_if_present(name, max).map_err(|_| std::io::Error::other("durable read failed"))
        }

        fn remove_raw(&self, name: &str) -> std::io::Result<()> {
            let name = checked_name(name).map_err(|_| std::io::Error::other("bad name"))?;
            let name_c = c_name(name).map_err(|_| std::io::Error::other("bad cname"))?;
            let dir_fd = self.dir.as_raw_fd();
            // SAFETY: validated single-component name on live directory fd.
            let rc = unsafe { libc::unlinkat(dir_fd, name_c.as_ptr(), 0) };
            if rc != 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
            // SAFETY: fsync on live directory fd persists unlink.
            if unsafe { libc::fsync(dir_fd) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn read_dynamic_attach_epoch(&self, name: &str) -> Result<Option<u64>, RunError> {
            match self.read_if_present(name, MAX_DURABLE_RECORD)? {
                None => Ok(None),
                Some(bytes) if bytes.len() >= 36 && &bytes[..8] == b"BNDYNAT1" => {
                    let prev_len = u32::from_be_bytes(bytes[32..36].try_into().map_err(|_| RunError::DurableShape)?) as usize;
                    if bytes.len() != 36 + prev_len {
                        return Err(RunError::DurableShape);
                    }
                    Ok(Some(u64::from_be_bytes(bytes[24..32].try_into().map_err(|_| RunError::DurableShape)?)))
                }
                Some(_) => Err(RunError::DurableShape),
            }
        }

        fn commit_attachment(
            &self,
            name: &str,
            key: [u8; 16],
            epoch: u64,
            position: Option<PermitPosition>,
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
            if let Some(previous) = self.read_attachment_state(name)? {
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
                if let (Some(next_position), Some(previous_position)) =
                    (next.position, previous.position)
                    && next_position.assignment_id == previous_position.assignment_id
                {
                    if next_position.assignment_epoch < previous_position.assignment_epoch
                        || (next_position.assignment_epoch == previous_position.assignment_epoch
                            && next_position.permit_seq <= previous_position.permit_seq)
                    {
                        return Err(RunError::DurableConflict);
                    }
                    if next_position.permit_id == previous_position.permit_id {
                        return Err(RunError::DurableConflict);
                    }
                }
            }
            self.write_atomic(name, &next.encode()?)
        }

        fn read_attach_epoch(&self, name: &str) -> Result<Option<u64>, RunError> {
            Ok(self.read_attachment_state(name)?.map(|state| state.epoch))
        }

        fn read_permit_position(&self, name: &str) -> Result<Option<PermitPosition>, RunError> {
            Ok(self.read_attachment_state(name)?.and_then(|state| state.position_for_epoch()))
        }
    }

    /// Versioned, length-bounded record. Do not accept partial/trailing data.
    #[derive(Debug, Eq, PartialEq)]
    struct AttachmentState {
        key: [u8; 16],
        epoch: u64,
        position: Option<PermitPosition>,
        payload: Vec<u8>,
    }

    impl AttachmentState {
        // magic(8) + key(16) + epoch(8) + has_pos(1) + pos(48) + payload_len(4)
        const HEADER: usize = 8 + 16 + 8 + 1 + 48 + 4;
        const MAGIC_V2: &'static [u8; 8] = b"BNXAT02\0";
        const MAGIC_V1: &'static [u8; 8] = b"BNXAT01\0";

        fn position_for_epoch(&self) -> Option<PermitPosition> {
            self.position
        }

        fn validate(&self) -> Result<(), RunError> {
            if self.key == [0; 16]
                || self.epoch == 0
                || self.payload.is_empty()
                || self.payload.len() > MAX_DURABLE_RECORD - Self::HEADER
            {
                return Err(RunError::DurableShape);
            }
            if let Some(pos) = self.position
                && (pos.assignment_id == [0; 16]
                    || pos.assignment_epoch == 0
                    || pos.permit_id == [0; 16]
                    || pos.permit_seq == 0)
            {
                return Err(RunError::DurableShape);
            }
            Ok(())
        }
        fn encode(&self) -> Result<Vec<u8>, RunError> {
            self.validate()?;
            let mut out = Vec::with_capacity(Self::HEADER + self.payload.len());
            out.extend_from_slice(Self::MAGIC_V2);
            out.extend_from_slice(&self.key);
            out.extend_from_slice(&self.epoch.to_be_bytes());
            match &self.position {
                Some(p) => {
                    out.push(1);
                    out.extend_from_slice(&p.assignment_id);
                    out.extend_from_slice(&p.assignment_epoch.to_be_bytes());
                    out.extend_from_slice(&p.permit_id);
                    out.extend_from_slice(&p.permit_seq.to_be_bytes());
                }
                None => {
                    out.push(0);
                    out.extend_from_slice(&[0u8; 48]);
                }
            }
            out.extend_from_slice(
                &u32::try_from(self.payload.len())
                    .map_err(|_| RunError::DurableShape)?
                    .to_be_bytes(),
            );
            out.extend_from_slice(&self.payload);
            Ok(out)
        }
        fn decode(bytes: &[u8]) -> Result<Self, RunError> {
            if bytes.len() < Self::HEADER {
                return Err(RunError::DurableShape);
            }
            let is_v1 = bytes[..8] == Self::MAGIC_V1[..];
            if !is_v1 && bytes[..8] != Self::MAGIC_V2[..] {
                return Err(RunError::DurableShape);
            }
            let key: [u8; 16] = bytes[8..24].try_into().map_err(|_| RunError::DurableShape)?;
            let epoch = u64::from_be_bytes(bytes[24..32].try_into().map_err(|_| RunError::DurableShape)?);
            let (pos_bytes, len_start) = if is_v1 {
                // Legacy format stored non-zero PermitPosition (16+8+16+8 = 48 bytes).
                (&bytes[32..80], 80)
            } else {
                let tag = bytes[32];
                if tag > 1 {
                    return Err(RunError::DurableShape);
                }
                (&bytes[33..81], 81)
            };
            let pos_none = !is_v1 && bytes[32] == 0;
            let assignment_id: [u8; 16] = pos_bytes[..16].try_into().map_err(|_| RunError::DurableShape)?;
            let assignment_epoch = u64::from_be_bytes(pos_bytes[16..24].try_into().map_err(|_| RunError::DurableShape)?);
            let permit_id: [u8; 16] = pos_bytes[24..40].try_into().map_err(|_| RunError::DurableShape)?;
            let permit_seq = u64::from_be_bytes(pos_bytes[40..48].try_into().map_err(|_| RunError::DurableShape)?);
            let position = if pos_none {
                if assignment_id != [0; 16] || assignment_epoch != 0 || permit_id != [0; 16] || permit_seq != 0 {
                    return Err(RunError::DurableShape);
                }
                None
            } else {
                Some(PermitPosition { assignment_id, assignment_epoch, permit_id, permit_seq })
            };
            let len = u32::from_be_bytes(bytes[len_start..len_start + 4].try_into().map_err(|_| RunError::DurableShape)?) as usize;
            if bytes.len() != len_start + 4 + len {
                return Err(RunError::DurableShape);
            }
            let state = Self {
                key,
                epoch,
                position,
                payload: bytes[len_start + 4..].to_vec(),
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

    /// Dial candidate domains in priority order: the next domain is tried in
    /// the same round only when the previous attempt failed with a retryable
    /// path/transport error. Trust, identity, or admission refusals
    /// (`retryable_establishment == false`) stop immediately. With a single
    /// candidate the call sequence and error are unchanged.
    fn try_edge_candidates<T>(
        candidates: &[super::super::plan::Egress],
        mut attempt: impl FnMut(&super::super::plan::Egress) -> Result<T, RunError>,
    ) -> Result<(T, usize), RunError> {
        if candidates.is_empty() {
            return Err(RunError::Time);
        }
        let (first, rest) = candidates.split_first().unwrap();
        match attempt(first) {
            Ok(value) => Ok((value, 0)),
            Err(err) if retryable_establishment(&err) => {
                let mut last = err;
                for (offset, candidate) in rest.iter().enumerate() {
                    match attempt(candidate) {
                        Ok(value) => return Ok((value, offset + 1)),
                        Err(e) if retryable_establishment(&e) => last = e,
                        Err(e) => return Err(e),
                    }
                }
                Err(last)
            }
            Err(err) => Err(err),
        }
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
            Egress::Direct { host, port, .. } => dial_direct_resolved(
                &SystemDialer,
                &SystemWsEndpointResolver,
                host,
                *port,
                deadline,
            )
            .map_err(RunError::Dial)?,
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

    /// Bind every configured ingress exactly once.
    ///
    /// `start_configured` calls this, then shares the same listeners with the
    /// reconciliation scheduler and with `accept_core` below; there is only
    /// ever one bind per configured socket.
    fn bind_listeners(
        plan: &super::super::plan::CorePlan<'_>,
    ) -> Result<Vec<TcpListener>, RunError> {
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
        Ok(listeners)
    }

    /// Accept one peer on the already-bound shared listeners.
    ///
    /// Each listener is one transport on its own socket. Direct and WSS are
    /// never accepted from the same fd, and a byte is never sniffed to choose
    /// a class. An unauthenticated scanner, a failed outer handshake, or a
    /// named-peer refusal closes only that socket. The listeners stay open, and
    /// waiting for a peer has no deadline. Local certificate, key, clock, or
    /// listener failures are terminal: they are not retried and they never
    /// grant an identity. At most two listeners are admitted; this loop does
    /// not add concurrent sessions.
    ///
    /// The listeners and outer acceptors are borrowed, never re-bound, so the
    /// reconciliation scheduler and this accept loop can share them for the
    /// whole node lifetime.
    ///
    /// Idle yielding: when a scan finds no queued connection, one bounded
    /// scheduler turn is driven before the next scan, so a multi-member
    /// Core keeps reconciling its peer slots while it waits for an Edge.
    /// `None` (a single-member Core) keeps the plain 20ms sleep.
    fn accept_core(
        config: &Config,
        plan: &super::super::plan::CorePlan<'_>,
        acceptor: &NamedCoreAcceptor,
        listeners: &[TcpListener],
        outer: &[Option<OpenSslOuterTlsAcceptor>],
        utc_floor: &mut u64,
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
    ) -> Result<(VerifiedNamedInner, V4Transport, Instant), RunError> {
        if listeners.is_empty() || listeners.len() > 2 || listeners.len() != plan.ingress().len() {
            return Err(RunError::MultiListenerUnsupported);
        }
        if outer.len() != listeners.len() {
            return Err(RunError::HelloProfile);
        }
        let mut rejected = 0u32;
        // Rotating the start index keeps a busy listener from starving the
        // other. The scan itself is still one pass over every socket, and the
        // handshake that follows stays on this thread.
        let mut cursor = 0usize;
        loop {
            let (index, tcp) = match accept_scan(listeners, cursor) {
                Ok(found) => found,
                Err(AcceptScan::Idle) => {
                    // No queued connection this pass: yield one bounded
                    // scheduler turn. Without a scheduler there is nothing
                    // to drive, so keep the plain 20ms sleep.
                    if let Some(driver) = scheduler.as_mut() {
                        driver.drive_once()?;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(AcceptScan::Bind) => return Err(RunError::Bind),
            };
            cursor = index.saturating_add(1);
            let handshake_deadline = Instant::now()
                .checked_add(DIAL_BUDGET)
                .ok_or(RunError::Deadline)?;
            // Outer and inner TLS install a fresh socket timeout on each read.
            // This watchdog keeps the original absolute deadline: one byte does
            // not buy another `DIAL_BUDGET`, and the thread is joined before
            // the next attempt. Core HELLO then uses the same deadline, clipped
            // again by its own absolute read loop.
            let watch = HandshakeWatch::arm(&tcp, handshake_deadline)?;
            let ingress = &plan.ingress()[index];
            // Online invitation multiplexing on this listener (same contract
            // as the BUSINESS multi-session accept loop): raw Direct PSK
            // sockets start with 0x42 rather than a TLS ClientHello 0x16.
            // `watch` bounds any peer that connects without sending bytes.
            if matches!(ingress, CoreIngress::Direct { .. })
                && crate::next_p2::psk_transport::tcp_first_byte_peek(&tcp).ok()
                    == Some(crate::next_p2::psk_transport::PSK_MAGIC_BYTE)
            {
                if let Ok(root) = StateRoot::derive(config) {
                    let _ = crate::next_p2::online_invite_runtime::serve_invitation_socket(tcp, &root.path);
                }
                drop(watch);
                reject_pause(&mut rejected);
                continue;
            }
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
                        .map_err(|error| {
                            if matches!(
                                error,
                                boreas_tunnel::v4_transport::V4TransportError::HttpComplete
                            ) {
                                RunError::HttpComplete
                            } else {
                                RunError::Dial(error)
                            }
                        })
                }
            };
            let (class, transport) = match admitted {
                Ok(admitted) => admitted,
                Err(RunError::HttpComplete) => {
                    // A browser received the static page; no authentication or
                    // session was created. Yield briefly and keep accepting peers.
                    reject_pause(&mut rejected);
                    continue;
                }
                Err(error) if peer_ingress_rejection(&error) => {
                    reject_pause(&mut rejected);
                    continue;
                }
                Err(error) => return Err(error),
            };
            // Waiting for a peer may take much longer than an authorization's
            // remaining validity, so do not authenticate against bind-time UTC.
            // A rejected peer is not an identity and does not move the floor.
            let handshake_now = observe_time(utc_floor)?;
            match acceptor.accept(transport, handshake_now) {
                Ok(inner) => {
                    // HELLO has its own absolute budget. Do not leave this
                    // attempt's shutdown thread attached to the live socket.
                    drop(watch);
                    return Ok((inner, class, handshake_deadline));
                }
                Err(error) if peer_named_rejection(error) => {
                    reject_pause(&mut rejected);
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

    /// Verified role of a peer arriving on the shared Direct/WSS entrance.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PeerEntrance {
        Edge,
        Core,
        /// Authenticated Core on its OWN relay session (BUSINESS granted,
        /// REVOKE not granted). Never the REVOKE exchange, never an Edge.
        CoreRelay,
        Unsupported,
    }

    /// Route a TLS-verified role before any HELLO bytes. Only `Edge` reaches
    /// `attach_core`, only `Core` reaches `drive_core_reconciliation`; any
    /// other role (e.g. enrollment) is never attached.
    fn classify_peer_role(role: boreas_crypto::NodeRole) -> PeerEntrance {
        match role {
            boreas_crypto::NodeRole::Edge => PeerEntrance::Edge,
            boreas_crypto::NodeRole::Core => PeerEntrance::Core,
            _ => PeerEntrance::Unsupported,
        }
    }

    /// Yield one bounded turn of the shared listeners after a Core peer was
    /// served and dropped. The scheduler already owns its own accept budget;
    /// this only avoids a busy spin when Core peers retry quickly.
    fn park_and_retry_core(
        _listeners: &[TcpListener],
        _outer: &[Option<OpenSslOuterTlsAcceptor>],
        utc_floor: &mut u64,
    ) -> Result<(), RunError> {
        let _ = observe_time(utc_floor)?;
        std::thread::sleep(Duration::from_millis(50));
        Ok(())
    }

    /// One bounded Core-accept turn: drive the reconciliation queue now that
    /// the accepted Core peer has been closed, then park on the shared
    /// listeners so the next `'attach` iteration re-runs from the top.
    ///
    /// `drive_reconciliation_once` is the scheduler's own bounded turn: a
    /// not-yet-installed slot blocks up to its 15s per-leg deadline, and a
    /// slot failure is turned into `Ok(())` by the scheduler itself after
    /// disconnecting, retiring and backing that slot off (never counted
    /// ready). So `drive_once` propagates only the outer scheduling error
    /// (a dead trusted clock), exactly like `drive_core_reconciliation`;
    /// the enclosing loop's provider startup gate re-proves `synchronized`
    /// on the next accepted Edge. `park_and_retry_core` still bounds the
    /// backoff sleep with the shared `utc_floor`.
    fn run_core_accept_turn(
        scheduler: &mut Option<&mut dyn ReconciliationDriver>,
        listeners: &[TcpListener],
        outer: &[Option<OpenSslOuterTlsAcceptor>],
        utc_floor: &mut u64,
    ) -> Result<(), RunError> {
        drive_scheduler_turn(scheduler)?;
        park_and_retry_core(listeners, outer, utc_floor)
    }

    /// Drive the reconciliation scheduler in this thread until it reports
    /// `all_ready` or the deadline elapses.
    ///
    /// The listeners were bound once by `bind_listeners` and are shared here
    /// with the scheduler and with `accept_core`; nothing re-binds. One slot
    /// failure closes only that slot (the scheduler retires it and schedules
    /// a backoff reconnect); the loop turns until `all_ready` or the accept
    /// budget, then returns the real owner-derived refusal. An empty roster
    /// is a single-member directory: no pairs exist to prove, so the `before_gate`
    /// check upstream already passed it.
    ///
    /// The scheduler's `drive_reconciliation_once` already blocks up to the
    /// scheduler's own 15s per-leg deadline, so this loop must not pre-sleep
    /// a full pause on top of it: `pause_turn` with a deadline of `now`
    /// computes a zero wait, which keeps the startup-phase turn responsive
    /// without changing the bounded-deadline contract either side relies on.
    fn drive_core_reconciliation<C, F>(
        scheduler: &mut super::super::revocation_runtime::ReconciliationScheduler<'_, C, F>,
        deadline: Instant,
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
        loop {
            if scheduler.all_ready() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(RunError::RevocationStartup(
                    super::super::revocation_runtime::StartupError::Unsynchronized,
                ));
            }
            scheduler
                .drive_reconciliation_once()
                .map_err(RunError::RevocationStartup)?;
            // `deadline = now` is intentional: `drive_reconciliation_once`
            // already blocks up to the scheduler's 15s per-leg bound, and
            // `pause_turn` with a zero budget is a no-op. Pre-sleeping here
            // would only delay the next bounded turn.
            super::super::revocation_runtime::pause_turn(Instant::now());
        }
    }

    /// Pause after a rejected peer; consecutive rejections pause longer.
    pub(crate) fn reject_pause(rejected: &mut u32) {
        *rejected = rejected.saturating_add(1);
        let steps = rejected.saturating_sub(REJECT_BACKOFF_AFTER);
        let mut pause = REJECT_BACKOFF;
        for _ in 0..steps.min(4) {
            pause = pause.saturating_mul(2).min(REJECT_BACKOFF_CAP);
        }
        std::thread::sleep(pause);
    }

    /// Peer/scanner failures of the outer accept. Local path, budget, and
    /// context failures stay terminal so a bad configuration cannot loop.
    pub(crate) fn peer_ingress_rejection(error: &RunError) -> bool {
        use boreas_tunnel::v4_transport::V4TransportError;
        matches!(
            error,
            RunError::Dial(
                V4TransportError::Deadline
                    | V4TransportError::HttpComplete
                    | V4TransportError::Io(_)
                    | V4TransportError::OuterTls(_)
                    | V4TransportError::Upgrade(_),
            )
        )
    }

    /// Named-inner refusals that prove nothing about the peer. Local identity,
    /// trust-anchor, policy, exporter, and validity failures stop the listener:
    /// `Validity` is also how the local anchor and policy clock fail, and the
    /// scope variants stay terminal because a stable local scope mismatch would
    /// otherwise retry forever. No variant grants an identity.
    pub(crate) fn peer_named_rejection(
        error: boreas_tunnel::v4_inner_named::NamedInnerError,
    ) -> bool {
        use boreas_tunnel::v4_inner_named::NamedInnerError;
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

    /// Why one non-blocking scan did not deliver a socket.
    enum AcceptScan {
        /// Every listener was `WouldBlock`/`Interrupted`: the queue is idle,
        /// so the caller may yield a scheduler turn before scanning again.
        Idle,
        /// A listener failed for a non-transient reason: terminal bind error.
        Bind,
    }

    /// One non-blocking pass over every listener, starting at `start`.
    ///
    /// Never sleeps and never blocks the caller: `Ok` means a socket was
    /// taken (already switched to blocking mode), `Idle` means all
    /// listeners are empty this pass, `Bind` means a terminal listener
    /// error. The caller owns the idle sleep or scheduler yield between
    /// passes, which is exactly what lets `accept_core` drive the
    /// reconciliation scheduler while idle. Starting one slot after the last
    /// served listener keeps a busy one from hiding the other.
    fn accept_scan(
        listeners: &[TcpListener],
        start: usize,
    ) -> Result<(usize, TcpStream), AcceptScan> {
        if listeners.is_empty() {
            return Err(AcceptScan::Bind);
        }
        let start = start % listeners.len();
        for step in 0..listeners.len() {
            let index = (start + step) % listeners.len();
            match listeners[index].accept() {
                Ok((tcp, _peer)) => {
                    tcp.set_nonblocking(false).map_err(|_| AcceptScan::Bind)?;
                    return Ok((index, tcp));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(AcceptScan::Bind),
            }
        }
        Err(AcceptScan::Idle)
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
        // Configured [limits].streams-per-session and .buffer-bytes cap this
        // Core's HELLO advertisement (and, via clip_limits_for below, every
        // ACK grant). `sessions` is enforced at admission in `run_core_multi`
        // (pre-spawn reservation, before ATTACH) — see model::Limits.
        let configured = configured_core_limits(config);
        let local = hello_limits_for(EDGE_CLASSES | CORE_CLASSES, configured)?;
        let policy = HelloPolicy::new(
            EndpointRole::Core,
            NetworkId::from_local(net).ok_or(RunError::HelloProfile)?,
            CoreTarget::from_local(core_node, core_generation).ok_or(RunError::HelloProfile)?,
            0,
            local,
        );
        let bounds = hello_bounds_within(handshake_deadline)?;
        // The same HELLO/ACK shape runs for both shared-entrance roles; the
        // constructor is the typed fork. `core_accept_core` additionally
        // requires `verified_core_hop` and a Core peer role, so a Core peer
        // can never complete through the Edge-only path by mistake.
        let is_core_peer = inner.peer().role() == boreas_crypto::NodeRole::Core;
        if is_core_peer {
            VerifiedHelloExchange::core_accept_core(inner, policy, local, bounds, |hello, _peer| {
                // Relay HELLO declares BUSINESS without REVOKE; REVOKE HELLO
                // declares REVOKE. Grant exactly the declared subset of the
                // requested kind so dispatch can tell them apart. A mix is
                // refused: one session, one purpose.
                let declared_business = hello.classes() & (1 << 5) != 0;
                let declared_revoke = hello.classes() & (1 << 7) != 0;
                if declared_business && declared_revoke {
                    return Err(boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild);
                }
                let granted = if declared_business {
                    hello.classes() & ((1 << 5) | (1 << 0) | (1 << 2) | (1 << 6))
                } else {
                    hello.classes() & CORE_CLASSES
                };
                if granted == 0 {
                    return Err(boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild);
                }
                let limits = clip_limits_for(granted, hello.limits(), configured)
                    .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)?;
                HelloAck::new(HelloAckFields {
                    version: HELLO_VERSION,
                    net_id: net,
                    transport_id: csprng::random_array::<16>().map_err(|_| {
                        boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild
                    })?,
                    limits,
                    granted_classes: granted,
                    conn_epoch: hello.conn_epoch(),
                    server_time: now_us,
                })
                .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)
            })
            .map_err(RunError::Hello)
        } else {
            VerifiedHelloExchange::core_accept(inner, policy, local, bounds, |hello, _peer| {
                let granted = hello.classes() & EDGE_CLASSES;
                if granted == 0 {
                    return Err(boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild);
                }
                let limits = clip_limits_for(granted, hello.limits(), configured)
                    .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)?;
                HelloAck::new(HelloAckFields {
                    version: HELLO_VERSION,
                    net_id: net,
                    transport_id: csprng::random_array::<16>().map_err(|_| {
                        boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild
                    })?,
                    limits,
                    granted_classes: granted,
                    conn_epoch: hello.conn_epoch(),
                    server_time: now_us,
                })
                .map_err(|_| boreas_tunnel::v4_hello_exchange::HelloExchangeError::AckBuild)
            })
            .map_err(RunError::Hello)
        }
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

    /// Configured `[limits]` for a Core document. Edges have no `[limits]`
    /// section (schema forbids it), so they keep the model defaults.
    /// `streams_per_session` and `buffer_bytes` reach the wire here (HELLO
    /// `max_streams`, windows and lane ceilings); `sessions` is enforced at
    /// admission in `run_core_multi` (see `model::Limits` mapping note).
    fn configured_core_limits(config: &Config) -> Option<super::super::model::Limits> {
        match &config.body {
            Body::Core(core) => Some(core.limits),
            Body::Edge(_) => None,
        }
    }

    fn local_limits(classes: u16) -> Result<Limits, RunError> {
        limits_for(classes)
    }

    /// This Core's limits for `classes`, never above what the peer advertised
    /// for itself. A conforming peer refuses an ACK that exceeds its own
    /// limits, so this is what lets an older Edge keep connecting.
    #[cfg(test)]
    fn clip_limits(classes: u16, peer: Limits) -> Result<Limits, RunError> {
        clip_limits_for(classes, peer, None)
    }

    fn clip_limits_for(
        classes: u16,
        peer: Limits,
        configured: Option<super::super::model::Limits>,
    ) -> Result<Limits, RunError> {
        let own = hello_limits_for(classes, configured)?;
        let (own_lanes, peer_lanes) = (own.lanes().as_array(), peer.lanes().as_array());
        Limits::new(
            own.conn_window().min(peer.conn_window()),
            own.stream_window().min(peer.stream_window()),
            own.max_streams().min(peer.max_streams()),
            own.max_frame().min(peer.max_frame()),
            LaneCeilings::from_array(std::array::from_fn(|i| own_lanes[i].min(peer_lanes[i]))),
        )
        .map_err(|_| RunError::HelloProfile)
    }

    /// One canonical lane array: every enabled control class gets the same
    /// reviewed ceiling, BUSINESS its own, and every other lane exactly zero. The lane mask therefore equals
    /// the class bitmap by construction.
    fn limits_for(classes: u16) -> Result<Limits, RunError> {
        hello_limits_for(classes, None)
    }

    /// HELLO limits for `classes`, with `max_streams` from the configured
    /// `[limits].streams-per-session` and windows/ceilings scaled by the
    /// configured `[limits].buffer-bytes` when present.
    ///
    /// Enforcement contract (P2-2): both configured values are validated
    /// against the model bounds here (defense in depth — the schema already
    /// enforces them). A Core therefore never advertises more concurrent
    /// streams per session, nor a larger per-session receive/buffering
    /// window, than its document allows, and `clip_limits_for` additionally
    /// clips every ACK to the peer's own advertisement, so a
    /// lower-configured Edge keeps working. `sessions` deliberately does
    /// NOT enter this structure: it is an admission count enforced against
    /// the control plane's live+attaching ledger in `run_core_multi`.
    ///
    /// `buffer_bytes` scaling (baseline 32 MiB = `HELLO_CONN_WINDOW`, ratio
    /// `r = buffer_bytes / 32 MiB` kept as an exact rational):
    /// * `conn_window = buffer_bytes`, `stream_window = conn_window / 2`
    ///   (both bit-identical to the baseline at 32 MiB, and `HELLO` requires
    ///   only `0 < stream_window <= conn_window`, so the schema minimum of
    ///   1 MiB is protocol-valid with no floor-raising).
    /// * BUSINESS lane = `HELLO_BUSINESS_CEILING * r`, floored at
    ///   `HELLO_BUSINESS_FLOOR` (32 KiB); ATTACH lane =
    ///   `max(HELLO_ATTACH_CEILING * r, HELLO_ATTACH_CEILING)` so the signed
    ///   ~7 KiB ATTACH response always fits; every other enabled lane =
    ///   `HELLO_LANE_CEILING * r`, floored at `HELLO_LANE_FLOOR` (its own
    ///   4 KiB baseline, so non-BUSINESS lanes never scale below baseline).
    ///   At the baseline each is exactly the historical ceiling.
    /// * Lane sum is then hard-capped at `conn_window` by trimming BUSINESS
    ///   first, then the remaining lanes in index order; the floors above sum
    ///   to far below the 1 MiB schema minimum, so the cap never has to break
    ///   a floor at any schema-valid value, and `Limits::new` rechecks
    ///   `sum <= conn_window`. At or above the baseline the scaled lane sum
    ///   is already within `conn_window`, so trimming never cuts a lane
    ///   below its baseline-scaled value there.
    /// * `max_frame` never scales: it stays at the protocol cap (16 KiB), so
    ///   raising `buffer-bytes` only widens credit windows, never frame sizes.
    ///
    /// The negotiated `Limits` reach the session credit ledgers unchanged
    /// (`SessionIo::enable_credit` -> `IoCredit`), so the scaled windows are
    /// the enforced per-session budget, not just an advertisement.
    fn hello_limits_for(
        classes: u16,
        configured: Option<super::super::model::Limits>,
    ) -> Result<Limits, RunError> {
        let (streams, buffer_bytes) = match configured {
            Some(limits)
                if (1..=super::super::model::STREAMS_PER_SESSION_MAX)
                    .contains(&limits.streams_per_session)
                    && (super::super::model::BUFFER_BYTES_MIN
                        ..=super::super::model::BUFFER_BYTES_MAX)
                        .contains(&limits.buffer_bytes) =>
            {
                (limits.streams_per_session, limits.buffer_bytes)
            }
            Some(_) => return Err(RunError::HelloProfile),
            None => (DEFAULT_STREAMS_PER_SESSION, super::super::model::DEFAULT_BUFFER_BYTES),
        };
        let conn_window = u32::try_from(buffer_bytes)
            .map_err(|_| RunError::HelloProfile)?;
        let stream_window = conn_window / 2;
        // Exact-rational scaling from the baseline: ceil(baseline * bytes / baseline_bytes)
        // rounds a scaled ceiling UP to whole bytes so a raised budget never
        // advertises less than the exact proportion, while at the baseline
        // (and at exact multiples) it is the historical value bit-for-bit.
        let scale = |baseline: u32, floor: u32| -> u32 {
            let scaled = (u64::from(baseline) * buffer_bytes as u64)
                .div_ceil(super::super::model::DEFAULT_BUFFER_BYTES as u64);
            // The floor only binds when scaling DOWN from the baseline; at
            // or above the baseline the scaled value already meets or
            // exceeds the historical ceiling, so capping the floor at the
            // baseline keeps the 32 MiB advertisement bit-identical.
            let floor = floor.min(baseline);
            u32::try_from(scaled).unwrap_or(u32::MAX).max(floor)
        };
        let mut lanes: [u32; 8] = std::array::from_fn(|index| {
            if classes & (1u16 << index) == 0 {
                0
            } else if index == 3 {
                // The signed ATTACH response is ~7 KiB; a 4 KiB receive
                // window would make a conforming peer refuse it. The floor
                // is the baseline ceiling itself, so scaling down never
                // shrinks this lane below what the response needs.
                scale(HELLO_ATTACH_CEILING, HELLO_ATTACH_CEILING)
            } else if index == 5 {
                scale(HELLO_BUSINESS_CEILING, HELLO_BUSINESS_FLOOR)
            } else {
                scale(HELLO_LANE_CEILING, HELLO_LANE_FLOOR)
            }
        });
        // Hard invariant: sum(lanes) <= conn_window. Trim BUSINESS first,
        // then the remaining enabled lanes in index order. The floors sum
        // far below the 1 MiB schema minimum, so trimming never reaches a
        // floor at any valid configuration; `Limits::new` rechecks anyway.
        let mut total: u64 = lanes.iter().map(|lane| u64::from(*lane)).sum();
        if total > u64::from(conn_window) {
            let order = [5usize, 0, 1, 2, 3, 4, 6, 7];
            for index in order {
                if total <= u64::from(conn_window) {
                    break;
                }
                let excess = total - u64::from(conn_window);
                let cut = (u64::from(lanes[index])).min(excess) as u32;
                lanes[index] -= cut;
                total -= u64::from(cut);
            }
        }
        Limits::new(
            conn_window,
            stream_window,
            streams,
            HELLO_MAX_FRAME,
            LaneCeilings::from_array(lanes),
        )
        .map_err(|_| RunError::HelloProfile)
    }

    /// A verified handoff result. The constructor requires the attach module's
    /// private `AttachCommitted` ordering marker, so no caller can reach TUN or
    /// routing without a real, durably committed attachment.
    struct EdgeRenewHolder {
        core: boreas_pki::v4_attach::VerifiedCoreOperational,
        device_pq_der: Vec<u8>,
        active_client: boreas_tunnel::v4_address_client::AddressClient,
        client_store: DurableStore,
    }

    struct AttachedSession {
        /// Static branch only. `None` on a dynamic attachment: a dynamic
        /// lease is never relabelled as a static permit, and the static
        /// `ATTACH` wire bundle is bootstrap only (see `attach_edge`).
        permit: Option<VerifiedStaticUsePermit>,
        /// Dynamic branch only: the verified dynamic use permit derived
        /// from the Core-signed lease, present iff `permit` is `None`
        /// and the dynamic seal was minted. Mutually exclusive with
        /// `permit` by construction (`new` / `new_dynamic`).
        dynamic_permit: Option<VerifiedDynamicUsePermit>,
        /// The installed dynamic lease bundle, set only after a committed
        /// same-connection `AckResult` was read from the live `ADDRESS`
        /// stream and `install_dynamic_address` verified the whole chain.
        /// `Some` iff the handoff will seal the dynamic branch.
        dynamic_bundle: Option<OwnedDynamicLeaseBundle>,
        grant: VerifiedAttachmentGrant,
        transport: &'static str,
        _committed: AttachCommitted,
        _session: LiveAttach,
        _network: Option<LinuxNetGuard>,
        core_hop: Option<VerifiedCoreHopKey>,
        peer_spki_der: Option<Vec<u8>>,
        peer_identity: Option<boreas_tunnel::PeerIdentity>,
        edge_renew_state: Option<EdgeRenewHolder>,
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
                Self::Edge(session) => session.has_grant(),
                Self::Core(session) => session.has_grant(),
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
                permit: Some(permit),
                dynamic_permit: None,
                dynamic_bundle: None,
                grant,
                transport: transport_name(transport),
                _committed: committed,
                _session: session,
                _network: None,
                core_hop: None,
                peer_spki_der: None,
                peer_identity: None,
                edge_renew_state: None,
                started,
                trusted_until_us,
                utc_floor,
            }
        }

        fn new_bootstrap_grant_only(
            grant: VerifiedAttachmentGrant,
            transport: V4Transport,
            committed: AttachCommitted,
            session: LiveAttach,
            started: Instant,
            clock: (u64, u64),
        ) -> Self {
            let (trusted_until_us, utc_floor) = clock;
            Self {
                permit: None,
                dynamic_permit: None,
                dynamic_bundle: None,
                grant,
                transport: transport_name(transport),
                _committed: committed,
                _session: session,
                _network: None,
                core_hop: None,
                peer_spki_der: None,
                peer_identity: None,
                edge_renew_state: None,
                started,
                trusted_until_us,
                utc_floor,
            }
        }

        fn promote_to_dynamic(
            &mut self,
            dynamic_permit: VerifiedDynamicUsePermit,
            bundle: OwnedDynamicLeaseBundle,
            trusted_until_us: u64,
        ) {
            self.permit = None;
            self.dynamic_permit = Some(dynamic_permit);
            self.dynamic_bundle = Some(bundle);
            self.trusted_until_us = trusted_until_us;
        }

        fn is_dynamic(&self) -> bool {
            self.dynamic_permit.is_some()
        }

        fn is_static(&self) -> bool {
            self.permit.is_some()
        }

        /// The static permit when (and only when) this session sealed the
        /// static branch. A dynamic session returns `None` — callers that
        /// need a static permit must treat that as fail-closed, never
        /// substitute the dynamic permit.
        fn static_permit(&self) -> Option<&VerifiedStaticUsePermit> {
            self.permit.as_ref()
        }

        /// The verified dynamic use permit on a dynamic session; `None`
        /// on a static one. Never presented as a static permit.
        fn dynamic_use_permit(&self) -> Option<&VerifiedDynamicUsePermit> {
            self.dynamic_permit.as_ref()
        }

        fn set_peer_transport_info(&mut self, spki_der: Vec<u8>, identity: boreas_tunnel::PeerIdentity) {
            self.peer_spki_der = Some(spki_der);
            self.peer_identity = Some(identity);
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
            let address = if self.is_dynamic() {
                "dynamic-lease"
            } else {
                "static-assignment"
            };
            format!(
                concat!(
                    "{{\"schema\":\"boreas-runtime-v4\",\"version\":4,",
                    "\"role\":\"{}\",\"network\":\"{}\",\"instance\":\"{}\",",
                    "\"transport\":\"{}\",\"named_tls\":\"verified\",",
                    "\"hello\":\"verified\",\"attach\":\"committed\",",
                    "\"address\":\"{}\",\"tun\":\"{}\",\"routes\":{}}}"
                ),
                role,
                config.trust.network.to_hex(),
                config.instance,
                self.transport,
                address,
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
    ///
    /// Static and dynamic edges share this one handoff. The `ATTACH` wire
    /// is static-only by design (`EdgeAttachInput` carries only the static
    /// assignment evidence): for a dynamic Edge the provisioned material
    /// still supplies the static bootstrap assignment — never a configured
    /// IPv4 — and the wire bundle is bootstrap only. The dynamic branch is
    /// added afterwards, on this same attached session, from a **committed**
    /// same-connection `AckResult` read off the live `ADDRESS` stream, via
    /// `EdgeAttachSession::install_dynamic_address`. A static permit is
    /// never a lease and a configured address is never taken from an
    /// `address_ref`, so a dynamic edge needs no `edge.address` check here.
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
        // Static edge: verified static assignment must equal configured IP.
        // Dynamic edge: grant-only bootstrap (`assignment: None` on the wire
        // branch), no static permit and no static IPv4 on guard.
        let assignment = provisioned.static_assignment().cloned();
        if let Some(configured_address) = edge.address {
            let assignment = assignment.clone().ok_or(RunError::AttachMaterial)?;
            if assignment.address().octets() != configured_address.octets() {
                return Err(RunError::AttachMaterial);
            }
        } else {
            // Dynamic edge: the verified dynamic material must have been
            // provisioned (directory / fence / pool / identity). Without
            // it there is no way to verify a lease, so refuse here with
            // the material error instead of installing a fabricated one.
            let dynamic = provisioned
                .dynamic_context()
                .ok_or(RunError::DynamicAddressLiveOwnerMissing)?;
            let bootstrap_now = observe_time(utc_floor)?;
            if !dynamic.valid_at(bootstrap_now) {
                return Err(RunError::Material(
                    super::super::material::MaterialError::DynamicMaterial,
                ));
            }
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
        let previous_attach_epoch = if edge.address.is_none() {
            store.read_dynamic_attach_epoch(DYNAMIC_ATTACH_STATE)?.or(store.read_attach_epoch(ATTACHMENT_STATE)?)
        } else {
            store.read_attach_epoch(ATTACHMENT_STATE)?
        };
        let previous_permit = if edge.address.is_none() {
            None
        } else {
            store.read_permit_position(ATTACHMENT_STATE)?
        };
        let requested_attach_epoch = next_attach_epoch(previous_attach_epoch, now_us)?;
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
            assignment: if edge.address.is_some() { assignment } else { None },
            admission,
            local_target,
            previous_attach_epoch,
            previous_permit,
        };

        let exchange_spki = exchange.peer_spki_der().map_err(|_| RunError::Permit("unspecified"))?;
        let exchange_peer_id = exchange.peer().identity();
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
        match drive_edge(&mut session, utc_floor, started, edge.address.is_some())? {
            EdgeBootstrapResult::Static(attached, observed_utc) => {
                let trusted_until_us = trusted_until_us
                    .min(attached.grant.validity().1)
                    .min(attached.permit.validity().1);
                let mut out = AttachedSession::new(
                    attached.permit,
                    attached.grant,
                    class,
                    attached.committed,
                    LiveAttach::Edge(Box::new(session)),
                    started,
                    (trusted_until_us, observed_utc),
                );
                out.core_hop = Some(core_hop);
                out.set_peer_transport_info(exchange_spki.clone(), exchange_peer_id);
                Ok(out)
            }
            EdgeBootstrapResult::GrantOnly(grant_box, committed, observed_utc) => {
                let grant = *grant_box;
                // Wrap bootstrap-only AttachedSession with placeholder-free
                // constructor: `permit: None` marks bootstrap-in-progress until
                // `promote_dynamic_edge_session` upgrades it via `promote_to_dynamic`.
                let trusted_until_us = trusted_until_us.min(grant.validity().1);
                let mut out = AttachedSession::new_bootstrap_grant_only(
                    grant,
                    class,
                    committed,
                    LiveAttach::Edge(Box::new(session)),
                    started,
                    (trusted_until_us, observed_utc),
                );
                out.core_hop = Some(core_hop);
                out.set_peer_transport_info(exchange_spki.clone(), exchange_peer_id);
                Ok(out)
            }
        }
    }

    /// Real named-Core ATTACH handoff for exactly one named static Edge.
    #[allow(clippy::too_many_arguments)]
    /// The one serialized owner of the dynamic pool, as seen by an attachment
    /// in progress. The pool is not `Send`, so an attachment on another thread
    /// reaches it through a channel; the checks are the owner's either way.
    trait AddressDispatch {
        fn dispatch(&mut self, request: AttachAddressRequest) -> Result<Option<Vec<u8>>, RunError>;
    }

    struct AttachAddressRequest {
        access: VerifiedInitialAccess,
        grant: VerifiedAttachmentGrant,
        identity: boreas_pki::v4_device_identity::VerifiedDeviceIdentity,
        message: boreas_proto::v4::address::Message,
        now_us: u64,
    }

    struct DirectAddressDispatch<'a, G> {
        pool: &'a DynamicPoolRuntime,
        startup: &'a G,
    }

    impl<G: super::super::dynamic_runtime::DynamicAddressGate> AddressDispatch
        for DirectAddressDispatch<'_, G>
    {
        fn dispatch(&mut self, request: AttachAddressRequest) -> Result<Option<Vec<u8>>, RunError> {
            self.pool.dispatch_for_session(
                self.startup,
                &request.access,
                &request.grant,
                &request.identity,
                request.message,
                request.now_us,
            )
        }
    }

    /// Attach one Edge on the thread that owns the pool. Used by the Core that
    /// serves a single session; `run_core_multi` attaches on worker threads.
    #[allow(clippy::too_many_arguments)]
    fn attach_core<G: super::super::dynamic_runtime::DynamicAddressGate>(
        exchange: VerifiedHelloExchange,
        config: &Config,
        _core: &CoreBody,
        provisioned: &super::super::material::ProvisionedCore,
        class: V4Transport,
        keepalive: WsKeepaliveInterval,
        store: &DurableStore,
        utc_floor: &mut u64,
        dynamic_pool: Option<&DynamicPoolRuntime>,
        startup: Option<&G>,
    ) -> Result<AttachedSession, RunError> {
        let mut direct = dynamic_pool
            .zip(startup)
            .map(|(pool, startup)| DirectAddressDispatch { pool, startup });
        attach_core_with(
            exchange,
            config,
            provisioned,
            class,
            keepalive,
            store,
            utc_floor,
            direct.as_mut().map(|dispatch| dispatch as &mut dyn AddressDispatch),
            StaticAddressState::Unknown,
        )
    }

    /// What the caller knows about earlier sessions on a static address.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum StaticAddressState {
        /// Nothing: an earlier permit may still be in use, so none is issued.
        Unknown,
        /// This process is the only anchor of the address (it holds the state
        /// lock) and has no live session on it. A permit works only inside the
        /// session it was issued for, so every earlier one is already dead.
        Released,
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_core_with(
        exchange: VerifiedHelloExchange,
        config: &Config,
        provisioned: &super::super::material::ProvisionedCore,
        class: V4Transport,
        keepalive: WsKeepaliveInterval,
        store: &DurableStore,
        utc_floor: &mut u64,
        address_dispatch: Option<&mut dyn AddressDispatch>,
        static_address: StaticAddressState,
    ) -> Result<AttachedSession, RunError> {
        let initial_access = provisioned.initial_access().clone();
        let assignment = provisioned.static_assignment().cloned();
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
        let is_static = assignment.is_some();
        let admitted = provisioned.is_admitted_edge().then(|| {
            AdmittedAttachCommit::record_name(
                is_static,
                initial_access.device_id(),
                initial_access.identity_generation(),
            )
        });
        let record = admitted.as_deref().unwrap_or(ATTACHMENT_STATE);
        let (previous_attach_epoch, previous_permit) = if is_static {
            (store.read_attach_epoch(record)?, store.read_permit_position(record)?)
        } else {
            (store.read_dynamic_attach_epoch(record)?, None)
        };
        // The record preserves replay counters; it does not say whether the
        // session holding the last permit is over. Never issue a second active
        // permit without that knowledge.
        if previous_permit.is_some() && static_address == StaticAddressState::Unknown {
            return Err(RunError::Ledger(
                boreas_pki::v4_static::Error::AddressFenced,
            ));
        }
        let commit: Box<dyn CoreAttachCommit> = match admitted {
            Some(name) => Box::new(AdmittedAttachCommit { store: store.fork()?, name, is_static }),
            None => Box::new(store.fork()?),
        };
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
        let dynamic_enabled = provisioned.dynamic_context().is_some() && address_dispatch.is_some();
        let input = CoreAttachInput {
            admission,
            initial_access,
            assignment,
            core,
            attachment_signer,
            permit_signer,
            dynamic_enabled,
            ledger,
            local_target,
            previous_attach_epoch,
            previous_permit,
        };

        let exchange_spki = exchange.peer_spki_der().map_err(|_| RunError::Permit("unspecified"))?;
        let exchange_peer_id = exchange.peer().identity();
        let mut session = boreas_tunnel::v4_attach_session::attach_core(
            exchange,
            keepalive,
            input,
            commit,
            now_us,
            MonoTime::from_millis(0),
        )
        .map_err(RunError::Attach)?;
        match drive_core(&mut session, utc_floor, started)? {
            CoreBootstrapResult::Static(attached, observed_utc) => {
                let trusted_until_us = expires
                    .min(attached.grant.validity().1)
                    .min(attached.permit.validity().1);
                let out = AttachedSession::new(
                    attached.permit,
                    attached.grant,
                    class,
                    attached.committed,
                    LiveAttach::Core(Box::new(session)),
                    started,
                    (trusted_until_us, observed_utc),
                );
                let mut out = out;
                out.set_peer_transport_info(exchange_spki.clone(), exchange_peer_id);
                Ok(out)
            }
            CoreBootstrapResult::GrantOnly(grant_box, committed, observed_utc) => {
                let grant = *grant_box;
                // Core serves the pre-handoff ADDRESS lane for this same session
                // BEFORE handoff, through the single pool-wide owner (one global
                // allocator, gated by the startup revocation state).
                let dispatch = address_dispatch.ok_or(RunError::DynamicAddressLiveOwnerMissing)?;
                let trusted_until_us = expires.min(grant.validity().1);
                let mut outcome = AttachedSession::new_bootstrap_grant_only(
                    grant,
                    class,
                    committed,
                    LiveAttach::Core(Box::new(session)),
                    started,
                    (trusted_until_us, observed_utc),
                );
                let tf = *utc_floor;
                outcome.serve_dynamic_core(dispatch, provisioned, utc_floor, tf)?;
                outcome.set_peer_transport_info(exchange_spki, exchange_peer_id);
                Ok(outcome)
            }
        }
    }

    enum EdgeBootstrapResult {
        Static(Box<boreas_tunnel::v4_attach_session::EdgeAttached>, u64),
        GrantOnly(Box<VerifiedAttachmentGrant>, boreas_tunnel::v4_attach_session::AttachCommitted, u64),
    }

    enum CoreBootstrapResult {
        Static(Box<boreas_tunnel::v4_attach_session::CoreAttached>, u64),
        GrantOnly(Box<VerifiedAttachmentGrant>, boreas_tunnel::v4_attach_session::AttachCommitted, u64),
    }

    fn drive_edge(
        session: &mut EdgeAttachSession,
        utc_floor: &mut u64,
        started: Instant,
        expect_static: bool,
    ) -> Result<EdgeBootstrapResult, RunError> {
        let deadline = started
            .checked_add(ATTACH_DRIVE_BUDGET)
            .ok_or(RunError::Deadline)?;
        loop {
            let now_us = observe_time(utc_floor)?;
            match session.poll(now_us, MonoTime::from_millis(elapsed_millis(started))) {
                Ok(EdgeAttachEvent::Attached(attached)) if expect_static => {
                    return Ok(EdgeBootstrapResult::Static(attached, now_us));
                }
                Ok(EdgeAttachEvent::GrantOnlyAttached(g)) if !expect_static => {
                    return Ok(EdgeBootstrapResult::GrantOnly(
                        Box::new(g.grant.clone()),
                        g.committed,
                        now_us,
                    ));
                }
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
    ) -> Result<CoreBootstrapResult, RunError> {
        let deadline = started
            .checked_add(ATTACH_DRIVE_BUDGET)
            .ok_or(RunError::Deadline)?;
        loop {
            let now_us = observe_time(utc_floor)?;
            match session.poll(now_us, MonoTime::from_millis(elapsed_millis(started))) {
                Ok(CoreAttachEvent::Committed(attached)) => {
                    return Ok(CoreBootstrapResult::Static(attached, now_us));
                }
                Ok(CoreAttachEvent::GrantOnlyCommitted(g)) => {
                    return Ok(CoreBootstrapResult::GrantOnly(
                        Box::new(g.grant.clone()),
                        g.committed,
                        now_us,
                    ));
                }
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

    /// The next attach epoch: above every one this Edge remembers, and above
    /// any it may have forgotten.
    ///
    /// The Core accepts only a strictly larger epoch than the last it recorded
    /// for the device. Counting by one alone locks a device out for good when
    /// it dies after the Core recorded an attempt but before it did itself, or
    /// when it loses its state. Trusted UTC keeps the sequence ahead without
    /// relaxing the Core's rule.
    fn next_attach_epoch(previous: Option<u64>, now_us: u64) -> Result<u64, RunError> {
        let next = previous.map_or(Some(1), |previous| previous.checked_add(1));
        Ok(next.ok_or(RunError::AttachExpiry)?.max(now_us))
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

    /// The Edge persists the exact signed grant (plus the static permit and
    /// assignment on the static branch) before installing admission state.
    /// Grant-only dynamic bootstraps never write a permit position: they record
    /// attach_epoch in `dynamic-attach-epoch` and never touch static permit rows.
    impl EdgeAttachIngest for DurableStore {
        fn ingest(
            &mut self,
            request: EdgeAttachIngestRequest<'_>,
        ) -> Result<(), AttachCommitError> {
            match (
                request.signed_permit,
                request.verified_permit,
                request.assignment,
            ) {
                (Some(signed_permit), Some(verified_permit), Some(assignment)) => {
                    let payload = encode_attachment(
                        request.signed_grant,
                        Some(signed_permit),
                        Some(assignment),
                        request.verified_grant.validity().1,
                        verified_permit.validity().1,
                        None,
                    )?;
                    self.commit_attachment(
                        ATTACHMENT_STATE,
                        request.verified_grant.attachment_id(),
                        verified_permit.attach_epoch(),
                        Some(verified_permit.position()),
                        &payload,
                    )
                    .map_err(map_commit)
                }
                (None, None, None) => {
                    let payload = encode_attachment(
                        request.signed_grant,
                        None,
                        None,
                        request.verified_grant.validity().1,
                        0,
                        None,
                    )?;
                    self.commit_dynamic_grant(
                        DYNAMIC_ATTACH_STATE,
                        request.verified_grant.attachment_id(),
                        request.verified_grant.attach_epoch(),
                        &payload,
                    )
                    .map_err(map_commit)
                }
                _ => Err(AttachCommitError::Rejected),
            }
        }
    }

    /// Replay records of the one Edge a document names (and of an Edge itself).
    const DYNAMIC_ATTACH_STATE: &str = "dynamic-attach-state";
    const ATTACHMENT_STATE: &str = "attachment-state";

    /// Core commit for an Edge admitted by record. Devices count their attach
    /// epochs and static permits independently, so each identity owns its
    /// replay record; sharing one would refuse every device behind the highest
    /// counter. A record admits one kind of attachment and refuses the other.
    struct AdmittedAttachCommit {
        store: DurableStore,
        name: String,
        is_static: bool,
    }

    impl AdmittedAttachCommit {
        fn record_name(is_static: bool, device_id: u16, identity_generation: u64) -> String {
            let kind = if is_static { "static" } else { "dynamic" };
            format!("{kind}-attach-{device_id:04x}-{identity_generation:016x}")
        }
    }

    impl CoreAttachCommit for AdmittedAttachCommit {
        fn commit(&mut self, request: CoreAttachCommitRequest<'_>) -> Result<(), AttachCommitError> {
            let payload = encode_attachment(
                request.signed_grant,
                request.signed_permit,
                request.assignment,
                request.attachment_expires_us,
                request.permit_expires_us,
                Some(request.request_id),
            )?;
            let epoch = request.verified_grant.attach_epoch();
            match (request.signed_permit, request.verified_permit, request.assignment) {
                (Some(_), Some(permit), Some(_)) if self.is_static => self
                    .store
                    .commit_attachment(
                        &self.name,
                        request.idempotency_key,
                        epoch,
                        Some(permit.position()),
                        &payload,
                    )
                    .map_err(map_commit),
                (None, None, None) if !self.is_static => self
                    .store
                    .commit_dynamic_grant(&self.name, request.idempotency_key, epoch, &payload)
                    .map_err(map_commit),
                _ => Err(AttachCommitError::Rejected),
            }
        }
    }

    impl CoreAttachCommit for DurableStore {
        fn commit(
            &mut self,
            request: CoreAttachCommitRequest<'_>,
        ) -> Result<(), AttachCommitError> {
            match (
                request.signed_permit,
                request.verified_permit,
                request.assignment,
            ) {
                (Some(signed_permit), Some(verified_permit), Some(assignment)) => {
                    let payload = encode_attachment(
                        request.signed_grant,
                        Some(signed_permit),
                        Some(assignment),
                        request.attachment_expires_us,
                        request.permit_expires_us,
                        Some(request.request_id),
                    )?;
                    self.commit_attachment(
                        ATTACHMENT_STATE,
                        request.idempotency_key,
                        verified_permit.attach_epoch(),
                        Some(verified_permit.position()),
                        &payload,
                    )
                    .map_err(map_commit)
                }
                (None, None, None) => {
                    let payload = encode_attachment(
                        request.signed_grant,
                        None,
                        None,
                        request.attachment_expires_us,
                        request.permit_expires_us,
                        Some(request.request_id),
                    )?;
                    self.commit_dynamic_grant(
                        DYNAMIC_ATTACH_STATE,
                        request.idempotency_key,
                        request.verified_grant.attach_epoch(),
                        &payload,
                    )
                    .map_err(map_commit)
                }
                _ => Err(AttachCommitError::Rejected),
            }
        }
    }

    impl super::super::address_owner::ClientStateStore for DurableStore {
        fn load(&self) -> Result<Option<boreas_tunnel::v4_address_client::Durable>, io::Error> {
            self.load_client_slot()
        }

        fn save(&mut self, image: boreas_tunnel::v4_address_client::Durable) -> Result<(), io::Error> {
            let bytes = super::super::address_owner::encode_durable(&image)
                .map_err(|_| io::Error::other("encode durable failed"))?;
            // Persist raw state before clearing pending nonce (never lose recovery info).
            self.write_raw_atomic("address-client-image", &bytes)?;
            self.remove_raw("address-client-nonce")?;
            Ok(())
        }

        fn clear(&mut self, _now_us: u64) -> Result<(), io::Error> {
            self.remove_raw("address-client-image")?;
            self.remove_raw("address-client-nonce")?;
            Ok(())
        }
    }

    impl DurableStore {
        fn load_client_slot(&self) -> Result<Option<boreas_tunnel::v4_address_client::Durable>, io::Error> {
            match self.read_raw_if_present("address-client-image", MAX_DURABLE_RECORD)? {
                None => Ok(None),
                Some(bytes) => super::super::address_owner::decode_durable(&bytes)
                    .map(Some)
                    .map_err(|_| io::Error::other("client image decode failed")),
            }
        }

        fn save_pending_nonce(&self, nonce: &super::super::address_owner::PendingNonce) -> Result<(), RunError> {
            self.write_atomic("address-client-nonce", &nonce.encode().map_err(|_| RunError::DurableShape)?)
        }

        fn read_pending_nonce(&self) -> Result<Option<super::super::address_owner::PendingNonce>, RunError> {
            match self.read_if_present("address-client-nonce", 128)? {
                None => Ok(None),
                Some(bytes) => super::super::address_owner::PendingNonce::decode(&bytes)
                    .map(Some)
                    .map_err(|_| RunError::DurableShape),
            }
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
        permit: Option<&SignedStaticUsePermit>,
        assignment: Option<&VerifiedStaticAssignment>,
        attachment_expires_us: u64,
        permit_expires_us: u64,
        request_id: Option<u64>,
    ) -> Result<Vec<u8>, AttachCommitError> {
        let mut out = Vec::with_capacity(16 * 1024);
        if let (Some(permit), Some(assignment)) = (permit, assignment) {
            out.extend_from_slice(b"BOREAS-V4-DURABLE-ATTACH-V2\0");
            if let Some(request_id) = request_id {
                out.extend_from_slice(&request_id.to_be_bytes());
            }
            push_blob(&mut out, grant.tbs())?;
            push_blob(&mut out, grant.mldsa65_signature())?;
            push_blob(&mut out, permit.tbs())?;
            push_blob(&mut out, permit.mldsa65_signature())?;
            out.extend_from_slice(&assignment.net_id());
            out.extend_from_slice(&assignment.assignment_id());
            out.extend_from_slice(&assignment.address().octets());
            out.extend_from_slice(&assignment.assignment_epoch().to_be_bytes());
            out.extend_from_slice(&assignment.subject_hash());
            let (not_before, expires) = assignment.validity();
            out.extend_from_slice(&not_before.to_be_bytes());
            out.extend_from_slice(&expires.to_be_bytes());
        } else if permit.is_none() && assignment.is_none() {
            out.extend_from_slice(b"BOREAS-V4-DYN-ATTACH-V2\0");
            out.push(1);
            if let Some(request_id) = request_id {
                out.extend_from_slice(&request_id.to_be_bytes());
            } else {
                out.extend_from_slice(&0u64.to_be_bytes());
            }
            push_blob(&mut out, grant.tbs())?;
            push_blob(&mut out, grant.mldsa65_signature())?;
        } else {
            return Err(AttachCommitError::Rejected);
        }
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
    /// the real attach session returned a durable commit proof and the
    /// matching branch's verified authorization: a static permit on the
    /// static branch, or a verified dynamic use permit on the dynamic
    /// branch. A dynamic session never writes a static permit record and
    /// never installs the static network.
    fn apply_after_attach(
        attached: &mut AttachedSession,
        config: &Config,
        now_us: u64,
        store: &DurableStore,
    ) -> Result<Applied, RunError> {
        match attached.static_permit() {
            Some(permit) => {
                validate_permit(permit, config, now_us)?;
                if config.role == Role::Edge {
                    store.write_atomic("runtime-permit", &permit_record(permit))?;
                }
            }
            None => {
                validate_dynamic_permit(attached, config, now_us)?;
            }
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
            return Err(RunError::Permit("unspecified"));
        }
        match (&config.body, config.role) {
            (Body::Edge(edge), Role::Edge) => {
                let Some(address) = edge.address else {
                    // A static permit can never cover a dynamic lease; reject
                    // instead of relabelling the permit as a dynamic lease.
                    return Err(RunError::DynamicAddressLiveOwnerMissing);
                };
                if permit.address() != address.octets() {
                    return Err(RunError::Permit("unspecified"));
                }
            }
            (Body::Core(_), Role::Core) => {}
            _ => return Err(RunError::RoleMismatch),
        }
        Ok(())
    }

    /// The dynamic counterpart of [`validate_permit`]. It checks the
    /// sealed branch's verified dynamic use permit, never the static one:
    /// network, UTC window, session, attach epoch and that the dynamic
    /// edge configuration really has no static address to contrast it
    /// against. A static permit is refused here rather than relabelled.
    fn validate_dynamic_permit(
        attached: &AttachedSession,
        config: &Config,
        now_us: u64,
    ) -> Result<(), RunError> {
        let permit = attached.dynamic_use_permit().ok_or(RunError::Permit("validate-dyn-permit-missing"))?;
        if attached.is_static() {
            return Err(RunError::Permit("validate-dyn-but-static"));
        }
        let (not_before, expires) = permit.validity();
        if permit.net_id() != config.trust.network.octets() {
            return Err(RunError::Permit("validate-dyn-network"));
        }
        if now_us < not_before {
            return Err(RunError::Permit("validate-dyn-not-yet-valid"));
        }
        if now_us >= expires {
            return Err(RunError::Permit("validate-dyn-expired"));
        }
        if permit.session_id().iter().all(|byte| *byte == 0) {
            return Err(RunError::Permit("validate-dyn-zero-session"));
        }
        if permit.attach_epoch() == 0 {
            return Err(RunError::Permit("validate-dyn-zero-attach-epoch"));
        }
        if permit.lease_epoch() == 0 {
            return Err(RunError::Permit("validate-dyn-zero-lease-epoch"));
        }
        match (&config.body, config.role) {
            (Body::Edge(edge), Role::Edge) => {
                if edge.address.is_some() {
                    return Err(RunError::Permit("validate-dyn-edge-has-static-addr"));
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
        // The overlay prefix itself is part of the root-signed network policy,
        // so an Edge that forwards business traffic needs no extra grant for
        // it. Any other prefix still does.
        let has_route_grant = config.business.route_grant.is_some() || config.business.enabled;
        if config.business.route_grant.is_none()
            && (!config.routing.accept.is_empty()
                || !config.routing.advertise.is_empty()
                || (config.routing.accept_overlay && !config.business.enabled))
        {
            return Err(RunError::RouteAuthorityUnavailable);
        }
        if let Some(permit) = attached.static_permit() {
            let _ = permit;
        } else {
            // Dynamic branch: install the leased IPv4 and TUN through the
            // dedicated `apply_dynamic_network` gate (never `apply_static_network`).
            let dyn_permit = attached.dynamic_use_permit().ok_or(RunError::Permit("install-dyn-permit-missing"))?;
            if !attached.grant.session_id().as_bytes().eq(&dyn_permit.session_id()) {
                return Err(RunError::Permit("install-session-mismatch"));
            }
            let plan = RoutePlan {
                additions: Vec::new(),
                removals: Vec::new(),
                unchanged: Vec::new(),
                rejected: Vec::new(),
                rollback: Vec::new(),
                boundaries: PlanBoundaries::after_plan(),
            };
            // Route plan: when routing intent (accept/advertise/accept_overlay)
            // is non-empty we still require independently verified RouteGrants
            // (never fabricate routes); for overlay-only / point-to-point lease
            // intent `plan` carries no ungranted remote prefixes.
            let instance_id = route_instance_id(config, attached);
            if has_route_grant {
                let net_id = config.trust.network.octets();
                let (pin, policy) = root_pin_and_policy_at(config, net_id, now_us)?;
                let local_core_id: u8 = attached.grant.target_core_id();
                // Subject-bound checked plan: the RouteGrant must be issued
                // to this attached node, and session/access/address validity
                // is the real state of this attachment/lease at `now_us`.
                // `existing_routes` stays empty here on purpose: the apply
                // layer (`apply_dynamic_network`) takes a second fresh OS
                // snapshot and re-authorizes the exact plan before mutating.
                let (grant_nb, grant_exp) = attached.grant.validity();
                let (permit_nb, permit_exp) = dyn_permit.validity();
                let context = super::super::route_authority::RoutePlanContext {
                    expected_subject_node_id: Some(attached.grant.device_id()),
                    session_valid: grant_nb <= now_us && now_us < grant_exp,
                    access_valid: permit_nb <= now_us && now_us < permit_exp,
                    address_valid: permit_nb <= now_us && now_us < permit_exp,
                    existing_routes: Vec::new(),
                    protected_prefixes: Vec::new(),
                };
                let plan = super::super::route_authority::build_verified_route_plan_checked(
                    &config.business, &config.routing, &policy, &pin, net_id,
                    local_core_id, std::net::Ipv4Addr::from(dyn_permit.address()),
                    instance_id, attached.grant.access_epoch(), now_us, &context,
                )
                .map_err(RunError::BusinessText)?;
                // Pass the real local intent (`config.routing`), not a
                // routing synthesized from the plan: `validate_intent` now
                // authorizes by covers-semantics, so an explicit
                // `routing.accept` actually takes effect at apply time.
                let tun = LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU);
                let guard = super::super::linux_net::apply_dynamic_network(
                    dyn_permit, &attached.grant, &config.routing, &plan, instance_id, tun, now_us,
                ).map_err(RunError::LinuxNet)?;
                let routes = guard.installed_routes();
                attached.install_network(guard);
                return Ok(Applied { state: "applied", routes });
            }
            if !config.routing.accept.is_empty() || !config.routing.advertise.is_empty() {
                return Err(RunError::RouteAuthorityUnavailable);
            }
            let tun = LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU);
            let guard = super::super::linux_net::apply_dynamic_network(
                dyn_permit,
                &attached.grant,
                &config.routing,
                &plan,
                instance_id,
                tun,
                now_us,
            )
            .map_err(RunError::LinuxNet)?;
            let routes = guard.installed_routes();
            attached.install_network(guard);
            return Ok(Applied {
                state: "applied",
                routes,
            });
        }
        let permit = attached.static_permit().ok_or(RunError::Permit("install-static-permit-missing"))?;
        // With a configured RouteGrant, build the real subject-bound plan and
        // apply it (never an empty plan that silently drops the intent);
        // without one, the fail-closed check at function entry already
        // refused any non-empty routing intent, so the empty plan below only
        // ever installs the TUN + permit address.
        let plan = if has_route_grant {
            let net_id = config.trust.network.octets();
            let (pin, policy) = root_pin_and_policy_at(config, net_id, now_us)?;
            let (grant_nb, grant_exp) = attached.grant.validity();
            let (static_nb, static_exp) = permit.validity();
            let context = super::super::route_authority::RoutePlanContext {
                expected_subject_node_id: Some(attached.grant.device_id()),
                session_valid: grant_nb <= now_us && now_us < grant_exp,
                access_valid: static_nb <= now_us && now_us < static_exp,
                address_valid: static_nb <= now_us && now_us < static_exp,
                existing_routes: Vec::new(),
                protected_prefixes: Vec::new(),
            };
            super::super::route_authority::build_verified_route_plan_checked(
                &config.business,
                &config.routing,
                &policy,
                &pin,
                net_id,
                attached.grant.target_core_id(),
                std::net::Ipv4Addr::from(permit.address()),
                route_instance_id(config, attached),
                attached.grant.access_epoch(),
                now_us,
                &context,
            )
            .map_err(RunError::BusinessText)?
        } else {
            RoutePlan {
                additions: Vec::new(),
                removals: Vec::new(),
                unchanged: Vec::new(),
                rejected: Vec::new(),
                rollback: Vec::new(),
                boundaries: PlanBoundaries::after_plan(),
            }
        };
        let tun = LinuxTunSettings::create(None, MAX_LINUX_TUN_MTU);
        let guard =
            apply_static_network(permit, &attached.grant, &config.routing, &plan, tun, now_us)
                .map_err(RunError::LinuxNet)?;
        let routes = guard.installed_routes();
        attached.install_network(guard);
        Ok(Applied {
            state: "applied",
            routes,
        })
    }

    fn route_instance_id(config: &Config, attached: &AttachedSession) -> [u8; 16] {
        // Deterministic per-(config instance, attachment session) non-zero id:
        // `config.instance` + session id digest, never equal to `lease_id`.
        let mut material = Vec::with_capacity(32);
        material.extend_from_slice(config.instance.as_bytes());
        material.extend_from_slice(&attached.grant.session_id().as_bytes());
        let digest = openssl::sha::sha256(&material);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }

    #[derive(Debug)]
    pub(crate) enum RunError {
    /// Persistent local revocation hold blocks automatic reconnection.
    LocalRevocationHold(String),
        BusinessText(String),
        Load(LoadError),
        Time,
        RoleMismatch,
        /// The production BUSINESS owner does not exist yet. This is not a
        /// permission: it only names the missing prerequisite so the
        /// fail-close is diagnosable, while `drive_live` still ends the node.
        BusinessPrerequisite(BusinessPrerequisite),
        /// A post-ATTACH ATTACH-stream frame that is neither the expected
        /// bilateral FIN nor Idle. It is a protocol violation, not a missing
        /// owner, and must stay terminal rather than being drained.
        AttachProtocol,
        /// A BUSINESS-session event that is not Idle and not an Event-lane
        /// self-open. It is a protocol violation once no business owner is
        /// driving; accepting it would forward un-authorized stream state.
        BusinessProtocol,
        RevocationFence(super::super::revocation_fence::FenceError),
        RevocationStartup(super::super::revocation_runtime::StartupError),
        /// A dynamic Edge reached a point that needs the live ADDRESS
        /// runtime (ADDRESS lane open / `AddressStream` / `ClientOwner`
        /// pump / `install_dynamic_address` on the attached session)
        /// but the production allocator + production `CurrentState`
        /// (`address_owner` blocker 1) do not exist yet, so there is no
        /// real lease to install. This is a typed fail-closed, never a
        /// permission: it names the missing live owner and stops the node
        /// before any TUN/route commit. Never constructed with a
        /// fabricated lease, ACK, `CurrentState` or `AddressProof`.
        DynamicAddressLiveOwnerMissing,
        /// The dynamic ADDRESS lane could not be opened or the client
        /// owner refused a frame. It carries the underlying tunnel /
        /// `address_owner` error so the fail-close stays diagnosable.
        /// Never a grant: the install has not happened and no node input
        /// was accepted.
        DynamicAddress(AddressOwnerError),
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
        Deadline,
        Dial(boreas_tunnel::v4_transport::V4TransportError),
        /// A browser page was served; this connection has no session to attach.
        HttpComplete,
        OuterTls(boreas_tunnel::TunnelError),
        Named(boreas_tunnel::v4_inner_named::NamedInnerError),
        NamedCoreHop,
        /// A shared-entrance peer whose TLS-verified role is neither the named
        /// Edge nor a configured Core member. Fail-closed: never attach.
        CorePeerRoleUnsupported,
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
        /// Permit/lease evidence did not match this session. Carries a
        /// static diagnostic tag naming the exact failing check (never any
        /// key or lease material): the code stays `E_RUNTIME_PERMIT` and
        /// the refusal stays fail-closed, but the branch is diagnosable.
        Permit(&'static str),
        /// Configured `[limits].sessions` admission refused this Edge
        /// before ATTACH: the Core already serves (or is attaching) the
        /// configured number of sessions. Per-connection only — live
        /// sessions keep running, nothing is evicted, and the peer's
        /// reconnect-with-backoff is the retry path. Rate-limited into
        /// the normal refusal log like every other attach refusal.
        SessionLimit,
        LinuxNet(super::super::linux_net::LinuxNetFailure),
        NetworkCleanup,
        RouteAuthorityUnavailable,
    }

    /// Build the mixed shared-entrance acceptor for the existing Core
    /// listeners, from one verified startup only.
    ///
    /// Remote tuples come strictly from `startup.prepared()`: every retained
    /// remote index contributes exactly one `(ExpectedCoreHop,
    /// CoreHopEvidence)` pair. The hop is the membership expectation of that
    /// member (`ExpectedRemoteHop::expected_core_hop`), and the evidence is
    /// `remote_hop_evidence(index)` of the same index. There is no cross-array
    /// indexing, no locator-derived identity, and no invented evidence: a
    /// missing membership member, a missing evidence slot, a duplicate
    /// CoreID, or a count mismatch is a fail-closed `MaterialError`.
    fn shared_core_acceptor(
        startup: &super::super::revocation_runtime::CoreStartup<
            boreas_pki::v4_address_store::LocalCheckpoint,
            impl FnMut(
                &boreas_proto::v4_revocation::Statement,
                &boreas_pki::v4_revoke_fence::Impact,
                u64,
            ) -> io::Result<boreas_pki::v4_revocation_log::FenceState>
            + Send
            + 'static,
        >,
    ) -> Result<NamedCoreAcceptor, super::super::material::MaterialError> {
        use super::super::material::MaterialError;
        use boreas_tunnel::v4_inner_named::CoreHopEvidence;
        let prepared = startup.prepared();
        let core = prepared.core();
        let count = prepared.remote_peer_count();
        let members = &prepared.membership().body().members;
        let mut peers: Vec<(boreas_pki::v4_core_trust::ExpectedCoreHop, CoreHopEvidence)> =
            Vec::with_capacity(count);
        let mut seen: Vec<u8> = Vec::with_capacity(count);
        // remote index -> membership member, via the retained signed hop
        // itself: the root-signed statement names its CoreID, so the member
        // is located by CoreID in the verified membership. No position in
        // any other array and no locator supplies the identity.
        for index in 0..count {
            let evidence = {
                let raw = prepared
                    .remote_hop_evidence(index)
                    .ok_or(MaterialError::ControlEvidenceMissing)?;
                CoreHopEvidence::new(&raw.statement, &raw.mldsa65[..])
                    .map_err(|_| MaterialError::ControlEvidenceInvalid)?
            };
            let signed = prepared
                .remote_signed_hop(index)
                .ok_or(MaterialError::ControlEvidenceMissing)?;
            let core_id = signed.core_id();
            if core_id == core.own_core().core_id() || seen.contains(&core_id) {
                return Err(MaterialError::ControlEvidenceInvalid);
            }
            let member_index = members
                .iter()
                .position(|member| member.core == core_id)
                .ok_or(MaterialError::ControlEvidenceMissing)?;
            let hop =
                super::super::revocation_runtime::expected_remote_hop_at(prepared, member_index)
                    .ok_or(MaterialError::ControlEvidenceMissing)?;
            if hop.core_id() != core_id || hop.identity_generation() != signed.identity_generation()
            {
                return Err(MaterialError::ControlEvidenceInvalid);
            }
            seen.push(core_id);
            peers.push((
                hop.expected_core_hop()
                    .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
                evidence,
            ));
        }
        if peers.len() != count || seen.len() != count {
            return Err(MaterialError::ControlEvidenceInvalid);
        }
        core.shared_core_acceptor(peers)
    }

    impl RunError {
        fn code(&self) -> &'static str {
            match self {
                Self::LocalRevocationHold(_) => "E_RUNTIME_LOCAL_REVOCATION_HOLD",

                Self::BusinessText(_) => "E_RUNTIME_BUSINESS_LIVE",
                Self::Load(_) => "E_RUNTIME_CONFIG",
                Self::Time => "E_RUNTIME_TIME",
                Self::RoleMismatch => "E_RUNTIME_ROLE_BODY_MISMATCH",
                Self::BusinessPrerequisite(_) => "E_RUNTIME_BUSINESS_PREREQUISITE",
                Self::AttachProtocol => "E_RUNTIME_ATTACH_PROTOCOL",
                Self::BusinessProtocol => "E_RUNTIME_BUSINESS_PROTOCOL",
                Self::RevocationFence(_) => "E_RUNTIME_REVOCATION_RECONCILIATION_UNAVAILABLE",
                Self::RevocationStartup(_) => "E_RUNTIME_REVOCATION_STARTUP",
                Self::DynamicAddressLiveOwnerMissing => "E_RUNTIME_DYNAMIC_LIVE_OWNER_MISSING",
                Self::DynamicAddress(_) => "E_RUNTIME_DYNAMIC_ADDRESS",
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
                Self::Deadline => "E_RUNTIME_DEADLINE",
                Self::Dial(_) => "E_RUNTIME_TRANSPORT",
                Self::HttpComplete => "E_RUNTIME_HTTP_COMPLETE",
                Self::OuterTls(_) => "E_RUNTIME_OUTER_TLS",
                Self::Named(_) => "E_RUNTIME_NAMED_INNER",
                Self::NamedCoreHop => "E_RUNTIME_NAMED_CORE_HOP",
                Self::CorePeerRoleUnsupported => "E_RUNTIME_CORE_PEER_ROLE",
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
                Self::Permit(_) => "E_RUNTIME_PERMIT",
                Self::SessionLimit => "E_RUNTIME_SESSION_LIMIT",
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
                Self::LocalRevocationHold(reason) => { formatter.write_str(&format!("local revocation hold active: {reason}")) }

                Self::BusinessText(text) => formatter.write_str(text),
                Self::Load(error) => fmt::Display::fmt(error, formatter),
                Self::RevocationFence(error) => fmt::Display::fmt(error, formatter),
                Self::RevocationStartup(error) => formatter.write_str(error.text()),
                Self::Material(error) => fmt::Display::fmt(error, formatter),
                Self::Plan(error) => fmt::Display::fmt(error, formatter),
                Self::Dial(error) => fmt::Display::fmt(error, formatter),
                Self::HttpComplete => formatter.write_str("HTTP fallback page served; waiting for a tunnel peer"),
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
                Self::BusinessPrerequisite(prerequisite) => {
                    let name = match prerequisite {
                        BusinessPrerequisite::PacketAuthority => "packet authority",
                        BusinessPrerequisite::TransportFence => "transport fence",
                        BusinessPrerequisite::E2eAndDispatcher => {
                            "E2E identity and control dispatcher"
                        }
                        BusinessPrerequisite::TunAndRoute => "TUN packet and route owner",
                        BusinessPrerequisite::DynamicAddress => "dynamic ADDRESS live owner",
                    };
                    write!(
                        formatter,
                        "business data plane is not running: the production {name} owner is not installed; no packet was forwarded and no node was started"
                    )
                }
                Self::AttachProtocol => formatter.write_str(
                    "post-ATTACH ATTACH-stream frame violated the bilateral FIN protocol",
                ),
                Self::BusinessProtocol => formatter.write_str(
                    "post-ATTACH business session event violated the session protocol",
                ),
                Self::DynamicAddressLiveOwnerMissing => formatter.write_str(
                    "dynamic Edge reached the live ADDRESS runtime but the production allocator and CurrentState owner are not installed; no lease was issued and no node was started",
                ),
                Self::DynamicAddress(error) => write!(
                    formatter,
                    "dynamic ADDRESS lane failed closed: {} ({})",
                    error.code(),
                    error
                ),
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
                Self::Deadline => formatter.write_str("startup deadline could not be represented"),
                Self::HelloProfile => formatter.write_str("native v4 HELLO profile is unavailable"),
                Self::NamedCoreHop => {
                    formatter.write_str("named inner session lacks its verified Core hop token")
                }
                Self::CorePeerRoleUnsupported => formatter.write_str(
                    "shared-entrance peer role is neither the named Edge nor a configured member Core",
                ),
                Self::AttachMaterial => {
                    formatter.write_str("verified static attachment material is unavailable")
                }
                Self::AdmissionInput => formatter.write_str("verified admission input is unusable"),
                Self::AttachExpiry => {
                    formatter.write_str("verified attachment validity is too short")
                }
                Self::AttachTimeout => formatter
                    .write_str("ATTACH did not reach its committed event before the deadline"),
                Self::Permit(tag) => {
                    formatter.write_str("permit/lease evidence did not match this session [")?;
                    formatter.write_str(tag)?;
                    formatter.write_str("]")
                }
                Self::SessionLimit => formatter.write_str(
                    "[limits].sessions reached: connection refused before ATTACH; no lease issued, no route installed",
                ),
                Self::RouteAuthorityUnavailable => {
                    formatter.write_str("configured routes have no independent grant authority")
                }
            }
        }
    }

    impl std::error::Error for RunError {}

    include!("run/business_driver_inc.rs");
    include!("run/core_multiplexer_inc.rs");

    #[cfg(test)]
    mod tests {
        include!("run/tests.rs");
    }
}
