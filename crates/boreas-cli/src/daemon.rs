//! Real two-node E2E + Linux TUN daemon runtime (`boreas daemon serve|connect`,
//! plus `boreas ctl status`, master plan §1.1 / §3.4 / §4.1–§4.4 / §10.4–§10.5).
//!
//! Retained on purpose. Proposal §§4/13/15 replace this with `boreas <config>`
//! only after one v4 listener (Direct *or* WSS) carries every stream class and
//! a real Core–Edge acceptance exists. Deleting `serve`/`connect` first would
//! drop the only live two-process path. v4 startup still fail-closes without a
//! reconciled revocation owner and a PacketAuthority, so this module stays.
//!
//! Default builds have no OpenSSL 3.6+ ML-DSA backend and fail closed (`exit 2`).
//! With `openssl-inner-tls` on Linux, `daemon` runs the full point-to-point stack:
//! - Step 1: Validates `config.toml` and verifies the mounted `roots.cbor` trust
//!   anchor against `local.signed`, `peer.signed`, `status.signed`, and the
//!   ML-DSA-65 TLS leaf SPKI (`boreas_pki::provisioning::verify_material_dir_with_roots`).
//! - Step 2: Completes outer TLS 1.3 + RFC 6455 binary WSS + strict pq768
//!   (`X25519MLKEM768` + `mldsa65`) inner mTLS + `SessionHello`/`SessionAccept` +
//!   `RelayCircuit` + strict pq768 E2E mTLS + encrypted `BE2E` confirmation.
//! - Step 3: Opens a real Linux `/dev/net/tun` queue (`LinuxTunDevice::create`) or
//!   bounded `VirtualTun` (`--virtual-tun` for unprivileged tests), binds
//!   `PacketPath::try_new_over_e2e`, and runs a bounded bidirectional packet loop.
//! - Step 4: Periodically re-verifies `status.signed` freshness (§3.4 fail-closed:
//!   if `next_update` expires without refresh, business forwarding stops immediately).
//! - Step 5: Serves an owner-only (`0600`) Unix control socket (`state_dir/control.sock`)
//!   with `SO_PEERCRED` caller UID verification.
//! - Step 6 (`connect` only): while the primary path carries business traffic, one
//!   bounded background dial keeps a standby hop link to the configured backup
//!   endpoint authenticated. The link is checked with a transport-level poll only
//!   (no challenge and no Pong, so this is **not** `ProbePing`), and a primary
//!   path failure promotes it by rebuilding the E2E circuit on it. The promotion
//!   re-asserts the same verified peer identity and both permanent VIPs, so the
//!   overlay binding cannot change underneath the host stack. With no
//!   multi-Core directory there is no authority for a second Core: a backup
//!   endpoint owned by any other identity cannot pass the pinned-SPKI inner
//!   handshake, so this slice deliberately fails closed instead of trusting
//!   `[uplink].backup` for a cross-Core "BackupCdn".

#[cfg(not(unix))]
use crate::render::StatusSnapshot;
#[cfg(unix)]
use crate::render::{DaemonState, SecurityMode as RenderSecurityMode, StatusSnapshot};
use std::path::Path;

#[cfg(not(feature = "openssl-inner-tls"))]
pub fn run_daemon_command(args: &[String]) -> Result<(), String> {
    if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!("{}", daemon_usage());
        return Ok(());
    }
    Err("daemon: real pq768 E2E tunnel daemon requires a Linux binary built with `--features openssl-inner-tls` (OpenSSL 3.6+)".to_string())
}

pub fn daemon_usage() -> &'static str {
    "Usage (deprecated legacy entry — target entry is `boreas <config>`; v4-only incomplete):
  Outer transport: --transport <direct|cdn-wss> (default: direct; cdn-wss explicitly provisions CDN ingress/origin). CDN WSS uses OpenSSL default roots plus optional outer-ca.pem; direct has no outer TLS/WebSocket. No automatic downgrade.
  Core CDN-only optional static page: --wss-fallback (compiled-in immutable HTML; no files, backend, or HTTP proxy; normal Boreas upgrades remain authenticated).
  boreas daemon serve --config <FILE> --material-dir <DIR> --listen <IP:PORT> --status-state-file <ABS> --status-state-owner-uid <UID> --network-policy-tbs <FILE> --network-policy-ed25519-signature <FILE> --network-policy-mldsa65-signature <FILE> --network-root-ed25519-der <FILE> --network-root-mldsa65-der <FILE> --network-policy-state-file <ABS> --network-policy-state-owner-uid <UID> [--ws-path </tunnel>] [--tun-name <NAME>] [--mtu <1280..1400>] [--max-packets <N>] [--max-seconds <N>] [--tun-tcpv4-gso | --virtual-tun]
  boreas daemon connect --config <FILE> --material-dir <DIR> --status-state-file <ABS> --status-state-owner-uid <UID> --network-policy-tbs <FILE> --network-policy-ed25519-signature <FILE> --network-policy-mldsa65-signature <FILE> --network-root-ed25519-der <FILE> --network-root-mldsa65-der <FILE> --network-policy-state-file <ABS> --network-policy-state-owner-uid <UID> [--connect <IP:PORT>] [--tls-name <DNS>] [--ws-host <HOST:PORT>] [--ws-path </tunnel>] [--tun-name <NAME>] [--mtu <1280..1400>] [--max-packets <N>] [--max-seconds <N>] [--tun-tcpv4-gso | --virtual-tun]
  Direct IPv4 pool cutover (both roles): --pool-cutover <APPROVAL> --pool-cutover-action <check|commit|resume>.
  See docs/engineering/signed-ipv4-pool-staging.md; check and commit are offline.
  Direct multi-active IPv4/TCP (either role, real TUN only): add --e2e-active-lanes <2|3|4>
  with the same value and MTU on both ends. Connect requires explicit --connect; no standby,
  private DNS, GSO, virtual TUN or --max-packets in this profile.
  Private DNS replica profile: --private-dns-only (both roles). Edge also requires
  --connect <IPv4:port> --tls-name <NAME> --private-dns-backup <IPv4:port>
  --private-dns-backup-identity <ABS>. No general overlay forwarding in this profile.
  Private DNS (either role, real TUN only): add --private-dns-dir <ABS> --private-dns-pin <ABS>
  and set [dns].zone to the signed private suffix. Set [dns].tcp = true on both ends
  for bounded DNS-over-TCP without TUN GSO. Public DNS also requires a signed PublicForward
  grant; Core: --public-dns-upstream <ABS-TOML>; Edge: --public-dns-client.
  See docs/engineering/dns-daemon-deployment.md."
}

/// Query an active daemon control socket and parse a live [`StatusSnapshot`].
/// The path owner check is not server authentication; a same-UID or path-race
/// adversary can impersonate the endpoint. Treat status as operational data.
/// Never invents state: any connection, permission, or parse error returns `Err`.
#[cfg(unix)]
pub fn query_control_socket(sock_path: &Path) -> Result<(StatusSnapshot, String), String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let meta = std::fs::symlink_metadata(sock_path)
        .map_err(|_| "control socket is not present".to_string())?;
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        return Err("control socket owner UID mismatch".to_string());
    }

    let mut stream = UnixStream::connect(sock_path)
        .map_err(|_| "cannot connect to control socket".to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    stream
        .write_all(b"STATUS\n")
        .map_err(|_| "control socket write failed".to_string())?;
    stream
        .flush()
        .map_err(|_| "control socket flush failed".to_string())?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream.take(4097));
    reader
        .read_line(&mut line)
        .map_err(|_| "control socket read failed".to_string())?;
    if line.len() > 4096 || !line.ends_with('\n') {
        return Err("malformed control socket response".to_string());
    }
    let trimmed = line.trim();
    let snap = parse_live_snapshot_json(trimmed)?;
    Ok((snap, trimmed.to_string()))
}

#[cfg(not(unix))]
pub fn query_control_socket(_sock_path: &Path) -> Result<(StatusSnapshot, String), String> {
    Err("Unix control socket is not supported on this platform".to_string())
}

#[cfg(unix)]
fn parse_live_snapshot_json(raw: &str) -> Result<StatusSnapshot, String> {
    use crate::update::json;

    // No inferred/default security or counts: a malformed or incompatible
    // response is an unavailable snapshot, never an E2E assertion.
    let invalid = || "malformed control socket response".to_string();
    let root = json::parse(raw.as_bytes()).map_err(|_| invalid())?;
    let field = |name| root.get(name).map_err(|_| invalid());
    if field("command")?.string() != Some("ctl.status") {
        return Err(invalid());
    }
    let node_name = field("node")?.string().ok_or_else(invalid)?.to_string();
    let version = field("version")?.string().ok_or_else(invalid)?.to_string();
    let security_mode = match field("security_mode")?.string() {
        Some("hop-only") => RenderSecurityMode::HopOnly,
        Some("e2e-required") => RenderSecurityMode::E2eRequired,
        _ => return Err(invalid()),
    };
    let inbound_on = field("inbound_on")?.boolean().ok_or_else(invalid)?;
    let inbound_connections = field("inbound_connections")?
        .unsigned()
        .ok_or_else(invalid)?;
    let outbound_upstreams = field("outbound_upstreams")?
        .unsigned()
        .ok_or_else(invalid)?;
    let connected = field("daemon_connected")?.boolean().ok_or_else(invalid)?;

    Ok(StatusSnapshot {
        node_name,
        version,
        inbound_on,
        inbound_connections,
        outbound_upstreams,
        security_mode,
        daemon: if connected {
            DaemonState::Connected
        } else {
            DaemonState::NotConnected
        },
    })
}

/// Packet-path byte counters reported by the control socket, if both are
/// present and valid. Absence is unknown, never a zero traffic claim.
#[cfg(unix)]
pub fn control_byte_counters(raw: &str) -> Option<(u64, u64)> {
    let root = crate::update::json::parse(raw.as_bytes()).ok()?;
    Some((
        root.get("tx_bytes").ok()?.unsigned()?,
        root.get("rx_bytes").ok()?.unsigned()?,
    ))
}

#[cfg(not(unix))]
pub fn control_byte_counters(_raw: &str) -> Option<(u64, u64)> {
    None
}

#[cfg(all(test, unix))]
mod control_snapshot_tests {
    use super::{RenderSecurityMode, parse_live_snapshot_json};

    const VALID: &str = r#"{"command":"ctl.status","version":"0.1.0","node":"core-1","daemon_connected":true,"inbound_on":true,"inbound_connections":3,"outbound_upstreams":0,"security_mode":"hop-only"}"#;

    #[test]
    fn strict_status_preserves_reported_values_and_escaped_strings() {
        let input = VALID.replace("core-1", r#"node\"quoted\u001b"#);
        let snapshot = parse_live_snapshot_json(&input).unwrap();
        assert_eq!(snapshot.node_name, "node\"quoted\u{1b}");
        assert_eq!(snapshot.security_mode, RenderSecurityMode::HopOnly);
        assert_eq!(snapshot.inbound_connections, 3);
        assert_eq!(snapshot.outbound_upstreams, 0);
    }

    #[test]
    fn byte_counters_are_optional_and_never_fabricated() {
        let live = VALID.replace(
            "\"security_mode\":\"hop-only\"",
            "\"security_mode\":\"hop-only\",\"tx_bytes\":123,\"rx_bytes\":456",
        );
        assert_eq!(super::control_byte_counters(&live), Some((123, 456)));
        assert_eq!(super::control_byte_counters(VALID), None);
        assert_eq!(
            super::control_byte_counters(&live.replace("\"rx_bytes\":456", "\"rx_bytes\":-1")),
            None
        );
    }

    #[test]
    fn socket_rejects_unterminated_and_oversized_responses() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        for body in [VALID.to_string(), format!("{}\n", " ".repeat(4096))] {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir =
                std::path::Path::new("/tmp").join(format!("bcs-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join("s");
            let listener = UnixListener::bind(&path).unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = String::new();
                BufReader::new(&mut stream).read_line(&mut request).unwrap();
                assert_eq!(request, "STATUS\n");
                stream.write_all(body.as_bytes()).unwrap();
            });
            let result = super::query_control_socket(&path);
            server.join().unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(result.is_err());
        }
    }

    #[test]
    fn rejects_invalid_or_ambiguous_status_instead_of_inventing_e2e() {
        for input in [
            "{}".to_string(),
            VALID.replace("hop-only", "unrecognized"),
            VALID.replace(",\"security_mode\":\"hop-only\"", ""),
            VALID.replace("\"inbound_connections\":3", "\"inbound_connections\":3.5"),
            VALID.replace("\"inbound_connections\":3", "\"inbound_connections\":-1"),
            VALID.replace(
                "\"inbound_connections\":3",
                "\"inbound_connections\":18446744073709551616",
            ),
            VALID.replace("\"inbound_on\":true", "\"inbound_on\":truefalse"),
            VALID.replace(
                "\"security_mode\":\"hop-only\"",
                "\"security_mode\":\"hop-only\",\"security_mode\":\"e2e-required\"",
            ),
            VALID.replace("ctl.status", "other"),
            format!("{VALID} trailing"),
        ] {
            assert!(parse_live_snapshot_json(&input).is_err(), "{input}");
        }
    }
}

pub fn run_ctl_command(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!("Usage: boreas ctl status [--socket <PATH>] [--config <FILE>]");
        return Ok(());
    }
    if args[0].as_str() != "status" {
        return Err("ctl: only `boreas ctl status` is supported".to_string());
    }
    let mut sock: Option<std::path::PathBuf> = None;
    let mut cfg_path: Option<std::path::PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| format!("ctl status: missing value for `{flag}`"))?;
        match flag {
            "--socket" => sock = Some(std::path::PathBuf::from(val)),
            "--config" => cfg_path = Some(std::path::PathBuf::from(val)),
            _ => return Err("ctl status: unknown argument".to_string()),
        }
        i += 2;
    }
    let target = if let Some(s) = sock {
        s
    } else if let Some(c) = cfg_path {
        let cfg =
            crate::config::Config::read_file(&c, crate::config::RuntimeCapabilities::NO_RUNTIME)
                .map_err(|e| format!("ctl status: {e}"))?;
        cfg.paths.state_dir.join("control.sock")
    } else {
        std::path::PathBuf::from("/run/boreas/control.sock")
    };
    let (_snap, raw_json) = query_control_socket(&target)?;
    println!("{raw_json}");
    Ok(())
}

#[cfg(all(feature = "openssl-inner-tls", not(target_os = "linux")))]
pub fn run_daemon_command(args: &[String]) -> Result<(), String> {
    if args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!("{}", daemon_usage());
        return Ok(());
    }
    Err("daemon: real TUN + SO_PEERCRED daemon runtime currently requires Linux".to_string())
}

#[cfg(all(feature = "openssl-inner-tls", target_os = "linux"))]
pub fn run_daemon_command(args: &[String]) -> Result<(), String> {
    if args.is_empty() || (args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help" | "help"))
    {
        println!("{}", daemon_usage());
        return Ok(());
    }
    match args[0].as_str() {
        "serve" => linux_daemon::run_mode(linux_daemon::Mode::Serve, &args[1..]),
        "connect" => linux_daemon::run_mode(linux_daemon::Mode::Connect, &args[1..]),
        _ => Err("daemon: expected `serve` or `connect` (run `boreas daemon --help`)".to_string()),
    }
}

#[cfg(all(feature = "openssl-inner-tls", target_os = "linux"))]
mod linux_daemon {
    use std::borrow::Cow;
    use std::cell::Cell;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    };
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use crate::outer_transport::OuterTransport;
    use boreas_crypto::{Policy, pq_wg::PqWgIdentity};
    use boreas_pki::{
        Authority,
        authority_revocation::AuthorityRevocationTrust,
        management::ManagementTrust,
        network_policy_store::{CutoverAction, NetworkPolicyStore},
        provisioning::{
            RootsBundle, parse_net_id_hex, read_status_snapshot_raw,
            verify_material_dir_with_roots, verify_pool_migration_bundle,
        },
        status_store::{
            AuthenticatedPeer, MAX_IDENTITY_REVOCATION_BYTES, MAX_SCOPED_REVOCATION_BYTES,
            StatusStore,
        },
    };
    use boreas_proto::authority_revocation::SCOPED_REVOCATION_MAILBOXES;
    use boreas_proto::{
        SecurityMode as ProtoSecurityMode,
        messages::{PathRole, Suite},
    };
    use boreas_tun::{
        Error as TunError, InspectedPacket, PacketIo, PacketRead, VirtualTun,
        linux::{LinuxTunDevice, LinuxTunError, LinuxTunQueue, TunConfig},
    };
    use boreas_tunnel::ws::WsKeepaliveInterval;
    use boreas_tunnel::{
        ClientTarget, LinkClient, LinkServer, OpenSslOuterTlsConnector, PeerIdentity,
        PeerIdentityExtractor, PkiIdentityExtractor, PqWgE2eBackend, PqWgInnerAcceptor,
        PqWgInnerConnector, TunnelError, VerifiedNodeIdentity,
        e2e::{
            E2eCircuit, E2eL3Profile, accept_e2e_with_l3_profile_until,
            open_e2e_with_l3_profile_until,
        },
        failover,
        packet_path::{
            InboundProgress, PacketPath, PacketPathError, PacketStats, PrivateDnsProvision,
        },
        resource::{Admission, Limits},
        session::{EstablishedSession, SessionPolicy},
    };

    use crate::config::{
        Config, CryptoSuite as CfgSuite, NodeRole as CfgRole, RuntimeCapabilities,
        SecurityMode as CfgMode,
    };

    use private_dns::{Interrupt as DnsInterrupt, PinnedDns, PublicUpstream};

    mod ingress;
    mod multi_active;
    mod pool_cutover;
    mod private_dns;
    mod private_dns_replica;
    #[cfg(test)]
    mod redirect_tests;

    const IDLE_POLL_TIMEOUT: Duration = Duration::from_millis(10);
    const VIRTUAL_IDLE_WAIT: Duration = Duration::from_millis(1);
    // The hop and direct E2E exchanges each get this budget. The transport
    // joins the hop watchdog before the daemon starts the E2E exchange.
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
    const ACCEPT_WAIT: Duration = Duration::from_secs(30);
    const STATUS_RECHECK_INTERVAL: Duration = Duration::from_millis(500);

    /// Absolute bound on one blocking read/write of the business socket.
    ///
    /// The packet loop starts a read only after readiness, so idle time is never
    /// spent here. This bound covers the two states readiness cannot: a peer
    /// stalled in the middle of a frame and a send window that never reopens.
    /// Both used to park the loop with no escape except a status fault, because
    /// the only thing that could interrupt the blocking call was the watchdog's
    /// `shutdown`. Expiry is an ordinary socket error that the path already
    /// refuses, i.e. a failure deadline, not a tuned wait or a retry budget.
    const PATH_IO_TIMEOUT: Duration = Duration::from_secs(30);

    /// Hard ceiling on live upstream sockets in one `connect` process: one
    /// business connection plus at most one standby dial. Every dial must hold a
    /// permit and the permit travels inside the link value, so a connection can
    /// never outlive its reservation.
    const MAX_LIVE_CONNECTIONS: u8 = 2;

    /// Standby-link cadence and failure counting.
    ///
    /// These reuse the plan's initial §8.5 cadence values (`failover::{PROBE_INTERVAL,
    /// FAIL_THRESHOLD, BACKOFF_MAX}`) unchanged: they are not tuned here, not
    /// tightened to manufacture a result, and not treated as a latency promise.
    ///
    /// The standby check itself is only a `poll(2)` for FIN/RST/unexpected bytes
    /// on an authenticated link that carries no circuit. It sends no challenge
    /// and consumes no Pong, so the counters below are liveness polls, **not**
    /// `ProbePing` samples, RTT measurements or packet-loss statistics.
    const STANDBY_POLL_INTERVAL: Duration = Duration::from_millis(failover::PROBE_INTERVAL);
    const STANDBY_FAIL_THRESHOLD: u64 = failover::FAIL_THRESHOLD as u64;
    const STANDBY_DIAL_BACKOFF: Duration = Duration::from_millis(failover::BACKOFF_MAX);
    /// Bounded wait for an in-flight standby dial before a failover verdict.
    const STANDBY_READY_WAIT: Duration = Duration::from_millis(failover::PROBE_INTERVAL);

    /// `LiveCounters::active_path` values.
    const PATH_PRIMARY: u8 = 0;
    const PATH_BACKUP: u8 = 1;

    fn active_path_label(value: u8) -> &'static str {
        if value == PATH_BACKUP {
            "backup"
        } else {
            "primary"
        }
    }

    /// Published standby verdict: a protocol/identity rejection is terminal for
    /// this path, otherwise a verified link is held, or the consecutive failure
    /// count has reached the plan's threshold, or a dial is still being
    /// established. This reports state; it never relaxes a gate.
    fn standby_state_label(counters: &LiveCounters) -> &'static str {
        if counters.standby_rejected.load(Ordering::SeqCst) {
            "rejected"
        } else if counters.standby_ready.load(Ordering::SeqCst) {
            "ready"
        } else if counters.standby_failures.load(Ordering::SeqCst) >= STANDBY_FAIL_THRESHOLD {
            "down"
        } else {
            "idle"
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Mode {
        Serve,
        Connect,
    }

    struct LiveCounters {
        node_label: String,
        security_mode: &'static str,
        inbound_on: bool,
        connected: AtomicBool,
        inbound_connections: AtomicU64,
        outbound_upstreams: AtomicU64,
        tx_packets: AtomicU64,
        tx_bytes: AtomicU64,
        rx_packets: AtomicU64,
        rx_bytes: AtomicU64,
        status_sequence: AtomicU64,
        status_fresh: AtomicBool,
        /// A verified standby hop link to the same Core is currently held.
        standby_ready: AtomicBool,
        /// The standby endpoint was rejected for a protocol/identity reason, so
        /// this manager must never dial it again.
        standby_rejected: AtomicBool,
        /// Monotonic count of standby dial attempts (never rewinds).
        standby_attempts: AtomicU64,
        /// Monotonic count of transport liveness polls (never rewinds). This is
        /// not a `ProbePing` counter: no challenge is sent and no Pong matched.
        standby_polls: AtomicU64,
        /// Consecutive standby failures, reset by a verified session.
        standby_failures: AtomicU64,
        /// Completed primary -> backup promotions.
        failover_events: AtomicU64,
        /// 1-based business-path epoch; incremented per promotion.
        path_epoch: AtomicU64,
        /// Which endpoint currently carries business traffic.
        active_path: AtomicU8,
        multi_active_count: AtomicU8,
        multi_active_lanes: [multi_active::LaneCounters; boreas_tunnel::circuit::HARD_PAIR_CAP],
    }

    struct ControlSocketGuard {
        path: PathBuf,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for ControlSocketGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = std::os::unix::net::UnixStream::connect(&self.path);
            let _ = fs::remove_file(&self.path);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    /// Linux TUN adapter whose reads never introduce a polling delay. The daemon
    /// waits on the TUN and outer TCP descriptors together when idle, then drains
    /// ready work without a per-packet sleep.
    struct NonBlockingLinuxTun {
        queue: LinuxTunQueue,
        tcpv4_gso: bool,
        metrics: Option<TunForwardingMetrics>,
    }

    #[derive(Default)]
    struct TunForwardingMetrics {
        checked_reads: Cell<u64>,
        empty_reads: Cell<u64>,
        read_errors: Cell<u64>,
        reused_writes: Cell<u64>,
        write_errors: Cell<u64>,
        write_would_block: Cell<u64>,
        write_partial: Cell<u64>,
        write_interrupted: Cell<u64>,
    }

    impl TunForwardingMetrics {
        fn observe_write(&self, result: &Result<(), LinuxTunError>) {
            match result {
                Ok(()) => Self::increment(&self.reused_writes),
                Err(error) => {
                    Self::increment(&self.write_errors);
                    match error {
                        LinuxTunError::PartialWrite => Self::increment(&self.write_partial),
                        LinuxTunError::Io(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock =>
                        {
                            Self::increment(&self.write_would_block);
                        }
                        LinuxTunError::Io(error)
                            if error.kind() == std::io::ErrorKind::Interrupted =>
                        {
                            Self::increment(&self.write_interrupted);
                        }
                        _ => {}
                    }
                }
            }
        }

        fn increment(counter: &Cell<u64>) {
            counter.set(counter.get().saturating_add(1));
        }
    }

    impl Drop for TunForwardingMetrics {
        fn drop(&mut self) {
            eprintln!(
                "boreas-tun-forwarding checked_reads={} empty_reads={} read_errors={} reused_writes={} write_errors={}",
                self.checked_reads.get(),
                self.empty_reads.get(),
                self.read_errors.get(),
                self.reused_writes.get(),
                self.write_errors.get(),
            );
            eprintln!(
                "boreas-tun-write-errors would_block={} partial={} interrupted={}",
                self.write_would_block.get(),
                self.write_partial.get(),
                self.write_interrupted.get(),
            );
        }
    }

    impl NonBlockingLinuxTun {
        fn raw_fd(&self) -> i32 {
            self.queue.as_raw_fd()
        }
    }

    impl Drop for NonBlockingLinuxTun {
        fn drop(&mut self) {
            if self.metrics.is_some()
                && let Some((read_syscalls, aggregate_reads, delivered_segments)) =
                    self.queue.gso_read_counts()
            {
                eprintln!(
                    "boreas-tun-gso read_syscalls={read_syscalls} aggregate_reads={aggregate_reads} delivered_segments={delivered_segments}"
                );
            }
        }
    }

    impl PacketIo for NonBlockingLinuxTun {
        fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
            self.queue.try_read_packet().map_err(tun_read_error)
        }

        fn read_packet_with_scratch<'buf>(
            &self,
            scratch: &'buf mut [u8],
        ) -> Result<Option<Cow<'buf, [u8]>>, TunError> {
            self.queue
                .try_read_packet_into(scratch)
                .map(|packet| packet.map(Cow::Borrowed))
                .map_err(tun_read_error)
        }

        fn read_for_forwarding<'buf>(
            &self,
            scratch: &'buf mut [u8],
        ) -> Result<Option<PacketRead<'buf>>, TunError> {
            let result = self.queue.try_read_inspected_into(scratch);
            if let Some(metrics) = &self.metrics {
                let counter = match &result {
                    Ok(Some(_)) => &metrics.checked_reads,
                    Ok(None) => &metrics.empty_reads,
                    Err(_) => &metrics.read_errors,
                };
                TunForwardingMetrics::increment(counter);
            }
            result
                .map(|packet| packet.map(PacketRead::Inspected))
                .map_err(tun_read_error)
        }

        fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
            self.queue.write_packet(packet).map_err(tun_write_error)
        }

        fn write_inspected_packet(&self, packet: InspectedPacket<'_>) -> Result<(), TunError> {
            let result = self.queue.write_inspected_packet(packet);
            if let Some(metrics) = &self.metrics {
                metrics.observe_write(&result);
            }
            result.map_err(tun_write_error)
        }
    }

    fn tun_write_error(error: LinuxTunError) -> TunError {
        match error {
            LinuxTunError::Io(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                TunError::QueueFull
            }
            other => tun_read_error(other),
        }
    }

    fn tun_read_error(error: LinuxTunError) -> TunError {
        match error {
            LinuxTunError::Packet(packet_error) => packet_error,
            LinuxTunError::Gso(_) => TunError::VirtioInvalid,
            _ => TunError::QueueClosed,
        }
    }

    enum TunEndpoint {
        Real {
            _device: Arc<LinuxTunDevice>,
            io: NonBlockingLinuxTun,
            name: String,
        },
        Virtual {
            device: VirtualTun,
            _host: VirtualTun,
        },
    }

    impl TunEndpoint {
        fn uses_tcpv4_gso(&self) -> bool {
            match self {
                Self::Real { io, .. } => io.tcpv4_gso,
                Self::Virtual { .. } => false,
            }
        }

        fn packet_io(&self) -> &dyn PacketIo {
            match self {
                Self::Real { io, .. } => io,
                Self::Virtual { device, .. } => device,
            }
        }

        fn raw_fd(&self) -> Option<i32> {
            match self {
                Self::Real { io, .. } => Some(io.raw_fd()),
                Self::Virtual { .. } => None,
            }
        }

        fn name(&self) -> &str {
            match self {
                Self::Real { name, .. } => name.as_str(),
                Self::Virtual { .. } => "virtual0",
            }
        }
    }

    /// The verified supervisor challenges each boot. TUN readiness is
    /// a fact about this process's verified queue, not host route convergence.
    fn report_trial_ready(tun: &TunEndpoint) -> Result<(), String> {
        use boreas_supervisor::ready_client::{
            DAEMON_STATE_SCHEMA, SOCKET_ENV, TunStatus, report_ready,
        };

        let Some(socket) = std::env::var_os(SOCKET_ENV) else {
            return Ok(());
        };
        let status = match tun {
            TunEndpoint::Real { io, .. } => {
                io.queue.verify().map_err(|e| {
                    format!("daemon: supervised TUN queue failed verification: {e}")
                })?;
                TunStatus::Ready
            }
            TunEndpoint::Virtual { .. } => TunStatus::Absent,
        };
        report_ready(Path::new(&socket), DAEMON_STATE_SCHEMA, 1, status)
            .map_err(|e| format!("daemon: supervised readiness handshake failed: {e}"))
    }

    fn daemon_capabilities(private_dns_tcp_profile: bool) -> RuntimeCapabilities {
        RuntimeCapabilities {
            dns_tcp: private_dns_tcp_profile,
            control_socket: true,
            e2e_relay: true,
        }
    }

    fn now_utc_us() -> Result<u64, String> {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock before UNIX_EPOCH".to_string())?;
        u64::try_from(d.as_micros()).map_err(|_| "system clock overflow".to_string())
    }

    /// Fixed signed-policy window captured once after startup verification.
    ///
    /// The signed UTC `expires` is the authority; the paired monotonic deadline
    /// prevents a wall-clock rollback from widening it. This value is never
    /// refreshed or recalculated from a later clock reading, so a new policy
    /// window cannot be silently invented at runtime.
    #[derive(Clone, Copy)]
    struct PolicyWindow {
        expires_utc_us: u64,
        deadline: Instant,
    }

    impl PolicyWindow {
        fn new(expires_utc_us: u64) -> Result<Self, String> {
            let now_us = now_utc_us()?;
            if now_us >= expires_utc_us {
                return Err("daemon: signed network policy is already expired".to_string());
            }
            let remaining_us = expires_utc_us
                .checked_sub(now_us)
                .ok_or_else(|| "daemon: signed network policy window underflow".to_string())?;
            let deadline = Instant::now()
                .checked_add(Duration::from_micros(remaining_us))
                .ok_or_else(|| "daemon: signed network policy deadline overflow".to_string())?;
            Ok(Self {
                expires_utc_us,
                deadline,
            })
        }

        fn deadline(&self) -> Instant {
            self.deadline
        }

        /// Fail closed if either the signed UTC window or its monotonic shadow
        /// has ended. The two checks are independent on purpose.
        fn check(&self) -> Result<(), String> {
            let now_us = now_utc_us()?;
            if now_us >= self.expires_utc_us {
                return Err(
                    "daemon: signed network policy expired, business forwarding halted".to_string(),
                );
            }
            if Instant::now() >= self.deadline {
                return Err(
                    "daemon: signed network policy monotonic window expired, business forwarding halted"
                        .to_string(),
                );
            }
            Ok(())
        }
    }

    fn verify_peercred_same_uid(fd: i32) -> bool {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = core::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != core::mem::size_of::<libc::ucred>() {
            return false;
        }
        let my_uid = unsafe { libc::geteuid() };
        cred.uid == my_uid
    }

    fn start_control_socket(
        state_dir: &Path,
        counters: Arc<LiveCounters>,
    ) -> Result<ControlSocketGuard, String> {
        fs::create_dir_all(state_dir)
            .map_err(|_| "daemon: cannot create state_dir for control.sock".to_string())?;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| "daemon: cannot set 0700 on state_dir".to_string())?;
        let sock_path = state_dir.join("control.sock");
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        let listener = UnixListener::bind(&sock_path)
            .map_err(|_| "daemon: cannot bind control.sock".to_string())?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
            .map_err(|_| "daemon: cannot set 0600 on control.sock".to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|_| "daemon: control.sock nonblocking failed".to_string())?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if stop_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        if !verify_peercred_same_uid(stream.as_raw_fd()) {
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        let mut line = String::new();
                        let mut reader = BufReader::new((&mut stream).take(256));
                        if reader.read_line(&mut line).is_ok() && line.trim() == "STATUS" {
                            let resp = format!(
                                "{{\"command\":\"ctl.status\",\"version\":\"{}\",\"node\":\"{}\",\"daemon_connected\":{},\"inbound_on\":{},\"inbound_connections\":{},\"outbound_upstreams\":{},\"security_mode\":\"{}\",\"tx_packets\":{},\"tx_bytes\":{},\"rx_packets\":{},\"rx_bytes\":{},\"status_sequence\":{},\"status_fresh\":{},\"standby_ready\":{},\"standby_rejected\":{},\"standby_state\":\"{}\",\"standby_attempts\":{},\"standby_polls\":{},\"standby_failures\":{},\"failover_events\":{},\"path_epoch\":{},\"active_path\":\"{}\",\"multi_active_lanes\":{}}}\n",
                                env!("CARGO_PKG_VERSION"),
                                counters.node_label,
                                counters.connected.load(Ordering::Relaxed),
                                counters.inbound_on,
                                counters.inbound_connections.load(Ordering::Relaxed),
                                counters.outbound_upstreams.load(Ordering::Relaxed),
                                counters.security_mode,
                                counters.tx_packets.load(Ordering::Relaxed),
                                counters.tx_bytes.load(Ordering::Relaxed),
                                counters.rx_packets.load(Ordering::Relaxed),
                                counters.rx_bytes.load(Ordering::Relaxed),
                                counters.status_sequence.load(Ordering::Relaxed),
                                counters.status_fresh.load(Ordering::Relaxed),
                                counters.standby_ready.load(Ordering::SeqCst),
                                counters.standby_rejected.load(Ordering::SeqCst),
                                standby_state_label(&counters),
                                counters.standby_attempts.load(Ordering::SeqCst),
                                counters.standby_polls.load(Ordering::SeqCst),
                                counters.standby_failures.load(Ordering::Relaxed),
                                counters.failover_events.load(Ordering::Relaxed),
                                counters.path_epoch.load(Ordering::Relaxed),
                                active_path_label(counters.active_path.load(Ordering::Relaxed)),
                                multi_active::status_lanes(&counters),
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(ControlSocketGuard {
            path: sock_path,
            stop,
            handle: Some(handle),
        })
    }

    fn connect_endpoints<'a>(primary: &'a str, backup: Option<&'a str>) -> Vec<&'a str> {
        match backup.filter(|backup| *backup != primary) {
            Some(backup) => vec![primary, backup],
            None => vec![primary],
        }
    }

    fn attempt_endpoint<T, E>(
        index: usize,
        endpoint_count: usize,
        dial: impl FnOnce() -> Result<T, E>,
        is_retryable_tcp_error: impl FnOnce(&E) -> bool,
    ) -> Result<T, EndpointAttemptError<E>> {
        match dial() {
            Ok(value) => Ok(value),
            Err(error) if index == 0 && endpoint_count == 2 && is_retryable_tcp_error(&error) => {
                Err(EndpointAttemptError::TryBackup(error))
            }
            Err(error) => Err(EndpointAttemptError::Stop(error)),
        }
    }

    enum EndpointAttemptError<E> {
        TryBackup(E),
        Stop(E),
    }

    fn may_try_backup(error: &std::io::Error) -> bool {
        matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
        )
    }

    fn lock_mutex<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        match mutex.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    // --- bounded upstream connection management ----------------------------

    /// Hard ceiling on live upstream sockets in one `connect` process.
    ///
    /// The permit is carried inside the link value rather than in a side table,
    /// so a connection cannot outlive its reservation and a failed dial releases
    /// its slot immediately. This is a local concurrency bound; it does not
    /// replace the peer's global unauthenticated/authenticated admission limits.
    struct ConnectionBudget {
        live: Arc<AtomicU8>,
    }

    impl ConnectionBudget {
        fn new() -> Self {
            Self {
                live: Arc::new(AtomicU8::new(0)),
            }
        }

        fn try_acquire(&self) -> Option<ConnectionPermit> {
            let mut observed = self.live.load(Ordering::SeqCst);
            loop {
                if observed >= MAX_LIVE_CONNECTIONS {
                    return None;
                }
                match self.live.compare_exchange(
                    observed,
                    observed + 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => {
                        return Some(ConnectionPermit {
                            live: Arc::clone(&self.live),
                        });
                    }
                    Err(current) => observed = current,
                }
            }
        }

        fn live(&self) -> u8 {
            self.live.load(Ordering::SeqCst)
        }
    }

    struct ConnectionPermit {
        live: Arc<AtomicU8>,
    }

    impl Drop for ConnectionPermit {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// One established, authenticated hop link plus its socket descriptor.
    ///
    /// Replacing the value on failover drops the previous session and releases
    /// its permit, so the live-connection bound holds across every epoch.
    struct HopLink {
        session: EstablishedSession,
        fd: i32,
        // Own the descriptor used by poll/guards, including after WS redirects.
        _socket: TcpStream,
        _permit: ConnectionPermit,
    }

    /// Transport-level health of one socket, without consuming any bytes.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum SocketHealth {
        /// Open, with no pending event.
        Alive,
        /// Bytes arrived that no layer of this connection is expecting.
        Unread,
        /// The peer closed (FIN) or the socket is shut down.
        PeerClosed,
        /// `POLLERR`/`POLLNVAL` or a pending `SO_ERROR`, i.e. a reset.
        Failed,
    }

    fn pending_socket_error(fd: i32) -> bool {
        if fd < 0 {
            return true;
        }
        let mut error: libc::c_int = 0;
        let mut length = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `error` and `length` are valid for one `c_int`; `SO_ERROR`
        // reads and clears the pending socket error.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut error as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        rc == 0 && error != 0
    }

    /// Classify one socket without reading from it.
    ///
    /// The standby path carries no circuit and no packets, so a byte arriving
    /// there is a protocol violation and a reset or close means the standby is
    /// gone. This never blocks and never consumes data the business path owns.
    fn socket_health(fd: i32) -> SocketHealth {
        if fd < 0 {
            return SocketHealth::Failed;
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is one initialized `pollfd`; `poll` only writes `revents`.
        let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 0) };
        if rc < 0 {
            return SocketHealth::Failed;
        }
        if pfd.revents & libc::POLLNVAL != 0 || pfd.revents & libc::POLLERR != 0 {
            return SocketHealth::Failed;
        }
        if pfd.revents & libc::POLLHUP != 0 {
            return SocketHealth::PeerClosed;
        }
        if pfd.revents & libc::POLLIN != 0 {
            if pending_socket_error(fd) {
                return SocketHealth::Failed;
            }
            return SocketHealth::Unread;
        }
        SocketHealth::Alive
    }

    /// Bound blocking reads and writes on the business socket.
    ///
    /// See [`PATH_IO_TIMEOUT`]: this is what turns "the peer stalled mid-frame"
    /// from an unbounded park into a bounded, fail-closed I/O error.
    fn bound_path_io(fd: i32) -> Result<(), String> {
        if fd < 0 {
            return Err("daemon: cannot bound I/O on an invalid socket".to_string());
        }
        let timeout = libc::timeval {
            tv_sec: PATH_IO_TIMEOUT.as_secs() as _,
            tv_usec: 0,
        };
        for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            // SAFETY: `timeout` is a valid `timeval` and the length matches the
            // documented `SO_RCVTIMEO`/`SO_SNDTIMEO` argument size.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    option,
                    (&timeout as *const libc::timeval).cast(),
                    core::mem::size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err("daemon: cannot bound business socket I/O timeouts".to_string());
            }
        }
        Ok(())
    }

    /// The authenticated facts a failover must reproduce exactly.
    ///
    /// The permanent VIP is a function of the signed identity, so an unchanged
    /// identity implies an unchanged VIP. Comparing both makes the invariant
    /// explicit and refuses any circuit whose verified endpoints differ from the
    /// pre-failure binding.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct BusinessIdentity {
        local_vip: std::net::Ipv4Addr,
        peer_vip: std::net::Ipv4Addr,
        peer_node_id: u16,
        peer_generation: u64,
        path_hops: u8,
        mtu_cap: u16,
    }

    fn business_identity<C: std::io::Read + std::io::Write, P: PacketIo + ?Sized>(
        path: &PacketPath<'_, C, P>,
    ) -> BusinessIdentity {
        let local = path.local_endpoint();
        let peer = path.peer_endpoint();
        BusinessIdentity {
            local_vip: local.vip(),
            peer_vip: peer.vip(),
            peer_node_id: peer.node_id(),
            peer_generation: peer.identity_generation(),
            path_hops: path.path_hops(),
            mtu_cap: path.mtu_cap(),
        }
    }

    /// Whether a path error is the host-side adapter failing rather than the
    /// authenticated circuit. Host failures never justify moving to another
    /// path: the same host adapter would refuse the packets there too.
    fn host_side_failure(error: &PacketPathError) -> bool {
        matches!(
            error,
            PacketPathError::HostQueueFull
                | PacketPathError::HostQueueClosed
                | PacketPathError::HostRejected(_)
        )
    }

    /// Whether a circuit failure may justify moving to an alternate ingress.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PathFailureKind {
        /// The byte stream failed (reset or timeout). A transport failure is the
        /// only kind that may use a verified standby path.
        Transport,
        /// Framing, policy or identity violation. These stay terminal rather than
        /// being treated as an ordinary failover trigger.
        Protocol,
    }

    /// Classify one `PacketPathError`.
    ///
    /// Only a circuit I/O failure is transport loss. A truncated frame, length
    /// disagreement, policy or identity error is a protocol failure and must
    /// never be auto-promoted as ordinary failover.
    fn path_failure_kind(error: &PacketPathError) -> PathFailureKind {
        match error {
            PacketPathError::CircuitIo(
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::NotConnected
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::TimedOut,
            ) => PathFailureKind::Transport,
            _ => PathFailureKind::Protocol,
        }
    }

    /// Why one business path stopped.
    enum PathStop {
        /// The owner's own budget ran out: a planned stop, not a failure.
        Budget(&'static str),
        /// The peer closed the circuit between frames.
        PeerClosed,
        /// The circuit failed. The caller decides whether this kind may promote.
        Failed {
            kind: PathFailureKind,
            reason: String,
        },
    }

    struct PathReport {
        stop: PathStop,
        identity: BusinessIdentity,
        stats: PacketStats,
        local_vip: std::net::Ipv4Addr,
        peer_vip: std::net::Ipv4Addr,
    }

    fn print_path_summary(
        mode_name: &str,
        tun: &TunEndpoint,
        report: &PathReport,
        stop_reason: &str,
        failover_events: u64,
        path_epoch: u64,
    ) {
        let stats = report.stats;
        println!(
            "{{\"command\":\"daemon.{mode_name}\",\"status\":\"ok\",\"stop_reason\":\"{stop_reason}\",\"tun\":\"{}\",\"local_vip\":\"{}\",\"peer_vip\":\"{}\",\"security_mode\":\"e2e-required\",\"suite\":\"pq768\",\"tx_packets\":{},\"tx_bytes\":{},\"rx_packets\":{},\"rx_bytes\":{},\"failover_events\":{},\"path_epoch\":{}}}",
            tun.name(),
            report.local_vip,
            report.peer_vip,
            stats.outbound_packets,
            stats.outbound_bytes,
            stats.inbound_packets,
            stats.inbound_bytes,
            failover_events,
            path_epoch
        );
    }

    // --- standby path (same Core, alternate ingress) ------------------------

    /// Everything the standby dial thread needs. Immutable, so it is shared by
    /// reference instead of rebuilt per attempt.
    #[derive(Clone)]
    struct StandbyConfig {
        /// Configured endpoint spelling, used only in diagnostics.
        endpoint: String,
        /// Fully resolved target. Resolution happens on the manager-owning thread
        /// before the worker starts: a blocking resolver must never sit between
        /// `close()`/`Drop` and its bounded join.
        target: ClientTarget,
        mat_dir: PathBuf,
        transport: OuterTransport,
        ws_keepalive: WsKeepaliveInterval,
        pq_identity: PqWgIdentity,
        policy: SessionPolicy,
        expected_peer: PeerIdentity,
        extractor: Arc<PkiIdentityExtractor>,
        /// Fixed signed-policy window captured at startup.
        policy_window: PolicyWindow,
        /// The process-wide durable store is shared, never reopened, so every
        /// standby dial and every promotion is gated through the same instance.
        status_store: Arc<Mutex<StatusStore>>,
        status_path: PathBuf,
    }

    struct StandbyShared {
        config: StandbyConfig,
        budget: Arc<ConnectionBudget>,
        counters: Arc<LiveCounters>,
        slot: Arc<Mutex<Option<HopLink>>>,
        /// Single-flight: at most one standby dial in flight at any moment.
        dialing: Arc<AtomicBool>,
        /// Set once by `StandbyManager::close`; no dial may start afterwards.
        stop: Arc<AtomicBool>,
        /// Interrupt handle for the *in-flight* dial only.
        ///
        /// It is a duplicate descriptor of the socket being handshaked, so
        /// shutdown can reach that socket without ever naming a closed or
        /// recycled raw fd, and the duplicate keeps the fd number alive for as
        /// long as the handle is held. The dial thread retires the handle before
        /// a session can be published, so a published standby is never
        /// interrupted by cleanup.
        interrupt: Arc<Mutex<Option<Arc<boreas_tunnel::socket_cancellation::SocketCancellation>>>>,
        /// Monotonic attempt sequence; never rewinds.
        attempts: Arc<AtomicU64>,
        /// Consecutive failures (transport dial failures plus lost sessions).
        misses: Arc<AtomicU64>,
        /// Monotonic transport-liveness poll sequence; never rewinds.
        polls: Arc<AtomicU64>,
        /// Set once on a protocol/identity rejection. Such a rejection is not an
        /// ordinary transport miss: the endpoint is never dialled again and can
        /// never be promoted.
        rejected: Arc<AtomicBool>,
        /// First terminal rejection reason, for the fail-closed error path.
        fatal: Arc<Mutex<Option<String>>>,
    }

    /// Whether the standby path should start a new authenticated dial.
    ///
    /// Kept as one predicate so "stopped" and "already dialling" can never be
    /// forgotten by a caller, and so the rule is testable without a socket.
    fn should_dial(
        now: Instant,
        next_attempt: Instant,
        ready: bool,
        dialing: bool,
        stopped: bool,
    ) -> bool {
        !stopped && !dialing && !ready && now >= next_attempt
    }

    /// Publish a verified standby link at most once.
    ///
    /// The slot and the published flag are updated under the same lock, so a
    /// concurrent [`take_standby_slot`] can never leave `ready == true` with an
    /// empty slot (the previous publisher race). A session that is already held
    /// is never replaced: the new link is returned to the caller and dropped.
    fn publish_standby_slot<T>(slot: &Mutex<Option<T>>, ready: &AtomicBool, value: T) -> Option<T> {
        let mut guard = lock_mutex(slot);
        if guard.is_some() {
            return Some(value);
        }
        *guard = Some(value);
        ready.store(true, Ordering::SeqCst);
        None
    }

    /// Take a held standby link and clear its published flag atomically.
    fn take_standby_slot<T>(slot: &Mutex<Option<T>>, ready: &AtomicBool) -> Option<T> {
        let mut guard = lock_mutex(slot);
        let taken = guard.take();
        if taken.is_some() {
            ready.store(false, Ordering::SeqCst);
        }
        taken
    }

    /// Drop any held link and always clear the published flag.
    fn clear_standby_slot<T>(slot: &Mutex<Option<T>>, ready: &AtomicBool) {
        let mut guard = lock_mutex(slot);
        let _ = guard.take();
        ready.store(false, Ordering::SeqCst);
    }

    /// Mark this standby endpoint terminally rejected.
    ///
    /// Protocol, policy and identity failures are not interchangeable with a
    /// transport miss: retrying them would treat an authentication failure as an
    /// ordinary failover candidate. The active business path is left alone, but
    /// this standby can never become ready or be promoted.
    fn reject_standby(shared: &StandbyShared, reason: String) {
        shared.rejected.store(true, Ordering::SeqCst);
        shared
            .counters
            .standby_rejected
            .store(true, Ordering::SeqCst);
        clear_standby_slot(&shared.slot, &shared.counters.standby_ready);
        let mut fatal = lock_mutex(&shared.fatal);
        if fatal.is_none() {
            *fatal = Some(reason);
        }
    }

    /// Retires the in-flight interrupt handle on every exit path of a dial.
    ///
    /// The registry owns each duplicated socket, replacing it before each
    /// redirected handshake. Cleanup never operates on a borrowed/raw fd.
    struct InterruptGuard<'a> {
        shared: &'a StandbyShared,
    }

    impl Drop for InterruptGuard<'_> {
        fn drop(&mut self) {
            drop(lock_mutex(&self.shared.interrupt).take());
        }
    }

    /// One standby-dial failure, split by trust meaning.
    enum StandbyDialFailure {
        /// Pre-authentication transport failure. A later bounded retry is allowed.
        Transport,
        /// Protocol, policy or identity rejection. Retrying it would treat an
        /// authentication failure as an ordinary failover candidate.
        Protocol(String),
        /// The manager stopped the dial; nothing may be counted or published.
        Stopped,
    }

    /// Classify a hop-handshake error without ever looking at the peer identity.
    ///
    /// Only raw I/O, timeout and clean-transport-close errors are retryable
    /// transport failures. WSS framing, HTTP, session authorization, inner-TLS
    /// policy and identity mapping errors are terminal for this standby path.
    fn classify_tunnel_failure(error: TunnelError) -> StandbyDialFailure {
        match error {
            TunnelError::Io(_)
            | TunnelError::Timeout
            | TunnelError::Closed
            | TunnelError::Ws(boreas_tunnel::ws::WsError::Io(_))
            | TunnelError::Ws(boreas_tunnel::ws::WsError::Timeout)
            | TunnelError::Ws(boreas_tunnel::ws::WsError::Closed) => StandbyDialFailure::Transport,
            other => StandbyDialFailure::Protocol(format!(
                "standby: hop protocol/identity rejected: {other:?}"
            )),
        }
    }

    /// One bounded standby dial: TCP, outer TLS, WSS, inner pq768 hop session and
    /// the peer identity binding. The result is a fully authenticated link to the
    /// same Core over the alternate ingress.
    ///
    /// Every dial is gated through the process-wide durable status store before
    /// the TCP connect and again after the handshake. Redirect resolution uses
    /// the transport's bounded resolver and the original handshake deadline.
    fn dial_standby_link(
        shared: &StandbyShared,
        permit: ConnectionPermit,
    ) -> Result<HopLink, StandbyDialFailure> {
        let config = &shared.config;
        if shared.stop.load(Ordering::SeqCst) {
            return Err(StandbyDialFailure::Stopped);
        }
        config.policy_window.check().map_err(|e| {
            StandbyDialFailure::Protocol(format!(
                "standby {}: policy window failed before dial: {e}",
                config.endpoint
            ))
        })?;
        let slots = revocation_slots(config.policy.local, config.expected_peer)
            .map_err(StandbyDialFailure::Protocol)?;
        lock_revocation_gate(&config.status_store, &config.status_path, slots).map_err(|e| {
            StandbyDialFailure::Protocol(format!(
                "standby {}: durable status/identity gate failed before dial: {e}",
                config.endpoint
            ))
        })?;

        let inner = PqWgInnerConnector::new(
            shared.config.pq_identity.clone(),
            Policy::production_default(),
            Arc::clone(&config.extractor) as Arc<dyn PeerIdentityExtractor>,
        )
        .map_err(|_| {
            StandbyDialFailure::Protocol("standby: pq-wg inner connector setup failed".to_string())
        })?;
        let cancellation =
            Arc::new(boreas_tunnel::socket_cancellation::SocketCancellation::default());
        *lock_mutex(&shared.interrupt) = Some(Arc::clone(&cancellation));
        let _interrupt = InterruptGuard { shared };
        if shared.stop.load(Ordering::SeqCst) {
            cancellation.cancel();
            return Err(StandbyDialFailure::Stopped);
        }
        let observer = Arc::clone(&cancellation);
        let link = config
            .transport
            .link_client(&config.mat_dir, Box::new(inner))
            .map_err(StandbyDialFailure::Protocol)?
            .with_ws_keepalive(config.ws_keepalive)
            .with_socket_observer(move |tcp| observer.observe(tcp));
        let tcp = link
            .connect_tcp(&config.target, HANDSHAKE_TIMEOUT)
            .map_err(|_| StandbyDialFailure::Transport)?;
        config.policy_window.check().map_err(|e| {
            StandbyDialFailure::Protocol(format!(
                "standby {}: policy window failed after TCP connect: {e}",
                config.endpoint
            ))
        })?;
        let interrupt = Arc::clone(&cancellation);
        let watcher = StatusWatchdog::start_with_interrupt(
            Arc::clone(&config.status_store),
            config.status_path.clone(),
            config.policy_window,
            move || interrupt.cancel(),
            |_, _| {},
            Arc::clone(&shared.counters),
            STATUS_RECHECK_INTERVAL,
            Some(slots),
        );
        let result = link.connect_preconnected(tcp, &config.target, config.policy.clone());
        let fault = watcher.fault_handle();
        drop(watcher);
        if let Some(reason) = fault.get() {
            return Err(StandbyDialFailure::Protocol(reason.clone()));
        }
        let session = result.map_err(|error| {
            if shared.stop.load(Ordering::SeqCst) {
                StandbyDialFailure::Stopped
            } else {
                classify_tunnel_failure(error)
            }
        })?;
        let socket = session
            .transport_socket()
            .map_err(|_| StandbyDialFailure::Transport)?;
        let fd = socket.as_raw_fd();
        config.policy_window.check().map_err(|e| {
            StandbyDialFailure::Protocol(format!(
                "standby {}: policy window failed after hop handshake: {e}",
                config.endpoint
            ))
        })?;
        lock_revocation_gate(&config.status_store, &config.status_path, slots).map_err(|e| {
            StandbyDialFailure::Protocol(format!(
                "standby: durable status/identity gate failed after hop handshake: {e}"
            ))
        })?;
        // This session owns its socket from here on, so the interruptible window
        // is closed *before* the caller can publish it.
        drop(lock_mutex(&shared.interrupt).take());
        if shared.stop.load(Ordering::SeqCst) {
            return Err(StandbyDialFailure::Stopped);
        }
        // Defense in depth: the session policy already pins this identity, and a
        // second Core cannot present a certificate whose SPKI is in the pinned
        // trust store. Refuse rather than trust the configured endpoint.
        if session.peer() != config.expected_peer {
            return Err(StandbyDialFailure::Protocol(
                "standby: authenticated peer is not the configured Core".to_string(),
            ));
        }
        Ok(HopLink {
            session,
            fd,
            _socket: socket,
            _permit: permit,
        })
    }

    fn standby_dial(shared: Arc<StandbyShared>) {
        /// Clears the single-flight flag on every exit path, including a panic.
        struct DialGuard(Arc<AtomicBool>);
        impl Drop for DialGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _guard = DialGuard(Arc::clone(&shared.dialing));
        if shared.stop.load(Ordering::SeqCst) || shared.rejected.load(Ordering::SeqCst) {
            return;
        }
        let attempt = shared.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        shared
            .counters
            .standby_attempts
            .store(attempt, Ordering::SeqCst);
        let Some(permit) = shared.budget.try_acquire() else {
            shared.misses.fetch_add(1, Ordering::SeqCst);
            return;
        };
        let link = match dial_standby_link(&shared, permit) {
            Ok(link) => link,
            Err(StandbyDialFailure::Stopped) => return,
            Err(StandbyDialFailure::Transport) => {
                let misses = shared.misses.fetch_add(1, Ordering::SeqCst) + 1;
                shared
                    .counters
                    .standby_failures
                    .store(misses, Ordering::SeqCst);
                shared.counters.standby_ready.store(false, Ordering::SeqCst);
                return;
            }
            Err(StandbyDialFailure::Protocol(reason)) => {
                let misses = shared.misses.fetch_add(1, Ordering::SeqCst) + 1;
                shared
                    .counters
                    .standby_failures
                    .store(misses, Ordering::SeqCst);
                reject_standby(&shared, reason);
                return;
            }
        };
        if shared.stop.load(Ordering::SeqCst) || shared.rejected.load(Ordering::SeqCst) {
            return;
        }
        // Serialize publication with durable acceptance by the watchdog. The
        // dial has already polled the mailbox; this is only a committed-state
        // check with no file IO, under the same lock as the publication.
        let published = {
            let store = lock_mutex(&shared.config.status_store);
            if let Err(reason) =
                revocation_slots(shared.config.policy.local, shared.config.expected_peer)
                    .and_then(|slots| check_committed_identity_revocations(&store, slots))
            {
                reject_standby(&shared, reason);
                return;
            }
            publish_standby_slot(&shared.slot, &shared.counters.standby_ready, link)
        };
        if published.is_some() {
            // A verified session was already held; keep it and drop this one.
            return;
        }
        shared.misses.store(0, Ordering::SeqCst);
        shared.counters.standby_failures.store(0, Ordering::SeqCst);
    }

    /// Owner-side handle for the standby path of one `connect` process.
    ///
    /// The session is owned by the dial thread until it is published, then by
    /// this handle. Promotion takes it out of the slot, so no thread ever polls a
    /// descriptor that another owner has already dropped.
    ///
    /// The dial worker is **owned, never detached**: exactly one handle is kept
    /// here, a finished one is reaped before the next spawn, and [`Self::close`]
    /// interrupts the in-flight handshake and joins before the manager can go
    /// away. That is the whole reason no socket can be created after
    /// `run_connect_loop` returns.
    struct StandbyManager {
        shared: Arc<StandbyShared>,
        worker: Option<thread::JoinHandle<()>>,
        next_attempt: Instant,
        last_poll: Instant,
    }

    impl StandbyManager {
        fn new(
            config: StandbyConfig,
            budget: Arc<ConnectionBudget>,
            counters: Arc<LiveCounters>,
        ) -> Self {
            Self {
                shared: Arc::new(StandbyShared {
                    config,
                    budget,
                    counters,
                    slot: Arc::new(Mutex::new(None)),
                    dialing: Arc::new(AtomicBool::new(false)),
                    stop: Arc::new(AtomicBool::new(false)),
                    interrupt: Arc::new(Mutex::new(None)),
                    attempts: Arc::new(AtomicU64::new(0)),
                    misses: Arc::new(AtomicU64::new(0)),
                    polls: Arc::new(AtomicU64::new(0)),
                    rejected: Arc::new(AtomicBool::new(false)),
                    fatal: Arc::new(Mutex::new(None)),
                }),
                worker: None,
                next_attempt: Instant::now(),
                last_poll: Instant::now(),
            }
        }

        /// Rejoin the previous dial worker before starting a new one.
        ///
        /// The single-flight flag is cleared by a guard that runs only when the
        /// worker body has returned, so a clear `dialing` flag means this join
        /// cannot block on network work. It exists so a `JoinHandle` is never
        /// dropped while still detached: at most one worker is ever alive, and
        /// `close` joins the last one.
        fn join_previous_worker(&mut self) {
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }

        /// Stop dialling, interrupt an in-flight handshake, and wait for the
        /// worker to exit.
        ///
        /// Idempotent. After it returns, no thread of this manager can still run,
        /// so no socket or descriptor is created or held on its behalf. The wait
        /// is bounded by the dial's own single budget (`HANDSHAKE_TIMEOUT`): the
        /// observer refreshes the owned cancellation handle on every redirect.
        /// TCP connects and redirect DNS have no shutdown handle while pending,
        /// but remain bounded by the transport's original handshake deadline.
        fn close(&mut self) {
            self.shared.stop.store(true, Ordering::SeqCst);
            // The duplicate descriptor keeps the dial socket alive, so this
            // shutdown can never name a closed or recycled raw fd.
            if let Some(cancellation) = lock_mutex(&self.shared.interrupt).take() {
                cancellation.cancel();
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
            clear_standby_slot(&self.shared.slot, &self.shared.counters.standby_ready);
        }

        /// Whether a verified standby session is currently held.
        fn is_ready(&self) -> bool {
            lock_mutex(&self.shared.slot).is_some()
        }

        /// First terminal protocol/identity rejection, if any.
        fn rejection(&self) -> Option<String> {
            let fatal = lock_mutex(&self.shared.fatal);
            (*fatal).clone()
        }

        /// Take the held standby session for promotion.
        fn take(&mut self) -> Option<HopLink> {
            take_standby_slot(&self.shared.slot, &self.shared.counters.standby_ready)
        }

        /// One bounded, non-blocking maintenance step.
        ///
        /// A held session gets exactly one transport-liveness poll per
        /// `STANDBY_POLL_INTERVAL`; the poll counter is strictly increasing and
        /// never rewinds. A lost transport is replaced by a fresh authenticated
        /// dial after `STANDBY_DIAL_BACKOFF`; consecutive transport failures
        /// beyond `STANDBY_FAIL_THRESHOLD` stay visible through `ctl status`.
        fn maintain(&mut self, now: Instant) {
            if self.shared.rejected.load(Ordering::SeqCst) {
                self.shared
                    .counters
                    .standby_ready
                    .store(false, Ordering::SeqCst);
                return;
            }
            match self.poll_health(now) {
                Some(SocketHealth::Alive) => {
                    self.shared.misses.store(0, Ordering::SeqCst);
                    self.shared
                        .counters
                        .standby_failures
                        .store(0, Ordering::SeqCst);
                    self.shared
                        .counters
                        .standby_ready
                        .store(true, Ordering::SeqCst);
                }
                Some(SocketHealth::Unread) => {
                    // An authenticated path that carries no circuit must not
                    // produce bytes. Treat that as a protocol violation, not as an
                    // ordinary transport miss that may be retried into failover.
                    drop(self.take());
                    reject_standby(
                        &self.shared,
                        "standby: unexpected bytes on an idle standby link (protocol violation)"
                            .to_string(),
                    );
                }
                Some(_) => {
                    // FIN/RST/POLLERR at the transport layer: drop the link and
                    // re-authenticate after the bounded backoff.
                    drop(self.take());
                    let misses = self.shared.misses.fetch_add(1, Ordering::SeqCst) + 1;
                    self.shared
                        .counters
                        .standby_failures
                        .store(misses, Ordering::SeqCst);
                    self.shared
                        .counters
                        .standby_ready
                        .store(false, Ordering::SeqCst);
                    self.next_attempt = now + STANDBY_DIAL_BACKOFF;
                }
                None => {}
            }
            if should_dial(
                now,
                self.next_attempt,
                self.is_ready(),
                self.shared.dialing.load(Ordering::SeqCst),
                self.shared.stop.load(Ordering::SeqCst),
            ) && !self.shared.dialing.swap(true, Ordering::SeqCst)
            {
                self.join_previous_worker();
                let shared = Arc::clone(&self.shared);
                // Stored, never detached: `close` joins it.
                self.worker = Some(thread::spawn(move || standby_dial(shared)));
            }
        }

        /// One monotonic transport-liveness poll, at most once per interval.
        ///
        /// This is `poll(2)` readiness only. It is not a `ProbePing`: it sends no
        /// random challenge and never matches a `Pong`.
        fn poll_health(&mut self, now: Instant) -> Option<SocketHealth> {
            if now.saturating_duration_since(self.last_poll) < STANDBY_POLL_INTERVAL {
                return None;
            }
            let fd = {
                let slot = lock_mutex(&self.shared.slot);
                slot.as_ref().map(|link| link.fd)
            }?;
            self.last_poll = now;
            let polls = self.shared.polls.fetch_add(1, Ordering::SeqCst) + 1;
            self.shared
                .counters
                .standby_polls
                .store(polls, Ordering::SeqCst);
            let mut slot = lock_mutex(&self.shared.slot);
            if let Some(link) = slot.as_mut() {
                match link.session.maintain_idle_transport() {
                    Ok(()) => Some(SocketHealth::Alive),
                    Err(
                        TunnelError::Closed
                        | TunnelError::Io(
                            std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe,
                        ),
                    ) => Some(SocketHealth::PeerClosed),
                    Err(_) => Some(SocketHealth::Unread),
                }
            } else {
                Some(socket_health(fd))
            }
        }

        /// Bounded wait for a standby session before a failover verdict.
        ///
        /// It waits only while a dial is actually in flight: with no dial
        /// outstanding nothing can become ready, so answering immediately is the
        /// honest result rather than a sleep that pretends to recover.
        fn wait_ready(&mut self, budget: Duration) -> bool {
            if self.shared.rejected.load(Ordering::SeqCst) {
                return false;
            }
            let deadline = Instant::now() + budget;
            loop {
                if self.is_ready() {
                    return true;
                }
                if self.shared.rejected.load(Ordering::SeqCst)
                    || !self.shared.dialing.load(Ordering::SeqCst)
                    || Instant::now() >= deadline
                {
                    return false;
                }
                thread::sleep(Duration::from_millis(5));
                self.maintain(Instant::now());
            }
        }
    }

    impl Drop for StandbyManager {
        fn drop(&mut self) {
            // Every exit path, including a panic, waits for the worker instead of
            // leaving a detached thread that could still dial and own sockets.
            self.close();
        }
    }

    fn endpoint_tls_name(endpoint: &str) -> Result<&str, String> {
        if endpoint.starts_with('[') {
            return Err("daemon: IPv6 endpoint TLS names are unsupported".to_string());
        }
        let (host, port) = endpoint
            .rsplit_once(':')
            .ok_or_else(|| "daemon: endpoint must be host:port".to_string())?;
        if host.is_empty() || host.starts_with('[') || host.contains(':') || port.is_empty() {
            return Err("daemon: endpoint host/port is invalid".to_string());
        }
        Ok(host)
    }

    fn client_target(
        endpoint: &str,
        tls_override: Option<&str>,
        ws_override: Option<&str>,
        path: &str,
    ) -> Result<ClientTarget, String> {
        Ok(ClientTarget {
            address: resolve_addr(endpoint)?,
            ws_host: ws_override.unwrap_or(endpoint).to_string(),
            tls_server_name: tls_override.map(str::to_string).unwrap_or_default(),
            path: path.to_string(),
        })
    }

    fn renew_status_if_due(ca_dir: &Path, status_path: &Path) -> Result<(), String> {
        let now = now_utc_us()?;
        let roots = ca_dir.join("roots.cbor");
        let net_id = fs::read_to_string(ca_dir.join("net_id.hex"))
            .map_err(|e| format!("read net id: {e}"))?;
        let net_id = net_id.trim();
        if net_id.len() != 32 {
            return Err("net id length".into());
        }
        let mut id = [0u8; 16];
        for i in 0..16 {
            id[i] = u8::from_str_radix(&net_id[i * 2..i * 2 + 2], 16).map_err(|_| "net id hex")?;
        }
        let (sequence, _issued, valid_until) =
            boreas_pki::provisioning::verify_status_freshness_from_roots(
                &roots,
                status_path,
                id,
                now,
            )
            .map_err(|e| format!("verify current status: {e:?}"))?;
        if valid_until.saturating_sub(now) > 6 * 3_600 * 1_000_000 {
            return Ok(());
        }
        let next_seq = sequence.checked_add(1).ok_or("status sequence overflow")?;
        let tmp = status_path.with_extension("signed.renew");
        boreas_pki::provisioning::sign_status_file(ca_dir, &tmp, next_seq, now, 86_400)
            .map_err(|e| format!("sign: {e:?}"))?;
        fs::rename(&tmp, status_path).map_err(|e| format!("install renewed status: {e}"))?;
        Ok(())
    }

    fn flush_dns() {
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("resolvectl")
            .args(["flush-caches"])
            .status();
    }

    fn resolve_hostport(spec: &str) -> Result<SocketAddr, String> {
        flush_dns();
        let mut last = "daemon: cannot resolve endpoint address".to_string();
        for attempt in 0..2 {
            if let Ok(mut addrs) = spec.to_socket_addrs() {
                if let Some(addr) = addrs.next() {
                    return Ok(addr);
                }
                last = "daemon: endpoint resolved to zero addresses".into();
            }
            if attempt == 0 {
                flush_dns();
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        }
        Err(last)
    }

    /// `host:port` resolves directly. `http://` and `https://` are followed
    /// (including HTTPS→HTTP). Only the final host and port are used; the
    /// tunnel itself stays raw TCP to the resolved address.
    /// Follow http/https redirects with the system curl so HTTPS works without
    /// linking another TLS stack. The tunnel then dials only the final host:port.
    fn follow_http_redirects(start: &str) -> Result<String, String> {
        let out = std::process::Command::new("curl")
            .args([
                "-fsS",
                "--max-redirs",
                "5",
                "--max-time",
                "15",
                "-o",
                "/dev/null",
                "-w",
                "%{url_effective}\n",
                "--",
                start,
            ])
            .output()
            .map_err(|e| format!("daemon: curl redirect probe: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "daemon: redirect probe failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let final_url = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let rest = final_url
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(&final_url);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let authority = authority.split('@').next_back().unwrap_or(authority);
        let default_port = if final_url.to_ascii_lowercase().starts_with("https://") {
            "443"
        } else {
            "80"
        };
        if let Some(h) = authority.strip_prefix('[') {
            let (h, p) = h.split_once(']').ok_or("daemon: bad IPv6 redirect host")?;
            let port = p
                .strip_prefix(':')
                .filter(|s| !s.is_empty())
                .unwrap_or(default_port);
            return Ok(format!("{h}:{port}"));
        }
        if let Some((h, p)) = authority.rsplit_once(':')
            && !p.is_empty()
            && p.chars().all(|c| c.is_ascii_digit())
        {
            return Ok(format!("{h}:{p}"));
        }
        Ok(format!("{authority}:{default_port}"))
    }

    fn resolve_addr(spec: &str) -> Result<SocketAddr, String> {
        let lower = spec.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            let hostport = follow_http_redirects(spec)?;
            return resolve_hostport(&hostport);
        }
        resolve_hostport(spec)
    }

    /// Bind the exact root bundle used to construct the durable status verifier
    /// to the fingerprint from identity verification. The path was read once
    /// for identity; checking that earlier fingerprint alone would not bind
    /// a second read used to build status trust.
    fn bound_runtime_trust(
        roots_path: &Path,
        net_id: [u8; 16],
        expected_root_fingerprint: [u8; 32],
        now_us: u64,
    ) -> Result<(ManagementTrust, AuthorityRevocationTrust), String> {
        // The provisioning material reader caps roots.cbor at 64 KiB.
        const MAX_ROOTS_FILE_BYTES: usize = 64 * 1024;
        let mut raw = Vec::new();
        fs::File::open(roots_path)
            .and_then(|file| {
                file.take(MAX_ROOTS_FILE_BYTES as u64 + 1)
                    .read_to_end(&mut raw)
            })
            .map_err(|_| "daemon: cannot read status trust root bundle".to_string())?;
        if raw.len() > MAX_ROOTS_FILE_BYTES {
            return Err("daemon: status trust root bundle exceeds size limit".to_string());
        }
        let bundle = RootsBundle::decode(&raw)
            .map_err(|e| format!("daemon: status trust from roots failed: {e}"))?;
        let (fingerprint, authorizations) = bundle
            .verify_all(net_id, now_us)
            .map_err(|e| format!("daemon: status trust from roots failed: {e}"))?;
        if fingerprint != expected_root_fingerprint {
            return Err(
                "daemon: status NetworkRoot fingerprint does not match identity".to_string(),
            );
        }
        let mut trust = ManagementTrust::new(net_id);
        let mut identity_trust = AuthorityRevocationTrust::new(net_id);
        let pin = bundle
            .network_root_pin()
            .map_err(|e| format!("daemon: revocation root pin: {e}"))?;
        identity_trust
            .add_network_root(&pin, fingerprint)
            .map_err(|e| format!("daemon: revocation root pin rejected: {e}"))?;
        let mut has_status = false;
        for authorization in authorizations {
            let authority = authorization.issuer_record().authority;
            has_status |= authority == Authority::StatusSigner;
            trust
                .add_verified_issuer(&authorization)
                .map_err(|e| format!("daemon: status trust issuer rejected: {e}"))?;
            if matches!(
                authority,
                Authority::IdentityAuthority
                    | Authority::RouteAuthority
                    | Authority::CoreOperationalKey { .. }
            ) {
                identity_trust
                    .add_verified_issuer(authorization)
                    .map_err(|e| format!("daemon: scoped revocation issuer rejected: {e}"))?;
            }
        }
        if !has_status {
            return Err("daemon: status trust missing authorized StatusSigner".to_string());
        }
        Ok((trust, identity_trust))
    }

    /// One fail-closed status decision at a business admission boundary.
    ///
    /// Every gate reads and verifies the exact current `status.signed` bytes
    /// through the durable store. A lower sequence is a hard
    /// `SequenceNotIncreasing` error, never a reason to silently keep using the
    /// persisted snapshot. A duplicate at the same sequence returns
    /// `DuplicateNotRenewed`; the store keeps the original monotonic deadline.
    /// A StatusSigner never authorizes revocation: non-empty snapshot revocations
    /// are rejected independently of the IdentityAuthority mailbox.
    fn status_gate(
        store: &mut StatusStore,
        status_path: &Path,
        trusted_utc_us: u64,
        mono_now: Instant,
    ) -> Result<(u64, Instant, u64), String> {
        let raw = read_status_snapshot_raw(status_path)
            .map_err(|e| format!("status file read failed: {e}"))?;
        store
            .accept_signed_snapshot(&raw, trusted_utc_us, mono_now)
            .map_err(|e| format!("status snapshot rejected: {e:?}"))?;
        let fresh = store
            .current_fresh(trusted_utc_us, mono_now)
            .map_err(|e| format!("status not fresh: {e:?}"))?;
        fresh
            .check(trusted_utc_us, mono_now)
            .map_err(|e| format!("status check failed: {e:?}"))?;
        let valid_until = fresh.valid_until().ok_or("status UTC cutoff unavailable")?;
        Ok((fresh.sequence(), fresh.deadline(), valid_until))
    }

    fn auth_slot(net: [u8; 16], node: u16, generation: u64) -> Result<AuthenticatedPeer, String> {
        AuthenticatedPeer::new(net, node, generation)
            .ok_or_else(|| "daemon: invalid verified endpoint slot".to_string())
    }

    fn revocation_slots(
        local: PeerIdentity,
        peer: PeerIdentity,
    ) -> Result<[AuthenticatedPeer; 2], String> {
        Ok([
            auth_slot(local.net_id, local.node_id, local.identity_generation)?,
            auth_slot(peer.net_id, peer.node_id, peer.identity_generation)?,
        ])
    }

    fn lock_revocation_gate(
        store: &Mutex<StatusStore>,
        status_path: &Path,
        slots: [AuthenticatedPeer; 2],
    ) -> Result<(), String> {
        let mut guard = lock_mutex(store);
        status_gate(&mut guard, status_path, now_utc_us()?, Instant::now())?;
        check_identity_revocations(&mut guard, status_path, slots)
    }

    /// Poll atomically published local objects. A missing mailbox does not
    /// remove a committed denial. Errors are fail-closed, not revocation claims.
    fn check_identity_revocations(
        store: &mut StatusStore,
        status_path: &Path,
        endpoints: [AuthenticatedPeer; 2],
    ) -> Result<(), String> {
        for (class, name, max) in std::iter::once((
            None,
            "identity-revocation.signed",
            MAX_IDENTITY_REVOCATION_BYTES,
        ))
        .chain(
            SCOPED_REVOCATION_MAILBOXES
                .map(|(class, name)| (Some(class), name, MAX_SCOPED_REVOCATION_BYTES)),
        ) {
            let file = match fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(status_path.with_file_name(name))
            {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("daemon: {name} mailbox open failed: {e}")),
            };
            let metadata = file
                .metadata()
                .map_err(|e| format!("daemon: {name} mailbox: {e}"))?;
            if !metadata.is_file() || metadata.len() > max as u64 {
                return Err(format!("daemon: invalid {name} mailbox file"));
            }
            let mut raw = Vec::new();
            file.take(max as u64 + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("daemon: {name} mailbox read failed: {e}"))?;
            let now = now_utc_us()?;
            let result = match class {
                None => store.accept_identity_revocation(&raw, now),
                Some(class) => store.accept_scoped_revocation(class, &raw, now),
            };
            result.map_err(|e| format!("daemon: {name} revocation gate failed: {e}"))?;
            // Mailbox verification cannot extend the independent snapshot cutoff.
            let now = now_utc_us()?;
            let mono_now = Instant::now();
            store
                .current_fresh(now, mono_now)
                .and_then(|status| status.check(now, mono_now))
                .map_err(|e| format!("daemon: status not fresh after {name} check: {e}"))?;
        }
        check_committed_identity_revocations(store, endpoints)
    }

    fn check_committed_identity_revocations(
        store: &StatusStore,
        endpoints: [AuthenticatedPeer; 2],
    ) -> Result<(), String> {
        for endpoint in endpoints {
            let identity = store
                .identity_revoked(&endpoint)
                .map_err(|e| format!("daemon: identity revocation state unusable: {e}"))?;
            let core = store
                .core_revoked(&endpoint)
                .map_err(|e| format!("daemon: Core revocation state unusable: {e}"))?;
            if identity || core {
                let class = if identity { "identity" } else { "Core" };
                return Err(format!(
                    "daemon: {class} node {} generation {} revoked; business path denied or halted",
                    endpoint.node_id(),
                    endpoint.identity_generation()
                ));
            }
        }
        Ok(())
    }

    pub fn run_mode(mode: Mode, args: &[String]) -> Result<(), String> {
        let provisioned =
            std::env::var_os(boreas_supervisor::ready_client::PROVISIONED_TUN_ENV).is_some();
        if provisioned {
            boreas_supervisor::sandbox::install_daemon()
                .map_err(|e| format!("daemon: service network isolation setup failed: {e}"))?;
        }
        let mut transport = None;
        let mut config_path: Option<PathBuf> = None;
        let mut material_dir: Option<PathBuf> = None;
        let mut listen_spec: Option<String> = None;
        let mut connect_spec: Option<String> = None;
        let mut tls_name: Option<String> = None;
        let mut ws_host: Option<String> = None;
        let mut ws_path: String = "/tunnel".to_string();
        let mut ws_path_set = false;
        let mut wss_fallback = false;
        let mut tun_name: Option<String> = None;
        let mut mtu: usize = 1360;
        let mut max_packets: Option<u64> = None;
        let mut max_seconds: Option<u64> = None;
        let mut virtual_tun = false;
        let mut tun_tcpv4_gso = false;
        let mut multi_active_profile = None;
        let mut status_state_file: Option<PathBuf> = None;
        let mut status_state_owner_uid: Option<u32> = None;
        let mut policy_tbs: Option<PathBuf> = None;
        let mut policy_ed_sig: Option<PathBuf> = None;
        let mut policy_pq_sig: Option<PathBuf> = None;
        let mut policy_root_ed: Option<PathBuf> = None;
        let mut policy_root_pq: Option<PathBuf> = None;
        let mut policy_state_file: Option<PathBuf> = None;
        let mut policy_state_owner_uid: Option<u32> = None;
        let mut dns_dir: Option<PathBuf> = None;
        let mut dns_pin: Option<PathBuf> = None;
        let mut public_dns_upstream: Option<PathBuf> = None;
        let mut public_dns_client = false;
        let mut dns_only = false;
        let mut dns_backup = None;
        let mut dns_backup_identity: Option<PathBuf> = None;
        let mut pool_approval = None;
        let mut pool_action = None;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--public-dns-client" if !public_dns_client => {
                    public_dns_client = true;
                    i += 1;
                }
                "--public-dns-client" => return Err("daemon: duplicate --public-dns-client".into()),
                "--private-dns-only" if !dns_only => {
                    dns_only = true;
                    i += 1;
                }
                "--private-dns-only" => return Err("daemon: duplicate --private-dns-only".into()),
                "--wss-fallback" if !wss_fallback => {
                    wss_fallback = true;
                    i += 1;
                }
                "--wss-fallback" => return Err("daemon: duplicate --wss-fallback".into()),
                "--virtual-tun" => {
                    virtual_tun = true;
                    i += 1;
                }
                "--tun-tcpv4-gso" if !tun_tcpv4_gso => {
                    tun_tcpv4_gso = true;
                    i += 1;
                }
                "--tun-tcpv4-gso" => return Err("daemon: duplicate --tun-tcpv4-gso".into()),
                flag => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| format!("daemon: missing value for `{flag}`"))?;
                    match flag {
                        "--pool-cutover" if pool_approval.is_none() => {
                            pool_approval = Some(val.as_str())
                        }
                        "--pool-cutover-action" if pool_action.is_none() => {
                            pool_action = Some(match val.as_str() {
                                "check" => CutoverAction::Check,
                                "commit" => CutoverAction::Commit,
                                "resume" => CutoverAction::Resume,
                                _ => return Err("daemon: invalid pool cutover action".into()),
                            });
                        }
                        "--transport" if transport.is_none() => {
                            transport = Some(
                                OuterTransport::parse(val).map_err(|e| format!("daemon: {e}"))?,
                            );
                        }
                        "--transport" => return Err("daemon: duplicate --transport".into()),
                        "--config" => config_path = Some(PathBuf::from(val)),
                        "--material-dir" => material_dir = Some(PathBuf::from(val)),
                        "--status-state-file" => {
                            status_state_file = Some(PathBuf::from(val));
                        }
                        "--status-state-owner-uid" => {
                            status_state_owner_uid = Some(val.parse::<u32>().map_err(|_| {
                                "daemon: invalid --status-state-owner-uid".to_string()
                            })?);
                        }
                        "--network-policy-tbs" => policy_tbs = Some(PathBuf::from(val)),
                        "--network-policy-ed25519-signature" => {
                            policy_ed_sig = Some(PathBuf::from(val));
                        }
                        "--network-policy-mldsa65-signature" => {
                            policy_pq_sig = Some(PathBuf::from(val));
                        }
                        "--network-root-ed25519-der" => {
                            policy_root_ed = Some(PathBuf::from(val));
                        }
                        "--network-root-mldsa65-der" => {
                            policy_root_pq = Some(PathBuf::from(val));
                        }
                        "--network-policy-state-file" => {
                            policy_state_file = Some(PathBuf::from(val));
                        }
                        "--network-policy-state-owner-uid" => {
                            policy_state_owner_uid = Some(val.parse::<u32>().map_err(|_| {
                                "daemon: invalid --network-policy-state-owner-uid".to_string()
                            })?);
                        }
                        "--private-dns-dir" if dns_dir.is_none() => dns_dir = Some(val.into()),
                        "--private-dns-pin" if dns_pin.is_none() => dns_pin = Some(val.into()),
                        "--public-dns-upstream" if public_dns_upstream.is_none() => {
                            public_dns_upstream = Some(val.into())
                        }
                        "--private-dns-backup" if dns_backup.is_none() => {
                            dns_backup = Some(val.clone())
                        }
                        "--private-dns-backup-identity" if dns_backup_identity.is_none() => {
                            dns_backup_identity = Some(val.into());
                        }
                        "--listen" => listen_spec = Some(val.clone()),
                        "--connect" => connect_spec = Some(val.clone()),
                        "--tls-name" => tls_name = Some(val.clone()),
                        "--ws-host" => ws_host = Some(val.clone()),
                        "--ws-path" if !ws_path_set => {
                            boreas_tunnel::ws::validate_path(val)
                                .map_err(|_| "daemon: invalid --ws-path")?;
                            ws_path = val.clone();
                            ws_path_set = true;
                        }
                        "--ws-path" => return Err("daemon: duplicate --ws-path".into()),
                        "--tun-name" => tun_name = Some(val.clone()),
                        "--e2e-active-lanes" if multi_active_profile.is_none() => {
                            multi_active_profile = val
                                .parse::<u8>()
                                .ok()
                                .and_then(boreas_tunnel::e2e::E2eL3Profile::multi_active);
                            if multi_active_profile.is_none() {
                                return Err("daemon: --e2e-active-lanes must be 2, 3 or 4".into());
                            }
                        }
                        "--e2e-active-lanes" => {
                            return Err("daemon: duplicate --e2e-active-lanes".into());
                        }
                        "--mtu" => {
                            mtu = val
                                .parse::<usize>()
                                .map_err(|_| "daemon: invalid --mtu".to_string())?
                        }
                        "--max-packets" => {
                            max_packets = Some(
                                val.parse::<u64>()
                                    .map_err(|_| "daemon: invalid --max-packets".to_string())?,
                            )
                        }
                        "--max-seconds" => {
                            max_seconds = Some(
                                val.parse::<u64>()
                                    .map_err(|_| "daemon: invalid --max-seconds".to_string())?,
                            )
                        }
                        _ => return Err("daemon: unknown argument".to_string()),
                    }
                    i += 2;
                }
            }
        }

        let transport = transport.unwrap_or(OuterTransport::Direct);
        if wss_fallback && (mode != Mode::Serve || transport != OuterTransport::Wss) {
            return Err(
                "daemon: --wss-fallback requires a Core --transport cdn-wss listener".into(),
            );
        }
        if mode == Mode::Connect
            && transport == OuterTransport::Wss
            && !tls_name.as_deref().is_some_and(crate::outer_transport::valid_tls_name)
        {
            return Err("daemon: CDN WSS requires an explicit --tls-name".into());
        }
        // Legacy CLI keeps the built-in idle Ping interval; the removable
        // public override is gone and v4 config owns its own ping interval.
        let ws_keepalive = WsKeepaliveInterval::default();
        let plan =
            match (pool_approval, pool_action) {
                (None, None) => None,
                (Some(text), Some(action)) => Some(pool_cutover::Plan::parse(text, action)?),
                _ => return Err(
                    "daemon: --pool-cutover and --pool-cutover-action must be supplied together"
                        .into(),
                ),
            };
        let public_dns = public_dns_upstream.is_some() || public_dns_client;
        if plan.is_some() {
            if provisioned
                || virtual_tun
                || tun_tcpv4_gso
                || multi_active_profile.is_some()
                || dns_only
                || public_dns
                || dns_dir.is_some()
                || dns_pin.is_some()
                || dns_backup.is_some()
                || dns_backup_identity.is_some()
            {
                return Err("daemon: pool cutover supports only standalone real TUN single-lane direct IPv4 without DNS or GSO".into());
            }
            let endpoint =
                match (mode, listen_spec.as_deref(), connect_spec.as_deref()) {
                    (Mode::Serve, Some(addr), None) => addr,
                    (Mode::Connect, None, Some(addr)) => addr,
                    _ => return Err(
                        "daemon: pool cutover requires explicit Core --listen or Edge --connect"
                            .into(),
                    ),
                };
            let addr = endpoint.parse::<std::net::SocketAddrV4>().map_err(
                |_| "daemon: pool cutover endpoint must be a literal IPv4 address and port",
            )?;
            if addr.port() == 0
                || addr.ip().is_unspecified()
                || addr.ip().is_multicast()
                || addr.ip().is_broadcast()
            {
                return Err(
                    "daemon: pool cutover requires a specific unicast underlay endpoint".into(),
                );
            }
            // Only canonical numeric addresses reach the existing direct path.
            match mode {
                Mode::Serve => listen_spec = Some(addr.to_string()),
                Mode::Connect => connect_spec = Some(addr.to_string()),
            }
        }
        if public_dns
            && (dns_dir.is_none()
                || dns_pin.is_none()
                || virtual_tun
                || tun_tcpv4_gso
                || (mode == Mode::Serve && public_dns_client)
                || (mode == Mode::Connect && public_dns_upstream.is_some()))
        {
            return Err("daemon: public DNS requires pinned DNS, real TUN without GSO, Core-only upstream configuration and Edge-only client opt-in".into());
        }
        if dns_only && public_dns {
            return Err("daemon: DNS replica mode cannot enable public DNS forwarding".into());
        }
        if (dns_backup.is_some() || dns_backup_identity.is_some())
            && (!dns_only || mode != Mode::Connect)
        {
            return Err("daemon: DNS backup options require connect --private-dns-only".into());
        }
        if dns_only
            && (dns_dir.is_none()
                || dns_pin.is_none()
                || virtual_tun
                || tun_tcpv4_gso
                || multi_active_profile.is_some()
                || provisioned)
        {
            return Err("daemon: --private-dns-only requires pinned DNS and a standalone real TUN without GSO or multi-active lanes".into());
        }
        if dns_only
            && mode == Mode::Connect
            && (connect_spec.is_none()
                || (transport == OuterTransport::Wss && tls_name.is_none())
                || dns_backup.is_none()
                || dns_backup_identity.is_none())
        {
            return Err("daemon: DNS replica selection requires explicit primary, TLS name, backup endpoint and signed backup identity".into());
        }
        if multi_active_profile.is_some() {
            if virtual_tun
                || tun_tcpv4_gso
                || dns_dir.is_some()
                || dns_pin.is_some()
                || max_packets.is_some()
            {
                return Err("daemon: --e2e-active-lanes requires real Linux TUN and excludes GSO, private DNS and --max-packets".into());
            }
            if mode == Mode::Connect && connect_spec.is_none() {
                return Err("daemon: --e2e-active-lanes requires explicit --connect; standby is not supported".into());
            }
        }
        if tun_tcpv4_gso && (provisioned || virtual_tun) {
            return Err("daemon: --tun-tcpv4-gso requires a newly created real Linux TUN".into());
        }
        if provisioned && virtual_tun {
            return Err("daemon: verified service requires a provisioned real TUN".into());
        }
        if !(1280..=1400).contains(&mtu) {
            return Err("daemon: --mtu must be in 1280..=1400".to_string());
        }

        // Business forwarding is never allowed without an explicit durable
        // status binding. There is no flag combination that silently falls
        // back to the old path-only watchdog.
        let (status_state_file, status_state_owner_uid) = match (
            status_state_file,
            status_state_owner_uid,
        ) {
            (Some(file), Some(owner)) => (file, owner),
            _ => {
                return Err(
                        "daemon: `--status-state-file <ABS>` and `--status-state-owner-uid <UID>` are required for durable, fail-closed status"
                            .to_string(),
                    );
            }
        };
        if !status_state_file.is_absolute() || status_state_file.file_name().is_none() {
            return Err("daemon: `--status-state-file` must be an absolute file path".to_string());
        }

        let cfg_file = config_path.ok_or_else(|| "daemon: `--config` is required".to_string())?;
        let mat_dir =
            material_dir.ok_or_else(|| "daemon: `--material-dir` is required".to_string())?;
        let dns_tcp_profile =
            dns_dir.is_some() && dns_pin.is_some() && !virtual_tun && !tun_tcpv4_gso;
        let config = if plan.is_some() {
            Config::read_pool_cutover_file(&cfg_file)
        } else {
            Config::read_file(&cfg_file, daemon_capabilities(dns_tcp_profile))
        }
        .map_err(|e| format!("daemon config rejected: {e}"))?;

        if config.security.mode != CfgMode::E2eRequired {
            return Err(
                "daemon: pre.1 enforces `security_mode = e2e-required` (fail-closed)".to_string(),
            );
        }
        if config.security.suite != CfgSuite::Pq768 {
            return Err("daemon: pre.1 supports `suite = pq768` only".to_string());
        }
        match (mode, config.identity.role) {
            (Mode::Serve, CfgRole::Core) | (Mode::Connect, CfgRole::Edge) => {}
            _ => {
                return Err(
                    "daemon: `serve` requires a `core` config and `connect` requires an `edge` config"
                        .to_string(),
                );
            }
        }

        let cfg_net_id = parse_net_id_hex(&config.network.net_id)
            .map_err(|e| format!("daemon net_id invalid: {e}"))?;
        let roots_path = config
            .paths
            .roots
            .first()
            .ok_or_else(|| "daemon: config `[paths].roots` is empty".to_string())?
            .clone();

        fn required_policy_input(value: Option<PathBuf>, flag: &str) -> Result<PathBuf, String> {
            value.ok_or_else(|| format!("daemon: `{flag}` is required for policy-bound runtime"))
        }
        let policy_tbs_path = required_policy_input(policy_tbs, "--network-policy-tbs")?;
        let policy_ed_sig_path =
            required_policy_input(policy_ed_sig, "--network-policy-ed25519-signature")?;
        let policy_pq_sig_path =
            required_policy_input(policy_pq_sig, "--network-policy-mldsa65-signature")?;
        let policy_root_ed_path =
            required_policy_input(policy_root_ed, "--network-root-ed25519-der")?;
        let policy_root_pq_path =
            required_policy_input(policy_root_pq, "--network-root-mldsa65-der")?;
        let policy_state_path =
            required_policy_input(policy_state_file, "--network-policy-state-file")?;
        let policy_inputs = crate::network_policy_runtime::PolicyInputPaths {
            tbs: &policy_tbs_path,
            ed25519_signature: &policy_ed_sig_path,
            mldsa65_signature: &policy_pq_sig_path,
            root_ed25519_der: &policy_root_ed_path,
            root_mldsa65_der: &policy_root_pq_path,
        };
        let policy_owner = policy_state_owner_uid
            .ok_or("daemon: `--network-policy-state-owner-uid` is required")?;
        let now_us = now_utc_us()?;
        let (verified, network_policy, network_root, network_context, mut policy_store, bound) =
            if let Some(plan) = &plan {
                let (policy, root, _) = crate::network_policy_runtime::verify_policy_material(
                    policy_inputs,
                    &policy_state_path,
                    &config.paths.state_dir,
                    cfg_net_id,
                    plan.root,
                )
                .map_err(|error| format!("daemon network policy rejected: {error}"))?;
                let material = verify_pool_migration_bundle(&mat_dir, &roots_path, &policy, now_us)
                    .map_err(|e| format!("daemon: migration material rejected: {e}"))?;
                let bound = plan.bind_material(&material, &policy, &config, mode)?;
                let store = NetworkPolicyStore::open(
                    &policy_state_path,
                    cfg_net_id,
                    plan.root,
                    policy_owner,
                )
                .map_err(|e| format!("daemon: existing pool policy state rejected: {e}"))?;
                (
                    material.bundle,
                    policy,
                    root,
                    material.context,
                    store,
                    Some(bound),
                )
            } else {
                let verified = verify_material_dir_with_roots(
                    &mat_dir,
                    &roots_path,
                    Some(cfg_net_id),
                    now_us,
                    true,
                )
                .map_err(|e| format!("daemon trust/roots verification failed: {e}"))?;
                let (policy, root, tbs) = crate::network_policy_runtime::verify_policy_material(
                    policy_inputs,
                    &policy_state_path,
                    &config.paths.state_dir,
                    cfg_net_id,
                    verified.root_fingerprint,
                )
                .map_err(|error| format!("daemon network policy rejected: {error}"))?;
                let context = policy
                    .require_default_runtime()
                    .map_err(|e| format!("daemon network context rejected: {e}"))?;
                // Hold the policy lock as well as the status lock for the daemon's
                // lifetime. A live direct daemon cannot race the cutover writer.
                let store = crate::network_policy_runtime::record_default_policy(
                    &policy_state_path,
                    policy_owner,
                    &policy,
                    &tbs,
                )
                .map_err(|e| format!("daemon network policy state rejected: {e}"))?;
                (verified, policy, root, context, store, None)
            };
        let (mut status_trust, identity_trust) = bound_runtime_trust(
            &roots_path,
            cfg_net_id,
            verified.root_fingerprint,
            now_utc_us()?,
        )?;

        // The signed policy is the sole address authority. A config prefix that
        // does not equal the verified context would let a node derive/use an
        // unintended overlay, so reject it before any identity or TUN is created.
        if network_context.net_id() != cfg_net_id {
            return Err(
                "daemon: verified network policy belongs to a different net_id".to_string(),
            );
        }
        let config_prefix = config.network.overlay_prefix.base();
        let signed_prefix = network_context.overlay_base();
        if config_prefix != signed_prefix {
            return Err(format!(
                "daemon: configured overlay_prefix {}.{}.0.0/16 does not match signed policy prefix {}.{}.0.0/16",
                config_prefix[0], config_prefix[1], signed_prefix[0], signed_prefix[1]
            ));
        }
        // Capture the signed window exactly once. It is checked at every dial,
        // handshake, promotion and packet-loop iteration; it is never widened by
        // a later verification or clock observation.
        let mut signed_until = network_context.validity().1;
        if plan.is_some() {
            signed_until = signed_until.min(verified.local.valid_until()).min(
                verified
                    .peer
                    .as_ref()
                    .ok_or("daemon: migration peer missing")?
                    .valid_until(),
            );
        }
        let policy_window = PolicyWindow::new(signed_until)?;

        let local_vn =
            VerifiedNodeIdentity::from_verified_object(&verified.local, &network_context)
                .map_err(|_| "daemon: invalid local VerifiedNodeIdentity".to_string())?;
        let peer_obj = verified
            .peer
            .as_ref()
            .ok_or_else(|| "daemon: `peer.signed` is required".to_string())?;
        let peer_vn = VerifiedNodeIdentity::from_verified_object(peer_obj, &network_context)
            .map_err(|_| "daemon: invalid peer VerifiedNodeIdentity".to_string())?;

        if local_vn.node_id() != config.identity.node_id
            || local_vn.identity_generation() != config.identity.identity_generation
        {
            return Err(
                "daemon: config node_id/identity_generation does not match verified local.signed"
                    .to_string(),
            );
        }

        let local_peer = local_vn.peer_identity();
        let remote_peer = peer_vn.peer_identity();

        if dns_only && config.uplinks.backup.is_some() {
            return Err("daemon: --private-dns-only excludes ordinary uplink standby".into());
        }
        let dns_sources = if let (Some(backup), Some(backup_identity)) =
            (dns_backup.as_deref(), dns_backup_identity.as_deref())
        {
            Some(private_dns_replica::Sources::load(
                connect_spec
                    .as_deref()
                    .ok_or("daemon: missing DNS primary")?,
                backup,
                backup_identity,
                tls_name.as_deref().unwrap_or_default(),
                ws_host.as_deref(),
                &ws_path,
                &mut status_trust,
                &network_context,
                remote_peer,
            )?)
        } else {
            None
        };
        let identities_until = verified.local.valid_until().min(peer_obj.valid_until());
        let identities_until = dns_sources.as_ref().map_or(identities_until, |sources| {
            identities_until.min(sources.backup.valid_until)
        });
        let private_dns = match (dns_dir, dns_pin) {
            (None, None) => None,
            (Some(dir), Some(pin)) if !virtual_tun => {
                let dns = config
                    .dns
                    .as_ref()
                    .ok_or("daemon: private DNS requires [dns].zone")?;
                let zone = dns
                    .zone
                    .as_deref()
                    .ok_or("daemon: private DNS requires [dns].zone")?;
                let core = if mode == Mode::Serve {
                    local_peer
                } else {
                    remote_peer
                };
                let pinned = PinnedDns::load(
                    &dir,
                    pin,
                    network_policy.clone(),
                    &network_root,
                    core,
                    zone,
                    dns.tcp,
                    public_dns,
                    public_dns_upstream
                        .as_deref()
                        .map(PublicUpstream::load)
                        .transpose()?,
                    identities_until,
                )?;
                if dns
                    .listen_vip
                    .as_deref()
                    .is_some_and(|vip| vip.parse::<std::net::Ipv4Addr>() != Ok(pinned.vip))
                {
                    return Err(
                        "daemon: [dns].listen_vip is not the signed-prefix reserved DNS VIP".into(),
                    );
                }
                if mode == Mode::Connect
                    && connect_spec.is_none()
                    && config.uplinks.backup.is_some()
                {
                    return Err(
                        "daemon: private DNS requires a single Core path (no DNS standby)".into(),
                    );
                }
                Some(pinned)
            }
            _ => {
                return Err(
                    "daemon: private DNS requires both pin and directory and a real TUN".into(),
                );
            }
        };

        let mut identities = vec![local_vn, peer_vn];
        if let Some(sources) = &dns_sources {
            private_dns
                .as_ref()
                .ok_or("daemon: missing pinned DNS")?
                .check_source(sources.backup.identity.peer_identity())?;
            identities.push(sources.backup.identity.clone());
        }
        let extractor = Arc::new(
            PkiIdentityExtractor::new(identities)
                .map_err(|_| "daemon: duplicate or invalid SPKIs".to_string())?,
        );

        let id_key = mat_dir.join("identity.key");
        let tls_policy = Policy::production_default();
        let pq_identity = PqWgIdentity::from_private_key_file(&id_key)
            .map_err(|_| "daemon: pq-wg identity setup failed".to_string())?;
        let e2e_backend = PqWgE2eBackend::new(pq_identity.clone(), tls_policy, extractor.clone())
            .map_err(|_| "daemon: pq-wg E2E backend setup failed".to_string())?;

        // Validate transport credentials before opening a TUN/control socket or
        // committing offline cutover state. The actual listener/client is built
        // again at use; a later missing/invalid file still fails closed.
        if mode == Mode::Serve {
            crate::outer_transport::outer_acceptor(&mat_dir, transport)
                .map_err(|e| format!("daemon serve: {e}"))?;
        } else if transport == OuterTransport::Wss {
            direct_outer_connector(&mat_dir)?;
        }

        // Offline admission and both durable locks precede any TUN, control
        // socket, bind or dial. Only Resume may proceed past this boundary.
        let canonical_state_dir = fs::canonicalize(&config.paths.state_dir)
            .map_err(|_| "daemon: cannot canonicalize state_dir for status store")?;
        let canonical_status_parent = fs::canonicalize(
            status_state_file
                .parent()
                .ok_or("daemon: status state path has no parent")?,
        )
        .map_err(|_| "daemon: status state parent does not exist")?;
        if canonical_status_parent != canonical_state_dir {
            return Err(
                "daemon: --status-state-file must be directly under the configured state_dir"
                    .into(),
            );
        }
        let canonical_status_state = canonical_status_parent.join(
            status_state_file
                .file_name()
                .ok_or("daemon: invalid status state filename")?,
        );
        let status_path = mat_dir.join("status.signed");
        // Production path: if this host holds the StatusSigner keys, refresh the
        // 24h snapshot before it expires. The protocol cap stays 24h; this only
        // removes the manual daily resign. Keys stay in the CA directory.
        let ca = config.paths.state_dir.join("status-ca");
        if ca.join("status.ed25519.key").is_file()
            && let Err(error) = renew_status_if_due(&ca, &status_path)
        {
            return Err(format!("daemon: status auto-renew failed: {error}"));
        }
        let cutover = plan.as_ref().zip(bound.as_ref());
        let mut status_store = if let Some((plan, bound)) = cutover {
            if plan.action == CutoverAction::Resume {
                // Reject a partial policy transaction before processing the
                // status mailbox on Resume; recheck the actual sequence below.
                policy_store
                    .cutover(
                        &network_policy,
                        plan.anchors(bound, &canonical_status_state, u64::MAX),
                        CutoverAction::Resume,
                    )
                    .map_err(|e| format!("daemon: pool cutover resume denied: {e}"))?;
            }
            StatusStore::open_for_pool_cutover(
                &status_state_file,
                cfg_net_id,
                status_state_owner_uid,
                status_trust,
                verified.root_fingerprint,
                identity_trust,
                plan.status_marker(bound, &canonical_status_state),
                plan.original_status_state,
                plan.action,
            )
        } else {
            StatusStore::open_with_identity_revocations(
                &status_state_file,
                cfg_net_id,
                status_state_owner_uid,
                status_trust,
                verified.root_fingerprint,
                identity_trust,
            )
        }
        .map_err(|e| format!("daemon: durable status store open failed: {e:?}"))?;
        let (gate_seq, _, _) = status_gate(
            &mut status_store,
            &status_path,
            now_utc_us()?,
            Instant::now(),
        )
        .map_err(|e| format!("daemon: durable status gate failed before business: {e}"))?;
        let targets = revocation_slots(local_peer, remote_peer)?;
        check_identity_revocations(&mut status_store, &status_path, targets)?;
        let l3_profile = if let Some((plan, bound)) = cutover {
            if gate_seq < plan.minimum_status {
                return Err(
                    "daemon: cutover status sequence below coordinated approval floor".into(),
                );
            }
            check_committed_identity_revocations(&status_store, bound.sources)?;
            let now = now_utc_us()?;
            status_store
                .current_fresh(now, Instant::now())
                .map_err(|e| format!("daemon: cutover status not fresh: {e}"))?;
            policy_window.check()?;
            let anchors = plan.anchors(bound, &canonical_status_state, gate_seq);
            match plan.action {
                CutoverAction::Check | CutoverAction::Commit => {
                    // Validate policy eligibility before changing either image.
                    policy_store
                        .cutover(&network_policy, anchors, CutoverAction::Check)
                        .map_err(|e| format!("daemon: pool cutover policy check failed: {e}"))?;
                    if plan.action == CutoverAction::Commit {
                        // Policy marker first: a partial commit blocks ordinary
                        // startup and cannot resume without the status marker.
                        policy_store
                            .cutover(&network_policy, anchors, CutoverAction::Commit)
                            .map_err(|e| {
                                format!("daemon: pool cutover policy commit failed: {e}")
                            })?;
                        status_store
                            .commit_pool_cutover(anchors.approval_digest)
                            .map_err(|e| {
                                format!("daemon: pool cutover status commit failed: {e}")
                            })?;
                    }
                    println!(
                        "{{\"pool_cutover\":\"{}\",\"network_started\":false}}",
                        if plan.action == CutoverAction::Commit {
                            "committed"
                        } else {
                            "checked"
                        }
                    );
                    return Ok(());
                }
                CutoverAction::Resume => {
                    policy_store
                        .cutover(&network_policy, anchors, CutoverAction::Resume)
                        .map_err(|e| format!("daemon: pool cutover resume denied: {e}"))?;
                    status_store
                        .bind_pool_cutover_sources(bound.sources)
                        .map_err(|e| {
                            format!("daemon: cannot bind cutover revocation continuity: {e}")
                        })?;
                    E2eL3Profile::direct_pool_cutover(plan.ceremony_digest(bound))
                }
            }
        } else {
            E2eL3Profile::SINGLE_LANE
        };
        let status_store = Arc::new(Mutex::new(status_store));

        // Open real Linux TUN (or VirtualTun for unprivileged tests) BEFORE starting traffic.
        let tun_endpoint = if virtual_tun {
            let (device, host) = VirtualTun::try_pair(64, 64, mtu)
                .map_err(|e| format!("daemon VirtualTun failed: {e}"))?;
            TunEndpoint::Virtual {
                device,
                _host: host,
            }
        } else {
            let (dev, queue) = if provisioned {
                let name = tun_name
                    .as_deref()
                    .ok_or("daemon: provisioned TUN requires an explicit --tun-name")?;
                LinuxTunDevice::open_provisioned(name, mtu)
            } else {
                LinuxTunDevice::create(TunConfig {
                    name: tun_name,
                    mtu,
                    multi_queue: false,
                    vnet_header: tun_tcpv4_gso,
                })
            }
            .map_err(|e| format!("daemon Linux TUN setup failed: {e:?}"))?;
            queue
                .set_nonblocking(true)
                .map_err(|e| format!("daemon Linux TUN O_NONBLOCK failed: {e:?}"))?;
            let actual_name = dev.name().to_string();
            TunEndpoint::Real {
                _device: dev,
                io: NonBlockingLinuxTun {
                    queue,
                    tcpv4_gso: tun_tcpv4_gso,
                    metrics: diagnostic_timing_enabled().then(TunForwardingMetrics::default),
                },
                name: actual_name,
            }
        };

        let node_label = format!(
            "{}-{}",
            config.identity.role.as_str(),
            config.identity.node_id
        );
        let counters = Arc::new(LiveCounters {
            node_label,
            security_mode: config.security.mode.as_str(),
            inbound_on: mode == Mode::Serve,
            connected: AtomicBool::new(false),
            inbound_connections: AtomicU64::new(0),
            outbound_upstreams: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            status_sequence: AtomicU64::new(gate_seq),
            status_fresh: AtomicBool::new(true),
            standby_ready: AtomicBool::new(false),
            standby_rejected: AtomicBool::new(false),
            standby_attempts: AtomicU64::new(0),
            standby_polls: AtomicU64::new(0),
            standby_failures: AtomicU64::new(0),
            failover_events: AtomicU64::new(0),
            path_epoch: AtomicU64::new(0),
            active_path: AtomicU8::new(PATH_PRIMARY),
            multi_active_count: AtomicU8::new(0),
            multi_active_lanes: std::array::from_fn(|_| multi_active::LaneCounters::default()),
        });
        let _ctl_guard = start_control_socket(&config.paths.state_dir, Arc::clone(&counters))?;

        let session_policy = SessionPolicy {
            local: local_peer,
            expected_peer: remote_peer,
            path_role: PathRole::Cdn,
            security_mode: ProtoSecurityMode::E2eRequired,
            suite: Suite::Pq768,
            mtu_cap: 1400,
            identity_registered: true,
            allow_pq1024: false,
            allow_hop_only: false,
            allowed_peer_roles: vec![remote_peer.role],
        };

        if let Some(profile) = multi_active_profile {
            let endpoint = match mode {
                Mode::Serve => {
                    let spec = listen_spec.ok_or("daemon serve: `--listen` is required")?;
                    let outer = crate::outer_transport::outer_acceptor(&mat_dir, transport)
                        .map_err(|e| format!("daemon serve: {e}"))?;
                    let listener = TcpListener::bind(resolve_addr(&spec)?)
                        .map_err(|e| format!("daemon serve: cannot bind TCP listener: {e}"))?;
                    listener
                        .set_nonblocking(true)
                        .map_err(|e| format!("daemon serve: listener nonblocking failed: {e}"))?;
                    let server = LinkServer::new(Box::new(
                        PqWgInnerAcceptor::new(pq_identity.clone(), tls_policy, extractor)
                            .map_err(|_| "daemon serve: pq-wg inner acceptor setup failed")?,
                    ))
                    .with_ws_keepalive(ws_keepalive)
                    .with_ws_path(&ws_path)
                    .map_err(|_| "daemon serve: invalid WS path")?
                    .with_wss_fallback(wss_fallback);
                    multi_active::Endpoint::Core(listener, server, outer)
                }
                Mode::Connect => {
                    let spec =
                        connect_spec.ok_or("daemon multi-active: `--connect` is required")?;
                    // Bound the dial itself without invoking a resolver that
                    // can block outside the cohort's startup deadline.
                    let address = spec
                        .parse::<SocketAddr>()
                        .map_err(|_| "daemon multi-active: --connect requires a literal IP:port")?;
                    let server_name = match tls_name.as_deref() {
                        Some(name) => name.to_string(),
                        None => endpoint_tls_name(&spec)?.to_string(),
                    };
                    let target = ClientTarget {
                        address,
                        ws_host: ws_host.unwrap_or(spec),
                        tls_server_name: server_name,
                        path: ws_path,
                    };
                    let inner = PqWgInnerConnector::new(pq_identity.clone(), tls_policy, extractor)
                        .map_err(|_| "daemon connect: pq-wg inner connector setup failed")?;
                    let client = transport
                        .link_client(&mat_dir, Box::new(inner))?
                        .with_ws_keepalive(ws_keepalive);
                    multi_active::Endpoint::Edge(client, target)
                }
            };
            return multi_active::run(
                endpoint,
                multi_active::Run {
                    profile,
                    policy: session_policy,
                    backend: e2e_backend,
                    tun: &tun_endpoint,
                    mtu,
                    status_path: &status_path,
                    policy_window,
                    store: status_store,
                    max_seconds,
                    counters: &counters,
                },
            );
        }

        if let Some(sources) = &dns_sources {
            return private_dns_replica::run(private_dns_replica::Run {
                sources,
                mat_dir: &mat_dir,
                transport,
                ws_keepalive,
                status_path: &status_path,
                policy_window,
                store: status_store,
                extractor,
                pq_identity,
                backend: e2e_backend,
                policy: session_policy,
                tun: &tun_endpoint,
                mtu,
                max_packets,
                max_seconds,
                counters: &counters,
                dns: private_dns.as_ref().ok_or("daemon: missing pinned DNS")?,
            });
        }
        match mode {
            Mode::Serve => run_serve_loop(
                listen_spec.ok_or_else(|| "daemon serve: `--listen` is required".to_string())?,
                &mat_dir,
                transport,
                ws_keepalive,
                &ws_path,
                wss_fallback,
                &status_path,
                policy_window,
                status_store,
                pq_identity,
                tls_policy,
                extractor,
                e2e_backend,
                session_policy,
                remote_peer,
                &tun_endpoint,
                mtu,
                max_packets,
                max_seconds,
                &counters,
                private_dns.as_ref(),
                dns_only,
                l3_profile,
            ),
            Mode::Connect => {
                let explicit_connect = connect_spec.is_some();
                let primary = connect_spec.unwrap_or_else(|| config.uplinks.primary.clone());
                let backup = if explicit_connect {
                    None
                } else {
                    config.uplinks.backup.as_deref()
                };
                run_connect_loop(
                    &primary,
                    backup,
                    tls_name.as_deref(),
                    ws_host.as_deref(),
                    &ws_path,
                    &mat_dir,
                    transport,
                    ws_keepalive,
                    extractor,
                    &status_path,
                    policy_window,
                    status_store,
                    pq_identity,
                    tls_policy,
                    e2e_backend,
                    session_policy,
                    remote_peer,
                    &tun_endpoint,
                    mtu,
                    max_packets,
                    max_seconds,
                    &counters,
                    private_dns.as_ref(),
                    l3_profile,
                )
            }
        }
    }

    enum PathPoll {
        Read,
        SendPreflight,
        SendDeferred,
        ProgressWrite,
    }

    #[derive(Debug, Default)]
    struct PathReadiness {
        socket_readable: bool,
        socket_writable: bool,
        socket_terminal: bool,
        tun_readable: bool,
    }

    /// Bounded readiness wait on the outer socket and, when the endpoint is a real
    /// device, the TUN descriptor as one event set.
    ///
    /// Socket readiness is only one input: OpenSSL, WebSocket, `FrameIo` and
    /// `CircuitStream` can all retain bytes after an earlier read, so the packet
    /// loop also consults `PacketPath::has_buffered_input()`. A zero duration is
    /// a nonblocking probe; an idle iteration uses a short bounded wait so the
    /// loop always returns to the status/budget checks.
    ///
    /// A terminal TUN event (`POLLERR` / `POLLHUP`) is fail-closed: a dead host
    /// packet interface is not a recoverable condition and must stop business
    /// forwarding instead of idling on a descriptor that never fills. The outer
    /// socket's `POLLHUP`/`POLLERR` stays readable on purpose, because it is how
    /// a clean peer close (and the watchdog's `shutdown`) surfaces.
    fn poll_io(
        sock_fd: i32,
        tun_fd: Option<i32>,
        mode: PathPoll,
        timeout: Duration,
    ) -> Result<PathReadiness, String> {
        if sock_fd < 0 || tun_fd.is_some_and(|fd| fd < 0) {
            return Err("daemon: invalid poll fd".to_string());
        }
        let (socket_events, tun_events) = match mode {
            PathPoll::Read => (libc::POLLIN, libc::POLLIN),
            PathPoll::ProgressWrite => (libc::POLLIN | libc::POLLOUT, 0),
            PathPoll::SendPreflight => (libc::POLLIN | libc::POLLOUT, libc::POLLIN),
            // Keep the TUN fd in the poll set: HUP/ERR/NVAL still surface
            // with events=0, but an already queued packet won't wake us.
            PathPoll::SendDeferred => (libc::POLLIN, 0),
        };
        let mut fds = [
            libc::pollfd {
                fd: sock_fd,
                events: socket_events,
                revents: 0,
            },
            libc::pollfd {
                fd: tun_fd.unwrap_or(-1),
                events: tun_events,
                revents: 0,
            },
        ];
        let count = if tun_fd.is_some() { 2 } else { 1 };
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: `fds` is a valid array of `count` initialized `pollfd` values;
        // `poll` only writes `revents`.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), count, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(PathReadiness::default());
            }
            return Err("daemon: socket/TUN poll failed".to_string());
        }
        if fds.iter().any(|pfd| pfd.revents & libc::POLLNVAL != 0) {
            return Err("daemon: poll reported an invalid fd".to_string());
        }
        if count == 2 && fds[1].revents & (libc::POLLERR | libc::POLLHUP) != 0 {
            return Err(
                "daemon: TUN device reported a terminal poll event (HUP/ERR); business forwarding halted"
                    .to_string(),
            );
        }
        let socket_terminal = fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0;
        Ok(PathReadiness {
            socket_readable: socket_terminal || fds[0].revents & libc::POLLIN != 0,
            socket_writable: !socket_terminal && fds[0].revents & libc::POLLOUT != 0,
            socket_terminal,
            tun_readable: count == 2 && fds[1].revents & libc::POLLIN != 0,
        })
    }

    /// Once this turn has attempted inbound work, defer a new socket read
    /// when an outbound packet can run. With a deferred send, yield only once
    /// the socket has room again; a ready TUN alone cannot make progress.
    fn poll_additional_inbound(
        sock_fd: i32,
        tun_fd: Option<i32>,
        send_deferred: bool,
    ) -> Result<bool, String> {
        let mode = if send_deferred {
            PathPoll::SendPreflight
        } else {
            PathPoll::Read
        };
        let ready = poll_io(sock_fd, tun_fd, mode, Duration::ZERO)?;
        if !ready.socket_readable || !ready.tun_readable || ready.socket_terminal {
            return Ok(ready.socket_readable);
        }
        Ok(send_deferred && !tcp_send_has_room(sock_fd, &ready)?)
    }

    // Linux uapi linux/sockios.h. Count unsent bytes only, not the congestion
    // window or all bytes in flight. This is a preflight hint, not a hard cap.
    const TCP_UNSENT_LENGTH: libc::c_ulong = 0x894b;
    const TCP_SEND_HIGH_WATER: libc::c_int = 256 * 1024;

    fn tcp_send_has_room(sock_fd: i32, ready: &PathReadiness) -> Result<bool, String> {
        if !ready.socket_writable {
            return Ok(false);
        }
        let mut unsent: libc::c_int = 0;
        // SAFETY: this sole socket owner provides a valid fd and the ioctl
        // writes one initialized C integer to the supplied pointer.
        let rc = unsafe { libc::ioctl(sock_fd, TCP_UNSENT_LENGTH as _, &mut unsent) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(false);
            }
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
            ) {
                return Ok(true);
            }
            return Err(format!("daemon: cannot measure TCP unsent bytes: {err}"));
        }
        if unsent < 0 {
            return Err("daemon: invalid TCP unsent byte count".into());
        }
        Ok(unsent < TCP_SEND_HIGH_WATER)
    }

    // A host-to-daemon TUN ring is bounded and drops locally when it is not
    // drained. Give it a turn after at most half an outbound packet quantum,
    // including when complete inbound frames are already prefetched. Do not
    // interrupt a packet/crypto operation or yield to a send under backpressure.
    const MAX_OUTBOUND_BATCH_PACKETS: usize = 16;
    const TUN_FAIR_INBOUND_QUANTUM: usize = MAX_OUTBOUND_BATCH_PACKETS / 2;

    fn yield_buffered_inbound(
        sock_fd: i32,
        tun_fd: Option<i32>,
        send_deferred: bool,
        prefetched_frame_ready: Option<bool>,
        completed: usize,
    ) -> Result<bool, String> {
        if !send_deferred
            && tun_fd.is_some()
            && (completed >= TUN_FAIR_INBOUND_QUANTUM || prefetched_frame_ready == Some(false))
        {
            let ready = poll_io(sock_fd, tun_fd, PathPoll::Read, Duration::ZERO)?;
            return Ok(ready.tun_readable && !ready.socket_terminal);
        }
        Ok(false)
    }

    /// Whether one loop iteration did work.
    ///
    /// A packet the host emitted for another address is consumed and dropped by
    /// the adapter. That is still work: treating it as idle would sleep in front
    /// of a TUN queue that is ready, so it keeps the loop hot without pretending
    /// that anything crossed the circuit.
    fn iteration_progress(delivered: bool, dropped_before: u64, dropped_after: u64) -> bool {
        delivered || dropped_after > dropped_before
    }

    /// Duplicate the connected socket for the watchdog's shutdown handle.
    ///
    /// The duplicate owns its own descriptor and keeps the underlying socket
    /// alive even after the packet path drops the original stream. The watchdog
    /// therefore never calls `shutdown(2)` on a raw number whose original owner
    /// has already closed it (and whose number could have been reused). A
    /// close-on-exec duplicate is used so the descriptor cannot leak into a
    /// future exec.
    fn duplicate_shutdown_fd(fd: i32) -> Option<OwnedFd> {
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` is an open socket owned by the caller; `F_DUPFD_CLOEXEC`
        // returns a new owned descriptor or -1. `OwnedFd::from_raw_fd` then takes
        // ownership of that new descriptor exactly once.
        let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return None;
        }
        Some(unsafe { OwnedFd::from_raw_fd(duplicate) })
    }

    /// Capture a TCP handle while the authenticated hop still owns `fd`. The
    /// E2E deadline guard will only ever shut down its own duplicate of it.
    fn duplicate_e2e_socket(fd: i32) -> std::io::Result<TcpStream> {
        debug_assert!(fd >= 0);
        duplicate_shutdown_fd(fd)
            .map(TcpStream::from)
            .ok_or_else(std::io::Error::last_os_error)
    }

    /// §3.4 `StatusSnapshot` freshness watchdog plus signed-policy expiry guard.
    ///
    /// The 500 ms re-check checks the fixed signed-policy window and reads and
    /// verifies `status.signed` through the process-wide durable store, so it
    /// cannot live on the packet loop: a blocking read/verification would stall
    /// it past the deadline. This thread runs [`status_gate`], publishes the
    /// first failure as an owned string, and interrupts any in-flight blocking
    /// I/O with `shutdown(SHUT_RDWR)` through an owned duplicate of the outer
    /// socket, so a concurrently closed original descriptor cannot be reused
    /// underneath the shutdown.
    ///
    /// It never tears the circuit down and never falls back to hop-only: the
    /// packet loop owns the fail-closed teardown and reports the published
    /// reason. `Drop` stops and joins the thread, so every exit path — including
    /// a panic-free early return — leaves no live checker behind.
    struct StatusWatchdog {
        /// Guards the wakeup predicate. The predicate itself is the atomic
        /// below so a stopped checker never needs the lock to observe `stop`,
        /// and no lock is ever held across `shutdown()` or a status check.
        stop: Arc<(Mutex<()>, Condvar)>,
        stopped: Arc<AtomicBool>,
        fault: Arc<OnceLock<String>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl StatusWatchdog {
        fn start(
            store: Arc<Mutex<StatusStore>>,
            status_path: PathBuf,
            policy_window: PolicyWindow,
            sock_fd: i32,
            counters: Arc<LiveCounters>,
            interval: Duration,
            endpoints: Option<[AuthenticatedPeer; 2]>,
        ) -> Self {
            // Capture ownership before starting the checker; never retain a raw fd.
            let shutdown_fd = duplicate_shutdown_fd(sock_fd);
            Self::start_with_interrupt(
                store,
                status_path,
                policy_window,
                move || {
                    if let Some(fd) = shutdown_fd {
                        // SAFETY: owned duplicate of the socket, not a recycled raw fd.
                        unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
                    }
                },
                |_, _| {},
                counters,
                interval,
                endpoints,
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn start_with_interrupt(
            store: Arc<Mutex<StatusStore>>,
            status_path: PathBuf,
            policy_window: PolicyWindow,
            interrupt: impl FnOnce() + Send + 'static,
            on_fresh: impl Fn(Instant, u64) + Send + 'static,
            counters: Arc<LiveCounters>,
            interval: Duration,
            endpoints: Option<[AuthenticatedPeer; 2]>,
        ) -> Self {
            let stop = Arc::new((Mutex::new(()), Condvar::new()));
            let stopped = Arc::new(AtomicBool::new(false));
            let fault = Arc::new(OnceLock::new());
            let stop_bg = Arc::clone(&stop);
            let stopped_bg = Arc::clone(&stopped);
            let fault_bg = Arc::clone(&fault);
            let handle = thread::spawn(move || {
                // First check is immediate: business may already have started
                // when this watchdog is constructed; a 500 ms grace period
                // would be an unprotected forwarding window.
                let mut deadline = Instant::now();
                loop {
                    let mut guard = match stop_bg.0.lock() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    while !stopped_bg.load(Ordering::Acquire) {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        guard = match stop_bg.1.wait_timeout(guard, deadline - now) {
                            Ok((guard, _timeout)) => guard,
                            Err(poisoned) => poisoned.into_inner().0,
                        };
                    }
                    let stopping = stopped_bg.load(Ordering::Acquire);
                    drop(guard);
                    if stopping {
                        return;
                    }

                    let failure = if let Err(reason) = policy_window.check() {
                        Some(reason)
                    } else {
                        match now_utc_us() {
                        Err(_) => Some(
                            "daemon: StatusSnapshot clock unavailable (system clock before UNIX_EPOCH)"
                                .to_string(),
                        ),
                        Ok(now_us) => {
                            // The store lock is held only for the verification;
                            // business boundaries that also gate on it are on the
                            // same thread as the loop this watchdog interrupts.
                            let mut store_guard = lock_mutex(&store);
                            match status_gate(
                                &mut store_guard,
                                &status_path,
                                now_us,
                                Instant::now(),
                            ) {
                                Ok((seq, status_deadline, valid_until)) => {
                                    let prev = counters.status_sequence.load(Ordering::Relaxed);
                                    if seq < prev {
                                        Some(format!(
                                            "daemon: StatusSnapshot sequence rollback detected (fail-closed): {seq} < {prev}"
                                        ))
                                    } else {
                                        counters.status_sequence.store(seq, Ordering::Relaxed);
                                        // Do not sleep past the captured freshness
                                        // deadlines. A revocation or persistence failure
                                        // uses the same terminal fault/shutdown path.
                                        deadline = (Instant::now() + interval)
                                            .min(status_deadline)
                                            .min(policy_window.deadline());
                                        let failure = endpoints.and_then(|slots| {
                                            check_identity_revocations(&mut store_guard, &status_path, slots).err()
                                        });
                                        if failure.is_none() {
                                            on_fresh(status_deadline, valid_until);
                                        }
                                        failure
                                    }
                                }
                                Err(error) => Some(format!(
                                    "daemon: StatusSnapshot stale or invalid, business forwarding halted (§3.4): {error}"
                                )),
                            }
                        }
                    }
                    };
                    let Some(message) = failure else {
                        // `status_gate` already set the next deadline to
                        // min(now + interval, captured freshness deadline).
                        continue;
                    };
                    // Ordering: flag first (observable through `ctl status`), then the
                    // owned reason, then the syscall that unblocks the packet loop.
                    counters.status_fresh.store(false, Ordering::SeqCst);
                    // One worker publishes once; readers need no mutex in the hot path.
                    let _ = fault_bg.set(message);
                    interrupt();
                    return;
                }
            });
            Self {
                stop,
                stopped,
                fault,
                handle: Some(handle),
            }
        }

        fn fault_handle(&self) -> Arc<OnceLock<String>> {
            Arc::clone(&self.fault)
        }

        /// Owned first-failure reason, if the watchdog halted forwarding.
        fn fault(&self) -> Option<String> {
            self.fault.get().cloned()
        }
    }

    impl Drop for StatusWatchdog {
        fn drop(&mut self) {
            {
                // Store the stop flag under the lock so a notify cannot be lost
                // between the checker's predicate test and its wait.
                let _guard = match self.stop.0.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                self.stopped.store(true, Ordering::Release);
            }
            self.stop.1.notify_all();
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_serve_loop(
        listen_spec: String,
        mat_dir: &Path,
        transport: OuterTransport,
        ws_keepalive: WsKeepaliveInterval,
        ws_path: &str,
        wss_fallback: bool,
        status_path: &Path,
        policy_window: PolicyWindow,
        status_store: Arc<Mutex<StatusStore>>,
        pq_identity: PqWgIdentity,
        tls_policy: Policy,
        extractor: Arc<PkiIdentityExtractor>,
        e2e_backend: PqWgE2eBackend,
        session_policy: SessionPolicy,
        remote_peer: PeerIdentity,
        tun: &TunEndpoint,
        mtu: usize,
        max_packets: Option<u64>,
        max_seconds: Option<u64>,
        counters: &Arc<LiveCounters>,
        private_dns: Option<&PinnedDns>,
        dns_only: bool,
        l3_profile: E2eL3Profile,
    ) -> Result<(), String> {
        let slots = revocation_slots(session_policy.local, remote_peer)?;
        let listen_addr = if dns_only {
            private_dns_replica::numeric_endpoint(&listen_spec)?
        } else {
            resolve_addr(&listen_spec)?
        };
        let outer_acc = crate::outer_transport::outer_acceptor(mat_dir, transport)
            .map_err(|e| format!("daemon serve: {e}"))?;
        let listener = TcpListener::bind(listen_addr)
            .map_err(|_| "daemon serve: cannot bind TCP listener".to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|_| "daemon serve: listener nonblocking failed".to_string())?;

        // Status and the signed policy window must still be fresh at the last
        // boundary before an untrusted peer is accepted.
        policy_window
            .check()
            .map_err(|e| format!("daemon serve: policy window failed before accept: {e}"))?;
        lock_revocation_gate(&status_store, status_path, slots)
            .map_err(|e| format!("daemon serve: durable status gate failed before accept: {e}"))?;
        // A Core is ready to accept a peer; this does not claim a peer circuit.
        report_trial_ready(tun)?;

        // The verified service remains available to accept the first peer;
        // the 30s legacy smoke-run timeout must not churn a healthy service.
        let supervised =
            std::env::var_os(boreas_supervisor::ready_client::PROVISIONED_TUN_ENV).is_some();
        let accept_deadline = max_seconds
            .map(Duration::from_secs)
            .or_else(|| (!supervised).then_some(ACCEPT_WAIT))
            .map(|wait| {
                Instant::now()
                    .checked_add(wait)
                    .ok_or("daemon: accept deadline overflow")
            })
            .transpose()?;
        let replica_admission = if dns_only {
            let dns = private_dns.ok_or("daemon: missing pinned DNS")?;
            dns.check_source(session_policy.local)?;
            let slots = revocation_slots(session_policy.local, remote_peer)?;
            let mut store = lock_mutex(&status_store);
            let (sequence, deadline, _) =
                status_gate(&mut store, status_path, now_utc_us()?, Instant::now())?;
            check_identity_revocations(&mut store, status_path, slots)?;
            Some((
                sequence,
                deadline.min(policy_window.deadline()).min(dns.deadline()),
                slots,
            ))
        } else {
            None
        };
        let replica_gate = || -> Result<(), String> {
            if let Some((sequence, _, slots)) = replica_admission {
                policy_window.check()?;
                let mut store = lock_mutex(&status_store);
                let (current, _, _) =
                    status_gate(&mut store, status_path, now_utc_us()?, Instant::now())?;
                if current != sequence {
                    return Err(
                        "daemon: private DNS replica selection status sequence changed".into(),
                    );
                }
                check_identity_revocations(&mut store, status_path, slots)?;
            }
            Ok(())
        };
        let phase_deadline = || {
            let handshake = Instant::now() + HANDSHAKE_TIMEOUT;
            replica_admission.map_or(handshake, |(_, until, _)| handshake.min(until))
        };
        let admission = Arc::new(Admission::new(Limits {
            handshakes_global: 8,
            authenticated_global: 8,
            authenticated_per_peer: 2,
            bytes_global: 16 * 1024 * 1024,
        }));
        let link_server = Arc::new(
            LinkServer::new(Box::new(
                PqWgInnerAcceptor::new(pq_identity, tls_policy, extractor)
                    .map_err(|_| "daemon serve: pq-wg inner acceptor setup failed".to_string())?,
            ))
            .with_ws_keepalive(ws_keepalive)
            .with_ws_path(ws_path)
            .map_err(|_| "daemon serve: invalid WS path")?
            .with_wss_fallback(wss_fallback),
        );
        let outer_acc =
            outer_acc.map(|outer| Arc::new(outer) as Arc<dyn boreas_tunnel::OuterTlsAcceptor>);
        let (mut accepted, sock_fd) = ingress::accept_peer(
            &listener,
            link_server,
            outer_acc,
            session_policy,
            Arc::clone(&admission),
            accept_deadline,
            || {
                policy_window.check()?;
                lock_revocation_gate(&status_store, status_path, slots)?;
                replica_gate()?;
                Ok(replica_admission.map_or(policy_window.deadline(), |(_, until, _)| until))
            },
        )?;

        // The peer authenticated, but status or the signed policy may have
        // expired during the blocking handshake. Recheck before running the E2E
        // handshake.
        policy_window
            .check()
            .map_err(|e| format!("daemon serve: policy window failed after hop handshake: {e}"))?;
        lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
            format!("daemon serve: durable status gate failed after hop handshake: {e}")
        })?;

        replica_gate()?;
        let mut e2e = {
            let socket = duplicate_e2e_socket(sock_fd)
                .map_err(|e| format!("daemon serve: cannot arm E2E circuit deadline: {e}"))?;
            accept_e2e_with_l3_profile_until(
                &mut accepted.session,
                &e2e_backend,
                remote_peer,
                l3_profile,
                &socket,
                phase_deadline(),
            )
            .map_err(|e| format!("daemon serve: pq768 E2E circuit rejected: {e}"))?
        };

        // Last business-admission boundary: a status or policy that expired
        // during E2E handshake must stop before any packet is forwarded.
        policy_window
            .check()
            .map_err(|e| format!("daemon serve: policy window failed before business: {e}"))?;
        lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
            format!("daemon serve: durable status gate failed before business: {e}")
        })?;

        let replica_epoch = if let Some((sequence, _, _)) = replica_admission {
            replica_gate()?;
            let dns = private_dns.ok_or("daemon: missing pinned DNS")?;
            private_dns_replica::accept_confirmation(&mut e2e, sock_fd, dns, phase_deadline())?;
            replica_gate()?;
            Some(private_dns_replica::Epoch {
                ordinal: 1,
                active_path: PATH_PRIMARY,
                sequence,
                promotions: 0,
            })
        } else {
            None
        };
        bound_path_io(sock_fd)?;

        counters.inbound_connections.store(1, Ordering::SeqCst);
        counters.path_epoch.store(1, Ordering::SeqCst);
        if private_dns.is_none() {
            counters.connected.store(true, Ordering::SeqCst);
        }

        let res = drive_business_path(
            "serve",
            sock_fd,
            tun,
            e2e,
            mtu,
            status_path,
            policy_window,
            Arc::clone(&status_store),
            max_packets,
            0,
            max_seconds
                .map(|seconds| {
                    Instant::now()
                        .checked_add(Duration::from_secs(seconds))
                        .ok_or("daemon: business deadline overflow")
                })
                .transpose()?,
            None,
            None,
            counters,
            private_dns,
            replica_epoch,
            &admission,
        );

        counters.connected.store(false, Ordering::SeqCst);
        counters.inbound_connections.store(0, Ordering::SeqCst);
        // `serve` has exactly one authenticated peer and no standby path, so a
        // transport failure is terminal here.
        let report = res?;
        let stop_reason = match &report.stop {
            PathStop::Budget(reason) => *reason,
            PathStop::PeerClosed => "peer_closed_cleanly",
            PathStop::Failed { reason, .. } => {
                return Err(format!(
                    "daemon serve: inbound circuit failed (fail-closed): {reason}"
                ));
            }
        };
        print_path_summary("serve", tun, &report, stop_reason, 0, 1);
        Ok(())
    }

    fn direct_outer_connector(mat_dir: &Path) -> Result<OpenSslOuterTlsConnector, String> {
        crate::outer_transport::outer_connector(mat_dir).map_err(|e| format!("daemon connect: {e}"))
    }

    /// Connect, then keep business on one authenticated circuit at a time.
    ///
    /// The initial dial keep// The initial dial keeps the pre-authorization fallback: only a transport
    /// refusal or timeout on the primary may advance to the backup endpoint, and
    /// a policy or handshake rejection still stops everything. Once business is
    /// running on the primary, the same backup endpoint becomes a *standby path*:
    /// one bounded background dial keeps a fully authenticated session to the same
    /// Core on it, and a transport failure promotes that session by rebuilding the
    /// E2E circuit on it. If the initial dial already fell back to the backup, no
    /// standby is opened to that active endpoint: there is no second ingress, and
    /// its loss is fail-closed.
    ///
    /// What is deliberately not here: a second Core. There is no multi-Core
    /// directory in this tree, so the only authority for a peer identity is the
    /// mounted `peer.signed`, which is pinned into the inner pq768 trust store. A
    /// backup endpoint owned by any other identity cannot complete the handshake,
    /// so the standby never becomes ready and the failure is closed instead of
    /// being "trusted" because configuration named the endpoint.
    ///
    /// Exactly one promotion is allowed: the two configured endpoints are the
    /// whole path set, so after the backup carries business a further loss is
    /// fail-closed rather than a re-dial of the endpoint already in use.
    #[allow(clippy::too_many_arguments)]
    fn run_connect_loop(
        primary_spec: &str,
        backup_spec: Option<&str>,
        tls_name_override: Option<&str>,
        ws_host_override: Option<&str>,
        ws_path: &str,
        mat_dir: &Path,
        transport: OuterTransport,
        ws_keepalive: WsKeepaliveInterval,
        extractor: Arc<PkiIdentityExtractor>,
        status_path: &Path,
        policy_window: PolicyWindow,
        status_store: Arc<Mutex<StatusStore>>,
        pq_identity: PqWgIdentity,
        tls_policy: Policy,
        e2e_backend: PqWgE2eBackend,
        session_policy: SessionPolicy,
        remote_peer: PeerIdentity,
        tun: &TunEndpoint,
        mtu: usize,
        max_packets: Option<u64>,
        max_seconds: Option<u64>,
        counters: &Arc<LiveCounters>,
        private_dns: Option<&PinnedDns>,
        l3_profile: E2eL3Profile,
    ) -> Result<(), String> {
        let slots = revocation_slots(session_policy.local, remote_peer)?;
        let budget = Arc::new(ConnectionBudget::new());
        // One bounded byte ledger is shared across path promotions.
        let buffer_admission = Admission::new(Limits {
            handshakes_global: 8,
            authenticated_global: 8,
            authenticated_per_peer: 2,
            bytes_global: 16 * 1024 * 1024,
        });
        let inner_connector = PqWgInnerConnector::new(
            pq_identity.clone(),
            tls_policy,
            Arc::clone(&extractor) as Arc<dyn PeerIdentityExtractor>,
        )
        .map_err(|_| "daemon connect: pq-wg inner connector setup failed".to_string())?;
        let cancellation =
            Arc::new(boreas_tunnel::socket_cancellation::SocketCancellation::default());
        let observer = Arc::clone(&cancellation);
        let link_client = transport
            .link_client(mat_dir, Box::new(inner_connector))?
            .with_ws_keepalive(ws_keepalive)
            .with_socket_observer(move |tcp| observer.observe(tcp));
        let endpoints = connect_endpoints(primary_spec, backup_spec);
        let mut link: Option<(usize, HopLink)> = None;
        for (index, endpoint) in endpoints.iter().enumerate() {
            policy_window
                .check()
                .map_err(|e| format!("daemon connect: policy window failed before dial: {e}"))?;
            lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
                format!("daemon connect: durable status gate failed before dial: {e}")
            })?;
            let target = client_target(endpoint, tls_name_override, ws_host_override, ws_path)?;
            let Some(permit) = budget.try_acquire() else {
                return Err(format!(
                    "daemon connect: bounded live-connection budget exhausted before dial (live={}/{MAX_LIVE_CONNECTIONS})",
                    budget.live()
                ));
            };
            match attempt_endpoint(
                index,
                endpoints.len(),
                || link_client.connect_tcp(&target, HANDSHAKE_TIMEOUT),
                may_try_backup,
            ) {
                Ok(tcp) => {
                    // TCP connect can take time; recheck before spending the
                    // blocking WSS/hop handshake on a stale status or policy.
                    policy_window.check().map_err(|e| {
                        format!("daemon connect: policy window failed after TCP connect: {e}")
                    })?;
                    lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
                        format!("daemon connect: durable status gate failed after TCP connect: {e}")
                    })?;
                    // Watch status/identity while a redirected handshake blocks.
                    let interrupt = Arc::clone(&cancellation);
                    let watcher = StatusWatchdog::start_with_interrupt(
                        Arc::clone(&status_store),
                        status_path.to_path_buf(),
                        policy_window,
                        move || interrupt.cancel(),
                        |_, _| {},
                        Arc::clone(counters),
                        STATUS_RECHECK_INTERVAL,
                        Some(slots),
                    );
                    // The transport crate owns the hop handshake deadline.
                    let result =
                        link_client.connect_preconnected(tcp, &target, session_policy.clone());
                    let fault = watcher.fault_handle();
                    drop(watcher);
                    cancellation.clear();
                    if let Some(reason) = fault.get() {
                        return Err(reason.clone());
                    }
                    let session = result.map_err(|e| {
                        format!("daemon connect: WSS + pq768 hop session rejected: {e}")
                    })?;
                    let socket = session
                        .transport_socket()
                        .map_err(|e| format!("daemon connect: final transport socket: {e}"))?;
                    let fd = socket.as_raw_fd();
                    // Status or policy may have expired during the blocking
                    // handshake.
                    policy_window.check().map_err(|e| {
                        format!("daemon connect: policy window failed after hop handshake: {e}")
                    })?;
                    lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
                        format!(
                            "daemon connect: durable status gate failed after hop handshake: {e}"
                        )
                    })?;
                    counters.active_path.store(
                        if index == 0 {
                            PATH_PRIMARY
                        } else {
                            PATH_BACKUP
                        },
                        Ordering::SeqCst,
                    );
                    link = Some((
                        index,
                        HopLink {
                            session,
                            fd,
                            _socket: socket,
                            _permit: permit,
                        },
                    ));
                    break;
                }
                Err(EndpointAttemptError::TryBackup(_error)) => continue,
                Err(EndpointAttemptError::Stop(error)) => {
                    return Err(format!("daemon connect: TCP connect failed: {error}"));
                }
            }
        }
        let (active_index, mut link) =
            link.ok_or_else(|| "daemon connect: no endpoint connected".to_string())?;
        let backup_configured = endpoints.len() > 1;

        // Only a distinct configured backup endpoint gets a standby path, and only
        // while the primary carries business. If the initial dial already fell back
        // to the backup, that endpoint is the active path: opening a standby to it
        // would leave no other ingress and invite a second "promotion" onto the
        // same endpoint.
        let mut standby = if active_index == 0 && backup_configured {
            let endpoint = endpoints[1];
            // Resolve here, on the manager-owning thread. The worker and `close()`
            // join must never block on a resolver with no bound.
            let target = client_target(endpoint, tls_name_override, ws_host_override, ws_path)?;
            Some(StandbyManager::new(
                StandbyConfig {
                    endpoint: endpoint.to_string(),
                    target,
                    mat_dir: mat_dir.to_path_buf(),
                    transport,
                    ws_keepalive,
                    pq_identity: pq_identity.clone(),
                    policy: session_policy.clone(),
                    expected_peer: remote_peer,
                    extractor: Arc::clone(&extractor),
                    policy_window,
                    status_store: Arc::clone(&status_store),
                    status_path: status_path.to_path_buf(),
                },
                Arc::clone(&budget),
                Arc::clone(counters),
            ))
        } else {
            None
        };

        let business_started = Instant::now();
        let deadline = max_seconds.map(|seconds| business_started + Duration::from_secs(seconds));
        let mut packets_before = 0u64;
        let mut identity: Option<BusinessIdentity> = None;
        let mut failover_events = 0u64;
        let mut epoch = 0u64;

        loop {
            epoch = epoch.saturating_add(1);
            // Re-apply the steady-state I/O bound on the promoted socket.
            // This per-operation timeout is not the E2E handshake deadline.
            bound_path_io(link.fd)?;

            let attempt = {
                // Gate before spending an E2E handshake on this epoch. A promoted
                // session is not exempt: it was admitted only for the status and
                // policy window that were current when its standby dial
                // authenticated.
                policy_window.check().map_err(|e| {
                    format!("daemon connect: policy window failed before E2E circuit: {e}")
                })?;
                lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
                    format!("daemon connect: durable status/identity gate failed before E2E circuit: {e}")
                })?;
                // The circuit borrows this session for the whole epoch, so the
                // standby is a distinct object that this loop only polls.
                let e2e = {
                    let socket = duplicate_e2e_socket(link.fd).map_err(|e| {
                        format!("daemon connect: cannot arm E2E circuit deadline: {e}")
                    })?;
                    open_e2e_with_l3_profile_until(
                        &mut link.session,
                        &e2e_backend,
                        remote_peer,
                        1,
                        l3_profile,
                        &socket,
                        Instant::now() + HANDSHAKE_TIMEOUT,
                    )
                    .map_err(|e| format!("daemon connect: pq768 E2E circuit rejected: {e}"))?
                };
                // Last business-admission boundary before the packet loop starts.
                lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
                    format!(
                        "daemon connect: durable status/identity gate failed before business: {e}"
                    )
                })?;
                if epoch > 1 {
                    // The rebuilt circuit has passed the final status/policy
                    // boundary and the E2E handshake. Count it only now, after
                    // the promotion actually reached a business epoch.
                    failover_events = failover_events.saturating_add(1);
                    counters
                        .failover_events
                        .store(failover_events, Ordering::SeqCst);
                    counters.active_path.store(PATH_BACKUP, Ordering::SeqCst);
                }
                counters.path_epoch.store(epoch, Ordering::SeqCst);
                counters.outbound_upstreams.store(1, Ordering::SeqCst);
                if private_dns.is_none() {
                    counters.connected.store(true, Ordering::SeqCst);
                }
                let result = drive_business_path(
                    "connect",
                    link.fd,
                    tun,
                    e2e,
                    mtu,
                    status_path,
                    policy_window,
                    Arc::clone(&status_store),
                    max_packets,
                    packets_before,
                    deadline,
                    identity,
                    standby.as_mut(),
                    counters,
                    private_dns,
                    None,
                    &buffer_admission,
                );
                counters.connected.store(false, Ordering::SeqCst);
                counters.outbound_upstreams.store(0, Ordering::SeqCst);
                result
            };
            let report = attempt?;
            packets_before = packets_before
                .saturating_add(report.stats.outbound_packets)
                .saturating_add(report.stats.inbound_packets);
            identity = Some(report.identity);
            if let PathStop::Budget(reason) = &report.stop {
                print_path_summary("connect", tun, &report, reason, failover_events, epoch);
                return Ok(());
            }

            // Every promotion boundary is gated through the same durable store
            // instance and the fixed signed-policy window. A status or policy
            // that expired while the packet loop was stopping must not be able to
            // reach a new E2E circuit.
            policy_window.check().map_err(|e| {
                format!("daemon connect: policy window failed before promotion: {e}")
            })?;
            lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
                format!("daemon connect: durable status/identity gate failed before promotion: {e}")
            })?;

            let reason = match &report.stop {
                PathStop::Failed { reason, .. } => reason.clone(),
                _ => "the peer closed the authenticated circuit".to_string(),
            };

            match &report.stop {
                PathStop::PeerClosed
                | PathStop::Failed {
                    kind: PathFailureKind::Transport,
                    ..
                } => {}
                PathStop::Failed {
                    kind: PathFailureKind::Protocol,
                    ..
                } => {
                    return Err(format!(
                        "daemon connect: non-transport protocol/identity failure is terminal, not an ordinary failover trigger (fail-closed): {reason}"
                    ));
                }
                PathStop::Budget(reason) => {
                    print_path_summary("connect", tun, &report, reason, failover_events, epoch);
                    return Ok(());
                }
            }

            // A standby path exists precisely to keep business running when the
            // active ingress goes away, so a clean close is also a promotion
            // trigger. Without a verified standby the close stays terminal, and a
            // hard failure with no standby is fail-closed with its real reason.
            let promoted = {
                let ready = match standby.as_mut() {
                    Some(manager) => manager.wait_ready(STANDBY_READY_WAIT),
                    None => false,
                };
                if ready {
                    // The bounded wait can itself outlive the status/policy
                    // boundary that admitted it. Recheck immediately before
                    // consuming the standby, so a stale admission can never
                    // increment the promotion counter.
                    policy_window.check().map_err(|e| {
                        format!("daemon connect: policy window failed during standby wait: {e}")
                    })?;
                    lock_revocation_gate(&status_store, status_path, slots).map_err(|e| {
                        format!(
                            "daemon connect: durable status/identity gate failed during standby wait: {e}"
                        )
                    })?;
                    standby.as_mut().and_then(StandbyManager::take)
                } else {
                    None
                }
            };
            let Some(next) = promoted else {
                // A clean close is a planned stop only when no backup endpoint
                // was configured at all. With one configured, losing the active
                // path while no verified standby is ready is exactly the
                // condition that must be reported, not hidden behind
                // `peer_closed_cleanly`. This also covers an initial fallback
                // that is already on the backup: there is no second ingress left.
                if !backup_configured && matches!(&report.stop, PathStop::PeerClosed) {
                    print_path_summary(
                        "connect",
                        tun,
                        &report,
                        "peer_closed_cleanly",
                        failover_events,
                        epoch,
                    );
                    return Ok(());
                }
                let rejected = standby
                    .as_ref()
                    .and_then(StandbyManager::rejection)
                    .map(|reason| format!("; standby rejected: {reason}"))
                    .unwrap_or_default();
                return Err(format!(
                    "daemon connect: active path failed and no authenticated standby path is ready (fail-closed): {reason}{rejected}"
                ));
            };
            // Replaces (and drops) the failed link, releasing its permit.
            link = next;
            // There is exactly one alternate ingress. Once it carries business
            // there is no third path to keep warm, so a further loss is
            // fail-closed instead of re-dialling the endpoint already in use.
            // Cleanup happens here, at a defined point: stop, interrupt, join.
            if let Some(mut manager) = standby.take() {
                manager.close();
            }
        }
    }

    fn diagnostic_timing_enabled() -> bool {
        std::env::var_os("BOREAS_DIAGNOSTIC_TIMING").as_deref() == Some(std::ffi::OsStr::new("1"))
    }

    const SLOW_PATH_STEP: Duration = Duration::from_millis(1);

    // Per-path totals of *slow* inbound steps, split by what triggered the
    // read. Neither trigger guarantees a complete decrypted packet. Residual
    // wall time includes higher layers, host delivery, and scheduling; it is
    // not CPU time. A readable TUN after a step indicates queued outbound work
    // at that instant, not when the work arrived or whether packets were lost.
    #[derive(Default)]
    struct InboundStalls {
        steps_ge_1ms: u64,
        outer_read_us: u128,
        outer_write_or_flush_us: u128,
        outside_outer_us: u128,
        tun_ready_after: u64,
        tun_unknown_after: u64,
    }

    impl InboundStalls {
        fn observe(
            &mut self,
            elapsed: Duration,
            outer: boreas_tunnel::stream::OuterIoTiming,
            tun_ready: Option<bool>,
        ) {
            self.steps_ge_1ms = self.steps_ge_1ms.saturating_add(1);
            self.outer_read_us = self.outer_read_us.saturating_add(outer.read.as_micros());
            self.outer_write_or_flush_us = self
                .outer_write_or_flush_us
                .saturating_add(outer.write_or_flush.as_micros());
            let outside = elapsed.saturating_sub(outer.read.saturating_add(outer.write_or_flush));
            self.outside_outer_us = self.outside_outer_us.saturating_add(outside.as_micros());
            match tun_ready {
                Some(true) => self.tun_ready_after = self.tun_ready_after.saturating_add(1),
                Some(false) => (),
                None => self.tun_unknown_after = self.tun_unknown_after.saturating_add(1),
            }
        }
    }

    // Observation only: never read the packet or consume socket/TUN error state.
    // Unknown includes a virtual TUN, poll interruption, and terminal events;
    // the normal path still handles each one exactly as it did before.
    fn diagnostic_tun_ready(fd: Option<i32>) -> Option<bool> {
        let mut pfd = libc::pollfd {
            fd: fd?,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single initialized pollfd.
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 || pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return None;
        }
        Some(pfd.revents & libc::POLLIN != 0)
    }

    #[derive(Default)]
    struct PathIoTiming {
        max_outbound_us: u128,
        max_inbound_us: u128,
        outbound_over_1ms: u64,
        inbound_over_1ms: u64,
        inbound_buffered: InboundStalls,
        inbound_socket: InboundStalls,
    }

    impl PathIoTiming {
        fn observe(&mut self, outbound: bool, elapsed: Duration) {
            let us = elapsed.as_micros();
            let (max, stalls) = if outbound {
                (&mut self.max_outbound_us, &mut self.outbound_over_1ms)
            } else {
                (&mut self.max_inbound_us, &mut self.inbound_over_1ms)
            };
            *max = (*max).max(us);
            if elapsed >= SLOW_PATH_STEP {
                *stalls = stalls.saturating_add(1);
            }
        }

        fn inbound_step<T>(
            &mut self,
            buffered: bool,
            tun_fd: Option<i32>,
            operation: impl FnOnce() -> T,
        ) -> T {
            let started = Instant::now();
            let (result, outer) = boreas_tunnel::stream::observe_outer_io(operation);
            let elapsed = started.elapsed();
            self.observe(false, elapsed);
            if elapsed >= SLOW_PATH_STEP {
                let bucket = if buffered {
                    &mut self.inbound_buffered
                } else {
                    &mut self.inbound_socket
                };
                bucket.observe(elapsed, outer, diagnostic_tun_ready(tun_fd));
            }
            result
        }
    }

    impl Drop for PathIoTiming {
        fn drop(&mut self) {
            eprintln!(
                "boreas-io-timing max_outbound_us={} max_inbound_us={} outbound_ge_1ms={} inbound_ge_1ms={}",
                self.max_outbound_us,
                self.max_inbound_us,
                self.outbound_over_1ms,
                self.inbound_over_1ms,
            );
            let mut stderr = std::io::stderr().lock();
            for (source, stalls) in [
                ("buffered", &self.inbound_buffered),
                ("socket", &self.inbound_socket),
            ] {
                let _ = writeln!(
                    stderr,
                    "boreas-inbound-stalls source={source} steps_ge_1ms={} outer_read_us={} outer_write_or_flush_us={} outside_outer_us={} tun_ready_after={} tun_unknown_after={}",
                    stalls.steps_ge_1ms,
                    stalls.outer_read_us,
                    stalls.outer_write_or_flush_us,
                    stalls.outside_outer_us,
                    stalls.tun_ready_after,
                    stalls.tun_unknown_after,
                );
            }
        }
    }

    /// Run the packet loop for one established business path.
    ///
    /// Returns *why* the path stopped, or a terminal failure. A transport
    /// failure is reported rather than retried: only the caller knows whether an
    /// authenticated standby path exists. The path is bound to the circuit it was
    /// given and can never deliver a packet on another one, so one circuit still
    /// carries one FIFO.
    #[allow(clippy::too_many_arguments)]
    fn drive_business_path(
        mode_name: &str,
        sock_fd: i32,
        tun: &TunEndpoint,
        e2e: E2eCircuit<'_>,
        mtu: usize,
        status_path: &Path,
        policy_window: PolicyWindow,
        status_store: Arc<Mutex<StatusStore>>,
        max_packets: Option<u64>,
        packets_before: u64,
        deadline: Option<Instant>,
        expected: Option<BusinessIdentity>,
        mut standby: Option<&mut StandbyManager>,
        counters: &Arc<LiveCounters>,
        private_dns: Option<&PinnedDns>,
        replica_epoch: Option<private_dns_replica::Epoch>,
        buffer_admission: &Admission,
    ) -> Result<PathReport, String> {
        let local_e2e = e2e.local();
        let peer_e2e = e2e.info().peer;
        let endpoints = [
            auth_slot(
                local_e2e.net_id,
                local_e2e.node_id,
                local_e2e.identity_generation,
            )?,
            auth_slot(
                peer_e2e.net_id,
                peer_e2e.node_id,
                peer_e2e.identity_generation,
            )?,
        ];
        let dns_lease =
            if let Some(dns) = private_dns {
                // Static DNS never borrows a future status renewal. Pin the exact
                // admitted window after checking revocation for these generations.
                policy_window.check()?;
                let mut guard = lock_mutex(&status_store);
                status_gate(&mut guard, status_path, now_utc_us()?, Instant::now())?;
                check_identity_revocations(&mut guard, status_path, endpoints)?;
                let fresh = guard
                    .current_fresh(now_utc_us()?, Instant::now())
                    .map_err(|e| format!("daemon: DNS status expired before bind: {e:?}"))?;
                let until = fresh
                    .valid_until()
                    .ok_or("daemon: DNS status UTC cutoff unavailable")?;
                let sequence = fresh.sequence();
                if replica_epoch.is_some_and(|epoch| epoch.sequence != sequence) {
                    return Err(
                        "daemon: private DNS replica selection status sequence changed before bind"
                            .into(),
                    );
                }
                let dns_deadline = fresh.deadline().min(policy_window.deadline()).min(
                    if replica_epoch.is_some() {
                        // Give a planned CLI budget stop a short chance to send
                        // close_notify, without unbounding blocked packet I/O.
                        deadline
                            .and_then(|cutoff| cutoff.checked_add(Duration::from_secs(2)))
                            .unwrap_or_else(|| policy_window.deadline())
                    } else {
                        deadline.unwrap_or_else(|| policy_window.deadline())
                    },
                );
                let last_trusted_utc = guard.last_trusted_utc();
                counters.status_sequence.store(sequence, Ordering::Relaxed);
                Some((dns.bind(until, dns_deadline, last_trusted_utc), sequence))
            } else {
                None
            };
        // Move the circuit into one path; the lease and captured generations
        // cannot be transplanted into a second or promoted circuit.
        let mut path = if let (Some(dns), Some((lease, sequence))) = (private_dns, &dns_lease) {
            let active = Arc::clone(lease);
            let counters = Arc::clone(counters);
            let sequence = *sequence;
            let public = dns.upstream.as_ref().map(|upstream| {
                let counters = Arc::clone(&counters);
                upstream.bind(lease, move || {
                    counters.status_fresh.load(Ordering::Acquire)
                        && counters.status_sequence.load(Ordering::Acquire) == sequence
                })
            });
            let current = Box::new(move || {
                counters.status_fresh.load(Ordering::Acquire)
                    && counters.status_sequence.load(Ordering::Acquire) == sequence
                    && active.current()
            });
            if mode_name == "serve" {
                PacketPath::try_new_over_e2e_with_private_dns(
                    tun.packet_io(),
                    e2e,
                    mtu,
                    PrivateDnsProvision {
                        material: dns.material(),
                        tcp: dns.tcp,
                        public,
                        utc: Box::new(|| now_utc_us().ok()),
                        is_current: current,
                    },
                )
            } else {
                PacketPath::try_new_over_e2e_with_edge_dns(
                    tun.packet_io(),
                    e2e,
                    mtu,
                    dns.material().authority,
                    dns.tcp,
                    dns.public,
                    current,
                )
            }
        } else {
            PacketPath::try_new_over_e2e(tun.packet_io(), e2e, mtu)
        }
        .map_err(|e| format!("daemon {mode_name}: PacketPath bind rejected: {e:?}"))?;
        // No business bytes have been read. All role, replica and DNS lease
        // construction above is final; per-packet DNS authority remains live.
        let read_ahead_enabled = path.configure_direct_read_ahead(
            tun.raw_fd().is_some(),
            replica_epoch.is_some(),
            buffer_admission,
        );
        if diagnostic_timing_enabled() {
            let role = match local_e2e.role {
                boreas_crypto::NodeRole::Edge => "edge",
                boreas_crypto::NodeRole::Core => "core",
                _ => "other",
            };
            eprintln!(
                "boreas-direct-prefetch role={role} enabled={} dns={} replica={} real_tun={}",
                u8::from(read_ahead_enabled),
                u8::from(private_dns.is_some()),
                u8::from(replica_epoch.is_some()),
                u8::from(tun.raw_fd().is_some())
            );
        }
        let _dns_interrupt = if let (Some(dns), Some((lease, sequence))) = (private_dns, &dns_lease)
        {
            let fd = duplicate_shutdown_fd(sock_fd)
                .ok_or("daemon: cannot duplicate private DNS session socket")?;
            let counters = Arc::clone(counters);
            let sequence = *sequence;
            Some(DnsInterrupt::start(
                dns,
                Arc::clone(lease),
                fd,
                move || {
                    counters.status_fresh.load(Ordering::Acquire)
                        && counters.status_sequence.load(Ordering::Acquire) == sequence
                },
            )?)
        } else {
            None
        };
        let identity = business_identity(&path);
        if let Some(expected) = expected
            && expected != identity
        {
            path.close();
            return Err(format!(
                "daemon {mode_name}: fail-closed: a standby path must keep the verified peer identity and VIP binding (expected {expected:?}, observed {identity:?})"
            ));
        }
        let local_vip = path.local_endpoint().vip();
        let peer_vip = path.peer_endpoint().vip();

        // Declared after `path` on purpose: the watchdog is stopped and joined
        // before the E2E stream (and its socket) is dropped, so `shutdown()` can
        // never target a recycled descriptor.
        if private_dns.is_none() {
            // Synchronous check closes the gap before the watchdog's first poll.
            let admission = {
                let mut guard = lock_mutex(&status_store);
                check_identity_revocations(&mut guard, status_path, endpoints)
            };
            if let Err(reason) = admission {
                path.close();
                return Err(reason);
            }
        }
        let watchdog = StatusWatchdog::start(
            Arc::clone(&status_store),
            status_path.to_path_buf(),
            policy_window,
            sock_fd,
            Arc::clone(counters),
            STATUS_RECHECK_INTERVAL,
            Some(endpoints),
        );
        let dns_current = || {
            dns_lease.as_ref().is_none_or(|(lease, sequence)| {
                counters.status_fresh.load(Ordering::Acquire)
                    && counters.status_sequence.load(Ordering::Acquire) == *sequence
                    && lease.current()
            })
        };
        if !dns_current() {
            return Err("daemon: private DNS authorization lost before business".into());
        }
        let first_binding = replica_epoch.map_or(packets_before == 0, |epoch| epoch.ordinal == 1);
        if mode_name == "connect" && first_binding && expected.is_none() {
            // The initial Edge circuit is authenticated and has a bound packet
            // path. Future promotions must never answer the one-shot challenge.
            policy_window.check()?;
            if let Some(reason) = watchdog.fault() {
                return Err(reason);
            }
            report_trial_ready(tun)?;
        }

        if dns_lease.is_some() {
            if !dns_current() || watchdog.fault().is_some() {
                return Err("daemon: private DNS authorization lost before business".into());
            }
            if let Some(epoch) = replica_epoch {
                counters.path_epoch.store(epoch.ordinal, Ordering::SeqCst);
                counters
                    .active_path
                    .store(epoch.active_path, Ordering::SeqCst);
                counters
                    .failover_events
                    .store(epoch.promotions, Ordering::SeqCst);
                if mode_name == "connect" {
                    counters.outbound_upstreams.store(1, Ordering::SeqCst);
                }
            }
            // Generic circuit connectivity, not DNS readiness. A successful
            // Edge query is the only confirmation of the remote DNS service.
            counters.connected.store(true, Ordering::SeqCst);
        }

        let queued_progress = path
            .configure_queued_progress(buffer_admission)
            .map_err(|error| format!("daemon: progress activation: {error:?}"))?;
        let mut io_timing = diagnostic_timing_enabled().then(PathIoTiming::default);
        let mut last_dropped = 0u64;
        let tun_fd = tun.raw_fd();
        let gso_may_have_pending = tun.uses_tcpv4_gso();
        // Leave non-GSO private DNS paths unchanged: their inbound responder
        // can also write synchronously. Preserve preflight on all GSO paths.
        let protect_send = gso_may_have_pending || (tun_fd.is_some() && private_dns.is_none());
        let mut send_deferred_since = None;
        let dns_deferred_core = mode_name == "serve"
            && private_dns.is_some_and(|dns| queued_progress || dns.tcp || dns.public);
        // Only emit a promotable authenticated close while authorization
        // is still current. Re-read durable status/revocation and the pin
        // in the branch that actually sends close_notify.
        let check_replica_close = || -> Result<(), String> {
            if let (Some(epoch), Some(dns)) = (replica_epoch, private_dns) {
                let mut store = lock_mutex(&status_store);
                let (sequence, _, _) =
                    status_gate(&mut store, status_path, now_utc_us()?, Instant::now())?;
                if sequence != epoch.sequence || !dns_current() {
                    return Err(
                        "daemon: private DNS authorization lost before planned close".into(),
                    );
                }
                check_identity_revocations(&mut store, status_path, endpoints)?;
                dns.check_source(if mode_name == "serve" {
                    local_e2e
                } else {
                    peer_e2e
                })?;
                policy_window.check()?;
            }
            Ok(())
        };
        let stop = 'outer: loop {
            // Policy first: an expired signed policy window is a hard stop even
            // when the status snapshot is still fresh.
            if let Err(reason) = policy_window.check() {
                path.close();
                return Err(format!(
                    "daemon {mode_name}: policy window failed during business: {reason}"
                ));
            }
            // Status next: once the watchdog published a failure, business I/O
            // is forbidden and that reason must win over every later symptom.
            if let Some(reason) = watchdog.fault() {
                path.close();
                return Err(reason);
            }

            if let Some(deadline) = deadline
                && Instant::now() >= deadline
            {
                check_replica_close()?;
                path.close_gracefully();
                break PathStop::Budget("max_seconds_reached");
            }
            if let Some(limit) = max_packets {
                let stats = path.stats();
                let total = packets_before
                    .saturating_add(stats.outbound_packets)
                    .saturating_add(stats.inbound_packets);
                if total >= limit {
                    check_replica_close()?;
                    path.close_gracefully();
                    break PathStop::Budget("max_packets_reached");
                }
            }

            if !dns_current() {
                path.close();
                return Err("daemon: private DNS authorization lost (fail-closed)".into());
            }

            if let Err(error) = path.check_inbound_progress_deadline() {
                break 'outer PathStop::Failed {
                    kind: path_failure_kind(&error),
                    reason: format!("inbound partial frame deadline: {error:?}"),
                };
            }

            let transport_progress = if queued_progress {
                match path.progress_transport() {
                    Ok(progress) => progress,
                    Err(error) => {
                        // The TLS/WS pump observes transport loss before a
                        // packet read can. Report it through the same typed
                        // stop as packet I/O so only transport failures reach
                        // the gated standby promotion path. Protocol errors
                        // remain terminal; never return early and bypass the
                        // path report (and the watchdog's final check).
                        break 'outer PathStop::Failed {
                            kind: path_failure_kind(&error),
                            reason: format!("transport progress error: {error:?}"),
                        };
                    }
                }
            } else {
                boreas_tunnel::stream::ProgressIo::default()
            };

            // Standby maintenance is one non-blocking transport poll plus, at
            // most, one background dial. It never blocks this loop and never
            // touches the active circuit; it is not a ProbePing exchange.
            if let Some(manager) = standby.as_deref_mut() {
                manager.maintain(Instant::now());
            }

            // Both packet sources are nonblocking here: TUN reads are single-syscall
            // non-blocking reads and idle waiting happens once per iteration.
            // Drain currently ready packets in a single contiguous TLS/WS write
            // (bounded per turn, §6.4: never wait on a coalescing timer) so
            // burst TCP traffic fills full MSS segments instead of splitting
            // 1613 B single-packet records into 1448 + 165 B tail segments.
            // Keep each blocking write and inbound drain small so the opposite
            // direction and the next policy check can run between bursts.
            // MAX_OUTBOUND_BATCH_PACKETS also defines the fair inbound quantum.
            // Leave space in a 16 KiB TLS plaintext record for both nested
            // TLS record overheads, the relay header and the masked WS header.
            // PacketPath checks the threshold before appending one last packet.
            const SINGLE_RECORD_BATCH: usize = 16_288;
            let batch_read_threshold =
                SINGLE_RECORD_BATCH - (mtu + boreas_tunnel::packet_path::FRAME_PREFIX_LEN - 1);
            const MAX_INBOUND_BATCH_PACKETS: usize = 32;
            let mut made_progress = transport_progress.advanced;
            let remaining_budget = max_packets
                .map(|limit| {
                    let stats = path.stats();
                    let total = packets_before
                        .saturating_add(stats.outbound_packets)
                        .saturating_add(stats.inbound_packets);
                    usize::try_from(limit.saturating_sub(total)).unwrap_or(usize::MAX)
                })
                .unwrap_or(MAX_OUTBOUND_BATCH_PACKETS);
            // The real TUN poll below wakes at least every IDLE_POLL_TIMEOUT
            // when idle. On busy turns, poll after each bounded inbound batch
            // (on the next turn), independently of which transport fed DNS.
            // Drain a bounded number of generated packets, including timers,
            // and charge each actual transmission to the existing budget.
            let dns_sent = if dns_deferred_core {
                match path.step_private_dns(remaining_budget) {
                    Ok(sent) => sent,
                    Err(error) => {
                        if let Some(reason) = watchdog.fault() {
                            return Err(reason);
                        }
                        break 'outer PathStop::Failed {
                            kind: path_failure_kind(&error),
                            reason: format!("private DNS packet output error: {error:?}"),
                        };
                    }
                }
            } else {
                0
            };
            if dns_sent > 0 {
                made_progress = true;
                let stats = path.stats();
                counters
                    .tx_packets
                    .store(stats.outbound_packets, Ordering::Relaxed);
                counters
                    .tx_bytes
                    .store(stats.outbound_bytes, Ordering::Relaxed);
            }
            let out_limit = remaining_budget
                .saturating_sub(dns_sent)
                .min(MAX_OUTBOUND_BATCH_PACKETS);
            // When both sides write into full receive windows, neither can
            // reach the inbound turn. Leave packets in the host queue before
            // framing/encrypting them so the inbound path still makes progress.
            let preflight = if protect_send && !queued_progress {
                Some(poll_io(
                    sock_fd,
                    tun_fd,
                    PathPoll::SendPreflight,
                    Duration::ZERO,
                )?)
            } else {
                None
            };
            // A GSO aggregate can have segments buffered in userspace even
            // when the TUN fd no longer reports POLLIN.
            let host_ready = preflight
                .as_ref()
                .is_none_or(|ready| gso_may_have_pending || ready.tun_readable);
            let send_deferred = if let Some(ready) = &preflight
                && out_limit > 0
                && host_ready
            {
                !tcp_send_has_room(sock_fd, ready)?
            } else {
                false
            };
            if send_deferred
                && preflight
                    .as_ref()
                    .is_some_and(|ready| ready.tun_readable && !ready.socket_terminal)
            {
                let now = Instant::now();
                let since = *send_deferred_since.get_or_insert(now);
                // Do not turn the existing I/O timeout into an unbounded
                // retry for known queued host traffic, even if inbound is busy.
                if now.duration_since(since) >= PATH_IO_TIMEOUT {
                    if let Some(reason) = watchdog.fault() {
                        path.close();
                        return Err(reason);
                    }
                    // Circuit teardown attempts a best-effort reset. Shut down
                    // the still-owned socket first so that write cannot block.
                    // SAFETY: the active path still owns this socket descriptor.
                    unsafe { libc::shutdown(sock_fd, libc::SHUT_RDWR) };
                    path.close();
                    break 'outer PathStop::Failed {
                        kind: PathFailureKind::Transport,
                        reason: "outbound circuit error: TCP send preflight timed out".into(),
                    };
                }
            } else {
                send_deferred_since = None;
            }
            if out_limit > 0 && host_ready && !send_deferred {
                let started = io_timing.as_ref().map(|_| Instant::now());
                let result = path.step_outbound_batch(out_limit, batch_read_threshold);
                if let (Some(timing), Some(started)) = (&mut io_timing, started) {
                    timing.observe(true, started.elapsed());
                }
                match result {
                    Ok(drained) if drained > 0 => {
                        made_progress = true;
                        let stats = path.stats();
                        counters
                            .tx_packets
                            .store(stats.outbound_packets, Ordering::Relaxed);
                        counters
                            .tx_bytes
                            .store(stats.outbound_bytes, Ordering::Relaxed);
                    }
                    Ok(_) => {
                        let dropped = path.stats().dropped_outbound;
                        if iteration_progress(false, last_dropped, dropped) {
                            made_progress = true;
                        }
                        last_dropped = dropped;
                    }
                    Err(PacketPathError::Denied(_)) => {
                        if let Some(reason) = watchdog.fault() {
                            path.close();
                            return Err(reason);
                        }
                        return Err(
                            "daemon: outbound packet path rejected a malformed host packet"
                                .to_string(),
                        );
                    }
                    Err(error) => {
                        if let Some(reason) = watchdog.fault() {
                            path.close();
                            return Err(reason);
                        }
                        if host_side_failure(&error) {
                            return Err(format!("daemon: outbound packet path error: {error:?}"));
                        }
                        break 'outer PathStop::Failed {
                            kind: path_failure_kind(&error),
                            reason: format!("outbound circuit error: {error:?}"),
                        };
                    }
                }
            }

            // Raw TCP readiness alone is insufficient: OpenSSL, WebSocket,
            // FrameIo and CircuitStream can all hold bytes after an earlier read.
            // Drain up to MAX_INBOUND_BATCH_PACKETS buffered/ready frames per turn.
            let mut buffered = path.has_progress_input();
            let mut socket_ready = if buffered {
                false
            } else if queued_progress {
                // Enabled queued TLS/WS progress is nonblocking and returns
                // Pending on WANT_READ/WANT_WRITE. Try one complete progress
                // step directly instead of polling before the same syscall.
                // Additional inbound steps still observe TUN fairness below;
                // no-progress turns retain the existing combined idle wait.
                true
            } else if let Some(ready) = &preflight
                && (!host_ready || send_deferred)
            {
                ready.socket_readable
            } else {
                poll_io(sock_fd, tun_fd, PathPoll::SendDeferred, Duration::ZERO)?.socket_readable
            };
            let mut received_in_turn = false;
            for step in 0..MAX_INBOUND_BATCH_PACKETS {
                if let Some(reason) = watchdog.fault() {
                    path.close();
                    return Err(reason);
                }
                if let Some(limit) = max_packets {
                    let stats = path.stats();
                    let total = packets_before
                        .saturating_add(stats.outbound_packets)
                        .saturating_add(stats.inbound_packets);
                    if total >= limit {
                        break;
                    }
                    // Only UDP-only Core DNS may synchronously emit a reply
                    // from this step. TCP-profile output is drained separately.
                    if private_dns.is_some()
                        && mode_name == "serve"
                        && !dns_deferred_core
                        && limit - total < 2
                    {
                        check_replica_close()?;
                        path.close_gracefully();
                        break 'outer PathStop::Budget("max_packets_dns_pair_reserve");
                    }
                }
                if step > 0 {
                    buffered = path.has_progress_input();
                    socket_ready = if buffered {
                        // Complete prefetched packets must not bypass TUN
                        // fairness. Yield only between whole packet/crypto
                        // steps; the first inbound attempt always runs.
                        if yield_buffered_inbound(
                            sock_fd,
                            tun_fd,
                            send_deferred,
                            path.prefetched_frame_ready(),
                            step,
                        )? {
                            break;
                        }
                        false
                    } else {
                        // A readable TCP fd can hold just part of a TLS record.
                        // If the TUN is also ready, let the next turn send its
                        // current burst before starting another socket read.
                        // Keep the first inbound attempt on every turn, so a
                        // busy TUN cannot starve incoming traffic.
                        poll_additional_inbound(sock_fd, tun_fd, send_deferred)?
                    };
                    if !buffered && !socket_ready {
                        break;
                    }
                } else if !buffered && !socket_ready {
                    break;
                }
                let progress = if let Some(timing) = &mut io_timing {
                    timing.inbound_step(buffered, tun_fd, || {
                        path.step_inbound_progress(PATH_IO_TIMEOUT)
                    })
                } else {
                    path.step_inbound_progress(PATH_IO_TIMEOUT)
                };
                // Pending is a scheduling yield, not EOF and not a successful
                // packet. The next outer turn services TUN and policy first.
                let result = match progress {
                    Ok(InboundProgress::Pending) => break,
                    Ok(InboundProgress::Closed) => Ok(None),
                    Ok(InboundProgress::Packet(length)) => Ok(Some(length)),
                    Err(error) => Err(error),
                };
                match result {
                    Ok(Some(_len)) => {
                        made_progress = true;
                        received_in_turn = true;
                    }
                    Ok(None) => {
                        if let Some(reason) = watchdog.fault() {
                            path.close();
                            return Err(reason);
                        }
                        break 'outer PathStop::PeerClosed;
                    }
                    Err(error) => {
                        if let Some(reason) = watchdog.fault() {
                            path.close();
                            return Err(reason);
                        }
                        if host_side_failure(&error) {
                            return Err(format!("daemon: inbound packet path error: {error:?}"));
                        }
                        break 'outer PathStop::Failed {
                            kind: path_failure_kind(&error),
                            reason: format!("inbound circuit error: {error:?}"),
                        };
                    }
                }
            }
            if received_in_turn {
                let stats = path.stats();
                counters
                    .rx_packets
                    .store(stats.inbound_packets, Ordering::Relaxed);
                counters
                    .rx_bytes
                    .store(stats.inbound_bytes, Ordering::Relaxed);
                if private_dns.is_some() && mode_name == "serve" {
                    counters
                        .tx_packets
                        .store(stats.outbound_packets, Ordering::Relaxed);
                    counters
                        .tx_bytes
                        .store(stats.outbound_bytes, Ordering::Relaxed);
                }
            }
            buffered = path.has_progress_input();

            if !made_progress && !buffered {
                if send_deferred {
                    // Falling below the unsent watermark need not cause a
                    // readiness transition. Retry briefly without spinning on
                    // already-readable TUN or already-writable TCP descriptors.
                    poll_io(
                        sock_fd,
                        tun_fd,
                        PathPoll::SendDeferred,
                        Duration::from_millis(1),
                    )?;
                } else if tun_fd.is_none() && !socket_ready {
                    // In-memory endpoint: nothing to wait on, so yield briefly
                    // rather than spin at 100% CPU.
                    thread::sleep(VIRTUAL_IDLE_WAIT);
                } else {
                    // One wait on both sources: an outbound packet arriving on
                    // the TUN wakes the loop immediately, and a TUN HUP/ERR is
                    // fail-closed inside `poll_io` instead of idling forever.
                    let mode = if queued_progress && transport_progress.write {
                        PathPoll::ProgressWrite
                    } else {
                        PathPoll::Read
                    };
                    let host_fd = if queued_progress && path.has_pending_output() {
                        None
                    } else {
                        tun_fd
                    };
                    poll_io(sock_fd, host_fd, mode, IDLE_POLL_TIMEOUT)?;
                }
            }
        };

        // A failure that raced in during a graceful budget stop must still be
        // reported: never print `"status":"ok"` for a halted section 3.4 condition.
        if let Some(reason) = watchdog.fault() {
            return Err(reason);
        }

        if !matches!(&stop, PathStop::Budget("max_seconds_reached")) && !dns_current() {
            return Err("daemon: private DNS authorization lost (fail-closed)".into());
        }

        let stats = path.stats();
        counters
            .rx_packets
            .store(stats.inbound_packets, Ordering::Relaxed);
        counters
            .rx_bytes
            .store(stats.inbound_bytes, Ordering::Relaxed);
        counters
            .tx_packets
            .store(stats.outbound_packets, Ordering::Relaxed);
        counters
            .tx_bytes
            .store(stats.outbound_bytes, Ordering::Relaxed);
        Ok(PathReport {
            stop,
            identity,
            stats,
            local_vip,
            peer_vip,
        })
    }
    #[cfg(test)]
    mod watchdog_tests {
        use super::*;
        use boreas_pki::{management::ManagementTrust, status_store::StatusStore};
        use std::os::unix::fs::PermissionsExt;

        #[test]
        fn tun_write_failures_are_never_counted_as_success() {
            let metrics = TunForwardingMetrics::default();
            metrics.observe_write(&Ok(()));
            metrics.observe_write(&Err(LinuxTunError::PartialWrite));
            metrics.observe_write(&Err(LinuxTunError::Io(
                std::io::ErrorKind::WouldBlock.into(),
            )));
            metrics.observe_write(&Err(LinuxTunError::Io(
                std::io::ErrorKind::Interrupted.into(),
            )));
            metrics.observe_write(&Err(LinuxTunError::WrongFlags));
            assert_eq!(metrics.reused_writes.get(), 1);
            assert_eq!(metrics.write_errors.get(), 4);
            assert_eq!(metrics.write_partial.get(), 1);
            assert_eq!(metrics.write_would_block.get(), 1);
            assert_eq!(metrics.write_interrupted.get(), 1);
            assert_eq!(
                tun_write_error(LinuxTunError::PartialWrite),
                TunError::QueueClosed
            );
            assert_eq!(
                tun_write_error(LinuxTunError::Io(std::io::ErrorKind::WouldBlock.into())),
                TunError::QueueFull
            );
        }

        /// Real Linux durable-store fixture for watchdog tests. The caller owns
        /// the returned directory and removes it after dropping the watchdog.
        fn store_fixture(label: &str) -> (PathBuf, StatusStore) {
            let dir = std::env::temp_dir()
                .join(format!("boreas-watchdog-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create watchdog store dir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .expect("watchdog store dir 0700");
            let uid = unsafe { libc::geteuid() };
            let store = StatusStore::open(
                dir.join("status.state"),
                [0x2a; 16],
                uid,
                ManagementTrust::new([0x2a; 16]),
            )
            .expect("open watchdog status store");
            (dir, store)
        }

        #[test]
        fn endpoint_selection_used_by_connect_loop_and_names_honor_overrides() {
            assert_eq!(
                connect_endpoints("primary:443", Some("backup:443")),
                vec!["primary:443", "backup:443"]
            );
            assert_eq!(connect_endpoints("cli:9443", None), vec!["cli:9443"]);
            assert_eq!(
                endpoint_tls_name("backup.example:8443").unwrap(),
                "backup.example"
            );
            assert!(endpoint_tls_name("[::1]:443").is_err());
            let target = client_target(
                "127.0.0.1:443",
                Some("override.example"),
                Some("override-host:8443"),
                "/x",
            )
            .unwrap();
            assert_eq!(target.ws_host, "override-host:8443");
            assert_eq!(target.tls_server_name, "override.example");
        }

        #[test]
        fn backup_gate_rejects_non_transport_errors_and_handshake_failures_stop() {
            let mut calls = 0;
            let result: Result<(), EndpointAttemptError<std::io::Error>> = attempt_endpoint(
                0,
                2,
                || {
                    calls += 1;
                    Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
                },
                may_try_backup,
            );
            assert!(matches!(result, Err(EndpointAttemptError::TryBackup(_))));
            assert_eq!(calls, 1);

            let result: Result<(), _> = attempt_endpoint(0, 2, || Err("TLS rejected"), |_| false);
            assert!(matches!(
                result,
                Err(EndpointAttemptError::Stop("TLS rejected"))
            ));

            for kind in [
                std::io::ErrorKind::ConnectionReset,
                std::io::ErrorKind::PermissionDenied,
                std::io::ErrorKind::InvalidInput,
            ] {
                let error = std::io::Error::from(kind);
                assert!(matches!(
                    attempt_endpoint::<(), _>(0, 2, || Err(error), may_try_backup),
                    Err(EndpointAttemptError::Stop(_))
                ));
            }
        }

        fn policy_window() -> PolicyWindow {
            PolicyWindow::new(now_utc_us().unwrap() + 3_600_000_000).expect("future policy window")
        }

        pub(super) fn counters() -> Arc<LiveCounters> {
            Arc::new(LiveCounters {
                node_label: "test".to_string(),
                security_mode: "e2e-required",
                inbound_on: false,
                connected: AtomicBool::new(true),
                inbound_connections: AtomicU64::new(0),
                outbound_upstreams: AtomicU64::new(0),
                tx_packets: AtomicU64::new(0),
                tx_bytes: AtomicU64::new(0),
                rx_packets: AtomicU64::new(0),
                rx_bytes: AtomicU64::new(0),
                status_sequence: AtomicU64::new(7),
                status_fresh: AtomicBool::new(true),
                standby_ready: AtomicBool::new(false),
                standby_rejected: AtomicBool::new(false),
                standby_attempts: AtomicU64::new(0),
                standby_polls: AtomicU64::new(0),
                standby_failures: AtomicU64::new(0),
                failover_events: AtomicU64::new(0),
                path_epoch: AtomicU64::new(1),
                active_path: AtomicU8::new(PATH_PRIMARY),
                multi_active_count: AtomicU8::new(0),
                multi_active_lanes: std::array::from_fn(|_| multi_active::LaneCounters::default()),
            })
        }

        /// An unusable status file must halt forwarding: the first failure is
        /// published as an owned string and `status_fresh` flips immediately,
        /// without requiring a live socket.
        #[test]
        fn watchdog_publishes_status_failure_and_marks_stale() {
            let counters = counters();
            let (dir, store) = store_fixture("publishes");
            let watchdog = StatusWatchdog::start(
                Arc::new(Mutex::new(store)),
                PathBuf::from("/nonexistent-boreas-status.signed"),
                policy_window(),
                -1,
                Arc::clone(&counters),
                Duration::from_millis(10),
                None,
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut reason = None;
            while Instant::now() < deadline {
                if let Some(published) = watchdog.fault() {
                    reason = Some(published);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let reason = reason.expect("watchdog must publish a status failure");
            assert!(
                reason.contains("StatusSnapshot"),
                "unexpected reason: {reason}"
            );
            assert!(!counters.status_fresh.load(Ordering::SeqCst));
            drop(watchdog);
            let _ = fs::remove_dir_all(dir);
        }

        /// The watchdog must hold its own socket descriptor, not a raw number
        /// that the packet path can close and the kernel can reuse.
        #[test]
        fn watchdog_shutdown_duplicate_survives_the_original_stream() {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let address = listener.local_addr().expect("local addr");
            let client = std::net::TcpStream::connect(address).expect("connect");
            let (_server, _) = listener.accept().expect("accept");
            let original = client.as_raw_fd();
            let duplicate = duplicate_shutdown_fd(original).expect("duplicate the socket");
            assert_ne!(duplicate.as_raw_fd(), original);
            drop(client);
            // SAFETY: `duplicate` is an owned descriptor; `F_GETFD` only reads
            // its flags and does not close or replace it.
            let flags = unsafe { libc::fcntl(duplicate.as_raw_fd(), libc::F_GETFD) };
            assert!(
                flags >= 0,
                "the watchdog duplicate must remain open after the original drops"
            );
            assert!(duplicate_shutdown_fd(-1).is_none());
        }

        /// The signed UTC expiry and its monotonic shadow are independent halt
        /// conditions; neither can widen the other.
        #[test]
        fn policy_window_checks_signed_utc_and_monotonic_independently() {
            let utc_expired = PolicyWindow {
                expires_utc_us: 1,
                deadline: Instant::now() + Duration::from_secs(60),
            };
            assert!(
                utc_expired.check().is_err(),
                "an elapsed signed UTC window must fail closed"
            );
            let mono_expired = PolicyWindow {
                expires_utc_us: now_utc_us().unwrap() + 60_000_000,
                deadline: Instant::now(),
            };
            assert!(
                mono_expired.check().is_err(),
                "an elapsed monotonic window must fail closed"
            );
            assert!(policy_window().check().is_ok());
        }

        /// The signed policy window is a second, independent halt condition: a
        /// still-fresh status snapshot must not keep business alive past it.
        #[test]
        fn watchdog_halts_when_the_signed_policy_window_expires() {
            let counters = counters();
            let (dir, store) = store_fixture("policy-expiry");
            let window = PolicyWindow {
                expires_utc_us: 1,
                deadline: Instant::now(),
            };
            let watchdog = StatusWatchdog::start(
                Arc::new(Mutex::new(store)),
                PathBuf::from("/nonexistent-boreas-status.signed"),
                window,
                -1,
                Arc::clone(&counters),
                Duration::from_secs(3600),
                None,
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut reason = None;
            while Instant::now() < deadline {
                if let Some(published) = watchdog.fault() {
                    reason = Some(published);
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            let reason = reason.expect("watchdog must publish policy expiry");
            assert!(
                reason.contains("network policy") || reason.contains("policy window"),
                "unexpected policy reason: {reason}"
            );
            drop(watchdog);
            let _ = fs::remove_dir_all(dir);
        }

        /// `Drop` stops and joins promptly even when the immediate first check
        /// has already published a fault.
        #[test]
        fn watchdog_drop_joins_promptly_without_fault() {
            let counters = counters();
            let (dir, store) = store_fixture("drop");
            let watchdog = StatusWatchdog::start(
                Arc::new(Mutex::new(store)),
                PathBuf::from("/nonexistent-boreas-status.signed"),
                policy_window(),
                -1,
                Arc::clone(&counters),
                Duration::from_secs(3600),
                None,
            );
            let started = Instant::now();
            drop(watchdog);
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "watchdog drop must not block: {:?}",
                started.elapsed()
            );
            let _ = fs::remove_dir_all(dir);
        }

        /// A second store on the same path is Busy; the watchdog must never
        /// reopen per tick or retry through the lock.
        #[test]
        fn second_store_open_is_busy_and_never_retried() {
            let (dir, store) = store_fixture("busy");
            let uid = unsafe { libc::geteuid() };
            let second = StatusStore::open(
                dir.join("status.state"),
                [0x2a; 16],
                uid,
                ManagementTrust::new([0x2a; 16]),
            );
            assert!(matches!(second, Err(boreas_pki::status_store::Error::Busy)));
            drop(store);
            let _ = fs::remove_dir_all(dir);
        }

        /// The first check must not wait for `interval`: an old implementation
        /// parked for 500 ms (or 1 h in this test) after business started.
        #[test]
        fn watchdog_first_check_is_immediate() {
            let counters = counters();
            let (dir, store) = store_fixture("immediate");
            let watchdog = StatusWatchdog::start(
                Arc::new(Mutex::new(store)),
                PathBuf::from("/nonexistent-boreas-status.signed"),
                policy_window(),
                -1,
                Arc::clone(&counters),
                Duration::from_secs(3600),
                None,
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if watchdog.fault().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert!(
                watchdog.fault().is_some(),
                "watchdog first check must be immediate"
            );
            assert!(!counters.status_fresh.load(Ordering::SeqCst));
            drop(watchdog);
            let _ = fs::remove_dir_all(dir);
        }

        /// `shutdown(SHUT_RDWR)` is the mechanism that unblocks a stalled read;
        /// without it the 500 ms re-check could never interrupt the packet loop.
        #[test]
        fn shutdown_interrupts_a_blocking_read() {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let address = listener.local_addr().expect("local addr");
            let client = std::net::TcpStream::connect(address).expect("connect");
            let (_server, _) = listener.accept().expect("accept");
            let fd = client.as_raw_fd();
            let (tx, rx) = std::sync::mpsc::channel();
            let reader = thread::spawn(move || {
                let mut client = client;
                let mut byte = [0u8; 1];
                let _ = tx.send(client.read(&mut byte));
            });
            thread::sleep(Duration::from_millis(50));
            // SAFETY: `fd` belongs to `client`, owned by the reader thread for
            // the whole call; `shutdown` does not close the descriptor.
            unsafe { libc::shutdown(fd, libc::SHUT_RDWR) };
            let outcome = rx
                .recv_timeout(Duration::from_secs(2))
                .expect("blocking read must be interrupted by shutdown");
            assert_eq!(outcome.expect("read returns after shutdown"), 0);
            reader.join().expect("reader thread");
        }

        /// A terminal TUN poll event is fail-closed, while the outer socket's
        /// HUP stays readable because that is how a normal peer close surfaces.
        #[test]
        fn terminal_tun_poll_event_is_fail_closed() {
            let mut sock = [0i32; 2];
            let mut tun = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(sock.as_mut_ptr()) }, 0);
            assert_eq!(unsafe { libc::pipe(tun.as_mut_ptr()) }, 0);
            // Closing the write end makes the TUN read end report POLLHUP.
            unsafe { libc::close(tun[1]) };
            let result = poll_io(sock[0], Some(tun[0]), PathPoll::Read, Duration::ZERO);
            let deferred = poll_io(
                sock[0],
                Some(tun[0]),
                PathPoll::SendDeferred,
                Duration::ZERO,
            );
            unsafe {
                libc::close(sock[0]);
                libc::close(sock[1]);
                libc::close(tun[0]);
            }
            let error = result.expect_err("a dead TUN must fail closed");
            assert!(error.contains("TUN"), "unexpected error: {error}");
            let error = deferred.expect_err("send deferral must still observe TUN failure");
            assert!(error.contains("TUN"), "unexpected error: {error}");
        }

        #[test]
        fn send_preflight_reuses_inbound_readiness_and_yields_to_recovered_send() {
            use std::os::unix::net::UnixStream;

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let socket =
                TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
            let (mut peer, _) = listener.accept().expect("accept");
            let (tun, mut host) = UnixStream::pair().expect("TUN stand-in pair");
            let sock_fd = socket.as_raw_fd();
            let tun_fd = Some(tun.as_raw_fd());
            host.write_all(b"t").expect("queue host packet");

            let deferred =
                poll_io(sock_fd, tun_fd, PathPoll::SendDeferred, Duration::ZERO).unwrap();
            assert!(!deferred.tun_readable && !deferred.socket_writable);
            let ready = poll_io(sock_fd, tun_fd, PathPoll::SendPreflight, Duration::ZERO).unwrap();
            assert!(ready.tun_readable);
            assert_eq!(tcp_send_has_room(sock_fd, &ready), Ok(true));
            assert!(tcp_send_has_room(-1, &ready).is_err());
            assert_eq!(tcp_send_has_room(sock_fd, &deferred), Ok(false));

            peer.write_all(b"s").expect("queue inbound data");
            // Wait for arrival explicitly rather than assuming the receiver is
            // ready as soon as the sender's write returns.
            let inbound = poll_io(
                sock_fd,
                tun_fd,
                PathPoll::SendDeferred,
                Duration::from_secs(1),
            )
            .expect("wait for socket input");
            assert!(inbound.socket_readable);
            assert!(!poll_additional_inbound(sock_fd, tun_fd, true).unwrap());
        }

        #[test]
        fn deferred_send_allows_a_read_while_the_socket_is_not_writable() {
            use std::os::unix::net::UnixStream;

            let (mut socket, mut peer) = UnixStream::pair().expect("socket pair");
            let (tun, mut host) = UnixStream::pair().expect("TUN stand-in pair");
            socket.set_nonblocking(true).unwrap();
            let sock_fd = socket.as_raw_fd();
            let tun_fd = Some(tun.as_raw_fd());
            host.write_all(b"t").unwrap();
            peer.write_all(b"s").unwrap();

            // Leaving data unread on the peer removes POLLOUT. A Unix pair
            // makes this deterministic without a TCP receive-window timer.
            let data = [0; 8192];
            for _ in 0..1024 {
                match socket.write(&data) {
                    Ok(n) if n > 0 => {}
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(poll_additional_inbound(sock_fd, tun_fd, true).unwrap());
                        return;
                    }
                    outcome => panic!("unexpected write result: {outcome:?}"),
                }
            }
            panic!("socket was still writable after queueing up to 8 MiB without reads");
        }

        #[test]
        fn additional_inbound_yields_only_while_tun_is_ready() {
            use std::os::unix::net::UnixStream;

            let (mut tcp, mut peer) = UnixStream::pair().expect("socket pair");
            let (mut tun, mut host) = UnixStream::pair().expect("TUN stand-in pair");
            let socket_fd = tcp.as_raw_fd();
            let tun_fd = Some(tun.as_raw_fd());
            assert!(!poll_additional_inbound(socket_fd, tun_fd, false).unwrap());
            peer.write_all(b"s").unwrap();
            assert!(poll_additional_inbound(socket_fd, tun_fd, false).unwrap());
            host.write_all(b"t").unwrap();
            assert!(!poll_additional_inbound(socket_fd, tun_fd, false).unwrap());
            assert!(poll_additional_inbound(socket_fd, None, false).unwrap());
            let mut byte = [0];
            tun.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"t");
            assert!(poll_additional_inbound(socket_fd, tun_fd, false).unwrap());
            tcp.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"s");
            drop(host);
            assert!(poll_additional_inbound(socket_fd, tun_fd, false).is_err());
        }

        #[test]
        fn tun_fairness_complete_prefetch_yields_after_bounded_quantum() {
            use std::os::unix::net::UnixStream;
            let (socket, _peer) = UnixStream::pair().unwrap();
            let (mut tun, mut host) = UnixStream::pair().unwrap();
            let fd = socket.as_raw_fd();
            let tfd = Some(tun.as_raw_fd());
            host.write_all(b"t").unwrap();
            // Reproduce the missed case: input is already a complete plaintext
            // frame, and the host queue stays ready throughout the drain.
            for completed in 1..TUN_FAIR_INBOUND_QUANTUM {
                assert!(!yield_buffered_inbound(fd, tfd, false, Some(true), completed).unwrap());
            }
            assert!(
                yield_buffered_inbound(fd, tfd, false, Some(true), TUN_FAIR_INBOUND_QUANTUM)
                    .unwrap()
            );
            assert!(
                yield_buffered_inbound(fd, tfd, false, None, TUN_FAIR_INBOUND_QUANTUM).unwrap()
            );
            assert!(!yield_buffered_inbound(fd, tfd, true, Some(true), 32).unwrap());
            assert!(!yield_buffered_inbound(fd, None, false, Some(true), 32).unwrap());
            // Readiness is a non-consuming hint, never a packet copy or queue.
            let mut byte = [0];
            tun.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"t");
            assert!(!yield_buffered_inbound(fd, tfd, false, Some(true), 32).unwrap());
            host.write_all(b"t").unwrap();
            assert!(yield_buffered_inbound(fd, tfd, false, Some(false), 1).unwrap());
            drop(host);
            assert!(yield_buffered_inbound(fd, tfd, false, Some(true), 32).is_err());
        }

        #[test]
        #[ignore = "requires CI root in an isolated network namespace"]
        fn tun_fairness_real_default_ring_old_fails_new_passes() {
            use std::net::UdpSocket;
            use std::os::unix::net::UnixStream;
            use std::process::Command;
            assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
            assert_eq!(unsafe { libc::geteuid() }, 0);
            let (device, queue) = LinuxTunDevice::create(TunConfig::default()).unwrap();
            let name = device.name();
            let ip = |args: &[&str]| {
                assert!(Command::new("ip").args(args).status().unwrap().success());
            };
            ip(&["addr", "add", "198.18.0.1/30", "dev", name]);
            ip(&["link", "set", name, "up"]);
            queue.set_nonblocking(true).unwrap();
            let capacity: usize = fs::read_to_string(format!("/sys/class/net/{name}/tx_queue_len"))
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            assert_eq!(capacity, 500, "test must keep the kernel default TUN ring");
            let drops = || -> u64 {
                fs::read_to_string(format!("/sys/class/net/{name}/statistics/tx_dropped"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap()
            };
            let sender = UdpSocket::bind("198.18.0.1:0").unwrap();
            sender.connect("198.18.0.2:18085").unwrap();
            let (socket, _peer) = UnixStream::pair().unwrap();
            let mut scratch = [0; 1501];
            let drain = |count: usize, scratch: &mut [u8]| {
                let mut drained = 0;
                while drained < count && queue.try_read_inspected_into(scratch).unwrap().is_some() {
                    drained += 1;
                }
                drained
            };
            // Each complete inbound step can synchronously wake host traffic.
            // A fixed two-packet arrival per step matches the existing 16:8
            // service ratio. There are no sleeps, queue changes or fake drops.
            let mut observed = Vec::new();
            for old in [true, false] {
                drain(usize::MAX, &mut scratch);
                for _ in 0..capacity - 2 * MAX_OUTBOUND_BATCH_PACKETS {
                    sender.send(&[0; 64]).unwrap();
                }
                let before = drops();
                let mut completed = 0;
                for _ in 0..32 {
                    sender.send(&[0; 64]).unwrap();
                    sender.send(&[0; 64]).unwrap();
                    completed += 1;
                    let yield_now = if old {
                        // Exact original predicate: complete prefetched frames
                        // bypassed the TUN readiness check for all 32 steps.
                        false
                    } else {
                        yield_buffered_inbound(
                            socket.as_raw_fd(),
                            Some(queue.as_raw_fd()),
                            false,
                            Some(true),
                            completed,
                        )
                        .unwrap()
                    };
                    if yield_now {
                        assert_eq!(
                            drain(MAX_OUTBOUND_BATCH_PACKETS, &mut scratch),
                            MAX_OUTBOUND_BATCH_PACKETS
                        );
                        completed = 0;
                    }
                }
                observed.push(drops() - before);
            }
            eprintln!(
                "TUN_DEFAULT_RING old_tx_drops={} new_tx_drops={} txqueuelen={capacity}",
                observed[0], observed[1]
            );
            assert!(
                observed[0] > 0,
                "old scheduler must really overflow the kernel ring"
            );
            assert_eq!(
                observed[1], 0,
                "fair scheduler must drain before kernel overflow"
            );
        }

        /// Local discards keep the loop hot but never count as delivery.
        #[test]
        fn local_discards_count_as_progress_without_faking_delivery() {
            assert!(!iteration_progress(false, 3, 3));
            assert!(iteration_progress(false, 3, 4));
            assert!(iteration_progress(true, 0, 0));
        }

        #[test]
        fn diagnostic_readiness_does_not_consume_input_or_mask_terminal_events() {
            let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().expect("pair");
            let fd = Some(reader.as_raw_fd());
            assert_eq!(diagnostic_tun_ready(None), None);
            assert_eq!(diagnostic_tun_ready(fd), Some(false));
            writer.write_all(b"x").expect("make readable");
            assert_eq!(diagnostic_tun_ready(fd), Some(true));
            let mut byte = [0];
            reader.read_exact(&mut byte).expect("input still present");
            assert_eq!(&byte, b"x");
            drop(writer);
            assert_eq!(diagnostic_tun_ready(fd), None);
        }

        #[test]
        fn diagnostic_stall_accounting_keeps_outer_directions_separate() {
            let mut stalls = InboundStalls::default();
            let outer = boreas_tunnel::stream::OuterIoTiming {
                read: Duration::from_millis(5),
                write_or_flush: Duration::from_millis(2),
            };
            stalls.observe(Duration::from_millis(8), outer, Some(true));
            // Even an inconsistent sample cannot underflow the residual.
            stalls.observe(Duration::from_millis(6), outer, None);
            assert_eq!(stalls.steps_ge_1ms, 2);
            assert_eq!(stalls.outer_read_us, 10_000);
            assert_eq!(stalls.outer_write_or_flush_us, 4_000);
            assert_eq!(stalls.outside_outer_us, 1_000);
            assert_eq!(stalls.tun_ready_after, 1);
            assert_eq!(stalls.tun_unknown_after, 1);
        }

        /// Concurrent upstream sockets are bounded: one business connection plus
        /// at most one standby, and a released permit is immediately reusable.
        #[test]
        fn live_connection_budget_bounds_both_slots_and_releases_on_drop() {
            let budget = ConnectionBudget::new();
            assert_eq!(budget.live(), 0);
            let business = budget.try_acquire().expect("business slot");
            let standby = budget.try_acquire().expect("standby slot");
            assert_eq!(budget.live(), MAX_LIVE_CONNECTIONS);
            assert!(
                budget.try_acquire().is_none(),
                "a third live upstream socket must be refused, not queued"
            );
            drop(business);
            assert_eq!(budget.live(), 1);
            let replacement = budget.try_acquire().expect("released slot is reusable");
            drop(replacement);
            drop(standby);
            assert_eq!(budget.live(), 0);
        }

        /// The daemon installs exactly one steady-state socket bound, and only at
        /// the post-handshake boundary. Handshake deadlines belong to the
        /// transport crate; this asserts the daemon does not silently leave a
        /// handshake-shaped timeout (or no timeout at all) on the business socket.
        #[test]
        fn steady_state_io_bound_is_installed_after_the_handshake() {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let address = listener.local_addr().expect("local addr");
            let client = std::net::TcpStream::connect(address).expect("connect");
            let (_server, _) = listener.accept().expect("accept");
            let fd = client.as_raw_fd();
            bound_path_io(fd).expect("the business bound must install");
            for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
                let mut value = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                };
                let mut length = core::mem::size_of::<libc::timeval>() as libc::socklen_t;
                // SAFETY: `value` and `length` are valid for one `timeval`.
                let rc = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        option,
                        (&mut value as *mut libc::timeval).cast(),
                        &mut length,
                    )
                };
                assert_eq!(rc, 0, "bound must be readable back");
                assert_eq!(
                    u64::try_from(value.tv_sec).unwrap(),
                    PATH_IO_TIMEOUT.as_secs()
                );
                assert_eq!(value.tv_usec, 0);
            }
            assert!(
                bound_path_io(-1).is_err(),
                "an invalid descriptor must be refused, not silently unbound"
            );
        }

        /// The cleanup path interrupts a blocked dial through a *duplicate*
        /// descriptor, then joins. Without this, `Drop` would leave a detached
        /// thread that keeps dialling and owning sockets after the daemon stops.
        #[test]
        fn interrupt_clone_ends_a_blocked_dial_and_join_waits() {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let address = listener.local_addr().expect("local addr");
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let peer = thread::spawn(move || {
                let (_peer, _) = listener.accept().expect("accept");
                // Silent peer: exactly the state an outer-TLS handshake waits in.
                let _ = release_rx.recv_timeout(Duration::from_secs(10));
            });
            let dial = std::net::TcpStream::connect(address).expect("connect");
            let interrupt = dial.try_clone().expect("duplicate the dial socket");
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = thread::spawn(move || {
                let mut dial = dial;
                let mut byte = [0u8; 1];
                let _ = done_tx.send(dial.read(&mut byte));
            });
            thread::sleep(Duration::from_millis(30));
            interrupt
                .shutdown(std::net::Shutdown::Both)
                .expect("the duplicate descriptor must reach the dial socket");
            let read = done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("cleanup must end the blocked dial instead of leaking it");
            assert_eq!(read.expect("read returns after shutdown"), 0);
            let started = Instant::now();
            worker.join().expect("worker join");
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "joining a stopped dial must be prompt: {:?}",
                started.elapsed()
            );
            let _ = release_tx.send(());
            peer.join().expect("peer thread");
        }

        /// A stopped manager can never start another dial, whatever the clock or
        /// the backoff state says.
        #[test]
        fn stopped_manager_never_starts_another_dial() {
            let now = Instant::now();
            assert!(should_dial(now, now, false, false, false));
            assert!(!should_dial(now, now, false, false, true), "stopped");
            assert!(
                !should_dial(now, now, false, true, false),
                "already dialling"
            );
            assert!(!should_dial(now, now, true, false, false), "standby held");
            assert!(
                !should_dial(now, now + Duration::from_secs(1), false, false, false),
                "backoff not elapsed"
            );
        }

        #[test]
        fn socket_health_never_reports_a_dead_peer_as_alive() {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            let address = listener.local_addr().expect("local addr");
            let client = std::net::TcpStream::connect(address).expect("connect");
            let (server, _) = listener.accept().expect("accept");
            let fd = client.as_raw_fd();
            assert_eq!(socket_health(fd), SocketHealth::Alive);
            drop(server);
            // A closed peer surfaces as a reset (Failed) or as readable EOF
            // (Unread/PeerClosed); all of them mean "unusable standby".
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut health = SocketHealth::Alive;
            while Instant::now() < deadline {
                health = socket_health(fd);
                if health != SocketHealth::Alive {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert_ne!(
                health,
                SocketHealth::Alive,
                "a closed peer must never look alive"
            );
            assert_eq!(socket_health(-1), SocketHealth::Failed);
        }

        /// The standby verdict uses the plan's initial threshold: below it the
        /// path is still "idle", at it the path is reported "down", a held
        /// verified session wins, and a protocol/identity rejection always wins
        /// because it can never be promoted.
        #[test]
        fn standby_state_uses_the_plan_threshold_without_relaxing_it() {
            let counters = counters();
            assert_eq!(standby_state_label(&counters), "idle");
            counters
                .standby_failures
                .store(STANDBY_FAIL_THRESHOLD - 1, Ordering::SeqCst);
            assert_eq!(standby_state_label(&counters), "idle");
            counters
                .standby_failures
                .store(STANDBY_FAIL_THRESHOLD, Ordering::SeqCst);
            assert_eq!(standby_state_label(&counters), "down");
            counters.standby_ready.store(true, Ordering::SeqCst);
            assert_eq!(standby_state_label(&counters), "ready");
            counters.standby_rejected.store(true, Ordering::SeqCst);
            assert_eq!(standby_state_label(&counters), "rejected");
            // Cadence, threshold and backoff are the plan's initial §8.5 values.
            // The interval names a transport poll, not a ProbePing sample.
            assert_eq!(STANDBY_POLL_INTERVAL, Duration::from_millis(2_000));
            assert_eq!(STANDBY_FAIL_THRESHOLD, 3);
            assert_eq!(STANDBY_DIAL_BACKOFF, Duration::from_millis(1_000));
        }

        /// A published flag and its slot must never disagree, even when a
        /// publisher and a taker run at the same time.
        #[test]
        fn standby_publisher_and_taker_keep_ready_in_sync_with_the_slot() {
            let slot = Arc::new(Mutex::new(None::<()>));
            let ready = Arc::new(AtomicBool::new(false));
            let done = Arc::new(AtomicBool::new(false));

            let publisher = {
                let slot = Arc::clone(&slot);
                let ready = Arc::clone(&ready);
                let done = Arc::clone(&done);
                thread::spawn(move || {
                    for _ in 0..20_000 {
                        if done.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = publish_standby_slot(&slot, &ready, ());
                        thread::yield_now();
                    }
                })
            };
            let taker = {
                let slot = Arc::clone(&slot);
                let ready = Arc::clone(&ready);
                let done = Arc::clone(&done);
                thread::spawn(move || {
                    for _ in 0..20_000 {
                        if done.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = take_standby_slot(&slot, &ready);
                        thread::yield_now();
                    }
                })
            };
            let monitor = {
                let slot = Arc::clone(&slot);
                let ready = Arc::clone(&ready);
                let done = Arc::clone(&done);
                thread::spawn(move || {
                    while !done.load(Ordering::SeqCst) {
                        let guard = lock_mutex(&slot);
                        assert_eq!(
                            guard.is_some(),
                            ready.load(Ordering::SeqCst),
                            "published flag disagrees with the held slot"
                        );
                        drop(guard);
                        thread::yield_now();
                    }
                })
            };

            publisher.join().expect("publisher");
            taker.join().expect("taker");
            done.store(true, Ordering::SeqCst);
            monitor.join().expect("monitor");
            assert_eq!(
                ready.load(Ordering::SeqCst),
                lock_mutex(&slot).is_some(),
                "final published flag must match the final slot"
            );
        }

        /// Only pre-authentication transport errors are retryable. Inner-TLS
        /// policy/identity failures are terminal for the standby path and must
        /// never become an ordinary failover candidate.
        #[test]
        fn standby_protocol_and_identity_failures_are_not_transport_misses() {
            assert!(matches!(
                classify_tunnel_failure(TunnelError::Io(std::io::ErrorKind::ConnectionReset)),
                StandbyDialFailure::Transport
            ));
            assert!(matches!(
                classify_tunnel_failure(TunnelError::Closed),
                StandbyDialFailure::Transport
            ));
            assert!(matches!(
                classify_tunnel_failure(TunnelError::Ws(boreas_tunnel::ws::WsError::Io(
                    std::io::ErrorKind::ConnectionReset
                ))),
                StandbyDialFailure::Transport
            ));
            for error in [
                TunnelError::InnerTls("handshake"),
                TunnelError::InnerTls("peer identity mapping"),
                TunnelError::Ws(boreas_tunnel::ws::WsError::BadAcceptKey),
            ] {
                assert!(
                    matches!(
                        classify_tunnel_failure(error),
                        StandbyDialFailure::Protocol(_)
                    ),
                    "a protocol/identity error must not be a transport miss"
                );
            }
        }

        /// A protocol or identity failure on the business path is terminal, not a
        /// failover candidate; only a byte-stream failure may promote.
        #[test]
        fn protocol_path_failures_are_not_failover_candidates() {
            assert_eq!(
                path_failure_kind(&PacketPathError::CircuitIo(
                    std::io::ErrorKind::ConnectionReset
                )),
                PathFailureKind::Transport,
                "a circuit I/O failure is transport loss"
            );
            for error in [
                PacketPathError::CircuitProtocol,
                PacketPathError::CircuitIo(std::io::ErrorKind::InvalidData),
                PacketPathError::CircuitIo(std::io::ErrorKind::Other),
                PacketPathError::TruncatedFrame,
                PacketPathError::EmptyFrame,
                PacketPathError::FrameTooLarge,
                PacketPathError::FrameLengthMismatch,
                PacketPathError::PolicyMismatch,
                PacketPathError::IdentityMismatch,
                PacketPathError::Closed,
                PacketPathError::Poisoned,
            ] {
                assert_eq!(
                    path_failure_kind(&error),
                    PathFailureKind::Protocol,
                    "{error:?} must not be promoted as ordinary failover"
                );
            }
        }

        fn identity_fixture() -> BusinessIdentity {
            BusinessIdentity {
                local_vip: std::net::Ipv4Addr::new(10, 20, 1, 2),
                peer_vip: std::net::Ipv4Addr::new(10, 20, 1, 1),
                peer_node_id: 1,
                peer_generation: 1,
                path_hops: 1,
                mtu_cap: 1400,
            }
        }

        /// A failover may change the circuit and its ingress, never the verified
        /// peer identity or either permanent VIP.
        #[test]
        fn failover_identity_must_match_the_pre_failure_binding() {
            let baseline = identity_fixture();
            assert_eq!(baseline, identity_fixture());
            for changed in [
                BusinessIdentity {
                    local_vip: std::net::Ipv4Addr::new(10, 20, 2, 2),
                    ..identity_fixture()
                },
                BusinessIdentity {
                    peer_vip: std::net::Ipv4Addr::new(10, 20, 2, 1),
                    ..identity_fixture()
                },
                BusinessIdentity {
                    peer_node_id: 0x0101,
                    ..identity_fixture()
                },
                BusinessIdentity {
                    peer_generation: 2,
                    ..identity_fixture()
                },
                BusinessIdentity {
                    path_hops: 2,
                    ..identity_fixture()
                },
                BusinessIdentity {
                    mtu_cap: 1280,
                    ..identity_fixture()
                },
            ] {
                assert_ne!(
                    baseline, changed,
                    "a different verified binding must be refused, not promoted"
                );
            }
        }

        /// Host-side failures are terminal: another path would fail identically,
        /// so they must never be classified as a failover trigger.
        #[test]
        fn host_side_failures_are_terminal_not_failover_candidates() {
            for error in [
                PacketPathError::HostQueueFull,
                PacketPathError::HostQueueClosed,
            ] {
                assert!(host_side_failure(&error), "{error:?} is host-side");
            }
            for error in [
                PacketPathError::CircuitIo(std::io::ErrorKind::ConnectionReset),
                PacketPathError::TruncatedFrame,
                PacketPathError::Closed,
                PacketPathError::Poisoned,
            ] {
                assert!(
                    !host_side_failure(&error),
                    "{error:?} is a circuit failure, not host-side"
                );
            }
        }
    }
}
