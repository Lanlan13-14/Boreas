//! Real standby production entrypoint: 307, fresh socket, real PQ hop, or
//! cancellation during the redirected TLS handshake. No transport stubs.
use super::*;
use boreas_pki::{
    NetworkRootPin, NodeRole as PkiRole,
    provisioning::{
        CaInitParams, NodeIssueParams, init_ca_dir, issue_node_dir, sign_network_policy_dir,
    },
    verify_network_policy,
};
use boreas_proto::objects::MldsaParameterSet;
use boreas_tunnel::{OpenSslOuterTlsAcceptor, OuterTlsAcceptor};
use std::{
    io::{Read, Write},
    sync::mpsc,
};

const NET: [u8; 16] = [91; 16];
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> (Temp, StandbyConfig, LinkServer) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "boreas-redirect-standby-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let now = now_utc_us().unwrap();
    let ca = dir.join("ca");
    init_ca_dir(
        &ca,
        &CaInitParams {
            net_id: NET,
            issuer_generation: 1,
            now_us: now,
            validity_days: 1,
        },
    )
    .unwrap();
    for (name, role, octet) in [("core", PkiRole::Core, 1), ("edge", PkiRole::Edge, 2)] {
        issue_node_dir(
            &ca,
            &dir.join(name),
            &NodeIssueParams {
                role,
                home_core_id: 1,
                vip_octet: octet,
                identity_generation: 1,
                now_us: now,
                validity_hours: 1,
                outer_san_dns: Some("localhost".into()),
                outer_ca_issued: false,
            },
        )
        .unwrap();
    }
    let edge = dir.join("edge");
    let core = dir.join("core");
    fs::copy(core.join("local.signed"), edge.join("peer.signed")).unwrap();
    let bundle =
        verify_material_dir_with_roots(&edge, &edge.join("roots.cbor"), Some(NET), now, true)
            .unwrap();
    let roots = RootsBundle::decode(&fs::read(edge.join("roots.cbor")).unwrap()).unwrap();
    let pin = NetworkRootPin::provisioned(
        NET,
        roots.root_ed25519_pub_der.clone(),
        MldsaParameterSet::Mldsa65,
        roots.root_mldsa65_pub_der.clone(),
    )
    .unwrap();
    let policy_dir = dir.join("policy");
    sign_network_policy_dir(&ca, &policy_dir, 1, now, 600).unwrap();
    let context = verify_network_policy(
        &fs::read(policy_dir.join("tbs.cbor")).unwrap(),
        &fs::read(policy_dir.join("ed25519.sig")).unwrap(),
        &fs::read(policy_dir.join("mldsa65.sig")).unwrap(),
        &pin,
        NET,
        now,
    )
    .unwrap()
    .require_default_runtime()
    .unwrap();
    let local = VerifiedNodeIdentity::from_verified_object(&bundle.local, &context).unwrap();
    let peer = VerifiedNodeIdentity::from_verified_object(bundle.peer.as_ref().unwrap(), &context)
        .unwrap();
    let policy = SessionPolicy::default_pq768(local.peer_identity(), peer.peer_identity());
    let mut server_policy = policy.clone();
    server_policy.local = policy.expected_peer;
    server_policy.expected_peer = policy.local;
    let extractor = Arc::new(PkiIdentityExtractor::new(vec![local, peer]).unwrap());
    let server = LinkServer::new(Box::new(
        PqWgInnerAcceptor::new(
            PqWgIdentity::from_private_key_file(core.join("identity.key")).unwrap(),
            Policy::production_default(),
            extractor.clone(),
        )
        .unwrap(),
    ));
    let (trust, identities) =
        bound_runtime_trust(&edge.join("roots.cbor"), NET, bundle.root_fingerprint, now).unwrap();
    let store = StatusStore::open_with_identity_revocations(
        edge.join("status.state"),
        NET,
        unsafe { libc::geteuid() },
        trust,
        bundle.root_fingerprint,
        identities,
    )
    .unwrap();
    let config = StandbyConfig {
        endpoint: "redirect-loopback".into(),
        target: ClientTarget {
            address: "127.0.0.1:1".parse().unwrap(),
            ws_host: "localhost".into(),
            tls_server_name: "localhost".into(),
            path: "/redirect".into(),
        },
        mat_dir: edge.clone(),
        transport: OuterTransport::Wss,
        ws_keepalive: Default::default(),
        pq_identity: PqWgIdentity::from_private_key_file(edge.join("identity.key")).unwrap(),
        expected_peer: policy.expected_peer,
        policy,
        extractor,
        policy_window: PolicyWindow::new(context.validity().1).unwrap(),
        status_store: Arc::new(Mutex::new(store)),
        status_path: edge.join("status.signed"),
    };
    // Server SessionPolicy is the reverse of the same verified pair.
    assert_eq!(server_policy.local, config.expected_peer);
    (Temp(dir), config, server)
}

fn redirect_case(cancel: bool) {
    let (temp, mut config, server) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    config.target.address = address;
    let mut policy = config.policy.clone();
    policy.local = config.policy.expected_peer;
    policy.expected_peer = config.policy.local;
    policy.allowed_peer_roles = vec![policy.expected_peer.role];
    let outer = OpenSslOuterTlsAcceptor::from_pem_files(
        temp.0.join("core/outer.pem"),
        temp.0.join("core/outer.key"),
    )
    .unwrap();
    let (started, observed) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        listener.set_nonblocking(false).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut tls = outer.accept(socket).unwrap();
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        tls.write_all(b"HTTP/1.1 307 Redirect\r\nLocation: /tunnel\r\n\r\n")
            .unwrap();
        tls.flush().unwrap();
        assert!(!matches!(tls.read(&mut byte), Ok(n) if n > 0));
        drop(tls);
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        if cancel {
            assert_eq!(socket.read(&mut byte).unwrap(), 1);
            started.send(()).unwrap();
            while let Ok(n) = socket.read(&mut byte) {
                if n == 0 {
                    break;
                }
            }
        } else {
            let admission = Admission::new(Limits {
                handshakes_global: 1,
                authenticated_global: 1,
                authenticated_per_peer: 1,
                bytes_global: 1024 * 1024,
            });
            let accepted = server
                .accept_tls_stream_until(
                    socket,
                    &outer,
                    policy,
                    Instant::now() + Duration::from_secs(5),
                    &admission,
                )
                .unwrap();
            started.send(()).unwrap();
            released.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(accepted);
        }
    });
    let mut manager = StandbyManager::new(
        config,
        Arc::new(ConnectionBudget::new()),
        super::watchdog_tests::counters(),
    );
    // Match the first fixture's current snapshot; no fabricated freshness.
    manager
        .shared
        .counters
        .status_sequence
        .store(0, Ordering::Relaxed);
    if cancel {
        let shared = Arc::clone(&manager.shared);
        manager.worker = Some(thread::spawn(move || standby_dial(shared)));
        observed.recv_timeout(Duration::from_secs(10)).unwrap();
        let start = Instant::now();
        manager.close();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!manager.shared.counters.standby_ready.load(Ordering::SeqCst));
        assert!(!manager.shared.rejected.load(Ordering::SeqCst));
        assert!(lock_mutex(&manager.shared.interrupt).is_none());
    } else {
        let permit = manager.shared.budget.try_acquire().unwrap();
        let link = dial_standby_link(&manager.shared, permit)
            .unwrap_or_else(|_| panic!("real redirected standby failed"));
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(link._socket.peer_addr().unwrap(), address);
        assert_eq!(link.fd, link._socket.as_raw_fd());
        assert_eq!(socket_health(link.fd), SocketHealth::Alive);
        assert!(lock_mutex(&manager.shared.interrupt).is_none());
        release.send(()).unwrap();
        drop(link);
    }
    peer.join().unwrap();
    manager.close();
    assert_eq!(manager.shared.budget.live(), 0);
}

#[test]
fn redirected_standby_owns_final_fd_and_preserves_connection_credit() {
    redirect_case(false);
}
#[test]
fn close_cancels_redirected_standby_tls_and_joins_without_publication() {
    redirect_case(true);
}
