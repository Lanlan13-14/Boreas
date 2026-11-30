#![cfg(all(feature = "openssl-inner-tls", not(windows)))]
//! Real loopback outer TLS. No synthetic inner session is fabricated: a
//! sentinel connector proves that only a validated final 101 reaches inner
//! authentication. No business payload can be replayed by this fixture.
use boreas_tunnel::session::SessionPolicy;
use boreas_tunnel::{
    ClientTarget, WsEndpoint, WsEndpointError, WsEndpointResolver, EstablishedInner, InnerTlsConnector,
    LinkClient, OpenSslOuterTlsConnector, TunnelError,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    ssl::{NameType, SslAcceptor, SslMethod, SslVersion},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
    },
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
const BUDGET: Duration = Duration::from_secs(5);
const REACHED_INNER: &str = "redirect test reached inner authentication";

struct Sentinel(Arc<AtomicUsize>);
impl InnerTlsConnector for Sentinel {
    fn connect(
        &self,
        _transport: Box<dyn boreas_tunnel::Duplex>,
    ) -> Result<EstablishedInner, TunnelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(TunnelError::Unsupported(REACHED_INNER))
    }
}
fn policy() -> SessionPolicy {
    static POLICY: std::sync::OnceLock<SessionPolicy> = std::sync::OnceLock::new();
    POLICY
        .get_or_init(|| {
            let t = super::Temp::new();
            super::setup(&t);
            let (client, _) = super::sides(&t);
            super::policy(client.local, client.peer)
        })
        .clone()
}

fn key() -> PKey<Private> {
    PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap()
}
fn certificate(name: &str, leaf_key: &PKey<Private>, ca: Option<(&X509, &PKey<Private>)>) -> X509 {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(
        &BigNum::from_u32(if ca.is_some() { 2 } else { 1 })
            .unwrap()
            .to_asn1_integer()
            .unwrap(),
    )
    .unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(ca.map_or(subject.as_ref(), |(ca, _)| ca.subject_name()))
        .unwrap();
    cert.set_pubkey(leaf_key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    if let Some((issuer, _)) = ca {
        cert.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns(name)
            .build(&cert.x509v3_context(Some(issuer), None))
            .unwrap();
        cert.append_extension(san).unwrap();
    } else {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().key_cert_sign().crl_sign().build().unwrap())
            .unwrap();
    }
    cert.sign(ca.map_or(leaf_key, |(_, key)| key), MessageDigest::sha256())
        .unwrap();
    cert.build()
}
struct Pki {
    ca: X509,
    ca_key: PKey<Private>,
}
impl Pki {
    fn new() -> Self {
        let ca_key = key();
        let ca = certificate("redirect test root", &ca_key, None);
        Self { ca, ca_key }
    }
    fn acceptor(&self, cert_name: &str, sni: Arc<Mutex<Vec<String>>>) -> SslAcceptor {
        let leaf_key = key();
        let cert = certificate(cert_name, &leaf_key, Some((&self.ca, &self.ca_key)));
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        tls.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        tls.set_certificate(&cert).unwrap();
        tls.set_private_key(&leaf_key).unwrap();
        tls.set_servername_callback(move |ssl, _alert| {
            sni.lock()
                .unwrap()
                .push(ssl.servername(NameType::HOST_NAME).unwrap_or("").to_owned());
            Ok(())
        });
        tls.build()
    }
    fn connector(&self) -> OpenSslOuterTlsConnector {
        OpenSslOuterTlsConnector::with_root_certificates(&self.ca.to_pem().unwrap()).unwrap()
    }
}
fn listener() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    (l, a)
}
fn head(io: &mut (impl Read + Write)) -> String {
    let mut bytes = Vec::new();
    let mut byte = [0];
    while !bytes.ends_with(b"\r\n\r\n") {
        io.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
        assert!(bytes.len() <= 8192);
    }
    String::from_utf8(bytes).unwrap()
}
fn respond_101(io: &mut (impl Read + Write), request: &str) {
    let key = request
        .lines()
        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap();
    let digest =
        openssl::sha::sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    let accept = openssl::base64::encode_block(&digest);
    write!(io, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
    io.flush().unwrap();
}
#[derive(Clone)]
struct Resolver {
    routes: Vec<(String, SocketAddr)>,
    calls: Arc<Mutex<Vec<(String, u16, Instant)>>>,
}
impl WsEndpointResolver for Resolver {
    fn resolve(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Vec<SocketAddr>> {
        self.calls
            .lock()
            .unwrap()
            .push((host.to_owned(), port, deadline));
        self.routes
            .iter()
            .find(|(name, _)| name == host)
            .map(|(_, address)| vec![*address])
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "test route absent"))
    }
}
fn fail(result: Result<boreas_tunnel::EstablishedSession, TunnelError>) -> TunnelError {
    match result {
        Ok(_) => panic!("sentinel never establishes"),
        Err(e) => e,
    }
}

#[test]
fn cross_origin_redirect_reconnects_and_updates_sni_certificate_host_port_and_path() {
    for status in [301, 302, 307, 308] {
        let pki = Pki::new();
        let (first, first_addr) = listener();
        let (second, second_addr) = listener();
        let sni = Arc::new(Mutex::new(Vec::new()));
        let tls1 = pki.acceptor("initial.test", sni.clone());
        let tls2 = pki.acceptor("localhost", sni.clone());
        let first_server = thread::spawn(move || {
            let (tcp, _) = first.accept().unwrap();
            tcp.set_read_timeout(Some(BUDGET)).unwrap();
            let mut tls = tls1.accept(tcp).unwrap();
            let request = head(&mut tls);
            assert!(request.starts_with("GET /explicit/path?old=1 HTTP/1.1\r\n"));
            assert!(request.contains("\r\nHost: front.test:443\r\n"));
            write!(tls, "HTTP/1.1 {status} Redirect\r\nLocation: https://localhost:{}/next?q=2\r\nContent-Length: 999999\r\n\r\nignored-body", second_addr.port()).unwrap();
            tls.flush().unwrap();
            // No authentication or business data may reach a redirector.
            let mut byte = [0];
            assert!(!matches!(tls.read(&mut byte), Ok(n) if n > 0));
        });
        let second_server = thread::spawn(move || {
            let (tcp, _) = second.accept().unwrap();
            tcp.set_read_timeout(Some(BUDGET)).unwrap();
            let mut tls = tls2.accept(tcp).unwrap();
            let request = head(&mut tls);
            assert!(request.starts_with("GET /next?q=2 HTTP/1.1\r\n"));
            assert!(request.contains(&format!("\r\nHost: localhost:{}\r\n", second_addr.port())));
            respond_101(&mut tls, &request);
        });
        let calls = Arc::new(Mutex::new(Vec::new()));
        let resolver = Resolver {
            routes: vec![("localhost".into(), second_addr)],
            calls: calls.clone(),
        };
        let reached = Arc::new(AtomicUsize::new(0));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let observer = observed.clone();
        let client = LinkClient::new(
            Box::new(pki.connector()),
            Box::new(Sentinel(reached.clone())),
        )
        .with_endpoint_resolver(Box::new(resolver))
        .with_socket_observer(move |tcp| { observer.lock().unwrap().push(tcp.peer_addr()?); Ok(()) });
        let endpoint = WsEndpoint::parse("wss://origin.test/explicit/path?old=1")
            .unwrap()
            .with_overrides(
                Some(first_addr),
                Some("front.test:443"),
                Some("initial.test"),
            )
            .unwrap();
        assert_eq!(
            fail(client.connect_endpoint(&endpoint, policy(), BUDGET)),
            TunnelError::Unsupported(REACHED_INNER)
        );
        assert_eq!(reached.load(Ordering::SeqCst), 1);
        assert_eq!(*observed.lock().unwrap(), [first_addr, second_addr]);
        first_server.join().unwrap();
        second_server.join().unwrap();
        assert_eq!(*sni.lock().unwrap(), ["initial.test", "localhost"]);
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            (&*calls[0].0, calls[0].1),
            ("localhost", second_addr.port())
        );
    }
}

#[test]
fn cross_origin_certificate_must_match_new_name_not_initial_tls_override() {
    let pki = Pki::new();
    let (first, first_addr) = listener();
    let (second, second_addr) = listener();
    let sni = Arc::new(Mutex::new(Vec::new()));
    let tls1 = pki.acceptor("initial.test", sni.clone());
    // Trusted CA, but ONLY the old identity: a stale TLS_NAME must not pass.
    let tls2 = pki.acceptor("initial.test", sni.clone());
    let one = thread::spawn(move || {
        let (tcp, _) = first.accept().unwrap();
        tcp.set_read_timeout(Some(BUDGET)).unwrap();
        let mut tls = tls1.accept(tcp).unwrap();
        head(&mut tls);
        write!(
            tls,
            "HTTP/1.1 302 Redirect\r\nLocation: https://localhost:{}/next\r\n\r\n",
            second_addr.port()
        )
        .unwrap();
        tls.flush().unwrap();
    });
    let two = thread::spawn(move || {
        let (tcp, _) = second.accept().unwrap();
        tcp.set_read_timeout(Some(BUDGET)).unwrap();
        match tls2.accept(tcp) {
            Err(_) => {}
            Ok(mut tls) => {
                let mut byte = [0];
                assert!(
                    !matches!(tls.read(&mut byte), Ok(n) if n > 0),
                    "no HTTP after failed hostname verification"
                );
            }
        }
    });
    let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new(
        Box::new(pki.connector()),
        Box::new(Sentinel(reached.clone())),
    )
    .with_endpoint_resolver(Box::new(Resolver {
        routes: vec![("localhost".into(), second_addr)],
        calls: Arc::default(),
    }));
    let target = ClientTarget {
        address: first_addr,
        ws_host: "origin.test:443".into(),
        tls_server_name: "initial.test".into(),
        path: "/tunnel".into(),
    };
    let tcp = client.connect_tcp(&target, BUDGET).unwrap();
    assert!(matches!(
        fail(client.connect_preconnected(tcp, &target, policy())),
        TunnelError::InnerTls(_)
    ));
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    one.join().unwrap();
    two.join().unwrap();
    assert_eq!(*sni.lock().unwrap(), ["initial.test", "localhost"]);
}

#[test]
fn same_origin_relative_redirect_keeps_overrides_but_reconnects_socket() {
    let pki = Pki::new();
    let (listener, address) = listener();
    let sni = Arc::new(Mutex::new(Vec::new()));
    let tls = pki.acceptor("initial.test", sni.clone());
    let server = thread::spawn(move || {
        let mut keys = Vec::new();
        for target in ["/dir/tunnel?old=1", "/next?q=2"] {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(BUDGET)).unwrap();
            let mut tls = tls.accept(tcp).unwrap();
            let request = head(&mut tls);
            assert!(request.starts_with(&format!("GET {target} HTTP/1.1\r\n")));
            assert!(request.contains("\r\nHost: front.test:443\r\n"));
            keys.push(
                request
                    .lines()
                    .find(|l| l.starts_with("Sec-WebSocket-Key:"))
                    .unwrap()
                    .to_owned(),
            );
            if target.starts_with("/dir/") {
                tls.write_all(b"HTTP/1.1 307 Redirect\r\nLocation: ../next?q=2\r\n\r\n")
                    .unwrap();
                tls.flush().unwrap();
            } else {
                respond_101(&mut tls, &request);
            }
        }
        assert_ne!(keys[0], keys[1], "new CSPRNG handshake key on every socket");
    });
    let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new(
        Box::new(pki.connector()),
        Box::new(Sentinel(reached.clone())),
    );
    let target = ClientTarget {
        address,
        ws_host: "front.test:443".into(),
        tls_server_name: "initial.test".into(),
        path: "/dir/tunnel?old=1".into(),
    };
    assert_eq!(
        fail(client.connect(&target, policy(), BUDGET)),
        TunnelError::Unsupported(REACHED_INNER)
    );
    server.join().unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert_eq!(*sni.lock().unwrap(), ["initial.test", "initial.test"]);
}

#[test]
fn invalid_redirects_fail_closed_before_dns_or_inner_authentication() {
    use boreas_tunnel::ws::WsError;
    let pki = Pki::new();
    for (response, expected) in [
        (
            "HTTP/1.1 300 Multiple\r\nLocation: https://other/\r\n\r\n",
            TunnelError::Ws(WsError::BadStatus),
        ),
        (
            "HTTP/1.1 303 See Other\r\nLocation: https://other/\r\n\r\n",
            TunnelError::Ws(WsError::BadStatus),
        ),
        (
            "HTTP/1.1 304 Not Modified\r\nLocation: https://other/\r\n\r\n",
            TunnelError::Ws(WsError::BadStatus),
        ),
        (
            "HTTP/1.1 305 Proxy\r\nLocation: https://other/\r\n\r\n",
            TunnelError::Ws(WsError::BadStatus),
        ),
        (
            "HTTP/1.1 302 Redirect\r\n\r\n",
            TunnelError::Ws(WsError::MissingLocation),
        ),
        (
            "HTTP/1.1 308 Redirect\r\nLocation: \r\n\r\n",
            TunnelError::Ws(WsError::MissingLocation),
        ),
        (
            "HTTP/1.1 302 Redirect\r\nLocation: /a\r\nlocation: /b\r\n\r\n",
            TunnelError::Ws(WsError::DuplicateHeader),
        ),
        (
            "HTTP/1.1 302 Redirect\r\nLocation: ws://other/tunnel\r\n\r\n",
            TunnelError::WsEndpoint(WsEndpointError::InsecureRedirect),
        ),
        (
            "HTTP/1.1 307 Redirect\r\nLocation: http://other/tunnel\r\n\r\n",
            TunnelError::WsEndpoint(WsEndpointError::InsecureRedirect),
        ),
        (
            "HTTP/1.1 302 Redirect\r\nLocation: ftp://other/tunnel\r\n\r\n",
            TunnelError::WsEndpoint(WsEndpointError::UnsupportedScheme),
        ),
        (
            "HTTP/1.1 302 Redirect\r\nLocation: https://user@other/tunnel\r\n\r\n",
            TunnelError::WsEndpoint(WsEndpointError::InvalidUrl),
        ),
        (
            "HTTP/1.1 302 Redirect\r\nLocation: /bad%xx\r\n\r\n",
            TunnelError::WsEndpoint(WsEndpointError::InvalidUrl),
        ),
        (
            "HTTP/1.1 302 Redirect\r\nLocation: /tunnel\r\n\r\n",
            TunnelError::WsEndpoint(WsEndpointError::RedirectLoop),
        ),
    ] {
        let (listener, address) = listener();
        let tls = pki.acceptor("initial.test", Arc::default());
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(BUDGET)).unwrap();
            let mut tls = tls.accept(tcp).unwrap();
            head(&mut tls);
            tls.write_all(response.as_bytes()).unwrap();
            tls.flush().unwrap();
        });
        let reached = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let client = LinkClient::new(
            Box::new(pki.connector()),
            Box::new(Sentinel(reached.clone())),
        )
        .with_endpoint_resolver(Box::new(Resolver {
            routes: vec![],
            calls: calls.clone(),
        }));
        let target = ClientTarget {
            address,
            ws_host: "front.test:443".into(),
            tls_server_name: "initial.test".into(),
            path: "/tunnel".into(),
        };
        assert_eq!(
            fail(client.connect(&target, policy(), BUDGET)),
            expected,
            "{response:?}"
        );
        server.join().unwrap();
        assert_eq!(reached.load(Ordering::SeqCst), 0);
        assert!(calls.lock().unwrap().is_empty());
    }
}

#[test]
fn bounded_chain_uses_one_absolute_deadline_and_never_enters_inner() {
    let pki = Pki::new();
    let (listener, address) = listener();
    let tls = pki.acceptor("initial.test", Arc::default());
    let server = thread::spawn(move || {
        for n in 0..=boreas_tunnel::MAX_WS_REDIRECTS {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(BUDGET)).unwrap();
            let mut tls = tls.accept(tcp).unwrap();
            head(&mut tls);
            write!(
                tls,
                "HTTP/1.1 302 Redirect\r\nLocation: /next?n={n}\r\n\r\n"
            )
            .unwrap();
            tls.flush().unwrap();
        }
    });
    let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new(
        Box::new(pki.connector()),
        Box::new(Sentinel(reached.clone())),
    );
    let target = ClientTarget {
        address,
        ws_host: "front.test:443".into(),
        tls_server_name: "initial.test".into(),
        path: "/tunnel".into(),
    };
    assert_eq!(
        fail(client.connect(&target, policy(), BUDGET)),
        TunnelError::WsEndpoint(WsEndpointError::TooManyRedirects)
    );
    server.join().unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

#[test]
fn explicit_ws_can_upgrade_to_wss_and_clear_insecure_overrides() {
    let pki = Pki::new();
    let (first, first_addr) = listener();
    let (second, second_addr) = listener();
    let sni = Arc::new(Mutex::new(Vec::new()));
    let tls = pki.acceptor("localhost", sni.clone());
    let one = thread::spawn(move || {
        let (mut tcp, _) = first.accept().unwrap();
        tcp.set_read_timeout(Some(BUDGET)).unwrap();
        let request = head(&mut tcp);
        assert!(request.contains("Host: front.test:80\r\n"));
        // No explicit new path: retain the configured tunnel path and query.
        write!(
            tcp,
            "HTTP/1.1 301 Redirect\r\nLocation: https://localhost:{}\r\n\r\n",
            second_addr.port()
        )
        .unwrap();
    });
    let two = thread::spawn(move || {
        let (tcp, _) = second.accept().unwrap();
        tcp.set_read_timeout(Some(BUDGET)).unwrap();
        let mut tls = tls.accept(tcp).unwrap();
        let request = head(&mut tls);
        assert!(request.starts_with("GET /explicit/path?q=1 HTTP/1.1\r\n"));
        assert!(request.contains(&format!("Host: localhost:{}\r\n", second_addr.port())));
        respond_101(&mut tls, &request);
    });
    let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new_ws(
        Some(Box::new(pki.connector())),
        Box::new(Sentinel(reached.clone())),
    )
    .with_endpoint_resolver(Box::new(Resolver {
        routes: vec![("localhost".into(), second_addr)],
        calls: Arc::default(),
    }));
    assert_eq!(client.mode(), boreas_tunnel::TransportMode::Ws);
    let target = ClientTarget {
        address: first_addr,
        ws_host: "front.test:80".into(),
        tls_server_name: "old.test".into(),
        path: "/explicit/path?q=1".into(),
    };
    assert_eq!(
        fail(client.connect(&target, policy(), BUDGET)),
        TunnelError::Unsupported(REACHED_INNER)
    );
    one.join().unwrap();
    two.join().unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert_eq!(*sni.lock().unwrap(), ["localhost"]);
}

#[test]
fn plain_ws_relative_redirect_succeeds_without_any_tls_connector() {
    let (listener, address) = listener();
    let server = thread::spawn(move || {
        for n in 0..2 {
            let (mut tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(BUDGET)).unwrap();
            let request = head(&mut tcp);
            if n == 0 {
                tcp.write_all(b"HTTP/1.1 308 Redirect\r\nLocation: /next\r\n\r\n")
                    .unwrap();
            } else {
                assert!(request.starts_with("GET /next HTTP/1.1\r\n"));
                respond_101(&mut tcp, &request);
            }
        }
    });
    let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new_ws(None, Box::new(Sentinel(reached.clone())));
    let target = ClientTarget {
        address,
        ws_host: "front.test:80".into(),
        tls_server_name: "unused.test".into(),
        path: "/tunnel".into(),
    };
    assert_eq!(
        fail(client.connect(&target, policy(), BUDGET)),
        TunnelError::Unsupported(REACHED_INNER)
    );
    server.join().unwrap();
    assert_eq!(reached.load(Ordering::SeqCst), 1);
}

#[test]
fn redirected_wss_completes_real_pq_hop_e2e_and_exact_business_payload_once() {
    use boreas_tunnel::{
        OpenSslOuterTlsAcceptor, OuterTlsAcceptor,
        e2e::{accept_e2e, open_e2e},
    };
    let t = super::Temp::new();
    super::setup(&t);
    let (client_side, server_side) = super::sides(&t);
    let first_tls =
        OpenSslOuterTlsAcceptor::from_pem_files(t.path("outer.pem"), t.path("outer.key")).unwrap();
    let (first, first_addr) = listener();
    let (second, second_addr) = listener();
    let redirector = thread::spawn(move || {
        let tcp = super::bounded_accept(&first).unwrap();
        tcp.set_read_timeout(Some(BUDGET)).unwrap();
        let mut tls = first_tls.accept(tcp).unwrap();
        let request = head(&mut tls);
        assert!(request.starts_with("GET /tunnel HTTP/1.1\r\n"));
        write!(
            tls,
            "HTTP/1.1 308 Redirect\r\nLocation: https://wss.boreas.test:{}/tunnel\r\n\r\n",
            second_addr.port()
        )
        .unwrap();
        tls.flush().unwrap();
        let mut byte = [0];
        assert!(!matches!(tls.read(&mut byte), Ok(n) if n > 0));
    });
    let receiver = thread::spawn(move || {
        let (mut accepted, backend, peer) = super::accept_session(&second, server_side).unwrap();
        let mut e2e = accept_e2e(&mut accepted.session, &backend, peer).unwrap();
        let mut data = vec![0; super::APP_LEN];
        e2e.read_exact(&mut data).unwrap();
        data
    });
    let link = LinkClient::new(Box::new(client_side.outer), client_side.hop)
        .with_endpoint_resolver(Box::new(Resolver {
            routes: vec![("wss.boreas.test".into(), second_addr)],
            calls: Arc::default(),
        }));
    let target = ClientTarget {
        address: first_addr,
        ws_host: "front.test:443".into(),
        tls_server_name: "wss.boreas.test".into(),
        path: "/tunnel".into(),
    };
    let mut hop = link
        .connect(
            &target,
            super::policy(client_side.local, client_side.peer),
            super::IO_TIMEOUT,
        )
        .unwrap();
    let final_socket = hop.transport_socket().unwrap();
    assert_eq!(final_socket.peer_addr().unwrap(), second_addr);
    assert_ne!(final_socket.peer_addr().unwrap(), first_addr);
    let mut e2e = open_e2e(&mut hop, &client_side.e2e, client_side.peer, 1).unwrap();
    let expected = super::payload();
    e2e.write_all(&expected).unwrap();
    assert_eq!(receiver.join().unwrap(), expected);
    redirector.join().unwrap();
}

#[test]
fn redirects_share_deadline_and_final_silent_upgrade_is_interrupted() {
    let (first, first_addr) = listener();
    let (second, second_addr) = listener();
    let first_server = thread::spawn(move || {
        let (mut tcp, _) = first.accept().unwrap(); tcp.set_read_timeout(Some(BUDGET)).unwrap();
        head(&mut tcp);
        thread::sleep(Duration::from_millis(180));
        write!(tcp, "HTTP/1.1 302 Redirect\r\nLocation: http://second.test:{}/next\r\n\r\n", second_addr.port()).unwrap();
    });
    let second_server = thread::spawn(move || {
        let (mut tcp, _) = second.accept().unwrap(); tcp.set_read_timeout(Some(BUDGET)).unwrap();
        head(&mut tcp);
        // No response: the SAME absolute watchdog must interrupt this socket.
        let mut byte = [0]; assert!(!matches!(tcp.read(&mut byte), Ok(n) if n > 0));
    });
    let calls = Arc::new(Mutex::new(Vec::new())); let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new_ws(None, Box::new(Sentinel(reached.clone())))
        .with_endpoint_resolver(Box::new(Resolver { routes: vec![("second.test".into(), second_addr)], calls: calls.clone() }));
    let endpoint = WsEndpoint::parse("ws://first.test/tunnel").unwrap().with_overrides(Some(first_addr), None, None).unwrap();
    let policy = policy(); let started = Instant::now(); let deadline = started + Duration::from_millis(600);
    let error = fail(client.connect_endpoint_until(&endpoint, policy, deadline));
    assert!(matches!(error, TunnelError::Timeout | TunnelError::Ws(boreas_tunnel::ws::WsError::Timeout)), "{error:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(calls.lock().unwrap()[0].2, deadline);
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    first_server.join().unwrap(); second_server.join().unwrap();
}

#[test]
fn after_valid_101_http_looking_bytes_never_trigger_a_redirect_or_replay() {
    let (listener, address) = listener();
    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap(); tcp.set_read_timeout(Some(BUDGET)).unwrap();
        let request = head(&mut tcp); respond_101(&mut tcp, &request);
        // A valid upgrade ends HTTP redirect interpretation permanently.
        let _ = tcp.write_all(b"HTTP/1.1 302 Redirect\r\nLocation: http://attacker.test/\r\n\r\n");
    });
    let calls = Arc::new(Mutex::new(Vec::new())); let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new_ws(None, Box::new(Sentinel(reached.clone())))
        .with_endpoint_resolver(Box::new(Resolver { routes: vec![], calls: calls.clone() }));
    let target = ClientTarget { address, ws_host: "initial.test".into(), tls_server_name: "unused.test".into(), path: "/tunnel".into() };
    assert_eq!(fail(client.connect(&target, policy(), BUDGET)), TunnelError::Unsupported(REACHED_INNER));
    assert_eq!(reached.load(Ordering::SeqCst), 1); assert!(calls.lock().unwrap().is_empty()); server.join().unwrap();
}

#[test]
fn ws_https_upgrade_without_tls_connector_is_rejected_before_redial() {
    let (listener, address) = listener();
    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap(); tcp.set_read_timeout(Some(BUDGET)).unwrap(); head(&mut tcp);
        tcp.write_all(b"HTTP/1.1 302 Redirect\r\nLocation: https://new.test/next\r\n\r\n").unwrap();
    });
    let calls = Arc::new(Mutex::new(Vec::new())); let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new_ws(None, Box::new(Sentinel(reached.clone())))
        .with_endpoint_resolver(Box::new(Resolver { routes: vec![], calls: calls.clone() }));
    let target = ClientTarget { address, ws_host: "initial.test".into(), tls_server_name: "unused.test".into(), path: "/tunnel".into() };
    assert!(matches!(fail(client.connect(&target, policy(), BUDGET)), TunnelError::Unsupported(_)));
    assert_eq!(reached.load(Ordering::SeqCst), 0); assert!(calls.lock().unwrap().is_empty()); server.join().unwrap();
}

#[test]
fn socket_observer_can_reject_cancelled_redirect_before_second_tls_or_http() {
    let (first, first_addr) = listener(); let (second, second_addr) = listener();
    let one = thread::spawn(move || {
        let (mut tcp, _) = first.accept().unwrap(); tcp.set_read_timeout(Some(BUDGET)).unwrap(); head(&mut tcp);
        write!(tcp, "HTTP/1.1 307 Redirect\r\nLocation: http://second.test:{}/next\r\n\r\n", second_addr.port()).unwrap();
    });
    let two = thread::spawn(move || {
        let (mut tcp, _) = second.accept().unwrap(); tcp.set_read_timeout(Some(BUDGET)).unwrap();
        let mut byte = [0]; assert!(!matches!(tcp.read(&mut byte), Ok(n) if n > 0));
    });
    let observed = Arc::new(AtomicUsize::new(0)); let count = observed.clone(); let reached = Arc::new(AtomicUsize::new(0));
    let client = LinkClient::new_ws(None, Box::new(Sentinel(reached.clone())))
        .with_endpoint_resolver(Box::new(Resolver { routes: vec![("second.test".into(), second_addr)], calls: Arc::default() }))
        .with_socket_observer(move |_| if count.fetch_add(1, Ordering::SeqCst) > 0 { Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled attempt")) } else { Ok(()) });
    let endpoint = WsEndpoint::parse("ws://first.test/tunnel").unwrap().with_overrides(Some(first_addr), None, None).unwrap();
    assert_eq!(fail(client.connect_endpoint(&endpoint, policy(), BUDGET)), TunnelError::Io(io::ErrorKind::ConnectionAborted));
    assert_eq!(observed.load(Ordering::SeqCst), 2); assert_eq!(reached.load(Ordering::SeqCst), 0);
    one.join().unwrap(); two.join().unwrap();
}
