//! Real outer TLS and production LinkServer/HTTP routing, not a mock web server.
use super::*;
use boreas_tunnel::{Duplex, TunnelError};
use openssl::ssl::{SslConnector, SslMethod};

fn http_request(t: &Temp, address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut builder = SslConnector::builder(SslMethod::tls()).expect("TLS client");
    builder.set_ca_file(t.path("outer-ca.pem")).expect("test CA");
    builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_3)).unwrap();
    let connector = builder.build();
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(3)).expect("TCP connect");
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tls = connector.connect("wss.boreas.test", tcp).expect("outer TLS");
    tls.write_all(request).expect("bounded request write");
    tls.flush().unwrap();
    let mut output = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match tls.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                output.extend_from_slice(&buffer[..read]);
                assert!(output.len() <= 64 * 1024, "response is immutable and bounded");
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => panic!("HTTP response: {error}"),
        }
    }
    output
}

fn spawn_https(
    listener: TcpListener,
    outer: OpenSslOuterTlsAcceptor,
    direct_server: bool,
) -> thread::JoinHandle<Result<TunnelError, String>> {
    thread::spawn(move || {
        let tcp = bounded_accept(&listener)?;
        if direct_server {
            // Exercise LinkServer's actual opt-in. There is deliberately no
            // successful hop for this ordinary browser request.
            let t = Temp::new();
            let (_, side) = sides(&t);
            let error = LinkServer::new(side.hop)
                .with_wss_fallback(true)
                .accept_tls_stream(tcp, &side.outer, policy(side.local, side.peer), IO_TIMEOUT, &admission())
                .expect_err("static page cannot become an authenticated session");
            return Ok(error);
        }
        boreas_tunnel::runtime::public_server_operation_with_fallback(
            tcp, Some(&outer), "/tunnel", true,
            Instant::now() + IO_TIMEOUT,
            |_io: &mut dyn Duplex| -> Result<(), TunnelError> {
                Err(TunnelError::Unsupported("ordinary HTTP never reaches the protocol callback"))
            },
        ).map(|_: ()| TunnelError::Closed).map_err(|error| error.to_string())
    })
}

#[test]
fn real_tls_page_scanners_do_not_consume_a_tunnel_or_kill_the_listener() {
    let t = Temp::new();
    setup(&t);
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let address = listener.local_addr().unwrap();
    let outer = OpenSslOuterTlsAcceptor::from_pem_files(t.path("outer.pem"), t.path("outer.key")).unwrap();
    let worker = spawn_https(listener, outer, true);
    let page = http_request(&t, address, b"GET / HTTP/1.1\r\nHost: wss.boreas.test\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n");
    let separator = page.windows(4).position(|window| window == b"\r\n\r\n").expect("complete head");
    let head = std::str::from_utf8(&page[..separator]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("Content-Encoding: br\r\n"));
    assert!(head.contains("Content-Security-Policy:"));
    assert!(head.contains("X-Content-Type-Options: nosniff\r\n"));
    assert!(head.contains("Connection: close\r\n"));
    assert_eq!(&page[separator + 4..], include_bytes!("../../assets/wss-fallback.html.br"));
    assert_eq!(worker.join().unwrap().unwrap(), TunnelError::NonTunnelRequest);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let requests: Vec<(Vec<u8>, bool)> = vec![
        (b"HEAD /anything HTTP/1.1\r\nHost: h\r\nAccept-Encoding: gzip\r\n\r\n".to_vec(), true),
        (b"GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(), true),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 999999999\r\n\r\n".to_vec(), true),
        (b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(), true),
        (b"GET / HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\n\r\n".to_vec(), true),
        (b"GET /tunnel HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 12\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec(), false),
        (b"GET / HTTP/1.1\nHost: h\n\n".to_vec(), false),
        (b"GET / HTTP/1.1\r\nHost: h\r\nHost: duplicate\r\n\r\n".to_vec(), true),
        (b"GET / HTTP/1.1\r\nHost: h\r\nAccept-Encoding: identity;q=0, *;q=0\r\n\r\n".to_vec(), true),
        (vec![b'X'; 8192], false),
        (b"GET / HTTP/1.1\r\nHost: h\r\nX: \xff\r\n\r\n".to_vec(), false),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), false),
    ];
    for (request, page_completed) in requests {
        let worker = spawn_https(listener.try_clone().unwrap(),
            OpenSslOuterTlsAcceptor::from_pem_files(t.path("outer.pem"), t.path("outer.key")).unwrap(), false);
        let response = http_request(&t, address, &request);
        assert_eq!(response.is_empty(), !page_completed, "unexpected scanner response category");
        if response.is_empty() {
            assert!(worker.join().unwrap().is_err(), "rejected scanner must not report a completed page");
            continue;
        }
        let separator = response.windows(4).position(|window| window == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&response[..separator]).unwrap();
        assert!(!head.starts_with("HTTP/1.1 101"), "scanner was upgraded: {head}");
        assert!(!head.to_ascii_lowercase().contains("server:"));
        assert!(head.contains("Connection: close\r\n"));
        assert_eq!(worker.join().unwrap().unwrap(), TunnelError::NonTunnelRequest);
    }
}

#[test]
fn real_tls_slow_header_is_bounded_then_another_page_is_served() {
    let t = Temp::new();
    setup(&t);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let outer = OpenSslOuterTlsAcceptor::from_pem_files(t.path("outer.pem"), t.path("outer.key")).unwrap();
    let started = Instant::now();
    let worker = thread::spawn(move || {
        let tcp = bounded_accept(&listener)?;
        boreas_tunnel::runtime::public_server_operation_with_fallback(
            tcp, Some(&outer), "/tunnel", true,
            Instant::now() + Duration::from_secs(2),
            |_io: &mut dyn Duplex| -> Result<(), TunnelError> { Ok(()) },
        ).map_err(|error| error.to_string())
    });
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_ca_file(t.path("outer-ca.pem")).unwrap();
    builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_3)).unwrap();
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    let mut tls = builder.build().connect("wss.boreas.test", tcp).unwrap();
    // Keep sending before any per-operation timeout. The shared absolute cutoff
    // still closes this socket; a byte cannot buy a new complete handshake.
    for byte in b"GET / HTTP/1.1\r\nHost: h\r\nX-Slow: ".iter().cycle().take(64) {
        if tls.write_all(&[*byte]).and_then(|()| tls.flush()).is_err() {
            break; // The absolute server deadline is the expected close.
        }
        thread::sleep(Duration::from_millis(75));
    }
    let error = worker.join().unwrap();
    assert!(error.is_err(), "slow incomplete header must not reach the callback");
    assert!(started.elapsed() < Duration::from_secs(15), "handshake watchdog did not finish");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let outer = OpenSslOuterTlsAcceptor::from_pem_files(t.path("outer.pem"), t.path("outer.key")).unwrap();
    let worker = spawn_https(listener, outer, false);
    assert!(http_request(&t, address, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").starts_with(b"HTTP/1.1 200 OK"));
    assert_eq!(worker.join().unwrap().unwrap(), TunnelError::NonTunnelRequest);
}

#[test]
fn real_tls_page_then_authorized_wss_hop_still_exchanges_application_frames() {
    let t = Temp::new();
    setup(&t);
    let (client_side, server_side) = sides(&t);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let outer = OpenSslOuterTlsAcceptor::from_pem_files(t.path("outer.pem"), t.path("outer.key")).unwrap();
    let page_worker = spawn_https(listener.try_clone().unwrap(), outer, false);
    assert!(http_request(&t, address, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(page_worker.join().unwrap().unwrap(), TunnelError::NonTunnelRequest);

    let server = thread::spawn(move || {
        let (mut accepted, _backend, _peer) = accept_session(&listener, server_side)?;
        let frame = accepted.session.recv_frame().map_err(|error| error.to_string())?;
        accepted.session.send_frame(frame.header.kind, &frame.body).map_err(|error| error.to_string())?;
        Ok::<_, String>(frame.body)
    });
    let link = LinkClient::new(Box::new(client_side.outer), client_side.hop);
    let mut hop = link.connect(&target(address, "wss.boreas.test"), policy(client_side.local, client_side.peer), IO_TIMEOUT).expect("WSS after HTTP scan");
    let probe = [boreas_proto::ControlType::Probe as u8];
    hop.send_frame(boreas_proto::Kind::Control, &probe).expect("application frame");
    let echoed = hop.recv_frame().expect("echoed authenticated frame");
    assert_eq!(echoed.body, probe);
    assert_eq!(server.join().unwrap().unwrap(), probe);
}
