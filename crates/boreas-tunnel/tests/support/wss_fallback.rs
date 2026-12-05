//! Real outer TLS and the production LinkServer fallback, not a mock server.
use super::*;
use boreas_tunnel::TunnelError;
use openssl::ssl::{SslConnector, SslMethod};

fn connector(t: &Temp) -> SslConnector {
    let mut builder = SslConnector::builder(SslMethod::tls()).expect("TLS client");
    builder.set_ca_file(t.path("outer-ca.pem")).expect("test CA");
    builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_3)).unwrap();
    builder.build()
}

fn request(
    connector: &SslConnector,
    address: SocketAddr,
    request: &[u8],
    timeout: Duration,
    require_clean_close: bool,
) -> Result<Vec<u8>, String> {
    let tcp = TcpStream::connect_timeout(&address, timeout).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(timeout)).unwrap();
    tcp.set_write_timeout(Some(timeout)).unwrap();
    let mut tls = connector.connect("wss.boreas.test", tcp).map_err(|e| e.to_string())?;
    tls.write_all(request).map_err(|e| e.to_string())?;
    tls.flush().map_err(|e| e.to_string())?;
    let mut output = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match tls.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                output.extend_from_slice(&buffer[..read]);
                assert!(output.len() <= 64 * 1024);
            }
            // Protocol rejection may close without a response. Successful
            // HTTP must terminate with close_notify, not swallow TLS truncation.
            Err(error) if !require_clean_close && output.is_empty()
                && (matches!(error.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset)
                    || error.to_string().contains("unexpected eof while reading")) => break,
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(output)
}

fn serve_once(
    listener: &TcpListener,
    side: ServerSide,
    fallback: bool,
    deadline: Instant,
) -> thread::JoinHandle<TunnelError> {
    let listener = listener.try_clone().expect("clone listening socket");
    thread::spawn(move || {
        let tcp = bounded_accept(&listener).expect("bounded TCP accept");
        let limits = admission();
        let outcome = match LinkServer::new(side.hop)
            .with_wss_fallback(fallback)
            .accept_tls_stream_until(tcp, &side.outer, policy(side.local, side.peer), deadline, &limits)
        {
            Err(error) => error,
            Ok(_) => panic!("ordinary HTTP unexpectedly created an authenticated session"),
        };
        let snapshot = limits.snapshot().unwrap();
        assert_eq!((snapshot.handshakes, snapshot.authenticated, snapshot.bytes), (0, 0, 0));
        outcome
    })
}

fn split_response(response: &[u8]) -> (&str, &[u8]) {
    let end = response.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP head");
    (std::str::from_utf8(&response[..end]).expect("ASCII response head"), &response[end + 4..])
}

#[test]
fn real_tls_page_and_scanners_leave_listener_ready_for_another_connection() {
    let t = Temp::new();
    setup(&t);
    let connector = connector(&t);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let cases: Vec<(Vec<u8>, bool)> = vec![
        (b"GET / HTTP/1.1\r\nHost: wss.boreas.test\r\nAccept-Encoding: br, gzip\r\n\r\n".to_vec(), true),
        (b"HEAD /scanner HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(), true),
        (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 999999\r\n\r\n".to_vec(), true),
        (b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(), true),
        (b"GET /tunnel HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\n\r\n".to_vec(), true),
        (b"GET / HTTP/1.1\r\nHost: h\r\nHost: duplicate\r\n\r\n".to_vec(), true),
        (b"GET / HTTP/1.1\r\nHost: h\r\nAccept-Encoding: identity;q=0\r\n\r\n".to_vec(), true),
        (b"GET / HTTP/1.1\nHost: h\n\n".to_vec(), false),
        (b"GET /tunnel HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 12\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec(), true),
        (vec![b'X'; 8192], false),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), false),
    ];
    for (index, (wire, completed)) in cases.into_iter().enumerate() {
        let (_, side) = sides(&t);
        let worker = serve_once(&listener, side, true, Instant::now() + IO_TIMEOUT);
        let response = request(&connector, address, &wire, IO_TIMEOUT, completed).unwrap();
        assert_eq!(response.is_empty(), !completed, "case {index}");
        let error = worker.join().expect("worker panic");
        if completed {
            assert_eq!(error, TunnelError::NonTunnelRequest, "case {index}");
            let (head, body) = split_response(&response);
            assert!(!head.starts_with("HTTP/1.1 101"), "{head}");
            assert!(head.lines().any(|line| line == "Connection: close"));
            assert!(!head.to_ascii_lowercase().contains("server:"));
            if index == 0 {
                assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
                assert_eq!(body, include_bytes!("../../assets/wss-fallback.html"));
            }
            match index {
                0 | 1 => assert!(head.starts_with("HTTP/1.1 200 OK\r\n")),
                6 => assert!(head.starts_with("HTTP/1.1 406 Not Acceptable\r\n")),
                _ => assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n")),
            }
            if index != 0 { assert!(body.is_empty()); }
        } else {
            assert_ne!(error, TunnelError::NonTunnelRequest, "case {index}");
        }
    }
    // The same listening socket remains usable after all those requests.
    let (_, side) = sides(&t);
    let worker = serve_once(&listener, side, true, Instant::now() + IO_TIMEOUT);
    assert!(request(&connector, address, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", IO_TIMEOUT, true).unwrap().starts_with(b"HTTP/1.1 200"));
    assert_eq!(worker.join().unwrap(), TunnelError::NonTunnelRequest);
}

#[test]
fn real_tls_slow_header_is_bounded_then_another_page_is_served() {
    let t = Temp::new();
    setup(&t);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (_, side) = sides(&t);
    let started = Instant::now();
    let worker = serve_once(&listener, side, true, Instant::now() + Duration::from_secs(2));
    let connector = connector(&t);
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    let mut tls = connector.connect("wss.boreas.test", tcp).unwrap();
    for byte in b"GET / HTTP/1.1\r\nHost: h\r\nX-Slow: ".iter().cycle().take(64) {
        if tls.write_all(&[*byte]).and_then(|()| tls.flush()).is_err() { break; }
        thread::sleep(Duration::from_millis(75));
    }
    assert_ne!(worker.join().unwrap(), TunnelError::NonTunnelRequest);
    assert!(started.elapsed() < Duration::from_secs(15));

    let (_, side) = sides(&t);
    let worker = serve_once(&listener, side, true, Instant::now() + IO_TIMEOUT);
    assert!(request(&connector, address, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", IO_TIMEOUT, true).unwrap().starts_with(b"HTTP/1.1 200"));
    assert_eq!(worker.join().unwrap(), TunnelError::NonTunnelRequest);
}

#[test]
fn real_tls_page_then_authorized_wss_hop_still_exchanges_application_frames() {
    let t = Temp::new();
    setup(&t);
    let (client_side, server_side) = sides(&t);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (_, page_side) = sides(&t);
    let page_worker = serve_once(&listener, page_side, true, Instant::now() + IO_TIMEOUT);
    assert!(request(&connector(&t), address, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", IO_TIMEOUT, true).unwrap().starts_with(b"HTTP/1.1 200"));
    assert_eq!(page_worker.join().unwrap(), TunnelError::NonTunnelRequest);

    // Fallback remains enabled for the real authorized hop on the same socket.
    let server = thread::spawn(move || {
        let tcp = bounded_accept(&listener)?;
        let mut accepted = LinkServer::new(server_side.hop)
            .with_wss_fallback(true)
            .accept_tls_stream(tcp, &server_side.outer,
                policy(server_side.local, server_side.peer), IO_TIMEOUT, &admission())
            .map_err(|error| error.to_string())?;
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
