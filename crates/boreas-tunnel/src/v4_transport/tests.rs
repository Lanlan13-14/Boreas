//! Loopback evidence for the v4 outer-transport seam.
//!
//! These tests are authored for CI and are not run locally. They use only the
//! loopback interface and the crate's existing `cfg(test)` plaintext outer-TLS
//! fixture (`TestOnlyPlaintextOuter`), which performs **no TLS**. The WSS cases
//! therefore prove the adapter's wiring — class decision, real RFC 6455
//! upgrade, path gate, bounded redirect following, deadline handling — and are not
//! evidence that outer TLS or certificate verification works. They never touch
//! a public network, a CDN, or a real certificate.

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use crate::{
    TunnelError,
    stream::Duplex,
    tls::{OuterTlsConnector, TestOnlyPlaintextOuter},
    ws::{WsError, WsKeepaliveInterval},
    ws_endpoint::{SystemWsEndpointResolver, WsEndpoint, WsEndpointError},
};

use super::*;

/// RFC 6455 handshake constant, duplicated locally so the raw test peer stays
/// independent of the production encoder it is checking.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn deadline_in(seconds: u64) -> Instant {
    deadline_after(Duration::from_secs(seconds)).expect("budget")
}

fn loopback() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let address = listener.local_addr().expect("local addr");
    (listener, address)
}

fn read_exact_within(stream: &mut dyn Read, expected: &[u8]) {
    let mut buffer = vec![0u8; expected.len()];
    stream.read_exact(&mut buffer).expect("read");
    assert_eq!(buffer, expected, "byte order or pre-consumption differs");
}

/// Read until EOF without treating a reset as failure. A timeout is a real
/// failure: it means the peer kept the socket open, which some cases falsify.
fn drain_until_eof(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return bytes,
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return bytes,
            Err(error) => panic!("unexpected transport state: {error:?}"),
        }
    }
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let value = (u32::from(chunk[0]) << 16) | (u32::from(second) << 8) | u32::from(third);
        out.push(char::from(ALPHABET[((value >> 18) & 0x3f) as usize]));
        out.push(char::from(ALPHABET[((value >> 12) & 0x3f) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(ALPHABET[((value >> 6) & 0x3f) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(ALPHABET[(value & 0x3f) as usize])
        } else {
            '='
        });
    }
    out
}

fn accept_key(key: &str) -> String {
    let mut material = key.as_bytes().to_vec();
    material.extend_from_slice(WS_GUID.as_bytes());
    base64(&crate::sha1::sha1(&material))
}

fn read_head(tcp: &mut TcpStream, limit: usize) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < limit, "raw peer HTTP head exceeded the bound");
        if tcp.read(&mut byte).expect("read head") == 0 {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).expect("ascii head")
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// One RFC 6455 frame `(opcode, masked, payload length)`. The raw peer only
/// needs to see keepalive control frames, so payload bytes are discarded.
fn read_frame(tcp: &mut TcpStream) -> io::Result<(u8, bool, usize)> {
    let mut head = [0u8; 2];
    tcp.read_exact(&mut head)?;
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    let mut length = usize::from(head[1] & 0x7f);
    if length == 126 {
        let mut extended = [0u8; 2];
        tcp.read_exact(&mut extended)?;
        length = usize::from(u16::from_be_bytes(extended));
    } else if length == 127 {
        let mut extended = [0u8; 8];
        tcp.read_exact(&mut extended)?;
        length = u64::from_be_bytes(extended) as usize;
    }
    if masked {
        let mut mask = [0u8; 4];
        tcp.read_exact(&mut mask)?;
    }
    let mut payload = vec![0u8; length];
    tcp.read_exact(&mut payload)?;
    Ok((opcode, masked, length))
}

/// Write one unmasked server frame. The raw peers below need to originate a
/// Ping (and deliver one data byte) so a response-only client must answer
/// without ever starting its own heartbeat.
fn write_server_frame(tcp: &mut TcpStream, opcode: u8, payload: &[u8]) {
    assert!(payload.len() < 126, "test frames stay in the short form");
    let mut frame = vec![0x80 | opcode, payload.len() as u8];
    frame.extend_from_slice(payload);
    tcp.write_all(&frame).expect("write server frame");
    tcp.flush().expect("flush server frame");
}

/// Wait up to `budget` for the first frame. `None` means the peer stayed silent
/// (or closed), which two cases below assert deliberately.
fn frame_within(tcp: &mut TcpStream, budget: Duration) -> Option<(u8, bool, usize)> {
    let until = Instant::now() + budget;
    let left = until
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    tcp.set_read_timeout(Some(left)).expect("timeout");
    match read_frame(tcp) {
        Ok(frame) => Some(frame),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::UnexpectedEof
            ) =>
        {
            None
        }
        Err(error) => panic!("raw frame read failed: {error:?}"),
    }
}

/// The only supported production order: the caller has already cleared the
/// handshake deadline, then applies the one-shot role decision once.
fn activate_after_clear(
    stream: &mut dyn Duplex,
    local: SessionRole,
    peer: SessionRole,
    interval: WsKeepaliveInterval,
) {
    stream.clear_handshake_deadline().expect("clear deadline");
    WssHeartbeatActivation::from_verified_roles(local, peer, interval)
        .expect("v4 role topology")
        .apply(stream)
        .expect("configure v4 wss heartbeat");
}

/// Write one masked client frame. A raw peer that drives a `WssIngress` must
/// satisfy the server's client-masking rule.
fn write_client_frame(tcp: &mut TcpStream, opcode: u8, payload: &[u8]) {
    assert!(payload.len() < 126, "test frames stay in the short form");
    let mask = [0x37u8, 0xfa, 0x21, 0x3d];
    let mut frame = vec![0x80 | opcode, 0x80 | payload.len() as u8];
    frame.extend_from_slice(&mask);
    for (index, byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask[index % 4]);
    }
    tcp.write_all(&frame).expect("write client frame");
    tcp.flush().expect("flush client frame");
}

/// Drive `progress_io` for a bounded window without any read, so an
/// unsolicited heartbeat would be observable by the raw peer.
fn pump_progress(stream: &mut dyn Duplex, budget: Duration) {
    let until = Instant::now() + budget;
    while Instant::now() < until {
        if stream.progress_io().is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Read one payload byte under a bounded wait. The stream may be nonblocking
/// after `enable_progress`, so `WouldBlock` is retried rather than treated as a
/// failure.
fn read_byte_within(stream: &mut dyn Duplex, budget: Duration) -> Option<u8> {
    let until = Instant::now() + budget;
    let mut byte = [0u8; 1];
    while Instant::now() < until {
        match stream.read(&mut byte) {
            Ok(0) => return None,
            Ok(_) => return Some(byte[0]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("payload read failed: {error:?}"),
        }
    }
    None
}

#[derive(Default)]
struct CountingDialer {
    calls: AtomicUsize,
}

impl TransportDialer for CountingDialer {
    fn dial(&self, address: SocketAddr, deadline: Instant) -> io::Result<TcpStream> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        SystemDialer.dial(address, deadline)
    }
}

/// Outer TLS that refuses, as a build without a reviewed backend does.
struct RefusingOuter;

impl OuterTlsConnector for RefusingOuter {
    fn connect(&self, _tcp: TcpStream, _server_name: &str) -> Result<Box<dyn Duplex>, TunnelError> {
        Err(TunnelError::Unsupported("no outer TLS backend"))
    }
}

/// Resolver that panics if called: a pinned dial override must never resolve.
struct NoResolve;

impl crate::ws_endpoint::WsEndpointResolver for NoResolve {
    fn resolve(&self, _host: &str, _port: u16, _deadline: Instant) -> io::Result<Vec<SocketAddr>> {
        panic!("a pinned dial override must not resolve")
    }
}

/// Injected dialer: `connect_candidates` must keep using `dial`, including
/// its blocking behaviour. It must not switch this type onto the system race.
struct InjectedDialer {
    dials: AtomicUsize,
}

impl TransportDialer for InjectedDialer {
    fn dial(&self, address: SocketAddr, deadline: Instant) -> io::Result<TcpStream> {
        self.dials.fetch_add(1, Ordering::Relaxed);
        SystemDialer.dial(address, deadline)
    }
}

#[test]
fn system_dialer_drops_slow_candidate_without_waiting_out_the_batch() {
    // A sleep before `accept` is not TCP latency: the handshake completes in
    // the kernel backlog without the accept thread. Both listeners therefore
    // accept immediately. The contract under test is cancellation of the
    // losing socket and that `peer_addr` belongs to the candidate set. It is
    // not a claim that one fixed address won, and it does not assert a wall
    // clock.
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let first_addr = first.local_addr().unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    let second_addr = second.local_addr().unwrap();
    let candidates = [first_addr, second_addr];
    let first_peer = thread::spawn(move || first.accept().map(|_| ()));
    let second_peer = thread::spawn(move || second.accept().map(|_| ()));
    let selected = SystemDialer
        .connect_candidates(&candidates, Instant::now() + Duration::from_secs(2))
        .expect("system candidate race");
    let peer = selected.peer_addr().unwrap();
    assert!(
        candidates.contains(&peer),
        "winner {peer} is not one of the raced candidates"
    );
    assert!(
        selected.nodelay().unwrap(),
        "the winning TCP socket keeps TCP_NODELAY"
    );
    // Dropping the winner shuts the selected socket down. The other candidate
    // must already have been closed by the race, so both accept threads can
    // finish without this test waiting out a batch budget.
    drop(selected);
    let _ = first_peer.join();
    let _ = second_peer.join();
}

#[test]
fn injected_dialer_keeps_its_own_dial_and_does_not_race_tls() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || listener.accept().map(|_| ()));
    let dialer = InjectedDialer {
        dials: AtomicUsize::new(0),
    };
    let selected = dial_lowest_latency(
        &dialer,
        &[address, address],
        Instant::now() + Duration::from_secs(2),
    )
    .expect("injected dial");
    assert_eq!(selected.peer_addr().unwrap(), address);
    assert!(selected.nodelay().unwrap());
    // Duplicate answers collapse to one candidate, then one custom `dial`.
    assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
    drop(selected);
    let _ = peer.join();
}

#[test]
fn direct_loopback_hands_over_the_peer_first_byte_and_echoes() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        tcp.write_all(b"BWG3").expect("write magic-shaped bytes");
        let mut echo = [0u8; 4];
        tcp.read_exact(&mut echo).expect("read echo");
        echo
    });

    // A short budget: if any layer consumed the peer's opening bytes without
    // surfacing them, this read dies on the deadline instead of passing.
    let session = dial_direct(&SystemDialer, address, deadline_in(2)).expect("dial");
    assert_eq!(session.class(), V4Transport::Direct);
    assert_eq!(
        session.keepalive(),
        None,
        "Direct has no protocol keepalive"
    );
    assert_eq!(
        session.next_heartbeat_wake(),
        None,
        "Direct has no WSS heartbeat to schedule"
    );
    let mut stream = session.into_stream();
    read_exact_within(&mut stream, b"BWG3");
    stream.write_all(b"pong").expect("write");
    stream.flush().expect("flush");
    assert_eq!(&server.join().expect("server"), b"pong");
}

#[test]
fn direct_ingress_hands_back_the_same_first_byte() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let session = DirectIngress::new()
            .accept(tcp, deadline_in(5))
            .expect("accept direct");
        assert_eq!(session.class(), V4Transport::Direct);
        assert_eq!(session.keepalive(), None);
        assert_eq!(session.next_heartbeat_wake(), None);
        let mut stream = session.into_stream();
        let mut opening = [0u8; 4];
        stream.read_exact(&mut opening).expect("read opening");
        opening
    });

    let mut client = TcpStream::connect(address).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client.write_all(b"HWv1").expect("write");
    assert_eq!(&server.join().expect("server"), b"HWv1");
}

#[test]
fn direct_dial_reports_a_connect_failure_as_a_dial_error() {
    let (listener, address) = loopback();
    drop(listener); // nothing listens on that port any more
    let error = dial_direct(&SystemDialer, address, deadline_in(5)).err();
    assert!(
        matches!(error, Some(V4TransportError::Dial(_))),
        "expected Dial(..), got {error:?}"
    );
}

/// Resolver stub returning fixed candidates; records whether it was consulted.
struct FixedResolver {
    addresses: Vec<SocketAddr>,
    calls: AtomicUsize,
}

impl crate::ws_endpoint::WsEndpointResolver for FixedResolver {
    fn resolve(
        &self,
        _host: &str,
        port: u16,
        _deadline: Instant,
    ) -> io::Result<Vec<SocketAddr>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .addresses
            .iter()
            .map(|address| SocketAddr::new(address.ip(), port))
            .collect())
    }
}

#[test]
fn dial_direct_resolved_hostname_resolves_and_dials_direct_class() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        tcp.write_all(b"HWv1").expect("write");
        tcp.flush().expect("flush");
    });
    let resolver = FixedResolver {
        addresses: vec![address],
        calls: AtomicUsize::new(0),
    };
    let session = dial_direct_resolved(
        &SystemDialer,
        &resolver,
        "core1.example.test",
        address.port(),
        deadline_in(5),
    )
    .expect("resolved direct dial");
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
    assert_eq!(session.class(), V4Transport::Direct);
    assert_eq!(session.keepalive(), None);
    let mut stream = session.into_stream();
    read_exact_within(&mut stream, b"HWv1");
    server.join().expect("server");
}

#[test]
fn dial_direct_resolved_ip_literal_skips_resolver() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (_tcp, _) = listener.accept().expect("accept");
    });
    let session = dial_direct_resolved(
        &SystemDialer,
        &NoResolve,
        "127.0.0.1",
        address.port(),
        deadline_in(5),
    )
    .expect("ip direct dial");
    assert_eq!(session.class(), V4Transport::Direct);
    assert_eq!(session.keepalive(), None);
    drop(session);
    server.join().expect("server");
}

#[test]
fn dial_direct_resolved_rejects_empty_resolution() {
    let resolver = FixedResolver {
        addresses: Vec::new(),
        calls: AtomicUsize::new(0),
    };
    let error = dial_direct_resolved(
        &SystemDialer,
        &resolver,
        "core1.example.test",
        7443,
        deadline_in(5),
    )
    .err();
    assert!(
        matches!(error, Some(V4TransportError::Resolve(_))),
        "expected Resolve(..), got {error:?}"
    );
}

#[test]
fn expired_deadline_fails_before_any_dial_and_budget_overflow_is_explicit() {
    let dialer = CountingDialer::default();
    let address: SocketAddr = "127.0.0.1:9".parse().expect("address");
    assert_eq!(
        dial_direct(&dialer, address, Instant::now()).err(),
        Some(V4TransportError::Deadline)
    );
    assert_eq!(
        dialer.calls.load(Ordering::Relaxed),
        0,
        "a deadline check must precede the dial"
    );
    assert_eq!(
        deadline_after(Duration::MAX).err(),
        Some(V4TransportError::BudgetOverflow)
    );
}

#[test]
fn wss_dial_refuses_plaintext_ws_and_opens_no_socket() {
    let dialer = CountingDialer::default();
    for locator in ["ws://core.example/tunnel", "http://core.example/tunnel"] {
        let endpoint = WsEndpoint::parse(locator).expect("url");
        assert_eq!(
            dial_wss(
                &dialer,
                &SystemWsEndpointResolver,
                &endpoint,
                &TestOnlyPlaintextOuter,
                WsKeepaliveInterval::default(),
                deadline_in(5)
            )
            .err(),
            Some(V4TransportError::ClassMismatch),
            "{locator}"
        );
    }
    assert_eq!(
        dialer.calls.load(Ordering::Relaxed),
        0,
        "a class downgrade must not even resolve or dial"
    );
}

#[test]
fn wss_wiring_over_loopback_plaintext_outer_fixture() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let session = WssIngress::new("/tunnel", WsKeepaliveInterval::default())
            .expect("path")
            .accept(tcp, &TestOnlyPlaintextOuter, deadline_in(5))
            .expect("accept wss");
        assert_eq!(session.class(), V4Transport::Wss);
        assert_eq!(
            session.keepalive(),
            Some(WsKeepaliveInterval::default()),
            "the listener's own configured interval is reported back"
        );
        assert_eq!(
            session.next_heartbeat_wake(),
            None,
            "the upgrade starts response-only"
        );
        let mut stream = session.into_stream();
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).expect("read request");
        stream.write_all(b"back").expect("write");
        stream.flush().expect("flush");
        request
    });

    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), None, None)
        .expect("overrides");
    let session = dial_wss(
        &SystemDialer,
        &SystemWsEndpointResolver,
        &endpoint,
        &TestOnlyPlaintextOuter,
        WsKeepaliveInterval::default(),
        deadline_in(5),
    )
    .expect("wss dial");
    assert_eq!(session.class(), V4Transport::Wss);
    assert_eq!(session.keepalive(), Some(WsKeepaliveInterval::default()));
    assert_eq!(
        session.next_heartbeat_wake(),
        None,
        "the dial starts response-only"
    );
    let mut stream = session.into_stream();
    stream.write_all(b"ping").expect("write");
    stream.flush().expect("flush");
    read_exact_within(&mut stream, b"back");
    assert_eq!(&server.join().expect("server"), b"ping");
}

/// Serve two upgrades on the pinned loopback route. The first answers `302` to
/// a same-origin path; the second completes the handshake and echoes one byte.
fn redirect_then_upgrade(
    location: &'static str,
) -> (SocketAddr, Arc<AtomicUsize>, thread::JoinHandle<String>) {
    let (listener, address) = loopback();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let server = thread::spawn(move || {
        let mut requests = String::new();
        for round in 0..2 {
            let (mut tcp, _) = listener.accept().expect("accept");
            // A zero-byte wake-up connection (sent by the test after a rejected
            // redirect) ends the fixture instead of leaving it blocked.
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            let request = read_head(&mut tcp, 16 * 1024);
            if request.is_empty() {
                break;
            }
            requests.push_str(&request);
            seen.fetch_add(1, Ordering::Relaxed);
            if round == 0 {
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                tcp.write_all(response.as_bytes()).expect("write redirect");
                tcp.flush().expect("flush");
                drop(tcp);
                continue;
            }
            let key = header(&request, "Sec-WebSocket-Key")
                .expect("client key")
                .to_owned();
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept_key(&key)
            );
            tcp.write_all(response.as_bytes()).expect("write upgrade");
            tcp.flush().expect("flush");
            if read_frame(&mut tcp).is_ok() {
                write_server_frame(&mut tcp, 0x2, b"y");
            }
            drop(tcp);
            break;
        }
        // A rejected redirect stops after the first request: the client has
        // already returned, and no second accept may block this thread.
        drop(listener);
        requests
    });
    (address, calls, server)
}

/// A CDN whose origin is down still completes TLS and answers the upgrade.
/// The caller must be able to tell that from a wrong path or a refusal.
#[test]
fn wss_dial_tells_an_unavailable_service_from_a_refusal() {
    for (status, expected) in [
        ("521 Origin Down", WsError::Unavailable(521)),
        ("502 Bad Gateway", WsError::Unavailable(502)),
        ("429 Too Many Requests", WsError::Unavailable(429)),
        ("404 Not Found", WsError::BadStatus),
        ("403 Forbidden", WsError::BadStatus),
        ("200 OK", WsError::BadStatus),
    ] {
        let (listener, address) = loopback();
        let server = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept");
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            read_head(&mut tcp, 16 * 1024);
            write!(tcp, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").expect("write status");
        });
        let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
            .expect("url")
            .with_overrides(Some(address), Some("core.example"), Some("core.example"))
            .expect("overrides");
        let result = dial_wss(
            &SystemDialer,
            &SystemWsEndpointResolver,
            &endpoint,
            &TestOnlyPlaintextOuter,
            WsKeepaliveInterval::default(),
            deadline_in(5),
        );
        assert_eq!(result.err(), Some(V4TransportError::Upgrade(expected)));
        server.join().expect("server");
    }
}

/// A rejected redirect leaves the fixture blocked in `accept` for a second
/// request that will never come. Connect once and close: the fixture reads an
/// empty head and exits, so `join` cannot hang the test run.
fn wake_fixture(address: SocketAddr, server: thread::JoinHandle<String>) {
    drop(TcpStream::connect(address));
    server.join().expect("redirect fixture thread");
}

#[test]
fn wss_dial_follows_a_same_origin_redirect_with_the_pinned_route() {
    let (address, calls, server) = redirect_then_upgrade("/moved");
    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), Some("core.example"), Some("core.example"))
        .expect("overrides");
    let session = dial_wss(
        &SystemDialer,
        &SystemWsEndpointResolver,
        &endpoint,
        &TestOnlyPlaintextOuter,
        WsKeepaliveInterval::default(),
        deadline_in(5),
    )
    .expect("redirected wss dial");
    assert_eq!(session.class(), V4Transport::Wss);
    let stream = session.into_stream();
    let mut stream = stream;
    stream.write_all(b"x").expect("client data");
    stream.flush().expect("flush");
    assert_eq!(
        read_byte_within(&mut stream, Duration::from_secs(5)),
        Some(b'y')
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    let requests = server.join().expect("server");
    assert!(
        requests.starts_with("GET /tunnel HTTP/1.1\r\n"),
        "{requests}"
    );
    assert!(
        requests.contains("\r\nHost: core.example\r\n"),
        "{requests}"
    );
    assert!(requests.contains("GET /moved HTTP/1.1\r\n"), "{requests}");
    let moved = requests.find("GET /moved").expect("second request");
    assert!(
        requests[moved..].contains("\r\nHost: core.example\r\n"),
        "{requests}"
    );
}

#[test]
fn wss_dial_rejects_a_downgrade_and_a_loop_without_further_dials() {
    // wss -> ws is refused by the shared URL policy; the second listener is
    // never contacted because the redirect is rejected before any redial.
    let (address, calls, server) = redirect_then_upgrade("ws://core.example/moved");
    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), None, None)
        .expect("overrides");
    let error = dial_wss(
        &SystemDialer,
        &SystemWsEndpointResolver,
        &endpoint,
        &TestOnlyPlaintextOuter,
        WsKeepaliveInterval::default(),
        deadline_in(5),
    )
    .expect_err("downgrade must fail");
    assert_eq!(
        error,
        V4TransportError::Redirect(WsEndpointError::InsecureRedirect)
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    wake_fixture(address, server);

    let (address, calls, server) = redirect_then_upgrade("/tunnel");
    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), None, None)
        .expect("overrides");
    let error = dial_wss(
        &SystemDialer,
        &SystemWsEndpointResolver,
        &endpoint,
        &TestOnlyPlaintextOuter,
        WsKeepaliveInterval::default(),
        deadline_in(5),
    )
    .expect_err("redirect loop must fail");
    assert_eq!(
        error,
        V4TransportError::Redirect(WsEndpointError::RedirectLoop)
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    wake_fixture(address, server);
}

#[test]
fn wss_ingress_rejects_a_wrong_path_before_switching_protocols() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        WssIngress::new("/tunnel", WsKeepaliveInterval::default())
            .expect("path")
            .accept(tcp, &TestOnlyPlaintextOuter, deadline_in(5))
            .err()
    });

    let mut client = TcpStream::connect(address).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    client
        .write_all(
            b"GET /other HTTP/1.1\r\nHost: core.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .expect("write upgrade");
    let answer = drain_until_eof(&mut client);

    assert_eq!(
        server.join().expect("server"),
        Some(V4TransportError::Upgrade(WsError::InvalidTarget))
    );
    assert!(
        !answer.windows(9).any(|window| window == b"101 Switc"),
        "a wrong path must never receive 101: {answer:?}"
    );
}

#[test]
fn wss_ingress_serves_page_only_when_explicitly_enabled() {
    for (enabled, expected) in [(false, None), (true, Some("200 OK"))] {
        let (listener, address) = loopback();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            WssIngress::new_with_fallback("/tunnel", WsKeepaliveInterval::default(), enabled)
                .expect("ingress")
                .accept(tcp, &TestOnlyPlaintextOuter, deadline_in(5))
        });
        let mut client = TcpStream::connect(address).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: core.example\r\nConnection: close\r\n\r\n")
            .expect("request");
        let response = read_head(&mut client, 8192);
        match expected {
            Some(status) => assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "enabled fallback should return its static page: {response:?}"
            ),
            None => assert!(
                response.is_empty(),
                "disabled fallback should reject the ordinary HTTP request without serving a page: {response:?}"
            ),
        }
        let result = server.join().expect("server");
        match (enabled, result) {
            (true, Err(V4TransportError::HttpComplete)) => {}
            (false, Err(V4TransportError::Upgrade(WsError::InvalidTarget))) => {}
            (_, other) => panic!("unexpected WSS fallback result: {other:?}"),
        }
    }
}

#[test]
fn wss_ingress_rejects_invalid_configured_paths() {
    for bad in ["", "tunnel", "/bad path", "/trail#fragment"] {
        assert_eq!(
            WssIngress::new(bad, WsKeepaliveInterval::default()).err(),
            Some(V4TransportError::InvalidPath),
            "{bad:?}"
        );
    }
    assert_eq!(
        WssIngress::new("/", WsKeepaliveInterval::default())
            .expect("root")
            .path(),
        "/"
    );
}

#[test]
fn wss_ingress_stores_the_explicit_keepalive_interval() {
    let short = WsKeepaliveInterval::new(30).expect("interval");
    let ingress = WssIngress::new("/tunnel", short).expect("ingress");
    assert_eq!(ingress.keepalive(), short);
    assert_ne!(ingress.keepalive(), WsKeepaliveInterval::default());
    assert_eq!(WsKeepaliveInterval::default().seconds(), 120);
    // There is no "off" spelling: zero seconds is refused before it reaches the
    // listener, so a v4 WSS link always carries a bounded interval.
    assert!(WsKeepaliveInterval::new(0).is_err());
}

#[test]
fn wss_dial_without_outer_tls_sends_no_upgrade_request() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        drain_until_eof(&mut tcp)
    });

    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), None, None)
        .expect("overrides");
    assert!(matches!(
        dial_wss(
            &SystemDialer,
            &SystemWsEndpointResolver,
            &endpoint,
            &RefusingOuter,
            WsKeepaliveInterval::default(),
            deadline_in(5),
        ),
        Err(V4TransportError::OuterTls(_))
    ));
    assert!(
        server.join().expect("server").is_empty(),
        "a failed outer TLS must not fall back to a plaintext upgrade"
    );
}

/// The configured interval must reach the client's `WsStream` unchanged once
/// the authenticated Core-Core role decision activates it. A silent transport
/// default (120 s) would emit nothing inside the 1 s case, so this test fails
/// if the parameter is ignored.
#[test]
fn wss_dial_applies_the_configured_keepalive_interval() {
    for (interval, ping_expected) in [
        (WsKeepaliveInterval::new(1).expect("interval"), true),
        (WsKeepaliveInterval::new(86_400).expect("interval"), false),
    ] {
        let seen = Arc::new(AtomicBool::new(false));
        let peer_seen = Arc::clone(&seen);
        let (listener, address) = loopback();
        let peer = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept");
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            let head = read_head(&mut tcp, 8192);
            assert!(head.starts_with("GET /tunnel HTTP/1.1\r\n"), "{head}");
            let key = header(&head, "sec-websocket-key").expect("client key");
            let accept = accept_key(key);
            tcp.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                     Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            )
            .expect("write 101");
            tcp.flush().expect("flush");
            let budget = Duration::from_millis(if ping_expected { 3000 } else { 1400 });
            let frame = frame_within(&mut tcp, budget);
            peer_seen.store(true, Ordering::Release);
            frame
        });

        let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
            .expect("url")
            .with_overrides(Some(address), None, None)
            .expect("overrides");
        let session = dial_wss(
            &SystemDialer,
            &SystemWsEndpointResolver,
            &endpoint,
            &TestOnlyPlaintextOuter,
            interval,
            deadline_in(10),
        )
        .expect("wss dial");
        assert_eq!(
            session.keepalive(),
            Some(interval),
            "the dialer's own configured interval is reported back"
        );
        let mut stream = session.into_stream();
        // Documented order: inner verification, then clear the deadline, then
        // the one-shot role decision, then enable progress. Only `progress_io`
        // can emit the bounded Ping.
        activate_after_clear(&mut *stream, SessionRole::Core, SessionRole::Core, interval);
        assert!(stream.enable_progress().expect("enable progress"));
        assert!(
            stream.next_wss_heartbeat_wake().is_some(),
            "an active Core-Core stream must expose its next heartbeat wake"
        );
        let until = Instant::now() + Duration::from_millis(if ping_expected { 2000 } else { 1600 });
        while Instant::now() < until && !seen.load(Ordering::Acquire) {
            if stream.progress_io().is_err() {
                break; // peer already closed after the observation
            }
            thread::sleep(Duration::from_millis(20));
        }

        let frame = peer.join().expect("peer");
        if ping_expected {
            assert_eq!(
                frame.map(|(opcode, masked, _)| (opcode, masked)),
                Some((0x9, true)),
                "the 1 s client policy must emit a masked Ping"
            );
        } else {
            assert_eq!(frame, None, "the 86400 s policy must stay silent");
        }
    }
}

/// Core-Core is active regardless of direction: the accepting Core's `WsStream`
/// must expose the same schedule as the dialer's. The same local interval must
/// reach the *server*, not only the client.
#[test]
fn wss_ingress_applies_the_configured_keepalive_interval() {
    let interval = WsKeepaliveInterval::new(1).expect("interval");
    let seen = Arc::new(AtomicBool::new(false));
    let server_seen = Arc::clone(&seen);
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let session = WssIngress::new("/tunnel", interval)
            .expect("ingress")
            .accept(tcp, &TestOnlyPlaintextOuter, deadline_in(10))
            .expect("accept");
        assert_eq!(session.class(), V4Transport::Wss);
        assert_eq!(session.keepalive(), Some(interval));
        let mut stream = session.into_stream();
        activate_after_clear(&mut *stream, SessionRole::Core, SessionRole::Core, interval);
        assert!(stream.enable_progress().expect("enable progress"));
        assert!(
            stream.next_wss_heartbeat_wake().is_some(),
            "an active Core-Core stream must expose its next heartbeat wake"
        );
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until && !server_seen.load(Ordering::Acquire) {
            if stream.progress_io().is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    let mut peer = TcpStream::connect(address).expect("connect");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    peer.write_all(
        format!(
            "GET /tunnel HTTP/1.1\r\nHost: core.example\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("write upgrade");
    peer.flush().expect("flush");
    let head = read_head(&mut peer, 8192);
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    let expected = accept_key(key);
    assert_eq!(
        header(&head, "sec-websocket-accept"),
        Some(expected.as_str())
    );

    let frame = frame_within(&mut peer, Duration::from_secs(3));
    seen.store(true, Ordering::Release);
    drop(peer);
    server.join().expect("server");
    assert_eq!(
        frame.map(|(opcode, masked, _)| (opcode, masked)),
        Some((0x9, false)),
        "the 1 s listener policy must emit an unmasked server Ping"
    );
}

#[test]
fn heartbeat_direction_is_transport_neutral_and_rejects_edge_edge() {
    use SessionRole::{Core, Edge};

    assert_eq!(
        Core.heartbeat_direction(Core),
        Ok(HeartbeatDirection::Active),
        "Core-Core is active on both dial and accept"
    );
    assert_eq!(
        Edge.heartbeat_direction(Core),
        Ok(HeartbeatDirection::Active),
        "an Edge dialling a Core is the initiating side"
    );
    assert_eq!(
        Core.heartbeat_direction(Edge),
        Ok(HeartbeatDirection::ResponseOnly),
        "a Core never originates heartbeat traffic toward an Edge"
    );
    assert_eq!(
        Edge.heartbeat_direction(Edge),
        Err(HeartbeatRoleError::TopologyNotSupported),
        "an Edge never accepts a v4 session"
    );

    // The decision has no dial/accept input and no endpoint-specific branch;
    // repeating it yields exactly the same answer.
    assert_eq!(
        Core.heartbeat_direction(Core),
        Core.heartbeat_direction(Core)
    );

    let interval = WsKeepaliveInterval::new(30).expect("interval");
    let response_only = WssHeartbeatActivation::from_verified_roles(Core, Edge, interval)
        .expect("Core->Edge is a valid topology");
    assert_eq!(response_only.direction(), HeartbeatDirection::ResponseOnly);
    assert_eq!(response_only.interval(), interval);
    assert!(matches!(
        WssHeartbeatActivation::from_verified_roles(Edge, Edge, interval),
        Err(HeartbeatRoleError::TopologyNotSupported)
    ));
}

/// The interval alone must never start a heartbeat. Even with progress enabled,
/// an upgrade that has not received the one-shot role decision stays silent.
#[test]
fn wss_upgrade_stays_response_only_before_activation() {
    let interval = WsKeepaliveInterval::new(1).expect("interval");
    let (listener, address) = loopback();
    let peer = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let head = read_head(&mut tcp, 8192);
        assert!(head.starts_with("GET /tunnel HTTP/1.1\r\n"), "{head}");
        let key = header(&head, "sec-websocket-key").expect("client key");
        let accept = accept_key(key);
        tcp.write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        )
        .expect("write 101");
        tcp.flush().expect("flush");
        frame_within(&mut tcp, Duration::from_millis(1400))
    });

    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), None, None)
        .expect("overrides");
    let session = dial_wss(
        &SystemDialer,
        &SystemWsEndpointResolver,
        &endpoint,
        &TestOnlyPlaintextOuter,
        interval,
        deadline_in(10),
    )
    .expect("wss dial");
    assert_eq!(
        session.keepalive(),
        Some(interval),
        "the local interval is stored but not active"
    );
    assert_eq!(
        session.next_heartbeat_wake(),
        None,
        "the upgrade starts response-only"
    );

    let mut stream = session.into_stream();
    stream.clear_handshake_deadline().expect("clear deadline");
    assert!(stream.enable_progress().expect("enable progress"));
    assert_eq!(
        stream.next_wss_heartbeat_wake(),
        None,
        "an interval without the role decision schedules nothing"
    );
    // Bounded poll seam: no heartbeat and no data must not report readiness.
    match stream.wait_progress(Duration::from_millis(30), false) {
        Ok(()) => panic!("response-only stream reported unsolicited readiness"),
        Err(error) => assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Unsupported
            ),
            "unexpected wait_progress error: {error:?}"
        ),
    }
    pump_progress(&mut *stream, Duration::from_millis(1200));

    assert_eq!(
        peer.join().expect("peer"),
        None,
        "no Ping may be originated before authentication"
    );
}

/// Core -> Edge on the dial side: active is not permitted, and answering a peer
/// Ping must still work without originating one.
#[test]
fn wss_core_to_edge_dial_is_response_only_and_answers_ping() {
    let interval = WsKeepaliveInterval::new(1).expect("interval");
    let (listener, address) = loopback();
    let peer = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let head = read_head(&mut tcp, 8192);
        assert!(head.starts_with("GET /tunnel HTTP/1.1\r\n"), "{head}");
        let key = header(&head, "sec-websocket-key").expect("client key");
        let accept = accept_key(key);
        tcp.write_all(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        )
        .expect("write 101");
        tcp.flush().expect("flush");
        let unsolicited = frame_within(&mut tcp, Duration::from_millis(900));
        write_server_frame(&mut tcp, 0x9, b"hb");
        write_server_frame(&mut tcp, 0x2, b"x");
        let pong = frame_within(&mut tcp, Duration::from_secs(3));
        (unsolicited, pong)
    });

    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), None, None)
        .expect("overrides");
    let session = dial_wss(
        &SystemDialer,
        &SystemWsEndpointResolver,
        &endpoint,
        &TestOnlyPlaintextOuter,
        interval,
        deadline_in(10),
    )
    .expect("wss dial");
    let mut stream = session.into_stream();
    activate_after_clear(&mut *stream, SessionRole::Core, SessionRole::Edge, interval);
    assert!(stream.enable_progress().expect("enable progress"));
    assert_eq!(
        stream.next_wss_heartbeat_wake(),
        None,
        "response-only never arms a Pong or Ping deadline"
    );
    pump_progress(&mut *stream, Duration::from_millis(1200));
    assert_eq!(
        read_byte_within(&mut *stream, Duration::from_secs(2)),
        Some(b'x'),
        "the data frame after the peer Ping is still delivered"
    );
    assert_eq!(
        stream.next_wss_heartbeat_wake(),
        None,
        "answering a peer Ping does not activate this side"
    );

    let (unsolicited, pong) = peer.join().expect("peer");
    assert_eq!(
        unsolicited, None,
        "Core must not originate a Ping toward an Edge"
    );
    assert_eq!(
        pong.map(|(opcode, masked, _)| (opcode, masked)),
        Some((0xA, true)),
        "the client-side Pong is masked and still answers the peer"
    );
}

/// The accepting Core must use the same response-only direction toward a named
/// Edge, with its own listener interval.
#[test]
fn wss_core_to_edge_ingress_is_response_only_and_answers_ping() {
    let interval = WsKeepaliveInterval::new(1).expect("interval");
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let session = WssIngress::new("/tunnel", interval)
            .expect("ingress")
            .accept(tcp, &TestOnlyPlaintextOuter, deadline_in(10))
            .expect("accept");
        assert_eq!(
            session.next_heartbeat_wake(),
            None,
            "the accepted upgrade starts response-only"
        );
        let mut stream = session.into_stream();
        activate_after_clear(&mut *stream, SessionRole::Core, SessionRole::Edge, interval);
        assert!(stream.enable_progress().expect("enable progress"));
        assert_eq!(
            stream.next_wss_heartbeat_wake(),
            None,
            "response-only never arms a Pong or Ping deadline"
        );
        pump_progress(&mut *stream, Duration::from_millis(1200));
        assert_eq!(
            read_byte_within(&mut *stream, Duration::from_secs(2)),
            Some(b'x')
        );
    });

    let mut peer = TcpStream::connect(address).expect("connect");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    peer.write_all(
        format!(
            "GET /tunnel HTTP/1.1\r\nHost: core.example\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        )
        .as_bytes(),
    )
    .expect("write upgrade");
    peer.flush().expect("flush");
    let head = read_head(&mut peer, 8192);
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    let expected = accept_key(key);
    assert_eq!(
        header(&head, "sec-websocket-accept"),
        Some(expected.as_str())
    );

    let unsolicited = frame_within(&mut peer, Duration::from_millis(900));
    write_client_frame(&mut peer, 0x9, b"hb");
    write_client_frame(&mut peer, 0x2, b"x");
    let pong = frame_within(&mut peer, Duration::from_secs(3));
    server.join().expect("server");

    assert_eq!(
        unsolicited, None,
        "Core ingress must not originate a Ping toward an Edge"
    );
    assert_eq!(
        pong.map(|(opcode, masked, _)| (opcode, masked)),
        Some((0xA, false)),
        "the server-side Pong is unmasked and still answers the peer"
    );
}

/// With a pinned dial override the candidate set is exactly that one address:
/// DNS is not consulted (the panicking resolver stands guard), and the
/// successful upgrade still reaches the pinned loopback peer unchanged.
#[test]
fn wss_dial_with_pinned_override_never_resolves() {
    let (listener, address) = loopback();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept");
        let session = WssIngress::new("/tunnel", WsKeepaliveInterval::default())
            .expect("path")
            .accept(tcp, &TestOnlyPlaintextOuter, deadline_in(5))
            .expect("accept wss");
        let mut stream = session.into_stream();
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).expect("read request");
        stream.write_all(b"back").expect("write");
        stream.flush().expect("flush");
        request
    });

    let endpoint = WsEndpoint::parse("wss://core.example/tunnel")
        .expect("url")
        .with_overrides(Some(address), None, None)
        .expect("overrides");
    let session = dial_wss(
        &SystemDialer,
        &NoResolve,
        &endpoint,
        &TestOnlyPlaintextOuter,
        WsKeepaliveInterval::default(),
        deadline_in(5),
    )
    .expect("wss dial over the pinned override");
    assert_eq!(session.class(), V4Transport::Wss);
    let mut stream = session.into_stream();
    stream.write_all(b"ping").expect("write");
    stream.flush().expect("flush");
    read_exact_within(&mut stream, b"back");
    assert_eq!(&server.join().expect("server"), b"ping");
}
