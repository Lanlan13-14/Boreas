use super::*;
use openssl::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslVerifyMode, SslVersion},
    x509::{X509, X509NameBuilder},
};
use std::{
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};

struct WireGate {
    tcp: TcpStream,
    limit: Arc<Mutex<usize>>,
}
impl Read for WireGate {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.tcp.read(out)
    }
}
impl Write for WireGate {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut left = self.limit.lock().unwrap();
        if *left == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = self.tcp.write(&bytes[..bytes.len().min(*left)])?;
        *left -= n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}
impl Duplex for WireGate {
    fn has_buffered_input(&self) -> bool {
        false
    }
    fn is_raw_socket(&self) -> bool {
        true
    }
    fn enable_progress(&mut self) -> io::Result<bool> {
        self.tcp.set_nonblocking(true)?;
        Ok(true)
    }
}
fn context() -> SslContext {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "queue-test").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let mut ctx = SslContextBuilder::new(SslMethod::tls()).unwrap();
    ctx.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
    ctx.set_certificate(&cert.build()).unwrap();
    ctx.set_private_key(&key).unwrap();
    // This private unit fixture exercises byte scheduling, not authorization;
    // authenticated pq768 coverage remains in the WSS integration suite.
    ctx.set_verify(SslVerifyMode::NONE);
    ctx.set_num_tickets(0).unwrap();
    ctx.build()
}
fn pair() -> (QueuedTls<WireGate>, QueuedTls<WireGate>) {
    let ctx = context();
    let server_ctx = ctx.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let gate = WireGate {
            tcp,
            limit: Arc::new(Mutex::new(usize::MAX)),
        };
        QueuedTls::new(
            Ssl::new(&server_ctx)
                .unwrap()
                .accept(QueueIo::new(gate))
                .unwrap_or_else(|_| panic!("test TLS server handshake failed")),
        )
    });
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let gate = WireGate {
        tcp,
        limit: Arc::new(Mutex::new(usize::MAX)),
    };
    let client = QueuedTls::new(
        Ssl::new(&ctx)
            .unwrap()
            .connect(QueueIo::new(gate))
            .unwrap_or_else(|_| panic!("test TLS client handshake failed")),
    );
    (client, server.join().unwrap())
}
#[test]
fn pre_auth_http_shutdown_sends_close_notify_without_waiting_for_peer() {
    let (mut client, mut server) = pair();
    server
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .unwrap();
    let started = Instant::now();
    server.send_close_notify().expect("local close_notify");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "must not await peer reply"
    );
    drop(server);
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .expect("authenticated TLS EOF, not truncation");
    assert!(response.ends_with(b"\r\n\r\nok"));
}

#[test]
fn http_shutdown_refuses_activated_authenticated_queues() {
    let (_client, mut server) = pair();
    server.enable_progress().unwrap();
    assert_eq!(
        server.send_close_notify().unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

fn pump(a: &mut QueuedTls<WireGate>, b: &mut QueuedTls<WireGate>) {
    a.progress_io().unwrap();
    b.progress_io().unwrap();
}

#[test]
fn tls_mid_ciphertext_allows_reverse_before_tail_both_roles_and_full_record_control() {
    for reverse_roles in [false, true] {
        for split in [1, 5, 47, usize::MAX] {
            let (a, b) = pair();
            let (mut sender, mut receiver) = if reverse_roles { (b, a) } else { (a, b) };
            sender.enable_progress().unwrap();
            receiver.enable_progress().unwrap();
            *sender.transport_mut().limit.lock().unwrap() = split;
            let payload = vec![0x63; 2048];
            assert_eq!(sender.write(&payload).unwrap(), payload.len());
            let mut out = vec![0; 4096];
            let until = Instant::now() + Duration::from_secs(5);
            let incomplete = split != usize::MAX;
            pump(&mut sender, &mut receiver);
            if incomplete {
                loop {
                    assert_eq!(
                        receiver.read(&mut out).unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                    if receiver.plain.as_ref().unwrap().read_deadline.is_some() {
                        break;
                    }
                    assert!(Instant::now() < until, "partial ciphertext did not arrive");
                    pump(&mut sender, &mut receiver);
                }
                let deadline = receiver.plain.as_ref().unwrap().read_deadline;
                assert!(deadline.is_some());
                assert_eq!(receiver.write(b"independent reverse").unwrap(), 19);
                loop {
                    pump(&mut receiver, &mut sender);
                    match sender.read(&mut out) {
                        Ok(n) => {
                            assert_eq!(&out[..n], b"independent reverse");
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < until)
                        }
                        other => panic!("reverse failed: {other:?}"),
                    }
                }
                // The reverse was decrypted while the original record tail is
                // still physically withheld at the sender's raw socket boundary.
                assert_eq!(*sender.transport_mut().limit.lock().unwrap(), 0);
                assert_eq!(receiver.plain.as_ref().unwrap().read_deadline, deadline);
                *sender.transport_mut().limit.lock().unwrap() = usize::MAX;
            }
            loop {
                pump(&mut sender, &mut receiver);
                match receiver.read(&mut out) {
                    Ok(n) => {
                        assert_eq!(&out[..n], payload);
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < until)
                    }
                    other => panic!("tail failed: {other:?}"),
                }
            }
            assert!(receiver.plain.as_ref().unwrap().read_deadline.is_none());
            assert_eq!(
                receiver.read(&mut out).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }
}

#[test]
fn tls_partial_read_deadline_poison_and_idle_has_no_deadline() {
    let (mut sender, mut receiver) = pair();
    sender.enable_progress().unwrap();
    receiver.enable_progress().unwrap();
    let mut out = [0; 128];
    assert_eq!(
        receiver.read(&mut out).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(receiver.plain.as_ref().unwrap().read_deadline.is_none());
    *sender.transport_mut().limit.lock().unwrap() = 1;
    sender.write_all(b"retained").unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        pump(&mut sender, &mut receiver);
        assert_eq!(
            receiver.read(&mut out).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        if receiver.plain.as_ref().unwrap().read_deadline.is_some() {
            break;
        }
        assert!(Instant::now() < until, "partial ciphertext did not arrive");
    }
    receiver.plain.as_mut().unwrap().read_deadline = Some(Instant::now());
    assert_eq!(
        receiver.progress_io().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(receiver.failed);
    assert!(receiver.write(b"forbidden").is_err());
}

#[test]
fn websocket_frame_spanning_complete_tls_records_yields_for_reverse_both_roles() {
    use crate::ws::{WsLimits, WsRole, WsStream};
    for receiver_server in [false, true] {
        let (a, b) = pair();
        let (mut sender, mut receiver) = if receiver_server { (a, b) } else { (b, a) };
        sender.enable_progress().unwrap();
        receiver.enable_progress().unwrap();
        let payload = b"cross-record-frame";
        let mut encoded = vec![
            0x82,
            payload.len() as u8 | if receiver_server { 0x80 } else { 0 },
        ];
        let mask = [1u8, 2, 3, 4];
        if receiver_server {
            encoded.extend_from_slice(&mask);
        }
        encoded.extend(
            payload
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ if receiver_server { mask[i % 4] } else { 0 }),
        );
        let split = encoded.len() - 3;
        sender.write_all(&encoded[..split]).unwrap();
        let mut ws = WsStream::new(
            receiver,
            if receiver_server {
                WsRole::Server
            } else {
                WsRole::Client
            },
            WsLimits::default(),
        );
        ws.enable_progress().unwrap();
        let mut out = [0; 128];
        let until = Instant::now() + Duration::from_secs(5);
        for _ in 0..8 {
            sender.progress_io().unwrap();
            ws.progress_io().unwrap();
        }
        assert_eq!(
            ws.read(&mut out).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        ws.write_all(b"reverse-ws").unwrap();
        let mut reverse = Vec::new();
        let reverse_len = 2 + if receiver_server { 0 } else { 4 } + 10;
        while reverse.len() < reverse_len {
            ws.progress_io().unwrap();
            sender.progress_io().unwrap();
            match sender.read(&mut out) {
                Ok(n) => reverse.extend_from_slice(&out[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => assert!(Instant::now() < until),
                other => panic!("reverse WS failed: {other:?}"),
            }
        }
        assert_eq!(reverse.len(), reverse_len);
        assert_eq!(reverse[0], 0x82);
        let masked = reverse[1] & 0x80 != 0;
        assert_eq!(masked, !receiver_server);
        assert_eq!(reverse[1] & 0x7f, 10);
        let start = if masked { 6 } else { 2 };
        let decoded: Vec<u8> = reverse[start..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ if masked { reverse[2 + i % 4] } else { 0 })
            .collect();
        assert_eq!(decoded, b"reverse-ws");
        // Tail is not produced until the independent reverse frame is exact.
        sender.write_all(&encoded[split..]).unwrap();
        loop {
            sender.progress_io().unwrap();
            ws.progress_io().unwrap();
            match ws.read(&mut out) {
                Ok(n) => {
                    assert_eq!(&out[..n], b"cross-record-frame");
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => assert!(Instant::now() < until),
                other => panic!("WS completion failed: {other:?}"),
            }
        }
    }
}

#[test]
fn repeated_tls_want_write_keeps_original_buffer_and_acknowledges_exactly_once() {
    for reverse_roles in [false, true] {
        let (a, b) = pair();
        let (mut sender, mut receiver) = if reverse_roles { (b, a) } else { (a, b) };
        sender.enable_progress().unwrap();
        receiver.enable_progress().unwrap();
        *sender.transport_mut().limit.lock().unwrap() = 0;
        let payload = vec![0x76; QUEUE_BYTES];
        assert_eq!(
            sender.write(&payload).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let ptr = sender.plain.as_ref().unwrap().write.as_ptr();
        let deadline = sender.plain.as_ref().unwrap().deadline;
        assert!(deadline.is_some());
        for _ in 0..4 {
            pump(&mut sender, &mut receiver);
            assert_eq!(
                sender.write(&payload).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            let p = sender.plain.as_ref().unwrap();
            assert_eq!(p.write.as_ptr(), ptr);
            assert_eq!(p.deadline, deadline);
            assert_eq!(&p.write[..], payload);
            assert!(matches!(p.write_state, WriteState::Waiting(QUEUE_BYTES)));
        }
        *sender.transport_mut().limit.lock().unwrap() = usize::MAX;
        let until = Instant::now() + Duration::from_secs(5);
        let mut acknowledged = false;
        let mut received = Vec::new();
        let mut out = [0; QUEUE_BYTES];
        while !acknowledged || received.len() < payload.len() {
            pump(&mut sender, &mut receiver);
            if !acknowledged {
                match sender.write(&payload) {
                    Ok(n) => {
                        assert_eq!(n, payload.len());
                        acknowledged = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    other => panic!("pending write: {other:?}"),
                }
            }
            match receiver.read(&mut out) {
                Ok(n) => received.extend_from_slice(&out[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                other => panic!("pending read: {other:?}"),
            }
            assert!(Instant::now() < until);
        }
        assert_eq!(received, payload);
        assert!(matches!(
            sender.plain.as_ref().unwrap().write_state,
            WriteState::Empty
        ));
        for _ in 0..4 {
            pump(&mut sender, &mut receiver);
        }
        assert_eq!(
            receiver.read(&mut out).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn permanently_blocked_ciphertext_output_expires_original_queue_deadline() {
    let (mut sender, _receiver) = pair();
    sender.enable_progress().unwrap();
    *sender.transport_mut().limit.lock().unwrap() = 0;
    sender.write_all(b"queued").unwrap();
    let deadline = sender
        .ssl
        .get_ref()
        .buffers
        .as_ref()
        .unwrap()
        .output_deadline;
    for _ in 0..4 {
        sender.progress_io().unwrap();
        assert_eq!(
            sender
                .ssl
                .get_ref()
                .buffers
                .as_ref()
                .unwrap()
                .output_deadline,
            deadline
        );
    }
    sender
        .ssl
        .get_mut()
        .buffers
        .as_mut()
        .unwrap()
        .output_deadline = Some(Instant::now());
    assert_eq!(
        sender.progress_io().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

/// A proxy that drops a connection sends no close_notify. That is a lost
/// transport, reported the same way through every layer above this one.
#[test]
fn a_cut_connection_is_an_ended_transport_not_an_unknown_error() {
    use crate::ws::{WsLimits, WsRole, WsStream};
    fn cut(mut step: impl FnMut() -> io::Result<()>) -> io::Error {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match step() {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return e,
            }
            assert!(Instant::now() < until, "the cut was never reported");
        }
    }
    let (mut client, server) = pair();
    client.enable_progress().unwrap();
    drop(server);
    let mut out = [0; 16];
    let error = cut(|| {
        client.progress_io()?;
        client.read(&mut out).map(|n| assert_ne!(n, 0))
    });
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

    // An outstanding read makes the progress step itself observe the cut.
    let (client, server) = pair();
    let mut ws = WsStream::new(client, WsRole::Client, WsLimits::default());
    ws.enable_progress().unwrap();
    assert_eq!(
        ws.read(&mut out).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(server);
    let error = cut(|| ws.progress_io().map(|_| ()));
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

    // A write finds the cut first when nothing was being read.
    let (mut client, server) = pair();
    client.enable_progress().unwrap();
    drop(server);
    let error = cut(|| {
        client.write_all(b"late")?;
        client.progress_io().map(|_| ())
    });
    assert!(
        matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
        ),
        "{error:?}"
    );
}
