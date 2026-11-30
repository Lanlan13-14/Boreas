//! Real production MeshProbe seams: redirect to a fresh TCP/TLS connection,
//! then signed directory/routed adjacency, or live authority cancellation.
use super::*;
use boreas_tunnel::OuterTlsAcceptor;
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex, mpsc},
};

fn target(listener: &TcpListener) -> Endpoint {
    Endpoint::cdn_wss(ClientTarget {
        address: listener.local_addr().unwrap(),
        ws_host: NAME.into(),
        tls_server_name: NAME.into(),
        path: "/redirect".into(),
    })
    .unwrap()
}

pub(super) fn redirect_once(f: &Fixture, listener: TcpListener) -> std::net::TcpStream {
    let mut tls = outer_for(f, 2)
        .accept(accept_socket(listener.try_clone().unwrap()))
        .unwrap();
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        tls.read_exact(&mut byte).unwrap();
        request.push(byte[0]);
        assert!(request.len() < 8192);
    }
    assert!(request.starts_with(b"GET /"));
    tls.write_all(b"HTTP/1.1 307 Redirect\r\nLocation: /tunnel\r\n\r\n")
        .unwrap();
    tls.flush().unwrap();
    // No PQ, directory, E2E or business bytes may reach the redirector.
    assert!(!matches!(tls.read(&mut byte), Ok(n) if n > 0));
    drop(tls);
    accept_socket(listener)
}

#[test]
fn redirect_directory_uses_final_socket_and_releases_admission() {
    let f = Fixture::new();
    let (listener, _) = listener();
    let target = target(&listener);
    let mut status = f.status(1);
    let mut probe = f.probe(1, &mut status);
    let admission = route_admission();
    let members: Vec<_> = (2..=4).map(|id| f.node(id).identity.as_slice()).collect();
    let server_members: Vec<_> = [1, 3, 4]
        .into_iter()
        .map(|id| f.node(id).identity.as_slice())
        .collect();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let socket = redirect_once(&f, listener);
            let mut status = f.status(2);
            let mut probe = f.probe(2, &mut status);
            probe.accept_directory(
                socket,
                &f.node(1).identity,
                &server_members,
                Ingress::CdnOrigin(&outer_for(&f, 2)),
                &route_admission(),
            )
        });
        probe
            .sync_directory(
                Candidate {
                    target: &target,
                    signed_identity: &f.node(2).identity,
                },
                &members,
                &|| OpenSslOuterTlsConnector::with_root_certificates(&f.outer_ca),
                &admission,
            )
            .unwrap();
        server.join().unwrap().unwrap();
    });
    let credits = admission.snapshot().unwrap();
    assert_eq!(
        (credits.handshakes, credits.authenticated, credits.bytes),
        (0, 0, 0)
    );
}

#[test]
fn redirect_live_identity_revocation_interrupts_second_tls_without_fallback() {
    let f = Fixture::new();
    let (listener, _) = listener();
    let target = target(&listener);
    let (unused, unused_target) = super::listener();
    unused.set_nonblocking(true).unwrap();
    let evidence = identity_evidence(&f, AuthenticatedPeer::new(NET, 0x0101, 1).unwrap(), true);
    let mailbox = Arc::new(Mutex::new(None::<Vec<u8>>));
    let mut status = f.status(1);
    let mut probe = f.probe(1, &mut status);
    let read = Arc::clone(&mailbox);
    probe.set_identity_revocation_mailbox(move || Ok(read.lock().unwrap().clone()));
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let admission = route_admission();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut socket = redirect_once(&f, listener);
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            // Prove the second TLS handshake really started before revoking.
            let mut byte = [0];
            assert_eq!(socket.read(&mut byte).unwrap(), 1);
            ready_tx.send(()).unwrap();
            let start = Instant::now();
            loop {
                match socket.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("redirected TLS was not cancelled promptly: {e}"),
                }
            }
            assert!(start.elapsed() < Duration::from_secs(2));
        });
        let publisher = scope.spawn(move || {
            ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            *mailbox.lock().unwrap() = Some(evidence);
        });
        let result = probe.dial(
            &[
                Candidate {
                    target: &target,
                    signed_identity: &f.node(2).identity,
                },
                Candidate {
                    target: &unused_target,
                    signed_identity: &f.node(3).identity,
                },
            ],
            &|| OpenSslOuterTlsConnector::with_root_certificates(&f.outer_ca),
            &admission,
        );
        assert!(matches!(result, Err(Error::IdentityRevoked)));
        publisher.join().unwrap();
        server.join().unwrap();
    });
    assert!(matches!(unused.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    let credits = admission.snapshot().unwrap();
    assert_eq!(
        (credits.handshakes, credits.authenticated, credits.bytes),
        (0, 0, 0)
    );
}

#[test]
fn redirect_routed_hops_transfer_exact_e2e_payload_and_release_credits() {
    let f = Fixture::new();
    fixed_exchange_redirect(&f, &[1, 2, 3, 4], false, true).unwrap();
}
