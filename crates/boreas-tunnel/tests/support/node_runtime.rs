//! Real kernel TUN + real signed-identity PQ hop/E2E worker regression.
use super::*;
use boreas_tun::linux::{LinuxTunDevice, TunConfig};
use boreas_tunnel::node_runtime::{
    dispatch::ConfirmedPacketPair, owner::RuntimeOwner, worker::run_circuit,
};
use std::{
    net::{Ipv4Addr, UdpSocket},
    sync::atomic::AtomicBool,
};

fn make_packet(source: [u8; 4], destination: [u8; 4], mark: u8) -> Vec<u8> {
    let mut packet = vec![0u8; 21];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&21u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 253;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[20] = mark;
    let mut sum: u32 = packet[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|v| u32::from(u16::from_be_bytes(*v)))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}

#[test]
#[ignore = "requires Actions root in an isolated network namespace"]
fn real_single_tun_owner_serves_multiple_confirmed_destinations_and_fences_live_epoch() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let t = Temp::new();
    setup(&t);
    let edge_obj = verified_identity(&t, "edge", 2, 4, ObjectRole::Edge);
    let edge = peer(&edge_obj);
    let edge_vip =
        VerifiedNodeIdentity::from_verified_object(&edge_obj, &verified_default_policy())
            .unwrap()
            .vip();
    let ia = || PqWgIdentity::from_private_key_pem(&read(&t, "edge.key")).unwrap();
    let server_key = || PqWgIdentity::from_private_key_pem(&read(&t, "core.key")).unwrap();
    let second_key = || PqWgIdentity::from_private_key_pem(&read(&t, "unknown.key")).unwrap();
    let core_obj = verified_identity(&t, "core", 1, 9, ObjectRole::Core);
    let other_obj = verified_identity(&t, "unknown", 3, 1, ObjectRole::Edge);
    let other = peer(&other_obj);
    let core = peer(&core_obj);
    let ext = Arc::new(
        PkiIdentityExtractor::new(vec![
            VerifiedNodeIdentity::from_verified_object(&edge_obj, &verified_default_policy())
                .unwrap(),
            VerifiedNodeIdentity::from_verified_object(&core_obj, &verified_default_policy())
                .unwrap(),
            VerifiedNodeIdentity::from_verified_object(&other_obj, &verified_default_policy())
                .unwrap(),
        ])
        .unwrap(),
    );
    let (device, queue) = LinuxTunDevice::create(TunConfig {
        mtu: 1360,
        ..Default::default()
    })
    .unwrap();
    let ip = |args: &[&str]| assert!(Command::new("ip").args(args).status().unwrap().success());
    ip(&["addr", "add", "10.20.1.2/32", "dev", device.name()]);
    ip(&["link", "set", device.name(), "up"]);
    ip(&["route", "add", "10.20.1.1/32", "dev", device.name()]);
    ip(&["route", "add", "10.20.1.3/32", "dev", device.name()]);
    let admission = admission();
    let mut owner = RuntimeOwner::new(queue, Ipv4Addr::from(edge_vip), admission.clone()).unwrap();
    let current = Arc::new(AtomicBool::new(true));
    let (done_tx, done) = std::sync::mpsc::channel();
    let mut remotes = Vec::new();
    let mut workers = Vec::new();
    for (remote, identity, mark) in [(core, server_key(), 71u8), (other, second_key(), 93u8)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let remote_vip = if remote == core {
            VerifiedNodeIdentity::from_verified_object(&core_obj, &verified_default_policy())
                .unwrap()
                .vip()
        } else {
            VerifiedNodeIdentity::from_verified_object(&other_obj, &verified_default_policy())
                .unwrap()
                .vip()
        };
        let remote_ext = ext.clone();
        let done_tx = done_tx.clone();
        let remote_admission = admission.clone();
        remotes.push(thread::spawn(move || {
            let hop = PqWgInnerAcceptor::new(
                identity.clone(),
                Policy::production_default(),
                remote_ext.clone(),
            )
            .unwrap();
            let backend =
                PqWgE2eBackend::new(identity, Policy::production_default(), remote_ext).unwrap();
            let tcp = bounded_accept(&listener).unwrap();
            // Accepted server sockets never redirect; retain this owned clone
            // for E2E deadline/cancellation before moving tcp into the runtime.
            let socket = tcp.try_clone().unwrap();
            let mut accepted = LinkServer::new(Box::new(hop))
                .accept_direct_stream_until(
                    tcp,
                    policy(remote, edge),
                    Instant::now() + IO_TIMEOUT,
                    &remote_admission,
                )
                .unwrap();
            let mut e2e = boreas_tunnel::e2e::accept_e2e_until(
                &mut accepted.session,
                &backend,
                edge,
                &socket,
                Instant::now() + IO_TIMEOUT,
            )
            .unwrap();
            let mut prefix = [0; 2];
            e2e.read_exact(&mut prefix).unwrap();
            let length = usize::from(u16::from_be_bytes(prefix));
            assert!((28..=1360).contains(&length));
            let mut packet = vec![0; length];
            e2e.read_exact(&mut packet).unwrap();
            assert_eq!(&packet[12..16], &edge_vip);
            assert_eq!(&packet[16..20], &remote_vip);
            let reply = make_packet(remote_vip, edge_vip, mark);
            e2e.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
            e2e.write_all(&reply).unwrap();
            e2e.flush().unwrap();
            done_tx.send(mark).unwrap();
            // Leave the authenticated connection idle until the owner actively
            // fences it; do not hide cancellation behind a server timeout.
            let mut byte = [0];
            let _ = e2e.read(&mut byte);
        }));
        let ext = ext.clone();
        let identity = ia();
        let admission = admission.clone();
        let current = current.clone();
        workers.push(
            owner
                .spawn(move |registration| {
                    let until = Instant::now() + IO_TIMEOUT;
                    let hop = PqWgInnerConnector::new(
                        identity.clone(),
                        Policy::production_default(),
                        ext.clone(),
                    )
                    .unwrap();
                    let backend =
                        PqWgE2eBackend::new(identity, Policy::production_default(), ext).unwrap();
                    let cancellation = Arc::clone(registration.cancellation());
                    let observe = Arc::clone(&cancellation);
                    let client = LinkClient::new_direct(Box::new(hop))
                        .with_socket_observer(move |socket| observe.observe(socket));
                    let mut session = client
                        .connect_until(
                            &target(address, "unused.invalid"),
                            policy(edge, remote),
                            until,
                        )
                        .unwrap();
                    let socket = session.transport_socket().unwrap();
                    let circuit = boreas_tunnel::e2e::open_e2e_until(
                        &mut session,
                        &backend,
                        remote,
                        1,
                        &socket,
                        until,
                    )
                    .unwrap();
                    let pair = ConfirmedPacketPair::from_circuit(&circuit, 1360).unwrap();
                    let authority = current.clone();
                    let packets = registration
                        .confirmed(pair, move || authority.load(Ordering::Acquire), until)
                        .unwrap();
                    let _ = run_circuit(
                        circuit,
                        &packets,
                        &socket,
                        &cancellation,
                        &admission,
                        1360,
                        || current.load(Ordering::Acquire),
                    );
                })
                .unwrap(),
        );
    }
    let until = Instant::now() + IO_TIMEOUT;
    while owner.route_count() != 2 {
        owner.tick().unwrap();
        assert!(Instant::now() < until, "both confirmed routes must publish");
        thread::sleep(Duration::from_millis(1));
    }
    let sender = UdpSocket::bind("10.20.1.2:0").unwrap();
    sender.send_to(&[71], "10.20.1.1:18085").unwrap();
    sender.send_to(&[93], "10.20.1.3:18085").unwrap();
    let mut marks = Vec::new();
    while marks.len() < 2 || owner.counters().tun_written < 2 {
        owner.tick().unwrap();
        while let Ok(mark) = done.try_recv() {
            marks.push(mark);
        }
        assert!(
            Instant::now() < until,
            "real host traffic must traverse both E2E circuits"
        );
        thread::sleep(Duration::from_millis(1));
    }
    marks.sort();
    assert_eq!(marks, vec![71, 93]);
    assert_eq!(owner.counters().queue_full, 0);
    current.store(false, Ordering::Release);
    owner.tick().unwrap();
    assert_eq!(owner.route_count(), 0);
    assert_eq!(owner.worker_count(), 0);
    let handle = owner.handle();
    let ran = Arc::new(AtomicBool::new(false));
    let ran_task = ran.clone();
    let submit = thread::spawn(move || {
        handle.submit(
            move |_| {
                ran_task.store(true, Ordering::Release);
            },
            Instant::now() + IO_TIMEOUT,
        )
    });
    let deadline = Instant::now() + IO_TIMEOUT;
    while !submit.is_finished() {
        owner.tick().unwrap();
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(submit.join().unwrap().is_ok());
    while !ran.load(Ordering::Acquire) {
        owner.tick().unwrap();
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    let handle = owner.handle();
    let late = Arc::new(AtomicBool::new(false));
    let late_task = late.clone();
    assert!(
        handle
            .submit(
                move |_| {
                    late_task.store(true, Ordering::Release);
                },
                Instant::now()
            )
            .is_err()
    );
    owner.tick().unwrap();
    assert!(!late.load(Ordering::Acquire));
    owner.shutdown().unwrap();
    assert!(
        owner
            .spawn(|_| panic!("closed owner must not spawn"))
            .is_err()
    );
    for remote in remotes {
        remote.join().unwrap();
    }
    assert_eq!(workers.len(), 2);
}

#[test]
fn authenticated_control_transfers_exact_fragmented_originals_and_rejects_disorder() {
    use boreas_tunnel::node_runtime::{
        control,
        control_wire::{ObjectKind, Operation, RawObject},
    };
    let t = Temp::new();
    setup(&t);
    let edge_object = verified_identity(&t, "edge", 2, 4, ObjectRole::Edge);
    let core_object = verified_identity(&t, "core", 1, 9, ObjectRole::Core);
    let edge = peer(&edge_object);
    let core = peer(&core_object);
    let ext = extractor(&edge_object, &core_object);
    let request: Vec<_> = (0..16)
        .map(|index| RawObject {
            kind: ObjectKind::Endpoint,
            bytes: vec![index; 16384],
        })
        .collect();
    for scenario in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let ext_server = ext.clone();
        let server_identity = PqWgIdentity::from_private_key_pem(&read(&t, "core.key")).unwrap();
        let expected = request.clone();
        let server = thread::spawn(move || {
            let tcp = bounded_accept(&listener).unwrap();
            let socket = tcp.try_clone().unwrap();
            let acceptor =
                PqWgInnerAcceptor::new(server_identity, Policy::production_default(), ext_server)
                    .unwrap();
            let mut accepted = LinkServer::new(Box::new(acceptor))
                .accept_direct_stream_until(
                    tcp,
                    policy(core, edge),
                    Instant::now() + IO_TIMEOUT,
                    &admission(),
                )
                .unwrap();
            let mut called = false;
            let until = Instant::now()
                + if scenario == 2 {
                    Duration::from_millis(100)
                } else {
                    IO_TIMEOUT
                };
            let result = control::serve_once(
                &mut accepted.session,
                &socket,
                until,
                || true,
                |operation, objects| {
                    called = true;
                    assert_eq!(operation, Operation::Directory);
                    assert_eq!(objects, expected);
                    Ok(objects)
                },
            );
            match scenario {
                0 => {
                    assert!(called);
                    assert_eq!(result.unwrap(), Operation::Directory);
                }
                1 => {
                    assert!(!called);
                    assert!(result.is_err());
                }
                2 => {
                    assert!(!called);
                    assert_eq!(result, Err(boreas_tunnel::TunnelError::Timeout));
                }
                _ => unreachable!(),
            }
        });
        let client_identity = PqWgIdentity::from_private_key_pem(&read(&t, "edge.key")).unwrap();
        let connector =
            PqWgInnerConnector::new(client_identity, Policy::production_default(), ext.clone())
                .unwrap();
        let mut session = LinkClient::new_direct(Box::new(connector))
            .connect(
                &target(address, "unused.invalid"),
                policy(edge, core),
                IO_TIMEOUT,
            )
            .unwrap();
        let socket = session.transport_socket().unwrap();
        match scenario {
            0 => assert_eq!(
                control::exchange(
                    &mut session,
                    &socket,
                    Instant::now() + IO_TIMEOUT,
                    Operation::Directory,
                    &request,
                    || true
                )
                .unwrap(),
                request
            ),
            1 => {
                let bad = boreas_proto::node_control::Fragment {
                    operation: 2,
                    phase: boreas_proto::node_control::Phase::Request,
                    index: 1,
                    last: true,
                    payload: vec![0; 14],
                };
                session
                    .send_control(
                        boreas_proto::ControlType::NodeControl,
                        &bad.encode().unwrap(),
                    )
                    .unwrap();
            }
            2 => { /* A silent authenticated peer must still hit one absolute deadline. */ }
            _ => unreachable!(),
        }
        server.join().unwrap();
    }
}

#[test]
fn node_runtime_edge_initiated_hops_support_blind_core_relay_without_core_e2e_keys() {
    use boreas_tunnel::{
        endpoint::Ingress,
        node_runtime::relay::{self, RelayBinding},
    };
    let t = Temp::new();
    setup(&t);
    let a_obj = verified_identity(&t, "edge", 2, 4, ObjectRole::Edge);
    let c_obj = verified_identity(&t, "core", 1, 9, ObjectRole::Core);
    let b_obj = verified_identity(&t, "unknown", 3, 6, ObjectRole::Edge);
    let (a, c, b) = (peer(&a_obj), peer(&c_obj), peer(&b_obj));
    let (left, right) = (
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    );
    let (la, ra) = (left.local_addr().unwrap(), right.local_addr().unwrap());
    thread::scope(|scope| {
        let relay = scope.spawn(|| {
            let extractor = Arc::new(
                PkiIdentityExtractor::new(node_verified(vec![a_obj.clone(), b_obj.clone()]))
                    .unwrap(),
            );
            let acceptor = LinkServer::new(Box::new(
                PqWgInnerAcceptor::new(
                    node_identity(&t, "core"),
                    Policy::production_default(),
                    extractor,
                )
                .unwrap(),
            ));
            let quota = admission();
            let l = bounded_accept(&left).unwrap();
            let ls = l.try_clone().unwrap();
            let mut left = Ingress::Direct
                .accept_with_policy(
                    &acceptor,
                    l,
                    Instant::now() + IO_TIMEOUT,
                    &quota,
                    |actual| {
                        if actual == a {
                            Ok(policy(c, a))
                        } else {
                            Err(boreas_tunnel::TunnelError::Poisoned)
                        }
                    },
                )
                .unwrap();
            let r = bounded_accept(&right).unwrap();
            let rs = r.try_clone().unwrap();
            let mut right = Ingress::Direct
                .accept_with_policy(
                    &acceptor,
                    r,
                    Instant::now() + IO_TIMEOUT,
                    &quota,
                    |actual| {
                        if actual == b {
                            Ok(policy(c, b))
                        } else {
                            Err(boreas_tunnel::TunnelError::Poisoned)
                        }
                    },
                )
                .unwrap();
            // There is deliberately no PqWgE2eBackend in this forwarding task.
            relay::forward(
                [&mut left.session, &mut right.session],
                [&ls, &rs],
                RelayBinding {
                    destination: b,
                    hops: 2,
                    position: 1,
                },
                &admission(),
                Instant::now() + IO_TIMEOUT,
                || true,
            )
        });
        let receiver = scope.spawn(|| {
            let (hop, e2e) = node_backends(
                &t,
                "unknown",
                node_verified(vec![c_obj.clone(), a_obj.clone()]),
            );
            // Edge B initiates toward Core, so no Core-to-Edge dial is needed.
            let mut session = LinkClient::new_direct(Box::new(hop))
                .connect(
                    &ClientTarget {
                        address: ra,
                        ws_host: String::new(),
                        tls_server_name: String::new(),
                        path: String::new(),
                    },
                    policy(b, c),
                    IO_TIMEOUT,
                )
                .unwrap();
            let socket = session.transport_socket().unwrap();
            let mut circuit = boreas_tunnel::e2e::accept_e2e_until(
                &mut session,
                &e2e,
                a,
                &socket,
                Instant::now() + IO_TIMEOUT,
            )
            .unwrap();
            let mut bytes = vec![0u8; 131_072];
            circuit.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, vec![0xa7; 131_072]);
            circuit.write_all(&vec![0x3c; 131_072]).unwrap();
            circuit.flush().unwrap();
            circuit.wait_dedicated_close().unwrap();
        });
        let (hop, e2e) = node_backends(
            &t,
            "edge",
            node_verified(vec![c_obj.clone(), b_obj.clone()]),
        );
        let mut session = LinkClient::new_direct(Box::new(hop))
            .connect(
                &ClientTarget {
                    address: la,
                    ws_host: String::new(),
                    tls_server_name: String::new(),
                    path: String::new(),
                },
                policy(a, c),
                IO_TIMEOUT,
            )
            .unwrap();
        let socket = session.transport_socket().unwrap();
        let mut circuit = boreas_tunnel::e2e::open_e2e_until(
            &mut session,
            &e2e,
            b,
            2,
            &socket,
            Instant::now() + IO_TIMEOUT,
        )
        .unwrap();
        circuit.write_all(&vec![0xa7; 131_072]).unwrap();
        circuit.flush().unwrap();
        let mut bytes = vec![0u8; 131_072];
        circuit.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, vec![0x3c; 131_072]);
        circuit.finish_dedicated().unwrap();
        receiver.join().unwrap();
        let observation = relay.join().unwrap().unwrap();
        assert!(observation.bytes.into_iter().all(|n| n > 131_072));
    });
}

fn node_verified(objects: Vec<VerifiedObject>) -> Vec<VerifiedNodeIdentity> {
    objects
        .iter()
        .map(|object| {
            VerifiedNodeIdentity::from_verified_object(object, &verified_default_policy()).unwrap()
        })
        .collect()
}
fn node_identity(t: &Temp, leaf: &str) -> PqWgIdentity {
    PqWgIdentity::from_private_key_pem(&read(t, &format!("{leaf}.key"))).unwrap()
}
fn node_backends(
    t: &Temp,
    leaf: &str,
    peers: Vec<VerifiedNodeIdentity>,
) -> (PqWgInnerConnector, PqWgE2eBackend) {
    let ext = Arc::new(PkiIdentityExtractor::new(peers).unwrap());
    (
        PqWgInnerConnector::new(
            node_identity(t, leaf),
            Policy::production_default(),
            ext.clone(),
        )
        .unwrap(),
        PqWgE2eBackend::new(node_identity(t, leaf), Policy::production_default(), ext).unwrap(),
    )
}
