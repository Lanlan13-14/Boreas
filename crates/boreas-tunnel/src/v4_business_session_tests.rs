use super::*;
use crate::{
    tls::{PeerIdentity, PeerIdentityExtractor},
    v4_admission::{
        AddressEpoch, AddressMode, AddressProof, AddressRef, AttachEpoch, AttachmentReceipt,
        AuthEpoch, CapabilitySet, Class, VerifiedChannel,
    },
    v4_attach_session::runtime_attached_pair,
    v4_business_crypto::{BusinessCrypto, HandshakeError},
    v4_business_packet::{BusinessPackets, Direction, PacketAuthority},
    v4_hello_exchange::HelloExchangeBounds,
    v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
    v4_inner_named::{VerifiedNamedInner, real_tls_tests},
};
use boreas_crypto::{NodeRole, pq_wg::PqWgIdentity};
use boreas_proto::v4::{
    hello::{Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode, TargetCore},
    open::StreamOpenFields,
};
use boreas_tun::{PacketIo, VirtualTun, inspect_packet};
use std::{
    net::{IpAddr, Ipv4Addr},
    num::{NonZeroU16, NonZeroU64},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

struct Keys(Vec<(Vec<u8>, PeerIdentity)>);
impl PeerIdentityExtractor for Keys {
    fn extract(&self, _: &[u8]) -> Option<PeerIdentity> {
        None
    }
    fn resolve_spki_hash(&self, hash: &[u8; 32]) -> Option<(Vec<u8>, PeerIdentity)> {
        self.0
            .iter()
            .find(|(key, _)| openssl::sha::sha256(key) == *hash)
            .cloned()
    }
}
fn exchange(
    edge: VerifiedNamedInner,
    core: VerifiedNamedInner,
) -> (VerifiedHelloExchange, VerifiedHelloExchange) {
    let peer = edge.peer();
    let net = peer.net_id();
    let limits = Limits::new(
        40960,
        4096,
        8,
        4096,
        LaneCeilings::from_array([4096, 0, 0, 0, 4096, 32768, 0, 0]),
    )
    .unwrap();
    let hello = Hello::new(HelloFields {
        version_min: 1,
        version_max: 1,
        net_id: net,
        target_core: TargetCore::new(peer.node_id(), peer.identity_generation()).unwrap(),
        mode: Mode::Device,
        capabilities: 0,
        limits,
        classes: 49,
        conn_epoch: 7,
    })
    .unwrap();
    let policy = |role| {
        HelloPolicy::new(
            role,
            NetworkId::from_local(net).unwrap(),
            CoreTarget::from_local(peer.node_id(), peer.identity_generation()).unwrap(),
            0,
            limits,
        )
    };
    let bounds =
        HelloExchangeBounds::from_budget(Duration::from_secs(15), Duration::from_secs(5)).unwrap();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            VerifiedHelloExchange::core_accept(
                core,
                policy(EndpointRole::Core),
                limits,
                bounds,
                |received, _| {
                    Ok(HelloAck::new(HelloAckFields {
                        version: 1,
                        net_id: net,
                        transport_id: [0x55; 16],
                        limits,
                        granted_classes: 49,
                        conn_epoch: received.conn_epoch(),
                        server_time: real_tls_tests::NOW_US,
                    })
                    .unwrap())
                },
            )
            .unwrap()
        });
        let client = VerifiedHelloExchange::edge_initiate(
            edge,
            hello,
            policy(EndpointRole::Edge),
            limits,
            bounds,
        )
        .unwrap();
        (client, server.join().unwrap())
    })
}

/// The IPv4 the helper proof covers; the reference `[7; 16]` is only an opaque
/// handle and is deliberately unrelated to it.
const EDGE_ADDRESS: [u8; 4] = [10, 1, 0, 2];

fn guard(edge: PeerIdentity) -> AdmissionGuard {
    let epoch = AuthEpoch::from_raw(1).unwrap();
    let until = MonoTime::from_millis(300_000);
    let now = MonoTime::from_millis(1);
    let channel = VerifiedChannel::from_verified_access(
        Class::Device {
            node_id: NonZeroU16::new(edge.node_id).unwrap(),
            generation: NonZeroU64::new(edge.identity_generation).unwrap(),
        },
        epoch,
        CapabilitySet::from_bits(7).unwrap(),
        until,
    )
    .unwrap();
    let mut guard = AdmissionGuard::new(channel);
    guard
        .install_attachment(
            AttachmentReceipt {
                auth_epoch: epoch,
                attach_epoch: AttachEpoch::from_raw(1).unwrap(),
                valid_until: until,
            },
            now,
        )
        .unwrap();
    guard
        .install_address(
            AddressProof {
                mode: AddressMode::Static,
                auth_epoch: epoch,
                attach_epoch: AttachEpoch::from_raw(1).unwrap(),
                epoch: AddressEpoch::from_raw(1).unwrap(),
                address_ref: AddressRef::from_bytes([7; 16]).unwrap(),
                valid_until: until,
                address: EDGE_ADDRESS,
            },
            now,
        )
        .unwrap();
    guard
}
fn request(target: u16, auth_epoch: u64, address_ref: [u8; 16]) -> StreamOpen {
    StreamOpen::new(StreamOpenFields {
        class: Lane::Business.code(),
        request_id: 0,
        auth_epoch,
        target_core: target,
        capability: CapabilitySet::BUSINESS.bits(),
        address_ref,
        idempotency_key: [0; 16],
    })
}
struct Allow {
    local: Ipv4Addr,
    peer: Ipv4Addr,
    live: Arc<AtomicBool>,
}
impl PacketAuthority for Allow {
    fn current(&self, _: PeerIdentity, _: PeerIdentity) -> bool {
        self.live.load(Ordering::SeqCst)
    }
    fn authorize(&self, _: PeerIdentity, _: PeerIdentity, d: Direction, bytes: &[u8]) -> bool {
        let Ok(p) = inspect_packet(bytes) else {
            return false;
        };
        let (src, dst) = if d == Direction::ToPeer {
            (self.local, self.peer)
        } else {
            (self.peer, self.local)
        };
        p.source == IpAddr::V4(src) && p.destination == IpAddr::V4(dst) && p.protocol == 17
    }
    fn with_authorized<R>(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        bytes: &[u8],
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        self.authorize(local, peer, direction, bytes).then(action)
    }
}
fn packet(src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 20 + body.len()];
    b[0] = 0x45;
    let len = (b.len() as u16).to_be_bytes();
    b[2..4].copy_from_slice(&len);
    b[8] = 64;
    b[9] = 17;
    b[12..16].copy_from_slice(&src);
    b[16..20].copy_from_slice(&dst);
    b[20..].copy_from_slice(body);
    let mut sum = 0u32;
    for word in b[..20].as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*word) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    b[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    b
}

#[test]
fn address_stream_over_authenticated_business_session_waits_for_flush() {
    use crate::v4_address_stream::AddressStream;
    use boreas_proto::v4::address::Message;
    let material = real_tls_tests::material();
    let (edge_inner, core_inner) =
        real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
    let edge_inner = edge_inner.unwrap();
    let core_inner = core_inner.unwrap();
    let core_id = edge_inner.peer().identity();
    let edge_id = core_inner.peer().identity();
    let (edge, core) = exchange(edge_inner, core_inner);
    let target = LocalCoreTarget::from_verified(core_id.node_id).unwrap();
    let interval = WsKeepaliveInterval::new(1).unwrap();
    let mut a = BusinessSession::new(edge, guard(edge_id), target, interval, 1, 2).unwrap();
    let mut b = BusinessSession::new(core, guard(edge_id), target, interval, 1, 2).unwrap();
    let epoch = Instant::now();
    let now = || MonoTime::from_millis(u64::try_from(epoch.elapsed().as_millis()).unwrap());
    let request = StreamOpen::new(StreamOpenFields {
        class: Lane::Address.code(),
        request_id: 1,
        auth_epoch: 1,
        target_core: core_id.node_id,
        capability: CapabilitySet::ADDRESS.bits(),
        address_ref: [0; 16],
        idempotency_key: [5; 16],
    });
    let id = a.open(request, now()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut accepted = false;
    while !accepted && Instant::now() < deadline {
        a.poll(now()).unwrap();
        accepted = matches!(b.poll(now()).unwrap(), Some(SessionEvent::Open { id: received, lane: Lane::Address }) if received == id);
    }
    assert!(accepted);
    let mut sender = AddressStream::new(&mut a, id, epoch).unwrap();
    let mut receiver = AddressStream::new(&mut b, id, epoch).unwrap();
    let message = Message::Allocate { nonce: [7; 16] };
    sender.enqueue(&message).unwrap();
    // OPEN must reach the lower transport before stream data can be queued.
    loop {
        match sender.write(&mut a) {
            Ok(false) => break,
            Err(BridgeError::Busy) => {
                a.poll(now()).unwrap();
                b.poll(now()).unwrap();
            }
            result => panic!("unexpected initial address write: {result:?}"),
        }
        assert!(Instant::now() < deadline);
    }
    assert_eq!(sender.enqueue(&message), Err(BridgeError::Busy));
    let mut queued = false;
    let mut got = None;
    while Instant::now() < deadline && got.is_none() {
        match sender.write(&mut a) {
            Ok(done) => queued |= done,
            Err(BridgeError::Busy) => (),
            Err(e) => panic!("address write failed: {e:?}"),
        }
        a.poll(now()).unwrap();
        b.poll(now()).unwrap();
        match receiver.read(&mut b) {
            Ok(message) => got = message,
            Err(BridgeError::Busy) => (),
            Err(e) => panic!("address read failed: {e:?}"),
        }
    }
    while !queued && Instant::now() < deadline {
        a.poll(now()).unwrap();
        b.poll(now()).unwrap();
        queued = sender.write(&mut a).unwrap();
    }
    assert_eq!(got, Some(message));
    assert!(queued);
    let future = MonoTime::from_millis(now().millis() + 1_000);
    a.poll(future).unwrap();
    assert!(matches!(
        sender.write(&mut a),
        Err(BridgeError::Authorization)
    ));
    assert!(matches!(a.poll(future), Err(BridgeError::Closed)));
}

#[test]
fn real_pq_two_business_streams_packets_bad_identity_revocation_and_tun_boundary() {
    // The pair is a completed real ATTACH handoff. Its seals are minted by the
    // attachment owner; this test does not construct attachment or address proof.
    let fixture = runtime_attached_pair();
    let edge_seal = fixture
        .edge
        .attachment_evidence()
        .expect("edge handoff carries sealed attachment")
        .clone();
    let core_seal = fixture
        .core
        .attachment_evidence()
        .expect("core handoff carries sealed attachment")
        .clone();
    let edge_id = core_seal.peer().identity();
    let core_id = edge_seal.peer().identity();
    assert_eq!(
        (edge_id.role, core_id.role),
        (NodeRole::Edge, NodeRole::Core)
    );
    assert_eq!(edge_seal.address(), fixture.attached.address);
    assert_eq!(core_seal.address(), fixture.attached.address);
    assert_eq!(
        edge_seal.address().auth_epoch.raw(),
        fixture.initial.auth_epoch()
    );
    let (edge_pem, core_pem, policy) = fixture.material.e2e_keys();
    let edge_key = PqWgIdentity::from_private_key_pem(edge_pem).unwrap();
    let core_key = PqWgIdentity::from_private_key_pem(core_pem).unwrap();
    let keys: Arc<dyn PeerIdentityExtractor> = Arc::new(Keys(vec![
        (edge_key.public_spki().to_vec(), edge_id),
        (core_key.public_spki().to_vec(), core_id),
    ]));
    let edge_crypto =
        Arc::new(BusinessCrypto::new(edge_key.clone(), edge_id, core_id, keys.clone()).unwrap());
    let core_crypto =
        Arc::new(BusinessCrypto::new(core_key.clone(), core_id, edge_id, keys.clone()).unwrap());
    let wrong = PeerIdentity::policy_bound(
        edge_id.net_id,
        edge_id.node_id + 1,
        edge_id.identity_generation,
        NodeRole::Edge,
        policy,
    )
    .unwrap();
    assert!(matches!(
        BusinessCrypto::new(edge_key, wrong, core_id, keys.clone()),
        Err(HandshakeError::Identity)
    ));
    let bad_core = Arc::new(BusinessCrypto::new(core_key, core_id, wrong, keys).unwrap());
    let mut a = fixture.edge;
    let mut b = fixture.core;
    let now = MonoTime::from_millis(10);
    let now_us = real_tls_tests::NOW_US;
    assert!(now < a.guard().expires_at() && now < edge_seal.address().valid_until);
    let open = request(
        core_id.node_id,
        fixture.initial.auth_epoch(),
        fixture.attached.address.address_ref.as_bytes(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let ids = [a.open(open, now).unwrap(), a.open(open, now).unwrap()];
    let mut client = Vec::new();
    let (tx, rx) = mpsc::channel();
    for id in ids {
        let pipe = a.adopt(id, deadline).unwrap();
        let c = edge_crypto.clone();
        let tx = tx.clone();
        client.push(thread::spawn(move || {
            tx.send((id, c.connect(pipe))).unwrap();
        }));
    }
    let mut servers = Vec::new();
    let (stx, srx) = mpsc::channel();
    while servers.len() < 2 && Instant::now() < deadline {
        a.poll_authorized(now, now_us).unwrap();
        if let Some(SessionEvent::Open {
            id,
            lane: Lane::Business,
        }) = b.poll_authorized(now, now_us).unwrap()
        {
            let pipe = b.adopt(id, deadline).unwrap();
            let c = core_crypto.clone();
            let tx = stx.clone();
            servers.push(thread::spawn(move || {
                tx.send((id, c.accept(pipe))).unwrap();
            }));
        }
        thread::yield_now();
    }
    assert_eq!(servers.len(), 2);
    let mut ac = Vec::new();
    let mut bc = Vec::new();
    while (ac.len() < 2 || bc.len() < 2) && Instant::now() < deadline {
        a.poll_authorized(now, now_us).unwrap();
        b.poll_authorized(now, now_us).unwrap();
        while let Ok((id, v)) = rx.try_recv() {
            ac.push((id, v.unwrap()));
        }
        while let Ok((id, v)) = srx.try_recv() {
            bc.push((id, v.unwrap()));
        }
        thread::yield_now();
    }
    assert_eq!((ac.len(), bc.len()), (2, 2));
    for t in client.into_iter().chain(servers) {
        t.join().unwrap();
    }
    // Exercise the same E2E stream in both directions through bounded TUN
    // queues, then revoke while another outbound packet is queued.
    let (first, ca) = ac.pop().unwrap();
    let pos = bc.iter().position(|(id, _)| *id == first).unwrap();
    let (_, cb) = bc.swap_remove(pos);
    let (ta, ha) = VirtualTun::try_pair(64, 64, 1500).unwrap();
    let (tb, hb) = VirtualTun::try_pair(64, 64, 1500).unwrap();
    let live = Arc::new(AtomicBool::new(true));
    let pa = BusinessPackets::new(
        ca,
        Allow {
            local: Ipv4Addr::new(10, 1, 0, 2),
            peer: Ipv4Addr::new(10, 1, 0, 1),
            live: live.clone(),
        },
        1500,
    )
    .unwrap();
    let pb = BusinessPackets::new(
        cb,
        Allow {
            local: Ipv4Addr::new(10, 1, 0, 1),
            peer: Ipv4Addr::new(10, 1, 0, 2),
            live: live.clone(),
        },
        1500,
    )
    .unwrap();
    let mut oa = crate::v4_business_tun::BusinessTun::new(ta.clone(), 1500).unwrap();
    let mut ob = crate::v4_business_tun::BusinessTun::new(tb.clone(), 1500).unwrap();
    oa.install(Ipv4Addr::new(10, 1, 0, 1), pa).unwrap();
    ob.install(Ipv4Addr::new(10, 1, 0, 2), pb).unwrap();
    let x = packet([10, 1, 0, 2], [10, 1, 0, 1], b"edge packet");
    let y = packet([10, 1, 0, 1], [10, 1, 0, 2], b"core packet");
    ta.inject(&x).unwrap();
    tb.inject(&y).unwrap();
    let (mut got_x, mut got_y) = (None, None);
    while Instant::now() < deadline && (got_x.is_none() || got_y.is_none()) {
        a.poll_authorized(now, now_us).unwrap();
        b.poll_authorized(now, now_us).unwrap();
        oa.tick().unwrap();
        ob.tick().unwrap();
        if got_x.is_none() {
            got_x = hb.read_packet().unwrap();
        }
        if got_y.is_none() {
            got_y = ha.read_packet().unwrap();
        }
        thread::yield_now();
    }
    assert_eq!(got_x, Some(x.clone()));
    assert_eq!(got_y, Some(y));
    // A burst is aggregated into few E2E records and arrives complete and in
    // order, each packet still authorized individually on both ends.
    let burst: Vec<Vec<u8>> = (0..50u8)
        .map(|i| packet([10, 1, 0, 2], [10, 1, 0, 1], &[i; 900]))
        .collect();
    for p in &burst {
        ta.inject(p).unwrap();
    }
    let mut received = Vec::new();
    while Instant::now() < deadline && received.len() < burst.len() {
        a.poll_authorized(now, now_us).unwrap();
        b.poll_authorized(now, now_us).unwrap();
        oa.tick().unwrap();
        ob.tick().unwrap();
        while let Some(p) = hb.read_packet().unwrap() {
            received.push(p);
        }
        thread::yield_now();
    }
    assert_eq!(received, burst);
    // Mixed packet sizes through a receive buffer that earlier bursts already
    // filled. One E2E record carries 16 KiB; the first packet shifts the stream
    // so that the length prefix of packet 24 ends before that boundary, ends on
    // it, is split by it, or starts on it.
    for start in 16_381..=16_384usize {
        let mut mixed: Vec<Vec<u8>> = (0..60usize)
            .map(|i| packet([10, 1, 0, 2], [10, 1, 0, 1], &vec![i as u8; 1 + (i * 389) % 1400]))
            .collect();
        let offset = |packets: &[Vec<u8>]| packets[..24].iter().map(|p| p.len() + 2).sum::<usize>();
        let shift = start - offset(&mixed);
        mixed[0] = packet([10, 1, 0, 2], [10, 1, 0, 1], &vec![0xAA; 1 + shift]);
        assert_eq!(offset(&mixed), start);
        for p in &mixed {
            ta.inject(p).unwrap();
        }
        let mut received = Vec::new();
        while Instant::now() < deadline && received.len() < mixed.len() {
            a.poll_authorized(now, now_us).unwrap();
            b.poll_authorized(now, now_us).unwrap();
            oa.tick().unwrap();
            ob.tick().unwrap();
            while let Some(p) = hb.read_packet().unwrap() {
                received.push(p);
            }
            thread::yield_now();
        }
        assert_eq!(received, mixed);
    }
    for _ in 0..64 {
        a.poll_authorized(now, now_us).unwrap();
        b.poll_authorized(now, now_us).unwrap();
        thread::yield_now();
    }
    ta.inject(&x).unwrap();
    live.store(false, Ordering::SeqCst);
    oa.tick().unwrap();
    ob.tick().unwrap();
    assert_eq!(oa.route_count(), 0);
    assert_eq!(ob.route_count(), 0);
    assert!(hb.read_packet().unwrap().is_none());
    // Retiring the pair is deliberately postponed until after the bad identity
    // stream is established, so the scheduler observes worker drop normally.
    // A third independently authenticated PQ handshake uses a wrong expected
    // identity; signed key confirmation succeeds but endpoint binding fails.
    let deadline = Instant::now() + Duration::from_secs(30);
    let bad = a.open(open, now).unwrap();
    let pipe = a.adopt(bad, deadline).unwrap();
    let (badtx, badrx) = mpsc::channel();
    let ec = edge_crypto.clone();
    let bad_client = thread::spawn(move || {
        let _ = badtx.send(ec.connect(pipe));
    });
    let (bt, br) = mpsc::channel();
    let mut bad_server = None;
    while Instant::now() < deadline && bad_server.is_none() {
        a.poll_authorized(now, now_us).unwrap();
        if let Some(SessionEvent::Open {
            id,
            lane: Lane::Business,
        }) = b.poll_authorized(now, now_us).unwrap()
        {
            let pipe = b.adopt(id, deadline).unwrap();
            let c = bad_core.clone();
            let tx = bt.clone();
            bad_server = Some(thread::spawn(move || {
                let _ = tx.send(c.accept(pipe));
            }));
        }
        thread::yield_now();
    }
    let mut rejected = false;
    while Instant::now() < deadline && !rejected {
        if let Ok(result) = br.try_recv() {
            assert!(matches!(result, Err(HandshakeError::Identity)));
            rejected = true;
            break;
        }
        let _ = a.poll_authorized(now, now_us);
        let _ = b.poll_authorized(now, now_us);
        thread::yield_now();
    }
    assert!(rejected);
    a.guard().revoke(MonoTime::from_millis(11));
    assert!(matches!(
        a.poll_authorized(MonoTime::from_millis(11), now_us),
        Err(SessionError::Authorization | SessionError::Closed)
    ));
    assert!(ac[0].1.fence().is_closed());
    a.shutdown();
    b.shutdown();
    bad_client.join().unwrap();
    bad_server.unwrap().join().unwrap();
    // Dropping a session fences *both* established streams immediately.
    let (tun, host) = VirtualTun::try_pair(4, 4, 1500).unwrap();
    let l = Arc::new(AtomicBool::new(true));
    let mut path = BusinessPackets::new(
        ac.pop().unwrap().1,
        Allow {
            local: Ipv4Addr::new(10, 1, 0, 2),
            peer: Ipv4Addr::new(10, 1, 0, 1),
            live: l,
        },
        1500,
    );
    assert!(
        path.is_err(),
        "closed session must not authorize construction"
    );
    let p = packet([10, 1, 0, 1], [10, 1, 0, 2], b"secret");
    assert!(host.read_packet().unwrap().is_none());
    assert!(tun.inject(&p).is_ok());
    let _ = (&mut path, badrx, bc);
}

#[test]
fn idle_business_session_expires_at_channel_deadline() {
    let material = real_tls_tests::material();
    let (edge, core) = real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
    let edge = edge.unwrap();
    let core = core.unwrap();
    let target = LocalCoreTarget::from_verified(edge.peer().identity().node_id).unwrap();
    let edge_id = core.peer().identity();
    let (edge, _core) = exchange(edge, core);
    let mut session = BusinessSession::new(
        edge,
        guard(edge_id),
        target,
        WsKeepaliveInterval::new(1).unwrap(),
        1,
        2,
    )
    .unwrap();
    assert!(matches!(
        session.poll(MonoTime::from_millis(300_000)),
        Err(SessionError::Authorization)
    ));
    assert!(matches!(
        session.poll(MonoTime::from_millis(300_001)),
        Err(SessionError::Closed)
    ));
}

#[test]
fn business_session_fails_closed_on_monotonic_rollback() {
    let material = real_tls_tests::material();
    let (edge, core) = real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
    let edge = edge.unwrap();
    let core = core.unwrap();
    let target = LocalCoreTarget::from_verified(edge.peer().identity().node_id).unwrap();
    let edge_id = core.peer().identity();
    let (edge, _core) = exchange(edge, core);
    let mut session = BusinessSession::new(
        edge,
        guard(edge_id),
        target,
        WsKeepaliveInterval::new(1).unwrap(),
        1,
        2,
    )
    .unwrap();
    session.poll(MonoTime::from_millis(100)).unwrap();
    assert!(matches!(
        session.poll(MonoTime::from_millis(99)),
        Err(SessionError::Authorization)
    ));
    assert!(matches!(
        session.poll(MonoTime::from_millis(100)),
        Err(SessionError::Closed)
    ));
}

#[test]
fn session_expiry_closes_adopted_worker_pipe() {
    // Production poll refuses a Device/Group worker without a seal, so an
    // unsealed session cannot be the subject of the expiry assertion. The
    // forged guard below only proves that refusal; it is not the sealed path.
    let material = real_tls_tests::material();
    let (edge, core) = real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
    let edge = edge.unwrap();
    let core = core.unwrap();
    let target = LocalCoreTarget::from_verified(edge.peer().identity().node_id).unwrap();
    let edge_id = core.peer().identity();
    let (edge, _core) = exchange(edge, core);
    let target_id = target.node_id();
    let mut unsealed = BusinessSession::new(
        edge,
        guard(edge_id),
        target,
        WsKeepaliveInterval::new(1).unwrap(),
        1,
        2,
    )
    .unwrap();
    assert!(unsealed.attachment_evidence().is_none());
    let unsealed_id = unsealed
        .open(request(target_id, 1, [7; 16]), MonoTime::from_millis(1))
        .unwrap();
    let unsealed_pipe = unsealed
        .adopt(unsealed_id, Instant::now() + Duration::from_secs(5))
        .unwrap();
    assert!(!unsealed_pipe.is_closed());
    assert!(matches!(
        unsealed.poll(MonoTime::from_millis(2)),
        Err(SessionError::Authorization)
    ));
    assert!(unsealed_pipe.is_closed());
    assert!(matches!(
        unsealed.wait(Duration::from_millis(1)),
        Err(SessionError::Closed)
    ));

    // The sealed handoff uses the real attachment expiry. Reaching it drops
    // the adopted worker and leaves the session permanently closed.
    let fixture = runtime_attached_pair();
    let now_us = real_tls_tests::NOW_US;
    let mut session = fixture.edge;
    let seal = session
        .attachment_evidence()
        .expect("sealed edge attachment")
        .clone();
    let expiry = seal.address().valid_until;
    let before = MonoTime::from_millis(expiry.millis().saturating_sub(1));
    assert!(before < session.guard().expires_at());
    let id = session
        .open(
            request(
                seal.peer().node_id(),
                fixture.initial.auth_epoch(),
                fixture.attached.address.address_ref.as_bytes(),
            ),
            before,
        )
        .unwrap();
    let pipe = session
        .adopt(id, Instant::now() + Duration::from_secs(5))
        .unwrap();
    assert!(!pipe.is_closed());
    assert!(session.poll_authorized(before, now_us).is_ok());
    assert!(!pipe.is_closed());
    assert!(matches!(
        session.poll_authorized(expiry, now_us),
        Err(SessionError::Authorization)
    ));
    assert!(pipe.is_closed());
    assert!(matches!(
        session.wait(Duration::from_millis(1)),
        Err(SessionError::Closed)
    ));
    assert!(matches!(
        session.poll_authorized(
            MonoTime::from_millis(expiry.millis().saturating_add(1)),
            now_us
        ),
        Err(SessionError::Closed)
    ));
}
