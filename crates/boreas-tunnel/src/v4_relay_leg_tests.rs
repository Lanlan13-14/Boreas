//! Real Core<->Core relay leg over TLS + HELLO + BUSINESS (Task B).
//!
//! Two distinct authenticated Cores (Core4 gen3, Core5 gen9) via the
//! production shared-entrance acceptor, `core_initiate`/`core_accept_core`
//! HELLO exchanges, `Class::Core` admission with a relay install, a BUSINESS
//! stream, a real PQ `BusinessCrypto` handshake between the Core identities,
//! then IPv4 packets both ways through `RelayLeg` queues. The wire between
//! the Cores carries only ciphertext (TLS record layer + PQ E2E leg);
//! per-packet authorization is the `AllowRelay` authority below (signed
//! ranges analogue: exact src/dst pairs), re-evaluated per packet.
#![cfg(feature = "openssl-inner-tls")]

use boreas_crypto::pq_wg::PqWgIdentity;
use boreas_proto::v4::hello::{
    HELLO_VERSION, Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode,
    TargetCore,
};
use boreas_proto::v4::open::{StreamOpen, StreamOpenFields};
use boreas_tun::inspect_packet;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::tls::{PeerIdentity, PeerIdentityExtractor};
use crate::v4_admission::{
    AuthEpoch, CapabilitySet, Class, MonoTime, RelayGrant, VerifiedChannel, AdmissionGuard,
};
use crate::v4_business_crypto::BusinessCrypto;
use crate::v4_business_packet::{BusinessPackets, Direction, PacketAuthority};
use crate::v4_business_session::{BusinessSession, SessionEvent};
use crate::v4_business_tun::BusinessTun;
use crate::v4_credit::Lane;
use crate::v4_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange};
use crate::v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId};
use crate::v4_inner_named::{NamedInnerError, real_tls_tests};
use crate::v4_relay_leg::RelayLeg;
use crate::v4_session_policy::LocalCoreTarget;
use crate::ws::WsKeepaliveInterval;

const NET_ID: [u8; 16] = [0x4e; 16];
const CORE4: u8 = 4;
const CORE4_GEN: u64 = 3;
const CORE5: u8 = 5;
const CORE5_GEN: u64 = 9;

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

/// Per-packet relay authority: exact signed-range analogue for this leg.
struct AllowRelay {
    live: Arc<AtomicBool>,
    local_range: (Ipv4Addr, Ipv4Addr),
    peer_range: (Ipv4Addr, Ipv4Addr),
}
impl PacketAuthority for AllowRelay {
    fn current(&self, _: PeerIdentity, _: PeerIdentity) -> bool {
        self.live.load(Ordering::SeqCst)
    }
    fn authorize(&self, _: PeerIdentity, _: PeerIdentity, d: Direction, bytes: &[u8]) -> bool {
        if !self.live.load(Ordering::SeqCst) {
            return false;
        }
        let Ok(p) = inspect_packet(bytes) else {
            return false;
        };
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (p.source, p.destination) else {
            return false;
        };
        let in_range = |ip: Ipv4Addr, r: &(Ipv4Addr, Ipv4Addr)| (u32::from(ip) >= u32::from(r.0)) && (u32::from(ip) <= u32::from(r.1));
        match d {
            Direction::ToPeer => in_range(src, &self.local_range) && in_range(dst, &self.peer_range),
            Direction::FromPeer => in_range(src, &self.peer_range) && in_range(dst, &self.local_range),
        }
    }
    fn with_authorized<R>(
        &self,
        l: PeerIdentity,
        p: PeerIdentity,
        d: Direction,
        b: &[u8],
        a: impl FnOnce() -> R,
    ) -> Option<R> {
        self.authorize(l, p, d, b).then(a)
    }
}

fn limits() -> Limits {
    // BUSINESS (class 6, index 5) generous; REVOKE class 8 enabled only
    // as a HELLO class bit on the acceptor side is filtered by our builder.
    Limits::new(65536, 8192, 8, 4096, LaneCeilings::from_array([4096, 0, 4096, 0, 0, 32768, 4096, 0])).unwrap()
}

fn core_guard(core_id: u8, generation: u64) -> AdmissionGuard {
    let epoch = AuthEpoch::from_raw(1).unwrap();
    let until = MonoTime::from_millis(300_000);
    let now = MonoTime::from_millis(1);
    let channel = VerifiedChannel::from_verified_access(
        Class::Core {
            core_id: NonZeroU8::new(core_id).unwrap(),
            generation: NonZeroU64::new(generation).unwrap(),
        },
        epoch,
        CapabilitySet::from_bits(
            CapabilitySet::RELAY.bits() | CapabilitySet::CONTROL.bits() | CapabilitySet::REVOKE.bits(),
        )
        .unwrap(),
        until,
    )
    .unwrap();
    let mut guard = AdmissionGuard::new(channel);
    guard
        .install_relay(
            RelayGrant {
                auth_epoch: epoch,
                policy_epoch: NonZeroU64::new(1).unwrap(),
                valid_until: until,
            },
            now,
        )
        .unwrap();
    guard
}

use std::num::NonZeroU8;

fn hello(node: u16, generation: u64) -> Hello {
    Hello::new(HelloFields {
        version_min: 1,
        version_max: 1,
        net_id: NET_ID,
        target_core: TargetCore::new(node, generation).unwrap(),
        mode: Mode::Core,
        capabilities: 0,
        limits: limits(),
        // PUBLIC(1) | CONTROL(3) | BUSINESS(6) | EVENT(7)
        classes: (1 << 0) | (1 << 2) | (1 << 5) | (1 << 6),
        conn_epoch: 11,
    })
    .unwrap()
}

fn hello_policy(node: u16, generation: u64) -> HelloPolicy {
    HelloPolicy::new(
        EndpointRole::Core,
        NetworkId::from_local(NET_ID).unwrap(),
        CoreTarget::from_local(node, generation).unwrap(),
        0,
        limits(),
    )
}

fn packet(src: Ipv4Addr, dst: Ipv4Addr, seq: u32) -> Vec<u8> {
    // 20B IP + 8B UDP + 4B payload(seq). UDP length = 12, seq at 28..32.
    let mut b = vec![0u8; 32];
    b[0] = 0x45;
    b[2..4].copy_from_slice(&32u16.to_be_bytes());
    b[8] = 64;
    b[9] = 17;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    b[20..22].copy_from_slice(&4000u16.to_be_bytes());
    b[22..24].copy_from_slice(&51820u16.to_be_bytes());
    b[24..26].copy_from_slice(&12u16.to_be_bytes());
    b[28..32].copy_from_slice(&seq.to_be_bytes());
    let mut sum = 0u32;
    for w in b[..20].as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*w) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    b[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    b
}

#[test]
fn real_core_to_core_relay_leg_carries_packets_both_ways_encrypted() {
    // Real TLS pair: Core5 (initiator client) -> Core4 (shared entrance).
    let m = real_tls_tests::mixed_material();
    let acceptor = m.mixed_acceptor();
    let (client_inner, server_inner) = real_tls_tests::pair(&m.core_peer_client(), &acceptor);
    let client_inner = client_inner.expect("Core5 TLS");
    let server_inner = server_inner.expect("Core4 entrance TLS");
    assert_eq!(client_inner.peer().core_id(), Some(CORE4));
    assert_eq!(server_inner.peer().core_id(), Some(CORE5));

    let bounds = HelloExchangeBounds::from_budget(Duration::from_secs(15), Duration::from_secs(5)).unwrap();
    let core4_node = client_inner.peer().node_id();
    let (initiator, responder) = std::thread::scope(|scope| {
        let responder = scope.spawn(move || {
            VerifiedHelloExchange::core_accept_core(
                server_inner,
                hello_policy(core4_node, CORE4_GEN),
                limits(),
                bounds,
                |msg, peer| {
                    assert_eq!(peer.core_id(), Some(CORE5));
                    // Relay session: grant BUSINESS, never REVOKE here.
                    let granted = msg.classes() & ((1 << 5) | (1 << 0) | (1 << 2) | (1 << 6));
                    Ok(HelloAck::new(HelloAckFields {
                        version: HELLO_VERSION,
                        net_id: NET_ID,
                        transport_id: [9; 16],
                        limits: limits(),
                        granted_classes: granted,
                        conn_epoch: msg.conn_epoch(),
                        server_time: real_tls_tests::NOW_US,
                    })
                    .unwrap())
                },
            )
            .unwrap()
        });
        let target_node = client_inner.peer().node_id();
        let initiator = VerifiedHelloExchange::core_initiate(
            client_inner,
            hello(target_node, CORE4_GEN),
            hello_policy(target_node, CORE4_GEN),
            limits(),
            bounds,
        )
        .unwrap();
        (initiator, responder.join().unwrap())
    });
    assert!(initiator.ack().granted_classes() & (1 << 5) != 0, "BUSINESS granted on relay HELLO");
    assert_eq!(initiator.ack().granted_classes() & (1 << 7), 0, "REVOKE not granted on relay session");

    let id5 = initiator.peer(); // Core5 side sees Core4
    let id4 = responder.peer(); // Core4 side sees Core5
    let core4_identity = id5.identity();
    let core5_identity = id4.identity();
    let target4 = LocalCoreTarget::from_verified(core4_identity.node_id).unwrap();
    let target5 = LocalCoreTarget::from_verified(core4_identity.node_id).unwrap();
    let interval = WsKeepaliveInterval::new(1).unwrap();
    let mut a = BusinessSession::new(initiator, core_guard(CORE4, CORE4_GEN), target5, interval, 1, 2).unwrap();
    let mut b = BusinessSession::new(responder, core_guard(CORE5, CORE5_GEN), target4, interval, 1, 2).unwrap();

    // PQ E2E keys: Core leaf private keys from the same fixture.
    let (core4_pem, core5_pem, core4_spki, core5_spki) = m.core_e2e_keys();
    let k4 = PqWgIdentity::from_private_key_pem(core4_pem).unwrap();
    let k5 = PqWgIdentity::from_private_key_pem(core5_pem).unwrap();
    let keys: Arc<dyn PeerIdentityExtractor> = Arc::new(Keys(vec![
        (core4_spki.to_vec(), core4_identity),
        (core5_spki.to_vec(), core5_identity),
    ]));
    let crypto5 = Arc::new(BusinessCrypto::new(k5, core5_identity, core4_identity, keys.clone()).unwrap());
    let crypto4 = Arc::new(BusinessCrypto::new(k4, core4_identity, core5_identity, keys).unwrap());

    let epoch = Instant::now();
    let mut now_tick = || MonoTime::from_millis((epoch.elapsed().as_millis().max(10)) as u64);
    let now = MonoTime::from_millis(10);
    let open = StreamOpen::new(StreamOpenFields {
        class: Lane::Business.code(),
        request_id: 1,
        auth_epoch: 1,
        target_core: core4_identity.node_id,
        capability: CapabilitySet::RELAY.bits(),
        address_ref: [0; 16],
        idempotency_key: [3; 16],
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let id = a.open(open, now_tick()).unwrap();
    let pipe_a = a.adopt(id, deadline).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let c5 = crypto5.clone();
    let client_worker = std::thread::spawn(move || {
        let _ = tx.send(c5.connect(pipe_a));
    });
    let mut pipe_b = None;
    let (stx, srx) = std::sync::mpsc::channel();
    while pipe_b.is_none() && Instant::now() < deadline {
        a.poll(now_tick()).unwrap();
        if let Some(SessionEvent::Open { id: oid, lane: Lane::Business }) = b.poll(now_tick()).unwrap() {
            assert_eq!(oid, id);
            let p = b.adopt(oid, deadline).unwrap();
            let c4 = crypto4.clone();
            let stx2 = stx.clone();
            std::thread::spawn(move || {
                let _ = stx2.send(c4.accept(p));
            });
            pipe_b = Some(());
        }
        std::thread::yield_now();
    }
    assert!(pipe_b.is_some(), "Core4 must adopt relay BUSINESS stream");
    // Keep pumping BOTH sessions until both PQ workers finish (absolute deadline).
    let mut verified5_opt = None;
    let mut verified4_opt = None;
    while (verified5_opt.is_none() || verified4_opt.is_none()) && Instant::now() < deadline {
        a.poll(now_tick()).unwrap();
        b.poll(now_tick()).unwrap();
        if verified5_opt.is_none() {
            if let Ok(v) = rx.try_recv() { verified5_opt = Some(v.unwrap()); }
        }
        if verified4_opt.is_none() {
            if let Ok(v) = srx.try_recv() { verified4_opt = Some(v.unwrap()); }
        }
        std::thread::yield_now();
    }
    let verified5 = verified5_opt.expect("Core5 PQ worker must finish before deadline");
    let verified4 = verified4_opt.expect("Core4 PQ worker must finish before deadline");
    client_worker.join().unwrap();

    // Ranges: Core4 local edges 10.20.1.x, Core5 local edges 10.20.2.x (fixture overlay irrelevant here;
    // the leg authority is range-exact). Egress E1->E3 is 10.20.1.2 -> 10.20.2.2.
    let live = Arc::new(AtomicBool::new(true));
    let r4 = (Ipv4Addr::new(10, 20, 1, 1), Ipv4Addr::new(10, 20, 1, 4));
    let r5 = (Ipv4Addr::new(10, 20, 2, 1), Ipv4Addr::new(10, 20, 2, 4));
    let pa = BusinessPackets::new(verified5, AllowRelay { live: live.clone(), local_range: r5, peer_range: r4 }, 1500).unwrap();
    let pb = BusinessPackets::new(verified4, AllowRelay { live: live.clone(), local_range: r4, peer_range: r5 }, 1500).unwrap();

    let leg5 = RelayLeg::new();
    let leg4 = RelayLeg::new();
    let mut ta = BusinessTun::new(leg5.clone(), 1500).unwrap();
    let mut tb = BusinessTun::new(leg4.clone(), 1500).unwrap();
    ta.install(Ipv4Addr::new(10, 20, 2, 1), pa).unwrap();
    tb.install(Ipv4Addr::new(10, 20, 1, 1), pb).unwrap();
    ta.set_default_route(Ipv4Addr::new(10, 20, 2, 1)).unwrap();
    tb.set_default_route(Ipv4Addr::new(10, 20, 1, 1)).unwrap();

    let e1 = Ipv4Addr::new(10, 20, 1, 2);
    let e3 = Ipv4Addr::new(10, 20, 2, 2);
    let p_e3_to_e1 = packet(e3, e1, 2);
    let p_e1_to_e3 = packet(e1, e3, 1);
    leg5.push_to_peer(p_e3_to_e1.clone()).unwrap();
    leg4.push_to_peer(p_e1_to_e3.clone()).unwrap();

    let mut got_at_4: Vec<Vec<u8>> = Vec::new();
    let mut got_at_5: Vec<Vec<u8>> = Vec::new();
    while Instant::now() < deadline && (got_at_4.is_empty() || got_at_5.is_empty()) {
        a.poll(now_tick()).unwrap();
        b.poll(now_tick()).unwrap();
        ta.tick().unwrap();
        tb.tick().unwrap();
        got_at_4.extend(leg4.take_from_peer(16));
        got_at_5.extend(leg5.take_from_peer(16));
        std::thread::yield_now();
    }
    assert_eq!(got_at_4, vec![p_e3_to_e1.clone()], "E3->E1 plaintext arrives only inside Core4");
    assert_eq!(got_at_5, vec![p_e1_to_e3.clone()], "E1->E3 plaintext arrives only inside Core5");
    assert_eq!(&got_at_4[0][28..32], &2u32.to_be_bytes());
    assert_eq!(&got_at_5[0][28..32], &1u32.to_be_bytes());

    // Negative: forged source outside signed peer range is refused per-packet
    // by the receiving authority and never delivered.
    let forged = packet(Ipv4Addr::new(10, 20, 9, 9), e1, 9);
    leg5.push_to_peer(forged).unwrap();
    for _ in 0..200 {
        a.poll(now_tick()).unwrap();
        b.poll(now_tick()).unwrap();
        let _ = ta.tick();
        let _ = tb.tick();
        std::thread::yield_now();
    }
    assert!(leg4.take_from_peer(16).is_empty(), "forged packet must not be delivered");

    // Revocation: killing live authority fails both workers closed.
    live.store(false, Ordering::SeqCst);
    leg5.push_to_peer(packet(e3, e1, 7)).unwrap();
    for _ in 0..200 {
        let _ = a.poll(now_tick());
        let _ = b.poll(now_tick());
        let _ = ta.tick();
        let _ = tb.tick();
    }
    assert_eq!(ta.route_count(), 0);
    assert_eq!(tb.route_count(), 0);
    let _ = epoch;
}

fn _unused(_e: NamedInnerError, _k: &PKey<Private>, _t: MessageDigest) {}
