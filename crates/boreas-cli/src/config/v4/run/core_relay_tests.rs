// Cross-Core relay runtime tests (Task B).
//
// Real dual-signed grants and a real verified directory built from a real
// NetworkRoot fixture (same construction as boreas-pki v4_core_relay tests);
// two distinct CoreRelayRuntime instances (Core1 <-> Core2) with distinct
// authenticated endpoints exchange packets E1<->E3. No fake Verified
// construction anywhere: every grant/directory goes through `verify`.

use boreas_pki::verify_network_policy;
use boreas_pki::root_authorization::NetworkRootPin;
use boreas_pki::v4_address_directory::{Directory, Range as DirRange, verify as verify_dir};
use boreas_pki::v4_core_relay::{
    CoreRelayGrant, DOMAIN, verify as verify_grant,
};
use boreas_proto::network_policy::NetworkPolicyCandidate;
use boreas_proto::objects::MldsaParameterSet;
use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::Signer,
};
use std::net::Ipv4Addr;

use crate::config::v4::core_relay_runtime::{
    CoreRelayRuntime, RelayDrop, is_relay_classes, is_revoke_classes, relay_open_permitted,
};

const NOW: u64 = 50;
const E1: Ipv4Addr = Ipv4Addr::new(10, 20, 1, 2);
const E3: Ipv4Addr = Ipv4Addr::new(10, 20, 2, 2);

fn sign(k: &PKey<Private>, msg: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(k).unwrap().sign_oneshot_to_vec(msg).unwrap()
}

struct Fixture {
    ed: PKey<Private>,
    pq: PKey<Private>,
    pin: NetworkRootPin,
    policy: boreas_pki::VerifiedNetworkContext,
    net: [u8; 16],
}

fn fixture() -> Fixture {
    let ed = PKey::generate_ed25519().unwrap();
    let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).unwrap();
    let net = [3; 16];
    let pin = NetworkRootPin::provisioned(
        net,
        ed.public_key_to_der().unwrap(),
        MldsaParameterSet::Mldsa65,
        pq.public_key_to_der().unwrap(),
    )
    .unwrap();
    let candidate = NetworkPolicyCandidate {
        net_id: net,
        root_key_fingerprint: pin.fingerprint().unwrap(),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: 1,
        issued_at: 10,
        expires: 1000,
    };
    let policy_raw = candidate.encode_tbs().unwrap();
    let m = NetworkPolicyCandidate::signature_input(&policy_raw).unwrap();
    let policy = verify_network_policy(&policy_raw, &sign(&ed, &m), &sign(&pq, &m), &pin, net, 15)
        .unwrap()
        .require_default_runtime()
        .unwrap();
    Fixture { ed, pq, pin, policy, net }
}

fn grant_body(policy_digest: [u8; 32], local: u8, peer: u8, lgen: u64, pgen: u64, lspki: u8, pspki: u8) -> CoreRelayGrant {
    let first = |c: u8| u32::from_be_bytes([10, 20, c, 1]);
    let last = |c: u8| u32::from_be_bytes([10, 20, c, 4]);
    CoreRelayGrant {
        net: [3; 16],
        policy_digest,
        local_core: local,
        peer_core: peer,
        local_generation: lgen,
        peer_generation: pgen,
        local_spki: [lspki; 32],
        peer_spki: [pspki; 32],
        auth_epoch: 1,
        policy_epoch: 1,
        local_allocator_epoch: 1,
        peer_allocator_epoch: 1,
        local_first: first(local),
        local_last: last(local),
        peer_first: first(peer),
        peer_last: last(peer),
        sequence: 7,
        not_before: 10,
        expires: 100,
    }
}

fn signed_grant(f: &Fixture, g: &CoreRelayGrant) -> boreas_pki::v4_core_relay::VerifiedCoreRelayGrant {
    let raw = g.encode().unwrap();
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(&raw);
    verify_grant(&raw, &sign(&f.ed, &msg), &sign(&f.pq, &msg), &f.pin, &f.policy, NOW).unwrap()
}

fn directory(f: &Fixture) -> boreas_pki::v4_address_directory::VerifiedDirectory {
    let d = Directory {
        net: f.net,
        policy_digest: f.policy.policy_digest(),
        sequence: 1,
        not_before: 10,
        expires: 1000,
        ranges: vec![
            DirRange { core: 1, allocator_epoch: 1, first: u32::from_be_bytes([10, 20, 1, 1]), last: u32::from_be_bytes([10, 20, 1, 4]) },
            DirRange { core: 2, allocator_epoch: 1, first: u32::from_be_bytes([10, 20, 2, 1]), last: u32::from_be_bytes([10, 20, 2, 4]) },
        ],
        static_reservations: vec![],
    };
    let raw = d.encode().unwrap();
    let hash = openssl::sha::sha256(&raw);
    let mut msg = boreas_pki::v4_address_directory::DOMAIN.to_vec();
    msg.extend_from_slice(&raw);
    verify_dir(&raw, &sign(&f.ed, &msg), &sign(&f.pq, &msg), &f.pin, &f.policy, 1, hash, NOW).unwrap()
}

fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, seq: u32) -> Vec<u8> {
    // 20B IP + 8B UDP + 4B payload(seq). UDP len=12, seq at 28..32.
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
    for word in b[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*word));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    b[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    b
}
fn pair(f: &Fixture) -> (CoreRelayRuntime, CoreRelayRuntime) {
    let dir = directory(f);
    let g12 = signed_grant(f, &grant_body(f.policy.policy_digest(), 1, 2, 3, 4, 0x11, 0x22));
    let g21 = signed_grant(f, &grant_body(f.policy.policy_digest(), 2, 1, 4, 3, 0x22, 0x11));
    let mut c1 = CoreRelayRuntime::new(1, 3, [0x11; 32]);
    c1.apply_directory(dir.clone());
    assert_eq!(c1.install_grants(vec![g12]), 1);
    c1.set_peer_alive(2, true);
    let mut c2 = CoreRelayRuntime::new(2, 4, [0x22; 32]);
    c2.apply_directory(dir);
    assert_eq!(c2.install_grants(vec![g21]), 1);
    c2.set_peer_alive(1, true);
    (c1, c2)
}

#[test]
fn distinct_cores_relay_e1_to_e3_and_back_with_real_grants() {
    let f = fixture();
    let (mut c1, mut c2) = pair(&f);
    // E1 -> E3 (Core1 outbound, Core2 inbound). The inbound grant for
    // Core2 (peer Core1) permits exactly src in Core1 range -> dst in
    // Core2 range, so the wire packet as sent by Core1 IS the valid
    // inbound packet at Core2.
    assert!(c1.enqueue_outbound(udp_packet(E1, E3, 1), NOW).is_ok());
    let wire = c1.take_outbound(2, 16);
    assert_eq!(wire.len(), 1);
    assert!(c2.accept_inbound(1, true, wire[0].clone(), NOW).is_ok(), "E1->E3 at C3 inbound must succeed");
    assert_eq!(c2.poll_inbound_for(1, E3).len(), 1);
    // E3 -> E1 (reverse): use the actual wire bytes from Core2 outbound.
    assert!(c2.enqueue_outbound(udp_packet(E3, E1, 2), NOW).is_ok());
    let wire2 = c2.take_outbound(1, 16);
    assert_eq!(wire2.len(), 1);
    assert!(c1.accept_inbound(2, true, wire2[0].clone(), NOW).is_ok());
    let got = c1.poll_inbound_for(2, E1);
    assert_eq!(got.len(), 1);
    assert_eq!(&got[0][28..32], &2u32.to_be_bytes());
    // stream-open gate: only the exact verified peer facts pass
    assert!(relay_open_permitted(&c1, 2, 4, [0x22; 32], NOW));
    assert!(!relay_open_permitted(&c1, 2, 4, [0x99; 32], NOW));
    assert!(!relay_open_permitted(&c1, 2, 99, [0x22; 32], NOW));
}

#[test]
fn forged_source_wrong_dst_no_grant_expired_and_dead_peer_fail_closed() {
    let f = fixture();
    let (mut c1, mut c2) = pair(&f);
    // forged source: src outside signed local range
    assert_eq!(c1.enqueue_outbound(udp_packet(Ipv4Addr::new(10, 20, 9, 9), E3, 3), NOW), Err(RelayDrop::OutOfSignedRange));
    // wrong destination: dst in local range (not peer range)
    assert_eq!(c1.enqueue_outbound(udp_packet(E1, Ipv4Addr::new(10,20,1,3), 3), NOW), Err(RelayDrop::UnsupportedMultiHop));
    // inbound forged source (outside signed peer range)
    assert_eq!(c2.accept_inbound(1, true, udp_packet(Ipv4Addr::new(10,20,9,9), E3, 3), NOW), Err(RelayDrop::OutOfSignedRange));
    // inbound forged destination: dst owned by the peer, not local
    assert_eq!(c2.accept_inbound(1, true, udp_packet(E1, Ipv4Addr::new(10, 20, 1, 3), 3), NOW), Err(RelayDrop::OutOfSignedRange));
    // inbound claiming a peer core with no grant (wrong owner)
    assert_eq!(c2.accept_inbound(3, true, udp_packet(E1, E3, 3), NOW), Err(RelayDrop::NoGrant));
    // inbound with unproven peer identity
    assert_eq!(c2.accept_inbound(1, false, udp_packet(E1, E3, 3), NOW), Err(RelayDrop::DeadPeer));
    // expired grant window (now >= expires, and per-packet)
    assert_eq!(c1.enqueue_outbound(udp_packet(E1, E3, 3), 100), Err(RelayDrop::Expired));
    c1.expire_grants(100);
    assert!(!c1.has_grant(2));
    // Removed grants leave no authenticated peer for directory lookup.
    assert_eq!(c1.enqueue_outbound(udp_packet(E1, E3, 3), NOW), Err(RelayDrop::UnsupportedMultiHop));
    // dead peer: queue discarded, new work refused
    let (mut c1, _) = pair(&f);
    assert!(c1.enqueue_outbound(udp_packet(E1, E3, 4), NOW).is_ok());
    c1.set_peer_alive(2, false);
    assert_eq!(c1.queued_outbound(2), 0);
    assert_eq!(c1.enqueue_outbound(udp_packet(E1, E3, 4), NOW), Err(RelayDrop::DeadPeer));
    // no grant at all (baseline core): everything drops
    let mut bare = CoreRelayRuntime::new(1, 3, [0x11; 32]);
    let _ = &mut bare;
    assert_eq!(bare.plan_outbound(E1, E3, NOW), Err(RelayDrop::UnsupportedMultiHop));
}

#[test]
fn relay_and_revoke_classes_are_distinct() {
    assert!(is_relay_classes(1 << 5));
    assert!(!is_relay_classes((1 << 5) | (1 << 7)));
    assert!(is_revoke_classes(1 << 7));
    assert!(!is_revoke_classes(1 << 5));
}
