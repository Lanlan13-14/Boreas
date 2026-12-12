//! Real ATTACH-to-BUSINESS runtime integration, with test-only packet authority.
//!
//! The transport, signed ATTACH, bilateral FIN and PQ E2E are real. The scoped
//! test ACL does not claim production peer discovery or current reconciliation.

use super::*;
use crate::{
    next_attach_session::tests::{RuntimeAttachFixture, runtime_attached_pair},
    next_business_authority::{AclRule, PacketAcl, TransportProtocol},
    next_session_policy::LocalCoreTarget,    tls::{PeerIdentity, PeerIdentityExtractor},
};
use boreas_crypto::{NodeRole, pq_wg::PqWgIdentity};
use boreas_proto::next::open::StreamOpenFields;
use boreas_tun::{VirtualTun, inspect_packet};
use std::{
    net::{IpAddr, Ipv4Addr},
};

struct TestState {
    local: PeerIdentity,
    peer: PeerIdentity,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    acl: PacketAcl,
    live: bool,
}
struct TestAuthority {
    lease: crate::next_authority_gate::AuthorityLease<TestState>,
}
impl PacketAuthority for TestAuthority {
    fn current(&self, local: PeerIdentity, peer: PeerIdentity) -> bool {
        self.lease
            .with_state(|state| state.live && state.local == local && state.peer == peer)
            .unwrap_or(false)
    }
    fn authorize(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        packet: &[u8],
    ) -> bool {
        self.with_authorized(local, peer, direction, packet, || ())
            .is_some()
    }
    fn with_authorized<R>(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        packet: &[u8],
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        self.lease.with_state(|state| {
            if !state.live || state.local != local || state.peer != peer {
                return None;
            }
            let (src, dst) = match direction {
                Direction::ToPeer => (state.local_ip, state.peer_ip),
                Direction::FromPeer => (state.peer_ip, state.local_ip),
            };
            let info = inspect_packet(packet).ok()?;
            let ports = packet.get(info.header_len..)?.get(..4)?;
            let rule = AclRule {
                source: src,
                destination: dst,
                protocol: TransportProtocol::Udp,
                source_port: u16::from_be_bytes([ports[0], ports[1]]),
                destination_port: u16::from_be_bytes([ports[2], ports[3]]),
            };
            (info.source == IpAddr::V4(src)
                && info.destination == IpAddr::V4(dst)
                && state.acl.contains(&rule))
                .then(action)
        })?
    }
}

struct Closed;
impl TransportFence for Closed {
    fn with_live<R>(&self, _: impl FnOnce() -> R) -> Option<R> {
        None
    }
}

fn open(fixture: &RuntimeAttachFixture) -> StreamOpen {
    StreamOpen::new(StreamOpenFields {
        class: Lane::Business.code(),
        request_id: 0,
        auth_epoch: fixture.initial.auth_epoch(),
        target_core: LocalCoreTarget::from_verified(0x0301)
            .unwrap()
            .node_id(),
        capability: crate::next_admission::CapabilitySet::BUSINESS.bits(),
        address_ref: fixture.attached.address.address_ref.as_bytes(),
        idempotency_key: [0; 16],
    })
}

#[test]
fn attached_runtime_refuses_closed_authority_without_starting_a_business_worker() {
    let fixture = runtime_attached_pair();
    let (edge_key, _, policy) = fixture.material.e2e_keys();
    let identity = PqWgIdentity::from_private_key_pem(edge_key).unwrap();
    let local = PeerIdentity::policy_bound(
        fixture.initial.net_id(),
        fixture.initial.device_id(),
        fixture.initial.identity_generation(),
        NodeRole::Edge,
        policy,
    )
    .unwrap();
    // The Core's E2E key is not treated as an Edge access/address permit.
    let expected = PeerIdentity::policy_bound(
        local.net_id,
        local.node_id + 1,
        local.identity_generation,
        NodeRole::Edge,
        policy,
    )
    .unwrap();
    struct One(Vec<(Vec<u8>, PeerIdentity)>);
    impl PeerIdentityExtractor for One {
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
    let crypto = BusinessCrypto::new(
        identity.clone(),
        local,
        expected,
        Arc::new(One(vec![(identity.public_spki().to_vec(), local)])),
    )
    .unwrap();
    let (tun, _) = VirtualTun::try_pair(2, 2, 1400).unwrap();
    let gate = crate::next_authority_gate::AuthorityGate::new(TestState {
        local,
        peer: expected,
        local_ip: Ipv4Addr::from(fixture.attached.permit.address()),
        peer_ip: Ipv4Addr::new(10, 20, 2, 6),
        acl: PacketAcl::new(vec![]).unwrap(),
        live: false,
    });
    assert!(gate.lease(|_| true).is_none());
    assert!(gate.reopen_if(|_| true));
    let lease = gate.lease(|_| true).unwrap();
    let result = BusinessRuntime::new(
        fixture.edge,
        tun,
        TestAuthority {
            lease: lease.clone(),
        },
        Closed,
        crypto,
        Ipv4Addr::new(10, 20, 2, 6),
        1400,
    );
    assert!(matches!(result, Err(RuntimeError::Authorization)));
}

#[test]
fn attached_runtime_rejects_incomplete_signed_peer_evidence_before_open() {
    let fixture = runtime_attached_pair();
    let (edge_key, _, policy) = fixture.material.e2e_keys();
    let identity = PqWgIdentity::from_private_key_pem(edge_key).unwrap();
    let local = PeerIdentity::policy_bound(
        fixture.initial.net_id(),
        fixture.initial.device_id(),
        fixture.initial.identity_generation(),
        NodeRole::Edge,
        policy,
    )
    .unwrap();
    let expected = PeerIdentity::policy_bound(
        local.net_id,
        local.node_id + 1,
        local.identity_generation,
        NodeRole::Edge,
        policy,
    )
    .unwrap();
    struct One(Vec<(Vec<u8>, PeerIdentity)>);
    impl PeerIdentityExtractor for One {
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
    let crypto = BusinessCrypto::new(
        identity.clone(),
        local,
        expected,
        Arc::new(One(vec![(identity.public_spki().to_vec(), local)])),
    )
    .unwrap();
    let (tun, _) = VirtualTun::try_pair(2, 2, 1400).unwrap();
    // The gate is live as a synchronization mechanism, but no signed peer
    // attachment/permit has been established. The test state therefore denies
    // the expected identity instead of manufacturing a StaticEndpoint.
    let gate = crate::next_authority_gate::AuthorityGate::new(TestState {
        local,
        peer: expected,
        local_ip: Ipv4Addr::from(fixture.attached.permit.address()),
        peer_ip: Ipv4Addr::new(10, 20, 2, 6),
        acl: PacketAcl::new(vec![]).unwrap(),
        live: false,
    });
    assert!(gate.reopen_if(|_| true));
    let lease = gate.lease(|_| true).unwrap();
    let authority = TestAuthority { lease: lease.clone() };
    let mut runtime = BusinessRuntime::new(
        fixture.edge,
        tun,
        authority,
        lease,
        crypto,
        Ipv4Addr::new(10, 20, 2, 6),
        1400,
    )
    .unwrap();
    assert_eq!(
        runtime.initiate(
            open(&fixture),
            MonoTime::from_millis(1),
            Instant::now() + Duration::from_secs(5),
        ),
        Err(RuntimeError::Authorization)
    );
    runtime.shutdown();
}

