//! Real ATTACH-to-BUSINESS runtime integration, with test-only packet authority.
//!
//! The transport, signed ATTACH, bilateral FIN and PQ E2E are real. The scoped
//! test ACL does not claim production peer discovery or current reconciliation.

use super::*;
use crate::{
    tls::{PeerIdentity, PeerIdentityExtractor},
    v4_attach_session::{RuntimeAttachFixture, runtime_attached_pair},
    v4_business_authority::PacketAcl,
    v4_business_packet::Direction,
    v4_inner_named::real_tls_tests,
    v4_session_policy::LocalCoreTarget,
};
use boreas_crypto::{NodeRole, pq_wg::PqWgIdentity};
use boreas_proto::v4::open::StreamOpenFields;
use boreas_tun::VirtualTun;
use std::net::Ipv4Addr;

struct TestState {
    local: PeerIdentity,
    peer: PeerIdentity,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    acl: PacketAcl,
    live: bool,
}
struct TestAuthority {
    lease: crate::v4_authority_gate::AuthorityLease<TestState>,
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
            state.acl.allows(packet, src, dst).then(action)
        })?
    }
}

struct Closed;
impl TransportFence for Closed {
    fn with_live<R>(&self, _: impl FnOnce() -> R) -> Option<R> {
        None
    }
}

struct Live;
impl TransportFence for Live {
    fn with_live<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        Some(f())
    }
}

fn open(fixture: &RuntimeAttachFixture) -> StreamOpen {
    StreamOpen::new(StreamOpenFields {
        class: Lane::Business.code(),
        request_id: 0,
        auth_epoch: fixture.initial.auth_epoch(),
        target_core: LocalCoreTarget::from_verified(0x0301).unwrap().node_id(),
        capability: crate::v4_admission::CapabilitySet::BUSINESS.bits(),
        address_ref: fixture.attached.address.address_ref.as_bytes(),
        idempotency_key: [0; 16],
    })
}

fn setup(
    fixture: &RuntimeAttachFixture,
    live: bool,
) -> (
    BusinessCrypto,
    crate::v4_authority_gate::AuthorityGate<TestState>,
) {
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

    let gate = crate::v4_authority_gate::AuthorityGate::new(TestState {
        local,
        peer: expected,
        local_ip: Ipv4Addr::from(fixture.attached.permit.address()),
        peer_ip: Ipv4Addr::new(10, 20, 2, 6),
        acl: PacketAcl::new(vec![]).unwrap(),
        live,
    });
    (crypto, gate)
}

#[test]
fn attached_runtime_refuses_closed_authority_without_starting_a_business_worker() {
    let fixture = runtime_attached_pair();
    let (crypto, gate) = setup(&fixture, true);
    let request = open(&fixture);
    let (tun, _) = VirtualTun::try_pair(2, 2, 1400).unwrap();
    assert!(gate.lease(|_| true).is_none());
    assert!(gate.reopen_if(|_| true));
    let lease = gate.lease(|_| true).unwrap();
    let mut runtime = BusinessRuntime::new(
        fixture.edge,
        tun,
        TestAuthority { lease },
        Closed,
        Arc::new(crypto),
        Ipv4Addr::new(10, 20, 2, 6),
        1400,
    )
    .unwrap();
    assert_eq!(
        runtime.initiate(
            request,
            MonoTime::from_millis(1),
            Instant::now() + Duration::from_secs(5)
        ),
        Err(RuntimeError::Authorization)
    );
    assert!(runtime.pending.is_none() && runtime.stream.is_none());
}

#[test]
fn sealed_runtime_requires_trusted_utc_without_poisoning_on_missing_utc() {
    let fixture = runtime_attached_pair();
    let (crypto, gate) = setup(&fixture, true);
    let (tun, _) = VirtualTun::try_pair(2, 2, 1400).unwrap();
    assert!(gate.reopen_if(|_| true));
    let lease = gate.lease(|_| true).unwrap();
    let mut runtime = BusinessRuntime::new(
        fixture.edge,
        tun,
        TestAuthority { lease },
        Live,
        Arc::new(crypto),
        Ipv4Addr::new(10, 20, 2, 6),
        1400,
    )
    .unwrap();
    let now = MonoTime::from_millis(2);
    let deadline = Instant::now() + Duration::from_secs(5);

    // Old APIs have no trusted UTC. They refuse before polling and leave the
    // sealed session intact so the trusted owner can use the authorized path.
    assert_eq!(
        runtime.tick(now, deadline),
        Err(RuntimeError::Authorization)
    );
    assert_eq!(
        runtime.tick_with_events(now, deadline),
        Err(RuntimeError::Authorization)
    );
    assert!(!runtime.failed);
    assert!(
        runtime
            .session
            .as_ref()
            .is_some_and(BusinessSession::is_sealed)
    );

    // An untrusted out-of-window timestamp is also a pure refusal.
    assert_eq!(
        runtime.tick_authorized(now, 0, deadline),
        Err(RuntimeError::Authorization)
    );
    assert!(!runtime.failed);
    assert!(
        runtime
            .session
            .as_ref()
            .is_some_and(BusinessSession::is_sealed)
    );

    // The same live session accepts a trusted timestamp in every signed window.
    let result = runtime.tick_authorized(now, real_tls_tests::NOW_US, deadline);
    assert!(
        result.is_ok(),
        "trusted UTC should not be poisoned: {result:?}"
    );
    assert!(!runtime.failed);
}

#[test]
fn attached_runtime_rejects_incomplete_signed_peer_evidence_before_open() {
    let fixture = runtime_attached_pair();
    let (crypto, gate) = setup(&fixture, false);
    let (tun, _) = VirtualTun::try_pair(2, 2, 1400).unwrap();
    assert!(gate.reopen_if(|_| true));
    let lease = gate.lease(|_| true).unwrap();
    let authority = TestAuthority {
        lease: lease.clone(),
    };
    let result = BusinessRuntime::new(
        fixture.edge,
        tun,
        authority,
        lease,
        Arc::new(crypto),
        Ipv4Addr::new(10, 20, 2, 6),
        1400,
    );
    assert!(matches!(result, Err(RuntimeError::Authorization)));
}
