//! Outgoing and incoming workers used only by `node_runtime::business`.
//! Every worker owns its final redirected socket, has one cancellation source,
//! and ends before its guard/credits are released. No worker reads the TUN.
use super::{business_wire, Guard, Shared};
use crate::{
    AcceptedSession, Endpoint, Ingress, LinkClient, LinkServer, OuterTlsAcceptor,
    PeerIdentity, SessionPolicy, TunnelError,
    e2e::{self, E2eTlsBackend},
    node_runtime::{dispatch::ConfirmedPacketPair, relay::{self, RelayBinding}},
};
use boreas_crypto::NodeRole;
use boreas_proto::{SecurityMode, messages::{PathRole, Suite}};
use std::{net::TcpStream, sync::Arc, thread, time::{Duration, Instant}};

fn policy(local: PeerIdentity, peer: PeerIdentity, role: PathRole) -> SessionPolicy {
    SessionPolicy { local, expected_peer: peer, path_role: role, security_mode: SecurityMode::E2eRequired,
        suite: Suite::Pq768, mtu_cap: 1360, identity_registered: true, allow_pq1024: false,
        allow_hop_only: false, allowed_peer_roles: vec![peer.role] }
}
fn client(shared: &Shared, endpoint: &Endpoint, peer: PeerIdentity, cancel: Arc<crate::socket_cancellation::SocketCancellation>) -> Result<crate::EstablishedSession, TunnelError> {
    let inner = (shared.inner)()?;
    let mut client = endpoint.link_client(inner, &|| (shared.outer)().map_err(|_| TunnelError::Unsupported("outer connector")))?;
    let observer = cancel.clone();
    client = client.with_socket_observer(move |socket| observer.observe(socket));
    client.connect_until(endpoint.target(), policy(shared.local, peer, PathRole::Cdn), Instant::now()+Duration::from_secs(5))
}
fn worker_backend(shared: &Shared) -> Result<Box<dyn E2eTlsBackend>, TunnelError> { (shared.e2e)() }
/// Authenticate a listener with the existing ingress policy seam. A listener
/// does not trust a claimed business operation or destination; role is fixed
/// by this owner and the authenticated peer identity selected by `LiveIdentities`.
pub fn ingress(shared: Shared, guard: Arc<Guard>, cancel: Arc<crate::socket_cancellation::SocketCancellation>, tcp: TcpStream, server: Arc<LinkServer>, outer: Option<Arc<dyn OuterTlsAcceptor>>, local: PeerIdentity, receive_lane: bool) -> Result<(), TunnelError> {
    cancel.observe(&tcp)?;
    let ingress = outer.as_ref().map_or(Ingress::Direct, |acceptor| Ingress::CdnOrigin(acceptor.as_ref()));
    let admission = shared.admission.clone();
    let accepted = ingress.accept_with_policy(&server, tcp, Instant::now()+Duration::from_secs(5), &admission, |peer| {
        if peer.net_id != local.net_id || peer.node_id == local.node_id || !matches!(peer.role, NodeRole::Core|NodeRole::Edge) || shared.identities.capture(peer).is_none() { return Err(TunnelError::Poisoned); }
        Ok(policy(local, peer, PathRole::Cdn))
    })?;
    let peer = accepted.session.peer();
    guard.bind(&[local, peer], &shared)?;
    let socket = accepted.session.transport_socket()?;
    let backend = worker_backend(&shared)?;
    let mut session = accepted.session;
    // The listener is a destination endpoint. Its E2E handshake therefore
    // authenticates the remote source while binding the circuit destination
    // to this locally authenticated identity. Core relays never reach here.
    let circuit = e2e::accept_e2e_with_l3_profile_until(&mut session, &*backend, peer, e2e::E2eL3Profile::SINGLE_LANE, &socket, Instant::now()+HANDSHAKE)?;
    let pair = ConfirmedPacketPair::from_circuit(&circuit, usize::from(shared.mtu)).map_err(|_| TunnelError::Poisoned)?;
    if receive_lane && peer.role != NodeRole::Edge { return Err(TunnelError::Poisoned); }
    let owner_guard = guard.clone();
    let runtime_guard = guard.clone();
    let receive = receive_lane;
    shared.runtime.submit(move |registration| {
        let until = Instant::now()+HANDSHAKE;
        let current = runtime_guard.clone();
        let packets = match registration.confirmed(pair, move || current.current(), until) { Ok(packets) => packets, Err(_) => { runtime_guard.cancel(); return; } };
        if receive {
            // Receive-lane admission is represented by the authenticated
            // permit/guard; the packet owner still receives only confirmed
            // E2E packets. No caller-supplied attachment number is accepted.
            let _ = business_wire::Claim { circuit_id: circuit.circuit_id(), attachment: 0 }.encode();
        }
        let _ = crate::node_runtime::worker::run_circuit(circuit, &packets, &socket, registration.cancellation(), &shared.admission, usize::from(shared.mtu), || runtime_guard.current());
        runtime_guard.cancel();
    }, Instant::now()+HANDSHAKE).map_err(|_| TunnelError::Poisoned)?;
    while owner_guard.current() {
        thread::park_timeout(Duration::from_millis(10));
    }
    // RuntimeOwner now owns the confirmed circuit; this task remains a
    // lifetime witness until the runtime callback fences it.
    Ok(())
}

/// Establish an authenticated hop, open E2E to the exact signed permit peer,
/// publish confirmation to the sole TUN owner, then drive the existing packet
/// worker until withdrawal/cancel. The permit is immutable; failed epochs are
/// never retried from an old packet queue.
pub fn outgoing(shared: Shared, guard: Arc<Guard>, cancel: Arc<crate::socket_cancellation::SocketCancellation>, endpoint: Endpoint, peer: PeerIdentity, permit: super::RoutePermit, receive_lane: bool) -> Result<(), TunnelError> {
    if receive_lane && (shared.local.role != NodeRole::Edge || peer.role != NodeRole::Core) { return Err(TunnelError::Poisoned); }
    if !guard.current() || permit.destination().peer_identity() != peer { return Err(TunnelError::Poisoned); }

    let mut session = client(&shared, &endpoint, peer, cancel.clone())?;
    let socket = session.transport_socket()?;
    if !guard.current() { return Err(TunnelError::Poisoned); }
    let backend = worker_backend(&shared)?;
    let circuit = e2e::open_e2e_until(&mut session, &*backend, peer, permit.hops(), &socket, Instant::now()+Duration::from_secs(5))?;
    let pair = ConfirmedPacketPair::from_circuit(&circuit, usize::from(shared.mtu)).map_err(|_| TunnelError::Poisoned)?;
    let runtime_guard = guard.clone();
    shared.runtime.submit(move |registration| {
        let until = Instant::now()+Duration::from_secs(5);
        let current_guard = runtime_guard.clone();
        let packets = match registration.confirmed(pair, move || current_guard.current(), until) { Ok(packets)=>packets, Err(_)=>return };
        let _ = crate::node_runtime::worker::run_circuit(circuit, &packets, &socket, registration.cancellation(), &shared.admission, usize::from(shared.mtu), || runtime_guard.current());
    }, Instant::now()+Duration::from_secs(5)).map_err(|_| TunnelError::Poisoned)?;
    while guard.current() {
        thread::park_timeout(Duration::from_millis(10));
    }
    // The RuntimeOwner callback retains the final socket and packet queue;
    // this worker only witnesses its epoch and never cancels after submit.
    Ok(())
}

pub fn relay(shared: Shared, guard: Arc<Guard>, cancel: Arc<crate::socket_cancellation::SocketCancellation>, mut left: AcceptedSession, left_socket: TcpStream, mut right: AcceptedSession, right_socket: TcpStream, binding: RelayBinding, current: Arc<dyn Fn() -> bool + Send + Sync>) -> Result<(), TunnelError> {
    if !guard.current() { return Err(TunnelError::Poisoned); }
    relay::forward([&mut left.session, &mut right.session], [&left_socket, &right_socket], binding, &shared.admission, Instant::now()+Duration::from_secs(60), || current() && guard.current())?;
    cancel.cancel(); Ok(())
}
