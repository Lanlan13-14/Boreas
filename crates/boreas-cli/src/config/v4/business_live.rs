//! Live post-handoff BUSINESS packet forwarding and ADDRESS lifecycle pump
//! for `run.rs` (v4 Edge <-> Core overlay sessions).

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#![allow(clippy::too_many_arguments)]

use boreas_tunnel::v4_business_session::Readiness;
use std::collections::{HashMap, VecDeque};

use std::cell::RefCell;

use std::net::Ipv4Addr;
use std::rc::Rc;
use std::os::fd::AsRawFd as _;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use boreas_proto::v4::address::Message as AddrMsg;
use boreas_tunnel::PeerIdentity;
use boreas_tunnel::v4_admission::{CapabilitySet, MonoTime};
use boreas_tunnel::v4_address_client::Phase as ClientPhase;
use boreas_pki::v4_address_directory::VerifiedDirectory;
use super::address_owner::ClientOwner;
use boreas_tunnel::v4_address_stream::AddressStream;
use boreas_tunnel::v4_business_authority::PacketAcl;
use boreas_tunnel::v4_business_crypto::BusinessCrypto;
use boreas_tunnel::v4_business_packet::{Direction, PacketAuthority};
use boreas_tunnel::v4_business_runtime::{BusinessRuntime, TransportFence};
use boreas_tunnel::v4_business_session::{BusinessSession, SessionEvent};
use boreas_tunnel::v4_credit::Lane;
use boreas_tunnel::v4_stream::StreamId;
use boreas_tun::{Error as TunError, PacketIo, inspect_packet};


/// Live freshness / synchronization gate consulted on every packet.
pub trait BusinessFreshnessGate: Send + Sync {
    fn is_current(&self) -> bool;
}

/// Atomic state read by packet authorization; owner locks are only touched by
/// the outer session loop, never while the packet I/O mutex is held.
struct LiveBusinessFreshnessGate {
    halt: Arc<AtomicBool>,
    owner_ok: Arc<AtomicBool>,
    poisoned: Arc<AtomicBool>,
}
impl BusinessFreshnessGate for LiveBusinessFreshnessGate {
    fn is_current(&self) -> bool {
        !self.halt.load(Ordering::SeqCst)
            && !self.poisoned.load(Ordering::Acquire)
            && self.owner_ok.load(Ordering::Acquire)
    }
}

/// Shared production decision used by the Core owner probe and disk-backed tests.
pub(crate) fn advance_committed_expiry(cell: &AtomicU64, expiry_us: u64, trusted_until_us: u64, now_us: u64) {
    if expiry_us > now_us {
        let candidate = expiry_us.min(trusted_until_us);
        cell.fetch_max(candidate, Ordering::AcqRel);
    }
}

pub(crate) fn core_revocation_current(
    index: &boreas_pki::v4_revoke_fence::FenceIndex,
    log: &boreas_pki::v4_revocation_log::RevocationLog,
    principal: &boreas_pki::v4_revoke_fence::Principal,
    session_id: [u8; 16],
    access_epoch: u64,
) -> bool {
    !log.local_gap_or_conflict() && index.check(principal, session_id, access_epoch, &[]).is_ok()
}

/// Session-specific revocation controls supplied independently of the spec.
pub struct LiveAuthorityOptions {
    pub halt: Arc<AtomicBool>,
    pub registration: Option<Box<dyn Send>>,
}

#[derive(Clone)]
struct BusinessRevokeEntry { device_id: u16, generation: u64, session_id: [u8; 16], halt: Arc<AtomicBool> }
static BUSINESS_REVOKE_REGISTRY: std::sync::OnceLock<Mutex<std::collections::BTreeMap<[u8; 16], BusinessRevokeEntry>>> = std::sync::OnceLock::new();
fn revoke_registry() -> &'static Mutex<std::collections::BTreeMap<[u8; 16], BusinessRevokeEntry>> {
    BUSINESS_REVOKE_REGISTRY.get_or_init(|| Mutex::new(std::collections::BTreeMap::new()))
}

pub struct BusinessRevokeRegistration { session_id: [u8; 16], halt: Arc<AtomicBool> }
impl Drop for BusinessRevokeRegistration {
    fn drop(&mut self) {
        if let Ok(mut entries) = revoke_registry().lock()
            && entries.get(&self.session_id).is_some_and(|e| Arc::ptr_eq(&e.halt, &self.halt))
        { entries.remove(&self.session_id); }
    }
}
pub fn register_business_revoke(device_id: u16, generation: u64, session_id: [u8; 16]) -> (Arc<AtomicBool>, BusinessRevokeRegistration) {
    let halt = Arc::new(AtomicBool::new(false));
    if let Ok(mut entries) = revoke_registry().lock() { entries.insert(session_id, BusinessRevokeEntry { device_id, generation, session_id, halt: halt.clone() }); }
    (halt.clone(), BusinessRevokeRegistration { session_id, halt })
}
fn business_impact_matches(impact: &boreas_pki::v4_revoke_fence::Impact, entry: &BusinessRevokeEntry) -> bool {
    let principal_match = match impact.principal.as_ref() {
        Some(boreas_pki::v4_revoke_fence::Principal::Device { id, generation }) => *id == entry.device_id && *generation == entry.generation,
        // The current registry has no group-membership proof. Stop all local
        // BUSINESS sessions rather than acknowledging a possibly matching group.
        Some(boreas_pki::v4_revoke_fence::Principal::Group { .. }) => true,
        None => false,
    };
    principal_match || impact.session == Some(entry.session_id)
}
pub fn halt_business_impact(impact: &boreas_pki::v4_revoke_fence::Impact) -> Result<(), ()> {
    let entries = revoke_registry().lock().map_err(|_| ())?;
    for entry in entries.values() {
        if business_impact_matches(impact, entry) { entry.halt.store(true, Ordering::SeqCst); }
    }
    Ok(())
}

/// Current per-session packet facts. `local_ip` is always the local endpoint's
/// source IP on `ToPeer`; `remote_ip` is always the remote endpoint's IP.
pub struct SessionPacketFacts {
    pub local_ip: Ipv4Addr,
    pub remote_ip: Ipv4Addr,
    pub peer: PeerIdentity,
    pub local_peer: PeerIdentity,
    pub acl: PacketAcl,
    /// `None`: exactly `local_ip <-> remote_ip`. `Some`: overlay members.
    pub relay: Option<RelayScope>,
}

/// Build the operator ACL for one sealed Edge <-> Core session.
///
/// Each configured port `P` is a *service* port on its protocol: a client may
/// reach `P` from any non-zero ephemeral source port, and only replies to
/// requests this ACL already admitted come back (see
/// [`PacketAcl::with_service_ports`]). Packets to any other destination port —
/// including a spoofed `sport = P, dport = 9999` — stay denied, as do packets
/// that are not between exactly this session's two addresses, wrong-protocol
/// packets and IP fragments.
///
/// No configured port means the prefix-authorized policy: every non-fragmented
/// IPv4 packet between addresses the session authority verified is admitted.
#[cfg(test)]
pub fn build_acl(
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    udp_ports: &[u16],
    tcp_ports: &[u16],
) -> Result<PacketAcl, String> {
    build_session_acl(local_ip, remote_ip, udp_ports, tcp_ports, false)
}

/// [`build_acl`] for a session that carries several overlay members
/// (`relay`): the service and reply rules stay identical, and the exact
/// address pair is enforced per packet by [`RelayScope`] instead.
pub fn build_session_acl(
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    udp_ports: &[u16],
    tcp_ports: &[u16],
    relay: bool,
) -> Result<PacketAcl, String> {
    if udp_ports.contains(&0) || tcp_ports.contains(&0) {
        return Err("business ACL port must be non-zero".into());
    }
    if udp_ports.is_empty() && tcp_ports.is_empty() {
        return Ok(PacketAcl::permit_addressed());
    }
    let acl = if relay {
        PacketAcl::with_service_ports_any_endpoint(udp_ports, tcp_ports)
    } else {
        PacketAcl::with_service_ports(local_ip, remote_ip, udp_ports, tcp_ports)
    };
    acl.ok_or_else(|| "business ACL exceeds rule budget".into())
}

/// The signed network policy's overlay prefix.
pub fn overlay_from_policy(policy: &boreas_pki::VerifiedNetworkContext) -> Option<OverlayPrefix> {
    OverlayPrefix::new(Ipv4Addr::from(policy.overlay_base()), boreas_pki::OverlayPrefix::PREFIX_LEN)
}

/// Production `PacketAuthority` for sealed Edge <-> Core channels. Holds the
/// shared `lock` across gate checks, facts checks and the I/O action.
pub struct LivePacketAuthority {
    gate: Arc<dyn BusinessFreshnessGate>,
    lock: Arc<Mutex<()>>,
    provider: Box<dyn Fn() -> Option<SessionPacketFacts> + Send + Sync>,
}

impl LivePacketAuthority {
    pub fn new(
        gate: Arc<dyn BusinessFreshnessGate>,
        lock: Arc<Mutex<()>>,
        provider: impl Fn() -> Option<SessionPacketFacts> + Send + Sync + 'static,
    ) -> Self {
        Self {
            gate,
            lock,
            provider: Box::new(provider),
        }
    }

    /// One provider snapshot for the identity binding and the packet
    /// decision, so a single check cannot observe two different fact sets.
    fn decide(&self, local: PeerIdentity, peer: PeerIdentity, packet: &[u8], to_peer: bool) -> bool {
        if !self.gate.is_current() {
            return false;
        }
        let Some(facts) = (self.provider)() else {
            return false;
        };
        if facts.local_peer != local || facts.peer != peer {
            return false;
        }
        evaluate_packet(&facts, packet, to_peer)
    }
}

/// Address and ACL decision for one packet against one fact snapshot.
///
/// The local endpoint always owns exactly `local_ip`: a packet leaving it must
/// carry that source, and a packet delivered to it must carry that
/// destination. The remote side is `remote_ip`, or — only when the signed
/// overlay prefix was installed in `relay` — another overlay member whose own
/// ownership the relaying Core verified before queueing (see
/// [`RelayScope`]).
pub(crate) fn evaluate_packet(facts: &SessionPacketFacts, packet: &[u8], to_peer: bool) -> bool {
    let Ok(info) = inspect_packet(packet) else {
        return false;
    };
    if info.fragment.is_some() {
        return false;
    }
    let (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) = (info.source, info.destination) else {
        return false;
    };
    let address_ok = addresses_allowed(facts.relay, facts.local_ip, facts.remote_ip, src, dst, to_peer);
    address_ok && facts.acl.allows(packet, src, dst)
}

/// The address half of [`evaluate_packet`].
fn addresses_allowed(
    relay: Option<RelayScope>,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    to_peer: bool,
) -> bool {
    match relay {
        None => {
            let (want_src, want_dst) = if to_peer {
                (local_ip, remote_ip)
            } else {
                (remote_ip, local_ip)
            };
            src == want_src && dst == want_dst
        }
        Some(RelayScope::EdgeMember { overlay }) => {
            // An Edge owns only its own address; any other endpoint must be a
            // member of the signed overlay, never the Edge itself.
            if to_peer {
                src == local_ip && dst != local_ip && (dst == remote_ip || overlay.contains(dst))
            } else {
                dst == local_ip && src != local_ip && (src == remote_ip || overlay.contains(src))
            }
        }
        Some(RelayScope::CoreRelay { overlay }) => {
            // Core side of one Edge session: everything to/from the wire is
            // bound to that Edge's own address; the other end is the Core VIP
            // or another overlay member that the router already verified.
            if to_peer {
                dst == remote_ip && src != remote_ip && (src == local_ip || overlay.contains(src))
            } else {
                src == remote_ip && dst != remote_ip && (dst == local_ip || overlay.contains(dst))
            }
        }
    }
}

/// IPv4 prefix taken from the signed network policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverlayPrefix {
    network: u32,
    mask: u32,
}

impl OverlayPrefix {
    pub fn new(base: Ipv4Addr, len: u8) -> Option<Self> {
        if !(8..=30).contains(&len) {
            return None;
        }
        let mask = u32::MAX << (32 - u32::from(len));
        let network = u32::from(base);
        (network & !mask == 0).then_some(Self { network, mask })
    }
    /// Usable member addresses only: never the network or broadcast address.
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let raw = u32::from(address);
        raw & self.mask == self.network && raw != self.network && raw | self.mask != u32::MAX
    }
}

/// Explicit multi-member addressing for one session. `None` in
/// [`SessionPacketFacts::relay`] keeps the exact two-address rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayScope {
    /// Edge session: may exchange packets with any overlay member via Core.
    EdgeMember { overlay: OverlayPrefix },
    /// Core side of an Edge session relaying for other overlay members.
    CoreRelay { overlay: OverlayPrefix },
}

impl PacketAuthority for LivePacketAuthority {
    fn current(&self, local: PeerIdentity, peer: PeerIdentity) -> bool {
        let Ok(_guard) = self.lock.lock() else {
            return false;
        };
        if !self.gate.is_current() {
            return false;
        }
        (self.provider)().is_some_and(|facts| facts.local_peer == local && facts.peer == peer)
    }

    fn authorize(&self, local: PeerIdentity, peer: PeerIdentity, direction: Direction, packet: &[u8]) -> bool {
        let Ok(_guard) = self.lock.lock() else {
            return false;
        };
        self.decide(local, peer, packet, direction == Direction::ToPeer)
    }

    fn with_authorized<R>(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        packet: &[u8],
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        let _guard = self.lock.lock().ok()?;
        if !self.decide(local, peer, packet, direction == Direction::ToPeer) {
            return None;
        }
        Some(action())
    }

    fn with_current<R>(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        let _guard = self.lock.lock().ok()?;
        if !self.gate.is_current() {
            return None;
        }
        if !(self.provider)().is_some_and(|facts| facts.local_peer == local && facts.peer == peer) {
            return None;
        }
        Some(action())
    }
}

pub struct LiveFence {
    gate: Arc<dyn BusinessFreshnessGate>,
    lock: Arc<Mutex<()>>,
}

impl LiveFence {
    pub fn new(gate: Arc<dyn BusinessFreshnessGate>) -> Self {
        Self { gate, lock: Arc::new(Mutex::new(())) }
    }
}

impl TransportFence for LiveFence {
    fn with_live<R>(&self, action: impl FnOnce() -> R) -> Option<R> {
        let _guard = self.lock.lock().ok()?;
        if self.gate.is_current() {
            Some(action())
        } else {
            None
        }
    }
}

/// Bound on each direction of one routed session's queues.
const SESSION_QUEUE_CAP: usize = 16_384;
/// Packets moved from the physical device per router turn.
const ROUTER_HOST_BATCH: usize = 256;
/// Packets moved out of one session's inbound queue per router turn.
const ROUTER_SESSION_BATCH: usize = 1024;

/// Wakes one thread out of its readiness wait, at most one write per sleep.
pub struct Wake {
    pending: AtomicBool,
    sleeping: AtomicBool,
    tx: std::os::unix::net::UnixStream,
}

/// The waiting side of a [`Wake`]; owned by exactly one thread.
pub struct WakeReceiver {
    wake: Arc<Wake>,
    rx: std::os::unix::net::UnixStream,
}

impl Wake {
    pub fn pair() -> std::io::Result<(Arc<Self>, WakeReceiver)> {
        let (tx, rx) = std::os::unix::net::UnixStream::pair()?;
        tx.set_nonblocking(true)?;
        rx.set_nonblocking(true)?;
        let wake = Arc::new(Self { pending: AtomicBool::new(false), sleeping: AtomicBool::new(false), tx });
        Ok((wake.clone(), WakeReceiver { wake, rx }))
    }

    /// Call after publishing work. Cheap while the owner is busy: only a
    /// sleeping owner costs a system call.
    pub fn notify(&self) {
        self.pending.store(true, Ordering::SeqCst);
        if self.sleeping.swap(false, Ordering::SeqCst) {
            // A full pipe already holds an unread wake-up.
            let _ = std::io::Write::write(&mut &self.tx, &[1]);
        }
    }
}

impl WakeReceiver {
    pub fn fd(&self) -> i32 {
        self.rx.as_raw_fd()
    }

    /// Announce a blocking wait. `false`: work arrived meanwhile, do not
    /// block. Work published after this call always makes `fd` readable.
    pub fn may_sleep(&self) -> bool {
        self.wake.sleeping.store(true, Ordering::SeqCst);
        if self.wake.pending.swap(false, Ordering::SeqCst) {
            self.wake.sleeping.store(false, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// End a wait, before looking for work again.
    pub fn awake(&self) {
        self.wake.sleeping.store(false, Ordering::SeqCst);
        self.wake.pending.store(false, Ordering::SeqCst);
        let mut bytes = [0u8; 64];
        while matches!(std::io::Read::read(&mut &self.rx, &mut bytes), Ok(n) if n > 0) {}
    }
}

/// Packets waiting to be sealed for one Edge, filled by any router thread and
/// drained by the one that owns the session.
pub struct PeerQueue {
    owner: Ipv4Addr,
    packets: Mutex<VecDeque<Vec<u8>>>,
    wake: Arc<Wake>,
}

/// Which live session owns which overlay address, shared by all routers.
///
/// The table selects a queue and authorizes nothing: the session behind it
/// re-verifies every packet. An address has at most one live owner.
#[derive(Default)]
pub struct RouteTable {
    peers: RwLock<HashMap<Ipv4Addr, Arc<PeerQueue>>>,
}

impl RouteTable {
    fn bind(&self, owner: Ipv4Addr, wake: Arc<Wake>) -> Option<Arc<PeerQueue>> {
        let mut peers = self.peers.write().ok()?;
        if peers.contains_key(&owner) {
            return None;
        }
        let queue = Arc::new(PeerQueue { owner, packets: Mutex::new(VecDeque::new()), wake });
        peers.insert(owner, queue.clone());
        Some(queue)
    }

    fn unbind(&self, queue: &Arc<PeerQueue>) {
        if let Ok(mut peers) = self.peers.write()
            && peers.get(&queue.owner).is_some_and(|bound| Arc::ptr_eq(bound, queue))
        {
            peers.remove(&queue.owner);
        }
        if let Ok(mut packets) = queue.packets.lock() {
            packets.clear();
        }
    }

    /// Queue one packet for the exact owner of `destination`; `false` drops it.
    fn send(&self, destination: Ipv4Addr, packet: Vec<u8>, sender: &Arc<Wake>) -> bool {
        let Ok(peers) = self.peers.read() else {
            return false;
        };
        let Some(queue) = peers.get(&destination) else {
            return false;
        };
        {
            let Ok(mut packets) = queue.packets.lock() else {
                return false;
            };
            if packets.len() >= SESSION_QUEUE_CAP {
                return false;
            }
            packets.push_back(packet);
        }
        if !Arc::ptr_eq(&queue.wake, sender) {
            queue.wake.notify();
        }
        true
    }
}

impl RouteTable {
    /// Batch variant of `send`: locks queue once for the whole batch; returns how many were enqueued.
    fn send_batch(&self, destination: Ipv4Addr, pkts: Vec<Vec<u8>>, sender: &Arc<Wake>) -> usize {
        if pkts.is_empty() { return 0; }
        let mut accepted = 0usize;
        if let Ok(peers) = self.peers.read()
            && let Some(queue) = peers.get(&destination)
        {
            if let Ok(mut packets) = queue.packets.lock() {
                for p in pkts {
                    if packets.len() >= SESSION_QUEUE_CAP { break; }
                    packets.push_back(p);
                    accepted += 1;
                }
            }
            if accepted > 0 && !Arc::ptr_eq(&queue.wake, sender) {
                queue.wake.notify();
            }
        }
        accepted
    }
}

/// One Edge session's two directions inside the router of its own thread.
///
/// `peer` only ever receives packets the router has bound to this session's
/// own address; `from_peer` only ever holds packets that this session's
/// authority already verified as originating from that same address.
pub struct SessionQueues {
    peer: Arc<PeerQueue>,
    /// Packets already taken from `peer`, so one lock moves a whole batch.
    staged: RefCell<VecDeque<Vec<u8>>>,
    from_peer: RefCell<VecDeque<Vec<u8>>>,
}

impl SessionQueues {
    fn next_for_peer(&self) -> Option<Vec<u8>> {
        let mut staged = self.staged.borrow_mut();
        if staged.is_empty()
            && let Ok(mut packets) = self.peer.packets.lock()
        {
            std::mem::swap(&mut *staged, &mut *packets);
        }
        staged.pop_front()
    }

    fn has_packets_for_peer(&self) -> bool {
        !self.staged.borrow().is_empty()
            || self.peer.packets.lock().is_ok_and(|packets| !packets.is_empty())
    }
}

/// The device side of one live BUSINESS runtime.
pub enum TunView {
    /// Single-session owner (an Edge): reads and writes the physical device.
    Direct {
        io: Box<dyn PacketIo>,
        /// Descriptor to poll for host packets, when there is one.
        fd: Option<i32>,
    },
    /// One Edge session of a multi-session Core: the shared [`CoreRouter`]
    /// owns the physical device and moves packets between these queues.
    Routed(Rc<SessionQueues>),
}

impl TunView {
    #[cfg(test)]
    pub fn direct<P: PacketIo + 'static>(tun: P) -> Self {
        Self::Direct { io: Box::new(tun), fd: None }
    }

    /// The kernel device, pollable together with the session socket.
    pub fn linux(tun: boreas_tunnel::v4_business_tun::LinuxTun) -> Self {
        let fd = Some(tun.0.as_raw_fd());
        Self::Direct { io: Box::new(tun), fd }
    }

    fn fd(&self) -> Option<i32> {
        match self {
            Self::Direct { fd, .. } => *fd,
            Self::Routed(_) => None,
        }
    }
}

impl PacketIo for TunView {
    fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
        match self {
            Self::Direct { io, .. } => io.read_packet(),
            Self::Routed(queues) => Ok(queues.next_for_peer()),
        }
    }

    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        match self {
            Self::Direct { io, .. } => io.write_packet(packet),
            Self::Routed(queues) => {
                let mut inbound = queues.from_peer.borrow_mut();
                if inbound.len() >= SESSION_QUEUE_CAP {
                    return Err(TunError::QueueFull);
                }
                inbound.push_back(packet.to_vec());
                Ok(())
            }
        }
    }
}

pub type LiveRuntime = BusinessRuntime<TunView, LivePacketAuthority, LiveFence>;

pub fn linux_tun_from_queue(
    queue: boreas_tun::linux::LinuxTunQueue,
) -> Result<boreas_tunnel::v4_business_tun::LinuxTun, String> {
    boreas_tunnel::v4_business_tun::LinuxTun::new(queue).map_err(|e| format!("{e:?}"))
}

/// Counters of one [`CoreRouter`]; diagnostics only, never authority.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RouterStats {
    pub from_host: u64,
    pub to_host: u64,
    pub relayed: u64,
    pub dropped: u64,
}

/// One data-plane thread's view of the Core's single shared TUN: its own queue
/// of the device, its own sessions, and the route table all threads share.
///
/// Routing selects a queue; it never authorizes. Each session's own
/// [`LivePacketAuthority`] re-verifies every packet. The router adds the
/// provenance rules that the per-session authority cannot see:
///
/// * a packet read from the device must carry the Core VIP as its source —
///   the host stack may not impersonate an overlay member;
/// * a packet leaving a session must carry that session's own address as its
///   source (its authority already required this; the router re-checks);
/// * a relayed packet is only queued for the session that owns its exact
///   destination, so a packet for B is never handed to A.
pub struct CoreRouter {
    physical: Box<dyn PacketIo>,
    core_vip: Ipv4Addr,
    table: Arc<RouteTable>,
    wake: Arc<Wake>,
    sessions: HashMap<Ipv4Addr, Rc<SessionQueues>>,
    order: Vec<Ipv4Addr>,
    stats: RouterStats,
    /// Cross-Core relay (Task B); empty = baseline local-only behaviour.
    /// `Rc` because outbound candidates are collected before the mutable
    /// borrow; tests and the data-plane thread are single-threaded here.
    relay: Option<Arc<Mutex<crate::config::v4::core_relay_runtime::CoreRelayRuntime>>>,
    /// Peer core -> queued frames waiting for that peer's relay stream.
    /// Filled by `turn` on local miss; drained by the relay pump.
    relay_outbound: HashMap<u8, VecDeque<Vec<u8>>>,
}

impl CoreRouter {
    pub fn new<P: PacketIo + 'static>(
        physical: P,
        core_vip: Ipv4Addr,
        table: Arc<RouteTable>,
        wake: Arc<Wake>,
    ) -> Self {
        Self {
            physical: Box::new(physical),
            core_vip,
            table,
            wake,
            sessions: HashMap::new(),
            order: Vec::new(),
            stats: RouterStats::default(),
            relay: None,
            relay_outbound: HashMap::new(),
        }
    }

    /// Install the cross-Core relay runtime (verified grants only are
    /// accepted inside it). Without it every cross-Core packet drops,
    /// exactly as baseline.
    pub fn with_relay(&mut self, runtime: crate::config::v4::core_relay_runtime::CoreRelayRuntime) {
        self.relay = Some(Arc::new(Mutex::new(runtime)));
    }

    pub fn with_relay_arc(&mut self, runtime: Arc<Mutex<crate::config::v4::core_relay_runtime::CoreRelayRuntime>>) {
        self.relay = Some(runtime);
    }

    pub fn relay_peers(&self) -> Vec<u8> {
        self.relay_outbound.keys().copied().collect()
    }

    pub fn relay_runtime(&self) -> Option<Arc<Mutex<crate::config::v4::core_relay_runtime::CoreRelayRuntime>>> {
        self.relay.clone()
    }

    /// Drain outbound relay frames queued for one peer (to its stream).
    pub fn take_relay_outbound(&mut self, peer_core: u8, max: usize) -> Vec<Vec<u8>> {
        match self.relay_outbound.get_mut(&peer_core) {
            Some(q) => q.drain(..q.len().min(max)).collect(),
            None => Vec::new(),
        }
    }

    /// Inject inbound relay packets already accepted by the runtime into
    /// the exact local Edge queues. Returns packets delivered. Never writes
    /// the host TUN: a packet whose destination Edge is not attached here
    /// is dropped by the table, not spilled.
    pub fn deliver_relay_inbound(&mut self, packets: Vec<Vec<u8>>) -> usize {
        let mut delivered = 0;
        for packet in packets {
            let Some((_, dst)) = packet_addresses(&packet) else {
                self.stats.dropped += 1;
                continue;
            };
            if self.table.send(dst, packet, &self.wake) {
                delivered += 1;
                self.stats.relayed += 1;
            } else {
                self.stats.dropped += 1;
            }
        }
        delivered
    }

    /// Bind one verified Edge address to a fresh queue pair. Refuses the Core
    /// VIP and an address that is already bound to a live session.
    pub fn attach(&mut self, edge_ip: Ipv4Addr) -> Option<TunView> {
        if edge_ip == self.core_vip {
            return None;
        }
        let queues = Rc::new(SessionQueues {
            peer: self.table.bind(edge_ip, self.wake.clone())?,
            staged: RefCell::new(VecDeque::new()),
            from_peer: RefCell::new(VecDeque::new()),
        });
        self.sessions.insert(edge_ip, queues.clone());
        self.order.push(edge_ip);
        Some(TunView::Routed(queues))
    }

    /// Unbind an address; queued packets for it are discarded.
    pub fn detach(&mut self, edge_ip: Ipv4Addr) {
        if let Some(queues) = self.sessions.remove(&edge_ip) {
            self.table.unbind(&queues.peer);
            queues.staged.borrow_mut().clear();
            queues.from_peer.borrow_mut().clear();
        }
        self.order.retain(|ip| *ip != edge_ip);
    }

    #[cfg(test)]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    #[cfg(test)]
    pub fn stats(&self) -> RouterStats {
        self.stats
    }

    /// Whether packets wait to be sealed for this session.
    pub fn has_queued(&self, edge_ip: Ipv4Addr) -> bool {
        self.sessions
            .get(&edge_ip)
            .is_some_and(|queues| queues.has_packets_for_peer())
    }

    /// One bounded routing turn in both directions. A device error is fatal
    /// for the router; a full device keeps the exact packet queued.
    pub fn turn(&mut self) -> Result<bool, TunError> {
        let mut progressed = false;
        for _ in 0..ROUTER_HOST_BATCH {
            let Some(packet) = self.physical.read_packet()? else {
                break;
            };
            progressed = true;
            let routed = match packet_addresses(&packet) {
                Some((src, dst)) if src == self.core_vip && dst != self.core_vip => {
                    self.table.send(dst, packet, &self.wake)
                }
                _ => false,
            };
            if routed {
                self.stats.from_host += 1;
            } else {
                self.stats.dropped += 1;
            }
        }
        for index in 0..self.order.len() {
            let owner = self.order[index];
            let Some(queues) = self.sessions.get(&owner).cloned() else {
                continue;
            };
            // Drain up to ROUTER_SESSION_BATCH once (single RefCell borrow), then dispatch in one batch per destination.
            let batch: Vec<Vec<u8>> = {
                let mut from_peer = queues.from_peer.borrow_mut();
                let n = from_peer.len().min(ROUTER_SESSION_BATCH);
                from_peer.drain(..n).collect()
            };
            if !batch.is_empty() {
                progressed = true;
            }
            let mut relay_groups: std::collections::HashMap<Ipv4Addr, Vec<Vec<u8>>> = std::collections::HashMap::new();
            for packet in batch {
                let Some((src, dst)) = packet_addresses(&packet) else {
                    self.stats.dropped += 1;
                    continue;
                };
                if src != owner || dst == owner {
                    self.stats.dropped += 1;
                    continue;
                }
                if dst == self.core_vip {
                    match self.physical.write_packet(&packet) {
                        Ok(()) => self.stats.to_host += 1,
                        Err(TunError::QueueFull) => {
                            queues.from_peer.borrow_mut().push_front(packet);
                        }
                        Err(error) => return Err(error),
                    }
                } else {
                    relay_groups.entry(dst).or_default().push(packet);
                }
            }
            for (dst, pkts) in relay_groups {
                let total = pkts.len() as u64;
                // Local Edge queue first (unchanged). Only packets it did
                // NOT accept (no local session / full) may fall through to
                // the cross-Core relay; accepted packets are never seen by
                // the relay. send_batch returns the accepted COUNT from the
                // front, so the remainder is the tail.
                let accepted = self.table.send_batch(dst, pkts.clone(), &self.wake) as u64;
                self.stats.relayed += accepted;
                let mut dropped = total - accepted;
                if dropped > 0 {
                    if let Some(runtime) = self.relay.clone() {
                        let now = relay_now_us().unwrap_or(0);
                        let rt = runtime.lock().unwrap_or_else(|_| panic!("relay runtime mutex poisoned"));
                        let peer_core = pkts
                            .iter()
                            .skip(accepted as usize)
                            .next()
                            .and_then(|p| packet_addresses(p))
                            .and_then(|(src, d)| {
                                rt.plan_outbound(src, d, now).ok().map(|plan| (plan.peer_core, src, d))
                            })
                            .map(|(peer, _, _)| peer);
                        if let Some(peer) = peer_core {
                            let q = self.relay_outbound.entry(peer).or_default();
                            for p in pkts.into_iter().skip(accepted as usize) {
                                if q.len() >= crate::config::v4::core_relay_runtime::RELAY_QUEUE_CAP {
                                    break;
                                }
                                q.push_back(p);
                                dropped -= 1;
                            }
                            self.stats.relayed += 0; // counted on stream send
                        }
                    }
                }
                self.stats.dropped += dropped;
            }
        }
        Ok(progressed)
    }
}

fn relay_now_us() -> Option<u64> {
    super::core_relay_runtime::trusted_utc_us()
}

fn packet_addresses(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let info = inspect_packet(packet).ok()?;
    match (info.source, info.destination) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => Some((src, dst)),
        _ => None,
    }
}

pub struct LiveSession {
    pub runtime: LiveRuntime,
    pub address_streams: Vec<AddressStream>,
    pub initiated: bool,
    pub epoch: Instant,
}

pub fn mono_ms(epoch: Instant) -> MonoTime {
    MonoTime::from_millis(epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)
}

/// Full production constructor with explicit `PeerIdentity` pair (no placeholders).
#[allow(clippy::too_many_arguments)]
pub fn build_live_session_full(
    session: BusinessSession,
    tun: TunView,
    destination: Ipv4Addr,
    crypto: Arc<BusinessCrypto>,
    acl: PacketAcl,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    local_identity: PeerIdentity,
    peer_identity: PeerIdentity,
    gate: Arc<dyn BusinessFreshnessGate>,
    binding_check: impl Fn() -> bool + Send + Sync + 'static,
    relay: Option<RelayScope>,
    mtu: usize,
    now_us: u64,
    epoch: Instant,
) -> Result<LiveSession, String> {
    let lock = Arc::new(Mutex::new(()));
    let acl = Arc::new(acl);
    let provider = {
        let acl = acl.clone();
        let gate = gate.clone();
        move || {
            if !gate.is_current() || !binding_check() {
                return None;
            }
            Some(SessionPacketFacts {
                local_ip,
                remote_ip,
                local_peer: local_identity,
                peer: peer_identity,
                acl: (*acl).clone(),
                relay,
            })
        }
    };
    let authority = LivePacketAuthority::new(gate.clone(), lock.clone(), provider);
    let fence = LiveFence { gate, lock };
    let mut runtime = BusinessRuntime::new_authorized(
        session,
        tun,
        authority,
        fence,
        crypto,
        destination,
        mtu,
        now_us,
    )
    .map_err(|e| format!("business runtime init: {e:?}"))?;
    if matches!(relay, Some(RelayScope::EdgeMember { .. })) {
        // An Edge has one session: every overlay destination leaves through
        // it, and its authority admits only signed overlay members.
        runtime.route_all_destinations();
    }
    Ok(LiveSession {
        runtime,
        address_streams: Vec::new(),
        initiated: false,
        epoch,
    })
}

pub fn open_stream_request_with_ref(
    lane: Lane,
    auth_epoch: u64,
    target_core_node_id: u16,
    address_ref: Option<[u8; 16]>,
) -> Result<boreas_proto::v4::open::StreamOpen, String> {
    use boreas_proto::v4::open::{StreamOpen, StreamOpenFields};
    let mut rb = [0u8; 8];
    openssl::rand::rand_bytes(&mut rb).map_err(|e| format!("{e:?}"))?;
    let mut request_id = u64::from_be_bytes(rb);
    if request_id == 0 {
        request_id = 1;
    }
    let mut idem = [0u8; 16];
    openssl::rand::rand_bytes(&mut idem).map_err(|e| format!("{e:?}"))?;
    if idem == [0; 16] {
        idem[0] = lane.code();
    }
    let cap = match lane {
        Lane::Business => CapabilitySet::BUSINESS,
        Lane::Address => CapabilitySet::ADDRESS,
        _ => return Err("lane must be BUSINESS or ADDRESS".into()),
    };
    Ok(StreamOpen::new(StreamOpenFields {
        class: lane.code(),
        request_id,
        auth_epoch,
        target_core: target_core_node_id,
        capability: cap.bits(),
        address_ref: address_ref.unwrap_or([0; 16]),
        idempotency_key: idem,
    }))
}

/// Handle non-BUSINESS event returned from `tick_authorized`, then release
/// `control_outstanding` via `control_dispatched`. ADDRESS data is read later by
/// `read_address_message` on each turn.
pub fn handle_runtime_event(live: &mut LiveSession, ev: &SessionEvent) -> Result<(), String> {
    match ev {
        SessionEvent::Open { id, lane } if *lane == Lane::Address => {
            if live.address_streams.len() >= 8 {
                live.runtime.reset_control(*id, 0x0301).map_err(|e| format!("{e:?}"))?;
            } else {
                let session = live.runtime.session_mut().map_err(|e| format!("{e:?}"))?;
                let stream = AddressStream::new(session, *id, live.epoch)
                    .map_err(|e| format!("address stream new: {e:?}"))?;
                live.address_streams.push(stream);
            }
        }
        SessionEvent::Open { id, .. } => {
            live.runtime.reset_control(*id, 0x0201).map_err(|e| format!("{e:?}"))?;
        }
        _ => {}
    }
    live.runtime.control_dispatched().map_err(|e| format!("{e:?}"))?;
    Ok(())
}

pub fn open_address_on_session(
    live: &mut LiveSession,
    auth_epoch: u64,
    target_core_node_id: u16,
) -> Result<StreamId, String> {
    let req = open_stream_request_with_ref(Lane::Address, auth_epoch, target_core_node_id, None)?;
    let epoch = live.epoch;
    let session = live.runtime.session_mut().map_err(|e| format!("{e:?}"))?;
    let id = session.open(req, mono_ms(epoch)).map_err(|e| format!("open address: {e:?}"))?;
    let stream = AddressStream::new(session, id, epoch).map_err(|e| format!("addr stream: {e:?}"))?;
    live.address_streams.push(stream);
    Ok(id)
}

pub fn pump_address_transport(live: &mut LiveSession, now_us: u64) -> Result<(), String> {
    let now = mono_ms(live.epoch);
    for i in 0..live.address_streams.len() {
        let session = live.runtime.session_mut().map_err(|e| format!("{e:?}"))?;
        match session.poll_authorized(now, now_us) {
            Ok(_) | Err(boreas_tunnel::v4_business_session::SessionError::Busy) => {}
            Err(pe) => return Err(format!("poll_authorized in address pump: {pe:?}")),
        }
        live.address_streams[i].write(session).map_err(|e| format!("write address stream: {e:?}"))?;
    }
    Ok(())
}

pub fn send_address(live: &mut LiveSession, id: StreamId, msg: &AddrMsg) -> Result<(), String> {
    let s = live.address_streams.iter_mut().find(|s| s.stream_id() == id).ok_or("no address stream")?;
    if !s.is_idle() {
        return Err("address stream still flushing previous message".into());
    }
    s.enqueue(msg).map_err(|e| format!("enqueue addr: {e:?}"))
}

pub fn read_address_message(live: &mut LiveSession, id: StreamId, now_us: u64) -> Result<Option<AddrMsg>, String> {
    let now = mono_ms(live.epoch);
    let pos = live.address_streams.iter().position(|s| s.stream_id() == id).ok_or("no address stream")?;
    let session = live.runtime.session_mut().map_err(|e| format!("{e:?}"))?;
    match session.poll_authorized(now, now_us) {
        Ok(_) | Err(boreas_tunnel::v4_business_session::SessionError::Busy) => {},
        Err(e) => return Err(format!("poll authorized address read: {e:?}")),
    }
    live.address_streams[pos].write(session).map_err(|e| format!("write address stream: {e:?}"))?;
    live.address_streams[pos].read(session).map_err(|e| format!("read address: {e:?}"))
}

/// In-memory `ClientStateStore` mirror used by `ClientOwner` for a live lease
/// renewal/release transaction on an established session. Every state change
/// calls `persist_external` (the real `DurableStore` atomic write) BEFORE
/// updating the local mirror, so a failed durable write never advances state.
pub type PersistCallback = Box<dyn FnMut(&boreas_tunnel::v4_address_client::Durable) -> Result<(), String> + Send>;

pub struct RenewStore {
    pub mirror: Option<boreas_tunnel::v4_address_client::Durable>,
    pub persist_external: PersistCallback,
    pub clear_external: Box<dyn FnMut() -> Result<(), String> + Send>,
}

impl super::address_owner::ClientStateStore for RenewStore {
    fn load(&self) -> Result<Option<boreas_tunnel::v4_address_client::Durable>, std::io::Error> {
        Ok(self.mirror)
    }
    fn save(&mut self, image: boreas_tunnel::v4_address_client::Durable) -> Result<(), std::io::Error> {
        (self.persist_external)(&image).map_err(std::io::Error::other)?;
        self.mirror = Some(image);
        Ok(())
    }
    fn clear(&mut self, _now_us: u64) -> Result<(), std::io::Error> {
        (self.clear_external)().map_err(std::io::Error::other)?;
        self.mirror = None;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Complete session loop (E2E packets + ADDRESS renew/release + pool tick)
// ---------------------------------------------------------------------------

/// Core-side pool operations needed to serve ADDRESS traffic and background
/// lifecycle checks on one sealed session's pool. Implemented in `run.rs` over
/// `DynamicPoolRuntime` + `CoreStartup` (which binds device identity itself).
pub trait CorePoolHandler {
    fn handle_address(&mut self, grant: &boreas_pki::v4_attach::VerifiedAttachmentGrant, msg: &AddrMsg, now_us: u64) -> Result<Option<AddrMsg>, String>;
    fn is_quarantined_or_expired(&mut self, edge_ip: Ipv4Addr, grant: &boreas_pki::v4_attach::VerifiedAttachmentGrant, now_us: u64) -> Result<bool, String>;
    fn tick_pool(&mut self, addresses: &[Ipv4Addr], now_us: u64);
    fn committed_lease_expiry_us(&mut self, _edge_ip: Ipv4Addr) -> Option<u64> { None }
}

/// Edge-side dynamic lease renewal context (all verified tokens).
pub struct EdgeRenewContext {
    pub core: boreas_pki::v4_attach::VerifiedCoreOperational,
    pub directory: VerifiedDirectory,
    pub identity: boreas_pki::v4_device_identity::VerifiedDeviceIdentity,
    pub device_ed_der: Vec<u8>,
    pub device_pq_der: Vec<u8>,
    pub renew_before_us: u64,
    pub active_client: boreas_tunnel::v4_address_client::AddressClient,
}

/// The two verified keys of one session, each with its fixed SHA-256.
struct SpkiResolver {
    local: SpkiEntry,
    peer: SpkiEntry,
}

struct SpkiEntry {
    hash: [u8; 32],
    spki: Vec<u8>,
    identity: PeerIdentity,
}

impl SpkiEntry {
    fn new(spki: Vec<u8>, identity: PeerIdentity) -> Self {
        Self { hash: openssl::sha::sha256(&spki), spki, identity }
    }
}

impl SpkiResolver {
    fn entry(&self, hash: &[u8; 32]) -> Option<&SpkiEntry> {
        [&self.peer, &self.local].into_iter().find(|entry| entry.hash == *hash)
    }
}

impl boreas_tunnel::tls::PeerIdentityExtractor for SpkiResolver {
    fn extract(&self, _cert_der: &[u8]) -> Option<PeerIdentity> {
        None
    }

    fn resolve_spki_hash(&self, hash: &[u8; 32]) -> Option<(Vec<u8>, PeerIdentity)> {
        self.entry(hash).map(|entry| (entry.spki.clone(), entry.identity))
    }

    fn confirms_spki(&self, hash: &[u8; 32], spki: &[u8], identity: PeerIdentity) -> bool {
        self.entry(hash)
            .is_some_and(|entry| entry.spki == spki && entry.identity == identity)
    }
}

pub fn make_business_crypto(
    pq_pem: &[u8],
    local_peer: PeerIdentity,
    peer_peer: PeerIdentity,
    peer_spki: Vec<u8>,
) -> Result<Arc<BusinessCrypto>, String> {
    let identity = boreas_crypto::pq_wg::PqWgIdentity::from_private_key_pem(pq_pem)
        .map_err(|e| format!("pq identity: {e:?}"))?;
    let local_spki = identity.public_spki().to_vec();
    BusinessCrypto::new(
        identity,
        local_peer,
        peer_peer,
        Arc::new(SpkiResolver {
            local: SpkiEntry::new(local_spki, local_peer),
            peer: SpkiEntry::new(peer_spki, peer_peer),
        }),
    )
    .map(Arc::new)
    .map_err(|e| format!("business crypto new: {e:?}"))
}

/// Everything needed to run one sealed `BusinessSession` to completion.
pub struct SessionLoopSpec {
    pub is_edge: bool,
    pub is_dynamic: bool,
    pub destination: Ipv4Addr,
    pub local_src_ip: Ipv4Addr,
    pub remote_dst_ip: Ipv4Addr,
    pub local_identity: PeerIdentity,
    pub peer_identity: PeerIdentity,
    pub peer_spki: Vec<u8>,
    pub pq_pem: Vec<u8>,
    pub acl: PacketAcl,
    pub grant: boreas_pki::v4_attach::VerifiedAttachmentGrant,
    pub access: boreas_pki::v4_access::VerifiedInitialAccess,
    pub trusted_until_us: u64,
    pub initial_expires_us: u64,
    pub max_duration: Option<Duration>,
    pub business_address_ref: [u8; 16],
    pub epoch: Instant,
    /// Multi-member addressing; `None` keeps the exact two-address session.
    pub relay: Option<RelayScope>,
    /// Inner packet MTU; must equal the TUN device MTU.
    pub mtu: usize,
}

fn wall_now_us(floor: &mut u64) -> Result<u64, String> {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock before epoch".to_owned())?
        .as_micros();
    let now = u64::try_from(micros).map_err(|_| "clock overflow".to_owned())?;
    if now < *floor {
        return Err("trusted UTC moved backwards".into());
    }
    *floor = now;
    Ok(now)
}

fn core_target_node_id(core_id: u8) -> Result<u16, String> {
    boreas_pki::node_id(core_id, 1, boreas_pki::NodeRole::Core).map_err(|_| "invalid core id".to_owned())
}

fn build_new_dynamic_bundle(
    certificate: Vec<u8>,
    ack_result: AddrMsg,
    rctx: &EdgeRenewContext,
    grant: &boreas_pki::v4_attach::VerifiedAttachmentGrant,
    started: Instant,
    now_us: u64,
) -> Result<(boreas_pki::v4_dynamic_lease::VerifiedDynamicUsePermit, boreas_tunnel::v4_attach_session::OwnedDynamicLeaseBundle), String> {
    use boreas_pki::v4_dynamic_lease::{verify_envelope, verify_dynamic_use_permit};
    let lease = verify_envelope(&certificate, &rctx.core, &rctx.directory, grant, now_us)
        .map_err(|e| format!("renew lease verify: {e:?}"))?;
    let permit = verify_dynamic_use_permit(&lease, grant, now_us)
        .map_err(|e| format!("renew permit verify: {e:?}"))?;
    let commit = boreas_tunnel::v4_attach_session::CommittedLeaseBinding::from_verified(&lease, &permit);
    let now = MonoTime::from_millis(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
    let anchor = grant.validity().1.min(permit.validity().1);
    if anchor <= now_us {
        return Err("renew permit already expired".into());
    }
    let remaining_ms = (anchor - now_us) / 1_000;
    let valid_until = now.checked_add_millis(remaining_ms.max(1)).ok_or("renew proof deadline overflow")?;
    let proof = boreas_tunnel::v4_admission::AddressProof {
        mode: boreas_tunnel::v4_admission::AddressMode::Dynamic,
        auth_epoch: boreas_tunnel::v4_admission::AuthEpoch::from_raw(grant.access_epoch()).ok_or("bad auth epoch")?,
        attach_epoch: boreas_tunnel::v4_admission::AttachEpoch::from_raw(grant.attach_epoch()).ok_or("bad attach epoch")?,
        epoch: boreas_tunnel::v4_admission::AddressEpoch::from_raw(permit.lease_epoch()).ok_or("bad lease epoch")?,
        address_ref: boreas_tunnel::v4_admission::AddressRef::from_bytes(permit.lease_id()).ok_or("zero address_ref")?,
        valid_until,
        address: permit.address(),
    };
    let bundle = boreas_tunnel::v4_attach_session::OwnedDynamicLeaseBundle {
        certificate,
        core: rctx.core.clone(),
        directory: rctx.directory.clone(),
        identity: rctx.identity.clone(),
        ack_result,
        commit,
        revoked: false,
        fenced: false,
        proof,
    };
    Ok((permit, bundle))
}

/// How long one positive revocation/ownership check stays valid for a
/// session whose check runs on another thread.
pub const SHARED_FRESHNESS_WINDOW_US: u64 = 1_000_000;

/// Freshness published by the thread that owns the (`!Sync`) revocation
/// state for a session driven elsewhere. A missed refresh pauses forwarding
/// fail-closed; an explicit negative check ends the session.
pub struct SharedFreshness {
    fresh_until_us: AtomicU64,
    revoked: AtomicBool,
}

impl SharedFreshness {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { fresh_until_us: AtomicU64::new(0), revoked: AtomicBool::new(false) })
    }

    /// Record one check made at trusted time `checked_at_us`.
    pub fn publish(&self, checked_at_us: u64, current: bool) {
        if current {
            self.fresh_until_us
                .fetch_max(checked_at_us.saturating_add(SHARED_FRESHNESS_WINDOW_US), Ordering::AcqRel);
        } else {
            self.revoked.store(true, Ordering::Release);
        }
    }

    fn state(&self, now_us: u64) -> Option<bool> {
        if self.revoked.load(Ordering::Acquire) {
            return None;
        }
        Some(now_us < self.fresh_until_us.load(Ordering::Acquire))
    }
}

/// Revocation/ownership freshness source of one [`SessionPump`].
pub enum Freshness<'a> {
    /// No owner probe (tests and the Edge, whose lease owner is the Core).
    None,
    /// Synchronous probe on the pump's own thread, every 100 ms.
    Probe(Box<dyn FnMut(u64) -> bool + 'a>),
    /// Probe results published by the owner thread.
    Shared(Arc<SharedFreshness>),
}

/// One ADDRESS request handed from a data-plane thread to the pool owner.
pub struct PoolRequest {
    pub grant: boreas_pki::v4_attach::VerifiedAttachmentGrant,
    pub edge_ip: Ipv4Addr,
    pub msg: AddrMsg,
}

/// The pool owner's complete answer to one [`PoolRequest`].
pub struct PoolReply {
    pub reply: Result<Option<AddrMsg>, String>,
    /// Committed, acknowledged lease expiry after the request, if any.
    pub committed_expiry_us: Option<u64>,
}

/// Channel to the thread that owns the (`!Send`) dynamic pool.
pub type PoolSender = std::sync::mpsc::Sender<(PoolRequest, std::sync::mpsc::Sender<PoolReply>)>;

/// Async bridge to the pool owner: one outstanding request per session, so
/// ADDRESS messages are still handled strictly in order.
pub struct PoolPort {
    tx: PoolSender,
    owner: Arc<Wake>,
    pending: Option<PendingPool>,
}

struct PendingPool {
    stream: StreamId,
    release: bool,
    rx: std::sync::mpsc::Receiver<PoolReply>,
    since: Instant,
}

impl PoolPort {
    pub fn new(tx: PoolSender, owner: Arc<Wake>) -> Self {
        Self { tx, owner, pending: None }
    }
}

/// Session-level stop request from the pool owner (lease quarantined,
/// released or expired). Distinct from revocation `halt`.
pub type StopFlag = Arc<AtomicBool>;

/// Result of one [`SessionPump::step`].
pub enum Step {
    /// The session is alive; `true` if any packet or control work happened.
    Alive(bool),
    /// The session ended with this outcome; the pump is shut down.
    Finished(Result<String, String>),
}

/// One sealed BUSINESS session driven one bounded step at a time, so a
/// single thread can multiplex many sessions without a fixed sleep.
pub struct SessionPump<'a> {
    live: LiveSession,
    spec: SessionLoopSpec,
    halt: Arc<AtomicBool>,
    stop: StopFlag,
    owner_ok: Arc<AtomicBool>,
    _registration: Option<Box<dyn Send>>,
    expires_cell: Arc<AtomicU64>,
    released_cell: Arc<AtomicBool>,
    edge_lease_ip: Ipv4Addr,
    edge_renew: Option<EdgeRenewContext>,
    renew_store: Option<RenewStore>,
    freshness: Freshness<'a>,
    pool_port: Option<PoolPort>,
    utc_floor: u64,
    start: Instant,
    next_renew_check_us: u64,
    renew_stream: Option<StreamId>,
    edge_client_owner: Option<ClientOwner<RenewStore>>,
    renew_start_us: u64,
    last_pool_tick_us: u64,
    renew_cert: Option<Vec<u8>>,
    last_freshness_probe: Instant,
    finished: bool,
    progressed: bool,
    tun_fd: Option<i32>,
}

impl<'a> SessionPump<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session: BusinessSession,
        tun: TunView,
        spec: SessionLoopSpec,
        edge_renew: Option<EdgeRenewContext>,
        renew_store: Option<RenewStore>,
        mut freshness: Freshness<'a>,
        authority: Option<LiveAuthorityOptions>,
        stop: Option<StopFlag>,
        pool_port: Option<PoolPort>,
    ) -> Result<Self, String> {
        let tun_fd = tun.fd();
        let halt = authority.as_ref().map(|a| a.halt.clone()).unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let registration = authority.and_then(|a| a.registration);
        let owner_ok = Arc::new(AtomicBool::new(true));
        let poisoned = Arc::new(AtomicBool::new(false));
        let crypto = make_business_crypto(&spec.pq_pem, spec.local_identity, spec.peer_identity, spec.peer_spki.clone())?;

        // Shared live lease state consulted by `PacketAuthority` before every packet.
        let expires_cell = Arc::new(AtomicU64::new(spec.initial_expires_us.min(spec.trusted_until_us)));
        let edge_lease_ip = if spec.is_edge { spec.local_src_ip } else { spec.remote_dst_ip };
        let released_cell = Arc::new(AtomicBool::new(false));
        let grant_for_check = spec.grant.clone();
        // Live lease binding: the committed expiry and release flag must still
        // allow forwarding (updated only after `AckResult` + seal rebind).
        let exp_for_check = expires_cell.clone();
        let rel_for_check = released_cell.clone();
        let binding_check = move || {
            let now_us = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_micros() as u64)
                .unwrap_or(u64::MAX);
            if rel_for_check.load(Ordering::Acquire) || now_us >= exp_for_check.load(Ordering::Acquire) {
                return false;
            }
            now_us >= grant_for_check.validity().0 && now_us < grant_for_check.validity().1
        };

        let mut live = build_live_session_full(
            session,
            tun,
            spec.destination,
            crypto,
            spec.acl.clone(),
            spec.local_src_ip,
            spec.remote_dst_ip,
            spec.local_identity,
            spec.peer_identity,
            Arc::new(LiveBusinessFreshnessGate { halt: halt.clone(), owner_ok: owner_ok.clone(), poisoned }),
            binding_check,
            spec.relay,
            spec.mtu,
            wall_now_us(&mut 0)?,
            spec.epoch,
        )?;

        let utc_floor = wall_now_us(&mut 0)?;
        let now_us_init = utc_floor;
        let initially_current = match &mut freshness {
            Freshness::None => true,
            Freshness::Probe(probe) => probe(now_us_init),
            Freshness::Shared(shared) => shared.state(now_us_init) == Some(true),
        };
        if !initially_current {
            owner_ok.store(false, Ordering::Release);
            return Err("business freshness owner denied session".into());
        }
        if spec.is_edge {
            let req = open_stream_request_with_ref(
                Lane::Business,
                spec.grant.access_epoch(),
                core_target_node_id(spec.grant.target_core_id())?,
                Some(spec.business_address_ref),
            )
            .map_err(|e| format!("{e:?}"))?;
            live.runtime
                .initiate_authorized(
                    req,
                    mono_ms(live.epoch),
                    Instant::now() + Duration::from_secs(15),
                    now_us_init,
                )
                .map_err(|e| format!("initiate business: {e:?}"))?;
            live.initiated = true;
        }
        Ok(Self {
            live,
            spec,
            halt,
            stop: stop.unwrap_or_else(|| Arc::new(AtomicBool::new(false))),
            owner_ok,
            _registration: registration,
            expires_cell,
            released_cell,
            edge_lease_ip,
            edge_renew,
            renew_store,
            freshness,
            pool_port,
            utc_floor,
            start: Instant::now(),
            next_renew_check_us: now_us_init.saturating_add(500_000),
            renew_stream: None,
            edge_client_owner: None,
            renew_start_us: 0,
            last_pool_tick_us: now_us_init,
            renew_cert: None,
            last_freshness_probe: Instant::now(),
            finished: false,
            progressed: false,
            tun_fd,
        })
    }

    /// The verified peer address this session forwards for.
    pub fn edge_ip(&self) -> Ipv4Addr {
        self.edge_lease_ip
    }

    fn finish(&mut self, outcome: Result<String, String>) -> Step {
        self.finished = true;
        self.live.runtime.shutdown();
        Step::Finished(outcome)
    }

    /// What to poll for before stepping this session again.
    pub fn readiness(&self, now: Instant) -> Readiness {
        if self.finished {
            return Readiness { fd: None, write: false, ready: true, wake: None };
        }
        self.live.runtime.readiness(now)
    }

    /// One bounded step. `core_pool` is the synchronous pool owner for a
    /// single-threaded Core; a data-plane Core uses its [`PoolPort`] instead.
    pub fn step(&mut self, mut core_pool: Option<&mut (dyn CorePoolHandler + '_)>) -> Step {
        if self.finished {
            return Step::Finished(Err("session already finished".into()));
        }
        match self.step_inner(&mut core_pool) {
            Ok(Some(done)) => self.finish(Ok(done)),
            Ok(None) => Step::Alive(self.progressed),
            Err(error) => {
                // A sealed window closes conservatively, slightly before its
                // UTC end, and a lost connection may surface in any layer.
                // Neither is a local fault; both simply end this session.
                let outcome = if self.window_closing() {
                    Ok(SESSION_EXPIRED.to_owned())
                } else if connection_ended(&error) {
                    Ok(SESSION_PEER_CLOSED.to_owned())
                } else {
                    Err(error)
                };
                self.finish(outcome)
            }
        }
    }
}

/// The committed lease or the signed attachment window is over.
pub const SESSION_EXPIRED: &str = "business-pump-finished";
/// The authenticated connection is gone.
pub const SESSION_PEER_CLOSED: &str = "business-peer-closed";

fn connection_ended(error: &str) -> bool {
    ["Protocol", "Closed", "Deadline", "Transport", "HeartbeatTimeout"]
        .iter()
        .any(|kind| error.contains(kind))
}

impl SessionPump<'_> {
    fn window_closing(&self) -> bool {
        self.utc_floor.saturating_add(1_000_000) >= self.expires_cell.load(Ordering::Acquire)
    }

    #[allow(clippy::too_many_lines)]
    fn step_inner(&mut self, core_pool: &mut Option<&mut (dyn CorePoolHandler + '_)>) -> Result<Option<String>, String> {
        self.progressed = false;
        if self.halt.load(Ordering::SeqCst) {
            return Ok(Some("business-revoked".to_owned()));
        }
        if self.stop.load(Ordering::Acquire) {
            return Ok(Some(SESSION_EXPIRED.to_owned()));
        }
        let now_us = wall_now_us(&mut self.utc_floor)?;
        match &mut self.freshness {
            Freshness::None => {}
            Freshness::Probe(probe) => {
                if self.last_freshness_probe.elapsed() >= Duration::from_millis(100) {
                    self.last_freshness_probe = Instant::now();
                    if !probe(now_us) {
                        self.owner_ok.store(false, Ordering::Release);
                        return Ok(Some("business-revoked".to_owned()));
                    }
                    self.owner_ok.store(true, Ordering::Release);
                }
            }
            Freshness::Shared(shared) => match shared.state(now_us) {
                None => {
                    self.owner_ok.store(false, Ordering::Release);
                    return Ok(Some("business-revoked".to_owned()));
                }
                Some(false) => {
                    // Owner check overdue: forward nothing until it is
                    // refreshed (no packet, no ADDRESS, no renewal).
                    self.owner_ok.store(false, Ordering::Release);
                    return Ok(None);
                }
                Some(true) => self.owner_ok.store(true, Ordering::Release),
            },
        }
        if self.spec.max_duration.is_some_and(|d| self.start.elapsed() >= d) {
            return Ok(Some("business-test-duration".to_owned()));
        }
        if now_us >= self.expires_cell.load(Ordering::Acquire) {
            // Lease validity expired and no renewal completed: stop forwarding.
            return Ok(Some(SESSION_EXPIRED.to_owned()));
        }

        let mono = mono_ms(self.live.epoch);
        match self.live.runtime.tick_authorized(mono, now_us, Instant::now() + Duration::from_secs(15)) {
            Ok((progress, None)) => self.progressed |= progress,
            Ok((_, Some(ev))) => {
                self.progressed = true;
                handle_runtime_event(&mut self.live, &ev)?;
            }
            Err(e) => {
                let desc = format!("{e:?}");
                return Err(format!("business runtime tick failed: {desc}"));
            }
        }

        if !self.spec.is_edge {
            if let Some(pool) = core_pool.as_deref_mut() {
                if self.core_address_sync(pool, now_us)? {
                    return Ok(Some(SESSION_EXPIRED.to_owned()));
                }
            } else if self.pool_port.is_some() {
                self.core_address_async(now_us)?;
            }
        }

        if self.spec.is_edge && self.edge_renew.is_some() && (self.renew_store.is_some() || self.edge_client_owner.is_some()) {
            self.edge_renew_turn(now_us)?;
        }
        Ok(None)
    }

    /// Single-threaded Core: serve ADDRESS directly on the pool owner, plus
    /// the background pool tick. Returns `true` when the lease is no longer
    /// routable and forwarding must stop.
    fn core_address_sync(&mut self, pool: &mut (dyn CorePoolHandler + '_), now_us: u64) -> Result<bool, String> {
        let live = &mut self.live;
        pump_address_transport(live, now_us)?;
        let ids: Vec<StreamId> = live.address_streams.iter().map(|s| s.stream_id()).collect();
        for id in ids {
            for _ in 0..4 {
                let msg = match read_address_message(live, id, now_us) {
                    Ok(Some(m)) => m,
                    Ok(None) => break,
                    Err(_) => {
                        close_address(live, id)?;
                        break;
                    }
                };
                self.progressed = true;
                let release = matches!(msg, AddrMsg::Release { .. });
                if let Some(reply) = pool.handle_address(&self.spec.grant, &msg, now_us)? {
                    send_address(live, id, &reply)?;
                    pump_address_transport(live, now_us)?;
                    if release {
                        self.released_cell.store(true, Ordering::Release);
                    } else if let Some(expiry) = pool.committed_lease_expiry_us(self.edge_lease_ip) {
                        advance_committed_expiry(&self.expires_cell, expiry, self.spec.trusted_until_us, now_us);
                    }
                }
            }
        }
        if self.spec.is_dynamic && now_us.saturating_sub(self.last_pool_tick_us) >= 100_000 {
            self.last_pool_tick_us = now_us;
            pool.tick_pool(&[self.edge_lease_ip], now_us);
            if pool.is_quarantined_or_expired(self.edge_lease_ip, &self.spec.grant, now_us).unwrap_or(true) {
                // Lease quarantined/released/expired: stop forwarding for it fail-closed.
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Multi-session Core: forward each ADDRESS message to the pool-owner
    /// thread and apply its reply when it arrives, one request at a time.
    fn core_address_async(&mut self, now_us: u64) -> Result<(), String> {
        pump_address_transport(&mut self.live, now_us)?;
        let port = self.pool_port.as_mut().expect("pool port");
        if let Some(pending) = port.pending.as_ref() {
            match pending.rx.try_recv() {
                Ok(answer) => {
                    let pending = port.pending.take().expect("pending");
                    self.progressed = true;
                    match answer.reply {
                        Ok(Some(reply)) => {
                            send_address(&mut self.live, pending.stream, &reply)?;
                            pump_address_transport(&mut self.live, now_us)?;
                            if pending.release {
                                self.released_cell.store(true, Ordering::Release);
                            } else if let Some(expiry) = answer.committed_expiry_us {
                                advance_committed_expiry(&self.expires_cell, expiry, self.spec.trusted_until_us, now_us);
                            }
                        }
                        Ok(None) => {}
                        Err(error) => return Err(error),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    if pending.since.elapsed() > Duration::from_secs(15) {
                        return Err("address pool owner did not answer".into());
                    }
                    return Ok(());
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return Err("address pool owner is gone".into());
                }
            }
        }
        let ids: Vec<StreamId> = self.live.address_streams.iter().map(|s| s.stream_id()).collect();
        for id in ids {
            let msg = match read_address_message(&mut self.live, id, now_us) {
                Ok(Some(m)) => m,
                Ok(None) => continue,
                Err(_) => {
                    close_address(&mut self.live, id)?;
                    continue;
                }
            };
            self.progressed = true;
            let release = matches!(msg, AddrMsg::Release { .. });
            let (reply_tx, reply_rx) = std::sync::mpsc::channel();
            let port = self.pool_port.as_mut().expect("pool port");
            port.tx
                .send((PoolRequest { grant: self.spec.grant.clone(), edge_ip: self.edge_lease_ip, msg }, reply_tx))
                .map_err(|_| "address pool owner is gone".to_owned())?;
            port.owner.notify();
            port.pending = Some(PendingPool { stream: id, release, rx: reply_rx, since: Instant::now() });
            break;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn edge_renew_turn(&mut self, now_us: u64) -> Result<(), String> {
        let live = &mut self.live;
        pump_address_transport(live, now_us)?;
        let Some(sid) = self.renew_stream else {
            let exp = self.expires_cell.load(Ordering::Acquire);
            let rctx = self.edge_renew.as_ref().ok_or("renew context missing")?;
            let lead = rctx.renew_before_us.min(exp.saturating_sub(now_us) / 2).max(1_000_000);
            if exp > now_us && (exp.saturating_sub(now_us) <= lead || now_us >= self.next_renew_check_us) {
                let rstore = self.renew_store.take().ok_or("renew store missing")?;
                let mut owner = ClientOwner::for_active_lease(
                    rctx.active_client.clone(),
                    rstore,
                    rctx.identity.clone(),
                    rctx.device_ed_der.clone(),
                    rctx.device_pq_der.clone(),
                )
                .map_err(|e| format!("for_active_lease: {e:?}"))?;
                let sid = open_address_on_session(
                    live,
                    self.spec.grant.access_epoch(),
                    core_target_node_id(self.spec.grant.target_core_id())?,
                )?;
                let nonce = rand16_local();
                let msg = owner
                    .begin_renew_message(nonce, &self.spec.access, &self.spec.grant, now_us)
                    .map_err(|e| format!("begin_renew: {e:?}"))?;
                send_address(live, sid, &msg)?;
                pump_address_transport(live, now_us)?;
                self.progressed = true;
                self.edge_client_owner = Some(owner);
                self.renew_stream = Some(sid);
                self.renew_start_us = now_us;
                self.renew_cert = None;
                self.next_renew_check_us = now_us.saturating_add(5_000_000);
            }
            return Ok(());
        };
        pump_address_transport(live, now_us)?;
        let mut done = false;
        for _ in 0..4 {
            let msg = match read_address_message(live, sid, now_us) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(_) => {
                    close_address(live, sid)?;
                    done = true;
                    break;
                }
            };
            self.progressed = true;
            if let AddrMsg::Assign { certificate } = &msg {
                self.renew_cert = Some(certificate.clone());
            }
            let is_release_res = matches!(msg, AddrMsg::ReleaseResult { .. });
            let rctx = self.edge_renew.as_ref().ok_or("renew context missing")?;
            let corr = rand16_local();
            let owner = self.edge_client_owner.as_mut().ok_or("renew owner missing")?;
            let out = owner
                .drive_lifecycle_message(&msg, &rctx.core, &rctx.directory, &self.spec.access, &self.spec.grant, corr, now_us)
                .map_err(|e| format!("renew drive: {e:?}"))?;
            if let Some(out_msg) = out {
                send_address(live, sid, &out_msg)?;
                pump_address_transport(live, now_us)?;
            }
            if is_release_res {
                self.released_cell.store(true, Ordering::Release);
                close_address(live, sid)?;
                done = true;
                break;
            }
            if owner.phase() == ClientPhase::Active {
                let b = owner.binding().ok_or("missing renewed binding")?;
                let cert = self.renew_cert.take().ok_or("renewed binding without certificate")?;
                // Persist latest cert/ack so subsequent renewals use the
                // advanced epoch client (already persisted by the owner).
                let next_client = renew_client_from_owner(&self.edge_client_owner);
                advance_committed_expiry(&self.expires_cell, b.expires, self.spec.trusted_until_us, now_us);
                let (_permit, new_bundle) = build_new_dynamic_bundle(cert, msg.clone(), rctx, &self.spec.grant, live.epoch, now_us)?;
                live.runtime
                    .session_mut()
                    .map_err(|e| format!("{e:?}"))?
                    .renew_dynamic_lease(&new_bundle, now_us, mono_ms(live.epoch))
                    .map_err(|e| format!("renew_dynamic_lease seal: {e:?}"))?;
                if let Some(next_c) = next_client {
                    edge_renew_active_update(&mut self.edge_renew, next_c);
                }
                close_address(live, sid)?;
                done = true;
                break;
            }
        }
        if !done && now_us.saturating_sub(self.renew_start_us) > 15_000_000 {
            return Err("renew transaction timed out".into());
        }
        if done {
            // The owner consumed the store; take it back for the next turn.
            if let Some(owner) = self.edge_client_owner.take() {
                self.renew_store = Some(owner.into_store());
            }
            self.renew_stream = None;
            // Next at half the remaining lifetime: each renewal costs both ends
            // post-quantum signatures and durable commits.
            let remaining = self.expires_cell.load(Ordering::Acquire).saturating_sub(now_us);
            self.next_renew_check_us = now_us.saturating_add((remaining / 2).max(2_000_000));
        }
        Ok(())
    }
}

/// Longest wait without any event. Packets, frames and control messages wake
/// the owner through descriptors; this only bounds revocation, freshness and
/// renewal checks, which are far slower.
pub const IDLE_WAIT: Duration = Duration::from_millis(5);
/// Wait for sources that have no descriptor (in-memory devices).
const UNPOLLABLE_WAIT: Duration = Duration::from_millis(1);

/// One wait over any number of descriptors.
#[derive(Default)]
pub struct Waiter {
    fds: Vec<libc::pollfd>,
    spurious: u32,
}

impl Waiter {
    pub fn clear(&mut self) {
        self.fds.clear();
    }

    /// Returns the slot to pass to [`Self::is_ready`].
    pub fn add(&mut self, fd: i32, write: bool) -> usize {
        let events = libc::POLLIN | if write { libc::POLLOUT } else { 0 };
        self.fds.push(libc::pollfd { fd, events, revents: 0 });
        self.fds.len() - 1
    }

    pub fn is_ready(&self, slot: usize) -> bool {
        self.fds.get(slot).is_some_and(|fd| fd.revents != 0)
    }

    /// Block until a descriptor is ready or `timeout` passes. `progressed`
    /// tells whether the turn before this wait did any work: a descriptor that
    /// stays readable while its data cannot be taken yet (backpressure) must
    /// not turn the owner into a busy loop, so such waits back off up to 1 ms.
    pub fn wait(&mut self, timeout: Duration, progressed: bool) {
        if progressed {
            self.spurious = 0;
        } else if self.spurious > 1 {
            std::thread::sleep(Duration::from_micros(100 * u64::from(self.spurious.min(10))));
        }
        let limit = libc::timespec {
            #[allow(deprecated)]
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_nsec: timeout.subsec_nanos().into(),
        };
        // SAFETY: `fds` is a live, exclusively borrowed array of its stated
        // length, `limit` outlives the call and a null mask is allowed. The
        // descriptors belong to devices and sockets their owners keep open.
        let ready = unsafe {
            libc::ppoll(self.fds.as_mut_ptr(), self.fds.len() as libc::nfds_t, &raw const limit, std::ptr::null())
        };
        if ready > 0 {
            self.spurious = self.spurious.saturating_add(1);
        } else {
            self.spurious = 0;
            for fd in &mut self.fds {
                fd.revents = 0;
            }
        }
    }
}

/// Time until `wake`, capped; zero when input is already buffered.
pub fn wait_limit(readiness: Readiness, now: Instant, cap: Duration) -> Duration {
    if readiness.ready {
        return Duration::ZERO;
    }
    let cap = if readiness.fd.is_none() { cap.min(UNPOLLABLE_WAIT) } else { cap };
    readiness.wake.map_or(cap, |wake| cap.min(wake.saturating_duration_since(now)))
}

/// Run one sealed `BusinessSession` until lease/session close, error, or
/// `spec.max_duration` elapses, on the calling thread. Used by an Edge and by
/// single-session tests; a multi-session Core multiplexes [`SessionPump`]s.
#[allow(clippy::too_many_arguments)]
pub fn run_session_loop(
    session: BusinessSession,
    tun: TunView,
    spec: SessionLoopSpec,
    edge_renew: Option<EdgeRenewContext>,
    renew_store: Option<RenewStore>,
    mut core_pool: Option<&mut (dyn CorePoolHandler + '_)>,
    mut scheduler: Option<&mut dyn FnMut() -> Result<(), String>>,
    freshness_probe: Option<&mut dyn FnMut(u64) -> bool>,
    authority: Option<LiveAuthorityOptions>,
) -> Result<String, String> {
    let freshness = match freshness_probe {
        Some(probe) => Freshness::Probe(Box::new(probe)),
        None => Freshness::None,
    };
    let mut pump = SessionPump::new(session, tun, spec, edge_renew, renew_store, freshness, authority, None, None)?;
    let mut waiter = Waiter::default();
    loop {
        match pump.step(core_pool.as_deref_mut()) {
            Step::Finished(outcome) => return outcome,
            Step::Alive(progressed) => {
                if let Some(sched) = scheduler.as_mut() {
                    (*sched)()?;
                }
                if progressed {
                    waiter.spurious = 0;
                    continue;
                }
                let now = Instant::now();
                let readiness = pump.readiness(now);
                let mut limit = wait_limit(readiness, now, IDLE_WAIT);
                waiter.clear();
                if let Some(fd) = readiness.fd {
                    waiter.add(fd, readiness.write);
                }
                match pump.tun_fd {
                    Some(fd) => _ = waiter.add(fd, false),
                    None => limit = limit.min(UNPOLLABLE_WAIT),
                }
                waiter.wait(limit, false);
            }
        }
    }
}

fn rand16_local() -> [u8; 16] {
    let mut out = [0u8; 16];
    let _ = openssl::rand::rand_bytes(&mut out);
    if out == [0; 16] { out[0] = 1; }
    out
}

fn renew_client_from_owner(
    owner: &Option<ClientOwner<RenewStore>>,
) -> Option<boreas_tunnel::v4_address_client::AddressClient> {
    owner.as_ref().map(ClientOwner::client_snapshot)
}

fn edge_renew_active_update(
    rctx: &mut Option<EdgeRenewContext>,
    client: boreas_tunnel::v4_address_client::AddressClient,
) {
    if let Some(ctx) = rctx.as_mut() {
        ctx.active_client = client;
    }
}

pub fn close_address(live: &mut LiveSession, id: StreamId) -> Result<(), String> {
    if let Some(pos) = live.address_streams.iter().position(|s| s.stream_id() == id) {
        live.address_streams.remove(pos);
        let now = mono_ms(live.epoch);
        let session = live.runtime.session_mut().map_err(|e| format!("{e:?}"))?;
        if session.is_address(id) {
            let _ = session.finish(id, now);
        }
    }
    Ok(())
}

#[cfg(test)]
mod router_tests {
    use super::*;
    use boreas_tun::VirtualTun;

    fn udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        let mut sum = 0u32;
        for chunk in p[..20].chunks(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes());
        p
    }

    const VIP: Ipv4Addr = Ipv4Addr::new(10, 20, 1, 1);
    const A: Ipv4Addr = Ipv4Addr::new(10, 20, 50, 2);
    const B: Ipv4Addr = Ipv4Addr::new(10, 20, 50, 3);

    fn router(physical: VirtualTun) -> CoreRouter {
        CoreRouter::new(physical, VIP, Arc::default(), Wake::pair().unwrap().0)
    }

    #[test]
    fn routers_on_two_threads_share_one_table_and_wake_only_the_owner() {
        let table = Arc::new(RouteTable::default());
        let ((wake_a, sleep_a), (wake_b, sleep_b)) = (Wake::pair().unwrap(), Wake::pair().unwrap());
        let (tun_a, host) = VirtualTun::try_pair(64, 64, 1500).unwrap();
        let (tun_b, _host_b) = VirtualTun::try_pair(64, 64, 1500).unwrap();
        let mut first = CoreRouter::new(tun_a, VIP, table.clone(), wake_a);
        let mut second = CoreRouter::new(tun_b, VIP, table, wake_b);
        let view_a = first.attach(A).unwrap();
        let TunView::Routed(qb) = second.attach(B).unwrap() else { panic!() };
        assert!(second.attach(A).is_none(), "an address has one owner across threads");

        let readable = |receiver: &WakeReceiver| {
            let mut waiter = Waiter::default();
            let slot = waiter.add(receiver.fd(), false);
            waiter.wait(Duration::ZERO, true);
            waiter.is_ready(slot)
        };
        assert!(sleep_a.may_sleep() && sleep_b.may_sleep());
        // A -> B crosses threads: only B's owner is woken.
        let a_to_b = udp([10, 20, 50, 2], [10, 20, 50, 3], 5, 6);
        view_a.write_packet(&a_to_b).unwrap();
        first.turn().unwrap();
        assert!(readable(&sleep_b) && !readable(&sleep_a));
        sleep_b.awake();
        assert!(!readable(&sleep_b));
        assert!(second.has_queued(B));
        assert_eq!(qb.next_for_peer(), Some(a_to_b.clone()));
        // The device may hand a packet for B to the other thread's queue.
        host.write_packet(&udp([10, 20, 1, 1], [10, 20, 50, 3], 1, 2)).unwrap();
        first.turn().unwrap();
        assert!(qb.next_for_peer().is_some());
        // Work published before a sleep is never slept through.
        view_a.write_packet(&a_to_b).unwrap();
        first.turn().unwrap();
        assert!(!sleep_b.may_sleep());
        // An owner leaving frees the address; a stale handle cannot unbind it.
        let stale = qb.peer.clone();
        second.detach(B);
        assert!(first.attach(B).is_some());
        first.table.unbind(&stale);
        assert!(second.attach(B).is_none());
    }

    #[test]
    fn router_binds_provenance_and_relays_only_to_exact_owner() {
        let (physical, host) = VirtualTun::try_pair(64, 64, 1500).unwrap();
        let mut router = router(physical);
        let TunView::Routed(qa) = router.attach(A).unwrap() else { panic!() };
        let TunView::Routed(qb) = router.attach(B).unwrap() else { panic!() };
        assert!(router.attach(A).is_none(), "one live session per address");
        assert!(router.attach(VIP).is_none(), "the Core VIP is never an Edge");
        assert_eq!(router.session_count(), 2);

        // Host -> A is routed only with the Core VIP as source.
        host.write_packet(&udp([10, 20, 1, 1], [10, 20, 50, 2], 1, 2)).unwrap();
        host.write_packet(&udp([10, 20, 50, 3], [10, 20, 50, 2], 1, 2)).unwrap();
        router.turn().unwrap();
        assert!(qa.next_for_peer().is_some() && !qa.has_packets_for_peer());
        assert_eq!(router.stats().dropped, 1);

        // A -> B relays; A claiming B's source, or targeting itself, drops.
        let a_to_b = udp([10, 20, 50, 2], [10, 20, 50, 3], 5, 6);
        TunView::Routed(qa.clone()).write_packet(&a_to_b).unwrap();
        TunView::Routed(qa.clone()).write_packet(&udp([10, 20, 50, 3], [10, 20, 50, 3], 5, 6)).unwrap();
        TunView::Routed(qa.clone()).write_packet(&udp([10, 20, 50, 2], [10, 20, 50, 2], 5, 6)).unwrap();
        // A -> unknown member: no owner, dropped (never sent to the host).
        TunView::Routed(qa.clone()).write_packet(&udp([10, 20, 50, 2], [10, 20, 50, 9], 5, 6)).unwrap();
        // A -> Core VIP goes to the host stack.
        let a_to_vip = udp([10, 20, 50, 2], [10, 20, 1, 1], 5, 6);
        TunView::Routed(qa.clone()).write_packet(&a_to_vip).unwrap();
        router.turn().unwrap();
        assert_eq!(qb.next_for_peer(), Some(a_to_b));
        assert_eq!(qb.next_for_peer(), None);
        assert_eq!(host.read_packet().unwrap(), Some(a_to_vip));
        assert_eq!(host.read_packet().unwrap(), None);
        assert_eq!(router.stats().relayed, 1);
        assert_eq!(router.stats().dropped, 4);

        // Detach discards queued packets and frees the address.
        router.detach(A);
        assert!(!qa.has_packets_for_peer());
        assert!(router.attach(A).is_some());
    }

    #[test]
    fn routed_queue_is_bounded() {
        let (physical, _host) = VirtualTun::try_pair(4, 4, 1500).unwrap();
        let mut router = router(physical);
        let view = router.attach(A).unwrap();
        let packet = udp([10, 20, 50, 2], [10, 20, 1, 1], 1, 2);
        for _ in 0..SESSION_QUEUE_CAP {
            view.write_packet(&packet).unwrap();
        }
        assert!(matches!(view.write_packet(&packet), Err(TunError::QueueFull)));
    }

    #[test]
    fn relay_scopes_bind_each_side_to_its_own_address() {
        let overlay = OverlayPrefix::new(Ipv4Addr::new(10, 20, 0, 0), 16).unwrap();
        assert!(OverlayPrefix::new(Ipv4Addr::new(10, 20, 0, 1), 16).is_none());
        assert!(!overlay.contains(Ipv4Addr::new(10, 20, 0, 0)));
        assert!(!overlay.contains(Ipv4Addr::new(10, 20, 255, 255)));
        assert!(!overlay.contains(Ipv4Addr::new(10, 21, 0, 1)));
        let edge = Some(RelayScope::EdgeMember { overlay });
        let core = Some(RelayScope::CoreRelay { overlay });
        let outside = Ipv4Addr::new(192, 168, 1, 1);
        // Edge A: sends only from itself, to the Core or another member.
        assert!(addresses_allowed(edge, A, VIP, A, VIP, true));
        assert!(addresses_allowed(edge, A, VIP, A, B, true));
        assert!(!addresses_allowed(edge, A, VIP, B, VIP, true));
        assert!(!addresses_allowed(edge, A, VIP, A, A, true));
        assert!(!addresses_allowed(edge, A, VIP, A, outside, true));
        assert!(addresses_allowed(edge, A, VIP, B, A, false));
        assert!(!addresses_allowed(edge, A, VIP, outside, A, false));
        assert!(!addresses_allowed(edge, A, VIP, B, B, false));
        // Core side of A: wire traffic is always bound to A.
        assert!(addresses_allowed(core, VIP, A, A, VIP, false));
        assert!(addresses_allowed(core, VIP, A, A, B, false));
        assert!(!addresses_allowed(core, VIP, A, B, VIP, false));
        assert!(!addresses_allowed(core, VIP, A, A, outside, false));
        assert!(addresses_allowed(core, VIP, A, B, A, true));
        assert!(addresses_allowed(core, VIP, A, VIP, A, true));
        assert!(!addresses_allowed(core, VIP, A, B, B, true));
        assert!(!addresses_allowed(core, VIP, A, outside, A, true));
        // No relay scope: the exact pair only.
        assert!(addresses_allowed(None, VIP, A, VIP, A, true));
        assert!(!addresses_allowed(None, VIP, A, B, A, true));
    }

    #[test]
    fn shared_freshness_expires_and_revocation_latches() {
        let f = SharedFreshness::new();
        assert_eq!(f.state(10), Some(false));
        f.publish(10, true);
        assert_eq!(f.state(10 + SHARED_FRESHNESS_WINDOW_US - 1), Some(true));
        assert_eq!(f.state(10 + SHARED_FRESHNESS_WINDOW_US), Some(false));
        f.publish(20, false);
        f.publish(30, true);
        assert_eq!(f.state(31), None);
    }

    #[test]
    fn empty_ports_mean_addressed_policy_and_zero_is_refused() {
        assert!(build_acl(VIP, A, &[], &[]).unwrap().is_permit_addressed());
        assert!(build_acl(VIP, A, &[0], &[]).is_err());
        assert!(!build_session_acl(VIP, A, &[51820], &[], true).unwrap().is_permit_addressed());
    }
}

#[cfg(test)]
mod freshness_tests {
    use super::*;
    use boreas_pki::v4_revoke_fence::{Impact, Principal};

    #[test]
    fn cleanup_halts_exact_device_session_and_group_conservatively() {
        let (halt7, _g7) = register_business_revoke(7, 3, [0x59; 16]);
        let (halt8, _g8) = register_business_revoke(8, 1, [0x58; 16]);
        halt_business_impact(&Impact {
            principal: Some(Principal::Device { id: 7, generation: 3 }),
            session: None, fence_generation: 1, duplicate: false,
        }).unwrap();
        assert!(halt7.load(Ordering::SeqCst));
        assert!(!halt8.load(Ordering::SeqCst));
        halt_business_impact(&Impact {
            principal: None, session: Some([0x58; 16]), fence_generation: 2, duplicate: false,
        }).unwrap();
        assert!(halt8.load(Ordering::SeqCst));
        let (halt9, _g9) = register_business_revoke(9, 1, [0x57; 16]);
        halt_business_impact(&Impact {
            principal: Some(Principal::Group { id: [0x44; 16], generation: 1 }),
            session: None, fence_generation: 3, duplicate: false,
        }).unwrap();
        assert!(halt9.load(Ordering::SeqCst), "unknown group membership must fail closed");
    }

    #[test]
    fn committed_expiry_only_moves_forward() {
        let expires = AtomicU64::new(100);
        advance_committed_expiry(&expires, 200, 500, 150);
        assert_eq!(expires.load(Ordering::Acquire), 200);
        advance_committed_expiry(&expires, 180, 500, 150);
        assert_eq!(expires.load(Ordering::Acquire), 200);
        advance_committed_expiry(&expires, 600, 500, 150);
        assert_eq!(expires.load(Ordering::Acquire), 500);
    }
}
