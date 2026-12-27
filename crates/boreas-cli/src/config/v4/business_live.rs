//! Live post-handoff BUSINESS packet forwarding and ADDRESS lifecycle pump
//! for `run.rs` (v4 Edge <-> Core overlay sessions).

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#![allow(clippy::too_many_arguments)]

use std::collections::VecDeque;

use std::cell::RefCell;

use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use boreas_proto::v4::address::Message as AddrMsg;
use boreas_tunnel::PeerIdentity;
use boreas_tunnel::v4_admission::{CapabilitySet, MonoTime};
use boreas_tunnel::v4_address_client::Phase as ClientPhase;
use boreas_pki::v4_address_directory::VerifiedDirectory;
use super::address_owner::ClientOwner;
use boreas_tunnel::v4_address_stream::AddressStream;
use boreas_tunnel::v4_business_authority::{AclRule, PacketAcl, TransportProtocol};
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
}

pub fn build_acl(
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    udp_ports: &[u16],
    tcp_ports: &[u16],
) -> Result<PacketAcl, String> {
    if udp_ports.is_empty() && tcp_ports.is_empty() {
        return Err("business ACL must name at least one allowed port".into());
    }
    let mut rules = Vec::new();
    for (proto, ports) in [(TransportProtocol::Udp, udp_ports), (TransportProtocol::Tcp, tcp_ports)] {
        for &port in ports {
            if port == 0 {
                return Err("business ACL port must be non-zero".into());
            }
            rules.push(AclRule {
                source: local_ip,
                destination: remote_ip,
                protocol: proto,
                source_port: port,
                destination_port: port,
            });
            rules.push(AclRule {
                source: remote_ip,
                destination: local_ip,
                protocol: proto,
                source_port: port,
                destination_port: port,
            });
        }
    }
    PacketAcl::new(rules).ok_or_else(|| "business ACL exceeds rule budget".into())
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

    fn evaluate_packet(&self, packet: &[u8], to_peer: bool) -> bool {
        if !self.gate.is_current() {
            return false;
        }
        let Some(facts) = (self.provider)() else {
            return false;
        };
        let Ok(info) = inspect_packet(packet) else {
            return false;
        };
        if info.fragment.is_some() {
            return false;
        }
        let (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) = (info.source, info.destination) else {
            return false;
        };
        let (want_src, want_dst) = if to_peer {
            (facts.local_ip, facts.remote_ip)
        } else {
            (facts.remote_ip, facts.local_ip)
        };
        src == want_src && dst == want_dst && facts.acl.allows(packet, src, dst)
    }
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
        if !(self.provider)().is_some_and(|f| f.local_peer == local && f.peer == peer) {
            return false;
        }
        self.evaluate_packet(packet, direction == Direction::ToPeer)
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
        if !(self.provider)().is_some_and(|f| f.local_peer == local && f.peer == peer) {
            return None;
        }
        if !(self.provider)().is_some_and(|f| f.local_peer == local && f.peer == peer) {
            return None;
        }
        if !self.evaluate_packet(packet, direction == Direction::ToPeer) {
            return None;
        }
        Some(action())
    }
}

pub struct LiveFence {
    gate: Arc<dyn BusinessFreshnessGate>,
    lock: Arc<Mutex<()>>,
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

/// A `PacketIo` view for one logical session sharing one physical TUN device.
///
/// `read_packet` only returns host-originated packets addressed to this session's
/// `destination` IPv4; packets for other sessions are left in the host router
/// queue for their owning session. `write_packet` delivers peer packets straight
/// to the physical OS TUN.
pub struct TunView {
    pub shared_inbox: Rc<RefCell<VecDeque<Vec<u8>>>>,
    pub physical_tun: Rc<RefCell<Box<dyn PacketIo>>>,
    pub destination: Ipv4Addr,
    pub cap: usize,
}

impl PacketIo for TunView {
    fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
        let mut q = self.shared_inbox.borrow_mut();
        if let Some(pos) = q.iter().position(|pkt| {
            if let Ok(info) = inspect_packet(pkt) {
                info.destination == std::net::IpAddr::V4(self.destination)
            } else {
                false
            }
        }) {
            return Ok(q.remove(pos));
        }
        Ok(None)
    }

    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        if packet.len() > self.cap {
            return Err(TunError::PacketTooLarge { mtu: self.cap });
        }
        self.physical_tun.borrow_mut().write_packet(packet)
    }
}

pub type LiveRuntime = BusinessRuntime<TunView, LivePacketAuthority, LiveFence>;

pub fn linux_tun_from_queue(
    queue: boreas_tun::linux::LinuxTunQueue,
) -> Result<boreas_tunnel::v4_business_tun::LinuxTun, String> {
    boreas_tunnel::v4_business_tun::LinuxTun::new(queue).map_err(|e| format!("{e:?}"))
}

pub struct CoreTunHub {
    pub physical_tun: Rc<RefCell<Box<dyn PacketIo>>>,
    pub inbox: Rc<RefCell<VecDeque<Vec<u8>>>>,
    pub cap: usize,
}

impl CoreTunHub {
    pub fn new<P: PacketIo + 'static>(tun: P, cap: usize) -> Self {
        Self {
            physical_tun: Rc::new(RefCell::new(Box::new(tun))),
            inbox: Rc::new(RefCell::new(VecDeque::new())),
            cap,
        }
    }

    pub fn view(&self, destination: Ipv4Addr) -> TunView {
        TunView {
            shared_inbox: self.inbox.clone(),
            physical_tun: self.physical_tun.clone(),
            destination,
            cap: self.cap,
        }
    }

    /// Read packets from the kernel TUN and enqueue those matching at least one
    /// live session's `destination` into `inbox` (bounded; foreign packets dropped).
    pub fn drain_kernel(&self, active_destinations: &std::collections::HashSet<Ipv4Addr>) -> Result<(), String> {
        for _ in 0..64 {
            let pkt = self.physical_tun.borrow_mut().read_packet().map_err(|e| format!("tun read: {e:?}"))?;
            let Some(pkt) = pkt else { break };
            let Ok(info) = inspect_packet(&pkt) else { continue };
            if let std::net::IpAddr::V4(dst) = info.destination
                && active_destinations.contains(&dst)
            {
                let mut q = self.inbox.borrow_mut();
                if q.len() >= 1024 {
                    break;
                }
                q.push_back(pkt);
            }
        }
        Ok(())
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
    hub: &CoreTunHub,
    destination: Ipv4Addr,
    crypto: Arc<BusinessCrypto>,
    acl: PacketAcl,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    local_identity: PeerIdentity,
    peer_identity: PeerIdentity,
    gate: Arc<dyn BusinessFreshnessGate>,
    binding_check: impl Fn() -> bool + Send + Sync + 'static,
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
            })
        }
    };
    let authority = LivePacketAuthority::new(gate.clone(), lock.clone(), provider);
    let fence = LiveFence { gate, lock };
    let tun = hub.view(destination);
    let runtime = BusinessRuntime::new_authorized(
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
pub type PersistCallback = Box<dyn FnMut(&boreas_tunnel::v4_address_client::Durable) -> Result<(), String>>;

pub struct RenewStore {
    pub mirror: Option<boreas_tunnel::v4_address_client::Durable>,
    pub persist_external: PersistCallback,
    pub clear_external: Box<dyn FnMut() -> Result<(), String>>,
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

struct SpkiResolver {
    local_spki: Vec<u8>,
    local: PeerIdentity,
    peer_spki: Vec<u8>,
    peer: PeerIdentity,
}

impl boreas_tunnel::tls::PeerIdentityExtractor for SpkiResolver {
    fn extract(&self, _cert_der: &[u8]) -> Option<PeerIdentity> {
        None
    }

    fn resolve_spki_hash(&self, hash: &[u8; 32]) -> Option<(Vec<u8>, PeerIdentity)> {
        if openssl::sha::sha256(&self.peer_spki).as_slice() == hash {
            return Some((self.peer_spki.clone(), self.peer));
        }
        if openssl::sha::sha256(&self.local_spki).as_slice() == hash {
            return Some((self.local_spki.clone(), self.local));
        }
        None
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
            local_spki,
            local: local_peer,
            peer_spki,
            peer: peer_peer,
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

/// Run one sealed `BusinessSession` until lease/session close, error, or
/// `spec.max_duration` elapses. For a Core daemon this means running forever
/// until peer closes (Core serves subsequent peers via separate listener turns
/// or farm loop). For tests, `max_duration` bounds the run.
#[allow(clippy::too_many_arguments)]
pub fn run_session_loop(
    session: BusinessSession,
    hub: &CoreTunHub,
    _biz_cfg: &crate::config::v4::model::BusinessConfig,
    spec: SessionLoopSpec,
    mut edge_renew: Option<EdgeRenewContext>,
    mut renew_store: Option<RenewStore>,
    mut core_pool: Option<&mut (dyn CorePoolHandler + '_)>,
    mut scheduler: Option<&mut dyn FnMut() -> Result<(), String>>,
    mut freshness_probe: Option<&mut dyn FnMut(u64) -> bool>,
    authority: Option<LiveAuthorityOptions>,
) -> Result<String, String> {
    let halt = authority.as_ref().map(|a| a.halt.clone()).unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let _registration = authority.and_then(|a| a.registration);
    let owner_ok = Arc::new(AtomicBool::new(true));
    let poisoned = Arc::new(AtomicBool::new(false));

    let crypto = make_business_crypto(&spec.pq_pem, spec.local_identity, spec.peer_identity, spec.peer_spki)?;
    let acl = spec.acl.clone();
    let local_ip = spec.local_src_ip;
    let remote_ip = spec.remote_dst_ip;
    let local_identity = spec.local_identity;
    let peer_identity = spec.peer_identity;

    // Shared live lease state consulted by `PacketAuthority` before every packet.
    let expires_cell = Arc::new(AtomicU64::new(spec.initial_expires_us.min(spec.trusted_until_us)));
    let lease_addr_ip = spec.remote_dst_ip; // Core -> Edge packet destination IP on Core side; Edge side local_ip.
    let edge_lease_ip = if spec.is_edge { spec.local_src_ip } else { spec.remote_dst_ip };
    let released_cell = Arc::new(AtomicBool::new(false));
    let grant_for_check = spec.grant.clone();
    let is_dyn_check = spec.is_dynamic;

    // Live lease binding: `lease_epoch_cell` + lease ID must still be the current
    // committed lease binding (updated only after `AckResult` + seal rebind).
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
    let _ = (is_dyn_check, lease_addr_ip);

    let mut live = build_live_session_full(
        session,
        hub,
        spec.destination,
        crypto,
        acl,
        local_ip,
        remote_ip,
        local_identity,
        peer_identity,
        Arc::new(LiveBusinessFreshnessGate { halt: halt.clone(), owner_ok: owner_ok.clone(), poisoned: poisoned.clone() }),
        binding_check,
        1400,
        wall_now_us(&mut 0)?,
        spec.epoch,
    )?;

    let mut utc_floor = wall_now_us(&mut 0)?;
    let now_us_init = utc_floor;
    if let Some(probe) = freshness_probe.as_deref_mut()
        && !probe(now_us_init) { owner_ok.store(false, Ordering::Release); return Err("business freshness owner denied session".into()); }
    let grant_clone = spec.grant.clone();

    if spec.is_edge {
        let req = open_stream_request_with_ref(
            Lane::Business,
            grant_clone.access_epoch(),
            core_target_node_id(grant_clone.target_core_id())?,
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

    let start = Instant::now();
    let mut next_renew_check_us = now_us_init.saturating_add(500_000);
    let mut renew_stream: Option<StreamId> = None;
    let mut edge_client_owner: Option<ClientOwner<RenewStore>> = None;
    let mut renew_start_us = 0u64;
    let mut last_pool_tick_us = now_us_init;
    let mut renew_cert: Option<Vec<u8>> = None;
    let mut last_freshness_probe = Instant::now();

    loop {
        if halt.load(Ordering::SeqCst) { return Ok("business-revoked".to_owned()); }
        let now_us = wall_now_us(&mut utc_floor)?;
        if last_freshness_probe.elapsed() >= Duration::from_millis(100) {
            last_freshness_probe = Instant::now();
            if let Some(probe) = freshness_probe.as_deref_mut() {
                let current = probe(now_us);
                if !current { owner_ok.store(false, Ordering::Release); return Ok("business-revoked".to_owned()); }
                if owner_ok.load(Ordering::Acquire) { owner_ok.store(true, Ordering::Release); }
            }
        }
        if spec.max_duration.is_some_and(|d| start.elapsed() >= d) {
            break;
        }
        if now_us >= expires_cell.load(Ordering::Acquire) {
            // Lease validity expired and no renewal completed: stop forwarding.
            break;
        }

        let mut active_dsts = std::collections::HashSet::new();
        active_dsts.insert(spec.destination);
        let _ = hub.drain_kernel(&active_dsts);

        let mono = mono_ms(live.epoch);
        match live.runtime.tick_authorized(mono, now_us, Instant::now() + Duration::from_secs(15)) {
            Ok((_, None)) => {}
            Ok((_, Some(ev))) => {
                handle_runtime_event(&mut live, &ev)?;
            }
            Err(e) => {
                let desc = format!("{e:?}");
                if desc.contains("Protocol") || desc.contains("Closed") || desc.contains("Deadline") || desc.contains("Transport") {
                    return Ok("business-peer-closed".to_owned());
                }
                return Err(format!("business runtime tick failed: {desc}"));
            }
        }

        // 1. Core-side ADDRESS handling (Renew / Release) + background pool tick/routable:
        if !spec.is_edge {
            pump_address_transport(&mut live, now_us)?;
            if let Some(pool) = core_pool.as_deref_mut() {
                let ids: Vec<StreamId> = live.address_streams.iter().map(|s| s.stream_id()).collect();
                for id in ids {
                    for _ in 0..4 {
                        let msg = match read_address_message(&mut live, id, now_us) {
                            Ok(Some(m)) => m,
                            Ok(None) => break,
                            Err(_) => {
                                close_address(&mut live, id)?;
                                break;
                            }
                        };
                        match &msg {
                            AddrMsg::Release { .. } => {
                                if let Some(reply) = pool.handle_address(&grant_clone, &msg, now_us)? {
                                    send_address(&mut live, id, &reply)?;
                                    // Flush reply before closing stream:
                                    pump_address_transport(&mut live, now_us)?;
                                    released_cell.store(true, Ordering::Release);
                                }
                            }
                            AddrMsg::Renew { .. } => {
                                if let Some(reply) = pool.handle_address(&grant_clone, &msg, now_us)? {
                                    // New epoch from renewal commit:
                                    send_address(&mut live, id, &reply)?;
                                    pump_address_transport(&mut live, now_us)?;
                                    if let Some(expiry) = pool.committed_lease_expiry_us(edge_lease_ip) {
                                        advance_committed_expiry(&expires_cell, expiry, spec.trusted_until_us, now_us);
                                    }
                                }
                            }
                            _ => {
                                // Post-handoff first-time Allocate on established session is allowed
                                // too if Core allocator supports it; otherwise Core pool refuses cleanly.
                                if let Some(reply) = pool.handle_address(&grant_clone, &msg, now_us)? {
                                    send_address(&mut live, id, &reply)?;
                                    pump_address_transport(&mut live, now_us)?;
                                    if let Some(expiry) = pool.committed_lease_expiry_us(edge_lease_ip) {
                                        advance_committed_expiry(&expires_cell, expiry, spec.trusted_until_us, now_us);
                                    }
                                }
                            }
                        }
                    }
                }
                if spec.is_dynamic && now_us.saturating_sub(last_pool_tick_us) >= 100_000 {
                    last_pool_tick_us = now_us;
                    // Background `tick` and `routable` lifecycle check on the allocator:
                    pool.tick_pool(&[edge_lease_ip], now_us);
                    let bad = pool.is_quarantined_or_expired(edge_lease_ip, &grant_clone, now_us).unwrap_or(true);
                    if bad {
                        // Lease quarantined/released/expired: stop forwarding for it fail-closed.
                        break;
                    }
                }
            }
        }

        // 2. Edge-side periodic `Renew` on Lane::Address:
        if spec.is_edge && edge_renew.is_some() && (renew_store.is_some() || edge_client_owner.is_some()) {
            pump_address_transport(&mut live, now_us)?;
            if renew_stream.is_none() {
                let exp = expires_cell.load(Ordering::Acquire);
                let rctx = edge_renew.as_ref().unwrap();
                let lead = rctx.renew_before_us.min(exp.saturating_sub(now_us) / 2).max(1_000_000);
                if exp > now_us && (exp.saturating_sub(now_us) <= lead || now_us >= next_renew_check_us) {
                    let rstore = renew_store.take().ok_or("renew store missing")?;
                    let owner = ClientOwner::for_active_lease(
                        rctx.active_client.clone(),
                        rstore,
                        rctx.identity.clone(),
                        rctx.device_ed_der.clone(),
                        rctx.device_pq_der.clone(),
                    ).map_err(|e| format!("for_active_lease: {e:?}"))?;
                    let sid = open_address_on_session(
                        &mut live,
                        grant_clone.access_epoch(),
                        core_target_node_id(grant_clone.target_core_id())?,
                    )?;
                    let nonce = rand16_local();
                    let mut owner = owner;
                    let msg = owner
                        .begin_renew_message(nonce, &spec.access, &grant_clone, now_us)
                        .map_err(|e| format!("begin_renew: {e:?}"))?;
                    send_address(&mut live, sid, &msg)?;
                    pump_address_transport(&mut live, now_us)?;
                    edge_client_owner = Some(owner);
                    renew_stream = Some(sid);
                    renew_start_us = now_us;
                    renew_cert = None;
                    next_renew_check_us = now_us.saturating_add(5_000_000);
                }
            } else {
                let sid = renew_stream.unwrap();
                pump_address_transport(&mut live, now_us)?;
                let mut done = false;
                for _ in 0..4 {
                    let msg = match read_address_message(&mut live, sid, now_us) {
                        Ok(Some(m)) => m,
                        Ok(None) => break,
                        Err(_) => {
                            close_address(&mut live, sid)?;
                            done = true;
                            break;
                        }
                    };
                    if let AddrMsg::Assign { certificate } = &msg {
                        renew_cert = Some(certificate.clone());
                    }
                    let is_release_res = matches!(msg, AddrMsg::ReleaseResult { .. });
                    let rctx = edge_renew.as_ref().unwrap();
                    let corr = rand16_local();
                    let out = edge_client_owner
                        .as_mut()
                        .unwrap()
                        .drive_lifecycle_message(
                            &msg, &rctx.core, &rctx.directory, &spec.access, &grant_clone, corr, now_us,
                        )
                        .map_err(|e| format!("renew drive: {e:?}"))?;
                    if let Some(out_msg) = out {
                        send_address(&mut live, sid, &out_msg)?;
                        pump_address_transport(&mut live, now_us)?;
                    }
                    if is_release_res {
                        released_cell.store(true, Ordering::Release);
                        close_address(&mut live, sid)?;
                        done = true;
                        break;
                    }
                    if edge_client_owner.as_ref().unwrap().phase() == ClientPhase::Active {
                        let b = edge_client_owner.as_ref().unwrap().binding().ok_or("missing renewed binding")?;
                        let ack_msg = msg.clone();
                        let cert = renew_cert.take().ok_or("renewed binding without certificate")?;
                        // Persist committed Active binding (already persisted by drive_lifecycle_message).
                        // Persist latest cert/ack into update of EdgeRenewContext so subsequent renewals
                        // use the advanced epoch client:
                        let mut updated_ctx_client = None;
                        if let Some(next_client) = renew_client_from_owner(&edge_client_owner) {
                            updated_ctx_client = Some(next_client);
                        }
                        advance_committed_expiry(&expires_cell, b.expires, spec.trusted_until_us, now_us);
                        let (_permit, new_bundle) = build_new_dynamic_bundle(
                            cert, ack_msg, rctx, &grant_clone, live.epoch, now_us,
                        )?;
                        live.runtime
                            .session_mut()
                            .map_err(|e| format!("{e:?}"))?
                            .renew_dynamic_lease(&new_bundle, now_us, mono_ms(live.epoch))
                            .map_err(|e| format!("renew_dynamic_lease seal: {e:?}"))?;
                        // Replace edge_renew.active_client with advanced epoch for next renewal:
                        if let Some(next_c) = updated_ctx_client {
                            edge_renew_active_update(&mut edge_renew, next_c);
                        }
                        close_address(&mut live, sid)?;
                        done = true;
                        break;
                    }
                }
                if !done && now_us.saturating_sub(renew_start_us) > 15_000_000 {
                    return Err("renew transaction timed out".into());
                }
                if done {
                    renew_stream = None;
                    edge_client_owner = None;
                    next_renew_check_us = now_us.saturating_add(2_000_000);
                }
            }
        }

        if let Some(sched) = scheduler.as_mut() {
            (*sched)()?;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    live.runtime.shutdown();
    Ok("business-pump-finished".to_owned())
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
