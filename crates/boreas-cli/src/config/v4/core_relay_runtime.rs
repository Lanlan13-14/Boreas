#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

// Cross-Core BUSINESS relay runtime (direct neighbour only).
//
// Authority is ONLY a [`VerifiedCoreRelayGrant`] (NetworkRoot dual-signed,
// Task A): both endpoint core ids/generations/hop-key SPKI digests, the
// signed allocator epochs, the exact signed address ranges and the signed
// validity interval. A Core operational role, a bare core id, directory
// ownership or an endpoint NEVER authorizes relay.
//
// Data semantics (matches the existing worker model): `CoreRouter` already
// handles plaintext IPv4 — Edge<->Core BUSINESS decrypts at the home Core,
// packets enter the router as plaintext, then are re-sealed per destination
// Edge session. There is no Edge<->Edge E2E. The relay BUSINESS stream is a
// separate authenticated PQ-encrypted Core<->Core leg between the two Core
// identities (`BusinessCrypto` + TLS record layer): plaintext exists only
// inside each Core and the wire between Cores is never bare. On delivery
// the receiving Edge session still applies its own `LivePacketAuthority`
// (ACL + live address authority).
//
// Scope limits, stated plainly: direct neighbours only. A packet received
// over a relay link is NEVER forwarded again to a third Core (no multi-hop,
// no relay-of-relay, so no loop can form); a packet whose directory owner
// is not the grant's peer is `UnsupportedMultiHop`/dropped, never written
// to the host TUN. Full multi-hop / star topologies are NOT supported by
// this runtime; a fully meshed set of direct-neighbour grants works.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;

use boreas_pki::v4_address_directory::VerifiedDirectory;
use boreas_pki::v4_core_relay::{RelayHeads, VerifiedCoreRelayGrant};

/// Bounded per-peer relay queues (packets). RouteTable's edge queues use
/// `SESSION_QUEUE_CAP`; relay queues are deliberately smaller so a dead or
/// slow peer cannot grow memory without bound.
pub const RELAY_QUEUE_CAP: usize = 1024;
/// Never queue a relay frame larger than the TUN MTU the sessions use.
pub const RELAY_MAX_PACKET: usize = 4096;
/// Maximum distinct peer Cores one runtime may track (bounded allocation).
pub const RELAY_MAX_PEERS: usize = 16;

/// Why a packet was refused. All fail closed (drop), never TUN injection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayDrop {
    /// No verified grant for this peer/direction (includes never-authorized).
    NoGrant,
    /// Grant outside its signed validity window at `now`.
    Expired,
    /// Grant rolled back (sequence regression / equivocation).
    Rollback,
    /// Grant no longer matches the current verified directory.
    DirectoryMismatch,
    /// Directory owner is not the grant's peer (non-neighbour multi-hop).
    UnsupportedMultiHop,
    /// Source/destination outside the signed grant ranges.
    OutOfSignedRange,
    /// Peer link is down; queued packets are discarded, new ones refused.
    DeadPeer,
    /// Bounded queue full.
    QueueFull,
    /// Malformed/oversized packet.
    BadPacket,
}

/// Granted plan for one outbound packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayPlan {
    pub peer_core: u8,
    pub grant_hash: [u8; 32],
}

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayStats {
    pub outbound_queued: u64,
    pub inbound_delivered: u64,
    pub dropped_no_grant: u64,
    pub dropped_expired: u64,
    pub dropped_rollback: u64,
    pub dropped_directory: u64,
    pub dropped_multihop: u64,
    pub dropped_range: u64,
    pub dropped_dead_peer: u64,
    pub dropped_queue_full: u64,
    pub dropped_bad_packet: u64,
}

struct PeerLink {
    grant: VerifiedCoreRelayGrant,
    /// Outbound packets waiting for the relay BUSINESS stream to send.
    out: VecDeque<Vec<u8>>,
    /// Inbound packets already range-checked, waiting for local delivery.
    inbound: VecDeque<Vec<u8>>,
    alive: bool,
}

/// Relay state for ONE local Core. Owned by the Core router thread; grants
/// enter only through [`Self::install_grants`] as verified objects.
pub struct CoreRelayRuntime {
    local_core: u8,
    local_generation: u64,
    local_spki: [u8; 32],
    peers: HashMap<u8, PeerLink>,
    heads: RelayHeads,
    directory: Option<VerifiedDirectory>,
    stats: RelayStats,
}

impl CoreRelayRuntime {
    /// Build with this Core's authenticated identity facts. The SPKI digest
    /// is `sha256(peer hop-key SPKI DER)` of OUR hop key as pinned in grants;
    /// callers derive it from our provisioned hop key, never from the wire.
    pub fn new(local_core: u8, local_generation: u64, local_spki: [u8; 32]) -> Self {
        Self {
            local_core,
            local_generation,
            local_spki,
            peers: HashMap::new(),
            heads: RelayHeads::new(),
            directory: None,
            stats: RelayStats::default(),
        }
    }

    /// Install verified grants. A grant is kept only if it names this exact
    /// local endpoint (`matches_pair`), passes the rollback heads, and — when
    /// a directory is already applied — `verify_directory`. Anything else is
    /// refused and any previous link for that peer is torn down. Returns the
    /// number of grants accepted. Bounded by [`RELAY_MAX_PEERS`].
    pub fn install_grants(&mut self, grants: Vec<VerifiedCoreRelayGrant>) -> usize {
        let mut accepted = 0;
        for grant in grants {
            let b = grant.body();
            let peer = b.peer_core;
            let pair_ok = b.local_core == self.local_core
                && grant.matches_pair(
                    self.local_core,
                    self.local_generation,
                    self.local_spki,
                    peer,
                    b.peer_generation,
                    b.peer_spki,
                );
            let dir_ok = match &self.directory {
                None => true,
                Some(dir) => grant.verify_directory(dir).is_ok(),
            };
            let heads = self.heads.clone();
            let heads_ok = heads.check(&grant).is_ok() && self.heads.observe(&grant).is_ok();
            if pair_ok && dir_ok && heads_ok && (self.peers.contains_key(&peer) || self.peers.len() < RELAY_MAX_PEERS) {
                self.peers.insert(
                    peer,
                    PeerLink { grant, out: VecDeque::new(), inbound: VecDeque::new(), alive: false },
                );
                accepted += 1;
            } else {
                self.peers.remove(&peer);
            }
        }
        accepted
    }

    /// Apply the current verified directory. Grants failing
    /// `verify_directory` lose their link immediately (queued packets for
    /// that peer are discarded, never delivered).
    pub fn apply_directory(&mut self, directory: VerifiedDirectory) {
        let mut dead = Vec::new();
        for (peer, link) in &self.peers {
            if link.grant.verify_directory(&directory).is_err() {
                dead.push(*peer);
            }
        }
        for peer in dead {
            self.peers.remove(&peer);
            self.stats.dropped_directory += 1;
        }
        self.directory = Some(directory);
    }

    /// Directory owner core for `dst`, when a directory is applied. Uses the
    /// signed ranges via `owns` probes over the known peer/local cores —
    /// the directory API exposes no range iterator, so callers' peer set is
    /// the probe set; unknown dst => `None` (fail closed).
    fn directory_owner(&self, dst: Ipv4Addr) -> Option<u8> {
        let dir = self.directory.as_ref()?;
        for peer in self.peers.keys() {
            if self.peer_owns(dir, *peer, dst) {
                return Some(*peer);
            }
        }
        if self.peer_owns(dir, self.local_core, dst) {
            return Some(self.local_core);
        }
        None
    }

    fn peer_owns(&self, dir: &VerifiedDirectory, core: u8, dst: Ipv4Addr) -> bool {
        // `owns` needs the allocator epoch; take it from the peer's grant.
        let epoch = if core == self.local_core {
            self.peers.values().next().map(|l| l.grant.body().local_allocator_epoch)
        } else {
            self.peers.get(&core).map(|l| l.grant.body().peer_allocator_epoch)
        };
        match epoch {
            Some(epoch) => match boreas_pki::v4_lease::LeaseAddress::new(dst) {
                Ok(addr) => dir.owns(core, epoch, addr),
                Err(_) => false,
            },
            None => false,
        }
    }

    /// Directory itself within its signed validity at wall-clock now,
    /// and every installed grant still verifies against it.
    pub fn directory_live_now(&self) -> bool {
        let Some(now) = trusted_utc_us() else { return false };
        match &self.directory {
            Some(dir) => {
                let (nb, exp) = dir.validity();
                now >= nb && now < exp && self.peers.values().all(|l| l.grant.verify_directory(dir).is_ok())
            }
            None => false,
        }
    }

    /// Mark a peer link up/down. Down discards both queues (stale packets
    /// must never be replayed onto a reconnected link) and refuses new work.
    pub fn set_peer_alive(&mut self, peer_core: u8, alive: bool) {
        if let Some(link) = self.peers.get_mut(&peer_core) {
            if !alive {
                link.out.clear();
                link.inbound.clear();
            }
            link.alive = alive;
        }
    }

    pub fn peer_alive(&self, peer_core: u8) -> bool {
        self.peers.get(&peer_core).is_some_and(|l| l.alive)
    }

    /// The verified grant for a peer (cloned; authorization facts only).
    pub fn peers_grant(&self, peer_core: u8) -> Option<VerifiedCoreRelayGrant> {
        self.peers.get(&peer_core).map(|l| l.grant.clone())
    }

    pub fn has_grant(&self, peer_core: u8) -> bool {
        self.peers.contains_key(&peer_core)
    }

    pub fn local_core_id(&self) -> u8 {
        self.local_core
    }

    /// Drop every grant whose signed validity does not contain `now`
    /// (called on the router cadence; expiry is also checked per packet).
    pub fn expire_grants(&mut self, now: u64) {
        let dead: Vec<u8> = self
            .peers
            .iter()
            .filter(|(_, l)| {
                let (nb, exp) = l.grant.validity();
                now < nb || now >= exp
            })
            .map(|(p, _)| *p)
            .collect();
        for peer in dead {
            self.peers.remove(&peer);
            self.stats.dropped_expired += 1;
        }
    }

    /// Plan one outbound (local Edge -> peer Core) packet. Local-miss only:
    /// the directory owner of `dst` must be exactly the grant's peer core,
    /// `src` must be in the signed local range and `dst` in the signed peer
    /// range (`permits(..., outbound=true)`). No plan => caller drops.
    pub fn plan_outbound(&self, src: Ipv4Addr, dst: Ipv4Addr, now: u64) -> Result<RelayPlan, RelayDrop> {
        let Some(owner) = self.directory_owner(dst) else {
            return Err(RelayDrop::UnsupportedMultiHop);
        };
        if owner == self.local_core {
            // Should have been a local Edge queue hit upstream; a relay plan
            // for a local address would loop. Refuse.
            return Err(RelayDrop::UnsupportedMultiHop);
        }
        let Some(link) = self.peers.get(&owner) else {
            return Err(RelayDrop::NoGrant);
        };
        if !link.alive {
            return Err(RelayDrop::DeadPeer);
        }
        let (nb, exp) = link.grant.validity();
        if now < nb || now >= exp {
            return Err(RelayDrop::Expired);
        }
        if !link.grant.permits(src, dst, true, now) {
            return Err(RelayDrop::OutOfSignedRange);
        }
        Ok(RelayPlan { peer_core: owner, grant_hash: link.grant.hash() })
    }

    /// Queue one outbound packet for the peer's relay stream (bounded).
    /// Addresses are parsed from the packet itself; a caller's claim can
    /// never widen the signed ranges.
    pub fn enqueue_outbound(&mut self, packet: Vec<u8>, now: u64) -> Result<(), RelayDrop> {
        if packet.is_empty() || packet.len() > RELAY_MAX_PACKET {
            self.stats.dropped_bad_packet += 1;
            return Err(RelayDrop::BadPacket);
        }
        let Some((src, dst)) = packet_addresses(&packet) else {
            self.stats.dropped_bad_packet += 1;
            return Err(RelayDrop::BadPacket);
        };
        let plan = self.plan_outbound(src, dst, now);
        let plan = match plan {
            Ok(p) => p,
            Err(drop) => {
                match drop {
                    RelayDrop::NoGrant => self.stats.dropped_no_grant += 1,
                    RelayDrop::Expired => self.stats.dropped_expired += 1,
                    RelayDrop::UnsupportedMultiHop => self.stats.dropped_multihop += 1,
                    RelayDrop::OutOfSignedRange => self.stats.dropped_range += 1,
                    RelayDrop::DeadPeer => self.stats.dropped_dead_peer += 1,
                    _ => {}
                }
                return Err(drop);
            }
        };
        let link = self.peers.get_mut(&plan.peer_core).expect("planned peer exists");
        if link.out.len() >= RELAY_QUEUE_CAP {
            self.stats.dropped_queue_full += 1;
            return Err(RelayDrop::QueueFull);
        }
        link.out.push_back(packet);
        self.stats.outbound_queued += 1;
        Ok(())
    }

    /// Accept one inbound relay packet (peer Core -> local Edge).
    /// `peer_identity_ok` must be the caller's conclusion that this packet
    /// arrived on the authenticated relay link whose peer facts match the
    /// grant (`matches_pair` for the exchange peer). Range check is the
    /// exact reverse of outbound. Accepted packets wait in a bounded queue;
    /// delivery goes ONLY to the exact local Edge queue (see
    /// [`Self::poll_inbound_for`]), never to the host TUN. A second relay is
    /// never chained: inbound packets are never re-planned outbound.
    pub fn accept_inbound(
        &mut self,
        peer_core: u8,
        peer_identity_ok: bool,
        packet: Vec<u8>,
        now: u64,
    ) -> Result<(), RelayDrop> {
        if packet.is_empty() || packet.len() > RELAY_MAX_PACKET {
            self.stats.dropped_bad_packet += 1;
            return Err(RelayDrop::BadPacket);
        }
        let Some((src, dst)) = packet_addresses(&packet) else {
            self.stats.dropped_bad_packet += 1;
            return Err(RelayDrop::BadPacket);
        };
        let Some(link) = self.peers.get(&peer_core) else {
            self.stats.dropped_no_grant += 1;
            return Err(RelayDrop::NoGrant);
        };
        if !peer_identity_ok || !link.alive {
            self.stats.dropped_dead_peer += 1;
            return Err(RelayDrop::DeadPeer);
        }
        let (nb, exp) = link.grant.validity();
        if now < nb || now >= exp {
            self.stats.dropped_expired += 1;
            return Err(RelayDrop::Expired);
        }
        if !link.grant.permits(src, dst, false, now) {
            self.stats.dropped_range += 1;
            return Err(RelayDrop::OutOfSignedRange);
        }
        // Destination must be locally owned per the directory, so a peer
        // cannot inject arbitrary host addresses through the relay.
        if self.directory_owner(dst) != Some(self.local_core) {
            self.stats.dropped_directory += 1;
            return Err(RelayDrop::DirectoryMismatch);
        }
        let link = self.peers.get_mut(&peer_core).expect("peer exists");
        if link.inbound.len() >= RELAY_QUEUE_CAP {
            self.stats.dropped_queue_full += 1;
            return Err(RelayDrop::QueueFull);
        }
        link.inbound.push_back(packet);
        self.stats.inbound_delivered += 1;
        Ok(())
    }

    /// Drain queued outbound packets for `peer_core` (to the relay stream).
    pub fn take_outbound(&mut self, peer_core: u8, max: usize) -> Vec<Vec<u8>> {
        match self.peers.get_mut(&peer_core) {
            Some(link) if link.alive => link.out.drain(..link.out.len().min(max)).collect(),
            _ => Vec::new(),
        }
    }

    /// Drain inbound packets whose destination is exactly `local_edge`.
    /// Packets for other destinations stay queued (the caller's Edge attach
    /// check decides); nothing here can reach the host TUN.
    pub fn poll_inbound_for(&mut self, peer_core: u8, local_edge: Ipv4Addr) -> Vec<Vec<u8>> {
        let Some(link) = self.peers.get_mut(&peer_core) else {
            return Vec::new();
        };
        let mut keep = VecDeque::with_capacity(link.inbound.len());
        let mut take = Vec::new();
        while let Some(pkt) = link.inbound.pop_front() {
            match packet_addresses(&pkt) {
                Some((_, dst)) if dst == local_edge => take.push(pkt),
                _ => keep.push_back(pkt),
            }
        }
        link.inbound = keep;
        take
    }

    pub fn queued_outbound(&self, peer_core: u8) -> usize {
        self.peers.get(&peer_core).map_or(0, |l| l.out.len())
    }

    pub fn stats(&self) -> RelayStats {
        self.stats
    }
}

fn packet_addresses(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let info = boreas_tun::inspect_packet(packet).ok()?;
    match (info.source, info.destination) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => Some((src, dst)),
        _ => None,
    }
}


/// Per-packet authority for the relay BUSINESS leg: re-evaluates the
/// signed grant ranges + validity + directory owner from the exact packet
/// bytes on every packet (never cached). Used as the `PacketAuthority`
/// of the Core<->Core `BusinessPackets` worker.
pub struct RelayPacketAuthority {
    runtime: std::sync::Arc<std::sync::Mutex<CoreRelayRuntime>>,
    peer_core: u8,
    gate: crate::config::v4::relay_controller::RelayGate,
}

impl RelayPacketAuthority {
    pub fn new(runtime: std::sync::Arc<std::sync::Mutex<CoreRelayRuntime>>, peer_core: u8, gate: crate::config::v4::relay_controller::RelayGate) -> Self {
        Self { runtime, peer_core, gate }
    }
}

/// Decode the authenticated `PeerIdentity`'s home Core id from its node id
/// (`((core-1) << 8) | vip_octet`). Returns `None` for non-Core roles or an
/// out-of-range slot — the identity itself comes from the verified exchange,
/// never from a packet or a HELLO claim.
fn peer_identity_core(peer: boreas_tunnel::PeerIdentity) -> Option<u8> {
    if peer.role != boreas_crypto::NodeRole::Core {
        return None;
    }
    let core = (peer.node_id >> 8).checked_add(1)?;
    if core == 0 || core > 16 {
        return None;
    }
    Some(core as u8)
}

impl boreas_tunnel::v4_business_packet::PacketAuthority for RelayPacketAuthority {
    fn current(&self, local: boreas_tunnel::PeerIdentity, peer: boreas_tunnel::PeerIdentity) -> bool {
        if !self.gate.is_live() {
            return false;
        }
        // The authenticated peer identity must BE the grant peer, and the
        // local identity must be this Core. Anything else is a substituted
        // session and fails closed.
        if peer_identity_core(peer) != Some(self.peer_core) {
            return false;
        }
        // Poisoned mutex: deny, never recover into a half-updated state.
        // The local Core id is read from the locked runtime itself (the
        // authority's source of truth), never a cached/default value.
        let rt = match self.runtime.lock() { Ok(g) => g, Err(_) => return false };
        if peer_identity_core(local) != Some(rt.local_core) {
            return false;
        }
        rt.peer_alive(self.peer_core) && rt.has_grant(self.peer_core) && rt.directory_live_now()
    }
    fn authorize(&self, l: boreas_tunnel::PeerIdentity, p: boreas_tunnel::PeerIdentity, d: boreas_tunnel::v4_business_packet::Direction, packet: &[u8]) -> bool {
        if !self.current(l, p) {
            return false;
        }
        let Some((src, dst)) = packet_addresses(packet) else { return false };
        let Some(now) = trusted_utc_us() else { return false };
        let rt = match self.runtime.lock() { Ok(g) => g, Err(_) => return false };
        match d {
            // Outbound: the router plan for this exact packet must name
            // THIS peer (directory owner == grant peer, permits outbound).
            boreas_tunnel::v4_business_packet::Direction::ToPeer => rt.plan_outbound(src, dst, now).map(|plan| plan.peer_core == self.peer_core).unwrap_or(false),
            // Inbound: grant permits the reverse direction, the directory
            // owner of dst is exactly this Core, and the peer link is alive.
            // A peer cannot inject addresses owned elsewhere through us.
            boreas_tunnel::v4_business_packet::Direction::FromPeer => {
                rt.peer_alive(self.peer_core)
                    && rt
                        .peers
                        .get(&self.peer_core)
                        .is_some_and(|l| l.grant.permits(src, dst, false, now))
                    && rt.directory_owner(dst) == Some(rt.local_core)
            }
        }
    }
    fn with_authorized<R>(&self, l: boreas_tunnel::PeerIdentity, p: boreas_tunnel::PeerIdentity, d: boreas_tunnel::v4_business_packet::Direction, packet: &[u8], a: impl FnOnce() -> R) -> Option<R> {
        self.authorize(l, p, d, packet).then(a)
    }
}

/// Trusted UTC in MICROSECONDS (grant/directory/policy domain), fail-closed
/// on clock error/overflow/regression handled by callers' floors.
pub fn trusted_utc_us() -> Option<u64> {
    let micros = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_micros();
    u64::try_from(micros).ok()
}


/// Whether an authenticated Core peer exchange may open the relay BUSINESS
/// lane: the peer's verified facts must satisfy `matches_pair` for a grant
/// naming this Core, the grant must still verify against the directory, and
/// it must be within validity at `now`. This is the ONLY gate that grants
/// the relay capability at stream-open time; HELLO declarations never do.
pub fn relay_open_permitted(
    runtime: &CoreRelayRuntime,
    peer_core: u8,
    peer_generation: u64,
    peer_spki_digest: [u8; 32],
    now: u64,
) -> bool {
    let Some(link) = runtime.peers.get(&peer_core) else {
        return false;
    };
    if !link
        .grant
        .matches_pair(runtime.local_core, runtime.local_generation, runtime.local_spki, peer_core, peer_generation, peer_spki_digest)
    {
        return false;
    }
    let (nb, exp) = link.grant.validity();
    if now < nb || now >= exp {
        return false;
    }
    match &runtime.directory {
        Some(dir) => link.grant.verify_directory(dir).is_ok(),
        None => false,
    }
}

/// Dedicated HELLO class bit marking a Core relay session: the BUSINESS
/// class (6 => bit `1 << 5`) granted WITHOUT the REVOKE class (8 => bit
/// `1 << 7`). The REVOKE exchange always runs on its own session granted
/// REVOKE (never BUSINESS); a relay session is classified by this explicit
/// bit pattern over its own `VerifiedHelloExchange`, so the normal REVOKE
/// Core entrance is never misread as a relay (or as an Edge).
pub const RELAY_HELLO_CLASSES: u16 = 1 << 5; // Lane::Business
/// HELLO class bit for the untouched REVOKE exchange.
pub const REVOKE_HELLO_CLASSES: u16 = 1 << 7; // Lane::Revoke

/// Classify a completed exchange as relay-capable by its granted classes.
/// Authorization still comes only from [`relay_open_permitted`]; this only
/// keeps the two Core session kinds apart at dispatch.
pub fn is_relay_classes(granted_classes: u16) -> bool {
    granted_classes & RELAY_HELLO_CLASSES != 0 && granted_classes & REVOKE_HELLO_CLASSES == 0
}

/// Classify a completed exchange as the REVOKE session (unchanged path).
pub fn is_revoke_classes(granted_classes: u16) -> bool {
    granted_classes & REVOKE_HELLO_CLASSES != 0
}
