//! Bounded channels between the sole TUN owner and dedicated E2E workers.

use super::wake::Wake;
use crate::{
    packet_path::PointToPoint,
    resource::{Admission, ByteCredit},
    socket_cancellation::SocketCancellation,
};
use boreas_tun::{Error as TunError, PacketIo, inspect_packet};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
};

pub const MAX_DESTINATIONS: usize = 64;
pub const PACKETS_PER_DIRECTION: usize = 64;
pub const DISPATCH_QUANTUM: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchError {
    InvalidPacket,
    SourceMismatch,
    NoRoute,
    QueueFull,
    Closed,
    Limit,
    Resource,
    EpochMismatch,
}

/// A route generation is private to this owner, not a signed attachment epoch.
/// Signed attachment and current authority must be checked by the runtime both
/// before installation and while driving its E2E worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Generation(u64);

/// Identifies one local circuit installation, not a remote identity claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteHandle {
    peer: Ipv4Addr,
    generation: Generation,
}

/// Retained exact datagram; its generation is checked again before TUN write.
#[derive(Debug)]
pub struct PendingPacket {
    route: RouteHandle,
    bytes: Vec<u8>,
}

pub struct ConfirmedPacketPair {
    pair: PointToPoint,
    circuit_id: [u8; 16],
}
impl ConfirmedPacketPair {
    pub fn from_circuit(
        circuit: &crate::e2e::E2eCircuit<'_>,
        mtu: usize,
    ) -> Result<Self, DispatchError> {
        let pair = PointToPoint::from_mesh_circuit(circuit, mtu)
            .map_err(|_| DispatchError::EpochMismatch)?;
        Ok(Self {
            pair,
            circuit_id: circuit.circuit_id(),
        })
    }
}

struct Fence {
    closed: AtomicBool,
    cancellation: Arc<SocketCancellation>,
    _memory: ByteCredit,
    owner_wake: Wake,
    worker_wake: Wake,
}
impl Fence {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.owner_wake.notify();
        self.worker_wake.notify();
        self.cancellation.cancel();
    }
    fn check(&self) -> Result<(), TunError> {
        if self.closed.load(Ordering::Acquire) {
            Err(TunError::QueueClosed)
        } else {
            Ok(())
        }
    }
}

/// No TUN descriptor is present. PacketPath retains its existing independent
/// E2E/L3 checks. Queue saturation is explicit, not reported as successful I/O.
pub struct WorkerPackets {
    input: Receiver<Vec<u8>>,
    output: SyncSender<Vec<u8>>,
    pair: PointToPoint,
    circuit_id: Option<[u8; 16]>,
    pending: RefCell<Option<Vec<u8>>>,
    fence: Arc<Fence>,
}
impl WorkerPackets {
    pub fn matches_circuit(&self, circuit: &crate::e2e::E2eCircuit<'_>) -> bool {
        self.circuit_id == Some(circuit.circuit_id())
            && PointToPoint::from_mesh_circuit(circuit, self.pair.mtu()).ok() == Some(self.pair)
    }
    pub(crate) fn flush_inbound(&self) -> Result<bool, TunError> {
        self.fence.check()?;
        let mut pending = self
            .pending
            .try_borrow_mut()
            .map_err(|_| TunError::QueueClosed)?;
        let Some(packet) = pending.take() else {
            return Ok(false);
        };
        match self.output.try_send(packet) {
            Ok(()) => {
                self.fence.owner_wake.notify();
                Ok(true)
            }
            Err(TrySendError::Full(packet)) => {
                *pending = Some(packet);
                Ok(false)
            }
            Err(TrySendError::Disconnected(_)) => Err(TunError::QueueClosed),
        }
    }
    pub(crate) fn inbound_blocked(&self) -> bool {
        self.pending.borrow().is_some()
    }
    pub(crate) fn wake_fd(&self) -> std::os::fd::RawFd {
        self.fence.worker_wake.fd()
    }
    pub(crate) fn drain_wake(&self) {
        self.fence.worker_wake.drain();
    }
    pub fn is_closed(&self) -> bool {
        self.fence.closed.load(Ordering::Acquire)
    }
}
impl PacketIo for WorkerPackets {
    fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
        self.fence.check()?;
        match self.input.try_recv() {
            Ok(packet) => {
                self.fence.owner_wake.notify();
                self.fence.check()?;
                self.pair
                    .authorize_outbound(&packet)
                    .map_err(|_| TunError::InvalidConfiguration)?;
                Ok(Some(packet))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(TunError::QueueClosed),
        }
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        self.fence.check()?;
        self.pair
            .authorize_inbound(packet)
            .map_err(|_| TunError::InvalidConfiguration)?;
        let mut pending = self
            .pending
            .try_borrow_mut()
            .map_err(|_| TunError::QueueClosed)?;
        if pending.is_some() {
            return Err(TunError::QueueFull);
        }
        match self.output.try_send(packet.to_vec()) {
            Ok(()) => {
                self.fence.owner_wake.notify();
                Ok(())
            }
            Err(TrySendError::Full(packet)) => {
                *pending = Some(packet);
                self.fence.owner_wake.notify();
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => Err(TunError::QueueClosed),
        }
    }
}
impl Drop for WorkerPackets {
    fn drop(&mut self) {
        self.fence.close();
    }
}

struct Lane {
    generation: Generation,
    pair: PointToPoint,
    input: SyncSender<Vec<u8>>,
    output: Receiver<Vec<u8>>,
    fence: Arc<Fence>,
}
impl Drop for Lane {
    fn drop(&mut self) {
        self.fence.close();
    }
}

/// The coordinator owns this value and the only real TUN queue. Each queued
/// packet is owned by exactly one generation. Removal drops all pending bytes;
/// there is intentionally no API to recover/migrate a retired worker's queue.
pub struct Dispatcher {
    local: Ipv4Addr,
    mtu: usize,
    next_generation: u64,
    lanes: BTreeMap<Ipv4Addr, Lane>,
    cursor: Option<Ipv4Addr>,
    wake: Wake,
}
impl Dispatcher {
    pub fn new(local: Ipv4Addr, mtu: usize) -> Result<Self, DispatchError> {
        if !(crate::packet_path::MIN_MTU..=crate::packet_path::MAX_MTU).contains(&mtu) {
            return Err(DispatchError::Limit);
        }
        Ok(Self {
            local,
            mtu,
            next_generation: 0,
            lanes: BTreeMap::new(),
            cursor: None,
            wake: Wake::new().map_err(|_| DispatchError::Resource)?,
        })
    }

    pub(crate) fn waker(&self) -> Wake {
        self.wake.clone()
    }
    pub(crate) fn wake_fd(&self) -> std::os::fd::RawFd {
        self.wake.fd()
    }
    pub(crate) fn drain_wake(&self) {
        self.wake.drain();
    }

    /// Caller supplies the pair derived from its completed authenticated circuit,
    /// never a TOML destination or a peer-provided source address.
    pub(crate) fn install(
        &mut self,
        pair: PointToPoint,
        admission: &Admission,
        cancellation: Arc<SocketCancellation>,
    ) -> Result<(Generation, WorkerPackets), DispatchError> {
        if pair.local_vip() != self.local || pair.mtu() != self.mtu {
            return Err(DispatchError::EpochMismatch);
        }
        let peer = pair.peer_vip();
        if self.lanes.len() >= MAX_DESTINATIONS && !self.lanes.contains_key(&peer) {
            return Err(DispatchError::Limit);
        }
        let generation = Generation(
            self.next_generation
                .checked_add(1)
                .ok_or(DispatchError::Limit)?,
        );
        let bytes = PACKETS_PER_DIRECTION
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_mul(self.mtu + std::mem::size_of::<Vec<u8>>()))
            .ok_or(DispatchError::Limit)?;
        let memory = admission
            .reserve_bytes(bytes)
            .map_err(|_| DispatchError::Resource)?;
        let fence = Arc::new(Fence {
            closed: AtomicBool::new(false),
            cancellation,
            _memory: memory,
            owner_wake: self.wake.clone(),
            worker_wake: Wake::new().map_err(|_| DispatchError::Resource)?,
        });
        let (input, worker_input) = mpsc::sync_channel(PACKETS_PER_DIRECTION);
        let (worker_output, output) = mpsc::sync_channel(PACKETS_PER_DIRECTION);
        let worker = WorkerPackets {
            input: worker_input,
            output: worker_output,
            pair,
            circuit_id: None,
            pending: RefCell::new(None),
            fence: Arc::clone(&fence),
        };
        // Fencing is sequenced before publication, even when an old worker is
        // concurrently completing an authenticated read/write. Its late output
        // remains in the old channel and can never enter the new generation.
        self.lanes.remove(&peer);
        self.next_generation = generation.0;
        self.lanes.insert(
            peer,
            Lane {
                generation,
                pair,
                input,
                output,
                fence,
            },
        );
        Ok((generation, worker))
    }

    pub(crate) fn remove(&mut self, peer: Ipv4Addr, generation: Generation) -> bool {
        if self
            .lanes
            .get(&peer)
            .is_some_and(|lane| lane.generation == generation)
        {
            self.lanes.remove(&peer);
            true
        } else {
            false
        }
    }

    /// Derive the exact pair from a completed E2E confirmation. This local
    /// channel capability cannot substitute for current signed route authority.
    pub fn install_circuit(
        &mut self,
        circuit: &crate::e2e::E2eCircuit<'_>,
        admission: &Admission,
        cancellation: Arc<SocketCancellation>,
    ) -> Result<(RouteHandle, WorkerPackets), DispatchError> {
        self.install_confirmed(
            ConfirmedPacketPair::from_circuit(circuit, self.mtu)?,
            admission,
            cancellation,
        )
    }

    pub fn install_confirmed(
        &mut self,
        confirmed: ConfirmedPacketPair,
        admission: &Admission,
        cancellation: Arc<SocketCancellation>,
    ) -> Result<(RouteHandle, WorkerPackets), DispatchError> {
        let (generation, mut worker) = self.install(confirmed.pair, admission, cancellation)?;
        worker.circuit_id = Some(confirmed.circuit_id);
        Ok((
            RouteHandle {
                peer: confirmed.pair.peer_vip(),
                generation,
            },
            worker,
        ))
    }

    pub fn retire(&mut self, route: RouteHandle) -> bool {
        self.remove(route.peer, route.generation)
    }

    pub fn pending_bytes<'a>(&self, packet: &'a PendingPacket) -> Result<&'a [u8], DispatchError> {
        let lane = self
            .lanes
            .get(&packet.route.peer)
            .ok_or(DispatchError::EpochMismatch)?;
        if lane.generation != packet.route.generation || lane.fence.closed.load(Ordering::Acquire) {
            return Err(DispatchError::EpochMismatch);
        }
        Ok(&packet.bytes)
    }

    pub fn remove_all(&mut self) {
        self.lanes.clear();
    }
    pub fn route_count(&self) -> usize {
        self.lanes.len()
    }

    pub fn route_for_packet(&self,packet:&[u8])->Result<RouteHandle,DispatchError>{let info=inspect_packet(packet).map_err(|_|DispatchError::InvalidPacket)?;let std::net::IpAddr::V4(peer)=info.destination else{return Err(DispatchError::NoRoute);};let lane=self.lanes.get(&peer).ok_or(DispatchError::NoRoute)?;if lane.fence.closed.load(Ordering::Acquire){return Err(DispatchError::Closed);}Ok(RouteHandle{peer,generation:lane.generation})}
    pub fn route_current(&self,route:RouteHandle)->bool{self.lanes.get(&route.peer).is_some_and(|lane|lane.generation==route.generation&&!lane.fence.closed.load(Ordering::Acquire))}
    pub fn dispatch_retained(&self,packet:Vec<u8>)->Result<(),(DispatchError,Vec<u8>)>{
        let info=inspect_packet(&packet).map_err(|_|(DispatchError::InvalidPacket,packet.clone()))?;
        if info.source!=std::net::IpAddr::V4(self.local){return Err((DispatchError::SourceMismatch,packet));}
        let std::net::IpAddr::V4(destination)=info.destination else{return Err((DispatchError::NoRoute,packet));};
        let Some(lane)=self.lanes.get(&destination)else{return Err((DispatchError::NoRoute,packet));};
        if lane.fence.closed.load(Ordering::Acquire){return Err((DispatchError::Closed,packet));}
        if lane.pair.authorize_outbound(&packet).is_err(){return Err((DispatchError::InvalidPacket,packet));}
        match lane.input.try_send(packet){Ok(())=>{lane.fence.worker_wake.notify();Ok(())},Err(TrySendError::Full(packet))=>Err((DispatchError::QueueFull,packet)),Err(TrySendError::Disconnected(packet))=>Err((DispatchError::Closed,packet))}
    }
    pub fn dispatch(&self, packet: Vec<u8>) -> Result<(), DispatchError> {
        let info = inspect_packet(&packet).map_err(|_| DispatchError::InvalidPacket)?;
        if info.source != std::net::IpAddr::V4(self.local) {
            return Err(DispatchError::SourceMismatch);
        }
        let std::net::IpAddr::V4(destination) = info.destination else {
            return Err(DispatchError::NoRoute);
        };
        let lane = self.lanes.get(&destination).ok_or(DispatchError::NoRoute)?;
        if lane.fence.closed.load(Ordering::Acquire) {
            return Err(DispatchError::Closed);
        }
        lane.pair
            .authorize_outbound(&packet)
            .map_err(|_| DispatchError::InvalidPacket)?;
        match lane.input.try_send(packet) {
            Ok(()) => {
                lane.fence.worker_wake.notify();
                Ok(())
            }
            Err(TrySendError::Full(_)) => Err(DispatchError::QueueFull),
            Err(TrySendError::Disconnected(_)) => Err(DispatchError::Closed),
        }
    }

    /// Round-robin at complete packet boundaries; a busy peer cannot starve a
    /// different destination. Returned datagrams must be retained unchanged if
    /// the real TUN returns EAGAIN (never resume at a byte offset).
    pub fn receive(&mut self) -> Result<Option<PendingPacket>, DispatchError> {
        let mut keys: Vec<_> = self.lanes.keys().copied().collect();
        if let Some(cursor) = self.cursor {
            let index = keys.partition_point(|key| *key <= cursor);
            keys.rotate_left(index);
        }
        for peer in keys {
            self.cursor = Some(peer);
            let lane = &self.lanes[&peer];
            if lane.fence.closed.load(Ordering::Acquire) {
                continue;
            }
            match lane.output.try_recv() {
                Ok(packet) => {
                    lane.fence.worker_wake.notify();
                    if lane.fence.closed.load(Ordering::Acquire) {
                        continue;
                    }
                    lane.pair
                        .authorize_inbound(&packet)
                        .map_err(|_| DispatchError::InvalidPacket)?;
                    return Ok(Some(PendingPacket {
                        route: RouteHandle {
                            peer,
                            generation: lane.generation,
                        },
                        bytes: packet,
                    }));
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
            }
        }
        Ok(None)
    }
}
impl Drop for Dispatcher {
    fn drop(&mut self) {
        self.remove_all();
    }
}

#[cfg(test)]
mod tests;
