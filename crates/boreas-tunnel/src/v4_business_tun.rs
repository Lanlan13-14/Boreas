//! Single-owner TUN scheduler for established Next BUSINESS streams.
//! The caller must never share the same device with another reader. Workers are
//! driven in round-robin order by this owner; no thread receives its TUN handle.

use crate::v4_business_packet::{BusinessPackets, Direction, PacketAuthority, PacketError};
use boreas_tun::{Error as TunError, PacketIo, inspect_packet};
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, Ipv4Addr},
};

/// Nonblocking native Linux queue wrapper. EAGAIN retains a complete packet;
/// descriptor errors and short writes remain terminal.
#[cfg(target_os = "linux")]
pub struct LinuxTun(pub boreas_tun::linux::LinuxTunQueue);
#[cfg(target_os = "linux")]
impl LinuxTun {
    pub fn new(
        queue: boreas_tun::linux::LinuxTunQueue,
    ) -> Result<Self, boreas_tun::linux::LinuxTunError> {
        queue.set_nonblocking(true)?;
        Ok(Self(queue))
    }
}
#[cfg(target_os = "linux")]
impl PacketIo for LinuxTun {
    fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
        self.0.try_read_packet().map_or_else(
            |error| match error {
                boreas_tun::linux::LinuxTunError::Io(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    Ok(None)
                }
                _ => Err(TunError::QueueClosed),
            },
            Ok,
        )
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        match self.0.write_packet(packet) {
            Ok(()) => Ok(()),
            Err(boreas_tun::linux::LinuxTunError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                Err(TunError::QueueFull)
            }
            Err(_) => Err(TunError::QueueClosed),
        }
    }
}

const MAX_ROUTES: usize = 64;
/// Bounded per-route queues in each direction. Saturation drops host packets
/// (TCP above recovers) and keeps a peer packet inside its worker.
const PER_ROUTE: usize = 1024;
/// Host packets read from the device per turn, and frames moved per worker.
const TURN_BATCH: usize = 256;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunOwnerError {
    Configuration,
    Closed,
    Tun,
    Authorization,
    Packet(PacketError),
}

struct Queues {
    outbound: VecDeque<Vec<u8>>,
    inbound: VecDeque<Vec<u8>>,
}
struct Port<'a> {
    queues: std::cell::RefCell<&'a mut Queues>,
}
impl PacketIo for Port<'_> {
    fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
        Ok(self.queues.borrow_mut().outbound.pop_front())
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        let mut q = self.queues.borrow_mut();
        if q.inbound.len() >= PER_ROUTE {
            return Err(TunError::QueueFull);
        }
        q.inbound.push_back(packet.to_vec());
        Ok(())
    }
}
struct Lane<A> {
    packets: BusinessPackets<A>,
    queues: Queues,
}
/// Routes select a worker, not authority. Each packet is re-authorized by that
/// worker using live signed state immediately before E2E write and TUN write.
pub struct BusinessTun<P, A> {
    tun: P,
    routes: BTreeMap<Ipv4Addr, Lane<A>>,
    /// Route that also receives destinations with no exact route. It selects
    /// a worker only; that worker's authority still decides every packet.
    default_route: Option<Ipv4Addr>,
    cursor: Option<Ipv4Addr>,
    mtu: usize,
    closed: bool,
}
impl<P: PacketIo, A: PacketAuthority> BusinessTun<P, A> {
    pub fn new(tun: P, mtu: usize) -> Result<Self, TunOwnerError> {
        if !(crate::packet_path::MIN_MTU..=crate::packet_path::MAX_MTU).contains(&mtu) {
            return Err(TunOwnerError::Configuration);
        }
        Ok(Self {
            tun,
            routes: BTreeMap::new(),
            default_route: None,
            cursor: None,
            mtu,
            closed: false,
        })
    }
    /// Select the installed route that receives destinations without an
    /// exact route. Refused unless `destination` is installed.
    pub fn set_default_route(&mut self, destination: Ipv4Addr) -> Result<(), TunOwnerError> {
        if self.closed {
            return Err(TunOwnerError::Closed);
        }
        if !self.routes.contains_key(&destination) {
            return Err(TunOwnerError::Configuration);
        }
        self.default_route = Some(destination);
        Ok(())
    }
    /// `destination` must come from current verified address ownership, not a
    /// peer OPEN. Duplicate routes are refused; replacement requires retire.
    pub fn install(
        &mut self,
        destination: Ipv4Addr,
        packets: BusinessPackets<A>,
    ) -> Result<(), TunOwnerError> {
        if self.closed {
            return Err(TunOwnerError::Closed);
        }
        if self.routes.len() >= MAX_ROUTES
            || self.routes.contains_key(&destination)
            || !packets.is_open()
            || packets.mtu() != self.mtu
        {
            return Err(TunOwnerError::Configuration);
        }
        self.routes.insert(destination, Lane {
            packets,
            queues: Queues {
                outbound: VecDeque::new(),
                inbound: VecDeque::new(),
            },
        });
        Ok(())
    }
    pub fn retire(&mut self, destination: Ipv4Addr) -> bool {
        if self.default_route == Some(destination) {
            self.default_route = None;
        }
        self.routes.remove(&destination).is_some()
    }
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.default_route = None;
        self.routes.clear();
    }
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }
    /// Bounded turn: reads up to one batch of host packets, then processes
    /// each lane once with the batch pump. Saturated host queues drop that
    /// packet rather than growing memory. A TUN write returning QueueFull
    /// retains the exact complete datagram.
    pub fn tick(&mut self) -> Result<bool, TunOwnerError> {
        self.tick_with_read(|tun| Some(tun.read_packet()))
    }

    /// The device read and packet authorization need separate gate scopes: the
    /// latter acquires the same non-reentrant gate for the eventual packet I/O.
    pub(crate) fn tick_with_read(
        &mut self,
        mut read: impl FnMut(&P) -> Option<Result<Option<Vec<u8>>, TunError>>,
    ) -> Result<bool, TunOwnerError> {
        if self.closed {
            return Err(TunOwnerError::Closed);
        }
        let mut progressed = false;
        for _ in 0..TURN_BATCH {
            let Some(result) = read(&self.tun) else {
                self.shutdown();
                return Err(TunOwnerError::Authorization);
            };
            match result {
                Ok(Some(packet)) => {
                    progressed = true;
                    if packet.len() <= self.mtu
                        && let Ok(info) = inspect_packet(&packet)
                        && let IpAddr::V4(dst) = info.destination
                        && let Some(key) = if self.routes.contains_key(&dst) {
                            Some(dst)
                        } else {
                            self.default_route
                        }
                        && let Some(lane) = self.routes.get_mut(&key)
                        && lane.queues.outbound.len() < PER_ROUTE
                        && lane.packets.authorized(Direction::ToPeer, &packet)
                    {
                        lane.queues.outbound.push_back(packet);
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    self.shutdown();
                    return Err(TunOwnerError::Tun);
                }
            }
        }
        let mut keys: Vec<_> = self.routes.keys().copied().collect();
        if let Some(cursor) = self.cursor {
            let n = keys.partition_point(|key| *key <= cursor);
            keys.rotate_left(n);
        }
        for key in keys {
            self.cursor = Some(key);
            let Some(lane) = self.routes.get_mut(&key) else {
                continue;
            };
            let result = {
                let port = Port {
                    queues: std::cell::RefCell::new(&mut lane.queues),
                };
                lane.packets.pump_batch(&port, TURN_BATCH, TURN_BATCH)
            };
            match result {
                Ok(p) => progressed |= p,
                Err(_) => {
                    self.retire(key);
                    progressed = true;
                    continue;
                }
            }
            let mut denied = false;
            while let Some(packet) = lane.queues.inbound.front() {
                match lane
                    .packets
                    .with_authorized(Direction::FromPeer, packet, || {
                        self.tun.write_packet(packet)
                    }) {
                    None => {
                        denied = true;
                        break;
                    }
                    Some(Ok(())) => {
                        lane.queues.inbound.pop_front();
                        progressed = true;
                    }
                    Some(Err(TunError::QueueFull)) => break,
                    Some(Err(_)) => {
                        self.shutdown();
                        return Err(TunOwnerError::Tun);
                    }
                }
            }
            if denied {
                self.retire(key);
                progressed = true;
                continue;
            }
        }
        Ok(progressed)
    }
}
impl<P, A> Drop for BusinessTun<P, A> {
    fn drop(&mut self) {
        self.routes.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerIdentity;
    use std::cell::{Cell, RefCell};

    struct Deny;
    impl PacketAuthority for Deny {
        fn current(&self, _: PeerIdentity, _: PeerIdentity) -> bool {
            false
        }
        fn authorize(&self, _: PeerIdentity, _: PeerIdentity, _: Direction, _: &[u8]) -> bool {
            false
        }
        fn with_authorized<R>(
            &self,
            _: PeerIdentity,
            _: PeerIdentity,
            _: Direction,
            _: &[u8],
            _: impl FnOnce() -> R,
        ) -> Option<R> {
            None
        }
    }
    struct Tun {
        read: RefCell<Option<Result<Option<Vec<u8>>, TunError>>>,
        writes: Cell<usize>,
    }
    impl PacketIo for Tun {
        fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
            self.read.borrow_mut().take().unwrap_or(Ok(None))
        }
        fn write_packet(&self, _: &[u8]) -> Result<(), TunError> {
            self.writes.set(self.writes.get() + 1);
            Ok(())
        }
    }
    fn tun(read: Result<Option<Vec<u8>>, TunError>) -> Tun {
        Tun {
            read: RefCell::new(Some(read)),
            writes: Cell::new(0),
        }
    }

    #[test]
    fn malformed_or_unrouted_packets_are_dropped_without_delivery() {
        let mut owner: BusinessTun<_, Deny> =
            BusinessTun::new(tun(Ok(Some(vec![0; 20]))), 1400).unwrap();
        assert_eq!(owner.tick(), Ok(true));
        assert_eq!(owner.route_count(), 0);
        assert_eq!(owner.tun.writes.get(), 0);
        assert_eq!(owner.tick(), Ok(false));
    }

    #[test]
    fn denied_read_guard_never_consumes_tun_and_closes_owner() {
        let mut owner: BusinessTun<_, Deny> =
            BusinessTun::new(tun(Ok(Some(vec![1; 20]))), 1400).unwrap();
        assert_eq!(
            owner.tick_with_read(|_| None),
            Err(TunOwnerError::Authorization)
        );
        assert!(owner.tun.read.borrow().is_some());
        assert_eq!(owner.tick(), Err(TunOwnerError::Closed));
    }

    #[test]
    fn tun_failure_closes_owner_and_subsequent_ticks_fail() {
        let mut owner: BusinessTun<_, Deny> =
            BusinessTun::new(tun(Err(TunError::QueueClosed)), 1400).unwrap();
        assert_eq!(owner.tick(), Err(TunOwnerError::Tun));
        assert_eq!(owner.tick(), Err(TunOwnerError::Closed));
    }

    #[test]
    fn shutdown_is_idempotent_and_prevents_further_ticks() {
        let mut owner: BusinessTun<_, Deny> = BusinessTun::new(tun(Ok(None)), 1400).unwrap();
        owner.shutdown();
        owner.shutdown();
        assert_eq!(owner.tick(), Err(TunOwnerError::Closed));
    }
}
