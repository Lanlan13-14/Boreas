//! Single-owner TUN scheduler for established Next BUSINESS streams.
//! The caller must never share the same device with another reader. Workers are
//! driven in round-robin order by this owner; no thread receives its TUN handle.

use crate::next_business_packet::{BusinessPackets, Direction, PacketAuthority, PacketError};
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
        self.0.try_read_packet().map_err(|_| TunError::QueueClosed)
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        match self.0.write_packet(packet) {
            Ok(()) => Ok(()),
            Err(boreas_tun::linux::LinuxTunError::Io(e))
                if e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                Err(TunError::QueueFull)
            }
            Err(_) => Err(TunError::QueueClosed),
        }
    }
}

const MAX_ROUTES: usize = 64;
const PER_ROUTE: usize = 8;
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
            cursor: None,
            mtu,
            closed: false,
        })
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
        self.routes.remove(&destination).is_some()
    }
    pub fn shutdown(&mut self) {
        self.closed = true;
        self.routes.clear();
    }
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }
    /// Bounded turn: reads at most one host packet, then processes each lane
    /// once. Saturated host queues drop that packet rather than growing memory.
    /// A TUN write returning QueueFull retains the exact complete datagram.
    pub fn tick(&mut self) -> Result<bool, TunOwnerError> {
        if self.closed {
            return Err(TunOwnerError::Closed);
        }
        let mut progressed = false;
        match self.tun.read_packet() {
            Ok(Some(packet)) => {
                progressed = true;
                if packet.len() <= self.mtu
                    && let Ok(info) = inspect_packet(&packet)
                    && let IpAddr::V4(dst) = info.destination
                    && let Some(lane) = self.routes.get_mut(&dst)
                    && lane.queues.outbound.len() < PER_ROUTE
                    && lane.packets.authorized(Direction::ToPeer, &packet)
                {
                    lane.queues.outbound.push_back(packet);
                }
            }
            Ok(None) => (),
            Err(_) => {
                self.shutdown();
                return Err(TunOwnerError::Tun);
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
                lane.packets.tick(&port)
            };
            match result {
                Ok(p) => progressed |= p,
                Err(_) => {
                    self.routes.remove(&key);
                    progressed = true;
                    continue;
                }
            }
            if let Some(packet) = lane.queues.inbound.front() {
                if !lane.packets.authorized(Direction::FromPeer, packet) {
                    self.routes.remove(&key);
                    progressed = true;
                    continue;
                }
                match self.tun.write_packet(packet) {
                    Ok(()) => {
                        lane.queues.inbound.pop_front();
                        progressed = true;
                    }
                    Err(TunError::QueueFull) => (),
                    Err(_) => {
                        self.shutdown();
                        return Err(TunOwnerError::Tun);
                    }
                }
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
