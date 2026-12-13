//! Bounded encrypted packet worker. This is a security seam, not an address
//! issuer: Authority must revalidate signed access, attachment, address and
//! revocation state and the actual ACL before *each* irreversible packet step.

use crate::{
    PeerIdentity,
    next_business_crypto::VerifiedBusinessCrypto,
    packet_path::{MAX_MTU, MIN_MTU},
};
use boreas_tun::{Error as TunError, IpVersion, PacketIo, inspect_packet};
use std::{
    io::{self, Write},
    net::IpAddr,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    ToPeer,
    FromPeer,
}
/// A fresh decision, with source/destination ownership and ACL evaluated from
/// the exact bytes. Implementations must consult current trusted evidence; a
/// route, certificate, or cached boolean by itself is never sufficient.
///
/// `with_authorized` keeps the same lock used for revocation and policy updates
/// held across both the check and the immediate nonblocking action. The action
/// runs exactly once on success and never on denial. Downstream queued ciphertext
/// must additionally be fenced by the session owner before it reaches the wire.
pub trait PacketAuthority {
    fn current(&self, local: PeerIdentity, peer: PeerIdentity) -> bool;
    fn authorize(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        packet: &[u8],
    ) -> bool;
    fn with_authorized<R>(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        packet: &[u8],
        action: impl FnOnce() -> R,
    ) -> Option<R>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    Closed,
    Authorization,
    InvalidPacket,
    Transport,
    Tun,
}

pub struct BusinessPackets<A> {
    crypto: Option<VerifiedBusinessCrypto>,
    authority: A,
    mtu: usize,
    tx: Option<(Vec<u8>, usize)>,
    rx: Vec<u8>,
    rx_len: Option<usize>,
    delivery: Option<Vec<u8>>,
}
impl<A: PacketAuthority> BusinessPackets<A> {
    pub fn new(
        crypto: VerifiedBusinessCrypto,
        authority: A,
        mtu: usize,
    ) -> Result<Self, PacketError> {
        if !(MIN_MTU..=MAX_MTU).contains(&mtu)
            || crypto.stream.get_ref().is_closed()
            || !authority.current(crypto.local, crypto.peer)
        {
            return Err(PacketError::Authorization);
        }
        Ok(Self {
            crypto: Some(crypto),
            authority,
            mtu,
            tx: None,
            rx: Vec::with_capacity(mtu + 2),
            rx_len: None,
            delivery: None,
        })
    }
    pub fn is_open(&self) -> bool {
        self.crypto.is_some()
    }
    pub fn mtu(&self) -> usize {
        self.mtu
    }
    pub fn fence(&self) -> Option<crate::next_business_pipe::SessionFence> {
        self.crypto.as_ref().map(VerifiedBusinessCrypto::fence)
    }
    pub fn close(&mut self) {
        self.crypto = None;
        self.tx = None;
        self.rx.clear();
        self.delivery = None;
    }
    fn fail<T>(&mut self, e: PacketError) -> Result<T, PacketError> {
        self.close();
        Err(e)
    }
    fn live(&self) -> bool {
        self.crypto.as_ref().is_some_and(|c| {
            !c.stream.get_ref().is_closed()
                && c.identities_current()
                && self.authority.current(c.local, c.peer)
        })
    }
    pub(crate) fn authorized(&self, direction: Direction, packet: &[u8]) -> bool {
        let Some(c) = &self.crypto else {
            return false;
        };
        if c.stream.get_ref().is_closed()
            || !self.authority.current(c.local, c.peer)
            || !c.identities_current()
            || packet.len() > self.mtu
        {
            return false;
        }
        let Ok(info) = inspect_packet(packet) else {
            return false;
        };
        if info.version != IpVersion::V4
            || !matches!(
                (info.source, info.destination),
                (IpAddr::V4(_), IpAddr::V4(_))
            )
        {
            return false;
        }
        // Fragmented packets cannot bypass a port-based ACL. An implementation
        // that needs them must first add reviewed bounded reassembly.
        if info.fragment.is_some() {
            return false;
        }
        self.authority.authorize(c.local, c.peer, direction, packet)
    }
    /// Execute a bounded packet operation while the lifecycle owner's authority
    /// lock is held. The session owner separately fences downstream ciphertext.
    pub(crate) fn with_authorized<R>(
        &self,
        direction: Direction,
        packet: &[u8],
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        let c = self.crypto.as_ref()?;
        if c.stream.get_ref().is_closed()
            || !c.identities_current()
            || packet.len() > self.mtu
        {
            return None;
        }
        let info = inspect_packet(packet).ok()?;
        if info.version != IpVersion::V4
            || !matches!(
                (info.source, info.destination),
                (IpAddr::V4(_), IpAddr::V4(_))
            )
            || info.fragment.is_some()
        {
            return None;
        }
        self.authority
            .with_authorized(c.local, c.peer, direction, packet, action)
    }
    /// Bounded turn: at most one host packet and one inbound packet. Never
    /// call from the sole TUN owner; use that owner's bounded packet endpoints.
    pub fn tick<P: PacketIo + ?Sized>(&mut self, tun: &P) -> Result<bool, PacketError> {
        if self.crypto.is_none() {
            return Err(PacketError::Closed);
        }
        if !self.live() {
            return self.fail(PacketError::Authorization);
        }
        let mut progressed = false;
        if self.tx.is_none() {
            match tun.read_packet() {
                Ok(Some(packet)) => {
                    if !self.authorized(Direction::ToPeer, &packet) {
                        return self.fail(PacketError::Authorization);
                    }
                    let len =
                        u16::try_from(packet.len()).map_err(|_| PacketError::InvalidPacket)?;
                    let mut frame = Vec::with_capacity(packet.len() + 2);
                    frame.extend_from_slice(&len.to_be_bytes());
                    frame.extend_from_slice(&packet);
                    self.tx = Some((frame, 0));
                    progressed = true;
                }
                Ok(None) => (),
                Err(_) => return self.fail(PacketError::Tun),
            }
        }
        if let Some((frame, _)) = self.tx.as_ref()
            && !self.authorized(Direction::ToPeer, &frame[2..])
        {
            return self.fail(PacketError::Authorization);
        }
        if let Some((frame, offset)) = self.tx.as_mut()
            && *offset < frame.len()
        {
            let crypto = self.crypto.as_mut().expect("live");
            let result = self.authority.with_authorized(
                crypto.local,
                crypto.peer,
                Direction::ToPeer,
                &frame[2..],
                || crypto.stream.write(&frame[*offset..]),
            );
            match result {
                None => return self.fail(PacketError::Authorization),
                Some(Ok(0)) => return self.fail(PacketError::Transport),
                Some(Ok(n)) => {
                    *offset += n;
                    progressed = true;
                }
                Some(Err(e)) if transient(&e) => (),
                Some(Err(_)) => return self.fail(PacketError::Transport),
            }
        }
        // Keep exact plaintext until the AEAD record and underlying pipe have
        // flushed, so authorization loss during a partial write poisons it.
        if self
            .tx
            .as_ref()
            .is_some_and(|(frame, offset)| *offset == frame.len())
        {
            if !self
                .tx
                .as_ref()
                .is_some_and(|(frame, _)| self.authorized(Direction::ToPeer, &frame[2..]))
            {
                return self.fail(PacketError::Authorization);
            }
            let frame = &self.tx.as_ref().expect("complete frame").0;
            let crypto = self.crypto.as_mut().expect("live");
            match self.authority.with_authorized(
                crypto.local,
                crypto.peer,
                Direction::ToPeer,
                &frame[2..],
                || crypto.stream.flush(),
            ) {
                None => return self.fail(PacketError::Authorization),
                Some(Ok(())) => {
                    self.tx = None;
                    progressed = true;
                }
                Some(Err(e)) if transient(&e) => (),
                Some(Err(_)) => return self.fail(PacketError::Transport),
            }
        }
        if self.delivery.is_none() {
            let need = match self.rx_len {
                None => 2,
                Some(n) => n + 2,
            };
            if self.rx.len() < need {
                let mut buf = [0u8; MAX_MTU + 2];
                match self
                    .crypto
                    .as_mut()
                    .expect("live")
                    .stream
                    .read_with_authenticated_eof(&mut buf[..need - self.rx.len()])
                {
                    Ok(0) => return self.fail(PacketError::Closed),
                    Ok(n) => {
                        self.rx.extend_from_slice(&buf[..n]);
                        progressed = true;
                    }
                    Err(e) if transient(&e) => (),
                    Err(_) => return self.fail(PacketError::Transport),
                }
            }
            if self.rx_len.is_none() && self.rx.len() == 2 {
                let n = usize::from(u16::from_be_bytes([self.rx[0], self.rx[1]]));
                if n == 0 || n > self.mtu {
                    return self.fail(PacketError::InvalidPacket);
                }
                self.rx_len = Some(n);
            }
            if self.rx_len.is_some_and(|n| self.rx.len() == n + 2) {
                let packet = self.rx[2..].to_vec();
                self.rx.clear();
                self.rx_len = None;
                if !self.authorized(Direction::FromPeer, &packet) {
                    return self.fail(PacketError::Authorization);
                }
                self.delivery = Some(packet);
            }
        }
        if let Some(packet) = self.delivery.as_ref() {
            if !self.authorized(Direction::FromPeer, packet) {
                return self.fail(PacketError::Authorization);
            }
            match self.with_authorized(Direction::FromPeer, packet, || tun.write_packet(packet)) {
                None => return self.fail(PacketError::Authorization),
                Some(Ok(())) => {
                    self.delivery = None;
                    progressed = true;
                }
                Some(Err(TunError::QueueFull)) => (),
                Some(Err(_)) => return self.fail(PacketError::Tun),
            }
        }
        Ok(progressed)
    }
}
impl<A> Drop for BusinessPackets<A> {
    fn drop(&mut self) {
        self.crypto = None;
    }
}
fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}
