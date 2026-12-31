//! Bounded encrypted packet worker. This is a security seam, not an address
//! issuer: Authority must revalidate signed access, attachment, address and
//! revocation state and the actual ACL before *each* irreversible packet step.

use crate::{
    PeerIdentity,
    v4_business_crypto::VerifiedBusinessCrypto,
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
    /// Run `action` only while the session itself is still current, for a
    /// transport step that carries several packets each already authorized
    /// individually (an aggregated E2E write or its flush). Implementations
    /// that guard decisions with a lock must hold it across the check and the
    /// action; the default is the plain [`Self::current`] predicate.
    fn with_current<R>(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        self.current(local, peer).then(action)
    }
}

/// Plaintext bytes aggregated into one E2E write: exactly one AEAD record.
const AGGREGATE_LIMIT: usize = 256 * 1024;
/// Upper bound of one decrypted read in the batch pump.
const RX_CHUNK: usize = 256 * 1024;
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
    /// Batch mode: length-prefixed frames awaiting one aggregated E2E write.
    batch_tx: Vec<u8>,
    batch_tx_off: usize,
    /// Batch mode: decrypted, not yet parsed frame bytes are
    /// `batch_rx[batch_rx_pos..batch_rx_end]`. The rest of the vector is
    /// initialized spare room for the next read and is never parsed.
    batch_rx: Vec<u8>,
    batch_rx_pos: usize,
    batch_rx_end: usize,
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
            batch_tx: Vec::new(),
            batch_tx_off: 0,
            batch_rx: Vec::new(),
            batch_rx_pos: 0,
            batch_rx_end: 0,
        })
    }
    pub fn is_open(&self) -> bool {
        self.crypto.is_some()
    }
    pub fn mtu(&self) -> usize {
        self.mtu
    }
    pub fn fence(&self) -> Option<crate::v4_business_pipe::SessionFence> {
        self.crypto.as_ref().map(VerifiedBusinessCrypto::fence)
    }
    pub fn close(&mut self) {
        self.crypto = None;
        self.tx = None;
        self.rx.clear();
        self.delivery = None;
        self.batch_tx = Vec::new();
        self.batch_tx_off = 0;
        self.batch_rx = Vec::new();
        self.batch_rx_pos = 0;
        self.batch_rx_end = 0;
    }
    fn batch_state_empty(&self) -> bool {
        self.batch_tx.is_empty() && self.batch_rx_pos >= self.batch_rx_end
    }
    fn single_state_empty(&self) -> bool {
        self.tx.is_none() && self.rx.is_empty() && self.rx_len.is_none()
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
        if !self.batch_state_empty() {
            // One framing owner per stream: never interleave two parsers.
            return self.fail(PacketError::InvalidPacket);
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

    /// High-throughput bounded turn: up to `max_tx` host packets are
    /// individually authorized and aggregated into one E2E write (one AEAD
    /// record of at most 16 KiB) with a single flush, and up to `max_rx`
    /// complete inbound frames are parsed from one decrypted read and
    /// delivered, each under its own [`PacketAuthority::with_authorized`].
    ///
    /// Security semantics are those of [`Self::tick`]: every packet is
    /// authorized from its exact bytes; the aggregated write and its flush run
    /// only while [`PacketAuthority::with_current`] holds, so losing
    /// authorization at any point fails the whole worker closed and discards
    /// every unsent byte. A full TUN keeps the exact datagram for the next
    /// turn. Never interleave with [`Self::tick`] on the same worker.
    pub fn pump_batch<P: PacketIo + ?Sized>(
        &mut self,
        tun: &P,
        max_tx: usize,
        max_rx: usize,
    ) -> Result<bool, PacketError> {
        if self.crypto.is_none() {
            return Err(PacketError::Closed);
        }
        if !self.single_state_empty() {
            return self.fail(PacketError::InvalidPacket);
        }
        if !self.live() {
            return self.fail(PacketError::Authorization);
        }
        let sent = self.pump_tx(tun, max_tx)?;
        let received = self.pump_rx(tun, max_rx)?;
        Ok(sent || received)
    }

    fn pump_tx<P: PacketIo + ?Sized>(&mut self, tun: &P, max_tx: usize) -> Result<bool, PacketError> {
        let mut progressed = false;
        if !self.batch_tx.is_empty() {
            progressed |= self.drain_batch_tx()?;
            if !self.batch_tx.is_empty() {
                return Ok(progressed);
            }
        }
        let mut taken = 0;
        while taken < max_tx && self.batch_tx.len() + 2 + self.mtu <= AGGREGATE_LIMIT {
            match tun.read_packet() {
                Ok(Some(packet)) => {
                    if !self.authorized(Direction::ToPeer, &packet) {
                        return self.fail(PacketError::Authorization);
                    }
                    let Ok(len) = u16::try_from(packet.len()) else {
                        return self.fail(PacketError::InvalidPacket);
                    };
                    self.batch_tx.extend_from_slice(&len.to_be_bytes());
                    self.batch_tx.extend_from_slice(&packet);
                    taken += 1;
                    progressed = true;
                }
                Ok(None) => break,
                Err(_) => return self.fail(PacketError::Tun),
            }
        }
        if !self.batch_tx.is_empty() {
            progressed |= self.drain_batch_tx()?;
        }
        Ok(progressed)
    }

    /// Write and flush the aggregated frames. Partial progress is kept; the
    /// exact plaintext stays owned here until the flush completes, so an
    /// authorization loss before that poisons the worker.
    fn drain_batch_tx(&mut self) -> Result<bool, PacketError> {
        let mut progressed = false;
        while self.batch_tx_off < self.batch_tx.len() {
            let crypto = self.crypto.as_mut().expect("live");
            let (local, peer) = (crypto.local, crypto.peer);
            let pending = &self.batch_tx[self.batch_tx_off..];
            match self
                .authority
                .with_current(local, peer, || crypto.stream.write(pending))
            {
                None => return self.fail(PacketError::Authorization),
                Some(Ok(0)) => return self.fail(PacketError::Transport),
                Some(Ok(n)) => {
                    self.batch_tx_off += n;
                    progressed = true;
                }
                Some(Err(e)) if transient(&e) => return Ok(progressed),
                Some(Err(_)) => return self.fail(PacketError::Transport),
            }
        }
        let crypto = self.crypto.as_mut().expect("live");
        let (local, peer) = (crypto.local, crypto.peer);
        match self
            .authority
            .with_current(local, peer, || crypto.stream.flush())
        {
            None => self.fail(PacketError::Authorization),
            Some(Ok(())) => {
                self.batch_tx.clear();
                self.batch_tx_off = 0;
                Ok(true)
            }
            Some(Err(e)) if transient(&e) => Ok(progressed),
            Some(Err(_)) => self.fail(PacketError::Transport),
        }
    }

    fn pump_rx<P: PacketIo + ?Sized>(&mut self, tun: &P, max_rx: usize) -> Result<bool, PacketError> {
        let mut progressed = false;
        let mut delivered = 0usize;
        if let Some(packet) = self.delivery.take() {
            match self.with_authorized(Direction::FromPeer, &packet, || tun.write_packet(&packet)) {
                None => return self.fail(PacketError::Authorization),
                Some(Ok(())) => {
                    delivered += 1;
                    progressed = true;
                }
                Some(Err(TunError::QueueFull)) => {
                    self.delivery = Some(packet);
                    return Ok(progressed);
                }
                Some(Err(_)) => return self.fail(PacketError::Tun),
            }
        }
        let mut drained_transport = false;
        while delivered < max_rx {
            let available = self.batch_rx_end - self.batch_rx_pos;
            if available >= 2 {
                let at = self.batch_rx_pos;
                let n = usize::from(u16::from_be_bytes([self.batch_rx[at], self.batch_rx[at + 1]]));
                if n == 0 || n > self.mtu {
                    return self.fail(PacketError::InvalidPacket);
                }
                if available >= n + 2 {
                    let range = at + 2..at + 2 + n;
                    let packet = &self.batch_rx[range.clone()];
                    let result =
                        self.with_authorized(Direction::FromPeer, packet, || tun.write_packet(packet));
                    match result {
                        None => return self.fail(PacketError::Authorization),
                        Some(Ok(())) => {
                            self.batch_rx_pos = range.end;
                            delivered += 1;
                            progressed = true;
                            continue;
                        }
                        Some(Err(TunError::QueueFull)) => {
                            self.delivery = Some(self.batch_rx[range.clone()].to_vec());
                            self.batch_rx_pos = range.end;
                            progressed = true;
                            break;
                        }
                        Some(Err(_)) => return self.fail(PacketError::Tun),
                    }
                }
            }
            if drained_transport {
                break;
            }
            // Move the partial frame to the front. The spare room behind it is
            // already initialized, so it is not zeroed again for every record.
            if self.batch_rx_pos > 0 {
                self.batch_rx
                    .copy_within(self.batch_rx_pos..self.batch_rx_end, 0);
                self.batch_rx_end -= self.batch_rx_pos;
                self.batch_rx_pos = 0;
            }
            let start = self.batch_rx_end;
            if start >= 4 * RX_CHUNK + self.mtu + 2 {
                break;
            }
            if self.batch_rx.len() < start + RX_CHUNK {
                self.batch_rx.resize(start + RX_CHUNK, 0);
            }
            let read = self
                .crypto
                .as_mut()
                .expect("live")
                .stream
                .read_with_authenticated_eof(&mut self.batch_rx[start..start + RX_CHUNK]);
            match read {
                Ok(0) => return self.fail(PacketError::Closed),
                Ok(n) => {
                    self.batch_rx_end = start + n;
                    progressed = true;
                }
                Err(e) if transient(&e) => drained_transport = true,
                Err(_) => return self.fail(PacketError::Transport),
            }
        }
        if self.batch_rx_pos == self.batch_rx_end {
            self.batch_rx_pos = 0;
            self.batch_rx_end = 0;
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
