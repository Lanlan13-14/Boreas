// Bounded plaintext endpoint for the Core<->Core relay BUSINESS leg.
//
// Architecture (matches the existing worker model): each Edge<->Core
// BUSINESS leg terminates at that Edge's home Core, which decrypts to
// plaintext IPv4, inspects it as `CoreRouter` already does, and hands the
// plaintext packet to this endpoint. The relay pump seals it inside its own
// authenticated PQ-encrypted Core<->Core BUSINESS stream (BusinessCrypto
// between the two Core identities), so the wire between Cores is never
// bare. The receiving Core opens that leg, obtains plaintext, and delivers
// it ONLY to the exact local Edge queue, whose Edge session's
// `LivePacketAuthority` re-verifies ACL/live authority before re-sealing
// to the Edge. Plaintext exists only inside each Core.
//
// This endpoint therefore carries plaintext IPv4 packets (not opaque Edge
// frames): `push_to_peer` queues plaintext for sealing; `read_packet`
// feeds `BusinessPackets`, which seals with the per-packet
// `RelayPacketAuthority` checking the exact decrypted bytes. `write_packet`
// receives freshly decrypted plaintext from the peer Core for exact local
// Edge delivery. Nothing here decrypts Edge ciphertext or holds Edge keys.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use boreas_tun::{Error as TunError, PacketIo};

pub const RELAY_LEG_CAP: usize = 1024;

#[derive(Default)]
struct Queues {
    to_peer: VecDeque<Vec<u8>>,
    from_peer: VecDeque<Vec<u8>>,
    closed: bool,
}

/// Shared queue handle between CoreRouter and the relay pump thread.
#[derive(Clone)]
pub struct RelayLeg {
    queues: Arc<Mutex<Queues>>,
}

impl RelayLeg {
    pub fn new() -> Self {
        Self { queues: Arc::new(Mutex::new(Queues::default())) }
    }

    /// Router -> leg: queue one plaintext packet to be sealed to the peer.
    pub fn push_to_peer(&self, frame: Vec<u8>) -> Result<(), TunError> {
        let mut q = self.queues.lock().map_err(|_| TunError::QueueClosed)?;
        if q.closed {
            return Err(TunError::QueueClosed);
        }
        if q.to_peer.len() >= RELAY_LEG_CAP {
            return Err(TunError::QueueFull);
        }
        q.to_peer.push_back(frame);
        Ok(())
    }

    /// Leg -> router: drain decrypted packets for exact Edge delivery.
    pub fn take_from_peer(&self, max: usize) -> Vec<Vec<u8>> {
        match self.queues.lock() {
            Ok(mut q) => {
                let n = q.from_peer.len().min(max);
                q.from_peer.drain(..n).collect()
            }
            Err(_) => Vec::new(),
        }
    }

    pub fn pending_to_peer(&self) -> usize {
        self.queues.lock().map_or(0, |q| q.to_peer.len())
    }

    pub fn close(&self) {
        if let Ok(mut q) = self.queues.lock() {
            q.closed = true;
            q.to_peer.clear();
            q.from_peer.clear();
        }
    }
}

impl PacketIo for RelayLeg {
    fn read_packet(&self) -> Result<Option<Vec<u8>>, TunError> {
        let mut q = self.queues.lock().map_err(|_| TunError::QueueClosed)?;
        if q.closed {
            return Err(TunError::QueueClosed);
        }
        Ok(q.to_peer.pop_front())
    }
    fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        let mut q = self.queues.lock().map_err(|_| TunError::QueueClosed)?;
        if q.closed {
            return Err(TunError::QueueClosed);
        }
        if q.from_peer.len() >= RELAY_LEG_CAP {
            return Err(TunError::QueueFull);
        }
        q.from_peer.push_back(packet.to_vec());
        Ok(())
    }
}
