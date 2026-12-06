//! Provisional local ACK envelope. ML-DSA-65 is checked against a root-bound
//! Core hop key, not against an arbitrary key supplied in the ACK. Deployment
//! MUST independently authorize this key for CoreOperational ACK signing and
//! establish current Core generation/status; a hop binding alone does not do so.
//! This proves only one receiver's statement, never network-wide completion.
use crate::{
    next_core_trust::VerifiedCoreHopKey,
    next_revoke_event::{SIGNATURE_LEN, VerifiedEvent},
    next_revoke_log::{AckSigner, FenceState},
};
use openssl::{
    pkey::{KeyType, PKey, Private},
    sha::sha256,
    sign::{Signer, Verifier},
};
use std::io;
const DOMAIN: &[u8] = b"BOREAS-V4-REVOCATION-ACK\0";
const ID_DOMAIN: &[u8] = b"BOREAS-V4-REVOCATION-ACK-ID\0";
const TBS_LEN: usize = 107;
fn bad() -> io::Error {
    io::Error::other("invalid revocation ACK")
}
fn ack_id(digest: &[u8; 32], core: u8, generation: u64) -> [u8; 16] {
    let mut b = ID_DOMAIN.to_vec();
    b.extend_from_slice(digest);
    b.push(core);
    b.extend_from_slice(&generation.to_be_bytes());
    let h = sha256(&b);
    let mut id = [0; 16];
    id.copy_from_slice(&h[..16]);
    id
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ack {
    pub event_digest: [u8; 32],
    pub receiver_core: u8,
    pub receiver_generation: u64,
    pub ledger_epoch: u64,
    pub state: FenceState,
    pub executed_at: u64,
    pub residual_digest: [u8; 32],
}
impl Ack {
    fn encode(&self) -> io::Result<Vec<u8>> {
        if self.event_digest == [0; 32]
            || !(1..=16).contains(&self.receiver_core)
            || self.receiver_generation == 0
            || self.ledger_epoch == 0
            || self.executed_at == 0
            || (self.state == FenceState::Fenced && self.residual_digest != [0; 32])
            || (self.state == FenceState::Residual && self.residual_digest == [0; 32])
        {
            return Err(bad());
        }
        let mut b = vec![1];
        b.extend_from_slice(&self.event_digest);
        b.push(self.receiver_core);
        b.extend_from_slice(&self.receiver_generation.to_be_bytes());
        b.extend_from_slice(&self.ledger_epoch.to_be_bytes());
        b.push(match self.state {
            FenceState::Fenced => 1,
            FenceState::Residual => 2,
        });
        b.extend_from_slice(&self.executed_at.to_be_bytes());
        b.extend_from_slice(&self.residual_digest);
        b.extend_from_slice(&ack_id(
            &self.event_digest,
            self.receiver_core,
            self.receiver_generation,
        ));
        if b.len() != TBS_LEN {
            return Err(bad());
        }
        Ok(b)
    }
    fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() != TBS_LEN || b[0] != 1 {
            return Err(bad());
        }
        let ack = Self {
            event_digest: b[1..33].try_into().map_err(|_| bad())?,
            receiver_core: b[33],
            receiver_generation: u64::from_be_bytes(b[34..42].try_into().map_err(|_| bad())?),
            ledger_epoch: u64::from_be_bytes(b[42..50].try_into().map_err(|_| bad())?),
            state: match b[50] {
                1 => FenceState::Fenced,
                2 => FenceState::Residual,
                _ => return Err(bad()),
            },
            executed_at: u64::from_be_bytes(b[51..59].try_into().map_err(|_| bad())?),
            residual_digest: b[59..91].try_into().map_err(|_| bad())?,
        };
        if ack.encode()?.as_slice() != b {
            return Err(bad());
        }
        Ok(ack)
    }
}
fn message(tbs: &[u8]) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(tbs);
    m
}
/// A signer for local AckStored. `operational_authorized` must be established
/// outside this module from authenticated policy, not from the peer or ACK.
pub struct LocalAckSigner<'a> {
    pub key: &'a PKey<Private>,
    pub hop: &'a VerifiedCoreHopKey,
    pub current_generation: u64,
    pub now: u64,
    pub ledger_epoch: u64,
    pub residual_digest: [u8; 32],
    pub operational_authorized: bool,
}
impl AckSigner for LocalAckSigner<'_> {
    fn sign(
        &mut self,
        event: &VerifiedEvent,
        _generation: u64,
        state: FenceState,
    ) -> io::Result<Vec<u8>> {
        let (start, end) = self.hop.validity();
        let der = self.key.public_key_to_der().map_err(|_| bad())?;
        if !self.operational_authorized
            || !self.key.is_a(KeyType::ML_DSA_65)
            || sha256(&der) != self.hop.hop_spki_sha256()
            || self.hop.net_id() != event.event().net_id
            || self.current_generation != self.hop.identity_generation()
            || self.now < start
            || self.now >= end
        {
            return Err(bad());
        }
        let ack = Ack {
            event_digest: *event.candidate().digest.as_bytes(),
            receiver_core: self.hop.core_id(),
            receiver_generation: self.current_generation,
            ledger_epoch: self.ledger_epoch,
            state,
            executed_at: self.now,
            residual_digest: if state == FenceState::Fenced {
                [0; 32]
            } else {
                self.residual_digest
            },
        };
        let tbs = ack.encode()?;
        let mut s = Signer::new_without_digest(self.key).map_err(|_| bad())?;
        let sig = s.sign_oneshot_to_vec(&message(&tbs)).map_err(|_| bad())?;
        if sig.len() != SIGNATURE_LEN {
            return Err(bad());
        }
        let mut envelope = tbs;
        envelope.extend_from_slice(&sig);
        Ok(envelope)
    }
}
/// Verify a receiver-specific ACK. Caller must independently authorize the hop
/// key for CoreOperational ACKs and check current signer status, current
/// generation, authenticated network and expected receiver before calling.
#[allow(clippy::too_many_arguments, reason = "each expected identity and authorization fact is independently supplied")]
pub fn verify(
    raw: &[u8],
    expected_digest: [u8; 32],
    expected_net_id: [u8; 16],
    expected_core: u8,
    current_generation: u64,
    now: u64,
    operational_authorized: bool,
    hop: &VerifiedCoreHopKey,
    hop_spki_der: &[u8],
) -> io::Result<Ack> {
    if raw.len() != TBS_LEN + SIGNATURE_LEN || hop_spki_der.is_empty() || hop_spki_der.len() > 8192
    {
        return Err(bad());
    }
    let ack = Ack::decode(&raw[..TBS_LEN])?;
    let (start, end) = hop.validity();
    if !operational_authorized
        || hop.net_id() != expected_net_id
        || ack.event_digest != expected_digest
        || ack.receiver_core != expected_core
        || ack.receiver_core != hop.core_id()
        || ack.receiver_generation != current_generation
        || ack.receiver_generation != hop.identity_generation()
        || now < start
        || now >= end
        || ack.executed_at > now
        || ack.executed_at < start
        || ack.executed_at >= end
        || sha256(hop_spki_der) != hop.hop_spki_sha256()
    {
        return Err(bad());
    }
    let key = PKey::public_key_from_der(hop_spki_der).map_err(|_| bad())?;
    if !key.is_a(KeyType::ML_DSA_65) {
        return Err(bad());
    }
    let mut v = Verifier::new_without_digest(&key).map_err(|_| bad())?;
    if !v
        .verify_oneshot(&raw[TBS_LEN..], &message(&raw[..TBS_LEN]))
        .map_err(|_| bad())?
    {
        return Err(bad());
    }
    Ok(ack)
}
