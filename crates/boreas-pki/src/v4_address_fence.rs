//! Root-signed allocator ownership statement. A signature is not a distributed
//! lock: every use additionally needs a current independently fenced checkpoint
//! and a rollback-resistant, linearizable control-plane head. In particular,
//! two copied hosts with the same statement are NOT mutually fenced.

use crate::{v4_address::Pool, v4_address_directory::VerifiedDirectory,
    v4_core_trust::verify_root_signature, root_authorization::NetworkRootPin};

pub const DOMAIN: &[u8] = b"BOREAS-V4-ALLOCATOR-FENCE-V2\0";
const MAGIC: &[u8; 8] = b"BAFENCE\x02";
pub const FENCE_LEN: usize = 121;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error;

/// Canonical statement for the offline NetworkRoot issuer, not itself trusted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Statement {
    pub net: [u8; 16],
    pub directory_hash: [u8; 32],
    pub directory_sequence: u64,
    pub core: u8,
    pub core_generation: u64,
    pub allocator_epoch: u64,
    /// Unique deployment incarnation issued by the control plane.
    pub incarnation: [u8; 16],
    pub sequence: u64,
    pub not_before: u64,
    pub expires: u64,
}
impl Statement {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.net == [0; 16] || self.directory_hash == [0; 32]
            || self.directory_sequence == 0 || !(1..=16).contains(&self.core)
            || self.core_generation == 0 || self.allocator_epoch == 0
            || self.incarnation == [0; 16] || self.sequence == 0
            || self.not_before >= self.expires { return Err(Error); }
        let mut b = Vec::with_capacity(FENCE_LEN);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.net);
        b.extend_from_slice(&self.directory_hash);
        b.extend_from_slice(&self.directory_sequence.to_be_bytes());
        b.push(self.core);
        b.extend_from_slice(&self.core_generation.to_be_bytes());
        b.extend_from_slice(&self.allocator_epoch.to_be_bytes());
        b.extend_from_slice(&self.incarnation);
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.extend_from_slice(&self.not_before.to_be_bytes());
        b.extend_from_slice(&self.expires.to_be_bytes());
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != FENCE_LEN || &raw[..8] != MAGIC { return Err(Error); }
        fn take<const N: usize>(raw: &[u8], pos: &mut usize) -> Result<[u8; N], Error> {
            let end = pos.checked_add(N).ok_or(Error)?;
            let a = raw.get(*pos..end).ok_or(Error)?.try_into().map_err(|_| Error)?;
            *pos = end;
            Ok(a)
        }
        let mut p = 8;
        let s = Self {
            net: take(raw, &mut p)?, directory_hash: take(raw, &mut p)?,
            directory_sequence: u64::from_be_bytes(take(raw, &mut p)?),
            core: take::<1>(raw, &mut p)?[0],
            core_generation: u64::from_be_bytes(take(raw, &mut p)?),
            allocator_epoch: u64::from_be_bytes(take(raw, &mut p)?),
            incarnation: take(raw, &mut p)?, sequence: u64::from_be_bytes(take(raw, &mut p)?),
            not_before: u64::from_be_bytes(take(raw, &mut p)?),
            expires: u64::from_be_bytes(take(raw, &mut p)?),
        };
        if p != raw.len() || s.encode()? != raw { return Err(Error); }
        Ok(s)
    }
}

/// An opaque signature-checked token; it still is not an exclusive fence.
#[derive(Clone, Debug)]
pub struct VerifiedFence { statement: Statement, digest: [u8; 32] }
impl VerifiedFence {
    pub fn statement(&self) -> &Statement { &self.statement }
    pub fn digest(&self) -> [u8; 32] { self.digest }
    pub fn valid_at(&self, now: u64) -> bool {
        now >= self.statement.not_before && now < self.statement.expires
    }
}

/// Expected sequence/hash MUST be obtained independently from a current,
/// rollback-resistant control-plane head, not from the supplied statement.
#[allow(clippy::too_many_arguments)]
pub fn verify(raw: &[u8], pq: &[u8], root: &NetworkRootPin,
    directory: &VerifiedDirectory, pool: &Pool, expected_sequence: u64,
    expected_digest: [u8; 32], expected_core_generation: u64, now: u64)
    -> Result<VerifiedFence, Error> {
    let s = Statement::decode(raw)?;
    let digest = openssl::sha::sha256(raw);
    let c = pool.context();
    let (dn, de) = directory.validity();
    if root.net_id() != s.net || root.fingerprint().map_err(|_| Error)? != directory.root_fingerprint()
        || directory.net_id() != s.net || c.net().as_bytes() != &s.net
        || directory.hash() != s.directory_hash || directory.sequence() != s.directory_sequence
        || c.core().id() != s.core || c.epoch().value() != s.allocator_epoch
        || s.core_generation != expected_core_generation || s.sequence != expected_sequence
        || digest != expected_digest || s.not_before < dn || s.expires > de
        || now < s.not_before || now >= s.expires
        || directory.pool(c.core(), c.ack_timeout(), c.lease_ttl(), c.hold_floor(), c.hold_ceiling())
            .map_or(true, |verified| &verified != pool)
    { return Err(Error); }
    verify_root_signature(root, DOMAIN, raw, pq).map_err(|_| Error)?;
    Ok(VerifiedFence { statement: s, digest })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v1_magic_is_rejected_at_decode() {
        let base = Statement {
            net: [3; 16],
            directory_hash: [9; 32],
            directory_sequence: 1,
            core: 1,
            core_generation: 1,
            allocator_epoch: 1,
            incarnation: [7; 16],
            sequence: 1,
            not_before: 10,
            expires: 100,
        };
        let raw = base.encode().unwrap();
        assert!(Statement::decode(&raw).is_ok()); // v2 positive control
        let mut v1 = raw.clone();
        v1[7] = 1; // retired v1 MAGIC version byte (BAFENCE\x01)
        assert!(Statement::decode(&v1).is_err());
    }
}
