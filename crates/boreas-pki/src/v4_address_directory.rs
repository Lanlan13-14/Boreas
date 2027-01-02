//! Candidate v4 NetworkRoot-signed address-pool directory.
//! This fixed encoding is not a frozen protocol. A single signed directory
//! carries all Core ranges and static reservations, making overlap checkable.
//! A verified signature alone does NOT prove freshness: the runtime must use an
//! independent rollback-resistant policy/version floor, enforce the current root,
//! and fence superseded allocators before accepting a changed directory.

use crate::{
    network_policy::VerifiedNetworkContext,
    v4_address::{MAX_POOL_ADDRESSES, Pool},
    v4_core_trust::verify_root_signature,
    v4_lease::{AllocatorContext, AllocatorEpoch, CoreId, LeaseAddress, LeaseDuration, NetId},
    root_authorization::NetworkRootPin,
};
use std::net::Ipv4Addr;

pub const DOMAIN: &[u8] = b"BOREAS-V4-ADDRESS-DIRECTORY-V2\0";
const MAGIC: &[u8; 8] = b"BADIR\0\0\x02";
const MAX_RANGES: usize = 16;
const MAX_TBS: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub core: u8,
    pub allocator_epoch: u64,
    pub first: u32,
    pub last: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    pub net: [u8; 16],
    pub policy_digest: [u8; 32],
    pub sequence: u64,
    pub not_before: u64,
    pub expires: u64,
    pub ranges: Vec<Range>,
    pub static_reservations: Vec<u32>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error;
impl Directory {
    /// Offline issuer canonical encoding; returned bytes do not imply trust.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.net == [0; 16]
            || self.policy_digest == [0; 32]
            || self.sequence == 0
            || self.not_before >= self.expires
            || self.ranges.is_empty()
            || self.ranges.len() > MAX_RANGES
            || self.static_reservations.len() > MAX_POOL_ADDRESSES
        {
            return Err(Error);
        }
        let mut count = 0u64;
        for (i, a) in self.ranges.iter().enumerate() {
            if CoreId::new(a.core).is_none()
                || a.allocator_epoch == 0
                || a.first > a.last
                || (i > 0 && self.ranges[i - 1].last >= a.first)
                || self.ranges[..i].iter().any(|r| r.core == a.core)
            {
                return Err(Error);
            }
            count = count
                .checked_add(u64::from(a.last) - u64::from(a.first) + 1)
                .ok_or(Error)?;
            if count > MAX_POOL_ADDRESSES as u64 {
                return Err(Error);
            }
            for n in a.first..=a.last {
                LeaseAddress::new(Ipv4Addr::from(n)).map_err(|_| Error)?;
            }
        }
        for (i, a) in self.static_reservations.iter().enumerate() {
            if (i > 0 && self.static_reservations[i - 1] >= *a)
                || self.ranges.iter().any(|r| *a >= r.first && *a <= r.last)
                || LeaseAddress::new(Ipv4Addr::from(*a)).is_err()
            {
                return Err(Error);
            }
        }
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(&self.net);
        b.extend_from_slice(&self.policy_digest);
        for n in [self.sequence, self.not_before, self.expires] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.push(self.ranges.len() as u8);
        b.extend_from_slice(&(self.static_reservations.len() as u16).to_be_bytes());
        for r in &self.ranges {
            b.push(r.core);
            b.extend_from_slice(&r.allocator_epoch.to_be_bytes());
            b.extend_from_slice(&r.first.to_be_bytes());
            b.extend_from_slice(&r.last.to_be_bytes());
        }
        for a in &self.static_reservations {
            b.extend_from_slice(&a.to_be_bytes());
        }
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() < 91 || raw.len() > MAX_TBS || raw.get(..8) != Some(MAGIC.as_slice()) {
            return Err(Error);
        }
        fn take<const N: usize>(raw: &[u8], p: &mut usize) -> Result<[u8; N], Error> {
            let end = p.checked_add(N).ok_or(Error)?;
            let b = raw
                .get(*p..end)
                .ok_or(Error)?
                .try_into()
                .map_err(|_| Error)?;
            *p = end;
            Ok(b)
        }
        let mut p = 8;
        let net = take(raw, &mut p)?;
        let policy_digest = take(raw, &mut p)?;
        let sequence = u64::from_be_bytes(take(raw, &mut p)?);
        let not_before = u64::from_be_bytes(take(raw, &mut p)?);
        let expires = u64::from_be_bytes(take(raw, &mut p)?);
        let n = take::<1>(raw, &mut p)?[0] as usize;
        let s = u16::from_be_bytes(take(raw, &mut p)?) as usize;
        if n == 0 || n > MAX_RANGES || s > MAX_POOL_ADDRESSES {
            return Err(Error);
        }
        let mut ranges = Vec::with_capacity(n);
        let mut static_reservations = Vec::with_capacity(s);
        for _ in 0..n {
            ranges.push(Range {
                core: take::<1>(raw, &mut p)?[0],
                allocator_epoch: u64::from_be_bytes(take(raw, &mut p)?),
                first: u32::from_be_bytes(take(raw, &mut p)?),
                last: u32::from_be_bytes(take(raw, &mut p)?),
            });
        }
        for _ in 0..s {
            static_reservations.push(u32::from_be_bytes(take(raw, &mut p)?));
        }
        let v = Self {
            net,
            policy_digest,
            sequence,
            not_before,
            expires,
            ranges,
            static_reservations,
        };
        if p != raw.len() || v.encode()? != raw {
            return Err(Error);
        }
        Ok(v)
    }
}
/// Private fields prevent treating an unsigned directory as verified.
#[derive(Clone, Debug)]
pub struct VerifiedDirectory {
    directory: Directory,
    hash: [u8; 32],
    root_fingerprint: [u8; 32],
}
impl VerifiedDirectory {
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }
    pub fn net_id(&self) -> [u8; 16] {
        self.directory.net
    }
    pub fn policy_digest(&self) -> [u8; 32] {
        self.directory.policy_digest
    }
    pub fn sequence(&self) -> u64 {
        self.directory.sequence
    }
    pub fn owns(&self, core: u8, epoch: u64, address: LeaseAddress) -> bool {
        let value = u32::from(address.address());
        self.directory.ranges.iter().any(|r| {
            r.core == core && r.allocator_epoch == epoch && value >= r.first && value <= r.last
        })
    }
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn validity(&self) -> (u64, u64) {
        (self.directory.not_before, self.directory.expires)
    }
    /// Signed ranges of this verified directory, in encoded order.
    pub fn ranges(&self) -> &[Range] {
        &self.directory.ranges
    }
    /// The caller supplies locally bounded operational timeouts; the signed
    /// ranges, static reservations, network, owner and epoch cannot be changed.
    pub fn pool(
        &self,
        core: CoreId,
        ack: LeaseDuration,
        ttl: LeaseDuration,
        hold_floor: LeaseDuration,
        hold_ceiling: LeaseDuration,
    ) -> Result<Pool, Error> {
        let d = &self.directory;
        let range = d.ranges.iter().find(|r| r.core == core.id()).ok_or(Error)?;
        let c = AllocatorContext::new(
            NetId::from_bytes(d.net),
            core,
            AllocatorEpoch::new(range.allocator_epoch).ok_or(Error)?,
            ack,
            ttl,
            hold_floor,
            hold_ceiling,
        )
        .map_err(|_| Error)?;
        let addresses = (range.first..=range.last)
            .map(|a| LeaseAddress::new(Ipv4Addr::from(a)).map_err(|_| Error))
            .collect::<Result<Vec<_>, _>>()?;
        let statics = d
            .static_reservations
            .iter()
            .map(|a| LeaseAddress::new(Ipv4Addr::from(*a)).map_err(|_| Error))
            .collect::<Result<Vec<_>, _>>()?;
        Pool::new(c, addresses, statics).map_err(|_| Error)
    }
}
/// `expected_sequence` and `expected_hash` MUST come from a trusted independent
/// anti-rollback control plane, not from this very object or the local disk.
#[allow(clippy::too_many_arguments, reason = "independent root, policy, signatures and watermarks are required")]
pub fn verify(
    raw: &[u8],
    pq: &[u8],
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    expected_sequence: u64,
    expected_hash: [u8; 32],
    now: u64,
) -> Result<VerifiedDirectory, Error> {
    let d = Directory::decode(raw)?;
    let hash = openssl::sha::sha256(raw);
    let (pn, pe) = policy.validity();
    if root.net_id() != policy.net_id()
        || d.net != policy.net_id()
        || root.fingerprint().map_err(|_| Error)? != policy.root_key_fingerprint()
        || d.policy_digest != policy.policy_digest()
        || d.sequence != expected_sequence
        || hash != expected_hash
        || d.not_before < pn
        || d.expires > pe
        || now < d.not_before
        || now >= d.expires
    {
        return Err(Error);
    }
    let overlay = policy.overlay_base();
    for r in &d.ranges {
        for a in [r.first, r.last] {
            let o = Ipv4Addr::from(a).octets();
            if o[0] != overlay[0] || o[1] != overlay[1] {
                return Err(Error);
            }
        }
    }
    for a in &d.static_reservations {
        let o = Ipv4Addr::from(*a).octets();
        if o[0] != overlay[0] || o[1] != overlay[1] {
            return Err(Error);
        }
    }
    verify_root_signature(root, DOMAIN, raw, pq).map_err(|_| Error)?;
    Ok(VerifiedDirectory {
        directory: d,
        hash,
        root_fingerprint: policy.root_key_fingerprint(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_policy::verify_network_policy;
    use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
    use openssl::{
        pkey::{KeyType, PKey, Private},
        sign::Signer,
    };
    fn sign(k: &PKey<Private>, msg: &[u8]) -> Vec<u8> {
        Signer::new_without_digest(k)
            .unwrap()
            .sign_oneshot_to_vec(msg)
            .unwrap()
    }
    #[test]
    fn v1_magic_is_rejected_at_decode() {
        let d = Directory {
            net: [3; 16],
            policy_digest: [9; 32],
            sequence: 1,
            not_before: 10,
            expires: 100,
            ranges: vec![Range { core: 1, allocator_epoch: 1, first: 0x0a140101, last: 0x0a140102 }],
            static_reservations: vec![],
        };
        let raw = d.encode().unwrap();
        assert!(Directory::decode(&raw).is_ok()); // v2 positive control
        let mut v1 = raw.clone();
        v1[7] = 1; // retired v1 MAGIC version byte (BADIR\0\0\x01)
        assert!(Directory::decode(&v1).is_err());
    }
    #[test]
    fn real_root_mldsa_signature_disjoint_pools_replay_and_tamper() {
        let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32]).unwrap();
        let net = [3; 16];
        let pin = NetworkRootPin::provisioned(
            net,
            MldsaParameterSet::Mldsa65,
            pq.public_key_to_der().unwrap(),
        )
        .unwrap();
        let candidate = NetworkPolicyCandidate {
            net_id: net,
            root_key_fingerprint: pin.fingerprint().unwrap(),
            overlay_base: [10, 20, 0, 0],
            version: boreas_proto::network_policy::SCHEMA_VERSION,
            seq: 1,
            issued_at: 10,
            expires: 1000,
        };
        let policy_raw = candidate.encode_tbs().unwrap();
        let m = NetworkPolicyCandidate::signature_input(&policy_raw).unwrap();
        let policy =
            verify_network_policy(&policy_raw, &sign(&pq, &m), &pin, net, 15)
                .unwrap()
                .require_default_runtime()
                .unwrap();
        let mut d = Directory {
            net,
            policy_digest: policy.policy_digest(),
            sequence: 4,
            not_before: 10,
            expires: 100,
            ranges: vec![
                Range {
                    core: 1,
                    allocator_epoch: 1,
                    first: 0x0a140101,
                    last: 0x0a140102,
                },
                Range {
                    core: 2,
                    allocator_epoch: 1,
                    first: 0x0a140103,
                    last: 0x0a140104,
                },
            ],
            static_reservations: vec![0x0a140105],
        };
        let raw = d.encode().unwrap();
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(&raw);
        let ps = sign(&pq, &msg);
        let hash = openssl::sha::sha256(&raw);
        let verified = verify(&raw, &ps, &pin, &policy, 4, hash, 15).unwrap();
        let span = |v| LeaseDuration::from_micros(v).unwrap();
        let a = verified
            .pool(
                CoreId::new(1).unwrap(),
                span(10),
                span(50),
                span(10),
                span(20),
            )
            .unwrap();
        let b = verified
            .pool(
                CoreId::new(2).unwrap(),
                span(10),
                span(50),
                span(10),
                span(20),
            )
            .unwrap();
        assert!(a.addresses().iter().all(|x| !b.addresses().contains(x)));
        assert!(verify(&raw, &ps, &pin, &policy, 5, hash, 15).is_err());
        assert!(verify(&raw, &ps, &pin, &policy, 4, [0; 32], 15).is_err());
        let mut bad = ps.clone();
        bad[0] ^= 1;
        assert!(verify(&raw, &bad, &pin, &policy, 4, hash, 15).is_err());
        assert!(verify(&raw, &ps, &pin, &policy, 4, hash, 100).is_err());
        d.ranges[1].first = d.ranges[0].last;
        assert!(d.encode().is_err());
        d.ranges[1].first += 1;
        d.static_reservations[0] = d.ranges[0].first;
        assert!(d.encode().is_err());
    }
}
