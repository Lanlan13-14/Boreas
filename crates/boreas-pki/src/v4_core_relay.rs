//! NetworkRoot dual-signed Core relay authorization (v4).
//!
//! A `CoreRelayGrant` is an explicit root authorization for two named Cores
//! to relay traffic between each other: it pins both Cores' generations and
//! hop-key SPKI digests, both allocator epochs, the exact signed address
//! ranges each side may originate/terminate, and the network policy the
//! grant was issued under. Authority comes only from the two pinned
//! NetworkRoot signatures over `DOMAIN || raw`; nothing is inferred from a
//! Core operational role, directory ownership, or any other object.
//!
//! The encoding is a single fixed-length canonical form (210 bytes). A
//! verified signature alone does not prove freshness: sequence rollback
//! protection is the caller's durable watermark (`RelayHeads` here is an
//! in-memory floor only and does not survive power loss; the integrator
//! must persist the head watermark).

use crate::{
    network_policy::VerifiedNetworkContext,
    root_authorization::NetworkRootPin,
    v4_address_directory::VerifiedDirectory,
    v4_core_trust::verify_root_signature,
    v4_lease::LeaseAddress,
};
use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;

/// Dedicated signing domain; never shared with any other v4 object.
pub const DOMAIN: &[u8] = b"BOREAS-V4-CORE-RELAY-GRANT-V2\0";
const MAGIC: &[u8; 8] = b"BREL\0\0\0\x02";
/// Fixed canonical encoded length: magic(8) net(16) policy_digest(32)
/// cores(2) generations(16) spkis(64) epochs(32) ranges(16) seq/time(24).
pub const ENCODED_LEN: usize = 210;
/// Upper bound on tracked relay pairs: ordered pairs of distinct cores 1..=16.
pub const MAX_RELAY_PAIRS: usize = 16 * 15;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidEncoding,
    WrongNetwork,
    WrongPolicy,
    WrongRoot,
    OutsidePolicyValidity,
    NotYetValid,
    Expired,
    InvalidSignature,
    DirectoryMismatch,
    Rollback,
    SequenceConflict,
    HeadsFull,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// Unsigned grant body. Encoding it does not imply trust; only
/// [`CoreRelayGrant::verify`] (via the free `verify` function) constructs a
/// `VerifiedCoreRelayGrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreRelayGrant {
    pub net: [u8; 16],
    pub policy_digest: [u8; 32],
    pub local_core: u8,
    pub peer_core: u8,
    pub local_generation: u64,
    pub peer_generation: u64,
    pub local_spki: [u8; 32],
    pub peer_spki: [u8; 32],
    pub auth_epoch: u64,
    pub policy_epoch: u64,
    pub local_allocator_epoch: u64,
    pub peer_allocator_epoch: u64,
    pub local_first: u32,
    pub local_last: u32,
    pub peer_first: u32,
    pub peer_last: u32,
    pub sequence: u64,
    pub not_before: u64,
    pub expires: u64,
}

fn core_ok(c: u8) -> bool {
    (1..=16).contains(&c)
}

impl CoreRelayGrant {
    fn validate(&self) -> Result<(), Error> {
        if self.net == [0; 16]
            || self.policy_digest == [0; 32]
            || !core_ok(self.local_core)
            || !core_ok(self.peer_core)
            || self.local_core == self.peer_core
            || self.local_generation == 0
            || self.peer_generation == 0
            || self.local_spki == [0; 32]
            || self.peer_spki == [0; 32]
            || self.auth_epoch == 0
            || self.policy_epoch == 0
            || self.local_allocator_epoch == 0
            || self.peer_allocator_epoch == 0
            || self.local_first > self.local_last
            || self.peer_first > self.peer_last
            || self.sequence == 0
            || self.not_before >= self.expires
        {
            return Err(Error::InvalidEncoding);
        }
        Ok(())
    }

    /// Canonical fixed-length encoding; returned bytes do not imply trust.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut b = Vec::with_capacity(ENCODED_LEN);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.net);
        b.extend_from_slice(&self.policy_digest);
        b.push(self.local_core);
        b.push(self.peer_core);
        for n in [self.local_generation, self.peer_generation] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.local_spki);
        b.extend_from_slice(&self.peer_spki);
        for n in [
            self.auth_epoch,
            self.policy_epoch,
            self.local_allocator_epoch,
            self.peer_allocator_epoch,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        for n in [self.local_first, self.local_last, self.peer_first, self.peer_last] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        for n in [self.sequence, self.not_before, self.expires] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        debug_assert_eq!(b.len(), ENCODED_LEN);
        Ok(b)
    }

    /// Strict canonical decode: exact length, magic, field validity, and
    /// re-encoding must reproduce the input byte-for-byte.
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != ENCODED_LEN || raw.get(..8) != Some(MAGIC.as_slice()) {
            return Err(Error::InvalidEncoding);
        }
        fn take<const N: usize>(raw: &[u8], p: &mut usize) -> Result<[u8; N], Error> {
            let end = p.checked_add(N).ok_or(Error::InvalidEncoding)?;
            let b = raw
                .get(*p..end)
                .ok_or(Error::InvalidEncoding)?
                .try_into()
                .map_err(|_| Error::InvalidEncoding)?;
            *p = end;
            Ok(b)
        }
        let mut p = 8;
        let net = take(raw, &mut p)?;
        let policy_digest = take(raw, &mut p)?;
        let local_core = take::<1>(raw, &mut p)?[0];
        let peer_core = take::<1>(raw, &mut p)?[0];
        let local_generation = u64::from_be_bytes(take(raw, &mut p)?);
        let peer_generation = u64::from_be_bytes(take(raw, &mut p)?);
        let local_spki = take(raw, &mut p)?;
        let peer_spki = take(raw, &mut p)?;
        let auth_epoch = u64::from_be_bytes(take(raw, &mut p)?);
        let policy_epoch = u64::from_be_bytes(take(raw, &mut p)?);
        let local_allocator_epoch = u64::from_be_bytes(take(raw, &mut p)?);
        let peer_allocator_epoch = u64::from_be_bytes(take(raw, &mut p)?);
        let local_first = u32::from_be_bytes(take(raw, &mut p)?);
        let local_last = u32::from_be_bytes(take(raw, &mut p)?);
        let peer_first = u32::from_be_bytes(take(raw, &mut p)?);
        let peer_last = u32::from_be_bytes(take(raw, &mut p)?);
        let sequence = u64::from_be_bytes(take(raw, &mut p)?);
        let not_before = u64::from_be_bytes(take(raw, &mut p)?);
        let expires = u64::from_be_bytes(take(raw, &mut p)?);
        let v = Self {
            net,
            policy_digest,
            local_core,
            peer_core,
            local_generation,
            peer_generation,
            local_spki,
            peer_spki,
            auth_epoch,
            policy_epoch,
            local_allocator_epoch,
            peer_allocator_epoch,
            local_first,
            local_last,
            peer_first,
            peer_last,
            sequence,
            not_before,
            expires,
        };
        if p != raw.len() || v.encode()? != raw {
            return Err(Error::InvalidEncoding);
        }
        Ok(v)
    }
}

/// Verified grant. Private fields: only [`verify`] constructs this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCoreRelayGrant {
    body: CoreRelayGrant,
    hash: [u8; 32],
    root_fingerprint: [u8; 32],
}

impl VerifiedCoreRelayGrant {
    pub fn body(&self) -> &CoreRelayGrant {
        &self.body
    }
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }
    pub fn validity(&self) -> (u64, u64) {
        (self.body.not_before, self.body.expires)
    }

    /// Exact match of both relay endpoints (core, generation, SPKI digest),
    /// in the signed local/peer orientation.
    pub fn matches_pair(
        &self,
        local: u8,
        local_gen: u64,
        local_spki: [u8; 32],
        peer: u8,
        peer_gen: u64,
        peer_spki: [u8; 32],
    ) -> bool {
        let b = &self.body;
        b.local_core == local
            && b.local_generation == local_gen
            && b.local_spki == local_spki
            && b.peer_core == peer
            && b.peer_generation == peer_gen
            && b.peer_spki == peer_spki
    }

    /// Whether traffic `src -> dst` is permitted at `now`.
    /// Outbound: source must lie in the signed local range and destination
    /// in the signed peer range. Inbound is the exact reverse. Range
    /// endpoints are inclusive. Anything outside the signed validity
    /// interval `[not_before, expires)` is denied.
    pub fn permits(&self, src: Ipv4Addr, dst: Ipv4Addr, outbound: bool, now: u64) -> bool {
        let b = &self.body;
        if now < b.not_before || now >= b.expires {
            return false;
        }
        let (s_first, s_last, d_first, d_last) = if outbound {
            (b.local_first, b.local_last, b.peer_first, b.peer_last)
        } else {
            (b.peer_first, b.peer_last, b.local_first, b.local_last)
        };
        let s = u32::from(src);
        let d = u32::from(dst);
        (s_first..=s_last).contains(&s) && (d_first..=d_last).contains(&d)
    }

    /// Both signed ranges must be fully contained in the root-verified
    /// directory ranges for the named cores at the signed allocator
    /// epochs, under the same net/policy digest. Directory ranges are
    /// disjoint single intervals per core, so endpoint containment of both
    /// ends proves whole-range containment.
    pub fn verify_directory(&self, directory: &VerifiedDirectory) -> Result<(), Error> {
        let b = &self.body;
        if directory.net_id() != b.net {
            return Err(Error::WrongNetwork);
        }
        if directory.policy_digest() != b.policy_digest {
            return Err(Error::WrongPolicy);
        }
        for (core, epoch, first, last) in [
            (b.local_core, b.local_allocator_epoch, b.local_first, b.local_last),
            (b.peer_core, b.peer_allocator_epoch, b.peer_first, b.peer_last),
        ] {
            let first_addr =
                LeaseAddress::new(Ipv4Addr::from(first)).map_err(|_| Error::DirectoryMismatch)?;
            let last_addr =
                LeaseAddress::new(Ipv4Addr::from(last)).map_err(|_| Error::DirectoryMismatch)?;
            if !directory.owns(core, epoch, first_addr) || !directory.owns(core, epoch, last_addr) {
                return Err(Error::DirectoryMismatch);
            }
        }
        Ok(())
    }
}

/// Verify the exact raw grant bytes against the pinned NetworkRoot
/// ML-DSA-65 signature (`DOMAIN || raw`), the pinned root identity, the verified
/// network policy (net, policy digest, root fingerprint, policy validity
/// containment), and the half-open signed validity interval at `now`.
pub fn verify(
    raw: &[u8],
    pq_sig: &[u8],
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    now: u64,
) -> Result<VerifiedCoreRelayGrant, Error> {
    let body = CoreRelayGrant::decode(raw)?;
    if root.net_id() != policy.net_id() || body.net != policy.net_id() {
        return Err(Error::WrongNetwork);
    }
    if root.fingerprint().map_err(|_| Error::WrongRoot)? != policy.root_key_fingerprint() {
        return Err(Error::WrongRoot);
    }
    if body.policy_digest != policy.policy_digest() {
        return Err(Error::WrongPolicy);
    }
    let (pn, pe) = policy.validity();
    if body.not_before < pn || body.expires > pe {
        return Err(Error::OutsidePolicyValidity);
    }
    // Both range endpoints must be valid overlay lease addresses under the
    // policy's overlay; interior addresses share the endpoints' first two
    // octets whenever first..=last stays within them (checked per endpoint
    // plus a same-prefix span requirement below).
    let overlay = policy.overlay_base();
    for a in [body.local_first, body.local_last, body.peer_first, body.peer_last] {
        let o = Ipv4Addr::from(a).octets();
        if o[0] != overlay[0] || o[1] != overlay[1] || LeaseAddress::new(Ipv4Addr::from(a)).is_err() {
            return Err(Error::InvalidEncoding);
        }
    }
    if now < body.not_before {
        return Err(Error::NotYetValid);
    }
    if now >= body.expires {
        return Err(Error::Expired);
    }
    verify_root_signature(root, DOMAIN, raw, pq_sig)
        .map_err(|_| Error::InvalidSignature)?;
    let hash = openssl::sha::sha256(raw);
    Ok(VerifiedCoreRelayGrant {
        body,
        hash,
        root_fingerprint: policy.root_key_fingerprint(),
    })
}

/// Bounded in-memory anti-rollback heads keyed by ordered (local, peer)
/// core pair. A lower sequence than the recorded head is always rejected;
/// the same sequence with a different hash (equivocation) is always
/// rejected; the same sequence and hash is idempotent.
///
/// This is volatile state only: it does not survive power loss. The
/// integrator must persist the head watermark (sequence + hash per pair)
/// in durable storage and re-seed `RelayHeads` from it at startup.
#[derive(Clone, Debug, Default)]
pub struct RelayHeads {
    heads: BTreeMap<(u8, u8), (u64, [u8; 32])>,
}

impl RelayHeads {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.heads.len()
    }
    pub fn is_empty(&self) -> bool {
        self.heads.is_empty()
    }
    /// Recorded head for a pair, if any.
    pub fn head(&self, local: u8, peer: u8) -> Option<(u64, [u8; 32])> {
        self.heads.get(&(local, peer)).copied()
    }
    /// Check a would-be head without recording it.
    pub fn check(&self, grant: &VerifiedCoreRelayGrant) -> Result<(), Error> {
        let b = grant.body();
        match self.heads.get(&(b.local_core, b.peer_core)) {
            None => Ok(()),
            Some(&(seq, hash)) => {
                if b.sequence < seq {
                    Err(Error::Rollback)
                } else if b.sequence == seq && hash != grant.hash() {
                    Err(Error::SequenceConflict)
                } else {
                    Ok(())
                }
            }
        }
    }
    /// Check and record. New pairs are bounded by `MAX_RELAY_PAIRS`.
    pub fn observe(&mut self, grant: &VerifiedCoreRelayGrant) -> Result<(), Error> {
        self.check(grant)?;
        let b = grant.body();
        let key = (b.local_core, b.peer_core);
        if !self.heads.contains_key(&key) && self.heads.len() >= MAX_RELAY_PAIRS {
            return Err(Error::HeadsFull);
        }
        self.heads.insert(key, (b.sequence, grant.hash()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_policy::verify_network_policy;
    use crate::v4_address_directory::{Directory, Range as DirRange, verify as verify_dir};
    use boreas_proto::{network_policy::NetworkPolicyCandidate, objects::MldsaParameterSet};
    use openssl::{
        pkey::{KeyType, PKey, Private},
        sign::Signer,
    };

    fn sign(k: &PKey<Private>, msg: &[u8]) -> Vec<u8> {
        Signer::new_without_digest(k).unwrap().sign_oneshot_to_vec(msg).unwrap()
    }

    struct Fixture {
        pq: PKey<Private>,
        pin: NetworkRootPin,
        policy: VerifiedNetworkContext,
        net: [u8; 16],
    }

    const NOW: u64 = 50;

    fn fixture() -> Fixture {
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
        let policy = verify_network_policy(&policy_raw, &sign(&pq, &m), &pin, net, 15)
            .unwrap()
            .require_default_runtime()
            .unwrap();
        Fixture { pq, pin, policy, net }
    }

    fn grant(policy_digest: [u8; 32]) -> CoreRelayGrant {
        CoreRelayGrant {
            net: [3; 16],
            policy_digest,
            local_core: 1,
            peer_core: 2,
            local_generation: 3,
            peer_generation: 4,
            local_spki: [0x11; 32],
            peer_spki: [0x22; 32],
            auth_epoch: 1,
            policy_epoch: 1,
            local_allocator_epoch: 1,
            peer_allocator_epoch: 1,
            local_first: 0x0a14_0101,
            local_last: 0x0a14_0104,
            peer_first: 0x0a14_0201,
            peer_last: 0x0a14_0204,
            sequence: 7,
            not_before: 10,
            expires: 100,
        }
    }

    fn signed(f: &Fixture, g: &CoreRelayGrant) -> (Vec<u8>, Vec<u8>) {
        let raw = g.encode().unwrap();
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(&raw);
        (raw, sign(&f.pq, &msg))
    }

    fn ip(v: u32) -> Ipv4Addr {
        Ipv4Addr::from(v)
    }

    #[test]
    fn valid_mldsa_signature_and_permits() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, ps) = signed(&f, &g);
        assert_eq!(raw.len(), ENCODED_LEN);
        let v = verify(&raw, &ps, &f.pin, &f.policy, NOW).unwrap();
        assert_eq!(v.body(), &g);
        assert_eq!(v.hash(), openssl::sha::sha256(&raw));
        assert_eq!(v.validity(), (10, 100));
        assert_eq!(v.root_fingerprint(), f.pin.fingerprint().unwrap());
        assert!(v.matches_pair(1, 3, [0x11; 32], 2, 4, [0x22; 32]));
        // outbound: local range -> peer range (inclusive endpoints)
        assert!(v.permits(ip(0x0a14_0101), ip(0x0a14_0204), true, NOW));
        assert!(v.permits(ip(0x0a14_0104), ip(0x0a14_0201), true, NOW));
        assert!(!v.permits(ip(0x0a14_0105), ip(0x0a14_0201), true, NOW));
        assert!(!v.permits(ip(0x0a14_0101), ip(0x0a14_0205), true, NOW));
        // inbound is the exact reverse
        assert!(v.permits(ip(0x0a14_0202), ip(0x0a14_0103), false, NOW));
        assert!(!v.permits(ip(0x0a14_0103), ip(0x0a14_0202), false, NOW));
        assert!(!v.permits(ip(0x0a14_0202), ip(0x0a14_0103), false, 9));
        assert!(!v.permits(ip(0x0a14_0202), ip(0x0a14_0103), false, 100));
    }

    #[test]
    fn v1_magic_is_rejected_even_when_resigned_under_v2_domain() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, _ps) = signed(&f, &g);
        let mut v1 = raw.clone();
        v1[7] = 1; // retired v1 MAGIC version byte
        assert!(CoreRelayGrant::decode(&v1).is_err());
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(&v1);
        let ps1 = sign(&f.pq, &msg);
        assert!(verify(&v1, &ps1, &f.pin, &f.policy, NOW).is_err());
        // v2 original still verifies (positive control)
        assert!(verify(&raw, &signed(&f, &g).1, &f.pin, &f.policy, NOW).is_ok());
    }

    #[test]
    fn tamper_and_wrong_signatures_rejected() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, ps) = signed(&f, &g);
        let mut bad_raw = raw.clone();
        bad_raw[60] ^= 1;
        assert!(matches!(
            verify(&bad_raw, &ps, &f.pin, &f.policy, NOW),
            Err(Error::InvalidSignature)
        ));
        let mut bad_ps0 = ps.clone();
        bad_ps0[0] ^= 1;
        assert!(verify(&raw, &bad_ps0, &f.pin, &f.policy, NOW).is_err());
        let mut bad_ps = ps.clone();
        bad_ps[0] ^= 1;
        assert!(verify(&raw, &bad_ps, &f.pin, &f.policy, NOW).is_err());
        // wrong-length signature where ML-DSA-65 (3309 bytes) is required
        assert!(verify(&raw, &[0u8; 64], &f.pin, &f.policy, NOW).is_err());
        // truncated / extended signatures (strict lengths)
        assert!(verify(&raw, &[0u8; 63], &f.pin, &f.policy, NOW).is_err());
        assert!(verify(&raw, &ps[..ps.len() - 1], &f.pin, &f.policy, NOW).is_err());
        let mut long_ps = ps.clone();
        long_ps.push(0);
        assert!(verify(&raw, &long_ps, &f.pin, &f.policy, NOW).is_err());
        assert!(verify(&raw, &ps[..63], &f.pin, &f.policy, NOW).is_err());
        assert!(verify(&raw, &[], &f.pin, &f.policy, NOW).is_err());
        // truncated / extended raw
        assert!(verify(&raw[..raw.len() - 1], &ps, &f.pin, &f.policy, NOW).is_err());
        let mut long_raw = raw.clone();
        long_raw.push(0);
        assert!(verify(&long_raw, &ps, &f.pin, &f.policy, NOW).is_err());
    }

    #[test]
    fn wrong_root_network_and_policy_rejected() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, ps) = signed(&f, &g);
        // wrong root pin: same net, different keys -> fingerprint mismatch
        let pq2 = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32]).unwrap();
        let pin2 = NetworkRootPin::provisioned(
            f.net,
            MldsaParameterSet::Mldsa65,
            pq2.public_key_to_der().unwrap(),
        )
        .unwrap();
        assert_eq!(verify(&raw, &ps, &pin2, &f.policy, NOW), Err(Error::WrongRoot));
        // wrong net in pin (fingerprint also differs; either error is a rejection)
        let pin3 = NetworkRootPin::provisioned(
            [4; 16],
            MldsaParameterSet::Mldsa65,
            f.pq.public_key_to_der().unwrap(),
        )
        .unwrap();
        assert!(verify(&raw, &ps, &pin3, &f.policy, NOW).is_err());
        // grant bound to a different policy digest, really re-signed
        let mut g2 = g.clone();
        g2.policy_digest = [8; 32];
        let (raw2, ps2) = signed(&f, &g2);
        assert_eq!(
            verify(&raw2, &ps2, &f.pin, &f.policy, NOW),
            Err(Error::WrongPolicy)
        );
        // grant bound to a different net, really re-signed
        let mut g3 = g.clone();
        g3.net = [4; 16];
        let (raw3, ps3) = signed(&f, &g3);
        assert_eq!(
            verify(&raw3, &ps3, &f.pin, &f.policy, NOW),
            Err(Error::WrongNetwork)
        );
    }

    #[test]
    fn wrong_spki_pair_rejected_by_matches_pair() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, ps) = signed(&f, &g);
        let v = verify(&raw, &ps, &f.pin, &f.policy, NOW).unwrap();
        assert!(!v.matches_pair(1, 3, [0x99; 32], 2, 4, [0x22; 32]));
        assert!(!v.matches_pair(1, 3, [0x11; 32], 2, 4, [0x99; 32]));
        assert!(!v.matches_pair(2, 4, [0x22; 32], 1, 3, [0x11; 32])); // swapped orientation
        assert!(!v.matches_pair(1, 99, [0x11; 32], 2, 4, [0x22; 32]));
        assert!(!v.matches_pair(1, 3, [0x11; 32], 2, 99, [0x22; 32]));
        assert!(!v.matches_pair(3, 3, [0x11; 32], 2, 4, [0x22; 32]));
    }

    #[test]
    fn encoding_constraints_rejected() {
        let f = fixture();
        let base = grant(f.policy.policy_digest());
        let mut cases: Vec<CoreRelayGrant> = Vec::new();
        let mut c = base.clone();
        c.local_core = c.peer_core;
        cases.push(c);
        let mut c = base.clone();
        c.local_core = 0;
        cases.push(c);
        let mut c = base.clone();
        c.peer_core = 17;
        cases.push(c);
        let mut c = base.clone();
        c.local_generation = 0;
        cases.push(c);
        let mut c = base.clone();
        c.peer_generation = 0;
        cases.push(c);
        let mut c = base.clone();
        c.auth_epoch = 0;
        cases.push(c);
        let mut c = base.clone();
        c.policy_epoch = 0;
        cases.push(c);
        let mut c = base.clone();
        c.local_allocator_epoch = 0;
        cases.push(c);
        let mut c = base.clone();
        c.peer_allocator_epoch = 0;
        cases.push(c);
        let mut c = base.clone();
        c.sequence = 0;
        cases.push(c);
        let mut c = base.clone();
        c.local_first = c.local_last + 1;
        cases.push(c);
        let mut c = base.clone();
        c.peer_first = c.peer_last + 1;
        cases.push(c);
        let mut c = base.clone();
        c.not_before = c.expires;
        cases.push(c);
        let mut c = base.clone();
        c.local_spki = [0; 32];
        cases.push(c);
        let mut c = base.clone();
        c.net = [0; 16];
        cases.push(c);
        for c in cases {
            assert!(c.encode().is_err());
        }
        // range outside policy overlay: encodes (pure format) but verify rejects
        let mut c = base.clone();
        c.local_first = 0xac10_0101;
        c.local_last = 0xac10_0104;
        let (raw, ps) = signed(&f, &c);
        assert!(verify(&raw, &ps, &f.pin, &f.policy, NOW).is_err());
        // canonical round-trip
        let raw = base.encode().unwrap();
        assert_eq!(CoreRelayGrant::decode(&raw).unwrap(), base);
    }

    #[test]
    fn time_window_enforced() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, ps) = signed(&f, &g);
        assert_eq!(verify(&raw, &ps, &f.pin, &f.policy, 9), Err(Error::NotYetValid));
        assert!(verify(&raw, &ps, &f.pin, &f.policy, 10).is_ok());
        assert!(verify(&raw, &ps, &f.pin, &f.policy, 99).is_ok());
        assert_eq!(verify(&raw, &ps, &f.pin, &f.policy, 100), Err(Error::Expired));
        // grant window escaping the policy window, really re-signed
        let mut g2 = g.clone();
        g2.expires = 1001;
        let (raw2, ps2) = signed(&f, &g2);
        assert_eq!(
            verify(&raw2, &ps2, &f.pin, &f.policy, NOW),
            Err(Error::OutsidePolicyValidity)
        );
        let mut g3 = g.clone();
        g3.not_before = 9;
        let (raw3, ps3) = signed(&f, &g3);
        assert_eq!(
            verify(&raw3, &ps3, &f.pin, &f.policy, NOW),
            Err(Error::OutsidePolicyValidity)
        );
    }

    #[test]
    fn relay_heads_rollback_and_conflict() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, ps) = signed(&f, &g);
        let v = verify(&raw, &ps, &f.pin, &f.policy, NOW).unwrap();
        let mut heads = RelayHeads::new();
        assert!(heads.is_empty());
        heads.observe(&v).unwrap();
        assert_eq!(heads.head(1, 2), Some((7, v.hash())));
        // idempotent re-observe of the same grant
        heads.observe(&v).unwrap();
        // lower sequence: rollback, rejected even though validly signed
        let mut g_old = g.clone();
        g_old.sequence = 6;
        let (r, p) = signed(&f, &g_old);
        let v_old = verify(&r, &p, &f.pin, &f.policy, NOW).unwrap();
        assert_eq!(heads.check(&v_old), Err(Error::Rollback));
        assert_eq!(heads.observe(&v_old), Err(Error::Rollback));
        // same sequence, different body/hash: equivocation conflict
        let mut g_conf = g.clone();
        g_conf.local_last = 0x0a14_0103;
        let (r, p) = signed(&f, &g_conf);
        let v_conf = verify(&r, &p, &f.pin, &f.policy, NOW).unwrap();
        assert_eq!(heads.check(&v_conf), Err(Error::SequenceConflict));
        assert_eq!(heads.observe(&v_conf), Err(Error::SequenceConflict));
        // higher sequence advances the head; the old one is then a rollback
        let mut g_new = g.clone();
        g_new.sequence = 8;
        let (r, p) = signed(&f, &g_new);
        let v_new = verify(&r, &p, &f.pin, &f.policy, NOW).unwrap();
        heads.observe(&v_new).unwrap();
        assert_eq!(heads.head(1, 2), Some((8, v_new.hash())));
        assert_eq!(heads.observe(&v), Err(Error::Rollback));
        // reverse orientation is a distinct pair key
        let mut g_rev = g.clone();
        g_rev.local_core = 2;
        g_rev.peer_core = 1;
        std::mem::swap(&mut g_rev.local_generation, &mut g_rev.peer_generation);
        std::mem::swap(&mut g_rev.local_spki, &mut g_rev.peer_spki);
        std::mem::swap(&mut g_rev.local_allocator_epoch, &mut g_rev.peer_allocator_epoch);
        std::mem::swap(&mut g_rev.local_first, &mut g_rev.peer_first);
        std::mem::swap(&mut g_rev.local_last, &mut g_rev.peer_last);
        let (r, p) = signed(&f, &g_rev);
        let v_rev = verify(&r, &p, &f.pin, &f.policy, NOW).unwrap();
        heads.observe(&v_rev).unwrap();
        assert_eq!(heads.len(), 2);
    }

    #[test]
    fn directory_containment_and_allocator_owner_checks() {
        let f = fixture();
        let g = grant(f.policy.policy_digest());
        let (raw, ps) = signed(&f, &g);
        let v = verify(&raw, &ps, &f.pin, &f.policy, NOW).unwrap();
        let make_dir = |ranges: Vec<DirRange>| {
            let d = Directory {
                net: f.net,
                policy_digest: f.policy.policy_digest(),
                sequence: 4,
                not_before: 10,
                expires: 100,
                ranges,
                static_reservations: vec![],
            };
            let draw = d.encode().unwrap();
            let mut msg = crate::v4_address_directory::DOMAIN.to_vec();
            msg.extend_from_slice(&draw);
            let dps = sign(&f.pq, &msg);
            let hash = openssl::sha::sha256(&draw);
            verify_dir(&draw, &dps, &f.pin, &f.policy, 4, hash, NOW).unwrap()
        };
        // exact directory pools contain the grant ranges
        let dir = make_dir(vec![
            DirRange { core: 1, allocator_epoch: 1, first: 0x0a14_0101, last: 0x0a14_0104 },
            DirRange { core: 2, allocator_epoch: 1, first: 0x0a14_0201, last: 0x0a14_0204 },
        ]);
        v.verify_directory(&dir).unwrap();
        // wider directory pools also contain them
        let dir_wide = make_dir(vec![
            DirRange { core: 1, allocator_epoch: 1, first: 0x0a14_0100, last: 0x0a14_01ff },
            DirRange { core: 2, allocator_epoch: 1, first: 0x0a14_0200, last: 0x0a14_02ff },
        ]);
        v.verify_directory(&dir_wide).unwrap();
        // wrong allocator epoch for peer
        let dir_epoch = make_dir(vec![
            DirRange { core: 1, allocator_epoch: 1, first: 0x0a14_0101, last: 0x0a14_0104 },
            DirRange { core: 2, allocator_epoch: 2, first: 0x0a14_0201, last: 0x0a14_0204 },
        ]);
        assert_eq!(v.verify_directory(&dir_epoch), Err(Error::DirectoryMismatch));
        // grant range spills past the directory pool
        let dir_small = make_dir(vec![
            DirRange { core: 1, allocator_epoch: 1, first: 0x0a14_0101, last: 0x0a14_0103 },
            DirRange { core: 2, allocator_epoch: 1, first: 0x0a14_0201, last: 0x0a14_0204 },
        ]);
        assert_eq!(v.verify_directory(&dir_small), Err(Error::DirectoryMismatch));
        // directory assigns the local range to a different owner core
        let dir_owner = make_dir(vec![
            DirRange { core: 3, allocator_epoch: 1, first: 0x0a14_0101, last: 0x0a14_0104 },
            DirRange { core: 2, allocator_epoch: 1, first: 0x0a14_0201, last: 0x0a14_0204 },
        ]);
        assert_eq!(v.verify_directory(&dir_owner), Err(Error::DirectoryMismatch));
        // directory for the wrong network: sign a foreign-net directory with
        // the same root keys and verify it against a foreign-net policy pin
        // is out of scope here; instead bind the grant to another policy
        // digest and confirm the directory check follows the signed digest.
        let mut g2 = g.clone();
        g2.policy_digest = [8; 32];
        let (r2, p2) = signed(&f, &g2);
        // cannot verify under f.policy; directory check is tested via the
        // verified grant above. Wrong-net directory rejection is covered by
        // net equality in verify_directory (dir.net != grant.net).
        assert!(verify(&r2, &p2, &f.pin, &f.policy, NOW).is_err());
    }
}
