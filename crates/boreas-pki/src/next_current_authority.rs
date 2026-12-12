//! Root-signed, checkpoint-pinned current authority manifest for reconciliation.
//!
//! This is a candidate local trust-distribution format, not a wire standard.
//! It is NOT a substitute for an independent latest-view channel: operators must
//! provision the latest manifest and an exclusive durable checkpoint, deliver
//! subsequent manifests promptly, and use a clock protected across restarts.
//! A signature and expiry alone cannot prove that no newer manifest exists.
//! Whole-disk rollback and multi-host deployments require an independent fenced
//! checkpoint. Never provision on an open failure. All updates and all users
//! must additionally share the revocation owner's admission/I/O gate.

use std::{collections::BTreeMap, io, sync::Mutex};
use boreas_proto::next_reconcile::Namespace;
use openssl::sha::sha256;
use crate::{Authority, VerifiedNetworkContext, management::IssuerScope,
    next_address_store::{Checkpoint, Head}, next_core_trust::verify_root_signatures,
    next_reconcile::{CurrentPeerGrant}, next_reconcile_checkpoint::grant_digest,
    next_revocation_event::VerifiedRevokerKeys,
    root_authorization::{NetworkRootPin, VerifiedIssuerAuthorization}};

pub const DOMAIN: &[u8] = b"BOREAS-NEXT-CURRENT-AUTHORITY-MANIFEST\0\x01";
const MAGIC: &[u8; 8] = b"BRAM\0\0\0\x01";
const ENTRY: usize = 1 + 32 + 49 + 32;
const HEADER: usize = 8 + 16 + 32 + 32 + 8 + 8 + 8 + 1;
fn bad() -> io::Error { io::Error::other("current authority unavailable or stale") }

fn pin_manifest<C: Checkpoint>(checkpoint: &mut C, head: Head, provision: bool) -> io::Result<()> {
    let old = checkpoint.current().map_err(|_| bad())?;
    match old {
        None if provision => checkpoint.compare_advance(None, head).map_err(|_| bad())?,
        Some(previous) if !provision && previous == head => (),
        Some(previous) if !provision && head.sequence > previous.sequence => checkpoint.compare_advance(Some(previous), head).map_err(|_| bad())?,
        _ => return Err(bad()),
    }
    if checkpoint.current().map_err(|_| bad())? != Some(head) { return Err(bad()); }
    Ok(())
}

/// A root-signed *complete* active set, at most one active revoker per Core.
/// Removing an entry revokes it for new use. It cannot authorize historical
/// replay after a key rotation; such replay requires separately anchored proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry { pub core: u8, pub grant_digest: [u8; 32], pub revoker: Namespace, pub revoker_digest: [u8; 32] }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub net: [u8;16], pub root: [u8;32], pub policy: [u8;32],
    pub sequence: u64, pub not_before: u64, pub expires: u64, pub entries: Vec<Entry>,
}
impl Manifest {
    /// Canonical deterministic bytes to sign with both NetworkRoot keys.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.net == [0;16] || self.root == [0;32] || self.policy == [0;32]
            || self.sequence == 0 || self.not_before == 0 || self.not_before >= self.expires
            || self.expires > crate::next_core_trust::MAX_TRUSTED_TIME_US || self.entries.is_empty() || self.entries.len() > 16 { return Err(bad()); }
        let mut b = Vec::with_capacity(HEADER + ENTRY * self.entries.len());
        b.extend_from_slice(MAGIC); b.extend_from_slice(&self.net); b.extend_from_slice(&self.root); b.extend_from_slice(&self.policy);
        b.extend_from_slice(&self.sequence.to_be_bytes()); b.extend_from_slice(&self.not_before.to_be_bytes()); b.extend_from_slice(&self.expires.to_be_bytes()); b.push(self.entries.len() as u8);
        let mut previous = 0;
        for e in &self.entries {
            let n = e.revoker;
            if e.core <= previous || e.core > 16 || e.grant_digest == [0;32] || e.revoker_digest == [0;32]
                || n.net != self.net || n.core != e.core || n.key == [0;16] || n.generation == 0 || n.epoch == 0 { return Err(bad()); }
            previous = e.core; b.push(e.core); b.extend_from_slice(&e.grant_digest); b.extend_from_slice(&n.net); b.push(n.core);
            b.extend_from_slice(&n.key); b.extend_from_slice(&n.generation.to_be_bytes()); b.extend_from_slice(&n.epoch.to_be_bytes()); b.extend_from_slice(&e.revoker_digest);
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() < HEADER || &b[..8] != MAGIC { return Err(bad()); }
        let mut p = 8;
        fn take<const N: usize>(b: &[u8], p: &mut usize) -> io::Result<[u8;N]> {
            let end = p.checked_add(N).ok_or_else(bad)?; let a = b.get(*p..end).ok_or_else(bad)?.try_into().map_err(|_| bad())?; *p = end; Ok(a)
        }
        let net = take(b, &mut p)?; let root = take(b, &mut p)?; let policy = take(b, &mut p)?;
        let sequence = u64::from_be_bytes(take(b,&mut p)?); let not_before = u64::from_be_bytes(take(b,&mut p)?); let expires = u64::from_be_bytes(take(b,&mut p)?);
        let count = take::<1>(b,&mut p)?[0] as usize;
        if count == 0 || count > 16 || b.len() != HEADER + count * ENTRY { return Err(bad()); }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let core = take::<1>(b,&mut p)?[0]; let grant_digest = take(b,&mut p)?;
            let revoker = Namespace { net: take(b,&mut p)?, core: take::<1>(b,&mut p)?[0], key: take(b,&mut p)?, generation: u64::from_be_bytes(take(b,&mut p)?), epoch: u64::from_be_bytes(take(b,&mut p)?) };
            let revoker_digest = take(b,&mut p)?; entries.push(Entry { core, grant_digest, revoker, revoker_digest });
        }
        let out = Self { net, root, policy, sequence, not_before, expires, entries };
        if out.encode()?.as_slice() != b { return Err(bad()); } Ok(out)
    }
}

/// Verify the exact manifest against the pinned root, policy and trusted clock.
/// This authenticates the signed image but does not establish latest-ness,
/// anti-rollback, active grants or revocation status.
pub fn verify_manifest(raw: &[u8], ed: &[u8], pq: &[u8], root: &NetworkRootPin,
    policy: &VerifiedNetworkContext, now: u64) -> io::Result<Manifest> {
    let m = Manifest::decode(raw)?;
    if m.net != policy.net_id() || m.root != policy.root_key_fingerprint() || m.policy != policy.policy_digest()
        || root.net_id() != m.net || root.fingerprint().map_err(|_| bad())? != m.root || now < m.not_before || now >= m.expires
        || now < policy.validity().0 || now >= policy.validity().1 || m.not_before < policy.validity().0 || m.expires > policy.validity().1 { return Err(bad()); }
    verify_root_signatures(root, DOMAIN, raw, ed, pq).map_err(|_| bad())?;
    Ok(m)
}

struct State<C> { checkpoint: C, head: Head, clock: u64, poisoned: bool }
/// A pinned signed manifest and its independently verified grants/key bindings.
/// `Checkpoint::current` is checked for *every* lookup; storage uncertainty or
/// clock rollback permanently poisons this instance. A new manifest requires
/// closing admission, dropping this instance and reopening with the new image.
pub struct AuthorityView<C: Checkpoint> {
    manifest: Manifest, grants: BTreeMap<u8, VerifiedIssuerAuthorization>, revokers: BTreeMap<u8, VerifiedRevokerKeys>, state: Mutex<State<C>>,
}
impl<C: Checkpoint> AuthorityView<C> {
    /// `provision` is explicitly separate from normal open and must only be set
    /// for a freshly provisioned latest manifest under an empty checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn open(raw: &[u8], ed: &[u8], pq: &[u8], root: &NetworkRootPin, policy: &VerifiedNetworkContext,
        grants: Vec<VerifiedIssuerAuthorization>, revokers: Vec<VerifiedRevokerKeys>, mut checkpoint: C, now: u64, provision: bool) -> io::Result<Self> {
        let m = verify_manifest(raw, ed, pq, root, policy, now)?;
        let mut gs = BTreeMap::new();
        for grant in grants {
            let record = grant.issuer_record();
            let id = match record.authority { Authority::CoreOperationalKey { core_id } if (1..=16).contains(&core_id) => core_id, _ => return Err(bad()) };
            let entry = m.entries.iter().find(|e| e.core == id).ok_or_else(bad)?;
            if grant.net_id() != m.net || grant.root_fingerprint() != m.root || record.scope != IssuerScope::default()
                || grant_digest(&grant) != entry.grant_digest || now < grant.validity().0 || now >= grant.validity().1 || gs.insert(id, grant).is_some() { return Err(bad()); }
        }
        let mut rs = BTreeMap::new();
        for keys in revokers {
            let n = keys.namespace(); let entry = m.entries.iter().find(|e| e.core == n.core).ok_or_else(bad)?;
            if n != entry.revoker || keys.authority_digest() != entry.revoker_digest || keys.policy_digest() != m.policy
                || keys.root_fingerprint() != m.root || now < keys.validity().0 || now >= keys.validity().1 || rs.insert(n.core, keys).is_some() { return Err(bad()); }
        }
        if gs.len() != m.entries.len() || rs.len() != m.entries.len() { return Err(bad()); }
        let head = Head { sequence: m.sequence, digest: sha256(raw) };
        pin_manifest(&mut checkpoint, head, provision)?;
        Ok(Self { manifest: m, grants: gs, revokers: rs, state: Mutex::new(State { checkpoint, head, clock: now, poisoned: false }) })
    }
    fn check(&self, now: u64) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned { return Err(bad()); }
        let current = s.checkpoint.current();
        if now < s.clock || now < self.manifest.not_before || now >= self.manifest.expires
            || !matches!(current, Ok(Some(head)) if head == s.head) { s.poisoned = true; return Err(bad()); }
        s.clock = now; Ok(())
    }
    pub fn revoker(&self, namespace: Namespace, now: u64) -> io::Result<(VerifiedRevokerKeys, u64, u64)> {
        self.check(now)?; let keys = self.revokers.get(&namespace.core).ok_or_else(bad)?;
        if keys.namespace() != namespace || now < keys.validity().0 || now >= keys.validity().1 { return Err(bad()); }
        Ok((keys.clone(), namespace.generation, namespace.epoch))
    }
}
impl<C: Checkpoint> CurrentPeerGrant for AuthorityView<C> {
    fn current(&self, core: u8, now: u64) -> io::Result<VerifiedIssuerAuthorization> {
        self.check(now)?; let grant = self.grants.get(&core).ok_or_else(bad)?;
        if now < grant.validity().0 || now >= grant.validity().1 { return Err(bad()); } Ok(grant.clone())
    }
}

#[cfg(test)]
#[path = "next_current_authority_tests.rs"]
mod tests;
