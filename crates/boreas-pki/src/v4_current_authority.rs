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
//!
//! # Offline revoker metadata is a separate, non-authorizing tier
//!
//! [`OfflineGrantIndex`] reconstructs a diagnostic mapping from independently
//! verified RootOperational authorizations, offline revoker grants and
//! KeyBindings. It requires every entry to map exactly but that proof remains
//! below the TLS-session tier: it cannot make `AuthorityView` session entries
//! usable or authorize reconciliation events/ACKs.

use crate::{
    Authority, VerifiedNetworkContext,
    management::IssuerScope,
    root_authorization::{NetworkRootPin, VerifiedIssuerAuthorization},
    v4_address_store::{Checkpoint, Head},
    v4_core_trust::verify_root_signatures,
    v4_reconcile::CurrentPeerGrant,
    v4_reconcile_checkpoint::grant_digest,
    v4_revocation_event::{VerifiedOfflineRevokerBinding, VerifiedRevokerKeys},
    v4_revoke_grant::VerifiedOfflineRevokerGrant,
};
use boreas_proto::v4_reconcile::Namespace;
use openssl::sha::sha256;
use std::{collections::BTreeMap, io, sync::Mutex};

pub const DOMAIN: &[u8] = b"BOREAS-NEXT-CURRENT-AUTHORITY-MANIFEST\0\x01";
const MAGIC: &[u8; 8] = b"BRAM\0\0\0\x01";
const ENTRY: usize = 1 + 32 + 49 + 32;
const HEADER: usize = 8 + 16 + 32 + 32 + 8 + 8 + 8 + 1;
fn bad() -> io::Error {
    io::Error::other("current authority unavailable or stale")
}

fn pin_manifest<C: Checkpoint>(checkpoint: &mut C, head: Head, provision: bool) -> io::Result<()> {
    let old = checkpoint.current().map_err(|_| bad())?;
    match old {
        None if provision => checkpoint.compare_advance(None, head).map_err(|_| bad())?,
        Some(previous) if !provision && previous == head => (),
        _ => return Err(bad()),
    }
    if checkpoint.current().map_err(|_| bad())? != Some(head) {
        return Err(bad());
    }
    Ok(())
}

/// Manifest sequence is a strict high-water mark. An older sequence and a
/// repeated sequence are the same refusal: neither may reach the checkpoint CAS.
fn reject_stale_or_duplicate_sequence(current: u64, next: u64) -> io::Result<()> {
    if current == 0 || next <= current {
        return Err(bad());
    }
    Ok(())
}

/// Per-Core revoker epoch may move forward, but never backward. The same epoch
/// may only be restated with the identical authority digest; a different digest
/// at that epoch is equivocation, not a new authorization.
fn reject_identity_mismatch(
    expected_core: u8,
    core: u8,
    expected: [u8; 32],
    actual: [u8; 32],
) -> io::Result<()> {
    if expected_core != core || expected == [0; 32] || expected != actual {
        return Err(bad());
    }
    Ok(())
}

fn reject_old_epoch(
    previous: Option<(u64, [u8; 32])>,
    epoch: u64,
    digest: [u8; 32],
) -> io::Result<()> {
    if epoch == 0 || digest == [0; 32] {
        return Err(bad());
    }
    if let Some((old_epoch, old_digest)) = previous
        && (epoch < old_epoch || (epoch == old_epoch && digest != old_digest))
    {
        return Err(bad());
    }
    Ok(())
}

/// A root-signed *complete* active set, at most one active revoker per Core.
/// Removing an entry revokes it for new use. It cannot authorize historical
/// replay after a key rotation; such replay requires separately anchored proof.
/// Every manifest tuple has exact Operational and revoker digests; offline
/// metadata verifies those mappings but does not authorize a live session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub core: u8,
    pub grant_digest: [u8; 32],
    pub revoker: Namespace,
    pub revoker_digest: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Manifest {
    pub net: [u8; 16],
    pub root: [u8; 32],
    pub policy: [u8; 32],
    pub sequence: u64,
    pub not_before: u64,
    pub expires: u64,
    pub entries: Vec<Entry>,
}
impl Manifest {
    /// Canonical deterministic bytes to sign with both NetworkRoot keys.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.net == [0; 16]
            || self.root == [0; 32]
            || self.policy == [0; 32]
            || self.sequence == 0
            || self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > crate::v4_core_trust::MAX_TRUSTED_TIME_US
            || self.entries.is_empty()
            || self.entries.len() > 16
        {
            return Err(bad());
        }
        let mut b = Vec::with_capacity(HEADER + ENTRY * self.entries.len());
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.net);
        b.extend_from_slice(&self.root);
        b.extend_from_slice(&self.policy);
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.extend_from_slice(&self.not_before.to_be_bytes());
        b.extend_from_slice(&self.expires.to_be_bytes());
        b.push(self.entries.len() as u8);
        let mut previous = 0;
        for e in &self.entries {
            let n = e.revoker;
            if e.core <= previous
                || e.core > 16
                || e.grant_digest == [0; 32]
                || e.revoker_digest == [0; 32]
                || n.net != self.net
                || n.core != e.core
                || n.key == [0; 16]
                || n.generation == 0
                || n.epoch == 0
            {
                return Err(bad());
            }
            previous = e.core;
            b.push(e.core);
            b.extend_from_slice(&e.grant_digest);
            b.extend_from_slice(&n.net);
            b.push(n.core);
            b.extend_from_slice(&n.key);
            b.extend_from_slice(&n.generation.to_be_bytes());
            b.extend_from_slice(&n.epoch.to_be_bytes());
            b.extend_from_slice(&e.revoker_digest);
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> io::Result<Self> {
        if b.len() < HEADER || &b[..8] != MAGIC {
            return Err(bad());
        }
        let mut p = 8;
        fn take<const N: usize>(b: &[u8], p: &mut usize) -> io::Result<[u8; N]> {
            let end = p.checked_add(N).ok_or_else(bad)?;
            let a = b
                .get(*p..end)
                .ok_or_else(bad)?
                .try_into()
                .map_err(|_| bad())?;
            *p = end;
            Ok(a)
        }
        let net = take(b, &mut p)?;
        let root = take(b, &mut p)?;
        let policy = take(b, &mut p)?;
        let sequence = u64::from_be_bytes(take(b, &mut p)?);
        let not_before = u64::from_be_bytes(take(b, &mut p)?);
        let expires = u64::from_be_bytes(take(b, &mut p)?);
        let count = take::<1>(b, &mut p)?[0] as usize;
        if count == 0 || count > 16 || b.len() != HEADER + count * ENTRY {
            return Err(bad());
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let core = take::<1>(b, &mut p)?[0];
            let grant_digest = take(b, &mut p)?;
            let revoker = Namespace {
                net: take(b, &mut p)?,
                core: take::<1>(b, &mut p)?[0],
                key: take(b, &mut p)?,
                generation: u64::from_be_bytes(take(b, &mut p)?),
                epoch: u64::from_be_bytes(take(b, &mut p)?),
            };
            let revoker_digest = take(b, &mut p)?;
            entries.push(Entry {
                core,
                grant_digest,
                revoker,
                revoker_digest,
            });
        }
        let out = Self {
            net,
            root,
            policy,
            sequence,
            not_before,
            expires,
            entries,
        };
        if out.encode()?.as_slice() != b {
            return Err(bad());
        }
        Ok(out)
    }
}

/// Verify the exact manifest against the pinned root, policy and trusted clock.
/// This authenticates the signed image but does not establish latest-ness,
/// anti-rollback, active grants or revocation status.
pub fn verify_manifest(
    raw: &[u8],
    ed: &[u8],
    pq: &[u8],
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    now: u64,
) -> io::Result<Manifest> {
    let m = Manifest::decode(raw)?;
    if m.net != policy.net_id()
        || m.root != policy.root_key_fingerprint()
        || m.policy != policy.policy_digest()
        || root.net_id() != m.net
        || root.fingerprint().map_err(|_| bad())? != m.root
        || now < m.not_before
        || now >= m.expires
        || now < policy.validity().0
        || now >= policy.validity().1
        || m.not_before < policy.validity().0
        || m.expires > policy.validity().1
    {
        return Err(bad());
    }
    verify_root_signatures(root, DOMAIN, raw, ed, pq).map_err(|_| bad())?;
    Ok(m)
}

struct State<C> {
    checkpoint: C,
    head: Head,
    clock: u64,
    poisoned: bool,
    manifest: Manifest,
    grants: BTreeMap<u8, VerifiedIssuerAuthorization>,
    revokers: BTreeMap<u8, VerifiedRevokerKeys>,
    grant_floor: BTreeMap<u8, (u64, [u8; 32])>,
    revoker_floor: BTreeMap<u8, (u64, [u8; 32])>,
    /// For a pending view: the exact manifest entry each Core's offline grants
    /// name, keyed by core, so a later session binding must match it verbatim.
    /// Empty for a complete session view opened by `open`.
    pending: BTreeMap<u8, Entry>,
}
/// A pinned signed manifest and its independently verified grants/key bindings.
/// `State` serializes both lookups and manifest advancement with the same durable
/// checkpoint lock, so a caller can close admission, advance, then reopen it.
///
/// A view opened by [`AuthorityView::open_pending`] additionally carries the
/// root-signed offline metadata tuple proven by its `offline` entries, so the
/// pending session keys it will later accept are already pinned to an exact
/// manifest entry. It still authorizes no session revoker use until
/// [`AuthorityView::bind_session_revoker`] installs a genuine session
/// [`VerifiedRevokerKeys`] for that Core: offline metadata can never produce
/// a namespace or session event capability.
pub struct AuthorityView<C: Checkpoint> {
    state: Mutex<State<C>>,
}
impl<C: Checkpoint> AuthorityView<C> {
    /// Open the session-authority view. `grants` and `revokers` must cover
    /// every manifest entry exactly once; `revokers` are session
    /// [`VerifiedRevokerKeys`] and there is deliberately no offline input.
    /// A [`VerifiedOfflineRevokerGrant`] cannot satisfy `entry.revoker.key` or
    /// `entry.revoker_digest` and belongs only in [`OfflineGrantIndex`].
    ///
    /// `provision` is explicitly separate from normal open and must only be set
    /// for a freshly provisioned latest manifest under an empty checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        raw: &[u8],
        ed: &[u8],
        pq: &[u8],
        root: &NetworkRootPin,
        policy: &VerifiedNetworkContext,
        grants: Vec<VerifiedIssuerAuthorization>,
        revokers: Vec<VerifiedRevokerKeys>,
        mut checkpoint: C,
        now: u64,
        provision: bool,
    ) -> io::Result<Self> {
        let m = verify_manifest(raw, ed, pq, root, policy, now)?;
        let mut gs = BTreeMap::new();
        for grant in grants {
            let record = grant.issuer_record();
            let id = match record.authority {
                Authority::CoreOperationalKey { core_id } if (1..=16).contains(&core_id) => core_id,
                _ => return Err(bad()),
            };
            let entry = m.entries.iter().find(|e| e.core == id).ok_or_else(bad)?;
            if grant.net_id() != m.net
                || grant.root_fingerprint() != m.root
                || record.scope != IssuerScope::default()
                || grant_digest(&grant) != entry.grant_digest
                || now < grant.validity().0
                || now >= grant.validity().1
                || gs.insert(id, grant).is_some()
            {
                return Err(bad());
            }
        }
        let mut rs = BTreeMap::new();
        for keys in revokers {
            let n = keys.namespace();
            let entry = m
                .entries
                .iter()
                .find(|e| e.core == n.core)
                .ok_or_else(bad)?;
            if n != entry.revoker
                || keys.authority_digest() != entry.revoker_digest
                || keys.policy_digest() != m.policy
                || keys.root_fingerprint() != m.root
                || now < keys.validity().0
                || now >= keys.validity().1
                || rs.insert(n.core, keys).is_some()
            {
                return Err(bad());
            }
        }
        if gs.len() != m.entries.len() || rs.len() != m.entries.len() {
            return Err(bad());
        }
        let head = Head {
            sequence: m.sequence,
            digest: sha256(raw),
        };
        pin_manifest(&mut checkpoint, head, provision)?;
        let mut grant_floor = BTreeMap::new();
        for (&core, grant) in &gs {
            grant_floor.insert(
                core,
                (grant.issuer_record().issuer_generation, grant_digest(grant)),
            );
        }
        let mut revoker_floor = BTreeMap::new();
        for (&core, keys) in &rs {
            revoker_floor.insert(core, (keys.namespace().epoch, keys.authority_digest()));
        }
        Ok(Self {
            state: Mutex::new(State {
                checkpoint,
                head,
                clock: now,
                poisoned: false,
                manifest: m,
                grants: gs,
                revokers: rs,
                grant_floor,
                revoker_floor,
                pending: BTreeMap::new(),
            }),
        })
    }
    /// Open a *pending* view before any Core revoker session exists, so the
    /// view no longer waits on the very sessions the manifest is meant to
    /// authorize (multi-Core startup must not deadlock on revoker discovery).
    ///
    /// `OfflineGrantIndex::bind(raw, ed, pq, root, policy, grants.clone(),
    /// offline, None, now)` first proves the complete root-dual-signed
    /// metadata tuple — the manifest signature image, every Core operational
    /// grant and every offline revoker grant + KeyBinding — so this call never
    /// accepts raw manifest bytes the root has not signed. The manifest is
    /// then re-verified here (which re-checks the root dual signatures,
    /// network, root, policy and validity) and `grants` are checked exactly as
    /// in [`Self::open`]: Core 1..=16 / default scope / net / root / window /
    /// `grant_digest` / `issuer_generation`.
    ///
    /// `offline` must cover every manifest entry exactly once and match it on
    /// namespace, authority digest, policy, root and window. `revokers`, by
    /// contrast, only has to be a duplicate-free subset of the manifest:
    /// every entry it names must be a current manifest entry and match it on
    /// namespace, authority digest, policy, root and window.
    ///
    /// The checkpoint is pinned exactly as in [`Self::open`]; only *genuine*
    /// session [`VerifiedRevokerKeys`] from `revokers` enter the `revokers`
    /// map. An offline token is never converted into a session key. The
    /// grant floor is seeded in full from the operational grants. The revoker
    /// floor is seeded in full from the manifest entries' own
    /// `(epoch, revoker_digest)` tuples: it is a rollback guard only, not key
    /// authority, and it refuses a later session binding at a lower epoch or
    /// under a different digest.
    ///
    /// A Core with no session keys yet stays unusable for revoker lookups
    /// ([`Self::revoker`] and [`Self::current_revoker_namespace`] both refuse
    /// it) while [`CurrentPeerGrant`] still resolves the Core operational
    /// grant from the root-signed grant alone. Install the real session keys
    /// later with [`Self::bind_session_revoker`]; until then the offline
    /// entries only pin what that binding must match.
    ///
    /// `provision` is explicitly separate from normal open and must only be
    /// set for a freshly provisioned latest manifest under an empty checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn open_pending(
        raw: &[u8],
        ed: &[u8],
        pq: &[u8],
        root: &NetworkRootPin,
        policy: &VerifiedNetworkContext,
        grants: Vec<VerifiedIssuerAuthorization>,
        offline: Vec<OfflineManifestEntry>,
        revokers: Vec<VerifiedRevokerKeys>,
        mut checkpoint: C,
        now: u64,
        provision: bool,
    ) -> io::Result<Self> {
        // `bind` proves the full dual-signed metadata tuple (and refuses
        // incomplete or mismatched coverage). The returned index is only a
        // proof obligation here; the view keeps the manifest and per-Core
        // entries it validated, never a bridge from offline to session keys.
        let _proof = OfflineGrantIndex::bind(
            raw,
            ed,
            pq,
            root,
            policy,
            grants.clone(),
            offline,
            None,
            now,
        )?;
        let m = verify_manifest(raw, ed, pq, root, policy, now)?;
        // The same operational-grant checks as `open`.
        let mut gs = BTreeMap::new();
        for grant in grants {
            let record = grant.issuer_record();
            let id = match record.authority {
                Authority::CoreOperationalKey { core_id } if (1..=16).contains(&core_id) => core_id,
                _ => return Err(bad()),
            };
            let entry = m.entries.iter().find(|e| e.core == id).ok_or_else(bad)?;
            if grant.net_id() != m.net
                || grant.root_fingerprint() != m.root
                || record.scope != IssuerScope::default()
                || grant_digest(&grant) != entry.grant_digest
                || now < grant.validity().0
                || now >= grant.validity().1
                || gs.insert(id, grant).is_some()
            {
                return Err(bad());
            }
        }
        if gs.len() != m.entries.len() {
            return Err(bad());
        }
        // Session keys may be partial, but each one must be the exact current
        // manifest entry for its Core, with no duplicate Core.
        let mut rs = BTreeMap::new();
        for keys in revokers {
            let n = keys.namespace();
            let entry = m
                .entries
                .iter()
                .find(|e| e.core == n.core)
                .ok_or_else(bad)?;
            if n != entry.revoker
                || keys.authority_digest() != entry.revoker_digest
                || keys.policy_digest() != m.policy
                || keys.root_fingerprint() != m.root
                || now < keys.validity().0
                || now >= keys.validity().1
                || rs.insert(n.core, keys).is_some()
            {
                return Err(bad());
            }
        }
        let head = Head {
            sequence: m.sequence,
            digest: sha256(raw),
        };
        pin_manifest(&mut checkpoint, head, provision)?;
        let mut grant_floor = BTreeMap::new();
        for (&core, grant) in &gs {
            grant_floor.insert(
                core,
                (grant.issuer_record().issuer_generation, grant_digest(grant)),
            );
        }
        // Anti-rollback marks only: every manifest entry's own epoch and
        // digest. These shadow the session map without authorizing anything.
        let mut revoker_floor = BTreeMap::new();
        let mut pending = BTreeMap::new();
        for entry in &m.entries {
            reject_old_epoch(
                revoker_floor.get(&entry.core).copied(),
                entry.revoker.epoch,
                entry.revoker_digest,
            )?;
            revoker_floor.insert(entry.core, (entry.revoker.epoch, entry.revoker_digest));
            pending.insert(entry.core, entry.clone());
        }
        Ok(Self {
            state: Mutex::new(State {
                checkpoint,
                head,
                clock: now,
                poisoned: false,
                manifest: m,
                grants: gs,
                revokers: rs,
                grant_floor,
                revoker_floor,
                pending,
            }),
        })
    }
    /// Install (or replace) the session revoker keys for one Core.
    ///
    /// Takes the same checkpoint mutex as every lookup and advances, so the
    /// binding never races an `advance`. It re-checks the pinned head first,
    /// then resolves the *current* manifest entry by `keys.namespace().core`
    /// and requires an exact match on namespace, authority digest, policy,
    /// root and window; a Core the manifest does not name, a swapped digest
    /// or namespace, or an expired window all refuse. `reject_old_epoch`
    /// against the seeded floor runs before any write, so a successful call
    /// is also lower than no floor entry. Only after all of those checks pass
    /// does the session map for that Core get written; a refused call changes
    /// nothing, and a successful one replaces any previously installed keys
    /// for the same complete tuple.
    pub fn bind_session_revoker(&self, keys: VerifiedRevokerKeys, now: u64) -> io::Result<()> {
        if now < keys.validity().0 || now >= keys.validity().1 {
            return Err(bad());
        }
        let mut s = self.state.lock().map_err(|_| bad())?;
        Self::check_state(&mut s, now)?;
        let n = keys.namespace();
        let entry = s.pending.get(&n.core).ok_or_else(bad)?;
        if n != entry.revoker
            || keys.authority_digest() != entry.revoker_digest
            || keys.policy_digest() != s.manifest.policy
            || keys.root_fingerprint() != s.manifest.root
        {
            return Err(bad());
        }
        reject_old_epoch(
            s.revoker_floor.get(&n.core).copied(),
            n.epoch,
            keys.authority_digest(),
        )?;
        s.revokers.insert(n.core, keys);
        Ok(())
    }
    #[allow(dead_code)]
    fn check(&self, now: u64) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        Self::check_state(&mut s, now)
    }
    fn check_state(s: &mut State<C>, now: u64) -> io::Result<()> {
        if s.poisoned {
            return Err(bad());
        }
        let current = s.checkpoint.current();
        if now < s.manifest.not_before
            || now >= s.manifest.expires
            || !matches!(current, Ok(Some(head)) if head == s.head)
        {
            s.poisoned = true;
            return Err(bad());
        }
        // Concurrent callers sample their own UTC before taking this
        // view's lock: a caller whose sample predates a peer's later
        // sample would otherwise see `now < s.clock` and poison the
        // shared view for every later caller. Clamp instead: the
        // effective instant never moves backward, and every other
        // check above (window, checkpoint head) stays fail-closed.
        if now > s.clock {
            s.clock = now;
        }
        Ok(())
    }
    /// Atomically install a newer complete root-signed view while caller keeps
    /// admission closed. The external checkpoint CAS happens before publication;
    /// ambiguous storage failure poisons this view permanently. Per-Core epochs
    /// may never decrease or equivocate at the same epoch, even after removal.
    /// `revokers` must again cover every entry with session keys only; this
    /// view never takes offline metadata. Rebind a separate [`OfflineGrantIndex`]
    /// against the new signed bytes only after this call succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn advance(
        &self,
        raw: &[u8],
        ed: &[u8],
        pq: &[u8],
        root: &NetworkRootPin,
        policy: &VerifiedNetworkContext,
        grants: Vec<VerifiedIssuerAuthorization>,
        revokers: Vec<VerifiedRevokerKeys>,
        now: u64,
    ) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        Self::check_state(&mut s, now)?;
        let next = verify_manifest(raw, ed, pq, root, policy, now)?;
        if next.net != s.manifest.net
            || next.root != s.manifest.root
            || next.policy != s.manifest.policy
        {
            return Err(bad());
        }
        // Refuse before CAS. Equal sequence is a replay of the pinned view, not a successor.
        reject_stale_or_duplicate_sequence(s.manifest.sequence, next.sequence)?;
        if s.head.sequence != s.manifest.sequence {
            s.poisoned = true;
            return Err(bad());
        }
        let mut gs = BTreeMap::new();
        for grant in grants {
            let record = grant.issuer_record();
            let id = match record.authority {
                Authority::CoreOperationalKey { core_id } if (1..=16).contains(&core_id) => core_id,
                _ => return Err(bad()),
            };
            let entry = next.entries.iter().find(|e| e.core == id).ok_or_else(bad)?;
            let digest = grant_digest(&grant);
            reject_identity_mismatch(entry.core, id, entry.grant_digest, digest)?;
            if grant.net_id() != next.net
                || grant.root_fingerprint() != next.root
                || record.scope != IssuerScope::default()
                || now < grant.validity().0
                || now >= grant.validity().1
                || gs.insert(id, grant).is_some()
            {
                return Err(bad());
            }
        }
        let mut rs = BTreeMap::new();
        for keys in revokers {
            let n = keys.namespace();
            let entry = next
                .entries
                .iter()
                .find(|e| e.core == n.core)
                .ok_or_else(bad)?;
            reject_identity_mismatch(
                entry.core,
                n.core,
                entry.revoker_digest,
                keys.authority_digest(),
            )?;
            reject_old_epoch(
                s.revoker_floor.get(&n.core).copied(),
                n.epoch,
                keys.authority_digest(),
            )?;
            if n != entry.revoker
                || keys.policy_digest() != next.policy
                || keys.root_fingerprint() != next.root
                || now < keys.validity().0
                || now >= keys.validity().1
                || rs.insert(n.core, keys).is_some()
            {
                return Err(bad());
            }
        }
        if gs.len() != next.entries.len() || rs.len() != next.entries.len() {
            return Err(bad());
        }
        let mut grant_floor = s.grant_floor.clone();
        let mut revoker_floor = s.revoker_floor.clone();
        for (&core, grant) in &gs {
            let mark = (grant.issuer_record().issuer_generation, grant_digest(grant));
            if grant_floor
                .get(&core)
                .is_some_and(|old| mark.0 < old.0 || (mark.0 == old.0 && mark.1 != old.1))
            {
                return Err(bad());
            }
            grant_floor.insert(core, mark);
        }
        for (&core, keys) in &rs {
            let mark = (keys.namespace().epoch, keys.authority_digest());
            reject_old_epoch(revoker_floor.get(&core).copied(), mark.0, mark.1)?;
            revoker_floor.insert(core, mark);
        }
        let head = Head {
            sequence: next.sequence,
            digest: sha256(raw),
        };
        let previous = s.head;
        if s.checkpoint.compare_advance(Some(previous), head).is_err() {
            s.poisoned = true;
            return Err(bad());
        }
        if !matches!(s.checkpoint.current(), Ok(Some(current)) if current == head) {
            s.poisoned = true;
            return Err(bad());
        }
        s.head = head;
        s.clock = now;
        s.pending = next
            .entries
            .iter()
            .map(|entry| (entry.core, entry.clone()))
            .collect();
        s.manifest = next;
        s.grants = gs;
        s.revokers = rs;
        s.grant_floor = grant_floor;
        s.revoker_floor = revoker_floor;
        Ok(())
    }
    pub fn revoker(
        &self,
        namespace: Namespace,
        now: u64,
    ) -> io::Result<(VerifiedRevokerKeys, u64, u64)> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        Self::check_state(&mut s, now)?;
        let keys = s.revokers.get(&namespace.core).ok_or_else(bad)?;
        if keys.namespace() != namespace || now < keys.validity().0 || now >= keys.validity().1 {
            return Err(bad());
        }
        Ok((keys.clone(), namespace.generation, namespace.epoch))
    }
    pub fn current_revoker_namespace(&self, core: u8, now: u64) -> io::Result<Namespace> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        Self::check_state(&mut s, now)?;
        let keys = s.revokers.get(&core).ok_or_else(bad)?;
        let namespace = keys.namespace();
        if now < keys.validity().0 || now >= keys.validity().1 {
            return Err(bad());
        }
        Ok(namespace)
    }

    /// Read the exact manifest head only while the backing checkpoint, trusted
    /// clock and in-memory pinned view still agree. This is the live counterpart
    /// to `head()` on non-authorizing offline metadata.
    pub fn pinned_head(&self, now: u64) -> io::Result<Head> {
        let mut state = self.state.lock().map_err(|_| bad())?;
        Self::check_state(&mut state, now)?;
        Ok(state.head)
    }
}
impl<C: Checkpoint> CurrentPeerGrant for AuthorityView<C> {
    fn current(&self, core: u8, now: u64) -> io::Result<VerifiedIssuerAuthorization> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        Self::check_state(&mut s, now)?;
        let grant = s.grants.get(&core).ok_or_else(bad)?;
        if now < grant.validity().0 || now >= grant.validity().1 {
            return Err(bad());
        }
        Ok(grant.clone())
    }
}

/// Head-bound, non-authorizing index of offline revoker metadata. For each
/// covered entry it carries both the root-signed grant and its independently
/// root-signed KeyBinding proof. Neither proves that a TLS peer presented the
/// SPKI or is the Core named by this entry.
///
/// The index is keyed by the exact signed manifest bytes: it stores the
/// [`Head`] (sequence plus SHA-256 of the raw manifest) it was bound to, and
/// every complete offline binding must match one manifest entry on net, root,
/// policy, Core, generation, epoch, key id and authority digest.
///
/// # Invariants
///
/// * At most one binding per Core, and only for a Core named by a manifest
///   entry of the bound manifest. A binding for any other Core, or a second
///   binding for the same Core, refuses the whole binding.
/// * Partial coverage is refused: every manifest entry must have exactly one
///   offline grant and KeyBinding. The index never weakens the session
///   completeness check and exposes no conversion to `VerifiedRevokerKeys` or
///   `Namespace`.
/// * `offline_floor` is independent of the session `revoker_floor`: it is
///   `(authorization_epoch, offline grant digest)` per Core, kept across
///   removals, monotonic across successive bindings, and refuses the same
///   epoch under a different digest (equivocation).
/// * Successive bindings must stay on one net/root/policy and move to a
///   strictly newer manifest sequence; the previous index is never mutated.
///
/// # Not authorization
///
/// A root-signed offline grant plus the independently root-verified key
/// binding it covers. The signed manifest entry remains the authority for the
/// exact tuple: Operational grant digest, Core generation and revoker key,
/// epoch and authority digest. This object is metadata, not a session scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineManifestEntry {
    pub grant: VerifiedOfflineRevokerGrant,
    pub binding: VerifiedOfflineRevokerBinding,
}

/// A strictly separate index of root-signed manifest mapping metadata. It
/// reconstructs the complete entry tuple but does not establish that a live
/// peer presented those SPKIs or is the Core named by the manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineGrantIndex {
    head: Head,
    net: [u8; 16],
    root: [u8; 32],
    policy: [u8; 32],
    not_before: u64,
    expires: u64,
    /// Current root-signed metadata for every Core whose revoker grant and
    /// key binding are available. It never authorizes a session.
    offline_bindings: BTreeMap<u8, OfflineManifestEntry>,
    offline_floor: BTreeMap<u8, (u64, [u8; 32])>,
}

impl OfflineGrantIndex {
    /// Bind offline grants to the exact signed manifest `raw`. This function
    /// independently verifies the manifest's NetworkRoot dual signatures,
    /// network, root, policy and validity against the supplied pin and policy;
    /// callers cannot satisfy this API with an unverified `Manifest` value.
    /// It then re-decodes the canonical bytes and stores their exact `Head`.
    /// `previous` carries the independent per-Core epoch floor forward.
    #[allow(clippy::too_many_arguments)]
    pub fn bind(
        raw: &[u8],
        manifest_ed25519: &[u8],
        manifest_mldsa65: &[u8],
        root: &NetworkRootPin,
        policy: &VerifiedNetworkContext,
        operational_grants: Vec<VerifiedIssuerAuthorization>,
        offline_entries: Vec<OfflineManifestEntry>,
        previous: Option<&Self>,
        now: u64,
    ) -> io::Result<Self> {
        let manifest = verify_manifest(raw, manifest_ed25519, manifest_mldsa65, root, policy, now)
            .map_err(|_| bad())?;
        if Manifest::decode(raw)? != manifest
            || now < manifest.not_before
            || now >= manifest.expires
        {
            return Err(bad());
        }
        let mut offline_floor = BTreeMap::new();
        if let Some(previous) = previous {
            if previous.net != manifest.net
                || previous.root != manifest.root
                || previous.policy != manifest.policy
                || manifest.sequence <= previous.head.sequence
            {
                return Err(bad());
            }
            offline_floor = previous.offline_floor.clone();
        }
        let mut operational = BTreeMap::new();
        let mut offline_bindings = BTreeMap::new();
        let mut operational_digests = BTreeMap::new();
        for authorization in operational_grants {
            let record = authorization.issuer_record();
            let Authority::CoreOperationalKey { core_id } = record.authority else {
                return Err(bad());
            };
            if !(1..=16).contains(&core_id)
                || authorization.net_id() != manifest.net
                || authorization.root_fingerprint() != manifest.root
                || record.scope != IssuerScope::default()
                || now < authorization.validity().0
                || now >= authorization.validity().1
                || operational.insert(core_id, authorization).is_some()
            {
                return Err(bad());
            }
        }
        if operational.len() != manifest.entries.len() {
            return Err(bad());
        }
        for entry in &manifest.entries {
            let authorization = operational.get(&entry.core).ok_or_else(bad)?;
            let record = authorization.issuer_record();
            let digest = grant_digest(authorization);
            reject_identity_mismatch(entry.core, entry.core, entry.grant_digest, digest)?;
            if record.issuer_generation != entry.revoker.generation {
                return Err(bad());
            }
            operational_digests.insert(entry.core, digest);
        }
        if offline_entries.len() != manifest.entries.len() {
            return Err(bad());
        }
        for offline in offline_entries {
            let core = offline.grant.core_id();
            let entry = manifest
                .entries
                .iter()
                .find(|e| e.core == core)
                .ok_or_else(bad)?;
            if offline.binding.core_id() != core
                || offline.binding.net_id() != manifest.net
                || offline.binding.root_fingerprint() != manifest.root
                || offline.binding.policy_digest() != manifest.policy
                || offline.binding.core_generation() != entry.revoker.generation
                || offline.binding.authorization_epoch() != entry.revoker.epoch
                || offline.binding.key_id() != entry.revoker.key
                || offline.binding.grant_digest() != offline.grant.grant_digest()
                || offline.binding.authority_digest() != entry.revoker_digest
                || offline.grant.net_id() != manifest.net
                || offline.grant.root_fingerprint() != manifest.root
                || offline.grant.network_policy_digest() != manifest.policy
                || offline.grant.core_generation() != entry.revoker.generation
                || offline.grant.authorization_epoch() != entry.revoker.epoch
                || operational_digests.get(&core) != Some(&entry.grant_digest)
                || now < offline.grant.validity().0
                || now >= offline.grant.validity().1
                || now < offline.binding.validity().0
                || now >= offline.binding.validity().1
            {
                return Err(bad());
            }
            let mark = (
                offline.grant.authorization_epoch(),
                offline.grant.grant_digest(),
            );
            reject_old_epoch(offline_floor.get(&core).copied(), mark.0, mark.1)?;
            offline_floor.insert(core, mark);
            if offline_bindings.insert(core, offline).is_some() {
                return Err(bad());
            }
        }
        if offline_bindings.len() != manifest.entries.len() {
            return Err(bad());
        }
        Ok(Self {
            head: Head {
                sequence: manifest.sequence,
                digest: sha256(raw),
            },
            net: manifest.net,
            root: manifest.root,
            policy: manifest.policy,
            not_before: manifest.not_before,
            expires: manifest.expires,
            offline_bindings,
            offline_floor,
        })
    }

    /// The exact signed manifest head this metadata is bound to. Metadata
    /// bound to a head other than the live pinned head is stale and must be
    /// rebound before it is read.
    pub fn head(&self) -> Head {
        self.head
    }

    /// Read-only offline binding metadata for one Core, valid at `now` within
    /// both the bound manifest window and the grant/KeyBinding windows.
    /// This returns no namespace and grants no session authority.
    pub fn offline_binding(&self, core: u8, now: u64) -> io::Result<VerifiedOfflineRevokerBinding> {
        let entry = self.offline_bindings.get(&core).ok_or_else(bad)?;
        if now < self.not_before
            || now >= self.expires
            || now < entry.binding.validity().0
            || now >= entry.binding.validity().1
        {
            return Err(bad());
        }
        Ok(entry.binding.clone())
    }
}

#[cfg(test)]
#[path = "v4_current_authority_tests.rs"]
mod tests;
