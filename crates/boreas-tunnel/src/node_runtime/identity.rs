//! Replaceable, time-bounded authenticated hop identity view.
//! This view is NOT Core membership, an endpoint locator or circuit permission.
//! Only the authority owner publishes after original-byte verification and
//! durable status admission. Every reader also enforces the monotonic deadline.
use crate::{
    PeerIdentity, PeerIdentityExtractor, PkiIdentityExtractor, VerifiedNodeIdentity,
    directory::{DirectoryIngest, DirectoryObjectKind, pki_verifier::PkiObjectVerifier},
};
use boreas_pki::{
    VerifiedNetworkContext,
    status_store::{AuthenticatedPeer, PeerRevocation, StatusStore},
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_IDENTITIES: usize = 4096;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    Status,
    Policy,
    Conflict,
    Limit,
    Poisoned,
}
struct Entry {
    identity: VerifiedNodeIdentity,
    deadline: Instant,
    alive: Arc<AtomicBool>,
}
struct View {
    entries: BTreeMap<u16, Entry>,
    extractor: PkiIdentityExtractor,
}
impl Drop for View {
    fn drop(&mut self) {
        for entry in self.entries.values() {
            entry.alive.store(false, Ordering::Release);
        }
    }
}
/// Empty/stale/poisoned views resolve no keys. It is legal to start a control
/// owner without any current business route or live identity view.
#[derive(Clone, Default)]
pub struct LiveIdentities {
    view: Arc<RwLock<Option<View>>>,
}
/// Captures the exact signed identity, not merely its numeric generation. A
/// changed key/VIP/policy, removal, denial or expiry invalidates this guard.
#[derive(Clone)]
pub struct IdentityEpoch {
    owner: LiveIdentities,
    identity: VerifiedNodeIdentity,
    alive: Arc<AtomicBool>,
}
impl IdentityEpoch {
    pub fn identity(&self) -> &VerifiedNodeIdentity {
        &self.identity
    }
    pub fn is_current(&self) -> bool {
        if !self.alive.load(Ordering::Acquire) {
            return false;
        }
        let current = self.owner.view.read().ok().is_some_and(|view| {
            view.as_ref().is_some_and(|view| {
                view.entries
                    .get(&self.identity.node_id())
                    .is_some_and(|entry| {
                        entry.identity == self.identity
                            && Arc::ptr_eq(&entry.alive, &self.alive)
                            && Instant::now() < entry.deadline
                    })
            })
        });
        if !current {
            self.alive.store(false, Ordering::Release);
        }
        current
    }
}
impl LiveIdentities {
    pub fn clear(&self) {
        // A poisoned lock remains fail-closed to all readers.
        if let Ok(mut view) = self.view.write() {
            *view = None;
        }
    }
    pub fn capture(&self, peer: PeerIdentity) -> Option<IdentityEpoch> {
        let view = self.view.read().ok()?;
        let entry = view.as_ref()?.entries.get(&peer.node_id)?;
        if entry.identity.peer_identity() != peer
            || !entry.alive.load(Ordering::Acquire)
            || Instant::now() >= entry.deadline
        {
            return None;
        }
        Some(IdentityEpoch {
            owner: self.clone(),
            identity: entry.identity.clone(),
            alive: entry.alive.clone(),
        })
    }
    /// A bounded snapshot of currently live guards. This remains hop identity
    /// evidence only: callers must join Core membership and route authority.
    pub fn snapshot(&self) -> Vec<IdentityEpoch> {
        let Ok(view) = self.view.read() else { return Vec::new(); };
        let Some(view) = view.as_ref() else { return Vec::new(); };
        let now = Instant::now();
        view.entries.values().filter(|entry| entry.alive.load(Ordering::Acquire) && now < entry.deadline)
            .map(|entry| IdentityEpoch { owner: self.clone(), identity: entry.identity.clone(), alive: entry.alive.clone() }).collect()
    }
    /// Caller must have durably ingested status/revocations first. This method
    /// re-verifies each cached identity against CURRENT issuer grants; neither
    /// directory evidence nor a config peer list is itself admission authority.
    /// A failed publication withdraws the prior view instead of preserving it.
    pub fn publish(
        &self,
        directory: &mut DirectoryIngest<PkiObjectVerifier>,
        status: &mut StatusStore,
        policy: VerifiedNetworkContext,
        utc: u64,
        mono: Instant,
    ) -> Result<usize, IdentityError> {
        let result = Self::build(directory, status, policy, utc, mono);
        let mut target = self.view.write().map_err(|_| IdentityError::Poisoned)?;
        match result {
            Ok(mut view) => {
                // Preserve healthy sessions across an ordinary status renewal,
                // but never across a withdrawal or an already-expired epoch.
                if let (Some(old), Some(next)) = (target.as_mut(), view.as_mut()) {
                    let now = Instant::now();
                    for (node, entry) in &mut next.entries {
                        if old.entries.get(node).is_some_and(|prior| {
                            prior.identity == entry.identity
                                && now < prior.deadline
                                && prior.alive.load(Ordering::Acquire)
                        }) {
                            let prior = old.entries.remove(node).expect("checked identity epoch");
                            entry.alive = prior.alive;
                        }
                    }
                }
                let count = view.as_ref().map_or(0, |v| v.entries.len());
                *target = view;
                Ok(count)
            }
            Err(error) => {
                *target = None;
                Err(error)
            }
        }
    }
    fn build(
        directory: &mut DirectoryIngest<PkiObjectVerifier>,
        status: &mut StatusStore,
        policy: VerifiedNetworkContext,
        utc: u64,
        mono: Instant,
    ) -> Result<Option<View>, IdentityError> {
        if directory.verifier().trust().net_id() != policy.net_id()
            || status.net_id() != policy.net_id()
            || !status.has_same_authorities(directory.verifier().trust())
        {
            return Err(IdentityError::Policy);
        }
        let utc = status
            .observe_trusted_utc(utc)
            .map_err(|_| IdentityError::Status)?;
        if utc < policy.validity().0 || utc >= policy.validity().1 {
            return Err(IdentityError::Policy);
        }
        let fresh = status
            .current_fresh(utc, mono)
            .map_err(|_| IdentityError::Status)?;
        fresh.check(utc, mono).map_err(|_| IdentityError::Status)?;
        let raw: Vec<_> = directory
            .snapshot()
            .active
            .into_iter()
            .filter(|r| r.key().kind == DirectoryObjectKind::NodeIdentity)
            .collect();
        if raw.len() > MAX_IDENTITIES {
            return Err(IdentityError::Limit);
        }
        let mut entries = BTreeMap::new();
        for record in raw {
            let object = match directory
                .verifier_mut()
                .trust_mut()
                .verify_and_authorize(&record.payload, utc)
            {
                Ok(value) => value,
                Err(_) => continue,
            };
            if object.object_id() != record.content_hash {
                return Err(IdentityError::Conflict);
            }
            let identity = VerifiedNodeIdentity::from_verified_object(&object, &policy)
                .map_err(|_| IdentityError::Policy)?;
            if record.key().subject != identity.node_id() || utc < identity.not_before() {
                return Err(IdentityError::Conflict);
            }
            let slot = AuthenticatedPeer::new(
                identity.net_id(),
                identity.node_id(),
                identity.identity_generation(),
            )
            .ok_or(IdentityError::Policy)?;
            if fresh
                .identity_revoked(&slot)
                .map_err(|_| IdentityError::Status)?
                || fresh
                    .core_revoked(&slot)
                    .map_err(|_| IdentityError::Status)?
            {
                continue;
            }
            if !matches!(fresh.peer_revocation(&slot), PeerRevocation::Verified(state) if !state.sessions_revoked())
            {
                continue;
            }
            let until = identity
                .expires()
                .min(object.valid_until())
                .min(policy.validity().1);
            let Some(remaining) = until.checked_sub(utc) else {
                continue;
            };
            let deadline = mono
                .checked_add(Duration::from_micros(remaining))
                .ok_or(IdentityError::Limit)?
                .min(fresh.deadline());
            if Instant::now() >= deadline {
                continue;
            }
            if entries
                .insert(
                    identity.node_id(),
                    Entry {
                        identity,
                        deadline,
                        alive: Arc::new(AtomicBool::new(true)),
                    },
                )
                .is_some()
            {
                return Err(IdentityError::Conflict);
            }
        }
        if entries.is_empty() {
            return Ok(None);
        }
        let extractor =
            PkiIdentityExtractor::new(entries.values().map(|e| e.identity.clone()).collect())
                .map_err(|_| IdentityError::Conflict)?;
        Ok(Some(View { entries, extractor }))
    }
}
impl PeerIdentityExtractor for LiveIdentities {
    fn extract(&self, certificate_der: &[u8]) -> Option<PeerIdentity> {
        let locked = self.view.read().ok()?;
        let view = locked.as_ref()?;
        let peer = view.extractor.extract(certificate_der)?;
        let entry = view.entries.get(&peer.node_id)?;
        (entry.alive.load(Ordering::Acquire)
            && Instant::now() < entry.deadline
            && entry.identity.peer_identity() == peer)
            .then_some(peer)
    }
    fn resolve_spki_hash(&self, hash: &[u8; 32]) -> Option<(Vec<u8>, PeerIdentity)> {
        let locked = self.view.read().ok()?;
        let view = locked.as_ref()?;
        let (key, peer) = view.extractor.resolve_spki_hash(hash)?;
        let entry = view.entries.get(&peer.node_id)?;
        (entry.alive.load(Ordering::Acquire)
            && Instant::now() < entry.deadline
            && entry.identity.peer_identity() == peer)
            .then_some((key, peer))
    }
}
