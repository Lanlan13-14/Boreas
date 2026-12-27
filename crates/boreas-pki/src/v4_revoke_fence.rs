//! Replayable, conservative deny state for lifecycle revocation events.
//!
//! This index is not an authorization verifier or durable store. Call only after
//! verifying the exact dual-signed event and committing it with the fence delta.
//! Access admission must separately verify identity, access authority, references,
//! and strict reconciliation. The caller must serialize commit, `apply`, every
//! admission, data dispatch and dequeue under one shared gate. An `Allow` here
//! is only absence of a *known* denial, never a grant of access.
//! Live sessions must be enumerated and rechecked immediately after `apply`; in
//! particular a late event can invalidate an already-running reauthorization.
//! Changes to the index are commutative except for the local fence generation.

use boreas_proto::v4_revocation::{Body, Operation, Statement, Subject};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Principal {
    Device { id: u16, generation: u64 },
    Group { id: [u8; 16], generation: u64 },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidInput,
    Identity,
    Access,
    Session,
    MissingReference,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidEvent,
    DigestCollision,
    GenerationExhausted,
    Capacity,
}

/// Lifecycle active-commit budget; never evict active revocations.
pub const MAX_EVENTS: usize = 262_144;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Impact {
    /// The owner must recheck every live session of this principal. For a
    /// session-only revocation use `session` instead and do not kill its peers.
    pub principal: Option<Principal>,
    pub session: Option<[u8; 16]>,
    pub fence_generation: u64,
    pub duplicate: bool,
}
#[derive(Clone, Default)]
struct PrincipalState {
    identity_revoked: bool,
    // Store every access-revocation digest: a reauth must cite all applicable
    // revocations, not just the event with the highest epoch.
    access: BTreeMap<[u8; 32], u64>,
}
#[derive(Clone)]
pub struct FenceIndex {
    net_id: [u8; 16],
    principals: BTreeMap<Principal, PrincipalState>,
    sessions: BTreeSet<[u8; 16]>,
    events: BTreeMap<[u8; 32], Vec<u8>>,
    generation: u64,
}
impl FenceIndex {
    pub fn new(net_id: [u8; 16]) -> Result<Self, Error> {
        if net_id == [0; 16] {
            return Err(Error::InvalidEvent);
        }
        Ok(Self {
            net_id,
            principals: BTreeMap::new(),
            sessions: BTreeSet::new(),
            events: BTreeMap::new(),
            generation: 0,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// Digest must be the verified SHA-256 of `event.encode()`. It is supplied by
    /// the verified-event layer; this function refuses a digest reused for other
    /// bytes but intentionally does not perform signature/authority validation.
    pub fn apply(&mut self, digest: [u8; 32], event: &Statement) -> Result<Impact, Error> {
        if digest == [0; 32] || self.net_id != event.net_id {
            return Err(Error::InvalidEvent);
        }
        let encoded = event.encode().map_err(|_| Error::InvalidEvent)?;
        let Body::Event(body) = &event.body else {
            return Err(Error::InvalidEvent);
        };
        let principal = match &event.subject {
            Subject::Device {
                device_id,
                identity_generation,
            } => Some(Principal::Device {
                id: *device_id,
                generation: *identity_generation,
            }),
            Subject::Group {
                group_id,
                group_generation,
            } => Some(Principal::Group {
                id: *group_id,
                generation: *group_generation,
            }),
            Subject::GroupSession {
                group_id,
                group_generation,
                ..
            } => Some(Principal::Group {
                id: *group_id,
                generation: *group_generation,
            }),
            Subject::Session { .. } => None,
            Subject::Core { .. } => return Err(Error::InvalidEvent),
        };
        let session = match &event.subject {
            Subject::GroupSession { session_id, .. } | Subject::Session { session_id } => {
                Some(*session_id)
            }
            _ => None,
        };
        if let Some(old) = self.events.get(&digest) {
            if *old != encoded {
                return Err(Error::DigestCollision);
            }
            return Ok(Impact {
                principal: if session.is_some() { None } else { principal },
                session,
                fence_generation: self.generation,
                duplicate: true,
            });
        }
        if self.events.len() >= MAX_EVENTS {
            return Err(Error::Capacity);
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::GenerationExhausted)?;
        match body.operation {
            Operation::RevokeAccess => {
                let p = principal.clone().ok_or(Error::InvalidEvent)?;
                let epoch = body.revoked_access_epoch.ok_or(Error::InvalidEvent)?;
                self.principals
                    .entry(p)
                    .or_default()
                    .access
                    .insert(digest, epoch);
            }
            Operation::RevokeIdentity => {
                let p = principal.clone().ok_or(Error::InvalidEvent)?;
                self.principals.entry(p).or_default().identity_revoked = true;
            }
            Operation::RevokeSession => {
                self.sessions.insert(session.ok_or(Error::InvalidEvent)?);
            }
        }
        self.events.insert(digest, encoded);
        self.generation = generation;
        Ok(Impact {
            principal: if session.is_some() { None } else { principal },
            session,
            fence_generation: generation,
            duplicate: false,
        })
    }
    /// `references` must come from the independently verified access object.
    /// This function denies if any locally known applicable event is absent;
    /// it does not prove referenced digests exist, nor prove a prior auth chain.
    /// The access verifier must check both separately before granting anything.
    pub fn check(
        &self,
        principal: &Principal,
        session: [u8; 16],
        access_epoch: u64,
        references: &[[u8; 32]],
    ) -> Result<(), Denial> {
        if session == [0; 16]
            || access_epoch == 0
            || match principal {
                Principal::Device { id, generation } => *id == 0 || *generation == 0,
                Principal::Group { id, generation } => *id == [0; 16] || *generation == 0,
            }
        {
            return Err(Denial::InvalidInput);
        }
        if self.sessions.contains(&session) {
            return Err(Denial::Session);
        }
        if let Some(s) = self.principals.get(principal) {
            if s.identity_revoked {
                return Err(Denial::Identity);
            }
            if s.access.values().any(|e| access_epoch <= *e) {
                return Err(Denial::Access);
            }
            if s.access
                .iter()
                .any(|(digest, epoch)| *epoch < access_epoch && !references.contains(digest))
            {
                return Err(Denial::MissingReference);
            }
        }
        Ok(())
    }
    /// Conservative dequeue fence: any commit forces revalidation. A matching
    /// generation alone does not establish authorization or current status.
    pub fn queue_generation_matches(&self, captured: u64) -> bool {
        captured == self.generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_proto::v4_revocation::EventBody;
    fn event(seq: u64, operation: Operation, subject: Subject, epoch: Option<u64>) -> Statement {
        Statement {
            net_id: [1; 16],
            issuer_core: 1,
            issuer_key_id: vec![2; 16],
            issuer_generation: 1,
            issuer_authorization_epoch: 1,
            subject,
            seq,
            not_before: 1,
            expires: 10,
            previous_object_hash: None,
            body: Body::Event(EventBody {
                event_id: [seq as u8; 16],
                operation,
                identity_generation: 1,
                revoked_access_epoch: epoch,
                previous_authorization_hash: None,
                reason: 0,
                session_subject_hash: None,
            }),
        }
    }
    fn device() -> Subject {
        Subject::Device {
            device_id: 3,
            identity_generation: 1,
        }
    }
    fn principal() -> Principal {
        Principal::Device {
            id: 3,
            generation: 1,
        }
    }
    #[test]
    fn late_unreferenced_revoke_fences_live_reauth_and_old_queue() {
        let mut f = FenceIndex::new([1; 16]).unwrap();
        let p = principal();
        let old = f.generation();
        assert_eq!(f.check(&p, [4; 16], 2, &[]), Ok(()));
        let e = event(1, Operation::RevokeAccess, device(), Some(1));
        let impact = f.apply([5; 32], &e).unwrap();
        assert_eq!(impact.principal, Some(p.clone()));
        assert!(!f.queue_generation_matches(old));
        assert_eq!(f.check(&p, [4; 16], 1, &[[5; 32]]), Err(Denial::Access));
        assert_eq!(f.check(&p, [4; 16], 2, &[]), Err(Denial::MissingReference));
        assert_eq!(f.check(&p, [4; 16], 2, &[[5; 32]]), Ok(()));
        assert!(f.apply([5; 32], &e).unwrap().duplicate);
        assert_eq!(f.generation(), 1);
    }
    #[test]
    fn independent_revocations_commute_and_identity_does_not_recover() {
        let a = event(1, Operation::RevokeAccess, device(), Some(1));
        let b = event(2, Operation::RevokeAccess, device(), Some(2));
        let p = principal();
        for (x, y) in [
            ((&a, [1; 32]), (&b, [2; 32])),
            ((&b, [2; 32]), (&a, [1; 32])),
        ] {
            let mut f = FenceIndex::new([1; 16]).unwrap();
            f.apply(x.1, x.0).unwrap();
            f.apply(y.1, y.0).unwrap();
            assert_eq!(
                f.check(&p, [8; 16], 3, &[[1; 32]]),
                Err(Denial::MissingReference)
            );
            assert_eq!(f.check(&p, [8; 16], 3, &[[1; 32], [2; 32]]), Ok(()));
            let id = event(3, Operation::RevokeIdentity, device(), None);
            f.apply([3; 32], &id).unwrap();
            assert_eq!(
                f.check(&p, [8; 16], 100, &[[1; 32], [2; 32]]),
                Err(Denial::Identity)
            );
        }
    }
    #[test]
    fn wrong_network_or_changed_digest_are_rejected_without_mutation() {
        let mut f = FenceIndex::new([1; 16]).unwrap();
        let mut other = event(1, Operation::RevokeAccess, device(), Some(1));
        other.net_id = [2; 16];
        assert_eq!(f.apply([1; 32], &other), Err(Error::InvalidEvent));
        assert_eq!(f.generation(), 0);
        let valid = event(1, Operation::RevokeAccess, device(), Some(1));
        f.apply([1; 32], &valid).unwrap();
        let different = event(2, Operation::RevokeAccess, device(), Some(2));
        assert_eq!(f.apply([1; 32], &different), Err(Error::DigestCollision));
        assert_eq!(f.generation(), 1);
    }
    #[test]
    fn group_session_does_not_revoke_other_sessions() {
        let subject = Subject::GroupSession {
            group_id: [7; 16],
            group_generation: 1,
            session_id: [8; 16],
            instance_id: [9; 16],
        };
        let mut f = FenceIndex::new([1; 16]).unwrap();
        let i = f
            .apply([1; 32], &event(1, Operation::RevokeSession, subject, None))
            .unwrap();
        assert_eq!(i.principal, None);
        let p = Principal::Group {
            id: [7; 16],
            generation: 1,
        };
        assert_eq!(f.check(&p, [8; 16], 1, &[]), Err(Denial::Session));
        assert_eq!(f.check(&p, [10; 16], 1, &[]), Ok(()));
    }
}
