//! Fail-closed synchronization for one live authority owner.
//!
//! This is a serialization primitive, not proof of policy freshness, durable
//! revocation reconciliation, address ownership or trustworthy time. Production
//! callers must put the actual state in `S` and use this same gate for every
//! commit, packet action and transport write. No production owner is created.

use crate::next_business_runtime::TransportFence;
use std::sync::{Arc, Mutex};

struct Inner<S> {
    state: S,
    generation: u64,
    active: bool,
    exhausted: bool,
}

/// Clones share the same lock and state; they are never independent snapshots.
pub struct AuthorityGate<S> {
    inner: Arc<Mutex<Inner<S>>>,
}
impl<S> Clone for AuthorityGate<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

/// A generation-bound view. Its checker must re-evaluate all freshness and
/// currentness conditions on every call. Check and action run under one lock;
/// both must be bounded, nonblocking and non-reentrant. A false check closes the
/// generation permanently. The action must not update the state.
pub struct AuthorityLease<S> {
    inner: Arc<Mutex<Inner<S>>>,
    generation: u64,
    check: Arc<dyn Fn(&mut S) -> bool + Send + Sync>,
}
impl<S> Clone for AuthorityLease<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            generation: self.generation,
            check: self.check.clone(),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum GateError<E> {
    Poisoned,
    Exhausted,
    Update(E),
}

impl<S> AuthorityGate<S> {
    /// Initially closed: loading a store alone never establishes currentness.
    pub fn new(state: S) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                state,
                generation: 1,
                active: false,
                exhausted: false,
            })),
        }
    }

    /// Close and invalidate every lease before changing state. Any error leaves
    /// the gate closed. A panic poisons the mutex and is likewise terminal.
    pub fn invalidate_and_update<E>(
        &self,
        update: impl FnOnce(&mut S) -> Result<(), E>,
    ) -> Result<(), GateError<E>> {
        let mut inner = self.inner.lock().map_err(|_| GateError::Poisoned)?;
        inner.active = false;
        let Some(next) = inner.generation.checked_add(1) else {
            // Never wrap or reopen old maximum-generation leases.
            inner.exhausted = true;
            return Err(GateError::Exhausted);
        };
        inner.generation = next;
        update(&mut inner.state).map_err(GateError::Update)
    }

    /// Reopen only after the owner has recovered and verified all durable state,
    /// membership and required peer rounds. Old leases are never resurrected.
    pub fn reopen_if(&self, check: impl FnOnce(&mut S) -> bool) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if inner.active || inner.exhausted {
            return false;
        }
        let Some(next) = inner.generation.checked_add(1) else {
            inner.exhausted = true;
            return false;
        };
        inner.generation = next;
        // A panic leaves active=false and poisons the lock.
        if !check(&mut inner.state) {
            return false;
        }
        inner.active = true;
        true
    }

    /// Issue a lease only for an active generation whose checker currently
    /// succeeds. A transient checker error permanently closes this generation.
    pub fn lease(
        &self,
        check: impl Fn(&mut S) -> bool + Send + Sync + 'static,
    ) -> Option<AuthorityLease<S>> {
        let mut inner = self.inner.lock().ok()?;
        if !inner.active {
            return None;
        }
        if !check(&mut inner.state) {
            inner.active = false;
            return None;
        }
        Some(AuthorityLease {
            inner: self.inner.clone(),
            generation: inner.generation,
            check: Arc::new(check),
        })
    }
}

impl<S> AuthorityLease<S> {
    /// Atomically check and use the actual state; denial never invokes action.
    pub fn with_state<R>(&self, action: impl FnOnce(&S) -> R) -> Option<R> {
        let mut inner = self.inner.lock().ok()?;
        if !inner.active || inner.generation != self.generation {
            return None;
        }
        if !(self.check)(&mut inner.state) {
            inner.active = false;
            return None;
        }
        // Catch an action panic so the generation cannot continue authorizing
        // work after a partially completed or ambiguous nonblocking I/O.
        // Mutex poisoning remains the final fail-closed boundary for any panic.
        Some(action(&inner.state))
    }
}
impl<S> TransportFence for AuthorityLease<S> {
    fn with_live<R>(&self, action: impl FnOnce() -> R) -> Option<R> {
        self.with_state(|_| action())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        thread,
        time::Duration,
    };

    #[test]
    fn generation_cannot_resume_after_update_or_failed_check() {
        let gate = AuthorityGate::new(Arc::new(AtomicBool::new(true)));
        assert!(gate.lease(|s| s.load(Ordering::SeqCst)).is_none());
        assert!(gate.reopen_if(|s| s.load(Ordering::SeqCst)));
        let old = gate.lease(|s| s.load(Ordering::SeqCst)).unwrap();
        assert_eq!(old.with_state(|_| 7), Some(7));
        gate.invalidate_and_update::<()>(|s| {
            s.store(false, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
        assert_eq!(old.with_state(|_| 8), None);
        assert!(!gate.reopen_if(|s| s.load(Ordering::SeqCst)));
        gate.invalidate_and_update::<()>(|s| {
            s.store(true, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
        assert!(gate.reopen_if(|s| s.load(Ordering::SeqCst)));
        assert_eq!(old.with_state(|_| 9), None);
        let new = gate.lease(|s| s.load(Ordering::SeqCst)).unwrap();
        assert_eq!(
            new.with_state(|s| {
                s.store(false, Ordering::SeqCst);
                1
            }),
            Some(1)
        );
        assert_eq!(new.with_state(|_| 2), None);
        assert!(gate.lease(|_| true).is_none());
        assert!(gate.reopen_if(|_| true));
        assert_eq!(new.with_state(|_| 3), None);
    }

    #[test]
    fn generation_exhaustion_is_permanently_closed() {
        let gate = AuthorityGate::new(());
        {
            let mut inner = gate.inner.lock().unwrap();
            inner.generation = u64::MAX;
            inner.active = true;
        }
        let lease = gate.lease(|_| true).unwrap();
        assert_eq!(
            gate.invalidate_and_update::<()>(|_| Ok(())),
            Err(GateError::Exhausted)
        );
        assert!(!gate.reopen_if(|_| true));
        assert_eq!(lease.with_live(|| ()), None);
    }

    #[test]
    fn failed_mutation_and_poison_remain_closed() {
        let gate = AuthorityGate::new(0u8);
        assert!(gate.reopen_if(|_| true));
        let old = gate.lease(|_| true).unwrap();
        assert_eq!(
            gate.invalidate_and_update(|s| {
                *s = 1;
                Err("disk")
            }),
            Err(GateError::Update("disk"))
        );
        assert_eq!(old.with_state(|_| ()), None);
        assert!(gate.lease(|_| true).is_none());
        let other = gate.clone();
        assert!(
            thread::spawn(move || {
                let _: Result<(), GateError<()>> =
                    other.invalidate_and_update(|_| panic!("poison"));
            })
            .join()
            .is_err()
        );
        assert!(!gate.reopen_if(|_| true));
        assert!(gate.lease(|_| true).is_none());
    }

    #[test]
    fn revocation_commit_waits_for_action_and_invalidates_old_lease() {
        let gate = AuthorityGate::new(true);
        assert!(gate.reopen_if(|s| *s));
        let lease = gate.lease(|s| *s).unwrap();
        let reader = lease.clone();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            reader.with_live(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let revoker = thread::spawn(move || {
            started_tx.send(()).unwrap();
            gate.invalidate_and_update::<()>(|s| {
                *s = false;
                Ok(())
            })
            .unwrap();
            done_tx.send(()).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        release_tx.send(()).unwrap();
        assert_eq!(worker.join().unwrap(), Some(()));
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        revoker.join().unwrap();
        let mut called = false;
        assert_eq!(lease.with_live(|| called = true), None);
        assert!(!called);
    }
}
