//! Synchronous owner for a single outbound Next link. This module executes the
//! retry state machine; it does not establish authorization on its own.
//!
//! `authenticate` MUST run a fresh named handshake, HELLO, revocation reconciliation,
//! ATTACH and address authorization on every invocation. `run` MUST continue
//! checking authorization, E2E, per-packet ACL and address ownership. Never
//! return an unauthenticated object as a session. Implementations own the TUN,
//! routes, heartbeat and connection inside the session so dropping it removes
//! the entire old generation *before* any retry. No inbound/acceptor logic is
//! implemented here. Cancellation is cooperative and calls must be bounded.

use crate::next_link_retry::{
    AttemptFailure, Decision, JitterSample, LinkConfig, LinkLifecycle, LinkRole, ReconnectPolicy,
    SessionLoss, StopReason, Termination,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

/// Session must own every generation-scoped resource, including the heartbeat.
/// A return value must classify security/authorization failures as terminal.
/// `retire` must synchronously fence and quiesce every worker, descriptor and
/// kernel resource and return an error on incomplete or uncertain cleanup.
pub trait LinkSession {
    fn run(&mut self, cancelled: &AtomicBool) -> SessionLoss;

    /// Synchronously fence all generation-owned data paths and verify cleanup.
    /// A failure permanently blocks retry; dropping a descriptor alone cannot
    /// prove that OS routes, workers and cloned handles have been retired.
    fn retire(&mut self) -> Result<(), RetirementError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetirementError;

/// Implementor performs fresh authentication and durable address admission on
/// every authentication call. A transient transport failure may retry; all security, target,
/// revocation, stale-epoch and isolation failures must be terminal.
pub trait LinkConnector {
    type Candidate;
    type Session: LinkSession;
    /// Open the original configured transport only; no target/class fallback.
    fn dial(&mut self, cancelled: &AtomicBool) -> Result<Self::Candidate, AttemptFailure>;
    /// Consumes the candidate and builds an entirely new authenticated session.
    fn authenticate(
        &mut self,
        candidate: Self::Candidate,
        cancelled: &AtomicBool,
    ) -> Result<Self::Session, AttemptFailure>;
    /// Cryptographically random sample in 0..=1000; entropy failure is fatal.
    fn jitter(&mut self) -> Option<JitterSample>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerExit {
    Cancelled,
    Stopped(StopReason),
    EntropyUnavailable,
    RetirementFailed,
    Invariant,
}

/// Run until cancellation or a terminal security/configuration failure. A
/// failed session is synchronously retired and dropped before sampling jitter
/// or waiting; failed retirement terminates without another attempt.
///
/// This generic function trusts `LinkConnector::authenticate` and `LinkSession`
/// completely; it is NOT the checked static recovery gate below. Do not wire it
/// as production recovery until a real connector serializes `verify_successor`
/// with authority updates and publication, and owns/fences every data handle.
pub fn run_outbound<C: LinkConnector>(
    connector: &mut C,
    config: LinkConfig,
    policy: ReconnectPolicy,
    cancelled: &AtomicBool,
) -> OwnerExit {
    if config.role() != LinkRole::Dialer {
        return OwnerExit::Invariant;
    }
    let mut lifecycle = LinkLifecycle::new(LinkRole::Dialer, policy);
    let mut decision = lifecycle.start(&config);
    loop {
        if cancelled.load(Ordering::Acquire) {
            let _ = lifecycle.shutdown(Termination::Shutdown);
            return OwnerExit::Cancelled;
        }
        decision = match decision {
            Decision::Dial { generation } => {
                let candidate = match connector.dial(cancelled) {
                    Ok(candidate) => candidate,
                    Err(failure) => {
                        if cancelled.load(Ordering::Acquire) {
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        let jitter = if failure.is_retryable() {
                            match connector.jitter() {
                                Some(value) => value,
                                None => return OwnerExit::EntropyUnavailable,
                            }
                        } else {
                            JitterSample::ZERO
                        };
                        decision = lifecycle.on_attempt_failed(
                            generation,
                            failure,
                            &config,
                            Instant::now(),
                            jitter,
                        );
                        continue;
                    }
                };
                if cancelled.load(Ordering::Acquire) {
                    drop(candidate);
                    let _ = lifecycle.shutdown(Termination::Shutdown);
                    return OwnerExit::Cancelled;
                }
                if !matches!(
                    lifecycle.on_outbound_connected(generation),
                    Decision::Authenticate { .. }
                ) {
                    drop(candidate);
                    return OwnerExit::Invariant;
                }
                match connector.authenticate(candidate, cancelled) {
                    Ok(mut session) => {
                        if cancelled.load(Ordering::Acquire) {
                            let retirement = session.retire();
                            drop(session);
                            if retirement.is_err() { return OwnerExit::RetirementFailed; }
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        if !matches!(
                            lifecycle.on_authenticated(generation, &config, Instant::now()),
                            Decision::Established { .. }
                        ) {
                            let retirement = session.retire();
                            drop(session);
                            if retirement.is_err() { return OwnerExit::RetirementFailed; }
                            return OwnerExit::Invariant;
                        }
                        let loss = session.run(cancelled);
                        // A successful retirement is required before retry; Drop
                        // cannot report cleanup failure or prove worker quiescence.
                        let retirement = session.retire();
                        drop(session);
                        if retirement.is_err() {
                            return OwnerExit::RetirementFailed;
                        }
                        if cancelled.load(Ordering::Acquire) {
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        let jitter = if loss.is_retryable() {
                            match connector.jitter() {
                                Some(value) => value,
                                None => return OwnerExit::EntropyUnavailable,
                            }
                        } else {
                            JitterSample::ZERO
                        };
                        lifecycle.on_session_lost(generation, loss, &config, Instant::now(), jitter)
                    }
                    Err(failure) => {
                        if cancelled.load(Ordering::Acquire) {
                            let _ = lifecycle.shutdown(Termination::Shutdown);
                            return OwnerExit::Cancelled;
                        }
                        let jitter = if failure.is_retryable() {
                            match connector.jitter() {
                                Some(value) => value,
                                None => return OwnerExit::EntropyUnavailable,
                            }
                        } else {
                            JitterSample::ZERO
                        };
                        lifecycle.on_attempt_failed(
                            generation,
                            failure,
                            &config,
                            Instant::now(),
                            jitter,
                        )
                    }
                }
            }
            Decision::Reconnecting { retry_at, .. } => {
                while !cancelled.load(Ordering::Acquire) {
                    let remaining = retry_at.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    thread::sleep(remaining.min(Duration::from_millis(50)));
                }
                if cancelled.load(Ordering::Acquire) {
                    let _ = lifecycle.shutdown(Termination::Shutdown);
                    return OwnerExit::Cancelled;
                }
                lifecycle.on_timer(&config, Instant::now())
            }
            Decision::Stopped { reason, .. } => return OwnerExit::Stopped(reason),
            _ => return OwnerExit::Invariant,
        };
    }
}

#[cfg(test)]
mod tests;

/// A conservative, static-device recovery check. This is deliberately separate
/// from `run_outbound`: the generic connector trait cannot prove that an
/// arbitrary session actually reconciled revocations or owns an address.
///
/// The authority owner MUST hold one shared gate across this entire call and
/// the subsequent publication/use of the new session, serialized with ledger
/// updates, revocations, reconciliation, membership and policy changes. The
/// supplied `fence` must be the very index updated by the replayed runtime's
/// fence callback, for the policy network; `ownership` must be the durable,
/// fenced authoritative ledger, not a reconstructed client-side guess. The
/// clocks must be trusted and rollback-protected. This function cannot prove
/// these integration properties, nor that other TUN/worker handles are fenced.
/// In their absence the caller must not publish a session.
#[cfg(all(feature = "openssl-inner-tls", target_os = "linux"))]
pub mod static_recovery {
    use boreas_pki::{
        VerifiedNetworkContext,
        next_access::{AccessCapabilities, VerifiedInitialAccess},
        next_attach::VerifiedCoreOperational,
        next_reconcile::CurrentPeerGrant,
        next_revocation_runtime::Runtime,
        next_revoke_fence::{FenceIndex, Principal},
        next_static::{StaticPermitLedger, V4Address},
        node_directory::CorePeer,
    };
    use crate::{
        next_admission::{AdmissionStatus, AddressEpoch, AddressMode, AddressRef, AttachEpoch,
            AuthEpoch, CapabilitySet, Class, MonoTime, State},
        next_attach_session::{EdgeAttachSession, EdgeAttached},
    };
    use std::time::Instant;

    /// A non-secret snapshot of the prior verified attachment. It is a replay
    /// barrier, NOT evidence that the old address is safe to reuse. The durable
    /// authority must independently isolate/end the old use before issuing the
    /// successor; socket loss and this snapshot cannot establish isolation.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct PriorGeneration {
        net: [u8; 16],
        subject: [u8; 32],
        identity: u64,
        core: u8,
        core_generation: u64,
        assignment: [u8; 16],
        assignment_epoch: u64,
        address: [u8; 4],
        session: [u8; 16],
        attachment: [u8; 16],
        attach_epoch: u64,
        permit: [u8; 16],
        permit_seq: u64,
        client_nonce: [u8; 32],
        server_nonce: [u8; 32],
    }
    impl PriorGeneration {
        /// Capture from the actual currently attached session before it is
        /// dropped, not from an unverified persistence record.
        pub fn capture(session: &EdgeAttachSession) -> Option<Self> {
            Some(Self::capture_attached(session.attached()?))
        }

        /// Capture while the authenticated attachment still exists. This can be
        /// carried alongside the original BusinessSession after ATTACH handoff;
        /// it remains only a replay barrier, never proof of old-holder isolation.
        pub fn capture_attached(attached: &EdgeAttached) -> Self {
            Self::from_attached(attached)
        }

        fn from_attached(e: &EdgeAttached) -> Self {
            let g = &e.grant;
            let p = &e.permit;
            Self {
                net: g.net_id(), subject: g.subject_hash(), identity: g.identity_generation(),
                core: g.target_core_id(), core_generation: g.target_core_generation(),
                assignment: p.assignment_id(), assignment_epoch: p.assignment_epoch(),
                address: p.address(), session: g.session_id().as_bytes(),
                attachment: g.attachment_id(), attach_epoch: g.attach_epoch(),
                permit: p.permit_id(), permit_seq: p.permit_seq(),
                client_nonce: g.client_nonce(), server_nonce: g.server_nonce(),
            }
        }

        fn permits_successor(&self, next: &Self) -> bool {
            self.net == next.net && self.subject == next.subject && self.identity == next.identity
                && self.core == next.core && self.core_generation == next.core_generation
                && self.assignment == next.assignment && self.assignment_epoch == next.assignment_epoch
                && self.address == next.address && self.session != next.session
                && self.attachment != next.attachment && self.attach_epoch < next.attach_epoch
                && self.permit != next.permit && self.permit_seq < next.permit_seq
                && self.client_nonce != next.client_nonce && self.server_nonce != next.server_nonce
        }
    }

    /// Own all remaining paths after transport closure. Fence and join workers,
    /// remove owned network objects and verify absence. Uncertainty is fatal.
    pub trait GenerationResources {
        fn shutdown_verified(self) -> Result<(), super::RetirementError>;
    }

    /// Single-use local cleanup barrier, never proof of remote isolation.
    pub struct Retired(PriorGeneration);

    /// Only retryable transport loss can lead to recovery. Even terminal loss
    /// and missing attachment require synchronous cleanup.
    pub fn retire<R: GenerationResources>(
        session: EdgeAttachSession,
        resources: R,
        loss: super::SessionLoss,
    ) -> Result<Retired, RecoveryError> {
        let prior = PriorGeneration::capture(&session);
        drop(session);
        finish_retirement(prior, resources, loss.is_retryable())
    }

    fn finish_retirement(
        prior: Option<PriorGeneration>,
        resources: impl GenerationResources,
        retryable: bool,
    ) -> Result<Retired, RecoveryError> {
        resources.shutdown_verified().map_err(|_| RecoveryError::CleanupFailed)?;
        if !retryable {
            return Err(RecoveryError::TerminalLoss);
        }
        prior.map(Retired).ok_or(RecoveryError::MissingAttachment)
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RecoveryError {
        CleanupFailed,
        TerminalLoss,
        MissingAttachment,
        StaleOrWrongEvidence,
        RevocationNotCurrent,
        Revoked,
        OwnershipNotCurrent,
        AdmissionNotCurrent,
    }

    /// Current authority inputs for a single serialized check. `Runtime` and
    /// `FenceIndex` must be linked by the actual durable fence callback. Core
    /// membership and grants must be the live authenticated roster, not a cache.
    pub struct Current<'a, G: CurrentPeerGrant> {
        pub policy: &'a VerifiedNetworkContext,
        pub core: &'a VerifiedCoreOperational,
        pub access: &'a VerifiedInitialAccess,
        pub revocation: &'a mut Runtime,
        pub fence: &'a FenceIndex,
        pub ownership: &'a StaticPermitLedger,
        pub peers: &'a [CorePeer<'a>],
        pub peer_grants: &'a G,
        pub now_us: u64,
        pub mono: MonoTime,
        pub instant: Instant,
    }

    /// Recheck the live candidate's exact verified ATTACH, address permit,
    /// admission and authoritative ownership, plus current reconciliation and
    /// deny index. This returns no reusable authorization token: use it only
    /// while holding the gate described above. It supports static devices and
    /// the original target only; groups, DHCP, Core failover and reauthorization
    /// are not implemented and must fail closed elsewhere.
    pub fn verify_successor<G: CurrentPeerGrant>(
        retired: Retired,
        session: &EdgeAttachSession,
        current: &mut Current<'_, G>,
    ) -> Result<(), RecoveryError> {
        let e = session.attached().ok_or(RecoveryError::MissingAttachment)?;
        check_evidence(&retired.0, e, current)?;
        match current.revocation.current(current.now_us, current.instant, current.peers, current.peer_grants) {
            Ok(true) => {},
            _ => return Err(RecoveryError::RevocationNotCurrent),
        }
        let g = &e.grant;
        let principal = Principal::Device { id: g.device_id(), generation: g.identity_generation() };
        // VerifiedInitialAccess is epoch 1; it contains no reauthorization references.
        if current.fence.check(&principal, g.session_id().as_bytes(), g.access_epoch(), &[]).is_err() {
            return Err(RecoveryError::Revoked);
        }
        check_ownership(e, current.ownership)?;
        check_admission(session, e, current.mono)?;
        Ok(())
    }

    fn within((start, end): (u64, u64), now: u64) -> bool {
        start <= now && now < end
    }

    fn check_evidence<G: CurrentPeerGrant>(prior: &PriorGeneration, e: &EdgeAttached, c: &Current<'_, G>) -> Result<(), RecoveryError> {
        let (g, p, a, access, core, policy, now) =
            (&e.grant, &e.permit, &e.assignment, c.access, c.core, c.policy, c.now_us);
        if !prior.permits_successor(&PriorGeneration::from_attached(e))
            || !within(policy.validity(), now) || !core.is_valid_at(now)
            || !within(a.validity(), now) || !within(g.validity(), now) || !within(p.validity(), now)
            || !access.grants(AccessCapabilities::BUSINESS)
            || !access.authorizes_attachment(now, g.net_id(), g.device_id(), g.identity_generation(),
                g.access_epoch(), g.target_core_id(), g.target_core_generation())
            || policy.net_id() != prior.net || g.net_id() != prior.net || core.net_id() != prior.net
            || a.net_id() != prior.net || p.net_id() != prior.net
            || access.root_fingerprint() != policy.root_key_fingerprint()
            || core.root_fingerprint() != policy.root_key_fingerprint()
            || g.root_fingerprint() != policy.root_key_fingerprint()
            || a.root_fingerprint() != policy.root_key_fingerprint()
            || access.policy_digest() != policy.policy_digest()
            || core.policy_digest() != policy.policy_digest()
            || g.policy_digest() != policy.policy_digest()
            || a.network_policy_digest() != policy.policy_digest()
            || g.subject_hash() != prior.subject || access.subject_hash() != prior.subject
            || a.subject_hash() != prior.subject || p.subject_hash() != prior.subject
            || g.identity_generation() != prior.identity || p.identity_generation() != prior.identity
            || g.target_core_id() != prior.core || core.core_id() != prior.core
            || g.target_core_generation() != prior.core_generation || core.identity_generation() != prior.core_generation
            || p.anchor_core() != prior.core || p.anchor_generation() != prior.core_generation
            || a.anchor().core_id != prior.core || a.anchor().generation != prior.core_generation
            || a.assignment_id() != prior.assignment || p.assignment_id() != prior.assignment
            || a.assignment_epoch() != prior.assignment_epoch || p.assignment_epoch() != prior.assignment_epoch
            || a.address().octets() != prior.address || p.address() != prior.address
            || p.access_epoch() != g.access_epoch() || p.attach_epoch() != g.attach_epoch()
            || p.session_id() != g.session_id().as_bytes()
            || g.session_id().as_bytes() == prior.session || g.attachment_id() == prior.attachment
            || g.attach_epoch() <= prior.attach_epoch || p.permit_id() == prior.permit
            || p.permit_seq() <= prior.permit_seq
            || g.client_nonce() == prior.client_nonce || g.server_nonce() == prior.server_nonce
        {
            return Err(RecoveryError::StaleOrWrongEvidence);
        }
        Ok(())
    }

    fn check_ownership(e: &EdgeAttached, ledger: &StaticPermitLedger) -> Result<(), RecoveryError> {
        let p = &e.permit;
        let address = V4Address::new(p.address());
        let assignment = ledger.assignment(address).ok_or(RecoveryError::OwnershipNotCurrent)?;
        let active = ledger.active_ownership(address).ok_or(RecoveryError::OwnershipNotCurrent)?;
        if ledger.net_id() != p.net_id() || !e.assignment.matches_ledger_assignment(&assignment)
            || active.address() != address || active.assignment_id() != p.assignment_id()
            || active.assignment_epoch() != p.assignment_epoch() || active.anchor_core() != p.anchor_core()
            || active.anchor_generation() != p.anchor_generation() || active.permit_id() != p.permit_id()
            || active.permit_seq() != p.permit_seq() || active.session_id() != p.session_id()
            || active.instance_id().is_some()
        {
            return Err(RecoveryError::OwnershipNotCurrent);
        }
        Ok(())
    }

    fn check_admission(session: &EdgeAttachSession, e: &EdgeAttached, now: MonoTime) -> Result<(), RecoveryError> {
        let g = &e.grant;
        let p = &e.permit;
        let guard = session.guard();
        let expected_class = matches!(guard.class(), Class::Device { node_id, generation }
            if node_id.get() == g.device_id() && generation.get() == g.identity_generation());
        let auth = AuthEpoch::from_raw(g.access_epoch());
        let attach = AttachEpoch::from_raw(g.attach_epoch());
        let address_epoch = AddressEpoch::from_raw(p.permit_seq());
        let address_ref = AddressRef::from_bytes(p.assignment_id());
        if !expected_class || guard.status() != AdmissionStatus::Live || now >= guard.expires_at()
            || !CapabilitySet::BUSINESS.is_subset_of(guard.granted())
            || Some(guard.auth_epoch()) != auth
            || !matches!(guard.attachment_state(now), State::Current(v) if Some(v.epoch) == attach)
            || !matches!(guard.address_state(now), State::Current(v)
                if v.mode == AddressMode::Static && Some(v.epoch) == address_epoch
                    && Some(v.address_ref) == address_ref)
        {
            return Err(RecoveryError::AdmissionNotCurrent);
        }
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::{GenerationResources, PriorGeneration, RecoveryError, finish_retirement, within};
        use crate::next_link_owner::RetirementError;
        use std::os::unix::net::UnixStream;

        struct Path(UnixStream);
        impl GenerationResources for Path {
            fn shutdown_verified(self) -> Result<(), RetirementError> {
                self.0.shutdown(std::net::Shutdown::Both).map_err(|_| RetirementError)
            }
        }

        #[test]
        fn cleanup_fences_cloned_socket_even_on_terminal_paths() {
            use std::io::Read;
            for (attached, retryable, error) in [
                (true, true, None),
                (false, true, Some(RecoveryError::MissingAttachment)),
                (true, false, Some(RecoveryError::TerminalLoss)),
            ] {
                let (socket, mut peer) = UnixStream::pair().unwrap();
                let clone = socket.try_clone().unwrap();
                peer.set_nonblocking(true).unwrap();
                let result = finish_retirement(attached.then(previous), Path(socket), retryable);
                assert_eq!(result.err(), error);
                assert_eq!(peer.read(&mut [0]).unwrap(), 0);
                drop(clone);
            }
        }

        #[test]
        fn uncertain_cleanup_never_yields_recovery_barrier() {
            struct Uncertain;
            impl GenerationResources for Uncertain {
                fn shutdown_verified(self) -> Result<(), RetirementError> { Err(RetirementError) }
            }
            assert!(matches!(finish_retirement(Some(previous()), Uncertain, true),
                Err(RecoveryError::CleanupFailed)));
        }

        #[test]
        fn signed_validity_is_half_open() {
            assert!(!within((10, 20), 9));
            assert!(within((10, 20), 10));
            assert!(within((10, 20), 19));
            assert!(!within((10, 20), 20));
            assert!(!within((10, 10), 10));
        }

        fn previous() -> PriorGeneration {
            PriorGeneration { net: [1; 16], subject: [2; 32], identity: 1,
                core: 1, core_generation: 1, assignment: [3; 16], assignment_epoch: 1,
                address: [10, 0, 0, 1], session: [4; 16], attachment: [5; 16],
                attach_epoch: 1, permit: [6; 16], permit_seq: 1,
                client_nonce: [7; 32], server_nonce: [8; 32] }
        }
        fn successor() -> PriorGeneration {
            PriorGeneration { session: [9; 16], attachment: [10; 16], attach_epoch: 2,
                permit: [11; 16], permit_seq: 2, client_nonce: [12; 32],
                server_nonce: [13; 32], ..previous() }
        }
        #[test]
        fn successor_requires_new_session_attachment_nonce_and_permit() {
            let old = previous();
            assert!(old.permits_successor(&successor()));
            assert!(!old.permits_successor(&old));
            let mut n = successor(); n.session = old.session; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.attachment = old.attachment; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.attach_epoch = old.attach_epoch; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.permit = old.permit; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.permit_seq = old.permit_seq; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.client_nonce = old.client_nonce; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.server_nonce = old.server_nonce; assert!(!old.permits_successor(&n));
        }
        #[test]
        fn successor_refuses_cross_target_identity_and_assignment() {
            let old = previous();
            let mut n = successor(); n.net = [99; 16]; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.subject = [99; 32]; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.identity += 1; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.core += 1; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.core_generation += 1; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.assignment = [99; 16]; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.assignment_epoch += 1; assert!(!old.permits_successor(&n));
            let mut n = successor(); n.address = [10, 0, 0, 2]; assert!(!old.permits_successor(&n));
        }
    }


}
