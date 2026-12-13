//! Serialized owner for a replayed formal revocation runtime and its deny index.
//!
//! All admission, control mutations, queue dequeue and irreversible transport or
//! TUN I/O MUST use this same owner. A caller must not retain cloned I/O handles
//! or the reconciliation runtime and use them outside these methods. The lock is
//! process-local; a distributed deployment requires an independently fenced
//! downstream and checkpoint. `CurrentPeerGrant`, policy, membership, peers,
//! clock and status must come from the real rollback-resistant control plane.
//! A checkpoint only supplies watermarks, not fresh non-revocation evidence.
//!
//! In particular this module is not a service, does not provision an empty log,
//! does not establish Core channels, and cannot make uncooperative I/O workers
//! safe. Startup must remain closed until every such worker is actually wired.

use std::{collections::{BTreeMap, BTreeSet}, io, path::Path, sync::{Arc, Mutex}, time::Instant};
use boreas_pki::{
    VerifiedNetworkContext,
    v4_address_store::{Checkpoint, Head},
    v4_reconcile::CurrentPeerGrant,
    v4_reconcile_checkpoint::ReconcileCheckpoint,
    v4_revocation_ack_check::CheckedAckSignatures,
    v4_revocation_event::VerifiedEvent,
    v4_revocation_log::{AckSigner, Fence, FenceState, Receive, RevocationLog},
    v4_revocation_runtime::Runtime,
    v4_revoke_fence::{FenceIndex, Impact, Principal},
    node_directory::{CorePeer, VerifiedMembership},
};
use boreas_proto::v4_revocation::Statement;
use openssl::sha::sha256;
use crate::{v4_reconcile_stream::{CurrentRevoker, ReconcileSession, SharedRuntime, SigningKeys},
    v4_admission::{AdmissionGuard, MonoTime}, v4_hello_exchange::VerifiedHelloExchange,
    v4_session_policy::LocalCoreTarget, ws::WsKeepaliveInterval};
use boreas_proto::v4::open::StreamOpen;

fn bad() -> io::Error { io::Error::other("revocation owner closed or authority uncertain") }

fn expired_peers(rounds: impl IntoIterator<Item = (u8, Instant)>, now: Instant) -> BTreeSet<u8> {
    rounds.into_iter().filter_map(|(peer, deadline)| (now >= deadline).then_some(peer)).collect()
}

// The caller's verifier supplies the missing current authorization-epoch and
// status checks. Independently verify the exact returned bytes under the local
// current operational grant so an otherwise-valid ACK by an old key cannot
// satisfy this transaction.
fn check_local_ack<F: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>>(
    raw: &[u8], digest: [u8; 32], now: u64, epoch: u64,
    grant: &boreas_pki::root_authorization::VerifiedIssuerAuthorization,
    membership: &VerifiedMembership, policy: &VerifiedNetworkContext,
    check: &mut F,
) -> io::Result<CheckedAckSignatures> {
    // Current grant/epoch are resolved from the rollback-resistant current
    // authority immediately before entering this closure. The callback Result
    // is the live-status decision: Err closes this ACK immediately. Do not
    // verify, fence, or persist an ACK after it. Ok is only a token for these
    // exact bytes; signatures, membership and epoch are checked again below.
    let externally_checked = match check(raw, digest) {
        Ok(checked) => checked,
        Err(_) => return Err(bad()),
    };
    if externally_checked.raw() != raw { return Err(bad()); }
    let core = match grant.issuer_record().authority {
        boreas_pki::Authority::CoreOperationalKey { core_id } => core_id,
        _ => return Err(bad()),
    };
    let member = membership.body().members.iter().find(|m| m.core == core).ok_or_else(bad)?;
    boreas_pki::v4_revocation_ack_check::check_ack_current(raw, digest, core,
        member.identity_generation, epoch, now, grant, membership, policy).map_err(|_| bad())
}

fn advance_clock(floor: &mut u64, mono_floor: &mut Option<Instant>, utc: u64, mono: Option<Instant>) -> io::Result<()> {
    if utc < *floor || mono.is_some_and(|now| mono_floor.is_some_and(|previous| now < previous)) {
        return Err(bad());
    }
    *floor = utc;
    if let Some(now) = mono { *mono_floor = Some(now); }
    Ok(())
}

fn verify_ledger_head(anchor: &mut dyn Checkpoint, expected: Head, actual: Head) -> io::Result<()> {
    if anchor.current().map_err(|_| bad())? != Some(expected) || actual != expected { return Err(bad()); }
    Ok(())
}

fn advance_ledger_head(anchor: &mut dyn Checkpoint, expected: &mut Head, actual: Head) -> io::Result<()> {
    // Check the old value even if this operation did not append anything.
    if anchor.current().map_err(|_| bad())? != Some(*expected) { return Err(bad()); }
    if actual != *expected {
        if actual.sequence <= expected.sequence { return Err(bad()); }
        anchor.compare_advance(Some(*expected), actual).map_err(|_| bad())?;
        *expected = actual;
    }
    verify_ledger_head(anchor, *expected, actual)
}

/// Synchronous teardown/quiescence for the actual affected session, address,
/// queued work and workers. It runs under the same owner lock *after* the deny
/// index is installed. `Residual` is allowed only if every remaining handle is
/// still fenced by this owner; uncertainty or fence loss returns an error.
pub trait Cleanup: Send {
    fn fence(&mut self, statement: &Statement, impact: &Impact, ledger_generation: u64)
        -> io::Result<FenceState>;
}

/// The exact index installed by replay/commit, never a caller-provided copy.
pub struct LiveFence<K> { index: FenceIndex, cleanup: K }
impl<K: Cleanup> Fence for LiveFence<K> {
    fn fence(&mut self, statement: &Statement, generation: u64) -> io::Result<FenceState> {
        let bytes = statement.encode().map_err(|_| bad())?;
        let impact = self.index.apply(sha256(&bytes), statement).map_err(|_| bad())?;
        self.cleanup.fence(statement, &impact, generation)
    }
}

struct State<C: Checkpoint, K: Cleanup> {
    runtime: SharedRuntime,
    checkpoint: ReconcileCheckpoint<C>,
    ledger_anchor: Box<dyn Checkpoint + Send>,
    ledger_head: Head,
    fence: LiveFence<K>,
    policy: VerifiedNetworkContext,
    membership: VerifiedMembership,
    local: u8,
    generation: u64,
    identity: [u8;32],
    poisoned: bool,
    // Independent of individual channels: single-Core operation has none.
    // ReconcileCheckpoint durably enforces the cross-restart UTC floor; this
    // field additionally covers operations that do not advance that image.
    clock_floor: u64,
    mono_floor: Option<Instant>,
    // A session cannot escape the gate or outlive this owner. Direction is part
    // of the key because both peers must pull independently.
    sessions: BTreeMap<(u8, bool), (ReconcileSession, Instant)>,
}

impl<C: Checkpoint, K: Cleanup> State<C, K> {
    fn observe_clock(&mut self, utc: u64, mono: Option<Instant>) -> io::Result<()> {
        if advance_clock(&mut self.clock_floor, &mut self.mono_floor, utc, mono).is_err() {
            self.poisoned = true;
            return Err(bad());
        }
        Ok(())
    }
    // Anchor reads and advances are performed while holding the owner gate.
    // The caller's Checkpoint must retain its exclusive writer fence.
    fn verify_ledger_anchor(&mut self) -> io::Result<()> {
        let head = self.runtime.lock().map_err(|_| bad())?.log().checkpoint_head();
        verify_ledger_head(self.ledger_anchor.as_mut(), self.ledger_head, head)
    }
    fn advance_ledger_anchor(&mut self) -> io::Result<()> {
        let head = self.runtime.lock().map_err(|_| bad())?.log().checkpoint_head();
        advance_ledger_head(self.ledger_anchor.as_mut(), &mut self.ledger_head, head)
    }
    fn ensure_live_rounds(&self, mono: Instant) -> io::Result<()> {
        for member in &self.membership.body().members {
            if member.core != self.local {
                for direction in [false, true] {
                    let (session, deadline) = self.sessions.get(&(member.core, direction)).ok_or_else(bad)?;
                    if mono >= *deadline || !session.completed() { return Err(bad()); }
                }
            }
        }
        Ok(())
    }
}

/// One lock spans the current authorization check AND the irreversible I/O.
/// Failure or poisoning never converts to a successful authorization.
pub struct RevocationOwner<C: Checkpoint, K: Cleanup> { state: Mutex<State<C,K>> }
impl<C: Checkpoint, K: Cleanup> RevocationOwner<C,K> {
    /// Opens only pre-provisioned state and replays every committed event into
    /// this exact fence before exposing the owner. Historical verification and
    /// ACK verification must use independently authenticated trust. The supplied
    /// checkpoint must already be opened and exclusively fenced.
    #[allow(clippy::too_many_arguments)]
    pub fn open<V, A, G: CurrentPeerGrant>(path: &Path, owner: u32, local: u8, generation: u64,
        identity: [u8;32], binding: &[u8], membership: VerifiedMembership,
        policy: VerifiedNetworkContext, now: u64, mut checkpoint: ReconcileCheckpoint<C>,
        mut ledger_anchor: Box<dyn Checkpoint + Send>,
        grants: &G, cleanup: K, verify: V, check_ack: A) -> io::Result<Self>
    where V: FnMut(&[u8], u64) -> io::Result<VerifiedEvent>,
          A: FnMut(&[u8], [u8;32]) -> io::Result<CheckedAckSignatures> {
        let current: Vec<_> = membership.body().members.iter()
            .map(|member| grants.current(member.core, now))
            .collect::<io::Result<_>>()?;
        let refs: Vec<_> = current.iter().collect();
        checkpoint.observe(&policy, &membership, &refs, now)?;
        checkpoint.verify_fence()?;
        let index = FenceIndex::new(policy.net_id()).map_err(|_| bad())?;
        let mut fence = LiveFence { index, cleanup };
        let runtime = Runtime::open(path, owner, local, generation, identity, binding,
            membership.clone(), policy, now, &mut fence, verify, check_ack)?;
        // Replay can take time and run cleanup hooks; fence ownership must
        // still be intact before this owner is published.
        checkpoint.verify_fence()?;
        // A missing/mismatched anchor is never provisioned or advanced here.
        // Any crash between ledger fsync and anchor CAS needs explicit recovery.
        let ledger_head = runtime.log().checkpoint_head();
        if ledger_anchor.current().map_err(|_| bad())? != Some(ledger_head) { return Err(bad()); }
        Ok(Self { state: Mutex::new(State { runtime: Arc::new(Mutex::new(runtime)),
            checkpoint, ledger_anchor, ledger_head, fence, policy, membership, local, generation, identity, poisoned: false,
            clock_floor: now, mono_floor: None, sessions: BTreeMap::new() }) })
    }

    // Runtime and fence never escape: retaining an Arc would allow mutations
    // and session drops outside the admission gate.
    fn with_control<T, G: CurrentPeerGrant>(&self, utc: u64, mono: Instant, local: &CorePeer<'_>,
        grants: &G, invalidate_sessions: bool,
        f: impl FnOnce(&SharedRuntime, &mut LiveFence<K>, &boreas_pki::root_authorization::VerifiedIssuerAuthorization,
            &VerifiedMembership, &VerifiedNetworkContext) -> io::Result<T>) -> io::Result<T> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned { return Err(bad()); }
        s.observe_clock(utc, Some(mono))?;
        let membership = s.membership.clone();
        let policy = s.policy;
        if crate::v4_reconcile_stream::check_peer(local, &membership, &policy, grants, utc, mono).is_err()
            || local.core_id() != s.local || local.identity().object_id() != s.identity
            || local.endpoints().body().identity_generation != s.generation {
            s.poisoned = true; return Err(bad());
        }
        let current = match membership.body().members.iter()
            .map(|member| grants.current(member.core, utc)).collect::<io::Result<Vec<_>>>() {
                Ok(current) => current,
                Err(_) => { s.poisoned = true; return Err(bad()); }
            };
        let refs: Vec<_> = current.iter().collect();
        let Some(local_index) = membership.body().members.iter().position(|member| member.core == s.local) else {
            s.poisoned = true; return Err(bad());
        };
        if s.checkpoint.observe(&policy, &membership, &refs, utc).is_err()
            || s.checkpoint.verify_fence().is_err() || s.verify_ledger_anchor().is_err() {
            s.poisoned = true; return Err(bad());
        }
        // A committed local mutation invalidates every signed snapshot. Drop
        // the channels while the outer gate is held, before starting new work;
        // old initiator Drop must never invalidate a replacement round.
        if invalidate_sessions { s.sessions.clear(); }
        let rt = Arc::clone(&s.runtime);
        let result = f(&rt, &mut s.fence, &current[local_index], &membership, &policy);
        if result.is_err() || s.advance_ledger_anchor().is_err() {
            s.poisoned = true;
            return Err(bad());
        }
        result
    }

    /// Verify, commit, fence and persist ACK as one serialized operation. The
    /// current revoker resolver is called under the gate for this namespace; it
    /// must obtain live rollback-resistant status, not trust the envelope. The
    /// independent signature and scope checks still run in `Runtime::apply`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply<G: CurrentPeerGrant, R: CurrentRevoker, A: AckSigner, F: FnMut(&[u8],[u8;32])->io::Result<CheckedAckSignatures>>(
        &self, raw: &[u8], namespace: boreas_proto::v4_reconcile::Namespace,
        grants: &G, revokers: &R, now: u64, mono: Instant, local: &CorePeer<'_>, signer: &mut A, check_ack: &mut F) -> io::Result<Vec<u8>> {
        self.with_control(now, mono, local, grants, true, |runtime, fence, local_grant, membership, policy| {
            let mut checked_ack = |raw: &[u8], digest: [u8; 32]| {
                let current = revokers.current_namespace(local.core_id(), now)?;
                check_local_ack(raw, digest, now, current.epoch, local_grant, membership, policy, check_ack)
            };
            let (keys, generation, epoch) = revokers.current(namespace, now)?;
            let verified = boreas_pki::v4_revocation_event::verify_current(raw, &keys, now, generation, epoch)
                .map_err(|_| bad())?;
            let actual = verified.candidate().namespace;
            if actual.net_id().0 != namespace.net || actual.issuer_core().0 != namespace.core
                || actual.issuer_key_id().0 != namespace.key || actual.issuer_generation() != namespace.generation
                || actual.issuer_authorization_epoch() != namespace.epoch { return Err(bad()); }
            runtime.lock().map_err(|_| bad())?.apply(raw, &keys, now, generation, epoch, fence, signer, &mut checked_ack)
        })
    }

    /// Poison the gate after external lifecycle/control uncertainty. This is
    /// irreversible; recovery requires reopening the owner from durable state.
    pub fn close(&self) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        s.poisoned = true;
        s.sessions.clear();
        Ok(())
    }

    /// Re-fence each durable commit whose ACK was lost, then persist a newly
    /// verified ACK. No readiness decision is implied by successful recovery.
    pub fn recover_pending<R: CurrentRevoker, A: AckSigner, F: FnMut(&[u8],[u8;32])->io::Result<CheckedAckSignatures>>(
        &self, now: u64, mono: Instant, local: &CorePeer<'_>, grants: &impl CurrentPeerGrant,
        revokers: &R, signer: &mut A, check_ack: &mut F) -> io::Result<usize> {
        self.with_control(now, mono, local, grants, true, |runtime, fence, local_grant, membership, policy| {
            let mut checked_ack = |raw: &[u8], digest: [u8; 32]| {
                let current = revokers.current_namespace(local.core_id(), now)?;
                check_local_ack(raw, digest, now, current.epoch, local_grant, membership, policy, check_ack)
            };
            let mut runtime = runtime.lock().map_err(|_| bad())?;
            let pending = runtime.pending_acks(now)?;
            for digest in &pending {
                if !matches!(runtime.retry_ack(*digest, now, fence, signer, &mut checked_ack)?, Receive::Ack(_)) {
                    return Err(bad());
                }
            }
            Ok(pending.len())
        })
    }

    /// Install a single authenticated directional Core session. The exchanged
    /// HELLO is consumed and cannot be replaced by a caller-supplied stream.
    /// Start a separate initiator and responder for each peer; neither can
    /// escape this owner and all polling is serialized with admission and I/O.
    #[allow(clippy::too_many_arguments)]
    pub fn add_reconciliation<G: CurrentPeerGrant>(&self, exchange: VerifiedHelloExchange,
        guard: AdmissionGuard, target: LocalCoreTarget, keepalive: WsKeepaliveInterval,
        refusal_code: u16, local: &CorePeer<'_>, peer: &CorePeer<'_>, grants: &G,
        utc: u64, mono: Instant, mono_base: MonoTime, open: Option<StreamOpen>) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned { return Err(bad()); }
        s.observe_clock(utc, Some(mono))?;
        let membership = s.membership.clone();
        let policy = s.policy;
        let current = match membership.body().members.iter()
            .map(|member| grants.current(member.core, utc)).collect::<io::Result<Vec<_>>>() {
                Ok(current) => current,
                Err(_) => { s.poisoned = true; return Err(bad()); }
            };
        let refs: Vec<_> = current.iter().collect();
        if s.checkpoint.observe(&policy, &membership, &refs, utc).is_err()
            || s.checkpoint.verify_fence().is_err() || s.verify_ledger_anchor().is_err() {
            s.poisoned = true; return Err(bad());
        }
        let key = (peer.core_id(), open.is_some());
        if s.sessions.contains_key(&key) { return Err(bad()); }
        let session = ReconcileSession::new(exchange, guard, target, keepalive, refusal_code,
            Arc::clone(&s.runtime), &s.membership, local, peer, grants, utc, mono, mono_base, open);
        match session {
            Ok(session) => {
                let deadline = session.deadline();
                s.sessions.insert(key, (session, deadline));
                Ok(())
            }
            Err(error) => { s.poisoned = true; Err(error) }
        }
    }

    /// Drive one session under the same gate. A completed local pull is not a
    /// readiness token. Continue polling after completion to detect disconnects.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_reconciliation<G: CurrentPeerGrant, R: CurrentRevoker, A: AckSigner,
        F: FnMut(&[u8],[u8;32])->io::Result<CheckedAckSignatures>>(&self,
        peer_id: u8, initiator: bool, local: &CorePeer<'_>, peer: &CorePeer<'_>, grants: &G,
        revokers: &R, keys: &SigningKeys<'_>, utc: u64, mono: Instant,
        signer: &mut A, check_ack: &mut F) -> io::Result<bool> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned { return Err(bad()); }
        s.observe_clock(utc, Some(mono))?;
        let membership = s.membership.clone();
        let policy = s.policy;
        let current = match membership.body().members.iter()
            .map(|member| grants.current(member.core, utc)).collect::<io::Result<Vec<_>>>() {
                Ok(current) => current,
                Err(_) => { s.poisoned = true; return Err(bad()); }
            };
        let refs: Vec<_> = current.iter().collect();
        if s.checkpoint.observe(&policy, &membership, &refs, utc).is_err()
            || s.checkpoint.verify_fence().is_err() || s.verify_ledger_anchor().is_err() {
            s.poisoned = true; return Err(bad());
        }
        let Some(local_index) = membership.body().members.iter().position(|member| member.core == s.local) else {
            s.poisoned = true; return Err(bad());
        };
        let local_ack_epoch = match revokers.current_namespace(s.local, utc) {
            Ok(namespace) => namespace.epoch,
            Err(_) => { s.poisoned = true; return Err(bad()); }
        };
        let key = (peer_id, initiator);
        if peer.core_id() != peer_id { return Err(bad()); }
        let (mut session, deadline) = s.sessions.remove(&key).ok_or_else(bad)?;
        let before = session.import_count();
        let mut checked_ack = |raw: &[u8], digest: [u8; 32]| {
            check_local_ack(raw, digest, utc, local_ack_epoch, &current[local_index], &membership, &policy, check_ack)
        };
        let result = session.poll(&membership, local, peer, grants, revokers, keys,
            utc, mono, &mut s.fence, signer, &mut checked_ack);
        let changed = session.import_count() != before;
        if result.is_err() || s.advance_ledger_anchor().is_err() {
            s.poisoned = true;
            // Drop under the gate; it invalidates this peer's live round.
            drop(session);
            return Err(bad());
        } else {
            // An import invalidates other peer snapshots. Retire their session
            // owners before allowing replacement sessions to be installed.
            if changed {
                // A peer may have received a snapshot before this import.
                // Keep the pull which supplied the event, but retire every
                // other peer and the same peer's stale responder direction.
                // Dropping another initiator for this peer would invalidate
                // the retained round, but duplicates are forbidden on insert.
                s.sessions.retain(|(id, direction), _| *id == peer_id && *direction == initiator);
            }
            s.sessions.insert(key, (session, deadline));
        }
        result
    }

    /// Retire expired authenticated channel pairs and invalidate their rounds.
    /// Invoke periodically, including when no admission or network input occurs.
    /// One expired direction retires both: neither signed snapshot is usable
    /// without its matching live channel. A replacement must perform fresh
    /// named handshakes and bilateral reconciliation; no READY value is cached.
    /// The return value is a scheduling hint, not authority to admit traffic.
    pub fn retire_expired_reconciliations(&self, utc: u64, mono: Instant) -> io::Result<Vec<u8>> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned { return Err(bad()); }
        s.observe_clock(utc, Some(mono))?;
        let expired = expired_peers(s.sessions.iter()
            .map(|(&(peer, _), (_, deadline))| (peer, *deadline)), mono);
        for &peer in &expired {
            for direction in [false, true] { s.sessions.remove(&(peer, direction)); }
            let runtime = Arc::clone(&s.runtime);
            let result = runtime.lock().map(|mut rt| rt.disconnected(peer));
            if result.is_err() { s.poisoned = true; return Err(bad()); }
        }
        Ok(expired.into_iter().collect())
    }

    /// Explicitly close a lost channel while holding the shared gate.
    pub fn disconnect_reconciliation(&self, peer: u8, initiator: bool) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        // A snapshot is meaningful only while both directional authenticated
        // channels remain owned and within their freshness windows. In
        // particular, losing the responder must not permit an old initiator
        // snapshot to become ready again.
        if !s.sessions.contains_key(&(peer, initiator)) { return Err(bad()); }
        for direction in [false, true] { s.sessions.remove(&(peer, direction)); }
        s.runtime.lock().map_err(|_| bad())?.disconnected(peer);
        Ok(())
    }

    /// Fresh, side-effect-free admission readiness query. The caller supplies
    /// current authenticated CorePeer proofs obtained from live status/trust
    /// stores; cached bools or summary tokens are not accepted. Caller must
    /// hold the runtime's outer lifecycle gate (this owner lock is the same
    /// gate used by apply/admission/I/O). Reconciliation streams must continue
    /// to be driven by the transport scheduler; this method does not promote a
    /// partial round or silently create one.
    pub fn synchronized<G: CurrentPeerGrant>(&self, utc: u64, mono: Instant,
        local: &CorePeer<'_>, peers: &[CorePeer<'_>], grants: &G) -> io::Result<bool> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned { return Err(bad()); }
        s.observe_clock(utc, Some(mono))?;
        let result = (|| {
            crate::v4_reconcile_stream::check_peer(local, &s.membership, &s.policy, grants, utc, mono)?;
            if local.core_id() != s.local || local.identity().object_id() != s.identity
                || local.endpoints().body().identity_generation != s.generation { return Err(bad()); }
            let current = s.membership.body().members.iter()
                .map(|m| grants.current(m.core, utc)).collect::<io::Result<Vec<_>>>()?;
            let refs: Vec<_> = current.iter().collect();
            let policy = s.policy;
            let membership = s.membership.clone();
            s.checkpoint.observe(&policy, &membership, &refs, utc)?;
            s.checkpoint.verify_fence()?;
            s.verify_ledger_anchor()?;
            s.ensure_live_rounds(mono)?;
            let mut seen = BTreeSet::new();
            for peer in peers {
                crate::v4_reconcile_stream::check_peer(peer, &s.membership, &s.policy, grants, utc, mono)?;
                if !seen.insert(peer.core_id()) { return Err(bad()); }
                for direction in [false, true] {
                    let membership = s.membership.clone();
                    let Some((session, _)) = s.sessions.get_mut(&(peer.core_id(), direction)) else {
                        return Err(bad());
                    };
                    session.recheck(&membership, local, peer, grants, utc, mono)?;
                }
            }
            if !s.runtime.lock().map_err(|_| bad())?.matches_context(&s.policy, &s.membership,
                s.local, s.generation, s.identity, utc)
                || !s.runtime.lock().map_err(|_| bad())?.current(utc, mono, peers, grants)? { return Err(bad()); }
            Ok(())
        })();
        if let Err(error) = result { s.poisoned = true; return Err(error); }
        Ok(true)
    }

    /// Execute `operation` only after checking readiness and the exact deny
    /// state under the shared lock. This proves no independent access, identity,
    /// ACL or ownership grant; callers must verify those in the same critical
    /// section. Prefer `with_authorized_view` for combined authorization.
    #[allow(clippy::too_many_arguments)]
    pub fn with_authorized<T, G: CurrentPeerGrant>(&self, utc: u64, mono: Instant,
        local: &CorePeer<'_>, peers: &[CorePeer<'_>], grants: &G, principal: &Principal, session: [u8;16],
        access_epoch: u64, references: &[[u8;32]], io: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        self.with_authorized_view(utc, mono, local, peers, grants, principal, session,
            access_epoch, references, |_, _| io())
    }

    /// Under the gate, provide the exact live index and replayed log to a
    /// data-plane closure. It must check independent access, ownership and ACL
    /// evidence and perform actual bounded I/O before returning. A cached
    /// decision or deferred publication is not protected by this API.
    #[allow(clippy::too_many_arguments)]
    pub fn with_authorized_view<T, G: CurrentPeerGrant>(&self, utc: u64, mono: Instant,
        local: &CorePeer<'_>, peers: &[CorePeer<'_>], grants: &G, principal: &Principal, session: [u8;16],
        access_epoch: u64, references: &[[u8;32]],
        io: impl FnOnce(&FenceIndex, &RevocationLog) -> io::Result<T>) -> io::Result<T> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned { return Err(bad()); }
        s.observe_clock(utc, Some(mono))?;
        let current = match s.membership.body().members.iter()
            .map(|m| grants.current(m.core, utc)).collect::<io::Result<Vec<_>>>() {
                Ok(current) => current,
                Err(_) => { s.poisoned = true; return Err(bad()); }
            };
        let refs: Vec<_> = current.iter().collect();
        let policy = s.policy;
        let membership = s.membership.clone();
        let result: io::Result<()> = (|| {
            s.checkpoint.observe(&policy, &membership, &refs, utc)?;
            s.checkpoint.verify_fence()?;
            s.verify_ledger_anchor()?;
            Ok(())
        })();
        if result.is_err() {
            s.poisoned = true;
            return Err(bad());
        }
        // Partial bilateral setup is a normal closed gate. Once both sides
        // claim completion, any stale or unauthenticated evidence requires a
        // fresh owner; do not let a later call resurrect an old snapshot.
        s.ensure_live_rounds(mono)?;
        let result: io::Result<()> = (|| {
            crate::v4_reconcile_stream::check_peer(local, &membership, &policy, grants, utc, mono)?;
            if local.core_id() != s.local || local.identity().object_id() != s.identity
                || local.endpoints().body().identity_generation != s.generation { return Err(bad()); }
            for peer in peers {
                for direction in [false, true] {
                    let key = (peer.core_id(), direction);
                    let Some((channel, _)) = s.sessions.get_mut(&key) else {
                        return Err(bad());
                    };
                    channel.recheck(&membership, local, peer, grants, utc, mono)?;
                }
            }
            let mut rt = s.runtime.lock().map_err(|_| bad())?;
            if !rt.matches_context(&policy, &membership, s.local, s.generation, s.identity, utc)
                || !rt.current(utc, mono, peers, grants)? { return Err(bad()); }
            Ok(())
        })();
        if result.is_err() { s.poisoned = true; return Err(bad()); }
        // A revoked subject is a normal denial, not a reason to poison service
        // for other principals. No operation occurs after this check fails.
        s.fence.index.check(principal, session, access_epoch, references).map_err(|_| bad())?;
        // Retain both the owner gate and the exact runtime lock until the
        // irreversible operation returns; neither reference can escape safely.
        let result = {
            let runtime_lock = s.runtime.lock();
            let fence_index = &s.fence.index;
            match runtime_lock {
                Ok(runtime) => io(fence_index, runtime.log()),
                Err(_) => Err(bad()),
            }
        };
        if result.is_err() { s.poisoned = true; }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_proto::v4_revocation::{Body, EventBody, Operation, Subject};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Anchor { head: Option<Head>, fail_after_advance: bool }
    impl Checkpoint for Anchor {
        fn current(&mut self) -> Result<Option<Head>, boreas_pki::v4_address::StoreError> { Ok(self.head) }
        fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), boreas_pki::v4_address::StoreError> {
            if self.head != old { return Err(boreas_pki::v4_address::StoreError); }
            self.head = Some(new);
            if self.fail_after_advance { return Err(boreas_pki::v4_address::StoreError); }
            Ok(())
        }
    }
    fn head(sequence: u64, byte: u8) -> Head { Head { sequence, digest: [byte; 32] } }
    #[test]
    fn expiry_selects_whole_peer_at_boundary_and_deduplicates_directions() {
        use std::time::Duration;
        let now = Instant::now();
        let later = now.checked_add(Duration::from_secs(1)).unwrap();
        let peers = expired_peers([(3, later), (2, now), (2, later), (1, now), (1, now)], now);
        assert_eq!(peers.into_iter().collect::<Vec<_>>(), vec![1, 2]);
        assert!(expired_peers([(3, later)], now).is_empty());
    }
    #[test]
    fn clock_floor_applies_even_without_peer_sessions() {
        use std::time::Duration;
        let base = Instant::now();
        let later = base.checked_add(Duration::from_secs(1)).unwrap();
        let mut utc = 100;
        let mut mono = None;
        assert!(advance_clock(&mut utc, &mut mono, 100, Some(base)).is_ok());
        assert!(advance_clock(&mut utc, &mut mono, 101, Some(later)).is_ok());
        assert!(advance_clock(&mut utc, &mut mono, 100, Some(later)).is_err());
        assert_eq!(utc, 101);
        assert!(advance_clock(&mut utc, &mut mono, 102, Some(base)).is_err());
        assert_eq!(utc, 101);
        assert!(advance_clock(&mut utc, &mut mono, 102, None).is_ok());
        assert_eq!(mono, Some(later));
    }
    #[test]
    fn ledger_anchor_never_accepts_absence_rollback_or_equivocation() {
        let h = head(10, 1);
        let mut a = Anchor { head: None, fail_after_advance: false };
        assert!(verify_ledger_head(&mut a, h, h).is_err());
        a.head = Some(h);
        assert!(verify_ledger_head(&mut a, h, h).is_ok());
        assert!(verify_ledger_head(&mut a, h, head(9, 2)).is_err());
        assert!(verify_ledger_head(&mut a, h, head(10, 2)).is_err());
        let mut expected = h;
        assert!(advance_ledger_head(&mut a, &mut expected, head(10, 2)).is_err());
        assert!(advance_ledger_head(&mut a, &mut expected, head(9, 2)).is_err());
        let next = head(20, 2);
        assert!(advance_ledger_head(&mut a, &mut expected, next).is_ok());
        assert_eq!(expected, next);
        assert!(verify_ledger_head(&mut a, h, h).is_err());
    }
    #[test]
    fn ambiguous_anchor_cas_never_publishes_success() {
        let initial = head(10, 1); let next = head(20, 2);
        let mut a = Anchor { head: Some(initial), fail_after_advance: true };
        let mut expected = initial;
        assert!(advance_ledger_head(&mut a, &mut expected, next).is_err());
        assert_eq!(expected, initial);
        assert!(verify_ledger_head(&mut a, initial, initial).is_err());
    }

    struct TestCleanup { calls: Arc<AtomicUsize>, fail: bool }
    impl Cleanup for TestCleanup {
        fn fence(&mut self, _: &Statement, _: &Impact, _: u64) -> io::Result<FenceState> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail { Err(bad()) } else { Ok(FenceState::Fenced) }
        }
    }
    fn event() -> Statement {
        Statement {
            net_id: [1; 16], issuer_core: 1, issuer_key_id: vec![2; 16],
            issuer_generation: 1, issuer_authorization_epoch: 1,
            subject: Subject::Device { device_id: 42, identity_generation: 2 },
            seq: 1, not_before: 1, expires: 10, previous_object_hash: None,
            body: Body::Event(EventBody { event_id: [7;16], operation: Operation::RevokeAccess,
                identity_generation: 2, revoked_access_epoch: Some(3),
                previous_authorization_hash: None, reason: 1, session_subject_hash: None }),
        }
    }
    #[test]
    fn fence_installs_deny_before_cleanup_and_uses_canonical_reference() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut live = LiveFence { index: FenceIndex::new([1;16]).unwrap(),
            cleanup: TestCleanup { calls: calls.clone(), fail: true } };
        let e = event(); let principal = Principal::Device { id: 42, generation: 2 };
        assert!(live.fence(&e, 1).is_err());
        assert!(live.index.check(&principal, [3;16], 3, &[]).is_err());
        assert!(live.index.check(&principal, [3;16], 4, &[]).is_err());
        let digest = sha256(&e.encode().unwrap());
        assert!(live.index.check(&principal, [3;16], 4, &[digest]).is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        live.cleanup.fail = false;
        assert!(live.fence(&e, 1).is_ok());
        assert_eq!(live.index.generation(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
    #[test]
    fn local_ack_rechecks_current_grant_even_when_external_checker_accepts_old_key() {
        use boreas_pki::{
            NetworkRootPin, v4_revocation_ack_check as ack,
            node_directory,
            root_authorization::{self, Purpose, RootAuthorizationCandidate, Scope},
            verify_network_policy,
        };
        use boreas_proto::{network_policy::NetworkPolicyCandidate,
            v4_revocation::{AckBody, Envelope, FenceState as WireFenceState},
            node_directory::{Envelope as DirectoryEnvelope, Member, Membership,
                MEMBERSHIP_TYPE, signature_input as directory_signature_input},
            objects::MldsaParameterSet};
        use openssl::{pkey::{KeyType, PKey}, sign::Signer};
        let net = [1;16];
        let pair = |seed| (PKey::generate_ed25519().unwrap(),
            PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed;32]).unwrap());
        let sign = |key: &PKey<openssl::pkey::Private>, bytes: &[u8]|
            Signer::new_without_digest(key).unwrap().sign_oneshot_to_vec(bytes).unwrap();
        let root = pair(41); let current = pair(42); let old = pair(43);
        let pin = NetworkRootPin::provisioned(net, root.0.public_key_to_der().unwrap(),
            MldsaParameterSet::Mldsa65, root.1.public_key_to_der().unwrap()).unwrap();
        let policy_body = NetworkPolicyCandidate { net_id: net,
            root_key_fingerprint: pin.fingerprint().unwrap(), overlay_base: [10,20,0,0],
            version: 1, seq: 1, issued_at: 1, expires: 100 };
        let tbs = policy_body.encode_tbs().unwrap();
        let input = NetworkPolicyCandidate::signature_input(&tbs).unwrap();
        let policy = verify_network_policy(&tbs, &sign(&root.0, &input), &sign(&root.1, &input),
            &pin, net, 1).unwrap().require_default_runtime().unwrap();
        let grant = |keys: &(PKey<openssl::pkey::Private>, PKey<openssl::pkey::Private>)| {
            let candidate = RootAuthorizationCandidate { net_id: net, issuer_key_id: vec![2;16],
                issuer_generation: 1, purpose: Purpose::CoreOperational,
                ed25519_public_key_der: keys.0.public_key_to_der().unwrap(),
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa_public_key_der: keys.1.public_key_to_der().unwrap(),
                scope: Scope::CoreOperational { core_id: 1 }, not_before: 1, expires: 100,
                chain_depth: 1, may_delegate: false };
            let raw = candidate.encode_candidate().unwrap();
            let mut input = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
            input.extend_from_slice(&raw);
            root_authorization::verify_raw(&raw, &sign(&root.0, &input), &sign(&root.1, &input),
                &pin, net, 1).unwrap()
        };
        let current_grant = grant(&current); let old_grant = grant(&old);
        let body = Membership { net, root: policy.root_key_fingerprint(),
            policy: policy.policy_digest(), seq: 1, issued: 1, expires: 100,
            members: vec![Member { core: 1, identity_generation: 1, identity_hash: [8;32] }] };
        let tbs = body.encode().unwrap();
        let input = directory_signature_input(MEMBERSHIP_TYPE, &tbs).unwrap();
        let membership = node_directory::verify_membership(&DirectoryEnvelope {
            kind: MEMBERSHIP_TYPE, tbs, ed: sign(&root.0, &input), pq: sign(&root.1, &input),
        }.encode().unwrap(), &pin, &policy, 1).unwrap();
        let statement = Statement { net_id: net, issuer_core: 1, issuer_key_id: vec![2;16],
            issuer_generation: 1, issuer_authorization_epoch: 1,
            subject: Subject::Core { core_id: 1, core_generation: 1 }, seq: 1,
            not_before: 1, expires: 100, previous_object_hash: None,
            body: Body::Ack(AckBody { event_digest: [9;32], receiver_core: 1,
                receiver_generation: 1, ledger_epoch: 1, fence_state: WireFenceState::Fenced,
                executed_at: 1, residual_digest: [0;32], ack_id: [7;16] }) };
        let tbs = statement.encode().unwrap();
        let input = boreas_proto::v4_revocation::signature_input(&tbs).unwrap();
        let raw = Envelope { tbs, ed25519: sign(&old.0, &input), mldsa65: sign(&old.1, &input) }
            .encode().unwrap();
        let mut old_checker = |raw: &[u8], digest| ack::check_ack_signatures(raw, digest, 1, 1,
            &old_grant, &membership, &policy).map_err(|_| bad());
        assert!(check_local_ack(&raw, [9;32], 1, 1, &current_grant, &membership, &policy,
            &mut old_checker).is_err());
        let mut current_checker = |raw: &[u8], digest| ack::check_ack_signatures(raw, digest, 1, 1,
            &current_grant, &membership, &policy).map_err(|_| bad());
        assert!(check_local_ack(&raw, [9;32], 1, 1, &current_grant, &membership, &policy,
            &mut current_checker).is_err());
        let signed_current = Envelope { tbs: statement.encode().unwrap(),
            ed25519: sign(&current.0, &input), mldsa65: sign(&current.1, &input) }.encode().unwrap();
        assert!(check_local_ack(&signed_current, [9;32], 1, 1, &current_grant, &membership, &policy,
            &mut current_checker).is_ok());
        assert!(check_local_ack(&signed_current, [9;32], 1, 2, &current_grant, &membership, &policy,
            &mut current_checker).is_err());

        // Even a locally valid, current-key ACK cannot bypass independent live
        // status authorization. Prove the callback is invoked and rejection is
        // propagated rather than silently treated as a no-op.
        let calls = std::cell::Cell::new(0);
        let mut revoked_status = |_: &[u8], _: [u8;32]| {
            calls.set(calls.get() + 1);
            Err(bad())
        };
        assert!(check_local_ack(&signed_current, [9;32], 1, 1, &current_grant, &membership, &policy,
            &mut revoked_status).is_err());
        assert_eq!(calls.get(), 1);
    }
    #[test]
    fn wrong_network_rejected_before_cleanup() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut live = LiveFence { index: FenceIndex::new([9;16]).unwrap(),
            cleanup: TestCleanup { calls: calls.clone(), fail: false } };
        assert!(live.fence(&event(), 1).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(live.index.generation(), 0);
    }
}
