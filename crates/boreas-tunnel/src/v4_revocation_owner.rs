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

use crate::{
    v4_admission::{AdmissionGuard, MonoTime},
    v4_hello_exchange::VerifiedHelloExchange,
    v4_reconcile_stream::{
        CurrentRevoker, ReconcileSession, RuntimeAckGate, SharedRuntime, SigningKeys,
    },
    v4_session_policy::LocalCoreTarget,
    ws::WsKeepaliveInterval,
};
use boreas_pki::{
    VerifiedNetworkContext,
    node_directory::{CorePeer, VerifiedMembership},
    v4_address_store::{Checkpoint, Head},
    v4_reconcile::CurrentPeerGrant,
    v4_reconcile_checkpoint::ReconcileCheckpoint,
    v4_revocation_ack_check::CheckedAckSignatures,
    v4_revocation_event::VerifiedEvent,
    v4_revocation_log::{AckChecker, AckSigner, Fence, FenceState, RevocationLog},
    v4_revocation_runtime::Runtime,
    v4_revoke_fence::{FenceIndex, Impact, Principal},
};
use boreas_proto::v4::open::StreamOpen;
use boreas_proto::v4_revocation::Statement;
use openssl::sha::sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};

fn bad() -> io::Error {
    io::Error::other("revocation owner closed or authority uncertain")
}

fn expired_peers(rounds: impl IntoIterator<Item = (u8, Instant)>, now: Instant) -> BTreeSet<u8> {
    rounds
        .into_iter()
        .filter_map(|(peer, deadline)| (now >= deadline).then_some(peer))
        .collect()
}

/// Peer ids with at least one direction that must be retired at `mono`.
/// The stored `Instant` deadline is the monotonic session deadline
/// (MAX_ROUND); each installed session also judges its own ACK deadlines
/// (pending/serving) through `ReconcileSession::expired`. Taking the union
/// of the two signals means retiring an ACK-expired pair at its 5s
/// timeout — not at 30s — and retiring a session whose stored deadline has
/// passed even before its session predicate is consulted. A pair is the
/// unit: one expired direction selects the whole peer pair.
fn expired_peers_via_session(
    sessions: &BTreeMap<(u8, bool), (ReconcileSession, Instant)>,
    mono: Instant,
) -> BTreeSet<u8> {
    let mut expired = expired_peers(
        sessions
            .iter()
            .map(|(&(peer, _), (_, deadline))| (peer, *deadline)),
        mono,
    );
    for (&(peer, _), (session, _)) in sessions {
        if session.expired(mono) {
            expired.insert(peer);
        }
    }
    expired
}

/// Pure, non-destructive round-completeness classification shared by
/// `reconciliation_ready` and its tests. Takes only plain `(completed,
/// expired)` views, so tests need no fake `Verified*` tokens and no
/// `ReconcileSession` construction. Mirrors the member/direction/deadline
/// conditions of `State::ensure_live_rounds` but splits the outcome: a
/// missing direction, an incomplete round, or an installed-but-expired
/// session are all normal pending (`Ok(false)`). Expiry is peer-pair
/// turnover, not an authentication failure — the caller retires an expired
/// pair and reports pending, never poisons. Whether a session counts as
/// expired comes from `ReconcileSession::expired`, which covers the session
/// deadline (MAX_ROUND) and both ACK deadlines (ACK_TIMEOUT).
/// Does not touch the runtime or grants.
fn round_readiness(
    local: u8,
    members: &[u8],
    rounds: &BTreeMap<(u8, bool), (bool, bool)>,
) -> io::Result<bool> {
    for &core in members {
        if core == local {
            continue;
        }
        for direction in [false, true] {
            match rounds.get(&(core, direction)) {
                None => return Ok(false),
                Some(&(completed, expired)) => {
                    if expired {
                        return Ok(false);
                    }
                    if !completed {
                        return Ok(false);
                    }
                }
            }
        }
    }
    Ok(true)
}

/// Pure, peer-pair survival decision for `poll_reconciliation` after an import.
///
/// Pure, non-destructive and testable like `round_readiness`: it takes only
/// plain per-direction survival booleans, so tests need no fake
/// `ReconcileSession` construction. The live `survives_import` verdicts are
/// computed per session under the owner gate; this function is only the
/// *pairing* rule every verdict set must pass through.
///
/// One stale direction retires the whole peer pair, never just that
/// direction: a pair is the unit the scheduler (re)installs and the unit
/// `synchronized` proves (`ensure_live_rounds` requires both directions).
/// Keeping one direction of a broken pair would let a stale signed
/// snapshot meet a fresh round and — with `Coordinator` holding every
/// round untouched on import — read as round evidence it is not. The
/// importing peer's pair is the single exemption and is decided by the
/// caller (it must stay installed so the durable ACK output can still be
/// delivered); this function reports its pair as surviving only if both
/// of its directions survive, and the caller never passes the importing
/// pair into the retire set anyway.
///
/// `direction_survives` receives `(peer, initiator)` for every installed
/// direction of every non-importing peer; iteration order is sorted by
/// peer because `BTreeMap` keys are. Returns the de-duplicated, ascending
/// list of peers with at least one non-surviving direction — exactly the
/// peer ids the caller removes (both directions) and reports on
/// [`PollOutcome::retired_peers`]. Peers whose both directions survive
/// are kept whole; no direction is retired selectively.
///
/// This is the plain pairing rule without the F2 ACK exemption: every peer
/// with a non-surviving direction retires.
#[allow(dead_code)]
fn retired_peers_for_import(direction_survives: impl IntoIterator<Item = (u8, bool)>) -> Vec<u8> {
    retired_peers_for_import_ack_preserving(direction_survives, Vec::<u8>::new())
}

/// F2 ACK-preserving variant of [`retired_peers_for_import`].
///
/// `ack_pending` lists, per peer, any non-importing peer that has at least
/// one direction with an undelivered durable ACK exchange (see
/// `ReconcileSession::has_pending_ack_delivery` — queued ACK/ACKED output,
/// `AckExchange::{pending, serving, next_record}` awaiting drain or
/// confirmation; terminal `confirmed`/`accepted` alone is *not* pending).
/// Such a peer is exempted from this import's retire set as a whole pair
/// (both directions), even if one of its directions fails
/// `survives_import` (e.g. a responder with `pulls > 0`): there is no
/// scheduler retry path (re)delivery of a committed-but-unsent ACK, so
/// dropping the session would make the durable event permanently
/// undeliverable. The exemption is decision-only — it does not change
/// `survives_import` semantics, ACK timeouts, fence, or current-auth
/// checks; boundedness comes from each session's immutable MAX_ROUND deadline
/// and the earlier of any ACK pending/serving deadline. ACK expiry is a
/// normal pair-turnover signal: retirement removes the whole peer pair before
/// another poll can turn it into an owner-wide poison.
///
/// Pure and testable like `round_readiness`: plain `(peer, survives)`
/// verdicts plus a plain pending-peer set, no `ReconcileSession`
/// construction. Inputs are de-duplicated and the output is ascending.
fn retired_peers_for_import_ack_preserving(
    direction_survives: impl IntoIterator<Item = (u8, bool)>,
    ack_pending: impl IntoIterator<Item = u8>,
) -> Vec<u8> {
    let ack_pending: BTreeSet<u8> = ack_pending.into_iter().collect();
    let mut retired: Vec<u8> = Vec::new();
    for (peer, survives) in direction_survives {
        if !survives && !ack_pending.contains(&peer) && !retired.contains(&peer) {
            retired.push(peer);
        }
    }
    retired.sort_unstable();
    retired
}

/// Peer-level retire decision over per-direction survival verdicts.
///
/// The owner calls this with the verdicts of *both* directions of every
/// non-importing peer (`survives_import` per direction). A peer retires
/// as a whole pair when **either** direction fails; peers whose both
/// directions survive are never retired. This is the direction-aware
/// wrapper the caller actually needs: the pairing rule lives here once,
/// so no call site can accidentally retire every peer that has *any*
/// direction listed (e.g. by pushing on every seen peer).
fn retired_peers_for_import_directional(
    direction_survives: impl IntoIterator<Item = (u8, bool)>,
    ack_pending: impl IntoIterator<Item = u8>,
) -> Vec<u8> {
    retired_peers_for_import_ack_preserving(direction_survives, ack_pending)
}

// The caller's verifier supplies the missing current authorization-epoch and
// status checks. Independently verify the exact returned bytes under the local
// current operational grant so an otherwise-valid ACK by an old key cannot
// satisfy this transaction.
#[allow(clippy::too_many_arguments)]
fn check_local_ack<F: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>>(
    raw: &[u8],
    digest: [u8; 32],
    now: u64,
    epoch: u64,
    grant: &boreas_pki::root_authorization::VerifiedIssuerAuthorization,
    membership: &VerifiedMembership,
    policy: &VerifiedNetworkContext,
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
    if externally_checked.raw() != raw {
        return Err(bad());
    }
    let core = match grant.issuer_record().authority {
        boreas_pki::Authority::CoreOperationalKey { core_id } => core_id,
        _ => return Err(bad()),
    };
    let member = membership
        .body()
        .members
        .iter()
        .find(|m| m.core == core)
        .ok_or_else(bad)?;
    boreas_pki::v4_revocation_ack_check::check_ack_current(
        raw,
        digest,
        core,
        member.identity_generation,
        epoch,
        now,
        grant,
        membership,
        policy,
    )
    .map_err(|_| bad())
}

fn advance_clock(
    floor: &mut u64,
    mono_floor: &mut Option<Instant>,
    utc: u64,
    mono: Option<Instant>,
) -> io::Result<()> {
    // Concurrent callers sample their own clocks before taking the
    // owner lock, so a caller whose sample predates a peer's later
    // sample must not fail (and poison the shared owner) for that
    // ordering alone. Clamp both floors to their maxima: effective
    // time never moves backward, and every authorization check that
    // consumes these floors stays fail-closed.
    if utc > *floor {
        *floor = utc;
    }
    if let Some(now) = mono {
        let stale = mono_floor.is_some_and(|previous| now < previous);
        if !stale {
            *mono_floor = Some(now);
        }
    }
    Ok(())
}

fn verify_ledger_head(anchor: &mut dyn Checkpoint, expected: Head, actual: Head) -> io::Result<()> {
    if anchor.current().map_err(|_| bad())? != Some(expected) || actual != expected {
        return Err(bad());
    }
    Ok(())
}

fn advance_ledger_head(
    anchor: &mut dyn Checkpoint,
    expected: &mut Head,
    actual: Head,
) -> io::Result<()> {
    // Check the old value even if this operation did not append anything.
    if anchor.current().map_err(|_| bad())? != Some(*expected) {
        return Err(bad());
    }
    if actual != *expected {
        if actual.sequence <= expected.sequence {
            return Err(bad());
        }
        anchor
            .compare_advance(Some(*expected), actual)
            .map_err(|_| bad())?;
        *expected = actual;
    }
    verify_ledger_head(anchor, *expected, actual)
}

/// Synchronous teardown/quiescence for the actual affected session, address,
/// queued work and workers. It runs under the same owner lock *after* the deny
/// index is installed. `Residual` is allowed only if every remaining handle is
/// still fenced by this owner; uncertainty or fence loss returns an error.
pub trait Cleanup: Send {
    fn fence(
        &mut self,
        statement: &Statement,
        impact: &Impact,
        ledger_generation: u64,
    ) -> io::Result<FenceState>;
}

/// The exact index installed by replay/commit, never a caller-provided copy.
pub struct LiveFence<K> {
    index: FenceIndex,
    cleanup: K,
}
impl<K: Cleanup> Fence for LiveFence<K> {
    fn fence(&mut self, statement: &Statement, generation: u64) -> io::Result<FenceState> {
        let bytes = statement.encode().map_err(|_| bad())?;
        let impact = self
            .index
            .apply(sha256(&bytes), statement)
            .map_err(|_| bad())?;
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
    identity: [u8; 32],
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
        let head = self
            .runtime
            .lock()
            .map_err(|_| bad())?
            .log()
            .checkpoint_head();
        verify_ledger_head(self.ledger_anchor.as_mut(), self.ledger_head, head)
    }
    fn advance_ledger_anchor(&mut self) -> io::Result<()> {
        let head = self
            .runtime
            .lock()
            .map_err(|_| bad())?
            .log()
            .checkpoint_head();
        advance_ledger_head(self.ledger_anchor.as_mut(), &mut self.ledger_head, head)
    }
    fn ensure_live_rounds(&self, mono: Instant) -> io::Result<()> {
        for member in &self.membership.body().members {
            if member.core != self.local {
                for direction in [false, true] {
                    let (session, deadline) = self
                        .sessions
                        .get(&(member.core, direction))
                        .ok_or_else(bad)?;
                    if mono >= *deadline || !session.completed() {
                        return Err(bad());
                    }
                }
            }
        }
        Ok(())
    }
}

/// One lock spans the current authorization check AND the irreversible I/O.
/// Failure or poisoning never converts to a successful authorization.
/// One polled direction for a whole-pair scheduler. `progressed` is the
/// inner poll's return value (queue/phase movement, never an import signal);
/// `imported` is the only signal the scheduler may act on.
/// `ReconcileSession::poll` returns `Ok(true)` from exactly one path (a
/// completed round whose drain reports no pending output) and `Ok(false)`
/// everywhere else — notably the EVENT-import path falls through to
/// `Ok(false)`, so the raw bool must never be read as "an import happened".
/// `imported` is computed from the `import_count` delta while the gate is
/// held, so it is exact.
///
/// `retired_peers` is the exact peer-level invalidation set of this poll's
/// import, computed *before* the sessions are dropped: every peer other
/// than the importing pair(?) whose either direction fails
/// `ReconcileSession::survives_import` for the imported
/// `(namespace, new_high)`. The owner has already removed both directions
/// of each of these peers under the gate; the scheduler must reset exactly
/// the matching slots and must not touch any other slot. It is empty when
/// nothing imported or when every other pair survives. It is always empty
/// on `imported == false` (no import, no retirement). The importing peer
/// itself never appears here: its pair stays installed so the durable ACK
/// output produced by this poll can still be delivered.
///
/// The single exception is a peer-pair turnover reported exactly as
/// `progressed == false, imported == false, retired_peers == [peer]`:
/// the session was already expired before poll and both its directions
/// were removed and disconnected under the owner gate. The scheduler
/// resets exactly that peer's slots; no other peer is affected.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PollOutcome {
    /// Inner poll progress (`ReconcileSession::poll`'s return value).
    pub progressed: bool,
    /// Whether this poll imported at least one revocation event.
    pub imported: bool,
    /// Peers whose pair was retired by this poll (ascending,
    /// de-duplicated). Both directions of each listed peer were already
    /// removed under the owner gate; the scheduler resets exactly these
    /// peers' slots. After an import the importing peer never appears
    /// here; on an expired-pair turnover it is the sole entry.
    pub retired_peers: Vec<u8>,
}

pub struct RevocationOwner<C: Checkpoint, K: Cleanup> {
    state: Mutex<State<C, K>>,
}

/// Owner-serialized durable-ACK gate handed to a `ReconcileSession`
/// while [`RevocationOwner::poll_reconciliation`] holds the owner gate.
///
/// Construction constraint: this adapter is built *only* inside
/// `poll_reconciliation`, after the owner has observed the clock,
/// checkpoint and ledger anchor, and it borrows a clone of the owner's
/// `SharedRuntime` `Arc` (never the owner struct itself). A session
/// therefore cannot escape the gate: the only handle it receives is
/// this borrowed-`Arc` adapter, which is discarded when the poll call
/// returns. Each `RuntimeAckGate` method acquires the runtime mutex
/// *inside* the call — always under the owner gate already held by the
/// caller — and revalidates that `(peer, digest)` is exactly the
/// session's stored peer and digest for the operation (`peer` must be
/// the stored peer; the runtime re-runs `note_ack_*`'s own checks,
/// including the injected `ForeignAckChecker` for `persist_peer_ack`,
/// inside the same locked persist). No nested acquisition of the owner
/// outer mutex is ever attempted: re-entry would deadlock, and the
/// adapter has no owner handle to re-enter with.
///
/// The owner's checkpoint / anchor / clock-floor gates are *not*
/// re-run inline per operation — they are executed once by
/// `poll_reconciliation` under the same owner-lock acquisition, and
/// `advance_ledger_anchor` runs after the poll returns, *before* the
/// session is re-installed, so no durable ACK write can escape the
/// anchor advance. The adapter therefore adds no new serialization
/// path: the lock order stays "owner lock → runtime lock" and the
/// session never locks the runtime for these durable operations.
pub struct InlineAckGate {
    /// Clone of the owner's runtime `Arc`, borrowed only for the poll.
    runtime: SharedRuntime,
    /// The stored peer this gate is scoped to (the polled session).
    peer: u8,
}
impl InlineAckGate {
    /// Build from the owner's already-gated runtime clone and the
    /// session's stored peer, inside `poll_reconciliation` only.
    pub fn new(runtime: SharedRuntime, peer: u8) -> Self {
        Self { runtime, peer }
    }
    /// Ownership revalidation: every method names the stored peer;
    /// any other peer refused before any durable write.
    fn check_peer(&self, peer: u8) -> io::Result<()> {
        if peer != self.peer {
            return Err(bad());
        }
        Ok(())
    }
}
impl RuntimeAckGate for InlineAckGate {
    fn register_delivery<F: AckChecker>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        utc: u64,
        check_ack: &mut F,
    ) -> io::Result<()> {
        self.check_peer(peer)?;
        self.runtime
            .lock()
            .map_err(|_| bad())?
            .note_ack_delivery(peer, digest, utc, check_ack)
    }
    fn persist_peer_ack<F: AckChecker>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        ack_raw: &[u8],
        utc: u64,
        check_ack: &mut F,
    ) -> io::Result<()> {
        self.check_peer(peer)?;
        self.runtime
            .lock()
            .map_err(|_| bad())?
            .note_ack_accepted(peer, digest, ack_raw, utc, check_ack)
    }
    fn confirm_acked(&mut self, peer: u8, digest: [u8; 32], utc: u64) -> io::Result<()> {
        self.check_peer(peer)?;
        self.runtime
            .lock()
            .map_err(|_| bad())?
            .note_ack_received(peer, digest, utc)
    }
    fn acked_received(&mut self, peer: u8, digest: &[u8; 32], utc: u64) -> io::Result<bool> {
        self.check_peer(peer)?;
        self.runtime
            .lock()
            .map_err(|_| bad())?
            .acked_received(peer, digest, utc)
    }
}
impl<C: Checkpoint, K: Cleanup> RevocationOwner<C, K> {
    /// Opens only pre-provisioned state and replays every committed event into
    /// this exact fence before exposing the owner. Historical verification and
    /// ACK verification must use independently authenticated trust. The supplied
    /// checkpoint must already be opened and exclusively fenced.
    #[allow(clippy::too_many_arguments)]
    pub fn open<V, A: AckChecker, G: CurrentPeerGrant>(
        path: &Path,
        owner: u32,
        local: u8,
        generation: u64,
        identity: [u8; 32],
        binding: &[u8],
        membership: VerifiedMembership,
        policy: VerifiedNetworkContext,
        now: u64,
        mut checkpoint: ReconcileCheckpoint<C>,
        mut ledger_anchor: Box<dyn Checkpoint + Send>,
        grants: &G,
        cleanup: K,
        verify: V,
        check_ack: A,
    ) -> io::Result<Self>
    where
        V: FnMut(&[u8], u64) -> io::Result<VerifiedEvent>,
    {
        let current: Vec<_> = membership
            .body()
            .members
            .iter()
            .map(|member| grants.current(member.core, now))
            .collect::<io::Result<_>>()?;
        let refs: Vec<_> = current.iter().collect();
        checkpoint.observe(&policy, &membership, &refs, now)?;
        checkpoint.verify_fence()?;
        let index = FenceIndex::new(policy.net_id()).map_err(|_| bad())?;
        let mut fence = LiveFence { index, cleanup };
        let runtime = Runtime::open(
            path,
            owner,
            local,
            generation,
            identity,
            binding,
            membership.clone(),
            policy,
            now,
            &mut fence,
            verify,
            check_ack,
        )?;
        // Replay can take time and run cleanup hooks; fence ownership must
        // still be intact before this owner is published.
        checkpoint.verify_fence()?;
        // A missing/mismatched anchor is never provisioned or advanced here.
        // Any crash between ledger fsync and anchor CAS needs explicit recovery.
        let ledger_head = runtime.log().checkpoint_head();
        if ledger_anchor.current().map_err(|_| bad())? != Some(ledger_head) {
            return Err(bad());
        }
        Ok(Self {
            state: Mutex::new(State {
                runtime: Arc::new(Mutex::new(runtime)),
                checkpoint,
                ledger_anchor,
                ledger_head,
                fence,
                policy,
                membership,
                local,
                generation,
                identity,
                poisoned: false,
                clock_floor: now,
                mono_floor: None,
                sessions: BTreeMap::new(),
            }),
        })
    }

    // Runtime and fence never escape: retaining an Arc would allow mutations
    // and session drops outside the admission gate.
    fn with_control<T, G: CurrentPeerGrant>(
        &self,
        utc: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        grants: &G,
        invalidate_sessions: bool,
        f: impl FnOnce(
            &SharedRuntime,
            &mut LiveFence<K>,
            &boreas_pki::root_authorization::VerifiedIssuerAuthorization,
            &VerifiedMembership,
            &VerifiedNetworkContext,
        ) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(utc, Some(mono))?;
        let membership = s.membership.clone();
        let policy = s.policy;
        if crate::v4_reconcile_stream::check_peer(local, &membership, &policy, grants, utc, mono)
            .is_err()
            || local.core_id() != s.local
            || local.identity().object_id() != s.identity
            || local.endpoints().body().identity_generation != s.generation
        {
            s.poisoned = true;
            return Err(bad());
        }
        let current = match membership
            .body()
            .members
            .iter()
            .map(|member| grants.current(member.core, utc))
            .collect::<io::Result<Vec<_>>>()
        {
            Ok(current) => current,
            Err(_) => {
                s.poisoned = true;
                return Err(bad());
            }
        };
        let refs: Vec<_> = current.iter().collect();
        let Some(local_index) = membership
            .body()
            .members
            .iter()
            .position(|member| member.core == s.local)
        else {
            s.poisoned = true;
            return Err(bad());
        };
        if s.checkpoint
            .observe(&policy, &membership, &refs, utc)
            .is_err()
            || s.checkpoint.verify_fence().is_err()
            || s.verify_ledger_anchor().is_err()
        {
            s.poisoned = true;
            return Err(bad());
        }
        // A committed local mutation invalidates every signed snapshot. Drop
        // the channels while the outer gate is held, before starting new work;
        // old initiator Drop must never invalidate a replacement round.
        if invalidate_sessions {
            s.sessions.clear();
        }
        let rt = Arc::clone(&s.runtime);
        let result = f(
            &rt,
            &mut s.fence,
            &current[local_index],
            &membership,
            &policy,
        );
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
    pub fn apply<
        G: CurrentPeerGrant,
        R: CurrentRevoker,
        A: AckSigner,
        F: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
    >(
        &self,
        raw: &[u8],
        namespace: boreas_proto::v4_reconcile::Namespace,
        grants: &G,
        revokers: &R,
        now: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        signer: &mut A,
        check_ack: &mut F,
    ) -> io::Result<Vec<u8>> {
        self.with_control(
            now,
            mono,
            local,
            grants,
            true,
            |runtime, fence, local_grant, membership, policy| {
                let mut checked_ack = |raw: &[u8], digest: [u8; 32]| {
                    let current = revokers.current_namespace(local.core_id(), now)?;
                    check_local_ack(
                        raw,
                        digest,
                        now,
                        current.epoch,
                        local_grant,
                        membership,
                        policy,
                        check_ack,
                    )
                };
                let (keys, generation, epoch) = revokers.current(namespace, now)?;
                let verified = boreas_pki::v4_revocation_event::verify_current(
                    raw, &keys, now, generation, epoch,
                )
                .map_err(|_| bad())?;
                let actual = verified.candidate().namespace;
                if actual.net_id().0 != namespace.net
                    || actual.issuer_core().0 != namespace.core
                    || actual.issuer_key_id().0 != namespace.key
                    || actual.issuer_generation() != namespace.generation
                    || actual.issuer_authorization_epoch() != namespace.epoch
                {
                    return Err(bad());
                }
                runtime.lock().map_err(|_| bad())?.apply(
                    raw,
                    &keys,
                    now,
                    generation,
                    epoch,
                    fence,
                    signer,
                    &mut checked_ack,
                )
            },
        )
    }

    /// Poison the gate after external lifecycle/control uncertainty. This is
    /// irreversible; recovery requires reopening the owner from durable state.
    pub fn close(&self) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        s.poisoned = true;
        s.sessions.clear();
        Ok(())
    }

    /// Persist the outgoing ACK delivery obligation for the exact
    /// `(peer, digest)` under this owner gate. The caller is the live
    /// stream; `peer` is the destination transport peer (the installed
    /// session's stored peer), never the event issuer. This only
    /// registers the durable tag-6 obligation via `Runtime` — it never
    /// emits bytes and never manufactures `ACKED`: an `ACKED` is only
    /// recorded by the stream after the peer that actually accepted the
    /// ACK echoes it (tag 5), through `note_ack_received` below.
    ///
    /// `peer` must be the session's stored peer (verified below against
    /// the installed session map under the same owner lock) and `digest`
    /// must be the local ACK digest the stream is about to emit. Any
    /// authorization, membership, session or runtime failure poisons
    /// the owner (fail closed).
    #[allow(clippy::too_many_arguments)]
    pub fn note_ack_delivery<A: AckChecker>(
        &self,
        peer_id: u8,
        digest: [u8; 32],
        now: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        check_ack: &mut A,
    ) -> io::Result<()> {
        self.with_peer_gate(peer_id, now, mono, local, peer, grants, true, |runtime| {
            runtime.note_ack_delivery(peer_id, digest, now, check_ack)
        })
    }

    /// Durably record that the exact session peer echoed `ACKED` for our
    /// stored local ACK of `digest`. Safe only for the original issuer
    /// peer where an `ACKED` protocol recipient existed: the caller must
    /// pass the installed session's stored peer and the digest of the ACK
    /// that session delivered, verified against its session binding
    /// before this call (the stream owns that binding). A tag-5 without a
    /// prior tag-6 for the exact `(peer, digest)` is rejected by the log;
    /// this method never forges `ACKED` from a tag-6 obligation alone.
    #[allow(clippy::too_many_arguments)]
    pub fn note_ack_received(
        &self,
        peer_id: u8,
        digest: [u8; 32],
        now: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
    ) -> io::Result<()> {
        self.with_peer_gate(peer_id, now, mono, local, peer, grants, true, |runtime| {
            runtime.note_ack_received(peer_id, digest, now)
        })
    }

    /// Bounded per-peer drain view for the scheduler: the unconfirmed
    /// `(digest, stored local ACK bytes)` obligations for exactly
    /// `peer_id` (at most `limit`, `1..=8` in the log). This is the
    /// anti-permanent-block escape hatch for the global
    /// `ack_delivery_pending` gate in `reconciliation_ready` /
    /// `synchronized`: the scheduler calls this proactively for every
    /// member peer and drives the peer's stream (re-PULL / re-serve via
    /// the PULL-based design) until the peer's obligations clear via
    /// tag-5 (`note_ack_received`) or the peer pair is retired. It never
    /// clears, manufactures or drops obligations — returning the list
    /// does not change readiness; only a recorded tag-5 does.
    ///
    /// A drain miss for a peer with no installed session is NOT a
    /// poison: the obligations of a retired peer are still readable
    /// here so the scheduler can decide to reinstall the pair. Only
    /// authorization / membership / clock / checkpoint / anchor
    /// corruption poisons.
    #[allow(clippy::too_many_arguments)]
    pub fn drain_pending_ack_delivery(
        &self,
        peer_id: u8,
        limit: usize,
        now: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
    ) -> io::Result<Vec<([u8; 32], Vec<u8>)>> {
        self.with_peer_gate(
            peer_id,
            now,
            mono,
            local,
            peer,
            grants,
            /* require_session */ false,
            |runtime| runtime.pending_ack_delivery(peer_id, limit, now),
        )
    }

    // Shared gate for delivery-obligation / ACK-confirmation mutations
    // and for the per-peer drain view: owner lock, local + peer current
    // authorization, checkpoint + ledger anchor, then the runtime call
    // under the same owner lock.
    //
    // `require_session` distinguishes mutations from the drain view:
    // `note_ack_delivery` / `note_ack_received` MUST be driven by an
    // installed session whose stored peer is exactly `peer_id` (a
    // digest for a peer with no live session is not an obligation this
    // owner will persist — the scheduler must reinstall the pair first
    // and the stream re-establishes `serving` via PULL). The drain view
    // deliberately does NOT require a live session, so a retired
    // peer's obligations stay visible instead of permanently blocking
    // the global readiness gate without a retry path.
    //
    // Any authorization / membership / session / runtime failure
    // poisons the owner (fail closed) — except that a drain view with
    // no installed session is a normal schedulable state. No recovery
    // is attempted here; a fresh authenticated session must be
    // installed by the scheduler and the PULL-based stream
    // re-establishes `serving`.
    #[allow(clippy::too_many_arguments)]
    fn with_peer_gate<T>(
        &self,
        peer_id: u8,
        now: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        require_session: bool,
        f: impl FnOnce(&mut Runtime) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(now, Some(mono))?;
        let membership = s.membership.clone();
        let policy = s.policy;
        if crate::v4_reconcile_stream::check_peer(local, &membership, &policy, grants, now, mono)
            .is_err()
            || crate::v4_reconcile_stream::check_peer(peer, &membership, &policy, grants, now, mono)
                .is_err()
            || local.core_id() != s.local
            || local.identity().object_id() != s.identity
            || local.endpoints().body().identity_generation != s.generation
            || peer.core_id() != peer_id
            || peer_id == s.local
        {
            s.poisoned = true;
            return Err(bad());
        }
        if !membership.body().members.iter().any(|m| m.core == peer_id) {
            s.poisoned = true;
            return Err(bad());
        }
        if require_session && !s.sessions.keys().any(|(p, _)| *p == peer_id) {
            s.poisoned = true;
            return Err(bad());
        }
        let current = match membership
            .body()
            .members
            .iter()
            .map(|member| grants.current(member.core, now))
            .collect::<io::Result<Vec<_>>>()
        {
            Ok(current) => current,
            Err(_) => {
                s.poisoned = true;
                return Err(bad());
            }
        };
        let refs: Vec<_> = current.iter().collect();
        if s.checkpoint
            .observe(&policy, &membership, &refs, now)
            .is_err()
            || s.checkpoint.verify_fence().is_err()
            || s.verify_ledger_anchor().is_err()
        {
            s.poisoned = true;
            return Err(bad());
        }
        let result = {
            let mut runtime = s.runtime.lock().map_err(|_| bad())?;
            f(&mut runtime)
        };
        if result.is_err() || s.advance_ledger_anchor().is_err() {
            s.poisoned = true;
            return Err(bad());
        }
        result
    }

    /// Install a single authenticated directional Core session. The exchanged
    /// HELLO is consumed and cannot be replaced by a caller-supplied stream.
    /// Start a separate initiator and responder for each peer; neither can
    /// escape this owner and all polling is serialized with admission and I/O.
    #[allow(clippy::too_many_arguments)]
    pub fn add_reconciliation<G: CurrentPeerGrant>(
        &self,
        exchange: VerifiedHelloExchange,
        guard: AdmissionGuard,
        target: LocalCoreTarget,
        keepalive: WsKeepaliveInterval,
        refusal_code: u16,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &G,
        utc: u64,
        mono: Instant,
        mono_base: MonoTime,
        open: Option<StreamOpen>,
    ) -> io::Result<()> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(utc, Some(mono))?;
        let membership = s.membership.clone();
        let policy = s.policy;
        let current = match membership
            .body()
            .members
            .iter()
            .map(|member| grants.current(member.core, utc))
            .collect::<io::Result<Vec<_>>>()
        {
            Ok(current) => current,
            Err(_) => {
                s.poisoned = true;
                return Err(bad());
            }
        };
        let refs: Vec<_> = current.iter().collect();
        if s.checkpoint
            .observe(&policy, &membership, &refs, utc)
            .is_err()
            || s.checkpoint.verify_fence().is_err()
            || s.verify_ledger_anchor().is_err()
        {
            s.poisoned = true;
            return Err(bad());
        }
        let key = (peer.core_id(), open.is_some());
        if s.sessions.contains_key(&key) {
            return Err(bad());
        }
        let session = ReconcileSession::new(
            exchange,
            guard,
            target,
            keepalive,
            refusal_code,
            Arc::clone(&s.runtime),
            &s.membership,
            local,
            peer,
            grants,
            utc,
            mono,
            mono_base,
            open,
        );
        match session {
            Ok(session) => {
                let deadline = session.deadline();
                s.sessions.insert(key, (session, deadline));
                Ok(())
            }
            Err(error) => {
                s.poisoned = true;
                Err(error)
            }
        }
    }

    /// Drive one session under the same gate. A completed local pull is not a
    /// readiness token. Continue polling after completion to detect disconnects.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_reconciliation<
        G: CurrentPeerGrant,
        R: CurrentRevoker,
        A: AckSigner,
        F: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
    >(
        &self,
        peer_id: u8,
        initiator: bool,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &G,
        revokers: &R,
        keys: &SigningKeys<'_>,
        utc: u64,
        mono: Instant,
        signer: &mut A,
        check_ack: &mut F,
    ) -> io::Result<PollOutcome> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(utc, Some(mono))?;
        let membership = s.membership.clone();
        let policy = s.policy;
        let current = match membership
            .body()
            .members
            .iter()
            .map(|member| grants.current(member.core, utc))
            .collect::<io::Result<Vec<_>>>()
        {
            Ok(current) => current,
            Err(_) => {
                s.poisoned = true;
                return Err(bad());
            }
        };
        let refs: Vec<_> = current.iter().collect();
        if s.checkpoint
            .observe(&policy, &membership, &refs, utc)
            .is_err()
            || s.checkpoint.verify_fence().is_err()
            || s.verify_ledger_anchor().is_err()
        {
            s.poisoned = true;
            return Err(bad());
        }
        let Some(local_index) = membership
            .body()
            .members
            .iter()
            .position(|member| member.core == s.local)
        else {
            s.poisoned = true;
            return Err(bad());
        };
        let local_ack_epoch = match revokers.current_namespace(s.local, utc) {
            Ok(namespace) => namespace.epoch,
            Err(_) => {
                s.poisoned = true;
                return Err(bad());
            }
        };
        let key = (peer_id, initiator);
        if peer.core_id() != peer_id {
            return Err(bad());
        }
        // Deadline expiry is normal peer-pair turnover and must be detected
        // *before* polling: an expired session must be retired as a whole
        // pair and reported exactly — never polled into a hard error, never
        // allowed to poison the gate. This is a pure monotonic deadline
        // check (session deadline MAX_ROUND and both ACK deadlines
        // ACK_TIMEOUT via `ReconcileSession::expired`); it consults no
        // authority or transport state, so no authority/transport validation
        // error is degraded into this path. It is checked without removing
        // anything; removal happens below only for an expired pair.
        let target_expired = s
            .sessions
            .get(&key)
            .is_some_and(|(session, deadline)| mono >= *deadline || session.expired(mono));
        if target_expired {
            // Borrow discipline: the deadline check above only borrows
            // `s.sessions`; the sessions are removed only after the borrow
            // ends. The polled session was removed under the owner gate
            // before this branch, exactly like the normal poll path. The
            // runtime lock is taken *after* both sessions are removed and
            // dropped (runtime lock never held while dropping a session:
            // Drop takes it for `disconnected`), so there is no lock-order
            // inversion with the owner gate.
            let removed = s.sessions.remove(&key).ok_or_else(bad)?;
            for direction in [false, true] {
                s.sessions.remove(&(peer_id, direction));
            }
            drop(removed);
            if s.runtime
                .lock()
                .map(|mut rt| rt.disconnected(peer_id))
                .is_err()
            {
                s.poisoned = true;
                return Err(bad());
            }
            return Ok(PollOutcome {
                progressed: false,
                imported: false,
                retired_peers: vec![peer_id],
            });
        }
        let (mut session, deadline) = s.sessions.remove(&key).ok_or_else(bad)?;
        let before = session.import_count();
        // Local-only static wiring: `ReconcileSession::poll` takes a
        // generic `C: AckChecker`; a two-parameter `FnMut` closure uses
        // the blanket impl, which rejects any `Some(expected_core)` —
        // i.e. any peer (foreign) ACK is refused by this local checker,
        // never verified here. The peer ACK path inside the stream
        // (`ForeignAckChecker` + `note_ack_accepted`) does not invoke
        // this external checker at all. All this closure verifies is
        // the LOCAL ACK, with the fresh local current grant/epoch
        // resolved immediately before this poll, plus the operator's
        // live callback. No peer authority is resolved here. Do not
        // broaden this to accept peer ACKs through the local checker.
        let mut checked_ack = |raw: &[u8], digest: [u8; 32]| {
            check_local_ack(
                raw,
                digest,
                utc,
                local_ack_epoch,
                &current[local_index],
                &membership,
                &policy,
                check_ack,
            )
        };
        // Owner-serialized durable-ACK gate: the session's tag-6 /
        // tag-4 / tag-5 persists go through this inline adapter, never
        // through a session-held runtime lock. Built only here, from a
        // clone of the owner's runtime Arc and the polled session's
        // stored peer, while this owner gate is held; it borrows no
        // owner handle and cannot re-enter the outer lock.
        let mut ack_gate = InlineAckGate::new(Arc::clone(&s.runtime), peer_id);
        let result = session.poll(
            &membership,
            local,
            peer,
            grants,
            revokers,
            keys,
            utc,
            mono,
            &mut s.fence,
            signer,
            &mut checked_ack,
            &mut ack_gate,
        );
        let changed = session.import_count() != before;
        if result.is_err() {
            // Peer-scoped transient (C3-kill survival): `poll` latches
            // `failed` on ANY error, including ordinary bridge
            // disconnect / transport EOF when the peer process dies.
            // That is pair turnover, not ledger corruption: retire THIS
            // peer's pair whole (both directions + runtime disconnect)
            // and report it; the scheduler backs the slot off and
            // rebuilds a fresh pair when the peer returns, while the
            // global owner stays usable and unsynchronized until
            // re-proven. This keeps one dead peer from poisoning the
            // owner and exiting every surviving Core.
            //
            // Corruption that must STILL poison: anchor/ledger/storage
            // failure. So before retiring, advance the ledger anchor:
            // if the anchor cannot advance, durable state is
            // untrustworthy and the owner poisons fail-closed exactly
            // as before. A successful anchor advance proves the ledger
            // is intact; the session error is then peer-scoped.
            // `changed` (an import was committed in this poll before
            // the error) means durable state moved — retire only, and
            // report `imported=true` via `changed` semantics below by
            // keeping the retired report; the scheduler restarts the
            // pass and re-proves globally, never ready from this poll.
            if s.advance_ledger_anchor().is_err() {
                s.poisoned = true;
                drop(session);
                return Err(bad());
            }
            for direction in [false, true] {
                s.sessions.remove(&(peer_id, direction));
            }
            drop(session);
            if s.runtime
                .lock()
                .map(|mut rt| rt.disconnected(peer_id))
                .is_err()
            {
                s.poisoned = true;
                return Err(bad());
            }
            return Ok(PollOutcome {
                progressed: false,
                imported: changed,
                retired_peers: vec![peer_id],
            });
        }
        if s.advance_ledger_anchor().is_err() {
            s.poisoned = true;
            // Drop under the gate; it invalidates this peer's live round.
            drop(session);
            return Err(bad());
        }
        // The anchor is durable *before* any session state changes. Only after
        // `advance_ledger_anchor` has succeeded is it safe to prune, and the
        // gate ensures a failed prune never leaves the ledger unanchored.
        // An import is durable and already fenced (fence before ACK).
        // `Coordinator::import` keeps every round untouched, so the
        // invalidation set is decided per session instead: read the importer's
        // last imported `(namespace, new_high)` and ask every *other* installed
        // session `survives_import`. A peer with either direction failing that
        // check retires as a whole pair — both directions are removed under
        // this owner-state lock (dropping an initiator runs
        // `ReconcileSession::Drop`, which takes the *runtime* mutex to call
        // `disconnected`; the runtime lock is never held here, so Drop cannot
        // deadlock against it). The importing peer's pair is exempt and stays
        // installed: its session carries the durable ACK output that must
        // still be delivered, and the imported event arrived *from* that peer,
        // so the peer already possesses it. Every surviving direction of every
        // other peer stays installed untouched. The retired set is reported on
        // the outcome so the scheduler resets exactly those peers' slots and
        // nothing else — the roster is never globally reset/dialed here.
        //
        // F2 (durable ACK loss): if either direction of a non-importing peer
        // still has an undelivered ACK exchange
        // (`has_pending_ack_delivery`, and the session's deadline/ACK
        // timeouts have not yet lapsed), the whole pair is retained for
        // this import even if a direction fails `survives_import` — dropping
        // the session would drop the peer's durable ACK with no retry path.
        // This is a pair-level exemption only: `survives_import` verdicts
        // themselves are unchanged, and retention never outlives the
        // session deadline (MAX_ROUND) or the 5s ACK_TIMEOUT: an expired
        // session is not counted as ACK-pending, so it still retires (and
        // the session's own poll/fence/current-auth checks still fail
        // closed for an expired ACK exchange).
        let mut retired_peers: Vec<u8> = Vec::new();
        if changed {
            if let Some((namespace, new_high)) = session.last_import() {
                let verdicts: Vec<(u8, bool)> = s
                    .sessions
                    .iter()
                    .filter(|((peer, _), _)| *peer != peer_id)
                    .map(|(&(peer, _direction), (other, _))| {
                        (peer, other.survives_import(namespace, new_high))
                    })
                    .collect();
                let ack_pending: Vec<u8> = s
                    .sessions
                    .iter()
                    .filter(|((peer, _), (other, deadline))| {
                        *peer != peer_id
                            && mono < *deadline
                            && !other.expired(mono)
                            && other.has_pending_ack_delivery(mono)
                    })
                    .map(|(&(peer, _), _)| peer)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    // Retain only a complete, fresh pair. If either direction
                    // is missing or expired, preserving one stale direction
                    // would only defer a poison to its next poll.
                    .filter(|peer| {
                        [false, true].into_iter().all(|direction| {
                            s.sessions.get(&(*peer, direction)).is_some_and(
                                |(session, deadline)| mono < *deadline && !session.expired(mono),
                            )
                        })
                    })
                    .collect();
                // Direction-aware pairing over the same per-direction
                // verdicts: a peer is retired only when at least one of
                // its directions fails `survives_import`; peers whose both
                // directions survive are never retired.
                retired_peers = retired_peers_for_import_directional(verdicts, ack_pending);
            }
            for peer in &retired_peers {
                for direction in [false, true] {
                    s.sessions.remove(&(*peer, direction));
                }
            }
        }
        // The importing session is always re-inserted: it holds the durable
        // ACK output of this poll and must remain pollable until delivered.
        s.sessions.insert(key, (session, deadline));
        result.map(|progressed| PollOutcome {
            progressed,
            imported: changed,
            retired_peers,
        })
    }

    /// Retire expired authenticated channel pairs and invalidate their rounds.
    /// Invoke periodically, including when no admission or network input occurs.
    /// One expired direction retires both: neither signed snapshot is usable
    /// without its matching live channel. A replacement must perform fresh
    /// named handshakes and bilateral reconciliation; no READY value is cached.
    /// The return value is a scheduling hint, not authority to admit traffic.
    ///
    /// Expiry is pure deadline turnover, never an authentication failure:
    /// a direction counts as expired when `mono` reaches the stored
    /// session deadline (MAX_ROUND) *or* when the installed session
    /// reports `expired(mono)` itself (session deadline plus both 5s
    /// ACK_TIMEOUT deadlines). Either signal retires the whole peer pair;
    /// this method never poisons for expiry and never touches another
    /// peer. The runtime lock is taken after the sessions are removed and
    /// dropped (runtime lock never held while dropping a session: Drop
    /// takes it for `disconnected`), so the owner gate → runtime order
    /// cannot deadlock against a session Drop.
    pub fn retire_expired_reconciliations(&self, utc: u64, mono: Instant) -> io::Result<Vec<u8>> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(utc, Some(mono))?;
        let expired = expired_peers_via_session(&s.sessions, mono);
        let runtime = Arc::clone(&s.runtime);
        for &peer in &expired {
            let mut removed: Vec<(ReconcileSession, Instant)> = Vec::new();
            for direction in [false, true] {
                if let Some(item) = s.sessions.remove(&(peer, direction)) {
                    removed.push(item);
                }
            }
            // Drop before taking the runtime lock: a dropped initiator's
            // Drop also calls `disconnected`, and holding the runtime
            // mutex here as well would self-deadlock.
            drop(removed);
            let result = runtime.lock().map(|mut rt| rt.disconnected(peer));
            if result.is_err() {
                s.poisoned = true;
                return Err(bad());
            }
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
        if !s.sessions.contains_key(&(peer, initiator)) {
            return Err(bad());
        }
        for direction in [false, true] {
            s.sessions.remove(&(peer, direction));
        }
        s.runtime.lock().map_err(|_| bad())?.disconnected(peer);
        Ok(())
    }

    /// Non-destructive readiness *hint* queried before install/poll so a
    /// normal pending round (missing direction, not yet `completed()`, or
    /// an already-expired installed pair) does not poison the gate the way
    /// `synchronized`/`ensure_live_rounds` would. Returns `Ok(true)` only
    /// when every non-local membership Core has both directions installed,
    /// unexpired and completed; an empty remote set yields `Ok(true)` as a
    /// scheduling hint only. `Ok(false)` means pending and is NOT a
    /// synchronization proof and never poisons.
    ///
    /// Expiry here is pending, not an error: an installed-but-expired pair
    /// reads as `Ok(false)`. It is deliberately left installed so this
    /// method stays side-effect-free — removal happens via
    /// [`RevocationOwner::retire_expired_reconciliations`] returning the
    /// exact expired peer set, or via `poll_reconciliation` reporting the
    /// expired pair in its `PollOutcome`. Whether a direction is expired
    /// is read from `ReconcileSession::expired(mono)` together with the
    /// stored session deadline; nothing is removed while the runtime lock
    /// is held and no runtime round is invalidated from this path.
    ///
    /// Durable-delivery gate (anti fake-Ready): any unconfirmed outgoing
    /// ACK delivery obligation in the live runtime (`Runtime::
    /// ack_delivery_pending`, i.e. a tag-6 `(peer, digest)` not yet
    /// cleared by tag-5) keeps this `Ok(false)` even when every round has
    /// `completed()`. A peer that never received its durable ACK is
    /// unconfirmed, and reporting Ready here would let traffic flow on an
    /// unconfirmed revocation. The obligation is cleared only when the
    /// stream records the peer's `ACKED` (`note_ack_received`); until then
    /// this is pending (`Ok(false)`), never poison. This is intentionally
    /// global (mesh-wide): a single peer's unconfirmed tag-6 blocks
    /// readiness for the whole mesh until the scheduler proactively
    /// drains that peer via `drain_pending_ack_delivery` +
    /// `note_ack_received` (or retires the peer pair). Session-level
    /// pending ACK state is already folded into `completed()`; this
    /// live-log gate additionally covers obligations that survive a
    /// session turnover.
    ///
    /// `Err` (poisoned state, `observe_clock` failure, or
    /// ledger-anchor/checkpoint-fence corruption) remains fail-closed in
    /// the same irreversible sense as `synchronized`. This method calls
    /// neither `runtime.current` nor any peer recheck and does not skip or
    /// weaken `synchronized`: before admitting traffic the caller MUST
    /// still call `synchronized` and re-verify the exact `CorePeer`s under
    /// the same gate.
    pub fn reconciliation_ready(&self, utc: u64, mono: Instant) -> io::Result<bool> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(utc, Some(mono))?;
        if s.checkpoint.verify_fence().is_err() || s.verify_ledger_anchor().is_err() {
            s.poisoned = true;
            return Err(bad());
        }
        let members: Vec<u8> = s
            .membership
            .body()
            .members
            .iter()
            .map(|member| member.core)
            .collect();
        // Live pending gate: bounded pending obligations are normal
        // pending, never a poison. `ack_delivery_pending` only reads the
        // durable log; it manufactures no `ACKED` from a tag-6.
        let delivery_pending = match s
            .runtime
            .lock()
            .map(|mut rt| rt.ack_delivery_pending(utc).ok())
            .ok()
            .flatten()
        {
            Some(pending) => pending,
            None => {
                s.poisoned = true;
                return Err(bad());
            }
        };
        if delivery_pending {
            return Ok(false);
        }
        let rounds: BTreeMap<(u8, bool), (bool, bool)> = s
            .sessions
            .iter()
            .map(|(&(core, direction), (session, deadline))| {
                (
                    (core, direction),
                    (
                        session.completed(),
                        mono >= *deadline || session.expired(mono),
                    ),
                )
            })
            .collect();
        round_readiness(s.local, &members, &rounds)
    }

    /// Fresh, side-effect-free admission readiness query. The caller supplies
    /// current authenticated CorePeer proofs obtained from live status/trust
    /// stores; cached bools or summary tokens are not accepted. Caller must
    /// hold the runtime's outer lifecycle gate (this owner lock is the same
    /// gate used by apply/admission/I/O). Reconciliation streams must continue
    /// to be driven by the transport scheduler; this method does not promote a
    /// partial round or silently create one.
    ///
    /// A global unconfirmed tag-6 obligation (`Runtime::
    /// ack_delivery_pending == true`) is expected recoverable pending,
    /// never poison: this method returns `Ok(false)` BEFORE calling
    /// `runtime.current` / `Coordinator::readiness` (which would `Err`
    /// on the same pending state and could poison here). The scheduler
    /// must keep driving peer sessions and drain each peer via
    /// `drain_pending_ack_delivery` + `note_ack_received` (tag-5), then
    /// retry. Only real corruption — fence, anchor, grant/round
    /// authority, context or coordinator failure unrelated to delivery
    /// pending — poisons.
    pub fn synchronized<G: CurrentPeerGrant>(
        &self,
        utc: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        peers: &[CorePeer<'_>],
        grants: &G,
    ) -> io::Result<bool> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(utc, Some(mono))?;
        // Pre-gate: a global unconfirmed tag-6 obligation is expected,
        // bounded, recoverable pending — exactly like
        // `reconciliation_ready`. Return `Ok(false)` BEFORE touching
        // `runtime.current` / `Coordinator::readiness`, whose `Err` on
        // the same pending state must never become a poison here. The
        // scheduler drains peers via `drain_pending_ack_delivery` and
        // retries; nothing is frozen or poisoned by a bounded pending.
        let delivery_pending = match s
            .runtime
            .lock()
            .map(|mut rt| rt.ack_delivery_pending(utc).ok())
            .ok()
            .flatten()
        {
            Some(pending) => pending,
            None => {
                s.poisoned = true;
                return Err(bad());
            }
        };
        if delivery_pending {
            return Ok(false);
        }
        let result = (|| {
            crate::v4_reconcile_stream::check_peer(
                local,
                &s.membership,
                &s.policy,
                grants,
                utc,
                mono,
            )?;
            if local.core_id() != s.local
                || local.identity().object_id() != s.identity
                || local.endpoints().body().identity_generation != s.generation
            {
                return Err(bad());
            }
            let current = s
                .membership
                .body()
                .members
                .iter()
                .map(|m| grants.current(m.core, utc))
                .collect::<io::Result<Vec<_>>>()?;
            let refs: Vec<_> = current.iter().collect();
            let policy = s.policy;
            let membership = s.membership.clone();
            s.checkpoint.observe(&policy, &membership, &refs, utc)?;
            s.checkpoint.verify_fence()?;
            s.verify_ledger_anchor()?;
            // Defense-in-depth (normally unreachable — the pre-gate
            // above already returned): if an obligation appeared while
            // the authority checks ran, fail closed as pending, not as
            // poison. The poison decision below re-checks the live
            // gate so this branch also stays `Ok(false)`.
            if s.runtime
                .lock()
                .map_err(|_| bad())?
                .ack_delivery_pending(utc)?
            {
                return Err(bad());
            }
            s.ensure_live_rounds(mono)?;
            // `Runtime::current` / `Coordinator::readiness` also
            // `Err` on delivery pending — the pre-gate above is the
            // only place pending is classified, and it already
            // returned, so any failure from here is real corruption.
            if !s.runtime.lock().map_err(|_| bad())?.matches_context(
                &s.policy,
                &s.membership,
                s.local,
                s.generation,
                s.identity,
                utc,
            ) || !s
                .runtime
                .lock()
                .map_err(|_| bad())?
                .current(utc, mono, peers, grants)?
            {
                return Err(bad());
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(true),
            Err(_) => {
                // `Ok(false)`-pending must never poison. Re-check the
                // live global gate: if tag-6 obligations are still
                // pending (including the defense-in-depth branch above
                // and any `current`/`readiness` `Err` that was really
                // the same pending state), this is a normal
                // schedulable state — return `Ok(false)` without
                // poisoning. Only a failure with NO delivery pending
                // is irreversible corruption and poisons.
                let still_pending = s
                    .runtime
                    .lock()
                    .map(|mut rt| rt.ack_delivery_pending(utc))
                    .is_ok_and(|pending| pending.unwrap_or(false));
                if still_pending {
                    return Ok(false);
                }
                s.poisoned = true;
                Err(bad())
            }
        }
    }

    /// Execute `operation` only after checking readiness and the exact deny
    /// state under the shared lock. This proves no independent access, identity,
    /// ACL or ownership grant; callers must verify those in the same critical
    /// section. Prefer `with_authorized_view` for combined authorization.
    #[allow(clippy::too_many_arguments)]
    pub fn with_authorized<T, G: CurrentPeerGrant>(
        &self,
        utc: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        peers: &[CorePeer<'_>],
        grants: &G,
        principal: &Principal,
        session: [u8; 16],
        access_epoch: u64,
        references: &[[u8; 32]],
        io: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_authorized_view(
            utc,
            mono,
            local,
            peers,
            grants,
            principal,
            session,
            access_epoch,
            references,
            |_, _| io(),
        )
    }

    /// Under the gate, provide the exact live index and replayed log to a
    /// data-plane closure. It must check independent access, ownership and ACL
    /// evidence and perform actual bounded I/O before returning. A cached
    /// decision or deferred publication is not protected by this API.
    #[allow(clippy::too_many_arguments)]
    pub fn with_authorized_view<T, G: CurrentPeerGrant>(
        &self,
        utc: u64,
        mono: Instant,
        local: &CorePeer<'_>,
        peers: &[CorePeer<'_>],
        grants: &G,
        principal: &Principal,
        session: [u8; 16],
        access_epoch: u64,
        references: &[[u8; 32]],
        io: impl FnOnce(&FenceIndex, &RevocationLog) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut s = self.state.lock().map_err(|_| bad())?;
        if s.poisoned {
            return Err(bad());
        }
        s.observe_clock(utc, Some(mono))?;
        let current = match s
            .membership
            .body()
            .members
            .iter()
            .map(|m| grants.current(m.core, utc))
            .collect::<io::Result<Vec<_>>>()
        {
            Ok(current) => current,
            Err(_) => {
                s.poisoned = true;
                return Err(bad());
            }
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
            if local.core_id() != s.local
                || local.identity().object_id() != s.identity
                || local.endpoints().body().identity_generation != s.generation
            {
                return Err(bad());
            }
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
                || !rt.current(utc, mono, peers, grants)?
            {
                return Err(bad());
            }
            Ok(())
        })();
        if result.is_err() {
            s.poisoned = true;
            return Err(bad());
        }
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
        if result.is_err() {
            s.poisoned = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_proto::v4_revocation::{Body, EventBody, Operation, Subject};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Anchor {
        head: Option<Head>,
        fail_after_advance: bool,
    }
    impl Checkpoint for Anchor {
        fn current(&mut self) -> Result<Option<Head>, boreas_pki::v4_address::StoreError> {
            Ok(self.head)
        }
        fn compare_advance(
            &mut self,
            old: Option<Head>,
            new: Head,
        ) -> Result<(), boreas_pki::v4_address::StoreError> {
            if self.head != old {
                return Err(boreas_pki::v4_address::StoreError);
            }
            self.head = Some(new);
            if self.fail_after_advance {
                return Err(boreas_pki::v4_address::StoreError);
            }
            Ok(())
        }
    }
    fn head(sequence: u64, byte: u8) -> Head {
        Head {
            sequence,
            digest: [byte; 32],
        }
    }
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
        let mut a = Anchor {
            head: None,
            fail_after_advance: false,
        };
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
        let initial = head(10, 1);
        let next = head(20, 2);
        let mut a = Anchor {
            head: Some(initial),
            fail_after_advance: true,
        };
        let mut expected = initial;
        assert!(advance_ledger_head(&mut a, &mut expected, next).is_err());
        assert_eq!(expected, initial);
        assert!(verify_ledger_head(&mut a, initial, initial).is_err());
    }

    struct TestCleanup {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }
    impl Cleanup for TestCleanup {
        fn fence(&mut self, _: &Statement, _: &Impact, _: u64) -> io::Result<FenceState> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err(bad())
            } else {
                Ok(FenceState::Fenced)
            }
        }
    }
    fn event() -> Statement {
        Statement {
            net_id: [1; 16],
            issuer_core: 1,
            issuer_key_id: vec![2; 16],
            issuer_generation: 1,
            issuer_authorization_epoch: 1,
            subject: Subject::Device {
                device_id: 42,
                identity_generation: 2,
            },
            seq: 1,
            not_before: 1,
            expires: 10,
            previous_object_hash: None,
            body: Body::Event(EventBody {
                event_id: [7; 16],
                operation: Operation::RevokeAccess,
                identity_generation: 2,
                revoked_access_epoch: Some(3),
                previous_authorization_hash: None,
                reason: 1,
                session_subject_hash: None,
            }),
        }
    }
    #[test]
    fn fence_installs_deny_before_cleanup_and_uses_canonical_reference() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut live = LiveFence {
            index: FenceIndex::new([1; 16]).unwrap(),
            cleanup: TestCleanup {
                calls: calls.clone(),
                fail: true,
            },
        };
        let e = event();
        let principal = Principal::Device {
            id: 42,
            generation: 2,
        };
        assert!(live.fence(&e, 1).is_err());
        assert!(live.index.check(&principal, [3; 16], 3, &[]).is_err());
        assert!(live.index.check(&principal, [3; 16], 4, &[]).is_err());
        let digest = sha256(&e.encode().unwrap());
        assert!(live.index.check(&principal, [3; 16], 4, &[digest]).is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        live.cleanup.fail = false;
        assert!(live.fence(&e, 1).is_ok());
        assert_eq!(live.index.generation(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
    #[test]
    fn local_ack_rechecks_current_grant_even_when_external_checker_accepts_old_key() {
        use boreas_pki::{
            NetworkRootPin, node_directory,
            root_authorization::{self, Purpose, RootAuthorizationCandidate, Scope},
            v4_revocation_ack_check as ack, verify_network_policy,
        };
        use boreas_proto::{
            network_policy::NetworkPolicyCandidate,
            node_directory::{
                Envelope as DirectoryEnvelope, MEMBERSHIP_TYPE, Member, Membership,
                signature_input as directory_signature_input,
            },
            objects::MldsaParameterSet,
            v4_revocation::{AckBody, Envelope, FenceState as WireFenceState},
        };
        use openssl::{
            pkey::{KeyType, PKey},
            sign::Signer,
        };
        let net = [1; 16];
        let pair = |seed| {
            (
                PKey::generate_ed25519().unwrap(),
                PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap(),
            )
        };
        let sign = |key: &PKey<openssl::pkey::Private>, bytes: &[u8]| {
            Signer::new_without_digest(key)
                .unwrap()
                .sign_oneshot_to_vec(bytes)
                .unwrap()
        };
        let root = pair(41);
        let current = pair(42);
        let old = pair(43);
        let pin = NetworkRootPin::provisioned(
            net,
            root.0.public_key_to_der().unwrap(),
            MldsaParameterSet::Mldsa65,
            root.1.public_key_to_der().unwrap(),
        )
        .unwrap();
        let policy_body = NetworkPolicyCandidate {
            net_id: net,
            root_key_fingerprint: pin.fingerprint().unwrap(),
            overlay_base: [10, 20, 0, 0],
            version: 1,
            seq: 1,
            issued_at: 1,
            expires: 100,
        };
        let tbs = policy_body.encode_tbs().unwrap();
        let input = NetworkPolicyCandidate::signature_input(&tbs).unwrap();
        let policy = verify_network_policy(
            &tbs,
            &sign(&root.0, &input),
            &sign(&root.1, &input),
            &pin,
            net,
            1,
        )
        .unwrap()
        .require_default_runtime()
        .unwrap();
        let grant = |keys: &(PKey<openssl::pkey::Private>, PKey<openssl::pkey::Private>)| {
            let candidate = RootAuthorizationCandidate {
                net_id: net,
                issuer_key_id: vec![2; 16],
                issuer_generation: 1,
                purpose: Purpose::CoreOperational,
                ed25519_public_key_der: keys.0.public_key_to_der().unwrap(),
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa_public_key_der: keys.1.public_key_to_der().unwrap(),
                scope: Scope::CoreOperational { core_id: 1 },
                not_before: 1,
                expires: 100,
                chain_depth: 1,
                may_delegate: false,
            };
            let raw = candidate.encode_candidate().unwrap();
            let mut input = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();
            input.extend_from_slice(&raw);
            root_authorization::verify_raw(
                &raw,
                &sign(&root.0, &input),
                &sign(&root.1, &input),
                &pin,
                net,
                1,
            )
            .unwrap()
        };
        let current_grant = grant(&current);
        let old_grant = grant(&old);
        let body = Membership {
            net,
            root: policy.root_key_fingerprint(),
            policy: policy.policy_digest(),
            seq: 1,
            issued: 1,
            expires: 100,
            members: vec![Member {
                core: 1,
                identity_generation: 1,
                identity_hash: [8; 32],
            }],
        };
        let tbs = body.encode().unwrap();
        let input = directory_signature_input(MEMBERSHIP_TYPE, &tbs).unwrap();
        let membership = node_directory::verify_membership(
            &DirectoryEnvelope {
                kind: MEMBERSHIP_TYPE,
                tbs,
                ed: sign(&root.0, &input),
                pq: sign(&root.1, &input),
            }
            .encode()
            .unwrap(),
            &pin,
            &policy,
            1,
        )
        .unwrap();
        let statement = Statement {
            net_id: net,
            issuer_core: 1,
            issuer_key_id: vec![2; 16],
            issuer_generation: 1,
            issuer_authorization_epoch: 1,
            subject: Subject::Core {
                core_id: 1,
                core_generation: 1,
            },
            seq: 1,
            not_before: 1,
            expires: 100,
            previous_object_hash: None,
            body: Body::Ack(AckBody {
                event_digest: [9; 32],
                receiver_core: 1,
                receiver_generation: 1,
                ledger_epoch: 1,
                fence_state: WireFenceState::Fenced,
                executed_at: 1,
                residual_digest: [0; 32],
                ack_id: [7; 16],
            }),
        };
        let tbs = statement.encode().unwrap();
        let input = boreas_proto::v4_revocation::signature_input(&tbs).unwrap();
        let raw = Envelope {
            tbs,
            ed25519: sign(&old.0, &input),
            mldsa65: sign(&old.1, &input),
        }
        .encode()
        .unwrap();
        let mut old_checker = |raw: &[u8], digest| {
            ack::check_ack_signatures(raw, digest, 1, 1, &old_grant, &membership, &policy)
                .map_err(|_| bad())
        };
        assert!(
            check_local_ack(
                &raw,
                [9; 32],
                1,
                1,
                &current_grant,
                &membership,
                &policy,
                &mut old_checker
            )
            .is_err()
        );
        let mut current_checker = |raw: &[u8], digest| {
            ack::check_ack_signatures(raw, digest, 1, 1, &current_grant, &membership, &policy)
                .map_err(|_| bad())
        };
        assert!(
            check_local_ack(
                &raw,
                [9; 32],
                1,
                1,
                &current_grant,
                &membership,
                &policy,
                &mut current_checker
            )
            .is_err()
        );
        let signed_current = Envelope {
            tbs: statement.encode().unwrap(),
            ed25519: sign(&current.0, &input),
            mldsa65: sign(&current.1, &input),
        }
        .encode()
        .unwrap();
        assert!(
            check_local_ack(
                &signed_current,
                [9; 32],
                1,
                1,
                &current_grant,
                &membership,
                &policy,
                &mut current_checker
            )
            .is_ok()
        );
        assert!(
            check_local_ack(
                &signed_current,
                [9; 32],
                1,
                2,
                &current_grant,
                &membership,
                &policy,
                &mut current_checker
            )
            .is_err()
        );

        // Even a locally valid, current-key ACK cannot bypass independent live
        // status authorization. Prove the callback is invoked and rejection is
        // propagated rather than silently treated as a no-op.
        let calls = std::cell::Cell::new(0);
        let mut revoked_status = |_: &[u8], _: [u8; 32]| {
            calls.set(calls.get() + 1);
            Err(bad())
        };
        assert!(
            check_local_ack(
                &signed_current,
                [9; 32],
                1,
                1,
                &current_grant,
                &membership,
                &policy,
                &mut revoked_status
            )
            .is_err()
        );
        assert_eq!(calls.get(), 1);
    }
    #[test]
    fn wrong_network_rejected_before_cleanup() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut live = LiveFence {
            index: FenceIndex::new([9; 16]).unwrap(),
            cleanup: TestCleanup {
                calls: calls.clone(),
                fail: false,
            },
        };
        assert!(live.fence(&event(), 1).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(live.index.generation(), 0);
    }
    #[test]
    fn round_readiness_complete_missing_incomplete_expired() {
        let members = [1u8, 2, 3];
        let complete: BTreeMap<(u8, bool), (bool, bool)> = [
            ((2, false), (true, false)),
            ((2, true), (true, false)),
            ((3, false), (true, false)),
            ((3, true), (true, false)),
        ]
        .into_iter()
        .collect();
        assert!(round_readiness(1, &members, &complete).unwrap());
        // Missing one direction: normal pending, not an error.
        let mut missing = complete.clone();
        missing.remove(&(3, true));
        assert!(!round_readiness(1, &members, &missing).unwrap());
        // Installed but not completed: normal pending, not an error.
        let mut pending = complete.clone();
        pending.insert((2, true), (false, false));
        assert!(!round_readiness(1, &members, &pending).unwrap());
        // Installed but expired (even if completed): normal pending, never
        // an error — expiry is peer-pair turnover, not an auth failure.
        let mut expired = complete.clone();
        expired.insert((2, false), (true, true));
        assert!(!round_readiness(1, &members, &expired).unwrap());
        // Expired takes precedence over incomplete.
        expired.insert((2, false), (false, true));
        assert!(!round_readiness(1, &members, &expired).unwrap());
        // Empty remote set is a scheduling hint only.
        assert!(round_readiness(1, &[1u8], &BTreeMap::new()).unwrap());
        // Local Core itself needs no rounds.
        assert!(round_readiness(1, &[1u8, 2], &complete).unwrap());
    }
    #[test]
    fn import_retires_whole_peer_pair_of_any_failed_direction() {
        // The pairing rule: one failed direction retires the whole pair
        // (both directions), a pair with both directions surviving keeps
        // both, and the output is de-duplicated and ascending even if the
        // input arrives unsorted or interleaved.
        let verdicts = [
            (4u8, true),
            (4u8, false),
            (3u8, false),
            (3u8, true),
            (5u8, false),
            (5u8, true),
        ];
        // Peer 4 fails in both directions, peer 3 only in the initiator
        // direction, peer 5 in neither.
        let survives = |peer: u8, direction: bool| match peer {
            3 => !direction,
            4 => false,
            _ => true,
        };
        let retired = retired_peers_for_import(
            verdicts
                .into_iter()
                .map(|(peer, direction)| (peer, survives(peer, direction))),
        );
        assert_eq!(retired, vec![3, 4]);
        // Only the responder direction fails: the pair still retires whole —
        // never selectively.
        let single = retired_peers_for_import(
            [(7u8, false), (7, true)]
                .into_iter()
                .map(|(peer, direction)| (peer, !(peer == 7 && !direction))),
        );
        assert_eq!(single, vec![7]);
        // Every direction survives: nobody retires.
        assert_eq!(
            retired_peers_for_import([(2u8, true), (2, true), (9, true), (9, true)]),
            Vec::<u8>::new()
        );
        // No sessions at all: nobody retires.
        assert_eq!(
            retired_peers_for_import(Vec::<(u8, bool)>::new()),
            Vec::<u8>::new()
        );
        // The pairing rule is independent of which direction the importer
        // used; the importing pair itself is excluded by the caller before
        // this function is consulted, so it never reaches the input here.
    }

    #[test]
    fn import_pairing_never_serializes_cp() {
        // Retiring a whole pair must not touch the importing pair's shape:
        // for a fixed verdict set the retired list contains no peer that had
        // both directions surviving, which is exactly the set the owner may
        // remove while leaving every other session installed.
        let verdicts = [(2u8, false), (2u8, true), (8u8, false), (8u8, true)];
        let retired = retired_peers_for_import(
            verdicts
                .into_iter()
                .map(|(peer, direction)| (peer, peer == 2 || direction)),
        );
        assert_eq!(retired, vec![8]);
        assert!(!retired.contains(&2));
    }

    /// F2 pure pairing: an ACK-pending peer never retires on this import,
    /// even when one direction fails `survives_import` at pair level. This
    /// pins the exact F2 scenario — initiator direction holding a durable
    /// ACK, responder direction with `pulls > 0`.
    #[test]
    fn f2_ack_pending_pair_survives_import_despite_failed_direction() {
        // Peer B (3): initiator fails (pending pull committed by A) but
        // has_pending_ack_delivery true; responder fails (pulls>0).
        assert_eq!(
            retired_peers_for_import_ack_preserving(
                [(3u8, false), (3, false), (4, false), (4, true)],
                [3u8]
            ),
            vec![4]
        );
        // No ACK pending anywhere: both failing pairs retire.
        assert_eq!(
            retired_peers_for_import_ack_preserving(
                [(3u8, false), (3, false), (4, false), (4, true)],
                Vec::<u8>::new()
            ),
            vec![3, 4]
        );
        // Fully surviving pair unaffected by the exemption table.
        assert_eq!(
            retired_peers_for_import_ack_preserving([(3u8, true), (3, true)], [3u8]),
            Vec::<u8>::new()
        );
    }

    /// Direction-aware pairing pins the exact failure symptom: a peer
    /// whose *both* directions survive must never be retired, even
    /// though verdicts for both of its directions are present in the
    /// input. Only peers with at least one non-surviving direction
    /// retire, as a whole pair.
    #[test]
    fn retired_peers_direction_aware_never_retires_surviving_peer() {
        // Peer 2 survives both directions; peer 8 fails in one.
        assert_eq!(
            retired_peers_for_import_directional(
                [(2u8, true), (2, true), (8, true), (8, false)],
                Vec::<u8>::new()
            ),
            vec![8]
        );
        // Both peers fully live: nobody retires.
        assert_eq!(
            retired_peers_for_import_directional(
                [(2u8, true), (2, true), (9, true), (9, true)],
                Vec::<u8>::new()
            ),
            Vec::<u8>::new()
        );
        // ACK-pending exemption still applies at peer level.
        assert_eq!(
            retired_peers_for_import_directional(
                [(3u8, false), (3, true), (4, true), (4, true)],
                [3u8]
            ),
            Vec::<u8>::new()
        );
    }
}
