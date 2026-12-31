//! Startup coordinator for the formal RevocationLog. No transport or admission
//! gate is installed here: the caller must serialize this owner with every
//! admission, fencing and log mutation, and close the gate on any I/O error.
//! Membership/policy and signer status must be current and rollback resistant.
//! Historical import is deliberately unavailable without independently anchored
//! historical inclusion proofs. A signed remote statement is not such a proof.
use crate::{
    Authority, VerifiedNetworkContext,
    node_directory::{CorePeer, VerifiedMembership},
    root_authorization::VerifiedIssuerAuthorization,
    v4_revocation_event::VerifiedEvent,
    v4_revocation_log::{AckChecker, AckSigner, Fence, Receive, RevocationLog},
    v4_revoke_index::{IssuerCore, IssuerKeyId, NamespaceKey, NetworkId},
};
use boreas_proto::v4_reconcile::{self as wire, Namespace, Request, RequestEntry, Response};
use openssl::{
    pkey::{KeyType, PKey},
    rand::rand_bytes,
    sha::sha256,
    sign::{Signer, Verifier},
};
use std::{collections::BTreeMap, io, path::Path, time::Instant};

fn bad() -> io::Error {
    io::Error::other("reconciliation unsafe, incomplete or unauthenticated")
}
fn ns(n: NamespaceKey) -> Namespace {
    Namespace {
        net: n.net_id().0,
        core: n.issuer_core().0,
        key: n.issuer_key_id().0,
        generation: n.issuer_generation(),
        epoch: n.issuer_authorization_epoch(),
    }
}
fn key(n: Namespace) -> NamespaceKey {
    NamespaceKey::new(
        NetworkId(n.net),
        IssuerCore(n.core),
        IssuerKeyId(n.key),
        n.generation,
        n.epoch,
    )
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Reconciling,
    Ready,
    ReadySingleCore,
    Frozen,
}
/// Integration must consult rollback-resistant current authorization and
/// revocation state, not just the signed grant's validity interval. Return the
/// exact currently active grant; failures leave reconciliation closed.
pub trait CurrentPeerGrant {
    fn current(&self, core: u8, utc: u64) -> io::Result<VerifiedIssuerAuthorization>;
}
/// One peer's point-in-time reconciliation anchor. `frontier` is the local
/// durable-log frontier `(namespace, high)` as of `begin`, in the same
/// ascending order as `request.entries`, and is bound on the wire through
/// `request_hash`. It is an immutable snapshot: it is only checked in
/// `accept` (overlap must not exceed the frontier committed into
/// `request_hash`) and is never advanced, re-anchored or otherwise rewritten
/// after `begin` — in particular not by `import`. `import` leaves every
/// round untouched; retiring a peer's round is the session owner's decision,
/// taken per session from that session's actual pending/offered snapshot
/// (see `peer_changed`/`disconnected`), never from this frontier.
struct PeerRound {
    request: Request,
    response: Option<Response>,
    grant_until: u64,
    grant_hash: [u8; 32],
    frontier: Vec<(Namespace, u64)>,
}
fn grant_hash(grant: &VerifiedIssuerAuthorization) -> [u8; 32] {
    let r = grant.issuer_record();
    let mut b = b"BOREAS-NEXT-RECONCILE-GRANT\0".to_vec();
    b.extend_from_slice(&grant.net_id());
    b.extend_from_slice(&grant.root_fingerprint());
    b.extend_from_slice(&grant.validity().0.to_be_bytes());
    b.extend_from_slice(&grant.validity().1.to_be_bytes());
    b.extend_from_slice(&(r.issuer_key_id.len() as u32).to_be_bytes());
    b.extend_from_slice(&r.issuer_key_id);
    b.extend_from_slice(&r.issuer_generation.to_be_bytes());
    b.extend_from_slice(&(r.ed25519_public_key_der.len() as u32).to_be_bytes());
    b.extend_from_slice(&r.ed25519_public_key_der);
    b.extend_from_slice(&(r.mldsa_public_key_der.len() as u32).to_be_bytes());
    b.extend_from_slice(&r.mldsa_public_key_der);
    sha256(&b)
}
/// Owns the replayed ledger. No public constructor accepts a precomputed READY.
/// Local `identity_hash` must come from independently authenticated, current
/// local identity; the directory itself must be latest (anti-rollback checked).
pub struct Coordinator {
    log: RevocationLog,
    membership: VerifiedMembership,
    policy: VerifiedNetworkContext,
    local: u8,
    rounds: BTreeMap<u8, PeerRound>,
    frozen: bool,
    clock_floor: u64,
}
impl Coordinator {
    /// Check that a transport uses the exact local identity, signed directory,
    /// and policy for which this coordinator replayed its durable log.
    pub fn matches_context(
        &mut self,
        policy: &VerifiedNetworkContext,
        membership: &VerifiedMembership,
        local: u8,
        generation: u64,
        identity_hash: [u8; 32],
        now: u64,
    ) -> bool {
        self.live(now).is_ok()
            && &self.policy == policy
            && self.membership.hash() == membership.hash()
            && self.local == local
            && self.membership.permits(local, generation, identity_hash)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open<F, V, C>(
        path: &Path,
        owner: u32,
        local: u8,
        generation: u64,
        identity_hash: [u8; 32],
        binding: &[u8],
        membership: VerifiedMembership,
        policy: VerifiedNetworkContext,
        now: u64,
        fence: &mut F,
        verify: V,
        check_ack: C,
    ) -> io::Result<Self>
    where
        F: Fence,
        V: FnMut(&[u8], u64) -> io::Result<VerifiedEvent>,
        C: AckChecker,
    {
        membership.check_current(&policy, now).map_err(|_| bad())?;
        if !membership.permits(local, generation, identity_hash) {
            return Err(bad());
        }
        // `open` re-verifies every commit and installs the fence before returning.
        // Replay forbids validating a stored foreign ACK (tag 4) under the
        // local authority: the checker receives `Some(peer)` for tag 4
        // and `None` for the local ACKs (tags 3/7).
        let log = RevocationLog::open(
            path,
            owner,
            policy.net_id(),
            local,
            generation,
            binding,
            fence,
            verify,
            check_ack,
        )?;
        Ok(Self {
            log,
            membership,
            policy,
            local,
            rounds: BTreeMap::new(),
            frozen: false,
            clock_floor: now,
        })
    }
    /// Borrow the exact replayed log only while the caller holds the outer
    /// serialization gate. This read-only view is not an admission decision.
    pub fn log(&self) -> &RevocationLog {
        &self.log
    }
    pub fn state(&self) -> State {
        if self.frozen {
            State::Frozen
        } else {
            State::Reconciling
        }
    }
    pub fn freeze(&mut self) {
        self.frozen = true;
        self.rounds.clear();
    }
    fn live(&mut self, now: u64) -> io::Result<()> {
        if self.frozen || self.log.reconciliation_conflict() {
            return Err(bad());
        }
        if now < self.clock_floor {
            self.freeze();
            return Err(bad());
        }
        self.clock_floor = now;
        if self.membership.check_current(&self.policy, now).is_err() {
            // An expired or invalid policy must not become current again when
            // the caller's wall clock moves backwards.
            self.freeze();
            return Err(bad());
        }
        Ok(())
    }
    /// Start a fresh challenge for one signed member. The nonce is generated by
    /// OpenSSL, never selected by the remote or reused from persisted responses.
    pub fn begin(&mut self, peer: u8, now: u64) -> io::Result<Vec<u8>> {
        self.live(now)?;
        // One in-flight challenge per peer. Replacing a round would let an old
        // transport invalidate or complete a newer transport's challenge.
        if self.rounds.contains_key(&peer) {
            return Err(bad());
        }
        let member = self
            .membership
            .body()
            .members
            .iter()
            .find(|m| m.core == peer && peer != self.local)
            .ok_or_else(bad)?;
        let mut nonce = [0; 32];
        rand_bytes(&mut nonce).map_err(|_| bad())?;
        let mut entries = Vec::new();
        let mut frontier = Vec::new();
        for n in self.log.reconciliation_namespaces()? {
            let high = self.log.reconciliation_high(n)?;
            entries.push(RequestEntry {
                namespace: ns(n),
                high,
            });
            frontier.push((ns(n), high));
        }
        let request = Request {
            net: self.policy.net_id(),
            membership: self.membership.hash(),
            peer,
            generation: member.identity_generation,
            nonce,
            entries,
        };
        let bytes = request.encode().map_err(|_| bad())?;
        self.rounds.insert(peer, PeerRound {
            request,
            response: None,
            grant_until: 0,
            grant_hash: [0; 32],
            frontier,
        });
        Ok(bytes)
    }
    /// Authenticated, root-delegated CoreOperational dual signatures are mandatory.
    /// `peer` is the current directory/status proof, not a raw peer declaration;
    /// the integrator must bind this round to its actual authenticated channel.
    /// `grants` must independently establish latest, non-revoked authorization.
    pub fn accept(
        &mut self,
        raw: &[u8],
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        utc: u64,
        mono: Instant,
    ) -> io::Result<()> {
        self.live(utc)?;
        if peer.policy() != &self.policy {
            return Err(bad());
        }
        peer.check_current(utc, mono).map_err(|_| bad())?;
        let id = peer.core_id();
        let grant = grants.current(id, utc)?;
        let member = self
            .membership
            .body()
            .members
            .iter()
            .find(|m| m.core == id && id != self.local)
            .ok_or_else(bad)?;
        if peer.identity().object_id() != member.identity_hash
            || peer.endpoints().body().identity_generation != member.identity_generation
        {
            return Err(bad());
        }
        let round = self.rounds.get(&id).ok_or_else(bad)?;
        if round.response.is_some() {
            return Err(bad());
        }
        let envelope = wire::SignedResponse::decode(raw).map_err(|_| bad())?;
        let response = Response::decode(&envelope.tbs).map_err(|_| bad())?;
        if response.peer != id
            || response.generation != member.identity_generation
            || response.request_hash != sha256(&round.request.encode().map_err(|_| bad())?)
        {
            return Err(bad());
        }
        let issuer = grant.issuer_record();
        let (start, end) = grant.validity();
        if grant.net_id() != self.policy.net_id()
            || grant.root_fingerprint() != self.policy.root_key_fingerprint()
            || issuer.authority != (Authority::CoreOperationalKey { core_id: id })
            || issuer.scope != crate::management::IssuerScope::default()
            || utc < start
            || utc >= end
        {
            return Err(bad());
        }
        let msg = response.signing_input().map_err(|_| bad())?;
        let ed = PKey::public_key_from_der(&issuer.ed25519_public_key_der).map_err(|_| bad())?;
        let pq = PKey::public_key_from_der(&issuer.mldsa_public_key_der).map_err(|_| bad())?;
        if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) {
            return Err(bad());
        }
        for (k, sig) in [(&ed, envelope.ed.as_slice()), (&pq, envelope.pq.as_slice())] {
            let mut v = Verifier::new_without_digest(k).map_err(|_| bad())?;
            if !v.verify_oneshot(sig, &msg).map_err(|_| bad())? {
                return Err(bad());
            }
        }
        for entry in &response.entries {
            if entry.namespace.net != self.policy.net_id() {
                return Err(bad());
            }
            let requested = round
                .request
                .entries
                .binary_search_by_key(&entry.namespace, |e| e.namespace)
                .ok()
                .map_or(0, |i| round.request.entries[i].high);
            if entry.overlap != requested.min(entry.high) {
                return Err(bad());
            }
            if self
                .log
                .reconciliation_checkpoint(key(entry.namespace), entry.overlap)?
                != entry.overlap_checkpoint
            {
                self.freeze();
                return Err(bad());
            }
            // The signed `checkpoint` is the peer's full prefix hash up to
            // its advertised `high`. Validate it whenever the local log
            // already covers that bound, so a divergent signed prefix is
            // caught at accept time; when local high < peer high the
            // unseen suffix cannot be verified yet and no local prefix is
            // required (the later import/readiness checks re-verify once
            // the local log catches up).
            if self.log.reconciliation_high(key(entry.namespace))? >= entry.high
                && self
                    .log
                    .reconciliation_checkpoint(key(entry.namespace), entry.high)?
                    != entry.checkpoint
            {
                self.freeze();
                return Err(bad());
            }
        }
        // The frontier in effect for this exact round — not the live log —
        // bounds what a response may claim: every entry's `overlap` must stay
        // at or below the frontier that was committed into this round's
        // `request_hash` at `begin`. A namespace this coordinator never
        // requested resolves to frontier 0, so no positive `overlap` on it
        // can pass. This is redundant with the `requested` check above
        // while both slices agree, and is the check that keeps a response
        // compatible if the two ever diverge: a frontier/identity mismatch
        // (different length, different namespace order, or a high that is
        // not `request.entries[i].high`) makes EVERY entry fail the bound
        // (the `frontier` variable is `false` in that case, and `!false`
        // rejects), so a peer cannot benefit from any such divergence.
        // `frontier` here is purely a point-in-time a-priori bound; it is
        // never re-read from the live log inside `accept`.
        let frontier = round.frontier.len() == round.request.entries.len()
            && round
                .frontier
                .iter()
                .zip(round.request.entries.iter())
                .all(|((n, high), e)| *n == e.namespace && *high == e.high)
            && response.entries.iter().all(|entry| {
                round
                    .frontier
                    .binary_search_by_key(&entry.namespace, |(n, _)| *n)
                    .ok()
                    .map_or(0, |i| round.frontier[i].1)
                    >= entry.overlap
            });
        if !frontier {
            return Err(bad());
        }
        let round = self.rounds.get_mut(&id).ok_or_else(bad)?;
        round.response = Some(response);
        round.grant_until = end;
        round.grant_hash = grant_hash(&grant);
        Ok(())
    }
    /// Return bounded, ordered namespace pull cursors for an accepted summary.
    /// A cursor is `(namespace, next_sequence, advertised_high)`. The peer and
    /// its current authority must be revalidated by the channel owner before
    /// every pull; a signed summary is not a historical inclusion proof.
    pub fn missing(&mut self, peer: u8, now: u64) -> io::Result<Vec<(Namespace, u64, u64)>> {
        self.live(now)?;
        let round = self.rounds.get(&peer).ok_or_else(bad)?;
        if now >= round.grant_until {
            return Err(bad());
        }
        let response = round.response.as_ref().ok_or_else(bad)?;
        let mut missing = Vec::new();
        for entry in &response.entries {
            let high = self.log.reconciliation_high(key(entry.namespace))?;
            if high < entry.high {
                missing.push((
                    entry.namespace,
                    high.checked_add(1).ok_or_else(bad)?,
                    entry.high,
                ));
            }
        }
        Ok(missing)
    }
    /// Sign a response using the exact root-authorized CoreOperational key pair.
    /// The caller must authenticate the requester's actual Core channel and
    /// independently check this grant is still current and not revoked. This
    /// method supplies neither a channel proof nor anti-rollback authority.
    pub fn signed_response_for(
        &mut self,
        request: &[u8],
        now: u64,
        grant: &VerifiedIssuerAuthorization,
        ed_der: &[u8],
        pq_der: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.live(now)?;
        let record = grant.issuer_record();
        let (start, end) = grant.validity();
        if grant.net_id() != self.policy.net_id()
            || grant.root_fingerprint() != self.policy.root_key_fingerprint()
            || record.authority
                != (Authority::CoreOperationalKey {
                    core_id: self.local,
                })
            || record.scope != crate::management::IssuerScope::default()
            || now < start
            || now >= end
        {
            return Err(bad());
        }
        let ed = PKey::private_key_from_der(ed_der).map_err(|_| bad())?;
        let pq = PKey::private_key_from_der(pq_der).map_err(|_| bad())?;
        if !ed.is_a(KeyType::ED25519)
            || !pq.is_a(KeyType::ML_DSA_65)
            || ed.public_key_to_der().map_err(|_| bad())? != record.ed25519_public_key_der
            || pq.public_key_to_der().map_err(|_| bad())? != record.mldsa_public_key_der
        {
            return Err(bad());
        }
        let response = self.response_for(request, now)?;
        let input = response.signing_input().map_err(|_| bad())?;
        let ed_sig = Signer::new_without_digest(&ed)
            .and_then(|mut s| s.sign_oneshot_to_vec(&input))
            .map_err(|_| bad())?;
        let pq_sig = Signer::new_without_digest(&pq)
            .and_then(|mut s| s.sign_oneshot_to_vec(&input))
            .map_err(|_| bad())?;
        wire::SignedResponse {
            tbs: response.encode().map_err(|_| bad())?,
            ed: ed_sig,
            pq: pq_sig,
        }
        .encode()
        .map_err(|_| bad())
    }
    /// Import one next missing current-authorized event explicitly referenced by a
    /// signed peer summary. Historical/retired key events cannot enter here.
    /// The event verifier and ACK checker must consult current authenticated status.
    /// receive() persists and fences before ACK; caller holds the shared gate.
    pub fn import<F, A, C>(
        &mut self,
        peer: u8,
        event: &VerifiedEvent,
        now: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        F: Fence,
        A: AckSigner,
        C: AckChecker,
    {
        self.live(now)?;
        let candidate = event.candidate();
        let namespace = ns(candidate.namespace);
        let round = self
            .rounds
            .get(&peer)
            .and_then(|r| r.response.as_ref())
            .ok_or_else(bad)?;
        let target = round
            .entries
            .binary_search_by_key(&namespace, |e| e.namespace)
            .ok()
            .map(|i| round.entries[i].high)
            .ok_or_else(bad)?;
        let high = self.log.reconciliation_high(candidate.namespace)?;
        if candidate.seq.raw() != high.checked_add(1).ok_or_else(bad)?
            || candidate.seq.raw() > target
        {
            return Err(bad());
        }
        // Only a successful `receive` commits, and only for the namespace
        // this peer's own summary named (`target` above): exactly one
        // namespace moves `high` -> `high + 1`. `Conflict`/`Err` freeze the
        // whole owner, and the `accept` overlapping-checkpoint mismatch keeps
        // freezing exactly as before. The post-commit high check below
        // (`reconciliation_high == high + 1`) is the fail-closed proof that
        // exactly that namespace moved; no bookkeeping of any kind is
        // rewritten after it.
        match self.log.receive(event, now, fence, signer, check_ack) {
            Ok(Receive::Conflict) => {
                self.freeze();
                Ok(Receive::Conflict)
            }
            Ok(v) => {
                // Fail-closed proof that this commit moved exactly the
                // namespace the peer's summary named, by exactly one:
                // post-commit `high + 1`. Nothing else is rewritten here.
                match self.log.reconciliation_high(candidate.namespace)? {
                    h if h == high.checked_add(1).ok_or_else(bad)? => {}
                    _ => {
                        self.freeze();
                        return Err(bad());
                    }
                }
                // Keep every round untouched, including the importing
                // peer's. `frontier` is the immutable `begin`/`accept`
                // snapshot signed into `request_hash`; advancing,
                // re-anchoring or stale-retaining on it would invalidate
                // other peers' signed targets and pending offers. Pending
                // EVENTs other peers already sent live in the owner
                // session layer (ReconcileSession pending dimension), which
                // Coordinator cannot see or judge: the owner discards a
                // conflicting session from its own state and retires its
                // round via `disconnected(peer)`/`peer_changed(peer)`.
                // A retained round cannot fake readiness either:
                // `readiness` requires local high >= signed target and
                // re-verifies every checkpoint and current grant.
                Ok(v)
            }
            Err(e) => {
                self.freeze();
                Err(e)
            }
        }
    }
    /// Evaluate under the same gate immediately before each authorization. Caller
    /// supplies a fresh CorePeer for every member and rechecks latest grant status.
    /// Repeated observation alone does not produce a durable readiness token.
    pub fn readiness(
        &mut self,
        utc: u64,
        mono: Instant,
        peers: &[CorePeer<'_>],
        grants: &impl CurrentPeerGrant,
    ) -> io::Result<State> {
        self.live(utc)?;
        if self.log.ack_delivery_pending() {
            // Explicit gate: an unconfirmed tag-6 delivery obligation
            // (any peer) denies readiness even when summaries match.
            return Err(bad());
        }
        if self.log.local_gap_or_conflict() {
            return Err(bad());
        }
        let members = &self.membership.body().members;
        // Single-Core operation must not bypass the local Core's independent
        // current, non-revoked operational authorization.
        let local = grants.current(self.local, utc)?;
        let record = local.issuer_record();
        if local.net_id() != self.policy.net_id()
            || local.root_fingerprint() != self.policy.root_key_fingerprint()
            || record.authority
                != (Authority::CoreOperationalKey {
                    core_id: self.local,
                })
            || record.scope != crate::management::IssuerScope::default()
            || utc < local.validity().0
            || utc >= local.validity().1
        {
            return Err(bad());
        }
        if members.len() == 1 {
            if !peers.is_empty() {
                return Err(bad());
            }
            return Ok(State::ReadySingleCore);
        }
        if peers.len() != members.len() - 1 {
            return Err(bad());
        }
        let mut seen = BTreeMap::new();
        for peer in peers {
            if peer.policy() != &self.policy {
                return Err(bad());
            }
            peer.check_current(utc, mono).map_err(|_| bad())?;
            let id = peer.core_id();
            let m = members
                .iter()
                .find(|m| m.core == id && id != self.local)
                .ok_or_else(bad)?;
            if peer.identity().object_id() != m.identity_hash
                || peer.endpoints().body().identity_generation != m.identity_generation
                || seen.insert(id, ()).is_some()
            {
                return Err(bad());
            }
            let round = self.rounds.get(&id).ok_or_else(bad)?;
            let response = round.response.as_ref().ok_or_else(bad)?;
            let current = grants.current(id, utc)?;
            let record = current.issuer_record();
            if utc >= round.grant_until
                || utc < current.validity().0
                || utc >= current.validity().1
                || current.net_id() != self.policy.net_id()
                || current.root_fingerprint() != self.policy.root_key_fingerprint()
                || record.authority != (Authority::CoreOperationalKey { core_id: id })
                || record.scope != crate::management::IssuerScope::default()
                || grant_hash(&current) != round.grant_hash
            {
                return Err(bad());
            }
            for entry in &response.entries {
                let n = key(entry.namespace);
                if self.log.reconciliation_high(n)? < entry.high {
                    return Err(bad());
                }
                if self.log.reconciliation_checkpoint(n, entry.high)? != entry.checkpoint {
                    self.freeze();
                    return Err(bad());
                }
            }
        }
        Ok(State::Ready)
    }
    /// Receive an independently verified current event while holding the shared
    /// gate. Its durable commit changes what peers must reconcile; invalidate all
    /// previous rounds before touching the log. Any failure freezes this owner.
    pub fn receive<F, A, C>(
        &mut self,
        event: &VerifiedEvent,
        now: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        F: Fence,
        A: AckSigner,
        C: AckChecker,
    {
        self.live(now)?;
        self.rounds.clear();
        match self.log.receive(event, now, fence, signer, check_ack) {
            Ok(Receive::Conflict) => {
                self.freeze();
                Ok(Receive::Conflict)
            }
            Ok(result) => Ok(result),
            Err(error) => {
                self.freeze();
                Err(error)
            }
        }
    }
    /// List durable commits that still require re-fencing and a persisted ACK.
    /// The caller holds the same serialization gate as admission and mutation.
    pub fn pending_acks(&mut self, now: u64) -> io::Result<Vec<[u8; 32]>> {
        self.live(now)?;
        self.log.pending_acks()
    }
    fn member_peer(&self, peer: u8) -> io::Result<()> {
        if peer == self.local {
            return Err(bad());
        }
        if !self
            .membership
            .body()
            .members
            .iter()
            .any(|m| m.core == peer)
        {
            return Err(bad());
        }
        Ok(())
    }
    /// Durably record a foreign ACK envelope from `peer` for a committed
    /// digest. `peer` is the ACK signer/receiver (a current member,
    /// `peer != local`); it is NOT the event issuer — any Core can relay
    /// committed events. The event is committed locally (log finds the
    /// digest) and the caller binds the checked signature to the current
    /// peer grant inside `check_ack`. Exact duplicates are idempotent.
    /// A refreshed valid ACK supersedes stored bytes. Any failure freezes
    /// the owner and closes the gate; caller holds the gate.
    pub fn note_ack_accepted<C>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        foreign_ack: &[u8],
        now: u64,
        check_ack: &mut C,
    ) -> io::Result<()>
    where
        C: AckChecker,
    {
        self.live(now)?;
        self.member_peer(peer)?;
        match self
            .log
            .note_ack_accepted(peer, digest, foreign_ack, check_ack)
        {
            Ok(()) => Ok(()),
            Err(error) => {
                self.freeze();
                Err(error)
            }
        }
    }
    /// Persist the outgoing ACK delivery obligation for `(peer, digest)`
    /// BEFORE the first ACK emission attempt. `peer` is the intended
    /// recipient transport core, never the event issuer. The digest must
    /// name a locally committed event with a stored local ACK; a peer
    /// already confirmed via tag-5 is rejected. Any failure freezes the
    /// owner and closes the gate; caller holds the gate.
    pub fn note_ack_delivery<C>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        now: u64,
        check_ack: &mut C,
    ) -> io::Result<()>
    where
        C: AckChecker,
    {
        self.live(now)?;
        self.member_peer(peer)?;
        match self.log.note_ack_delivery(peer, digest, check_ack) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.freeze();
                Err(error)
            }
        }
    }
    /// Durably record that `peer` echoed ACKED for our stored local ACK of
    /// a committed digest. Requires a prior tag-6 registration for the
    /// exact `(peer, digest)`; an unsolicited ACKED is rejected. Exact
    /// duplicates are idempotent. Any failure freezes the owner and
    /// closes the gate; caller holds the gate.
    pub fn note_ack_received(&mut self, peer: u8, digest: [u8; 32], now: u64) -> io::Result<()> {
        self.live(now)?;
        self.member_peer(peer)?;
        match self.log.note_ack_received(peer, digest) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.freeze();
                Err(error)
            }
        }
    }
    /// Whether a foreign ACK from `peer` for a committed digest is durably
    /// stored, returning its exact bytes. Bounded point query; `None` also
    /// for unknown digests. Caller holds the gate.
    pub fn ack_accepted(
        &mut self,
        peer: u8,
        digest: &[u8; 32],
        now: u64,
    ) -> io::Result<Option<Vec<u8>>> {
        self.live(now)?;
        Ok(self.log.ack_accepted(peer, digest).map(ToOwned::to_owned))
    }
    /// Whether `peer`'s ACKED receipt for a committed digest is durably
    /// stored. Bounded point query; `false` also for unknown digests.
    /// Caller holds the gate.
    pub fn acked_received(&mut self, peer: u8, digest: &[u8; 32], now: u64) -> io::Result<bool> {
        self.live(now)?;
        Ok(self.log.acked_received(peer, digest))
    }
    /// Bounded snapshot of UNCONFIRMED outgoing ACK delivery obligations
    /// for `peer` (tag-6 not yet cleared by tag-5), in deterministic order,
    /// each paired with its exact stored local ACK bytes. At most `limit`
    /// entries; `limit` must be in `1..=8`. Never returns the whole log.
    /// Caller holds the gate.
    pub fn pending_ack_delivery(
        &mut self,
        peer: u8,
        limit: usize,
        now: u64,
    ) -> io::Result<Vec<([u8; 32], Vec<u8>)>> {
        self.live(now)?;
        self.member_peer(peer)?;
        self.log.pending_ack_delivery(peer, limit)
    }
    /// Whether any unconfirmed outgoing ACK delivery obligation exists
    /// (any peer). Cheap readiness gate; the caller must also drain
    /// [`Self::next_ack_recovery`] before the stream may report DONE, so
    /// pre-tag6 local ACKs that were never registered as tag-6 cannot
    /// silently survive. Caller holds the gate.
    pub fn ack_delivery_pending(&mut self, now: u64) -> io::Result<bool> {
        self.live(now)?;
        Ok(self.log.ack_delivery_pending())
    }
    /// Commit (ledger) generation at which `digest` was committed.
    /// Needed by the session layer to bind a local ACK to its
    /// (namespace, seq, generation). `Err` for unknown digests.
    /// Caller holds the gate.
    pub fn local_ack_generation(&mut self, digest: [u8; 32], now: u64) -> io::Result<u64> {
        self.live(now)?;
        self.log.local_ack_generation(digest)
    }
    /// Next single ACK-recovery candidate for `peer`, or `None`.
    ///
    /// Only after `accept` has authenticated this peer's round and stored
    /// its signed `round.response` (immutable for the round; a missing or
    /// unaccepted round is an error, never an empty result). The signed
    /// entries are translated to `(namespace, advertised_high)` summaries
    /// and handed to the log, which scans locally committed events in
    /// deterministic order — including commits that have no local ACK
    /// yet (crash gap) — skips digests already confirmed by this peer
    /// (`acked_received(peer, digest)`), keeps only events whose
    /// `(namespace, seq)` is at or below the advertised high for that
    /// namespace, and returns the FIRST match only. No `peer == issuer`
    /// assumption: `peer` is the transport core that signed the summary,
    /// any Core can relay committed events. Sessions PULL the event,
    /// `renew_ack` it, and the stream does not re-import.
    ///
    /// This is the migration/backfill path for pre-tag6 local ACKs: a
    /// stored ACK that was never registered as a tag-6 obligation is
    /// invisible to `pending_ack_delivery` but still appears here when
    /// the peer's signed summary advertises the namespace — so it must
    /// be drained before DONE. Never a whole-history `Vec`. A local
    /// missing ACK (`pending_acks`) does NOT block this query: `live`
    /// only checks frozen/conflict/membership.
    pub fn next_ack_recovery(
        &mut self,
        peer: u8,
        now: u64,
    ) -> io::Result<Option<(Namespace, u64, [u8; 32])>> {
        self.live(now)?;
        self.member_peer(peer)?;
        let round = self.rounds.get(&peer).ok_or_else(bad)?;
        let response = round.response.as_ref().ok_or_else(bad)?;
        if now >= round.grant_until {
            return Err(bad());
        }
        // Summaries come from the authenticated signed response: peer
        // advertises namespace seqs <= entry.high. Bound the scan input
        // to the log's own limit to avoid unbounded allocations.
        // An empty summary is a normal authenticated round (a peer with
        // no namespaces to advertise, e.g. a fresh log): there is no
        // ACK-recovery candidate to find, exactly like `missing`
        // returning no cursors for it. It must not fail closed here —
        // the stream polls this before DONE on every AwaitEvent round,
        // so treating empty as an error poisons the owner on the first
        // reconciliation with any fresh peer. Oversized summaries stay
        // errors.
        if response.entries.is_empty() {
            return Ok(None);
        }
        if response.entries.len() > wire::MAX_NAMESPACES {
            return Err(bad());
        }
        let mut summaries = Vec::with_capacity(response.entries.len());
        for entry in &response.entries {
            if entry.namespace.net != self.policy.net_id() || entry.high == 0 {
                return Err(bad());
            }
            summaries.push((key(entry.namespace), entry.high));
        }
        // Chunked to respect the log's `summaries.len() <= 64` bound
        // without dropping namespaces: evaluate every chunk and keep
        // the globally smallest `(namespace, seq, digest)` candidate,
        // preserving the log's deterministic commit-map order across
        // chunk boundaries (not first-chunk-wins).
        let mut best: Option<(NamespaceKey, u64, [u8; 32])> = None;
        for chunk in summaries.chunks(64) {
            let Some((n, seq, digest)) = self.log.ack_recovery_candidate(peer, chunk)? else {
                continue;
            };
            // The candidate is covered by construction; the explicit
            // covered/acked_received recheck below is the fail-closed
            // proof against a misbehaving accessor.
            // Fail-closed: the candidate must be a locally committed
            // event actually covered by the signed summary, and the
            // peer must not already have confirmed it.
            let covered = chunk.iter().any(|(ns, high)| *ns == n && seq <= *high);
            if !covered || self.log.acked_received(peer, &digest) {
                return Err(bad());
            }
            let cand = (n, seq, digest);
            if best.is_none_or(|b| cand < b) {
                best = Some(cand);
            }
        }
        Ok(best.map(|(n, seq, digest)| (ns(n), seq, digest)))
    }
    /// Re-fence and persist a missing ACK after a crash. ACKs do not change
    /// namespace checkpoints; any failure still freezes the gate.
    pub fn retry_ack<F, A, C>(
        &mut self,
        digest: [u8; 32],
        now: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        F: Fence,
        A: AckSigner,
        C: AckChecker,
    {
        self.live(now)?;
        match self.log.retry_ack(digest, fence, signer, check_ack) {
            Ok(result) => Ok(result),
            Err(error) => {
                self.freeze();
                Err(error)
            }
        }
    }
    /// Refresh the local ACK for `digest` under current grants. If a
    /// stored ACK exists, its FenceState is preserved with NO refence
    /// and the signer is called at most once (single sign/poll). If no
    /// local ACK exists (crash gap), it fences via `fence` then signs
    /// once, exactly like `retry_ack`. Returns the exact stored local
    /// ACK bytes persisted as tag 7 (or tag 3 for a first ACK). Any
    /// failure freezes the owner and closes the gate; caller holds it.
    pub fn renew_ack<F, A, C>(
        &mut self,
        digest: [u8; 32],
        now: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        F: Fence,
        A: AckSigner,
        C: AckChecker,
    {
        self.live(now)?;
        match self.log.renew_ack(digest, fence, signer, check_ack) {
            Ok(result) => Ok(result),
            Err(error) => {
                self.freeze();
                Err(error)
            }
        }
    }
    /// Fetch only a single bounded durable envelope, not a claimed event.
    pub fn event(&mut self, namespace: Namespace, seq: u64, now: u64) -> io::Result<Vec<u8>> {
        self.live(now)?;
        self.log.reconciliation_event(key(namespace), seq)
    }
    /// Local missing ranges inside one previously observed namespace. An
    /// unknown namespace is an error, never an empty result: absence alone
    /// is not network completeness, so this is a re-pull query for the
    /// session owner and never a readiness input. Caller holds the gate.
    pub fn gaps(
        &mut self,
        namespace: Namespace,
        now: u64,
    ) -> io::Result<Vec<crate::v4_revoke_index::SeqRange>> {
        self.live(now)?;
        self.log.gaps(key(namespace))
    }
    /// Invalidate all previous rounds before an external admission-affecting
    /// authority, membership, log, or transport change. Owner must close gate.
    pub fn invalidate(&mut self) {
        self.rounds.clear();
    }
    /// Respond only from this owner's replayed, complete durable log. A caller
    /// must authenticate the requester and sign the result with the local grant.
    pub fn response_for(&mut self, request: &[u8], now: u64) -> io::Result<Response> {
        self.live(now)?;
        response_for(
            &self.log,
            request,
            &self.membership,
            &self.policy,
            self.local,
            now,
        )
    }
    /// The session owner must invoke this before processing a newly received
    /// revocation or any event that may advance a peer's advertised snapshot.
    /// Closing the gate and beginning a fresh challenge are mandatory.
    pub fn peer_changed(&mut self, peer: u8) {
        self.rounds.remove(&peer);
    }
    /// A disconnect invalidates the peer's whole round, even after success.
    pub fn disconnected(&mut self, peer: u8) {
        self.rounds.remove(&peer);
    }
}
/// Build a response from the actual locally replayed log. The caller must serve
/// this only on an authenticated Core session, sign the returned exact TBS with
/// its authorized dual CoreOperational keys, and serialize against log writes.
pub fn response_for(
    log: &RevocationLog,
    request_bytes: &[u8],
    membership: &VerifiedMembership,
    policy: &VerifiedNetworkContext,
    local: u8,
    now: u64,
) -> io::Result<Response> {
    membership.check_current(policy, now).map_err(|_| bad())?;
    if log.local_gap_or_conflict() {
        return Err(bad());
    }
    let request = Request::decode(request_bytes).map_err(|_| bad())?;
    let member = membership
        .body()
        .members
        .iter()
        .find(|m| m.core == local)
        .ok_or_else(bad)?;
    if request.net != policy.net_id()
        || request.membership != membership.hash()
        || request.peer != local
        || request.generation != member.identity_generation
    {
        return Err(bad());
    }
    let mut entries = Vec::new();
    for n in log.reconciliation_namespaces()? {
        let namespace = ns(n);
        let high = log.reconciliation_high(n)?;
        if high == 0 {
            continue;
        }
        let requested = request
            .entries
            .binary_search_by_key(&namespace, |e| e.namespace)
            .ok()
            .map_or(0, |i| request.entries[i].high);
        let overlap = requested.min(high);
        entries.push(wire::Entry {
            namespace,
            high,
            checkpoint: log.reconciliation_checkpoint(n, high)?,
            overlap,
            overlap_checkpoint: log.reconciliation_checkpoint(n, overlap)?,
        });
    }
    Ok(Response {
        request_hash: sha256(request_bytes),
        peer: local,
        generation: member.identity_generation,
        entries,
    })
}
