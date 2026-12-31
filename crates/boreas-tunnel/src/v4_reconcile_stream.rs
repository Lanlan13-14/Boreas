//! Core reconciliation over the authenticated Next REVOKE stream.
//!
//! This is a candidate wire profile, not a registered production protocol.
//! Both ends of a test or candidate deployment must run this implementation.
//! Only current-authorized events may be imported;
//! there is deliberately no historical-key or peer-asserted trust fallback.
//!
//! The caller MUST hold the same admission/fence/membership serialization gate
//! for construction and every `poll`, and close admission before any failure,
//! disconnect, authority change, or runtime lock poisoning. The shared runtime
//! mutex is not that gate. Never hold the runtime mutex while dropping a
//! session: Drop invalidates the peer round. Drive every session and process
//! disconnects even after a successful round. Re-evaluate `Runtime::current`
//! under the gate immediately before every attachment authorization. Permit at
//! most one locally initiated round per peer; `Runtime` indexes rounds only by
//! peer ID. Creating two owners or dropping an older owner could invalidate the
//! newer round. On any local/remote ledger mutation or authorization change,
//! close the gate, call `Runtime::invalidate`, tear down all affected sessions,
//! and start fresh rounds before considering admission again.
//!
//! Named TLS/HELLO and SessionBridge expose authenticated Core-to-Core paths,
//! but this adapter is not wired into the production listener, scheduler,
//! durable authority owner, or admission gate. Those owners must supply real
//! current evidence and fencing; an Edge, naked stream, or caller-provided
//! boolean cannot replace authenticated Core identity.

#![forbid(unsafe_code)]

use crate::{
    v4_admission::{AdmissionGuard, MonoTime},
    v4_credit::Lane,
    v4_hello_exchange::VerifiedHelloExchange,
    v4_hello_policy::EndpointRole,
    v4_session_bridge::{BridgeError, Event, SessionBridge},
    v4_session_policy::LocalCoreTarget,
    v4_stream::StreamId,
    ws::WsKeepaliveInterval,
};
use boreas_crypto::NodeRole;
use boreas_pki::{
    Authority, VerifiedNetworkContext,
    management::IssuerScope,
    node_directory::{self, CorePeer, VerifiedMembership},
    v4_reconcile::CurrentPeerGrant,
    v4_revocation_ack_check::CheckedAckSignatures,
    v4_revocation_event::{self, VerifiedRevokerKeys},
    v4_revocation_log::{AckChecker, AckSigner, Fence, Receive},
    v4_revocation_runtime::Runtime,
};
use boreas_proto::{
    v4::open::StreamOpen,
    v4_reconcile::{self as wire, Namespace},
    v4_revocation,
};
use openssl::sha::sha256;
use std::{
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const REQUEST: u8 = 1;
const SUMMARY: u8 = 2;
const PULL: u8 = 3;
const EVENT: u8 = 4;
const DONE: u8 = 5;
const ACK: u8 = 6;
const ACKED: u8 = 7;
const HEADER: usize = 5;
const PULL_LEN: usize = 65; // namespace (49 bytes) + seq (8) + reserved (8)
const MAX_SUMMARY: usize =
    wire::MAX_BYTES + 4 + v4_revocation::ED_SIGNATURE_LEN + v4_revocation::PQ_SIGNATURE_LEN;
const MAX_ACK_PACKET: usize = v4_revocation::MAX_ENVELOPE + 32;
const MAX_PULLS: usize = 1024;
const MAX_ROUND: Duration = Duration::from_secs(30);
const ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// Bindings an ACK must match before either side may persist or advance.
/// The three counters must never be conflated (see `OperationalAckSigner`):
/// * `statement.seq == ack.ledger_epoch` is the *signer's* local commit
///   generation in the signer's own log. It is unrelated to the event
///   namespace sequence and, for a foreign ACK, unrelated to our local
///   commit generation (only nonzero + equality is enforced there).
/// * `statement.issuer_authorization_epoch` is the signer's *current* live
///   authority epoch (`revokers.current_namespace(signer, utc).epoch`),
///   never the event namespace's epoch.
/// * The event `Namespace` contributes only its network id here; the event
///   issuer/generation/epoch must not be equated with the transport peer or
///   the ACK signer (a peer may relay any namespace).
#[derive(Clone, Copy)]
struct AckBinding {
    sender: u8,
    receiver: u8,
    digest: [u8; 32],
    namespace: Namespace,
    /// Signer-log commit generation. `Some` for a local ACK (must equal the
    /// committed local generation for the digest), `None` for a foreign ACK
    /// (our local generation must never be compared to a foreign counter).
    ledger_counter: Option<u64>,
    /// Acknowledger identity generation. The wire requires it on `receiver_generation`.
    generation: u64,
    /// Operational issuer generation of the live Revoke grant. It is not the identity generation.
    issuer_generation: u64,
    /// Current live authority epoch of the signer core.
    issuer_epoch: u64,
    grant: (u64, u64),
    now: u64,
}

/// function so the survival rules can be unit-tested without a live session.
/// `pending` is the initiator's outstanding pull; `pulls` is the responder's
/// accepted-REQUEST counter. The responder's one-shot `offered` snapshot is
/// deliberately not consulted: it was stamped before the imported event was
/// committed, so its target reaching `new_high` could only mean the old
/// ledger already had the event. A pre-commit snapshot must never justify
/// surviving the import, and the stale offer/ACK state it implies is retired
/// along with the session.
fn survives_import_decision(
    initiator: bool,
    pending: Option<(Namespace, u64)>,
    pulls: usize,
    namespace: Namespace,
    new_high: u64,
) -> bool {
    if initiator {
        !pending.is_some_and(|(pending_ns, seq)| pending_ns == namespace && seq <= new_high)
    } else {
        // Conservative responder rule: survive only while no REQUEST has
        // been accepted. After the first accepted REQUEST, every durable
        // import retires the responder — covered or not.
        pulls == 0
    }
}

/// Pure check. It never writes phase, output, ledger, or completion state.
/// A non-ACK body, a zero digest, a zero counter, a generation/epoch mismatch,
/// or a grant outside the current window all fail closed.
fn ack_binding_holds(statement: &v4_revocation::Statement, expected: &AckBinding) -> bool {
    let v4_revocation::Body::Ack(ack) = &statement.body else {
        return false;
    };
    expected.digest != [0; 32]
        && expected.generation != 0
        && expected.issuer_epoch != 0
        && (expected.ledger_counter != Some(0))
        && valid_at(expected.grant, expected.now)
        && ack.event_digest == expected.digest
        && statement.net_id == expected.namespace.net
        && statement.issuer_core == expected.sender
        && statement.issuer_generation == expected.issuer_generation
        && statement.issuer_authorization_epoch == expected.issuer_epoch
        && ack.ledger_epoch != 0
        && statement.seq == ack.ledger_epoch
        && expected.ledger_counter.is_none_or(|c| statement.seq == c)
        && ack.receiver_core == expected.receiver
        && ack.receiver_generation == expected.generation
        && statement.not_before >= expected.grant.0
        && statement.expires <= expected.grant.1
        && statement.not_before <= expected.now
        && expected.now < statement.expires
}

fn bad() -> io::Error {
    io::Error::other("reconciliation channel refused")
}
fn round_completed(complete: bool, failed: bool, output_empty: bool, stream_drained: bool) -> bool {
    complete && !failed && output_empty && stream_drained
}
fn ack_completed(complete: bool, pending_ack: bool) -> bool {
    complete && !pending_ack
}

fn valid_at(window: (u64, u64), now: u64) -> bool {
    window.0 <= now && now < window.1
}
fn cap(kind: u8) -> Option<usize> {
    match kind {
        REQUEST => Some(wire::MAX_BYTES),
        SUMMARY => Some(MAX_SUMMARY),
        PULL => Some(PULL_LEN),
        EVENT => Some(v4_revocation::MAX_ENVELOPE),
        ACK => Some(MAX_ACK_PACKET),
        ACKED => Some(32),
        DONE => Some(1),
        _ => None,
    }
}

/// Direction-aware verifier for a foreign ACK received on this live stream.
/// The outer checker supplies the independently authenticated live-status gate;
/// this adapter binds signer identity, current grant, epoch and membership.
pub struct ForeignAckChecker<'a, R, G> {
    pub peer: u8,
    pub now: u64,
    pub membership: &'a VerifiedMembership,
    pub policy: &'a VerifiedNetworkContext,
    pub revokers: &'a R,
    pub grants: &'a G,
}
impl<R: CurrentRevoker, G: CurrentPeerGrant> AckChecker for ForeignAckChecker<'_, R, G> {
    fn check(
        &mut self,
        raw: &[u8],
        digest: [u8; 32],
        expected_core: Option<u8>,
    ) -> io::Result<CheckedAckSignatures> {
        let peer = self.peer;
        if expected_core != Some(peer) {
            return Err(bad());
        }
        let grant = self.grants.current(peer, self.now)?;
        let namespace = self.revokers.current_namespace(peer, self.now)?;
        self.membership
            .check_current(self.policy, self.now)
            .map_err(|_| bad())?;
        let member = self
            .membership
            .body()
            .members
            .iter()
            .find(|m| m.core == peer)
            .ok_or_else(bad)?;
        boreas_pki::v4_revocation_ack_check::check_ack_current(
            raw,
            digest,
            peer,
            member.identity_generation,
            namespace.epoch,
            self.now,
            &grant,
            self.membership,
            self.policy,
        )
        .map_err(|_| bad())
    }
}

/// non-revoked revoker keys and generation/epoch from local authenticated
/// state, never from the event or the remote peer. Called for each import while
/// the admission gate is held. `verify_current` still verifies the envelope.
pub trait CurrentRevoker {
    fn current(
        &self,
        namespace: Namespace,
        utc: u64,
    ) -> io::Result<(VerifiedRevokerKeys, u64, u64)>;
    /// Return this Core's currently root-authorized namespace. It supplies the
    /// ACK issuer-authorization epoch; a caller must not infer that epoch from
    /// the ACK itself or from a long-lived operational key generation.
    fn current_namespace(&self, core: u8, utc: u64) -> io::Result<Namespace>;
}

impl<C: boreas_pki::v4_address_store::Checkpoint> CurrentRevoker
    for boreas_pki::v4_current_authority::AuthorityView<C>
{
    fn current(
        &self,
        namespace: Namespace,
        utc: u64,
    ) -> io::Result<(VerifiedRevokerKeys, u64, u64)> {
        self.revoker(namespace, utc)
    }
    fn current_namespace(&self, core: u8, utc: u64) -> io::Result<Namespace> {
        self.current_revoker_namespace(core, utc)
    }
}

/// Local operational signing keys; public keys are checked against the current
/// root-authorized grant by `Runtime::signed_response_for` on every summary.
pub struct SigningKeys<'a> {
    pub ed_der: &'a [u8],
    pub pq_der: &'a [u8],
}

/// Shared replayed runtime. All users, including the admission owner, must use
/// the same outer serialization gate in addition to this mutex.
pub type SharedRuntime = Arc<Mutex<Runtime>>;

/// Bounded durable-ACK gate handed to a [`ReconcileSession`] by its owner.
///
/// Durable ACK writes are *owner* operations: `RevocationOwner` requires
/// every serialized `Runtime` mutation to pass its checkpoint, anchor
/// and clock gates under its outer serialization lock. The session holds
/// a `SharedRuntime` only to *delegate* that serialization; it must not
/// take the runtime lock on its own for durable writes, and a callback
/// must never re-acquire the owner's outer lock — the owner already
/// holds it while driving the poll, so re-entry would deadlock. This
/// trait is the one narrow channel the session uses instead of locking
/// the runtime for the durable ACK operations:
///
/// * `register_delivery` — tag 6: registration **before** emission. The
///   exact `(peer, digest)` obligation is persisted before any ACK bytes
///   for it are queued. (`Runtime::note_ack_delivery`)
/// * `persist_peer_ack` — tag 4: the exact accepted foreign ACK bytes
///   are persisted **before** queueing `ACKED`
///   (`Runtime::note_ack_accepted`). The owner implementation revalidates
///   ownership (the stored peer) and re-runs the injected
///   `ForeignAckChecker` inside the same locked persist; the session's
///   earlier binding check is never trusted as the persist decision.
/// * `confirm_acked` — tag 5: the `ACKED` receipt is persisted only for
///   the exact `(peer, digest)` previously registered and echoed by
///   the peer that actually accepted the ACK
///   (`Runtime::note_ack_received`). A tag-6 obligation alone never
///   manufactures `ACKED`.
/// * `acked_received` — the bounded durable read the receipt path uses
///   to accept a byte-identical fresh-session duplicate `ACKED`
///   (`Runtime::acked_received`); ownership is revalidated identically.
///
/// Lock ordering: the runtime mutex is acquired *inside* the gate call,
/// in the same order the owner itself uses (owner state lock, then
/// runtime lock), and released before the call returns. The session
/// never locks the runtime for any of these operations and never calls
/// back into the owner. The session remains responsible for the exact
/// stored `(peer, digest)` and for the tag ordering above.
///
/// The production implementation is the owner's inline adapter
/// (`InlineAckGate` in `v4_revocation_owner.rs`), constructed inside
/// `poll_reconciliation` while the owner gate is held around a clone of
/// the shared runtime `Arc` plus the session's stored peer, so a session
/// can never escape the gate by retaining the runtime.
pub trait RuntimeAckGate {
    /// Persist the outgoing delivery obligation for `(peer, digest)`
    /// before any ACK bytes for it are emitted (tag 6). `utc` is the
    /// poll's authorized instant; `check_ack` is the poll-supplied
    /// authenticated local ACK checker.
    fn register_delivery<F: AckChecker>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        utc: u64,
        check_ack: &mut F,
    ) -> io::Result<()>;
    /// Persist the exact accepted foreign ACK bytes for `(peer, digest)`
    /// before queueing `ACKED` (tag 4). `check_ack` is the session-built
    /// `ForeignAckChecker`, re-run by the runtime inside the locked
    /// persist.
    fn persist_peer_ack<F: AckChecker>(
        &mut self,
        peer: u8,
        digest: [u8; 32],
        ack_raw: &[u8],
        utc: u64,
        check_ack: &mut F,
    ) -> io::Result<()>;
    /// Persist the `ACKED` receipt for the exact `(peer, digest)` the
    /// peer echoed (tag 5).
    fn confirm_acked(&mut self, peer: u8, digest: [u8; 32], utc: u64) -> io::Result<()>;
    /// Bounded durable read: is `ACKED` for `(peer, digest)` already
    /// recorded?
    fn acked_received(&mut self, peer: u8, digest: &[u8; 32], utc: u64) -> io::Result<bool>;
}

struct Framer {
    header: [u8; HEADER],
    h: usize,
    body: Vec<u8>,
    len: usize,
}
impl Framer {
    fn new() -> Self {
        Self {
            header: [0; HEADER],
            h: 0,
            body: Vec::new(),
            len: 0,
        }
    }
    fn need(&self) -> usize {
        if self.h < HEADER {
            HEADER - self.h
        } else {
            self.len - self.body.len()
        }
    }
    fn push(&mut self, bytes: &[u8]) -> io::Result<Option<(u8, Vec<u8>)>> {
        if bytes.is_empty() || bytes.len() > self.need() {
            return Err(bad());
        }
        if self.h < HEADER {
            self.header[self.h..self.h + bytes.len()].copy_from_slice(bytes);
            self.h += bytes.len();
            if self.h == HEADER {
                self.len =
                    u32::from_be_bytes(self.header[1..].try_into().map_err(|_| bad())?) as usize;
                if self.len == 0 || self.len > cap(self.header[0]).ok_or_else(bad)? {
                    return Err(bad());
                }
                self.body = Vec::with_capacity(self.len);
            }
            return Ok(None);
        }
        self.body.extend_from_slice(bytes);
        if self.body.len() != self.len {
            return Ok(None);
        }
        let kind = self.header[0];
        let body = std::mem::take(&mut self.body);
        self.h = 0;
        self.len = 0;
        Ok(Some((kind, body)))
    }
}
fn packet(kind: u8, bytes: &[u8]) -> io::Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > cap(kind).ok_or_else(bad)? {
        return Err(bad());
    }
    let mut out = Vec::with_capacity(HEADER + bytes.len());
    out.push(kind);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}
fn event_identity(raw: &[u8]) -> io::Result<(Namespace, u64, [u8; 32])> {
    let envelope = v4_revocation::Envelope::decode(raw).map_err(|_| bad())?;
    let statement = v4_revocation::Statement::decode(&envelope.tbs).map_err(|_| bad())?;
    if !matches!(statement.body, v4_revocation::Body::Event(_)) {
        return Err(bad());
    }
    let key: [u8; 16] = statement
        .issuer_key_id
        .as_slice()
        .try_into()
        .map_err(|_| bad())?;
    let namespace = Namespace {
        net: statement.net_id,
        core: statement.issuer_core,
        key,
        generation: statement.issuer_generation,
        epoch: statement.issuer_authorization_epoch,
    };
    if namespace.net == [0; 16]
        || !(1..=16).contains(&namespace.core)
        || key == [0; 16]
        || namespace.generation == 0
        || namespace.epoch == 0
        || statement.seq == 0
    {
        return Err(bad());
    }
    Ok((namespace, statement.seq, sha256(&envelope.tbs)))
}
fn pull_encode(n: Namespace, seq: u64) -> io::Result<Vec<u8>> {
    if n.net == [0; 16]
        || !(1..=16).contains(&n.core)
        || n.key == [0; 16]
        || n.generation == 0
        || n.epoch == 0
        || seq == 0
    {
        return Err(bad());
    }
    let mut b = Vec::with_capacity(PULL_LEN);
    b.extend_from_slice(&n.net);
    b.push(n.core);
    b.extend_from_slice(&n.key);
    b.extend_from_slice(&n.generation.to_be_bytes());
    b.extend_from_slice(&n.epoch.to_be_bytes());
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&[0; 8]);
    Ok(b)
}
fn pull_decode(b: &[u8]) -> io::Result<(Namespace, u64)> {
    if b.len() != PULL_LEN || b[57..65] != [0; 8] {
        return Err(bad());
    }
    let n = Namespace {
        net: b[0..16].try_into().map_err(|_| bad())?,
        core: b[16],
        key: b[17..33].try_into().map_err(|_| bad())?,
        generation: u64::from_be_bytes(b[33..41].try_into().map_err(|_| bad())?),
        epoch: u64::from_be_bytes(b[41..49].try_into().map_err(|_| bad())?),
    };
    let seq = u64::from_be_bytes(b[49..57].try_into().map_err(|_| bad())?);
    if pull_encode(n, seq)?.as_slice() != b {
        return Err(bad());
    }
    Ok((n, seq))
}

/// Independently check the directory peer and its exact *current* operational
/// grant, including the root pin and signature on the endpoints. The membership
/// and grant provider must themselves be latest, rollback-resistant state.
pub(crate) fn check_peer(
    peer: &CorePeer<'_>,
    membership: &VerifiedMembership,
    policy: &VerifiedNetworkContext,
    grants: &impl CurrentPeerGrant,
    utc: u64,
    mono: Instant,
) -> io::Result<()> {
    if peer.policy() != policy {
        return Err(bad());
    }
    peer.check_current(utc, mono).map_err(|_| bad())?;
    membership.check_current(policy, utc).map_err(|_| bad())?;
    let id = peer.core_id();
    let ep = peer.endpoints().body();
    if !membership.permits(id, ep.identity_generation, peer.identity().object_id()) {
        return Err(bad());
    }
    let grant = grants.current(id, utc)?;
    let r = grant.issuer_record();
    let (start, end) = grant.validity();
    if grant.net_id() != policy.net_id()
        || r.authority != (Authority::CoreOperationalKey { core_id: id })
        || r.scope != IssuerScope::default()
        || utc < start
        || utc >= end
    {
        return Err(bad());
    }
    let verified =
        node_directory::verify_endpoints(peer.endpoints().raw(), &grant, membership, policy, utc)
            .map_err(|_| bad())?;
    if verified.hash() != peer.endpoints().hash() {
        return Err(bad());
    }
    Ok(())
}

/// ACK progress for one direction. Verification never touches this value;
/// only an exact match may clear the wait or store the next record.
/// ACK state-machine core shared by the live session and the unit tests.
/// Pure decision logic only: no bridge, runtime, ledger, fence, signer, or
/// grant state is read or written here.
///
/// Why these transitions and no others:
///
/// * `pending` is the one outstanding locally-originated ACK (the digest we
///   just imported and are waiting on our peer to confirm). A new EVENT
///   arriving while `pending` is `Some` is a protocol violation and fails.
///   A receipt clears `pending` only for an exact digest match. `confirmed`
///   holds at most the most-recent confirmed digest, so a duplicate receipt
///   for it is still idempotent while the bound stays at one digest.
/// * On the receiving side, the peer drives one EVENT at a time: our
///   `serving` slot names the one event we currently serve; `accepted` holds
///   the exact body of the one peer ACK we have accepted, making a
///   byte-identical retransmit idempotent; and `next_record` holds that
///   acceptance's ACKED packet until it has been drained from the bridge
///   output. Its true consumption point is the actual wire write: while it
///   is still draining, a conflicting second ACK must fail, and only once
///   the bytes have left through the bridge is the slot released. That is
///   what keeps one `AckExchange` from ever losing or replaying an ACKED.
///   The durable commit itself happens in `Runtime::import` before any of
///   this state moves, so clearing the local slot after drain never loses
///   the durable record.
#[derive(Clone, Eq, PartialEq)]
struct AckExchange {
    pending: Option<([u8; 32], Instant)>,
    confirmed: Option<[u8; 32]>,
    serving: Option<([u8; 32], Namespace, u64, Instant)>,
    /// Full body of the one peer ACK already accepted.
    accepted: Option<Vec<u8>>,
    /// Record produced by that acceptance. Rejection never writes it.
    next_record: Option<Vec<u8>>,
}

impl AckExchange {
    fn new() -> Self {
        Self {
            pending: None,
            confirmed: None,
            serving: None,
            accepted: None,
            next_record: None,
        }
    }

    fn is_duplicate(&self, body: &[u8]) -> bool {
        self.accepted.as_deref() == Some(body)
    }
    /// A repeated identical body is a no-op. The slot is free to store a new
    /// accepted ACK only when nothing is currently being served and the
    /// previous ACKED has already drained; accepting a different body while
    /// its record is still queued or with nothing being served fails closed.
    fn commit_peer(&mut self, body: &[u8], record: Vec<u8>) -> io::Result<()> {
        if self.is_duplicate(body) {
            return Ok(());
        }
        if self.serving.is_none() || self.next_record.is_some() {
            return Err(bad());
        }
        self.next_record = Some(record);
        self.serving = None;
        self.accepted = Some(body.to_vec());
        Ok(())
    }
    /// Release `next_record` only when the flushed output bytes are exactly
    /// that record. This is the sole consumption point, and the byte-exact
    /// match is the proof of correspondence: an ACKED packet queued anywhere
    /// else, or any non-ACKED output, must never clear the slot. The session
    /// calls this exactly once per output, after the bytes have fully left
    /// the bridge. Returns whether the slot was released.
    fn drain_record(&mut self, flushed: &[u8]) -> bool {
        if self.next_record.as_deref() == Some(flushed) {
            self.next_record = None;
            true
        } else {
            false
        }
    }
    /// Commit an EVENT digest that has already been durably imported. A new
    /// digest becomes the single outstanding `pending` and takes over
    /// `confirmed` once its ACKED arrives; a re-delivered digest already
    /// tracked as `pending` or `confirmed` is idempotent.
    fn advance_local(&mut self, digest: [u8; 32], deadline: Instant) -> io::Result<()> {
        if let Some((p, _)) = self.pending {
            if p != digest {
                return Err(bad());
            }
            return Ok(());
        }
        if self.confirmed == Some(digest) {
            // Already fully confirmed; re-delivery is idempotent, and the
            // confirmed digest must stay as the idempotency anchor.
            return Ok(());
        }
        // A new sequential event (or the first): keep the previous
        // confirmed digest while the new one is outstanding. It is the only
        // retained history (at most one pending + one confirmed, never a
        // vector), and keeping it makes a late duplicate ACKED for the old
        // event harmless instead of a protocol error. `commit_receipt`
        // overwrites it once the new ACKED arrives. Role is deliberately
        // not gated here — whether this side is initiator, responder, or
        // Complete depends on the session phase, which this pure exchange
        // does not know. A `debug_assert` on the role would not hold in
        // both roles (an initiator imports EVENTs while a responder serves
        // them), so the role check belongs in the session's match arms.
        self.pending = Some((digest, deadline));
        Ok(())
    }
    /// Clear the wait only after the caller has checked the live grant window.
    /// The last confirmed digest is checked FIRST: a duplicate ACKED for it
    /// is a harmless no-op even while a newer digest is outstanding (the
    /// retained `confirmed` is exactly the one retained history), so it
    /// must not fall into the pending-mismatch failure below. The pending
    /// digest itself promotes to confirmed; any other digest fails closed.
    fn commit_receipt(&mut self, digest: [u8; 32]) -> io::Result<()> {
        if self.confirmed == Some(digest) {
            return Ok(());
        }
        if let Some((pending, _)) = self.pending {
            if digest != pending {
                return Err(bad());
            }
            self.pending = None;
            self.confirmed = Some(digest);
            return Ok(());
        }
        Err(bad())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    AwaitOpen,
    Start,
    AwaitSummary,
    AwaitEvent,
    Serving,
    Complete,
}

/// One sole-owned REVOKE stream. A client pulls from its peer; the peer must
/// independently run the opposite-direction round on a separate session.
/// Each turn is bounded and never waits for network I/O while holding Runtime.
pub struct ReconcileSession {
    bridge: SessionBridge,
    runtime: SharedRuntime,
    peer: u8,
    local: u8,
    policy: VerifiedNetworkContext,
    membership_hash: [u8; 32],
    peer_grant: boreas_pki::management::IssuerRecord,
    local_grant: boreas_pki::management::IssuerRecord,
    peer_grant_validity: (u64, u64),
    local_grant_validity: (u64, u64),
    peer_hop_validity: (u64, u64),
    local_hop_validity: (u64, u64),
    anchor_validity: (u64, u64),
    peer_generation: u64,
    local_generation: u64,
    peer_identity: [u8; 32],
    local_identity: [u8; 32],
    epoch: Instant,
    mono_base: MonoTime,
    last_mono: Instant,
    last_utc: u64,
    deadline: Instant,
    phase: Phase,
    id: Option<StreamId>,
    framer: Framer,
    output: Option<(Vec<u8>, usize)>,
    pending: Option<(Namespace, u64)>,
    offered: Vec<(Namespace, u64)>,
    pulls: usize,
    ack: AckExchange,
    /// Outstanding durable-ACK recovery pull: `(namespace, seq, digest)`
    /// from `Runtime::next_ack_recovery`. Set when the recovery PULL is
    /// issued; cleared when its EVENT has been renewed and ACKed. It
    /// never counts as an import.
    recovery_pending: Option<(Namespace, u64, [u8; 32])>,
    initiator: bool,
    failed: bool,
    imports: u64,
    last_import: Option<(Namespace, u64)>,
}
impl ReconcileSession {
    /// Consume the actual verified HELLO, never an independently supplied pipe.
    /// The caller provides the existing admission guard, target and a fresh pair
    /// of directory proofs from latest signed membership. Initiator supplies a
    /// valid transactional REVOKE open; responder must pass None.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        exchange: VerifiedHelloExchange,
        guard: AdmissionGuard,
        target: LocalCoreTarget,
        keepalive: WsKeepaliveInterval,
        refusal_code: u16,
        runtime: SharedRuntime,
        membership: &VerifiedMembership,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        utc: u64,
        mono: Instant,
        mono_base: MonoTime,
        open: Option<StreamOpen>,
    ) -> io::Result<Self> {
        let policy = exchange.policy();
        check_peer(local, membership, &policy, grants, utc, mono)?;
        check_peer(peer, membership, &policy, grants, utc, mono)?;
        let named = exchange.peer();
        if exchange.local_role() != EndpointRole::Core
            || named.role() != NodeRole::Core
            || named.net_id() != policy.net_id()
            || named.core_id() != Some(peer.core_id())
            || named.node_id() != peer.node_id()
            || named.identity_generation() != peer.endpoints().body().identity_generation
            || local.core_id() == peer.core_id()
            || exchange.ack().granted_classes() & (1 << (Lane::Revoke.code() - 1)) == 0
        {
            return Err(bad());
        }
        if !matches!(guard.class(), crate::v4_admission::Class::Core { core_id, generation }
            if core_id.get() == peer.core_id() && generation.get() == named.identity_generation())
        {
            return Err(bad());
        }
        let anchor_validity = exchange.anchor_validity();
        if !valid_at(anchor_validity, utc) {
            return Err(bad());
        }
        let peer_hop = exchange.verified_core_hop().ok_or_else(bad)?;
        let peer_hop_validity = peer_hop.validity();
        if peer_hop.core_id() != peer.core_id()
            || peer_hop.identity_generation() != named.identity_generation()
            || !valid_at(peer_hop_validity, utc)
        {
            return Err(bad());
        }
        let local_hop = exchange.local_core_hop().ok_or_else(bad)?;
        let local_hop_validity = local_hop.validity();
        if local_hop.core_id() != local.core_id()
            || local_hop.identity_generation() != local.endpoints().body().identity_generation
            || !valid_at(local_hop_validity, utc)
        {
            return Err(bad());
        }
        if open.is_some() != exchange.is_initiator() {
            return Err(bad());
        }
        let peer_id = peer.core_id();
        let mut runtime_guard = runtime.try_lock().map_err(|_| bad())?;
        if !runtime_guard.matches_context(
            &policy,
            membership,
            local.core_id(),
            local.endpoints().body().identity_generation,
            local.identity().object_id(),
            utc,
        ) {
            return Err(bad());
        }
        let local_grant = grants.current(local.core_id(), utc)?;
        let peer_grant = grants.current(peer_id, utc)?;
        let mut bridge = SessionBridge::new(exchange, guard, target, keepalive, refusal_code)
            .map_err(|_| bad())?;
        let initiator = open.is_some();
        let (id, phase) = match open {
            Some(o) if o.class() == Lane::Revoke.code() => {
                let id = bridge.open(o, mono_base).map_err(|_| bad())?;
                (Some(id), Phase::Start)
            }
            Some(_) => return Err(bad()),
            None => (None, Phase::AwaitOpen),
        };
        drop(runtime_guard);
        Ok(Self {
            bridge,
            runtime,
            peer: peer_id,
            local: local.core_id(),
            policy,
            membership_hash: membership.hash(),
            peer_grant: peer_grant.issuer_record(),
            local_grant: local_grant.issuer_record(),
            peer_grant_validity: peer_grant.validity(),
            local_grant_validity: local_grant.validity(),
            peer_hop_validity,
            local_hop_validity,
            anchor_validity,
            peer_generation: peer.endpoints().body().identity_generation,
            local_generation: local.endpoints().body().identity_generation,
            peer_identity: peer.identity().object_id(),
            local_identity: local.identity().object_id(),
            epoch: mono,
            mono_base,
            last_mono: mono,
            last_utc: utc,
            deadline: mono.checked_add(MAX_ROUND).ok_or_else(bad)?,
            phase,
            id,
            framer: Framer::new(),
            output: None,
            pending: None,
            offered: Vec::new(),
            pulls: 0,
            ack: AckExchange::new(),
            recovery_pending: None,
            initiator,
            failed: false,
            imports: 0,
            last_import: None,
        })
    }
    /// Latest instant at which this point-in-time round may be used.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    /// A signed summary alone is not a completed round: the local DONE must
    /// have left the bridge, and the opposite direction must have received its
    /// DONE. The owner checks both directions while holding its gate.
    ///
    /// Durable-ACK recovery gate (anti fake-Ready): recovery is driven by
    /// PULL/EVENT, never by an unsolicited outbox. While a recovery pull is
    /// outstanding (`recovery_pending`), or a local ACK is awaiting its
    /// ACKED receipt (`ack.pending`), the round cannot be completed. The
    /// initiator only queues DONE after `Runtime::next_ack_recovery` has
    /// returned `None` for this peer and no ACK is pending, so a peer that
    /// still considers the event unconfirmed never sees a fake Ready.
    pub(crate) fn completed(&self) -> bool {
        ack_completed(
            round_completed(
                self.phase == Phase::Complete,
                self.failed,
                self.output.is_none(),
                self.id.is_some_and(|id| !self.bridge.pending_output(id)),
            ),
            self.ack.pending.is_some() || self.recovery_pending.is_some(),
        )
    }
    /// Whether this session already failed (`failed` latched by `poll`).
    pub(crate) fn failed(&self) -> bool {
        self.failed
    }
    pub(crate) fn expired(&self, mono: Instant) -> bool {
        mono >= self.deadline
            || self
                .ack
                .pending
                .is_some_and(|(_, deadline)| mono >= deadline)
            || self
                .ack
                .serving
                .is_some_and(|(_, _, _, deadline)| mono >= deadline)
    }
    /// Whether this session still owns an ACK exchange whose delivery or
    /// confirmation is outstanding. This is the owner's ACK-preservation
    /// predicate: dropping the session would drop the durable (already
    /// imported) event's ACK with no scheduler retry path.
    ///
    /// True when any of these holds:
    /// * `ack.pending` — our ACK was sent, its ACKED receipt is outstanding;
    /// * `ack.serving` — we are serving a peer event whose ACK is awaited;
    /// * `ack.next_record` — an accepted peer ACK's ACKED packet is still
    ///   queued for the wire;
    /// * `recovery_pending` — a durable-ACK recovery PULL is outstanding
    ///   and its EVENT/ACK has not yet been confirmed;
    /// * `output` — any packet (in particular a queued ACK/ACKED) has not
    ///   fully drained through the bridge.
    ///
    /// Terminal `ack.confirmed` / `ack.accepted` alone are NOT pending:
    /// they only retain the last digest/body so a duplicate ACKED/ACK is
    /// idempotent. The owner additionally applies its own deadline/TTL
    /// guard on top of this; this predicate reports session state only.
    pub(crate) fn has_pending_ack_delivery(&self, mono: Instant) -> bool {
        if mono >= self.deadline {
            return false;
        }
        let pending = self
            .ack
            .pending
            .is_some_and(|(_, deadline)| mono < deadline);
        let serving = self
            .ack
            .serving
            .is_some_and(|(_, _, _, deadline)| mono < deadline);
        let queued_acked = self.output.as_ref().is_some_and(|(bytes, _)| {
            bytes.first() == Some(&ACKED) && self.ack.next_record.is_some()
        });
        pending
            || serving
            || self.ack.next_record.is_some()
            || queued_acked
            || self.recovery_pending.is_some()
    }
    /// The last digest this session had confirmed by ACKED receipt, if
    /// any. Exposed for owner scheduling decisions; not a proof that
    /// a durable ACK was delivered.
    #[allow(dead_code)]
    pub(crate) fn confirmed_digest(&self) -> Option<[u8; 32]> {
        self.ack.confirmed
    }

    /// Owner-local change detector; not a readiness or authorization proof.
    pub(crate) fn import_count(&self) -> u64 {
        self.imports
    }
    /// The exact namespace/sequence this session most recently imported.
    /// `None` until the first successful durable EVENT import.
    pub(crate) fn last_import(&self) -> Option<(boreas_proto::v4_reconcile::Namespace, u64)> {
        self.last_import
    }
    /// Whether this session can still safely absorb a durable import that
    /// raises `namespace` to `new_high` without replaying stale state.
    ///
    /// Responder (`!initiator`): survives only while no REQUEST has been
    /// accepted (`pulls == 0`). Before that, a later summary is still
    /// generated from the live log, so it absorbs the raise safely. Once a
    /// REQUEST was accepted, `offered` is a one-shot snapshot stamped
    /// before the new event was committed; the responder ALWAYS retires
    /// after that point, whether the snapshot nominally covers the changed
    /// namespace (`target >= new_high`) or not. A covered target would mean
    /// the old ledger already held the event, which is exactly the stale
    /// offer/ACK state this rule exists to discard, so it is never allowed
    /// to prove survival.
    ///
    /// Initiator: survives unless its current `pending` event was already
    /// committed by another peer, i.e. `pending == Some((changed_ns, seq))`
    /// with `seq <= new_high` — replaying/acking that event is unsafe. A
    /// pending event outside the changed namespace, or with a later sequence,
    /// does not collide and survives.
    ///
    /// The importer's own ACK pair is explicitly exempted by its Owner, so
    /// this predicate deliberately has no ACK special case.
    pub(crate) fn survives_import(
        &self,
        namespace: boreas_proto::v4_reconcile::Namespace,
        new_high: u64,
    ) -> bool {
        survives_import_decision(
            self.initiator,
            self.pending,
            self.pulls,
            namespace,
            new_high,
        )
    }
    fn ensure_live(&mut self, now: MonoTime) -> io::Result<()> {
        if now >= self.bridge.guard_mut().expires_at()
            || !matches!(
                self.bridge.guard_mut().status(),
                crate::v4_admission::AdmissionStatus::Live
            )
        {
            return Err(bad());
        }
        Ok(())
    }

    /// Recheck the actual transport-bound grants and monotonic deadline at the
    /// authorization boundary, not merely on a possibly stale poll result.
    pub(crate) fn recheck(
        &mut self,
        membership: &VerifiedMembership,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        utc: u64,
        mono: Instant,
    ) -> io::Result<()> {
        if self.failed || mono < self.last_mono || utc < self.last_utc || mono >= self.deadline {
            return Err(bad());
        }
        self.last_mono = mono;
        self.last_utc = utc;
        let now = self.elapsed(mono)?;
        self.ensure_live(now)?;
        self.authorize(membership, local, peer, grants, utc, mono)
    }

    /// Authenticate one peer ACK against the event this side already served.
    /// Every binding is checked before any completion state or output changes.
    /// A byte-identical retry of an ACK already accepted is idempotent; any
    /// conflicting ACK fails closed and leaves phase, output, and the next
    /// record untouched. Signatures are checked only after the cheap binding.
    ///
    /// Durable order: the exact accepted bytes are persisted by
    /// `Runtime::note_ack_accepted` (BEFORE queueing the ACKED), and the
    /// ACKED delivery is registered by `Runtime::note_ack_received` only
    /// after the ACKED packet has fully drained. The transport peer may
    /// relay ANY namespace: the event namespace's issuer is never assumed
    /// to be the peer; the ACK signer (the peer) is authenticated against
    /// the peer's live grant and `revokers.current_namespace(peer, utc)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accept_peer_ack<F: Fence, A: AckSigner, G: RuntimeAckGate>(
        &mut self,
        body: &[u8],
        grants: &impl CurrentPeerGrant,
        membership: &VerifiedMembership,
        revokers: &impl CurrentRevoker,
        utc: u64,
        fence: &mut F,
        signer: &mut A,
        ack_gate: &mut G,
    ) -> io::Result<()> {
        let _ = (fence, signer);
        if self.ack.is_duplicate(body) {
            return Ok(());
        }
        let Some((digest, namespace, _seq, _)) = self.ack.serving else {
            return Err(bad());
        };
        if body.len() <= 32 || body[..32] != digest {
            return Err(bad());
        }
        let ack_raw = &body[32..];
        let envelope = v4_revocation::Envelope::decode(ack_raw).map_err(|_| bad())?;
        let statement = v4_revocation::Statement::decode(&envelope.tbs).map_err(|_| bad())?;
        if namespace.net != self.policy.net_id() || !valid_at(self.peer_grant_validity, utc) {
            return Err(bad());
        }
        // The ACK signer is the acknowledging peer; the event namespace
        // issuer may be ANY core (the peer relays), never assumed == peer.
        let peer_ns = revokers.current_namespace(self.peer, utc)?;
        let expected = AckBinding {
            sender: self.peer,
            receiver: self.peer,
            digest,
            namespace,
            // Foreign counter: never compare to our local commit generation;
            // only counter > 0 and stmt.seq == ack.ledger_epoch (predicate).
            ledger_counter: None,
            generation: self.peer_generation,
            issuer_generation: self.peer_grant.issuer_generation,
            issuer_epoch: peer_ns.epoch,
            grant: self.peer_grant_validity,
            now: utc,
        };
        // `event_tbs_digest` only accepts an Event body, so it cannot be applied
        // to this ACK TBS. The served event digest is already bound by the
        // 32-byte prefix and by `ack.event_digest`. Signatures run only after
        // that cheap binding holds.
        if !ack_binding_holds(&statement, &expected) {
            return Err(bad());
        }
        let grant = grants.current(self.peer, utc)?;
        if grant.issuer_record() != self.peer_grant
            || grant.validity() != self.peer_grant_validity
            || !valid_at(grant.validity(), utc)
        {
            return Err(bad());
        }
        let mut checked_foreign = ForeignAckChecker {
            peer: self.peer,
            now: utc,
            membership,
            policy: &self.policy,
            revokers,
            grants,
        };
        checked_foreign.check(ack_raw, digest, Some(self.peer))?;
        // Persist the exact accepted foreign ACK BEFORE queueing ACKED
        // (tag 4), through the owner gate. The gate revalidates the stored
        // peer and re-runs `checked_foreign` inside the locked persist.
        ack_gate.persist_peer_ack(self.peer, digest, ack_raw, utc, &mut checked_foreign)?;
        if !valid_at(self.peer_grant_validity, utc) {
            return Err(bad());
        }
        let record = packet(ACKED, &digest)?;
        if self.output.is_some() {
            return Err(bad());
        }
        let mut exchange = self.ack.clone();
        exchange.commit_peer(body, record.clone())?;
        self.ack = exchange;
        self.output = Some((record, 0));
        Ok(())
    }

    /// Confirm the peer echoed the exact digest of the ACK already sent.
    /// The ACKED is persisted (`Runtime::note_ack_received`) BEFORE
    /// clearing `pending`, and only after the live grant windows and the
    /// exact serving/pending/digest context hold. A byte-identical
    /// duplicate of the already-accepted ACK bytes, or of the already
    /// confirmed ACKED, is idempotent; any other digest fails closed.
    ///
    /// Idempotency after restart: if `ack.pending` is empty but the
    /// runtime already holds the durable tag-5 record for this exact
    /// digest, the duplicate is accepted without re-running the full
    /// serving check; it is never accepted for an arbitrary digest.
    fn accept_ack_receipt<G: RuntimeAckGate>(
        &mut self,
        body: &[u8],
        utc: u64,
        ack_gate: &mut G,
    ) -> io::Result<()> {
        let Some(digest) = body.try_into().ok().filter(|d: &[u8; 32]| *d != [0; 32]) else {
            return Err(bad());
        };
        if !valid_at(self.local_grant_validity, utc) || !valid_at(self.peer_grant_validity, utc) {
            return Err(bad());
        }
        // Require serving/pending/confirmed context or an exact durable
        // accepted record: never accept an arbitrary digest. Byte-identical
        // duplicate of the confirmed ACKED is idempotent via the durable
        // tag-5 record; anything else must name the pending digest.
        let has_context = self.ack.pending.is_some_and(|(d, _)| d == digest)
            || self.ack.confirmed == Some(digest);
        if !has_context {
            // Allow a fresh-session duplicate that names a digest whose
            // ACK was already durably accepted by this peer and whose
            // ACKED is already durably recorded.
            let durable = ack_gate.acked_received(self.peer, &digest, utc)?;
            if !durable {
                return Err(bad());
            }
            self.ack.commit_receipt(digest)
        } else {
            // Persist BEFORE clearing pending (tag 5), through the
            // owner gate. The gate revalidates the stored peer inside
            // the same locked persist.
            ack_gate.confirm_acked(self.peer, digest, utc)?;
            self.ack.commit_receipt(digest)
        }
    }

    fn queue(&mut self, kind: u8, body: &[u8]) -> io::Result<()> {
        if self.output.is_some() {
            return Err(bad());
        }
        self.output = Some((packet(kind, body)?, 0));
        Ok(())
    }

    fn elapsed(&self, mono: Instant) -> io::Result<MonoTime> {
        let d = mono.checked_duration_since(self.epoch).ok_or_else(bad)?;
        self.mono_base
            .checked_add_millis(u64::try_from(d.as_millis()).map_err(|_| bad())?)
            .ok_or_else(bad)
    }
    fn authorize(
        &self,
        membership: &VerifiedMembership,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        utc: u64,
        mono: Instant,
    ) -> io::Result<()> {
        if !valid_at(self.peer_hop_validity, utc)
            || !valid_at(self.local_hop_validity, utc)
            || !valid_at(self.anchor_validity, utc)
        {
            return Err(bad());
        }
        let candidate = &peer.endpoints().body();
        if membership.hash() != self.membership_hash
            || local.core_id() != self.local
            || peer.core_id() != self.peer
            || candidate.identity_hash != self.peer_identity
            || local.endpoints().body().identity_hash != self.local_identity
            || candidate.identity_generation != self.peer_generation
            || local.endpoints().body().identity_generation != self.local_generation
        {
            return Err(bad());
        }
        check_peer(local, membership, &self.policy, grants, utc, mono)?;
        check_peer(peer, membership, &self.policy, grants, utc, mono)?;
        let l = grants.current(self.local, utc)?;
        let p = grants.current(self.peer, utc)?;
        if l.issuer_record() != self.local_grant
            || l.validity() != self.local_grant_validity
            || p.issuer_record() != self.peer_grant
            || p.validity() != self.peer_grant_validity
        {
            return Err(bad());
        }
        // Completion is a live claim, not a durable token. Another peer's
        // imports may invalidate or extend this round while it is running.
        if self.initiator
            && self.phase == Phase::Complete
            && !self
                .runtime
                .lock()
                .map_err(|_| bad())?
                .missing(self.peer, utc)?
                .is_empty()
        {
            return Err(bad());
        }
        Ok(())
    }
    /// One nonblocking turn. On any error the owner must close the outer gate.
    /// `true` means this client's local missing events were imported; it is NOT
    /// global readiness. Keep polling to detect disconnection and recheck grants.
    #[allow(clippy::too_many_arguments)]
    pub fn poll<F: Fence, A: AckSigner, C: AckChecker, G: RuntimeAckGate>(
        &mut self,
        membership: &VerifiedMembership,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        revokers: &impl CurrentRevoker,
        keys: &SigningKeys<'_>,
        utc: u64,
        mono: Instant,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
        ack_gate: &mut G,
    ) -> io::Result<bool> {
        if self.failed {
            return Err(bad());
        }
        let result = self.poll_inner(
            membership, local, peer, grants, revokers, keys, utc, mono, fence, signer, check_ack,
            ack_gate,
        );
        if result.is_err() {
            self.failed = true;
            if self.initiator
                && let Ok(mut rt) = self.runtime.lock()
            {
                rt.disconnected(self.peer);
            }
        }
        result
    }
    #[allow(clippy::too_many_arguments)]
    fn poll_inner<F: Fence, A: AckSigner, C: AckChecker, G: RuntimeAckGate>(
        &mut self,
        membership: &VerifiedMembership,
        local: &CorePeer<'_>,
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        revokers: &impl CurrentRevoker,
        keys: &SigningKeys<'_>,
        utc: u64,
        mono: Instant,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
        ack_gate: &mut G,
    ) -> io::Result<bool> {
        if mono < self.last_mono || utc < self.last_utc {
            return Err(bad());
        }
        self.last_mono = mono;
        self.last_utc = utc;
        // A signed summary is a point-in-time observation, not a perpetual
        // freshness proof. Even a completed round expires and must be replaced.
        if mono >= self.deadline {
            return Err(bad());
        }
        if self
            .ack
            .pending
            .is_some_and(|(_, deadline)| mono >= deadline)
            || self
                .ack
                .serving
                .is_some_and(|(_, _, _, deadline)| mono >= deadline)
        {
            return Err(bad());
        }
        match self.runtime.try_lock() {
            Ok(mut runtime_guard) => {
                if !runtime_guard.matches_context(
                    &self.policy,
                    membership,
                    local.core_id(),
                    local.endpoints().body().identity_generation,
                    local.identity().object_id(),
                    utc,
                ) {
                    return Err(bad());
                }
            }
            Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(bad()),
        }
        let now = self.elapsed(mono)?;
        if now >= self.bridge.guard_mut().expires_at()
            || !matches!(
                self.bridge.guard_mut().status(),
                crate::v4_admission::AdmissionStatus::Live
            )
        {
            return Err(bad());
        }
        self.authorize(membership, local, peer, grants, utc, mono)?;
        match self.bridge.poll(now).map_err(|_| bad())? {
            Some(Event::Open { id, lane }) => {
                if self.phase != Phase::AwaitOpen || lane != Lane::Revoke || self.id.is_some() {
                    return Err(bad());
                }
                self.id = Some(id);
                self.phase = Phase::Serving;
            }
            Some(Event::DataReady { id }) if self.id == Some(id) => (),
            Some(Event::Fin { .. } | Event::Reset { .. }) => return Err(bad()),
            Some(_) => return Err(bad()),
            None => (),
        }
        let Some(id) = self.id else {
            return Ok(false);
        };
        if self.bridge.lane(id) != Some(Lane::Revoke) {
            return Err(bad());
        }
        if self.phase == Phase::Start {
            let req = {
                self.runtime
                    .lock()
                    .map_err(|_| bad())?
                    .begin(self.peer, utc)?
            };
            self.queue(REQUEST, &req)?;
            self.phase = Phase::AwaitSummary;
        }
        if let Some((bytes, offset)) = self.output.as_mut() {
            match self.bridge.write(id, &bytes[*offset..], now) {
                Ok(0) => return Err(bad()),
                Ok(n) => {
                    *offset += n;
                    if *offset == bytes.len() {
                        // Release next_record only if these exact flushed
                        // bytes are that record (an ACKED packet); any other
                        // output must leave the slot untouched.
                        if bytes.first() == Some(&ACKED) {
                            self.ack.drain_record(bytes);
                        }
                        self.output = None;
                    }
                }
                Err(BridgeError::Busy) => (),
                Err(_) => return Err(bad()),
            }
            return Ok(false);
        }
        if self.phase == Phase::Complete {
            // Completed directions still receive the peer's final ACK exchange.
            // A duplicate of the last confirmed ACKED or of the last accepted
            // ACK is an idempotent replay (`commit_receipt` / `is_duplicate`
            // no-ops), so it must be admitted here even when nothing is
            // outstanding; the match arms below still bind the frame to the
            // tracked state and reject anything else.
            if self.ack.pending.is_some()
                || self.ack.serving.is_some()
                || self.ack.confirmed.is_some()
                || self.ack.accepted.is_some()
                || self.recovery_pending.is_some()
            {
                let needed = self.framer.need();
                let mut chunk = [0u8; 4096];
                let n = match self.bridge.read(id, &mut chunk[..needed.min(4096)], now) {
                    Ok(n) if n > 0 => n,
                    Ok(_) => return Err(bad()),
                    Err(BridgeError::Busy) => return Ok(false),
                    Err(_) => return Err(bad()),
                };
                let Some((kind, body)) = self.framer.push(&chunk[..n])? else {
                    return Ok(false);
                };
                match kind {
                    ACK if self.ack.serving.is_some() => self.accept_peer_ack(
                        &body, grants, membership, revokers, utc, fence, signer, ack_gate,
                    )?,
                    ACKED if self.ack.pending.is_some() => {
                        self.accept_ack_receipt(&body, utc, ack_gate)?;
                    }
                    _ => return Err(bad()),
                }
                return Ok(false);
            }
            // Continue draining frame notifications; unsolicited bytes are an
            // error, even after the round. No readiness survives disconnect.
            let mut byte = [0; 1];
            match self.bridge.read(id, &mut byte, now) {
                Err(BridgeError::Busy) => {
                    return Ok(self.initiator && !self.bridge.pending_output(id));
                }
                _ => return Err(bad()),
            }
        }
        if self.phase == Phase::AwaitEvent && self.pending.is_none() && self.ack.pending.is_none() {
            // Durable-ACK recovery first: if the peer's authenticated
            // summary names a committed event whose local ACK has not
            // yet been confirmed for this peer (including a commit
            // whose local ACK was never created before crash), re-PULL
            // that exact `(namespace, seq)` so the responder
            // naturally re-serves it; no unsolicited ACK outbox.
            if self.recovery_pending.is_none()
                && let Some((namespace, seq, digest)) = {
                    self.runtime
                        .lock()
                        .map_err(|_| bad())?
                        .next_ack_recovery(self.peer, utc)?
                }
            {
                if self.pulls >= MAX_PULLS {
                    return Err(bad());
                }
                self.pulls += 1;
                self.pending = Some((namespace, seq));
                self.recovery_pending = Some((namespace, seq, digest));
                self.queue(PULL, &pull_encode(namespace, seq)?)?;
                return Ok(false);
            }
            let missing = {
                self.runtime
                    .lock()
                    .map_err(|_| bad())?
                    .missing(self.peer, utc)?
            };
            if let Some(&(namespace, seq, _)) = missing.first() {
                if self.pulls >= MAX_PULLS {
                    return Err(bad());
                }
                self.pulls += 1;
                self.pending = Some((namespace, seq));
                self.queue(PULL, &pull_encode(namespace, seq)?)?;
            } else {
                self.queue(DONE, &[1])?;
                self.phase = Phase::Complete;
            }
            return Ok(false);
        }
        let needed = self.framer.need();
        if needed == 0 {
            return Err(bad());
        }
        let mut chunk = [0u8; 4096];
        let n = match self.bridge.read(id, &mut chunk[..needed.min(4096)], now) {
            Ok(0) => return Err(bad()),
            Ok(n) => n,
            Err(BridgeError::Busy) => return Ok(false),
            Err(_) => return Err(bad()),
        };
        let Some((kind, body)) = self.framer.push(&chunk[..n])? else {
            return Ok(false);
        };
        match (self.phase, kind) {
            (Phase::Serving, REQUEST) if self.offered.is_empty() && self.pulls == 0 => {
                let grant = grants.current(self.local, utc)?;
                let raw = {
                    self.runtime
                        .lock()
                        .map_err(|_| bad())?
                        .signed_response_for(&body, utc, &grant, keys.ed_der, keys.pq_der)?
                };
                let signed = wire::SignedResponse::decode(&raw).map_err(|_| bad())?;
                let summary = wire::Response::decode(&signed.tbs).map_err(|_| bad())?;
                self.offered = summary
                    .entries
                    .into_iter()
                    .map(|e| (e.namespace, e.high))
                    .collect();
                // Mark a request accepted even when it advertised zero namespaces.
                self.pulls = 1;
                self.queue(SUMMARY, &raw)?;
            }
            (Phase::AwaitSummary, SUMMARY) => {
                {
                    self.runtime
                        .lock()
                        .map_err(|_| bad())?
                        .accept(&body, peer, grants, utc, mono)?;
                }
                self.phase = Phase::AwaitEvent;
            }
            (Phase::Serving, PULL) if self.pulls > 0 && self.ack.serving.is_none() => {
                let (namespace, seq) = pull_decode(&body)?;
                if self.pulls > MAX_PULLS
                    || !self
                        .offered
                        .iter()
                        .any(|&(n, high)| n == namespace && seq <= high)
                {
                    return Err(bad());
                }
                self.pulls += 1;
                let raw = {
                    self.runtime
                        .lock()
                        .map_err(|_| bad())?
                        .event(namespace, seq, utc)?
                };
                let (actual_namespace, actual_seq, digest) = event_identity(&raw)?;
                if actual_namespace != namespace || actual_seq != seq {
                    return Err(bad());
                }
                self.ack.serving = Some((
                    digest,
                    namespace,
                    seq,
                    mono.checked_add(ACK_TIMEOUT).ok_or_else(bad)?,
                ));
                self.queue(EVENT, &raw)?;
            }
            (Phase::AwaitEvent, EVENT) => {
                let (namespace, seq) = self.pending.ok_or_else(bad)?;
                if !valid_at(self.local_grant_validity, utc)
                    || !valid_at(self.peer_grant_validity, utc)
                {
                    return Err(bad());
                }
                // For a recovery PULL, the expected digest is the durable
                // digest selected by `next_ack_recovery`; the response
                // must match it exactly (checked below after verify).
                let recovery = self.recovery_pending;
                let (verified_keys, generation, epoch) = revokers.current(namespace, utc)?;
                let event = v4_revocation_event::verify_current(
                    &body,
                    &verified_keys,
                    utc,
                    generation,
                    epoch,
                )
                .map_err(|_| bad())?;
                let candidate = event.candidate();
                let n = candidate.namespace;
                let (_, _, digest) = event_identity(&body)?;
                if n.net_id().0 != namespace.net
                    || n.issuer_core().0 != namespace.core
                    || n.issuer_key_id().0 != namespace.key
                    || n.issuer_generation() != namespace.generation
                    || n.issuer_authorization_epoch() != namespace.epoch
                    || candidate.seq.raw() != seq
                    || generation != namespace.generation
                    || epoch != namespace.epoch
                    || digest == [0; 32]
                {
                    return Err(bad());
                }
                if let Some((rns, rseq, rdigest)) = recovery {
                    if rns != namespace || rseq != seq || rdigest != digest {
                        return Err(bad());
                    }
                    // Exact durable bytes: repeated EVENT must byte-equal
                    // the committed event; current revoker checks above
                    // already re-verified freshness (no stale summary).
                    let committed_bytes = {
                        self.runtime
                            .lock()
                            .map_err(|_| bad())?
                            .log()
                            .committed_event(digest)?
                    };
                    if committed_bytes.as_slice() != body.as_slice() {
                        return Err(bad());
                    }
                }
                if let Some((awaiting, _)) = self.ack.pending
                    && awaiting != digest
                {
                    return Err(bad());
                }
                let local_grant = grants.current(self.local, utc)?;
                if local_grant.issuer_record() != self.local_grant
                    || local_grant.validity() != self.local_grant_validity
                    || !valid_at(local_grant.validity(), utc)
                {
                    return Err(bad());
                }
                // Local signature check: current local grant/epoch via
                // `check_ack_current`; the caller-supplied `check_ack`
                // is the external live-status gate and must pass too.
                let local_namespace = revokers.current_namespace(self.local, utc)?;
                let local_grant_for_check = local_grant.clone();
                let mut check_local_and_external =
                    |raw: &[u8], d: [u8; 32]| -> io::Result<CheckedAckSignatures> {
                        let checked = check_ack.check(raw, d, None)?;
                        if checked.raw() != raw {
                            return Err(bad());
                        }
                        boreas_pki::v4_revocation_ack_check::check_ack_current(
                            raw,
                            d,
                            self.local,
                            self.local_generation,
                            local_namespace.epoch,
                            utc,
                            &local_grant_for_check,
                            membership,
                            &self.policy,
                        )
                        .map_err(|_| bad())
                    };
                if recovery.is_some() {
                    // --- Recovery path: the event is already committed.
                    // Verify current EVENT (done above), then `renew_ack`:
                    // existing valid ACK is refreshed w/o refence; absent
                    // ACK is re-fenced/made first. Never `import`, never
                    // `retry_ack` refence, and never count as import.
                    let outcome = {
                        self.runtime.lock().map_err(|_| bad())?.renew_ack(
                            digest,
                            utc,
                            fence,
                            signer,
                            &mut check_local_and_external,
                        )?
                    };
                    let Receive::Ack(ack) = outcome else {
                        return Err(bad());
                    };
                    // Local bound ACK counter must equal committed local
                    // generation for this digest.
                    let committed = {
                        self.runtime
                            .lock()
                            .map_err(|_| bad())?
                            .local_ack_generation(digest, utc)?
                    };
                    let ack_statement = v4_revocation::Statement::decode(
                        &v4_revocation::Envelope::decode(&ack)
                            .map_err(|_| bad())?
                            .tbs,
                    )
                    .map_err(|_| bad())?;
                    let expected = AckBinding {
                        sender: self.local,
                        receiver: self.local,
                        digest,
                        namespace,
                        ledger_counter: Some(committed),
                        generation: self.local_generation,
                        issuer_generation: self.local_grant.issuer_generation,
                        issuer_epoch: local_namespace.epoch,
                        grant: self.local_grant_validity,
                        now: utc,
                    };
                    if !ack_binding_holds(&ack_statement, &expected) {
                        return Err(bad());
                    }
                    let checked = check_local_and_external(&ack, digest)?;
                    if checked.is_failed() || !ack_binding_holds(checked.statement(), &expected) {
                        return Err(bad());
                    }
                    // Persist delivery obligation BEFORE sending ANY ACK
                    // (tag 6), through the owner gate.
                    ack_gate.register_delivery(
                        self.peer,
                        digest,
                        utc,
                        &mut check_local_and_external,
                    )?;
                    let deadline = mono.checked_add(ACK_TIMEOUT).ok_or_else(bad)?;
                    let mut payload = digest.to_vec();
                    payload.extend_from_slice(&ack);
                    let queued = packet(ACK, &payload)?;
                    if self.output.is_some() {
                        return Err(bad());
                    }
                    let mut exchange = self.ack.clone();
                    exchange.advance_local(digest, deadline)?;
                    self.pending = None;
                    self.recovery_pending = None;
                    self.ack = exchange;
                    // Recovery does NOT increment import_count /
                    // last_import and does not invalidate peers.
                    self.output = Some((queued, 0));
                } else {
                    // --- Normal sequential import (existing path). ---
                    let outcome = {
                        self.runtime.lock().map_err(|_| bad())?.import(
                            self.peer,
                            &event,
                            utc,
                            fence,
                            signer,
                            &mut check_local_and_external,
                        )?
                    };
                    let Receive::Ack(ack) = outcome else {
                        return Err(bad());
                    };
                    let committed = {
                        self.runtime
                            .lock()
                            .map_err(|_| bad())?
                            .local_ack_generation(digest, utc)?
                    };
                    let ack_statement = v4_revocation::Statement::decode(
                        &v4_revocation::Envelope::decode(&ack)
                            .map_err(|_| bad())?
                            .tbs,
                    )
                    .map_err(|_| bad())?;
                    let expected = AckBinding {
                        sender: self.local,
                        receiver: self.local,
                        digest,
                        namespace,
                        ledger_counter: Some(committed),
                        generation: self.local_generation,
                        issuer_generation: self.local_grant.issuer_generation,
                        issuer_epoch: local_namespace.epoch,
                        grant: self.local_grant_validity,
                        now: utc,
                    };
                    if !ack_binding_holds(&ack_statement, &expected) {
                        return Err(bad());
                    }
                    let checked = check_local_and_external(&ack, digest)?;
                    if checked.is_failed() || !ack_binding_holds(checked.statement(), &expected) {
                        return Err(bad());
                    }
                    ack_gate.register_delivery(
                        self.peer,
                        digest,
                        utc,
                        &mut check_local_and_external,
                    )?;
                    let deadline = mono.checked_add(ACK_TIMEOUT).ok_or_else(bad)?;
                    let mut payload = digest.to_vec();
                    payload.extend_from_slice(&ack);
                    let queued = packet(ACK, &payload)?;
                    if self.output.is_some() {
                        return Err(bad());
                    }
                    let mut exchange = self.ack.clone();
                    exchange.advance_local(digest, deadline)?;
                    self.pending = None;
                    self.ack = exchange;
                    self.imports = self.imports.checked_add(1).ok_or_else(bad)?;
                    self.last_import = Some((namespace, seq));
                    self.output = Some((queued, 0));
                }
            }
            (Phase::Serving, ACK) => {
                self.accept_peer_ack(
                    &body, grants, membership, revokers, utc, fence, signer, ack_gate,
                )?;
            }
            (Phase::AwaitEvent, ACKED) => {
                self.accept_ack_receipt(&body, utc, ack_gate)?;
            }
            (Phase::Serving, DONE) if self.pulls > 0 && body == [1] => {
                self.phase = Phase::Complete;
            }
            _ => return Err(bad()),
        }
        Ok(false)
    }
}
impl Drop for ReconcileSession {
    fn drop(&mut self) {
        if self.initiator
            && let Ok(mut rt) = self.runtime.lock()
        {
            rt.disconnected(self.peer);
        }
    }
}

#[cfg(test)]
#[path = "v4_reconcile_stream_tests.rs"]
mod tests;

#[cfg(test)]
mod tests_multievent_ack {
    use super::*;

    fn digest_seed(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    /// Pure state-machine test — initiate two sequential events; the
    /// second must not be rejected by the first confirmed digest.
    #[test]
    fn two_event_session_roundtrip_succeeds_after_receipt() {
        let d1 = digest_seed(1);
        let d2 = digest_seed(2);
        let dl = std::time::Instant::now() + Duration::from_secs(5);
        let mut ex = AckExchange::new();
        // Event 1
        ex.advance_local(d1, dl).unwrap();
        assert_eq!(ex.pending.map(|p| p.0), Some(d1));
        ex.commit_receipt(d1).unwrap();
        assert_eq!(ex.pending, None);
        assert_eq!(ex.confirmed, Some(d1));
        // Duplicate ACKED for event 1 idempotent
        ex.commit_receipt(d1).unwrap();
        assert_eq!(ex.confirmed, Some(d1));
        // Conflicting ACKED still fails closed
        assert!(ex.commit_receipt(d2).is_err());
        assert_eq!(ex.confirmed, Some(d1));

        // Event 2 must now be allowed; the previous confirmed digest is
        // retained while d2 is outstanding (one pending + one confirmed).
        ex.advance_local(d2, dl).unwrap();
        assert_eq!(ex.pending.map(|p| p.0), Some(d2));
        assert_eq!(ex.confirmed, Some(d1));
        ex.commit_receipt(d2).unwrap();
        assert_eq!(ex.confirmed, Some(d2));
        ex.commit_receipt(d2).unwrap();
        // Old digest is now forgotten (only one retained)
        assert!(ex.commit_receipt(d1).is_err());
        assert_eq!(ex.confirmed, Some(d2));
    }

    /// Idempotent re-delivery while outstanding; parallel third rejected.
    #[test]
    fn second_event_not_rejected_by_first_confirmed() {
        let d1 = digest_seed(11);
        let d2 = digest_seed(12);
        let dl = std::time::Instant::now() + Duration::from_secs(5);
        let mut ex = AckExchange::new();
        ex.advance_local(d1, dl).unwrap();
        ex.commit_receipt(d1).unwrap();
        assert!(ex.advance_local(d2, dl).is_ok());
        ex.commit_receipt(d2).unwrap();
        assert_eq!(ex.confirmed, Some(d2));
        // d2 is confirmed, so d13 is the next sequential event, not a
        // concurrent ACK. The following distinct digest must be rejected
        // while d13 is outstanding.
        ex.advance_local(digest_seed(13), dl).unwrap();
        assert_eq!(ex.pending.map(|p| p.0), Some(digest_seed(13)));
        assert_eq!(ex.confirmed, Some(d2));
        assert!(ex.advance_local(digest_seed(14), dl).is_err());
    }

    /// Bounded semantics: after the second event is *confirmed*, a third
    /// *distinct* digest while that second is still the retained
    /// `confirmed` anchor must not be accepted as a new outstanding
    /// pending unless the prior confirmed has been superseded by a
    /// receipt. `advance_local` accepts only one pending at a time;
    /// once confirmed(d2) holds with no pending, the next sequential
    /// event (d3) becomes pending and, once confirmed, d2 is forgotten
    /// (only one retained). A *fourth* concurrent digest while d3 is
    /// pending fails closed.
    #[test]
    fn third_event_after_second_confirmed_accepted_only_once() {
        let d1 = digest_seed(41);
        let d2 = digest_seed(42);
        let d3 = digest_seed(43);
        let d4 = digest_seed(44);
        let dl = std::time::Instant::now() + Duration::from_secs(5);
        let mut ex = AckExchange::new();
        ex.advance_local(d1, dl).unwrap();
        ex.commit_receipt(d1).unwrap();
        ex.advance_local(d2, dl).unwrap();
        // While d2 is outstanding, a third concurrent digest is rejected.
        assert!(ex.advance_local(d3, dl).is_err());
        ex.commit_receipt(d2).unwrap();
        assert_eq!(ex.confirmed, Some(d2));
        // Now the third sequential event is admitted (retained d2 while
        // d3 is outstanding, then d3 takes over on its receipt).
        ex.advance_local(d3, dl).unwrap();
        assert_eq!(ex.pending.map(|p| p.0), Some(d3));
        assert_eq!(ex.confirmed, Some(d2));
        // A fourth concurrent digest while d3 is pending fails closed
        // and leaves the outstanding wait untouched.
        assert!(ex.advance_local(d4, dl).is_err());
        assert_eq!(ex.pending.map(|p| p.0), Some(d3));
        ex.commit_receipt(d3).unwrap();
        assert_eq!(ex.confirmed, Some(d3));
        assert!(ex.commit_receipt(d2).is_err());
    }

    /// Regression: a duplicate ACKED for the previous event arriving while
    /// the next event is pending is harmless, never a pending-mismatch
    /// failure, and must not disturb the outstanding wait.
    #[test]
    fn old_acked_during_pending_next_event_is_harmless() {
        let d1 = digest_seed(31);
        let d2 = digest_seed(32);
        let dl = std::time::Instant::now() + Duration::from_secs(5);
        let mut ex = AckExchange::new();
        ex.advance_local(d1, dl).unwrap();
        ex.commit_receipt(d1).unwrap();
        // Event 2 outstanding; d1 stays as the retained confirmed anchor.
        ex.advance_local(d2, dl).unwrap();
        assert_eq!(ex.pending.map(|p| p.0), Some(d2));
        assert_eq!(ex.confirmed, Some(d1));
        // Late duplicate ACKED for event 1: no-op, pending untouched.
        ex.commit_receipt(d1).unwrap();
        assert_eq!(ex.pending.map(|p| p.0), Some(d2));
        assert_eq!(ex.confirmed, Some(d1));
        // Unknown digest still fails closed.
        assert!(ex.commit_receipt(digest_seed(33)).is_err());
        assert_eq!(ex.pending.map(|p| p.0), Some(d2));
        // The real ACKED for event 2 promotes it; d1 is then forgotten.
        ex.commit_receipt(d2).unwrap();
        assert_eq!(ex.pending, None);
        assert_eq!(ex.confirmed, Some(d2));
        assert!(ex.commit_receipt(d1).is_err());
        // ...while a duplicate of the new confirmed stays idempotent.
        ex.commit_receipt(d2).unwrap();
        assert_eq!(ex.confirmed, Some(d2));
    }

    /// Responder-side: two sequential peer ACKs, with drain in between.
    #[test]
    fn responder_two_sequential_peer_acks_succeed_after_drain() {
        let ns = Namespace {
            net: [1; 16],
            core: 2,
            key: [3; 16],
            generation: 4,
            epoch: 5,
        };
        let d1 = digest_seed(21);
        let d2 = digest_seed(22);
        let now = std::time::Instant::now();
        let mut ex = AckExchange::new();
        ex.serving = Some((d1, ns, 1, now));
        let body1 = {
            let mut b = d1.to_vec();
            b.extend_from_slice(&[0xff; 8]);
            b
        };
        let rec1 = packet(ACKED, &d1).unwrap();
        ex.commit_peer(&body1, rec1.clone()).unwrap();
        assert_eq!(ex.next_record.as_deref(), Some(rec1.as_slice()));
        assert!(ex.serving.is_none());

        // Second ACK while rec1 still queued must fail closed
        ex.serving = Some((d2, ns, 2, now));
        let body2 = {
            let mut b = d2.to_vec();
            b.extend_from_slice(&[0xee; 8]);
            b
        };
        let rec2 = packet(ACKED, &d2).unwrap();
        assert!(ex.commit_peer(&body2, rec2.clone()).is_err());
        assert_eq!(ex.next_record.as_deref(), Some(rec1.as_slice()));

        // Duplicate of already-accepted ACK stays idempotent
        ex.commit_peer(&body1, rec1.clone()).unwrap();

        // A flush of any bytes that are not exactly rec1 (e.g. an ACKED for
        // another digest, or non-ACKED output) must not release the record.
        assert!(!ex.drain_record(&rec2));
        assert_eq!(ex.next_record.as_deref(), Some(rec1.as_slice()));
        assert!(!ex.drain_record(b"other"));
        assert_eq!(ex.next_record.as_deref(), Some(rec1.as_slice()));

        // Drain the first ACKED (poll loop once its exact bytes hit wire)
        assert!(ex.drain_record(&rec1));
        assert!(ex.next_record.is_none());
        // Re-draining the same bytes is a no-op on the now-empty slot.
        assert!(!ex.drain_record(&rec1));

        // Now the second event's ACK can commit (flush-then-second-ACK)
        ex.commit_peer(&body2, rec2.clone()).unwrap();
        assert_eq!(ex.next_record.as_deref(), Some(rec2.as_slice()));
        ex.commit_peer(&body2, rec2.clone()).unwrap();
        let mut conflict = body2.clone();
        conflict[0] ^= 1;
        assert!(ex.commit_peer(&conflict, vec![9]).is_err());
        assert_eq!(ex.next_record.as_deref(), Some(rec2.as_slice()));

        assert!(ex.drain_record(&rec2));
        assert!(ex.next_record.is_none());
    }
}

#[cfg(test)]
mod tests_survives_import {
    use super::tests::namespace;
    use super::*;

    fn other_namespace() -> Namespace {
        Namespace {
            net: [1; 16],
            core: 2,
            key: [9; 16],
            generation: 4,
            epoch: 5,
        }
    }

    /// A real `ReconcileSession` cannot be constructed without a live bridge,
    /// runtime, and verified grants, so the predicate inputs are passed
    /// straight to the pure decision function `survives_import` delegates to.
    fn survives(
        initiator: bool,
        pending: Option<(Namespace, u64)>,
        pulls: usize,
        namespace: Namespace,
        new_high: u64,
    ) -> bool {
        survives_import_decision(initiator, pending, pulls, namespace, new_high)
    }

    #[test]
    fn responder_before_request_survives_any_import() {
        let ns = namespace();
        // Not yet accepted a REQUEST: the eventual summary is built from the
        // live log, so any durable raise is safe to absorb.
        assert!(survives(false, None, 0, ns, 1));
        assert!(survives(false, None, 0, ns, u64::MAX));
        assert!(survives(false, None, 0, other_namespace(), 7));
    }

    #[test]
    fn responder_after_request_always_retires() {
        // Once a REQUEST was accepted (pulls > 0), no import survives —
        // whether the pre-import `offered` snapshot was empty, would have
        // nominally covered the namespace (target >= new_high), or left
        // the changed namespace uncovered. A "covered" target can only
        // mean the old ledger already held the event, so it must not keep
        // the stale offer/ACK state alive.
        for pulls in [1, 2, usize::MAX] {
            assert!(!survives(false, None, pulls, namespace(), 1));
            assert!(!survives(false, None, pulls, namespace(), u64::MAX));
            assert!(!survives(false, None, pulls, other_namespace(), 1));
        }
    }

    #[test]
    fn initiator_survives_unless_pending_event_was_committed() {
        let ns = namespace();
        // No pending request: nothing to double-commit.
        assert!(survives(true, None, 0, ns, 1));
        assert!(survives(true, None, 0, ns, u64::MAX));

        // Pending same namespace, committed up to/through it: unsafe.
        let pending = Some((ns, 5));
        assert!(!survives(true, pending, 0, ns, 5));
        assert!(!survives(true, pending, 0, ns, 6));
        assert!(!survives(true, pending, 0, ns, u64::MAX));
        // The pending event is still ahead of the new frontier: no collision.
        assert!(survives(true, pending, 0, ns, 4));

        // Pending a different namespace: the changed namespace never collides.
        assert!(survives(
            true,
            Some((other_namespace(), 5)),
            0,
            ns,
            u64::MAX
        ));
    }
}
