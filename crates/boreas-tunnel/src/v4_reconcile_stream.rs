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
    v4_revocation_log::{AckSigner, Fence, Receive},
    v4_revocation_runtime::Runtime,
};
use boreas_proto::{
    next::open::StreamOpen,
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
/// Sender and receiver cores, event digest, sequence, generation, ledger epoch,
/// and the live Revoke grant/time window all come from this side's state.
#[derive(Clone, Copy)]
struct AckBinding {
    sender: u8,
    receiver: u8,
    digest: [u8; 32],
    namespace: Namespace,
    seq: u64,
    /// Acknowledger identity generation. The wire requires it on `receiver_generation`.
    generation: u64,
    /// Operational issuer generation of the live Revoke grant. It is not the identity generation.
    issuer_generation: u64,
    epoch: u64,
    grant: (u64, u64),
    now: u64,
}

/// Pure check. It never writes phase, output, ledger, or completion state.
/// A non-ACK body, a zero digest, a generation/epoch mismatch, or a grant
/// outside the current window all fail closed.
fn ack_binding_holds(statement: &v4_revocation::Statement, expected: &AckBinding) -> bool {
    let v4_revocation::Body::Ack(ack) = &statement.body else {
        return false;
    };
    expected.digest != [0; 32]
        && expected.seq != 0
        && expected.epoch != 0
        && expected.generation != 0
        && valid_at(expected.grant, expected.now)
        && ack.event_digest == expected.digest
        && statement.net_id == expected.namespace.net
        && statement.issuer_core == expected.sender
        && statement.issuer_generation == expected.issuer_generation
        && statement.issuer_authorization_epoch == expected.epoch
        && ack.ledger_epoch == expected.epoch
        && ack.receiver_core == expected.receiver
        && ack.receiver_generation == expected.generation
        && statement.seq == expected.seq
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

/// Independent, rollback-resistant resolver. It must obtain the *current*,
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
    /// Store the already-verified record. A repeated identical body is a no-op.
    /// Anything else while a record exists, or with nothing being served, fails
    /// and changes nothing.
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
    /// Clear the wait only after the caller has checked the live grant window.
    /// The same digest again is a no-op. A different digest fails closed.
    fn commit_receipt(&mut self, digest: [u8; 32]) -> io::Result<()> {
        if let Some((pending, _)) = self.pending {
            if digest != pending {
                return Err(bad());
            }
            self.pending = None;
            self.confirmed = Some(digest);
            return Ok(());
        }
        if self.confirmed == Some(digest) {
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
    initiator: bool,
    failed: bool,
    imports: u64,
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
            initiator,
            failed: false,
            imports: 0,
        })
    }
    /// Latest instant at which this point-in-time round may be used.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    /// A signed summary alone is not a completed round: the local DONE must
    /// have left the bridge, and the opposite direction must have received its
    /// DONE. The owner checks both directions while holding its gate.
    pub(crate) fn completed(&self) -> bool {
        ack_completed(
            round_completed(
                self.phase == Phase::Complete,
                self.failed,
                self.output.is_none(),
                self.id.is_some_and(|id| !self.bridge.pending_output(id)),
            ),
            self.ack.pending.is_some(),
        )
    }
    /// Owner-local change detector; not a readiness or authorization proof.
    pub(crate) fn import_count(&self) -> u64 {
        self.imports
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
    fn accept_peer_ack(
        &mut self,
        body: &[u8],
        grants: &impl CurrentPeerGrant,
        membership: &VerifiedMembership,
        utc: u64,
    ) -> io::Result<()> {
        if self.ack.is_duplicate(body) {
            return Ok(());
        }
        let Some((digest, namespace, seq, _)) = self.ack.serving else {
            return Err(bad());
        };
        if body.len() <= 32 || body[..32] != digest {
            return Err(bad());
        }
        let ack_raw = &body[32..];
        let envelope = v4_revocation::Envelope::decode(ack_raw).map_err(|_| bad())?;
        let statement = v4_revocation::Statement::decode(&envelope.tbs).map_err(|_| bad())?;
        if namespace.net != self.policy.net_id()
            || namespace.generation != self.peer_generation
            || namespace.epoch == 0
            || seq == 0
            || !valid_at(self.peer_grant_validity, utc)
        {
            return Err(bad());
        }
        // The codec and `check_ack_signatures` both require the ACK issuer and
        // `receiver_core` to be the acknowledging peer, not this side.
        let expected = AckBinding {
            sender: self.peer,
            receiver: self.peer,
            digest,
            namespace,
            seq,
            generation: self.peer_generation,
            issuer_generation: self.peer_grant.issuer_generation,
            epoch: namespace.epoch,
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
        let checked = boreas_pki::v4_revocation_ack_check::check_ack_signatures(
            ack_raw,
            digest,
            self.peer,
            utc,
            &grant,
            membership,
            &self.policy,
        )
        .map_err(|_| bad())?;
        if checked.is_failed() || !ack_binding_holds(checked.statement(), &expected) {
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
    /// The receipt is checked against the live grant window before the wait is
    /// cleared. The same digest again is a no-op. Any other digest, or a stale
    /// or revoked grant, fails closed and leaves the wait and next record.
    fn accept_ack_receipt(&mut self, body: &[u8], utc: u64) -> io::Result<()> {
        let Some(digest) = body.try_into().ok().filter(|d: &[u8; 32]| *d != [0; 32]) else {
            return Err(bad());
        };
        if !valid_at(self.local_grant_validity, utc) || !valid_at(self.peer_grant_validity, utc) {
            return Err(bad());
        }
        self.ack.commit_receipt(digest)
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
    pub fn poll<
        F: Fence,
        A: AckSigner,
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
    >(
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
    ) -> io::Result<bool> {
        if self.failed {
            return Err(bad());
        }
        let result = self.poll_inner(
            membership, local, peer, grants, revokers, keys, utc, mono, fence, signer, check_ack,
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
    fn poll_inner<
        F: Fence,
        A: AckSigner,
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
    >(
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
            if self.ack.pending.is_some() || self.ack.serving.is_some() {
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
                    ACK if self.ack.serving.is_some() => {
                        self.accept_peer_ack(&body, grants, membership, utc)?
                    }
                    ACKED if self.ack.pending.is_some() => self.accept_ack_receipt(&body, utc)?,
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
                if self.ack.confirmed.is_some_and(|prior| prior != digest) {
                    return Err(bad());
                }
                let local_grant = grants.current(self.local, utc)?;
                if local_grant.issuer_record() != self.local_grant
                    || local_grant.validity() != self.local_grant_validity
                    || !valid_at(local_grant.validity(), utc)
                {
                    return Err(bad());
                }
                let outcome = {
                    self.runtime
                        .lock()
                        .map_err(|_| bad())?
                        .import(self.peer, &event, utc, fence, signer, check_ack)?
                };
                let Receive::Ack(ack) = outcome else {
                    return Err(bad());
                };
                // `import` has already persisted. Re-bind before this session
                // records or emits the ACK; a mismatch fails the turn closed.
                // This session stage is not a durable atomic importer.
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
                    seq,
                    generation: self.local_generation,
                    issuer_generation: self.local_grant.issuer_generation,
                    epoch: namespace.epoch,
                    grant: self.local_grant_validity,
                    now: utc,
                };
                if !ack_binding_holds(&ack_statement, &expected) {
                    return Err(bad());
                }
                let checked = check_ack(&ack, digest).map_err(|_| bad())?;
                if checked.is_failed() || !ack_binding_holds(checked.statement(), &expected) {
                    return Err(bad());
                }
                let deadline = mono.checked_add(ACK_TIMEOUT).ok_or_else(bad)?;
                let mut payload = digest.to_vec();
                payload.extend_from_slice(&ack);
                let queued = packet(ACK, &payload)?;
                if self.output.is_some() {
                    return Err(bad());
                }
                let mut exchange = self.ack.clone();
                exchange.pending = Some((digest, deadline));
                exchange.next_record = Some(payload);
                self.pending = None;
                self.ack = exchange;
                self.imports = self.imports.checked_add(1).ok_or_else(bad)?;
                self.output = Some((queued, 0));
            }
            (Phase::Serving, ACK) => {
                self.accept_peer_ack(&body, grants, membership, utc)?;
            }
            (Phase::AwaitEvent, ACKED) => {
                self.accept_ack_receipt(&body, utc)?;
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
