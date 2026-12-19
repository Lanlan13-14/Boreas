//! Runtime owner for one formal revocation ledger. It loads an existing log,
//! verifies one current signed event, persists and fences it, and returns the
//! durable ACK. It does not create a missing ledger, admit attachments, or
//! install a transport. The caller holds the shared admission gate for every
//! call and closes it on any error. `Ok(true)` from `current` is not durable
//! and must be recomputed from fresh membership before each authorization.

use crate::{
    VerifiedNetworkContext,
    node_directory::{CorePeer, VerifiedMembership},
    v4_reconcile::{Coordinator, CurrentPeerGrant, State},
    v4_revocation_event::{self, VerifiedRevokerKeys},
    v4_revocation_log::{AckChecker, AckSigner, Fence, Receive},
};
use std::{io, path::Path, time::Instant};

fn bad() -> io::Error {
    io::Error::other("revocation runtime unsafe, incomplete or unauthenticated")
}

/// Replayed ledger owner. There is no constructor that starts already current.
pub struct Runtime {
    coordinator: Coordinator,
}

impl Runtime {
    /// Borrow the replayed log only while the outer admission gate is held.
    pub fn log(&self) -> &crate::v4_revocation_log::RevocationLog {
        self.coordinator.log()
    }

    /// Validate that the transport's signed context matches the replayed ledger.
    pub fn matches_context(
        &mut self,
        policy: &VerifiedNetworkContext,
        membership: &VerifiedMembership,
        local: u8,
        generation: u64,
        identity_hash: [u8; 32],
        now: u64,
    ) -> bool {
        self.coordinator
            .matches_context(policy, membership, local, generation, identity_hash, now)
    }

    /// Open and fully replay an existing ledger. A missing file is an error;
    /// provisioning a new ledger remains an explicit operator action.
    /// Replay invokes the checker with `expected_core = Some(peer)` for a
    /// stored foreign ACK (tag 4) and `None` (local receiver) for the
    /// local ACKs (tags 3/7); tag 6 replay never invokes it. The checker
    /// must resolve each direction against that signer's own current
    /// grant/epoch.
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
        V: FnMut(&[u8], u64) -> io::Result<crate::v4_revocation_event::VerifiedEvent>,
        C: AckChecker,
    {
        Ok(Self {
            coordinator: Coordinator::open(
                path,
                owner,
                local,
                generation,
                identity_hash,
                binding,
                membership,
                policy,
                now,
                fence,
                verify,
                check_ack,
            )?,
        })
    }

    /// Verify the exact dual-signed envelope against the supplied current
    /// revoker keys, then durably commit and fence it. The returned bytes are
    /// the persisted ACK. A conflict or failed verification closes this owner.
    #[allow(clippy::too_many_arguments)]
    pub fn apply<F, A, C>(
        &mut self,
        raw: &[u8],
        keys: &VerifiedRevokerKeys,
        now: u64,
        generation: u64,
        epoch: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Vec<u8>>
    where
        F: Fence,
        A: AckSigner,
        C: AckChecker,
    {
        let event = match v4_revocation_event::verify_current(raw, keys, now, generation, epoch) {
            Ok(event) => event,
            Err(_) => {
                self.coordinator.freeze();
                return Err(bad());
            }
        };
        match self
            .coordinator
            .receive(&event, now, fence, signer, check_ack)?
        {
            Receive::Ack(ack) => Ok(ack),
            Receive::Conflict => Err(bad()),
        }
    }

    /// Start reconciliation with a member over a separately authenticated channel.
    pub fn begin(&mut self, peer: u8, now: u64) -> io::Result<Vec<u8>> {
        self.coordinator.begin(peer, now)
    }

    /// Validate a signed summary against the current peer and its live grant.
    pub fn accept(
        &mut self,
        raw: &[u8],
        peer: &CorePeer<'_>,
        grants: &impl CurrentPeerGrant,
        utc: u64,
        mono: Instant,
    ) -> io::Result<()> {
        self.coordinator.accept(raw, peer, grants, utc, mono)
    }

    /// Return bounded missing event ranges after accepting a peer summary.
    pub fn missing(
        &mut self,
        peer: u8,
        now: u64,
    ) -> io::Result<Vec<(boreas_proto::v4_reconcile::Namespace, u64, u64)>> {
        self.coordinator.missing(peer, now)
    }

    /// Import the next current-authorized event only after a peer summary
    /// identified the missing range. The shared admission gate must be held.
    pub fn import<F, A, C>(
        &mut self,
        peer: u8,
        event: &crate::v4_revocation_event::VerifiedEvent,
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
        self.coordinator
            .import(peer, event, now, fence, signer, check_ack)
    }

    /// Retrieve a bounded event from the durable ledger for an authenticated peer.
    pub fn event(
        &mut self,
        namespace: boreas_proto::v4_reconcile::Namespace,
        sequence: u64,
        now: u64,
    ) -> io::Result<Vec<u8>> {
        self.coordinator.event(namespace, sequence, now)
    }

    /// Produce a signed summary using the verified local Core authorization.
    /// The caller must authenticate the requester and recheck current authority.
    pub fn signed_response_for(
        &mut self,
        request: &[u8],
        now: u64,
        grant: &crate::root_authorization::VerifiedIssuerAuthorization,
        ed_der: &[u8],
        pq_der: &[u8],
    ) -> io::Result<Vec<u8>> {
        self.coordinator
            .signed_response_for(request, now, grant, ed_der, pq_der)
    }

    /// Local missing ranges in one previously observed namespace, for the
    /// session owner's re-pull decision. An unknown namespace is an error.
    /// The shared admission gate must be held; this is not a readiness proof.
    pub fn gaps(
        &mut self,
        namespace: boreas_proto::v4_reconcile::Namespace,
        now: u64,
    ) -> io::Result<Vec<crate::v4_revoke_index::SeqRange>> {
        self.coordinator.gaps(namespace, now)
    }

    /// Enumerate committed events requiring re-fence and a durable ACK.
    pub fn pending_acks(&mut self, now: u64) -> io::Result<Vec<[u8; 32]>> {
        self.coordinator.pending_acks(now)
    }

    /// Durably record a foreign ACK envelope from `peer` for a committed
    /// digest. `peer` is the ACK signer/receiver (current member), NOT
    /// the event issuer — any Core can relay committed events. The event
    /// is committed locally; the checker is invoked with
    /// `expected_core = Some(peer)` and MUST bind the checked signature to
    /// the *peer's* current grant/epoch inside `check_ack` — never the
    /// local authority. Any failure freezes the owner; the caller must
    /// hold the shared admission gate.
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
        self.coordinator
            .note_ack_accepted(peer, digest, foreign_ack, now, check_ack)
    }

    /// Persist the outgoing ACK delivery obligation for `(peer, digest)`
    /// BEFORE the first ACK emission attempt. `peer` is the intended
    /// recipient transport core, never the event issuer. Any failure
    /// freezes the owner; the caller must hold the shared gate.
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
        self.coordinator
            .note_ack_delivery(peer, digest, now, check_ack)
    }

    /// Bounded snapshot of UNCONFIRMED outgoing ACK delivery obligations
    /// for `peer`, each with its exact stored local ACK bytes. At most
    /// `limit` entries (`1..=8`). Caller holds the gate.
    pub fn pending_ack_delivery(
        &mut self,
        peer: u8,
        limit: usize,
        now: u64,
    ) -> io::Result<Vec<([u8; 32], Vec<u8>)>> {
        self.coordinator.pending_ack_delivery(peer, limit, now)
    }

    /// Whether any unconfirmed outgoing ACK delivery obligation exists
    /// (any peer). Readiness gate; also drain `next_ack_recovery`
    /// before DONE so pre-tag6 local ACKs cannot silently survive.
    pub fn ack_delivery_pending(&mut self, now: u64) -> io::Result<bool> {
        self.coordinator.ack_delivery_pending(now)
    }

    /// Commit (ledger) generation at which `digest` was committed.
    /// Needed to bind a local ACK to (namespace, seq, generation).
    pub fn local_ack_generation(&mut self, digest: [u8; 32], now: u64) -> io::Result<u64> {
        self.coordinator.local_ack_generation(digest, now)
    }

    /// Next single ACK-recovery candidate for `peer` under its
    /// authenticated round response, or `None`. Only after `accept`;
    /// the signed summary is compared directly, never peer==issuer.
    /// Includes commits with no local ACK yet (crash gap).
    pub fn next_ack_recovery(
        &mut self,
        peer: u8,
        now: u64,
    ) -> io::Result<Option<(boreas_proto::v4_reconcile::Namespace, u64, [u8; 32])>> {
        self.coordinator.next_ack_recovery(peer, now)
    }

    /// Refresh the local ACK for `digest` under current grants: existing
    /// ACKs are re-signed once without refence (FenceState preserved),
    /// a missing ACK is fenced then signed once. Returns the exact
    /// stored local ACK. Any failure freezes the owner; gate held.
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
        self.coordinator
            .renew_ack(digest, now, fence, signer, check_ack)
    }

    /// Durably record that `peer` echoed ACKED for our stored local ACK of a
    /// committed digest. Requires a prior tag-6 registration for the exact
    /// `(peer, digest)`; unsolicited ACKED is rejected. Any failure freezes
    /// the owner; the caller must hold the shared admission gate.
    pub fn note_ack_received(&mut self, peer: u8, digest: [u8; 32], now: u64) -> io::Result<()> {
        self.coordinator.note_ack_received(peer, digest, now)
    }

    /// Whether a foreign ACK from `peer` for a committed digest is durably
    /// stored, returning its exact bytes. Bounded point query.
    pub fn ack_accepted(
        &mut self,
        peer: u8,
        digest: &[u8; 32],
        now: u64,
    ) -> io::Result<Option<Vec<u8>>> {
        self.coordinator.ack_accepted(peer, digest, now)
    }

    /// Whether `peer`'s ACKED receipt for a committed digest is durably
    /// stored. Bounded point query.
    pub fn acked_received(&mut self, peer: u8, digest: &[u8; 32], now: u64) -> io::Result<bool> {
        self.coordinator.acked_received(peer, digest, now)
    }

    /// Re-fence a durable event whose ACK was lost before crash or delivery.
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
        self.coordinator
            .retry_ack(digest, now, fence, signer, check_ack)
    }

    /// Close existing reconciliation rounds after authorization or membership changes.
    pub fn invalidate(&mut self) {
        self.coordinator.invalidate();
    }

    /// Invalidate a peer's reconciliation round when its channel is lost.
    pub fn disconnected(&mut self, peer: u8) {
        self.coordinator.disconnected(peer);
    }

    /// `Ok(true)` only when the existing coordinator reports `Ready` or
    /// `ReadySingleCore`. An empty log is current only for a directory whose
    /// sole member is this replayed receiver; every other condition is `Err`.
    pub fn current(
        &mut self,
        utc: u64,
        mono: Instant,
        peers: &[CorePeer<'_>],
        grants: &impl CurrentPeerGrant,
    ) -> io::Result<bool> {
        match self.coordinator.readiness(utc, mono, peers, grants)? {
            State::Ready | State::ReadySingleCore => Ok(true),
            State::Reconciling | State::Frozen => Err(bad()),
        }
    }
}
