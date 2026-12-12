//! Runtime owner for one formal revocation ledger. It loads an existing log,
//! verifies one current signed event, persists and fences it, and returns the
//! durable ACK. It does not create a missing ledger, admit attachments, or
//! install a transport. The caller holds the shared admission gate for every
//! call and closes it on any error. `Ok(true)` from `current` is not durable
//! and must be recomputed from fresh membership before each authorization.

use crate::{
    VerifiedNetworkContext,
    next_reconcile::{Coordinator, CurrentPeerGrant, State},
    next_revocation_ack_check::CheckedAckSignatures,
    next_revocation_event::{self, VerifiedRevokerKeys},
    next_revocation_log::{AckSigner, Fence, Receive},
    node_directory::{CorePeer, VerifiedMembership},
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
    pub fn log(&self) -> &crate::next_revocation_log::RevocationLog {
        self.coordinator.log()
    }

    /// Validate that the transport's signed context matches the replayed ledger.
    pub fn matches_context(&mut self, policy: &VerifiedNetworkContext, membership: &VerifiedMembership,
        local: u8, generation: u64, identity_hash: [u8; 32], now: u64) -> bool {
        self.coordinator.matches_context(policy, membership, local, generation, identity_hash, now)
    }

    /// Open and fully replay an existing ledger. A missing file is an error;
    /// provisioning a new ledger remains an explicit operator action.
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
        V: FnMut(&[u8], u64) -> io::Result<crate::next_revocation_event::VerifiedEvent>,
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
    {
        let event = match next_revocation_event::verify_current(raw, keys, now, generation, epoch) {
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
    ) -> io::Result<Vec<(boreas_proto::next_reconcile::Namespace, u64, u64)>> {
        self.coordinator.missing(peer, now)
    }

    /// Import the next current-authorized event only after a peer summary
    /// identified the missing range. The shared admission gate must be held.
    pub fn import<F, A, C>(
        &mut self,
        peer: u8,
        event: &crate::next_revocation_event::VerifiedEvent,
        now: u64,
        fence: &mut F,
        signer: &mut A,
        check_ack: &mut C,
    ) -> io::Result<Receive>
    where
        F: Fence,
        A: AckSigner,
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
    {
        self.coordinator.import(peer, event, now, fence, signer, check_ack)
    }

    /// Retrieve a bounded event from the durable ledger for an authenticated peer.
    pub fn event(
        &mut self,
        namespace: boreas_proto::next_reconcile::Namespace,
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
        self.coordinator.signed_response_for(request, now, grant, ed_der, pq_der)
    }

    /// Enumerate committed events requiring re-fence and a durable ACK.
    pub fn pending_acks(&mut self, now: u64) -> io::Result<Vec<[u8; 32]>> {
        self.coordinator.pending_acks(now)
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
        C: FnMut(&[u8], [u8; 32]) -> io::Result<CheckedAckSignatures>,
    {
        self.coordinator.retry_ack(digest, now, fence, signer, check_ack)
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
