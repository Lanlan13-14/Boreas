//! Boreas Next **B5b**: verified admission bound to a bounded stream request
//! ledger (pure policy; no I/O, no TLS, no clock, no codec, no mux driver).
//!
//! This module answers two questions for the future session driver:
//!
//! 1. *May this decoded `STREAM_OPEN` be handed to the mux at all, under the
//!    authorization the inner channel already proved?*
//! 2. *Is the exact request recorded for this stream still authorized at the
//!    moment one `STREAM_DATA` payload is about to be dispatched?*
//!
//! # Trusted input only
//!
//! [`SessionPolicy::new`] takes an [`AdmissionGuard`] the caller has already
//! built from a verifier-produced `VerifiedChannel`, plus the local target core
//! fixed by verified local configuration. Neither is derived from `HELLO`, a
//! locator, a certificate claim, or the peer's own `target_core` field. This
//! module never constructs a `VerifiedChannel`, never opens a transport, and
//! never reads a clock: `now` is caller-supplied fake monotonic time.
//!
//! The open body is the stable [`StreamOpen`] schema type. `StreamId` and
//! [`Lane`] come from the already-validated mux/stream layers. The mux's own
//! pending-open API is deliberately not a dependency here.
//!
//! # Check order
//!
//! [`SessionPolicy::admit_open`] applies, in order:
//!
//! 1. `target_core` equals the verified local target exactly;
//! 2. the raw `auth_epoch` is non-zero and equals the guard's current epoch;
//! 3. `class` names a known [`Lane`];
//! 4. `capability` contains no unknown bit;
//! 5. the lane's transaction-id rule is satisfied;
//! 6. the `address_ref` decodes (all-zero means "not applicable");
//! 7. the full [`AdmissionGuard::admit_open`] policy runs (class/lane legality,
//!    grant, attachment, address, relay, expiry, revoke/fence).
//!
//! The checks before the final admission call are wire-shape and identifier
//! checks on values this module is the first to interpret; the last is the
//! existing B5a policy, reused rather than duplicated. An unknown class byte
//! becomes [`PolicyError::UnsupportedClass`] (the schema layer intentionally
//! leaves `class` opaque).
//!
//! # Transaction ids
//!
//! Session contract §5.3 requires a non-zero `request_id` and a non-zero
//! `idempotency_key` **only for transactional classes**. This module enforces
//! that for the lanes the lifecycle contract names as committed/replayable
//! operations:
//!
//! | lane | non-zero `request_id` + `idempotency_key` |
//! |---|---|
//! | `ATTACH`, `ADDRESS`, `ENROLL`, `REVOKE` | required |
//! | `PUBLIC`, `EVENT`, `CONTROL`, `BUSINESS` | not required here |
//!
//! `CONTROL` carries both read-only status/directory operations and object
//! transactions whose replay identity lives in the signed object; the contract
//! does not state that every `CONTROL` stream is transactional, so a zero id is
//! not refused rather than denying a legitimate status read. `PUBLIC` is a
//! read-only subset, `EVENT` carries local notices, and `BUSINESS` carries E2E
//! bytes. This ledger only checks *presence*; it keeps no request-id history
//! and makes no replay/idempotency decision. Duplicate request ids are the
//! durable transaction layer's business, not this bounded in-memory table's.
//!
//! # Tentative permission is not mux acceptance
//!
//! [`SessionPolicy::admit_open`] is a clean, side-effect-free decision and
//! returns an opaque [`AdmitPermit`]. It reserves no identifier and records no
//! state: a mux refusal therefore cannot leak a half-created stream entry. The
//! caller sequences:
//!
//! ```text
//! permit = policy.admit_open(id, body, now)?;
//! mux decision -> accepted: policy.observe_commit(permit, now)?
//!              -> refused:  drop(permit); no ledger entry exists
//! ```
//!
//! This is deliberately **not** a single "pending" slot. The mux driver already
//! admits at most one pending open, so one permit is the common case; keeping
//! the policy ledger free of a pending entry means caller ordering cannot leak
//! state, and a future driver that allows several outstanding opens needs no
//! policy change. If strict one-at-a-time sequencing is desired, it belongs to
//! the driver, not to this ledger. `observe_commit` re-runs the full policy at
//! commit time, so a permit obtained before a revoke, fence or expiry cannot
//! install a stream afterwards (stale queued authorization).
//!
//! # Stored request and dispatch recheck
//!
//! `observe_commit` stores the **exact** [`StreamRequest`] (lane, auth epoch,
//! capability, address reference) in a table bounded to
//! [`MAX_TRACKED_STREAMS`] = 64 entries. The capability is never recomputed,
//! substituted, or replaced: committing a second request for an identifier
//! that is already tracked fails with [`PolicyError::AlreadyTracked`]. After a
//! close or reset the entry is gone; this bounded table keeps no tombstones, so
//! identifier non-reuse remains the mux ledger's job.
//!
//! [`SessionPolicy::recheck_data`] must be called for every inbound
//! `STREAM_DATA` immediately before dispatch, with the identifier and current
//! fake time. It looks up the exact stored request and repeats the full B5a
//! policy, which covers expiry, revoke, fence, a changed authorization epoch,
//! and stale attachment/address evidence. There is no cached "authorized"
//! flag and no reusable data token.
//!
//! # Lifecycle
//!
//! [`SessionPolicy::on_close`] drops the entry when the mux reports that the
//! stream is fully closed (both directions); [`SessionPolicy::on_reset`] drops
//! it on either reset. Both are idempotent and return whether an entry was
//! removed. A half-close where inbound data is still legal must not call
//! `on_close`. Terminal frames never resurrect state.
//!
//! # Deliberately not modelled
//!
//! Identifier parity/role, sequential-id bookkeeping, the mux's per-class
//! concurrency budgets, rate limits, byte credit/windows, queues, timers, wire
//! error codes, request-id replay storage, and any transport or TLS. Those stay
//! with the mux ledger, admission instance, and caller respectively. The
//! [`MAX_TRACKED_STREAMS`] ceiling only bounds this table's memory; it is not a
//! concurrency admission decision.

#![forbid(unsafe_code)]

use std::{collections::BTreeMap, error::Error, fmt, num::NonZeroU16};

use boreas_proto::next::open::StreamOpen;

use crate::{
    next_admission::{
        AddressRef, AdmissionError, AdmissionGuard, AuthEpoch, CapabilitySet, MonoTime,
        StreamRequest,
    },
    next_credit::Lane,
    next_stream::{MAX_CONCURRENT_STREAMS, StreamId},
};

/// Hard ceiling on tracked stream requests, matching the named-class concurrency
/// ceiling. Smaller anonymous/enrollment budgets are mux/admission decisions.
pub const MAX_TRACKED_STREAMS: usize = MAX_CONCURRENT_STREAMS as usize;

/// The verified local target core named by every accepted `STREAM_OPEN`.
///
/// It is local configuration, not a peer claim. The wire field is 16 bits and
/// zero is reserved, so an exactly matching value is required; a value naming
/// another core (or the same low byte in another network numbering) never
/// matches.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalCoreTarget(NonZeroU16);

impl LocalCoreTarget {
    /// Accept a verified local target core id; zero is refused.
    #[must_use]
    pub fn from_verified(node_id: u16) -> Option<Self> {
        NonZeroU16::new(node_id).map(Self)
    }

    /// The local target core/node id as encoded in `target_core`.
    #[must_use]
    pub const fn node_id(self) -> u16 {
        self.0.get()
    }
}

/// A clean, tentative policy decision for one `STREAM_OPEN`.
///
/// It reserves nothing: the stream exists in this ledger only after
/// [`SessionPolicy::observe_commit`]. The body is not exposed; the caller
/// already holds the parsed [`StreamOpen`].
#[derive(Clone, Eq, PartialEq)]
pub struct AdmitPermit {
    id: StreamId,
    target: LocalCoreTarget,
    request: StreamRequest,
}

impl AdmitPermit {
    /// Identifier this permission was computed for.
    #[must_use]
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// Lane admitted for this identifier.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.request.lane
    }
}

impl fmt::Debug for AdmitPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The stored request may carry identifiers and an address reference.
        f.debug_struct("AdmitPermit")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Why a stream-open policy decision or a data recheck failed.
///
/// Variants are secret-free: they never echo an identifier, epoch, address,
/// capability bitmap, or request/idempotency key, and choose no wire code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PolicyError {
    /// `class` is not one of the eight known stream lanes.
    UnsupportedClass,
    /// `target_core` does not name the verified local core exactly.
    TargetMismatch,
    /// The raw `auth_epoch` field was zero.
    ZeroEpoch,
    /// The raw `auth_epoch` field is not the guard's current epoch.
    EpochChanged,
    /// A transactional lane carried `request_id == 0`.
    RequestIdRequired,
    /// A transactional lane carried an all-zero `idempotency_key`.
    IdempotencyKeyRequired,
    /// The identifier already has a committed request in this ledger.
    AlreadyTracked,
    /// The bounded table is full; no entry was added.
    LedgerFull,
    /// No committed request exists for this identifier.
    UnknownStream,
    /// The reused B5a admission policy refused the request.
    Admission(AdmissionError),
}

impl PolicyError {
    /// Static diagnostic text. Contains no caller input.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnsupportedClass => "stream class is not a known lane",
            Self::TargetMismatch => "stream open or permit targets another core",
            Self::ZeroEpoch => "stream open authorization epoch is zero",
            Self::EpochChanged => "stream open authorization epoch is not current",
            Self::RequestIdRequired => "transaction class requires a non-zero request id",
            Self::IdempotencyKeyRequired => "transaction class requires a non-zero idempotency key",
            Self::AlreadyTracked => "stream already has a committed request",
            Self::LedgerFull => "stream request ledger is full",
            Self::UnknownStream => "no committed request for this stream",
            Self::Admission(error) => error.message(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl Error for PolicyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Admission(error) => Some(error),
            _ => None,
        }
    }
}

/// Whether this lane must carry a non-zero request id and idempotency key.
///
/// Only lanes the lifecycle contract defines as committed/replayable
/// transactions are listed; an uncertain class is left unconstrained instead
/// of denying a legitimate open. See the module table.
const fn requires_transaction_ids(lane: Lane) -> bool {
    matches!(
        lane,
        Lane::Enroll | Lane::Attach | Lane::Address | Lane::Revoke
    )
}

/// Bounded association of one verified [`AdmissionGuard`] with the exact
/// [`StreamRequest`] of every stream the mux has accepted.
///
/// It holds no socket, timer, queue, codec, or durable transaction state, and
/// never mutates the authorization evidence on its own.
#[derive(Debug)]
pub struct SessionPolicy {
    guard: AdmissionGuard,
    local_target: LocalCoreTarget,
    requests: BTreeMap<StreamId, StreamRequest>,
}

impl SessionPolicy {
    /// Bind a verified guard to this session's verified local target core.
    #[must_use]
    pub const fn new(guard: AdmissionGuard, local_target: LocalCoreTarget) -> Self {
        Self {
            guard,
            local_target,
            requests: BTreeMap::new(),
        }
    }

    /// The verified local target core every open must name.
    #[must_use]
    pub const fn local_target(&self) -> LocalCoreTarget {
        self.local_target
    }

    /// The verified admission guard, for read-only inspection.
    #[must_use]
    pub const fn guard(&self) -> &AdmissionGuard {
        &self.guard
    }

    /// Mutable access for the trusted lifecycle adapter (commit attachment,
    /// address proof, relay grant, revoke, fence). Stream entries are not
    /// touched by those operations; every later recheck sees the new state.
    pub fn guard_mut(&mut self) -> &mut AdmissionGuard {
        &mut self.guard
    }

    /// Number of committed stream requests.
    #[must_use]
    pub fn active_len(&self) -> usize {
        self.requests.len()
    }

    /// Whether no stream request is committed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    /// Whether a committed request exists for this identifier.
    #[must_use]
    pub fn contains(&self, id: StreamId) -> bool {
        self.requests.contains_key(&id)
    }

    /// Committed identifiers in ascending order.
    pub fn active_ids(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.requests.keys().copied()
    }

    /// The exact request stored for an identifier, if any.
    #[must_use]
    pub fn requested(&self, id: StreamId) -> Option<StreamRequest> {
        self.requests.get(&id).copied()
    }

    /// Decide one `STREAM_OPEN` without changing any state.
    ///
    /// The returned [`AdmitPermit`] is only a tentative verdict. The caller
    /// must obtain the mux's decision and then call [`Self::observe_commit`] for
    /// an accepted identifier, or simply drop the permit when the mux refuses.
    pub fn admit_open(
        &self,
        id: StreamId,
        body: StreamOpen,
        now: MonoTime,
    ) -> Result<AdmitPermit, PolicyError> {
        if body.target_core() != self.local_target.node_id() {
            return Err(PolicyError::TargetMismatch);
        }
        let auth_epoch = AuthEpoch::from_raw(body.auth_epoch()).ok_or(PolicyError::ZeroEpoch)?;
        if auth_epoch != self.guard.auth_epoch() {
            return Err(PolicyError::EpochChanged);
        }
        let lane = Lane::from_code(body.class()).ok_or(PolicyError::UnsupportedClass)?;
        let capability =
            CapabilitySet::from_bits(body.capability()).map_err(PolicyError::Admission)?;
        let transactional = requires_transaction_ids(lane);
        if transactional && body.request_id() == 0 {
            return Err(PolicyError::RequestIdRequired);
        }
        if transactional && body.idempotency_key() == [0; 16] {
            return Err(PolicyError::IdempotencyKeyRequired);
        }
        let request = StreamRequest {
            lane,
            auth_epoch,
            capability,
            address_ref: AddressRef::from_bytes(body.address_ref()),
        };
        self.guard
            .admit_open(&request, now)
            .map_err(PolicyError::Admission)?;
        Ok(AdmitPermit {
            id,
            target: self.local_target,
            request,
        })
    }

    /// Record the exact request after the mux accepted the identifier.
    ///
    /// The full policy is repeated at commit time so authorization queued
    /// before a revoke, fence, expiry, or epoch change cannot install state.
    /// A permit produced by a policy bound to a different local target cannot
    /// be committed here.
    /// An identifier that is already tracked is refused and its stored request
    /// (including the originally requested capability) is never replaced.
    /// Filling the table refuses the commit; it never evicts an active entry.
    pub fn observe_commit(
        &mut self,
        permit: AdmitPermit,
        now: MonoTime,
    ) -> Result<(), PolicyError> {
        if permit.target != self.local_target {
            return Err(PolicyError::TargetMismatch);
        }
        if self.requests.contains_key(&permit.id) {
            return Err(PolicyError::AlreadyTracked);
        }
        if self.requests.len() >= MAX_TRACKED_STREAMS {
            return Err(PolicyError::LedgerFull);
        }
        self.guard
            .recheck(&permit.request, now)
            .map_err(PolicyError::Admission)?;
        self.requests.insert(permit.id, permit.request);
        Ok(())
    }

    /// Recheck the exact request for `id` immediately before `STREAM_DATA`
    /// dispatch. Returns the lane so the caller can compare it with the mux's
    /// own classification.
    ///
    /// Any refusal means the payload must not reach a handler: the stream is
    /// unknown, expired, revoked, fenced, or no longer has current attachment
    /// or address evidence.
    pub fn recheck_data(&self, id: StreamId, now: MonoTime) -> Result<Lane, PolicyError> {
        let request = self.requests.get(&id).ok_or(PolicyError::UnknownStream)?;
        self.guard
            .recheck(request, now)
            .map_err(PolicyError::Admission)?;
        Ok(request.lane)
    }

    /// Drop a fully closed stream. Returns whether an entry was removed.
    #[must_use]
    pub fn on_close(&mut self, id: StreamId) -> bool {
        self.requests.remove(&id).is_some()
    }

    /// Drop a reset stream. Returns whether an entry was removed.
    #[must_use]
    pub fn on_reset(&mut self, id: StreamId) -> bool {
        self.requests.remove(&id).is_some()
    }
}

#[cfg(test)]
mod tests;
