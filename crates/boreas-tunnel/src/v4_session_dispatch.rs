//! Boreas Next **B5b-2**: internal/test-driven inbound dispatch wrapper.
//!
//! This module is the smallest composition of the three pure pieces added so
//! far: [`MuxDriver`] classifies inbound frames, [`SessionPolicy`] binds the
//! verified [`AdmissionGuard`] to exact stream requests, and this wrapper makes
//! the ordering explicit:
//!
//! ```text
//! STREAM_OPEN offered
//!   -> policy decision (target, epoch, class, capability, transaction ids)
//!   -> policy rejects: mux spends the identifier, no stream, no request entry
//!   -> policy admits: mux decides acceptance
//!        ctx refused (draining/concurrency): identifier spent, no commit
//!        ctx accepted: policy.observe_commit(permit)
//!            commit refused: purge the mux stream, poison, terminal error
//!            commit accepted: one authorized stream
//!
//! STREAM_DATA offered
//!   -> exact stored request exists
//!   -> stored lane == mux lane and stored epoch == current channel epoch
//!   -> policy.recheck_data(now) repeats the full policy
//!   -> only then is the DataNotice released
//! ```
//!
//! Nothing here authenticates, constructs a `VerifiedChannel`, encodes a frame,
//! reads a clock, opens a socket, or starts a runtime. The constructor takes a
//! guard that the caller already obtained from the verifier seam; there is no
//! unauthenticated or test-only bypass constructor. `now` is caller-supplied
//! fake monotonic time, as in B5a/B5b.
//!
//! # Why the wrapper owns both halves
//!
//! Admission alone cannot spend an identifier, and the mux alone cannot know
//! authorization. Keeping both here makes the three failure points atomic at
//! the caller's granularity:
//!
//! * **policy reject** — the mux must call `reject_peer_open` so the peer's next
//!   sequential identifier is not mistaken for a gap. No policy entry exists.
//! * **mux refusal** — draining and concurrency refusals have already consumed
//!   the identifier. The permit is dropped; committing it would authorize a
//!   stream the mux never created, so it is not committed.
//! * **commit refusal after acceptance** — this is an internal inconsistency or
//!   a full ledger. The mux stream is removed and the wrapper becomes terminal:
//!   no unauthorized stream is left tracked. In a correctly synchronized caller
//!   this cannot happen, because admission and commit use the same `now` and the
//!   mux budget is not above [`crate::v4_session_policy::MAX_TRACKED_STREAMS`].
//!
//! # Data release
//!
//! [`DispatchEvent::Data`] is the only variant that carries a [`DataNotice`].
//! Every other data outcome drops the payload: a policy refusal becomes
//! [`DispatchEvent::DataRejected`] and releases no bytes; an untracked stream or
//! a lane/epoch inconsistency is terminal. Rejected bytes still need the
//! caller's separate credit accounting; this wrapper never refunds or releases
//! receive credit.
//!
//! # Lifecycle
//!
//! A peer `FIN(Closed)`, a reset, or a local full close/reset removes the
//! policy entry. A half-close keeps it because inbound data may still be legal.
//! `FIN(Ignored)` also drops any stale entry defensively. Terminal identifiers
//! never resurrect state.
//!
//! # Deliberately not modelled
//!
//! Wire error codes, RST/GOAWAY emission, retry policy, byte credit, queues,
//! timers, handshake/auth, and transport. Local opening is limited to the
//! policy/mux allocation path in [`SessionDispatch::open_local`]. `CONN_CREDIT`
//! and `GOAWAY` are passed through as classified candidates only.

#![forbid(unsafe_code)]

use std::{error::Error, fmt};

use boreas_proto::v4::{
    fixed::{GoAway, Ping, Pong},
    lane_credit::ConnCredit,
    open::StreamOpen,
};

use crate::{
    v4_admission::{AdmissionGuard, MonoTime},
    v4_credit::Lane,
    v4_mux_driver::{DataNotice, DriverError, DriverEvent, MuxDriver, OpenNotice},
    v4_session_policy::{LocalCoreTarget, PolicyError, SessionPolicy},
    v4_stream::{
        ErrorScope, FinOutcome, GoawayEffect, LocalClose, PeerOpen, Refusal, ResetOutcome, Role,
        StreamId,
    },
};

/// One resolved inbound frame.
///
/// `OpenAccepted`, `OpenRejected`, and `OpenRefused` are mutually exclusive
/// outcomes of one `STREAM_OPEN`; only `OpenAccepted` has a committed request.
/// Only `Data` carries deliverable payload.
#[derive(Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DispatchEvent {
    /// The policy admitted and the mux created the stream; the request committed.
    OpenAccepted {
        /// Identifier the peer opened.
        id: StreamId,
        /// Lane recorded by both policy and mux.
        lane: Lane,
    },
    /// The policy refused; the mux spent the identifier and no stream exists.
    OpenRejected {
        /// Identifier that was spent.
        id: StreamId,
        /// Secret-free policy refusal.
        error: PolicyError,
    },
    /// The policy admitted but the mux refused (draining or concurrency). The
    /// identifier is spent; no stream and no policy request exist.
    OpenRefused {
        /// Identifier that was spent.
        id: StreamId,
        /// Mux refusal; the caller answers `RST` only for a budget refusal.
        refusal: Refusal,
    },
    /// Deliverable bytes. The policy recheck passed immediately before release.
    Data(DataNotice),
    /// Policy refused this data. Payload was dropped; `bytes` is for the
    /// caller's separate receive-credit accounting.
    DataRejected {
        /// Stream identifier.
        id: StreamId,
        /// Lane recorded at open.
        lane: Lane,
        /// Declared payload byte count, unchanged.
        bytes: u32,
        /// Secret-free policy refusal.
        error: PolicyError,
    },
    /// Peer direction finished, or the frame was ignored on a terminal id.
    Fin {
        /// Stream identifier.
        id: StreamId,
        /// Mux outcome.
        outcome: FinOutcome,
    },
    /// Peer reset applied, or ignored on a terminal id.
    Reset {
        /// Stream identifier.
        id: StreamId,
        /// Raw reset code; this wrapper does not interpret the registry.
        code: u16,
        /// Mux outcome.
        outcome: ResetOutcome,
    },
    /// Parsed cumulative lane release watermark; not applied here.
    ConnCredit(ConnCredit),
    /// Direct keepalive probe, untouched by the stream authorization state.
    Ping(Ping),
    /// Direct keepalive echo candidate, not yet matched to a sent probe.
    Pong(Pong),
    /// Peer `GOAWAY` watermark and unprocessed-local-stream report; not acted on.
    GoAway {
        /// Parsed fixed payload.
        notice: GoAway,
        /// Local streams the peer declared unprocessed.
        effect: GoawayEffect,
    },
}

/// Result of one [`SessionDispatch::push`] call.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "the step carries the resolved event and exact consumed byte count"]
pub struct DispatchStep {
    consumed: usize,
    event: Option<DispatchEvent>,
}

impl DispatchStep {
    fn buffered(consumed: usize) -> Self {
        Self {
            consumed,
            event: None,
        }
    }

    fn with_event(consumed: usize, event: DispatchEvent) -> Self {
        Self {
            consumed,
            event: Some(event),
        }
    }

    /// Bytes taken from this input slice.
    #[must_use]
    pub fn consumed(&self) -> usize {
        self.consumed
    }

    /// The resolved event, if a complete frame was produced.
    #[must_use]
    pub fn event(&self) -> Option<&DispatchEvent> {
        self.event.as_ref()
    }

    /// Take the resolved event.
    #[must_use]
    pub fn into_event(self) -> Option<DispatchEvent> {
        self.event
    }
}

/// Why dispatch refused an operation.
///
/// Variants never echo payload bytes, identifiers, field values, capabilities,
/// or addresses, and choose no wire code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DispatchError {
    /// The mux driver failed or the internal sequence was broken.
    Driver(DriverError),
    /// The mux accepted but the policy commit refused. The stream was purged
    /// and the wrapper is terminal.
    CommitRefused(PolicyError),
    /// A local open was refused by the policy before any stream was committed.
    LocalOpenRefused(PolicyError),
    /// The mux has a live stream with no committed policy request.
    UntrackedStream,
    /// The stored lane or epoch did not match the mux's data classification.
    LaneMismatch,
    /// A previous terminal failure permanently disabled the wrapper.
    Poisoned,
}

impl DispatchError {
    /// Framing consequence. Only connection scope is permanently terminal.
    #[must_use]
    pub const fn scope(self) -> ErrorScope {
        match self {
            Self::Driver(error) => error.scope(),
            Self::CommitRefused(_)
            | Self::UntrackedStream
            | Self::LaneMismatch
            | Self::Poisoned => ErrorScope::Connection,
            Self::LocalOpenRefused(_) => ErrorScope::Local,
        }
    }

    /// Whether the connection must be torn down.
    #[must_use]
    pub const fn is_connection_error(self) -> bool {
        matches!(self.scope(), ErrorScope::Connection)
    }

    /// Static diagnostic text, with no input values.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Driver(error) => error.message(),
            Self::CommitRefused(error) => error.message(),
            Self::LocalOpenRefused(error) => error.message(),
            Self::UntrackedStream => "stream data has no committed policy request",
            Self::LaneMismatch => "stream data does not match the committed request",
            Self::Poisoned => "session dispatch is poisoned after a terminal failure",
        }
    }
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl Error for DispatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Driver(error) => Some(error),
            Self::CommitRefused(error) => Some(error),
            Self::LocalOpenRefused(error) => Some(error),
            _ => None,
        }
    }
}

/// Inbound wrapper that owns one [`MuxDriver`] and one [`SessionPolicy`].
///
/// It accepts only post-auth input; construction is the trust boundary. No
/// state is shared with the v3 session runtime.
#[derive(Debug)]
pub struct SessionDispatch {
    mux: MuxDriver,
    policy: SessionPolicy,
    failed: bool,
}

impl SessionDispatch {
    /// Build a dispatch around a caller-verified preparation channel.
    ///
    /// The guard must already contain the verifier's class, epoch, grants and
    /// expiry; the target must come from verified local configuration. This
    /// constructor performs no authentication.
    pub fn new(
        role: Role,
        max_concurrent: u8,
        guard: AdmissionGuard,
        local_target: LocalCoreTarget,
    ) -> Result<Self, DispatchError> {
        let mux = MuxDriver::new(role, max_concurrent).map_err(DispatchError::Driver)?;
        Ok(Self::from_parts(
            mux,
            SessionPolicy::new(guard, local_target),
        ))
    }

    /// Compose already-built halves. Both must describe the same connection and
    /// the policy must be bound to the same verified target as the mux's role.
    pub fn from_parts(mux: MuxDriver, policy: SessionPolicy) -> Self {
        Self {
            mux,
            policy,
            failed: false,
        }
    }

    /// Whether a terminal failure has disabled this wrapper.
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        self.failed
    }

    /// Live mux streams.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.mux.active_streams()
    }

    /// Read-only mux views used by the production bridge's handoff checks.
    /// They describe the existing connection and never construct a new ledger.
    #[cfg(any(test, feature = "openssl-inner-tls"))]
    pub(crate) fn role(&self) -> Role { self.mux.role() }
    #[cfg(any(test, feature = "openssl-inner-tls"))]
    pub(crate) fn max_concurrent(&self) -> u8 { self.mux.max_concurrent() }
    #[cfg(any(test, feature = "openssl-inner-tls"))]
    pub(crate) fn buffered_len(&self) -> usize { self.mux.buffered_len() }
    #[cfg(any(test, feature = "openssl-inner-tls"))]
    pub(crate) fn mux_failed(&self) -> bool { self.mux.is_failed() }
    #[cfg(test)]
    pub(crate) fn next_local_id(&self) -> Option<StreamId> { self.mux.next_local_id() }

    /// Identifier waiting for a decision. Always `None` after a complete
    /// `push`, because this wrapper resolves the decision inside that call.
    #[must_use]
    pub const fn pending_id(&self) -> Option<StreamId> {
        self.mux.pending_id()
    }

    /// Identifier the peer must use for its next `STREAM_OPEN`.
    #[must_use]
    pub fn next_peer_id(&self) -> Option<StreamId> {
        self.mux.next_peer_id()
    }

    /// Highest inbound identifier the mux actually accepted.
    #[must_use]
    pub const fn last_accepted_peer_id(&self) -> u32 {
        self.mux.last_accepted_peer_id()
    }

    /// Read-only policy view: verifier facts and committed request identifiers.
    #[must_use]
    pub const fn policy(&self) -> &SessionPolicy {
        &self.policy
    }

    /// Mutable guard access for the trusted lifecycle adapter (install
    /// attachment/address/relay, revoke, fence). Every later data recheck sees
    /// the new state.
    pub fn guard_mut(&mut self) -> &mut AdmissionGuard {
        self.policy.guard_mut()
    }

    /// Local verified target for the session this policy guards.
    #[must_use]
    pub const fn local_target(&self) -> crate::v4_session_policy::LocalCoreTarget {
        self.policy.local_target()
    }

    /// Read-only admission guard; for a mutable lifecycle update use
    /// `guard_mut`, which is intentionally private to trusted owner code.
    #[must_use]
    pub const fn guard(&self) -> &crate::v4_admission::AdmissionGuard {
        self.policy.guard()
    }

    /// The exact admitted stream request, if still active.
    #[must_use]
    pub fn stream_lane(&self, id: StreamId) -> Option<Lane> {
        self.policy.requested(id).map(|r| r.lane)
    }

    pub fn requested(
        &self,
        id: StreamId,
    ) -> Option<crate::v4_admission::StreamRequest> {
        self.policy.requested(id)
    }

    /// Open one locally initiated stream under the same verified policy used
    /// for inbound opens.
    ///
    /// The caller supplies the exact `STREAM_OPEN` body it will encode. The
    /// policy checks the next identifier before mux allocation, so a refusal
    /// does not skip an identifier the peer expects. A commit
    /// refusal after mux acceptance is an internal invariant failure and
    /// poisons the wrapper.
    pub fn open_local(
        &mut self,
        body: StreamOpen,
        now: MonoTime,
    ) -> Result<StreamId, DispatchError> {
        self.ensure_usable()?;
        let lane = Lane::from_code(body.class()).ok_or(DispatchError::LocalOpenRefused(
            PolicyError::UnsupportedClass,
        ))?;
        // Admission must precede allocation: the peer requires consecutive IDs
        // and cannot observe a locally refused OPEN. Burning one here would make
        // the next successfully transmitted OPEN a protocol error.
        let candidate = self.mux.next_local_id().ok_or(DispatchError::Driver(
            DriverError::Stream(crate::v4_stream::StreamError::StreamIdExhausted),
        ))?;
        let permit = self.policy.admit_open(candidate, body, now)
            .map_err(DispatchError::LocalOpenRefused)?;
        let id = match self.mux.open_local(lane) {
            Ok(id) => id,
            Err(error) => {
                if error.is_connection_error() {
                    self.fail();
                }
                return Err(DispatchError::Driver(error));
            }
        };
        if id != candidate {
            self.fail();
            return Err(DispatchError::UntrackedStream);
        }
        if let Err(error) = self.policy.observe_commit(permit, now) {
            let _ = self.mux.reset_local(id);
            self.fail();
            return Err(DispatchError::CommitRefused(error));
        }
        Ok(id)
    }

    /// Check both directional state and the complete current authorization.
    /// Call again immediately before emitting each queued DATA frame.
    pub fn recheck_outbound(&self, id: StreamId, now: MonoTime) -> Result<Lane, PolicyError> {
        use crate::v4_stream::StreamState;
        if !matches!(self.mux.stream_state(id), Some(StreamState::Open | StreamState::HalfClosedRemote)) {
            return Err(PolicyError::UnknownStream);
        }
        self.policy.recheck_data(id, now)
    }
    /// Feed one input slice and resolve at most one frame.
    ///
    /// While a complete `STREAM_OPEN` is being resolved, no other byte is
    /// consumed. A partial frame returns `event() == None`.
    pub fn push(&mut self, input: &[u8], now: MonoTime) -> Result<DispatchStep, DispatchError> {
        self.ensure_usable()?;
        let step = match self.mux.push(input) {
            Ok(step) => step,
            Err(error) => {
                if error.is_connection_error() {
                    self.fail();
                }
                return Err(DispatchError::Driver(error));
            }
        };
        let consumed = step.consumed();
        let Some(event) = step.into_event() else {
            return Ok(DispatchStep::buffered(consumed));
        };
        match event {
            DriverEvent::Open(notice) => self.on_open(consumed, notice, now),
            DriverEvent::Data(notice) => self.on_data(consumed, notice, now),
            DriverEvent::Fin { id, outcome } => {
                if matches!(outcome, FinOutcome::Closed | FinOutcome::Ignored) {
                    let _ = self.policy.on_close(id);
                }
                Ok(DispatchStep::with_event(
                    consumed,
                    DispatchEvent::Fin { id, outcome },
                ))
            }
            DriverEvent::Reset { id, code, outcome } => {
                let _ = self.policy.on_reset(id);
                Ok(DispatchStep::with_event(
                    consumed,
                    DispatchEvent::Reset { id, code, outcome },
                ))
            }
            DriverEvent::ConnCredit(credit) => Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::ConnCredit(credit),
            )),
            DriverEvent::Ping(ping) => Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::Ping(ping),
            )),
            DriverEvent::Pong(pong) => Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::Pong(pong),
            )),
            DriverEvent::GoAway { notice, effect } => Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::GoAway { notice, effect },
            )),
        }
    }

    /// Finish the local direction. A full close purges the policy request; a
    /// half-close keeps it because inbound data may still be legal.
    #[must_use]
    pub fn fin_local(&mut self, id: StreamId) -> Option<LocalClose> {
        let outcome = self.mux.fin_local(id)?;
        if matches!(outcome, LocalClose::Closed) {
            let _ = self.policy.on_close(id);
        }
        Some(outcome)
    }

    /// Abort a stream in both directions and purge its policy request.
    #[must_use]
    pub fn reset_local(&mut self, id: StreamId) -> Option<Lane> {
        let lane = self.mux.reset_local(id);
        let _ = self.policy.on_reset(id);
        lane
    }

    fn on_open(
        &mut self,
        consumed: usize,
        notice: OpenNotice,
        now: MonoTime,
    ) -> Result<DispatchStep, DispatchError> {
        let id = notice.id();
        let permit = match self.policy.admit_open(id, notice.body(), now) {
            Ok(permit) => permit,
            Err(error) => {
                if let Err(driver) = self.mux.reject_pending(id) {
                    return self.fatal(driver);
                }
                return Ok(DispatchStep::with_event(
                    consumed,
                    DispatchEvent::OpenRejected { id, error },
                ));
            }
        };
        let lane = permit.lane();
        match self.mux.admit_pending(id, lane) {
            Ok(PeerOpen::Accepted { .. }) => {
                if let Err(error) = self.policy.observe_commit(permit, now) {
                    self.purge(id);
                    self.fail();
                    return Err(DispatchError::CommitRefused(error));
                }
                Ok(DispatchStep::with_event(
                    consumed,
                    DispatchEvent::OpenAccepted { id, lane },
                ))
            }
            Ok(PeerOpen::Refused {
                id: refused,
                refusal,
            }) => Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::OpenRefused {
                    id: refused,
                    refusal,
                },
            )),
            Err(error) => self.fatal(error),
        }
    }

    fn on_data(
        &mut self,
        consumed: usize,
        notice: DataNotice,
        now: MonoTime,
    ) -> Result<DispatchStep, DispatchError> {
        let id = notice.id();
        let lane = notice.class();
        let bytes = notice.bytes();
        let Some(request) = self.policy.requested(id) else {
            self.purge(id);
            self.fail();
            return Err(DispatchError::UntrackedStream);
        };
        if request.lane != lane {
            self.purge(id);
            self.fail();
            return Err(DispatchError::LaneMismatch);
        }
        if request.auth_epoch != self.policy.guard().auth_epoch() {
            return Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::DataRejected {
                    id,
                    lane,
                    bytes,
                    error: PolicyError::EpochChanged,
                },
            ));
        }
        match self.policy.recheck_data(id, now) {
            Ok(stored) if stored == lane => Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::Data(notice),
            )),
            Ok(_) => {
                self.purge(id);
                self.fail();
                Err(DispatchError::LaneMismatch)
            }
            Err(PolicyError::UnknownStream) => {
                self.purge(id);
                self.fail();
                Err(DispatchError::UntrackedStream)
            }
            Err(error) => Ok(DispatchStep::with_event(
                consumed,
                DispatchEvent::DataRejected {
                    id,
                    lane,
                    bytes,
                    error,
                },
            )),
        }
    }

    fn purge(&mut self, id: StreamId) {
        let _ = self.mux.reset_local(id);
        let _ = self.policy.on_reset(id);
    }

    fn fatal(&mut self, error: DriverError) -> Result<DispatchStep, DispatchError> {
        self.fail();
        Err(DispatchError::Driver(error))
    }

    fn fail(&mut self) {
        self.failed = true;
    }

    fn ensure_usable(&self) -> Result<(), DispatchError> {
        if self.failed {
            Err(DispatchError::Poisoned)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
