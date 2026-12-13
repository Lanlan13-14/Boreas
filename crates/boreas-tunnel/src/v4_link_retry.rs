//! Pure orchestration for one native v4 link's startup, session drop and
//! dialer-only reconnect.
//!
//! This is a state machine, not a node. It opens no socket, performs no
//! authentication, sends no frame, owns no timer or thread and reads no clock:
//! the caller supplies monotonic [`Instant`]s and carries out every action a
//! [`Decision`] names. A decision is an **intent**, not evidence that a
//! transport, authenticated session or timer exists.
//!
//! # Scope and direction
//!
//! One [`LinkLifecycle`] covers exactly one provisioned link. [`LinkRole`] is
//! the transport direction of that link, not an authorization: `Dialer` is the
//! side that originally made the outbound connection (an Edge egress, or a Core
//! egress for a Core–Core link); `Acceptor` is the listening Core ingress. Only
//! a `Dialer` ever receives [`Decision::Dial`]. An acceptor never reverse-dials
//! an Edge, and [`LinkLifecycle::on_timer`] refuses to dial for it even if its
//! state were corrupted.
//!
//! The signed role pair, admission, and the proof that a peer is the configured
//! target all live below this owner. This module never sees, caches or infers
//! them; it is told that authentication succeeded or failed.
//!
//! # Live configuration, not cached policy
//!
//! Every method that can start a candidate or touch an authenticated session
//! takes the caller's current [`LinkConfig`]. Its role must equal the original
//! role; a changed direction is terminal [`StopReason::Configuration`], never a
//! silent switch. The local ping interval is read only when authentication
//! succeeds, so a candidate created before a configuration reload cannot arm a
//! stale timer. [`LinkConfig::ping_interval`] is `None` for a response-only
//! direction that must not originate probes.
//!
//! The interval is local policy. This owner never negotiates, substitutes or
//! shares it, and never compares WSS and Direct values. The matched-Pong
//! timeout (30 seconds after a flush, on either outer class) belongs to the
//! heartbeat owner; here it arrives only as
//! [`SessionLoss::HeartbeatTimeout`] and is treated as a retryable loss.
//!
//! # Drop, backoff and generations
//!
//! A retryable attempt failure or session loss removes the old session from
//! this state machine before scheduling anything. The caller must then drop the
//! transport, the heartbeat timer and the session layer's authorization epoch:
//! nothing in this module can reattach, resume or re-authorize an old
//! generation. A stale connected/authenticated/failed/lost result is answered
//! with [`Ignored::StaleGeneration`] and changes no state.
//!
//! Only the original dialer schedules retries. Delays use bounded exponential
//! windows with caller-supplied jitter; every delay lies in `[window / 2,
//! window]` and no window exceeds the configured ceiling. [`LinkLifecycle::on_activity`]
//! is a deliberate no-op: a Pong, a keepalive or data traffic cannot reset the
//! backoff, skip a deadline or extend a session. The retry round resets only
//! when a newly authenticated session is established.
//!
//! # Security failures
//!
//! Authentication rejection, missing authorization, revocation, fencing and a
//! cross-target/cross-generation decision are terminal. They never cause a
//! fallback, a different locator, a weaker class or another target. This state
//! machine has no target field at all, so such a downgrade is not representable.
//! A proactive termination requested by the operator or configuration is
//! likewise terminal and drops any live session.
//!
//! Because an owner is scoped to one link, a rejected *unauthenticated* inbound
//! candidate also ends this owner. Creating another owner for a future
//! candidate is an admission decision made by the caller, not a silent restart
//! here, so an anonymous peer cannot make this state machine itself loop.
//!
//! Unauthenticated work is not concurrent: while one attempt, authentication or
//! session is in flight, a second inbound connection, timer wakeup or duplicate
//! completion is refused with [`Ignored::Concurrent`] or
//! [`Ignored::WrongPhase`].
//!
//! # Deliberately not modelled
//!
//! Identity, credentials, signatures, the authorization epoch, session keys,
//! inner handshakes, TLS/WebSocket bytes, heartbeat deadlines, DNS, redirects,
//! admission counts, queues, worker threads, and wire error codes. The caller
//! owns all of them. This module is not by itself a runnable v4 node.

#![forbid(unsafe_code)]
#![allow(
    dead_code,
    reason = "the v4 runtime wiring consumes this pure owner in the next layer"
)]

use std::{
    error::Error,
    fmt,
    time::{Duration, Instant},
};

/// Default first retry window before jitter.
pub const DEFAULT_RECONNECT_BASE: Duration = Duration::from_secs(1);

/// Default retry window ceiling before jitter.
pub const DEFAULT_RECONNECT_MAX: Duration = Duration::from_secs(30);

/// Hard ceiling accepted by [`ReconnectPolicy::new`].
pub const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(300);

/// Transport direction of one scoped link. This is not a signed or authorized
/// role; the verified role pair belongs to the session layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkRole {
    /// The side that made the original outbound connection and is the only
    /// side allowed to retry it.
    Dialer,
    /// The listening side. It accepts at most one candidate at a time and
    /// never originates a connection.
    Acceptor,
}

/// The current configuration of this link, as read by the caller.
///
/// It is a snapshot only: the state machine never stores the interval outside
/// an authenticated session, and never stores the role except as the original
/// direction it was constructed with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkConfig {
    role: LinkRole,
    ping_interval: Option<Duration>,
}

impl LinkConfig {
    /// Build a snapshot. A zero interval is refused instead of being silently
    /// treated as "disabled"; absence of a local probe is exactly `None`.
    pub fn new(role: LinkRole, ping_interval: Option<Duration>) -> Result<Self, LinkConfigError> {
        if ping_interval.is_some_and(|interval| interval.is_zero()) {
            return Err(LinkConfigError::ZeroPingInterval);
        }
        Ok(Self {
            role,
            ping_interval,
        })
    }

    /// Direction this snapshot was provisioned for.
    #[must_use]
    pub const fn role(self) -> LinkRole {
        self.role
    }

    /// Local ping cadence, or `None` when this direction only answers probes.
    #[must_use]
    pub const fn ping_interval(self) -> Option<Duration> {
        self.ping_interval
    }
}

/// Why a current configuration snapshot cannot be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkConfigError {
    /// A zero interval was supplied; use `None` for a response-only direction.
    ZeroPingInterval,
}

impl fmt::Display for LinkConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a local ping interval must be non-zero")
    }
}

impl Error for LinkConfigError {}

/// Bounded exponential retry windows. The window for retry round `n` is
/// `min(base * 2^n, max)`; a caller-supplied jitter sample then chooses a point
/// in the upper half of that window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectPolicy {
    base: Duration,
    max: Duration,
}

impl ReconnectPolicy {
    /// One second initially, thirty seconds at the ceiling.
    pub const DEFAULT: Self = Self {
        base: DEFAULT_RECONNECT_BASE,
        max: DEFAULT_RECONNECT_MAX,
    };

    /// Validate the two bounds. The ceiling may not exceed
    /// [`MAX_RECONNECT_DELAY`].
    pub fn new(base: Duration, max: Duration) -> Result<Self, ReconnectPolicyError> {
        if base.is_zero() {
            return Err(ReconnectPolicyError::ZeroBase);
        }
        if max < base {
            return Err(ReconnectPolicyError::MaxBelowBase);
        }
        if max > MAX_RECONNECT_DELAY {
            return Err(ReconnectPolicyError::MaxAboveCeiling);
        }
        Ok(Self { base, max })
    }

    /// Smallest window before jitter.
    #[must_use]
    pub const fn base(self) -> Duration {
        self.base
    }

    /// Largest window before jitter.
    #[must_use]
    pub const fn max(self) -> Duration {
        self.max
    }

    /// Window for one retry round, before the jitter sample is applied.
    fn window(self, retry_round: u32) -> Duration {
        // Clamping the shift keeps this multiplication bounded; the result is
        // capped by `max` immediately afterwards.
        let factor = 1u32 << retry_round.min(31);
        self.base.saturating_mul(factor).min(self.max)
    }

    /// Jittered delay for `retry_round` (0 is the first retry). With
    /// [`JitterSample::ZERO`] this is half the window; with
    /// [`JitterSample::FULL`] it is the whole window.
    #[must_use]
    pub fn delay(self, retry_round: u32, jitter: JitterSample) -> Duration {
        let window = self.window(retry_round);
        let nanos = window.as_nanos();
        // window is capped at 300 seconds, so this half-plus-fraction value
        // always fits a `Duration`'s nanosecond field.
        let jittered = nanos / 2 + nanos * u128::from(jitter.permille()) / 2000;
        Duration::from_nanos(jittered as u64)
    }
}

/// Why a retry policy was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconnectPolicyError {
    /// The base window was zero.
    ZeroBase,
    /// The ceiling was smaller than the first window.
    MaxBelowBase,
    /// The ceiling exceeded [`MAX_RECONNECT_DELAY`].
    MaxAboveCeiling,
}

impl fmt::Display for ReconnectPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ZeroBase => "reconnect base delay must be non-zero",
            Self::MaxBelowBase => "reconnect ceiling is below the base delay",
            Self::MaxAboveCeiling => "reconnect ceiling exceeds the accepted maximum",
        })
    }
}

impl Error for ReconnectPolicyError {}

/// A caller-supplied sample in `0..=1000` per mille, selecting a point in the
/// upper half of a retry window. Supplying it explicitly keeps the state
/// machine deterministic and lets tests use a fixed sample; the caller's
/// entropy source is not part of this module.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct JitterSample(u16);

impl JitterSample {
    /// Lower edge: half the window.
    pub const ZERO: Self = Self(0);
    /// Upper edge: the full window.
    pub const FULL: Self = Self(1000);

    /// Validate a per-mille sample.
    #[must_use]
    pub const fn new(permille: u16) -> Option<Self> {
        if permille <= 1000 {
            Some(Self(permille))
        } else {
            None
        }
    }

    /// The raw per-mille value.
    #[must_use]
    pub const fn permille(self) -> u16 {
        self.0
    }
}

/// Correlation handle for one connection attempt and, if authentication
/// succeeds, the session that attempt becomes.
///
/// It is not an authorization, identity, nonce or key. It exists only so a
/// completion produced for an obsolete attempt can be rejected. Values are
/// monotonic; exhausting the 64-bit space would require an unreachable number
/// of attempt starts for one link.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Generation(u64);

impl Generation {
    /// Raw value for correlation in caller diagnostics.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A security decision that ends this scoped link. None of these is retryable:
/// this owner has no alternate target, class or credential to try.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityFailure {
    /// The peer's authentication proof or credential was rejected.
    Authentication,
    /// The authenticated peer is not currently authorized for this link.
    NotAuthorized,
    /// The peer or its access epoch has been revoked.
    Revoked,
    /// The peer, generation or authorization epoch is stale/fenced.
    Fenced,
    /// The peer or local target is not the configured target.
    TargetMismatch,
}

/// Failure while a transport existed but no authenticated session did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptFailure {
    /// Dial, outer TLS, upgrade or inner-handshake I/O failed or timed out.
    /// Retryable on the original dialer.
    Transport,
    /// Authentication or authorization refused the peer. Terminal.
    Security(SecurityFailure),
    /// Permanently unusable configuration, protocol or target, classified by
    /// the caller. Terminal.
    NonRetryable,
}

impl AttemptFailure {
    /// Whether this failure may be retried by the original dialer.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::Transport)
    }

    const fn stop_reason(self) -> Option<StopReason> {
        match self {
            Self::Transport => None,
            Self::Security(reason) => Some(StopReason::Security(reason)),
            Self::NonRetryable => Some(StopReason::NonRetryable),
        }
    }
}

/// Failure of a previously authenticated session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionLoss {
    /// Socket/TLS/WebSocket I/O failed. Retryable.
    Transport,
    /// The locally matched Pong did not arrive before its deadline. Retryable
    /// for both WSS and Direct.
    HeartbeatTimeout,
    /// The peer closed cleanly or sent a non-security GOAWAY. Retryable.
    PeerClosed,
    /// Authorization was withdrawn or found invalid. Terminal.
    Security(SecurityFailure),
    /// A permanent local or protocol condition. Terminal.
    NonRetryable,
}

impl SessionLoss {
    /// Whether this loss may be retried by the original dialer.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::Transport | Self::HeartbeatTimeout | Self::PeerClosed
        )
    }

    const fn stop_reason(self) -> Option<StopReason> {
        match self {
            Self::Transport | Self::HeartbeatTimeout | Self::PeerClosed => None,
            Self::Security(reason) => Some(StopReason::Security(reason)),
            Self::NonRetryable => Some(StopReason::NonRetryable),
        }
    }
}

/// A locally requested, deliberate stop. Never retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Termination {
    /// An operator stopped this link.
    Operator,
    /// The current configuration replaced or removed this link.
    Reconfigured,
    /// The process is shutting down.
    Shutdown,
}

/// Terminal reason this owner will not act again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopReason {
    /// Authentication, authorization, revocation, fencing or target mismatch.
    Security(SecurityFailure),
    /// A permanent non-security condition.
    NonRetryable,
    /// A live configuration snapshot named a different direction.
    Configuration,
    /// No unique correlation generation remains; a reused value is unsafe.
    GenerationExhausted,
    /// The caller proactively terminated the link.
    Proactive(Termination),
}

/// Phase of one scoped link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkState {
    /// Created, not started.
    Idle,
    /// Acceptor only: ready for one inbound candidate. No timer is armed.
    WaitingInbound,
    /// Dialer only: original outbound connection attempt in flight.
    Dialing {
        /// Generation the dial result must carry.
        generation: Generation,
    },
    /// A socket exists, but authentication has not succeeded. No heartbeat
    /// timer may be started in this phase.
    Authenticating {
        /// Generation the authentication result must carry.
        generation: Generation,
        /// Whether this candidate arrived at an acceptor.
        inbound: bool,
    },
    /// Authentication succeeded. The caller may start the heartbeat timer
    /// from `since` using `ping_interval`; authorization is owned elsewhere.
    Active {
        /// Session generation.
        generation: Generation,
        /// Local ping cadence just read from current configuration.
        ping_interval: Option<Duration>,
        /// Caller time at which authentication was reported.
        since: Instant,
    },
    /// Dialer only: no transport is live and the next attempt waits until
    /// `until`. The old generation is already dropped.
    Backoff {
        /// Earliest time at which a new attempt may start.
        until: Instant,
        /// Zero-based retry round that produced this deadline.
        retry_round: u32,
    },
    /// Terminal. No event can restart this owner.
    Stopped {
        /// The terminal reason.
        reason: StopReason,
    },
}

impl LinkState {
    fn live_generation(self) -> Option<Generation> {
        match self {
            Self::Dialing { generation }
            | Self::Authenticating { generation, .. }
            | Self::Active { generation, .. } => Some(generation),
            Self::Idle | Self::WaitingInbound | Self::Backoff { .. } | Self::Stopped { .. } => None,
        }
    }
}

/// Why an event changed no state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ignored {
    /// The result belongs to an attempt or session this owner already dropped.
    StaleGeneration,
    /// The event is not valid in the current phase, or this owner is terminal.
    WrongPhase,
    /// One attempt, authentication or session is already in flight.
    Concurrent,
    /// A retry deadline has not arrived yet.
    NotDue,
    /// A dialer received an inbound connection; only an acceptor accepts.
    UnexpectedInbound,
}

/// What the caller must do next. These are intents only; the caller still owns
/// the dial, authentication, timer creation and authorization teardown.
#[must_use = "the lifecycle decision is the next required action"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Perform the original outbound attempt now. Only a dialer ever receives
    /// this, and only for the link's configured target, which this module does
    /// not itself hold.
    Dial {
        /// New generation to report with the result.
        generation: Generation,
    },
    /// Acceptor is ready for one inbound candidate. `dropped` names the
    /// previous attempt/session that must be torn down, if any.
    AwaitInbound {
        /// Generation whose transport and timer must be dropped.
        dropped: Option<Generation>,
    },
    /// A socket exists. Run the authenticated protocol handshake; no session
    /// or heartbeat timer exists yet.
    Authenticate {
        /// Generation to report with authentication success/failure.
        generation: Generation,
    },
    /// Authentication succeeded. Start the heartbeat timer now (if any) at
    /// `since`; the transport is now reusable only through a new session
    /// authorization maintained by the session layer.
    Established {
        /// Generation now live.
        generation: Generation,
        /// Current local ping interval, read at this authentication.
        ping_interval: Option<Duration>,
        /// Caller time at which the session became active.
        since: Instant,
    },
    /// The old attempt/session is gone and a dialer retry is scheduled. The
    /// caller must drop the named transport, heartbeat timer and authorization
    /// before `retry_at`, and may only dial at that deadline.
    Reconnecting {
        /// Dropped generation.
        dropped: Generation,
        /// Earliest next attempt.
        retry_at: Instant,
        /// Zero-based retry round.
        retry_round: u32,
    },
    /// The link is terminal. `dropped` names a live transport/session that the
    /// caller must tear down completely.
    Stopped {
        /// Terminal reason.
        reason: StopReason,
        /// Generation to drop, if a transport or session was live.
        dropped: Option<Generation>,
    },
    /// No state changed. Emitted for liveness/traffic only.
    Unchanged,
    /// The event was not applied.
    Ignored(Ignored),
}

/// The reconnect and session-lifecycle owner for one scoped link.
///
/// It is `Debug` for diagnostics but stores no peer identifiers, addresses,
/// credentials or authorization evidence.
#[derive(Debug)]
pub struct LinkLifecycle {
    role: LinkRole,
    policy: ReconnectPolicy,
    state: LinkState,
    generation: u64,
    failures: u32,
}

impl LinkLifecycle {
    /// Create an owner for one provisioned direction. Nothing is dialled or
    /// armed until [`Self::start`].
    #[must_use]
    pub const fn new(role: LinkRole, policy: ReconnectPolicy) -> Self {
        Self {
            role,
            policy,
            state: LinkState::Idle,
            generation: 0,
            failures: 0,
        }
    }

    /// The original direction, which current configuration must still match.
    #[must_use]
    pub const fn role(&self) -> LinkRole {
        self.role
    }

    /// The retry bounds in force for this owner.
    #[must_use]
    pub const fn policy(&self) -> ReconnectPolicy {
        self.policy
    }

    /// Current phase.
    #[must_use]
    pub const fn state(&self) -> LinkState {
        self.state
    }

    /// Consecutive retryable failures since the last established session. It
    /// is the round the next retry would use and resets only on authentication.
    #[must_use]
    pub const fn retry_round(&self) -> u32 {
        self.failures
    }

    /// Earliest retry deadline, if this owner is waiting in backoff. This is
    /// not the heartbeat deadline: that timer is owned by the session layer and
    /// is created only after [`Decision::Established`].
    #[must_use]
    pub fn next_wake(&self) -> Option<Instant> {
        match self.state {
            LinkState::Backoff { until, .. } => Some(until),
            _ => None,
        }
    }

    /// Begin the scoped link. A dialer is asked to dial immediately; an
    /// acceptor arms no timer and waits.
    pub fn start(&mut self, current: &LinkConfig) -> Decision {
        if let Some(decision) = self.reject_config_change(current) {
            return decision;
        }
        if !matches!(self.state, LinkState::Idle) {
            return Decision::Ignored(Ignored::WrongPhase);
        }
        match self.role {
            LinkRole::Dialer => {
                let Some(generation) = self.next_generation() else {
                    return self.stop_exhausted();
                };
                self.state = LinkState::Dialing { generation };
                Decision::Dial { generation }
            }
            LinkRole::Acceptor => {
                self.state = LinkState::WaitingInbound;
                Decision::AwaitInbound { dropped: None }
            }
        }
    }

    /// Report that the outbound dial named by `generation` produced a socket.
    /// Inner authentication is now the only legal next step.
    pub fn on_outbound_connected(&mut self, generation: Generation) -> Decision {
        if self.role != LinkRole::Dialer {
            return Decision::Ignored(Ignored::WrongPhase);
        }
        if let LinkState::Dialing {
            generation: expected,
        } = self.state
        {
            if expected != generation {
                return Decision::Ignored(Ignored::StaleGeneration);
            }
            self.state = LinkState::Authenticating {
                generation,
                inbound: false,
            };
            return Decision::Authenticate { generation };
        }
        if self.state.live_generation() == Some(generation) {
            return Decision::Ignored(Ignored::WrongPhase);
        }
        Decision::Ignored(Ignored::StaleGeneration)
    }

    /// Report that an acceptor received one inbound candidate. The caller has
    /// already performed any admission checks that precede authentication.
    pub fn on_inbound(&mut self, current: &LinkConfig) -> Decision {
        if let Some(decision) = self.reject_config_change(current) {
            return decision;
        }
        if self.role != LinkRole::Acceptor {
            return Decision::Ignored(Ignored::UnexpectedInbound);
        }
        match self.state {
            LinkState::WaitingInbound => {
                let Some(generation) = self.next_generation() else {
                    return self.stop_exhausted();
                };
                self.state = LinkState::Authenticating {
                    generation,
                    inbound: true,
                };
                Decision::Authenticate { generation }
            }
            LinkState::Dialing { .. }
            | LinkState::Authenticating { .. }
            | LinkState::Active { .. }
            | LinkState::Backoff { .. } => Decision::Ignored(Ignored::Concurrent),
            LinkState::Idle | LinkState::Stopped { .. } => Decision::Ignored(Ignored::WrongPhase),
        }
    }

    /// Report successful authentication for `generation`. The current snapshot
    /// supplies the interval that may now be armed, for the first time in this
    /// candidate's life.
    pub fn on_authenticated(
        &mut self,
        generation: Generation,
        current: &LinkConfig,
        now: Instant,
    ) -> Decision {
        if let Some(decision) = self.reject_config_change(current) {
            return decision;
        }
        if let LinkState::Authenticating {
            generation: expected,
            ..
        } = self.state
        {
            if expected != generation {
                return Decision::Ignored(Ignored::StaleGeneration);
            }
            let ping_interval = current.ping_interval;
            self.failures = 0;
            self.state = LinkState::Active {
                generation,
                ping_interval,
                since: now,
            };
            return Decision::Established {
                generation,
                ping_interval,
                since: now,
            };
        }
        if self.state.live_generation() == Some(generation) {
            return Decision::Ignored(Ignored::WrongPhase);
        }
        Decision::Ignored(Ignored::StaleGeneration)
    }

    /// Report a failure before authentication. A retryable failure schedules
    /// the original dialer's retry; an acceptor waits for the peer's next
    /// inbound connection instead of dialling.
    pub fn on_attempt_failed(
        &mut self,
        generation: Generation,
        failure: AttemptFailure,
        current: &LinkConfig,
        now: Instant,
        jitter: JitterSample,
    ) -> Decision {
        if let Some(decision) = self.reject_config_change(current) {
            return decision;
        }
        let expected = match self.state {
            LinkState::Dialing { generation } | LinkState::Authenticating { generation, .. } => {
                Some(generation)
            }
            _ => None,
        };
        if expected != Some(generation) {
            return self.ignored_generation(generation);
        }
        if let Some(reason) = failure.stop_reason() {
            self.state = LinkState::Stopped { reason };
            return Decision::Stopped {
                reason,
                dropped: Some(generation),
            };
        }
        if self.role == LinkRole::Acceptor {
            self.state = LinkState::WaitingInbound;
            return Decision::AwaitInbound {
                dropped: Some(generation),
            };
        }
        let retry_round = self.failures;
        self.failures = self.failures.saturating_add(1);
        let retry_at = now + self.policy.delay(retry_round, jitter);
        self.state = LinkState::Backoff {
            until: retry_at,
            retry_round,
        };
        Decision::Reconnecting {
            dropped: generation,
            retry_at,
            retry_round,
        }
    }

    /// Report that an authenticated session ended. The session is removed
    /// before any retry is scheduled; the old generation can never become
    /// active again.
    pub fn on_session_lost(
        &mut self,
        generation: Generation,
        loss: SessionLoss,
        current: &LinkConfig,
        now: Instant,
        jitter: JitterSample,
    ) -> Decision {
        if let Some(decision) = self.reject_config_change(current) {
            return decision;
        }
        let expected = match self.state {
            LinkState::Active { generation, .. } => Some(generation),
            _ => None,
        };
        if expected != Some(generation) {
            return self.ignored_generation(generation);
        }
        if let Some(reason) = loss.stop_reason() {
            self.state = LinkState::Stopped { reason };
            return Decision::Stopped {
                reason,
                dropped: Some(generation),
            };
        }
        if self.role == LinkRole::Acceptor {
            self.state = LinkState::WaitingInbound;
            return Decision::AwaitInbound {
                dropped: Some(generation),
            };
        }
        let retry_round = self.failures;
        self.failures = self.failures.saturating_add(1);
        let retry_at = now + self.policy.delay(retry_round, jitter);
        self.state = LinkState::Backoff {
            until: retry_at,
            retry_round,
        };
        Decision::Reconnecting {
            dropped: generation,
            retry_at,
            retry_round,
        }
    }

    /// Check the retry deadline. A dialer at or past its deadline receives the
    /// only new `Dial` intent; an acceptor never dials. Wakeups before the
    /// deadline are [`Ignored::NotDue`], and a second wakeup while an attempt is
    /// in flight is [`Ignored::Concurrent`].
    pub fn on_timer(&mut self, current: &LinkConfig, now: Instant) -> Decision {
        if let Some(decision) = self.reject_config_change(current) {
            return decision;
        }
        if self.role != LinkRole::Dialer {
            return Decision::Ignored(Ignored::WrongPhase);
        }
        match self.state {
            LinkState::Backoff { until, .. } => {
                if now < until {
                    return Decision::Ignored(Ignored::NotDue);
                }
                let Some(generation) = self.next_generation() else {
                    return self.stop_exhausted();
                };
                self.state = LinkState::Dialing { generation };
                Decision::Dial { generation }
            }
            LinkState::Dialing { .. } | LinkState::Authenticating { .. } => {
                Decision::Ignored(Ignored::Concurrent)
            }
            LinkState::Idle
            | LinkState::WaitingInbound
            | LinkState::Active { .. }
            | LinkState::Stopped { .. } => Decision::Ignored(Ignored::WrongPhase),
        }
    }

    /// Liveness or data traffic. This is deliberately a no-op: a Pong, a
    /// keepalive frame, or bytes on any lane cannot reset backoff, skip a retry
    /// deadline, extend a session or arm a timer.
    pub fn on_activity(&self) -> Decision {
        Decision::Unchanged
    }

    /// Terminally stop this scoped link and drop any live attempt or session.
    /// Repeated termination is ignored; no event can restart a stopped owner.
    pub fn shutdown(&mut self, reason: Termination) -> Decision {
        if matches!(self.state, LinkState::Stopped { .. }) {
            return Decision::Ignored(Ignored::WrongPhase);
        }
        let dropped = self.state.live_generation();
        let reason = StopReason::Proactive(reason);
        self.state = LinkState::Stopped { reason };
        Decision::Stopped { reason, dropped }
    }

    fn ignored_generation(&self, generation: Generation) -> Decision {
        if self.state.live_generation() == Some(generation) {
            Decision::Ignored(Ignored::WrongPhase)
        } else {
            Decision::Ignored(Ignored::StaleGeneration)
        }
    }

    fn next_generation(&mut self) -> Option<Generation> {
        self.generation = self.generation.checked_add(1)?;
        Some(Generation(self.generation))
    }

    fn stop_exhausted(&mut self) -> Decision {
        let dropped = self.state.live_generation();
        let reason = StopReason::GenerationExhausted;
        self.state = LinkState::Stopped { reason };
        Decision::Stopped { reason, dropped }
    }

    fn reject_config_change(&mut self, current: &LinkConfig) -> Option<Decision> {
        if current.role == self.role {
            return None;
        }
        let dropped = self.state.live_generation();
        let reason = StopReason::Configuration;
        self.state = LinkState::Stopped { reason };
        Some(Decision::Stopped { reason, dropped })
    }
}

#[cfg(test)]
mod tests;
