//! Pure v4 frame-heartbeat state shared by WSS and Direct.
//!
//! The state machine owns only monotonic time, one local interval, one pending
//! opaque `u64` sequence, and the fixed Pong deadline. It performs no I/O and
//! never references a WebSocket or mux frame. Callers serialize the sequence in
//! their own PING/PONG payload (WSS uses the big-endian eight-byte form).
//!
//! Activation is one-shot after authentication. Before it the state is
//! response-only: it produces no sequence and arms no timeout, while the
//! transport still answers peer Pings normally. Once active, the schedule is a
//! local periodic timer independent of traffic and Pong. Only a fully flushed
//! originated Ping starts [`WS_V4_PONG_DEADLINE`]; at most one Ping is
//! outstanding. A late Pong cannot clear an expired probe because
//! [`Heartbeat::on_pong`] checks the deadline first.

use std::time::{Duration, Instant};

use super::{OpCode, WsError, WsKeepaliveInterval, WsStream};
use std::io::{Read, Write};

/// Fixed time allowed for a fully flushed v4 heartbeat Ping to receive its
/// matching Pong. The local ping interval never changes this value.
pub const WS_V4_PONG_DEADLINE: Duration = Duration::from_secs(30);

/// Failure of the pure heartbeat state. WSS maps it into [`WsError`]; Direct
/// can keep this neutral type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeartbeatError {
    /// A fully flushed Ping's matching Pong did not arrive in time.
    Timeout,
    /// The connection-local sequence counter was exhausted.
    Exhausted,
}

impl From<HeartbeatError> for WsError {
    fn from(error: HeartbeatError) -> Self {
        match error {
            HeartbeatError::Timeout => Self::HeartbeatTimeout,
            HeartbeatError::Exhausted => Self::HeartbeatExhausted,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// Encoded or queued but not yet fully acknowledged by the transport.
    Queued,
    /// Fully flushed; only now does the fixed Pong deadline run.
    AwaitingPong { deadline: Instant },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingPing {
    sequence: u64,
    phase: Phase,
}

/// Pure, bounded v4 heartbeat state.
pub(crate) struct Heartbeat {
    interval: Option<Duration>,
    configured: bool,
    next_ping_at: Option<Instant>,
    pending: Option<PendingPing>,
    next_sequence: u64,
    matched_pongs: u64,
}

impl Heartbeat {
    /// A fresh response-only state. `now` is accepted so both transports use the
    /// same constructor shape; no schedule is armed until [`Self::configure`].
    pub(crate) fn new(_now: Instant) -> Self {
        Self {
            interval: None,
            configured: false,
            next_ping_at: None,
            pending: None,
            next_sequence: 1,
            matched_pongs: 0,
        }
    }

    /// Configure exactly once after authentication.
    ///
    /// `Some(interval)` starts a periodic originated-Ping schedule one full
    /// interval after `now`. `None` keeps this connection permanently
    /// response-only. A later call is a no-op and returns `false`; there is no
    /// reset or re-arm path on this connection.
    pub(crate) fn configure(
        &mut self,
        interval: Option<WsKeepaliveInterval>,
        now: Instant,
    ) -> bool {
        if self.configured {
            return false;
        }
        self.configured = true;
        if let Some(interval) = interval {
            let interval = Duration::from_secs(interval.seconds());
            self.interval = Some(interval);
            self.next_ping_at = Some(now + interval);
        }
        true
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.configured
    }

    pub(crate) fn is_active(&self) -> bool {
        self.interval.is_some()
    }

    /// Counts only matching Pongs for an actually flushed local probe.
    pub(crate) const fn matched_pongs(&self) -> u64 {
        self.matched_pongs
    }

    /// Only a fully flushed originated Ping has a Pong deadline.
    pub(crate) fn awaiting_deadline(&self) -> Option<Instant> {
        match self.pending {
            Some(PendingPing {
                phase: Phase::AwaitingPong { deadline },
                ..
            }) => Some(deadline),
            _ => None,
        }
    }

    pub(crate) fn pending_sequence(&self) -> Option<u64> {
        self.pending.map(|pending| pending.sequence)
    }

    /// The next actionable wake instant.
    ///
    /// A queued-but-not-flushed Ping deliberately returns `None`: the owner
    /// must wake on transport writability, not by spinning on a timer.
    pub(crate) fn next_wake(&self, now: Instant) -> Option<Instant> {
        match self.pending {
            Some(PendingPing {
                phase: Phase::AwaitingPong { deadline },
                ..
            }) => Some(deadline),
            Some(PendingPing {
                phase: Phase::Queued,
                ..
            }) => None,
            None => match self.next_ping_at {
                Some(due) if due <= now => Some(now),
                due => due,
            },
        }
    }

    pub(crate) fn check_timeout(&self, now: Instant) -> Result<(), HeartbeatError> {
        if self
            .awaiting_deadline()
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(HeartbeatError::Timeout);
        }
        Ok(())
    }

    /// Produce at most one sequence when due and nothing is outstanding.
    ///
    /// The schedule advances before the caller knows whether the frame can be
    /// queued. If the wake was late, missed intervals are skipped rather than
    /// replayed, so a single poll can never create a burst.
    pub(crate) fn poll_ping(&mut self, now: Instant) -> Result<Option<u64>, HeartbeatError> {
        if self.interval.is_none() || self.pending.is_some() {
            return Ok(None);
        }
        let Some(due) = self.next_ping_at else {
            return Ok(None);
        };
        if now < due {
            return Ok(None);
        }
        let sequence = self.next_sequence;
        self.next_sequence = sequence.checked_add(1).ok_or(HeartbeatError::Exhausted)?;
        self.pending = Some(PendingPing {
            sequence,
            phase: Phase::Queued,
        });
        let interval = self.interval.expect("active schedule has an interval");
        let next = due.checked_add(interval).unwrap_or(now);
        self.next_ping_at = Some(if next <= now {
            now.checked_add(interval).unwrap_or(next)
        } else {
            next
        });
        Ok(Some(sequence))
    }

    /// Start the fixed Pong deadline only after the matching Ping is fully
    /// acknowledged by the transport.
    pub(crate) fn on_ping_flushed(&mut self, now: Instant, sequence: u64) {
        if let Some(pending) = &mut self.pending
            && pending.sequence == sequence
            && pending.phase == Phase::Queued
        {
            pending.phase = Phase::AwaitingPong {
                deadline: now + WS_V4_PONG_DEADLINE,
            };
        }
    }

    /// Match one Pong exactly. Wrong and unsolicited Pongs return `Ok(false)`.
    /// The timeout check comes first, so a late Pong cannot revive an expired
    /// probe.
    pub(crate) fn on_pong(&mut self, now: Instant, sequence: u64) -> Result<bool, HeartbeatError> {
        self.check_timeout(now)?;
        let matches = self.pending.is_some_and(|pending| {
            pending.sequence == sequence && matches!(pending.phase, Phase::AwaitingPong { .. })
        });
        if matches {
            self.pending = None;
            self.matched_pongs = self.matched_pongs.saturating_add(1);
        }
        Ok(matches)
    }
}

/// A monotonic clock seam. Production uses [`Instant::now`]; tests advance a
/// manual clock so schedules and the fixed Pong deadline are deterministic.
#[derive(Clone)]
pub(crate) enum Clock {
    System,
    #[cfg(test)]
    Manual(std::sync::Arc<std::sync::Mutex<Instant>>),
}

impl Clock {
    pub(crate) fn system() -> Self {
        Self::System
    }

    pub(crate) fn now(&self) -> Instant {
        match self {
            Self::System => Instant::now(),
            #[cfg(test)]
            Self::Manual(now) => *now.lock().expect("manual heartbeat clock"),
        }
    }
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ManualClock(std::sync::Arc<std::sync::Mutex<Instant>>);

#[cfg(test)]
impl ManualClock {
    pub(crate) fn new(at: Instant) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(at)))
    }

    pub(crate) fn now(&self) -> Instant {
        *self.0.lock().expect("manual heartbeat clock")
    }

    pub(crate) fn advance(&self, by: Duration) {
        let mut now = self.0.lock().expect("manual heartbeat clock");
        *now += by;
    }

    pub(crate) fn set(&self, at: Instant) {
        *self.0.lock().expect("manual heartbeat clock") = at;
    }

    fn clock(&self) -> Clock {
        Clock::Manual(std::sync::Arc::clone(&self.0))
    }
}

impl<T: Read + Write> WsStream<T> {
    /// Enter explicit v4 mode in the response-only state.
    ///
    /// No proactive Ping is scheduled and no Pong deadline is armed. The
    /// ordinary read path still answers every peer Ping with a matching Pong
    /// (client mask parity is supplied by the frame encoder).
    pub fn with_v4_heartbeat(mut self) -> Self {
        let now = self.v4_clock.now();
        self.v4_heartbeat = Some(Heartbeat::new(now));
        self
    }

    /// One-shot role authorization after authentication. `Some(interval)`
    /// activates originated Pings; `None` permanently keeps response-only.
    /// The first call returns whether it configured the connection; later calls
    /// are no-ops. This performs no wire write and is safe while a handshake
    /// deadline is still armed.
    pub fn configure_v4_heartbeat(&mut self, interval: Option<WsKeepaliveInterval>) -> bool {
        let now = self.v4_clock.now();
        self.v4_heartbeat
            .as_mut()
            .is_some_and(|heartbeat| heartbeat.configure(interval, now))
    }

    pub fn v4_heartbeat_configured(&self) -> bool {
        self.v4_heartbeat
            .as_ref()
            .is_some_and(Heartbeat::is_configured)
    }

    pub fn v4_heartbeat_active(&self) -> bool {
        self.v4_heartbeat.as_ref().is_some_and(Heartbeat::is_active)
    }

    pub(crate) fn v4_matched_pongs(&self) -> Option<u64> {
        self.v4_heartbeat.as_ref().map(Heartbeat::matched_pongs)
    }

    /// Next instant `progress_io` should run for the heartbeat. `None` before
    /// activation, before progress is enabled, in response-only mode, and while
    /// an originated Ping is queued behind transport backpressure (wake on
    /// writability instead).
    pub fn next_v4_heartbeat_wake(&self) -> Option<Instant> {
        self.heartbeat_wake()
    }

    fn heartbeat_wake(&self) -> Option<Instant> {
        if !self.progress_enabled {
            return None;
        }
        let heartbeat = self.v4_heartbeat.as_ref()?;
        if self.close_sent || self.close_received || self.control_close_pending() {
            return None;
        }
        let now = self.v4_clock.now();
        // A due ping that cannot be queued because the bounded control backlog
        // is full must not advertise an immediate wake: that would spin the
        // event loop. Only an already-flushed Ping's Pong deadline is
        // actionable in that state.
        if !self.can_queue_control() && heartbeat.pending_sequence().is_none() {
            return heartbeat.awaiting_deadline();
        }
        heartbeat.next_wake(now)
    }

    /// Apply the same actionable-wake guard when capping an idle wait.
    pub(super) fn v4_wait_timeout(&self, timeout: Duration) -> Duration {
        let Some(deadline) = self.heartbeat_wake() else {
            return timeout;
        };
        let remaining = deadline.saturating_duration_since(self.v4_clock.now());
        if remaining.is_zero() {
            Duration::from_millis(1)
        } else {
            timeout.min(remaining)
        }
    }

    /// Short alias for [`Self::next_v4_heartbeat_wake`].
    pub fn next_heartbeat_wake(&self) -> Option<Instant> {
        self.next_v4_heartbeat_wake()
    }

    pub(super) fn poll_v4_heartbeat(&mut self) -> Result<(), WsError> {
        let now = self.v4_clock.now();
        let Some(heartbeat) = self.v4_heartbeat.as_ref() else {
            return Ok(());
        };
        if self.close_sent || self.close_received || self.control_close_pending() {
            return Ok(());
        }
        heartbeat.check_timeout(now).map_err(WsError::from)?;
        if !self.progress_enabled || !self.can_queue_control() {
            return Ok(());
        }
        let sequence = self
            .v4_heartbeat
            .as_mut()
            .expect("v4 heartbeat checked above")
            .poll_ping(now)
            .map_err(WsError::from)?;
        if let Some(sequence) = sequence {
            self.queue_control(OpCode::Ping, sequence.to_be_bytes().to_vec())?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn with_v4_heartbeat_clock(mut self, clock: &ManualClock) -> Self {
        self.v4_clock = clock.clock();
        self.v4_heartbeat = Some(Heartbeat::new(clock.now()));
        self
    }
}

#[cfg(test)]
mod tests;
