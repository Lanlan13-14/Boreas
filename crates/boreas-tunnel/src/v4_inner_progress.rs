//! Boreas Next **B4c candidate**: idle-safe progress for a verified named inner
//! stream (`EstablishedStream<Box<dyn Duplex>>`).
//!
//! The named-inner handshake in [`crate::v4_inner_named`] returns a stream that
//! is authenticated, has had its handshake deadline cleared, and has **not** yet
//! been switched to non-blocking progress. This module owns exactly that next
//! step and the plaintext I/O loop above the reviewed OpenSSL backend.
//!
//! # What this wrapper owns
//!
//! 1. **Explicit activation ordering.** [`InnerProgress::enable`] clears the
//!    handshake deadline (idempotent; it is never re-armed), applies the typed
//!    WSS role activation, and only then enables transport progress. A WSS
//!    stream cannot be constructed without an activation, a Direct stream
//!    cannot carry one, and a failed activation never enables progress.
//! 2. **Idle liveness.** [`InnerProgress::drive_outer`] is the only place this
//!    module asks the outer `Box<dyn Duplex>` for progress. For WSS that is the
//!    existing `WsStream` path that pumps/flushes the transport and queues the
//!    bounded Ping/Pong control slot. The wrapper never writes an outer frame
//!    itself, so a partially acknowledged WebSocket frame cannot be clobbered.
//!    [`InnerProgress::pump_idle`] additionally performs one real plaintext
//!    read so peer Pings are consumed rather than left in the socket; bytes it
//!    receives are retained up to [`MAX_RETAINED_INPUT`] for the next normal
//!    read.
//! 3. **Plaintext reads without terminal `WANT_*`.** [`InnerProgress::read_plaintext`]
//!    calls the backend's non-blocking `read_plaintext`, which maps both
//!    `WANT_READ` and `WANT_WRITE` to `WouldBlock`. That condition is reported
//!    as [`ReadOutcome::Idle`] and leaves the connection usable; it is never a
//!    close, a protocol error, or a reason to drop the stream.
//! 4. **Plaintext writes that never retry a different slice.** The caller
//!    queues bytes into a bounded retained buffer. A write that returns
//!    `WouldBlock` keeps one `ActiveWrite` owner and retries the *exact* same
//!    slice (same allocation, pointer, length and contents) until the backend
//!    acknowledges bytes with `Ok(n)`. Only then does the offset advance.
//!    New plaintext goes to a separate queue, so appending cannot reallocate
//!    or rewrite the slice already retained by OpenSSL. While that retry is
//!    outstanding, no unrelated plaintext read is issued on the same stream.
//! 5. **Real heartbeat deadline only.** [`InnerProgress::next_wake`] returns the
//!    outer transport's `next_wss_heartbeat_wake` value, unmodified. It does not
//!    invent a timer from write timestamps and does not return "now" merely
//!    because output is backed up. Direct has no WSS hook; its mux
//!    `PING`/`PONG` liveness belongs to the session layer.
//!    A WSS Pong deadline failure from the outer `WsStream` is mapped to the
//!    distinct terminal [`InnerProgressError::WssHeartbeatTimeout`]; every
//!    other outer protocol failure is [`InnerProgressError::OuterProtocol`].
//!
//! # Trust boundary
//!
//! Construction consumes [`VerifiedNamedInner`] by value, so the same
//! `EstablishedStream` cannot be paired with a different verification result.
//! There is no public constructor from a raw stream and no v3 fallback. The
//! typed [`WssHeartbeatActivation`] is likewise consumed once; only a
//! post-auth role pair can produce it. Revocation, identity expiry, session
//! authorization and mux liveness are upper-layer decisions; this module keeps
//! no role cache and makes no keepalive authorization claim.
//!
//! # Deliberate limits
//!
//! * This is a candidate slice gated on `openssl-inner-tls`, the same feature
//!   that provides the reviewed backend and the named-inner token.
//! * Normal reads always use the caller's slice. The only retained buffers are
//!   the bounded plaintext write queue ([`MAX_RETAINED_PLAINTEXT`]) and the
//!   bounded idle-read prefix ([`MAX_RETAINED_INPUT`]); neither is a general
//!   prefetch cache.
//! * It does not decide authentication, attachment, address ownership, stream
//!   admission, frame validity or close semantics.
//! * An `Ok(0)` / `UnexpectedEof` read is reported as [`ReadOutcome::Closed`].
//!   The caller must treat the connection as ended and must not reopen it on
//!   the same stream. Plaintext already retained from idle reads is still
//!   deliverable once, in order, before the closed state is final.
//! * A timeout returned by `wait_progress` is a normal wake-up, not a failure.

#![cfg(feature = "openssl-inner-tls")]
#![forbid(unsafe_code)]
// Candidate slice: the coordinator wires these crate-private entry points after
// the named-inner and role-activation modules land.
#![allow(dead_code)]

use std::{
    collections::VecDeque,
    fmt, io,
    time::{Duration, Instant},
};

use boreas_crypto::{
    NegotiatedParameters,
    backend::{EstablishedStream, v4_channel::ExporterSecret},
};
use boreas_pki::{VerifiedNetworkContext, v4_core_trust::ExpectedCoreHop};

use crate::{
    v4_endpoint::V4Transport,
    v4_inner_named::{VerifiedNamedInner, VerifiedNamedPeer},
    v4_transport::WssHeartbeatActivation,
    stream::{Duplex, ProgressIo},
    ws::WsError,
};

/// Hard bound on plaintext retained for retry after `WouldBlock`.
///
/// Four maximum-size TLS records. New writes are refused (accepted count `0`)
/// once this is reached; the caller then waits for write progress instead of
/// growing memory without bound.
pub(crate) const MAX_RETAINED_PLAINTEXT: usize = 64 * 1024;

/// Hard bound on plaintext retained from an idle read.
///
/// The owner must consume retained bytes before more idle reads are accepted.
/// This keeps "keep the WSS read path alive" from becoming an unbounded
/// application-byte prefetch.
pub(crate) const MAX_RETAINED_INPUT: usize = 64 * 1024;

/// One idle read's stack scratch size. This is not a retained buffer.
const IDLE_READ_BYTES: usize = 4 * 1024;

/// Largest plaintext byte count moved through `write_plaintext` in one flush
/// call. Bounds one event-loop step even when the queue is full.
const MAX_WRITE_BYTES_PER_STEP: usize = 64 * 1024;

/// Bounded number of write rounds (queue chunks) per flush call.
const MAX_WRITE_ROUNDS_PER_STEP: usize = 16;

/// Retries for `Interrupted` before reporting a blocked write. `Interrupted`
/// carries no TLS state change, so retrying the same slice is safe.
const MAX_INTERRUPTED_RETRIES: usize = 8;

/// Longest idle wait this wrapper forwards. A longer caller cap is clamped to
/// this value; the transport still applies its own heartbeat cap underneath.
pub(crate) const MAX_PROGRESS_WAIT: Duration = Duration::from_secs(60);

/// Lifecycle of one wrapper instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    /// Constructed from verified material, progress not enabled yet.
    Dormant,
    /// Handshake deadline cleared, role activation applied, progress enabled.
    Active,
    /// The peer ended the TLS stream or the outer transport closed.
    Closed,
    /// A fatal transport/record-layer state was observed; no further I/O.
    Failed,
}

/// Why an operation was refused.
///
/// Variants carry no peer bytes and no identifiers. Transient conditions
/// (`WouldBlock`, `Interrupted`, a wait timeout) are outcomes, not errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InnerProgressError {
    /// I/O was attempted before [`InnerProgress::enable`].
    NotEnabled,
    /// The outer transport refused non-blocking progress.
    ProgressDisabled,
    /// An operation deadline had already elapsed before touching the transport.
    Deadline,
    /// The verified stream has ended.
    Closed,
    /// A fatal state was observed earlier; this instance never revives.
    Poisoned,
    /// A transport operation timed out. Not terminal, but not an idle wake.
    Timeout,
    /// The backend returned `Ok(0)` for a non-empty write.
    WriteZero,
    /// The inner TLS record layer reported a fatal error.
    RecordLayer,
    /// The outer WebSocket/transport layer reported a fatal protocol error.
    OuterProtocol,
    /// The v4 WSS Pong deadline elapsed. The connection is terminal.
    WssHeartbeatTimeout,
    /// Non-fatal transport error kind.
    Transport(io::ErrorKind),
    /// The requested wait was zero.
    InvalidTimeout,
    /// WSS requires an activation and Direct must not carry one.
    ActivationMismatch,
    /// The backend acknowledged more bytes than the retained slice contained.
    InvalidProgress,
}

impl InnerProgressError {
    /// Static diagnostic text. Contains no input bytes and no numbers.
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::NotEnabled => "inner progress is not enabled",
            Self::ProgressDisabled => "outer transport refused non-blocking progress",
            Self::Deadline => "inner progress deadline elapsed",
            Self::Closed => "verified inner stream is closed",
            Self::Poisoned => "inner progress is poisoned after a fatal error",
            Self::Timeout => "inner transport operation timed out",
            Self::WriteZero => "TLS write returned zero for non-empty plaintext",
            Self::RecordLayer => "inner TLS record layer failed",
            Self::OuterProtocol => "outer transport protocol failed",
            Self::WssHeartbeatTimeout => "WSS heartbeat Pong deadline elapsed",
            Self::Transport(_) => "outer transport operation failed",
            Self::InvalidTimeout => "progress wait is zero",
            Self::ActivationMismatch => "heartbeat activation does not match the transport class",
            Self::InvalidProgress => "TLS write acknowledged more bytes than were queued",
        }
    }
}

impl fmt::Display for InnerProgressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for InnerProgressError {}

/// Result of one plaintext read attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadOutcome {
    /// Plaintext bytes were copied into the caller's slice.
    Data(usize),
    /// No plaintext is available yet. `write_interest` is set when the outer
    /// transport has queued output, so the caller should include writability
    /// in the next wait. This is not a failure.
    Idle {
        /// Whether outer transport output should be waited on as well.
        write_interest: bool,
        /// Whether the pre-read outer progress step moved bytes or frames.
        advanced: bool,
    },
    /// The verified TLS stream ended. No bytes were delivered.
    Closed,
}

/// Result of one idle read attempt that keeps the WSS read path alive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IdlePump {
    /// Plaintext was read from the backend and retained for the next
    /// [`InnerProgress::read_plaintext`].
    Retained {
        /// Newly retained plaintext bytes.
        bytes: usize,
        /// Whether the outer progress step moved bytes or frames.
        advanced: bool,
    },
    /// No plaintext yet. `write_interest` carries the outer output condition.
    Idle {
        /// Whether outer transport output should be waited on as well.
        write_interest: bool,
        /// Whether the outer progress step moved bytes or frames.
        advanced: bool,
    },
    /// The retained-input bound is reached; consume it before reading more.
    Backpressured {
        /// Whether the outer progress step moved bytes or frames.
        advanced: bool,
    },
    /// The verified TLS stream ended.
    Closed,
}

/// One bounded outer-progress step.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct OuterProgress {
    /// Readiness/advance report from the outer `Duplex`.
    pub progress: ProgressIo,
    /// Whether an outer `flush` completed in this step.
    pub flushed: bool,
}

/// Result of one bounded flush of retained plaintext.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[must_use = "the flush outcome reports acknowledged bytes and a possible terminal condition"]
pub(crate) struct FlushOutcome {
    /// Plaintext bytes acknowledged by `write_plaintext` in this call.
    pub wrote: usize,
    /// A retained write is still outstanding and needs writability.
    pub blocked: bool,
    /// The peer closed the stream during the write.
    pub ended: bool,
    /// The caller's operation deadline was reached before more writes.
    pub deadline_reached: bool,
    /// A non-success condition observed after some bytes were acknowledged.
    /// `Timeout` leaves the wrapper reusable; every other value is terminal.
    pub failure: Option<InnerProgressError>,
    /// Outer readiness observed before the writes.
    pub outer: ProgressIo,
}

/// Result of waiting for external progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WaitOutcome {
    /// The outer transport reported readiness.
    Ready,
    /// The bounded wait expired. This is the normal keepalive wake-up.
    TimedOut,
    /// The outer transport cannot report readiness; the caller must choose its
    /// own bounded schedule.
    Unsupported,
}

/// Observational counters. They never influence protocol or safety decisions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct InnerProgressStats {
    /// `read_plaintext` calls that produced bytes.
    pub read_calls: u64,
    /// Plaintext bytes delivered.
    pub read_bytes: u64,
    /// Reads that returned `WouldBlock`.
    pub read_would_block: u64,
    /// Idle read attempts that retained bytes.
    pub idle_reads: u64,
    /// Plaintext bytes retained by idle reads.
    pub idle_read_bytes: u64,
    /// `write_plaintext` calls that acknowledged bytes.
    pub write_calls: u64,
    /// Plaintext bytes acknowledged by the backend.
    pub write_bytes: u64,
    /// Write attempts that returned `WouldBlock`.
    pub write_would_block: u64,
    /// Bytes accepted into the retained queue.
    pub queued_bytes: u64,
    /// Bytes refused because the retained queue was full.
    pub queue_rejected_bytes: u64,
    /// Outer `progress_io` calls.
    pub outer_progress_calls: u64,
    /// Outer `flush` calls.
    pub outer_flush_calls: u64,
}

/// Bounded, non-blocking plaintext I/O over one verified named inner stream.
///
/// The generic parameter exists only so the pure state machine can be exercised
/// against a controlled transport model. Production code uses the default
/// `EstablishedStream<Box<dyn Duplex>>` instantiation.
pub(crate) struct InnerProgress<T = EstablishedStream<Box<dyn Duplex>>> {
    io: T,
    class: V4Transport,
    phase: Phase,
    activation: Option<WssHeartbeatActivation>,
    heartbeat_applied: bool,
    facts: Option<VerifiedFacts>,
    inbound: VecDeque<u8>,
    outbound: VecDeque<Vec<u8>>,
    active: Option<ActiveWrite>,
    stats: InnerProgressStats,
}

/// Verified facts retained from the consumed named-inner token.
///
/// The exporter is kept alive here rather than dropped with `into_established`;
/// dropping it would wipe the channel binding before the session adapter can
/// use it. It is exposed only by reference or by an explicit `take`.
struct VerifiedFacts {
    peer: VerifiedNamedPeer,
    negotiated: NegotiatedParameters,
    target_core: ExpectedCoreHop,
    policy: VerifiedNetworkContext,
    exporter: Option<ExporterSecret>,
}

/// The one write slice OpenSSL is allowed to retain across a `WouldBlock`.
///
/// The `Vec` allocation is never grown, shrunk, rewritten, or replaced while
/// this value exists. `off` advances only after `Ok(n)`.
struct ActiveWrite {
    bytes: Vec<u8>,
    off: usize,
    blocked: bool,
}

/// The transport seam. It is private: production has exactly one implementation
/// and tests use one controlled model. It deliberately exposes plaintext
/// methods, not `Read`/`Write`, so no caller can bypass the exact-slice rule.
pub(crate) trait PlaintextIo {
    fn read_plaintext(&mut self, out: &mut [u8]) -> io::Result<usize>;
    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize>;
    fn clear_deadline(&self) -> io::Result<()>;
    fn apply_heartbeat(&mut self, activation: WssHeartbeatActivation) -> io::Result<()>;
    fn enable_progress(&mut self) -> io::Result<bool>;
    fn progress_io(&mut self) -> io::Result<ProgressIo>;
    fn flush_outer(&mut self) -> io::Result<()>;
    fn wait_progress(&self, timeout: Duration, write: bool) -> io::Result<()>;
    fn readiness_fd(&self) -> Option<i32> {
        None
    }
    fn has_pending_output(&self) -> bool;
    fn has_buffered_input(&self) -> bool;
    fn heartbeat_wake(&self) -> Option<Instant>;
    fn matched_pongs(&self) -> Option<u64>;
}

impl PlaintextIo for EstablishedStream<Box<dyn Duplex>> {
    fn read_plaintext(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // Explicit qualification: the inherent backend method, never this
        // trait's own name and never `Read::read`.
        EstablishedStream::read_plaintext(self, out)
    }

    fn write_plaintext(&mut self, buf: &[u8]) -> io::Result<usize> {
        EstablishedStream::write_plaintext(self, buf)
    }

    fn clear_deadline(&self) -> io::Result<()> {
        self.get_ref().clear_handshake_deadline()
    }

    fn apply_heartbeat(&mut self, activation: WssHeartbeatActivation) -> io::Result<()> {
        // The outer stream is the `Box<dyn Duplex>` retained by the verified
        // named-inner token, so this configures exactly the WSS layer that
        // carries the inner TLS bytes.
        activation.apply(&mut **self.get_mut())
    }

    fn enable_progress(&mut self) -> io::Result<bool> {
        self.get_mut().enable_progress()
    }

    fn progress_io(&mut self) -> io::Result<ProgressIo> {
        self.get_mut().progress_io()
    }

    fn flush_outer(&mut self) -> io::Result<()> {
        io::Write::flush(self.get_mut())
    }

    fn wait_progress(&self, timeout: Duration, write: bool) -> io::Result<()> {
        self.get_ref().wait_progress(timeout, write)
    }

    fn readiness_fd(&self) -> Option<i32> {
        self.get_ref().readiness_fd()
    }

    fn has_pending_output(&self) -> bool {
        self.get_ref().has_pending_output()
    }

    fn has_buffered_input(&self) -> bool {
        self.ssl_pending() > 0 || self.get_ref().has_buffered_input()
    }

    fn heartbeat_wake(&self) -> Option<Instant> {
        self.get_ref().next_wss_heartbeat_wake()
    }

    fn matched_pongs(&self) -> Option<u64> {
        self.get_ref().v4_wss_matched_pongs()
    }
}

impl InnerProgress<EstablishedStream<Box<dyn Duplex>>> {
    /// Consume a verified named-inner connection and its one-shot heartbeat
    /// activation.
    ///
    /// This constructor performs no I/O and enables nothing. [`Self::enable`]
    /// must be called by the owner before any read, write, wait or heartbeat
    /// query has effect. A WSS token requires `Some(activation)`; a Direct
    /// token requires `None`. The mismatch is refused rather than silently
    /// ignored, and the verified stream is dropped on refusal. The activation
    /// must have been built by the same post-auth coordinator for this exact
    /// connection; this type cannot recover the local role to re-check it.
    pub(crate) fn from_verified_named(
        verified: VerifiedNamedInner,
        activation: Option<WssHeartbeatActivation>,
    ) -> Result<Self, InnerProgressError> {
        let class = verified.transport_class();
        if !matches!(
            (class, activation.is_some()),
            (V4Transport::Wss, true) | (V4Transport::Direct, false)
        ) {
            return Err(InnerProgressError::ActivationMismatch);
        }
        // Capture the copyable facts first, then consume the token. `into_parts`
        // moves the exporter instead of wiping it with `into_established`.
        let target_core = verified.target_core();
        let policy = verified.policy();
        let (io, peer, negotiated, exporter) = verified.into_parts();
        let facts = VerifiedFacts {
            peer,
            negotiated,
            target_core,
            policy,
            exporter: Some(exporter),
        };
        Ok(Self::new(io, class, activation, Some(facts)))
    }
}

impl<T> InnerProgress<T> {
    fn new(
        io: T,
        class: V4Transport,
        activation: Option<WssHeartbeatActivation>,
        facts: Option<VerifiedFacts>,
    ) -> Self {
        Self {
            io,
            class,
            phase: Phase::Dormant,
            activation,
            heartbeat_applied: false,
            facts,
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
            active: None,
            stats: InnerProgressStats::default(),
        }
    }

    /// Test-only transport seam. It performs no authentication; the controlled
    /// model is the only caller and this constructor is compiled only for tests.
    #[cfg(test)]
    pub(crate) fn from_test_transport(
        io: T,
        class: V4Transport,
        activation: Option<WssHeartbeatActivation>,
    ) -> Result<Self, InnerProgressError> {
        if !matches!(
            (class, activation.is_some()),
            (V4Transport::Wss, true) | (V4Transport::Direct, false)
        ) {
            return Err(InnerProgressError::ActivationMismatch);
        }
        Ok(Self::new(io, class, activation, None))
    }

    /// Current lifecycle phase.
    pub(crate) const fn phase(&self) -> Phase {
        self.phase
    }

    /// Outer transport class recorded by the verified token.
    pub(crate) const fn transport_class(&self) -> V4Transport {
        self.class
    }

    /// Whether this instance may still perform I/O.
    pub(crate) const fn is_active(&self) -> bool {
        matches!(self.phase, Phase::Active)
    }

    /// Observational counters.
    pub(crate) const fn stats(&self) -> InnerProgressStats {
        self.stats
    }

    /// Plaintext bytes retained for retry, including the active slice.
    pub(crate) fn retained_len(&self) -> usize {
        let queued = self.outbound.iter().map(Vec::len).sum::<usize>();
        let active = self
            .active
            .as_ref()
            .map_or(0, |active| active.bytes.len() - active.off);
        queued.saturating_add(active)
    }

    /// Plaintext bytes retained from idle reads and not yet delivered.
    pub(crate) fn retained_input_len(&self) -> usize {
        self.inbound.len()
    }

    /// Whether the last TLS write is waiting on transport writability.
    pub(crate) fn is_write_blocked(&self) -> bool {
        self.active.as_ref().is_some_and(|active| active.blocked)
    }

    /// Whether the one-shot WSS role activation has been applied.
    pub(crate) const fn heartbeat_applied(&self) -> bool {
        self.heartbeat_applied
    }

    /// Verified peer facts retained from the named-inner token.
    pub(crate) fn peer(&self) -> Option<VerifiedNamedPeer> {
        self.facts.as_ref().map(|facts| facts.peer)
    }

    /// Negotiated TLS facts retained from the named-inner token.
    pub(crate) fn negotiated(&self) -> Option<NegotiatedParameters> {
        self.facts.as_ref().map(|facts| facts.negotiated)
    }

    /// Independently configured Core target.
    pub(crate) fn target_core(&self) -> Option<ExpectedCoreHop> {
        self.facts.as_ref().map(|facts| facts.target_core)
    }

    /// Independently verified network policy.
    pub(crate) fn policy(&self) -> Option<VerifiedNetworkContext> {
        self.facts.as_ref().map(|facts| facts.policy)
    }

    /// Borrow the channel binding for the session adapter.
    ///
    /// The value must not be formatted or logged. It remains owned by this
    /// wrapper until [`Self::take_channel_binding`] moves it out.
    pub(crate) fn channel_binding(&self) -> Option<&ExporterSecret> {
        self.facts
            .as_ref()
            .and_then(|facts| facts.exporter.as_ref())
    }

    /// Move the channel binding into the session adapter.
    pub(crate) fn take_channel_binding(&mut self) -> Option<ExporterSecret> {
        self.facts.as_mut().and_then(|facts| facts.exporter.take())
    }

    /// Assert that the wrapper has been enabled and is still usable.
    fn ensure_active(&self) -> Result<(), InnerProgressError> {
        match self.phase {
            Phase::Active => Ok(()),
            Phase::Dormant => Err(InnerProgressError::NotEnabled),
            Phase::Closed => Err(InnerProgressError::Closed),
            Phase::Failed => Err(InnerProgressError::Poisoned),
        }
    }

    fn deadline_reached(deadline: Option<Instant>) -> bool {
        deadline.is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn check_deadline(deadline: Option<Instant>) -> Result<(), InnerProgressError> {
        if Self::deadline_reached(deadline) {
            Err(InnerProgressError::Deadline)
        } else {
            Ok(())
        }
    }

    fn mark_closed(&mut self) {
        self.phase = Phase::Closed;
        self.active = None;
        self.outbound.clear();
    }

    fn mark_failed(&mut self) {
        self.phase = Phase::Failed;
        self.inbound.clear();
        self.active = None;
        self.outbound.clear();
    }

    fn map_outer_progress(&mut self, error: io::Error) -> InnerProgressError {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {
                // A readiness query that cannot answer yet is not a failure.
                InnerProgressError::Timeout
            }
            io::ErrorKind::TimedOut => InnerProgressError::Timeout,
            io::ErrorKind::InvalidData => {
                self.mark_failed();
                classify_outer_protocol(&error)
            }
            kind => InnerProgressError::Transport(kind),
        }
    }
}

/// Distinguish the reviewed v4 heartbeat timeout and a lost connection from
/// other WSS errors.
fn classify_outer_protocol(error: &io::Error) -> InnerProgressError {
    if let Some(kind) = crate::ws::lost_transport(error) {
        InnerProgressError::Transport(kind)
    } else if matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<WsError>()),
        Some(WsError::HeartbeatTimeout)
    ) {
        InnerProgressError::WssHeartbeatTimeout
    } else {
        InnerProgressError::OuterProtocol
    }
}

/// Classify a fatal plaintext operation. A socket error under the record layer
/// is a lost connection; only what TLS itself rejects is a record failure.
fn classify_record_failure(error: &io::Error) -> InnerProgressError {
    match error.kind() {
        io::ErrorKind::InvalidData => classify_outer_protocol(error),
        kind @ (io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NetworkDown) => InnerProgressError::Transport(kind),
        _ => InnerProgressError::RecordLayer,
    }
}

impl<T: PlaintextIo> InnerProgress<T> {
    /// Whether any plaintext or outer frame still needs writability.
    pub(crate) fn needs_write(&self) -> bool {
        self.active.is_some() || !self.outbound.is_empty() || self.io.has_pending_output()
    }

    /// Whether outer buffered bytes or decrypted TLS bytes can be read.
    pub(crate) fn has_buffered_input(&self) -> bool {
        !self.inbound.is_empty() || self.io.has_buffered_input()
    }

    /// Clear the spent handshake deadline, apply the typed WSS role activation
    /// once, then enable non-blocking progress.
    ///
    /// The verified named-inner constructor already cleared the deadline; the
    /// repeat is idempotent and never re-arms it. For WSS the activation is
    /// consumed here, after the clear and before `enable_progress`. A failed
    /// activation fails the instance permanently: no Ping/Pong timer and no
    /// plaintext I/O may become active later.
    pub(crate) fn enable(&mut self) -> Result<(), InnerProgressError> {
        match self.phase {
            Phase::Active => return Ok(()),
            Phase::Dormant => {}
            Phase::Closed => return Err(InnerProgressError::Closed),
            Phase::Failed => return Err(InnerProgressError::Poisoned),
        }

        self.io
            .clear_deadline()
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut => InnerProgressError::Deadline,
                kind => InnerProgressError::Transport(kind),
            })?;

        if self.class == V4Transport::Wss {
            match self.activation.take() {
                Some(activation) => {
                    if let Err(error) = self.io.apply_heartbeat(activation) {
                        self.mark_failed();
                        return Err(match error.kind() {
                            io::ErrorKind::InvalidInput => InnerProgressError::ActivationMismatch,
                            kind => InnerProgressError::Transport(kind),
                        });
                    }
                    self.heartbeat_applied = true;
                }
                None => {
                    // A retry after a consumed activation can never restore the
                    // role proof; fail closed instead of enabling without it.
                    self.mark_failed();
                    return Err(InnerProgressError::ActivationMismatch);
                }
            }
        }

        match self.io.enable_progress() {
            Ok(true) => {
                self.phase = Phase::Active;
                Ok(())
            }
            Ok(false) => {
                if self.class == V4Transport::Wss {
                    // The one-shot activation is already spent. Never let a
                    // later call enable progress without it.
                    self.mark_failed();
                }
                Err(InnerProgressError::ProgressDisabled)
            }
            Err(error) => {
                if self.class == V4Transport::Wss {
                    self.mark_failed();
                }
                Err(match error.kind() {
                    io::ErrorKind::PermissionDenied => InnerProgressError::NotEnabled,
                    kind => InnerProgressError::Transport(kind),
                })
            }
        }
    }

    /// Drive the outer transport once.
    ///
    /// This is the idle liveness step: for WSS it lets `WsStream` pump its
    /// current frame, send the bounded Ping/Pong control slot, and flush the
    /// transport. It never calls the outer `Write::write`, so an already
    /// partially acknowledged WebSocket frame is preserved. While a TLS
    /// plaintext write is outstanding this is a deliberate no-op: only the
    /// exact-slice retry may resume its outer frame.
    pub(crate) fn drive_outer(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<OuterProgress, InnerProgressError> {
        self.ensure_active()?;
        Self::check_deadline(deadline)?;

        // Lower transport progress is required even while SSL_write is waiting:
        // it can drain encrypted output and stage inbound records. WsStream's
        // progress never acknowledges an active Binary frame; only the original
        // SSL_write retry below may acknowledge it. Do not call another inner
        // SSL operation before retrying that exact plaintext slice.
        let progress = match self.io.progress_io() {
            Ok(progress) => progress,
            Err(error) => match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => ProgressIo::default(),
                io::ErrorKind::Unsupported => ProgressIo::default(),
                _ => return Err(self.map_outer_progress(error)),
            },
        };

        let flushed = match self.io.flush_outer() {
            // A successful flush is reported separately; it is not evidence
            // that user-visible bytes advanced.
            Ok(()) => true,
            Err(error) => match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => false,
                io::ErrorKind::Unsupported => false,
                io::ErrorKind::InvalidData => {
                    self.mark_failed();
                    return Err(classify_outer_protocol(&error));
                }
                kind => return Err(InnerProgressError::Transport(kind)),
            },
        };
        self.stats.outer_progress_calls = self.stats.outer_progress_calls.saturating_add(1);
        if flushed {
            self.stats.outer_flush_calls = self.stats.outer_flush_calls.saturating_add(1);
        }
        Ok(OuterProgress { progress, flushed })
    }

    /// Attempt one non-blocking plaintext read.
    ///
    /// `WouldBlock` (either `WANT_READ` or `WANT_WRITE` inside the backend) is
    /// [`ReadOutcome::Idle`]. `Ok(0)` and `UnexpectedEof` are
    /// [`ReadOutcome::Closed`]; any other record-layer failure is fatal and
    /// poisons this instance. An empty output slice is treated as idle without
    /// touching the backend, so a zero-length read cannot be mistaken for EOF.
    pub(crate) fn read_plaintext(
        &mut self,
        out: &mut [u8],
        deadline: Option<Instant>,
    ) -> Result<ReadOutcome, InnerProgressError> {
        if self.phase == Phase::Closed {
            // A peer close may follow its final plaintext. Deliver retained
            // bytes once, then report the closed state on the next call.
            if !out.is_empty() && !self.inbound.is_empty() {
                return Ok(self.drain_inbound(out));
            }
            return Ok(ReadOutcome::Closed);
        }
        self.ensure_active()?;
        Self::check_deadline(deadline)?;

        if out.is_empty() {
            let outer = self.drive_outer(deadline)?;
            return Ok(ReadOutcome::Idle {
                write_interest: self.needs_write(),
                advanced: outer.progress.advanced,
            });
        }

        if !self.inbound.is_empty() {
            return Ok(self.drain_inbound(out));
        }

        let outer = self.drive_outer(deadline)?;
        if self.active.is_some() {
            // A retained TLS write is waiting for the exact same slice to be
            // retried. Do not issue an unrelated SSL_read in between; report
            // write interest and let the owner call `flush_plaintext` first.
            return Ok(ReadOutcome::Idle {
                write_interest: true,
                advanced: outer.progress.advanced,
            });
        }
        let mut interrupted = 0;
        loop {
            match self.io.read_plaintext(out) {
                Ok(0) => {
                    self.mark_closed();
                    return Ok(ReadOutcome::Closed);
                }
                Ok(count) => {
                    self.stats.read_calls = self.stats.read_calls.saturating_add(1);
                    self.stats.read_bytes = self
                        .stats
                        .read_bytes
                        .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
                    return Ok(ReadOutcome::Data(count));
                }
                Err(error) => match error.kind() {
                    io::ErrorKind::WouldBlock => {
                        self.stats.read_would_block = self.stats.read_would_block.saturating_add(1);
                        return Ok(ReadOutcome::Idle {
                            write_interest: self.needs_write(),
                            advanced: outer.progress.advanced,
                        });
                    }
                    io::ErrorKind::Interrupted if interrupted < MAX_INTERRUPTED_RETRIES => {
                        interrupted += 1;
                    }
                    io::ErrorKind::Interrupted => {
                        return Ok(ReadOutcome::Idle {
                            write_interest: self.needs_write(),
                            advanced: outer.progress.advanced,
                        });
                    }
                    io::ErrorKind::TimedOut => return Err(InnerProgressError::Timeout),
                    io::ErrorKind::UnexpectedEof => {
                        self.mark_closed();
                        return Ok(ReadOutcome::Closed);
                    }
                    _ => {
                        self.mark_failed();
                        return Err(classify_record_failure(&error));
                    }
                },
            }
        }
    }

    fn drain_inbound(&mut self, out: &mut [u8]) -> ReadOutcome {
        let take = self.inbound.len().min(out.len());
        let mut filled = 0;
        while filled < take {
            let Some(byte) = self.inbound.pop_front() else {
                break;
            };
            out[filled] = byte;
            filled += 1;
        }
        self.stats.read_calls = self.stats.read_calls.saturating_add(1);
        self.stats.read_bytes = self
            .stats
            .read_bytes
            .saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
        ReadOutcome::Data(filled)
    }

    /// Read the outer WSS path while idle and retain bounded plaintext.
    ///
    /// This is the operation that answers a peer WebSocket `Ping` and keeps
    /// inbound TLS records flowing when the application has no read budget
    /// ready. The outer progress step sends queued `Pong`/`Ping`/flush work;
    /// then one bounded plaintext read is attempted. Any bytes are retained for
    /// [`Self::read_plaintext`] up to [`MAX_RETAINED_INPUT`]. Once that bound is
    /// reached the wrapper stops reading rather than dropping or unboundedly
    /// prefetching stream bytes.
    pub(crate) fn pump_idle(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<IdlePump, InnerProgressError> {
        self.ensure_active()?;
        Self::check_deadline(deadline)?;
        let outer = self.drive_outer(deadline)?;

        if self.active.is_some() {
            // Never interleave an idle SSL_read with a retained write retry.
            return Ok(IdlePump::Idle {
                write_interest: true,
                advanced: outer.progress.advanced,
            });
        }

        let room = MAX_RETAINED_INPUT.saturating_sub(self.inbound.len());
        if room == 0 {
            return Ok(IdlePump::Backpressured {
                advanced: outer.progress.advanced,
            });
        }
        let len = IDLE_READ_BYTES.min(room);
        let mut scratch = [0u8; IDLE_READ_BYTES];
        let mut interrupted = 0;
        loop {
            match self.io.read_plaintext(&mut scratch[..len]) {
                Ok(0) => {
                    self.mark_closed();
                    return Ok(IdlePump::Closed);
                }
                Ok(count) if count > len => {
                    self.mark_failed();
                    return Err(InnerProgressError::InvalidProgress);
                }
                Ok(count) => {
                    self.inbound.extend(scratch[..count].iter().copied());
                    self.stats.idle_reads = self.stats.idle_reads.saturating_add(1);
                    self.stats.idle_read_bytes = self
                        .stats
                        .idle_read_bytes
                        .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
                    return Ok(IdlePump::Retained {
                        bytes: count,
                        advanced: outer.progress.advanced,
                    });
                }
                Err(error) => match error.kind() {
                    io::ErrorKind::WouldBlock => {
                        return Ok(IdlePump::Idle {
                            write_interest: self.needs_write(),
                            advanced: outer.progress.advanced,
                        });
                    }
                    io::ErrorKind::Interrupted if interrupted < MAX_INTERRUPTED_RETRIES => {
                        interrupted += 1;
                    }
                    io::ErrorKind::Interrupted => {
                        return Ok(IdlePump::Idle {
                            write_interest: self.needs_write(),
                            advanced: outer.progress.advanced,
                        });
                    }
                    io::ErrorKind::TimedOut => return Err(InnerProgressError::Timeout),
                    io::ErrorKind::UnexpectedEof => {
                        self.mark_closed();
                        return Ok(IdlePump::Closed);
                    }
                    _ => {
                        self.mark_failed();
                        return Err(classify_record_failure(&error));
                    }
                },
            }
        }
    }

    /// Queue plaintext for the next flush.
    ///
    /// Returns the number of bytes copied into the bounded retained queue. Zero
    /// means the queue is full (or `bytes` was empty); it is not a terminal
    /// error. The caller may wait for write progress and retry the rest.
    pub(crate) fn queue_plaintext(&mut self, bytes: &[u8]) -> Result<usize, InnerProgressError> {
        self.ensure_active()?;
        if bytes.is_empty() {
            return Ok(0);
        }
        let available = MAX_RETAINED_PLAINTEXT.saturating_sub(self.retained_len());
        let take = bytes.len().min(available);
        if take == 0 {
            self.stats.queue_rejected_bytes = self
                .stats
                .queue_rejected_bytes
                .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            return Ok(0);
        }
        // Coalesce into the single non-active queue chunk. Growing a queued
        // `Vec` is safe; only `ActiveWrite` is retained by OpenSSL and must
        // never be reallocated while a write is outstanding.
        match self.outbound.back_mut() {
            Some(queued) => queued.extend_from_slice(&bytes[..take]),
            None => self.outbound.push_back(bytes[..take].to_vec()),
        }
        self.stats.queued_bytes = self
            .stats
            .queued_bytes
            .saturating_add(u64::try_from(take).unwrap_or(u64::MAX));
        if take < bytes.len() {
            self.stats.queue_rejected_bytes = self
                .stats
                .queue_rejected_bytes
                .saturating_add(u64::try_from(bytes.len() - take).unwrap_or(u64::MAX));
        }
        Ok(take)
    }

    /// Move retained plaintext into the TLS record layer, bounded per call.
    ///
    /// A `WouldBlock` leaves the exact slice in [`ActiveWrite`] and reports
    /// `blocked`; a later call retries it unchanged. A partial `Ok(n)` advances
    /// the offset by exactly `n` and may continue with the remaining bytes. New
    /// queued chunks never enter the active slice until it is complete.
    pub(crate) fn flush_plaintext(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<FlushOutcome, InnerProgressError> {
        self.ensure_active()?;
        Self::check_deadline(deadline)?;
        let outer = self.drive_outer(deadline)?;

        let mut outcome = FlushOutcome {
            wrote: 0,
            blocked: false,
            ended: false,
            deadline_reached: false,
            failure: None,
            outer: outer.progress,
        };

        for _ in 0..MAX_WRITE_ROUNDS_PER_STEP {
            if outcome.wrote >= MAX_WRITE_BYTES_PER_STEP {
                break;
            }
            match self.write_round(deadline) {
                WriteRound::Idle => break,
                WriteRound::Wrote { count, .. } => {
                    outcome.wrote = outcome.wrote.saturating_add(count);
                }
                WriteRound::Blocked => {
                    outcome.blocked = true;
                    break;
                }
                WriteRound::Deadline => {
                    outcome.deadline_reached = true;
                    break;
                }
                WriteRound::Timeout => {
                    outcome.failure = Some(InnerProgressError::Timeout);
                    break;
                }
                WriteRound::Closed => {
                    outcome.ended = true;
                    break;
                }
                WriteRound::WriteZero => {
                    outcome.failure = Some(InnerProgressError::WriteZero);
                    break;
                }
                WriteRound::InvalidProgress => {
                    outcome.failure = Some(InnerProgressError::InvalidProgress);
                    break;
                }
                WriteRound::RecordLayer => {
                    outcome.failure = Some(InnerProgressError::RecordLayer);
                    break;
                }
                WriteRound::OuterProtocol(error) => {
                    outcome.failure = Some(error);
                    break;
                }
            }
        }
        Ok(outcome)
    }

    /// Wait for outer readiness under a bounded relative timeout.
    ///
    /// A caller-requested writability wait is combined with the wrapper's own
    /// pending write/frame state. `TimedOut` is returned as
    /// [`WaitOutcome::TimedOut`] and is the normal idle wake-up. The timeout is
    /// forwarded to the outer transport, which owns the real WSS heartbeat cap.
    pub(crate) fn wait_progress(
        &mut self,
        timeout: Duration,
        write: bool,
    ) -> Result<WaitOutcome, InnerProgressError> {
        self.ensure_active()?;
        if timeout.is_zero() {
            return Err(InnerProgressError::InvalidTimeout);
        }
        let timeout = timeout.min(MAX_PROGRESS_WAIT);
        let write = write || self.needs_write();
        match self.io.wait_progress(timeout, write) {
            Ok(()) => Ok(WaitOutcome::Ready),
            Err(error) => match error.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => Ok(WaitOutcome::TimedOut),
                io::ErrorKind::Unsupported => Ok(WaitOutcome::Unsupported),
                kind => Err(InnerProgressError::Transport(kind)),
            },
        }
    }

    /// See [`crate::stream::Duplex::readiness_fd`].
    pub(crate) fn readiness_fd(&self) -> Option<i32> {
        self.io.readiness_fd()
    }

    /// Earliest actionable heartbeat deadline, from the outer transport only.
    ///
    /// Only an enabled WSS stream consults the transport hook. A Direct stream
    /// has no WSS timer in this wrapper: its mux `PING`/`PONG` liveness is the
    /// session layer's separate deadline. Queued output and backpressure do not
    /// synthesize a deadline here; writability is delivered by `wait_progress`.
    pub(crate) fn next_wake(&self, now: Instant) -> Option<Instant> {
        if self.class != V4Transport::Wss || self.phase != Phase::Active {
            return None;
        }
        self.io.heartbeat_wake().map(|wake| wake.max(now))
    }

    pub(crate) fn wss_matched_pongs(&self) -> Option<u64> {
        self.io.matched_pongs()
    }

    fn write_round(&mut self, deadline: Option<Instant>) -> WriteRound {
        if self.active.is_none() {
            let Some(next) = self.outbound.pop_front() else {
                return WriteRound::Idle;
            };
            self.active = Some(ActiveWrite {
                bytes: next,
                off: 0,
                blocked: false,
            });
        }

        let mut interrupted = 0;
        loop {
            if Self::deadline_reached(deadline) {
                return WriteRound::Deadline;
            }

            let attempt = {
                let active = self.active.as_mut().expect("active write installed");
                let slice = &active.bytes[active.off..];
                match self.io.write_plaintext(slice) {
                    Ok(0) => Attempt::WriteZero,
                    Ok(count) if count > slice.len() => Attempt::InvalidProgress,
                    Ok(count) => {
                        active.off += count;
                        active.blocked = false;
                        Attempt::Wrote {
                            count,
                            complete: active.off == active.bytes.len(),
                        }
                    }
                    Err(error) => match error.kind() {
                        io::ErrorKind::WouldBlock => {
                            active.blocked = true;
                            Attempt::Blocked
                        }
                        io::ErrorKind::Interrupted => Attempt::Interrupted,
                        io::ErrorKind::TimedOut => Attempt::Timeout,
                        io::ErrorKind::UnexpectedEof => Attempt::Closed,
                        _ => match classify_record_failure(&error) {
                            InnerProgressError::RecordLayer => Attempt::RecordLayer,
                            failure => Attempt::OuterProtocol(failure),
                        },
                    },
                }
            };

            match attempt {
                Attempt::Wrote { count, complete } => {
                    self.stats.write_calls = self.stats.write_calls.saturating_add(1);
                    self.stats.write_bytes = self
                        .stats
                        .write_bytes
                        .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
                    if complete {
                        self.active = None;
                    }
                    return WriteRound::Wrote { count, complete };
                }
                Attempt::Interrupted if interrupted < MAX_INTERRUPTED_RETRIES => {
                    interrupted += 1;
                }
                Attempt::Interrupted => return WriteRound::Blocked,
                Attempt::Blocked => {
                    self.stats.write_would_block = self.stats.write_would_block.saturating_add(1);
                    return WriteRound::Blocked;
                }
                Attempt::Timeout => return WriteRound::Timeout,
                Attempt::Closed => {
                    self.mark_closed();
                    return WriteRound::Closed;
                }
                Attempt::WriteZero => {
                    self.mark_failed();
                    return WriteRound::WriteZero;
                }
                Attempt::InvalidProgress => {
                    self.mark_failed();
                    return WriteRound::InvalidProgress;
                }
                Attempt::RecordLayer => {
                    self.mark_failed();
                    return WriteRound::RecordLayer;
                }
                Attempt::OuterProtocol(error) => {
                    self.mark_failed();
                    return WriteRound::OuterProtocol(error);
                }
            }
        }
    }
}

/// One internal write attempt before counters/state are updated.
enum Attempt {
    Wrote { count: usize, complete: bool },
    Blocked,
    Interrupted,
    Timeout,
    Closed,
    WriteZero,
    InvalidProgress,
    RecordLayer,
    OuterProtocol(InnerProgressError),
}

/// One bounded flush round outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteRound {
    Idle,
    Wrote { count: usize, complete: bool },
    Blocked,
    Deadline,
    Timeout,
    Closed,
    WriteZero,
    InvalidProgress,
    RecordLayer,
    OuterProtocol(InnerProgressError),
}

#[cfg(test)]
mod tests;
