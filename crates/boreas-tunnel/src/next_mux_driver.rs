//! Boreas Next **B4b**: a bounded post-authentication inbound mux driver.
//!
//! This module composes one [`Decoder`], one [`StreamLedger`], and the typed
//! `STREAM_OPEN` / `STREAM_RST` / `GOAWAY` / `CONN_CREDIT` bodies. It owns no
//! socket, handshake, writer, queue, timer, or callback: the caller feeds bytes
//! read from an established inner channel and receives at most one classified
//! frame per call.
//!
//! # Scope
//!
//! [`MuxDriver::new`] accepts only a session that is **already post-auth**: the
//! caller has verified the inner channel, fixed the role, and holds the current
//! epoch and capability decision. This driver never performs `HELLO`, `AUTH`,
//! login, or a capability check, and its creation is not evidence that login
//! completed. Those handshake frames are wrong-phase here and fail the
//! connection; a future pre-auth driver owns them. Direct and WSS connections
//! are intended to share this exact core.
//!
//! # One frame per call
//!
//! [`MuxDriver::push`] reports the exact consumed byte count. Coalesced bytes
//! remain the caller's slice and fragmented bytes stay in the bounded decoder.
//! `push` never loops over several frames and never reads past a `STREAM_OPEN`
//! whose admission decision is still pending.
//!
//! # `STREAM_OPEN` is typed, pending, not admitted
//!
//! [`DriverEvent::Open`] carries the decoded [`StreamOpen`] body and creates no
//! stream. While it exists, `push` refuses to consume any bytes. The caller's
//! verified admission layer inspects the body and calls
//! [`MuxDriver::admit_pending`] or [`MuxDriver::reject_pending`] for exactly
//! that identifier; only then are `on_peer_open` or `reject_peer_open` invoked.
//!
//! The codec keeps `class` opaque: an unknown class is a structurally valid
//! 56-byte body and produces an open event, never a codec error. [`OpenNotice`]
//! exposes that exact encoded byte. [`MuxDriver::admit_pending`] accepts only a
//! [`Lane`] whose [`Lane::from_code`] equals the encoded byte, so a caller
//! cannot silently reclassify the peer's request and an unknown class can never
//! be admitted. Unknown class, unauthorized class, stale epoch, and capability
//! refusal all belong in `reject_pending`, so the identifier is spent in
//! sequence exactly once. This driver makes no authorization claim of its own.
//!
//! # `STREAM_DATA` is classified, never dispatched
//!
//! [`DriverEvent::Data`] is a delivery candidate, not a handler call. The
//! caller still holds the receiving permission, rechecks authorization, and
//! releases receive credit after consumption; receipt neither grants nor
//! returns credit and never emits a `WINDOW`. Terminal data is
//! [`DriverError::DataWithoutContext`] because this driver has no bounded
//! pending-reset context. Orphan data and data after the peer's own `FIN` are
//! ledger connection errors. All fail closed instead of silently dropping bytes.
//!
//! # `CONN_CREDIT` is a typed candidate, not credit accounting
//!
//! [`FrameKind::ConnCredit`] is body-parsed with
//! [`boreas_proto::next::lane_credit::ConnCredit`] and reported as
//! [`DriverEvent::ConnCredit`]. Receipt changes no stream state and no credit
//! balance: the caller applies the cumulative lane watermark to its own
//! [`crate::next_credit::SenderCredit`], including the stale, duplicate, and
//! beyond-sent decisions. The legacy `CONN_WINDOW` frame remains a separate,
//! refused type and is never read as a lane credit.
//!
//! # Failure status and seam
//!
//! Every connection-level error poisons the driver. Local API misuse
//! (`AdmissionPending`, `NoPendingAdmission`, `AdmissionMismatch`,
//! `AdmissionClassMismatch`) and local-only ledger refusals do not.
//! [`DriverError`] never echoes peer bytes, identifiers, field values, or
//! capabilities. `STREAM_WINDOW` and `CONN_WINDOW` are
//! structurally valid but outside this driver's seam: they are rejected as
//! [`DriverError::UnsupportedFrame`] rather than guessed. `PING`/`PONG` are
//! typed connection-level candidates, not acknowledgements. Only the Direct
//! heartbeat owner consumes them, correlates an echo, and schedules a reply;
//! WSS keepalive uses WebSocket control frames instead. Rate limits, timers,
//! retries, local frame encoding, and outbound queues remain with the caller.

#![forbid(unsafe_code)]

use std::{error::Error, fmt};

use boreas_proto::next::{
    Decoder, Frame, FrameError, FrameKind,
    fixed::{FixedError, GoAway, Ping, Pong, StreamRst},
    lane_credit::{ConnCredit, ConnCreditError},
    open::{OpenError, StreamOpen},
};

use crate::{
    next_credit::Lane,
    next_stream::{
        DataOutcome, ErrorScope, FinOutcome, GoawayEffect, LocalClose, PeerOpen, ResetOutcome,
        Role, StreamError, StreamId, StreamLedger,
    },
};

/// One decoded inbound `STREAM_OPEN` awaiting the caller's admission decision.
///
/// The body is parsed, but `class` stays an opaque byte: class registry, epoch,
/// capability, address reference, and authorization checks belong to the
/// caller's verified admission layer. While one of these exists, the driver
/// accepts no further input.
#[derive(Eq, PartialEq)]
pub struct OpenNotice {
    id: StreamId,
    body: StreamOpen,
}

impl OpenNotice {
    /// Identifier the peer offered. It has not been spent or accepted yet.
    #[must_use]
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// Exact encoded class byte, preserved without interpretation.
    ///
    /// [`Lane::from_code`] returning `None` is the caller's signal to reject,
    /// not evidence that the codec failed.
    #[must_use]
    pub const fn encoded_class(&self) -> u8 {
        self.body.class()
    }

    /// Parsed `STREAM_OPEN` body. Receipt is not admission.
    #[must_use]
    pub const fn body(&self) -> StreamOpen {
        self.body
    }

    /// Take the parsed body.
    #[must_use]
    pub const fn into_body(self) -> StreamOpen {
        self.body
    }
}

impl fmt::Debug for OpenNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenNotice")
            .field("id", &self.id)
            .field("encoded_class", &self.body.class())
            .finish_non_exhaustive()
    }
}

/// One inbound `STREAM_DATA` classified by the stream ledger.
///
/// This value is not a dispatch. The caller must hold and recheck a receiving
/// permission before handing `payload` to a handler, and must release credit
/// separately after the bytes are consumed.
#[derive(Eq, PartialEq)]
pub struct DataNotice {
    id: StreamId,
    class: Lane,
    bytes: u32,
    payload: Vec<u8>,
}

impl DataNotice {
    /// Stream identifier.
    #[must_use]
    pub const fn id(&self) -> StreamId {
        self.id
    }

    /// Lane recorded when the stream was admitted.
    #[must_use]
    pub const fn class(&self) -> Lane {
        self.class
    }

    /// Payload byte count as declared by the frame header.
    #[must_use]
    pub const fn bytes(&self) -> u32 {
        self.bytes
    }

    /// Opaque stream bytes. Receipt does not release credit.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Take the stream bytes.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

impl fmt::Debug for DataNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataNotice")
            .field("id", &self.id)
            .field("class", &self.class)
            .field("bytes", &self.bytes)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// One classified inbound event.
///
/// `Open` is pending admission. `Data` is a classified candidate, not a handler
/// call. `ConnCredit` is an unapplied sender-ledger candidate. The lifecycle
/// outcomes are the ledger's own types.
#[derive(Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DriverEvent {
    /// A `STREAM_OPEN` that must be admitted or rejected by identifier.
    Open(OpenNotice),
    /// Deliverable stream bytes, classified by lane.
    Data(DataNotice),
    /// The peer finished its direction, or the frame was ignored on a terminal
    /// identifier.
    Fin {
        /// Stream identifier.
        id: StreamId,
        /// Ledger outcome.
        outcome: FinOutcome,
    },
    /// The peer reset a stream, or the reset was ignored on a terminal
    /// identifier.
    Reset {
        /// Stream identifier.
        id: StreamId,
        /// Raw `u16` reset code. This driver does not interpret the registry.
        code: u16,
        /// Ledger outcome.
        outcome: ResetOutcome,
    },
    /// A parsed `CONN_CREDIT` lane release watermark.
    ///
    /// This is not an acknowledgement and moves no balance. The caller applies
    /// it to its own sender ledger and decides whether it is stale, repeated, or
    /// beyond the bytes this side sent.
    ConnCredit(ConnCredit),
    /// Peer Direct heartbeat probe; an authenticated heartbeat owner may echo it.
    Ping(Ping),
    /// Candidate Direct heartbeat echo; not proof of a locally outstanding probe.
    Pong(Pong),
    /// The peer declared a GOAWAY watermark and code.
    GoAway {
        /// Raw parsed fixed payload, including retry and drain hints.
        notice: GoAway,
        /// Unprocessed local streams removed exactly once.
        effect: GoawayEffect,
    },
}

/// Result of one [`MuxDriver::push`] call.
///
/// `consumed()` is exact. `event()` is `None` only when the input ended in the
/// middle of a frame; all of that input was buffered.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "the step carries the decoded event and exact consumed byte count"]
pub struct Step {
    consumed: usize,
    event: Option<DriverEvent>,
}

impl Step {
    fn buffered(consumed: usize) -> Self {
        Self {
            consumed,
            event: None,
        }
    }

    fn with_event(consumed: usize, event: DriverEvent) -> Self {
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

    /// The classified event, if a complete frame was produced.
    #[must_use]
    pub fn event(&self) -> Option<&DriverEvent> {
        self.event.as_ref()
    }

    /// Take the classified event, if any.
    #[must_use]
    pub fn into_event(self) -> Option<DriverEvent> {
        self.event
    }
}

/// Why the driver refused an operation.
///
/// Variants are secret-free: they never echo peer identifiers, payload bytes,
/// field values, or capabilities. A connection-level error poisons the driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DriverError {
    /// The framing codec failed. It is already poisoned as well.
    Frame(FrameError),
    /// A fixed payload was structurally invalid or out of range.
    Fixed(FixedError),
    /// The `STREAM_OPEN` body was structurally invalid.
    Open(OpenError),
    /// The `CONN_CREDIT` body was structurally invalid.
    Credit(ConnCreditError),
    /// The stream ledger refused the operation.
    Stream(StreamError),
    /// A handshake frame arrived after this driver's post-auth boundary.
    WrongPhase,
    /// A structurally valid established frame is outside this driver's seam.
    UnsupportedFrame,
    /// The driver is waiting for an exact `STREAM_OPEN` admission decision.
    AdmissionPending,
    /// No `STREAM_OPEN` is pending.
    NoPendingAdmission,
    /// The supplied identifier is not the one currently pending.
    AdmissionMismatch,
    /// The supplied class is not the exact class encoded by the pending open.
    AdmissionClassMismatch,
    /// Terminal `STREAM_DATA` arrived and this driver keeps no reset context.
    DataWithoutContext,
    /// An earlier connection-level error permanently disabled the driver.
    Poisoned,
}

impl DriverError {
    /// Framing consequence. Only [`ErrorScope::Connection`] poisons the driver.
    #[must_use]
    pub const fn scope(self) -> ErrorScope {
        match self {
            Self::Frame(_)
            | Self::Fixed(_)
            | Self::Open(_)
            | Self::Credit(_)
            | Self::WrongPhase
            | Self::UnsupportedFrame
            | Self::DataWithoutContext
            | Self::Poisoned => ErrorScope::Connection,
            Self::Stream(error) => error.scope(),
            Self::AdmissionPending
            | Self::NoPendingAdmission
            | Self::AdmissionMismatch
            | Self::AdmissionClassMismatch => ErrorScope::Local,
        }
    }

    /// Whether the physical connection must be torn down.
    #[must_use]
    pub const fn is_connection_error(self) -> bool {
        matches!(self.scope(), ErrorScope::Connection)
    }

    /// Static diagnostic text. Never echoes input bytes or field values.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Frame(error) => error.message(),
            Self::Fixed(error) => error.message(),
            Self::Open(error) => error.message(),
            Self::Credit(error) => error.message(),
            Self::Stream(error) => error.message(),
            Self::WrongPhase => "handshake frame arrived after the post-auth boundary",
            Self::UnsupportedFrame => "frame type is not integrated in this driver",
            Self::AdmissionPending => "stream open admission is pending",
            Self::NoPendingAdmission => "no stream open admission is pending",
            Self::AdmissionMismatch => "admission decision does not match the pending stream",
            Self::AdmissionClassMismatch => {
                "admission class does not match the pending stream open"
            }
            Self::DataWithoutContext => "terminal stream data has no delivery context",
            Self::Poisoned => "driver is poisoned after a connection-level failure",
        }
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl Error for DriverError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Frame(error) => Some(error),
            Self::Fixed(error) => Some(error),
            Self::Open(error) => Some(error),
            Self::Credit(error) => Some(error),
            Self::Stream(error) => Some(error),
            _ => None,
        }
    }
}

/// Counters for one driver instance.
///
/// Counts are observational only: they never influence admission, credit, or
/// failure decisions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DriverStats {
    /// Complete frames decoded.
    pub frames: u64,
    /// Calls that only buffered a partial frame.
    pub buffered: u64,
    /// Inbound `STREAM_OPEN` frames, admitted or not.
    pub open_frames: u64,
    /// Inbound `STREAM_DATA` frames.
    pub data_frames: u64,
    /// Declared payload bytes of those data frames.
    pub data_bytes: u64,
    /// Inbound `STREAM_FIN` frames.
    pub fin_frames: u64,
    /// Inbound `STREAM_RST` frames.
    pub reset_frames: u64,
    /// Inbound `CONN_CREDIT` frames, parsed or not.
    pub credit_frames: u64,
    /// Inbound `GOAWAY` frames.
    pub goaway_frames: u64,
    /// Post-auth handshake frames rejected as wrong phase.
    pub wrong_frames: u64,
    /// Established frames outside this driver's integration seam.
    pub unsupported_frames: u64,
    /// Returned protocol/ledger errors.
    pub errors: u64,
}

/// Bounded post-auth inbound mux driver for one connection.
///
/// The decoder holds at most one partial frame and the ledger holds at most the
/// caller's concurrency budget (never more than
/// [`crate::next_stream::MAX_CONCURRENT_STREAMS`]). The driver itself adds only
/// one optional pending open decision.
#[derive(Debug)]
pub struct MuxDriver {
    decoder: Decoder,
    streams: StreamLedger,
    pending: Option<PendingOpen>,
    failed: bool,
    stats: DriverStats,
}

/// The encoded class of the open whose admission decision is still pending.
///
/// Keeping the raw byte here, rather than trusting the caller's [`Lane`], is
/// what makes [`MuxDriver::admit_pending`] an exact-match check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingOpen {
    id: StreamId,
    encoded_class: u8,
}

impl MuxDriver {
    /// Build a driver for an already-verified post-auth session.
    ///
    /// `role` and `max_concurrent` are caller facts. This constructor performs
    /// no authentication, no `HELLO`, and no capability decision; it only
    /// validates the ledger budget.
    pub fn new(role: Role, max_concurrent: u8) -> Result<Self, DriverError> {
        let streams = StreamLedger::new(role, max_concurrent).map_err(DriverError::Stream)?;
        Ok(Self {
            decoder: Decoder::new(),
            streams,
            pending: None,
            failed: false,
            stats: DriverStats::default(),
        })
    }

    /// Session role fixed by the verified caller.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.streams.role()
    }

    /// Configured concurrency budget.
    #[must_use]
    pub const fn max_concurrent(&self) -> u8 {
        self.streams.max_concurrent()
    }

    /// Number of live streams.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.streams.active_streams()
    }

    /// Bytes retained by the decoder for one incomplete frame.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.decoder.buffered_len()
    }

    /// Whether an earlier connection-level error disabled the driver.
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        self.failed
    }

    /// Identifier waiting for admission, if any.
    #[must_use]
    pub const fn pending_id(&self) -> Option<StreamId> {
        match self.pending {
            Some(pending) => Some(pending.id),
            None => None,
        }
    }

    /// Observational counters.
    #[must_use]
    pub const fn stats(&self) -> DriverStats {
        self.stats
    }

    /// Identifier the peer must use for its next `STREAM_OPEN`.
    #[must_use]
    pub fn next_peer_id(&self) -> Option<StreamId> {
        self.streams.next_peer_id()
    }

    /// Next local identifier, before allocation.
    #[must_use]
    pub fn next_local_id(&self) -> Option<StreamId> {
        self.streams.next_local_id()
    }

    /// Current live directional state.
    #[must_use]
    pub fn stream_state(&self, id: StreamId) -> Option<crate::next_stream::StreamState> {
        self.streams.state(id)
    }

    /// Highest inbound identifier actually accepted.
    #[must_use]
    pub const fn last_accepted_peer_id(&self) -> u32 {
        self.streams.last_accepted_peer_id()
    }

    /// Feed one input slice and decode at most one frame.
    ///
    /// While [`Self::pending_id`] is `Some`, no byte is consumed, even when
    /// `input` is empty: the caller must first decide that exact open.
    pub fn push(&mut self, input: &[u8]) -> Result<Step, DriverError> {
        self.ensure_usable()?;
        if self.pending.is_some() {
            return Err(DriverError::AdmissionPending);
        }

        let decoded = match self.decoder.push(input) {
            Ok(decoded) => decoded,
            Err(error) => {
                self.note_error();
                self.fail_connection();
                return Err(DriverError::Frame(error));
            }
        };
        let consumed = decoded.consumed();
        let Some(frame) = decoded.into_frame() else {
            self.stats.buffered = self.stats.buffered.saturating_add(1);
            return Ok(Step::buffered(consumed));
        };
        self.stats.frames = self.stats.frames.saturating_add(1);

        match self.classify(frame) {
            Ok(event) => Ok(Step::with_event(consumed, event)),
            Err(error) => {
                self.note_error();
                if error.is_connection_error() {
                    self.fail_connection();
                }
                Err(error)
            }
        }
    }

    /// Admit the pending `STREAM_OPEN` with the caller-classified lane.
    ///
    /// `class` must come from the caller's verified admission decision, and it
    /// must equal the exact class byte carried by the pending open. An unknown
    /// encoded class has no [`Lane`], so it can never be admitted and must be
    /// rejected. This exact match is an integrity check, not an authorization
    /// decision: the caller still decides whether the lane is allowed. `id` must
    /// equal [`Self::pending_id`]; both mismatches leave the pending decision
    /// untouched.
    pub fn admit_pending(&mut self, id: StreamId, class: Lane) -> Result<PeerOpen, DriverError> {
        self.ensure_usable()?;
        let pending = self.check_pending(id)?;
        if Lane::from_code(pending.encoded_class) != Some(class) {
            return Err(DriverError::AdmissionClassMismatch);
        }
        self.pending = None;
        match self.streams.on_peer_open(id, class) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                self.note_error();
                if error.is_connection_error() {
                    self.fail_connection();
                }
                Err(DriverError::Stream(error))
            }
        }
    }

    /// Reject the pending `STREAM_OPEN` and spend its identifier once.
    ///
    /// Use this for unknown class, unauthorized class, stale epoch, capability
    /// refusal, and every other decision made before the ledger. The caller is
    /// responsible for answering with `STREAM_RST` when the protocol requires
    /// it; a draining refusal is simply dropped.
    pub fn reject_pending(&mut self, id: StreamId) -> Result<(), DriverError> {
        self.ensure_usable()?;
        self.check_pending(id)?;
        self.pending = None;
        match self.streams.reject_peer_open(id) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.note_error();
                if error.is_connection_error() {
                    self.fail_connection();
                }
                Err(DriverError::Stream(error))
            }
        }
    }

    /// Allocate a local stream identity. The caller still owns frame encoding
    /// and writing.
    pub fn open_local(&mut self, class: Lane) -> Result<StreamId, DriverError> {
        self.ensure_usable()?;
        match self.streams.open_local(class) {
            Ok(id) => Ok(id),
            Err(error) => {
                self.note_error();
                if error.is_connection_error() {
                    self.fail_connection();
                }
                Err(DriverError::Stream(error))
            }
        }
    }

    /// Stop opening local streams and return the watermark for local GOAWAY.
    pub fn begin_local_goaway(&mut self) -> Result<u32, DriverError> {
        self.ensure_usable()?;
        Ok(self.streams.begin_local_goaway())
    }

    /// Mark the local direction finished. The caller still owns encoding and
    /// writing the `STREAM_FIN`.
    #[must_use]
    pub fn fin_local(&mut self, id: StreamId) -> Option<LocalClose> {
        if self.failed {
            return None;
        }
        self.streams.fin_local(id)
    }

    /// Abort a live local stream. The caller still owns encoding and writing
    /// the `STREAM_RST`.
    #[must_use]
    pub fn reset_local(&mut self, id: StreamId) -> Option<Lane> {
        if self.failed {
            return None;
        }
        self.streams.reset_local(id)
    }

    fn classify(&mut self, frame: Frame) -> Result<DriverEvent, DriverError> {
        let (header, payload) = frame.into_parts();
        match header.kind() {
            FrameKind::StreamOpen => {
                self.stats.open_frames = self.stats.open_frames.saturating_add(1);
                let body = StreamOpen::parse(&payload).map_err(DriverError::Open)?;
                let id = Self::wire_stream_id(header.stream_id())?;
                self.pending = Some(PendingOpen {
                    id,
                    encoded_class: body.class(),
                });
                Ok(DriverEvent::Open(OpenNotice { id, body }))
            }
            FrameKind::StreamData => {
                self.stats.data_frames = self.stats.data_frames.saturating_add(1);
                self.stats.data_bytes = self
                    .stats
                    .data_bytes
                    .saturating_add(u64::from(header.payload_len()));
                let id = Self::wire_stream_id(header.stream_id())?;
                match self.streams.on_peer_data(id, header.payload_len()) {
                    Ok(DataOutcome::Deliver { class, bytes }) => {
                        Ok(DriverEvent::Data(DataNotice {
                            id,
                            class,
                            bytes,
                            payload,
                        }))
                    }
                    Ok(DataOutcome::Drop { .. }) => Err(DriverError::DataWithoutContext),
                    Err(error) => Err(DriverError::Stream(error)),
                }
            }
            FrameKind::StreamFin => {
                self.stats.fin_frames = self.stats.fin_frames.saturating_add(1);
                let id = Self::wire_stream_id(header.stream_id())?;
                let outcome = self.streams.on_peer_fin(id).map_err(DriverError::Stream)?;
                Ok(DriverEvent::Fin { id, outcome })
            }
            FrameKind::StreamRst => {
                self.stats.reset_frames = self.stats.reset_frames.saturating_add(1);
                let id = Self::wire_stream_id(header.stream_id())?;
                let code = StreamRst::parse(&payload)
                    .map_err(DriverError::Fixed)?
                    .code();
                let outcome = self
                    .streams
                    .on_peer_reset(id)
                    .map_err(DriverError::Stream)?;
                Ok(DriverEvent::Reset { id, code, outcome })
            }
            FrameKind::GoAway => {
                self.stats.goaway_frames = self.stats.goaway_frames.saturating_add(1);
                let notice = GoAway::parse(&payload).map_err(DriverError::Fixed)?;
                let effect = self
                    .streams
                    .on_peer_goaway(notice.last_stream_id())
                    .map_err(DriverError::Stream)?;
                Ok(DriverEvent::GoAway { notice, effect })
            }
            FrameKind::ConnCredit => {
                self.stats.credit_frames = self.stats.credit_frames.saturating_add(1);
                let credit = ConnCredit::parse(&payload).map_err(DriverError::Credit)?;
                Ok(DriverEvent::ConnCredit(credit))
            }
            FrameKind::Ping => Ping::parse(&payload)
                .map(DriverEvent::Ping)
                .map_err(DriverError::Fixed),
            FrameKind::Pong => Pong::parse(&payload)
                .map(DriverEvent::Pong)
                .map_err(DriverError::Fixed),
            FrameKind::Hello | FrameKind::HelloAck | FrameKind::Auth | FrameKind::AuthResult => {
                self.stats.wrong_frames = self.stats.wrong_frames.saturating_add(1);
                Err(DriverError::WrongPhase)
            }
            // `CONN_WINDOW` is deliberately still refused here: it is a u32
            // increment, not a lane release watermark, and this driver does not
            // integrate window accounting.
            FrameKind::StreamWindow | FrameKind::ConnWindow => {
                self.stats.unsupported_frames = self.stats.unsupported_frames.saturating_add(1);
                Err(DriverError::UnsupportedFrame)
            }
        }
    }

    fn check_pending(&self, id: StreamId) -> Result<PendingOpen, DriverError> {
        match self.pending {
            Some(pending) if pending.id == id => Ok(pending),
            Some(_) => Err(DriverError::AdmissionMismatch),
            None => Err(DriverError::NoPendingAdmission),
        }
    }

    fn ensure_usable(&self) -> Result<(), DriverError> {
        if self.failed {
            Err(DriverError::Poisoned)
        } else {
            Ok(())
        }
    }

    fn wire_stream_id(raw: u32) -> Result<StreamId, DriverError> {
        StreamId::from_wire(raw).map_err(DriverError::Stream)
    }

    fn note_error(&mut self) {
        self.stats.errors = self.stats.errors.saturating_add(1);
    }

    fn fail_connection(&mut self) {
        self.failed = true;
        self.pending = None;
    }
}

#[cfg(test)]
mod tests;
