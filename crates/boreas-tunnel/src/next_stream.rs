//! Boreas Next **B3b**: stream identity, ownership, and the
//! FIN / half-close / RST / GOAWAY lifecycle as a pure state machine.
//!
//! This module adds no I/O, no cryptography, no wire codec, and no flow-control
//! arithmetic. It consumes identifiers and frame kinds the session layer has
//! already parsed, and answers three questions only: *may this identifier be
//! used*, *what is the stream state now*, and *is this frame deliverable*.
//! Admitting a class, checking an `auth_epoch`, and choosing a numeric wire code
//! stay with the caller; this ledger stores a [`Lane`] without interpreting it.
//!
//! # Definitions
//!
//! 1. **Parity belongs to the session role, not to the dialer.**
//!    [`Role::Initiator`] owns odd identifiers and [`Role::Responder`] owns even
//!    ones (session contract, section 3.6), so a reverse connection needs no
//!    second rule.
//! 2. **Peer identifiers are strictly sequential.** The first identifier the peer
//!    may open is `1` or `2` for its parity, and every later one is exactly the
//!    previous one plus two. A gap, a repeat, or an identifier with the local
//!    parity is refused.
//! 3. **One high watermark per direction replaces per-identifier tombstones.**
//!    Because peer identifiers cannot skip, every same-parity identifier at or
//!    below the watermark was opened at some point; combined with the bounded
//!    live table, "is this identifier tracked" and "was it ever opened" are both
//!    answerable in constant space. No terminal entry is retained, so memory is
//!    proportional to the concurrency limit, not to the number of streams served.
//! 4. **An identifier is consumed exactly once.** A peer `OPEN` refused because
//!    the concurrency budget is full still consumes its identifier (the caller
//!    answers with `RST`), and that identifier can never be offered again.
//!    Refusals that happen *before* this module (unknown class, unauthorized
//!    class, stale epoch) must be reported through
//!    [`StreamLedger::reject_peer_open`] so they spend the identifier the same
//!    way; otherwise the next legitimate identifier looks like a gap. A refused
//!    or failed operation never rewinds a watermark, so an error creates no
//!    repeatable identity.
//! 5. **Terminal identifiers behave differently from never-opened ones.** `FIN`
//!    and `RST` on an identifier that was opened and is now terminal are ignored
//!    (session contract, section 6.3); `DATA` on it is explicitly
//!    non-deliverable and is reported as [`DataOutcome::Drop`]. The ledger never
//!    refunds credit on its own: dropping is a decision, releasing bytes is the
//!    caller's separate accounting step. `DATA`, `FIN`, or `RST` on an identifier
//!    that was never opened is a protocol error.
//! 6. **Local identifiers are never reused**, including after exhaustion. The
//!    local counter is exhausted once `2^31 - 1` has been consumed; a later
//!    [`StreamLedger::open_local`] fails with [`StreamError::StreamIdExhausted`]
//!    instead of wrapping.
//! 7. **GOAWAY ends opening in one direction.** An inbound `GOAWAY(last)` names
//!    the last identifier the peer processed; local streams above it are removed
//!    and reported as unprocessed. Neither advertised watermark may advance:
//!    after this side sends one, the accepted inbound watermark is frozen and
//!    well-formed in-flight `OPEN` frames still consume their identifiers (they
//!    are refused, never accepted); a repeated inbound `GOAWAY` may lower its
//!    `last` or repeat it, never raise it. This is a signal only: retry policy,
//!    request idempotency, and connection shutdown stay with the caller.
//!
//! # Wiring preconditions (outside this module)
//!
//! [`DataOutcome::Drop`] is a deliverability verdict, not an instruction to
//! forget the bytes or to refund credit. This ledger keeps no terminal state, so
//! it cannot tell a stream that finished normally from one that was reset, and
//! it must not be used to justify unbounded silent dropping:
//!
//! * A production session keeps a **bounded** pending-reset context (identifier,
//!   lane, and bytes for recently reset streams), releases that credit
//!   explicitly, and disconnects on `DATA` that matches neither a live stream nor
//!   that bounded context. Dropping such frames without a bound hides a peer
//!   state-machine failure and leaks credit.
//! * Class, authorization, epoch, and capability admission happen in the
//!   validated session layer. Each refusal must still call
//!   [`StreamLedger::reject_peer_open`] before answering with `RST`.
//!
//! # Deliberately not modelled
//!
//! Windows, `WINDOW` increments, `STREAM_OPEN` payloads, frame-size and
//! payload-length validation (including empty `DATA`), deadlines and timers,
//! queue occupancy, the GOAWAY code and retry payloads, the cause of a terminal
//! stream (normal finish versus reset; identity does not need it), and any
//! notion of a retryable business request. Byte credit lives in
//! [`crate::next_credit`].

#![forbid(unsafe_code)]

use std::{collections::BTreeMap, fmt};

use crate::next_credit::Lane;

/// Largest stream identifier the frame header can carry (`2^31 - 1`).
pub const MAX_STREAM_ID: u32 = 0x7FFF_FFFF;

/// Hard ceiling on simultaneously tracked streams.
///
/// The session contract caps concurrent streams at 64 for every named class and
/// lower for anonymous and enrolling ones; those smaller budgets are admission
/// decisions made elsewhere. This is the only upper bound the ledger enforces.
pub const MAX_CONCURRENT_STREAMS: u8 = 64;

/// Identifier parity, fixed by the session role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Parity {
    /// Identifiers `1, 3, 5, ...`.
    Odd,
    /// Identifiers `2, 4, 6, ...`.
    Even,
}

impl Parity {
    /// Whether `id` belongs to this parity.
    #[must_use]
    pub const fn accepts(self, id: StreamId) -> bool {
        match self {
            Self::Odd => !id.raw().is_multiple_of(2),
            Self::Even => id.raw().is_multiple_of(2),
        }
    }
}

/// A non-zero, in-range stream identifier.
///
/// The only fallible constructor is [`Self::from_wire`], so a value of this type
/// can never be `0` and never above [`MAX_STREAM_ID`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StreamId(u32);

impl StreamId {
    /// Validate an identifier taken from a frame header.
    ///
    /// Zero is reserved for connection-level frames; values above
    /// [`MAX_STREAM_ID`] cannot be represented on the wire.
    pub fn from_wire(raw: u32) -> Result<Self, StreamError> {
        if raw == 0 {
            return Err(StreamError::ZeroStreamId);
        }
        if raw > MAX_STREAM_ID {
            return Err(StreamError::StreamIdOutOfRange);
        }
        Ok(Self(raw))
    }

    /// The identifier as it appears on the wire.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Parity of this identifier.
    #[must_use]
    pub const fn parity(self) -> Parity {
        if self.0.is_multiple_of(2) {
            Parity::Even
        } else {
            Parity::Odd
        }
    }

    /// Whether this identifier belongs to `role`'s own parity.
    #[must_use]
    pub const fn belongs_to(self, role: Role) -> bool {
        role.local_parity().accepts(self)
    }

    /// The next identifier of the same parity, if the wire range allows it.
    #[must_use]
    pub const fn next_in_parity(self) -> Option<Self> {
        match self.0.checked_add(2) {
            Some(raw) => {
                if raw <= MAX_STREAM_ID {
                    Some(Self(raw))
                } else {
                    None
                }
            }
            None => None,
        }
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Which side of the session opened this connection.
///
/// This is a session fact, not a transport fact: the Edge that dialed an
/// authenticated connection is the initiator, and a Core that accepts the
/// reverse connection is still the responder (session contract, section 3.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Owns odd identifiers; the peer owns even ones.
    Initiator,
    /// Owns even identifiers; the peer owns odd ones.
    Responder,
}

impl Role {
    /// Parity of identifiers this role may open.
    #[must_use]
    pub const fn local_parity(self) -> Parity {
        match self {
            Self::Initiator => Parity::Odd,
            Self::Responder => Parity::Even,
        }
    }

    /// Parity of identifiers the peer may open.
    #[must_use]
    pub const fn peer_parity(self) -> Parity {
        match self {
            Self::Initiator => Parity::Even,
            Self::Responder => Parity::Odd,
        }
    }

    /// First identifier this role may open.
    const fn first_local(self) -> u32 {
        match self {
            Self::Initiator => 1,
            Self::Responder => 2,
        }
    }

    /// First identifier the peer may open.
    const fn first_peer(self) -> u32 {
        match self {
            Self::Initiator => 2,
            Self::Responder => 1,
        }
    }
}

/// A tracked stream in one of the three non-terminal states.
///
/// A stream leaves the table as soon as both directions have finished or either
/// side resets it, so [`StreamLedger::state`] never returns a terminal state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamState {
    /// Both directions may still send `DATA`.
    Open,
    /// This side sent `FIN`; the peer may still send.
    HalfClosedLocal,
    /// The peer sent `FIN`; this side may still send.
    HalfClosedRemote,
}

/// Why a `DATA` frame is not deliverable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DropReason {
    /// The identifier was opened and is now terminal.
    ///
    /// This ledger does not retain why: a normal finish and a reset are
    /// indistinguishable once the state object is gone. The verdict only says
    /// "not deliverable"; it is not evidence that the bytes can be forgotten or
    /// that credit is released.
    Terminal,
}

/// Result of offering an inbound `DATA` frame to the ledger.
///
/// [`Self::Drop`] is an explicit decision. It carries the byte count so the
/// caller can reconcile its own accounting, but the ledger itself never moves
/// credit: "frame received" is not "bytes refunded". A session that drops these
/// bytes must do so through a bounded pending-reset context and must disconnect
/// when the frame matches neither a live stream nor that context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DataOutcome {
    /// Deliverable; `class` is the lane the stream was opened on.
    Deliver {
        /// Lane recorded at `STREAM_OPEN`.
        class: Lane,
        /// Payload byte count, unchanged.
        bytes: u32,
    },
    /// Not deliverable; the caller drops the bytes and settles credit explicitly.
    Drop {
        /// Payload byte count, unchanged.
        bytes: u32,
        /// Why the frame cannot be delivered.
        reason: DropReason,
    },
}

impl DataOutcome {
    /// Whether the payload may be handed to a handler.
    #[must_use]
    pub const fn is_deliverable(self) -> bool {
        matches!(self, Self::Deliver { .. })
    }
}

/// Why a well-formed inbound `STREAM_OPEN` did not become a stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Refusal {
    /// The concurrency budget is full. The caller answers with `STREAM_RST`.
    ConcurrencyLimit,
    /// A `GOAWAY` is already in effect. The identifier is still consumed so that
    /// later in-flight identifiers are not mistaken for gaps; the caller drops
    /// the stream without creating state.
    Draining,
}

/// Result of an inbound `STREAM_OPEN`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PeerOpen {
    /// A live state object now exists for this identifier.
    Accepted {
        /// Identifier the peer opened.
        id: StreamId,
        /// Lane the peer requested; admission is the caller's business.
        class: Lane,
    },
    /// The stream is refused, but its identifier is spent. The caller must not
    /// remember the class; it answers with `STREAM_RST` for a budget refusal and
    /// simply drops a draining refusal.
    Refused {
        /// Identifier that was consumed by this refusal.
        id: StreamId,
        /// Why no state object was created.
        refusal: Refusal,
    },
}

/// Result of an inbound `STREAM_FIN`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FinOutcome {
    /// Peer finished its direction; this side may still send.
    HalfClosedRemote,
    /// Both directions finished; the state object is gone.
    Closed,
    /// The identifier is terminal. Section 6.3 requires silence here.
    Ignored,
}

/// Result of an inbound `STREAM_RST`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResetOutcome {
    /// The stream was aborted and its state object removed. The caller releases
    /// the queued bytes for `class`.
    Applied {
        /// Lane recorded at `STREAM_OPEN`.
        class: Lane,
    },
    /// The identifier is terminal. A repeated reset is idempotent, not an error.
    Ignored,
}

/// Result of a local `FIN`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LocalClose {
    /// This side finished; the peer may still send.
    HalfClosed,
    /// Both directions finished; the state object is gone.
    Closed,
}

/// Effect of an inbound `GOAWAY`.
///
/// Local streams above `last_stream_id` were never processed by the peer. The
/// ledger removes them and reports them once; it does not retry anything. A
/// later business-level retry is the caller's decision and needs its own
/// idempotency story, which this phase does not assume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoawayEffect {
    unprocessed: Vec<StreamId>,
}

impl GoawayEffect {
    /// Identifiers of local streams the peer declared unprocessed, ascending.
    #[must_use]
    pub fn unprocessed(&self) -> &[StreamId] {
        &self.unprocessed
    }

    /// Whether no local stream was above the peer's watermark.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.unprocessed.is_empty()
    }
}

/// Framing consequence of a [`StreamError`].
///
/// The ledger never chooses a numeric wire code (session contract, section 6.4);
/// it only says at which level the caller must answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorScope {
    /// The peer's state machine is inconsistent: answer at connection level
    /// (for example `GOAWAY(PROTOCOL_ERROR)`).
    Connection,
    /// A local budget or local state refused the operation; the peer sent
    /// nothing wrong. Stream-level refusals of peer frames are [`Refusal`]
    /// outcomes, not errors.
    Local,
}

/// Why a stream operation was refused.
///
/// Variants are fieldless: an error never echoes an identifier, a class, or any
/// other caller input. Every variant names a state the caller can act on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StreamError {
    /// A stream-level frame carried `stream_id = 0`.
    ZeroStreamId,
    /// The identifier does not fit the 31-bit wire field.
    StreamIdOutOfRange,
    /// The concurrency limit was zero or above [`MAX_CONCURRENT_STREAMS`].
    InvalidConcurrencyLimit,
    /// The peer opened an identifier with this side's parity.
    ForeignStreamId,
    /// The peer skipped ahead instead of using the next identifier in sequence.
    UnexpectedStreamId,
    /// The peer offered an identifier that was already consumed.
    ReusedStreamId,
    /// The frame names an identifier that was never opened.
    UnknownStream,
    /// `DATA` arrived after the peer had already finished its direction.
    DataAfterFin,
    /// The peer finished the same direction twice.
    DuplicateFin,
    /// `GOAWAY` named a last identifier this side never opened, or the wrong
    /// parity.
    InvalidGoaway,
    /// This side already sent `GOAWAY`, so no new stream may start.
    LocalDraining,
    /// The peer sent `GOAWAY`, so no new stream may start.
    PeerDraining,
    /// A local open would exceed the concurrency budget. No identifier is spent.
    LocalLimitReached,
    /// The local identifier space is exhausted. Identifiers are never recycled.
    StreamIdExhausted,
}

impl StreamError {
    /// Framing consequence for the caller.
    #[must_use]
    pub const fn scope(self) -> ErrorScope {
        match self {
            Self::ZeroStreamId
            | Self::StreamIdOutOfRange
            | Self::ForeignStreamId
            | Self::UnexpectedStreamId
            | Self::ReusedStreamId
            | Self::UnknownStream
            | Self::DataAfterFin
            | Self::DuplicateFin
            | Self::InvalidGoaway => ErrorScope::Connection,
            Self::InvalidConcurrencyLimit
            | Self::LocalDraining
            | Self::PeerDraining
            | Self::LocalLimitReached
            | Self::StreamIdExhausted => ErrorScope::Local,
        }
    }

    /// Whether the connection must be torn down.
    #[must_use]
    pub const fn is_connection_error(self) -> bool {
        matches!(self.scope(), ErrorScope::Connection)
    }

    /// Static diagnostic text. Contains no input bytes and no numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::ZeroStreamId => "stream identifier is zero",
            Self::StreamIdOutOfRange => "stream identifier exceeds the wire range",
            Self::InvalidConcurrencyLimit => "concurrent stream limit is out of range",
            Self::ForeignStreamId => "peer opened a stream with the local parity",
            Self::UnexpectedStreamId => "peer stream identifier is not the next in sequence",
            Self::ReusedStreamId => "peer stream identifier was already consumed",
            Self::UnknownStream => "frame arrived on a stream that was never opened",
            Self::DataAfterFin => "data arrived after the peer finished the stream",
            Self::DuplicateFin => "peer finished the stream twice",
            Self::InvalidGoaway => "goaway names a stream this side never opened",
            Self::LocalDraining => "local goaway is in progress",
            Self::PeerDraining => "peer goaway is in progress",
            Self::LocalLimitReached => "concurrent stream limit reached for a local open",
            Self::StreamIdExhausted => "local stream identifier space is exhausted",
        }
    }
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for StreamError {}

/// Where a tracked stream came from. Only used to decide which streams an
/// inbound `GOAWAY` may declare unprocessed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Origin {
    Local,
    Peer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stream {
    class: Lane,
    origin: Origin,
    state: StreamState,
}

/// Bounded, non-reusing stream identity and lifecycle ledger for one connection.
///
/// Both directions share one concurrency budget, one table, and one set of
/// watermarks. The two roles are not symmetric in parity but are otherwise
/// identical, so a session builds one of these per connection and mirrors it on
/// the other side.
#[derive(Debug)]
pub struct StreamLedger {
    role: Role,
    max_concurrent: u8,
    streams: BTreeMap<StreamId, Stream>,
    next_local: u64,
    local_high: u32,
    peer_consumed: u32,
    peer_accepted: u32,
    peer_goaway_last: Option<u32>,
    local_draining: bool,
    peer_draining: bool,
}

impl StreamLedger {
    /// Build a ledger for one connection.
    ///
    /// `max_concurrent` is the caller's budget, at most
    /// [`MAX_CONCURRENT_STREAMS`]. It bounds the number of live state objects;
    /// it does not by itself authorize any class.
    pub fn new(role: Role, max_concurrent: u8) -> Result<Self, StreamError> {
        if max_concurrent == 0 || max_concurrent > MAX_CONCURRENT_STREAMS {
            return Err(StreamError::InvalidConcurrencyLimit);
        }
        Ok(Self {
            role,
            max_concurrent,
            streams: BTreeMap::new(),
            next_local: u64::from(role.first_local()),
            local_high: 0,
            peer_consumed: 0,
            peer_accepted: 0,
            peer_goaway_last: None,
            local_draining: false,
            peer_draining: false,
        })
    }

    /// Session role, which fixes which parity this side may open.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Configured concurrency budget.
    #[must_use]
    pub const fn max_concurrent(&self) -> u8 {
        self.max_concurrent
    }

    /// Number of live state objects.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }

    /// Whether no stream is live.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Whether this side has sent `GOAWAY`.
    #[must_use]
    pub const fn is_local_draining(&self) -> bool {
        self.local_draining
    }

    /// Whether the peer has sent `GOAWAY`.
    #[must_use]
    pub const fn is_peer_draining(&self) -> bool {
        self.peer_draining
    }

    /// Highest inbound stream identifier this side actually accepted.
    ///
    /// This is the value to put in an outbound `GOAWAY.last_stream_id`: streams
    /// above it were never accepted. It can lag the consumed watermark when the
    /// most recent `STREAM_OPEN` was refused for concurrency, which is what
    /// keeps that stream above the advertised watermark.
    #[must_use]
    pub const fn last_accepted_peer_id(&self) -> u32 {
        self.peer_accepted
    }

    /// Identifier a local [`Self::open_local`] would allocate, if any.
    #[must_use]
    pub fn next_local_id(&self) -> Option<StreamId> {
        let raw = u32::try_from(self.next_local).ok()?;
        (raw <= MAX_STREAM_ID).then_some(StreamId(raw))
    }

    /// Identifier the peer must use for its next `STREAM_OPEN`, if any.
    #[must_use]
    pub fn next_peer_id(&self) -> Option<StreamId> {
        if self.peer_consumed == 0 {
            return Some(StreamId(self.role.first_peer()));
        }
        StreamId(self.peer_consumed).next_in_parity()
    }

    /// Whether a live state object exists for this identifier.
    #[must_use]
    pub fn contains(&self, id: StreamId) -> bool {
        self.streams.contains_key(&id)
    }

    /// Current state of a live stream.
    ///
    /// `None` means the identifier is terminal or was never opened; the ledger
    /// does not distinguish those two, by design.
    #[must_use]
    pub fn state(&self, id: StreamId) -> Option<StreamState> {
        self.streams.get(&id).map(|stream| stream.state)
    }

    /// Lane recorded when a live stream was opened.
    #[must_use]
    pub fn class(&self, id: StreamId) -> Option<Lane> {
        self.streams.get(&id).map(|stream| stream.class)
    }

    /// Live identifiers in ascending order.
    pub fn active_ids(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.streams.keys().copied()
    }

    /// Open a local stream.
    ///
    /// The next identifier of this role's parity is consumed only on success.
    /// A refusal for the concurrency budget or an exhausted identifier space
    /// leaves the counter untouched, so a later retry after draining a stream
    /// still gets a fresh identifier.
    pub fn open_local(&mut self, class: Lane) -> Result<StreamId, StreamError> {
        if self.local_draining {
            return Err(StreamError::LocalDraining);
        }
        if self.peer_draining {
            return Err(StreamError::PeerDraining);
        }
        if self.streams.len() >= usize::from(self.max_concurrent) {
            return Err(StreamError::LocalLimitReached);
        }
        let id = self.next_local_id().ok_or(StreamError::StreamIdExhausted)?;
        self.next_local = u64::from(id.raw()) + 2;
        self.local_high = id.raw();
        self.streams.insert(
            id,
            Stream {
                class,
                origin: Origin::Local,
                state: StreamState::Open,
            },
        );
        Ok(id)
    }

    /// Offer an inbound `STREAM_OPEN`.
    ///
    /// The frame is validated before anything is consumed. A stream refused for
    /// the concurrency budget still consumes its identifier and produces
    /// [`PeerOpen::Refused`]; the caller must answer with `STREAM_RST`. While a
    /// `GOAWAY` is in effect, a well-formed in-flight `OPEN` is also refused
    /// after consuming its identifier, so the next in-flight identifier is not
    /// mistaken for a gap, and the accepted watermark is not advanced. Class and
    /// epoch admission happen before this call and are not repeated here.
    pub fn on_peer_open(&mut self, id: StreamId, class: Lane) -> Result<PeerOpen, StreamError> {
        let openable = self.consume_peer_open(id)?;
        if !openable {
            return Ok(PeerOpen::Refused {
                id,
                refusal: Refusal::Draining,
            });
        }
        if self.streams.len() >= usize::from(self.max_concurrent) {
            return Ok(PeerOpen::Refused {
                id,
                refusal: Refusal::ConcurrencyLimit,
            });
        }
        self.peer_accepted = id.raw();
        self.streams.insert(
            id,
            Stream {
                class,
                origin: Origin::Peer,
                state: StreamState::Open,
            },
        );
        Ok(PeerOpen::Accepted { id, class })
    }

    /// Spend an inbound `STREAM_OPEN` that admission has already refused.
    ///
    /// Unknown class, unauthorized class, stale epoch, and every other check the
    /// validated session layer performs before this module must report their
    /// refusal here instead of dropping the frame. The identifier is validated
    /// and consumed exactly like [`Self::on_peer_open`], but no state object is
    /// created and the accepted watermark does not move. Without this call the
    /// peer's next legitimate identifier would look like a gap.
    pub fn reject_peer_open(&mut self, id: StreamId) -> Result<(), StreamError> {
        self.consume_peer_open(id)?;
        Ok(())
    }

    /// Offer an inbound `STREAM_DATA`.
    ///
    /// Delivery is decided by the peer's half only: a stream this side has
    /// finished (`HalfClosedLocal`) still accepts data, while a peer that sends
    /// after its own `FIN` is a protocol error. Terminal identifiers yield
    /// [`DataOutcome::Drop`] without touching any counter. That verdict is not a
    /// credit decision and not proof of a reset: the session must consult its own
    /// bounded reset context before releasing bytes and must disconnect on frames
    /// that fit neither case.
    pub fn on_peer_data(&mut self, id: StreamId, bytes: u32) -> Result<DataOutcome, StreamError> {
        if let Some(stream) = self.streams.get(&id) {
            return match stream.state {
                StreamState::Open | StreamState::HalfClosedLocal => Ok(DataOutcome::Deliver {
                    class: stream.class,
                    bytes,
                }),
                StreamState::HalfClosedRemote => Err(StreamError::DataAfterFin),
            };
        }
        if self.is_terminal(id) {
            return Ok(DataOutcome::Drop {
                bytes,
                reason: DropReason::Terminal,
            });
        }
        Err(StreamError::UnknownStream)
    }

    /// Offer an inbound `STREAM_FIN`.
    ///
    /// A crossed `FIN` is legal in either order. A second `FIN` from the peer on
    /// a still-tracked stream means the peer's direction was already closed, so
    /// it is a protocol error; on a terminal identifier it is ignored.
    pub fn on_peer_fin(&mut self, id: StreamId) -> Result<FinOutcome, StreamError> {
        let Some(state) = self.state(id) else {
            return if self.is_terminal(id) {
                Ok(FinOutcome::Ignored)
            } else {
                Err(StreamError::UnknownStream)
            };
        };
        match state {
            StreamState::Open => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.state = StreamState::HalfClosedRemote;
                }
                Ok(FinOutcome::HalfClosedRemote)
            }
            StreamState::HalfClosedLocal => {
                self.streams.remove(&id);
                Ok(FinOutcome::Closed)
            }
            StreamState::HalfClosedRemote => Err(StreamError::DuplicateFin),
        }
    }

    /// Offer an inbound `STREAM_RST`.
    ///
    /// Resetting is idempotent: the first reset on a live stream removes it and
    /// reports the lane so the caller can release queued bytes; a repeated reset
    /// is ignored. A reset is allowed on a half-closed stream, and a reset race
    /// with in-flight data simply leaves the identifier terminal, which turns
    /// later data into [`DataOutcome::Drop`] instead of an error.
    pub fn on_peer_reset(&mut self, id: StreamId) -> Result<ResetOutcome, StreamError> {
        match self.streams.remove(&id) {
            Some(stream) => Ok(ResetOutcome::Applied {
                class: stream.class,
            }),
            None if self.is_terminal(id) => Ok(ResetOutcome::Ignored),
            None => Err(StreamError::UnknownStream),
        }
    }

    /// Finish the local direction of a live stream.
    ///
    /// Returns `None` when there is nothing to finish: the identifier is
    /// terminal, or this side already finished. Local close paths are idempotent
    /// so shutdown can walk [`Self::active_ids`] without checking state first.
    pub fn fin_local(&mut self, id: StreamId) -> Option<LocalClose> {
        match self.state(id)? {
            StreamState::Open => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.state = StreamState::HalfClosedLocal;
                }
                Some(LocalClose::HalfClosed)
            }
            StreamState::HalfClosedRemote => {
                self.streams.remove(&id);
                Some(LocalClose::Closed)
            }
            StreamState::HalfClosedLocal => None,
        }
    }

    /// Abort a live stream in both directions.
    ///
    /// Returns the lane when a state object was removed. Repeated calls, and
    /// calls for terminal identifiers, return `None`: an abort never creates or
    /// resurrects an identity.
    pub fn reset_local(&mut self, id: StreamId) -> Option<Lane> {
        self.streams.remove(&id).map(|stream| stream.class)
    }

    /// Stop opening local streams and produce the outbound `GOAWAY` watermark.
    ///
    /// The return value is [`Self::last_accepted_peer_id`], suitable for
    /// `GOAWAY.last_stream_id`. The accepted watermark is frozen from here on:
    /// in-flight opens are consumed but never accepted, so repeated calls return
    /// the same value. Already open streams keep working until they finish or the
    /// caller cancels them.
    pub fn begin_local_goaway(&mut self) -> u32 {
        self.local_draining = true;
        self.peer_accepted
    }

    /// Apply an inbound `GOAWAY.last_stream_id`.
    ///
    /// `last` must be zero or an identifier this side actually opened, with this
    /// side's parity. Local streams above it were never processed; they are
    /// removed and reported once. The peer is marked draining, so neither side
    /// may start a new stream afterwards. A repeated `GOAWAY` may repeat or lower
    /// its watermark, never raise it; anything else is [`StreamError::InvalidGoaway`]
    /// and changes nothing. This is the only effect: no stream is retried and no
    /// wire code is chosen here.
    pub fn on_peer_goaway(&mut self, last: u32) -> Result<GoawayEffect, StreamError> {
        if last != 0 {
            let id = StreamId::from_wire(last).map_err(|_| StreamError::InvalidGoaway)?;
            if !id.belongs_to(self.role) || last > self.local_high {
                return Err(StreamError::InvalidGoaway);
            }
        }
        if self
            .peer_goaway_last
            .is_some_and(|previous| last > previous)
        {
            return Err(StreamError::InvalidGoaway);
        }
        self.peer_goaway_last = Some(last);
        self.peer_draining = true;
        let mut unprocessed = Vec::new();
        self.streams.retain(|id, stream| {
            let above = stream.origin == Origin::Local && id.raw() > last;
            if above {
                unprocessed.push(*id);
            }
            !above
        });
        Ok(GoawayEffect { unprocessed })
    }

    /// Validate and spend one inbound stream identifier.
    ///
    /// Returns whether a stream may still be created. A `GOAWAY` in either
    /// direction does not skip this bookkeeping: the identifier is spent first,
    /// so later in-flight identifiers stay in sequence. Failed validation leaves
    /// every watermark untouched.
    fn consume_peer_open(&mut self, id: StreamId) -> Result<bool, StreamError> {
        if id.belongs_to(self.role) {
            return Err(StreamError::ForeignStreamId);
        }
        if id.raw() <= self.peer_consumed {
            return Err(StreamError::ReusedStreamId);
        }
        if self.next_peer_id() != Some(id) {
            return Err(StreamError::UnexpectedStreamId);
        }
        self.peer_consumed = id.raw();
        Ok(!(self.local_draining || self.peer_draining))
    }

    /// Whether this identifier was opened at some point.
    ///
    /// Relies on the sequential-identifier invariant: every same-parity
    /// identifier at or below the watermark corresponds to a consumed
    /// identifier, whether it is still live or already terminal.
    fn is_terminal(&self, id: StreamId) -> bool {
        if id.belongs_to(self.role) {
            id.raw() <= self.local_high
        } else {
            id.raw() <= self.peer_consumed
        }
    }
}

#[cfg(test)]
mod tests;
