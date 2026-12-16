//! Boreas Next **B5c**: directional lane-credit boundary for one open session.
//!
//! This module is the narrow seam between the pure ledgers in
//! [`crate::v4_credit`] and the mux pieces that already exist:
//! [`DataNotice`], typed [`ConnCredit`], and the bounded
//! [`crate::v4_mux_queue::MuxQueue`]. It owns no socket, writer, timer,
//! thread, session, or handshake. It only answers:
//!
//! * may these inbound bytes be debited on this exact lane, and what cumulative
//!   release watermark should be sent after they are consumed or discarded;
//! * may these outbound bytes be queued on this lane, and what cumulative `sent`
//!   watermark did a completed frame write commit;
//! * is this peer `CONN_CREDIT` a real advance, a stale/duplicate no-op, or a
//!   protocol violation?
//!
//! # Direction and units
//!
//! The two directions have separate, immutable lane ceilings supplied by the
//! caller. Outbound uses [`SenderCredit`]; inbound uses [`ReceiverCredit`].
//! Lane credit counts `STREAM_DATA` **payload** bytes (`DataNotice::bytes`),
//! never the 16-byte frame header. The queue, separately, counts the exact
//! encoded frame size, so [`IoCredit::enqueue_data`] derives that size as
//! [`HEADER_LEN`] plus the payload bytes. A lane is exactly one stream class;
//! there is no cross-lane borrowing in either ledger.
//!
//! # Inbound: grant first, then debit
//!
//! [`IoCredit::accept_inbound`] requires the exact lane the session dispatcher
//! granted plus the classified [`DataNotice`]. It refuses and poisons when the
//! notice carries a different lane, a zero payload, or a declaration that
//! disagrees with the actual payload. Only after those checks does it call
//! [`ReceiverCredit::account`]. Untrusted or refused data is never credited.
//!
//! Acceptance returns an [`InboundLease`]. The caller must release the accepted
//! bytes **exactly once** through [`IoCredit::consume_inbound`] or
//! [`IoCredit::discard_inbound`]; each call returns the cumulative
//! [`ReceiverCredit::released`] watermark suitable for an outbound
//! `CONN_CREDIT`. Partial releases are supported. A lease is not `Clone`, binds
//! to the one [`IoCredit`] that created it, and cannot release more than it
//! holds. Dropping a lease without releasing it leaks occupancy conservatively
//! (the lane stays backpressured); it never silently grants credit.
//!
//! # Outbound: reserve on enqueue, charge on completed write
//!
//! [`IoCredit::enqueue_data`] checks the lane's effective sender credit
//! (`available` minus reservations) before touching the queue, reserves those
//! payload bytes, and then attempts the all-or-nothing queue enqueue. It does
//! **not** advance the sender `sent` watermark yet: the peer must not be able to
//! acknowledge bytes that are merely queued.
//!
//! * a queue refusal charges nothing and returns the original item;
//! * an accepted item returns an [`OutboundReservation`], not a `sent`
//!   watermark;
//! * [`IoCredit::mark_sent`] consumes that reservation after the whole frame has
//!   been written and only then advances `sent`;
//! * [`IoCredit::abort_outbound`] with [`OutboundWriteState::NotStarted`]
//!   releases a reservation that never reached the wire;
//! * [`IoCredit::abort_outbound`] with [`OutboundWriteState::Started`] charges
//!   the full payload conservatively, poisons the ledger, and reports
//!   [`IoCreditError::AbortedAfterWrite`]. A partially written frame is a
//!   terminal connection event, and this path never under-accounts wire bytes.
//!
//! A dropped [`OutboundReservation`] leaks its lane capacity conservatively
//! rather than guessing that nothing was written. `CONN_CREDIT` is applied only
//! against `sent`, so a peer watermark cannot include reserved-but-unwritten
//! bytes. The caller pairs the reservation with its queued item and calls
//! [`IoCredit::mark_sent`] immediately when the whole frame write completes,
//! before processing later `CONN_CREDIT` for that lane; one `&mut` owner
//! serializes those operations.
//!
//! # `CONN_CREDIT`
//!
//! [`IoCredit::apply_conn_credit`] applies the typed peer watermark only to the
//! outbound [`SenderCredit`]. An advance returns
//! [`ConnCreditOutcome::Applied`]; a repeat or older watermark returns
//! [`ConnCreditOutcome::Stale`] with no balance change. A watermark beyond the
//! bytes actually sent, or one for a disabled lane, poisons the ledger. It
//! never touches the inbound ledger and never releases receive credit.
//!
//! # Fail-closed ownership
//!
//! Structural lane/length mismatches, credit overruns, and post-enqueue
//! accounting failures permanently poison the ledger; every later operation
//! returns [`IoCreditError::Poisoned`] or an equivalent outbound refusal. Local
//! lease misuse (foreign ledger, exhausted lease, over-release, zero release)
//! returns a local error without changing credit or poisoning the ledger.
//! Rate limits, timers, retries, queue selection/commit, wire encoding, RST and
//! GOAWAY policy, transport I/O, and old v3 compatibility are outside this
//! module.

#![forbid(unsafe_code)]

use std::{
    error::Error,
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use boreas_proto::v4::{
    frame::{HEADER_LEN, MAX_FRAME_PAYLOAD},
    lane_credit::ConnCredit,
};

use crate::{
    v4_credit::{CreditError, LANE_COUNT, Lane, LaneLimits, ReceiverCredit, SenderCredit},
    v4_mux_driver::DataNotice,
    v4_mux_queue::{Class, EnqueueError, MuxQueue, QueueError},
};

/// Monotonic identity used to bind inbound leases to one ledger instance.
static NEXT_LEDGER_ID: AtomicU64 = AtomicU64::new(1);

fn next_ledger_id() -> u64 {
    NEXT_LEDGER_ID.fetch_add(1, Ordering::Relaxed)
}

const fn lane_index(lane: Lane) -> usize {
    (lane.code() as usize) - 1
}

/// One directional credit pair for one established connection.
///
/// The outbound ledger charges bytes this side is about to enqueue and the
/// inbound ledger bounds bytes this side accepted from the peer. They are never
/// borrowed from each other.
#[derive(Debug)]
pub struct IoCredit {
    outbound: SenderCredit,
    inbound: ReceiverCredit,
    reserved: [u64; LANE_COUNT],
    ledger_id: u64,
    poisoned: bool,
}

impl IoCredit {
    /// Build both directional ledgers from caller-configured lane ceilings.
    ///
    /// Each direction commits its full ceiling sum; no dynamic grant, window
    /// growth, or pre-increment exists. A direction with no positive lane is
    /// refused by the underlying ledger.
    pub fn new(outbound: LaneLimits, inbound: LaneLimits) -> Result<Self, CreditError> {
        let outbound_budget = outbound.total();
        let inbound_budget = inbound.total();
        let outbound = SenderCredit::new(outbound, outbound_budget)?;
        let inbound = ReceiverCredit::new(inbound, inbound_budget)?;
        Ok(Self {
            outbound,
            inbound,
            reserved: [0; LANE_COUNT],
            ledger_id: next_ledger_id(),
            poisoned: false,
        })
    }

    /// Whether a connection-level accounting failure permanently disabled this
    /// ledger.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Cumulative payload bytes advanced by completed outbound frame writes.
    #[must_use]
    pub const fn outbound_sent(&self, lane: Lane) -> u64 {
        self.outbound.sent(lane)
    }

    /// Cumulative payload bytes explicitly released on the inbound lane.
    #[must_use]
    pub const fn inbound_released(&self, lane: Lane) -> u64 {
        self.inbound.released(lane)
    }

    /// Whether all accepted bytes have been explicitly consumed or discarded.
    /// A ledger alone cannot transfer the owners of outstanding leases.
    pub(crate) fn has_outstanding_inbound(&self) -> bool {
        Lane::ALL.into_iter().any(|lane| self.inbound.received(lane) != self.inbound.released(lane))
    }

    /// Payload bytes reserved by enqueued-but-not-yet-written frames.
    #[must_use]
    pub const fn outbound_reserved(&self, lane: Lane) -> u64 {
        self.reserved[lane_index(lane)]
    }

    /// Whether any payload byte is still held against the lane by an
    /// enqueued-but-not-yet-written frame.
    #[must_use]
    #[allow(dead_code)]
    pub const fn has_outbound_reserved(&self, lane: Lane) -> bool {
        self.reserved[lane_index(lane)] != 0
    }

    /// Effective outbound sender credit still available on the lane, excluding
    /// reservations.
    pub fn outbound_available(&self, lane: Lane) -> Result<u32, CreditError> {
        let available = self.outbound.available(lane)?;
        let held = self.reserved[lane_index(lane)];
        // Fail-closed cross-check kept as-is: `available` already fit a `u32`, so
        // bounding `held` against `u64::from(available)` makes the downward cast
        // exact. The old `try_from(available - held)` converted twice.
        if held > u64::from(available) {
            return Err(CreditError::Overflow);
        }
        Ok(available - held as u32)
    }

    /// Inbound receive credit still advertised as available on the lane.
    pub fn inbound_remaining(&self, lane: Lane) -> Result<u32, CreditError> {
        self.inbound.remaining(lane)
    }

    /// Apply one typed peer `CONN_CREDIT` release watermark to this direction's
    /// outbound sender ledger.
    ///
    /// The peer is reporting bytes this side sent and it has now released. The
    /// inbound ledger is untouched. A stale or repeated watermark is an
    /// idempotent no-op; a watermark beyond `sent` is a terminal ledger failure.
    pub fn apply_conn_credit(
        &mut self,
        credit: ConnCredit,
    ) -> Result<ConnCreditOutcome, IoCreditError> {
        if self.poisoned {
            return Err(IoCreditError::Poisoned);
        }
        let Some(lane) = Lane::from_code(credit.lane().code()) else {
            self.poisoned = true;
            return Err(IoCreditError::UnknownLane);
        };
        let seen = self.outbound.released_seen(lane);
        let total = credit.released_total();
        // Classify stale exactly as `acknowledge` defines it; the comparison is
        // recomputed identically from `total`/`seen`, never cached across calls.
        let stale = total <= seen;
        match self.outbound.acknowledge(lane, total) {
            Ok(watermark) => {
                if stale {
                    Ok(ConnCreditOutcome::Stale { lane, watermark })
                } else {
                    Ok(ConnCreditOutcome::Applied { lane, watermark })
                }
            }
            Err(error) => {
                self.poisoned = true;
                Err(IoCreditError::Credit(error))
            }
        }
    }

    /// Debit one classified inbound `STREAM_DATA` on the exact lane the session
    /// dispatcher granted.
    ///
    /// The notice must belong to `granted_lane` and its declared byte count must
    /// equal the actual payload length. The account happens only after those
    /// checks; a mismatch or a credit overrun poisons the ledger. The returned
    /// lease is the caller's only handle for the later explicit release.
    pub fn accept_inbound(
        &mut self,
        granted_lane: Lane,
        notice: &DataNotice,
    ) -> Result<InboundLease, IoCreditError> {
        if self.poisoned {
            return Err(IoCreditError::Poisoned);
        }
        if notice.class() != granted_lane {
            self.poisoned = true;
            return Err(IoCreditError::LaneMismatch);
        }
        let bytes = notice.bytes();
        if bytes == 0 {
            self.poisoned = true;
            return Err(IoCreditError::EmptyData);
        }
        // Compare in the wire integer's domain: usize does not implement
        // From<u32> on every target, and truncating the payload length could
        // hide a malformed notice. A length outside u32 is a mismatch too.
        if u32::try_from(notice.payload().len()).ok() != Some(bytes) {
            self.poisoned = true;
            return Err(IoCreditError::PayloadLengthMismatch);
        }
        match self.inbound.account(granted_lane, bytes) {
            Ok(_) => Ok(InboundLease {
                ledger_id: self.ledger_id,
                lane: granted_lane,
                accepted: bytes,
                remaining: bytes,
            }),
            Err(error) => {
                self.poisoned = true;
                Err(IoCreditError::Credit(error))
            }
        }
    }

    /// Consume part of an inbound lease and return the new cumulative released
    /// watermark for that lane.
    ///
    /// `amount` must be non-zero and no larger than the lease's remaining bytes.
    /// The receiver ledger is changed only after all local checks pass.
    pub fn consume_inbound(
        &mut self,
        lease: &mut InboundLease,
        amount: u32,
    ) -> Result<u64, IoCreditError> {
        if self.poisoned {
            return Err(IoCreditError::Poisoned);
        }
        if lease.ledger_id != self.ledger_id {
            return Err(IoCreditError::LeaseFromAnotherLedger);
        }
        if lease.remaining == 0 {
            return Err(IoCreditError::LeaseExhausted);
        }
        if amount == 0 {
            return Err(IoCreditError::ZeroRelease);
        }
        if amount > lease.remaining {
            return Err(IoCreditError::LeaseOverrun);
        }
        match self.inbound.release(lease.lane, amount) {
            Ok(watermark) => {
                lease.remaining -= amount;
                Ok(watermark)
            }
            Err(error) => {
                self.poisoned = true;
                Err(IoCreditError::Credit(error))
            }
        }
    }

    /// Explicitly discard everything left on an inbound lease and return the
    /// cumulative released watermark.
    ///
    /// A lease with nothing left is refused rather than silently treated as a
    /// second release.
    pub fn discard_inbound(&mut self, lease: &mut InboundLease) -> Result<u64, IoCreditError> {
        let amount = lease.remaining;
        self.consume_inbound(lease, amount)
    }

    /// Reserve sender credit for one `STREAM_DATA` payload and enqueue its
    /// owned item.
    ///
    /// The reservation is held against the lane but not counted as `sent` until
    /// [`Self::mark_sent`] consumes it after a completed frame write. A queue
    /// refusal releases the reservation and returns the original item. The queue
    /// sees the exact encoded frame size ([`HEADER_LEN`] plus `payload_bytes`),
    /// while lane credit reserves only the payload bytes. `payload_bytes` must
    /// be the exact `STREAM_DATA` payload length carried by `item`; the queue is
    /// generic and cannot inspect it.
    pub fn enqueue_data<T>(
        &mut self,
        queue: &mut MuxQueue<T>,
        lane: Lane,
        payload_bytes: u32,
        item: T,
    ) -> Result<OutboundReservation, OutboundError<T>> {
        if self.poisoned {
            return Err(OutboundError::Refused {
                reason: OutboundRefusal::Poisoned,
                item,
            });
        }
        if payload_bytes == 0 {
            return Err(OutboundError::Refused {
                reason: OutboundRefusal::EmptyPayload,
                item,
            });
        }
        if payload_bytes > MAX_FRAME_PAYLOAD {
            return Err(OutboundError::Refused {
                reason: OutboundRefusal::PayloadTooLarge,
                item,
            });
        }
        if let Err(error) = self.reserve_outbound(lane, payload_bytes) {
            return Err(OutboundError::Refused {
                reason: OutboundRefusal::Credit(error),
                item,
            });
        }
        let encoded_bytes = HEADER_LEN as u64 + u64::from(payload_bytes);
        if let Err(error) = queue.enqueue(Class::Lane(lane), encoded_bytes, item) {
            let _ = self.release_reserved(lane, payload_bytes);
            return Err(OutboundError::Queue(error));
        }
        Ok(OutboundReservation {
            ledger_id: self.ledger_id,
            lane,
            payload_bytes,
        })
    }

    /// Charge one reserved payload after the whole frame has been written.
    ///
    /// Consuming the reservation is the only way to advance the sender `sent`
    /// watermark, so peer `CONN_CREDIT` can only acknowledge bytes that actually
    /// completed a frame write. A reservation from another ledger is refused
    /// without mutation. An internal reservation underflow poisons the ledger.
    pub fn mark_sent(&mut self, reservation: OutboundReservation) -> Result<u64, IoCreditError> {
        if reservation.ledger_id != self.ledger_id {
            return Err(IoCreditError::ReservationFromAnotherLedger);
        }
        if !self.release_reserved(reservation.lane, reservation.payload_bytes) {
            return Err(IoCreditError::ReservationMismatch);
        }
        match self
            .outbound
            .charge(reservation.lane, reservation.payload_bytes)
        {
            Ok(sent) => Ok(sent),
            Err(error) => {
                self.poisoned = true;
                Err(IoCreditError::Credit(error))
            }
        }
    }

    /// Abort an outbound reservation.
    ///
    /// [`OutboundWriteState::NotStarted`] releases the reservation without
    /// changing `sent`; it is valid only when the queue item has not been handed
    /// to the transport. [`OutboundWriteState::Started`] conservatively charges
    /// the full payload (never under-accounting a partial write), poisons the
    /// ledger, and returns [`IoCreditError::AbortedAfterWrite`].
    pub fn abort_outbound(
        &mut self,
        reservation: OutboundReservation,
        state: OutboundWriteState,
    ) -> Result<u64, IoCreditError> {
        if reservation.ledger_id != self.ledger_id {
            return Err(IoCreditError::ReservationFromAnotherLedger);
        }
        match state {
            OutboundWriteState::NotStarted => {
                if !self.release_reserved(reservation.lane, reservation.payload_bytes) {
                    return Err(IoCreditError::ReservationMismatch);
                }
                Ok(self.outbound.sent(reservation.lane))
            }
            OutboundWriteState::Started => {
                let _ = self.mark_sent(reservation)?;
                self.poisoned = true;
                Err(IoCreditError::AbortedAfterWrite)
            }
        }
    }

    /// Hold `payload_bytes` against the lane without advancing `sent`.
    fn reserve_outbound(&mut self, lane: Lane, payload_bytes: u32) -> Result<(), CreditError> {
        let available = u64::from(self.outbound.available(lane)?);
        let index = lane_index(lane);
        let held = self.reserved[index];
        let next = held
            .checked_add(u64::from(payload_bytes))
            .ok_or(CreditError::Overflow)?;
        if next > available {
            return Err(CreditError::CapacityExceeded);
        }
        self.reserved[index] = next;
        Ok(())
    }

    /// Release a reservation. Returns false and poisons on internal underflow.
    fn release_reserved(&mut self, lane: Lane, payload_bytes: u32) -> bool {
        let index = lane_index(lane);
        match self.reserved[index].checked_sub(u64::from(payload_bytes)) {
            Some(next) => {
                self.reserved[index] = next;
                true
            }
            None => {
                self.poisoned = true;
                false
            }
        }
    }
}

/// One queued-but-not-yet-sent outbound frame reservation.
///
/// The reservation holds payload bytes against its lane but does not advance
/// [`SenderCredit::sent`]. It must be consumed exactly once by
/// [`IoCredit::mark_sent`] after a completed frame write, or released by
/// [`IoCredit::abort_outbound`] with the caller's explicit write state. It is
/// not `Clone` and is bound to one [`IoCredit`]. Dropping it without settlement
/// leaks capacity conservatively; it never credits the peer.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "settle the reservation with mark_sent or abort_outbound"]
pub struct OutboundReservation {
    ledger_id: u64,
    lane: Lane,
    payload_bytes: u32,
}

impl OutboundReservation {
    /// Lane this frame was reserved on.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Payload bytes held by this reservation.
    #[must_use]
    pub const fn payload_bytes(&self) -> u32 {
        self.payload_bytes
    }
}

/// Whether an aborted outbound frame reached the transport.
///
/// `NotStarted` is valid only before the queue hands the frame to the transport
/// writer. `Started` covers any partial or uncertain write; it charges the full
/// payload conservatively and makes the ledger terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboundWriteState {
    /// No byte of the frame has been handed to the transport.
    NotStarted,
    /// At least one byte may have reached the transport.
    Started,
}

/// One lease over accepted inbound bytes.
///
/// The lease is not `Clone` and is bound to the ledger that issued it. It must
/// be released exactly once, in whole or in parts, through
/// [`IoCredit::consume_inbound`] or [`IoCredit::discard_inbound`]. Dropping it
/// without release keeps the lane occupancy charged.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "release the accepted inbound bytes exactly once"]
pub struct InboundLease {
    ledger_id: u64,
    lane: Lane,
    accepted: u32,
    remaining: u32,
}

impl InboundLease {
    /// Exact lane the dispatcher granted when these bytes were accepted.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Total bytes accepted by the lease.
    #[must_use]
    pub const fn accepted(&self) -> u32 {
        self.accepted
    }

    /// Bytes not yet released.
    #[must_use]
    pub const fn remaining(&self) -> u32 {
        self.remaining
    }

    /// Whether every accepted byte has been released.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining == 0
    }
}

/// Result of applying a typed peer `CONN_CREDIT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConnCreditOutcome {
    /// The cumulative watermark advanced and the outbound balance changed.
    Applied {
        /// Lane the watermark named.
        lane: Lane,
        /// New cumulative released watermark.
        watermark: u64,
    },
    /// The watermark was equal to or older than the one already seen. The
    /// balance did not change.
    Stale {
        /// Lane the watermark named.
        lane: Lane,
        /// Existing cumulative released watermark.
        watermark: u64,
    },
}

impl ConnCreditOutcome {
    /// Lane named by the update.
    #[must_use]
    pub const fn lane(self) -> Lane {
        match self {
            Self::Applied { lane, .. } | Self::Stale { lane, .. } => lane,
        }
    }

    /// Cumulative released watermark after the operation.
    #[must_use]
    pub const fn watermark(self) -> u64 {
        match self {
            Self::Applied { watermark, .. } | Self::Stale { watermark, .. } => watermark,
        }
    }

    /// Whether the update was a no-op.
    #[must_use]
    pub const fn is_stale(self) -> bool {
        matches!(self, Self::Stale { .. })
    }
}

/// Local failures of the io-credit boundary.
///
/// Messages never echo payload bytes, identifiers, lanes, or byte counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IoCreditError {
    /// The underlying directional ledger refused the operation.
    Credit(CreditError),
    /// The typed `CONN_CREDIT` named a lane this build cannot map.
    UnknownLane,
    /// The notice lane is not the exact lane the dispatcher granted.
    LaneMismatch,
    /// The declared data length differs from the actual payload length.
    PayloadLengthMismatch,
    /// A `STREAM_DATA` payload was empty.
    EmptyData,
    /// The lease belongs to a different ledger instance.
    LeaseFromAnotherLedger,
    /// The outbound reservation belongs to a different ledger instance.
    ReservationFromAnotherLedger,
    /// A reservation release found less capacity held than the token owns.
    ReservationMismatch,
    /// A frame write started but did not complete cleanly.
    AbortedAfterWrite,
    /// The lease has no bytes left to release.
    LeaseExhausted,
    /// The release is larger than the lease's remaining bytes.
    LeaseOverrun,
    /// A zero-byte release is not a consumption event.
    ZeroRelease,
    /// A connection-level accounting failure permanently disabled the ledger.
    Poisoned,
}

impl IoCreditError {
    /// Whether the connection must be torn down.
    #[must_use]
    pub const fn is_connection_error(self) -> bool {
        match self {
            Self::Credit(_)
            | Self::UnknownLane
            | Self::LaneMismatch
            | Self::PayloadLengthMismatch
            | Self::EmptyData
            | Self::ReservationMismatch
            | Self::AbortedAfterWrite
            | Self::Poisoned => true,
            Self::LeaseFromAnotherLedger
            | Self::ReservationFromAnotherLedger
            | Self::LeaseExhausted
            | Self::LeaseOverrun
            | Self::ZeroRelease => false,
        }
    }

    /// Static diagnostic text.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Credit(error) => error.message(),
            Self::UnknownLane => "connection credit names an unknown lane",
            Self::LaneMismatch => "inbound data lane does not match the dispatched lane",
            Self::PayloadLengthMismatch => "inbound data length does not match its declaration",
            Self::EmptyData => "inbound data payload is empty",
            Self::LeaseFromAnotherLedger => "inbound lease belongs to another connection",
            Self::ReservationFromAnotherLedger => {
                "outbound reservation belongs to another connection"
            }
            Self::ReservationMismatch => "outbound reservation accounting is inconsistent",
            Self::AbortedAfterWrite => "outbound frame write started but did not complete",
            Self::LeaseExhausted => "inbound lease has no bytes left",
            Self::LeaseOverrun => "release is larger than the inbound lease",
            Self::ZeroRelease => "release amount is zero",
            Self::Poisoned => "io credit is poisoned after a connection-level failure",
        }
    }
}

impl fmt::Display for IoCreditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl Error for IoCreditError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Credit(error) => Some(error),
            _ => None,
        }
    }
}

/// Why an outbound data frame was refused before or at queue acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OutboundRefusal {
    /// The io-credit ledger was already poisoned.
    Poisoned,
    /// A data frame cannot carry zero payload bytes.
    EmptyPayload,
    /// The payload exceeds the v4 frame maximum.
    PayloadTooLarge,
    /// The lane had no sender credit or the ledger refused the check.
    Credit(CreditError),
}

/// Outbound data enqueue failure.
///
/// Every variant returns the original item through [`Self::into_item`], because
/// no failure here leaves the item owned by the queue. Post-enqueue write
/// settlement uses [`IoCredit::mark_sent`] and [`IoCredit::abort_outbound`].
#[derive(Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum OutboundError<T> {
    /// The queue was not called and the item is returned.
    Refused {
        /// Static refusal category.
        reason: OutboundRefusal,
        /// Original item.
        item: T,
    },
    /// The queue refused the item; the wrapped error owns it.
    Queue(EnqueueError<T>),
}

impl<T> OutboundError<T> {
    /// Whether this failure requires tearing down the connection.
    #[must_use]
    pub fn is_connection_error(&self) -> bool {
        match self {
            Self::Refused {
                reason: OutboundRefusal::Poisoned,
                ..
            } => true,
            Self::Queue(error) => error.kind() == QueueError::WriteInterrupted,
            _ => false,
        }
    }

    /// Recover the original item.
    #[must_use]
    pub fn into_item(self) -> T {
        match self {
            Self::Refused { item, .. } => item,
            Self::Queue(error) => error.into_item(),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod transfer_tests {
    use super::*;
    use crate::v4_credit::LaneLimits;

    #[test]
    fn moving_ledger_preserves_identity_and_directional_limits() {
        let outbound = LaneLimits::new([8, 0, 0, 0, 0, 0, 0, 0]);
        let inbound = LaneLimits::new([4, 0, 0, 0, 0, 0, 0, 0]);
        let ledger = IoCredit::new(outbound, inbound).unwrap();
        let identity = ledger.ledger_id;
        let moved = ledger;
        assert_eq!(moved.ledger_id, identity);
        assert_eq!(moved.outbound_available(Lane::Public).unwrap(), 8);
        assert_eq!(moved.inbound_remaining(Lane::Public).unwrap(), 4);
        assert!(!moved.has_outstanding_inbound());
        assert!(moved.outbound_available(Lane::Business).is_err());
    }
}
