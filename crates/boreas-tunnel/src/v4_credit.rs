//! Boreas Next **B3a**: fixed-capacity per-lane connection credit (pure ledger).
//!
//! This is the smallest core of the "strict independent lanes" model. A lane is
//! exactly one stream class. Its capacity is known when the ledger is built and
//! is committed in full at that moment. The only value that changes afterwards
//! is a cumulative `released_total` watermark. There is no pre-grant, no window
//! growth, no settings negotiation, no dynamic tuning and no wire allocation in
//! this module.
//!
//! Sending side ([`SenderCredit`]): `available = capacity - (sent - released)`,
//! with `released <= sent` and `sent - released <= capacity`. Bytes are charged
//! before they are written, so the sender cannot oversend.
//!
//! Receiving side ([`ReceiverCredit`]): [`ReceiverCredit::account`] accepts
//! `DATA` only while `received - released <= capacity`; [`ReceiverCredit::release`]
//! returns the cumulative released watermark after the caller has actually freed
//! those bytes.
//!
//! [`ReceiverCredit::release`] must be called **exactly once** per accepted byte
//! by the single owner of that stream (the session's stream token or its cleanup
//! path). This ledger does not treat "frame received" as "released", cannot see a
//! queue, and rejects a release larger than the lane's total occupancy. A
//! duplicate release can still consume the credit of other queued bytes on the
//! same lane; the session must enforce single ownership before calling it.
//!
//! Deliberately not modelled here: deadlines, `RST`/`GOAWAY` policy, retransmit,
//! wire frames (`CONN_CREDIT` / `CONN_WINDOW`), per-stream windows, and any
//! numeric capacity. The `192 KiB` class figure from the credit-review candidate
//! is a candidate for a later review, **not** a constant of this ledger; callers
//! pass their own [`LaneLimits`] plus a byte allowance they separately reserve.
//! Callers also map [`CreditError`] to the protocol layer; this module never
//! guesses which wire code is correct.

#![forbid(unsafe_code)]

use std::fmt;

/// Number of stream classes, hence the number of lanes.
pub const LANE_COUNT: usize = 8;

/// One strict per-class lane. The wire value equals the stream class byte.
///
/// A lane with zero capacity is disabled for flow-control operations. The
/// ledger itself has no notion of admission or connection roles; its caller
/// must prevent disabled or unauthorized classes from opening streams.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Lane {
    /// Class 1: public directory subset, bootstrap, recovery.
    Public = 1,
    /// Class 2: enrollment (reserved; normally disabled in v4).
    Enroll = 2,
    /// Class 3: directory, membership, status, topology.
    Control = 3,
    /// Class 4: attach, renew, revocation notice.
    Attach = 4,
    /// Class 5: address allocate, renew, release, migrate.
    Address = 5,
    /// Class 6: E2E setup and data.
    Business = 6,
    /// Class 7: local state, explicit error, cancel, keepalive.
    Event = 7,
    /// Class 8: Core-to-Core revocation. Never granted to an Edge session.
    Revoke = 8,
}

impl Lane {
    /// Every lane, in wire order.
    pub const ALL: [Self; LANE_COUNT] = [
        Self::Public,
        Self::Enroll,
        Self::Control,
        Self::Attach,
        Self::Address,
        Self::Business,
        Self::Event,
        Self::Revoke,
    ];

    /// Wire value; equal to the `STREAM_OPEN.class` byte.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Reverse of [`Self::code`]. Unknown codes are rejected, never guessed.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Public),
            2 => Some(Self::Enroll),
            3 => Some(Self::Control),
            4 => Some(Self::Attach),
            5 => Some(Self::Address),
            6 => Some(Self::Business),
            7 => Some(Self::Event),
            8 => Some(Self::Revoke),
            _ => None,
        }
    }

    /// Stable array index (`code - 1`).
    const fn index(self) -> usize {
        (self as usize) - 1
    }
}

/// Why a credit operation was refused. Variants are fieldless: an error never
/// echoes a lane capacity, an amount, or any other caller input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CreditError {
    /// Every lane has zero capacity, so the ledger would promise nothing.
    NoCapacity,
    /// The sum of the lane capacities does not fit in the supplied total budget.
    BudgetExceeded,
    /// The lane has zero capacity and therefore no credit to give or take.
    DisabledLane,
    /// A zero amount is neither `DATA` nor a release.
    ZeroAmount,
    /// The lane's remaining credit is smaller than the requested amount.
    CapacityExceeded,
    /// A cumulative release watermark is larger than everything sent on that lane.
    AckBeyondSent,
    /// A release exceeds the bytes currently held by this lane.
    ReleaseExceedsHeld,
    /// Checked arithmetic failed. State was not updated.
    Overflow,
}

impl CreditError {
    /// Static diagnostic text. Contains no input bytes and no numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::NoCapacity => "no lane has a positive capacity",
            Self::BudgetExceeded => "lane capacities do not fit in the total budget",
            Self::DisabledLane => "lane is disabled",
            Self::ZeroAmount => "amount is zero",
            Self::CapacityExceeded => "lane capacity would be exceeded",
            Self::AckBeyondSent => "release watermark is ahead of sent bytes",
            Self::ReleaseExceedsHeld => "release exceeds bytes held by the lane",
            Self::Overflow => "checked arithmetic failed",
        }
    }
}

impl fmt::Display for CreditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for CreditError {}

/// Per-lane capacities for **one direction**.
///
/// The values are supplied by the caller, not chosen here. Construction costs
/// nothing; [`Self::validate`] is the only gate that turns them into a budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneLimits {
    capacities: [u32; LANE_COUNT],
}

impl LaneLimits {
    /// Capacities indexed by [`Lane::index`], i.e. wire order.
    #[must_use]
    pub const fn new(capacities: [u32; LANE_COUNT]) -> Self {
        Self { capacities }
    }

    /// Capacity of one lane. `0` means disabled.
    #[must_use]
    pub const fn capacity(self, lane: Lane) -> u32 {
        self.capacities[lane.index()]
    }

    /// Whether this lane may be used at all.
    #[must_use]
    pub const fn is_enabled(self, lane: Lane) -> bool {
        self.capacity(lane) != 0
    }

    /// Sum of every lane capacity. Eight `u32` values cannot overflow `u64`.
    #[must_use]
    pub const fn total(self) -> u64 {
        // `sum` ≤ 8·`u32::MAX` < `u64::MAX`, so no checked overflow is possible.
        let mut sum = 0u64;
        let mut index = 0;
        while index < LANE_COUNT {
            sum += self.capacities[index] as u64;
            index += 1;
        }
        sum
    }

    /// Reject an empty plan or a plan larger than the budget it must be charged to.
    ///
    /// A single disabled lane is legal: only the sum has to be positive and to
    /// fit. This is the check that keeps "committed credit" equal to what the
    /// caller agrees to account for.
    pub fn validate(self, total_budget: u64) -> Result<Self, CreditError> {
        let total = self.total();
        if total == 0 {
            return Err(CreditError::NoCapacity);
        }
        if total > total_budget {
            return Err(CreditError::BudgetExceeded);
        }
        Ok(self)
    }

    fn enabled_capacity(self, lane: Lane) -> Result<u32, CreditError> {
        let capacity = self.capacity(lane);
        if capacity == 0 {
            return Err(CreditError::DisabledLane);
        }
        Ok(capacity)
    }
}

/// Sending-side ledger for one direction.
///
/// Independent from [`ReceiverCredit`]; nothing here assumes the peer's ledger
/// has applied the same operations. `sent` is a cumulative watermark of bytes
/// handed to the transport, `released` is the largest cumulative release
/// watermark the peer has reported for that lane.
#[derive(Debug, Eq, PartialEq)]
pub struct SenderCredit {
    limits: LaneLimits,
    total_budget: u64,
    sent: [u64; LANE_COUNT],
    released: [u64; LANE_COUNT],
}

impl SenderCredit {
    /// Build a sender ledger and verify that the plan fits the caller's budget.
    /// This does not reserve buffer memory or update a process-wide ledger.
    pub fn new(limits: LaneLimits, total_budget: u64) -> Result<Self, CreditError> {
        let limits = limits.validate(total_budget)?;
        Ok(Self {
            limits,
            total_budget,
            sent: [0; LANE_COUNT],
            released: [0; LANE_COUNT],
        })
    }

    /// Capacities this ledger was built with.
    #[must_use]
    pub const fn limits(&self) -> LaneLimits {
        self.limits
    }

    /// Total budget this ledger was validated against.
    #[must_use]
    pub const fn total_budget(&self) -> u64 {
        self.total_budget
    }

    /// Bytes already handed to the transport on this lane.
    #[must_use]
    pub const fn sent(&self, lane: Lane) -> u64 {
        self.sent[lane.index()]
    }

    /// Largest cumulative release watermark seen for this lane.
    #[must_use]
    pub const fn released_seen(&self, lane: Lane) -> u64 {
        self.released[lane.index()]
    }

    /// Bytes sent and not yet released: `sent - released_seen`.
    ///
    /// Subtracting two already-loaded watermarks is one instruction; callers
    /// that only need the difference go through [`Self::available`] or
    /// [`Self::charge`], which load each watermark once instead of twice.
    #[must_use]
    pub fn in_flight(&self, lane: Lane) -> u64 {
        self.sent[lane.index()] - self.released[lane.index()]
    }

    /// Credit the peer may still be sent on this lane: `capacity - in_flight`.
    pub fn available(&self, lane: Lane) -> Result<u32, CreditError> {
        let capacity = u64::from(self.limits.enabled_capacity(lane)?);
        let index = lane.index();
        let in_flight = self.sent[index] - self.released[index];
        if in_flight > capacity {
            return Err(CreditError::Overflow);
        }
        // `capacity - in_flight` ≤ `capacity` ≤ `u32::MAX` because
        // `in_flight` ≥ 0, so the downcast cannot fail.
        Ok((capacity - in_flight) as u32)
    }

    /// Charge `amount` bytes that are about to be written on `lane`.
    ///
    /// Returns the new cumulative `sent` watermark. Refuses zero, a disabled
    /// lane, and any amount above [`Self::available`]; a refusal changes nothing.
    pub fn charge(&mut self, lane: Lane, amount: u32) -> Result<u64, CreditError> {
        if amount == 0 {
            return Err(CreditError::ZeroAmount);
        }
        let capacity = u64::from(self.limits.enabled_capacity(lane)?);
        let index = lane.index();
        // One pass over the two watermarks: `sent` is read once and
        // `in_flight` folds `released` in, instead of loading `sent` a
        // second time to compute the new watermark.
        let released = self.released[index];
        let sent = self.sent[index];
        let in_flight = sent - released;
        let next_in_flight = in_flight
            .checked_add(u64::from(amount))
            .ok_or(CreditError::Overflow)?;
        if next_in_flight > capacity {
            return Err(CreditError::CapacityExceeded);
        }
        let next_sent = sent
            .checked_add(u64::from(amount))
            .ok_or(CreditError::Overflow)?;
        self.sent[index] = next_sent;
        Ok(next_sent)
    }

    /// Apply the peer's cumulative release watermark for `lane`.
    ///
    /// A watermark at or below the value already seen is stale or a duplicate and
    /// is an idempotent no-op: the balance does not move and nothing is treated
    /// as an error. A watermark above everything sent on that lane means the peer
    /// counted bytes this side never sent; that fails closed with
    /// [`CreditError::AckBeyondSent`] and no state changes.
    pub fn acknowledge(&mut self, lane: Lane, released_total: u64) -> Result<u64, CreditError> {
        let capacity = u64::from(self.limits.enabled_capacity(lane)?);
        let index = lane.index();
        let seen = self.released[index];
        if released_total <= seen {
            return Ok(seen);
        }
        let sent = self.sent[index];
        if released_total > sent {
            return Err(CreditError::AckBeyondSent);
        }
        let in_flight = sent - released_total;
        if in_flight > capacity {
            return Err(CreditError::Overflow);
        }
        self.released[index] = released_total;
        Ok(released_total)
    }
}

/// Receiving-side ledger for one direction.
///
/// `received` counts accepted `DATA` bytes; `released` counts bytes the owner has
/// actually freed. `received - released` is the occupancy that the capacity
/// bounds.
#[derive(Debug, Eq, PartialEq)]
pub struct ReceiverCredit {
    limits: LaneLimits,
    total_budget: u64,
    received: [u64; LANE_COUNT],
    released: [u64; LANE_COUNT],
}

impl ReceiverCredit {
    /// Build a receiver ledger and verify that the plan fits the caller's budget.
    /// The caller must reserve the full capacity before advertising the window.
    pub fn new(limits: LaneLimits, total_budget: u64) -> Result<Self, CreditError> {
        let limits = limits.validate(total_budget)?;
        Ok(Self {
            limits,
            total_budget,
            received: [0; LANE_COUNT],
            released: [0; LANE_COUNT],
        })
    }

    /// Capacities this ledger was built with.
    #[must_use]
    pub const fn limits(&self) -> LaneLimits {
        self.limits
    }

    /// Total budget this ledger was validated against.
    #[must_use]
    pub const fn total_budget(&self) -> u64 {
        self.total_budget
    }

    /// Bytes accepted on this lane so far.
    #[must_use]
    pub const fn received(&self, lane: Lane) -> u64 {
        self.received[lane.index()]
    }

    /// Cumulative bytes released on this lane so far.
    #[must_use]
    pub const fn released(&self, lane: Lane) -> u64 {
        self.released[lane.index()]
    }

    /// Bytes accepted and not yet released: `received - released`.
    ///
    /// Like [`SenderCredit::in_flight`], this subtracts two already-loaded
    /// watermarks; callers that only need the difference go through
    /// [`Self::remaining`] or [`Self::account`], which load each once.
    #[must_use]
    pub fn occupancy(&self, lane: Lane) -> u64 {
        self.received[lane.index()] - self.released[lane.index()]
    }

    /// Credit still available to the peer on this lane: `capacity - occupancy`.
    pub fn remaining(&self, lane: Lane) -> Result<u32, CreditError> {
        let capacity = u64::from(self.limits.enabled_capacity(lane)?);
        let index = lane.index();
        let occupancy = self.received[index] - self.released[index];
        if occupancy > capacity {
            return Err(CreditError::Overflow);
        }
        // `capacity - occupancy` ≤ `capacity` ≤ `u32::MAX` because
        // `occupancy` ≥ 0, so the downcast cannot fail.
        Ok((capacity - occupancy) as u32)
    }

    /// Account `amount` bytes of `DATA` accepted on `lane`.
    ///
    /// Returns the new cumulative `received` watermark. Refuses zero, a disabled
    /// lane, and any amount above [`Self::remaining`]; a refusal changes nothing.
    pub fn account(&mut self, lane: Lane, amount: u32) -> Result<u64, CreditError> {
        if amount == 0 {
            return Err(CreditError::ZeroAmount);
        }
        let capacity = u64::from(self.limits.enabled_capacity(lane)?);
        let index = lane.index();
        // One pass over the two watermarks, mirroring [`SenderCredit::charge`]:
        // `received` is read once and `occupancy` folds `released` in.
        let released = self.released[index];
        let received = self.received[index];
        let occupancy = received - released;
        let next_occupancy = occupancy
            .checked_add(u64::from(amount))
            .ok_or(CreditError::Overflow)?;
        if next_occupancy > capacity {
            return Err(CreditError::CapacityExceeded);
        }
        let next_received = received
            .checked_add(u64::from(amount))
            .ok_or(CreditError::Overflow)?;
        self.received[index] = next_received;
        Ok(next_received)
    }

    /// Release `amount` bytes the owner has just freed, returning the cumulative
    /// released watermark that a future `CONN_CREDIT` candidate would advertise.
    ///
    /// The caller must hold the only handle to those bytes (the session's stream
    /// token or its cleanup path) and must call this exactly once per accepted
    /// byte. A release above [`Self::occupancy`] fails closed with
    /// [`CreditError::ReleaseExceedsHeld`]; a release of zero is refused.
    pub fn release(&mut self, lane: Lane, amount: u32) -> Result<u64, CreditError> {
        if amount == 0 {
            return Err(CreditError::ZeroAmount);
        }
        self.limits.enabled_capacity(lane)?;
        let index = lane.index();
        let released = self.released[index];
        // `received ≥ released` by construction, so `occupancy` cannot
        // underflow; the bound check below is the over-release rejection.
        let occupancy = self.received[index] - released;
        let amount = u64::from(amount);
        if amount > occupancy {
            return Err(CreditError::ReleaseExceedsHeld);
        }
        // `amount ≤ received − released`, so the new watermark is ≤
        // `received` and cannot overflow.
        let next = released + amount;
        self.released[index] = next;
        Ok(next)
    }
}

#[cfg(test)]
mod tests;
