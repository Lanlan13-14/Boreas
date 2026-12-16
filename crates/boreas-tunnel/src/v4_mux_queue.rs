//! Boreas Next **B4a**: owned, bounded outbound queues and a whole-item
//! scheduler.
//!
//! This is the scheduling primitive between stream producers and the single
//! writer of one session. It owns queued items, accounts for a caller-declared
//! wire byte cost and exactly one frame per item, and selects at most one whole
//! item at a time. It performs no I/O, creates no futures or tasks, has no
//! timers, and never parses or emits a frame.
//!
//! # Classes and budgets
//!
//! [`Class::Transport`] is a reserved class for the priority connection-level
//! frames named by the session contract: `RST`, `PING`/`PONG`, `WINDOW`, and
//! `GOAWAY`. Every other class is [`Class::Lane`] and maps to exactly one
//! [`Lane`]. The caller must classify items; this module cannot inspect them.
//!
//! A session has a byte cap and a frame cap. The transport class also has its
//! own cap, and that cap is **carved out** of application admission:
//! `application = session - transport`. A full business lane can therefore
//! never consume the transport reserve, even when the session is otherwise
//! full. The reserve is conservative: while transport is idle, its share is
//! intentionally unavailable to application lanes.
//!
//! Every lane has independent byte and frame caps. Lane caps are upper bounds,
//! and their sum must fit the application pool; this is the minimal safe
//! partition: `BUSINESS` cannot consume another lane's cap, so a full `BUSINESS`
//! queue cannot prevent `REVOKE` admission. The transport reserve is separate
//! and protected by the same arithmetic. `ENROLL` can be disabled with a zero
//! frame cap, as it is in Phase B.
//!
//! One item is one frame. The byte cost is the exact encoded frame size the
//! caller will write, and it must stay stable for the item's lifetime. The
//! queue's byte accounting is therefore a framing budget, not an allocator
//! measurement; `VecDeque` capacity is not included.
//!
//! # Scheduling
//!
//! Selection order is:
//!
//! 1. [`Class::Transport`];
//! 2. the [`Lane::Revoke`] lane;
//! 3. the remaining lanes in a stable round-robin cursor order, skipping
//!    disabled or empty lanes.
//!
//! `REVOKE` is therefore always selected before `BUSINESS` while both are
//! ready. This is a local scheduling priority only: it is not a sub-RTT
//! guarantee under packet loss or connection-level TCP head-of-line blocking,
//! and it never bypasses stream limits, frame-size checks, epochs, or credit.
//!
//! A round has explicit per-class byte and frame quotas. The first item of a
//! non-empty class in a round is always allowed, so a byte quota smaller than
//! one frame cannot starve an oversized frame; after that both quotas apply.
//! [`QueueConfig::max_round`] is the checked sum of each class's worst-case
//! round work. A round ends when no class can make progress. Call
//! [`MuxQueue::begin_round`] once per writer iteration, or let
//! [`MuxQueue::select_next`] start a round automatically. Do not derive round
//! boundaries from the number of frames returned by one `read()`: a peer
//! controls read fragmentation (session contract, section 8.3).
//!
//! Aborting or dropping a selection marks that class blocked for the rest of
//! the round, including transport and `REVOKE`; the class is skipped until the
//! next round. This prevents a front item that is not ready from spinning
//! inside one round and lets normal lanes progress. Discarding a selected stale
//! item is charged to the same per-class round work as a sent frame, so a stale
//! refill cannot evade the round bound.
//!
//! Per-lane round quotas are the seam for section 6.1 weights: a caller can
//! give `CONTROL` more bytes or frames per round than `BUSINESS`. This module
//! does not hard-code the weight table.
//!
//! # The selection protocol
//!
//! [`MuxQueue::select_next`] returns a [`Selected`] guard. The item is still in
//! its queue and no counter has changed. While the guard exists, `&mut self`
//! prevents enqueue, another selection, or a reset, so exactly one whole frame
//! is in flight and the writer cannot interleave a second frame.
//!
//! The caller must check the epoch, cancellation, stream state, and any other
//! readiness condition while holding the guard, then choose exactly one:
//!
//! * [`Selected::commit`] after the **whole** frame has been written. The item
//!   is removed, accounting is decremented, and the round is charged.
//! * [`Selected::abort`] when the writer is temporarily not ready, before any
//!   byte is emitted. The item stays at the front of its queue, no accounting
//!   moves, and the class is blocked for the rest of the round. Dropping the
//!   guard before writing has the same effect.
//! * [`Selected::discard`] when the item is stale, before any byte is emitted.
//!   The item is removed and returned to the caller, accounting is decremented
//!   once, and the round is charged so stale drops remain bounded.
//!
//! [`Selected::begin_write`] must be called before the first byte of the frame.
//! After that point, `abort` and `discard` return `Err(Selected)` and the guard
//! remains the owner of the item. The only valid outcomes are `commit` after
//! the whole frame is written, or dropping the guard only after tearing down
//! the physical connection. The module cannot observe actual bytes, so
//! `begin_write` is the caller's assertion; a caller that writes without it
//! has violated this contract. Calling `commit` before the frame is written
//! would let a later enqueue reuse the budget while bytes are still on the
//! wire.
//!
//! Dropping the guard after `begin_write` without `commit` latches
//! [`MuxQueue::write_interrupted`]. That is terminal: every later
//! [`MuxQueue::select_next`] returns `None`, enqueue is refused, and
//! [`MuxQueue::begin_round`] does not start a new round. [`MuxQueue::reset`]
//! does not clear the latch; a fresh transport must use a new [`MuxQueue`].
//!
//! # Integration seam
//!
//! The session I/O thread owns one `MuxQueue<Frame>`. Producers enqueue only
//! after class, epoch, and credit admission. At the start of a writer iteration
//! call [`MuxQueue::begin_round`], then:
//!
//! ```text
//! while let Some(selected) = queue.select_next() {
//!     if !guard.is_current() {
//!         match selected.discard() {
//!             Ok(item) => drop(item),
//!             Err(_) => break, // bytes already emitted: tear down
//!         }
//!         continue;
//!     }
//!     if !writer.ready() { let _ = selected.abort(); break; }
//!     selected.begin_write();
//!     write_whole_frame(selected.item())?;
//!     drop(selected.commit());
//! }
//! ```
//!
//! The epoch/cancellation check happens while the guard is held. A stale item
//! is discarded explicitly and charged as round work; a busy writer aborts
//! without consuming round quota and blocks that class for the round. If a
//! write fails after `begin_write`, tear down the physical connection; do not
//! abort or discard. The queue is terminal and needs a new instance. On a
//! stream reset call [`MuxQueue::discard_where`]; on connection close call
//! [`MuxQueue::reset`]. Release credit separately, only after downstream
//! consumption.
//!
//! # Reset and accounting
//!
//! [`MuxQueue::clear_class`] drops one class, [`MuxQueue::discard_where`]
//! selectively drops items from one class (for a reset stream), and
//! [`MuxQueue::reset`] drops everything. Each returns the byte and frame counts
//! that were removed, exactly once. They never emit `WINDOW`, grant flow-control
//! credit, or refund protocol credit. Credit remains in
//! [`crate::v4_credit`], and the caller releases it separately only after the
//! bytes have actually been consumed downstream.
//!
//! # Guarantees
//!
//! * Enqueue is all-or-nothing. A refusal returns the original item and mutates
//!   no counter, queue, or round state.
//! * Session, transport, application, and per-lane caps are checked with
//!   checked arithmetic and cannot be exceeded.
//! * The transport reserve remains available to transport when application
//!   admission is full.
//! * Selection is one whole item, never a byte slice; a second selection cannot
//!   start until the first guard is committed, aborted, discarded, or dropped.
//! * Every non-blocked, non-empty class gets at least one item per round, and
//!   per-class quotas bound the round's total work, including discarded stale
//!   items.
//! * An aborted or dropped selection blocks its class for the rest of the
//!   round, so transport/`REVOKE` front items cannot spin or starve normal
//!   lanes inside one round.
//! * The sum of enabled lane caps fits the application pool, so a full
//!   `BUSINESS` queue cannot block `REVOKE` admission.
//! * Dropping a guard after `begin_write` without `commit` latches a terminal
//!   write-interrupted state; no later select can return an item and `reset`
//!   does not clear it.
//! * Allocation growth is bounded by the configured frame caps; `try_reserve`
//!   failure returns the item rather than panicking.
//!
//! # Not guarantees
//!
//! * No framing, wire codec, stream-id allocation, epoch guard, capability
//!   check, deadline, retransmit, or `RST`/`GOAWAY` policy.
//! * No flow-control arithmetic, window auto-return, credit release, or
//!   admission ledger. Queue bytes and protocol credit are different ledgers.
//! * No sub-RTT priority under TCP loss; the connection-level HOL analysis in
//!   section 8.5 still applies.
//! * No exact allocator accounting: `VecDeque` may retain spare capacity, and
//!   the caller-declared byte cost is trusted.
//! * No observation of actual writes: `begin_write` is a caller assertion, not
//!   a byte counter. The module cannot stop a caller that writes without
//!   marking the write phase.
//! * No in-place recovery from `write_interrupted`; a fresh transport needs a
//!   new [`MuxQueue`].
//! * No multi-writer synchronization. `&mut self` and [`Selected`] enforce one
//!   writer at a time, but the queue is not a lock and must not be shared.
//! * No protection against a caller that never commits or aborts a selection;
//!   that is a stuck writer, not a queue that may drop the item.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use crate::v4_credit::{LANE_COUNT, Lane};

/// Number of scheduling classes: the transport class plus every lane.
pub const CLASS_COUNT: usize = LANE_COUNT + 1;

/// Stable array index of a lane in wire order (`code - 1`).
const fn lane_index(lane: Lane) -> usize {
    (lane.code() as usize) - 1
}

/// A byte and frame allowance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    bytes: u64,
    frames: u64,
}

impl Budget {
    /// An empty allowance.
    pub const ZERO: Self = Self {
        bytes: 0,
        frames: 0,
    };

    /// Build an allowance from byte and frame counts.
    #[must_use]
    pub const fn new(bytes: u64, frames: u64) -> Self {
        Self { bytes, frames }
    }

    /// Byte allowance.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.bytes
    }

    /// Frame allowance.
    #[must_use]
    pub const fn frames(self) -> u64 {
        self.frames
    }

    /// Component-wise checked addition.
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.checked_add(other.bytes)?,
            frames: self.frames.checked_add(other.frames)?,
        })
    }
}

/// Why a queue operation was refused.
///
/// Variants are fieldless: an error never echoes an item, a byte count, or any
/// other caller input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum QueueError {
    /// Budgets are inconsistent, lane caps exceed the application pool, or no
    /// class is enabled.
    InvalidLimits,
    /// The class has a zero frame cap and cannot hold a frame.
    DisabledClass,
    /// A partial write was abandoned; the queue is terminal and must be
    /// replaced with a new instance for a fresh transport.
    WriteInterrupted,
    /// The item is larger than the class's byte cap.
    ItemTooLarge,
    /// The class byte cap would be exceeded.
    ClassBytesFull,
    /// The class frame cap would be exceeded.
    ClassFramesFull,
    /// The session byte cap would be exceeded.
    SessionBytesFull,
    /// The session frame cap would be exceeded.
    SessionFramesFull,
    /// The application byte pool (session minus transport reserve) is full.
    ApplicationBytesFull,
    /// The application frame pool (session minus transport reserve) is full.
    ApplicationFramesFull,
    /// Checked arithmetic failed. No state was updated.
    Overflow,
    /// The backing queue could not reserve room for one more entry.
    AllocationFailed,
}

/// A refused enqueue, with the original item returned to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnqueueError<T> {
    kind: QueueError,
    item: T,
}

impl<T> EnqueueError<T> {
    /// Why the item was refused.
    #[must_use]
    pub const fn kind(&self) -> QueueError {
        self.kind
    }

    /// Return the original item, discarding the reason.
    #[must_use]
    pub fn into_item(self) -> T {
        self.item
    }
}

/// One scheduling class.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Class {
    /// Reserved connection-level control: `RST`, `PING`/`PONG`, `WINDOW`,
    /// `GOAWAY`.
    Transport,
    /// One application lane.
    Lane(Lane),
}

impl Class {
    /// Every class, with transport first and lanes in wire order.
    pub const ALL: [Self; CLASS_COUNT] = [
        Self::Transport,
        Self::Lane(Lane::Public),
        Self::Lane(Lane::Enroll),
        Self::Lane(Lane::Control),
        Self::Lane(Lane::Attach),
        Self::Lane(Lane::Address),
        Self::Lane(Lane::Business),
        Self::Lane(Lane::Event),
        Self::Lane(Lane::Revoke),
    ];

    /// Stable index in [`Self::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Transport => 0,
            Self::Lane(lane) => 1 + lane_index(lane),
        }
    }

    /// The application lane, or `None` for transport.
    #[must_use]
    pub const fn lane(self) -> Option<Lane> {
        match self {
            Self::Transport => None,
            Self::Lane(lane) => Some(lane),
        }
    }

    /// Whether this is the reserved transport class.
    #[must_use]
    pub const fn is_transport(self) -> bool {
        matches!(self, Self::Transport)
    }

    /// Whether this class is scheduled ahead of the normal round-robin.
    #[must_use]
    pub const fn is_priority(self) -> bool {
        matches!(self, Self::Transport | Self::Lane(Lane::Revoke))
    }
}

/// Validated queue budgets for one session.
///
/// Construction is the only validation gate. Once a [`MuxQueue`] exists, every
/// admission check uses these immutable limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueConfig {
    session: Budget,
    transport: Budget,
    lanes: [Budget; LANE_COUNT],
    lane_round: [Budget; LANE_COUNT],
    transport_round: Budget,
    application: Budget,
    max_round: Budget,
}

impl QueueConfig {
    /// Validate a budget plan.
    ///
    /// `session` includes transport. `transport` is carved out of the
    /// application pool, so it must fit inside the session. An enabled class
    /// needs at least one round frame; a disabled class has zero queue caps and
    /// its round quota is ignored. The byte part of a round quota may be smaller
    /// than one frame; the first-item rule then permits one frame per round.
    /// The sum of enabled lane caps must fit the application pool, so no lane
    /// can consume another lane's cap. `lanes` and `lane_round` are indexed by
    /// `Lane::code() - 1`. The aggregate application/session checks in the
    /// queue remain defensive; this partition normally makes them unreachable.
    pub fn new(
        session: Budget,
        transport: Budget,
        lanes: [Budget; LANE_COUNT],
        lane_round: [Budget; LANE_COUNT],
        transport_round: Budget,
    ) -> Result<Self, QueueError> {
        if session.frames == 0 {
            return Err(QueueError::InvalidLimits);
        }
        if transport.bytes > session.bytes || transport.frames > session.frames {
            return Err(QueueError::InvalidLimits);
        }
        if transport.frames == 0 && transport.bytes != 0 {
            return Err(QueueError::InvalidLimits);
        }
        if transport.frames != 0 && transport_round.frames == 0 {
            return Err(QueueError::InvalidLimits);
        }

        let application = Budget::new(
            session.bytes - transport.bytes,
            session.frames - transport.frames,
        );
        let mut max_round = Budget::ZERO;
        let mut any_enabled = transport.frames > 0;
        let mut lane_bytes = 0u64;
        let mut lane_frames = 0u64;

        for (index, lane) in lanes.iter().copied().enumerate() {
            let round = lane_round[index];
            if lane.frames == 0 {
                if lane.bytes != 0 {
                    return Err(QueueError::InvalidLimits);
                }
                continue;
            }
            if round.frames == 0 {
                return Err(QueueError::InvalidLimits);
            }
            any_enabled = true;
            lane_bytes = lane_bytes
                .checked_add(lane.bytes)
                .ok_or(QueueError::Overflow)?;
            lane_frames = lane_frames
                .checked_add(lane.frames)
                .ok_or(QueueError::Overflow)?;
            let worst_bytes = round.bytes.max(lane.bytes);
            max_round = max_round
                .checked_add(Budget::new(worst_bytes, round.frames))
                .ok_or(QueueError::Overflow)?;
        }

        if lane_bytes > application.bytes || lane_frames > application.frames {
            return Err(QueueError::InvalidLimits);
        }
        if !any_enabled {
            return Err(QueueError::InvalidLimits);
        }
        if transport.frames > 0 {
            let worst_bytes = transport_round.bytes.max(transport.bytes);
            max_round = max_round
                .checked_add(Budget::new(worst_bytes, transport_round.frames))
                .ok_or(QueueError::Overflow)?;
        }

        Ok(Self {
            session,
            transport,
            lanes,
            lane_round,
            transport_round,
            application,
            max_round,
        })
    }

    /// Total session allowance, including transport.
    #[must_use]
    pub const fn session(self) -> Budget {
        self.session
    }

    /// Reserved transport allowance.
    #[must_use]
    pub const fn transport(self) -> Budget {
        self.transport
    }

    /// Aggregate allowance available to application lanes.
    #[must_use]
    pub const fn application(self) -> Budget {
        self.application
    }

    /// Checked worst-case work of one complete round.
    #[must_use]
    pub const fn max_round(self) -> Budget {
        self.max_round
    }

    /// Queue cap of one class.
    #[must_use]
    pub const fn limits(self, class: Class) -> Budget {
        match class {
            Class::Transport => self.transport,
            Class::Lane(lane) => self.lanes[lane_index(lane)],
        }
    }

    /// Round quota of one class.
    #[must_use]
    pub const fn round_limits(self, class: Class) -> Budget {
        match class {
            Class::Transport => self.transport_round,
            Class::Lane(lane) => self.lane_round[lane_index(lane)],
        }
    }
}

#[derive(Debug)]
struct Entry<T> {
    bytes: u64,
    item: T,
}

#[derive(Clone, Copy)]
struct Admission {
    class_bytes: u64,
    class_frames: u64,
    session_bytes: u64,
    session_frames: u64,
}

/// Owned bounded queues plus the whole-item scheduler for one session.
///
/// The queue is single-writer by construction: [`Self::select_next`] borrows it
/// mutably for the lifetime of a [`Selected`] guard. A partial write latches
/// [`Self::write_interrupted`], which is terminal; use a new instance.
#[derive(Debug)]
pub struct MuxQueue<T> {
    config: QueueConfig,
    queues: [VecDeque<Entry<T>>; CLASS_COUNT],
    class_bytes: [u64; CLASS_COUNT],
    class_frames: [u64; CLASS_COUNT],
    bytes_used: u64,
    frames_used: u64,
    round_bytes: [u64; CLASS_COUNT],
    round_frames: [u64; CLASS_COUNT],
    round_work_bytes: u64,
    round_work_frames: u64,
    blocked: [bool; CLASS_COUNT],
    write_interrupted: bool,
    round_active: bool,
    cursor: usize,
}

impl<T> MuxQueue<T> {
    /// Build empty queues from a validated plan. No buffer is preallocated.
    #[must_use]
    pub fn new(config: QueueConfig) -> Self {
        Self {
            config,
            queues: std::array::from_fn(|_| VecDeque::<Entry<T>>::new()),
            class_bytes: [0; CLASS_COUNT],
            class_frames: [0; CLASS_COUNT],
            bytes_used: 0,
            frames_used: 0,
            round_bytes: [0; CLASS_COUNT],
            round_frames: [0; CLASS_COUNT],
            round_work_bytes: 0,
            round_work_frames: 0,
            blocked: [false; CLASS_COUNT],
            write_interrupted: false,
            round_active: false,
            cursor: 0,
        }
    }

    /// Immutable budget plan.
    #[must_use]
    pub const fn config(&self) -> QueueConfig {
        self.config
    }

    /// Whether a partial write was abandoned after [`Selected::begin_write`].
    ///
    /// This is terminal. No later [`Self::select_next`] can return an item, and
    /// [`Self::reset`] does not clear it; a fresh transport needs a new
    /// [`MuxQueue`].
    #[must_use]
    pub const fn write_interrupted(&self) -> bool {
        self.write_interrupted
    }

    /// Queue an owned item and charge one frame.
    ///
    /// `bytes` must be the exact encoded frame size. On refusal the original
    /// item is returned and no queue, counter, or round state is changed. A
    /// write-interrupted queue refuses with [`QueueError::WriteInterrupted`].
    pub fn enqueue(&mut self, class: Class, bytes: u64, item: T) -> Result<(), EnqueueError<T>> {
        let admission = match self.check_enqueue(class, bytes) {
            Ok(admission) => admission,
            Err(kind) => return Err(EnqueueError { kind, item }),
        };
        let index = class.index();
        if self.queues[index].try_reserve(1).is_err() {
            return Err(EnqueueError {
                kind: QueueError::AllocationFailed,
                item,
            });
        }
        self.queues[index].push_back(Entry { bytes, item });
        self.class_bytes[index] = admission.class_bytes;
        self.class_frames[index] = admission.class_frames;
        self.bytes_used = admission.session_bytes;
        self.frames_used = admission.session_frames;
        Ok(())
    }

    /// Start a new round, clear all round usage, and unblock every class.
    ///
    /// The round-robin cursor is intentionally preserved across rounds. If the
    /// queue is write-interrupted, this does not start a round.
    pub fn begin_round(&mut self) {
        if self.write_interrupted {
            self.round_active = false;
            return;
        }
        self.round_bytes = [0; CLASS_COUNT];
        self.round_frames = [0; CLASS_COUNT];
        self.round_work_bytes = 0;
        self.round_work_frames = 0;
        self.blocked = [false; CLASS_COUNT];
        self.round_active = true;
    }

    /// Whether a round is currently open.
    #[must_use]
    pub const fn round_active(&self) -> bool {
        self.round_active
    }

    /// Select one whole item, or `None` when the current round is complete.
    ///
    /// The item is not removed and no queue or round counter changes until the
    /// returned guard is committed, aborted, discarded, or dropped. If no round
    /// is open, one is started automatically. A write-interrupted queue always
    /// returns `None`.
    pub fn select_next<'a>(&'a mut self) -> Option<Selected<'a, T>> {
        if self.write_interrupted {
            self.round_active = false;
            return None;
        }
        if !self.round_active {
            self.begin_round();
        }
        let class = match self.pick_class() {
            Some(class) => class,
            None => {
                self.round_active = false;
                return None;
            }
        };
        // `pick_class` only returns a class that `class_ready` confirmed has a
        // front entry, and the immutable borrow below cannot change the queue
        // in between, so this lookup is infallible by construction.
        let bytes = self.queues[class.index()]
            .front()
            .map(|entry| entry.bytes)
            .unwrap_or(0);
        Some(Selected {
            queue: self,
            class,
            bytes,
            writing: false,
            done: false,
        })
    }

    /// Drop every item in one class and return the removed accounting.
    ///
    /// Items are dropped exactly once. This is the explicit reset path for a
    /// lane or for the transport class; it is bounded by the class queue caps,
    /// not by the round quota, and never grants protocol credit. It does not
    /// clear a blocked mark; a new round does that.
    #[must_use]
    pub fn clear_class(&mut self, class: Class) -> Budget {
        let index = class.index();
        let bytes = self.class_bytes[index];
        let frames = self.class_frames[index];
        self.queues[index].clear();
        self.class_bytes[index] = 0;
        self.class_frames[index] = 0;
        self.bytes_used -= bytes;
        self.frames_used -= frames;
        Budget::new(bytes, frames)
    }

    /// Drop items of one class for which `discard` returns `true`.
    ///
    /// This is the selective stale-stream path. The predicate sees the owned
    /// item but cannot mutate it. Removed items are dropped exactly once and
    /// their accounting is returned. No round work is charged: this is a bulk
    /// reset path bounded by the class queue caps, not a per-frame scheduling
    /// decision. It does not clear a blocked mark; a new round does that.
    #[must_use]
    pub fn discard_where<F>(&mut self, class: Class, mut discard: F) -> Budget
    where
        F: FnMut(&T) -> bool,
    {
        let index = class.index();
        let mut bytes = 0u64;
        let mut frames = 0u64;
        self.queues[index].retain(|entry| {
            if discard(&entry.item) {
                bytes += entry.bytes;
                frames += 1;
                false
            } else {
                true
            }
        });
        self.class_bytes[index] -= bytes;
        self.class_frames[index] -= frames;
        self.bytes_used -= bytes;
        self.frames_used -= frames;
        Budget::new(bytes, frames)
    }

    /// Drop every queued item and clear all round, blocked, and cursor state.
    ///
    /// Returns the total accounting removed exactly once. This is the
    /// connection-close path; it is bounded by the session caps and never
    /// grants protocol credit. It does **not** clear
    /// [`Self::write_interrupted`]; a fresh transport needs a new
    /// [`MuxQueue`].
    #[must_use]
    pub fn reset(&mut self) -> Budget {
        let bytes = self.bytes_used;
        let frames = self.frames_used;
        for queue in &mut self.queues {
            queue.clear();
        }
        self.class_bytes = [0; CLASS_COUNT];
        self.class_frames = [0; CLASS_COUNT];
        self.bytes_used = 0;
        self.frames_used = 0;
        self.round_bytes = [0; CLASS_COUNT];
        self.round_frames = [0; CLASS_COUNT];
        self.round_work_bytes = 0;
        self.round_work_frames = 0;
        self.blocked = [false; CLASS_COUNT];
        self.round_active = false;
        self.cursor = 0;
        Budget::new(bytes, frames)
    }

    /// Bytes currently charged across all classes.
    #[must_use]
    pub const fn bytes_used(&self) -> u64 {
        self.bytes_used
    }

    /// Frames currently queued across all classes.
    #[must_use]
    pub const fn frames_used(&self) -> u64 {
        self.frames_used
    }

    /// Number of items currently queued in one class.
    #[must_use]
    pub fn class_len(&self, class: Class) -> usize {
        self.queues[class.index()].len()
    }

    /// Whether no item is queued anywhere.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.frames_used == 0
    }

    /// Work already charged in the current round for one class.
    #[must_use]
    pub const fn round_used(&self, class: Class) -> Budget {
        let index = class.index();
        Budget::new(self.round_bytes[index], self.round_frames[index])
    }

    /// Work already charged in the current round across all classes, including
    /// sent frames and discarded stale items.
    ///
    /// This is a cached sum of the per-class round counters, updated at the
    /// single [`Selected::charge_round`] write site and cleared wherever the
    /// per-class counters are cleared, so it cannot diverge from them.
    #[must_use]
    pub const fn round_work(&self) -> Budget {
        Budget::new(self.round_work_bytes, self.round_work_frames)
    }

    fn check_enqueue(&self, class: Class, bytes: u64) -> Result<Admission, QueueError> {
        if self.write_interrupted {
            return Err(QueueError::WriteInterrupted);
        }
        let limits = self.config.limits(class);
        if limits.frames == 0 {
            return Err(QueueError::DisabledClass);
        }
        if bytes > limits.bytes {
            return Err(QueueError::ItemTooLarge);
        }

        let index = class.index();
        let class_bytes = self.class_bytes[index]
            .checked_add(bytes)
            .ok_or(QueueError::Overflow)?;
        if class_bytes > limits.bytes {
            return Err(QueueError::ClassBytesFull);
        }
        let class_frames = self.class_frames[index]
            .checked_add(1)
            .ok_or(QueueError::Overflow)?;
        if class_frames > limits.frames {
            return Err(QueueError::ClassFramesFull);
        }

        let session_bytes = self
            .bytes_used
            .checked_add(bytes)
            .ok_or(QueueError::Overflow)?;
        if session_bytes > self.config.session.bytes {
            return Err(QueueError::SessionBytesFull);
        }
        let session_frames = self
            .frames_used
            .checked_add(1)
            .ok_or(QueueError::Overflow)?;
        if session_frames > self.config.session.frames {
            return Err(QueueError::SessionFramesFull);
        }

        if class.lane().is_some() {
            let transport_index = Class::Transport.index();
            let app_bytes = self
                .bytes_used
                .checked_sub(self.class_bytes[transport_index])
                .ok_or(QueueError::Overflow)?;
            let next_app_bytes = app_bytes.checked_add(bytes).ok_or(QueueError::Overflow)?;
            if next_app_bytes > self.config.application.bytes {
                return Err(QueueError::ApplicationBytesFull);
            }
            let app_frames = self
                .frames_used
                .checked_sub(self.class_frames[transport_index])
                .ok_or(QueueError::Overflow)?;
            let next_app_frames = app_frames.checked_add(1).ok_or(QueueError::Overflow)?;
            if next_app_frames > self.config.application.frames {
                return Err(QueueError::ApplicationFramesFull);
            }
        }

        Ok(Admission {
            class_bytes,
            class_frames,
            session_bytes,
            session_frames,
        })
    }

    fn pick_class(&mut self) -> Option<Class> {
        if self.class_ready(Class::Transport) {
            return Some(Class::Transport);
        }
        if self.class_ready(Class::Lane(Lane::Revoke)) {
            return Some(Class::Lane(Lane::Revoke));
        }
        let mut index = self.cursor;
        for _ in 0..LANE_COUNT {
            let lane = Lane::ALL[index];
            index = (index + 1) % LANE_COUNT;
            if lane == Lane::Revoke {
                continue;
            }
            let class = Class::Lane(lane);
            if self.class_ready(class) {
                self.cursor = index;
                return Some(class);
            }
        }
        None
    }

    fn class_ready(&self, class: Class) -> bool {
        let index = class.index();
        if self.blocked[index] {
            return false;
        }
        let Some(entry) = self.queues[index].front() else {
            return false;
        };
        if self.config.limits(class).frames == 0 {
            return false;
        }
        let round = self.config.round_limits(class);
        if self.round_frames[index] == 0 {
            return true;
        }
        let Some(next_frames) = self.round_frames[index].checked_add(1) else {
            return false;
        };
        if next_frames > round.frames {
            return false;
        }
        let Some(next_bytes) = self.round_bytes[index].checked_add(entry.bytes) else {
            return false;
        };
        next_bytes <= round.bytes
    }
}

/// A selected whole item that has not yet been committed, aborted, or discarded.
///
/// The guard borrows the queue mutably, which is what enforces one in-flight
/// frame and prevents enqueue/reset while the writer owns the item. Call
/// [`Self::begin_write`] before the first byte of the frame; after that,
/// [`Self::abort`] and [`Self::discard`] return the guard unchanged and only
/// [`Self::commit`] (whole frame written) or a teardown drop are valid. Dropping
/// before [`Self::begin_write`] is an abort: the item stays queued and the class
/// is blocked for the rest of the round. Dropping after `begin_write` without a
/// commit latches [`MuxQueue::write_interrupted`], a terminal state that no new
/// select can pass.
#[derive(Debug)]
pub struct Selected<'a, T> {
    queue: &'a mut MuxQueue<T>,
    class: Class,
    bytes: u64,
    writing: bool,
    done: bool,
}

impl<'a, T> Selected<'a, T> {
    /// Class of the selected item.
    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }

    /// Caller-declared wire bytes of the selected item.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Frame count of one selected item. Always one.
    #[must_use]
    pub const fn frames(&self) -> u64 {
        1
    }

    /// Borrow the item for framing. The item remains owned by the queue.
    #[must_use]
    pub fn item(&self) -> &T {
        self.queue.queues[self.class.index()]
            .front()
            .map(|entry| &entry.item)
            .expect("selected entry must remain at the front of its class queue")
    }

    /// Mark that the first byte of this frame is about to be emitted.
    ///
    /// This is the caller's assertion, not a byte counter. After this call
    /// [`Self::abort`] and [`Self::discard`] fail closed with the guard, so a
    /// partial write cannot be abandoned by this module. Call it before the
    /// first byte, not after.
    pub fn begin_write(&mut self) {
        self.writing = true;
    }

    /// Whether [`Self::begin_write`] has been called.
    #[must_use]
    pub const fn write_started(&self) -> bool {
        self.writing
    }

    /// Commit a frame that has been written in full.
    ///
    /// Removes the item, decrements queue accounting, and charges the round.
    /// Returns the owned item so the caller can drop it after the write. Call
    /// [`Self::begin_write`] before the first byte and this only after the last
    /// byte.
    pub fn commit(mut self) -> T {
        let entry = self.take_entry();
        self.charge_round(entry.bytes);
        entry.item
    }

    /// Remove a stale item before any byte is emitted.
    ///
    /// This is an explicit drop decision: the item is returned to the caller,
    /// queue accounting is decremented exactly once, and the round is charged
    /// so a stale refill cannot evade the round bound. It never grants protocol
    /// credit. After [`Self::begin_write`] this returns `Err(self)` and leaves
    /// the item selected; dropping that guard latches
    /// [`MuxQueue::write_interrupted`].
    pub fn discard(mut self) -> Result<T, Self> {
        if self.writing {
            return Err(self);
        }
        let entry = self.take_entry();
        self.charge_round(entry.bytes);
        Ok(entry.item)
    }

    /// Return a temporarily unready item to the front of its queue.
    ///
    /// No accounting changes. The class is blocked for the rest of the round,
    /// so the same front item cannot spin while other classes wait. Dropping
    /// the guard before [`Self::begin_write`] does the same thing. After
    /// `begin_write` this returns `Err(self)` and leaves the item selected;
    /// dropping that guard latches [`MuxQueue::write_interrupted`].
    pub fn abort(mut self) -> Result<(), Self> {
        if self.writing {
            return Err(self);
        }
        self.done = true;
        self.queue.blocked[self.class.index()] = true;
        Ok(())
    }

    fn charge_round(&mut self, bytes: u64) {
        let index = self.class.index();
        let next_bytes = self.queue.round_bytes[index]
            .checked_add(bytes)
            .expect("round byte quota was checked before selection");
        let next_frames = self.queue.round_frames[index]
            .checked_add(1)
            .expect("round frame quota was checked before selection");
        self.queue.round_bytes[index] = next_bytes;
        self.queue.round_frames[index] = next_frames;
        self.queue.round_work_bytes += bytes;
        self.queue.round_work_frames += 1;
    }

    fn take_entry(&mut self) -> Entry<T> {
        let index = self.class.index();
        let entry = self.queue.queues[index]
            .pop_front()
            .expect("selected entry must remain at the front of its class queue");
        self.queue.class_bytes[index] -= entry.bytes;
        self.queue.class_frames[index] -= 1;
        self.queue.bytes_used -= entry.bytes;
        self.queue.frames_used -= 1;
        self.done = true;
        entry
    }
}

impl<'a, T> Drop for Selected<'a, T> {
    fn drop(&mut self) {
        if !self.done {
            if self.writing {
                self.queue.write_interrupted = true;
                self.queue.round_active = false;
            } else {
                self.queue.blocked[self.class.index()] = true;
            }
        }
    }
}

#[cfg(test)]
mod tests;
