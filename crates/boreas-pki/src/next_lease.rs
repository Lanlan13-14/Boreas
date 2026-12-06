//! Per-address lifecycle of one Boreas Next dynamic `AddressLease`
//! (§6.1.4, §6.2, §6.5 allocator ledger, §6.6 reuse gate, §6.7 N-AD-07/08/10/11).
//!
//! # Scope
//!
//! [`AddressLease`] is the state machine for exactly one IPv4 address in a
//! dynamic pool owned by one Core at one `allocator_epoch`:
//!
//! ```text
//! Free ──ALLOCATE commit──► Committed(ASSIGN not ACKed) ──exact ACK──► Active
//!  ▲                                                                      │
//!  │                                                          expire / release / revoke
//!  │                                                                      ▼
//!  └──────── hold elapsed + cleanup confirmed + tick ───────────── Quarantined
//! ```
//!
//! The caller makes the allocation decision; this module never chooses an
//! address, never signs a lease and never enumerates a free pool.
//!
//! # Deliberately absent
//!
//! - No signing, no `AddressLease` encoding, no `AddressPoolGrant` parsing.
//! - No persistence and no `fsync`. [`AddressLease::record`] is only a snapshot
//!   shape for the separate durable-ledger module. This in-memory machine is
//!   **not** durable and must not be described as one.
//! - No clock: every call takes the caller's already trusted `now`. This file
//!   never reads `SystemTime` or `Instant`.
//! - No network, route install, ARP/ND probing or send-queue operation.
//! - No multi-Core consensus. A dynamic address belongs to its owning Core
//!   (§6.4); nothing here makes two Core ledgers agree, and a lease produced
//!   here may not be reported as globally agreed.
//! - No static-address logic (§6.3). The `StaticAssignment`/permit machine is a
//!   different object; a static activation must wait for
//!   [`AddressLease::is_free`] and must never overwrite an active or
//!   quarantined lease.
//!
//! # Invariants
//!
//! 1. Allowed edges are exactly `Free -> Committed`, `Committed -> Active`
//!    (exact ACK), `Committed/Active -> Quarantined`, and
//!    `Quarantined -> Free`. Nothing skips a phase into `Free`.
//! 2. Expiry, restart, release and revocation never make the address `Free`.
//!    They end in `Quarantined`, and reuse needs both the hold to elapse and
//!    the upper layer's explicit fencing/cleanup confirmations (§6.6).
//! 3. [`AddressLease::is_routable_at`] is `true` only for an `Active` phase
//!    whose current `lease_epoch` was ACKed exactly and whose `expires` is
//!    still ahead. `now == expires` already counts as expired.
//! 4. A refused command changes nothing: state, deadlines and the observed
//!    clock watermark stay as they were.
//! 5. Observed time is monotonic. A `now` earlier than the last accepted
//!    observation is refused with [`LeaseError::ClockWentBackwards`], and
//!    `is_routable_at` fails closed for such a time.
//! 6. Every deadline addition is checked; overflow is refused with the state
//!    left unchanged.
//! 7. A duplicate request is idempotent only for the exact same binding *and*
//!    the same allocation nonce. The same nonce with different data is a
//!    conflict, not a retransmission, and a second session never shares the
//!    address.
//! 8. Each address keeps `highest_allocated`, the greatest `lease_epoch` ever
//!    granted for it. The watermark survives `Free` and `recover`; a new commit
//!    must name a strictly greater sequence, so an old `COMMIT` can never
//!    re-publish a freed address, and sequence exhaustion fails closed.
//! 9. No pre-crash transport revives (§11). `recover` turns every
//!    `Committed`/`Active` frame into `Quarantined` from the recovery decision
//!    time, resets the fencing confirmations and drops the accepted ACK label;
//!    it never returns `Active`, and an old ACK cannot unseal the result.
//!    `acknowledge` never acts on `Quarantined`/`Free`, and only `tick` can
//!    return the address to `Free`.
//!
//! The watermark lives in the machine and in the per-address [`LeaseRecord`],
//! not in the signed binding: §6.1.4's `AddressLease` has no such field, so the
//! issuing module must persist `highest` next to the lease.
//!
//! A `Free` row also keeps `highest` plus the old owner Core and allocator epoch,
//! so a different Core or a newer epoch cannot adopt the address by claiming a
//! restart.
//!
//! # ACK correlation is not a security token
//!
//! [`AckCorrelation`] is a client-chosen opaque label carried next to the exact
//! binding. This module does not issue, persist or verify a server challenge;
//! the label proves nothing and gives no replay protection. Its only role is
//! bookkeeping: the first accepted label is recorded, and a later ACK that
//! repeats the same binding with a *different* label is refused instead of being
//! silently accepted as a duplicate. The signature checked by the caller remains
//! the only proof. A design that needs an assignment challenge must add it as a
//! signed `ASSIGN` field in a separate module; this state machine will not
//! pretend to provide one.
//!
//! # Network boundary
//!
//! [`AllocatorContext`] carries an immutable [`NetId`]. The signed
//! `AddressLease` object (§6.1.4) does not embed a network id, so neither
//! [`AllocationRequest`] nor [`LeaseAck`] can prove which network they came
//! from. The caller must only feed values it verified for `context.net()`; this
//! is a type boundary, not an enforcement. The machine has no way to detect
//! cross-network input and must not be described as if it did. The durable
//! [`LeaseRecord`] frame *does* carry the net id, so [`AddressLease::recover`]
//! can and does refuse a record restored under another network context.
//!
//! # Recommended orchestration (commit before publish)
//!
//! The caller verifies the session/attachment/access context first, then:
//!
//! 1. decides the binding and persists it durably in the ledger module;
//! 2. calls [`AddressLease::commit`] and only then signs and sends `ASSIGN`;
//! 3. verifies the client ACK signature and persists it;
//! 4. calls [`AddressLease::acknowledge`]; only now may the caller install the
//!    address/route, and only now does `is_routable_at` turn `true`.
//!
//! Persisting before publishing is what makes a crash recoverable: a restored
//! `Committed`/`Active` snapshot still owns the address
//! ([`AddressLease::recover`] keeps it out of `Free` and never restores it as
//! `Active`), and [`AddressLease::tick`] frees it only after the recovery hold
//! and fresh fencing confirmations.
//!
//! [`AddressLease::release`] likewise has to be persisted before the lease is
//! announced as gone. Quarantine state is the record that the address is still
//! unusable.
//!
//! # Limits
//!
//! One instance is one address: fixed and bounded, with no collection that grows
//! with traffic. The typed binding is IPv4 ([`LeaseAddress`]); the signed
//! `AddressLease` object also permits IPv6, which is out of scope here. Times are
//! `u64` microseconds and identifiers are 16 bytes. The type is `Send + Sync`,
//! but one address has exactly one driver: sharing a machine between writers is
//! not a supported pattern. Uniqueness across machines is not enforced here;
//! the owning allocator's durable ledger is what keeps one address single-owner.

use std::fmt;
use std::net::Ipv4Addr;

/// Highest overlay Core slot id; matches `crate::MAX_HOME_CORE_ID`.
pub const MAX_CORE_ID: u8 = 16;

macro_rules! fixed_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; 16]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            pub fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<opaque>)"))
            }
        }
    };
}

fixed_id!(
    LeaseId,
    "Identifier of one `AddressLease` object (`lease_id`, §6.1.4)."
);
fixed_id!(
    SessionId,
    "Runtime `SessionBinding` identifier (§5.3). It is not a socket."
);
fixed_id!(
    RequestNonce,
    "Client `ALLOCATE` nonce; identifies one request retransmission."
);
fixed_id!(
    AckCorrelation,
    "Client-chosen opaque ACK label. It proves nothing and is not part of the lease binding."
);
fixed_id!(
    NetId,
    "Verified network identifier from the allocator's immutable context."
);

/// Absolute trusted time in microseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LeaseTime(u64);

impl LeaseTime {
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    pub const fn micros(self) -> u64 {
        self.0
    }

    /// Checked deadline arithmetic. `None` means the caller must fail closed.
    pub fn checked_add(self, span: LeaseDuration) -> Option<Self> {
        self.0.checked_add(span.micros()).map(Self)
    }
}

/// Positive span in trusted microseconds.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LeaseDuration(u64);

impl LeaseDuration {
    /// Rejects zero: no deadline or hold may collapse into "already finished".
    pub const fn from_micros(micros: u64) -> Option<Self> {
        if micros == 0 {
            None
        } else {
            Some(Self(micros))
        }
    }

    pub const fn micros(self) -> u64 {
        self.0
    }
}

/// Overlay Core slot id, `1..=MAX_CORE_ID`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CoreId(u8);

impl CoreId {
    pub const fn new(core: u8) -> Option<Self> {
        if core == 0 || core > MAX_CORE_ID {
            None
        } else {
            Some(Self(core))
        }
    }

    pub const fn id(self) -> u8 {
        self.0
    }
}

/// Durable allocation epoch of the Core that owns a dynamic pool (§6.1.1).
///
/// An allocator with a superseded epoch may report old leases for quarantine but
/// must not allocate or renew them (§6.5, N-AD-10).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AllocatorEpoch(u64);

impl AllocatorEpoch {
    pub const fn new(epoch: u64) -> Option<Self> {
        if epoch >= 1 { Some(Self(epoch)) } else { None }
    }

    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Monotonic lease sequence (`lease_epoch`, §6.1.4), starting at 1.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LeaseEpoch(u64);

impl LeaseEpoch {
    pub const fn new(epoch: u64) -> Option<Self> {
        if epoch >= 1 { Some(Self(epoch)) } else { None }
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    /// The following sequence value, if it is representable.
    pub fn successor(self) -> Option<Self> {
        self.0.checked_add(1).and_then(Self::new)
    }
}

/// One IPv4 address that a dynamic pool may lease.
///
/// `Ipv4Addr` has no primary/secondary alias, so equality is exact. Construction
/// rejects the unspecified address, multicast and the limited broadcast address;
/// pool membership and prefix length are the allocation module's check, not this
/// machine's.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LeaseAddress(Ipv4Addr);

impl LeaseAddress {
    pub fn new(address: Ipv4Addr) -> Result<Self, LeaseError> {
        if address.is_unspecified() || address.is_multicast() || address.is_broadcast() {
            Err(LeaseError::AddressNotLeasable)
        } else {
            Ok(Self(address))
        }
    }

    pub const fn address(self) -> Ipv4Addr {
        self.0
    }
}

impl fmt::Display for LeaseAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Verified allocator context for exactly one dynamic pool.
///
/// This module cannot verify a signature or read a signed directory, so every
/// value here must come from the caller's already verified `AddressPoolGrant`
/// and `CoreOperationalKey` context. Construction is the only validation point;
/// there is no setter and no way to change the identity of a running machine.
/// The [`NetId`] is part of that immutable identity: one machine serves exactly
/// one verified network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocatorContext {
    net: NetId,
    core: CoreId,
    epoch: AllocatorEpoch,
    ack_timeout: LeaseDuration,
    lease_ttl: LeaseDuration,
    hold_floor: LeaseDuration,
    hold_ceiling: LeaseDuration,
}

impl AllocatorContext {
    pub fn new(
        net: NetId,
        core: CoreId,
        epoch: AllocatorEpoch,
        ack_timeout: LeaseDuration,
        lease_ttl: LeaseDuration,
        hold_floor: LeaseDuration,
        hold_ceiling: LeaseDuration,
    ) -> Result<Self, LeaseError> {
        if ack_timeout.micros() > lease_ttl.micros() || hold_floor.micros() > hold_ceiling.micros()
        {
            return Err(LeaseError::InvalidPolicy);
        }
        Ok(Self {
            net,
            core,
            epoch,
            ack_timeout,
            lease_ttl,
            hold_floor,
            hold_ceiling,
        })
    }

    pub const fn net(self) -> NetId {
        self.net
    }

    pub const fn core(self) -> CoreId {
        self.core
    }

    pub const fn epoch(self) -> AllocatorEpoch {
        self.epoch
    }

    pub const fn ack_timeout(self) -> LeaseDuration {
        self.ack_timeout
    }

    pub const fn lease_ttl(self) -> LeaseDuration {
        self.lease_ttl
    }

    pub const fn hold_floor(self) -> LeaseDuration {
        self.hold_floor
    }

    pub const fn hold_ceiling(self) -> LeaseDuration {
        self.hold_ceiling
    }
}

/// One exact dynamic-lease binding: the values an ACK must repeat exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseBinding {
    lease_id: LeaseId,
    session_id: SessionId,
    address: LeaseAddress,
    allocator: CoreId,
    allocator_epoch: AllocatorEpoch,
    lease_epoch: LeaseEpoch,
}

impl LeaseBinding {
    pub const fn new(
        lease_id: LeaseId,
        session_id: SessionId,
        address: LeaseAddress,
        allocator: CoreId,
        allocator_epoch: AllocatorEpoch,
        lease_epoch: LeaseEpoch,
    ) -> Self {
        Self {
            lease_id,
            session_id,
            address,
            allocator,
            allocator_epoch,
            lease_epoch,
        }
    }

    pub const fn lease_id(self) -> LeaseId {
        self.lease_id
    }

    pub const fn session_id(self) -> SessionId {
        self.session_id
    }

    pub const fn address(self) -> LeaseAddress {
        self.address
    }

    pub const fn allocator(self) -> CoreId {
        self.allocator
    }

    pub const fn allocator_epoch(self) -> AllocatorEpoch {
        self.allocator_epoch
    }

    pub const fn lease_epoch(self) -> LeaseEpoch {
        self.lease_epoch
    }
}

/// An `ALLOCATE` request retransmission stamp: the allocator's decided binding
/// plus the client nonce that identifies that one request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocationRequest {
    binding: LeaseBinding,
    nonce: RequestNonce,
}

impl AllocationRequest {
    pub const fn new(binding: LeaseBinding, nonce: RequestNonce) -> Self {
        Self { binding, nonce }
    }

    pub const fn binding(self) -> LeaseBinding {
        self.binding
    }

    pub const fn nonce(self) -> RequestNonce {
        self.nonce
    }
}

/// A client `ACK`, after the caller verified its signature.
///
/// The fields are the exact binding (`lease_id`, `lease_epoch`, `session_id`,
/// `address`) plus a client-chosen [`AckCorrelation`]. The correlation is not a
/// challenge, a capability or a replay guard; the caller's signature check is the
/// only proof. The machine records the first accepted correlation and refuses a
/// later ACK for the same binding that carries a different one, so a
/// retransmission cannot silently swap it. An ACK proves the client received and
/// accepted the lease; it does **not** prove that a route was installed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseAck {
    lease_id: LeaseId,
    lease_epoch: LeaseEpoch,
    session_id: SessionId,
    address: LeaseAddress,
    correlation: AckCorrelation,
}

impl LeaseAck {
    pub const fn new(
        lease_id: LeaseId,
        lease_epoch: LeaseEpoch,
        session_id: SessionId,
        address: LeaseAddress,
        correlation: AckCorrelation,
    ) -> Self {
        Self {
            lease_id,
            lease_epoch,
            session_id,
            address,
            correlation,
        }
    }

    pub const fn lease_id(self) -> LeaseId {
        self.lease_id
    }

    pub const fn lease_epoch(self) -> LeaseEpoch {
        self.lease_epoch
    }

    pub const fn session_id(self) -> SessionId {
        self.session_id
    }

    pub const fn address(self) -> LeaseAddress {
        self.address
    }

    pub const fn correlation(self) -> AckCorrelation {
        self.correlation
    }
}

/// Why a live lease stopped being routable before its own expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseCause {
    /// The client sent `RELEASE`.
    ClientRelease,
    /// A Core `REVOKE` ended the lease.
    CoreRevoke,
    /// The session or attachment closed durably.
    SessionClosed,
}

/// Why an address entered `Quarantined`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineReason {
    /// No exact ACK arrived before `ack_deadline` (§6.2).
    AckTimeout,
    /// `now >= expires` arrived before a renewal.
    Expired,
    /// The lease ended explicitly; the cause is preserved for the ledger.
    Released(ReleaseCause),
    /// A restart found a pre-crash live frame. The old session/attachment is
    /// dead (§11), so the address is held for the recovery-time hold and every
    /// fencing fact must be confirmed again on this machine.
    Recovered,
}

/// One independent fencing/cleanup fact that the upper layer must confirm
/// before a quarantined address may be reused (§6.6).
///
/// This machine cannot observe sockets, routes or queues. It only records the
/// caller's attestation; a missing item keeps the address out of `Free`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CleanupItem {
    /// The old session/attachment is durably closed.
    SessionClosed,
    /// Every route for the address is withdrawn or its epoch is invalid.
    RouteWithdrawn,
    /// The old send queue holds no packet for the address.
    SendQueueDrained,
    /// No pending ACK/recovery window still references the lease.
    AckWindowClosed,
}

/// Monotonic set of confirmed cleanup facts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CleanupProgress {
    session_closed: bool,
    route_withdrawn: bool,
    send_queue_drained: bool,
    ack_window_closed: bool,
}

impl CleanupProgress {
    /// Stable bitmask for a durable adapter: session, route, queue, ACK window
    /// are bits 0..3 respectively. Decoding this value does not attest cleanup;
    /// the adapter must trust the committed ledger and reject unknown bits.
    pub const fn from_mask(mask: u8) -> Option<Self> {
        if mask & !0x0f != 0 {
            return None;
        }
        Some(Self {
            session_closed: mask & 1 != 0,
            route_withdrawn: mask & 2 != 0,
            send_queue_drained: mask & 4 != 0,
            ack_window_closed: mask & 8 != 0,
        })
    }

    pub const fn mask(self) -> u8 {
        (self.session_closed as u8)
            | ((self.route_withdrawn as u8) << 1)
            | ((self.send_queue_drained as u8) << 2)
            | ((self.ack_window_closed as u8) << 3)
    }

    pub const fn none() -> Self {
        Self {
            session_closed: false,
            route_withdrawn: false,
            send_queue_drained: false,
            ack_window_closed: false,
        }
    }

    pub fn has(self, item: CleanupItem) -> bool {
        match item {
            CleanupItem::SessionClosed => self.session_closed,
            CleanupItem::RouteWithdrawn => self.route_withdrawn,
            CleanupItem::SendQueueDrained => self.send_queue_drained,
            CleanupItem::AckWindowClosed => self.ack_window_closed,
        }
    }

    pub fn is_complete(self) -> bool {
        self.session_closed
            && self.route_withdrawn
            && self.send_queue_drained
            && self.ack_window_closed
    }

    fn mark(&mut self, item: CleanupItem) {
        match item {
            CleanupItem::SessionClosed => self.session_closed = true,
            CleanupItem::RouteWithdrawn => self.route_withdrawn = true,
            CleanupItem::SendQueueDrained => self.send_queue_drained = true,
            CleanupItem::AckWindowClosed => self.ack_window_closed = true,
        }
    }
}

/// Whether the current lease sequence carries an accepted client ACK.
///
/// [`AckRecord::Confirmed`] holds the first accepted [`AckCorrelation`] for this
/// sequence. A repeat ACK must repeat the same label; the label is bookkeeping,
/// not proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckRecord {
    /// No exact ACK has been accepted for the current sequence.
    Unconfirmed,
    /// One exact ACK was accepted; the label cannot silently change.
    Confirmed(AckCorrelation),
}

impl AckRecord {
    pub fn is_confirmed(self) -> bool {
        matches!(self, Self::Confirmed(_))
    }

    pub fn correlation(self) -> Option<AckCorrelation> {
        match self {
            Self::Confirmed(correlation) => Some(correlation),
            Self::Unconfirmed => None,
        }
    }
}

/// Phase of a live (non-`Free`) lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeasePhase {
    /// `COMMITTED` in the ledger: ASSIGN may or may not have been sent, and the
    /// address is not routable. This phase owns the address until an exact ACK,
    /// the `ack_deadline` or an explicit release.
    Committed { ack_deadline: LeaseTime },
    /// The address may be routable while the sequence's [`AckRecord`] is
    /// `Confirmed` and `expires` is still ahead. A renewal produces a new
    /// sequence with `AckRecord::Unconfirmed` until its own exact ACK arrives.
    Active { expires: LeaseTime },
    /// The address is held out of the free set until both `until` has passed and
    /// `cleanup` is complete (§6.6).
    Quarantined {
        until: LeaseTime,
        reason: QuarantineReason,
        cleanup: CleanupProgress,
    },
}

/// One live lease frame. Persistence of this frame belongs to another module.
///
/// `ack` is `Confirmed` only for a sequence that went through
/// [`AddressLease::acknowledge`]; a `Committed` frame must be `Unconfirmed`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseSnapshot {
    pub binding: LeaseBinding,
    pub request: RequestNonce,
    pub phase: LeasePhase,
    pub ack: AckRecord,
}

/// Address-wide durable snapshot. `live == None` means `Free`.
///
/// `owner`/`owner_epoch` identify the Core and allocator epoch that wrote the
/// row. They are present even while `Free`, so another Core or a newer epoch
/// cannot adopt the address by pretending to be a restart.
///
/// `highest` is the address watermark: it must be present and equal to the live
/// `lease_epoch` whenever `live` is `Some`, and it is retained while `Free`.
///
/// This is a data shape only. [`AddressLease::record`] produces it and
/// [`AddressLease::recover`] validates it; fsync, checksums and crash ordering
/// are the separate ledger module's responsibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseRecord {
    pub net: NetId,
    pub owner: CoreId,
    pub owner_epoch: AllocatorEpoch,
    pub address: LeaseAddress,
    pub observed: LeaseTime,
    /// Greatest `lease_epoch` ever granted for this address; retained while
    /// `Free` so a stale `COMMIT` cannot re-publish the address.
    pub highest: Option<LeaseEpoch>,
    pub live: Option<LeaseSnapshot>,
}

/// Complete per-address state, suitable for reporting and tests.
///
/// This view is derived from the machine and cannot be written back. It exists
/// so a caller can report `Free`, the ACK deadline, the expiry, the quarantine
/// deadline and the cleanup progress without reaching into private fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseState {
    /// No lease owns the address.
    Free,
    /// ASSIGN was decided but not ACKed. Never routable.
    Committed {
        binding: LeaseBinding,
        ack_deadline: LeaseTime,
    },
    /// ACKed lease. Routable only while `acknowledged` and `expires` allow.
    Active {
        binding: LeaseBinding,
        expires: LeaseTime,
        acknowledged: bool,
    },
    /// Held out of reuse until the hold and the fencing/cleanup gate pass.
    Quarantined {
        binding: LeaseBinding,
        until: LeaseTime,
        reason: QuarantineReason,
        cleanup: CleanupProgress,
    },
}

/// Result of [`AddressLease::commit`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    /// The address is now `Committed`; `ASSIGN` must not be published before it
    /// is durable.
    Committed,
    /// The exact same request was already `Committed`; nothing changed.
    AlreadyCommitted,
    /// The exact same request is already `Active`; the lease may be re-sent.
    AlreadyActive,
}

/// Result of [`AddressLease::acknowledge`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckOutcome {
    /// The first exact ACK moved `Committed` to `Active`.
    Activated,
    /// The exact ACK confirmed a renewed sequence.
    RenewalConfirmed,
    /// The same confirmation, with the same accepted label, arrived again.
    AlreadyConfirmed,
}

/// Result of [`AddressLease::confirm_cleanup`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupOutcome {
    /// The fact was newly recorded.
    Recorded,
    /// The fact was already recorded.
    AlreadyRecorded,
    /// This fact completed the set; `tick` may now free the address if the hold
    /// has also elapsed.
    Complete,
}

/// Result of [`AddressLease::tick`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TickOutcome {
    /// No deadline had elapsed, or a quarantine gate is still open.
    Unchanged,
    /// A `Committed` or `Active` lease became `Quarantined`.
    Quarantined {
        reason: QuarantineReason,
        until: LeaseTime,
    },
    /// The quarantine gate closed and the address became `Free`.
    Freed,
}

/// Refusal codes are the stable classification for logs and tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseError {
    /// The allocator policy is contradictory (ACK timeout after the TTL, or a
    /// hold floor above its ceiling).
    InvalidPolicy,
    /// The address cannot be leased at all (unspecified, multicast, broadcast).
    AddressNotLeasable,
    /// The request or ACK names a different address than this machine owns.
    AddressMismatch,
    /// The binding names a different allocator Core.
    WrongAllocator,
    /// The recovered record belongs to another network than the allocator
    /// context. (Lease requests/ACKs carry no net id, so that path stays a
    /// documented caller boundary.)
    WrongNetwork,
    /// The binding or recovery context has an older/newer allocator epoch.
    AllocatorEpochStale,
    /// No lease currently owns the address.
    NotLeased,
    /// The address is already held by another lease or another request of the
    /// same session (`ADDRESS_HELD`).
    AddressHeld,
    /// A second session tried to use a lease of the first session
    /// (`LEASE_BOUND_TO_OTHER_SESSION`).
    LeaseBoundToOtherSession,
    /// The same allocation nonce was reused with different data
    /// (`LEASE_REQUEST_CONFLICT`). It is not a retransmission.
    DuplicateRequestConflict,
    /// The address is quarantined; it cannot be committed.
    LeaseQuarantined,
    /// The lease is already quarantined.
    AlreadyQuarantined,
    /// `now >= expires` already ended this lease.
    LeaseExpired,
    /// A renewal was attempted before the lease was `Active`.
    NotActive,
    /// The ACK names another `lease_id`.
    AckLeaseMismatch,
    /// The ACK names another session.
    AckSessionMismatch,
    /// The ACK names another address.
    AckAddressMismatch,
    /// The ACK confirms an older `lease_epoch`.
    AckEpochStale,
    /// The ACK confirms an epoch the allocator never issued.
    AckEpochAhead,
    /// The ACK arrived at or after `ack_deadline`; `tick` will quarantine.
    AckAfterDeadline,
    /// The ACK repeats the exact binding with a different correlation label than
    /// the one already accepted. The label never changes silently.
    AckCorrelationMismatch,
    /// A new commit named a `lease_epoch` that is not above the address's
    /// highest already-granted sequence.
    LeaseEpochReused,
    /// A renewal named the current or an older `lease_epoch` instead of exactly
    /// the next sequence.
    LeaseEpochStale,
    /// A renewal skipped one or more `lease_epoch` values.
    LeaseEpochAhead,
    /// A recovered record is internally impossible: missing or contradictory
    /// sequence watermark, or a confirmed ACK before any ACK could exist.
    InvalidRecord,
    /// The requested hold is outside the allocator's `[floor, ceiling]`.
    HoldOutOfRange,
    /// Cleanup facts are only accepted while `Quarantined`.
    NotQuarantined,
    /// `now` is earlier than the last accepted observation.
    ClockWentBackwards,
    /// A checked deadline computation overflowed.
    DeadlineOverflow,
    /// No higher lease sequence can be minted (renewal or exhaustion).
    EpochOverflow,
}

impl LeaseError {
    /// Stable, log-safe classification code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidPolicy => "LEASE_POLICY_INVALID",
            Self::AddressNotLeasable => "LEASE_ADDRESS_NOT_LEASABLE",
            Self::AddressMismatch => "LEASE_ADDRESS_MISMATCH",
            Self::WrongAllocator => "LEASE_WRONG_ALLOCATOR",
            Self::WrongNetwork => "LEASE_WRONG_NETWORK",
            Self::AllocatorEpochStale => "ALLOCATOR_EPOCH_STALE",
            Self::NotLeased => "LEASE_NOT_LEASED",
            Self::AddressHeld => "ADDRESS_HELD",
            Self::LeaseBoundToOtherSession => "LEASE_BOUND_TO_OTHER_SESSION",
            Self::DuplicateRequestConflict => "LEASE_REQUEST_CONFLICT",
            Self::LeaseQuarantined => "LEASE_QUARANTINED",
            Self::AlreadyQuarantined => "LEASE_ALREADY_QUARANTINED",
            Self::LeaseExpired => "LEASE_EXPIRED",
            Self::NotActive => "LEASE_NOT_ACTIVE",
            Self::AckLeaseMismatch => "ACK_LEASE_MISMATCH",
            Self::AckSessionMismatch => "ACK_SESSION_MISMATCH",
            Self::AckAddressMismatch => "ACK_ADDRESS_MISMATCH",
            Self::AckEpochStale => "ACK_LEASE_EPOCH_STALE",
            Self::AckEpochAhead => "ACK_LEASE_EPOCH_AHEAD",
            Self::AckAfterDeadline => "ACK_AFTER_DEADLINE",
            Self::AckCorrelationMismatch => "ACK_CORRELATION_MISMATCH",
            Self::LeaseEpochReused => "LEASE_EPOCH_REUSED",
            Self::LeaseEpochStale => "LEASE_EPOCH_STALE",
            Self::LeaseEpochAhead => "LEASE_EPOCH_AHEAD",
            Self::InvalidRecord => "LEASE_RECORD_INVALID",
            Self::HoldOutOfRange => "LEASE_HOLD_OUT_OF_RANGE",
            Self::NotQuarantined => "LEASE_NOT_QUARANTINED",
            Self::ClockWentBackwards => "CLOCK_WENT_BACKWARDS",
            Self::DeadlineOverflow => "DEADLINE_OVERFLOW",
            Self::EpochOverflow => "LEASE_EPOCH_OVERFLOW",
        }
    }
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for LeaseError {}

/// Allocator-side lifecycle of exactly one dynamic IPv4 address.
///
/// The instance is not `Clone` and exposes no mutable state, so the only ways to
/// change it are the validated transitions below. See the module documentation
/// for what this type deliberately does not do.
#[derive(Debug)]
pub struct AddressLease {
    context: AllocatorContext,
    address: LeaseAddress,
    live: Option<LeaseSnapshot>,
    highest: Option<LeaseEpoch>,
    observed: LeaseTime,
}

impl AddressLease {
    /// Private transactional copy; never exposed as a second allocator writer.
    #[cfg(feature = "openssl-backend")]
    pub(crate) fn staged_copy(&self) -> Self {
        Self {
            context: self.context,
            address: self.address,
            live: self.live,
            highest: self.highest,
            observed: self.observed,
        }
    }

    /// Creates the machine in `Free`, with `now` as the initial clock floor.
    ///
    /// This constructor starts with no allocation history (watermark empty). It
    /// is only for an address that has never been leased. Restart or any other
    /// recovery of a used address must go through [`Self::recover`], which
    /// carries the sequence watermark; using `new` there would forget it and let
    /// an old `COMMIT` re-publish the address.
    pub fn new(context: AllocatorContext, address: LeaseAddress, now: LeaseTime) -> Self {
        Self {
            context,
            address,
            live: None,
            highest: None,
            observed: now,
        }
    }

    /// The one address this machine owns.
    pub const fn address(&self) -> LeaseAddress {
        self.address
    }

    /// The verified allocator context fixed at construction.
    pub const fn context(&self) -> AllocatorContext {
        self.context
    }

    /// Latest accepted observation. Passing an earlier `now` fails closed.
    pub const fn observed_at(&self) -> LeaseTime {
        self.observed
    }

    /// Greatest `lease_epoch` ever granted for this address, if any.
    ///
    /// Retained while `Free`: a new commit must name a strictly greater sequence.
    pub const fn highest_allocated(&self) -> Option<LeaseEpoch> {
        self.highest
    }

    /// Exact binding of the current lease, if any.
    pub fn binding(&self) -> Option<LeaseBinding> {
        self.live.map(|live| live.binding)
    }

    pub fn state(&self) -> LeaseState {
        let Some(live) = self.live else {
            return LeaseState::Free;
        };
        match live.phase {
            LeasePhase::Committed { ack_deadline } => LeaseState::Committed {
                binding: live.binding,
                ack_deadline,
            },
            LeasePhase::Active { expires } => LeaseState::Active {
                binding: live.binding,
                expires,
                acknowledged: live.ack.is_confirmed(),
            },
            LeasePhase::Quarantined {
                until,
                reason,
                cleanup,
            } => LeaseState::Quarantined {
                binding: live.binding,
                until,
                reason,
                cleanup,
            },
        }
    }

    pub fn is_free(&self) -> bool {
        self.live.is_none()
    }

    /// `true` only for an exactly ACKed, unexpired `Active` lease.
    ///
    /// Returns `false` in `Free`, `Committed` and `Quarantined`, at or after
    /// `expires` (`now == expires` is expired), for a renewal sequence that has
    /// not been ACKed yet, and when `now` is earlier than the last accepted
    /// observation.
    pub fn is_routable_at(&self, now: LeaseTime) -> bool {
        if now < self.observed {
            return false;
        }
        let Some(live) = self.live else {
            return false;
        };
        let LeasePhase::Active { expires } = live.phase else {
            return false;
        };
        live.ack.is_confirmed() && now < expires
    }

    /// Records the allocator's decision that this address is now `COMMITTED`.
    ///
    /// Must be called after the durable ledger write and before signing or
    /// sending `ASSIGN`; the address is not routable until an exact ACK. For a
    /// new lease the binding's `lease_epoch` must be strictly above
    /// [`Self::highest_allocated`], so an old `COMMIT` cannot re-publish a freed
    /// address. An exact retransmission of the live lease stays idempotent.
    pub fn commit(
        &mut self,
        request: AllocationRequest,
        now: LeaseTime,
    ) -> Result<CommitOutcome, LeaseError> {
        self.check_clock(now)?;
        let binding = request.binding();
        if binding.address() != self.address {
            return Err(LeaseError::AddressMismatch);
        }
        self.check_allocator(binding)?;
        match self.live {
            None => {
                // A new sequence must be strictly above the address watermark.
                // This keeps a stale COMMIT from re-publishing a freed address
                // and fails closed once no sequence is left.
                if let Some(highest) = self.highest {
                    if highest.value() == u64::MAX {
                        return Err(LeaseError::EpochOverflow);
                    }
                    if binding.lease_epoch().value() <= highest.value() {
                        return Err(LeaseError::LeaseEpochReused);
                    }
                }
                let ack_deadline = now
                    .checked_add(self.context.ack_timeout())
                    .ok_or(LeaseError::DeadlineOverflow)?;
                self.live = Some(LeaseSnapshot {
                    binding,
                    request: request.nonce(),
                    phase: LeasePhase::Committed { ack_deadline },
                    ack: AckRecord::Unconfirmed,
                });
                self.highest = Some(binding.lease_epoch());
                self.observed = now;
                Ok(CommitOutcome::Committed)
            }
            Some(live) => {
                // A quarantined address is never committed, not even by an exact
                // retransmission: the old lease is dead and must be reclaimed.
                if matches!(live.phase, LeasePhase::Quarantined { .. }) {
                    return Err(LeaseError::LeaseQuarantined);
                }
                if live.binding == binding && live.request == request.nonce() {
                    let outcome = match live.phase {
                        LeasePhase::Committed { .. } => CommitOutcome::AlreadyCommitted,
                        LeasePhase::Active { .. } => CommitOutcome::AlreadyActive,
                        LeasePhase::Quarantined { .. } => return Err(LeaseError::LeaseQuarantined),
                    };
                    self.observed = now;
                    return Ok(outcome);
                }
                if live.request == request.nonce() {
                    return Err(LeaseError::DuplicateRequestConflict);
                }
                if live.binding.session_id() != binding.session_id() {
                    return Err(LeaseError::LeaseBoundToOtherSession);
                }
                Err(LeaseError::AddressHeld)
            }
        }
    }

    /// Applies a client ACK that the caller already verified.
    ///
    /// The ACK must repeat the exact `lease_id`, `lease_epoch`, `session_id` and
    /// `address`. Only this transition makes a lease routable. An ACK at or after
    /// `ack_deadline` is refused and changes nothing; [`Self::tick`] then moves
    /// the lease to `Quarantined`. A retransmission must also repeat the label
    /// already accepted for this sequence; a different label is refused with
    /// [`LeaseError::AckCorrelationMismatch`] and changes nothing. The label is
    /// bookkeeping only, never proof.
    pub fn acknowledge(&mut self, ack: LeaseAck, now: LeaseTime) -> Result<AckOutcome, LeaseError> {
        self.check_clock(now)?;
        let Some(live) = self.live else {
            return Err(LeaseError::NotLeased);
        };
        if ack.lease_id() != live.binding.lease_id() {
            return Err(LeaseError::AckLeaseMismatch);
        }
        if ack.session_id() != live.binding.session_id() {
            return Err(LeaseError::AckSessionMismatch);
        }
        if ack.address() != live.binding.address() {
            return Err(LeaseError::AckAddressMismatch);
        }
        if ack.lease_epoch() != live.binding.lease_epoch() {
            return if ack.lease_epoch() < live.binding.lease_epoch() {
                Err(LeaseError::AckEpochStale)
            } else {
                Err(LeaseError::AckEpochAhead)
            };
        }
        match live.phase {
            LeasePhase::Committed { ack_deadline } => {
                if now >= ack_deadline {
                    return Err(LeaseError::AckAfterDeadline);
                }
                let expires = now
                    .checked_add(self.context.lease_ttl())
                    .ok_or(LeaseError::DeadlineOverflow)?;
                self.live = Some(LeaseSnapshot {
                    phase: LeasePhase::Active { expires },
                    ack: AckRecord::Confirmed(ack.correlation()),
                    ..live
                });
                self.observed = now;
                Ok(AckOutcome::Activated)
            }
            LeasePhase::Active { expires } => {
                if now >= expires {
                    return Err(LeaseError::LeaseExpired);
                }
                match live.ack {
                    AckRecord::Confirmed(accepted) => {
                        // A retransmission must repeat the accepted label; it
                        // must not silently replace it.
                        if accepted != ack.correlation() {
                            return Err(LeaseError::AckCorrelationMismatch);
                        }
                        self.observed = now;
                        Ok(AckOutcome::AlreadyConfirmed)
                    }
                    AckRecord::Unconfirmed => {
                        self.live = Some(LeaseSnapshot {
                            phase: LeasePhase::Active { expires },
                            ack: AckRecord::Confirmed(ack.correlation()),
                            ..live
                        });
                        self.observed = now;
                        Ok(AckOutcome::RenewalConfirmed)
                    }
                }
            }
            LeasePhase::Quarantined { .. } => Err(LeaseError::LeaseQuarantined),
        }
    }

    /// Renews an `Active` lease to exactly the next `lease_epoch`.
    ///
    /// The session, address and allocator must match exactly. The renewed
    /// sequence is **not** routable until its own exact ACK arrives, so a renewal
    /// never publishes unacknowledged ownership. A sequence that is not exactly
    /// the current `lease_epoch`'s successor is refused with
    /// [`LeaseError::LeaseEpochStale`] (current or older) or
    /// [`LeaseError::LeaseEpochAhead`] (skipped one or more values). A successful
    /// renewal advances [`Self::highest_allocated`] to the new sequence.
    pub fn renew(
        &mut self,
        binding: LeaseBinding,
        now: LeaseTime,
    ) -> Result<LeaseTime, LeaseError> {
        self.check_clock(now)?;
        let Some(live) = self.live else {
            return Err(LeaseError::NotLeased);
        };
        if binding.address() != self.address {
            return Err(LeaseError::AddressMismatch);
        }
        self.check_allocator(binding)?;
        if binding.session_id() != live.binding.session_id() {
            return Err(LeaseError::LeaseBoundToOtherSession);
        }
        let expected = live
            .binding
            .lease_epoch()
            .successor()
            .ok_or(LeaseError::EpochOverflow)?;
        if binding.lease_epoch() != expected {
            return if binding.lease_epoch() <= live.binding.lease_epoch() {
                Err(LeaseError::LeaseEpochStale)
            } else {
                Err(LeaseError::LeaseEpochAhead)
            };
        }
        match live.phase {
            LeasePhase::Active { expires } => {
                if now >= expires {
                    return Err(LeaseError::LeaseExpired);
                }
                let next_expires = now
                    .checked_add(self.context.lease_ttl())
                    .ok_or(LeaseError::DeadlineOverflow)?;
                self.live = Some(LeaseSnapshot {
                    binding,
                    phase: LeasePhase::Active {
                        expires: next_expires,
                    },
                    ack: AckRecord::Unconfirmed,
                    ..live
                });
                self.highest = Some(binding.lease_epoch());
                self.observed = now;
                Ok(next_expires)
            }
            LeasePhase::Committed { .. } => Err(LeaseError::NotActive),
            LeasePhase::Quarantined { .. } => Err(LeaseError::LeaseQuarantined),
        }
    }

    /// Ends a `Committed` or `Active` lease. It only ever enters `Quarantined`.
    ///
    /// `hold` must lie within the allocator's `[hold_floor, hold_ceiling]`; it is
    /// the minimum time the address stays out of reuse in addition to the
    /// fencing/cleanup gate. The caller must persist the resulting quarantine
    /// record before announcing that the lease is gone.
    pub fn release(
        &mut self,
        cause: ReleaseCause,
        hold: LeaseDuration,
        now: LeaseTime,
    ) -> Result<LeaseTime, LeaseError> {
        self.check_clock(now)?;
        if hold.micros() < self.context.hold_floor().micros()
            || hold.micros() > self.context.hold_ceiling().micros()
        {
            return Err(LeaseError::HoldOutOfRange);
        }
        let Some(live) = self.live else {
            return Err(LeaseError::NotLeased);
        };
        match live.phase {
            LeasePhase::Committed { .. } | LeasePhase::Active { .. } => {
                let until = now.checked_add(hold).ok_or(LeaseError::DeadlineOverflow)?;
                self.live = Some(LeaseSnapshot {
                    phase: LeasePhase::Quarantined {
                        until,
                        reason: QuarantineReason::Released(cause),
                        cleanup: CleanupProgress::none(),
                    },
                    ..live
                });
                self.observed = now;
                Ok(until)
            }
            LeasePhase::Quarantined { .. } => Err(LeaseError::AlreadyQuarantined),
        }
    }

    /// Records one fencing/cleanup fact while the address is `Quarantined`.
    ///
    /// The set only grows; a repeated fact is idempotent. Recording the last
    /// fact does not free the address by itself: [`Self::tick`] must also see the
    /// hold elapsed.
    pub fn confirm_cleanup(
        &mut self,
        item: CleanupItem,
        now: LeaseTime,
    ) -> Result<CleanupOutcome, LeaseError> {
        self.check_clock(now)?;
        let Some(live) = self.live else {
            return Err(LeaseError::NotLeased);
        };
        let LeasePhase::Quarantined {
            until,
            reason,
            mut cleanup,
        } = live.phase
        else {
            return Err(LeaseError::NotQuarantined);
        };
        if cleanup.has(item) {
            self.observed = now;
            return Ok(CleanupOutcome::AlreadyRecorded);
        }
        cleanup.mark(item);
        let complete = cleanup.is_complete();
        self.live = Some(LeaseSnapshot {
            phase: LeasePhase::Quarantined {
                until,
                reason,
                cleanup,
            },
            ..live
        });
        self.observed = now;
        Ok(if complete {
            CleanupOutcome::Complete
        } else {
            CleanupOutcome::Recorded
        })
    }

    /// Applies the deadlines that have elapsed up to trusted `now`.
    ///
    /// `Committed` past `ack_deadline` and `Active` at/after `expires` become
    /// `Quarantined`. `Quarantined` becomes `Free` only when both `until` has
    /// passed and every cleanup fact is confirmed. A refused transition (clock
    /// regression or an overflow while computing the quarantine deadline) leaves
    /// the state unchanged; an accepted tick advances the observed watermark.
    pub fn tick(&mut self, now: LeaseTime) -> Result<TickOutcome, LeaseError> {
        self.check_clock(now)?;
        let outcome = match self.live {
            None => TickOutcome::Unchanged,
            Some(live) => match live.phase {
                LeasePhase::Committed { ack_deadline } if now >= ack_deadline => {
                    let until = self.enter_quarantine(now, QuarantineReason::AckTimeout)?;
                    TickOutcome::Quarantined {
                        reason: QuarantineReason::AckTimeout,
                        until,
                    }
                }
                LeasePhase::Active { expires } if now >= expires => {
                    let until = self.enter_quarantine(now, QuarantineReason::Expired)?;
                    TickOutcome::Quarantined {
                        reason: QuarantineReason::Expired,
                        until,
                    }
                }
                LeasePhase::Quarantined { until, cleanup, .. }
                    if now >= until && cleanup.is_complete() =>
                {
                    self.live = None;
                    TickOutcome::Freed
                }
                _ => TickOutcome::Unchanged,
            },
        };
        self.observed = now;
        Ok(outcome)
    }

    /// Snapshot for the separate durable ledger. Producing it is not a commit.
    pub fn record(&self) -> LeaseRecord {
        LeaseRecord {
            net: self.context.net(),
            owner: self.context.core(),
            owner_epoch: self.context.epoch(),
            address: self.address,
            observed: self.observed,
            highest: self.highest,
            live: self.live,
        }
    }

    /// Rebuilds a machine from a ledger snapshot without freeing anything.
    ///
    /// `now` must not be earlier than the recorded observation. A record whose
    /// net id or old owner (Core + allocator epoch) is not this context's is
    /// refused: another Core or a newer epoch may not adopt the address by
    /// pretending to be a restart, and that check also covers `Free` rows.
    ///
    /// §11: the old transport is dead. A pre-crash `Committed` or `Active` frame
    /// is therefore **not** restored as usable: it keeps its old binding and the
    /// address watermark but enters `Quarantined` with
    /// [`QuarantineReason::Recovered`], a checked `now + hold_floor` deadline and
    /// empty [`CleanupProgress`]. A frame that was already `Quarantined` keeps
    /// its recorded `until`, but also has to re-confirm every fencing fact. All
    /// restored frames drop the accepted ACK label, so an old ACK can never
    /// unseal them; [`Self::acknowledge`] only ever acts on `Committed`/`Active`.
    /// Only [`Self::tick`] can return the address to `Free`, and `highest` is
    /// retained so a later `commit` needs a strictly higher sequence.
    ///
    /// The record is trusted only as far as the durable ledger is: no allocation
    /// proof is re-derived from it. Internally impossible records (a live lease
    /// that is not the address's highest sequence, a missing watermark, a binding
    /// whose owner disagrees with the row, or a confirmed ACK on a `Committed`
    /// phase) are refused with [`LeaseError::InvalidRecord`].
    pub fn recover(
        record: LeaseRecord,
        context: AllocatorContext,
        now: LeaseTime,
    ) -> Result<Self, LeaseError> {
        if now < record.observed {
            return Err(LeaseError::ClockWentBackwards);
        }
        if record.net != context.net() {
            return Err(LeaseError::WrongNetwork);
        }
        if record.owner != context.core() {
            return Err(LeaseError::WrongAllocator);
        }
        if record.owner_epoch != context.epoch() {
            return Err(LeaseError::AllocatorEpochStale);
        }
        let mut live = record.live;
        if let Some(snapshot) = live {
            let Some(highest) = record.highest else {
                return Err(LeaseError::InvalidRecord);
            };
            if snapshot.binding.address() != record.address {
                return Err(LeaseError::AddressMismatch);
            }
            if snapshot.binding.allocator() != record.owner
                || snapshot.binding.allocator_epoch() != record.owner_epoch
            {
                return Err(LeaseError::InvalidRecord);
            }
            if snapshot.binding.lease_epoch() != highest {
                return Err(LeaseError::InvalidRecord);
            }
            if matches!(snapshot.phase, LeasePhase::Committed { .. }) && snapshot.ack.is_confirmed()
            {
                return Err(LeaseError::InvalidRecord);
            }
            // The old session/attachment cannot be revived (§11): hold the
            // address from this decision time and require fresh fencing.
            let phase = match snapshot.phase {
                LeasePhase::Committed { .. } | LeasePhase::Active { .. } => {
                    let until = now
                        .checked_add(context.hold_floor())
                        .ok_or(LeaseError::DeadlineOverflow)?;
                    LeasePhase::Quarantined {
                        until,
                        reason: QuarantineReason::Recovered,
                        cleanup: CleanupProgress::none(),
                    }
                }
                LeasePhase::Quarantined { until, reason, .. } => LeasePhase::Quarantined {
                    until,
                    reason,
                    cleanup: CleanupProgress::none(),
                },
            };
            live = Some(LeaseSnapshot {
                binding: snapshot.binding,
                request: snapshot.request,
                phase,
                ack: AckRecord::Unconfirmed,
            });
        }
        Ok(Self {
            context,
            address: record.address,
            live,
            highest: record.highest,
            observed: now,
        })
    }

    fn check_clock(&self, now: LeaseTime) -> Result<(), LeaseError> {
        if now < self.observed {
            Err(LeaseError::ClockWentBackwards)
        } else {
            Ok(())
        }
    }

    fn check_allocator(&self, binding: LeaseBinding) -> Result<(), LeaseError> {
        if binding.allocator() != self.context.core() {
            return Err(LeaseError::WrongAllocator);
        }
        if binding.allocator_epoch() != self.context.epoch() {
            return Err(LeaseError::AllocatorEpochStale);
        }
        Ok(())
    }

    /// Moves the current live lease into quarantine with the allocator's floor
    /// hold. Computes the deadline before mutating, so overflow is fail-closed.
    fn enter_quarantine(
        &mut self,
        now: LeaseTime,
        reason: QuarantineReason,
    ) -> Result<LeaseTime, LeaseError> {
        let until = now
            .checked_add(self.context.hold_floor())
            .ok_or(LeaseError::DeadlineOverflow)?;
        let Some(live) = self.live else {
            return Err(LeaseError::NotLeased);
        };
        self.live = Some(LeaseSnapshot {
            phase: LeasePhase::Quarantined {
                until,
                reason,
                cleanup: CleanupProgress::none(),
            },
            ..live
        });
        Ok(until)
    }
}

#[cfg(test)]
mod tests;
