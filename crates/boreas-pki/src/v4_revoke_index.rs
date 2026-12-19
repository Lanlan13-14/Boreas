//! Boreas Next **Revocation**: the pure index over a durable `RevocationLog` —
//! replay-key deduplication, per-namespace contiguous high-water, recorded gaps,
//! and fixed capacity that refuses instead of growing.
//!
//! `REVOKE` reaches this module only after the caller has done everything the
//! lifecycle contract places before an index (section 8.3 step 1, section 8.4):
//! verified the `RevocationEvent` envelope and its `EdgeAccessRevoker` grant,
//! checked `scope = ALL_EDGES`, the issuer key generation and authorization
//! epoch (current, or trusted-historical for a gap pull) and `issued_at` inside
//! the window that epoch claims; and reduced the event body to a canonical
//! 32-byte digest. What is handed over here is exactly the replay key
//! `(net_id, issuer_core, issuer_key_id, issuer_generation,
//! issuer_authorization_epoch, issuer_seq)` plus that digest.
//!
//! # What this module answers
//!
//! 1. **Has this exact event already been executed?** Same namespace and `seq`
//!    with the same digest is [`Admission::Replay`]: the caller must not execute
//!    its fence a second time, and may resend the ACK bytes it stored itself.
//!    This index never holds, signs or produces an ACK;
//!    [`AppliedEntry::apply_order`] is only a stable local ordinal the caller can
//!    use to find its own record.
//! 2. **Is this a contradiction?** Same namespace and `seq` with a different
//!    digest is [`Admission::Conflict`] / [`Equivocation`]. The index never picks
//!    a winner. [`RevokeIndex::note_equivocation`] and [`RevokeIndex::record`]
//!    latch the namespace as conflicted and retain both digests as evidence,
//!    after which every *new* event for that namespace is refused. Freezing new
//!    Attachments and fencing live sessions on that latch stays with the caller
//!    (section 8.4, section 8.10 N-RV-01).
//! 3. **What is missing?** Per namespace the index tracks the contiguous
//!    high-water (`1..=h` all seen), the maximum `seq` seen, and the exact hole
//!    ranges between them, so a gap pull knows what to ask for ([`SeqRange`],
//!    [`NamespaceSummary`]).
//! 4. **Is there room?** The namespace count, one namespace's events, the whole
//!    index's events and the per-namespace equivocation evidence are each
//!    bounded by [`Limits`], which the caller may configure only below the hard
//!    caps. A full table refuses the event — including one that would fill a
//!    hole — and retains everything it already stored. There is no eviction.
//!
//! # Check first, then apply explicitly
//!
//! [`RevokeIndex::check`] is a read-only classification; it never mutates the
//! index, so the caller can append and fsync its commit and only then execute
//! the bookkeeping insert, without the index having silently "seen" anything.
//! It returns an [`Admitted`] ticket only for a fresh event.
//! [`RevokeIndex::apply`] consumes that ticket. The ticket is bound to this index
//! instance, to the namespace slot, its generation and key, to the `seq` and
//! digest, and to the namespace revision. If the namespace changed after the
//! check, `apply` refuses rather than applying stale permission —
//! [`ApplyError::StateChanged`] normally, [`ApplyError::Refused`] when the
//! namespace is now latched or a bound is now exhausted — and the caller
//! re-checks. A persisted event is not lost by that refusal:
//! [`RevokeIndex::record`] re-classifies and applies in one step, and an
//! identical replay is idempotent.
//!
//! [`RevokeIndex::record`] therefore exists for two callers only: boot replay of
//! the durable log (section 8.7 `REPLAY` — replay every verified commit and never
//! skip an event because it is "already seen") and tests. The live path is
//! `check` → append + fsync the commit upstream → `apply`.
//!
//! # Handles
//!
//! [`NamespaceHandle`] is an opaque token minted by one index. No API here
//! accepts a bare slot number or a caller-built key in place of a handle: the
//! handle carries the instance identity, the slot, its generation and the
//! namespace key, and every call re-validates all four. A handle from another
//! index is [`Refusal::ForeignIndex`]; a handle whose slot/key/generation no
//! longer matches is [`Refusal::ForeignNamespace`].
//!
//! # Deliberately not modelled
//!
//! Event signature, `EdgeAccessRevoker` authorization, `scope = ALL_EDGES`,
//! issuer epoch/generation freshness, historical-grant windows and `issued_at`;
//! the meaning of an operation or target, and the fence delta itself; the
//! append + fsync commit point and the `AckStored` record; ACK creation, signing,
//! deterministic `ack_id` and retransmission; session/route/queue/permit/lease
//! fencing and residual cleanup; checkpointing, compaction, pruning and any
//! truncation of replay evidence; peer membership, `(namespace, high_water_seq,
//! checkpoint_digest)` exchange, `RECONCILING` and `READY`; and every clock read.
//! None of those decisions are made here, and nothing in this file may be read
//! as evidence that they were made.
//!
//! # Why there is no pruning
//!
//! Dropping the digest of a seen `seq` would make a later exact replay either
//! unrecognisable or a false conflict, and dropping a namespace would resurrect
//! a replay key. Truncation is only safe against a *trusted* checkpoint covering
//! the dropped range (section 8.7 item 1, section 11), and that checkpoint is a
//! separate trusted object this module does not design or accept. Until such a
//! checkpoint exists, full means refuse: capacity exhaustion is fail closed, not
//! a licence to evict.
//!
//! # Sequence numbering and memory
//!
//! Sequences are one-based — section 8.9 numbers them `1 → 2 → 3` — and
//! [`Seq::from_raw`] refuses `0`, so the dense prefix has a well-defined start.
//! An issuer whose first observed event is `seq = 5` shows a leading gap that
//! this index cannot distinguish from a lost event; interpreting it is the
//! caller's job, and `missing == 0` is a statement about this index's own records
//! only, never a claim that every peer was reconciled (section 8.7 item 3).
//!
//! The bounded maps are only grown after the capacity check, so a full index
//! refuses without allocating. [`RevokeIndex::gaps`] materialises ranges and
//! reports [`Refusal::MemoryUnavailable`] instead of panicking when it cannot
//! reserve for them. A general allocator failure inside `BTreeMap` would abort
//! the process: that never yields a false success to the caller, but it is not
//! reported as an error either.

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    fmt,
    ops::Bound,
    sync::atomic::{AtomicU64, Ordering},
};

/// Largest number of revocation namespaces one index may track.
pub const HARD_MAX_NAMESPACES: u32 = 1_024;

/// Largest number of applied events one namespace may record (section 11 budget
/// of 262,144 active commits).
pub const HARD_MAX_EVENTS_PER_NAMESPACE: u32 = 262_144;

/// Largest number of applied events the whole index may record.
pub const HARD_MAX_EVENTS_TOTAL: u32 = 262_144;

/// Largest number of equivocation digests retained per namespace.
pub const HARD_MAX_CONFLICT_EVIDENCE: u32 = 1_024;

/// Conservative defaults: many namespaces, the section 11 event budget, and
/// small per-namespace conflict evidence.
pub const DEFAULT_LIMITS: Limits = Limits {
    max_namespaces: 64,
    max_events_per_namespace: HARD_MAX_EVENTS_PER_NAMESPACE,
    max_events_total: HARD_MAX_EVENTS_TOTAL,
    max_conflict_evidence_per_namespace: 64,
};

/// Field named by a [`ConfigError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Limit {
    Namespaces,
    EventsPerNamespace,
    EventsTotal,
    ConflictEvidence,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespaces => f.write_str("namespace"),
            Self::EventsPerNamespace => f.write_str("events-per-namespace"),
            Self::EventsTotal => f.write_str("events-total"),
            Self::ConflictEvidence => f.write_str("conflict-evidence"),
        }
    }
}

/// A limit was zero or above its hard cap. Both are configuration errors: a zero
/// bound would make the index useless, and a value above the hard cap could not
/// be allocated safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    ZeroLimit {
        field: Limit,
    },
    AboveHardCap {
        field: Limit,
        requested: u32,
        hard: u32,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLimit { field } => write!(f, "{field} limit is zero"),
            Self::AboveHardCap {
                field,
                requested,
                hard,
            } => write!(f, "{field} limit {requested} exceeds hard cap {hard}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Fixed, caller-configurable bounds. Every value must be non-zero and at or
/// below its hard cap; the index never grows past them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    max_namespaces: u32,
    max_events_per_namespace: u32,
    max_events_total: u32,
    max_conflict_evidence_per_namespace: u32,
}

impl Limits {
    /// The conservative defaults.
    pub const fn conservative() -> Self {
        DEFAULT_LIMITS
    }

    /// Validate caller-provided limits against the hard caps. Zero is refused so
    /// that "no bound configured" cannot be mistaken for "unbounded".
    pub const fn new(
        max_namespaces: u32,
        max_events_per_namespace: u32,
        max_events_total: u32,
        max_conflict_evidence_per_namespace: u32,
    ) -> Result<Self, ConfigError> {
        if max_namespaces == 0 {
            return Err(ConfigError::ZeroLimit {
                field: Limit::Namespaces,
            });
        }
        if max_events_per_namespace == 0 {
            return Err(ConfigError::ZeroLimit {
                field: Limit::EventsPerNamespace,
            });
        }
        if max_events_total == 0 {
            return Err(ConfigError::ZeroLimit {
                field: Limit::EventsTotal,
            });
        }
        if max_conflict_evidence_per_namespace == 0 {
            return Err(ConfigError::ZeroLimit {
                field: Limit::ConflictEvidence,
            });
        }
        if max_namespaces > HARD_MAX_NAMESPACES {
            return Err(ConfigError::AboveHardCap {
                field: Limit::Namespaces,
                requested: max_namespaces,
                hard: HARD_MAX_NAMESPACES,
            });
        }
        if max_events_per_namespace > HARD_MAX_EVENTS_PER_NAMESPACE {
            return Err(ConfigError::AboveHardCap {
                field: Limit::EventsPerNamespace,
                requested: max_events_per_namespace,
                hard: HARD_MAX_EVENTS_PER_NAMESPACE,
            });
        }
        if max_events_total > HARD_MAX_EVENTS_TOTAL {
            return Err(ConfigError::AboveHardCap {
                field: Limit::EventsTotal,
                requested: max_events_total,
                hard: HARD_MAX_EVENTS_TOTAL,
            });
        }
        if max_conflict_evidence_per_namespace > HARD_MAX_CONFLICT_EVIDENCE {
            return Err(ConfigError::AboveHardCap {
                field: Limit::ConflictEvidence,
                requested: max_conflict_evidence_per_namespace,
                hard: HARD_MAX_CONFLICT_EVIDENCE,
            });
        }
        Ok(Self {
            max_namespaces,
            max_events_per_namespace,
            max_events_total,
            max_conflict_evidence_per_namespace,
        })
    }

    pub const fn max_namespaces(self) -> u32 {
        self.max_namespaces
    }

    pub const fn max_events_per_namespace(self) -> u32 {
        self.max_events_per_namespace
    }

    pub const fn max_events_total(self) -> u32 {
        self.max_events_total
    }

    pub const fn max_conflict_evidence_per_namespace(self) -> u32 {
        self.max_conflict_evidence_per_namespace
    }
}

impl Default for Limits {
    fn default() -> Self {
        DEFAULT_LIMITS
    }
}

/// Network identifier as carried by every management object.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NetworkId(pub [u8; 16]);

/// Core slot that signed the event. The caller has already validated the id.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IssuerCore(pub u8);

/// `issuer_key_id` from the common envelope.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IssuerKeyId(pub [u8; 16]);

/// Monotonic per-namespace `issuer_seq`. One-based: zero is refused because the
/// contiguous high-water presupposes a dense prefix that starts at one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Seq(u64);

impl Seq {
    /// First sequence number an issuer may use.
    pub const FIRST: Self = Self(1);

    /// Validate a raw sequence number. `0` is refused.
    pub const fn from_raw(raw: u64) -> Result<Self, Refusal> {
        if raw == 0 {
            return Err(Refusal::ZeroSeq);
        }
        Ok(Self(raw))
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    /// The next sequence number, or `None` at `u64::MAX`. A ceiling is reported
    /// instead of wrapping, so no sequence number is ever reused.
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(raw) => Some(Self(raw)),
            None => None,
        }
    }
}

/// Canonical 32-byte digest of the event TBS, produced by the caller. A zero
/// digest is refused: it cannot be a canonical hash and would make every event
/// in a namespace share one replay identity.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EventDigest([u8; 32]);

impl EventDigest {
    /// Validate a raw digest. All-zero is refused.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, Refusal> {
        if bytes == [0u8; 32] {
            return Err(Refusal::ZeroDigest);
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for EventDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EventDigest(")?;
        write_hex(&self.0, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for EventDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(&self.0, f)
    }
}

fn write_hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

/// The replay namespace of section 8.4, without the sequence number.
///
/// Every field participates in identity only. Whether this generation/epoch is
/// currently trusted, retired but historically valid, or stale is decided by the
/// authorization layer before the event arrives; this type does not look at it.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NamespaceKey {
    net_id: NetworkId,
    issuer_core: IssuerCore,
    issuer_key_id: IssuerKeyId,
    issuer_generation: u64,
    issuer_authorization_epoch: u64,
}

impl NamespaceKey {
    pub const fn new(
        net_id: NetworkId,
        issuer_core: IssuerCore,
        issuer_key_id: IssuerKeyId,
        issuer_generation: u64,
        issuer_authorization_epoch: u64,
    ) -> Self {
        Self {
            net_id,
            issuer_core,
            issuer_key_id,
            issuer_generation,
            issuer_authorization_epoch,
        }
    }

    pub const fn net_id(self) -> NetworkId {
        self.net_id
    }

    pub const fn issuer_core(self) -> IssuerCore {
        self.issuer_core
    }

    pub const fn issuer_key_id(self) -> IssuerKeyId {
        self.issuer_key_id
    }

    pub const fn issuer_generation(self) -> u64 {
        self.issuer_generation
    }

    pub const fn issuer_authorization_epoch(self) -> u64 {
        self.issuer_authorization_epoch
    }
}

impl fmt::Debug for NamespaceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamespaceKey")
            .field("net_id", &self.net_id)
            .field("issuer_core", &self.issuer_core)
            .field("issuer_key_id", &self.issuer_key_id)
            .field("issuer_generation", &self.issuer_generation)
            .field(
                "issuer_authorization_epoch",
                &self.issuer_authorization_epoch,
            )
            .finish()
    }
}

/// One event reduced to what the index needs. `seq` and `digest` are already
/// validated by their constructors, so they cannot be zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub namespace: NamespaceKey,
    pub seq: Seq,
    pub digest: EventDigest,
}

impl Candidate {
    pub const fn new(namespace: NamespaceKey, seq: Seq, digest: EventDigest) -> Self {
        Self {
            namespace,
            seq,
            digest,
        }
    }
}

/// An event the index has recorded. `apply_order` is this namespace's local
/// ordinal, useful as a key into the caller's own ACK record; it is not an ACK
/// and carries no signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppliedEntry {
    pub seq: Seq,
    pub digest: EventDigest,
    pub apply_order: u64,
}

/// Same namespace and `seq`, two different digests. Both are retained: the index
/// reports the contradiction and refuses to choose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Equivocation {
    pub seq: Seq,
    pub stored: EventDigest,
    pub presented: EventDigest,
}

/// Opaque namespace token. Minted only by [`RevokeIndex::open_namespace`]; its
/// fields are private so no caller can present a bare slot number.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NamespaceHandle {
    index: IndexId,
    slot: u32,
    generation: u32,
    key: NamespaceKey,
}

impl fmt::Debug for NamespaceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamespaceHandle")
            .field("namespace", &self.key)
            .field("slot", &self.slot)
            .field("generation", &self.generation)
            .finish()
    }
}

/// Permission to apply one checked event. Held only until the namespace changes;
/// see [`RevokeIndex::apply`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admitted {
    index: IndexId,
    slot: u32,
    generation: u32,
    key: NamespaceKey,
    seq: Seq,
    digest: EventDigest,
    revision: u64,
}

impl Admitted {
    pub const fn seq(self) -> Seq {
        self.seq
    }

    pub const fn digest(self) -> EventDigest {
        self.digest
    }

    pub const fn namespace(self) -> NamespaceKey {
        self.key
    }

    /// Revision of the namespace at check time. Diagnostics only.
    pub const fn revision(self) -> u64 {
        self.revision
    }
}

/// Read-only classification produced by [`RevokeIndex::check`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// Unseen `seq`; the ticket may be applied after the caller persists.
    New(Admitted),
    /// Exact replay: already applied with this digest. Do not execute again; the
    /// caller resends its stored ACK bytes.
    Replay(AppliedEntry),
    /// Contradiction: both digests are reported, neither is chosen.
    Conflict(Equivocation),
}

/// Why a call was refused. The caller must fail closed for the affected decision
/// instead of retrying blindly. A refusal never records an event, advances a
/// watermark or changes a counter; the single state a refusal may set is the
/// equivocation latch on [`RevokeIndex::note_equivocation`], and that only moves
/// toward fail closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    ZeroSeq,
    ZeroDigest,
    /// Handle or ticket belongs to another [`RevokeIndex`] instance.
    ForeignIndex,
    /// Slot is not open in this index.
    UnknownNamespace,
    /// Slot, generation or key does not match the presented handle/ticket.
    ForeignNamespace,
    /// The namespace is latched on an equivocation; new events are refused.
    ConflictedNamespace,
    Capacity(Capacity),
    /// Ranges could not be materialised; nothing was recorded.
    MemoryUnavailable,
    /// A bounded counter is exhausted; nothing was recorded.
    CounterOverflow,
    /// Internal invariant violated; treat the index as unusable.
    IndexInvariant,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSeq => f.write_str("issuer seq is zero"),
            Self::ZeroDigest => f.write_str("event digest is zero"),
            Self::ForeignIndex => f.write_str("handle or ticket belongs to another index"),
            Self::UnknownNamespace => f.write_str("namespace slot is not open"),
            Self::ForeignNamespace => f.write_str("handle namespace binding does not match"),
            Self::ConflictedNamespace => {
                f.write_str("namespace is latched on an equivocation; new events are refused")
            }
            Self::Capacity(scope) => write!(f, "bounded capacity exhausted: {scope}"),
            Self::MemoryUnavailable => f.write_str("allocation for a bounded table failed"),
            Self::CounterOverflow => f.write_str("index counter would overflow"),
            Self::IndexInvariant => f.write_str("index invariant violated"),
        }
    }
}

impl std::error::Error for Refusal {}

/// Which bound was reached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capacity {
    Namespaces,
    EventsPerNamespace,
    EventsTotal,
    ConflictEvidence,
}

impl fmt::Display for Capacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Namespaces => f.write_str("namespaces"),
            Self::EventsPerNamespace => f.write_str("events per namespace"),
            Self::EventsTotal => f.write_str("events total"),
            Self::ConflictEvidence => f.write_str("conflict evidence"),
        }
    }
}

/// Why an [`Admitted`] ticket could not be applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyError {
    /// The ticket came from another index instance.
    ForeignIndex,
    /// The slot, generation or key no longer matches the ticket.
    ForeignNamespace,
    /// The namespace changed after the check; re-check and replay the event.
    StateChanged,
    /// The state is still consistent, but the insert cannot proceed: a bound or
    /// a counter is exhausted.
    Refused(Refusal),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignIndex => f.write_str("ticket belongs to another index"),
            Self::ForeignNamespace => f.write_str("ticket namespace binding does not match"),
            Self::StateChanged => {
                f.write_str("namespace changed after check; re-check before applying")
            }
            Self::Refused(refusal) => write!(f, "apply refused: {refusal}"),
        }
    }
}

impl std::error::Error for ApplyError {}

/// Outcome of [`RevokeIndex::record`]. `Applied` and `Replay` are both
/// "the index now holds this event"; `Conflict` additionally latched the
/// namespace and stored evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordOutcome {
    Applied(AppliedEntry),
    Replay(AppliedEntry),
    Conflict(Equivocation),
}

/// Inclusive range of absent sequence numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeqRange {
    pub start: Seq,
    pub end: Seq,
}

impl SeqRange {
    /// Number of sequence numbers in the range. `u128` keeps it exact even for a
    /// gap that reaches `u64::MAX`.
    pub const fn count(self) -> u128 {
        (self.end.raw() as u128) - (self.start.raw() as u128) + 1
    }
}

/// Local facts about one namespace. These are index records, not a completeness
/// or reconciliation claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceSummary {
    /// Highest `h` such that every `seq` in `1..=h` is recorded.
    pub contiguous: Option<Seq>,
    /// Highest `seq` recorded, contiguous or not.
    pub max_seen: Option<Seq>,
    /// Number of recorded events (this is also the capacity in use).
    pub events: u32,
    /// Sequence numbers in `(contiguous, max_seen]` that are absent. Exact; not
    /// an assertion that those events exist.
    pub missing: u128,
    /// Distinct `seq` values for which an equivocation is retained.
    pub conflict_evidence: u32,
    /// Latched on an equivocation; new events are refused.
    pub conflicted: bool,
    /// Diagnostic count of exact replays answered.
    pub replays_answered: u64,
    /// Namespace mutation counter: it advances when an event is applied, when an
    /// evidence digest is stored, and when the namespace is first latched.
    pub revision: u64,
}

/// Aggregate index facts. Diagnostic only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexTotals {
    pub namespaces: usize,
    pub events: usize,
    pub replays_answered: u128,
    pub equivocations: usize,
}

/// Instance identity. Never serialised and never accepted from a caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IndexId(u64);

static NEXT_INDEX_ID: AtomicU64 = AtomicU64::new(1);

/// Claim the counter's next value and advance it, or `None` at `u64::MAX`.
///
/// `AtomicU64::fetch_update` documents exactly this checked exchange and is
/// deprecated by the current toolchain (renamed `try_update`), so the loop is
/// spelled out here. It uses only `load`, `checked_add` and
/// `compare_exchange_weak`, which are stable far below the declared MSRV; no
/// renamed atomic API is required. Only a successful exchange hands out an id,
/// and `checked_add` refuses at `u64::MAX` instead of wrapping, so ids stay
/// unique and are never reused.
fn allocate_index_id(counter: &AtomicU64) -> Option<IndexId> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.checked_add(1)?;
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break Some(IndexId(current)),
            Err(observed) => current = observed,
        }
    }
}

struct Slot {
    key: NamespaceKey,
    /// Slot generation. Slots are never reused today; the field exists so a
    /// future reuse cannot silently validate an older handle.
    generation: u32,
    events: BTreeMap<Seq, Entry>,
    conflicts: BTreeMap<Seq, EventDigest>,
    contiguous: Option<Seq>,
    max_seen: Option<Seq>,
    conflicted: bool,
    next_order: u64,
    replays_answered: u64,
    /// Mutation counter; a ticket is valid only for the revision it was minted at.
    revision: u64,
}

impl Slot {
    fn new(key: NamespaceKey) -> Self {
        Self {
            key,
            generation: 0,
            events: BTreeMap::new(),
            conflicts: BTreeMap::new(),
            contiguous: None,
            max_seen: None,
            conflicted: false,
            next_order: 0,
            replays_answered: 0,
            revision: 0,
        }
    }

    fn advance_contiguous(&mut self) {
        let mut next = match self.contiguous {
            Some(sequence) => match sequence.next() {
                Some(next) => next,
                None => return,
            },
            None => Seq::FIRST,
        };
        while self.events.contains_key(&next) {
            self.contiguous = Some(next);
            match next.next() {
                Some(advanced) => next = advanced,
                None => return,
            }
        }
    }

    fn missing(&self) -> Result<u128, Refusal> {
        let Some(max_seen) = self.max_seen else {
            return Ok(0);
        };
        let contiguous = u128::from(self.contiguous.map(Seq::raw).unwrap_or(0));
        let stored_above = (self.events.len() as u128)
            .checked_sub(contiguous)
            .ok_or(Refusal::IndexInvariant)?;
        let span = u128::from(max_seen.raw())
            .checked_sub(contiguous)
            .ok_or(Refusal::IndexInvariant)?;
        span.checked_sub(stored_above)
            .ok_or(Refusal::IndexInvariant)
    }

    fn above_contiguous(&self, contiguous: u64) -> usize {
        let contiguous = usize::try_from(contiguous).unwrap_or(usize::MAX);
        self.events.len().saturating_sub(contiguous)
    }

    fn gaps(&self) -> Result<Vec<SeqRange>, Refusal> {
        let Some(max_seen) = self.max_seen else {
            return Ok(Vec::new());
        };
        let contiguous = self.contiguous.map(Seq::raw).unwrap_or(0);
        let bounds: (Bound<Seq>, Bound<Seq>) = match self.contiguous {
            Some(sequence) => (Bound::Excluded(sequence), Bound::Unbounded),
            None => (Bound::Unbounded, Bound::Unbounded),
        };
        let mut cursor = match self.contiguous {
            Some(sequence) => match sequence.next() {
                Some(next) => next,
                None => return Ok(Vec::new()),
            },
            None => Seq::FIRST,
        };
        let mut gaps = Vec::new();
        gaps.try_reserve(self.above_contiguous(contiguous).saturating_add(1))
            .map_err(|_| Refusal::MemoryUnavailable)?;
        for (sequence, _) in self.events.range(bounds) {
            let sequence = *sequence;
            if sequence > cursor {
                gaps.push(SeqRange {
                    start: cursor,
                    end: Seq(sequence.raw() - 1),
                });
            }
            match sequence.next() {
                Some(next) => cursor = next,
                None => return Ok(gaps),
            }
        }
        // `max_seen` is a stored key, so the loop already moved `cursor` past it;
        // this is a guard, not a second source of truth.
        if cursor <= max_seen {
            gaps.push(SeqRange {
                start: cursor,
                end: max_seen,
            });
        }
        Ok(gaps)
    }
}

/// The pure revocation index. See the module documentation for what it does and
/// does not decide.
pub struct RevokeIndex {
    id: IndexId,
    limits: Limits,
    slots: Vec<Slot>,
    by_key: BTreeMap<NamespaceKey, u32>,
    events_total: u32,
}

impl RevokeIndex {
    /// Create an empty index. Fails only if the process has exhausted the
    /// instance-id counter, which the caller must treat as fail closed rather
    /// than share an identity.
    pub fn new(limits: Limits) -> Result<Self, Refusal> {
        let id = allocate_index_id(&NEXT_INDEX_ID).ok_or(Refusal::CounterOverflow)?;
        Ok(Self {
            id,
            limits,
            slots: Vec::new(),
            by_key: BTreeMap::new(),
            events_total: 0,
        })
    }

    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Open (or find) the namespace. Reopening an open namespace returns the same
    /// handle; the namespace limit refuses a new one without touching the table.
    pub fn open_namespace(&mut self, key: NamespaceKey) -> Result<NamespaceHandle, Refusal> {
        if let Some(&slot) = self.by_key.get(&key) {
            return Ok(self.handle(slot));
        }
        if self.slots.len() >= self.limits.max_namespaces as usize {
            return Err(Refusal::Capacity(Capacity::Namespaces));
        }
        let slot = u32::try_from(self.slots.len()).map_err(|_| Refusal::CounterOverflow)?;
        self.slots.push(Slot::new(key));
        self.by_key.insert(key, slot);
        Ok(self.handle(slot))
    }

    /// Handle for an already open namespace, without opening it.
    pub fn handle_for(&self, key: NamespaceKey) -> Option<NamespaceHandle> {
        self.by_key.get(&key).map(|&slot| self.handle(slot))
    }

    pub fn namespace_count(&self) -> usize {
        self.slots.len()
    }

    pub fn totals(&self) -> IndexTotals {
        IndexTotals {
            namespaces: self.slots.len(),
            events: self.events_total as usize,
            replays_answered: self
                .slots
                .iter()
                .map(|slot| u128::from(slot.replays_answered))
                .sum::<u128>(),
            equivocations: self
                .slots
                .iter()
                .map(|slot| slot.conflicts.len())
                .sum::<usize>(),
        }
    }

    /// Read-only classification. Nothing is recorded, latched or counted, so it
    /// is safe to call before the commit exists upstream.
    pub fn check(
        &self,
        handle: NamespaceHandle,
        candidate: Candidate,
    ) -> Result<Admission, Refusal> {
        let slot_index = self.slot_index(handle)?;
        let slot = &self.slots[slot_index as usize];
        if slot.key != candidate.namespace {
            return Err(Refusal::ForeignNamespace);
        }
        if let Some(entry) = slot.events.get(&candidate.seq) {
            if entry.digest == candidate.digest {
                return Ok(Admission::Replay(AppliedEntry {
                    seq: candidate.seq,
                    digest: entry.digest,
                    apply_order: entry.apply_order,
                }));
            }
            return Ok(Admission::Conflict(Equivocation {
                seq: candidate.seq,
                stored: entry.digest,
                presented: candidate.digest,
            }));
        }
        if slot.conflicted {
            return Err(Refusal::ConflictedNamespace);
        }
        capacity_check(self.limits, slot.events.len(), self.events_total)?;
        Ok(Admission::New(Admitted {
            index: self.id,
            slot: handle.slot,
            generation: slot.generation,
            key: slot.key,
            seq: candidate.seq,
            digest: candidate.digest,
            revision: slot.revision,
        }))
    }

    /// Apply a ticket returned by [`check`](Self::check).
    ///
    /// The event is recorded once, in the same namespace, and the sequence
    /// watermarks advance. The ticket is invalidated by any change in that
    /// namespace (including an equivocation latch), in which case the caller
    /// re-checks: a persisted event must be replayed through
    /// [`record`](Self::record), never dropped.
    pub fn apply(&mut self, admitted: &Admitted) -> Result<AppliedEntry, ApplyError> {
        if admitted.index != self.id {
            return Err(ApplyError::ForeignIndex);
        }
        let slot_index = match self.slot_index_for(
            admitted.index,
            admitted.slot,
            admitted.generation,
            admitted.key,
        ) {
            Ok(slot) => slot,
            Err(Refusal::ForeignIndex) => return Err(ApplyError::ForeignIndex),
            Err(_) => return Err(ApplyError::ForeignNamespace),
        };
        let limits = self.limits;
        let total_before = self.events_total;
        let slot = &mut self.slots[slot_index as usize];
        if slot.revision != admitted.revision {
            return Err(ApplyError::StateChanged);
        }
        if slot.events.contains_key(&admitted.seq) {
            // Unreachable while the revision guard holds; never overwrite.
            return Err(ApplyError::Refused(Refusal::IndexInvariant));
        }
        if slot.conflicted {
            return Err(ApplyError::Refused(Refusal::ConflictedNamespace));
        }
        capacity_check(limits, slot.events.len(), total_before).map_err(ApplyError::Refused)?;
        let apply_order = slot
            .next_order
            .checked_add(1)
            .ok_or(ApplyError::Refused(Refusal::CounterOverflow))?;
        let revision = slot
            .revision
            .checked_add(1)
            .ok_or(ApplyError::Refused(Refusal::CounterOverflow))?;
        let total_after = total_before
            .checked_add(1)
            .ok_or(ApplyError::Refused(Refusal::CounterOverflow))?;
        slot.events.insert(
            admitted.seq,
            Entry {
                digest: admitted.digest,
                apply_order,
            },
        );
        slot.next_order = apply_order;
        slot.revision = revision;
        let max_seen = match slot.max_seen {
            Some(seen) if seen >= admitted.seq => seen,
            _ => admitted.seq,
        };
        slot.max_seen = Some(max_seen);
        slot.advance_contiguous();
        self.events_total = total_after;
        Ok(AppliedEntry {
            seq: admitted.seq,
            digest: admitted.digest,
            apply_order,
        })
    }

    /// Check and apply in one step, for boot replay of the durable log and for
    /// tests. An exact replay is idempotent; a contradiction latches the
    /// namespace and is returned as [`RecordOutcome::Conflict`].
    pub fn record(
        &mut self,
        handle: NamespaceHandle,
        candidate: Candidate,
    ) -> Result<RecordOutcome, Refusal> {
        match self.check(handle, candidate)? {
            Admission::New(ticket) => self
                .apply(&ticket)
                .map(RecordOutcome::Applied)
                .map_err(refusal_of_apply),
            Admission::Replay(entry) => {
                self.count_replay(handle)?;
                Ok(RecordOutcome::Replay(entry))
            }
            Admission::Conflict(equivocation) => {
                self.note_equivocation(handle, candidate)?;
                Ok(RecordOutcome::Conflict(equivocation))
            }
        }
    }

    /// Latch an equivocation explicitly. Requires an already recorded event with
    /// the same namespace and `seq` and a different digest; the first presented
    /// digest for that `seq` is retained, so the namespace keeps at most one
    /// evidence digest per conflicting sequence number. The namespace stays
    /// conflicted even if the evidence table fills.
    pub fn note_equivocation(
        &mut self,
        handle: NamespaceHandle,
        candidate: Candidate,
    ) -> Result<Equivocation, Refusal> {
        let slot_index = self.slot_index(handle)?;
        let evidence_limit = self.limits.max_conflict_evidence_per_namespace as usize;
        let slot = &mut self.slots[slot_index as usize];
        if slot.key != candidate.namespace {
            return Err(Refusal::ForeignNamespace);
        }
        let stored = match slot.events.get(&candidate.seq) {
            Some(entry) => entry.digest,
            None => return Err(Refusal::IndexInvariant),
        };
        if stored == candidate.digest {
            return Err(Refusal::IndexInvariant);
        }
        if !slot.conflicts.contains_key(&candidate.seq) {
            if slot.conflicts.len() >= evidence_limit {
                slot.conflicted = true;
                return Err(Refusal::Capacity(Capacity::ConflictEvidence));
            }
            let revision = slot
                .revision
                .checked_add(1)
                .ok_or(Refusal::CounterOverflow)?;
            slot.conflicts.insert(candidate.seq, candidate.digest);
            slot.revision = revision;
        }
        slot.conflicted = true;
        Ok(Equivocation {
            seq: candidate.seq,
            stored,
            presented: candidate.digest,
        })
    }

    /// Recorded entry for a `seq`, if any. This is how the caller finds the
    /// digest/ordinal for the ACK bytes it stored itself.
    pub fn applied(
        &self,
        handle: NamespaceHandle,
        sequence: Seq,
    ) -> Result<Option<AppliedEntry>, Refusal> {
        let slot_index = self.slot_index(handle)?;
        let slot = &self.slots[slot_index as usize];
        Ok(slot.events.get(&sequence).map(|entry| AppliedEntry {
            seq: sequence,
            digest: entry.digest,
            apply_order: entry.apply_order,
        }))
    }

    /// Local facts for one namespace.
    pub fn summary(&self, handle: NamespaceHandle) -> Result<NamespaceSummary, Refusal> {
        let slot_index = self.slot_index(handle)?;
        let slot = &self.slots[slot_index as usize];
        Ok(NamespaceSummary {
            contiguous: slot.contiguous,
            max_seen: slot.max_seen,
            events: u32::try_from(slot.events.len()).unwrap_or(u32::MAX),
            missing: slot.missing()?,
            conflict_evidence: u32::try_from(slot.conflicts.len()).unwrap_or(u32::MAX),
            conflicted: slot.conflicted,
            replays_answered: slot.replays_answered,
            revision: slot.revision,
        })
    }

    /// Exact hole ranges between the contiguous high-water and the maximum seen.
    ///
    /// Bounded by the recorded events above the high-water; allocation failure is
    /// [`Refusal::MemoryUnavailable`] rather than a panic. The ranges say which
    /// sequence numbers this index is missing, not which events the issuer ever
    /// sent.
    pub fn gaps(&self, handle: NamespaceHandle) -> Result<Vec<SeqRange>, Refusal> {
        let slot_index = self.slot_index(handle)?;
        self.slots[slot_index as usize].gaps()
    }

    fn count_replay(&mut self, handle: NamespaceHandle) -> Result<(), Refusal> {
        let slot_index = self.slot_index(handle)?;
        let slot = &mut self.slots[slot_index as usize];
        slot.replays_answered = slot
            .replays_answered
            .checked_add(1)
            .ok_or(Refusal::CounterOverflow)?;
        Ok(())
    }

    fn handle(&self, slot: u32) -> NamespaceHandle {
        let entry = &self.slots[slot as usize];
        NamespaceHandle {
            index: self.id,
            slot,
            generation: entry.generation,
            key: entry.key,
        }
    }

    fn slot_index(&self, handle: NamespaceHandle) -> Result<u32, Refusal> {
        self.slot_index_for(handle.index, handle.slot, handle.generation, handle.key)
    }

    fn slot_index_for(
        &self,
        index: IndexId,
        slot: u32,
        generation: u32,
        key: NamespaceKey,
    ) -> Result<u32, Refusal> {
        if index != self.id {
            return Err(Refusal::ForeignIndex);
        }
        let entry = self
            .slots
            .get(slot as usize)
            .ok_or(Refusal::UnknownNamespace)?;
        if entry.generation != generation || entry.key != key {
            return Err(Refusal::ForeignNamespace);
        }
        Ok(slot)
    }
}

impl fmt::Debug for RevokeIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeIndex")
            .field("namespaces", &self.slots.len())
            .field("events", &self.events_total)
            .finish_non_exhaustive()
    }
}

struct Entry {
    digest: EventDigest,
    apply_order: u64,
}

fn capacity_check(limits: Limits, slot_events: usize, events_total: u32) -> Result<(), Refusal> {
    if slot_events >= limits.max_events_per_namespace as usize {
        return Err(Refusal::Capacity(Capacity::EventsPerNamespace));
    }
    if events_total >= limits.max_events_total {
        return Err(Refusal::Capacity(Capacity::EventsTotal));
    }
    Ok(())
}

fn refusal_of_apply(error: ApplyError) -> Refusal {
    match error {
        ApplyError::Refused(refusal) => refusal,
        ApplyError::ForeignIndex => Refusal::ForeignIndex,
        ApplyError::ForeignNamespace => Refusal::ForeignNamespace,
        ApplyError::StateChanged => Refusal::IndexInvariant,
    }
}

#[cfg(test)]
mod tests;
