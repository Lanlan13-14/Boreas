//! Static-address ownership ledger for Boreas Next Phase D: a pure, bounded algorithm.
//!
//! Reference: `docs/protocol/boreas-next-lifecycle.zh-CN.md` §5, §6.1–6.3, §6.6, §8.3, §8.7.
//!
//! # The one question this module answers
//!
//! > For one network and one IPv4 address, which attachment currently holds the single
//! > static permit, and what exact evidence must be presented before a different holder
//! > may own that address?
//!
//! It is a state machine over inputs that the caller has **already verified**:
//! a `StaticAssignment` whose `AddressAuthority` signature, `assignment_epoch`, anchor
//! currency and re-anchor fencing are proven upward; `AttachmentFacts` describing a
//! committed `AttachmentGrant` (`session_id`, `attach_epoch`, `access_epoch`,
//! `identity_generation`, target core); and end/reuse decisions backed by the caller's own
//! durable records (revocation commit, durable close, policy isolation). This module
//! checks only decidable equality and the ownership derived from the same authority's
//! assignment id/epoch plus the verified target subject.
//!
//! It does **not** verify a signature, read a clock, touch storage, perform I/O, derive
//! keys, or produce anything that could be mistaken for an authorization token. It never
//! returns `Verified`, never signs, and never decides that traffic may flow.
//!
//! # Invariants (each has a unit test)
//!
//! * **S-1/S-2 unique permit per address (§6.3).** Ownership is keyed by IPv4 address, so
//!   at most one `ACTIVE` permit exists per address no matter how many assignments or group
//!   instances name it. A second session, or a second instance of the same group, gets
//!   [`Error::AddressHeld`].
//! * **Same authority, same epoch.** A permit request must name the registered
//!   `assignment_id` + `assignment_epoch`; the permit's `anchor_generation` must equal the
//!   assignment's. Changing `anchor_core`/`anchor_generation` in place is refused
//!   ([`Error::AssignmentEquivocation`]); a new anchor requires a new epoch that can only
//!   bind after retirement *and* an explicit reuse clearance.
//! * **No identifier reuse.** `permit_seq` is monotone within an assignment epoch and never
//!   reused; the single retained fence record also refuses immediate reuse of the ended
//!   `session_id` and `permit_id`. Older identifiers are not remembered — that wider
//!   freshness belongs to the channel binding (§5.3), and because every ending and every
//!   reuse clearance is an exact compare-and-swap, a forgotten identifier cannot resurrect
//!   a permit on its own.
//! * **Compare-and-swap endings.** `release`, `expire`, `revoke` and `withdraw` all carry
//!   the expected session / assignment / anchor generation. A stale ending can never drop
//!   a newer holder.
//! * **Reuse needs a fence and an explicit clearance.** `release`/`expire`/`revoke` move the
//!   address to `Fenced`; `withdraw` moves it to `Retired`. Neither state can issue a permit.
//!   Only [`StaticPermitLedger::clear_for_reuse`] — matching the exact ended permit and
//!   citing the caller's durable evidence — reopens the address (§6.6, §8.3).
//! * **No clock-based liveness.** No API takes time. "The local timer expired" is not
//!   evidence that another partition stopped using the address, so expiry is an explicit
//!   upper-layer decision with an evidence digest, never a local comparison (§6.3 S-2/S-8).
//! * **Bounded.** At most [`MAX_TRACKED_ADDRESSES`] addresses are tracked per network and
//!   nothing else grows without bound; at the bound the ledger fails closed with
//!   [`Error::LedgerFull`].
//! * **`max_instances > 1` is unsupported.** A shared group credential with one static IP
//!   cannot be distinguished per instance (§6.3 S-5), so such an assignment is refused
//!   rather than given a weak per-instance guarantee; concurrent group instances need
//!   different assignments or a dynamic pool.
//!
//! # Responsibility left upward
//!
//! Durability, restart, anchor migration and revocation fencing are **not** implemented
//! here. This ledger is process-local and forgets everything on drop. A restarted anchor
//! must rebuild it from its durable `StaticPermitLedger` records before issuing permits,
//! and must fail closed if those records are missing or incomplete (§8.3, §8.7). The
//! evidence digests accepted by this module are opaque: the caller is responsible for the
//! durable commit and the policy isolation behind them, and for never minting one from a
//! local clock or an unreachable peer.
//!
//! The uniqueness guarantee is *per ledger instance*. The anchor must own exactly one
//! instance for its network; two independent instances would each grant the same address,
//! and nothing here can detect that. Creating a second instance, sharing one across
//! networks, or rebuilding it without the durable records is a caller error, not a
//! supported mode.
//!
//! # CI scope
//!
//! `cargo test -p boreas-pki next_static::` with default features (no `openssl-backend`,
//! no platform gate). The module and its tests use `std` only.

use std::collections::BTreeMap;
use std::fmt;

/// Proposed bound on distinct IPv4 addresses a single network may track.
///
/// This is the design ceiling for §11-style resource budgets, applied per authority
/// object: a network cannot make the ledger grow past it, and a registration beyond it is
/// refused instead of being silently accepted.
pub const MAX_TRACKED_ADDRESSES: usize = 4_096;

/// Network identifier that scopes every object handled here.
pub type NetId = [u8; 16];
/// Authority-assigned `StaticAssignment` identifier.
pub type AssignmentId = [u8; 16];
/// Opaque cross-end session binding value (§5.3).
pub type SessionId = [u8; 16];
/// Opaque per-permit identifier.
pub type PermitId = [u8; 16];
/// Group instance identifier, optional for device subjects.
pub type InstanceId = [u8; 16];
/// Opaque digest of the verified assignment subject.
pub type SubjectId = [u8; 32];
/// Opaque digest of an upper-layer durable record (close, revocation, isolation).
pub type EvidenceDigest = [u8; 32];

/// Canonical IPv4 address used as the ownership key.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct V4Address([u8; 4]);

impl V4Address {
    pub const fn new(octets: [u8; 4]) -> Self {
        Self(octets)
    }

    pub const fn octets(self) -> [u8; 4] {
        self.0
    }

    /// Decidable sanity gate only: it says nothing about network policy or reservations.
    fn is_usable_unicast(self) -> bool {
        let first = self.0[0];
        first != 0 && first != 127 && first < 224
    }
}

/// Decidable view of an already-verified `StaticAssignment` (§6.1.2).
///
/// The fields are copied from the signed object. Constructing one does not prove anything:
/// the caller must already have verified the `AddressAuthority` signature, the current
/// epoch, the target subject and the anchor generation. [`StaticPermitLedger::register_assignment`]
/// re-checks only the decidable consistency of these values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaticAssignment {
    pub net_id: NetId,
    pub assignment_id: AssignmentId,
    /// Monotone per assignment; a new epoch is the *only* way to change anchor or address.
    pub assignment_epoch: u64,
    pub address: V4Address,
    pub prefix_len: u8,
    pub subject: SubjectId,
    pub identity_generation: u64,
    /// The only core allowed to issue a permit for this address (§6.3 S-1).
    pub anchor_core: u8,
    pub anchor_generation: u64,
    /// Only `1` is representable here; see the module note on §6.3 S-5.
    pub max_instances: u16,
}

/// Decidable view of a committed `AttachmentGrant` (§5.2, §5.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttachmentFacts {
    pub net_id: NetId,
    pub session_id: SessionId,
    pub subject: SubjectId,
    pub identity_generation: u64,
    pub access_epoch: u64,
    pub attach_epoch: u64,
    /// Core that co-signed the attachment; must be the assignment anchor (§6.3 S-1).
    pub target_core_id: u8,
    /// Generation the caller proved current before the attachment committed.
    pub target_core_generation: u64,
    pub instance_id: Option<InstanceId>,
}

/// A permit the caller proposes to issue for one address (§6.1.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PermitRequest {
    pub address: V4Address,
    pub assignment_id: AssignmentId,
    pub assignment_epoch: u64,
    pub permit_id: PermitId,
    /// Monotone within the assignment epoch; callers must never reuse a value.
    pub permit_seq: u64,
    pub identity_generation: u64,
    pub access_epoch: u64,
    pub attach_epoch: u64,
    pub session_id: SessionId,
    pub instance_id: Option<InstanceId>,
    /// Must equal the assignment's `anchor_generation`; a newer anchor needs a new epoch.
    pub anchor_generation: u64,
    /// `Some(current_seq)` only for a same-session renewal.
    pub predecessor_permit_seq: Option<u64>,
}

/// Exact identity of the permit an ending command expects to end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PermitExpectation {
    pub address: V4Address,
    pub assignment_id: AssignmentId,
    pub assignment_epoch: u64,
    pub anchor_generation: u64,
    /// `permit_seq` plus `session_id` identify the exact permit within the epoch.
    pub permit_seq: u64,
    pub session_id: SessionId,
}

/// Exact identity of the assignment an upper-layer withdrawal expects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssignmentExpectation {
    pub address: V4Address,
    pub assignment_id: AssignmentId,
    pub assignment_epoch: u64,
    pub anchor_generation: u64,
}

/// Upper-layer statement that all old use of an address stopped, durably recorded and
/// isolated, and the address may be opened again (§6.6, §6.3 S-3, §8.3).
///
/// The digest is opaque to this module. Producing it from a local timer, a dropped
/// connection, or an unreachable anchor is exactly the failure this API cannot detect and
/// the caller must not commit; [`StaticPermitLedger::clear_for_reuse`] only checks that the
/// clearance names the *exact* terminated permit, so it can never open a newer holder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReuseClearance {
    pub address: V4Address,
    pub assignment_id: AssignmentId,
    pub assignment_epoch: u64,
    pub anchor_generation: u64,
    pub ended_permit_seq: Option<u64>,
    pub ended_session_id: Option<SessionId>,
    pub evidence: EvidenceDigest,
}

/// Phase of one address in this ledger (§6.2, reduced to what is decidable here).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressPhase {
    /// An assignment is bound; no permit is live; a permit request is allowed.
    Reserved,
    /// Exactly one permit owns the address.
    Active,
    /// A permit ended; the address is not reusable until an explicit clearance.
    Fenced,
    /// The assignment was withdrawn; even a new epoch needs a clearance first.
    Retired,
}

/// Why a permit stopped being active.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndReason {
    Released,
    Expired,
    Revoked,
    /// Replaced in place by a same-session renewal; not a fence.
    Superseded,
}

/// Outcome of an acquisition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantOutcome {
    /// A new permit was recorded.
    Issued,
    /// The same session replaced its own permit with a higher sequence.
    Renewed,
    /// The identical request was already the live permit; nothing changed.
    AlreadyActive,
}

/// Outcome of a state-changing command that may be retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    Applied,
    /// The command described a state that was already in effect; nothing changed.
    Idempotent,
}

/// The ownership record produced by [`StaticPermitLedger::acquire`].
///
/// This is a description of recorded ownership, not an authorization: the caller still
/// signs the `StaticUsePermit` and still owns admission and data-plane enforcement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PermitGrant {
    net_id: NetId,
    address: V4Address,
    assignment_id: AssignmentId,
    assignment_epoch: u64,
    anchor_core: u8,
    anchor_generation: u64,
    permit_id: PermitId,
    permit_seq: u64,
    session_id: SessionId,
    instance_id: Option<InstanceId>,
    identity_generation: u64,
    access_epoch: u64,
    attach_epoch: u64,
}

impl PermitGrant {
    pub fn net_id(&self) -> NetId {
        self.net_id
    }

    pub fn address(&self) -> V4Address {
        self.address
    }

    pub fn assignment_id(&self) -> AssignmentId {
        self.assignment_id
    }

    pub fn assignment_epoch(&self) -> u64 {
        self.assignment_epoch
    }

    pub fn anchor_core(&self) -> u8 {
        self.anchor_core
    }

    pub fn anchor_generation(&self) -> u64 {
        self.anchor_generation
    }

    pub fn permit_id(&self) -> PermitId {
        self.permit_id
    }

    pub fn permit_seq(&self) -> u64 {
        self.permit_seq
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn instance_id(&self) -> Option<InstanceId> {
        self.instance_id
    }

    pub fn identity_generation(&self) -> u64 {
        self.identity_generation
    }

    pub fn access_epoch(&self) -> u64 {
        self.access_epoch
    }

    pub fn attach_epoch(&self) -> u64 {
        self.attach_epoch
    }
}

/// Result of [`StaticPermitLedger::acquire`]: the recorded permit plus what changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Acquisition {
    permit: PermitGrant,
    outcome: GrantOutcome,
}

impl Acquisition {
    pub fn permit(&self) -> PermitGrant {
        self.permit
    }

    pub fn outcome(&self) -> GrantOutcome {
        self.outcome
    }

    pub fn address(&self) -> V4Address {
        self.permit.address
    }

    pub fn permit_seq(&self) -> u64 {
        self.permit.permit_seq
    }

    pub fn session_id(&self) -> SessionId {
        self.permit.session_id
    }
}

/// Read-only view of the live permit for one address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveOwnership {
    address: V4Address,
    assignment_id: AssignmentId,
    assignment_epoch: u64,
    anchor_core: u8,
    anchor_generation: u64,
    permit_id: PermitId,
    permit_seq: u64,
    session_id: SessionId,
    instance_id: Option<InstanceId>,
}

impl ActiveOwnership {
    pub fn address(&self) -> V4Address {
        self.address
    }

    pub fn assignment_id(&self) -> AssignmentId {
        self.assignment_id
    }

    pub fn assignment_epoch(&self) -> u64 {
        self.assignment_epoch
    }

    pub fn anchor_core(&self) -> u8 {
        self.anchor_core
    }

    pub fn anchor_generation(&self) -> u64 {
        self.anchor_generation
    }

    pub fn permit_id(&self) -> PermitId {
        self.permit_id
    }

    pub fn permit_seq(&self) -> u64 {
        self.permit_seq
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn instance_id(&self) -> Option<InstanceId> {
        self.instance_id
    }
}

/// Bounded occupancy report; useful for tests and for a budget assertion in CI.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LedgerCounts {
    pub addresses: usize,
    pub reserved: usize,
    pub active: usize,
    pub fenced: usize,
    pub retired: usize,
}

/// Stable failure classes. Every arm is a fail-closed answer, never a warning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The ledger network id is the all-zero value.
    InvalidNetId,
    /// The assignment is internally inconsistent or names an unusable address.
    InvalidAssignment,
    /// `prefix_len` exceeds 32.
    InvalidPrefix,
    /// The attachment facts are unusable (zero session id or zero epochs).
    InvalidSession,
    /// The permit request is unusable (zero id, zero sequence, zero instance).
    InvalidPermitRequest,
    /// A durability evidence digest is all-zero.
    InvalidEvidence,
    /// `max_instances` is not 1; this ledger offers no per-instance guarantee.
    UnsupportedMaxInstances,
    /// The object belongs to another network.
    WrongNetwork,
    /// At [`MAX_TRACKED_ADDRESSES`] the ledger refuses new addresses.
    LedgerFull,
    /// No assignment is registered for the address, or the request names an epoch newer
    /// than the registered one.
    AssignmentNotRegistered,
    /// The same assignment id is live for another address, or the address belongs to a
    /// different assignment.
    AssignmentConflict,
    /// A registration or request names an epoch older than the registered one.
    AssignmentEpochStale,
    /// The same assignment id + epoch was presented with different decidable fields.
    AssignmentEquivocation,
    /// The address is bound to a live epoch and no clearance exists for a new one.
    AddressNotReusable,
    /// A permit ended here and no reuse clearance has been presented.
    AddressFenced,
    /// The assignment was withdrawn; a new epoch needs a clearance first.
    AddressRetired,
    /// Another session (or another group instance) owns the address.
    AddressHeld,
    /// The permit was proposed for a core that is not the assignment anchor.
    PermitWrongAnchor,
    /// The proposed `anchor_generation` is not the assignment's.
    AnchorGenerationStale,
    /// The attachment was verified for a different identity generation.
    IdentityGenerationMismatch,
    /// The attachment subject is not the assignment subject.
    SessionSubjectMismatch,
    /// The permit's session/attach/access/instance binding differs from the attachment.
    SessionBindingMismatch,
    /// The proposed `permit_seq` was already used (or is not newer) in this epoch.
    PermitSeqReplay,
    /// A renewal did not cite the live sequence, or a fresh claim cited one.
    PermitPredecessorMismatch,
    /// The proposed `permit_id` is the retained ended permit id.
    PermitIdReused,
    /// The proposed `session_id` is the retained ended session id.
    SessionIdReused,
    /// The ending named no live permit and no already-ended permit.
    NoActivePermit,
    /// An ending/withdrawal named a different assignment, epoch, anchor generation,
    /// session or sequence than the recorded one.
    StaleExpectation,
    /// A clearance named a different termination, or arrived after a newer holder.
    StaleClearance,
    /// Internal invariant violation; the ledger refuses instead of guessing.
    InvalidLedgerState,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ActivePermit {
    permit_id: PermitId,
    permit_seq: u64,
    session_id: SessionId,
    instance_id: Option<InstanceId>,
    identity_generation: u64,
    access_epoch: u64,
    attach_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PermitEnd {
    permit_id: PermitId,
    permit_seq: u64,
    session_id: SessionId,
    reason: EndReason,
    /// `None` for an in-place renewal, which carries no upper-layer artifact.
    evidence: Option<EvidenceDigest>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AddressEntry {
    assignment: StaticAssignment,
    phase: AddressPhase,
    active: Option<ActivePermit>,
    /// Highest `permit_seq` issued in the current assignment epoch.
    last_seq: u64,
    /// Retained after clearing and after a rebind so the immediately ended identifiers are
    /// not reused. One record is kept: this ledger does not grow an unbounded session table.
    last_end: Option<PermitEnd>,
    /// Evidence cited when the assignment was retired; `None` while the epoch is live.
    withdrawal: Option<EvidenceDigest>,
    clearance: Option<EvidenceDigest>,
}

impl AddressEntry {
    fn new(assignment: StaticAssignment) -> Self {
        Self {
            assignment,
            phase: AddressPhase::Reserved,
            active: None,
            last_seq: 0,
            last_end: None,
            withdrawal: None,
            clearance: None,
        }
    }
}

/// Bounded, single-authority static permit ledger for one network.
///
/// Every method is fail-closed: an input it cannot decide exactly is refused, and no method
/// ever infers a permit, a release or a reuse from time, connectivity or "looks idle".
#[derive(Clone, Debug)]
pub struct StaticPermitLedger {
    net_id: NetId,
    addresses: BTreeMap<V4Address, AddressEntry>,
}

impl StaticPermitLedger {
    pub fn new(net_id: NetId) -> Result<Self, Error> {
        if net_id == [0u8; 16] {
            return Err(Error::InvalidNetId);
        }
        Ok(Self {
            net_id,
            addresses: BTreeMap::new(),
        })
    }

    pub fn net_id(&self) -> NetId {
        self.net_id
    }

    /// Binds (or idempotently re-binds) the current `StaticAssignment` for its address.
    ///
    /// A new epoch may only bind where the previous epoch was withdrawn and cleared, so an
    /// epoch change is never a silent re-anchor. `max_instances > 1` is refused outright.
    pub fn register_assignment(
        &mut self,
        assignment: &StaticAssignment,
    ) -> Result<ApplyOutcome, Error> {
        if assignment.net_id != self.net_id {
            return Err(Error::WrongNetwork);
        }
        validate_assignment(assignment)?;
        let duplicate_id_elsewhere = self.addresses.values().any(|entry| {
            entry.assignment.assignment_id == assignment.assignment_id
                && entry.assignment.address != assignment.address
        });
        if let Some(entry) = self.addresses.get_mut(&assignment.address) {
            if duplicate_id_elsewhere {
                return Err(Error::AssignmentConflict);
            }
            if entry.assignment.assignment_id == assignment.assignment_id
                && entry.assignment.assignment_epoch == assignment.assignment_epoch
            {
                if entry.assignment == *assignment {
                    return Ok(ApplyOutcome::Idempotent);
                }
                return Err(Error::AssignmentEquivocation);
            }
            if assignment.assignment_epoch == entry.assignment.assignment_epoch {
                return Err(Error::AssignmentEquivocation);
            }
            if assignment.assignment_epoch < entry.assignment.assignment_epoch {
                return Err(Error::AssignmentEpochStale);
            }
            // A higher epoch still needs the old holder to be retired and cleared.
            if entry.phase != AddressPhase::Retired
                || entry.withdrawal.is_none()
                || entry.clearance.is_none()
                || entry.active.is_some()
            {
                return Err(Error::AddressNotReusable);
            }
            let retained_end = entry.last_end;
            entry.assignment = *assignment;
            entry.phase = AddressPhase::Reserved;
            entry.active = None;
            entry.last_seq = 0;
            entry.last_end = retained_end;
            entry.withdrawal = None;
            entry.clearance = None;
            return Ok(ApplyOutcome::Applied);
        }
        if duplicate_id_elsewhere {
            return Err(Error::AssignmentConflict);
        }
        if self.addresses.len() >= MAX_TRACKED_ADDRESSES {
            return Err(Error::LedgerFull);
        }
        self.addresses
            .insert(assignment.address, AddressEntry::new(*assignment));
        Ok(ApplyOutcome::Applied)
    }

    /// Records a permit for `request.address` if and only if every decidable binding holds.
    ///
    /// Identical re-delivery by the same session is idempotent; a different session while a
    /// permit is live is [`Error::AddressHeld`]; a same-session renewal must cite the live
    /// sequence.
    pub fn acquire(
        &mut self,
        session: &AttachmentFacts,
        request: &PermitRequest,
    ) -> Result<Acquisition, Error> {
        if request.permit_id == [0u8; 16]
            || request.permit_seq == 0
            || request.assignment_epoch == 0
            || request.instance_id == Some([0u8; 16])
        {
            return Err(Error::InvalidPermitRequest);
        }
        if session.net_id != self.net_id {
            return Err(Error::WrongNetwork);
        }
        if session.session_id == [0u8; 16]
            || session.access_epoch == 0
            || session.attach_epoch == 0
            || session.target_core_generation == 0
        {
            return Err(Error::InvalidSession);
        }
        let entry = match self.addresses.get_mut(&request.address) {
            Some(entry) => entry,
            None => return Err(Error::AssignmentNotRegistered),
        };
        let assignment = entry.assignment;
        if assignment.assignment_id != request.assignment_id {
            return Err(Error::AssignmentConflict);
        }
        if assignment.assignment_epoch != request.assignment_epoch {
            return Err(if request.assignment_epoch < assignment.assignment_epoch {
                Error::AssignmentEpochStale
            } else {
                Error::AssignmentNotRegistered
            });
        }
        if request.anchor_generation != assignment.anchor_generation
            || session.target_core_generation != assignment.anchor_generation
        {
            return Err(Error::AnchorGenerationStale);
        }
        if session.target_core_id != assignment.anchor_core {
            return Err(Error::PermitWrongAnchor);
        }
        if session.subject != assignment.subject {
            return Err(Error::SessionSubjectMismatch);
        }
        if session.identity_generation != assignment.identity_generation {
            return Err(Error::IdentityGenerationMismatch);
        }
        if request.session_id != session.session_id
            || request.identity_generation != session.identity_generation
            || request.access_epoch != session.access_epoch
            || request.attach_epoch != session.attach_epoch
            || request.instance_id != session.instance_id
        {
            return Err(Error::SessionBindingMismatch);
        }
        let active = entry.active;
        match entry.phase {
            AddressPhase::Active => {
                let held = match active {
                    Some(held) => held,
                    None => return Err(Error::InvalidLedgerState),
                };
                if held.permit_id == request.permit_id
                    && held.permit_seq == request.permit_seq
                    && held.session_id == request.session_id
                    && held.instance_id == request.instance_id
                    && held.identity_generation == request.identity_generation
                    && held.access_epoch == request.access_epoch
                    && held.attach_epoch == request.attach_epoch
                {
                    return Ok(acquisition(
                        &assignment,
                        request,
                        GrantOutcome::AlreadyActive,
                    ));
                }
                if held.session_id != request.session_id {
                    return Err(Error::AddressHeld);
                }
                if request.permit_seq <= held.permit_seq {
                    return Err(Error::PermitSeqReplay);
                }
                if request.predecessor_permit_seq != Some(held.permit_seq) {
                    return Err(Error::PermitPredecessorMismatch);
                }
                if request.permit_id == held.permit_id {
                    return Err(Error::PermitIdReused);
                }
                if held.instance_id != session.instance_id
                    || held.identity_generation != session.identity_generation
                    || held.access_epoch != session.access_epoch
                    || held.attach_epoch != session.attach_epoch
                {
                    return Err(Error::SessionBindingMismatch);
                }
                entry.last_end = Some(PermitEnd {
                    permit_id: held.permit_id,
                    permit_seq: held.permit_seq,
                    session_id: held.session_id,
                    reason: EndReason::Superseded,
                    evidence: None,
                });
                entry.last_seq = request.permit_seq;
                entry.active = Some(active_permit(request));
                Ok(acquisition(&assignment, request, GrantOutcome::Renewed))
            }
            AddressPhase::Reserved => {
                if request.predecessor_permit_seq.is_some() {
                    return Err(Error::PermitPredecessorMismatch);
                }
                if request.permit_seq <= entry.last_seq {
                    return Err(Error::PermitSeqReplay);
                }
                if let Some(end) = entry.last_end {
                    if end.session_id == request.session_id {
                        return Err(Error::SessionIdReused);
                    }
                    if end.permit_id == request.permit_id {
                        return Err(Error::PermitIdReused);
                    }
                }
                entry.last_seq = request.permit_seq;
                entry.active = Some(active_permit(request));
                entry.phase = AddressPhase::Active;
                Ok(acquisition(&assignment, request, GrantOutcome::Issued))
            }
            AddressPhase::Fenced => Err(Error::AddressFenced),
            AddressPhase::Retired => Err(Error::AddressRetired),
        }
    }

    /// Explicit release with durable close evidence; moves the address to `Fenced`.
    pub fn release(
        &mut self,
        expected: &PermitExpectation,
        evidence: EvidenceDigest,
    ) -> Result<ApplyOutcome, Error> {
        self.end(EndReason::Released, expected, evidence)
    }

    /// Explicit expiry decided by the caller's durable record, never by a local clock.
    pub fn expire(
        &mut self,
        expected: &PermitExpectation,
        evidence: EvidenceDigest,
    ) -> Result<ApplyOutcome, Error> {
        self.end(EndReason::Expired, expected, evidence)
    }

    /// Explicit revocation; moves the address to `Fenced` and escalates a weaker reason.
    pub fn revoke(
        &mut self,
        expected: &PermitExpectation,
        evidence: EvidenceDigest,
    ) -> Result<ApplyOutcome, Error> {
        self.end(EndReason::Revoked, expected, evidence)
    }

    /// Ends the permit named by `expected`; never touches a different (newer) holder.
    fn end(
        &mut self,
        reason: EndReason,
        expected: &PermitExpectation,
        evidence: EvidenceDigest,
    ) -> Result<ApplyOutcome, Error> {
        if evidence == [0u8; 32] {
            return Err(Error::InvalidEvidence);
        }
        let entry = match self.addresses.get_mut(&expected.address) {
            Some(entry) => entry,
            None => return Err(Error::AssignmentNotRegistered),
        };
        if entry.assignment.assignment_id != expected.assignment_id
            || entry.assignment.assignment_epoch != expected.assignment_epoch
            || entry.assignment.anchor_generation != expected.anchor_generation
        {
            return Err(Error::StaleExpectation);
        }
        if entry.phase == AddressPhase::Active && entry.active.is_none() {
            return Err(Error::InvalidLedgerState);
        }
        let matches_retained_end = entry.last_end.is_some_and(|end| {
            end.permit_seq == expected.permit_seq && end.session_id == expected.session_id
        });
        if let Some(active) = entry.active {
            if active.permit_seq == expected.permit_seq && active.session_id == expected.session_id
            {
                entry.active = None;
                entry.phase = AddressPhase::Fenced;
                entry.clearance = None;
                entry.last_end = Some(PermitEnd {
                    permit_id: active.permit_id,
                    permit_seq: active.permit_seq,
                    session_id: active.session_id,
                    reason,
                    evidence: Some(evidence),
                });
                return Ok(ApplyOutcome::Applied);
            }
            if matches_retained_end {
                return Ok(ApplyOutcome::Idempotent);
            }
            return Err(Error::StaleExpectation);
        }
        if matches_retained_end {
            if reason == EndReason::Revoked {
                escalate_revocation(entry, evidence);
            }
            return Ok(ApplyOutcome::Idempotent);
        }
        if entry.last_end.is_none() {
            return Err(Error::NoActivePermit);
        }
        Err(Error::StaleExpectation)
    }

    /// Retires the current assignment so a new epoch can be authorized (§6.3 S-3).
    ///
    /// Requires that no permit is live; the caller must end it first. The address stays
    /// `Retired` until [`Self::clear_for_reuse`] accepts a matching clearance.
    pub fn withdraw_assignment(
        &mut self,
        expected: &AssignmentExpectation,
        evidence: EvidenceDigest,
    ) -> Result<ApplyOutcome, Error> {
        if evidence == [0u8; 32] {
            return Err(Error::InvalidEvidence);
        }
        let entry = match self.addresses.get_mut(&expected.address) {
            Some(entry) => entry,
            None => return Err(Error::AssignmentNotRegistered),
        };
        if entry.assignment.assignment_id != expected.assignment_id
            || entry.assignment.assignment_epoch != expected.assignment_epoch
            || entry.assignment.anchor_generation != expected.anchor_generation
        {
            return Err(Error::StaleExpectation);
        }
        if entry.active.is_some() || entry.phase == AddressPhase::Active {
            return Err(Error::AddressHeld);
        }
        if entry.phase == AddressPhase::Retired {
            return Ok(ApplyOutcome::Idempotent);
        }
        entry.phase = AddressPhase::Retired;
        entry.withdrawal = Some(evidence);
        entry.clearance = None;
        Ok(ApplyOutcome::Applied)
    }

    /// Opens a fenced/retired address for reuse after the caller's durable, isolated proof.
    ///
    /// The clearance must name the exact terminated permit retained for this address, so a
    /// stale clearance cannot open a newer holder. A `Fenced` address returns to `Reserved`
    /// for the same epoch; a `Retired` address still needs a new `StaticAssignment`.
    pub fn clear_for_reuse(&mut self, clearance: &ReuseClearance) -> Result<ApplyOutcome, Error> {
        if clearance.evidence == [0u8; 32] {
            return Err(Error::InvalidEvidence);
        }
        let entry = match self.addresses.get_mut(&clearance.address) {
            Some(entry) => entry,
            None => return Err(Error::AssignmentNotRegistered),
        };
        if entry.assignment.assignment_id != clearance.assignment_id
            || entry.assignment.assignment_epoch != clearance.assignment_epoch
            || entry.assignment.anchor_generation != clearance.anchor_generation
        {
            return Err(Error::StaleClearance);
        }
        match entry.last_end {
            Some(end) => {
                if clearance.ended_permit_seq != Some(end.permit_seq)
                    || clearance.ended_session_id != Some(end.session_id)
                {
                    return Err(Error::StaleClearance);
                }
            }
            None => {
                if clearance.ended_permit_seq.is_some() || clearance.ended_session_id.is_some() {
                    return Err(Error::StaleClearance);
                }
            }
        }
        if entry.active.is_some() || entry.phase == AddressPhase::Active {
            return Err(Error::StaleClearance);
        }
        match entry.phase {
            AddressPhase::Fenced => {
                entry.phase = AddressPhase::Reserved;
                entry.clearance = Some(clearance.evidence);
                Ok(ApplyOutcome::Applied)
            }
            AddressPhase::Retired => {
                if entry.withdrawal == Some(clearance.evidence)
                    || entry.clearance == Some(clearance.evidence)
                {
                    return Ok(ApplyOutcome::Idempotent);
                }
                entry.clearance = Some(clearance.evidence);
                Ok(ApplyOutcome::Applied)
            }
            AddressPhase::Reserved => {
                if entry.last_end.is_none() && entry.withdrawal.is_none() {
                    return Err(Error::StaleClearance);
                }
                Ok(ApplyOutcome::Idempotent)
            }
            AddressPhase::Active => Err(Error::StaleClearance),
        }
    }

    pub fn phase(&self, address: V4Address) -> Option<AddressPhase> {
        self.addresses.get(&address).map(|entry| entry.phase)
    }

    pub fn assignment(&self, address: V4Address) -> Option<StaticAssignment> {
        self.addresses.get(&address).map(|entry| entry.assignment)
    }

    pub fn active_ownership(&self, address: V4Address) -> Option<ActiveOwnership> {
        let entry = self.addresses.get(&address)?;
        let active = entry.active?;
        Some(ActiveOwnership {
            address,
            assignment_id: entry.assignment.assignment_id,
            assignment_epoch: entry.assignment.assignment_epoch,
            anchor_core: entry.assignment.anchor_core,
            anchor_generation: entry.assignment.anchor_generation,
            permit_id: active.permit_id,
            permit_seq: active.permit_seq,
            session_id: active.session_id,
            instance_id: active.instance_id,
        })
    }

    pub fn retained_end_reason(&self, address: V4Address) -> Option<EndReason> {
        self.addresses
            .get(&address)
            .and_then(|entry| entry.last_end)
            .map(|end| end.reason)
    }

    pub fn counts(&self) -> LedgerCounts {
        let mut counts = LedgerCounts {
            addresses: self.addresses.len(),
            ..LedgerCounts::default()
        };
        for entry in self.addresses.values() {
            match entry.phase {
                AddressPhase::Reserved => counts.reserved += 1,
                AddressPhase::Active => counts.active += 1,
                AddressPhase::Fenced => counts.fenced += 1,
                AddressPhase::Retired => counts.retired += 1,
            }
        }
        counts
    }
}

fn validate_assignment(assignment: &StaticAssignment) -> Result<(), Error> {
    if assignment.assignment_id == [0u8; 16]
        || assignment.subject == [0u8; 32]
        || assignment.assignment_epoch == 0
    {
        return Err(Error::InvalidAssignment);
    }
    if assignment.prefix_len > 32 {
        return Err(Error::InvalidPrefix);
    }
    if !assignment.address.is_usable_unicast() {
        return Err(Error::InvalidAssignment);
    }
    if assignment.max_instances != 1 {
        return Err(Error::UnsupportedMaxInstances);
    }
    Ok(())
}

/// A revocation arriving after another ending only strengthens the retained fence; it never
/// re-issues anything and never clears the address.
fn escalate_revocation(entry: &mut AddressEntry, evidence: EvidenceDigest) {
    if let Some(end) = entry.last_end.as_mut() {
        end.reason = EndReason::Revoked;
        if end.evidence.is_none() {
            end.evidence = Some(evidence);
        }
    }
}

fn active_permit(request: &PermitRequest) -> ActivePermit {
    ActivePermit {
        permit_id: request.permit_id,
        permit_seq: request.permit_seq,
        session_id: request.session_id,
        instance_id: request.instance_id,
        identity_generation: request.identity_generation,
        access_epoch: request.access_epoch,
        attach_epoch: request.attach_epoch,
    }
}

fn grant(assignment: &StaticAssignment, request: &PermitRequest) -> PermitGrant {
    PermitGrant {
        net_id: assignment.net_id,
        address: assignment.address,
        assignment_id: assignment.assignment_id,
        assignment_epoch: assignment.assignment_epoch,
        anchor_core: assignment.anchor_core,
        anchor_generation: assignment.anchor_generation,
        permit_id: request.permit_id,
        permit_seq: request.permit_seq,
        session_id: request.session_id,
        instance_id: request.instance_id,
        identity_generation: request.identity_generation,
        access_epoch: request.access_epoch,
        attach_epoch: request.attach_epoch,
    }
}

fn acquisition(
    assignment: &StaticAssignment,
    request: &PermitRequest,
    outcome: GrantOutcome,
) -> Acquisition {
    Acquisition {
        permit: grant(assignment, request),
        outcome,
    }
}

#[cfg(test)]
mod tests;
