//! Pure in-memory business state for the Boreas Next one-shot enrollment
//! (invitation) transaction.
//!
//! [`InvitationLedger`] is the local `EnrollmentAuthority` state machine for
//! invitation transactions: `AVAILABLE -> PREPARED -> ISSUED -> DELIVERED`
//! (`docs/protocol/boreas-next-lifecycle.zh-CN.md` §9.3), the terminal
//! `EXPIRED`/`REVOKED`/`EXHAUSTED` states, the `RESULT_GONE` retirement, quota
//! accounting, and the idempotent retry rules. It binds one invitation to one
//! exact request digest and one subject key. It separates a pending proposal
//! from an applied state.
//!
//! # What this module deliberately does not do
//!
//! * **No I/O and no durability.** The ledger is a plain value. It opens no
//!   file, socket, or journal, and a process restart loses every record. The
//!   upper layer owns the durable record and must rebuild this state from it
//!   before serving. See "Where the upper layer is responsible" below. A
//!   proposal is not a lock on the durable store either: see "One writer, and
//!   the durable-write race this type does not solve".
//! * **No transport and no channel policy.** The caller has already proven that
//!   the request arrived on the restricted `ENROLL_ONLY` session and that the
//!   session's Core identity was pinned to the NetworkRoot. This module has no
//!   session, stream, or locator concept.
//! * **No cryptography.** It never parses a CSR, verifies a PoP, compares an
//!   invitation secret, or signs anything. It only compares opaque digests it
//!   is given. Invitation secrets never enter this module, so it cannot log or
//!   leak them.
//! * **No credential issuance.** [`IssuedResult`] is an *issuance reference* plus
//!   a digest of the exact signed artifact. This module never sees, produces,
//!   stores, or validates the artifact itself.
//! * **No clock.** Every timestamp is supplied by the caller. The ledger only
//!   enforces a bounded range and a non-decreasing order within the value; it
//!   cannot tell a trusted UTC clock from a hostile one.
//! * **No runtime, CLI, or service wiring.** Nothing here is reachable from a
//!   listener until a separately reviewed integration registers it.
//!
//! # Trusted inputs
//!
//! [`EnrollmentClaim`] is an opaque carrier for facts the upper layer has
//! already established: the invitation id, a client-generated transaction id,
//! a digest of the *exact* request bytes, and a subject-key binding. None of them
//! can be inferred from the others, and this module does not try. The
//! request digest is only ever compared for equality and is never re-derived.
//! The key binding is a fingerprint of the verified subject public key material
//! (both the Ed25519 and the ML-DSA part, under one canonical encoding chosen by
//! the upper layer); it is **not** a raw key and is not interpreted here.
//!
//! A caller that constructs a claim without having verified the restricted
//! channel, the invitation proof, and the CSR/PoP violates this module's
//! contract; the type system cannot check that promise, and the documentation
//! says so instead of pretending otherwise.
//!
//! # Proposals are not applied state
//!
//! `ISSUED` is decided before the signed artifact is durable. Announcing it at
//! that point would claim a result that a crash could erase. The ledger therefore
//! keeps the two apart:
//!
//! 1. [`InvitationLedger::propose_issuance`] reserves one success unit, fixes the
//!    issuance reference, the signed-result digest, the issue instant, and the
//!    bounded recovery instant, and returns an opaque [`PendingIssuance`]. The
//!    applied record is still `PREPARED`; counters show the unit as *reserved*,
//!    not *issued*.
//! 2. [`InvitationLedger::commit_issuance`] is the caller's assertion that the
//!    artifact referenced by that proposal is now durable. Only this call applies
//!    `ISSUED`, consumes the success unit, and produces an [`IssuedResult`] that
//!    may be announced.
//! 3. If that write fails, the caller calls [`InvitationLedger::abandon_issuance`].
//!    The reservation is released, the record returns to `PREPARED`, and no
//!    success is reported.
//!
//! A stale, foreign, or already-abandoned proposal is rejected with
//! [`EnrollmentError::ProposalNotCurrent`]. A repeated commit of the proposal
//! that *is* applied returns the identical result inside its recovery window,
//! because retries after a lost response must be recoverable and must never
//! create a second identity; outside that window it is refused like every other
//! result-export path.
//!
//! # One writer, and the durable-write race this type does not solve
//!
//! A [`PendingIssuance`] is a reservation in this value, not a lock on the
//! durable store. Between [`InvitationLedger::propose_issuance`] and
//! [`InvitationLedger::commit_issuance`] the caller writes and fsyncs the signed
//! artifact. A timer-driven [`InvitationLedger::sweep`] or an administrative
//! [`InvitationLedger::close_invitation`] that runs in that interval can reclaim
//! the preparation or tombstone it, after which the commit is refused. This
//! module cannot see the write, cannot hold a transaction open across it, and
//! does **not** claim to make "artifact durable" and "`ISSUED` applied" one
//! atomic step.
//!
//! The upper layer must therefore run propose -> durable write -> commit as one
//! strictly serialized writer transaction (one thread, or one lock held across
//! the whole sequence), and must not let a sweep or a revoke interleave with it.
//! The durable record is the source of truth: write the artifact and the applied
//! transition in one durable transaction, commit in memory only after that write
//! succeeded, and replay the recorded transitions on restart. If the write
//! fails, abandon the proposal. If the commit is refused after a successful
//! write, the artifact must never be delivered; the reservation is released by
//! [`InvitationLedger::abandon_issuance`] or the next sweep.
//!
//! [`InvitationLedger`] is deliberately `!Sync`: sharing one value behind `&`
//! across threads is not part of the contract. A `Mutex<InvitationLedger>` is
//! fine because the value stays `Send`; an `Arc<InvitationLedger>` is not.
//!
//! # Bounded tables, no eviction
//!
//! Both tables are bounded ([`LedgerLimits`]). When a table is full, a new claim
//! is **rejected**; an existing record is never displaced to make room. Expiry
//! and preparation reclamation only shrink a record in place: a reclaimed
//! transaction keeps its `(invitation, transaction)` binding and its subject-key
//! binding forever, so a retry can neither re-bind it to another key nor turn it
//! into a second identity. Issued results retire to `RESULT_GONE` after their
//! recovery instant, but the success stays counted and the binding stays
//! reserved. The table therefore never shrinks on its own: a deployment that
//! fills it must rotate to a freshly rebuilt ledger rather than forget a binding.
//!
//! # Relationship to the v3 enrollment engine
//!
//! Only the reusable transaction *shapes* are carried over from
//! [`crate::enrollment`]: an opaque verified-request type with private fields, a
//! reserve-before-apply order, a monotonic per-invitation ordinal with holes that
//! are never reused, idempotent exact retry, and a fence value that is an
//! external assertion rather than proof. The v3 store's journal, file format,
//! bearer-secret comparison, NodeID/slot allocation, CSR bytes, one-transaction-
//! per-invitation rule, and journal fencing protocol are deliberately **not**
//! reused: v4 binds a transaction to an exact request digest plus a subject key,
//! counts a success only when `ISSUED` is applied, and performs no I/O at all.
//!
//! # Where the upper layer is responsible
//!
//! * Verify the restricted `ENROLL_ONLY` channel, the invitation proof, and the
//!   CSR/PoP **before** building a claim, and compute the digests over the exact
//!   verified bytes.
//! * Persist every applied transition (`PREPARED`, `ISSUED`, `DELIVERED`,
//!   terminal states) before observing its effect, and rebuild this ledger from
//!   that record on restart. Call [`InvitationLedger::commit_issuance`] only after
//!   the signed artifact is durable, and never after a failed write.
//! * Persist the proposal facts (the exact `result_digest` and the proposal
//!   timestamp) with the applied `ISSUED` record. A proposal is not an applied
//!   state, but replaying [`InvitationLedger::propose_issuance`] at that recorded
//!   timestamp is what reproduces the exact `issued_at_us` and
//!   `recovery_until_us`; replaying it at "now" would change the applied body.
//! * Run [`InvitationLedger::propose_issuance`], the artifact write/fsync, and
//!   [`InvitationLedger::commit_issuance`] inside one serialized writer critical
//!   section, and never call [`InvitationLedger::sweep`] or
//!   [`InvitationLedger::close_invitation`] between them. The ledger cannot
//!   detect that interleaving; it only refuses the now-stale token.
//! * Check [`PendingIssuance::deadline_us`] and
//!   [`PendingIssuance::recovery_until_us`] before signing. A commit refused
//!   because the prepare deadline, the invitation expiry, or the proposed
//!   recovery instant passed must discard the artifact, never deliver it.
//! * Rebuild by replaying the recorded transitions through the same calls, in the
//!   recorded order and with the recorded timestamps. Ordinals, proposal
//!   sequences, prepare deadlines, and recovery instants are derived
//!   deterministically from that order, so a faithful replay reproduces the exact
//!   issuance references and the recorded counters.
//! * Supply `now_us` from a trusted clock, call [`InvitationLedger::sweep`] on a
//!   timer (but never inside a propose -> write -> commit critical section), and
//!   start each transition with a timestamp no older than the previous one.
//! * Obtain the fence epoch from an independent fencing authority. A fenced
//!   ledger is read-only for diagnostics and must be discarded and rebuilt by the
//!   new writer; this type cannot prove exclusive ownership (exactly the
//!   limitation the v3 `WriterFence` documents for its own journal).

#![forbid(unsafe_code)]

use std::{
    cell::Cell,
    collections::BTreeMap,
    fmt,
    marker::PhantomData,
    sync::atomic::{AtomicU64, Ordering},
};

/// Upper bound on an invitation recovery window: 24 hours.
///
/// Reused from the v3 journal engine's verified [`crate::enrollment`] constant so
/// there is exactly one number for this protocol limit. The journal, its file
/// format, and its `PREPARED`-with-CSR semantics are **not** reused.
pub const MAX_RECOVERY_WINDOW_US: u64 = crate::enrollment::RECOVERY_WINDOW_US;

/// Upper bound on how long a `PREPARED` transaction may wait for issuance.
///
/// This is a local implementation bound, not a protocol constant. It limits how
/// long a client can hold an in-flight claim, and it bounds the retry window for
/// an unapplied proposal. The effective prepare deadline is
/// `min(claim + prepare_window, invitation.expires)`: a preparation can never
/// outlive the invitation, so an expired invitation cannot be used to mint a new
/// identity.
pub const MAX_PREPARE_WINDOW_US: u64 = 10 * 60 * 1_000_000;

/// Protocol budget for `max_successes` (lifecycle §11).
pub const MAX_SUCCESSES_LIMIT: u32 = 10_000;

/// Protocol budget for `max_inflight` (lifecycle §11).
pub const MAX_INFLIGHT_LIMIT: u16 = 64;

/// Implementation bound on registered invitations.
pub const MAX_INVITATIONS: usize = 1_024;

/// Implementation bound on transaction records, matching the order of magnitude
/// of the v3 transaction bound without reusing its file format.
pub const MAX_RECORDS: usize = 16_384;

/// Largest timestamp this ledger accepts.
///
/// Bounding the clock well below `u64::MAX` keeps every `now + window` and
/// `expires + window` computation exact instead of saturating into a bogus
/// "recoverable forever" instant.
pub const MAX_TRUSTED_TIME_US: u64 = u64::MAX / 4;

static NEXT_LEDGER_TAG: AtomicU64 = AtomicU64::new(1);

macro_rules! fixed_identifier {
    ($name:ident, $len:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Wraps the fixed-width opaque bytes exactly as supplied.
            ///
            /// All-zero and truncated values are rejected by the ledger, not by
            /// this constructor; the type itself carries no validity claim.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The exact bytes this identifier was built from.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Whether every byte is zero.
            pub fn is_zero(&self) -> bool {
                self.0.iter().all(|byte| *byte == 0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<opaque>)"))
            }
        }
    };
}

fixed_identifier!(
    InvitationId,
    16,
    "A server-defined invitation id; an opaque table key, not a secret."
);

fixed_identifier!(
    TransactionId,
    16,
    "A client-generated transaction id; opaque, and only compared for identity."
);

fixed_identifier!(
    RequestDigest,
    32,
    "Digest of the exact verified request bytes; never re-derived or inspected here."
);

fixed_identifier!(
    PublicKeyBinding,
    32,
    "Fingerprint of the verified subject key material; an identity binding, not a raw key."
);

fixed_identifier!(
    SignedResultDigest,
    32,
    "Digest of the exact signed result; the ledger never sees the artifact itself."
);

/// The exact issuance decision for one subject.
///
/// A reference is `(invitation, ordinal)`. It is *not* a credential, contains no
/// key material, and is stable across every retry of the same transaction, which
/// is what lets the upper layer find the one persisted artifact instead of
/// signing a second one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IssuanceReference {
    invitation: InvitationId,
    ordinal: u64,
}

impl IssuanceReference {
    /// The invitation this issuance belongs to.
    pub fn invitation(&self) -> InvitationId {
        self.invitation
    }

    /// The per-invitation subject ordinal allocated at `PREPARED` time.
    ///
    /// Ordinals only move forward and are never reused, so a gap is normal after
    /// a reclaimed preparation. An ordinal grants no address, node id, or slot.
    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }
}

/// Whether an issued result may still be recovered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuancePhase {
    /// Issued and not yet acknowledged as delivered.
    Issued,
    /// The client acknowledged delivery; the result may still be recoverable.
    Delivered,
}

/// One applied issuance, safe to announce to the enrolling client.
///
/// The artifact itself is not here. [`Self::reference`] locates it and
/// [`Self::result_digest`] proves the caller is handing back the exact bytes that
/// were signed.
///
/// Every API that can hand this value back ([`InvitationLedger::claim`],
/// [`InvitationLedger::propose_issuance`], [`InvitationLedger::commit_issuance`],
/// and [`InvitationLedger::recover`]) applies the same inclusive recovery window:
/// the result is available through [`Self::recovery_until_us`] and unavailable
/// from the next microsecond. None of them can be used to bypass the window by
/// not calling [`InvitationLedger::sweep`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IssuedResult {
    reference: IssuanceReference,
    result_digest: SignedResultDigest,
    issued_at_us: u64,
    recovery_until_us: u64,
    delivered_at_us: Option<u64>,
}

impl IssuedResult {
    /// The exact issuance decision this result stands for.
    pub fn reference(&self) -> IssuanceReference {
        self.reference
    }

    /// The digest of the exact signed artifact.
    pub fn result_digest(&self) -> SignedResultDigest {
        self.result_digest
    }

    /// When issuance was decided (proposal time, never later than the commit).
    pub fn issued_at_us(&self) -> u64 {
        self.issued_at_us
    }

    /// Last instant at which this result may be recovered (`now <=` this value).
    pub fn recovery_until_us(&self) -> u64 {
        self.recovery_until_us
    }

    /// When the client acknowledged delivery, if it did.
    pub fn delivered_at_us(&self) -> Option<u64> {
        self.delivered_at_us
    }

    /// Whether the result has been acknowledged as delivered.
    pub fn phase(&self) -> IssuancePhase {
        match self.delivered_at_us {
            Some(_) => IssuancePhase::Delivered,
            None => IssuancePhase::Issued,
        }
    }
}

/// A pending proposal to move one prepared transaction to `ISSUED`.
///
/// Holding this value means nothing has been applied. It is not an issuance, it
/// must not be announced, and it must not be shown to the client as a credential.
/// It only describes the single transition that
/// [`InvitationLedger::commit_issuance`] will apply, or that
/// [`InvitationLedger::abandon_issuance`] will discard.
///
/// The ledger tag and proposal sequence make a token from another ledger, or a
/// token that has been superseded, fail with
/// [`EnrollmentError::ProposalNotCurrent`] instead of being applied.
#[derive(Clone, Eq, PartialEq)]
#[must_use = "a proposal is not an issuance; commit or abandon it"]
pub struct PendingIssuance {
    ledger_tag: u64,
    invitation: InvitationId,
    transaction_id: TransactionId,
    proposal_seq: u64,
    reference: IssuanceReference,
    result_digest: SignedResultDigest,
    issued_at_us: u64,
    recovery_until_us: u64,
    deadline_us: u64,
}

impl PendingIssuance {
    /// The invitation this proposal belongs to.
    pub fn invitation(&self) -> InvitationId {
        self.invitation
    }

    /// The transaction this proposal belongs to.
    pub fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// The exact issuance reference the applied state will carry.
    pub fn reference(&self) -> IssuanceReference {
        self.reference
    }

    /// The digest of the signed artifact the caller must persist first.
    pub fn result_digest(&self) -> SignedResultDigest {
        self.result_digest
    }

    /// The issue instant the applied state will carry.
    pub fn issued_at_us(&self) -> u64 {
        self.issued_at_us
    }

    /// The recovery instant the applied state will carry.
    pub fn recovery_until_us(&self) -> u64 {
        self.recovery_until_us
    }

    /// Latest instant at which this proposal may still be committed; never later
    /// than the invitation's `expires`. The commit must also fall at or before
    /// [`Self::recovery_until_us`].
    pub fn deadline_us(&self) -> u64 {
        self.deadline_us
    }
}

impl fmt::Debug for PendingIssuance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingIssuance")
            .field("invitation", &self.invitation)
            .field("transaction_id", &self.transaction_id)
            .field("reference", &self.reference)
            .field("result_digest", &self.result_digest)
            .field("issued_at_us", &self.issued_at_us)
            .field("recovery_until_us", &self.recovery_until_us)
            .field("deadline_us", &self.deadline_us)
            .field("applied", &false)
            .finish()
    }
}

/// The answer to a claim: either a fresh/live preparation or an already issued
/// result that this exact request may recover.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClaimOutcome {
    /// The transaction is `PREPARED`. Nothing is issued and no success is counted.
    Prepared(PreparedTransaction),
    /// The transaction is already `ISSUED` (or `DELIVERED`) and still recoverable.
    AlreadyIssued(IssuedResult),
}

/// A `PREPARED` transaction as seen by its client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreparedTransaction {
    invitation: InvitationId,
    transaction_id: TransactionId,
    ordinal: u64,
    prepare_deadline_us: u64,
}

impl PreparedTransaction {
    /// The invitation this preparation is bound to.
    pub fn invitation(&self) -> InvitationId {
        self.invitation
    }

    /// The transaction id this preparation is bound to.
    pub fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// The subject ordinal reserved for this transaction; never reassigned.
    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }

    /// Latest instant at which issuance may still be proposed; never later than
    /// the invitation's `expires`.
    pub fn prepare_deadline_us(&self) -> u64 {
        self.prepare_deadline_us
    }
}

/// The answer to an issuance proposal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IssueOutcome {
    /// A new or repeated proposal. Not applied; commit or abandon it.
    Pending(PendingIssuance),
    /// The transaction's issuance is already applied with this exact result.
    Applied(IssuedResult),
}

/// The proof that a delivery acknowledgement was recorded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryRecord {
    reference: IssuanceReference,
    delivered_at_us: u64,
    result_available: bool,
}

impl DeliveryRecord {
    /// The issuance this acknowledgement refers to.
    pub fn reference(&self) -> IssuanceReference {
        self.reference
    }

    /// When delivery was first acknowledged; repeats return this same instant.
    pub fn delivered_at_us(&self) -> u64 {
        self.delivered_at_us
    }

    /// Whether the result was still recoverable when the acknowledgement arrived.
    ///
    /// Delivery is an audit fact, not a recovery extension: acknowledging after
    /// the recovery window does not make the result available again.
    pub fn result_available(&self) -> bool {
        self.result_available
    }
}

/// The externally decided invitation lifecycle, as observed by the ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvitationState {
    /// New claims are accepted and a pending proposal may still commit before
    /// its deadline and recovery instant.
    Open,
    /// Administratively revoked. No new claims and no further issuance.
    Revoked { at_us: u64 },
    /// Past `expires`. No new claims and no new issuance, even for a transaction
    /// that was already `PREPARED`; only an already-issued result (`ISSUED` or
    /// `DELIVERED`) remains recoverable inside its own recovery window.
    Expired { at_us: u64 },
    /// `max_successes` consumed. No new claims and no further issuance.
    Exhausted { at_us: u64 },
}

/// Which subject family the invitation enrolls.
///
/// The ledger treats both modes identically because it never sees a credential.
/// The difference is in how the deployment reads the counters: for
/// [`Self::Group`], `issued`/`delivered` count delivered group-credential copies,
/// and neither the protocol nor this ledger can prevent a copy from being used on
/// another machine. A deployment must not present these counters as per-device
/// attribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentMode {
    /// One device identity per successful issuance.
    Device,
    /// One group credential copy per successful delivery.
    Group,
}

/// The transaction-relevant subset of an already verified `InvitationRecord`.
///
/// Everything here is an input, not a secret, and the ledger does not verify the
/// record's signature. It validates these bounds once, in
/// [`InvitationLedger::new`], and then treats the copy it stored as
/// authoritative.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvitationPolicy {
    /// The invitation this policy belongs to.
    pub invite_id: InvitationId,
    /// Device or group enrollment.
    pub mode: EnrollmentMode,
    /// First instant at which a new claim is accepted (inclusive).
    pub not_before_us: u64,
    /// First instant at which a new claim or a new issuance is refused
    /// (exclusive).
    pub expires_us: u64,
    /// Successful issuances allowed; at most [`MAX_SUCCESSES_LIMIT`].
    pub max_successes: u32,
    /// Simultaneously `PREPARED` transactions allowed; at most
    /// [`MAX_INFLIGHT_LIMIT`]. Does not consume a success unit.
    pub max_inflight: u16,
    /// Result recovery window; at most [`MAX_RECOVERY_WINDOW_US`].
    pub recovery_window_us: u64,
    /// How long a `PREPARED` transaction may wait for issuance, capped by
    /// `expires_us`; at most [`MAX_PREPARE_WINDOW_US`].
    pub prepare_window_us: u64,
    /// The policy epoch that produced this invitation.
    pub policy_epoch: u64,
}

/// The table bounds for one ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LedgerLimits {
    /// Registered invitations; at most [`MAX_INVITATIONS`].
    pub max_invitations: usize,
    /// Transaction records; at most [`MAX_RECORDS`]. Reaching it rejects new
    /// claims and never evicts an existing record.
    pub max_records: usize,
}

impl Default for LedgerLimits {
    fn default() -> Self {
        Self {
            max_invitations: MAX_INVITATIONS,
            max_records: MAX_RECORDS,
        }
    }
}

/// An opaque claim presented to [`InvitationLedger::claim`].
///
/// Constructing one asserts nothing. The caller is stating that it has already
/// verified the restricted `ENROLL_ONLY` session, the invitation proof, and the
/// CSR/PoP, and that these digests were computed over the exact verified bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentClaim {
    invite_id: InvitationId,
    transaction_id: TransactionId,
    request_digest: RequestDigest,
    public_key: PublicKeyBinding,
}

impl EnrollmentClaim {
    /// Carries the already verified claim facts into the ledger.
    pub const fn new(
        invite_id: InvitationId,
        transaction_id: TransactionId,
        request_digest: RequestDigest,
        public_key: PublicKeyBinding,
    ) -> Self {
        Self {
            invite_id,
            transaction_id,
            request_digest,
            public_key,
        }
    }

    /// The invitation this claim is presented against.
    pub fn invitation(&self) -> InvitationId {
        self.invite_id
    }

    /// The client transaction id.
    pub fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// The digest of the exact verified request.
    pub fn request_digest(&self) -> RequestDigest {
        self.request_digest
    }

    /// The fingerprint of the verified subject public key.
    pub fn public_key(&self) -> PublicKeyBinding {
        self.public_key
    }
}

/// Counters for one invitation.
///
/// Claims, in-flight preparations, reserved success units, applied issuances, and
/// deliveries are recorded separately so an operator can tell "request succeeded
/// but was not delivered" from "never succeeded".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counters {
    /// `PREPARED` transitions for this invitation (including reclaimed ones).
    pub claims: u32,
    /// Currently `PREPARED` transactions.
    pub inflight: u16,
    /// Success units held by pending proposals.
    pub reserved: u32,
    /// Applied `ISSUED` transitions; this is the counted success total.
    pub issued: u32,
    /// Deliveries acknowledged for this invitation.
    pub delivered: u32,
    /// `max_successes - issued - reserved`, never negative.
    pub remaining_successes: u32,
    /// `max_inflight - inflight`, never negative.
    pub remaining_inflight: u16,
    /// Next per-invitation subject ordinal.
    pub next_ordinal: u64,
}

/// What one [`InvitationLedger::sweep`] call retired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SweepReport {
    /// `PREPARED` transactions reclaimed after their prepare deadline.
    pub expired_preparations: usize,
    /// Issued results retired to `RESULT_GONE`.
    pub expired_results: usize,
    /// Invitations latched `EXPIRED`.
    pub expired_invitations: usize,
}

/// What one [`InvitationLedger::close_invitation`] call abandoned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CloseReport {
    /// `PREPARED` transactions cancelled by the revocation.
    pub abandoned_preparations: usize,
}

/// Stable failure classes of this ledger.
///
/// These are local diagnostics. They do not define a wire error frame; the
/// lifecycle §12 codes remain the protocol classification and the integration
/// maps onto them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentError {
    /// The ledger was fenced and performs no transition or result recovery.
    AuthorityFenced,
    /// A fence epoch lower than or equal to the current one.
    StaleFence,
    /// A timestamp older than the ledger's last accepted timestamp.
    ClockRegression,
    /// A zero timestamp or one beyond [`MAX_TRUSTED_TIME_US`].
    TimestampOutOfRange,
    /// A zero transaction id, digest, or key binding.
    MalformedClaim,
    /// A policy or table limit outside its allowed bounds.
    InvalidPolicy,
    /// The same invitation id was supplied twice.
    DuplicateInvitation,
    /// More invitations than the configured table bound.
    InvitationTableFull,
    /// The transaction table is full; new claims are refused, nothing is evicted.
    RecordTableFull,
    /// The invitation id is not registered.
    UnknownInvitation,
    /// A new claim arrived before `not_before`.
    InvitationNotYetValid,
    /// The invitation reached `expires`. New claims and new issuance are
    /// refused; an already-issued result is still recovered through its own
    /// window.
    InviteExpired,
    /// The invitation was administratively revoked.
    InviteClosed,
    /// `max_successes` is consumed or fully reserved.
    InviteExhausted,
    /// A result, or a pending proposal's promised recovery instant, is outside
    /// its recovery window. Every result-export path returns this before a sweep
    /// retires the record.
    InviteRecoveryExpired,
    /// This transaction id is bound to a different request digest or key.
    InviteBoundToDifferentRequest,
    /// A `PREPARED` transaction outlived its prepare deadline, which is capped
    /// at the invitation's expiry.
    PreparationExpired,
    /// `max_inflight` simultaneous preparations are already reserved.
    InflightLimitReached,
    /// No transaction with this id under this invitation.
    TransactionNotFound,
    /// The transaction is not in a phase where this operation is meaningful.
    WrongPhase,
    /// A proposal token is superseded, abandoned, or from another ledger.
    ProposalNotCurrent,
    /// The proposal was already applied; recover the result instead.
    ProposalAlreadyApplied,
    /// A different signed result is already bound to this transaction.
    IssuanceConflict,
    /// The reference does not match the applied issuance.
    DeliveryReferenceMismatch,
    /// A counter would leave its representable range.
    CounterOverflow,
    /// An internal accounting invariant did not hold.
    InvariantViolation,
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthorityFenced => "enrollment authority is fenced",
            Self::StaleFence => "stale enrollment fence epoch",
            Self::ClockRegression => "enrollment clock moved backwards",
            Self::TimestampOutOfRange => "enrollment timestamp out of range",
            Self::MalformedClaim => "malformed enrollment claim",
            Self::InvalidPolicy => "invalid invitation policy or ledger limit",
            Self::DuplicateInvitation => "duplicate invitation id",
            Self::InvitationTableFull => "invitation table is full",
            Self::RecordTableFull => "enrollment transaction table is full",
            Self::UnknownInvitation => "unknown invitation",
            Self::InvitationNotYetValid => "invitation is not yet valid",
            Self::InviteExpired => "invitation has expired",
            Self::InviteClosed => "invitation has been revoked",
            Self::InviteExhausted => "invitation has no success left",
            Self::InviteRecoveryExpired => "enrollment result is no longer recoverable",
            Self::InviteBoundToDifferentRequest => {
                "invitation is bound to a different request or key"
            }
            Self::PreparationExpired => "enrollment preparation has expired",
            Self::InflightLimitReached => "invitation in-flight limit reached",
            Self::TransactionNotFound => "unknown enrollment transaction",
            Self::WrongPhase => "enrollment transaction is in the wrong phase",
            Self::ProposalNotCurrent => "enrollment proposal is not current",
            Self::ProposalAlreadyApplied => "enrollment proposal was already applied",
            Self::IssuanceConflict => "a different signed result is already bound",
            Self::DeliveryReferenceMismatch => "delivery reference does not match",
            Self::CounterOverflow => "enrollment counter overflow",
            Self::InvariantViolation => "enrollment ledger invariant violated",
        })
    }
}

impl std::error::Error for EnrollmentError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lifecycle {
    Open,
    Closed { at_us: u64 },
    Expired { at_us: u64 },
    Exhausted { at_us: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IssuedBody {
    reference: IssuanceReference,
    /// The exact proposal generation that produced this applied state. A token
    /// that merely shares the reference and digest is stale and must not replay
    /// the applied result.
    proposal_seq: u64,
    result_digest: SignedResultDigest,
    issued_at_us: u64,
    recovery_until_us: u64,
    delivered_at_us: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AppliedState {
    Prepared,
    Issued(IssuedBody),
    /// `RESULT_GONE`: still issued and still counted, no longer recoverable.
    Gone(IssuedBody),
    /// Preparation reclaimed; the binding is a permanent tombstone.
    Expired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingProposal {
    proposal_seq: u64,
    reference: IssuanceReference,
    result_digest: SignedResultDigest,
    issued_at_us: u64,
    recovery_until_us: u64,
    deadline_us: u64,
}

#[derive(Clone, Debug)]
struct TransactionRecord {
    request_digest: RequestDigest,
    public_key: PublicKeyBinding,
    ordinal: u64,
    prepare_deadline_us: u64,
    applied: AppliedState,
    pending: Option<PendingProposal>,
}

struct Invitation {
    policy: InvitationPolicy,
    lifecycle: Lifecycle,
    claims: u32,
    issued: u32,
    reserved: u32,
    delivered: u32,
    inflight: u16,
    next_ordinal: u64,
    /// One subject key maps to exactly one transaction forever. A key is never
    /// used for a second identity under the same invitation, even after a
    /// preparation is reclaimed.
    subjects: BTreeMap<PublicKeyBinding, TransactionId>,
}

impl Invitation {
    fn new(policy: InvitationPolicy) -> Self {
        Self {
            policy,
            lifecycle: Lifecycle::Open,
            claims: 0,
            issued: 0,
            reserved: 0,
            delivered: 0,
            inflight: 0,
            next_ordinal: 0,
            subjects: BTreeMap::new(),
        }
    }
}

/// In-memory `EnrollmentAuthority` transaction state for one set of invitations.
///
/// The value owns no I/O and no clock. It is intentionally not `Clone` and not
/// `Sync`: two copies or two concurrent writers could both commit the same
/// proposal, and only the upper layer's durable journal may define which writer
/// is authoritative after a restart.
pub struct InvitationLedger {
    tag: u64,
    limits: LedgerLimits,
    fence_epoch: Option<u64>,
    invitations: BTreeMap<InvitationId, Invitation>,
    records: BTreeMap<(InvitationId, TransactionId), TransactionRecord>,
    proposal_seq: u64,
    last_now_us: Option<u64>,
    /// Keeps the value `!Sync`: every transition needs one serialized writer.
    /// A `Mutex<InvitationLedger>` still works because `Cell<()>` is `Send`.
    _single_writer: PhantomData<Cell<()>>,
}

impl fmt::Debug for InvitationLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationLedger")
            .field("fence_epoch", &self.fence_epoch)
            .field("invitations", &self.invitations.len())
            .field("records", &self.records.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

fn issued_result(body: &IssuedBody) -> IssuedResult {
    IssuedResult {
        reference: body.reference,
        result_digest: body.result_digest,
        issued_at_us: body.issued_at_us,
        recovery_until_us: body.recovery_until_us,
        delivered_at_us: body.delivered_at_us,
    }
}

/// Whether an applied result may still be handed to a client at `now_us`.
///
/// The window is inclusive at `recovery_until_us`: that instant is the last one
/// at which the result is available, and `recovery_until_us + 1` is the first
/// instant that is refused. Every export path uses this predicate, and
/// [`InvitationLedger::sweep`] retires exactly when it becomes false, so the
/// boundary is defined once.
fn recovery_window_allows(recovery_until_us: u64, now_us: u64) -> bool {
    now_us <= recovery_until_us
}

fn result_is_recoverable(body: &IssuedBody, now_us: u64) -> bool {
    recovery_window_allows(body.recovery_until_us, now_us)
}

/// Exports an applied result only inside its recovery window.
///
/// Centralizing the check keeps [`InvitationLedger::claim`],
/// [`InvitationLedger::propose_issuance`],
/// [`InvitationLedger::commit_issuance`], and [`InvitationLedger::recover`] from
/// drifting: no caller can recover a result through a different API, and none of
/// them needs a preceding sweep.
fn export_issued_result(body: &IssuedBody, now_us: u64) -> Result<IssuedResult, EnrollmentError> {
    if result_is_recoverable(body, now_us) {
        Ok(issued_result(body))
    } else {
        Err(EnrollmentError::InviteRecoveryExpired)
    }
}

/// Whether the invitation currently admits a transition that would produce a new
/// identity.
///
/// This is the conservative expiry rule: once `expires` is reached, a live
/// `PREPARED` transaction cannot be issued either, so an expired invitation can
/// only recover an already-issued result. A `CLOSED` or `EXHAUSTED` invitation
/// is terminal for the same purpose.
fn ensure_invitation_admits_issuance(
    lifecycle: Lifecycle,
    policy: InvitationPolicy,
    now_us: u64,
) -> Result<(), EnrollmentError> {
    match lifecycle {
        Lifecycle::Closed { .. } => Err(EnrollmentError::InviteClosed),
        Lifecycle::Expired { .. } => Err(EnrollmentError::InviteExpired),
        Lifecycle::Exhausted { .. } => Err(EnrollmentError::InviteExhausted),
        Lifecycle::Open if now_us >= policy.expires_us => Err(EnrollmentError::InviteExpired),
        Lifecycle::Open => Ok(()),
    }
}

fn validate_time_range(now_us: u64) -> Result<(), EnrollmentError> {
    if now_us == 0 || now_us > MAX_TRUSTED_TIME_US {
        return Err(EnrollmentError::TimestampOutOfRange);
    }
    Ok(())
}

fn validate_policy(policy: &InvitationPolicy) -> Result<(), EnrollmentError> {
    if policy.invite_id.is_zero()
        || policy.not_before_us == 0
        || policy.not_before_us >= policy.expires_us
        || policy.expires_us > MAX_TRUSTED_TIME_US
        || policy.max_successes == 0
        || policy.max_successes > MAX_SUCCESSES_LIMIT
        || policy.max_inflight == 0
        || policy.max_inflight > MAX_INFLIGHT_LIMIT
        || policy.recovery_window_us == 0
        || policy.recovery_window_us > MAX_RECOVERY_WINDOW_US
        || policy.prepare_window_us == 0
        || policy.prepare_window_us > MAX_PREPARE_WINDOW_US
        || policy.policy_epoch == 0
    {
        return Err(EnrollmentError::InvalidPolicy);
    }
    Ok(())
}

impl InvitationLedger {
    /// Builds a ledger from validated invitation policies and table bounds.
    ///
    /// This performs no I/O and accepts no secret. Duplicate invitation ids,
    /// out-of-range windows, and over-budget limits fail closed before any state
    /// exists.
    pub fn new(
        policies: Vec<InvitationPolicy>,
        limits: LedgerLimits,
    ) -> Result<Self, EnrollmentError> {
        if limits.max_invitations == 0
            || limits.max_invitations > MAX_INVITATIONS
            || limits.max_records == 0
            || limits.max_records > MAX_RECORDS
        {
            return Err(EnrollmentError::InvalidPolicy);
        }
        if policies.len() > limits.max_invitations {
            return Err(EnrollmentError::InvitationTableFull);
        }
        let mut invitations = BTreeMap::new();
        for policy in policies {
            validate_policy(&policy)?;
            if invitations
                .insert(policy.invite_id, Invitation::new(policy))
                .is_some()
            {
                return Err(EnrollmentError::DuplicateInvitation);
            }
        }
        Ok(Self {
            tag: NEXT_LEDGER_TAG.fetch_add(1, Ordering::Relaxed),
            limits,
            fence_epoch: None,
            invitations,
            records: BTreeMap::new(),
            proposal_seq: 0,
            last_now_us: None,
            _single_writer: PhantomData,
        })
    }

    /// The configured table bounds.
    pub fn limits(&self) -> LedgerLimits {
        self.limits
    }

    /// How many transaction records are retained.
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    /// How many invitations are registered.
    pub fn invitation_count(&self) -> usize {
        self.invitations.len()
    }

    /// The externally supplied fence epoch, if the ledger has been fenced.
    pub fn fence_epoch(&self) -> Option<u64> {
        self.fence_epoch
    }

    /// The stored policy for one invitation.
    pub fn invitation_policy(
        &self,
        invite_id: InvitationId,
    ) -> Result<InvitationPolicy, EnrollmentError> {
        Ok(self
            .invitations
            .get(&invite_id)
            .ok_or(EnrollmentError::UnknownInvitation)?
            .policy)
    }

    /// The effective invitation state at `now_us`, without changing anything.
    ///
    /// A lapsed `expires` is reported as [`InvitationState::Expired`] even before
    /// [`Self::sweep`] latches it. This is a diagnostic view; it is not an
    /// authorization decision.
    pub fn invitation_state(
        &self,
        invite_id: InvitationId,
        now_us: u64,
    ) -> Result<InvitationState, EnrollmentError> {
        validate_time_range(now_us)?;
        let invitation = self
            .invitations
            .get(&invite_id)
            .ok_or(EnrollmentError::UnknownInvitation)?;
        let policy = invitation.policy;
        Ok(match invitation.lifecycle {
            Lifecycle::Open => {
                if now_us >= policy.expires_us {
                    InvitationState::Expired {
                        at_us: policy.expires_us,
                    }
                } else if invitation.issued >= policy.max_successes {
                    InvitationState::Exhausted { at_us: now_us }
                } else {
                    InvitationState::Open
                }
            }
            Lifecycle::Closed { at_us } => InvitationState::Revoked { at_us },
            Lifecycle::Expired { at_us } => InvitationState::Expired { at_us },
            Lifecycle::Exhausted { at_us } => InvitationState::Exhausted { at_us },
        })
    }

    /// A consistent snapshot of one invitation's counters.
    pub fn counters(&self, invite_id: InvitationId) -> Result<Counters, EnrollmentError> {
        let invitation = self
            .invitations
            .get(&invite_id)
            .ok_or(EnrollmentError::UnknownInvitation)?;
        let policy = invitation.policy;
        Ok(Counters {
            claims: invitation.claims,
            inflight: invitation.inflight,
            reserved: invitation.reserved,
            issued: invitation.issued,
            delivered: invitation.delivered,
            remaining_successes: policy
                .max_successes
                .saturating_sub(invitation.issued.saturating_add(invitation.reserved)),
            remaining_inflight: policy.max_inflight.saturating_sub(invitation.inflight),
            next_ordinal: invitation.next_ordinal,
        })
    }

    /// Claims one transaction (the `PREPARED` transition).
    ///
    /// Reserves one in-flight slot, binds the invitation to the exact request
    /// digest and subject key, and allocates the next subject ordinal. It does
    /// **not** consume a success unit: that happens only when an issuance is
    /// applied.
    ///
    /// A retry of the identical claim is idempotent. A retry of the same
    /// transaction id with a different digest or key, and a new transaction that
    /// reuses a key already bound under this invitation, are rejected without
    /// changing any state.
    ///
    /// The prepare deadline is `min(now_us + prepare_window, expires)`, so a
    /// preparation can never outlive the invitation. Once `expires` is reached,
    /// a retry of a live preparation is refused with
    /// [`EnrollmentError::InviteExpired`]; an already-issued result is still
    /// returned through its own recovery window.
    pub fn claim(
        &mut self,
        claim: &EnrollmentClaim,
        now_us: u64,
    ) -> Result<ClaimOutcome, EnrollmentError> {
        self.ensure_active()?;
        self.observe_time(now_us)?;
        if claim.transaction_id.is_zero()
            || claim.request_digest.is_zero()
            || claim.public_key.is_zero()
        {
            return Err(EnrollmentError::MalformedClaim);
        }
        let existing = self
            .records
            .get(&(claim.invite_id, claim.transaction_id))
            .map(|record| {
                (
                    record.request_digest,
                    record.public_key,
                    record.ordinal,
                    record.prepare_deadline_us,
                    record.applied,
                )
            });
        if let Some((request_digest, public_key, ordinal, prepare_deadline_us, applied)) = existing
        {
            if request_digest != claim.request_digest || public_key != claim.public_key {
                return Err(EnrollmentError::InviteBoundToDifferentRequest);
            }
            match applied {
                AppliedState::Issued(body) => {
                    return export_issued_result(&body, now_us).map(ClaimOutcome::AlreadyIssued);
                }
                AppliedState::Gone(_) => return Err(EnrollmentError::InviteRecoveryExpired),
                AppliedState::Expired => return Err(EnrollmentError::PreparationExpired),
                AppliedState::Prepared => {}
            }
            let (policy, lifecycle) = {
                let invitation = self
                    .invitations
                    .get(&claim.invite_id)
                    .ok_or(EnrollmentError::UnknownInvitation)?;
                (invitation.policy, invitation.lifecycle)
            };
            ensure_invitation_admits_issuance(lifecycle, policy, now_us)?;
            if now_us >= prepare_deadline_us {
                return Err(EnrollmentError::PreparationExpired);
            }
            return Ok(ClaimOutcome::Prepared(PreparedTransaction {
                invitation: claim.invite_id,
                transaction_id: claim.transaction_id,
                ordinal,
                prepare_deadline_us,
            }));
        }

        let (policy, lifecycle, claims, issued, inflight, next_ordinal, bound_to) = {
            let invitation = self
                .invitations
                .get(&claim.invite_id)
                .ok_or(EnrollmentError::UnknownInvitation)?;
            (
                invitation.policy,
                invitation.lifecycle,
                invitation.claims,
                invitation.issued,
                invitation.inflight,
                invitation.next_ordinal,
                invitation.subjects.get(&claim.public_key).copied(),
            )
        };
        ensure_invitation_admits_issuance(lifecycle, policy, now_us)?;
        if now_us < policy.not_before_us {
            return Err(EnrollmentError::InvitationNotYetValid);
        }
        if issued >= policy.max_successes {
            return Err(EnrollmentError::InviteExhausted);
        }
        if bound_to.is_some_and(|bound| bound != claim.transaction_id) {
            return Err(EnrollmentError::InviteBoundToDifferentRequest);
        }
        if self.records.len() >= self.limits.max_records {
            return Err(EnrollmentError::RecordTableFull);
        }
        if inflight >= policy.max_inflight {
            return Err(EnrollmentError::InflightLimitReached);
        }
        let ordinal = next_ordinal
            .checked_add(1)
            .ok_or(EnrollmentError::CounterOverflow)?;
        let prepare_deadline_us = now_us
            .checked_add(policy.prepare_window_us)
            .ok_or(EnrollmentError::CounterOverflow)?
            .min(policy.expires_us);
        let new_claims = claims
            .checked_add(1)
            .ok_or(EnrollmentError::CounterOverflow)?;
        let new_inflight = inflight
            .checked_add(1)
            .ok_or(EnrollmentError::CounterOverflow)?;

        self.records.insert(
            (claim.invite_id, claim.transaction_id),
            TransactionRecord {
                request_digest: claim.request_digest,
                public_key: claim.public_key,
                ordinal,
                prepare_deadline_us,
                applied: AppliedState::Prepared,
                pending: None,
            },
        );
        let invitation = self
            .invitations
            .get_mut(&claim.invite_id)
            .ok_or(EnrollmentError::UnknownInvitation)?;
        invitation.claims = new_claims;
        invitation.inflight = new_inflight;
        invitation.next_ordinal = ordinal;
        invitation
            .subjects
            .insert(claim.public_key, claim.transaction_id);
        self.last_now_us = Some(now_us);
        Ok(ClaimOutcome::Prepared(PreparedTransaction {
            invitation: claim.invite_id,
            transaction_id: claim.transaction_id,
            ordinal,
            prepare_deadline_us,
        }))
    }

    /// Proposes moving one prepared transaction to `ISSUED`.
    ///
    /// Reserves exactly one success unit and fixes the issuance reference, the
    /// signed-result digest, the issue instant, and the recovery instant. The
    /// applied record stays `PREPARED`, and the returned value is not an issuance:
    /// the caller must persist the artifact and then call [`Self::commit_issuance`].
    ///
    /// Repeating the proposal with the same digest returns the identical token.
    /// Proposing a different digest for the same subject is refused, because one
    /// subject may be signed exactly once.
    ///
    /// The returned proposal is committable only until the earlier of its
    /// `deadline_us` (capped at the invitation's `expires_us`) and its
    /// `recovery_until_us`. It reserves a success unit in this value only; it is
    /// not a lock on the durable store, and a sweep or a revoke that runs before
    /// the commit can reclaim it (see the module docs).
    ///
    /// If the issuance is already applied, this returns the same result as
    /// [`Self::recover`] when it is still inside the recovery window, and
    /// [`EnrollmentError::InviteRecoveryExpired`] otherwise, even if no sweep has
    /// run yet.
    ///
    /// A repeated proposal whose recovery instant has already passed is refused
    /// with [`EnrollmentError::InviteRecoveryExpired`] as well: the token could
    /// never be committed into an announceable result. Abandon it and propose
    /// again if the prepare window still allows a fresh recovery instant.
    pub fn propose_issuance(
        &mut self,
        claim: &EnrollmentClaim,
        result_digest: SignedResultDigest,
        now_us: u64,
    ) -> Result<IssueOutcome, EnrollmentError> {
        self.ensure_active()?;
        self.observe_time(now_us)?;
        if claim.transaction_id.is_zero()
            || claim.request_digest.is_zero()
            || claim.public_key.is_zero()
            || result_digest.is_zero()
        {
            return Err(EnrollmentError::MalformedClaim);
        }
        let key = (claim.invite_id, claim.transaction_id);
        let (policy, lifecycle, issued, reserved) = {
            let invitation = self
                .invitations
                .get(&claim.invite_id)
                .ok_or(EnrollmentError::UnknownInvitation)?;
            (
                invitation.policy,
                invitation.lifecycle,
                invitation.issued,
                invitation.reserved,
            )
        };
        let (ordinal, prepare_deadline_us, applied, pending) = {
            let record = self
                .records
                .get(&key)
                .ok_or(EnrollmentError::TransactionNotFound)?;
            if record.request_digest != claim.request_digest
                || record.public_key != claim.public_key
            {
                return Err(EnrollmentError::InviteBoundToDifferentRequest);
            }
            (
                record.ordinal,
                record.prepare_deadline_us,
                record.applied,
                record.pending,
            )
        };
        match applied {
            AppliedState::Issued(body) => {
                if body.result_digest != result_digest {
                    return Err(EnrollmentError::IssuanceConflict);
                }
                return export_issued_result(&body, now_us).map(IssueOutcome::Applied);
            }
            AppliedState::Gone(_) => return Err(EnrollmentError::InviteRecoveryExpired),
            AppliedState::Expired => return Err(EnrollmentError::PreparationExpired),
            AppliedState::Prepared => {}
        }
        // Expiry closes both new claims and further issuance: a preparation may
        // not become a new identity after `expires`.
        ensure_invitation_admits_issuance(lifecycle, policy, now_us)?;
        if now_us >= prepare_deadline_us {
            return Err(EnrollmentError::PreparationExpired);
        }
        if let Some(current) = pending {
            if current.result_digest != result_digest {
                return Err(EnrollmentError::IssuanceConflict);
            }
            if !recovery_window_allows(current.recovery_until_us, now_us) {
                return Err(EnrollmentError::InviteRecoveryExpired);
            }
            return Ok(IssueOutcome::Pending(PendingIssuance {
                ledger_tag: self.tag,
                invitation: claim.invite_id,
                transaction_id: claim.transaction_id,
                proposal_seq: current.proposal_seq,
                reference: current.reference,
                result_digest: current.result_digest,
                issued_at_us: current.issued_at_us,
                recovery_until_us: current.recovery_until_us,
                deadline_us: current.deadline_us,
            }));
        }
        let outstanding = issued
            .checked_add(reserved)
            .ok_or(EnrollmentError::CounterOverflow)?;
        if outstanding >= policy.max_successes {
            return Err(EnrollmentError::InviteExhausted);
        }
        // Lifecycle §9.3 rule 7. With the prepare deadline capped at `expires`,
        // `now_us + recovery_window` is already the smaller term; the `min` is
        // kept as the protocol formula and as defense for replayed records.
        let recovery_until_us = now_us
            .checked_add(policy.recovery_window_us)
            .ok_or(EnrollmentError::CounterOverflow)?
            .min(
                policy
                    .expires_us
                    .checked_add(policy.recovery_window_us)
                    .ok_or(EnrollmentError::CounterOverflow)?,
            );
        let proposal_seq = self
            .proposal_seq
            .checked_add(1)
            .ok_or(EnrollmentError::CounterOverflow)?;
        let new_reserved = reserved
            .checked_add(1)
            .ok_or(EnrollmentError::CounterOverflow)?;
        let reference = IssuanceReference {
            invitation: claim.invite_id,
            ordinal,
        };
        let proposal = PendingProposal {
            proposal_seq,
            reference,
            result_digest,
            issued_at_us: now_us,
            recovery_until_us,
            deadline_us: prepare_deadline_us,
        };

        let record = self
            .records
            .get_mut(&key)
            .ok_or(EnrollmentError::TransactionNotFound)?;
        record.pending = Some(proposal);
        let invitation = self
            .invitations
            .get_mut(&claim.invite_id)
            .ok_or(EnrollmentError::UnknownInvitation)?;
        invitation.reserved = new_reserved;
        self.proposal_seq = proposal_seq;
        self.last_now_us = Some(now_us);
        Ok(IssueOutcome::Pending(PendingIssuance {
            ledger_tag: self.tag,
            invitation: claim.invite_id,
            transaction_id: claim.transaction_id,
            proposal_seq,
            reference,
            result_digest,
            issued_at_us: now_us,
            recovery_until_us,
            deadline_us: prepare_deadline_us,
        }))
    }

    /// Applies a proposal as `ISSUED`.
    ///
    /// Call this only after the artifact named by
    /// [`PendingIssuance::reference`] and matched by
    /// [`PendingIssuance::result_digest`] is durable. This module cannot check
    /// that promise, and a caller that lies here reports a success it could lose.
    ///
    /// The committed state consumes exactly one success unit, releases the
    /// in-flight slot, and makes the result recoverable until
    /// [`PendingIssuance::recovery_until_us`]. Repeating the commit of the
    /// proposal that was applied returns the identical result; a superseded or
    /// foreign proposal is refused.
    ///
    /// The token must be the exact proposal generation that was applied. A token
    /// that merely shares the reference and digest with the applied state is
    /// refused, so a token from before an abandon/re-propose cycle cannot replay
    /// a later applied result.
    ///
    /// A commit at or after the invitation's `expires_us` is refused even if the
    /// artifact was already written. That is the conservative expiry rule: an
    /// expired invitation can recover an already-issued result but cannot mint a
    /// new identity. The caller must discard the artifact and abandon the
    /// proposal; the reservation is released by [`Self::abandon_issuance`] or the
    /// next sweep.
    ///
    /// Repeating the commit inside the recovery window returns the identical
    /// result; outside it, this returns the same
    /// [`EnrollmentError::InviteRecoveryExpired`] as [`Self::recover`], even if no
    /// sweep has run.
    ///
    /// The recovery instant is fixed at proposal time. A first commit after that
    /// instant is refused as well: the result would already be unrecoverable, so
    /// announcing it would violate the window the proposal promised.
    pub fn commit_issuance(
        &mut self,
        pending: &PendingIssuance,
        now_us: u64,
    ) -> Result<IssuedResult, EnrollmentError> {
        self.ensure_active()?;
        self.observe_time(now_us)?;
        if pending.ledger_tag != self.tag {
            return Err(EnrollmentError::ProposalNotCurrent);
        }
        let key = (pending.invitation, pending.transaction_id);
        let (policy, lifecycle, issued, reserved, inflight, applied, stored) = {
            let invitation = self
                .invitations
                .get(&pending.invitation)
                .ok_or(EnrollmentError::UnknownInvitation)?;
            let record = self
                .records
                .get(&key)
                .ok_or(EnrollmentError::TransactionNotFound)?;
            (
                invitation.policy,
                invitation.lifecycle,
                invitation.issued,
                invitation.reserved,
                invitation.inflight,
                record.applied,
                record.pending,
            )
        };
        if let AppliedState::Issued(body) = applied {
            if body.proposal_seq != pending.proposal_seq
                || body.reference != pending.reference
                || body.result_digest != pending.result_digest
            {
                return Err(EnrollmentError::ProposalNotCurrent);
            }
            return export_issued_result(&body, now_us);
        }
        match applied {
            AppliedState::Prepared => {}
            AppliedState::Gone(_) => return Err(EnrollmentError::InviteRecoveryExpired),
            AppliedState::Expired => return Err(EnrollmentError::PreparationExpired),
            AppliedState::Issued(_) => return Err(EnrollmentError::ProposalNotCurrent),
        }
        let Some(current) = stored else {
            return Err(EnrollmentError::ProposalNotCurrent);
        };
        if current.proposal_seq != pending.proposal_seq
            || current.reference != pending.reference
            || current.result_digest != pending.result_digest
            || current.issued_at_us != pending.issued_at_us
            || current.recovery_until_us != pending.recovery_until_us
            || current.deadline_us != pending.deadline_us
        {
            return Err(EnrollmentError::ProposalNotCurrent);
        }
        ensure_invitation_admits_issuance(lifecycle, policy, now_us)?;
        if now_us >= pending.deadline_us {
            return Err(EnrollmentError::PreparationExpired);
        }
        if !recovery_window_allows(current.recovery_until_us, now_us) {
            return Err(EnrollmentError::InviteRecoveryExpired);
        }
        let new_issued = issued
            .checked_add(1)
            .ok_or(EnrollmentError::CounterOverflow)?;
        if new_issued > policy.max_successes {
            return Err(EnrollmentError::InviteExhausted);
        }
        let new_reserved = reserved
            .checked_sub(1)
            .ok_or(EnrollmentError::InvariantViolation)?;
        let new_inflight = inflight
            .checked_sub(1)
            .ok_or(EnrollmentError::InvariantViolation)?;
        let body = IssuedBody {
            reference: current.reference,
            proposal_seq: current.proposal_seq,
            result_digest: current.result_digest,
            issued_at_us: current.issued_at_us,
            recovery_until_us: current.recovery_until_us,
            delivered_at_us: None,
        };

        let record = self
            .records
            .get_mut(&key)
            .ok_or(EnrollmentError::InvariantViolation)?;
        record.applied = AppliedState::Issued(body);
        record.pending = None;
        let invitation = self
            .invitations
            .get_mut(&pending.invitation)
            .ok_or(EnrollmentError::InvariantViolation)?;
        invitation.issued = new_issued;
        invitation.reserved = new_reserved;
        invitation.inflight = new_inflight;
        if new_issued == invitation.policy.max_successes {
            invitation.lifecycle = Lifecycle::Exhausted { at_us: now_us };
        }
        self.last_now_us = Some(now_us);
        export_issued_result(&body, now_us)
    }

    /// Discards a proposal whose artifact was not made durable.
    ///
    /// Releases the reserved success unit and returns the transaction to
    /// `PREPARED`, where the caller may propose again inside the same prepare
    /// window. It never reports success and never changes an applied issuance:
    /// abandoning a proposal that was already committed is refused, because a
    /// caller that saw a write fail must not talk itself out of a committed
    /// issuance it can still recover.
    ///
    /// The token must be the exact current proposal generation. A token that was
    /// superseded by an abandon/re-propose cycle is refused even if it shares the
    /// reference and digest with a later applied issuance.
    pub fn abandon_issuance(&mut self, pending: &PendingIssuance) -> Result<(), EnrollmentError> {
        self.ensure_active()?;
        if pending.ledger_tag != self.tag {
            return Err(EnrollmentError::ProposalNotCurrent);
        }
        let key = (pending.invitation, pending.transaction_id);
        let (applied, stored) = {
            let record = self
                .records
                .get(&key)
                .ok_or(EnrollmentError::TransactionNotFound)?;
            (record.applied, record.pending)
        };
        match applied {
            AppliedState::Issued(body) | AppliedState::Gone(body) => {
                if body.proposal_seq == pending.proposal_seq
                    && body.reference == pending.reference
                    && body.result_digest == pending.result_digest
                {
                    return Err(EnrollmentError::ProposalAlreadyApplied);
                }
                return Err(EnrollmentError::ProposalNotCurrent);
            }
            AppliedState::Expired => return Err(EnrollmentError::PreparationExpired),
            AppliedState::Prepared => {}
        }
        let Some(current) = stored else {
            return Err(EnrollmentError::ProposalNotCurrent);
        };
        if current.proposal_seq != pending.proposal_seq
            || current.reference != pending.reference
            || current.result_digest != pending.result_digest
            || current.issued_at_us != pending.issued_at_us
            || current.recovery_until_us != pending.recovery_until_us
            || current.deadline_us != pending.deadline_us
        {
            return Err(EnrollmentError::ProposalNotCurrent);
        }
        let invitation = self
            .invitations
            .get_mut(&pending.invitation)
            .ok_or(EnrollmentError::UnknownInvitation)?;
        invitation.reserved = invitation
            .reserved
            .checked_sub(1)
            .ok_or(EnrollmentError::InvariantViolation)?;
        let record = self
            .records
            .get_mut(&key)
            .ok_or(EnrollmentError::InvariantViolation)?;
        record.pending = None;
        Ok(())
    }

    /// Recovers the exact applied result for one transaction, read-only.
    ///
    /// Requires the same request digest and key as the claim. A different key or
    /// request is refused even inside the recovery window; a result past its
    /// recovery instant is refused; a not-yet-issued transaction is not a result.
    ///
    /// The invitation's own lifecycle does not gate this call: an applied result
    /// stays recoverable through `recovery_until_us` even after the invitation
    /// expired or was revoked. The window is inclusive; the first refused instant
    /// is `recovery_until_us + 1`, whether or not a sweep has retired the record.
    pub fn recover(
        &self,
        claim: &EnrollmentClaim,
        now_us: u64,
    ) -> Result<IssuedResult, EnrollmentError> {
        self.ensure_active()?;
        self.observe_time(now_us)?;
        let record = self
            .records
            .get(&(claim.invite_id, claim.transaction_id))
            .ok_or(EnrollmentError::TransactionNotFound)?;
        if record.request_digest != claim.request_digest || record.public_key != claim.public_key {
            return Err(EnrollmentError::InviteBoundToDifferentRequest);
        }
        match record.applied {
            AppliedState::Issued(body) => export_issued_result(&body, now_us),
            AppliedState::Gone(_) => Err(EnrollmentError::InviteRecoveryExpired),
            AppliedState::Prepared => Err(EnrollmentError::WrongPhase),
            AppliedState::Expired => Err(EnrollmentError::PreparationExpired),
        }
    }

    /// Records a client delivery acknowledgement for an applied issuance.
    ///
    /// Idempotent: repeats return the first acknowledgement instant and never
    /// extend recovery. Delivery may be acknowledged after the result retired;
    /// [`DeliveryRecord::result_available`] then reports `false`.
    ///
    /// This is the only post-issuance mutation that does not export the signed
    /// result, so it deliberately does not refuse a late acknowledgement. It
    /// reports the window through [`DeliveryRecord::result_available`] instead of
    /// turning the audit fact into a recovery extension.
    pub fn mark_delivered(
        &mut self,
        invite_id: InvitationId,
        transaction_id: TransactionId,
        reference: IssuanceReference,
        now_us: u64,
    ) -> Result<DeliveryRecord, EnrollmentError> {
        self.ensure_active()?;
        self.observe_time(now_us)?;
        let key = (invite_id, transaction_id);
        let (body, delivered_before, gone) = {
            let record = self
                .records
                .get(&key)
                .ok_or(EnrollmentError::TransactionNotFound)?;
            match record.applied {
                AppliedState::Issued(body) => (body, body.delivered_at_us, false),
                AppliedState::Gone(body) => (body, body.delivered_at_us, true),
                AppliedState::Prepared | AppliedState::Expired => {
                    return Err(EnrollmentError::WrongPhase);
                }
            }
        };
        if body.reference != reference {
            return Err(EnrollmentError::DeliveryReferenceMismatch);
        }
        let result_available = !gone && result_is_recoverable(&body, now_us);
        let delivered_at_us = match delivered_before {
            Some(delivered) => delivered,
            None => {
                let new_delivered = self
                    .invitations
                    .get(&invite_id)
                    .ok_or(EnrollmentError::InvariantViolation)?
                    .delivered
                    .checked_add(1)
                    .ok_or(EnrollmentError::CounterOverflow)?;
                let record = self
                    .records
                    .get_mut(&key)
                    .ok_or(EnrollmentError::InvariantViolation)?;
                match &mut record.applied {
                    AppliedState::Issued(body) | AppliedState::Gone(body) => {
                        body.delivered_at_us = Some(now_us);
                    }
                    AppliedState::Prepared | AppliedState::Expired => {
                        return Err(EnrollmentError::WrongPhase);
                    }
                }
                let invitation = self
                    .invitations
                    .get_mut(&invite_id)
                    .ok_or(EnrollmentError::InvariantViolation)?;
                invitation.delivered = new_delivered;
                self.last_now_us = Some(now_us);
                now_us
            }
        };
        Ok(DeliveryRecord {
            reference,
            delivered_at_us,
            result_available,
        })
    }

    /// Revokes an invitation and cancels its in-flight preparations.
    ///
    /// Revocation is an administrative act: it stops new claims and further
    /// issuance, and it releases the in-flight slots rather than leaving them to
    /// expire. Results that were already issued remain recoverable for their own
    /// window; the client already holds that decision.
    ///
    /// An invitation that already lapsed or consumed its budget is terminal and
    /// is not rewritten into a revocation: it accepts no new claim either way, and
    /// a preparation that outlived `expires` can no longer be issued. Closing an
    /// already revoked invitation is an idempotent no-op.
    ///
    /// A close that runs between a proposal and its commit tombstones the
    /// preparation and releases its reservation; the commit then fails with
    /// [`EnrollmentError::PreparationExpired`]. The ledger cannot prevent that
    /// interleaving; the upper layer must keep the propose -> write -> commit
    /// sequence inside one serialized writer transaction.
    pub fn close_invitation(
        &mut self,
        invite_id: InvitationId,
        now_us: u64,
    ) -> Result<CloseReport, EnrollmentError> {
        self.ensure_active()?;
        self.observe_time(now_us)?;
        let (lifecycle, policy) = {
            let invitation = self
                .invitations
                .get(&invite_id)
                .ok_or(EnrollmentError::UnknownInvitation)?;
            (invitation.lifecycle, invitation.policy)
        };
        match lifecycle {
            Lifecycle::Closed { .. } => {
                return Ok(CloseReport {
                    abandoned_preparations: 0,
                });
            }
            Lifecycle::Expired { .. } => return Err(EnrollmentError::InviteExpired),
            Lifecycle::Exhausted { .. } => return Err(EnrollmentError::InviteExhausted),
            Lifecycle::Open => {}
        }
        // A lapsed invitation is terminal even before `sweep` latched it.
        if now_us >= policy.expires_us {
            return Err(EnrollmentError::InviteExpired);
        }
        let keys: Vec<(InvitationId, TransactionId)> = self
            .records
            .iter()
            .filter(|((invite, _), record)| {
                *invite == invite_id && record.applied == AppliedState::Prepared
            })
            .map(|(key, _)| *key)
            .collect();
        let abandoned_preparations = keys.len();
        let released_inflight = u16::try_from(abandoned_preparations)
            .map_err(|_| EnrollmentError::InvariantViolation)?;
        let released_reservations = u32::try_from(
            keys.iter()
                .filter(|key| {
                    self.records
                        .get(*key)
                        .is_some_and(|record| record.pending.is_some())
                })
                .count(),
        )
        .map_err(|_| EnrollmentError::InvariantViolation)?;
        // Every fallible accounting check happens before the records change, so a
        // refused close cannot leave half of the transaction set reclaimed.
        let (inflight, reserved) = {
            let invitation = self
                .invitations
                .get(&invite_id)
                .ok_or(EnrollmentError::UnknownInvitation)?;
            (invitation.inflight, invitation.reserved)
        };
        let new_inflight = inflight
            .checked_sub(released_inflight)
            .ok_or(EnrollmentError::InvariantViolation)?;
        let new_reserved = reserved
            .checked_sub(released_reservations)
            .ok_or(EnrollmentError::InvariantViolation)?;

        for key in &keys {
            let record = self
                .records
                .get_mut(key)
                .ok_or(EnrollmentError::InvariantViolation)?;
            record.pending = None;
            record.applied = AppliedState::Expired;
        }
        let invitation = self
            .invitations
            .get_mut(&invite_id)
            .ok_or(EnrollmentError::InvariantViolation)?;
        invitation.inflight = new_inflight;
        invitation.reserved = new_reserved;
        invitation.lifecycle = Lifecycle::Closed { at_us: now_us };
        self.last_now_us = Some(now_us);
        Ok(CloseReport {
            abandoned_preparations,
        })
    }

    /// Reclaims expired preparations and retires expired results.
    ///
    /// Deterministic and idempotent: it only touches records whose own deadlines
    /// have passed. It never evicts a live record to free a table slot, never
    /// forgets a binding, and never changes a success count. Call it on a timer;
    /// a ledger that never sweeps keeps stale reservations until it does.
    ///
    /// A sweep that runs between a proposal and its commit after the prepare
    /// deadline reclaims the preparation, so the commit fails with
    /// [`EnrollmentError::PreparationExpired`] even if the sweep also latched the
    /// invitation as expired. Without a sweep, a commit at or after `expires`
    /// fails with [`EnrollmentError::InviteExpired`]. That is the race the upper
    /// layer must exclude by serializing propose -> durable write -> commit; this
    /// value does not lock the durable store (see the module docs).
    pub fn sweep(&mut self, now_us: u64) -> Result<SweepReport, EnrollmentError> {
        self.ensure_active()?;
        self.observe_time(now_us)?;
        let mut expired_results = 0usize;
        let mut expired_invitations = 0usize;

        let mut reclaimed = Vec::new();
        let mut retired = Vec::new();
        for (key, record) in &self.records {
            match record.applied {
                AppliedState::Prepared => {
                    if now_us >= record.prepare_deadline_us {
                        reclaimed.push(*key);
                    }
                }
                AppliedState::Issued(body) => {
                    if !result_is_recoverable(&body, now_us) {
                        retired.push(*key);
                    }
                }
                AppliedState::Gone(_) | AppliedState::Expired => {}
            }
        }
        // Group the deltas and validate every subtraction before any record
        // changes, so a refused sweep cannot leave counters and records out of
        // step.
        let mut reclaim_counts: BTreeMap<InvitationId, (u16, u32)> = BTreeMap::new();
        for key in &reclaimed {
            let record = self
                .records
                .get(key)
                .ok_or(EnrollmentError::InvariantViolation)?;
            let counts = reclaim_counts.entry(key.0).or_insert((0, 0));
            counts.0 = counts
                .0
                .checked_add(1)
                .ok_or(EnrollmentError::CounterOverflow)?;
            if record.pending.is_some() {
                counts.1 = counts
                    .1
                    .checked_add(1)
                    .ok_or(EnrollmentError::CounterOverflow)?;
            }
        }
        for (invite_id, (released_inflight, released_reservations)) in &reclaim_counts {
            let invitation = self
                .invitations
                .get(invite_id)
                .ok_or(EnrollmentError::InvariantViolation)?;
            invitation
                .inflight
                .checked_sub(*released_inflight)
                .ok_or(EnrollmentError::InvariantViolation)?;
            invitation
                .reserved
                .checked_sub(*released_reservations)
                .ok_or(EnrollmentError::InvariantViolation)?;
        }
        for key in &reclaimed {
            let record = self
                .records
                .get_mut(key)
                .ok_or(EnrollmentError::InvariantViolation)?;
            record.pending = None;
            record.applied = AppliedState::Expired;
        }
        for (invite_id, (released_inflight, released_reservations)) in reclaim_counts {
            let invitation = self
                .invitations
                .get_mut(&invite_id)
                .ok_or(EnrollmentError::InvariantViolation)?;
            invitation.inflight -= released_inflight;
            invitation.reserved -= released_reservations;
        }
        let expired_preparations = reclaimed.len();
        for key in retired {
            let record = self
                .records
                .get_mut(&key)
                .ok_or(EnrollmentError::InvariantViolation)?;
            if let AppliedState::Issued(body) = record.applied {
                record.applied = AppliedState::Gone(body);
                expired_results += 1;
            }
        }
        let mut lapsed = Vec::new();
        for (invite_id, invitation) in &self.invitations {
            if invitation.lifecycle == Lifecycle::Open && now_us >= invitation.policy.expires_us {
                lapsed.push(*invite_id);
            }
        }
        for invite_id in lapsed {
            let invitation = self
                .invitations
                .get_mut(&invite_id)
                .ok_or(EnrollmentError::InvariantViolation)?;
            let expires_us = invitation.policy.expires_us;
            invitation.lifecycle = Lifecycle::Expired { at_us: expires_us };
            expired_invitations += 1;
        }
        self.last_now_us = Some(now_us);
        Ok(SweepReport {
            expired_preparations,
            expired_results,
            expired_invitations,
        })
    }

    /// Fences this ledger against an external writer epoch.
    ///
    /// The epoch must come from an independent fencing authority; this type only
    /// records it. Once fenced, the ledger refuses every transition and every
    /// result recovery, because announcing a result from a writer that has been
    /// fenced off could duplicate an identity. A lower or equal epoch is stale.
    pub fn fence(&mut self, epoch: u64) -> Result<(), EnrollmentError> {
        if epoch == 0 {
            return Err(EnrollmentError::StaleFence);
        }
        match self.fence_epoch {
            Some(current) if epoch <= current => Err(EnrollmentError::StaleFence),
            _ => {
                self.fence_epoch = Some(epoch);
                Ok(())
            }
        }
    }

    fn ensure_active(&self) -> Result<(), EnrollmentError> {
        if self.fence_epoch.is_some() {
            Err(EnrollmentError::AuthorityFenced)
        } else {
            Ok(())
        }
    }

    fn observe_time(&self, now_us: u64) -> Result<(), EnrollmentError> {
        validate_time_range(now_us)?;
        match self.last_now_us {
            Some(last) if now_us < last => Err(EnrollmentError::ClockRegression),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
