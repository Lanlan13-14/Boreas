#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Persistent invitation enrollment service: a write-ahead operation log
//! wrapped around the in-memory [`InvitationLedger`] from `boreas-pki`.
//!
//! # Design
//!
//! `InvitationLedger` is authoritative for every state transition (atomic
//! success counting, recovery windows, key binding) but owns no I/O, is not
//! `Clone`, and offers no snapshot/clone of its private state. This module
//! therefore persists *operations*, not state:
//!
//! * The durable truth is the pair `(policies.bin, ops.log)`. `policies.bin`
//!   holds every [`InviteSpec`] ever created; `ops.log` is an append-only
//!   sequence of framed records (`u32 BE len || payload`), each payload one
//!   replayable [`RecordedOperation`].
//! * On [`PersistentInviteService::open`] a fresh ledger is built from the
//!   policies and every logged operation is replayed in order at its recorded
//!   timestamp, reconstructing the exact in-memory ledger. A torn tail
//!   (frame header or payload cut short, e.g. by power loss) is truncated and
//!   ignored; a *complete* record that fails to decode or apply aborts the
//!   open with `E_ENROLL_LOG_CORRUPT` — committed history is never skipped.
//! * Live writes follow "log intent, then apply": the framed record is
//!   appended and `sync_all()`ed first; only then is the in-memory ledger
//!   mutated. If the in-memory apply fails, the file is truncated back to the
//!   previous length and synced again, so disk and memory never diverge. If
//!   the disk write itself fails, memory is never touched.
//! * Directory mode `0700`, files `0600`, verified on every open.
//!
//! # `submit_request` and the issuance closure
//!
//! `submit_request` is one protected transaction: recover-fast-path, claim,
//! caller closure, propose, commit. The closure is
//! `FnOnce() -> Result<(Vec<u8>, [32]u8), String>` returning the signed artifact
//! bytes and their digest. It runs *after* a speculative in-memory claim has
//! proven the enrollment admissible, but *before* anything is logged; if it
//! fails the speculative claim is discarded by rebuilding the ledger from the
//! logged operations, so a failed submission leaves no trace. Once the closure
//! succeeds, first the claim and then the issuance are logged and synced, and
//! only then proposed/committed in memory. A retry with the same transaction
//! id, request digest and public key after a lost response hits the recover
//! fast path: the closure is never called again and no second success unit is
//! consumed. The service stores digests only — artifact bytes are returned to
//! the caller on first issuance and are the caller's responsibility to persist
//! (recovery replies carry an empty `result_bytes`).
//!
//! Timestamps must be non-decreasing across calls (enforced by the ledger's
//! clock-regression check); `open` likewise expects `now_us` not older than
//! the last logged operation.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use boreas_pki::v4_enroll::{
    ClaimOutcome, EnrollmentClaim, EnrollmentError, EnrollmentMode, InvitationId, InvitationLedger,
    InvitationPolicy, IssuancePhase, IssuanceReference, IssueOutcome, IssuedResult, LedgerLimits,
    PublicKeyBinding, RequestDigest, SignedResultDigest, TransactionId,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

/// Exact error returned when a complete log record cannot be decoded/applied.
pub const E_ENROLL_LOG_CORRUPT: &str = "E_ENROLL_LOG_CORRUPT";
/// Exact error returned when `policies.bin` cannot be decoded.
pub const E_ENROLL_POLICIES_CORRUPT: &str = "E_ENROLL_POLICIES_CORRUPT";

const POLICIES_FILE: &str = "policies.bin";
const POLICIES_TMP_FILE: &str = "policies.bin.tmp";
const OPS_FILE: &str = "ops.log";
const POLICIES_MAGIC: &[u8; 5] = b"BIPS1";
/// invite(16) + mode(1) + 8+8+4+2+8+8+8 = 63 bytes per stored policy.
const POLICY_RECORD_LEN: usize = 63;
/// Sanity bound for one log frame payload.
const MAX_FRAME_LEN: usize = 1_048_576;

const TAG_CLAIM: u8 = 1;
const TAG_ISSUE: u8 = 2;
const TAG_MARK_DELIVERED: u8 = 3;
const TAG_CLOSE: u8 = 4;
const TAG_SWEEP: u8 = 5;
const TAG_FENCE: u8 = 6;

/// `(invite_id, transaction_id)` -> the exact reference issued for it.
///
/// `IssuanceReference` has no public constructor, so references are captured
/// from `PendingIssuance`/`IssuedResult` values produced by the ledger and
/// cached here for use by `mark_delivered` (which identifies a delivery by
/// ordinal instead of an opaque reference the caller could never build).
type RefCache = BTreeMap<([u8; 16], [u8; 16]), IssuanceReference>;

fn corrupt() -> String {
    E_ENROLL_LOG_CORRUPT.to_string()
}

fn io_err(context: &str, e: &std::io::Error) -> String {
    format!("E_ENROLL_IO {context}: {e}")
}

fn enroll_err(e: EnrollmentError) -> String {
    e.to_string()
}

/// Which subject family an invitation enrolls. Mirrors
/// [`EnrollmentMode`] with plain-data ergonomics for callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InviteMode {
    /// One device identity per successful issuance.
    Device,
    /// One group credential copy per successful delivery.
    Group,
}

impl InviteMode {
    fn to_enrollment_mode(self) -> EnrollmentMode {
        match self {
            Self::Device => EnrollmentMode::Device,
            Self::Group => EnrollmentMode::Group,
        }
    }

    fn from_enrollment_mode(mode: EnrollmentMode) -> Self {
        match mode {
            EnrollmentMode::Device => Self::Device,
            EnrollmentMode::Group => Self::Group,
        }
    }
}

/// Plain-data invitation policy accepted by
/// [`PersistentInviteService::create_invitation`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InviteSpec {
    pub invite_id: [u8; 16],
    pub mode: InviteMode,
    pub not_before_us: u64,
    pub expires_us: u64,
    pub max_successes: u32,
    pub max_inflight: u16,
    pub recovery_window_us: u64,
    pub prepare_window_us: u64,
    pub policy_epoch: u64,
}

impl InviteSpec {
    /// Converts to the core ledger policy type.
    pub fn to_policy(self) -> InvitationPolicy {
        InvitationPolicy {
            invite_id: InvitationId::from_bytes(self.invite_id),
            mode: self.mode.to_enrollment_mode(),
            not_before_us: self.not_before_us,
            expires_us: self.expires_us,
            max_successes: self.max_successes,
            max_inflight: self.max_inflight,
            recovery_window_us: self.recovery_window_us,
            prepare_window_us: self.prepare_window_us,
            policy_epoch: self.policy_epoch,
        }
    }

    /// Converts a core ledger policy back to the plain-data form.
    pub fn from_policy(policy: InvitationPolicy) -> Self {
        Self {
            invite_id: *policy.invite_id.as_bytes(),
            mode: InviteMode::from_enrollment_mode(policy.mode),
            not_before_us: policy.not_before_us,
            expires_us: policy.expires_us,
            max_successes: policy.max_successes,
            max_inflight: policy.max_inflight,
            recovery_window_us: policy.recovery_window_us,
            prepare_window_us: policy.prepare_window_us,
            policy_epoch: policy.policy_epoch,
        }
    }
}

/// Invitation identifier bytes returned by `create_invitation`.
pub type InviteIdBytes = [u8; 16];

/// One verified enrollment request presented to `submit_request`.
///
/// All digests/bindings must be computed by the caller over the exact verified
/// request bytes; the ledger only compares them for identity. All-zero ids,
/// digests or bindings are rejected by the ledger as malformed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnrollRequestData {
    pub invite_id: [u8; 16],
    pub transaction_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub public_key_binding: [u8; 32],
}

impl EnrollRequestData {
    fn claim(self) -> EnrollmentClaim {
        EnrollmentClaim::new(
            InvitationId::from_bytes(self.invite_id),
            TransactionId::from_bytes(self.transaction_id),
            RequestDigest::from_bytes(self.request_digest),
            PublicKeyBinding::from_bytes(self.public_key_binding),
        )
    }

    fn cache_key(self) -> ([u8; 16], [u8; 16]) {
        (self.invite_id, self.transaction_id)
    }
}

/// Outcome of a successful `submit_request` / `recover`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnrollReplyData {
    /// This call performed the issuance. `result_bytes` are the exact artifact
    /// bytes returned by the caller's closure; the caller must persist them
    /// (only their digest is stored here).
    Issued {
        reference_ordinal: u64,
        result_digest: [u8; 32],
        result_bytes: Vec<u8>,
        issued_at_us: u64,
        recovery_until_us: u64,
    },
    /// The transaction was already issued and is still inside its recovery
    /// window; nothing was re-issued and no success unit was consumed.
    /// `result_bytes` is empty: the artifact is located by the caller via
    /// `reference_ordinal`/`result_digest` in its own durable store.
    Recovered {
        reference_ordinal: u64,
        result_digest: [u8; 32],
        result_bytes: Vec<u8>,
        issued_at_us: u64,
        recovery_until_us: u64,
        delivered: bool,
    },
}

fn issued_reply(result: IssuedResult, result_bytes: Vec<u8>) -> EnrollReplyData {
    EnrollReplyData::Issued {
        reference_ordinal: result.reference().ordinal(),
        result_digest: *result.result_digest().as_bytes(),
        result_bytes,
        issued_at_us: result.issued_at_us(),
        recovery_until_us: result.recovery_until_us(),
    }
}

fn recovered_reply(result: IssuedResult) -> EnrollReplyData {
    EnrollReplyData::Recovered {
        reference_ordinal: result.reference().ordinal(),
        result_digest: *result.result_digest().as_bytes(),
        result_bytes: Vec::new(),
        issued_at_us: result.issued_at_us(),
        recovery_until_us: result.recovery_until_us(),
        delivered: result.phase() == IssuancePhase::Delivered,
    }
}

/// Proof that a delivery acknowledgement was recorded. Repeats return the
/// first acknowledgement instant and never extend recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryData {
    pub reference_ordinal: u64,
    pub delivered_at_us: u64,
    pub result_available: bool,
}

/// Consistent per-invitation counters (mirrors the ledger's `Counters` plus
/// the configured success budget).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InviteCounters {
    /// `PREPARED` transitions (including reclaimed ones).
    pub claims: u32,
    /// Currently `PREPARED` transactions.
    pub inflight: u16,
    /// Success units held by pending proposals.
    pub reserved: u32,
    /// Applied issuances; the counted success total.
    pub issued: u32,
    /// Deliveries acknowledged.
    pub delivered: u32,
    /// `max_successes - issued - reserved`.
    pub remaining_successes: u32,
    /// `max_inflight - inflight`.
    pub remaining_inflight: u16,
    /// Next per-invitation subject ordinal.
    pub next_ordinal: u64,
    /// Configured success budget for this invitation.
    pub max_successes: u32,
}

/// One replayable operation in `ops.log`. This is the persisted truth: a
/// ledger rebuilt from `policies.bin` plus this sequence (replayed at the
/// recorded timestamps) reproduces the exact in-memory state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecordedOperation {
    /// `claim` only. A claim that is never followed by its issue stays
    /// `PREPARED` until its prepare deadline and is reclaimed by `sweep`.
    Claim {
        invite_id: [u8; 16],
        transaction_id: [u8; 16],
        request_digest: [u8; 32],
        public_key: [u8; 32],
        now_us: u64,
    },
    /// `propose_issuance` + `commit_issuance` as one atomic logged step. The
    /// proposal is rebuilt deterministically during replay (same claim, same
    /// digest, same timestamp), so the pending token never needs to be stored.
    Issue {
        invite_id: [u8; 16],
        transaction_id: [u8; 16],
        request_digest: [u8; 32],
        public_key: [u8; 32],
        result_digest: [u8; 32],
        now_us: u64,
    },
    /// `mark_delivered`, identified by the issuance ordinal.
    MarkDelivered {
        invite_id: [u8; 16],
        transaction_id: [u8; 16],
        ordinal: u64,
        now_us: u64,
    },
    /// `close_invitation` (revoke).
    Close { invite_id: [u8; 16], now_us: u64 },
    /// `sweep`.
    Sweep { now_us: u64 },
    /// `fence`.
    Fence { epoch: u64 },
}

impl RecordedOperation {
    fn claim_data(&self) -> Option<(&[u8; 16], &[u8; 16], &[u8; 32], &[u8; 32], u64)> {
        match self {
            Self::Claim {
                invite_id,
                transaction_id,
                request_digest,
                public_key,
                now_us,
            }
            | Self::Issue {
                invite_id,
                transaction_id,
                request_digest,
                public_key,
                now_us,
                ..
            } => Some((
                invite_id,
                transaction_id,
                request_digest,
                public_key,
                *now_us,
            )),
            _ => None,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match *self {
            Self::Claim {
                invite_id,
                transaction_id,
                request_digest,
                public_key,
                now_us,
            } => {
                out.push(TAG_CLAIM);
                out.extend_from_slice(&invite_id);
                out.extend_from_slice(&transaction_id);
                out.extend_from_slice(&request_digest);
                out.extend_from_slice(&public_key);
                out.extend_from_slice(&now_us.to_be_bytes());
            }
            Self::Issue {
                invite_id,
                transaction_id,
                request_digest,
                public_key,
                result_digest,
                now_us,
            } => {
                out.push(TAG_ISSUE);
                out.extend_from_slice(&invite_id);
                out.extend_from_slice(&transaction_id);
                out.extend_from_slice(&request_digest);
                out.extend_from_slice(&public_key);
                out.extend_from_slice(&result_digest);
                out.extend_from_slice(&now_us.to_be_bytes());
            }
            Self::MarkDelivered {
                invite_id,
                transaction_id,
                ordinal,
                now_us,
            } => {
                out.push(TAG_MARK_DELIVERED);
                out.extend_from_slice(&invite_id);
                out.extend_from_slice(&transaction_id);
                out.extend_from_slice(&ordinal.to_be_bytes());
                out.extend_from_slice(&now_us.to_be_bytes());
            }
            Self::Close { invite_id, now_us } => {
                out.push(TAG_CLOSE);
                out.extend_from_slice(&invite_id);
                out.extend_from_slice(&now_us.to_be_bytes());
            }
            Self::Sweep { now_us } => {
                out.push(TAG_SWEEP);
                out.extend_from_slice(&now_us.to_be_bytes());
            }
            Self::Fence { epoch } => {
                out.push(TAG_FENCE);
                out.extend_from_slice(&epoch.to_be_bytes());
            }
        }
        out
    }

    fn decode(payload: &[u8]) -> Result<Self, String> {
        let (tag, rest) = payload.split_first().ok_or_else(corrupt)?;
        let mut cur = Cursor { buf: rest, pos: 0 };
        let op = match *tag {
            TAG_CLAIM => {
                let invite_id = cur.take16()?;
                let transaction_id = cur.take16()?;
                let request_digest = cur.take32()?;
                let public_key = cur.take32()?;
                let now_us = cur.take_u64()?;
                Self::Claim {
                    invite_id,
                    transaction_id,
                    request_digest,
                    public_key,
                    now_us,
                }
            }
            TAG_ISSUE => {
                let invite_id = cur.take16()?;
                let transaction_id = cur.take16()?;
                let request_digest = cur.take32()?;
                let public_key = cur.take32()?;
                let result_digest = cur.take32()?;
                let now_us = cur.take_u64()?;
                Self::Issue {
                    invite_id,
                    transaction_id,
                    request_digest,
                    public_key,
                    result_digest,
                    now_us,
                }
            }
            TAG_MARK_DELIVERED => {
                let invite_id = cur.take16()?;
                let transaction_id = cur.take16()?;
                let ordinal = cur.take_u64()?;
                let now_us = cur.take_u64()?;
                Self::MarkDelivered {
                    invite_id,
                    transaction_id,
                    ordinal,
                    now_us,
                }
            }
            TAG_CLOSE => {
                let invite_id = cur.take16()?;
                let now_us = cur.take_u64()?;
                Self::Close { invite_id, now_us }
            }
            TAG_SWEEP => Self::Sweep {
                now_us: cur.take_u64()?,
            },
            TAG_FENCE => Self::Fence {
                epoch: cur.take_u64()?,
            },
            _ => return Err(corrupt()),
        };
        if cur.pos != cur.buf.len() {
            return Err(corrupt());
        }
        Ok(op)
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or_else(corrupt)?;
        let slice = self.buf.get(self.pos..end).ok_or_else(corrupt)?;
        self.pos = end;
        Ok(slice)
    }

    fn take16(&mut self) -> Result<[u8; 16], String> {
        let slice = self.take(16)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn take32(&mut self) -> Result<[u8; 32], String> {
        let slice = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn take_u64(&mut self) -> Result<u64, String> {
        let slice = self.take(8)?;
        let mut out = [0u8; 8];
        out.copy_from_slice(slice);
        Ok(u64::from_be_bytes(out))
    }
}

/// Applies one recorded operation to a ledger, capturing any issued reference.
/// During replay `PendingIssuance` tokens are intermediate values only; the
/// reference they carry is cached for later `mark_delivered` calls.
fn apply_op(
    ledger: &mut InvitationLedger,
    op: &RecordedOperation,
    refs: &mut RefCache,
) -> Result<(), String> {
    match *op {
        RecordedOperation::Claim {
            invite_id,
            transaction_id,
            request_digest,
            public_key,
            now_us,
        } => {
            let claim = claim_of(invite_id, transaction_id, request_digest, public_key);
            ledger.claim(&claim, now_us).map_err(enroll_err)?;
        }
        RecordedOperation::Issue {
            invite_id,
            transaction_id,
            request_digest,
            public_key,
            result_digest,
            now_us,
        } => {
            let claim = claim_of(invite_id, transaction_id, request_digest, public_key);
            let outcome = ledger
                .propose_issuance(
                    &claim,
                    SignedResultDigest::from_bytes(result_digest),
                    now_us,
                )
                .map_err(enroll_err)?;
            match outcome {
                IssueOutcome::Pending(pending) => {
                    let reference = pending.reference();
                    let issued = ledger
                        .commit_issuance(&pending, now_us)
                        .map_err(enroll_err)?;
                    refs.insert((invite_id, transaction_id), issued.reference());
                    let _ = reference;
                }
                IssueOutcome::Applied(already) => {
                    refs.insert((invite_id, transaction_id), already.reference());
                }
            }
        }
        RecordedOperation::MarkDelivered {
            invite_id,
            transaction_id,
            ordinal,
            now_us,
        } => {
            let reference = refs
                .get(&(invite_id, transaction_id))
                .copied()
                .filter(|reference| reference.ordinal() == ordinal)
                .ok_or_else(corrupt)?;
            ledger
                .mark_delivered(
                    InvitationId::from_bytes(invite_id),
                    TransactionId::from_bytes(transaction_id),
                    reference,
                    now_us,
                )
                .map_err(enroll_err)?;
        }
        RecordedOperation::Close { invite_id, now_us } => {
            ledger
                .close_invitation(InvitationId::from_bytes(invite_id), now_us)
                .map_err(enroll_err)?;
        }
        RecordedOperation::Sweep { now_us } => {
            ledger.sweep(now_us).map_err(enroll_err)?;
        }
        RecordedOperation::Fence { epoch } => {
            ledger.fence(epoch).map_err(enroll_err)?;
        }
    }
    Ok(())
}

fn claim_of(
    invite_id: [u8; 16],
    transaction_id: [u8; 16],
    request_digest: [u8; 32],
    public_key: [u8; 32],
) -> EnrollmentClaim {
    EnrollmentClaim::new(
        InvitationId::from_bytes(invite_id),
        TransactionId::from_bytes(transaction_id),
        RequestDigest::from_bytes(request_digest),
        PublicKeyBinding::from_bytes(public_key),
    )
}

fn encode_policies(specs: &[InviteSpec]) -> Vec<u8> {
    let mut out = Vec::with_capacity(POLICIES_MAGIC.len() + 4 + specs.len() * POLICY_RECORD_LEN);
    out.extend_from_slice(POLICIES_MAGIC);
    out.extend_from_slice(&(specs.len() as u32).to_be_bytes());
    for spec in specs {
        out.extend_from_slice(&spec.invite_id);
        out.push(match spec.mode {
            InviteMode::Device => 0,
            InviteMode::Group => 1,
        });
        out.extend_from_slice(&spec.not_before_us.to_be_bytes());
        out.extend_from_slice(&spec.expires_us.to_be_bytes());
        out.extend_from_slice(&spec.max_successes.to_be_bytes());
        out.extend_from_slice(&spec.max_inflight.to_be_bytes());
        out.extend_from_slice(&spec.recovery_window_us.to_be_bytes());
        out.extend_from_slice(&spec.prepare_window_us.to_be_bytes());
        out.extend_from_slice(&spec.policy_epoch.to_be_bytes());
    }
    out
}

fn decode_policies(bytes: &[u8]) -> Result<Vec<InviteSpec>, String> {
    let header = POLICIES_MAGIC.len() + 4;
    if bytes.len() < header || &bytes[..POLICIES_MAGIC.len()] != POLICIES_MAGIC {
        return Err(E_ENROLL_POLICIES_CORRUPT.to_string());
    }
    let mut count_bytes = [0u8; 4];
    count_bytes.copy_from_slice(&bytes[POLICIES_MAGIC.len()..header]);
    let count = u32::from_be_bytes(count_bytes) as usize;
    let expected = header
        .checked_add(
            count
                .checked_mul(POLICY_RECORD_LEN)
                .ok_or_else(|| E_ENROLL_POLICIES_CORRUPT.to_string())?,
        )
        .ok_or_else(|| E_ENROLL_POLICIES_CORRUPT.to_string())?;
    if bytes.len() != expected {
        return Err(E_ENROLL_POLICIES_CORRUPT.to_string());
    }
    let mut specs = Vec::with_capacity(count);
    let mut pos = header;
    for _ in 0..count {
        let rec = &bytes[pos..pos + POLICY_RECORD_LEN];
        pos += POLICY_RECORD_LEN;
        let mut invite_id = [0u8; 16];
        invite_id.copy_from_slice(&rec[0..16]);
        let mode = match rec[16] {
            0 => InviteMode::Device,
            1 => InviteMode::Group,
            _ => return Err(E_ENROLL_POLICIES_CORRUPT.to_string()),
        };
        let u64_at = |offset: usize| -> u64 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&rec[offset..offset + 8]);
            u64::from_be_bytes(buf)
        };
        let mut u32_bytes = [0u8; 4];
        u32_bytes.copy_from_slice(&rec[33..37]);
        let mut u16_bytes = [0u8; 2];
        u16_bytes.copy_from_slice(&rec[37..39]);
        specs.push(InviteSpec {
            invite_id,
            mode,
            not_before_us: u64_at(17),
            expires_us: u64_at(25),
            max_successes: u32::from_be_bytes(u32_bytes),
            max_inflight: u16::from_be_bytes(u16_bytes),
            recovery_window_us: u64_at(39),
            prepare_window_us: u64_at(47),
            policy_epoch: u64_at(55),
        });
    }
    Ok(specs)
}

fn set_mode_0600(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let metadata = std::fs::metadata(path).map_err(|e| io_err("metadata", &e))?;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| io_err("chmod file 0600", &e))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn verify_dir_0700(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let metadata = std::fs::metadata(dir).map_err(|e| io_err("metadata dir", &e))?;
        if !metadata.is_dir() {
            return Err(format!("E_ENROLL_IO not a directory: {}", dir.display()));
        }
        if metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(format!(
                "E_ENROLL_PERMISSION directory {} must be mode 0700",
                dir.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn verify_file_0600(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let metadata = std::fs::metadata(path).map_err(|e| io_err("metadata file", &e))?;
        if !metadata.is_file() {
            return Err(format!(
                "E_ENROLL_IO not a regular file: {}",
                path.display()
            ));
        }
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(format!(
                "E_ENROLL_PERMISSION file {} must be mode 0600",
                path.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if !path.is_file() {
            return Err(format!(
                "E_ENROLL_IO not a regular file: {}",
                path.display()
            ));
        }
        Ok(())
    }
}

/// Opens (creating with mode `0600` on Unix) a file for appending; seeks to
/// end so all writes are pure appends.
fn open_append(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    options.mode(0o600);
    match options.open(path) {
        Ok(mut file) => {
            file.seek(SeekFrom::End(0))
                .map_err(|e| io_err("seek ops.log", &e))?;
            Ok(file)
        }
        Err(e) => Err(io_err(&format!("open {}", path.display()), &e)),
    }
}

/// Opens (creating with mode `0600` on Unix) a file for reading.
fn open_read(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(path)
        .map_err(|e| io_err(&format!("open {}", path.display()), &e))
}

fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        File::open(dir)
            .map_err(|e| io_err("open dir for sync", &e))?
            .sync_all()
            .map_err(|e| io_err("sync dir", &e))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn frame_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Reads all complete frames from the log; returns the decoded operations and
/// the byte length of the committed (complete-frame) prefix. A torn tail is
/// reported through the shorter prefix length, never through an error.
fn read_log_frames(bytes: &[u8]) -> Result<(Vec<RecordedOperation>, usize), String> {
    let mut ops = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes.len() - pos < 4 {
            break; // torn length prefix
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&bytes[pos..pos + 4]);
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len == 0 || len > MAX_FRAME_LEN {
            break; // implausible length: treat as torn/garbage tail
        }
        if bytes.len() - pos - 4 < len {
            break; // torn payload
        }
        let payload = &bytes[pos + 4..pos + 4 + len];
        let op = RecordedOperation::decode(payload)?;
        ops.push(op);
        pos += 4 + len;
    }
    Ok((ops, pos))
}

/// Persistent invitation enrollment service.
///
/// Owns the directory files (`policies.bin`, `ops.log`) plus the in-memory
/// ledger rebuilt from them. Every mutation goes through the write-ahead log;
/// see the module docs. Not `Sync`: one serialized writer, like the ledger.
pub struct PersistentInviteService {
    dir: PathBuf,
    policies_path: PathBuf,
    ops_path: PathBuf,
    ops_file: File,
    specs: Vec<InviteSpec>,
    ledger: InvitationLedger,
    refs: RefCache,
    /// Committed byte length of `ops.log` (end of the last complete frame).
    log_len: u64,
}

impl PersistentInviteService {
    /// Opens (or initializes) the service stored in `dir`.
    ///
    /// Creates `dir` with mode `0700` if missing; an existing directory must
    /// already be exactly `0700`. Existing `policies.bin`/`ops.log` must be
    /// regular files with mode `0600`; missing files are created `0600`.
    /// Stored policies are replayed through the ledger together with every
    /// logged operation, a torn log tail is truncated, and finally
    /// `sweep(now_us)` runs in memory — the sweep is deliberately *not*
    /// logged because it is a deterministic function of the logged history
    /// and `now_us`. A complete record that fails to apply aborts the open
    /// with [`E_ENROLL_LOG_CORRUPT`].
    pub fn open(dir: &Path, now_us: u64) -> Result<Self, String> {
        // --- directory ---
        match std::fs::metadata(dir) {
            Ok(metadata) => {
                if !metadata.is_dir() {
                    return Err(format!("E_ENROLL_IO not a directory: {}", dir.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                builder.mode(0o700);
                builder
                    .create(dir)
                    .map_err(|e| io_err("create service dir", &e))?;
                sync_dir(dir)?;
            }
            Err(e) => return Err(io_err("metadata dir", &e)),
        }
        verify_dir_0700(dir)?;

        let policies_path = dir.join(POLICIES_FILE);
        let ops_path = dir.join(OPS_FILE);

        // --- policies ---
        let specs: Vec<InviteSpec> = if policies_path.exists() {
            verify_file_0600(&policies_path)?;
            let mut bytes = Vec::new();
            open_read(&policies_path)?
                .read_to_end(&mut bytes)
                .map_err(|e| io_err("read policies.bin", &e))?;
            decode_policies(&bytes)?
        } else {
            Vec::new()
        };
        // Validate policies through the ledger before touching the log.
        let policies: Vec<InvitationPolicy> = specs.iter().map(|spec| spec.to_policy()).collect();
        let mut ledger =
            InvitationLedger::new(policies, LedgerLimits::default()).map_err(enroll_err)?;

        // --- ops log: replay complete frames, truncate a torn tail ---
        let mut refs: RefCache = BTreeMap::new();
        let mut log_len: u64 = 0;
        if ops_path.exists() {
            verify_file_0600(&ops_path)?;
            let mut bytes = Vec::new();
            open_read(&ops_path)?
                .read_to_end(&mut bytes)
                .map_err(|e| io_err("read ops.log", &e))?;
            let (ops, committed) = read_log_frames(&bytes)?;
            for op in &ops {
                apply_op(&mut ledger, op, &mut refs).map_err(|_| corrupt())?;
            }
            log_len = committed as u64;
            if committed < bytes.len() {
                // Torn tail from a crash mid-append: discard it durably.
                let file = OpenOptions::new()
                    .write(true)
                    .open(&ops_path)
                    .map_err(|e| io_err("open ops.log for truncation", &e))?;
                file.set_len(log_len)
                    .map_err(|e| io_err("truncate torn ops.log tail", &e))?;
                file.sync_all()
                    .map_err(|e| io_err("sync ops.log after truncation", &e))?;
            }
        }

        // A fenced ledger refuses sweep by design; skipping it preserves the
        // fence exactly (sweep changes nothing while fenced).
        if ledger.fence_epoch().is_none() {
            ledger.sweep(now_us).map_err(enroll_err)?;
        }

        // --- open for append (creates a 0600 file when missing) ---
        let ops_file = open_append(&ops_path)?;
        let actual_len = std::fs::metadata(&ops_path)
            .map_err(|e| io_err("metadata ops.log", &e))?
            .len();
        if actual_len != log_len {
            // Created just now, or raced by another writer: adopt the real end
            // so the next rollback target is exact.
            log_len = actual_len;
        }
        if !policies_path.exists() {
            let tmp_path = dir.join(POLICIES_TMP_FILE);
            let mut tmp = create_tmp(&tmp_path)?;
            tmp.write_all(&encode_policies(&specs))
                .map_err(|e| io_err("write policies.bin", &e))?;
            tmp.sync_all()
                .map_err(|e| io_err("sync policies.bin", &e))?;
            drop(tmp);
            rename_and_sync(&tmp_path, &policies_path, dir)?;
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            policies_path,
            ops_path,
            ops_file,
            specs,
            ledger,
            refs,
            log_len,
        })
    }

    /// Registers a new invitation policy.
    ///
    /// The updated policy set is validated by rebuilding the ledger (with the
    /// same operations replayed) *before* anything is published: the new
    /// `policies.bin` is written to a `.tmp` sibling, synced, atomically
    /// renamed over the old file and the directory synced. In-memory state is
    /// swapped only after the rename succeeded. If the rebuild fails (invalid
    /// or duplicate policy) nothing on disk or in memory changes, and any temp
    /// file is removed.
    pub fn create_invitation(
        &mut self,
        spec: InviteSpec,
        _now_us: u64,
    ) -> Result<InviteIdBytes, String> {
        let mut new_specs = self.specs.clone();
        new_specs.push(spec);
        let policies: Vec<InvitationPolicy> = new_specs.iter().map(|s| s.to_policy()).collect();
        let mut candidate =
            InvitationLedger::new(policies, LedgerLimits::default()).map_err(enroll_err)?;
        // Prove the new policy set replays the existing history cleanly.
        let mut candidate_refs: RefCache = BTreeMap::new();
        for (key, reference) in &self.refs {
            candidate_refs.insert(*key, *reference);
        }
        apply_history(
            &mut candidate,
            &self.specs,
            &self.ops_path,
            &mut candidate_refs,
        )?;

        let tmp_path = self.dir.join(POLICIES_TMP_FILE);
        {
            let mut tmp = create_tmp(&tmp_path)?;
            tmp.write_all(&encode_policies(&new_specs))
                .map_err(|e| io_err("write policies.bin.tmp", &e))?;
            tmp.sync_all()
                .map_err(|e| io_err("sync policies.bin.tmp", &e))?;
        }
        if let Err(e) = rename_and_sync(&tmp_path, &self.policies_path, &self.dir) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        self.specs = new_specs;
        self.ledger = candidate;
        self.refs = candidate_refs;
        Ok(spec.invite_id)
    }

    /// Core end-to-end enrollment transaction.
    ///
    /// `issue` is called at most once, and only when this transaction is not
    /// already issued: it receives the pending issuance's reference ordinal
    /// and must return the signed artifact bytes together with their digest.
    /// The digest must match what the caller proposes — it *is* the proposal
    /// digest, so the closure is invoked before `propose_issuance` (see module
    /// docs). A retry of an already-issued transaction never invokes it.
    pub fn submit_request<F>(
        &mut self,
        req: EnrollRequestData,
        now_us: u64,
        issue: F,
    ) -> Result<EnrollReplyData, String>
    where
        F: FnOnce(u64) -> Result<(Vec<u8>, [u8; 32]), String>,
    {
        let claim = req.claim();

        // (b) Recover fast path: read-only, no log write, no closure call.
        // `recover` enforces the identical key/digest binding and the
        // recovery window. A WrongPhase/TransactionNotFound result simply
        // means "not issued yet" and falls through to the claim flow.
        match self.ledger.recover(&claim, now_us) {
            Ok(result) => {
                self.refs.insert(req.cache_key(), result.reference());
                return Ok(recovered_reply(result));
            }
            Err(EnrollmentError::InviteBoundToDifferentRequest)
            | Err(EnrollmentError::InviteRecoveryExpired)
            | Err(EnrollmentError::PreparationExpired)
            | Err(EnrollmentError::AuthorityFenced)
            | Err(EnrollmentError::ClockRegression)
            | Err(EnrollmentError::TimestampOutOfRange) => {
                // The claim flow below surfaces the precise error with correct
                // semantics (binding conflicts must not be masked by recover).
                return self.submit_fresh(req, now_us, claim, issue, true);
            }
            Err(EnrollmentError::TransactionNotFound) | Err(EnrollmentError::WrongPhase) => {
                return self.submit_fresh(req, now_us, claim, issue, false);
            }
            Err(other) => return Err(enroll_err(other)),
        }
    }

    /// Recovery-only lookup: succeeds iff this exact transaction is already
    /// issued and still inside its recovery window.
    pub fn recover(&self, req: EnrollRequestData, now_us: u64) -> Result<EnrollReplyData, String> {
        let claim = req.claim();
        let result = self.ledger.recover(&claim, now_us).map_err(enroll_err)?;
        Ok(recovered_reply(result))
    }

    /// Records a delivery acknowledgement for an issued transaction,
    /// identified publicly by its issuance ordinal.
    pub fn mark_delivered(
        &mut self,
        invite_id: [u8; 16],
        transaction_id: [u8; 16],
        reference_ordinal: u64,
        now_us: u64,
    ) -> Result<DeliveryData, String> {
        let reference = self
            .refs
            .get(&(invite_id, transaction_id))
            .copied()
            .filter(|reference| reference.ordinal() == reference_ordinal)
            .ok_or_else(|| "unknown issuance reference for this transaction".to_string())?;
        let op = RecordedOperation::MarkDelivered {
            invite_id,
            transaction_id,
            ordinal: reference_ordinal,
            now_us,
        };
        let record = self.append_logged(op, |ledger, refs| {
            let record = ledger
                .mark_delivered(
                    InvitationId::from_bytes(invite_id),
                    TransactionId::from_bytes(transaction_id),
                    reference,
                    now_us,
                )
                .map_err(enroll_err)?;
            let _ = refs;
            Ok(DeliveryData {
                reference_ordinal: record.reference().ordinal(),
                delivered_at_us: record.delivered_at_us(),
                result_available: record.result_available(),
            })
        })?;
        Ok(record)
    }

    /// Revokes (closes) an invitation: no new claims, no further issuance.
    /// Already-issued results remain recoverable inside their own window.
    pub fn revoke_invitation(&mut self, invite_id: [u8; 16], now_us: u64) -> Result<usize, String> {
        let op = RecordedOperation::Close { invite_id, now_us };
        let abandoned = self.append_logged(op, |ledger, _refs| {
            let report = ledger
                .close_invitation(InvitationId::from_bytes(invite_id), now_us)
                .map_err(enroll_err)?;
            Ok(report.abandoned_preparations)
        })?;
        Ok(abandoned)
    }

    /// Fences the service against an external writer epoch (`epoch` must
    /// strictly increase). Once fenced, every transition and recovery refused.
    pub fn fence(&mut self, epoch: u64) -> Result<(), String> {
        let op = RecordedOperation::Fence { epoch };
        self.append_logged(op, |ledger, _refs| ledger.fence(epoch).map_err(enroll_err))
    }

    /// Runs a sweep at `now_us` and persists it as a logged operation so the
    /// reclaimed/retired state survives a reopen exactly.
    pub fn sweep(&mut self, now_us: u64) -> Result<(), String> {
        let op = RecordedOperation::Sweep { now_us };
        self.append_logged(op, |ledger, _refs| {
            ledger.sweep(now_us).map_err(enroll_err)?;
            Ok(())
        })
    }

    /// Returns `(issued, max_successes)` for one invitation.
    pub fn counters(&self, invite_id: [u8; 16]) -> Result<(u32, u32), String> {
        let counters = self.detailed_counters(invite_id)?;
        Ok((counters.issued, counters.max_successes))
    }

    /// Full per-invitation counters.
    pub fn detailed_counters(&self, invite_id: [u8; 16]) -> Result<InviteCounters, String> {
        let id = InvitationId::from_bytes(invite_id);
        let counters = self.ledger.counters(id).map_err(enroll_err)?;
        let policy = self.ledger.invitation_policy(id).map_err(enroll_err)?;
        Ok(InviteCounters {
            claims: counters.claims,
            inflight: counters.inflight,
            reserved: counters.reserved,
            issued: counters.issued,
            delivered: counters.delivered,
            remaining_successes: counters.remaining_successes,
            remaining_inflight: counters.remaining_inflight,
            next_ordinal: counters.next_ordinal,
            max_successes: policy.max_successes,
        })
    }

    /// The service directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path of the policies file.
    pub fn policies_path(&self) -> &Path {
        &self.policies_path
    }

    /// Path of the operations log.
    pub fn ops_path(&self) -> &Path {
        &self.ops_path
    }
}

fn create_tmp(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(path)
        .map_err(|e| io_err(&format!("create {}", path.display()), &e))
}

fn rename_and_sync(tmp: &Path, target: &Path, dir: &Path) -> Result<(), String> {
    std::fs::rename(tmp, target).map_err(|e| {
        io_err(
            &format!("rename {} -> {}", tmp.display(), target.display()),
            &e,
        )
    })?;
    sync_dir(dir)
}

/// Replays the on-disk history onto `ledger` (built from `base_specs`).
/// Used by `create_invitation` to validate a new policy set: `candidate` was
/// built from the *new* specs, so replay with base specs is only valid when
/// the new specs are a superset — which holds by construction (append-only).
/// In practice we replay from the in-memory history file through `apply_op`
/// on a ledger built from `base_specs`... see note below.
fn apply_history(
    ledger: &mut InvitationLedger,
    _base_specs: &[InviteSpec],
    ops_path: &Path,
    refs: &mut RefCache,
) -> Result<(), String> {
    if !ops_path.exists() {
        return Ok(());
    }
    let mut bytes = Vec::new();
    open_read(ops_path)?
        .read_to_end(&mut bytes)
        .map_err(|e| io_err("read ops.log for history replay", &e))?;
    let (ops, _committed) = read_log_frames(&bytes)?;
    // `ledger` was constructed with the extended policy set; replaying the
    // same operations must succeed identically because the added invitation
    // is untouched by prior operations.
    for op in &ops {
        apply_op(ledger, op, refs).map_err(|_| corrupt())?;
    }
    Ok(())
}

impl PersistentInviteService {
    /// Fresh-enrollment path of `submit_request` (transaction not yet issued
    /// in recoverable form). See module docs for the ordering guarantees.
    fn submit_fresh<F>(
        &mut self,
        req: EnrollRequestData,
        now_us: u64,
        claim: EnrollmentClaim,
        issue: F,
        _recover_was_refused: bool,
    ) -> Result<EnrollReplyData, String>
    where
        F: FnOnce(u64) -> Result<(Vec<u8>, [u8; 32]), String>,
    {
        // Speculative in-memory claim (idempotent replay on the real apply).
        // Ledger failures are non-mutating, and a closure/disk failure below
        // rebuilds this ledger from the durable log, so no trace remains.
        let prepared = match self.ledger.claim(&claim, now_us) {
            Ok(ClaimOutcome::AlreadyIssued(result)) => {
                self.refs.insert(req.cache_key(), result.reference());
                return Ok(recovered_reply(result));
            }
            Ok(ClaimOutcome::Prepared(prepared)) => prepared,
            Err(e) => return Err(enroll_err(e)),
        };
        let ordinal = prepared.ordinal();

        let (result_bytes, result_digest) = match issue(ordinal) {
            Ok(pair) => pair,
            Err(msg) => {
                let _ = self.rebuild_from_disk();
                return Err(msg);
            }
        };
        if result_digest.iter().all(|b| *b == 0) {
            let _ = self.rebuild_from_disk();
            return Err("malformed result digest: all zero".to_string());
        }
        let digest = SignedResultDigest::from_bytes(result_digest);

        // Log + apply the claim (idempotent on the already-claimed ledger).
        let claim_op = RecordedOperation::Claim {
            invite_id: req.invite_id,
            transaction_id: req.transaction_id,
            request_digest: req.request_digest,
            public_key: req.public_key_binding,
            now_us,
        };
        if let Err(e) = self.append_logged(claim_op, |ledger, _refs| {
            ledger.claim(&claim, now_us).map_err(enroll_err)?;
            Ok(())
        }) {
            let _ = self.rebuild_from_disk();
            return Err(e);
        }

        // Log + apply propose/commit as one recorded issuance.
        let issue_op = RecordedOperation::Issue {
            invite_id: req.invite_id,
            transaction_id: req.transaction_id,
            request_digest: req.request_digest,
            public_key: req.public_key_binding,
            result_digest,
            now_us,
        };
        let cache_key = req.cache_key();
        let issued = match self.append_logged(issue_op, |ledger, refs| {
            let outcome = ledger
                .propose_issuance(&claim, digest, now_us)
                .map_err(enroll_err)?;
            let result = match outcome {
                IssueOutcome::Pending(pending) => ledger
                    .commit_issuance(&pending, now_us)
                    .map_err(enroll_err)?,
                IssueOutcome::Applied(already) => already,
            };
            refs.insert(cache_key, result.reference());
            Ok(result)
        }) {
            Ok(result) => result,
            Err(e) => {
                let _ = self.rebuild_from_disk();
                return Err(e);
            }
        };
        Ok(issued_reply(issued, result_bytes))
    }

    /// Appends one framed operation, syncs, then applies it in memory.
    ///
    /// Disk failure before apply leaves memory untouched. Apply failure
    /// truncates the log back to its previous length and re-syncs, restoring
    /// exact disk/memory agreement (ledger operations are failure-atomic).
    fn append_logged<T, F>(&mut self, op: RecordedOperation, apply: F) -> Result<T, String>
    where
        F: FnOnce(&mut InvitationLedger, &mut RefCache) -> Result<T, String>,
    {
        let frame = frame_payload(&op.encode());
        let start = self.log_len;
        self.ops_file
            .seek(SeekFrom::Start(start))
            .map_err(|e| io_err("seek ops.log", &e))?;
        let rollback = |file: &File| {
            let _ = file.set_len(start);
            let _ = file.sync_all();
        };
        if let Err(e) = self.ops_file.write_all(&frame) {
            rollback(&self.ops_file);
            return Err(io_err("append ops.log", &e));
        }
        if let Err(e) = self.ops_file.sync_all() {
            rollback(&self.ops_file);
            return Err(io_err("sync ops.log", &e));
        }
        match apply(&mut self.ledger, &mut self.refs) {
            Ok(value) => {
                self.log_len = start + frame.len() as u64;
                Ok(value)
            }
            Err(e) => {
                rollback(&self.ops_file);
                Err(e)
            }
        }
    }

    /// Rebuilds ledger + reference cache from the durable files, discarding
    /// any speculative in-memory state. Also truncates a torn log tail.
    fn rebuild_from_disk(&mut self) -> Result<(), String> {
        let specs: Vec<InviteSpec> = if self.policies_path.exists() {
            verify_file_0600(&self.policies_path)?;
            let mut bytes = Vec::new();
            open_read(&self.policies_path)?
                .read_to_end(&mut bytes)
                .map_err(|e| io_err("read policies.bin", &e))?;
            decode_policies(&bytes)?
        } else {
            Vec::new()
        };
        let policies: Vec<InvitationPolicy> = specs.iter().map(|spec| spec.to_policy()).collect();
        let mut ledger =
            InvitationLedger::new(policies, LedgerLimits::default()).map_err(enroll_err)?;
        let mut refs: RefCache = BTreeMap::new();
        let mut committed: u64 = 0;
        if self.ops_path.exists() {
            verify_file_0600(&self.ops_path)?;
            let mut bytes = Vec::new();
            open_read(&self.ops_path)?
                .read_to_end(&mut bytes)
                .map_err(|e| io_err("read ops.log", &e))?;
            let (ops, prefix) = read_log_frames(&bytes)?;
            for op in &ops {
                apply_op(&mut ledger, op, &mut refs).map_err(|_| corrupt())?;
            }
            committed = prefix as u64;
            if prefix < bytes.len() {
                let file = OpenOptions::new()
                    .write(true)
                    .open(&self.ops_path)
                    .map_err(|e| io_err("open ops.log for truncation", &e))?;
                file.set_len(committed)
                    .map_err(|e| io_err("truncate torn ops.log tail", &e))?;
                file.sync_all()
                    .map_err(|e| io_err("sync ops.log after truncation", &e))?;
            }
        }
        self.specs = specs;
        self.ledger = ledger;
        self.refs = refs;
        self.log_len = committed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    /// A `0700` directory under `$HOME` (never `/tmp`). Removed best-effort at
    /// the end of each test's scope via `Drop`.
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/root"));
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = home.join(format!(
                ".enroll-sm-test-{label}-{}-{seq}-{stamp}",
                std::process::id()
            ));
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(&path).expect("create test dir");
            #[cfg(unix)]
            {
                // recursive+mode may not apply to every component; pin final.
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod test dir 0700");
            }
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn spec(invite: u8, max_successes: u32) -> InviteSpec {
        InviteSpec {
            invite_id: [invite; 16],
            mode: InviteMode::Device,
            not_before_us: 1_000,
            expires_us: 1_000_000_000,
            max_successes,
            max_inflight: 4,
            recovery_window_us: 100_000,
            prepare_window_us: 50_000,
            policy_epoch: 1,
        }
    }

    fn request(invite: u8, tx: u8, request_byte: u8, key_byte: u8) -> EnrollRequestData {
        EnrollRequestData {
            invite_id: [invite; 16],
            transaction_id: [tx; 16],
            request_digest: [request_byte; 32],
            public_key_binding: [key_byte; 32],
        }
    }

    fn digest(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn first_issuance_then_second_subject_rejected_without_counting() {
        let dir = TestDir::new("first");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        let invite = svc.create_invitation(spec(0x11, 1), 2_000).unwrap();
        assert_eq!(invite, [0x11; 16]);
        assert_eq!(svc.counters([0x11; 16]).unwrap(), (0, 1));

        let issuer_calls = Cell::new(0u32);
        let reply = svc
            .submit_request(request(0x11, 0x01, 0x51, 0xA1), 3_000, |_ordinal| {
                issuer_calls.set(issuer_calls.get() + 1);
                Ok((b"signed-result-A".to_vec(), digest(0x9A)))
            })
            .unwrap();
        match reply {
            EnrollReplyData::Issued {
                reference_ordinal,
                result_digest,
                result_bytes,
                ..
            } => {
                assert_eq!(reference_ordinal, 1);
                assert_eq!(result_digest, digest(0x9A));
                assert_eq!(result_bytes, b"signed-result-A");
            }
            other => panic!("expected Issued, got {other:?}"),
        }
        assert_eq!(issuer_calls.get(), 1);
        assert_eq!(svc.counters([0x11; 16]).unwrap(), (1, 1));

        // Second subject with a fresh transaction id: budget exhausted.
        let second_calls = Cell::new(0u32);
        let err = svc
            .submit_request(request(0x11, 0x02, 0x52, 0xB2), 4_000, |_ordinal| {
                second_calls.set(second_calls.get() + 1);
                Ok((b"signed-result-B".to_vec(), digest(0x9B)))
            })
            .expect_err("exhausted invitation must reject a new subject");
        assert!(
            err.contains("no success left") || err.contains("exhausted"),
            "unexpected error: {err}"
        );
        assert_eq!(
            second_calls.get(),
            0,
            "issuer must not run for a refused claim"
        );
        assert_eq!(svc.counters([0x11; 16]).unwrap(), (1, 1));

        // Same key under a new transaction is also bound/rejected.
        let err = svc
            .submit_request(request(0x11, 0x03, 0x51, 0xA1), 5_000, |_o| {
                Ok((b"x".to_vec(), digest(0x9C)))
            })
            .expect_err("reused public key must be rejected");
        assert!(
            err.contains("bound") || err.contains("no success left"),
            "{err}"
        );
        assert_eq!(svc.counters([0x11; 16]).unwrap(), (1, 1));
    }

    #[test]
    fn lost_response_retry_recovers_without_reissuing() {
        let dir = TestDir::new("recover");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x12, 2), 2_000).unwrap();

        let issuer_calls = Cell::new(0u32);
        let first = svc
            .submit_request(request(0x12, 0x01, 0x51, 0xA1), 3_000, |_o| {
                issuer_calls.set(issuer_calls.get() + 1);
                Ok((b"signed-result-A".to_vec(), digest(0x9A)))
            })
            .unwrap();
        let first_digest = match &first {
            EnrollReplyData::Issued { result_digest, .. } => *result_digest,
            other => panic!("expected Issued {other:?}"),
        };

        // Identical retry (response lost): closure must not run again.
        let retry = svc
            .submit_request(request(0x12, 0x01, 0x51, 0xA1), 4_000, |_o| {
                issuer_calls.set(issuer_calls.get() + 1);
                Ok((b"DIFFERENT".to_vec(), digest(0xFF)))
            })
            .unwrap();
        assert_eq!(issuer_calls.get(), 1, "closure ran again on recovery");
        match retry {
            EnrollReplyData::Recovered {
                result_digest,
                result_bytes,
                reference_ordinal,
                delivered,
                ..
            } => {
                assert_eq!(result_digest, first_digest);
                assert!(result_bytes.is_empty());
                assert_eq!(reference_ordinal, 1);
                assert!(!delivered);
            }
            other => panic!("expected Recovered {other:?}"),
        }
        assert_eq!(svc.counters([0x12; 16]).unwrap(), (1, 2));
    }

    #[test]
    fn reopen_restores_state_and_rules() {
        let dir = TestDir::new("reopen");
        let invite = [0x13; 16];
        {
            let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
            svc.create_invitation(spec(0x13, 1), 2_000).unwrap();
            svc.submit_request(request(0x13, 0x01, 0x51, 0xA1), 3_000, |_o| {
                Ok((b"signed-result-A".to_vec(), digest(0x9A)))
            })
            .unwrap();
        }
        let mut svc = PersistentInviteService::open(&dir.path, 6_000).unwrap();
        assert_eq!(
            svc.counters(invite).unwrap(),
            (1, 1),
            "count reset on reopen"
        );

        let calls = Cell::new(0u32);
        let retry = svc
            .submit_request(request(0x13, 0x01, 0x51, 0xA1), 7_000, |_o| {
                calls.set(calls.get() + 1);
                Ok((b"nope".to_vec(), digest(0xEE)))
            })
            .unwrap();
        assert_eq!(calls.get(), 0);
        assert!(matches!(retry, EnrollReplyData::Recovered { .. }));

        let err = svc
            .submit_request(request(0x13, 0x02, 0x52, 0xB2), 8_000, |_o| {
                Ok((b"signed-result-B".to_vec(), digest(0x9B)))
            })
            .expect_err("budget must stay exhausted across reopen");
        assert!(
            err.contains("no success left") || err.contains("exhausted"),
            "{err}"
        );
        assert_eq!(svc.counters(invite).unwrap(), (1, 1));
    }

    #[test]
    fn recovery_window_and_expiry_rules() {
        let dir = TestDir::new("window");
        // not_before=1000, expires=1_000_000_000, recovery=100_000,
        // prepare=50_000. Issued at 3_000 → recovery_until = 103_000.
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x14, 2), 2_000).unwrap();
        svc.submit_request(request(0x14, 0x01, 0x51, 0xA1), 3_000, |_o| {
            Ok((b"signed-result-A".to_vec(), digest(0x9A)))
        })
        .unwrap();

        // Past prepare window but inside recovery window: recover still works.
        let reply = svc
            .submit_request(request(0x14, 0x01, 0x51, 0xA1), 90_000, |_o| {
                panic!("closure must not run for an issued transaction");
            })
            .unwrap();
        assert!(matches!(reply, EnrollReplyData::Recovered { .. }));
        let recovered = svc
            .recover(request(0x14, 0x01, 0x51, 0xA1), 103_000)
            .unwrap();
        assert!(
            matches!(recovered, EnrollReplyData::Recovered { .. }),
            "recovery_until instant is inclusive"
        );

        // One microsecond past: recovery refused.
        let err = svc
            .recover(request(0x14, 0x01, 0x51, 0xA1), 103_001)
            .expect_err("past recovery window must refuse");
        assert!(err.contains("no longer recoverable"), "{err}");

        // New claim after expires_us refused.
        let err = svc
            .submit_request(request(0x14, 0x09, 0x59, 0xC3), 1_000_000_000, |_o| {
                Ok((b"late".to_vec(), digest(0x9D)))
            })
            .expect_err("claim at/after expires must be refused");
        assert!(
            err.contains("expired") || err.contains("no longer recoverable"),
            "{err}"
        );
        // The success count is untouched by all of the above.
        assert_eq!(svc.counters([0x14; 16]).unwrap(), (1, 2));
    }

    #[test]
    fn revoke_rejects_new_requests_and_survives_reopen() {
        let dir = TestDir::new("revoke");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x15, 3), 2_000).unwrap();
        svc.submit_request(request(0x15, 0x01, 0x51, 0xA1), 3_000, |_o| {
            Ok((b"signed-result-A".to_vec(), digest(0x9A)))
        })
        .unwrap();

        let abandoned = svc.revoke_invitation([0x15; 16], 4_000).unwrap();
        assert_eq!(abandoned, 0);
        // Idempotent second revoke.
        svc.revoke_invitation([0x15; 16], 4_500).unwrap();

        let err = svc
            .submit_request(request(0x15, 0x02, 0x52, 0xB2), 5_000, |_o| {
                Ok((b"signed-result-B".to_vec(), digest(0x9B)))
            })
            .expect_err("revoked invitation must reject new claims");
        assert!(err.contains("revoked"), "{err}");
        assert_eq!(svc.counters([0x15; 16]).unwrap(), (1, 3));

        drop(svc);
        let mut svc = PersistentInviteService::open(&dir.path, 6_000).unwrap();
        let err = svc
            .submit_request(request(0x15, 0x03, 0x53, 0xC3), 7_000, |_o| {
                Ok((b"signed-result-C".to_vec(), digest(0x9C)))
            })
            .expect_err("revocation must survive reopen");
        assert!(err.contains("revoked"), "{err}");
        assert_eq!(svc.counters([0x15; 16]).unwrap(), (1, 3));
    }

    #[test]
    fn ops_log_as_directory_fails_open_without_state() {
        let dir = TestDir::new("opsdir");
        // Pre-create ops.log as a directory: open must fail (not a file).
        std::fs::create_dir(dir.path.join("ops.log")).unwrap();
        match PersistentInviteService::open(&dir.path, 2_000) {
            Err(e) => assert!(
                e.contains("regular file") || e.contains("E_ENROLL_IO"),
                "{e}"
            ),
            Ok(_) => panic!("ops.log as directory must fail open"),
        }
    }

    #[test]
    fn torn_log_tail_ignored_on_reopen() {
        let dir = TestDir::new("torn");
        {
            let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
            svc.create_invitation(spec(0x16, 2), 2_000).unwrap();
            svc.submit_request(request(0x16, 0x01, 0x51, 0xA1), 3_000, |_o| {
                Ok((b"signed-result-A".to_vec(), digest(0x9A)))
            })
            .unwrap();
        }
        // Append a torn tail: 3 garbage bytes (< one frame header), then a
        // plausible header with a truncated payload.
        {
            let mut file = OpenOptions::new()
                .append(true)
                .open(dir.path.join("ops.log"))
                .unwrap();
            file.write_all(&[0xDE, 0xAD, 0xBE]).unwrap();
            file.sync_all().unwrap();
        }
        let mut svc = PersistentInviteService::open(&dir.path, 6_000).unwrap();
        assert_eq!(svc.counters([0x16; 16]).unwrap(), (1, 2));
        // Recovery still works and new transactions still append cleanly.
        let reply = svc.recover(request(0x16, 0x01, 0x51, 0xA1), 7_000).unwrap();
        assert!(matches!(reply, EnrollReplyData::Recovered { .. }));
        svc.submit_request(request(0x16, 0x02, 0x52, 0xB2), 8_000, |_o| {
            Ok((b"signed-result-B".to_vec(), digest(0x9B)))
        })
        .unwrap();
        assert_eq!(svc.counters([0x16; 16]).unwrap(), (2, 2));

        // Truncated-payload tail variant.
        drop(svc);
        {
            let mut file = OpenOptions::new()
                .append(true)
                .open(dir.path.join("ops.log"))
                .unwrap();
            file.write_all(&200u32.to_be_bytes()).unwrap();
            file.write_all(&[TAG_CLAIM, 1, 2, 3]).unwrap();
            file.sync_all().unwrap();
        }
        let svc = PersistentInviteService::open(&dir.path, 10_000).unwrap();
        assert_eq!(svc.counters([0x16; 16]).unwrap(), (2, 2));
    }

    #[test]
    fn failed_closure_leaves_no_trace() {
        let dir = TestDir::new("closfail");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x17, 1), 2_000).unwrap();
        let log_before = std::fs::metadata(dir.path.join("ops.log")).unwrap().len();

        let err = svc
            .submit_request(request(0x17, 0x01, 0x51, 0xA1), 3_000, |_o| {
                Err("signer unavailable".to_string())
            })
            .expect_err("closure failure must propagate");
        assert_eq!(err, "signer unavailable");
        assert_eq!(svc.counters([0x17; 16]).unwrap(), (0, 1));
        assert_eq!(
            std::fs::metadata(dir.path.join("ops.log")).unwrap().len(),
            log_before,
            "failed submission must not append to the log"
        );

        // The same transaction can still succeed afterwards.
        svc.submit_request(request(0x17, 0x01, 0x51, 0xA1), 4_000, |_o| {
            Ok((b"signed-result-A".to_vec(), digest(0x9A)))
        })
        .unwrap();
        assert_eq!(svc.counters([0x17; 16]).unwrap(), (1, 1));
    }

    #[test]
    fn mark_delivered_and_counters() {
        let dir = TestDir::new("delivered");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x18, 2), 2_000).unwrap();
        svc.submit_request(request(0x18, 0x01, 0x51, 0xA1), 3_000, |_o| {
            Ok((b"signed-result-A".to_vec(), digest(0x9A)))
        })
        .unwrap();

        let record = svc
            .mark_delivered([0x18; 16], [0x01; 16], 1, 4_000)
            .unwrap();
        assert_eq!(record.reference_ordinal, 1);
        assert_eq!(record.delivered_at_us, 4_000);
        assert!(record.result_available);
        // Idempotent: first instant wins.
        let record2 = svc
            .mark_delivered([0x18; 16], [0x01; 16], 1, 5_000)
            .unwrap();
        assert_eq!(record2.delivered_at_us, 4_000);

        let detailed = svc.detailed_counters([0x18; 16]).unwrap();
        assert_eq!(detailed.issued, 1);
        assert_eq!(detailed.delivered, 1);
        assert_eq!(detailed.claims, 1);
        assert_eq!(svc.counters([0x18; 16]).unwrap(), (1, 2));

        // Wrong ordinal refused, counters unchanged.
        let err = svc
            .mark_delivered([0x18; 16], [0x01; 16], 99, 6_000)
            .expect_err("wrong ordinal must be refused");
        assert!(
            err.contains("reference") || err.contains("unknown"),
            "{err}"
        );
        assert_eq!(svc.detailed_counters([0x18; 16]).unwrap().delivered, 1);

        drop(svc);
        let svc = PersistentInviteService::open(&dir.path, 8_000).unwrap();
        let detailed = svc.detailed_counters([0x18; 16]).unwrap();
        assert_eq!(detailed.delivered, 1, "delivery must survive reopen");
    }

    #[test]
    fn binding_conflicts_rejected() {
        let dir = TestDir::new("binding");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x19, 3), 2_000).unwrap();
        svc.submit_request(request(0x19, 0x01, 0x51, 0xA1), 3_000, |_o| {
            Ok((b"signed-result-A".to_vec(), digest(0x9A)))
        })
        .unwrap();

        // Same transaction, different key: impersonation attempt.
        let err = svc
            .submit_request(request(0x19, 0x01, 0x51, 0xB2), 4_000, |_o| {
                Ok((b"evil".to_vec(), digest(0xEE)))
            })
            .expect_err("key swap must be rejected");
        assert!(err.contains("bound"), "{err}");
        // Same transaction, different request digest.
        let err = svc
            .submit_request(request(0x19, 0x01, 0x77, 0xA1), 5_000, |_o| {
                Ok((b"evil".to_vec(), digest(0xEE)))
            })
            .expect_err("digest swap must be rejected");
        assert!(err.contains("bound"), "{err}");
        // Pure recover() with a foreign key also refuses.
        let err = svc
            .recover(request(0x19, 0x01, 0x51, 0xB2), 6_000)
            .expect_err("foreign recover must be rejected");
        assert!(err.contains("bound"), "{err}");
        assert_eq!(svc.counters([0x19; 16]).unwrap(), (1, 3));
    }

    #[test]
    fn corrupt_complete_record_rejected_on_open() {
        let dir = TestDir::new("corrupt");
        {
            let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
            svc.create_invitation(spec(0x1A, 2), 2_000).unwrap();
            svc.submit_request(request(0x1A, 0x01, 0x51, 0xA1), 3_000, |_o| {
                Ok((b"signed-result-A".to_vec(), digest(0x9A)))
            })
            .unwrap();
        }
        // Append a *complete* frame whose payload is not a valid operation.
        {
            let mut file = OpenOptions::new()
                .append(true)
                .open(dir.path.join("ops.log"))
                .unwrap();
            let payload = vec![0xEEu8, 1, 2, 3];
            file.write_all(&(payload.len() as u32).to_be_bytes())
                .unwrap();
            file.write_all(&payload).unwrap();
            file.sync_all().unwrap();
        }
        match PersistentInviteService::open(&dir.path, 6_000) {
            Err(e) => assert_eq!(e, E_ENROLL_LOG_CORRUPT),
            Ok(_) => panic!("complete corrupt record must fail open"),
        }
    }

    #[test]
    fn duplicate_and_invalid_policies_rejected() {
        let dir = TestDir::new("policies");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x1B, 1), 2_000).unwrap();
        let err = svc
            .create_invitation(spec(0x1B, 1), 3_000)
            .expect_err("duplicate invite id must be rejected");
        assert!(err.contains("duplicate"), "{err}");

        let mut zero_budget = spec(0x1C, 1);
        zero_budget.max_successes = 0;
        let err = svc
            .create_invitation(zero_budget, 4_000)
            .expect_err("zero success budget must be rejected");
        assert!(err.contains("invalid"), "{err}");

        // Unknown invitation counters.
        let err = svc
            .counters([0x7F; 16])
            .expect_err("unknown invitation must fail");
        assert!(err.contains("unknown"), "{err}");
        assert_eq!(svc.counters([0x1B; 16]).unwrap(), (0, 1));
    }

    #[test]
    fn permissions_enforced_0700_0600() {
        let dir = TestDir::new("perms");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x1D, 1), 2_000).unwrap();
        svc.submit_request(request(0x1D, 0x01, 0x51, 0xA1), 3_000, |_o| {
            Ok((b"signed-result-A".to_vec(), digest(0x9A)))
        })
        .unwrap();
        drop(svc);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "service dir mode");
            for name in ["policies.bin", "ops.log"] {
                let mode = std::fs::metadata(dir.path.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "{name} mode");
            }
            // Loosen the log file: open must refuse rather than proceed.
            std::fs::set_permissions(
                dir.path.join("ops.log"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            match PersistentInviteService::open(&dir.path, 5_000) {
                Err(e) => assert!(e.contains("0600"), "{e}"),
                Ok(_) => panic!("loosened ops.log mode must fail open"),
            }
        }
    }

    #[test]
    fn fence_blocks_everything_and_persists() {
        let dir = TestDir::new("fence");
        let mut svc = PersistentInviteService::open(&dir.path, 2_000).unwrap();
        svc.create_invitation(spec(0x1E, 2), 2_000).unwrap();
        svc.submit_request(request(0x1E, 0x01, 0x51, 0xA1), 3_000, |_o| {
            Ok((b"signed-result-A".to_vec(), digest(0x9A)))
        })
        .unwrap();
        svc.fence(7).unwrap();
        // Stale fence refused.
        assert!(svc.fence(7).is_err());

        let err = svc
            .submit_request(request(0x1E, 0x02, 0x52, 0xB2), 4_000, |_o| {
                Ok((b"signed-result-B".to_vec(), digest(0x9B)))
            })
            .expect_err("fenced service must refuse submissions");
        assert!(err.contains("fenced"), "{err}");
        assert!(svc.recover(request(0x1E, 0x01, 0x51, 0xA1), 4_500).is_err());

        drop(svc);
        let mut svc = PersistentInviteService::open(&dir.path, 6_000).unwrap();
        assert!(
            svc.submit_request(request(0x1E, 0x03, 0x53, 0xC3), 7_000, |_o| {
                Ok((b"signed-result-C".to_vec(), digest(0x9C)))
            })
            .is_err(),
            "fence must survive reopen"
        );
        assert_eq!(svc.counters([0x1E; 16]).unwrap(), (1, 2));
    }
}