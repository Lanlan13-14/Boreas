//! CLI boundary for online enrollment.
//!
//! This module binds a validated Core `[enrollment]` policy to the existing
//! PKI [`EnrollmentStore::claim_and_issue_online`] path. It opens the journal
//! only through [`BoundOnlineEnrollment::open`] (which requires the caller to
//! supply the state directory, the externally-fenced writer epoch, and the
//! pre-provisioned invites/slots), binds the **live** issuer
//! ([`VerifiedOnlineEnrollmentIssuer::bind`] over a caller-injected
//! [`IdentityAuthority`] + [`VerifiedIssuerAuthorization`] — this module
//! never constructs an issuer from configuration), and offers one call per
//! request: [`BoundOnlineEnrollment::admit_request`]. There is no listen/bind/
//! accept method on purpose: a listener that is not running must not be
//! implied by configuration. `run.rs` must drive the per-request calls on
//! its own already-authenticated ENROLL stream.
//!
//! `enabled = false` stays the production attach path. `mode = "online"`
//! only means the document named a journal, the closed-set CSR PoP opt-in
//! (`csr-pop = "mldsa65-pkcs10"`) and a one-shot lifetime.
//!
//! # Concurrency model (no fake close-race promises)
//!
//! `OnlineEnrollmentHandle` is `&mut`-serialized: `close` takes `&mut self`,
//! so it cannot concurrently race `admit`/`admit_request` on the same
//! handle. The `AtomicBool` inflight guard is therefore **not** a
//! cross-thread close-race guard; it exists only so a re-entrant call
//! (e.g. a callback during `claim_and_issue_online`) cannot double-admit
//! on the same handle. Callers who need concurrent admission must share
//! the handle through their own `Mutex`/`Arc`; this crate does not provide
//! `Arc<Mutex>` wrappers here because a `Mutex` guard must not flow into a
//! fail-open poison path (a poisoned mutex here is `Closed`, never
//! "proceed anyway"), and `EnrollmentStore` is `!Sync` by design.
//!
//! `BoundOnlineEnrollment` is likewise `&mut`-serialized for the same
//! reason. Its `fence_epoch` argument is **not** validated beyond
//! `!= 0`: there is no independent fencing authority reachable from this
//! module, and a nonzero epoch is not proof of fencing. The caller
//! (run.rs / revocation runtime) must supply the epoch from its own
//! independent, durable fencing authority before calling `open`; this
//! module only forwards it to `WriterFence::from_external_authority` and
//! documents the precondition.
//!
//! Backwards compatibility: [`OnlineEnrollmentHandle`] and
//! [`EnrollmentAdmitError`] keep their existing signatures and error codes.
//! `admit_unprovisioned` is kept (so old call sites still compile and fail
//! closed with `NotProvisioned`) — new code must use
//! [`BoundOnlineEnrollment`] instead.
#![allow(
    dead_code,
    reason = "unwired enrollment boundary retains typed fail-closed rules and tests; no authenticated ENROLL stream, durable fence owner, or live issuer is connected by run.rs"
)]

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use boreas_pki::enrollment::online::VerifiedOnlineEnrollmentIssuer;
use boreas_pki::enrollment::{
    CsrPolicy, EnrollmentError, EnrollmentResult, EnrollmentStore, InviteSpec, Slot, WriterFence,
};

use super::schema::ENROLLMENT_CSR_POP_MLDSA65_PKCS10;
use boreas_pki::management::IdentityAuthority;
use boreas_pki::root_authorization::VerifiedIssuerAuthorization;

use super::model::{Body, Config, EnrollmentMode, Role};

/// Bound on one raw ENROLL buffer accepted by this boundary.
///
/// This is the candidate control message bound. The CSR itself remains capped
/// by `boreas_pki::enrollment::MAX_CSR_BYTES` inside CSR verification, so this
/// bound only limits the outer request buffer this boundary will look at.
pub const MAX_ENROLL_REQUEST_BYTES: usize = 24 * 1024;

/// Smallest/largest one-shot identity lifetime in seconds. The schema already
/// bounds `identity-ttl-seconds` to this range; the CLI boundary re-checks it
/// so a hand-built [`Config`] cannot widen the lifetime past the grant cap.
pub const ENROLLMENT_TTL_MIN_SECONDS: u64 = 60;
pub const ENROLLMENT_TTL_MAX_SECONDS: u64 = 86_400;

/// Why this process will not admit an online enrollment request.
///
/// Unit variants are `Copy`; the store-carrying variant is not. This enum
/// therefore intentionally does not derive `Copy`, `Eq` or `PartialEq`:
/// [`EnrollmentError`] is neither `Copy` nor comparable, and deriving those
/// traits here would fail to compile or would silently compare only the
/// discriminant. Callers that need equality compare with `code()` instead of
/// `==`, which stays correct for both unit and store variants.
#[derive(Debug)]
pub enum EnrollmentAdmitError {
    /// The document is not an online Core enrollment policy.
    NotOnline,
    /// `csr-pop` is not the closed-set ML-DSA-65 PKCS#10 opt-in.
    CsrPolicyRejected,
    /// Journal name, lifetime, or request bytes failed validation.
    InvalidInput,
    /// No journal was opened and no issuer was supplied by the caller.
    NotProvisioned,
    /// The service was closed.
    Closed,
    /// The same raw request is already inside `claim_and_issue_online`
    /// (re-entrant call on the same `&mut` handle).
    InFlight,
    /// Trusted UTC time could not be read.
    Clock,
    /// The PKI store or issuer rejected the request. The store's own journal
    /// outcome is kept; this boundary does not roll it back or mark delivery.
    #[allow(
        dead_code,
        reason = "typed operator rejection detail is retained for future signed enrollment reporting"
    )]
    Store(EnrollmentError),
}

impl EnrollmentAdmitError {
    #[allow(
        dead_code,
        reason = "operator-provided rejection detail enum is retained for diagnostics and future authorization reporting"
    )]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotOnline => "E_ENROLL_NOT_ONLINE",
            Self::CsrPolicyRejected => "E_ENROLL_CSR_POLICY",
            Self::InvalidInput => "E_ENROLL_INPUT",
            Self::NotProvisioned => "E_ENROLL_NOT_PROVISIONED",
            Self::Closed => "E_ENROLL_CLOSED",
            Self::InFlight => "E_ENROLL_IN_FLIGHT",
            Self::Clock => "E_ENROLL_CLOCK",
            Self::Store(_) => "E_ENROLL_STORE",
        }
    }
}

/// Policy taken from one validated Core document.
///
/// Holds no secret, no open file and no signer. [`Self::journal_path`] only
/// joins the caller-supplied state directory with the configured file name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnlineEnrollmentPolicy {
    journal_name: String,
    csr_pop: String,
    identity_ttl_us: u64,
}

impl OnlineEnrollmentPolicy {
    /// Accept only a Core whose enrollment mode, grant switch and CSR PoP
    /// opt-in agree.
    ///
    /// Disabled enrollment returns [`EnrollmentAdmitError::NotOnline`] so the
    /// existing attach path is unchanged. Any other `csr-pop` value returns
    /// [`EnrollmentAdmitError::CsrPolicyRejected`] instead of being rewritten
    /// to the ML-DSA-65 PKCS#10 opt-in.
    pub fn from_config(config: &Config) -> Result<Self, EnrollmentAdmitError> {
        let Body::Core(core) = &config.body else {
            return Err(EnrollmentAdmitError::NotOnline);
        };
        if config.role != Role::Core
            || !core.enrollment.enabled
            || core.enrollment.mode != EnrollmentMode::Online
        {
            return Err(EnrollmentAdmitError::NotOnline);
        }
        if core.enrollment.mode != EnrollmentMode::Online || core.enrollment_grant.is_none() {
            return Err(EnrollmentAdmitError::NotOnline);
        }
        let mode = core.enrollment.mode;
        let raw_journal_name = core.enrollment.state.as_deref();
        let raw_csr_pop = core.enrollment.csr_pop.as_deref();
        let raw_ttl = core.enrollment.identity_ttl_seconds;
        // A hand-built `Config` can carry inconsistent online fields even
        // though the schema cannot. Re-check every online field here so this
        // boundary never derives a journal name, CSR PoP opt-in, or lifetime
        // from a document whose online section is half-present.
        if raw_journal_name.is_none() || raw_csr_pop.is_none() || raw_ttl.is_none() {
            return Err(EnrollmentAdmitError::InvalidInput);
        }
        debug_assert_eq!(mode, EnrollmentMode::Online);
        let journal_name = core
            .enrollment
            .state
            .as_deref()
            .filter(|name| journal_name_valid(name))
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        let csr_pop = core
            .enrollment
            .csr_pop
            .as_deref()
            .ok_or(EnrollmentAdmitError::CsrPolicyRejected)?;
        if csr_pop != ENROLLMENT_CSR_POP_MLDSA65_PKCS10 {
            return Err(EnrollmentAdmitError::CsrPolicyRejected);
        }
        // `checked_mul` runs before the range check so an out-of-range TTL
        // cannot overflow the microsecond conversion first.
        let ttl_seconds = core.enrollment.identity_ttl_seconds;
        ttl_seconds
            .and_then(|seconds| seconds.checked_mul(1_000_000))
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        let ttl_seconds = ttl_seconds
            .filter(|seconds| {
                (ENROLLMENT_TTL_MIN_SECONDS..=ENROLLMENT_TTL_MAX_SECONDS).contains(seconds)
            })
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        let identity_ttl_us = ttl_seconds
            .checked_mul(1_000_000)
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        Ok(Self {
            journal_name: journal_name.to_owned(),
            csr_pop: csr_pop.to_owned(),
            identity_ttl_us,
        })
    }

    pub fn csr_pop(&self) -> &str {
        &self.csr_pop
    }

    pub fn identity_ttl_us(&self) -> u64 {
        self.identity_ttl_us
    }

    /// `<state_dir>/<journal name>` after rejecting unsafe components.
    ///
    /// This does not create the file. `state_dir` must be an absolute path
    /// with at least one `Normal` component — as produced by the production
    /// `StateRoot` derivation in `run.rs`
    /// (`<install-base>/state/v4/<network>/<core|edge>/<instance>`); the
    /// relative, parent-traversal and `.`/`..` spellings are refused. The
    /// returned path is `state_dir` joined with only the validated
    /// [`journal_name`](Self::journal_name); no canonicalization is done
    /// here because the store's own `canonical_storage_path` validates
    /// the parent/symlinks/permissions on open.
    pub fn journal_path(&self, state_dir: &Path) -> Result<PathBuf, EnrollmentAdmitError> {
        if !state_dir.is_absolute() {
            return Err(EnrollmentAdmitError::InvalidInput);
        }
        validate_absolute_dir(state_dir)?;
        if !journal_name_valid(&self.journal_name) {
            return Err(EnrollmentAdmitError::InvalidInput);
        }
        Ok(state_dir.join(&self.journal_name))
    }

    /// Stored journal file name. No path is opened by this module; the caller
    /// that owns the live store must open exactly this name under the state
    /// directory and reject any other name.
    pub fn journal_name(&self) -> &str {
        &self.journal_name
    }

    pub fn csr_policy(&self) -> Result<CsrPolicy, EnrollmentAdmitError> {
        if self.csr_pop == ENROLLMENT_CSR_POP_MLDSA65_PKCS10 {
            Ok(CsrPolicy::ml_dsa65_pkcs10())
        } else {
            Err(EnrollmentAdmitError::CsrPolicyRejected)
        }
    }
}

/// Live admit handle (legacy-compatible facade over `claim_and_issue_online`).
///
/// `store` and the issuer arguments are borrowed per call. Closing the handle
/// (`&mut self`) rejects later admits and does not write a delivery or
/// rollback record. This handle does not own the journal; the caller owns
/// `store` and passes it per call.
pub struct OnlineEnrollmentHandle {
    policy: OnlineEnrollmentPolicy,
    closed: AtomicBool,
    in_flight: AtomicBool,
}

impl OnlineEnrollmentHandle {
    pub fn bind(policy: OnlineEnrollmentPolicy) -> Result<Self, EnrollmentAdmitError> {
        // `OnlineEnrollmentService` does not exist in boreas-pki; the
        // service construct was a phantom. The handle now only validates
        // that the policy carries a representable TTL (already bounded) and
        // allocates the close/in-flight sentinels.
        if policy.identity_ttl_us == 0 {
            return Err(EnrollmentAdmitError::InvalidInput);
        }
        Ok(Self {
            policy,
            closed: AtomicBool::new(false),
            in_flight: AtomicBool::new(false),
        })
    }

    pub fn from_config(config: &Config) -> Result<Self, EnrollmentAdmitError> {
        Self::bind(OnlineEnrollmentPolicy::from_config(config)?)
    }

    /// Refuse admission when the caller has a policy but no live store or issuer.
    ///
    /// This is the startup path: configuration alone never opens a journal,
    /// never loads a signer, and never listens. The handle stays open so a
    /// later caller can still supply real dependencies to [`Self::admit`].
    ///
    /// Kept for compatibility: always `NotProvisioned`, never a phantom
    /// `Ok`. Production wiring must use [`BoundOnlineEnrollment`].
    pub fn admit_unprovisioned(&self) -> Result<EnrollmentResult, EnrollmentAdmitError> {
        if self.is_closed() {
            return Err(EnrollmentAdmitError::Closed);
        }
        Err(EnrollmentAdmitError::NotProvisioned)
    }

    pub fn policy(&self) -> &OnlineEnrollmentPolicy {
        &self.policy
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Refuse every later [`Self::admit`]. Does not touch the store.
    pub fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Admit one exact ENROLL request using caller-supplied live dependencies.
    ///
    /// `now_us` must be the trusted UTC clock. `store` must already be open at
    /// `policy.journal_path` with the same CSR policy. `authority` and
    /// `authorization` must already be the live, current, unrevoked issuer;
    /// this function only binds them under the configured CSR PoP opt-in via
    /// [`VerifiedOnlineEnrollmentIssuer::bind`] and forwards to
    /// `claim_and_issue_online`. Nothing here listens, and a successful
    /// result is not marked delivered (call [`Self::mark_delivered`] after a
    /// successful response write).
    pub fn admit(
        &mut self,
        store: &mut EnrollmentStore,
        authority: &IdentityAuthority,
        authorization: &VerifiedIssuerAuthorization,
        raw_request: &[u8],
        now_us: u64,
    ) -> Result<EnrollmentResult, EnrollmentAdmitError> {
        if self.is_closed() {
            return Err(EnrollmentAdmitError::Closed);
        }
        if raw_request.is_empty() || raw_request.len() > MAX_ENROLL_REQUEST_BYTES {
            return Err(EnrollmentAdmitError::InvalidInput);
        }
        // Re-entrancy guard (same `&mut` handle): a nested admit maps to
        // `InFlight` rather than double-issuing. Guard release is the
        // RAII `Drop`, so a panic in `claim_and_issue_online` cannot leave
        // the handle permanently inflight.
        let _guard = InFlightGuard::acquire(&self.in_flight)?;
        (|| {
            let csr_policy = self.policy.csr_policy()?;
            let issuer =
                VerifiedOnlineEnrollmentIssuer::bind(authority, authorization, &csr_policy, now_us)
                    .map_err(EnrollmentAdmitError::Store)?;
            let identity_expires_us = now_us
                .checked_add(self.policy.identity_ttl_us)
                .ok_or(EnrollmentAdmitError::InvalidInput)?;
            store
                .claim_and_issue_online(&issuer, raw_request, now_us, identity_expires_us)
                .map_err(map_store_error)
        })()
    }

    /// Same as [`Self::admit`] after reading the clock once.
    ///
    /// A clock failure closes nothing. A store failure does not close the
    /// handle either: the caller decides whether the journal is still usable.
    pub fn admit_at_unix_time(
        &mut self,
        store: &mut EnrollmentStore,
        authority: &IdentityAuthority,
        authorization: &VerifiedIssuerAuthorization,
        raw_request: &[u8],
    ) -> Result<EnrollmentResult, EnrollmentAdmitError> {
        let now_us = unix_time_us().map_err(|_| EnrollmentAdmitError::Clock)?;
        self.admit(store, authority, authorization, raw_request, now_us)
    }

    /// Mark a previously issued result delivered, after the caller has
    /// successfully written the response on the same authenticated stream.
    /// Does not issue anything; a failure leaves the journal outcome intact.
    pub fn mark_delivered(
        &mut self,
        store: &mut EnrollmentStore,
        invite_id: [u8; 16],
        enrollment_id: [u8; 16],
    ) -> Result<EnrollmentResult, EnrollmentAdmitError> {
        if self.is_closed() {
            return Err(EnrollmentAdmitError::Closed);
        }
        store
            .mark_delivered(invite_id, enrollment_id)
            .map_err(map_store_error)
    }
}

/// RAII re-entrancy guard for `&mut` handles. Acquire fails with
/// `InFlight` when already held; `Drop` always releases. No `Mutex` is
/// involved, so there is no poison path to be fail-open about.
struct InFlightGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> InFlightGuard<'a> {
    fn acquire(flag: &'a AtomicBool) -> Result<Self, EnrollmentAdmitError> {
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| EnrollmentAdmitError::InFlight)?;
        Ok(Self { flag })
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Why the journal could not be opened.
#[derive(Debug)]
pub enum EnrollOpenError {
    NotOnline,
    CsrPolicyRejected,
    InvalidInput,
    Store(EnrollmentError),
}

impl EnrollOpenError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotOnline => "E_ENROLL_OPEN_NOT_ONLINE",
            Self::CsrPolicyRejected => "E_ENROLL_OPEN_CSR_POLICY",
            Self::InvalidInput => "E_ENROLL_OPEN_INPUT",
            Self::Store(_) => "E_ENROLL_OPEN_STORE",
        }
    }
}

/// Why delivery marking failed.
#[derive(Debug)]
pub enum EnrollDeliveryError {
    Closed,
    Store(EnrollmentError),
}

impl EnrollDeliveryError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Closed => "E_ENROLL_DELIVERY_CLOSED",
            Self::Store(_) => "E_ENROLL_DELIVERY_STORE",
        }
    }
}

/// Bound online enrollment: a validated policy + an opened journal store.
///
/// Constructed by [`BoundOnlineEnrollment::open`], which really opens the
/// journal at `policy.journal_path(state_dir)` with
/// `EnrollmentStore::open_with_csr_policy`. That call takes the OS advisory
/// exclusive lock on the sidecar `.writer-lock` file, validates the path
/// (regular file, no symlink, 0600), and replays/recovers the journal — it
/// never creates the journal from scratch from configuration: if the file
/// does not exist or is corrupt, `open` fails and this boundary fails
/// closed. The writer fence epoch **must be supplied by the caller** from
/// an independent, durable fencing authority; this module cannot invent
/// one and does not prove nonzero is fenced (see module doc). Invites and
/// slots are also caller-supplied (pre-provisioned out of band); an empty
/// invite list means admit fails with `InvalidInvite`, never "issue with
/// a fabricated invite".
///
/// `run.rs` usage, per request — see [`BoundOnlineEnrollment::admit_request`].
/// `&mut`-serialized (same concurrency note as above).
pub struct BoundOnlineEnrollment {
    policy: OnlineEnrollmentPolicy,
    store: EnrollmentStore,
    closed: AtomicBool,
    in_flight: AtomicBool,
}

impl BoundOnlineEnrollment {
    /// Open the journal for a validated policy.
    ///
    /// `state_dir` is the validated absolute state directory (see
    /// [`OnlineEnrollmentPolicy::journal_path`]); the journal path is
    /// `policy.journal_path(state_dir)` exactly.
    /// `fence_epoch` is the caller's fencing epoch from its independent
    /// authority (see module doc — not proven fenced here, only
    /// `!= 0` checked). `invites` and `slots` are the pre-provisioned
    /// deployment material; `state_dir` must already exist as a protected
    /// directory (the store checks parent permissions and refuses loose
    /// ones).
    pub fn open(
        policy: OnlineEnrollmentPolicy,
        state_dir: &Path,
        fence_epoch: u64,
        invites: Vec<InviteSpec>,
        slots: Vec<Slot>,
    ) -> Result<Self, EnrollOpenError> {
        let path = policy.journal_path(state_dir).map_err(|e| match e {
            EnrollmentAdmitError::CsrPolicyRejected => EnrollOpenError::CsrPolicyRejected,
            EnrollmentAdmitError::NotOnline => EnrollOpenError::NotOnline,
            _ => EnrollOpenError::InvalidInput,
        })?;
        let csr_policy = policy
            .csr_policy()
            .map_err(|_| EnrollOpenError::CsrPolicyRejected)?;
        if fence_epoch == 0 {
            return Err(EnrollOpenError::InvalidInput);
        }
        let store = EnrollmentStore::open_with_csr_policy(
            &path,
            WriterFence::from_external_authority(fence_epoch),
            invites,
            slots,
            csr_policy,
        )
        .map_err(EnrollOpenError::Store)?;
        Ok(Self {
            policy,
            store,
            closed: AtomicBool::new(false),
            in_flight: AtomicBool::new(false),
        })
    }

    pub fn policy(&self) -> &OnlineEnrollmentPolicy {
        &self.policy
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Admit one exact ENROLL request.
    ///
    /// `authority` and `authorization` must be the **live, current,
    /// unrevoked** issuer, freshly re-verified by the caller through the
    /// revocation/current-authority owner — this method only binds them
    /// under the configured CSR PoP opt-in (rejecting any per-request mismatch) and
    /// forwards to `claim_and_issue_online`. `now_us` is the trusted UTC
    /// clock; the identity expiry is `now_us + policy.identity_ttl_us()`
    /// (checked, and bounded by the grant validity inside the issuer).
    /// Bounded by [`MAX_ENROLL_REQUEST_BYTES`]; one in flight at a time
    /// (a re-entrant admit is `InFlight`, never queued). On success the
    /// caller must write the signed identity on the **same authenticated
    /// ENROLL stream** and then call [`Self::deliver`]; nothing here
    /// broadcasts or persists the response itself.
    pub fn admit_request(
        &mut self,
        authority: &IdentityAuthority,
        authorization: &VerifiedIssuerAuthorization,
        raw_request: &[u8],
        now_us: u64,
    ) -> Result<EnrollmentResult, EnrollmentAdmitError> {
        if self.is_closed() {
            return Err(EnrollmentAdmitError::Closed);
        }
        if raw_request.is_empty() || raw_request.len() > MAX_ENROLL_REQUEST_BYTES {
            return Err(EnrollmentAdmitError::InvalidInput);
        }
        let _guard = InFlightGuard::acquire(&self.in_flight)?;
        let csr_policy = self.policy.csr_policy()?;
        let issuer =
            VerifiedOnlineEnrollmentIssuer::bind(authority, authorization, &csr_policy, now_us)
                .map_err(EnrollmentAdmitError::Store)?;
        let identity_expires_us = now_us
            .checked_add(self.policy.identity_ttl_us)
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        self.store
            .claim_and_issue_online(&issuer, raw_request, now_us, identity_expires_us)
            .map_err(map_store_error)
    }

    /// Same as [`Self::admit_request`] after reading the clock once.
    pub fn admit_request_at_unix_time(
        &mut self,
        authority: &IdentityAuthority,
        authorization: &VerifiedIssuerAuthorization,
        raw_request: &[u8],
    ) -> Result<EnrollmentResult, EnrollmentAdmitError> {
        let now_us = unix_time_us().map_err(|_| EnrollmentAdmitError::Clock)?;
        self.admit_request(authority, authorization, raw_request, now_us)
    }

    /// Mark a previously issued result delivered, **only after** the caller
    /// has successfully written the response. Does not issue anything; a
    /// failure leaves the journal outcome intact.
    pub fn deliver(
        &mut self,
        invite_id: [u8; 16],
        enrollment_id: [u8; 16],
    ) -> Result<EnrollmentResult, EnrollDeliveryError> {
        if self.is_closed() {
            return Err(EnrollDeliveryError::Closed);
        }
        self.store
            .mark_delivered(invite_id, enrollment_id)
            .map_err(EnrollDeliveryError::Store)
    }
}

fn map_store_error(error: EnrollmentError) -> EnrollmentAdmitError {
    match error {
        EnrollmentError::ServiceClosed => EnrollmentAdmitError::Closed,
        EnrollmentError::OnlineRequestInFlight => EnrollmentAdmitError::InFlight,
        EnrollmentError::InvalidOnlineInput | EnrollmentError::InvalidCsr => {
            EnrollmentAdmitError::InvalidInput
        }
        EnrollmentError::CsrPolicyMissing => EnrollmentAdmitError::CsrPolicyRejected,
        other => EnrollmentAdmitError::Store(other),
    }
}

fn journal_name_valid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0] != b'.'
        && !raw.contains("..")
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.'))
}

/// Reject any absolute path that contains `CurDir`, `ParentDir`, or `Prefix`
/// (Windows) components, and require at least one `Normal` component.
///
/// The caller must already have required `path.is_absolute()`. This is a
/// purely lexical, cross-platform check: it neither canonicalizes nor
/// touches the filesystem, so symlink/permission validation remains the
/// store's `canonical_storage_path` duty on open.
fn validate_absolute_dir(path: &Path) -> Result<(), EnrollmentAdmitError> {
    if path
        .as_os_str()
        .to_string_lossy()
        .split(['/', '\\'])
        .any(|component| component == "." || component == "..")
    {
        return Err(EnrollmentAdmitError::InvalidInput);
    }
    let mut normals = 0usize;
    for component in path.components() {
        match component {
            Component::Normal(_) => normals += 1,
            // `CurDir` (`.`) and `ParentDir` (`..`) spellings are rejected
            // so the validated string cannot widen or dodge the join.
            Component::CurDir | Component::ParentDir => {
                return Err(EnrollmentAdmitError::InvalidInput);
            }
            // A `Prefix` only exists on Windows; a UNC/drive prefix
            // reaching this lexer must not silently become a path anchor.
            Component::Prefix(_) => return Err(EnrollmentAdmitError::InvalidInput),
            // `RootDir` is the anchor produced by `is_absolute()` on
            // Unix/Windows and is expected; anything else is unsafe.
            Component::RootDir => {}
        }
    }
    if normals == 0 {
        return Err(EnrollmentAdmitError::InvalidInput);
    }
    Ok(())
}

fn unix_time_us() -> Result<u64, ()> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?;
    u64::try_from(elapsed.as_micros()).map_err(|_| ())
}

#[cfg(test)]
mod tests;
