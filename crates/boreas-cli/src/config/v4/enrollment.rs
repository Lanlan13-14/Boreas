//! CLI boundary for online enrollment.
//!
//! This module binds a validated Core `[enrollment]` policy to the existing
//! PKI [`EnrollmentStore::claim_and_issue_online`] path. It does not open the
//! journal, load an invite, construct an [`IdentityAuthority`], or accept a
//! socket. Callers that do not already hold those values get a typed refusal
//! rather than a stand-in store or signer.
//!
//! `enabled = false` stays the production attach path. `mode = "online"` only
//! means the document named a journal, the existing experimental CSR PoP OID
//! and a one-shot lifetime. [`OnlineEnrollmentHandle::admit`] is the request
//! entry. There is no listen/bind/accept method on purpose: a listener that is
//! not running must not be implied by configuration.

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use boreas_pki::enrollment::online::{OnlineEnrollmentService, VerifiedOnlineEnrollmentIssuer};
use boreas_pki::enrollment::{
    CsrPolicy, EnrollmentError, EnrollmentResult, EnrollmentStore, ONLINE_CSR_POP_OID,
};
use boreas_pki::management::IdentityAuthority;
use boreas_pki::root_authorization::VerifiedIssuerAuthorization;

use super::model::{Body, Config, EnrollmentMode, Role};

/// Bound on one raw ENROLL buffer accepted by this boundary.
pub const MAX_ENROLL_REQUEST_BYTES: usize = 24 * 1024;

/// Why this process will not admit an online enrollment request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnrollmentAdmitError {
    /// The document is not an online Core enrollment policy.
    NotOnline,
    /// `csr-pop-oid` is not the existing experimental OID.
    CsrPolicyRejected,
    /// Journal name, lifetime, or request bytes failed validation.
    InvalidInput,
    /// No journal was opened and no issuer was supplied by the caller.
    NotProvisioned,
    /// The service was closed, or a close raced this admit.
    Closed,
    /// The same raw request is already inside `claim_and_issue_online`.
    InFlight,
    /// Trusted UTC time could not be read.
    Clock,
    /// The PKI store or issuer rejected the request. The store's own journal
    /// outcome is kept; this boundary does not roll it back or mark delivery.
    Store(EnrollmentError),
}

impl EnrollmentAdmitError {
    pub const fn code(self) -> &'static str {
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
    csr_pop_oid: String,
    identity_ttl_us: u64,
}

impl OnlineEnrollmentPolicy {
    /// Accept only a Core whose enrollment mode, grant switch and OID agree.
    ///
    /// Disabled enrollment returns [`EnrollmentAdmitError::NotOnline`] so the
    /// existing attach path is unchanged. Any other OID returns
    /// [`EnrollmentAdmitError::CsrPolicyRejected`] instead of being rewritten
    /// to the experimental constant.
    pub fn from_config(config: &Config) -> Result<Self, EnrollmentAdmitError> {
        let Body::Core(core) = &config.body else {
            return Err(EnrollmentAdmitError::NotOnline);
        };
        if config.role != Role::Core || !core.enrollment.is_online() {
            return Err(EnrollmentAdmitError::NotOnline);
        }
        if core.enrollment.mode != EnrollmentMode::Online || core.enrollment_grant.is_none() {
            return Err(EnrollmentAdmitError::NotOnline);
        }
        let journal_name = core
            .enrollment
            .state
            .as_deref()
            .filter(|name| journal_name_valid(name))
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        let csr_pop_oid = core
            .enrollment
            .csr_pop_oid
            .as_deref()
            .ok_or(EnrollmentAdmitError::CsrPolicyRejected)?;
        if Some(csr_pop_oid) != ONLINE_CSR_POP_OID {
            return Err(EnrollmentAdmitError::CsrPolicyRejected);
        }
        let ttl_seconds = core
            .enrollment
            .identity_ttl_seconds
            .filter(|seconds| (60..=86_400).contains(seconds))
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        let identity_ttl_us = ttl_seconds
            .checked_mul(1_000_000)
            .ok_or(EnrollmentAdmitError::InvalidInput)?;
        Ok(Self {
            journal_name: journal_name.to_owned(),
            csr_pop_oid: csr_pop_oid.to_owned(),
            identity_ttl_us,
        })
    }

    pub fn csr_pop_oid(&self) -> &str {
        &self.csr_pop_oid
    }

    pub fn identity_ttl_us(&self) -> u64 {
        self.identity_ttl_us
    }

    /// `<state_dir>/<journal name>` after rejecting separators in either side.
    ///
    /// This does not create the file. The state directory must already be a
    /// single relative path component; an absolute or parent path is refused.
    pub fn journal_path(&self, state_dir: &Path) -> Result<PathBuf, EnrollmentAdmitError> {
        let dir = single_component(state_dir).ok_or(EnrollmentAdmitError::InvalidInput)?;
        if !journal_name_valid(&self.journal_name) {
            return Err(EnrollmentAdmitError::InvalidInput);
        }
        Ok(Path::new(dir).join(&self.journal_name))
    }

    pub fn csr_policy(&self) -> Result<CsrPolicy, EnrollmentAdmitError> {
        CsrPolicy::with_ed25519_pop_oid(&self.csr_pop_oid)
            .map_err(|_| EnrollmentAdmitError::CsrPolicyRejected)
    }
}

/// Live admit handle.
///
/// `store` and the issuer arguments are borrowed per call. Closing the handle
/// rejects later admits and does not write a delivery or rollback record.
pub struct OnlineEnrollmentHandle {
    policy: OnlineEnrollmentPolicy,
    service: OnlineEnrollmentService,
    closed: AtomicBool,
}

impl OnlineEnrollmentHandle {
    pub fn bind(policy: OnlineEnrollmentPolicy) -> Result<Self, EnrollmentAdmitError> {
        let service = OnlineEnrollmentService::new(policy.identity_ttl_us)
            .map_err(|_| EnrollmentAdmitError::InvalidInput)?;
        Ok(Self {
            policy,
            service,
            closed: AtomicBool::new(false),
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
        self.closed.load(Ordering::Acquire) || self.service.is_closed()
    }

    /// Refuse every later [`Self::admit`]. Does not touch the store.
    pub fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.service.close();
    }

    /// Admit one exact ENROLL request using caller-supplied live dependencies.
    ///
    /// `now_us` must be the trusted UTC clock. `store` must already be open at
    /// `policy.journal_path` with the same CSR policy. `authority` and
    /// `authorization` must already be the live, current, unrevoked issuer;
    /// this function only checks that they bind under the configured OID.
    /// Nothing here listens, and a successful result is not marked delivered.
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
        let csr_policy = self.policy.csr_policy()?;
        let issuer =
            VerifiedOnlineEnrollmentIssuer::bind(authority, authorization, &csr_policy, now_us)
                .map_err(EnrollmentAdmitError::Store)?;
        let outcome = self
            .service
            .admit(store, &issuer, raw_request, now_us)
            .map_err(map_store_error);
        if self.is_closed() {
            return Err(EnrollmentAdmitError::Closed);
        }
        outcome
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
}

fn map_store_error(error: EnrollmentError) -> EnrollmentAdmitError {
    match error {
        EnrollmentError::ServiceClosed => EnrollmentAdmitError::Closed,
        EnrollmentError::OnlineRequestInFlight => EnrollmentAdmitError::InFlight,
        EnrollmentError::InvalidOnlineInput | EnrollmentError::InvalidCsr => {
            EnrollmentAdmitError::InvalidInput
        }
        EnrollmentError::CsrPolicyMissing | EnrollmentError::InvalidCsrPolicy => {
            EnrollmentAdmitError::CsrPolicyRejected
        }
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

fn single_component(path: &Path) -> Option<&str> {
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) => name.to_str().filter(|text| !text.contains("..")),
        _ => None,
    }
}

fn unix_time_us() -> Result<u64, ()> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?;
    u64::try_from(elapsed.as_micros()).map_err(|_| ())
}
