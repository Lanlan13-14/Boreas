//! Constrained online issuance boundary for Enrollment.
//!
//! This is deliberately a PKI/service adapter, not a network listener. It can only
//! issue an Edge identity under a NetworkRoot-verified IdentityAuthority grant that
//! names Edge and the invitation's permanent home Core. The caller still owns the
//! live current-authority/revocation fence, trusted clock, same-session ENROLL
//! admission, durable cross-host fencing, response write and delivery ACK.

use std::fmt;

use crate::{
    NodeRole as PkiNodeRole,
    management::{IdentityAuthority, IssuerScope},
    root_authorization::VerifiedIssuerAuthorization,
};

use super::{
    EnrollmentError, EnrollmentPhase, EnrollmentResult, EnrollmentStore, IdentityValidity,
    NodeRole, decode_enrollment_request,
};

/// A signer bound to one verified, non-delegating, Edge-only NetworkRoot grant.
///
/// Construction checks the grant's network, authority, role/core scope, validity,
/// key id, generation and exact signing public keys. This prevents accidentally
/// passing an arbitrary IdentityAuthority at the constrained issuance callsite.
/// It does NOT establish that this grant is still current or unrevoked; production
/// callers must obtain it through the live fail-closed authority/revocation owner.
pub struct VerifiedOnlineEnrollmentIssuer<'a> {
    authority: &'a IdentityAuthority,
    authorization: &'a VerifiedIssuerAuthorization,
    csr_policy: &'a super::CsrPolicy,
}

impl fmt::Debug for VerifiedOnlineEnrollmentIssuer<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedOnlineEnrollmentIssuer")
            .field("authority", &"IdentityAuthority (Edge-only grant)")
            .field("authorization", &"<verified grant; contents redacted>")
            .finish()
    }
}

impl<'a> VerifiedOnlineEnrollmentIssuer<'a> {
    /// Bind locally loaded dual signing keys to a cryptographically verified grant.
    /// `now_us` must come from the same trusted UTC clock used by request admission.
    pub fn bind(
        authority: &'a IdentityAuthority,
        authorization: &'a VerifiedIssuerAuthorization,
        csr_policy: &'a super::CsrPolicy,
        now_us: u64,
    ) -> Result<Self, EnrollmentError> {
        let (not_before, expires) = authorization.validity();
        let granted = authorization.issuer_record();
        if !csr_policy.permits_online_issuance()
            || super::ONLINE_CSR_POP_OID.is_none()
            || csr_policy.ed25519_pop_oid() != super::ONLINE_CSR_POP_OID
        {
            // Only the existing experimental OID configured by ONLINE_CSR_POP_OID
            // is accepted. A disabled policy or any other OID stays fail-closed.
            return Err(EnrollmentError::CsrPolicyMissing);
        }
        if now_us < not_before
            || now_us >= expires
            || authorization.net_id() != authority.net_id()
            || authorization.authority() != crate::Authority::IdentityAuthority
            || granted.authority != crate::Authority::IdentityAuthority
            || granted.scope.allowed_roles.as_slice() != [PkiNodeRole::Edge]
            || granted.scope.allowed_home_cores.is_empty()
            || granted
                .scope
                .allowed_home_cores
                .iter()
                .any(|core| !(1..=16).contains(core))
            || !granted.scope.allowed_prefixes.is_empty()
        {
            return Err(EnrollmentError::IdentityAuthorityRejected);
        }

        // Exact record equality ties both signing public keys, issuer identity and
        // generation to the root-verified token. A caller cannot swap in another key.
        let signer_record = authority
            .issuer_record(IssuerScope {
                allowed_roles: granted.scope.allowed_roles.clone(),
                allowed_home_cores: granted.scope.allowed_home_cores.clone(),
                allowed_prefixes: granted.scope.allowed_prefixes.clone(),
            })
            .map_err(|_| EnrollmentError::IdentityAuthorityRejected)?;
        if signer_record != granted {
            return Err(EnrollmentError::IdentityAuthorityRejected);
        }

        Ok(Self {
            authority,
            authorization,
            csr_policy,
        })
    }

    fn permits_home_core(&self, core: u8) -> bool {
        self.authorization
            .issuer_record()
            .scope
            .allowed_home_cores
            .contains(&core)
    }

    fn validity(&self, now_us: u64, expires_us: u64) -> Result<IdentityValidity, EnrollmentError> {
        let (not_before, grant_expires) = self.authorization.validity();
        if now_us < not_before
            || now_us >= grant_expires
            || expires_us <= now_us
            || expires_us > grant_expires
        {
            return Err(EnrollmentError::InvalidIdentityValidity);
        }
        // An empty identity scope is the least-privilege default. No ACL or route
        // permissions are inferred from the bearer invite by this incomplete layer.
        Ok(IdentityValidity {
            not_before_us: now_us,
            expires_us,
            scope: Vec::new(),
        })
    }
}

impl EnrollmentStore {
    /// Admit exact ENROLL request bytes, atomically bind the one-use invite, and issue
    /// a durable signed Edge identity under the constrained verified issuer above.
    ///
    /// Retries of the exact authenticated request return the journaled result inside
    /// the original recovery window; a lost response does not sign a second identity.
    /// The caller must write the response on the same authenticated ENROLL stream and
    /// call `mark_delivered` only after a successful response write. This method does
    /// not open sockets, promote the ENROLL session, or assert activation/business health.
    pub fn claim_and_issue_online(
        &mut self,
        issuer: &VerifiedOnlineEnrollmentIssuer<'_>,
        raw_request: &[u8],
        now_us: u64,
        identity_expires_us: u64,
    ) -> Result<EnrollmentResult, EnrollmentError> {
        if !issuer.csr_policy.permits_online_issuance()
            || super::ONLINE_CSR_POP_OID.is_none()
            || issuer.csr_policy.ed25519_pop_oid() != super::ONLINE_CSR_POP_OID
        {
            return Err(EnrollmentError::CsrPolicyMissing);
        }
        let request = decode_enrollment_request(raw_request)?;
        let invite = self
            .invites
            .get(&request.invite_id)
            .ok_or(EnrollmentError::InvalidInvite)?;
        if invite.role != NodeRole::Edge || !issuer.permits_home_core(invite.home_core_id) {
            // Check this before the durable claim so an out-of-scope issuer cannot
            // consume a valid invitation or reserve its address slot.
            return Err(EnrollmentError::InviteScopeMismatch);
        }

        let claimed = self.claim_from_request(raw_request, now_us)?;
        if claimed.phase != EnrollmentPhase::Prepared {
            return Ok(claimed);
        }

        let validity = issuer.validity(now_us, identity_expires_us)?;
        let signed = self.issue(issuer.authority, request.enrollment_id, now_us, validity)?;
        let result = self
            .transactions
            .get(&(request.invite_id, request.enrollment_id))
            .ok_or(EnrollmentError::TransactionNotFound)?
            .result
            .clone();
        if result.phase != EnrollmentPhase::Issued
            || result.signed_identity.as_deref() != Some(signed.as_slice())
        {
            return Err(EnrollmentError::InvalidSignedResult);
        }
        Ok(result)
    }
}

#[allow(dead_code)]
fn _only_edge_role_is_supported(role: NodeRole) -> bool {
    role == NodeRole::Edge
}
