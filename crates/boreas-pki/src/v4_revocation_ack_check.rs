//! Static cryptographic checks for lifecycle ACKs. This is NOT a complete ACK
//! admission decision: the existing `VerifiedIssuerAuthorization` has no
//! authorization epoch or signer-status history. A caller must additionally
//! authenticate the epoch and current/historical signer state before accepting
//! a confirmation; this function already binds the Core to signed membership.
//! A valid ACK only describes its receiver; FAILED is never confirmation.

use crate::{Authority, VerifiedNetworkContext, root_authorization::VerifiedIssuerAuthorization};
use boreas_proto::v4_revocation::{self as wire, Body, FenceState, Statement};
use openssl::{
    pkey::{KeyType, PKey},
    sha::sha256,
    sign::Verifier,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    WrongScope,
    WrongIdentity,
    Time,
    Signature,
    Backend,
}
/// Proof of structure, dual signature, root-delegated CoreOperational scope,
/// network and grant-window checks only. Not a proof of current status/epoch.
#[derive(Clone, Debug)]
pub struct CheckedAckSignatures {
    statement: Statement,
    raw: Vec<u8>,
}
impl CheckedAckSignatures {
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn is_failed(&self) -> bool {
        matches!(&self.statement.body,Body::Ack(a) if a.fence_state==FenceState::Failed)
    }
}
/// `expected_digest` is the SHA-256 of an independently verified event TBS;
/// `expected_core` comes from an independently verified membership entry.
/// `now` is trusted UTC microseconds. This does not perform rollback detection.
pub fn check_ack_signatures(
    raw: &[u8],
    expected_digest: [u8; 32],
    expected_core: u8,
    now: u64,
    grant: &VerifiedIssuerAuthorization,
    membership: &crate::node_directory::VerifiedMembership,
    policy: &VerifiedNetworkContext,
) -> Result<CheckedAckSignatures, Error> {
    membership
        .check_current(policy, now)
        .map_err(|_| Error::WrongScope)?;
    let member = membership
        .body()
        .members
        .iter()
        .find(|member| member.core == expected_core)
        .ok_or(Error::WrongIdentity)?;
    let e = wire::Envelope::decode(raw).map_err(|_| Error::Encoding)?;
    let statement = Statement::decode(&e.tbs).map_err(|_| Error::Encoding)?;
    let Body::Ack(ack) = &statement.body else {
        return Err(Error::Encoding);
    };
    let issuer = grant.issuer_record();
    let (start, end) = grant.validity();
    let (policy_start, policy_end) = policy.validity();
    if grant.net_id() != policy.net_id()
        || statement.net_id != policy.net_id()
        || grant.root_fingerprint() != policy.root_key_fingerprint()
        || issuer.authority
            != (Authority::CoreOperationalKey {
                core_id: expected_core,
            })
        || issuer.scope != crate::management::IssuerScope::default()
    {
        return Err(Error::WrongScope);
    }
    if expected_digest == [0; 32]
        || ack.event_digest != expected_digest
        || statement.issuer_core != expected_core
        || ack.receiver_core != expected_core
        || statement.issuer_key_id != issuer.issuer_key_id
        || statement.issuer_generation != issuer.issuer_generation
        || ack.receiver_generation != member.identity_generation
    {
        return Err(Error::WrongIdentity);
    }
    if now < policy_start
        || now >= policy_end
        || now < start
        || now >= end
        || statement.not_before < start
        || statement.expires > end
        || statement.not_before < policy_start
        || statement.expires > policy_end
        || now < statement.not_before
        || now >= statement.expires
        || ack.executed_at < statement.not_before
        || ack.executed_at >= statement.expires
        || ack.executed_at > now
    {
        return Err(Error::Time);
    }
    let message = wire::signature_input(&e.tbs).map_err(|_| Error::Encoding)?;
    let ed =
        PKey::public_key_from_der(&issuer.ed25519_public_key_der).map_err(|_| Error::Signature)?;
    let pq =
        PKey::public_key_from_der(&issuer.mldsa_public_key_der).map_err(|_| Error::Signature)?;
    if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) {
        return Err(Error::Signature);
    }
    for (key, sig) in [(&ed, e.ed25519.as_slice()), (&pq, e.mldsa65.as_slice())] {
        let mut v = Verifier::new_without_digest(key).map_err(|_| Error::Backend)?;
        if !v
            .verify_oneshot(sig, &message)
            .map_err(|_| Error::Backend)?
        {
            return Err(Error::Signature);
        }
    }
    Ok(CheckedAckSignatures {
        statement,
        raw: raw.to_vec(),
    })
}
/// Bind the statically verified ACK to an independently resolved *current*
/// authorization epoch. Callers must obtain `expected_epoch` from a latest,
/// rollback-resistant authority under their admission gate; passing an event,
/// peer, or ACK supplied value defeats this check. Membership and Core grant
/// binding remain mandatory through `check_ack_signatures`.
#[allow(clippy::too_many_arguments)]
pub fn check_ack_current(
    raw: &[u8],
    expected_digest: [u8; 32],
    expected_core: u8,
    expected_generation: u64,
    expected_epoch: u64,
    now: u64,
    grant: &VerifiedIssuerAuthorization,
    membership: &crate::node_directory::VerifiedMembership,
    policy: &VerifiedNetworkContext,
) -> Result<CheckedAckSignatures, Error> {
    if expected_epoch == 0 || expected_generation == 0 { return Err(Error::WrongIdentity); }
    let checked = check_ack_signatures(raw, expected_digest, expected_core, now, grant, membership, policy)?;
    let member = membership.body().members.iter().find(|m| m.core == expected_core).ok_or(Error::WrongIdentity)?;
    if checked.statement().issuer_authorization_epoch != expected_epoch
        || member.identity_generation != expected_generation
        || !matches!(checked.statement().subject, boreas_proto::v4_revocation::Subject::Core { core_id, core_generation }
            if core_id == expected_core && core_generation == expected_generation)
    { return Err(Error::WrongIdentity); }
    Ok(checked)
}
/// Canonical digest of the exact already-validated TBS, not the whole envelope.
pub fn event_tbs_digest(tbs: &[u8]) -> Result<[u8; 32], Error> {
    let s = Statement::decode(tbs).map_err(|_| Error::Encoding)?;
    if !matches!(s.body, Body::Event(_)) {
        return Err(Error::Encoding);
    }
    Ok(sha256(tbs))
}

#[cfg(test)]
mod tests;
