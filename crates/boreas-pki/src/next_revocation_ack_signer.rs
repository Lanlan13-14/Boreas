//! Restricted lifecycle ACK signer. Its signatures are not a substitute for
//! current Core authority/status, durable event commit, or synchronous fencing.
//! A caller must revalidate those facts under the same gate immediately before
//! signing and must persist the exact envelope before publishing it.

use crate::{
    Authority, VerifiedNetworkContext,
    next_revocation_event::VerifiedEvent,
    next_revocation_log::{AckSigner, FenceState},
    node_directory::VerifiedMembership,
    root_authorization::VerifiedIssuerAuthorization,
};
use boreas_proto::next_revocation::{self as wire, AckBody, Body, Envelope, Statement, Subject};
use openssl::{pkey::{KeyType, PKey, Private}, sha::sha256, sign::Signer};
use std::io;

fn invalid() -> io::Error { io::Error::other("revocation ACK authority unavailable") }

/// Explicit restricted CoreOperational signer. `now` must be independently
/// obtained from a trusted anti-rollback clock. The authorization epoch must be
/// rechecked against an authenticated current authority by the integration.
pub struct OperationalAckSigner {
    grant: VerifiedIssuerAuthorization,
    membership: VerifiedMembership,
    policy: VerifiedNetworkContext,
    core: u8,
    generation: u64,
    authorization_epoch: u64,
    now: u64,
    expires: u64,
    residual_digest: [u8; 32],
    used: bool,
    ed: PKey<Private>,
    pq: PKey<Private>,
}
impl OperationalAckSigner {
    #[allow(clippy::too_many_arguments, reason = "signed grant, independently current epoch and execution time are separate")]
    pub fn new(
        grant: VerifiedIssuerAuthorization,
        membership: VerifiedMembership,
        policy: VerifiedNetworkContext,
        core: u8,
        generation: u64,
        identity_hash: [u8; 32],
        authorization_epoch: u64,
        now: u64,
        expires: u64,
        residual_digest: [u8; 32],
        ed_der: &[u8],
        pq_der: &[u8],
    ) -> io::Result<Self> {
        membership.check_current(&policy, now).map_err(|_| invalid())?;
        let record = grant.issuer_record();
        let (start, end) = grant.validity();
        if !membership.permits(core, generation, identity_hash)
            || grant.net_id() != policy.net_id()
            || grant.root_fingerprint() != policy.root_key_fingerprint()
            || record.authority != (Authority::CoreOperationalKey { core_id: core })
            || record.scope != crate::management::IssuerScope::default()
            || authorization_epoch == 0 || now < start || now >= end
            || expires <= now || expires > end || expires > policy.validity().1
            || expires > membership.body().expires
        { return Err(invalid()); }
        let ed = PKey::private_key_from_der(ed_der).map_err(|_| invalid())?;
        let pq = PKey::private_key_from_der(pq_der).map_err(|_| invalid())?;
        if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65)
            || ed.public_key_to_der().map_err(|_| invalid())? != record.ed25519_public_key_der
            || pq.public_key_to_der().map_err(|_| invalid())? != record.mldsa_public_key_der
        { return Err(invalid()); }
        Ok(Self { grant, membership, policy, core, generation, authorization_epoch,
            now, expires, residual_digest, used: false, ed, pq })
    }
}
impl AckSigner for OperationalAckSigner {
    fn sign(&mut self, event: &VerifiedEvent, fence_generation: u64, state: FenceState) -> io::Result<Vec<u8>> {
        if self.used { return Err(invalid()); }
        self.used = true;
        self.membership.check_current(&self.policy, self.now).map_err(|_| invalid())?;
        if event.statement().net_id != self.policy.net_id() || fence_generation == 0
            || event.verified_at() > self.now { return Err(invalid()); }
        let digest = *event.candidate().digest.as_bytes();
        let mut id_input = b"BOREAS-NEXT-REVOKE-ACK-ID\0".to_vec();
        id_input.extend_from_slice(&digest);
        id_input.push(self.core);
        id_input.extend_from_slice(&self.generation.to_be_bytes());
        let hash = sha256(&id_input);
        let mut ack_id = [0; 16];
        ack_id.copy_from_slice(&hash[..16]);
        let record = self.grant.issuer_record();
        let body = Statement {
            net_id: self.policy.net_id(), issuer_core: self.core, issuer_key_id: record.issuer_key_id,
            issuer_generation: record.issuer_generation, issuer_authorization_epoch: self.authorization_epoch,
            subject: Subject::Core { core_id: self.core, core_generation: self.generation },
            seq: fence_generation, not_before: self.now, expires: self.expires,
            previous_object_hash: None,
            body: Body::Ack(AckBody { event_digest: digest, receiver_core: self.core,
                receiver_generation: self.generation, ledger_epoch: fence_generation,
                fence_state: match state { FenceState::Fenced => wire::FenceState::Fenced,
                    FenceState::Residual => wire::FenceState::Residual },
                executed_at: self.now, residual_digest: self.residual_digest, ack_id }),
        };
        let tbs = body.encode().map_err(|_| invalid())?;
        let input = wire::signature_input(&tbs).map_err(|_| invalid())?;
        let ed25519 = Signer::new_without_digest(&self.ed).and_then(|mut s| s.sign_oneshot_to_vec(&input)).map_err(|_| invalid())?;
        let mldsa65 = Signer::new_without_digest(&self.pq).and_then(|mut s| s.sign_oneshot_to_vec(&input)).map_err(|_| invalid())?;
        Envelope { tbs, ed25519, mldsa65 }.encode().map_err(|_| invalid())
    }
}
