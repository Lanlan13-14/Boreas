//! Candidate device lease-ACK cryptography, not an authorization gate.
//!
//! The lifecycle does not assign this ACK's numeric wire schema. This module
//! uses `boreas_proto::next_device_lease_ack` as a separate candidate profile.
//! It authenticates an exact independently verified lease and DeviceIdentity;
//! it never treats those signatures as current access or revocation state.
//! Valid signatures cannot activate a lease through this module directly.
//! The caller must serialize current-state checking, durable ACTIVE commit and
//! publication under one revocation/attachment fence.

use boreas_proto::next_device_lease_ack as wire;
pub use wire::AckBody;
use openssl::{
    pkey::{KeyType, PKey},
    sha::sha256,
    sign::Signer,
};
use crate::{
    next_address_directory::VerifiedDirectory,
    next_attach::{VerifiedAttachmentGrant, VerifiedCoreOperational},
    next_dynamic_lease::verify_envelope,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error;

impl AckBody {
    /// Reconstruct values only after verifying both allocator signatures and
    /// all lease/session/directory bindings. No value is trusted from a peer.
    pub fn from_certificate(
        certificate: &[u8],
        core: &VerifiedCoreOperational,
        directory: &VerifiedDirectory,
        attachment: &VerifiedAttachmentGrant,
        nonce: [u8; 16],
        now: u64,
    ) -> Result<Self, Error> {
        if nonce == [0; 16] { return Err(Error); }
        let verified = verify_envelope(certificate, core, directory, attachment, now)
            .map_err(|_| Error)?;
        let b = verified.binding();
        let body = Self {
            network: core.net_id(), policy: core.policy_digest(),
            subject: attachment.subject_hash(), attachment: attachment.attachment_id(),
            core: core.core_id(), core_generation: core.identity_generation(),
            allocator_epoch: b.allocator_epoch().value(), lease: *b.lease_id().as_bytes(),
            lease_epoch: b.lease_epoch().value(), session: *b.session_id().as_bytes(),
            address: b.address().address().octets(), nonce,
            certificate_hash: sha256(certificate),
        };
        body.encode().map_err(|_| Error)?;
        Ok(body)
    }

    pub fn signature_input(&self) -> Result<Vec<u8>, Error> {
        wire::AckBody::signature_input(self).map_err(|_| Error)
    }

    /// Self-describing candidate message; no side-channel TBS reconstruction
    /// or caller-supplied public key is needed by the wire decoder.
    pub fn into_message(&self, envelope: wire::Envelope) -> boreas_proto::next::address::Message {
        boreas_proto::next::address::Message::SignedAck {
            lease: self.lease, epoch: self.lease_epoch, session: self.session,
            address: self.address, correlation: self.nonce,
            tbs: envelope.tbs, ed25519: envelope.ed25519, mldsa65: envelope.mldsa65,
        }
    }
}

/// Unforgeable outside this module: carries only the already compared ACK body.
/// This is not a public capability and cannot itself be deserialized.
pub(crate) struct VerifiedDeviceAck {
    ack: crate::next_lease::LeaseAck,
}
/// Authenticate the exact TBS and both signatures against a root-verified
/// identity. The expected body is reconstructed from the persisted certificate,
/// not learned from the request. No authorization result is cached here.
pub(crate) fn verify_identity(
    envelope: &wire::Envelope,
    expected: &AckBody,
    identity: &crate::next_device_identity::VerifiedDeviceIdentity,
    attachment: &VerifiedAttachmentGrant,
    now: u64,
) -> Result<VerifiedDeviceAck, Error> {
    let received = wire::AckBody::decode(&envelope.tbs).map_err(|_| Error)?;
    if received != *expected { return Err(Error); }
    let s = identity.statement();
    if s.net_id != expected.network || s.device_id != attachment.device_id()
        || s.identity_generation != attachment.identity_generation()
        || identity.policy_digest() != expected.policy
        || identity.root_fingerprint() != attachment.root_fingerprint()
        || attachment.subject_hash() != expected.subject
        || attachment.attachment_id() != expected.attachment
        || attachment.session_id().as_bytes() != expected.session
    { return Err(Error); }
    let input = expected.signature_input()?;
    identity.verify_dual_signature(&input, &envelope.ed25519, &envelope.mldsa65, now)
        .map_err(|_| Error)?;
    Ok(VerifiedDeviceAck { ack: crate::next_lease::LeaseAck::new(
        crate::next_lease::LeaseId::from_bytes(expected.lease),
        crate::next_lease::LeaseEpoch::new(expected.lease_epoch).ok_or(Error)?,
        crate::next_lease::SessionId::from_bytes(expected.session),
        crate::next_dynamic_lease::address(expected.address).map_err(|_| Error)?,
        crate::next_lease::AckCorrelation::from_bytes(expected.nonce),
    ) })
}

/// Sign only an exact verified lease with both locally bound device keys.
/// This does not persist the ACK; callers must durably retain it before sending.
pub fn sign_for_identity(
    body: &AckBody,
    identity: &crate::next_device_identity::VerifiedDeviceIdentity,
    attachment: &VerifiedAttachmentGrant,
    ed_der: &[u8],
    pq_der: &[u8],
    now: u64,
) -> Result<wire::Envelope, Error> {
    crate::next_device_identity::verify_local_key_binding(identity, ed_der, pq_der)
        .map_err(|_| Error)?;
    let ed = PKey::private_key_from_der(ed_der).map_err(|_| Error)?;
    let pq = PKey::private_key_from_der(pq_der).map_err(|_| Error)?;
    if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) { return Err(Error); }
    let tbs = body.encode().map_err(|_| Error)?;
    let input = body.signature_input()?;
    let ed25519 = Signer::new_without_digest(&ed)
        .and_then(|mut signer| signer.sign_oneshot_to_vec(&input)).map_err(|_| Error)?;
    let mldsa65 = Signer::new_without_digest(&pq)
        .and_then(|mut signer| signer.sign_oneshot_to_vec(&input)).map_err(|_| Error)?;
    let envelope = wire::Envelope { tbs, ed25519, mldsa65 };
    envelope.encode().map_err(|_| Error)?;
    verify_identity(&envelope, body, identity, attachment, now)?;
    Ok(envelope)
}

#[cfg(test)]
mod tests;
