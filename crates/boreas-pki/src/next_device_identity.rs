//! Root-delegated DeviceIdentity verification and offline issuance.
//!
//! The verified token establishes the signed binding of BOTH device public keys,
//! not possession, access, status, freshness, admission or business permission.
//! The caller must obtain current generation, policy epoch and issuer epoch from
//! authenticated rollback-resistant state, check revocation and gate check/use.
//! The existing root authorization candidate does NOT itself bind an authorization
//! epoch, a policy epoch or current status. None can be inferred from its signature.
//! No hop key is used. Time is trusted UTC microseconds, windows are half-open.

use crate::{
    Authority, NodeRole, VerifiedNetworkContext, root_authorization::VerifiedIssuerAuthorization,
};
use boreas_proto::{next_device_identity as wire, objects::MldsaParameterSet};
use openssl::{
    pkey::{Id, KeyType, PKey},
    sign::{Signer, Verifier},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Unauthorized,
    Time,
    Signature,
    Backend,
}

/// Values come from independent current authenticated durable state, not the peer.
/// `policy_epoch` is deliberately explicit: this code does not equate it to policy
/// sequence without a specified authenticated mapping. `issuer_epoch` likewise is
/// independently authenticated: VerifiedIssuerAuthorization has no epoch field.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedDevice {
    pub device_id: u16,
    pub home_core_id: u8,
    pub identity_generation: u64,
    pub policy_epoch: u64,
    pub issuer_epoch: u64,
}

/// Immutable proof of exact signed key binding, not proof of private-key possession.
#[derive(Clone, Debug)]
pub struct VerifiedDeviceIdentity {
    statement: wire::DeviceIdentity,
    raw: Vec<u8>,
    policy_digest: [u8; 32],
    root_fingerprint: [u8; 32],
    issuer_window: (u64, u64),
    policy_window: (u64, u64),
}
impl VerifiedDeviceIdentity {
    pub fn statement(&self) -> &wire::DeviceIdentity {
        &self.statement
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn root_fingerprint(&self) -> [u8; 32] { self.root_fingerprint }
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }
    pub fn validity(&self) -> (u64, u64) {
        (
            self.statement
                .not_before
                .max(self.issuer_window.0)
                .max(self.policy_window.0),
            self.statement
                .expires
                .min(self.issuer_window.1)
                .min(self.policy_window.1),
        )
    }
    /// DER SPKI for the signed ML-DSA device key, e.g. a business E2E resolver.
    /// A handshake still needs fresh proof of possession and all live authorization.
    pub fn mldsa_spki_der(&self) -> Result<Vec<u8>, Error> {
        let key = PKey::public_key_from_raw_bytes_ex(
            None,
            KeyType::ML_DSA_65,
            None,
            &self.statement.mldsa_pub,
        )
        .map_err(|_| Error::Backend)?;
        key.public_key_to_der().map_err(|_| Error::Backend)
    }
    /// Verify a caller-specified, independently protocol-defined signature input.
    /// No ACK domain is invented here; both signatures must cover identical bytes.
    /// This alone is not freshness, event binding, or authorization.
    pub fn verify_dual_signature(
        &self,
        input: &[u8],
        ed_sig: &[u8],
        pq_sig: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let (start, end) = self.validity();
        if now < start || now >= end {
            return Err(Error::Time);
        }
        if input.len() > 65536 || ed_sig.len() != 64 || pq_sig.len() != 3309 {
            return Err(Error::Encoding);
        }
        let ed = PKey::public_key_from_raw_bytes(&self.statement.ed25519_pub, Id::ED25519)
            .map_err(|_| Error::Signature)?;
        let pq = PKey::public_key_from_raw_bytes_ex(
            None,
            KeyType::ML_DSA_65,
            None,
            &self.statement.mldsa_pub,
        )
        .map_err(|_| Error::Signature)?;
        for (key, sig) in [(&ed, ed_sig), (&pq, pq_sig)] {
            let valid = Verifier::new_without_digest(key)
                .and_then(|mut v| v.verify_oneshot(sig, input))
                .map_err(|_| Error::Signature)?;
            if !valid {
                return Err(Error::Signature);
            }
        }
        Ok(())
    }
}

/// The expected generation and epochs must be checked under the same current
/// trust/state gate by the caller. This verifier does not implement anti-rollback,
/// identity or issuer revocation, sequence history or storage durability.
pub fn verify(
    raw: &[u8],
    grant: &VerifiedIssuerAuthorization,
    policy: &VerifiedNetworkContext,
    expected: ExpectedDevice,
    now: u64,
) -> Result<VerifiedDeviceIdentity, Error> {
    let env = wire::Envelope::decode(raw).map_err(|_| Error::Encoding)?;
    let s = wire::DeviceIdentity::decode(&env.tbs).map_err(|_| Error::Encoding)?;
    let issuer = grant.issuer_record();
    let iw = grant.validity();
    let pw = policy.validity();
    if grant.net_id() != policy.net_id()
        || s.net_id != policy.net_id()
        || grant.root_fingerprint() != policy.root_key_fingerprint()
        || issuer.authority != Authority::IdentityAuthority
        || issuer.mldsa_parameter_set != MldsaParameterSet::Mldsa65
        || !issuer.scope.allowed_roles.contains(&NodeRole::Edge)
        || !issuer.scope.allowed_home_cores.contains(&s.home_core_id)
        || !issuer.scope.allowed_prefixes.is_empty()
        || issuer.issuer_key_id != s.issuer_key_id
        || issuer.issuer_generation != s.issuer_generation
        || expected.device_id == 0
        || expected.identity_generation == 0
        || expected.issuer_epoch == 0
        || s.device_id != expected.device_id
        || s.home_core_id != expected.home_core_id
        || s.identity_generation != expected.identity_generation
        || s.policy_epoch != expected.policy_epoch
        || s.issuer_authorization_epoch != expected.issuer_epoch
    {
        return Err(Error::Unauthorized);
    }
    if s.not_before < iw.0
        || s.expires > iw.1
        || now < iw.0
        || now >= iw.1
        || now < pw.0
        || now >= pw.1
        || now < s.not_before
        || now >= s.expires
    {
        return Err(Error::Time);
    }
    // Validate both device key encodings independently before exposing them.
    PKey::public_key_from_raw_bytes(&s.ed25519_pub, Id::ED25519).map_err(|_| Error::Encoding)?;
    PKey::public_key_from_raw_bytes_ex(None, KeyType::ML_DSA_65, None, &s.mldsa_pub)
        .map_err(|_| Error::Encoding)?;
    let ed = PKey::public_key_from_der(&issuer.ed25519_public_key_der)
        .map_err(|_| Error::Unauthorized)?;
    let pq =
        PKey::public_key_from_der(&issuer.mldsa_public_key_der).map_err(|_| Error::Unauthorized)?;
    if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) {
        return Err(Error::Unauthorized);
    }
    let input = wire::signature_input(&env.tbs).map_err(|_| Error::Encoding)?;
    for (key, sig) in [(&ed, env.ed25519.as_slice()), (&pq, env.mldsa65.as_slice())] {
        let valid = Verifier::new_without_digest(key)
            .and_then(|mut v| v.verify_oneshot(sig, &input))
            .map_err(|_| Error::Signature)?;
        if !valid {
            return Err(Error::Signature);
        }
    }
    Ok(VerifiedDeviceIdentity {
        statement: s,
        raw: raw.to_vec(),
        policy_digest: policy.policy_digest(),
        root_fingerprint: policy.root_key_fingerprint(),
        issuer_window: iw,
        policy_window: pw,
    })
}

/// Offline/restricted IdentityAuthority issuance. Device keys in the statement
/// are public only and MUST have been generated on the device; this API does not
/// create or deliver device private keys. A caller must authenticate enrollment,
/// establish PoP of both keys, authorize scope and durably reserve generation/seq
/// before calling. It must separately enforce current issuer/identity status.
/// The exact result is reverified before release. The function does not persist.
pub fn issue(
    statement: &wire::DeviceIdentity,
    grant: &VerifiedIssuerAuthorization,
    policy: &VerifiedNetworkContext,
    expected: ExpectedDevice,
    now: u64,
    issuer_ed_private_der: &[u8],
    issuer_pq_private_der: &[u8],
) -> Result<Vec<u8>, Error> {
    if issuer_ed_private_der.is_empty()
        || issuer_ed_private_der.len() > 8192
        || issuer_pq_private_der.is_empty()
        || issuer_pq_private_der.len() > 8192
    {
        return Err(Error::Encoding);
    }
    let ed = PKey::private_key_from_der(issuer_ed_private_der).map_err(|_| Error::Unauthorized)?;
    let pq = PKey::private_key_from_der(issuer_pq_private_der).map_err(|_| Error::Unauthorized)?;
    let rec = grant.issuer_record();
    if !ed.is_a(KeyType::ED25519)
        || !pq.is_a(KeyType::ML_DSA_65)
        || ed.public_key_to_der().map_err(|_| Error::Backend)? != rec.ed25519_public_key_der
        || pq.public_key_to_der().map_err(|_| Error::Backend)? != rec.mldsa_public_key_der
    {
        return Err(Error::Unauthorized);
    }
    let tbs = statement.encode().map_err(|_| Error::Encoding)?;
    let input = wire::signature_input(&tbs).map_err(|_| Error::Encoding)?;
    let ed25519 = Signer::new_without_digest(&ed)
        .and_then(|mut v| v.sign_oneshot_to_vec(&input))
        .map_err(|_| Error::Backend)?;
    let mldsa65 = Signer::new_without_digest(&pq)
        .and_then(|mut v| v.sign_oneshot_to_vec(&input))
        .map_err(|_| Error::Backend)?;
    let raw = wire::Envelope {
        tbs,
        ed25519,
        mldsa65,
    }
    .encode()
    .map_err(|_| Error::Encoding)?;
    verify(&raw, grant, policy, expected, now)?;
    Ok(raw)
}

/// Before local provisioning, compare BOTH locally generated private keys with the
/// already verified signed identity. No persistence is performed: an atomic,
/// rollback-resistant store with restrictive permissions remains the caller's duty.
/// Never pass a hop key merely because it authenticates a transport.
pub fn verify_local_key_binding(
    identity: &VerifiedDeviceIdentity,
    ed_private_der: &[u8],
    pq_private_der: &[u8],
) -> Result<(), Error> {
    if ed_private_der.is_empty()
        || ed_private_der.len() > 8192
        || pq_private_der.is_empty()
        || pq_private_der.len() > 8192
    {
        return Err(Error::Encoding);
    }
    let ed = PKey::private_key_from_der(ed_private_der).map_err(|_| Error::Unauthorized)?;
    let pq = PKey::private_key_from_der(pq_private_der).map_err(|_| Error::Unauthorized)?;
    if !ed.is_a(KeyType::ED25519)
        || !pq.is_a(KeyType::ML_DSA_65)
        || ed.raw_public_key().map_err(|_| Error::Backend)?.as_slice()
            != identity.statement.ed25519_pub.as_slice()
        || pq.raw_public_key().map_err(|_| Error::Backend)?.as_slice()
            != identity.statement.mldsa_pub.as_slice()
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

/// Verify a delivered identity and bind it to both local private keys before it
/// is eligible for storage or use. This performs no filesystem I/O; callers
/// must atomically persist the exact envelope and locally generated secrets.
#[allow(clippy::too_many_arguments)]
pub fn provision_local(
    raw: &[u8],
    grant: &VerifiedIssuerAuthorization,
    policy: &VerifiedNetworkContext,
    expected: ExpectedDevice,
    now: u64,
    ed_private_der: &[u8],
    pq_private_der: &[u8],
) -> Result<VerifiedDeviceIdentity, Error> {
    let identity = verify(raw, grant, policy, expected, now)?;
    verify_local_key_binding(&identity, ed_private_der, pq_private_der)?;
    Ok(identity)
}

#[cfg(test)]
mod tests;
