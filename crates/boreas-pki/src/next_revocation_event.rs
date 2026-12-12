//! Lifecycle event verification. The key binding is a separate, directly
//! NetworkRoot-dual-signed statement over an exact revoker grant digest and
//! both signer SPKIs. The Core hop key by itself is never authority.
//!
//! The caller must obtain the latest binding/grant and signer status from an
//! authenticated, rollback-resistant trust distribution mechanism, under the
//! same gate used by admission. Signatures and validity alone cannot establish
//! that a root-signed statement has not been superseded or revoked. This module
//! does not implement that mechanism or historical-commitment verification.

use crate::{
    network_policy::VerifiedNetworkContext,
    next_core_trust::verify_root_signatures,
    next_revoke_grant::{RevokeCapabilities, VerifiedEdgeAccessRevokeScope},
    next_revoke_index::{
        Candidate, EventDigest, IssuerCore, IssuerKeyId, NamespaceKey, NetworkId, Seq,
    },
    root_authorization::NetworkRootPin,
};
use boreas_proto::next_revocation::{self as wire, Body, Operation, Statement};
use openssl::{
    pkey::{KeyType, PKey},
    sha::sha256,
    sign::{Signer, Verifier},
};

pub const KEY_BINDING_DOMAIN: &[u8] = b"BOREAS-NEXT-REVOCATION-KEY-BINDING\0";
pub const KEY_BINDING_LEN: usize = 129;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Unauthorized,
    Signature,
    Backend,
}

/// Root-signed binding; encoding is not an authorization decision. Key id is
/// exactly 16 bytes to match the replay namespace. Fields are big-endian.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyBinding {
    pub grant_digest: [u8; 32],
    pub key_id: [u8; 16],
    pub ed_spki_hash: [u8; 32],
    pub pq_spki_hash: [u8; 32],
    pub not_before: u64,
    pub expires: u64,
}
impl KeyBinding {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.grant_digest == [0; 32]
            || self.key_id == [0; 16]
            || self.ed_spki_hash == [0; 32]
            || self.pq_spki_hash == [0; 32]
            || self.ed_spki_hash == self.pq_spki_hash
            || self.not_before == 0
            || self.not_before >= self.expires
            || self.expires > crate::next_core_trust::MAX_TRUSTED_TIME_US
        {
            return Err(Error::Encoding);
        }
        let mut b = vec![1];
        b.extend_from_slice(&self.grant_digest);
        b.extend_from_slice(&self.key_id);
        b.extend_from_slice(&self.ed_spki_hash);
        b.extend_from_slice(&self.pq_spki_hash);
        b.extend_from_slice(&self.not_before.to_be_bytes());
        b.extend_from_slice(&self.expires.to_be_bytes());
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != KEY_BINDING_LEN || raw[0] != 1 {
            return Err(Error::Encoding);
        }
        let s = Self {
            grant_digest: raw[1..33].try_into().map_err(|_| Error::Encoding)?,
            key_id: raw[33..49].try_into().map_err(|_| Error::Encoding)?,
            ed_spki_hash: raw[49..81].try_into().map_err(|_| Error::Encoding)?,
            pq_spki_hash: raw[81..113].try_into().map_err(|_| Error::Encoding)?,
            not_before: u64::from_be_bytes(raw[113..121].try_into().map_err(|_| Error::Encoding)?),
            expires: u64::from_be_bytes(raw[121..129].try_into().map_err(|_| Error::Encoding)?),
        };
        if s.encode()?.as_slice() != raw {
            return Err(Error::Encoding);
        }
        Ok(s)
    }
}

/// Opaque proof of root-signed grant + binding, not proof of latest status.
#[derive(Clone, Debug)]
pub struct VerifiedRevokerKeys {
    scope: VerifiedEdgeAccessRevokeScope,
    binding: KeyBinding,
    ed: Vec<u8>,
    pq: Vec<u8>,
    policy_window: (u64, u64),
}

impl VerifiedRevokerKeys {
    /// Exact replay namespace and root-bound statement digest. These methods
    /// expose no authority beyond this token and do not prove current status.
    pub fn namespace(&self) -> boreas_proto::next_reconcile::Namespace {
        boreas_proto::next_reconcile::Namespace {
            net: self.scope.net_id(),
            core: self.scope.core_id(),
            key: self.binding.key_id,
            generation: self.scope.core_generation(),
            epoch: self.scope.authorization_epoch(),
        }
    }
    pub fn authority_digest(&self) -> [u8; 32] {
        let mut input = b"BOREAS-REVOCATION-AUTHORITY-KEYS\0\x01".to_vec();
        input.extend_from_slice(&self.scope.grant_digest());
        input.extend_from_slice(&self.binding.encode().expect("verified key binding"));
        input.extend_from_slice(&self.scope.root_fingerprint());
        input.extend_from_slice(&self.scope.network_policy_digest());
        sha256(&input)
    }
    pub fn validity(&self) -> (u64, u64) {
        (self.binding.not_before, self.binding.expires)
    }
    pub fn policy_digest(&self) -> [u8; 32] {
        self.scope.network_policy_digest()
    }
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.scope.root_fingerprint()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn verify_key_binding(
    raw: &[u8],
    root_ed_sig: &[u8],
    root_pq_sig: &[u8],
    ed_spki: &[u8],
    pq_spki: &[u8],
    scope: &VerifiedEdgeAccessRevokeScope,
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    now: u64,
) -> Result<VerifiedRevokerKeys, Error> {
    let binding = KeyBinding::decode(raw)?;
    let (gs, ge) = scope.validity();
    let (ps, pe) = policy.validity();
    if ed_spki.is_empty()
        || ed_spki.len() > 8192
        || pq_spki.is_empty()
        || pq_spki.len() > 8192
        || root.net_id() != scope.net_id()
        || policy.net_id() != scope.net_id()
        || root.fingerprint().map_err(|_| Error::Backend)? != scope.root_fingerprint()
        || policy.root_key_fingerprint() != scope.root_fingerprint()
        || policy.policy_digest() != scope.network_policy_digest()
        || binding.grant_digest != scope.grant_digest()
        || binding.ed_spki_hash != sha256(ed_spki)
        || binding.pq_spki_hash != sha256(pq_spki)
        || binding.not_before < gs
        || binding.expires > ge
        || binding.not_before < ps
        || binding.expires > pe
        || now < binding.not_before
        || now >= binding.expires
    {
        return Err(Error::Unauthorized);
    }
    let ed = PKey::public_key_from_der(ed_spki).map_err(|_| Error::Unauthorized)?;
    let pq = PKey::public_key_from_der(pq_spki).map_err(|_| Error::Unauthorized)?;
    if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) {
        return Err(Error::Unauthorized);
    }
    verify_root_signatures(root, KEY_BINDING_DOMAIN, raw, root_ed_sig, root_pq_sig)
        .map_err(|_| Error::Signature)?;
    Ok(VerifiedRevokerKeys {
        scope: *scope,
        binding,
        ed: ed_spki.to_vec(),
        pq: pq_spki.to_vec(),
        policy_window: (ps, pe),
    })
}

/// Exact canonical event and both independently verified signatures.
#[derive(Clone, Debug)]
pub struct VerifiedEvent {
    statement: Statement,
    raw: Vec<u8>,
    candidate: Candidate,
    verified_at: u64,
    replay_only: bool,
}
impl VerifiedEvent {
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn candidate(&self) -> Candidate {
        self.candidate
    }
    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }
    pub(crate) fn replay_only(&self) -> bool {
        self.replay_only
    }
}

/// Sign one formal event with the exact root-bound revoker key pair and verify
/// the resulting envelope before returning it. The caller must first durably
/// reserve the namespace sequence and exact TBS, and independently establish
/// current, non-revoked authority under the admission gate. This function does
/// not reserve a sequence, commit the event, fence, or publish it.
pub fn sign_current(
    statement: &Statement,
    keys: &VerifiedRevokerKeys,
    ed_der: &[u8],
    pq_der: &[u8],
    now: u64,
    current_generation: u64,
    current_epoch: u64,
) -> Result<VerifiedEvent, Error> {
    let ed = PKey::private_key_from_der(ed_der).map_err(|_| Error::Unauthorized)?;
    let pq = PKey::private_key_from_der(pq_der).map_err(|_| Error::Unauthorized)?;
    if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65)
        || ed.public_key_to_der().map_err(|_| Error::Backend)? != keys.ed
        || pq.public_key_to_der().map_err(|_| Error::Backend)? != keys.pq
    {
        return Err(Error::Unauthorized);
    }
    let tbs = statement.encode().map_err(|_| Error::Encoding)?;
    let input = wire::signature_input(&tbs).map_err(|_| Error::Encoding)?;
    let ed25519 = Signer::new_without_digest(&ed)
        .and_then(|mut s| s.sign_oneshot_to_vec(&input)).map_err(|_| Error::Backend)?;
    let mldsa65 = Signer::new_without_digest(&pq)
        .and_then(|mut s| s.sign_oneshot_to_vec(&input)).map_err(|_| Error::Backend)?;
    let raw = wire::Envelope { tbs, ed25519, mldsa65 }.encode().map_err(|_| Error::Encoding)?;
    verify_current(&raw, keys, now, current_generation, current_epoch)
}

/// Reverify an already locally committed envelope after restart, even when the
/// event window itself has expired. `committed_at` must be the exact trusted
/// receipt time in the durable commit, never a value supplied by the event.
/// This is not authorization to import a retired signer's historical event:
/// the caller must independently authenticate that this is an existing local
/// commit and that these keys remain current, and detect ledger rollback.
pub fn verify_committed(
    raw: &[u8],
    keys: &VerifiedRevokerKeys,
    now: u64,
    committed_at: u64,
    current_generation: u64,
    current_epoch: u64,
) -> Result<VerifiedEvent, Error> {
    if committed_at == 0
        || committed_at > now
        || now < keys.binding.not_before
        || now >= keys.binding.expires
        || now < keys.policy_window.0
        || now >= keys.policy_window.1
    {
        return Err(Error::Unauthorized);
    }
    let mut event = verify_current(raw, keys, committed_at, current_generation, current_epoch)?;
    event.replay_only = true;
    Ok(event)
}

/// Current authorization only. The caller MUST check current authenticated
/// generation, authorization epoch and non-revoked signer status against a
/// rollback-resistant source before *each* use; old event timestamps do not
/// establish historical existence. Do not treat this token alone as admission.
pub fn verify_current(
    raw: &[u8],
    keys: &VerifiedRevokerKeys,
    now: u64,
    current_generation: u64,
    current_epoch: u64,
) -> Result<VerifiedEvent, Error> {
    let envelope = wire::Envelope::decode(raw).map_err(|_| Error::Encoding)?;
    let s = Statement::decode(&envelope.tbs).map_err(|_| Error::Encoding)?;
    let Body::Event(body) = &s.body else {
        return Err(Error::Encoding);
    };
    let cap = match body.operation {
        Operation::RevokeAccess => RevokeCapabilities::REVOKE_ACCESS,
        Operation::RevokeIdentity => RevokeCapabilities::REVOKE_IDENTITY,
        Operation::RevokeSession => RevokeCapabilities::REVOKE_SESSION,
    };
    let b = &keys.binding;
    if s.net_id != keys.scope.net_id()
        || s.issuer_core != keys.scope.core_id()
        || s.issuer_key_id.as_slice() != b.key_id
        || s.issuer_generation != keys.scope.core_generation()
        || s.issuer_generation != current_generation
        || s.issuer_authorization_epoch != keys.scope.authorization_epoch()
        || s.issuer_authorization_epoch != current_epoch
        || !keys.scope.capabilities().contains(cap)
        || s.not_before < b.not_before
        || s.expires > b.expires
        || now < s.not_before
        || now >= s.expires
        || now < keys.policy_window.0
        || now >= keys.policy_window.1
    {
        return Err(Error::Unauthorized);
    }
    let msg = wire::signature_input(&envelope.tbs).map_err(|_| Error::Encoding)?;
    for (der, sig) in [(&keys.ed, &envelope.ed25519), (&keys.pq, &envelope.mldsa65)] {
        let key = PKey::public_key_from_der(der).map_err(|_| Error::Unauthorized)?;
        let mut verifier = Verifier::new_without_digest(&key).map_err(|_| Error::Backend)?;
        if !verifier
            .verify_oneshot(sig, &msg)
            .map_err(|_| Error::Backend)?
        {
            return Err(Error::Signature);
        }
    }
    let ns = NamespaceKey::new(
        NetworkId(s.net_id),
        IssuerCore(s.issuer_core),
        IssuerKeyId(b.key_id),
        s.issuer_generation,
        s.issuer_authorization_epoch,
    );
    let candidate = Candidate::new(
        ns,
        Seq::from_raw(s.seq).map_err(|_| Error::Encoding)?,
        EventDigest::from_bytes(sha256(&envelope.tbs)).map_err(|_| Error::Encoding)?,
    );
    Ok(VerifiedEvent {
        statement: s,
        raw: raw.to_vec(),
        candidate,
        verified_at: now,
        replay_only: false,
    })
}
