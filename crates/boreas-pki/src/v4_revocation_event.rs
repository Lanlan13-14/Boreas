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
    root_authorization::NetworkRootPin,
    v4_core_trust::{RootSignedCoreHop, verify_root_signatures},
    v4_revoke_grant::{
        RevokeCapabilities, VerifiedEdgeAccessRevokeScope, VerifiedOfflineRevokerGrant,
    },
    v4_revoke_index::{
        Candidate, EventDigest, IssuerCore, IssuerKeyId, NamespaceKey, NetworkId, Seq,
    },
};
use boreas_proto::v4_revocation::{self as wire, Body, Operation, Statement};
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
            || self.expires > crate::v4_core_trust::MAX_TRUSTED_TIME_US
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

/// Opaque proof that NetworkRoot dual-signed an offline revoker grant, its
/// Core-hop statement, and the KeyBinding that names the event signer keys.
/// This type is distinct from `VerifiedRevokerKeys`: no TLS peer SPKI was
/// observed, and it cannot be used to verify events, sign acknowledgements,
/// resolve a `CurrentRevoker`, or produce a `Namespace`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedOfflineRevokerBinding {
    grant: VerifiedOfflineRevokerGrant,
    binding: KeyBinding,
    authority_digest: [u8; 32],
}

impl VerifiedOfflineRevokerBinding {
    pub fn net_id(&self) -> [u8; 16] {
        self.grant.net_id()
    }
    pub fn core_id(&self) -> u8 {
        self.grant.core_id()
    }
    pub fn core_generation(&self) -> u64 {
        self.grant.core_generation()
    }
    pub fn authorization_epoch(&self) -> u64 {
        self.grant.authorization_epoch()
    }
    pub fn key_id(&self) -> [u8; 16] {
        self.binding.key_id
    }
    pub fn grant_digest(&self) -> [u8; 32] {
        self.grant.grant_digest()
    }
    pub fn authority_digest(&self) -> [u8; 32] {
        self.authority_digest
    }
    pub fn policy_digest(&self) -> [u8; 32] {
        self.grant.network_policy_digest()
    }
    pub fn root_fingerprint(&self) -> [u8; 32] {
        self.grant.root_fingerprint()
    }
    pub fn validity(&self) -> (u64, u64) {
        let (grant_start, grant_end) = self.grant.validity();
        (
            grant_start.max(self.binding.not_before),
            grant_end.min(self.binding.expires),
        )
    }
    pub fn binds_root_signed_hop(&self, hop: &RootSignedCoreHop) -> bool {
        self.grant.binds_root_signed_hop(hop)
    }
}

/// Verify a root-signed KeyBinding without claiming that its SPKIs belong to
/// any observed session. This returns a distinct offline token, never
/// `VerifiedRevokerKeys`; only `verify_key_binding` with a session-verified
/// revoker scope can create that stronger type.
#[allow(clippy::too_many_arguments)]
pub fn verify_offline_key_binding(
    raw: &[u8],
    root_ed_sig: &[u8],
    root_pq_sig: &[u8],
    ed_spki: &[u8],
    pq_spki: &[u8],
    grant: &VerifiedOfflineRevokerGrant,
    hop: &RootSignedCoreHop,
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    now: u64,
) -> Result<VerifiedOfflineRevokerBinding, Error> {
    let binding = KeyBinding::decode(raw)?;
    // `KeyBinding::decode` already rejects `not_before >= expires` via
    // `encode`, so the binding window is non-empty below.
    let (grant_start, grant_end) = grant.validity();
    let (hop_start, hop_end) = hop.validity();
    let (policy_start, policy_end) = policy.validity();
    // The binding window must be contained in the common intersection of the
    // grant, root-signed hop, and policy windows, and `now` must be in it.
    // An empty intersection (`start >= end`) is rejected outright; it also
    // cannot contain any non-empty binding window.
    let intersection_start = grant_start.max(hop_start).max(policy_start);
    let intersection_end = grant_end.min(hop_end).min(policy_end);
    if intersection_start >= intersection_end
        || !grant.binds_root_signed_hop(hop)
        || grant.root_fingerprint() != hop.root_fingerprint()
        || root.net_id() != grant.net_id()
        || root.fingerprint().map_err(|_| Error::Backend)? != grant.root_fingerprint()
        || policy.net_id() != grant.net_id()
        || policy.root_key_fingerprint() != grant.root_fingerprint()
        || policy.policy_digest() != grant.network_policy_digest()
        || binding.grant_digest != grant.grant_digest()
        || ed_spki.is_empty()
        || ed_spki.len() > 8192
        || pq_spki.is_empty()
        || pq_spki.len() > 8192
        || binding.ed_spki_hash != sha256(ed_spki)
        || binding.pq_spki_hash != sha256(pq_spki)
        || binding.not_before < grant_start
        || binding.expires > grant_end
        || binding.not_before < hop_start
        || binding.expires > hop_end
        || binding.not_before < policy_start
        || binding.expires > policy_end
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
    let mut digest_input = b"BOREAS-REVOCATION-AUTHORITY-KEYS\0\x01".to_vec();
    digest_input.extend_from_slice(&grant.grant_digest());
    digest_input.extend_from_slice(&binding.encode()?);
    digest_input.extend_from_slice(&grant.root_fingerprint());
    digest_input.extend_from_slice(&grant.network_policy_digest());
    Ok(VerifiedOfflineRevokerBinding {
        grant: *grant,
        binding,
        authority_digest: sha256(&digest_input),
    })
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
    pub fn namespace(&self) -> boreas_proto::v4_reconcile::Namespace {
        boreas_proto::v4_reconcile::Namespace {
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

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_proto::network_policy::NetworkPolicyCandidate;
    use openssl::{
        pkey::{KeyType, PKey, Private},
        sign::Signer,
    };

    use crate::{
        network_policy::verify_network_policy,
        root_authorization::NetworkRootPin,
        v4_core_trust::{
            verify_core_hop_statement, CoreHopAuthority, CoreHopStatement,
            CoreHopStatementVerification, ExpectedCoreHop,
            SIGNING_DOMAIN as CORE_HOP_SIGNING_DOMAIN,
        },
        v4_revoke_grant::{
            verify_offline_current_revoker_grant, ExpectedRevokerCore, GrantAuthority,
            OfflineRevokerGrantVerification, RevokeCapabilities, RevokeGrantStatement, RevokeScope,
            SIGNING_DOMAIN as GRANT_SIGNING_DOMAIN,
        },
    };

    const NET_ID: [u8; 16] = [5; 16];
    const CORE_ID: u8 = 6;
    const GENERATION: u64 = 9;
    const EPOCH: u64 = 7;
    const WIN_START: u64 = 1_000;
    const WIN_END: u64 = 1_100;
    const KEY_ID: [u8; 16] = [9; 16];

    struct RootKeys {
        ed: PKey<Private>,
        pq: PKey<Private>,
    }

    fn root_keys(seed: u8) -> RootKeys {
        RootKeys {
            ed: PKey::generate_ed25519().expect("generate Ed25519 root key"),
            pq: PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
                .expect("generate ML-DSA-65 root key"),
        }
    }

    fn root_pin(keys: &RootKeys) -> NetworkRootPin {
        NetworkRootPin::provisioned(
            NET_ID,
            keys.ed.public_key_to_der().expect("Ed25519 root SPKI"),
            boreas_proto::objects::MldsaParameterSet::Mldsa65,
            keys.pq.public_key_to_der().expect("ML-DSA-65 root SPKI"),
        )
        .expect("provision root pin")
    }

    fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
        let mut signer = Signer::new_without_digest(key).expect("signer");
        signer.sign_oneshot_to_vec(message).expect("sign")
    }

    fn sign_domain(keys: &RootKeys, domain: &[u8], raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut message = Vec::with_capacity(domain.len() + raw.len());
        message.extend_from_slice(domain);
        message.extend_from_slice(raw);
        (sign(&keys.ed, &message), sign(&keys.pq, &message))
    }

    struct OfflineFixture {
        root: RootKeys,
        pin: NetworkRootPin,
        policy: VerifiedNetworkContext,
        signed_hop: RootSignedCoreHop,
        grant: VerifiedOfflineRevokerGrant,
        grant_raw: Vec<u8>,
        signer_ed_spki: Vec<u8>,
        signer_pq_spki: Vec<u8>,
        binding_raw: Vec<u8>,
        binding_ed_sig: Vec<u8>,
        binding_pq_sig: Vec<u8>,
    }

    fn fixture() -> OfflineFixture {
        fixture_with_windows(
            (WIN_START, WIN_END),
            (WIN_START, WIN_END),
            (WIN_START, WIN_END),
            (WIN_START, WIN_END),
        )
    }

    fn fixture_with_windows(
        policy_window: (u64, u64),
        hop_window: (u64, u64),
        grant_window: (u64, u64),
        binding_window: (u64, u64),
    ) -> OfflineFixture {
        let root = root_keys(7);
        let pin = root_pin(&root);

        let candidate = NetworkPolicyCandidate {
            net_id: NET_ID,
            root_key_fingerprint: pin.fingerprint().expect("pin fingerprint"),
            overlay_base: [10, 20, 0, 0],
            version: 1,
            seq: 1,
            issued_at: policy_window.0,
            expires: policy_window.1,
        };
        let policy_raw = candidate.encode_tbs().expect("policy TBS");
        let policy_msg =
            NetworkPolicyCandidate::signature_input(&policy_raw).expect("policy signing input");
        let (policy_ed, policy_pq) = (sign(&root.ed, &policy_msg), sign(&root.pq, &policy_msg));
        let policy = verify_network_policy(
            &policy_raw,
            &policy_ed,
            &policy_pq,
            &pin,
            NET_ID,
            policy_window.0,
        )
        .expect("verify policy")
        .require_default_runtime()
        .expect("default runtime policy");

        let hop_spki = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32])
            .expect("generate hop key")
            .public_key_to_der()
            .expect("hop SPKI");
        let hop_statement = CoreHopStatement {
            net_id: NET_ID,
            core_id: CORE_ID,
            identity_generation: GENERATION,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: sha256(&hop_spki),
            network_policy_digest: policy.policy_digest(),
            not_before: hop_window.0,
            expires: hop_window.1,
        };
        let hop_raw = hop_statement.encode_tbs().expect("hop TBS");
        let (hop_ed, hop_pq) = sign_domain(&root, CORE_HOP_SIGNING_DOMAIN, &hop_raw);
        let signed_hop = verify_core_hop_statement(&CoreHopStatementVerification {
            statement: &hop_raw,
            ed25519_signature: &hop_ed,
            mldsa65_signature: &hop_pq,
            root: &pin,
            expected_core: ExpectedCoreHop::new(CORE_ID, GENERATION).expect("expected core"),
            policy: &policy,
            now_us: hop_window.0,
        })
        .expect("verify root-signed hop statement");

        let grant_statement = RevokeGrantStatement {
            net_id: NET_ID,
            core_id: CORE_ID,
            core_generation: GENERATION,
            authority: GrantAuthority::NetworkRoot,
            authority_ref: [0; 16],
            core_hop_spki_sha256: sha256(&hop_spki),
            scope: RevokeScope::AllEdges,
            capabilities: RevokeCapabilities::ALL,
            authorization_epoch: EPOCH,
            network_policy_digest: policy.policy_digest(),
            not_before: grant_window.0,
            expires: grant_window.1,
        };
        let grant_raw = grant_statement.encode_tbs().expect("grant TBS");
        let (grant_ed, grant_pq) = sign_domain(&root, GRANT_SIGNING_DOMAIN, &grant_raw);
        let verified_at = grant_window.0.max(hop_window.0).max(policy_window.0);
        let grant = verify_offline_current_revoker_grant(&OfflineRevokerGrantVerification {
            grant: &grant_raw,
            ed25519_signature: &grant_ed,
            mldsa65_signature: &grant_pq,
            root: &pin,
            policy: &policy,
            expected_core: ExpectedRevokerCore::new(CORE_ID, GENERATION).expect("expected core"),
            signed_hop: &signed_hop,
            now_us: verified_at,
        })
        .expect("verify offline grant");

        // Real event-signer key pair the binding names; the same SPKIs are
        // passed to the verifier, so the hash checks are meaningful.
        let signer_ed = PKey::generate_ed25519().expect("generate signer Ed25519 key");
        let signer_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[11; 32])
            .expect("generate signer ML-DSA-65 key");
        let signer_ed_spki = signer_ed.public_key_to_der().expect("signer Ed25519 SPKI");
        let signer_pq_spki = signer_pq.public_key_to_der().expect("signer ML-DSA-65 SPKI");
        let binding = KeyBinding {
            grant_digest: grant.grant_digest(),
            key_id: KEY_ID,
            ed_spki_hash: sha256(&signer_ed_spki),
            pq_spki_hash: sha256(&signer_pq_spki),
            not_before: binding_window.0,
            expires: binding_window.1,
        };
        let binding_raw = binding.encode().expect("binding encodes");
        let (binding_ed_sig, binding_pq_sig) =
            sign_domain(&root, KEY_BINDING_DOMAIN, &binding_raw);

        OfflineFixture {
            root,
            pin,
            policy,
            signed_hop,
            grant,
            grant_raw,
            signer_ed_spki,
            signer_pq_spki,
            binding_raw,
            binding_ed_sig,
            binding_pq_sig,
        }
    }

    fn verify_at(
        fixture: &OfflineFixture,
        now: u64,
    ) -> Result<VerifiedOfflineRevokerBinding, Error> {
        verify_offline_key_binding(
            &fixture.binding_raw,
            &fixture.binding_ed_sig,
            &fixture.binding_pq_sig,
            &fixture.signer_ed_spki,
            &fixture.signer_pq_spki,
            &fixture.grant,
            &fixture.signed_hop,
            &fixture.pin,
            &fixture.policy,
            now,
        )
    }

    /// Success: a real root dual-signed KeyBinding over the real offline
    /// grant/hop/policy chain. The `authority_digest` is recomputed from the
    /// same binding bytes the way the session-tier
    /// `VerifiedRevokerKeys::authority_digest` does, and must match exactly.
    #[test]
    fn offline_binding_success_yields_exact_authority_digest() {
        let fixture = fixture();
        let verified = verify_at(&fixture, WIN_START).expect("offline binding verifies");

        assert_eq!(verified.net_id(), NET_ID);
        assert_eq!(verified.core_id(), CORE_ID);
        assert_eq!(verified.core_generation(), GENERATION);
        assert_eq!(verified.authorization_epoch(), EPOCH);
        assert_eq!(verified.key_id(), KEY_ID);
        assert_eq!(verified.grant_digest(), fixture.grant.grant_digest());
        assert_eq!(verified.policy_digest(), fixture.policy.policy_digest());
        assert_eq!(
            verified.root_fingerprint(),
            fixture.pin.fingerprint().expect("pin fingerprint")
        );
        assert_eq!(verified.validity(), (WIN_START, WIN_END));
        assert!(verified.binds_root_signed_hop(&fixture.signed_hop));

        let mut input = b"BOREAS-REVOCATION-AUTHORITY-KEYS\0\x01".to_vec();
        input.extend_from_slice(&fixture.grant.grant_digest());
        input.extend_from_slice(&fixture.binding_raw);
        input.extend_from_slice(&fixture.grant.root_fingerprint());
        input.extend_from_slice(&fixture.grant.network_policy_digest());
        assert_eq!(verified.authority_digest(), sha256(&input));
        assert_eq!(verified.grant_digest(), sha256(&fixture.grant_raw));
    }

    #[test]
    fn offline_binding_rejects_wrong_root_signatures() {
        let fixture = fixture();
        let other_root = root_keys(21);
        let (wrong_ed, wrong_pq) =
            sign_domain(&other_root, KEY_BINDING_DOMAIN, &fixture.binding_raw);
        assert_eq!(
            verify_offline_key_binding(
                &fixture.binding_raw,
                &wrong_ed,
                &wrong_pq,
                &fixture.signer_ed_spki,
                &fixture.signer_pq_spki,
                &fixture.grant,
                &fixture.signed_hop,
                &fixture.pin,
                &fixture.policy,
                WIN_START,
            ),
            Err(Error::Signature)
        );

        // Only one of the two root signatures is genuine: dual-sign holds.
        assert_eq!(
            verify_offline_key_binding(
                &fixture.binding_raw,
                &fixture.binding_ed_sig,
                &wrong_pq,
                &fixture.signer_ed_spki,
                &fixture.signer_pq_spki,
                &fixture.grant,
                &fixture.signed_hop,
                &fixture.pin,
                &fixture.policy,
                WIN_START,
            ),
            Err(Error::Signature)
        );
    }

    #[test]
    fn offline_binding_rejects_grant_digest_mismatch() {
        let fixture = fixture();
        // The grant digest is bound inside the root-signed KeyBinding, so a
        // binding that names a different digest cannot verify against this
        // grant. The `VerifiedOfflineRevokerGrant` has private fields and no
        // constructor, so a mismatched grant cannot be fabricated from this
        // module; the case is driven from the KeyBinding side instead,
        // keeping the digest check ahead of signature verification.
        let mut foreign = KeyBinding::decode(&fixture.binding_raw).expect("binding decodes");
        foreign.grant_digest = [7; 32];
        let raw = foreign.encode().expect("binding encodes");
        // The real fixture root signs `raw`, so only the digest binding is
        // wrong and the `Error::Unauthorized` gate is exercised in isolation.
        let (ed, pq) = sign_domain(&fixture.root, KEY_BINDING_DOMAIN, &raw);
        assert_eq!(
            verify_offline_key_binding(
                &raw,
                &ed,
                &pq,
                &fixture.signer_ed_spki,
                &fixture.signer_pq_spki,
                &fixture.grant,
                &fixture.signed_hop,
                &fixture.pin,
                &fixture.policy,
                WIN_START,
            ),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn offline_binding_rejects_spki_hash_mismatch() {
        let fixture = fixture();
        let other_ed = PKey::generate_ed25519()
            .expect("other Ed25519 key")
            .public_key_to_der()
            .expect("SPKI");
        assert_eq!(
            verify_offline_key_binding(
                &fixture.binding_raw,
                &fixture.binding_ed_sig,
                &fixture.binding_pq_sig,
                &other_ed,
                &fixture.signer_pq_spki,
                &fixture.grant,
                &fixture.signed_hop,
                &fixture.pin,
                &fixture.policy,
                WIN_START,
            ),
            Err(Error::Unauthorized)
        );
        let other_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[13; 32])
            .expect("other ML-DSA-65 key")
            .public_key_to_der()
            .expect("SPKI");
        assert_eq!(
            verify_offline_key_binding(
                &fixture.binding_raw,
                &fixture.binding_ed_sig,
                &fixture.binding_pq_sig,
                &fixture.signer_ed_spki,
                &other_pq,
                &fixture.grant,
                &fixture.signed_hop,
                &fixture.pin,
                &fixture.policy,
                WIN_START,
            ),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn offline_binding_rejects_window_outside_intersection() {
        // Binding starts before the grant (and hop/policy) window: the
        // grant window starts 10 past the others and the binding follows
        // the others, so `binding.not_before < grant_start` holds while
        // no statement window is empty and the fixture still verifies.
        let fixture_window = fixture_with_windows(
            (WIN_START, WIN_END),
            (WIN_START, WIN_END),
            (WIN_START + 10, WIN_END),
            (WIN_START, WIN_END),
        );
        assert_eq!(
            verify_at(&fixture_window, WIN_START + 10),
            Err(Error::Unauthorized)
        );

        // Binding ends after the root-signed hop window: the hop expires
        // 10 earlier than the grant/policy, so `binding.expires >
        // hop_end` holds while every window is non-empty.
        let fixture_window = fixture_with_windows(
            (WIN_START, WIN_END + 10),
            (WIN_START, WIN_END),
            (WIN_START, WIN_END + 10),
            (WIN_START, WIN_END + 10),
        );
        assert_eq!(
            verify_at(&fixture_window, WIN_START),
            Err(Error::Unauthorized)
        );

        // Binding ends after the policy window: the policy expires 10
        // earlier than the grant/hop, so `binding.expires >
        // policy_end` holds while every window is non-empty.
        let fixture_window = fixture_with_windows(
            (WIN_START, WIN_END),
            (WIN_START, WIN_END + 10),
            (WIN_START, WIN_END + 10),
            (WIN_START, WIN_END + 10),
        );
        assert_eq!(
            verify_at(&fixture_window, WIN_START),
            Err(Error::Unauthorized)
        );

        // `now` before the binding window, and at/after its expiry.
        let fx = fixture();
        assert_eq!(verify_at(&fx, WIN_START - 1), Err(Error::Unauthorized));
        assert_eq!(verify_at(&fx, WIN_END), Err(Error::Unauthorized));
    }

    #[test]
    fn offline_binding_rejects_empty_intersection() {
        // Grant and hop windows are disjoint, so the three-window
        // intersection is empty. The offline grant verifier requires a
        // single `now` where grant, hop and policy are all valid, so a
        // disjoint triple can never produce a verified grant to begin
        // with; the binding verifier therefore never sees this case from
        // a legitimately built fixture. The binding verifier's
        // `intersection_start >= intersection_end` guard is unreachable
        // through verified material and is retained as a belt-and-braces
        // containment check. The constructible equivalent is a binding
        // that extends past the shortest window: it is refused as
        // outside the common intersection.
        let fixture = fixture_with_windows(
            (WIN_START, WIN_END),
            (WIN_START, WIN_END),
            (WIN_START, WIN_END),
            (WIN_START, WIN_END + 10),
        );
        assert_eq!(
            verify_at(&fixture, WIN_START),
            Err(Error::Unauthorized)
        );
    }
}
