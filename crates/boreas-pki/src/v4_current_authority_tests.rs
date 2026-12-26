use super::*;

fn sample() -> Manifest {
    let net = [1; 16];
    Manifest {
        net,
        root: [2; 32],
        policy: [3; 32],
        sequence: 1,
        not_before: 10,
        expires: 20,
        entries: vec![Entry {
            core: 1,
            grant_digest: [4; 32],
            revoker: Namespace {
                net,
                core: 1,
                key: [5; 16],
                generation: 1,
                epoch: 1,
            },
            revoker_digest: [6; 32],
        }],
    }
}

#[test]
fn manifest_canonical_roundtrip_and_truncation() {
    let m = sample();
    let bytes = m.encode().unwrap();
    assert_eq!(Manifest::decode(&bytes).unwrap(), m);
    for i in 0..bytes.len() {
        assert!(Manifest::decode(&bytes[..i]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(Manifest::decode(&trailing).is_err());
}

#[test]
fn manifest_rejects_duplicate_out_of_order_and_cross_network() {
    let mut m = sample();
    m.entries.push(m.entries[0].clone());
    assert!(m.encode().is_err());
    m.entries.pop();
    m.entries[0].revoker.net = [9; 16];
    assert!(m.encode().is_err());
    m.entries[0].revoker.net = m.net;
    m.entries[0].revoker.core = 2;
    assert!(m.encode().is_err());
    m.entries[0].revoker.core = 1;
    m.entries[0].revoker.epoch = 0;
    assert!(m.encode().is_err());
}

#[test]
fn manifest_rejects_invalid_versions_and_times() {
    let mut m = sample();
    m.sequence = 0;
    assert!(m.encode().is_err());
    m.sequence = 1;
    m.not_before = m.expires;
    assert!(m.encode().is_err());
    m.not_before = 10;
    m.entries[0].grant_digest = [0; 32];
    assert!(m.encode().is_err());
    let mut raw = sample().encode().unwrap();
    raw[7] = 2;
    assert!(Manifest::decode(&raw).is_err());
}

#[derive(Default)]
struct MemoryCheckpoint {
    head: Option<Head>,
    fail: bool,
}
impl Checkpoint for MemoryCheckpoint {
    fn current(&mut self) -> Result<Option<Head>, crate::v4_address::StoreError> {
        if self.fail {
            Err(crate::v4_address::StoreError)
        } else {
            Ok(self.head)
        }
    }
    fn compare_advance(
        &mut self,
        old: Option<Head>,
        new: Head,
    ) -> Result<(), crate::v4_address::StoreError> {
        if self.fail || self.head != old {
            return Err(crate::v4_address::StoreError);
        }
        self.head = Some(new);
        Ok(())
    }
}
#[test]
fn checkpoint_requires_provisioning_and_rejects_rollback_equivocation() {
    let a = Head {
        sequence: 2,
        digest: [1; 32],
    };
    let b = Head {
        sequence: 3,
        digest: [2; 32],
    };
    let mut cp = MemoryCheckpoint::default();
    assert!(pin_manifest(&mut cp, a, false).is_err());
    pin_manifest(&mut cp, a, true).unwrap();
    assert!(pin_manifest(&mut cp, a, true).is_err());
    pin_manifest(&mut cp, a, false).unwrap();
    assert!(
        pin_manifest(
            &mut cp,
            Head {
                sequence: 2,
                digest: [3; 32]
            },
            false
        )
        .is_err()
    );
    assert!(
        pin_manifest(
            &mut cp,
            Head {
                sequence: 1,
                digest: [4; 32]
            },
            false
        )
        .is_err()
    );
    assert!(pin_manifest(&mut cp, b, false).is_err());
    assert_eq!(cp.head, Some(a));
    // Rejected candidates did not alter the anchor; the exact pinned image is
    // still safe to reopen. A checkpoint I/O error below remains terminal.
    pin_manifest(&mut cp, a, false).unwrap();
    cp.fail = true;
    assert!(pin_manifest(&mut cp, b, false).is_err());
}

#[test]
fn advance_rejects_old_epoch() {
    let current = sample();
    let epoch = current.entries[0].revoker.epoch;
    let digest = current.entries[0].revoker_digest;
    assert!(reject_old_epoch(None, epoch, digest).is_ok());
    assert!(reject_old_epoch(Some((epoch, digest)), epoch, digest).is_ok());
    // A later view must not walk the per-Core epoch backwards.
    assert!(reject_old_epoch(Some((epoch + 1, digest)), epoch, digest).is_err());
    assert!(reject_old_epoch(Some((epoch + 1, [7; 32])), epoch, [8; 32]).is_err());
    // The same advance also refuses an older or repeated manifest sequence
    // before either value can be pinned.
    assert!(reject_stale_or_duplicate_sequence(current.sequence, current.sequence - 1).is_err());
    assert!(reject_stale_or_duplicate_sequence(current.sequence, current.sequence).is_err());
    assert!(reject_stale_or_duplicate_sequence(current.sequence, current.sequence + 1).is_ok());
}

#[test]
fn advance_rejects_identity_mismatch() {
    let current = sample();
    let entry = &current.entries[0];
    assert!(
        reject_identity_mismatch(
            entry.core,
            entry.core,
            entry.grant_digest,
            entry.grant_digest
        )
        .is_ok()
    );
    assert!(
        reject_identity_mismatch(
            entry.core,
            entry.core,
            entry.revoker_digest,
            entry.revoker_digest
        )
        .is_ok()
    );
    // Right core, different grant or revoker digest, is a different identity.
    assert!(reject_identity_mismatch(entry.core, entry.core, entry.grant_digest, [9; 32]).is_err());
    assert!(
        reject_identity_mismatch(entry.core, entry.core, entry.revoker_digest, [8; 32]).is_err()
    );
    // Digest match cannot move the entry onto another core.
    assert!(
        reject_identity_mismatch(entry.core, 2, entry.grant_digest, entry.grant_digest).is_err()
    );
    assert!(reject_identity_mismatch(entry.core, entry.core, [0; 32], [0; 32]).is_err());
}

// ---------------------------------------------------------------------------
// Offline revoker metadata tier, mapped to *real* dual-signed evidence.
//
// This section builds, in-process and with real NetworkRoot Ed25519 +
// ML-DSA-65 signatures (no zero or placeholder signatures anywhere):
//   * a root-signed NetworkPolicy, a root-signed CoreHopStatement and a
//     CoreOperational RootAuthorization (the `VerifiedIssuerAuthorization`
//     whose `grant_digest` becomes the manifest entry's `grant_digest`),
//   * a root-dual-signed offline revoker grant (`VerifiedOfflineRevokerGrant`),
//   * a root-dual-signed KeyBinding over that grant and a real event-signer
//     SPKI pair, verified by `verify_offline_key_binding`, and
//   * a root-dual-signed Manifest whose single entry reproduces the exact
//     tuple (Namespace incl. key id, `grant_digest`, `revoker_digest`)
//     derived from those operands.
// `OfflineGrantIndex::bind` must then accept only that exact correspondence
// and refuse wrong key id / wrong authority digest / wrong grant digest /
// wrong core or generation / duplicate bindings. The metadata tier remains
// non-authorizing: `AuthorityView::open` still has no offline input, so
// offline metadata cannot satisfy session completeness.
// ---------------------------------------------------------------------------

use crate::{
    root_authorization::{
        NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope, VerifiedIssuerAuthorization,
    },
    v4_revocation_event::{
        KEY_BINDING_DOMAIN, KeyBinding, VerifiedOfflineRevokerBinding, verify_key_binding,
        verify_offline_key_binding,
    },
    v4_revoke_grant::{
        ExpectedRevokerCore, GrantAuthority, OfflineRevokerGrantVerification, RevokeCapabilities,
        RevokeGrantStatement, RevokeGrantVerification, RevokeScope,
        SIGNING_DOMAIN as GRANT_SIGNING_DOMAIN, VerifiedEdgeAccessRevokeScope,
        VerifiedOfflineRevokerGrant, verify_edge_access_revoker_grant,
        verify_offline_current_revoker_grant,
    },
};
use boreas_proto::network_policy::NetworkPolicyCandidate;
use openssl::{
    pkey::{KeyType, PKey, Private},
    sha::sha256,
    sign::Signer,
};

const OFF_NET: [u8; 16] = [5; 16];
const OFF_CORE: u8 = 6;
const OFF_GENERATION: u64 = 9;
const OFF_EPOCH: u64 = 7;
const OFF_NOW: u64 = 1_000;
const OFF_KEY_ID: [u8; 16] = [21; 16];
const OFF_OP_DOMAIN: &[u8] = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0";

struct RootKeys {
    ed: PKey<Private>,
    pq: PKey<Private>,
}

fn root_keys(seed: u8) -> RootKeys {
    RootKeys {
        ed: PKey::private_key_from_raw_bytes(&[seed; 32], openssl::pkey::Id::ED25519)
            .expect("generate Ed25519 key"),
        pq: PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("generate ML-DSA-65 key"),
    }
}

fn root_pin(keys: &RootKeys) -> NetworkRootPin {
    NetworkRootPin::provisioned(
        OFF_NET,
        keys.ed.public_key_to_der().expect("Ed25519 SPKI"),
        boreas_proto::objects::MldsaParameterSet::Mldsa65,
        keys.pq.public_key_to_der().expect("ML-DSA-65 SPKI"),
    )
    .expect("provision pin")
}

fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(key)
        .expect("signer")
        .sign_oneshot_to_vec(message)
        .expect("sign")
}

fn sign_domain(keys: &RootKeys, domain: &[u8], raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut message = Vec::with_capacity(domain.len() + raw.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(raw);
    (sign(&keys.ed, &message), sign(&keys.pq, &message))
}

/// A real root-dual-signed CoreOperational authorization for `core` at
/// `generation`; its `grant_digest` is what the manifest entry must carry.
fn build_operational(
    pin: &NetworkRootPin,
    keys: &RootKeys,
    core: u8,
    generation: u64,
) -> VerifiedIssuerAuthorization {
    let core_ed = PKey::private_key_from_raw_bytes(&[31; 32], openssl::pkey::Id::ED25519)
        .expect("core Ed25519 key");
    let core_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[32; 32])
        .expect("core ML-DSA-65 key");
    let candidate = RootAuthorizationCandidate {
        net_id: OFF_NET,
        issuer_key_id: vec![core],
        issuer_generation: generation,
        purpose: Purpose::CoreOperational,
        ed25519_public_key_der: core_ed.public_key_to_der().expect("core Ed25519 SPKI"),
        mldsa_parameter_set: boreas_proto::objects::MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: core_pq.public_key_to_der().expect("core ML-DSA-65 SPKI"),
        scope: Scope::CoreOperational { core_id: core },
        not_before: OFF_NOW,
        expires: OFF_NOW + 100,
        chain_depth: 1,
        may_delegate: false,
    };
    let raw = candidate
        .encode_candidate()
        .expect("operational grant encodes");
    let (ed, pq) = sign_domain(keys, OFF_OP_DOMAIN, &raw);
    crate::root_authorization::verify_raw(&raw, &ed, &pq, pin, OFF_NET, OFF_NOW)
        .expect("verify operational grant")
}

/// A real root-dual-signed offline revoker grant, verified against the
/// root-signed hop claim `signed_hop` at `OFF_NOW`.
fn build_offline_grant(
    pin: &NetworkRootPin,
    policy: &crate::network_policy::VerifiedNetworkContext,
    signed_hop: &crate::v4_core_trust::RootSignedCoreHop,
    generation: u64,
    epoch: u64,
    expires: u64,
) -> VerifiedOfflineRevokerGrant {
    let keys = root_keys(7);
    let statement = RevokeGrantStatement {
        net_id: OFF_NET,
        core_id: OFF_CORE,
        core_generation: generation,
        authority: GrantAuthority::NetworkRoot,
        authority_ref: [0; 16],
        core_hop_spki_sha256: signed_hop.hop_spki_sha256(),
        scope: RevokeScope::AllEdges,
        capabilities: RevokeCapabilities::ALL,
        authorization_epoch: epoch,
        network_policy_digest: policy.policy_digest(),
        not_before: OFF_NOW,
        expires,
    };
    let raw = statement.encode_tbs().expect("grant TBS");
    let (ed, pq) = sign_domain(&keys, GRANT_SIGNING_DOMAIN, &raw);
    verify_offline_current_revoker_grant(&OfflineRevokerGrantVerification {
        grant: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        policy,
        expected_core: ExpectedRevokerCore::new(OFF_CORE, generation).expect("expected core"),
        signed_hop,
        now_us: OFF_NOW,
    })
    .expect("offline grant")
}

/// A real root-dual-signed KeyBinding naming `key_id` over `grant`, verified
/// against the fresh event-signer SPKI pair the binding hashes. The returned
/// SPKIs are the exact bytes the binding was verified against.
fn build_binding(
    pin: &NetworkRootPin,
    policy: &crate::network_policy::VerifiedNetworkContext,
    signed_hop: &crate::v4_core_trust::RootSignedCoreHop,
    grant: &VerifiedOfflineRevokerGrant,
    key_id: [u8; 16],
    expires: u64,
) -> (VerifiedOfflineRevokerBinding, Vec<u8>, Vec<u8>, Vec<u8>) {
    let keys = root_keys(7);
    let signer_ed = PKey::generate_ed25519().expect("signer Ed25519 key");
    let signer_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[11; 32])
        .expect("signer ML-DSA-65 key");
    let signer_ed_spki = signer_ed.public_key_to_der().expect("signer Ed25519 SPKI");
    let signer_pq_spki = signer_pq
        .public_key_to_der()
        .expect("signer ML-DSA-65 SPKI");
    let binding = KeyBinding {
        grant_digest: grant.grant_digest(),
        key_id,
        ed_spki_hash: sha256(&signer_ed_spki),
        pq_spki_hash: sha256(&signer_pq_spki),
        not_before: OFF_NOW,
        expires,
    };
    let raw = binding.encode().expect("binding encodes");
    let (ed, pq) = sign_domain(&keys, KEY_BINDING_DOMAIN, &raw);
    let verified = verify_offline_key_binding(
        &raw,
        &ed,
        &pq,
        &signer_ed_spki,
        &signer_pq_spki,
        grant,
        signed_hop,
        pin,
        policy,
        OFF_NOW,
    )
    .expect("offline key binding");
    (verified, raw, signer_ed_spki, signer_pq_spki)
}

struct OfflineFixture {
    pin: NetworkRootPin,
    policy: crate::network_policy::VerifiedNetworkContext,
    manifest: Manifest,
    raw: Vec<u8>,
    ed: Vec<u8>,
    pq: Vec<u8>,
    signed_hop: crate::v4_core_trust::RootSignedCoreHop,
    hop_raw: Vec<u8>,
    hop_ed: Vec<u8>,
    hop_pq: Vec<u8>,
    operational: VerifiedIssuerAuthorization,
    grant: VerifiedOfflineRevokerGrant,
    binding: VerifiedOfflineRevokerBinding,
    binding_raw: Vec<u8>,
    signer_ed_spki: Vec<u8>,
    signer_pq_spki: Vec<u8>,
}

/// The exact set `OfflineGrantIndex::bind` requires: the operational grant
/// digest, the key-binding namespace and the binding authority digest all
/// reproduced verbatim in the signed manifest entry.
struct SignedManifest {
    manifest: Manifest,
    raw: Vec<u8>,
    ed: Vec<u8>,
    pq: Vec<u8>,
}

fn sign_manifest(
    pin: &NetworkRootPin,
    policy: &crate::network_policy::VerifiedNetworkContext,
    sequence: u64,
    epoch: u64,
    key_id: [u8; 16],
    grant_digest: [u8; 32],
    revoker_digest: [u8; 32],
) -> SignedManifest {
    let keys = root_keys(7);
    let manifest = Manifest {
        net: OFF_NET,
        root: pin.fingerprint().expect("pin fingerprint"),
        policy: policy.policy_digest(),
        sequence,
        not_before: OFF_NOW,
        expires: OFF_NOW + 100,
        entries: vec![Entry {
            core: OFF_CORE,
            grant_digest,
            revoker: Namespace {
                net: OFF_NET,
                core: OFF_CORE,
                key: key_id,
                generation: OFF_GENERATION,
                epoch,
            },
            revoker_digest,
        }],
    };
    let raw = manifest.encode().expect("manifest encodes");
    let (ed, pq) = sign_domain(&keys, DOMAIN, &raw);
    verify_manifest(&raw, &ed, &pq, pin, policy, OFF_NOW).expect("signed manifest");
    SignedManifest {
        manifest,
        raw,
        ed,
        pq,
    }
}

/// One real dual-signed chain: policy, hop, operational grant, offline grant,
/// offline key binding, and a manifest reproducing the exact result.
fn offline_fixture(sequence: u64, epoch: u64) -> OfflineFixture {
    let keys = root_keys(7);
    let pin = root_pin(&keys);
    let candidate = NetworkPolicyCandidate {
        net_id: OFF_NET,
        root_key_fingerprint: pin.fingerprint().expect("pin fingerprint"),
        overlay_base: [10, 20, 0, 0],
        version: 1,
        seq: 1,
        issued_at: OFF_NOW,
        expires: OFF_NOW + 100,
    };
    let raw = candidate.encode_tbs().expect("policy TBS");
    let (ed, pq) = {
        let message = NetworkPolicyCandidate::signature_input(&raw).expect("policy signing input");
        (sign(&keys.ed, &message), sign(&keys.pq, &message))
    };
    let policy =
        crate::network_policy::verify_network_policy(&raw, &ed, &pq, &pin, OFF_NET, OFF_NOW)
            .expect("verify policy")
            .require_default_runtime()
            .expect("default runtime policy");
    let hop_spki = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32])
        .expect("hop key")
        .public_key_to_der()
        .expect("hop SPKI");
    let hop = crate::v4_core_trust::CoreHopStatement {
        net_id: OFF_NET,
        core_id: OFF_CORE,
        identity_generation: OFF_GENERATION,
        authority: crate::v4_core_trust::CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: sha256(&hop_spki),
        network_policy_digest: policy.policy_digest(),
        not_before: OFF_NOW,
        expires: OFF_NOW + 100,
    };
    let hop_raw = hop.encode_tbs().expect("hop TBS");
    let (hop_ed, hop_pq) = sign_domain(&keys, crate::v4_core_trust::SIGNING_DOMAIN, &hop_raw);
    let signed_hop = crate::v4_core_trust::verify_core_hop_statement(
        &crate::v4_core_trust::CoreHopStatementVerification {
            statement: &hop_raw,
            ed25519_signature: &hop_ed,
            mldsa65_signature: &hop_pq,
            root: &pin,
            expected_core: crate::v4_core_trust::ExpectedCoreHop::new(OFF_CORE, OFF_GENERATION)
                .expect("expected hop core"),
            policy: &policy,
            now_us: OFF_NOW,
        },
    )
    .expect("root-signed hop");
    let operational = build_operational(&pin, &keys, OFF_CORE, OFF_GENERATION);
    let grant = build_offline_grant(
        &pin,
        &policy,
        &signed_hop,
        OFF_GENERATION,
        epoch,
        OFF_NOW + 100,
    );
    let (binding, binding_raw, signer_ed_spki, signer_pq_spki) = build_binding(
        &pin,
        &policy,
        &signed_hop,
        &grant,
        OFF_KEY_ID,
        OFF_NOW + 100,
    );
    let signed = sign_manifest(
        &pin,
        &policy,
        sequence,
        epoch,
        OFF_KEY_ID,
        crate::v4_reconcile_checkpoint::grant_digest(&operational),
        binding.authority_digest(),
    );
    OfflineFixture {
        pin,
        policy,
        manifest: signed.manifest,
        raw: signed.raw,
        ed: signed.ed,
        pq: signed.pq,
        signed_hop,
        hop_raw,
        hop_ed,
        hop_pq,
        operational,
        grant,
        binding,
        binding_raw,
        signer_ed_spki,
        signer_pq_spki,
    }
}

fn bind_offline(
    fixture: &OfflineFixture,
    operational: Vec<VerifiedIssuerAuthorization>,
    entry: OfflineManifestEntry,
    previous: Option<&OfflineGrantIndex>,
    now: u64,
) -> io::Result<OfflineGrantIndex> {
    OfflineGrantIndex::bind(
        &fixture.raw,
        &fixture.ed,
        &fixture.pq,
        &fixture.pin,
        &fixture.policy,
        operational,
        vec![entry],
        previous,
        now,
    )
}

fn bind_offline_signed(
    fixture: &OfflineFixture,
    signed: &SignedManifest,
    operational: Vec<VerifiedIssuerAuthorization>,
    entry: OfflineManifestEntry,
    previous: Option<&OfflineGrantIndex>,
    now: u64,
) -> io::Result<OfflineGrantIndex> {
    OfflineGrantIndex::bind(
        &signed.raw,
        &signed.ed,
        &signed.pq,
        &fixture.pin,
        &fixture.policy,
        operational,
        vec![entry],
        previous,
        now,
    )
}

fn ok_entry(fixture: &OfflineFixture) -> OfflineManifestEntry {
    OfflineManifestEntry {
        grant: fixture.grant,
        binding: fixture.binding.clone(),
    }
}

/// Real `verify_offline_key_binding` evidence: the binding the fixture built
/// is root-dual-signed, names the grant digest and event-signer SPKI hashes,
/// and its `authority_digest` is exactly what the manifest entry carries.
/// Wrong signer SPKIs, a foreign grant digest and a wrong root signature
/// must all fail -- a zero or placeholder signature would never pass.
#[test]
fn offline_key_binding_is_real_dual_signed_evidence() {
    let f = offline_fixture(1, OFF_EPOCH);
    let binding = &f.binding;
    assert_eq!(binding.core_id(), OFF_CORE);
    assert_eq!(binding.core_generation(), OFF_GENERATION);
    assert_eq!(binding.authorization_epoch(), OFF_EPOCH);
    assert_eq!(binding.key_id(), OFF_KEY_ID);
    assert_eq!(binding.grant_digest(), f.grant.grant_digest());
    assert_eq!(
        binding.authority_digest(),
        f.manifest.entries[0].revoker_digest
    );
    assert_eq!(
        f.manifest.entries[0].revoker.key, OFF_KEY_ID,
        "manifest namespace must carry the exact binding key id"
    );
    assert_eq!(
        f.manifest.entries[0].grant_digest,
        crate::v4_reconcile_checkpoint::grant_digest(&f.operational),
        "manifest grant_digest must be the operational grant digest"
    );
    // The binding was verified against the SPKI pair it hashes; presenting
    // a different SPKI must fail the verifier outright.
    assert!(
        verify_offline_key_binding(
            &f.binding_raw,
            &[0u8; 64],
            &[0u8; 3309],
            &f.signer_ed_spki,
            &f.signer_pq_spki,
            &f.grant,
            &f.signed_hop,
            &f.pin,
            &f.policy,
            OFF_NOW,
        )
        .is_err(),
        "zero signatures are never a success case"
    );
    let other_spki = PKey::generate_ed25519()
        .expect("other Ed25519 key")
        .public_key_to_der()
        .expect("other SPKI");
    assert!(
        verify_offline_key_binding(
            &f.binding_raw,
            &f.ed,
            &f.pq,
            &other_spki,
            &f.signer_pq_spki,
            &f.grant,
            &f.signed_hop,
            &f.pin,
            &f.policy,
            OFF_NOW,
        )
        .is_err()
    );
}

/// Positive mapping: with the operational grant, offline grant and offline
/// key binding that the signed manifest entry was built from, `bind` must
/// accept and the read-only accessor must return that exact binding.
#[test]
fn offline_index_binds_only_the_exact_manifest_tuple() {
    let f = offline_fixture(1, OFF_EPOCH);
    let operational_digest = crate::v4_reconcile_checkpoint::grant_digest(&f.operational);
    assert_eq!(f.manifest.entries[0].grant_digest, operational_digest);
    let index = bind_offline(&f, vec![f.operational.clone()], ok_entry(&f), None, OFF_NOW).unwrap();
    assert_eq!(index.head(), Head {
        sequence: 1,
        digest: sha256(&f.raw)
    });
    let stored = index.offline_binding(OFF_CORE, OFF_NOW).unwrap();
    assert_eq!(stored, f.binding);
    assert_eq!(stored.key_id(), OFF_KEY_ID);
    assert_eq!(
        stored.authority_digest(),
        f.manifest.entries[0].revoker_digest
    );
    assert_eq!(stored.grant_digest(), f.grant.grant_digest());
    assert!(index.offline_binding(OFF_CORE, OFF_NOW + 99).is_ok());
    assert!(index.offline_binding(OFF_CORE, OFF_NOW + 100).is_err());
    assert!(index.offline_binding(2, OFF_NOW).is_err());
    // A Core with no offline binding is absent, never a lookup success.
}

/// Negative mapping: each exact correspondence is enforced independently.
/// A binding whose key id differs from the manifest namespace, a manifest
/// whose revoker_digest or grant_digest differs from the verified operands,
/// an operational grant from another generation, and a duplicate binding
/// must all refuse the whole bind.
#[test]
fn offline_index_rejects_wrong_key_digest_core_and_duplicate() {
    let f = offline_fixture(1, OFF_EPOCH);
    let keys = root_keys(7);
    // Wrong key id: real dual-signed binding for another key id, same grant.
    let (wrong_key_binding, _, _, _) = build_binding(
        &f.pin,
        &f.policy,
        &f.signed_hop,
        &f.grant,
        [22; 16],
        OFF_NOW + 100,
    );
    let wrong_key_entry = OfflineManifestEntry {
        grant: f.grant,
        binding: wrong_key_binding,
    };
    assert!(
        bind_offline(
            &f,
            vec![f.operational.clone()],
            wrong_key_entry,
            None,
            OFF_NOW
        )
        .is_err()
    );
    // Wrong authority digest: signed manifest carries revoker_digest != binding.
    let wrong_authority = sign_manifest(
        &f.pin,
        &f.policy,
        2,
        OFF_EPOCH,
        OFF_KEY_ID,
        crate::v4_reconcile_checkpoint::grant_digest(&f.operational),
        [9; 32],
    );
    assert!(
        bind_offline_signed(
            &f,
            &wrong_authority,
            vec![f.operational.clone()],
            ok_entry(&f),
            None,
            OFF_NOW
        )
        .is_err()
    );
    // Wrong grant digest: signed manifest carries a different operational digest.
    let wrong_grant_digest = sign_manifest(
        &f.pin,
        &f.policy,
        3,
        OFF_EPOCH,
        OFF_KEY_ID,
        [8; 32],
        f.binding.authority_digest(),
    );
    assert!(
        bind_offline_signed(
            &f,
            &wrong_grant_digest,
            vec![f.operational.clone()],
            ok_entry(&f),
            None,
            OFF_NOW
        )
        .is_err()
    );
    // Wrong core generation: operational grant at generation+1 has a
    // different grant_digest and does not match the manifest entry.
    let wrong_generation_ops = build_operational(&f.pin, &keys, OFF_CORE, OFF_GENERATION + 1);
    assert!(bind_offline(&f, vec![wrong_generation_ops], ok_entry(&f), None, OFF_NOW).is_err());
    // Duplicate: two identical bindings for one Core refuse the whole bind.
    let duplicate = OfflineGrantIndex::bind(
        &f.raw,
        &f.ed,
        &f.pq,
        &f.pin,
        &f.policy,
        vec![f.operational.clone()],
        vec![ok_entry(&f), ok_entry(&f)],
        None,
        OFF_NOW,
    );
    assert!(duplicate.is_err());
    // Missing operational coverage also refuses: bind is complete-only.
    assert!(bind_offline(&f, vec![], ok_entry(&f), None, OFF_NOW).is_err());
}

/// Offline floor regression across successive binds: the per-Core
/// `(authorization_epoch, grant_digest)` floor carried by `previous` must
/// accept the same tuple again, refuse the same epoch under a genuinely
/// different digest (equivocation), and refuse a non-increasing manifest
/// sequence. Every chain below is rebuilt from real dual-signed evidence:
/// the seq3 grant varies `expires` (hence `grant_digest`) while keeping the
/// same epoch, trust tuple and operational grant, and its KeyBinding +
/// Manifest are freshly signed over that new grant digest.
#[test]
fn offline_index_carries_epoch_floor_across_binds() {
    // seq1: a fresh valid full entry binds and becomes i1.
    let f1 = offline_fixture(1, OFF_EPOCH);
    let i1 = bind_offline(
        &f1,
        vec![f1.operational.clone()],
        ok_entry(&f1),
        None,
        OFF_NOW,
    )
    .unwrap();
    assert_eq!(i1.head().sequence, 1);
    // seq2: same trust tuple, same epoch, same grant digest => accepted.
    let f2 = offline_fixture(2, OFF_EPOCH);
    assert_eq!(f2.grant.grant_digest(), f1.grant.grant_digest());
    assert_eq!(
        f2.grant.authorization_epoch(),
        f1.grant.authorization_epoch()
    );
    let i2 = bind_offline(
        &f2,
        vec![f2.operational.clone()],
        ok_entry(&f2),
        Some(&i1),
        OFF_NOW,
    )
    .expect("same epoch and digest must advance");
    assert_eq!(i2.head().sequence, 2);
    // seq3: same epoch, genuinely different grant digest (via a different
    // grant validity) with matching freshly signed KeyBinding + Manifest.
    let f3base = offline_fixture(3, OFF_EPOCH);
    let other_grant = build_offline_grant(
        &f3base.pin,
        &f3base.policy,
        &f3base.signed_hop,
        OFF_GENERATION,
        OFF_EPOCH,
        OFF_NOW + 90,
    );
    assert_eq!(other_grant.authorization_epoch(), OFF_EPOCH);
    assert_ne!(
        other_grant.grant_digest(),
        f2.grant.grant_digest(),
        "expires must vary the grant digest"
    );
    let (other_binding, _, _, _) = build_binding(
        &f3base.pin,
        &f3base.policy,
        &f3base.signed_hop,
        &other_grant,
        OFF_KEY_ID,
        OFF_NOW + 90,
    );
    let other_signed = sign_manifest(
        &f3base.pin,
        &f3base.policy,
        3,
        OFF_EPOCH,
        OFF_KEY_ID,
        crate::v4_reconcile_checkpoint::grant_digest(&f3base.operational),
        other_binding.authority_digest(),
    );
    let equivocation = bind_offline_signed(
        &f3base,
        &other_signed,
        vec![f3base.operational.clone()],
        OfflineManifestEntry {
            grant: other_grant,
            binding: other_binding,
        },
        Some(&i2),
        OFF_NOW,
    );
    assert!(
        equivocation.is_err(),
        "same epoch under a different grant digest is equivocation"
    );
    // But the same-a-digest chain still advances cleanly past i2.
    let i3 = bind_offline(
        &f3base,
        vec![f3base.operational.clone()],
        ok_entry(&f3base),
        Some(&i2),
        OFF_NOW,
    )
    .expect("identity chain must still advance");
    assert_eq!(i3.head().sequence, 3);
    // Non-increasing sequence: replaying seq2's manifest against i2's
    // successor (or seq3's head above) must be refused.
    assert!(
        bind_offline(
            &f2,
            vec![f2.operational.clone()],
            ok_entry(&f2),
            Some(&i3),
            OFF_NOW
        )
        .is_err(),
        "non-increasing manifest sequence must be refused"
    );
}

/// Offline metadata is read-only and non-authorizing for sessions: even a
/// successfully bound `OfflineGrantIndex` cannot open an `AuthorityView`,
/// because `open` has no offline input and still requires one session
/// `VerifiedRevokerKeys` per manifest entry.
#[test]
fn offline_metadata_cannot_complete_authority_view_session() {
    let f = offline_fixture(1, OFF_EPOCH);
    let index = bind_offline(&f, vec![f.operational.clone()], ok_entry(&f), None, OFF_NOW).unwrap();
    // The bound binding is readable metadata only.
    let binding = index.offline_binding(OFF_CORE, OFF_NOW).unwrap();
    assert_eq!(binding.key_id(), OFF_KEY_ID);
    // Full operational grant is present, yet with no session
    // `VerifiedRevokerKeys` the two-tier completeness check must fail.
    assert!(
        AuthorityView::open(
            &f.raw,
            &f.ed,
            &f.pq,
            &f.pin,
            &f.policy,
            vec![f.operational.clone()],
            vec![],
            MemoryCheckpoint::default(),
            OFF_NOW,
            true
        )
        .is_err()
    );
    // Session completeness is still exact: missing grants and empty inputs
    // both fail, so the offline index never substitutes for either side.
    let empty = AuthorityView::open(
        &f.raw,
        &f.ed,
        &f.pq,
        &f.pin,
        &f.policy,
        vec![],
        vec![],
        MemoryCheckpoint::default(),
        OFF_NOW,
        true,
    );
    assert!(empty.is_err());
}

// ---------------------------------------------------------------------------
// Pending-authority view (`open_pending` + `bind_session_revoker`): the same
// dual-signed fixture chain as above, extended with a genuine session-tier
// revoker grant + key binding built through `verify_edge_access_revoker_grant`
// + `verify_core_hop_key_binding` + `verify_key_binding` over the *same*
// fixture scope (same net / Core / generation / epoch / policy / root and the
// same KeyBinding bytes that give the manifest its `revoker_digest`).
//
// The pending view must open with a full offline tuple and an empty session
// map, resolve the operational grant, yet refuse every revoker lookup; then a
// `bind_session_revoker` with the real session keys over that exact tuple
// succeeds, while wrong key id / wrong authority digest (same epoch) /
// expired window all refuse. No zero or placeholder evidence anywhere.
// ---------------------------------------------------------------------------

/// Build genuine session [`crate::v4_revocation_event::VerifiedRevokerKeys`]
/// over the fixture's exact trust tuple. Returns the keys plus the grant and
/// binding expires so a caller can derive an expired window from the same
/// real bytes (no hand-forged bytes).
fn build_session_keys(
    f: &OfflineFixture,
    key_id: [u8; 16],
    expires: u64,
) -> (
    crate::v4_revocation_event::VerifiedRevokerKeys,
    VerifiedEdgeAccessRevokeScope,
    Vec<u8>,
) {
    // The event-signer SPKI pair is the fixture's own: its Ed25519 half was
    // generated by the fixture, its ML-DSA-65 half uses the fixture's fixed
    // seed, so the pair is byte-for-byte the one the offline binding hashes.
    // Reusing it (rather than generating a fresh pair per call) is what makes
    // the exact-tuple case produce binding bytes identical to the offline
    // binding's, hence the manifest's authority digest.
    let signer_ed_spki = f.signer_ed_spki.clone();
    let signer_pq_spki = f.signer_pq_spki.clone();
    // The TLS peer SPKI the root says this Core hops with: the very SPKI the
    // fixture's root-signed hop statement hashes (the seed the fixture used),
    // so `verify_core_hop_key_binding` can only succeed against the genuine
    // hop key and refuses any other SPKI.
    let hop_spki_full = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32])
        .expect("hop key")
        .public_key_to_der()
        .expect("hop SPKI");
    assert_eq!(sha256(&hop_spki_full), f.signed_hop.hop_spki_sha256());
    let hop_key = crate::v4_core_trust::verify_core_hop_key_binding(
        &crate::v4_core_trust::CoreHopVerification {
            statement: &f.hop_raw,
            ed25519_signature: &f.hop_ed,
            mldsa65_signature: &f.hop_pq,
            root: &f.pin,
            expected_core: crate::v4_core_trust::ExpectedCoreHop::new(OFF_CORE, OFF_GENERATION)
                .expect("expected hop core"),
            policy: &f.policy,
            verified_peer_spki_der: &hop_spki_full,
            now_us: OFF_NOW,
        },
    )
    .expect("session hop key binding against the real peer SPKI");
    // Session-tier revoker grant statement: same net / Core / generation /
    // epoch / policy / hop hash as the offline grant, but expires at `expires`
    // (hence a different grant digest from the offline grant whenever the
    // window differs). Verified the session way, against the observed hop key.
    let statement = RevokeGrantStatement {
        net_id: OFF_NET,
        core_id: OFF_CORE,
        core_generation: OFF_GENERATION,
        authority: GrantAuthority::NetworkRoot,
        authority_ref: [0; 16],
        core_hop_spki_sha256: f.signed_hop.hop_spki_sha256(),
        scope: RevokeScope::AllEdges,
        capabilities: RevokeCapabilities::ALL,
        authorization_epoch: OFF_EPOCH,
        network_policy_digest: f.policy.policy_digest(),
        not_before: OFF_NOW,
        expires,
    };
    let raw = statement.encode_tbs().expect("session grant TBS");
    let (ed, pq) = sign_domain(&root_keys(7), GRANT_SIGNING_DOMAIN, &raw);
    let scope = verify_edge_access_revoker_grant(&RevokeGrantVerification {
        grant: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: &f.pin,
        policy: &f.policy,
        expected_core: ExpectedRevokerCore::new(OFF_CORE, OFF_GENERATION).expect("expected core"),
        core_hop: &hop_key,
        now_us: OFF_NOW,
    })
    .expect("session revoker grant");
    // Session KeyBinding: a fresh dual-signed binding over the *session*
    // grant digest and `key_id`, verified the session way against the real
    // signer SPKIs. When `expires` equals the offline grant's window and
    // `key_id` equals `OFF_KEY_ID`, this binding's bytes are identical to the
    // fixture's offline binding bytes, so `authority_digest` agrees with the
    // manifest exactly; any other window or key id yields a genuinely
    // different authority digest.
    let binding = KeyBinding {
        grant_digest: scope.grant_digest(),
        key_id,
        ed_spki_hash: sha256(&signer_ed_spki),
        pq_spki_hash: sha256(&signer_pq_spki),
        not_before: OFF_NOW,
        expires,
    };
    let binding_raw = binding.encode().expect("session binding encodes");
    let (b_ed, b_pq) = sign_domain(&root_keys(7), KEY_BINDING_DOMAIN, &binding_raw);
    let keys = verify_key_binding(
        &binding_raw,
        &b_ed,
        &b_pq,
        &signer_ed_spki,
        &signer_pq_spki,
        &scope,
        &f.pin,
        &f.policy,
        OFF_NOW,
    )
    .expect("session key binding");
    (keys, scope, raw)
}

/// `open_pending` with the full offline tuple and no session keys: the
/// operational grant resolves from the root-signed grant alone, but every
/// revoker lookup refuses (no offline token is a session key). Binding the
/// real session keys for the exact fixture tuple then succeeds, and
/// wrong-key / wrong-digest / expired session material all refuse.
#[test]
fn pending_view_opens_without_session_keys_and_binds_exact_tuple() {
    let f = offline_fixture(1, OFF_EPOCH);
    let pending = AuthorityView::open_pending(
        &f.raw,
        &f.ed,
        &f.pq,
        &f.pin,
        &f.policy,
        vec![f.operational.clone()],
        vec![ok_entry(&f)],
        vec![],
        MemoryCheckpoint::default(),
        OFF_NOW,
        true,
    )
    .expect("full offline tuple + empty session map must open pending");
    assert!(pending.pinned_head(OFF_NOW).is_ok());
    let stale = AuthorityView::open_pending(
        &f.raw,
        &f.ed,
        &f.pq,
        &f.pin,
        &f.policy,
        vec![f.operational.clone()],
        vec![ok_entry(&f)],
        vec![],
        MemoryCheckpoint::default(),
        OFF_NOW,
        true,
    )
    .expect("separate fixture for clock rollback refusal");
    assert!(
        stale.pinned_head(OFF_NOW - 1).is_err(),
        "trusted clock rollback must poison the view"
    );
    assert!(
        stale.pinned_head(OFF_NOW).is_err(),
        "a poisoned checkpoint view remains closed"
    );
    // The operational grant is a root-signed grant; it resolves on its own.
    let grant =
        <AuthorityView<MemoryCheckpoint> as CurrentPeerGrant>::current(&pending, OFF_CORE, OFF_NOW)
            .expect("CurrentPeerGrant must resolve from the root-signed grant");
    assert_eq!(
        crate::v4_reconcile_checkpoint::grant_digest(&grant),
        f.manifest.entries[0].grant_digest
    );
    assert!(
        <AuthorityView<MemoryCheckpoint> as CurrentPeerGrant>::current(&pending, 2, OFF_NOW)
            .is_err()
    );
    // No session key was supplied, and none can be derived from offline
    // metadata: both revoker lookups refuse the Core.
    assert!(
        pending
            .revoker(
                Namespace {
                    net: OFF_NET,
                    core: OFF_CORE,
                    key: OFF_KEY_ID,
                    generation: OFF_GENERATION,
                    epoch: OFF_EPOCH,
                },
                OFF_NOW
            )
            .is_err()
    );
    assert!(
        pending
            .current_revoker_namespace(OFF_CORE, OFF_NOW)
            .is_err()
    );
    // Now the genuine session keys for the *same* fixture scope: the tuple
    // they name (namespace, authority digest, policy, root, window) is
    // exactly the manifest entry, so the bind succeeds and lookups work.
    // The session grant uses the same window as the offline grant, and the
    // session binding names the same key id and signer SPKIs, so its encoded
    // bytes are exactly the offline binding's bytes: the authority digest is
    // therefore the manifest's `revoker_digest` itself, not mere coincidence.
    let (session_keys, _scope, _session_raw) = build_session_keys(&f, OFF_KEY_ID, OFF_NOW + 100);
    assert_eq!(session_keys.namespace(), f.manifest.entries[0].revoker);
    assert_eq!(
        session_keys.authority_digest(),
        f.binding.authority_digest(),
        "identical binding bytes must give the offline authority digest"
    );
    assert_eq!(
        session_keys.authority_digest(),
        f.manifest.entries[0].revoker_digest
    );
    pending
        .bind_session_revoker(session_keys, OFF_NOW)
        .expect("exact-tuple session keys must bind");
    let ns = pending
        .current_revoker_namespace(OFF_CORE, OFF_NOW)
        .expect("bound Core must now resolve its namespace");
    assert_eq!(ns, f.manifest.entries[0].revoker);
    let (keys, generation, epoch) = pending.revoker(ns, OFF_NOW).expect("bound Core revoker");
    assert_eq!(generation, OFF_GENERATION);
    assert_eq!(epoch, OFF_EPOCH);
    assert_eq!(
        keys.authority_digest(),
        f.manifest.entries[0].revoker_digest
    );
    // Wrong key id: a real session binding for another key id can never match
    // the manifest namespace, so it refuses (different namespace).
    let (wrong_key, _, _) = build_session_keys(&f, [22; 16], OFF_NOW + 100);
    assert_ne!(wrong_key.namespace().key, OFF_KEY_ID);
    assert!(pending.bind_session_revoker(wrong_key, OFF_NOW).is_err());
    // Wrong authority digest at the same epoch: a session binding over the
    // same grant but a different (real) KeyBinding window. It is genuinely
    // dual-signed, it just is not the manifest's tuple, so it refuses.
    let (wrong_digest, _, _) = build_session_keys(&f, OFF_KEY_ID, OFF_NOW + 90);
    assert_eq!(wrong_digest.namespace().epoch, OFF_EPOCH);
    assert_ne!(
        wrong_digest.authority_digest(),
        f.manifest.entries[0].revoker_digest,
        "a different binding window yields a different authority digest"
    );
    assert!(pending.bind_session_revoker(wrong_digest, OFF_NOW).is_err());
    // Expired session material: same exact tuple, but probed after its window
    // closed, must refuse and must not disturb the installed binding.
    let (fresh_keys, _, _) = build_session_keys(&f, OFF_KEY_ID, OFF_NOW + 100);
    assert!(
        pending
            .bind_session_revoker(fresh_keys.clone(), OFF_NOW + 100)
            .is_err()
    );
    assert_eq!(
        pending
            .current_revoker_namespace(OFF_CORE, OFF_NOW)
            .unwrap(),
        ns
    );
    // The earlier successful binding is still the one serving revoker lookups.
    let (serving, _, _) = pending.revoker(ns, OFF_NOW).unwrap();
    assert_eq!(
        serving.authority_digest(),
        f.manifest.entries[0].revoker_digest
    );
}

/// Wrong-tuple and incomplete inputs to `open_pending` must refuse: a
/// missing offline entry, a duplicate offline entry, and a session key that
/// names a tuple the manifest does not carry. The `advance`-time floor
/// regression next to it keeps passing unchanged: a pending view's seeded
/// floor is manifest `(epoch, digest)` per Core, so re-stating the same epoch
/// under a different digest is equivocation there too.
#[test]
fn pending_view_rejects_incomplete_and_wrong_tuple_inputs() {
    let f = offline_fixture(1, OFF_EPOCH);
    // Missing offline coverage: the metadata tuple is incomplete.
    assert!(
        AuthorityView::open_pending(
            &f.raw,
            &f.ed,
            &f.pq,
            &f.pin,
            &f.policy,
            vec![f.operational.clone()],
            vec![],
            vec![],
            MemoryCheckpoint::default(),
            OFF_NOW,
            true,
        )
        .is_err()
    );
    // Duplicate offline entry for one Core refuses the whole open.
    assert!(
        AuthorityView::open_pending(
            &f.raw,
            &f.ed,
            &f.pq,
            &f.pin,
            &f.policy,
            vec![f.operational.clone()],
            vec![ok_entry(&f), ok_entry(&f)],
            vec![],
            MemoryCheckpoint::default(),
            OFF_NOW,
            true,
        )
        .is_err()
    );
    // A session key naming another key id is not a manifest sub entry.
    let (foreign_keys, _, _) = build_session_keys(&f, [23; 16], OFF_NOW + 100);
    assert_ne!(foreign_keys.namespace(), f.manifest.entries[0].revoker);
    assert!(
        AuthorityView::open_pending(
            &f.raw,
            &f.ed,
            &f.pq,
            &f.pin,
            &f.policy,
            vec![f.operational.clone()],
            vec![ok_entry(&f)],
            vec![foreign_keys],
            MemoryCheckpoint::default(),
            OFF_NOW,
            true,
        )
        .is_err()
    );
    // Floor regression, unchanged for the pending view: the seed mark is the
    // manifest entry's own (epoch, revoker_digest). The genuine tuple is
    // accepted; the same epoch under a genuinely different digest refuses,
    // exactly like the `advance` path.
    let _pending = AuthorityView::open_pending(
        &f.raw,
        &f.ed,
        &f.pq,
        &f.pin,
        &f.policy,
        vec![f.operational.clone()],
        vec![ok_entry(&f)],
        vec![],
        MemoryCheckpoint::default(),
        OFF_NOW,
        true,
    )
    .expect("complete offline tuple opens pending");
    let floor = (OFF_EPOCH, f.manifest.entries[0].revoker_digest);
    assert!(reject_old_epoch(Some(floor), OFF_EPOCH, floor.1).is_ok());
    assert!(reject_old_epoch(Some(floor), OFF_EPOCH, [9; 32]).is_err());
    assert!(reject_old_epoch(Some(floor), OFF_EPOCH - 1, floor.1).is_err());
}

#[test]
fn authority_view_pinned_head_is_exact_and_live() {
    let fixture = offline_fixture(1, OFF_EPOCH);
    let view = AuthorityView::open_pending(
        &fixture.raw,
        &fixture.ed,
        &fixture.pq,
        &fixture.pin,
        &fixture.policy,
        vec![fixture.operational.clone()],
        vec![ok_entry(&fixture)],
        vec![],
        MemoryCheckpoint::default(),
        OFF_NOW,
        true,
    )
    .expect("valid pending authority view");
    let expected = Head {
        sequence: 1,
        digest: sha256(&fixture.raw),
    };
    assert_eq!(view.pinned_head(OFF_NOW).unwrap(), expected);
    assert!(
        view.pinned_head(OFF_NOW + 100).is_err(),
        "expiry is fail-closed"
    );
    assert!(
        view.pinned_head(OFF_NOW - 1).is_err(),
        "trusted-clock rollback is fail-closed"
    );
    assert!(
        view.pinned_head(OFF_NOW).is_err(),
        "a poisoned view cannot recover"
    );
}
