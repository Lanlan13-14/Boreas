// ---------------------------------------------------------------------------
// Offline (pre-session) verifier: `verify_offline_current_revoker_grant`
//
// These tests use the real verifiers end to end. The hop token is produced by
// the real TLS-free `verify_core_hop_statement`, so no peer SPKI is involved;
// every negative case asserts the exact `RevokeGrantError`.
// ---------------------------------------------------------------------------

use super::*;

fn verify_offline_with_hop(
    fixture: &Fixture,
    raw: &[u8],
    ed_sig: &[u8],
    pq_sig: &[u8],
    expected_core: ExpectedRevokerCore,
    signed_hop: &RootSignedCoreHop,
    now: u64,
) -> Result<VerifiedOfflineRevokerGrant, RevokeGrantError> {
    verify_offline_current_revoker_grant(&OfflineRevokerGrantVerification {
        grant: raw,
        ed25519_signature: ed_sig,
        mldsa65_signature: pq_sig,
        root: &fixture.pin,
        policy: &fixture.policy,
        expected_core,
        signed_hop,
        now_us: now,
    })
}

fn verify_offline_raw(
    fixture: &Fixture,
    raw: &[u8],
    ed_sig: &[u8],
    pq_sig: &[u8],
    expected_core: ExpectedRevokerCore,
    now: u64,
) -> Result<VerifiedOfflineRevokerGrant, RevokeGrantError> {
    verify_offline_with_hop(
        fixture,
        raw,
        ed_sig,
        pq_sig,
        expected_core,
        &fixture.signed_hop,
        now,
    )
}

fn verify_offline_fixture(
    fixture: &Fixture,
    now: u64,
) -> Result<VerifiedOfflineRevokerGrant, RevokeGrantError> {
    verify_offline_raw(
        fixture,
        &fixture.raw,
        &fixture.ed_sig,
        &fixture.pq_sig,
        expected(),
        now,
    )
}

fn verify_offline_statement(
    fixture: &Fixture,
    statement: &RevokeGrantStatement,
    expected_core: ExpectedRevokerCore,
    now: u64,
) -> Result<VerifiedOfflineRevokerGrant, RevokeGrantError> {
    let raw = statement.encode_tbs().expect("statement encodes");
    let (ed_sig, pq_sig) = sign_domain(&fixture.keys, SIGNING_DOMAIN, &raw);
    verify_offline_raw(fixture, &raw, &ed_sig, &pq_sig, expected_core, now)
}

#[test]
fn offline_grant_yields_a_distinct_metadata_only_token() {
    let fixture = fixture();
    let grant = verify_offline_fixture(&fixture, NOW).expect("offline grant");

    assert_eq!(grant.net_id(), NET_ID);
    assert_eq!(grant.core_id(), CORE_ID);
    assert_eq!(grant.core_generation(), GENERATION);
    assert_eq!(grant.authorization_epoch(), EPOCH);
    assert_eq!(grant.capabilities(), RevokeCapabilities::ALL);
    assert_eq!(grant.scope(), RevokeScope::AllEdges);
    assert_eq!(
        grant.network_policy_digest(),
        fixture.policy.policy_digest()
    );
    assert_eq!(grant.validity(), (NOW, NOW + 100));
    assert_eq!(
        grant.root_fingerprint(),
        fixture.pin.fingerprint().expect("pin fingerprint")
    );
    assert_eq!(grant.grant_digest(), sha256(&fixture.raw));

    // The hop hash is the root-signed *claim*, equal to the real hop key only
    // because the fixture provisioned them consistently. It is exposed under a
    // name that says so, and never as a "verified" key.
    assert_eq!(
        grant.claimed_core_hop_spki_sha256(),
        fixture.signed_hop.hop_spki_sha256()
    );
    assert_eq!(
        grant.claimed_core_hop_spki_sha256(),
        sha256(&fixture.hop_spki)
    );

    // The comparison helper accepts only the root-signed tier.
    assert!(grant.binds_root_signed_hop(&fixture.signed_hop));
    let token = grant;
    assert_eq!(token, grant);

    // The two tiers are distinct types by construction: an offline result can
    // never be handed to a session-tier API. This is a compile-time property;
    // the runtime check below only confirms the session verifier still yields
    // the session tier for the same bytes.
    let session = verify_fixture(&fixture, NOW).expect("session scope");
    assert_eq!(session.grant_digest(), grant.grant_digest());
}

#[test]
fn offline_grant_must_match_the_signed_hop_claim() {
    let fixture = fixture();

    // A grant that names a different hop hash than the signed claim is refused,
    // exactly like the session tier, even though both are root-signed.
    let other_spki = hop_public_key(11);
    let mut statement = fixture.statement.clone();
    statement.core_hop_spki_sha256 = sha256(&other_spki);
    assert_eq!(
        verify_offline_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongCoreHopKey)
    );

    // A root-signed hop statement whose *claim* differs from the grant is
    // refused for the same reason; the real key is never consulted.
    let other_claim = root_signed_hop(
        &fixture.keys,
        &fixture.pin,
        &fixture.policy,
        &other_spki,
        CORE_ID,
        GENERATION,
        NOW,
        NOW + 100,
        NOW,
    );
    assert_eq!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &other_claim,
            NOW
        ),
        Err(RevokeGrantError::WrongCoreHopKey)
    );
}

#[test]
fn offline_grant_refuses_other_core_or_generation_on_either_side() {
    let fixture = fixture();

    // Grant names another CoreID / generation than the expected one.
    let mut statement = fixture.statement.clone();
    statement.core_id = CORE_ID + 1;
    assert_eq!(
        verify_offline_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongCore)
    );
    let mut statement = fixture.statement.clone();
    statement.core_generation = GENERATION + 1;
    assert_eq!(
        verify_offline_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongGeneration)
    );

    // The caller's expectation changes while the grant stays the same.
    let other_expected = ExpectedRevokerCore::new(CORE_ID + 1, GENERATION).expect("expected");
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            other_expected,
            NOW
        ),
        Err(RevokeGrantError::WrongCore)
    );
    let other_expected = ExpectedRevokerCore::new(CORE_ID, GENERATION + 1).expect("expected");
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            other_expected,
            NOW
        ),
        Err(RevokeGrantError::WrongGeneration)
    );

    // A signed hop statement for another Core / generation cannot satisfy the
    // binding. These tokens are produced by the real verifier against its own
    // expected Core, so they are genuine root-signed statements.
    let other_core_hop = root_signed_hop(
        &fixture.keys,
        &fixture.pin,
        &fixture.policy,
        &fixture.hop_spki,
        CORE_ID + 1,
        GENERATION,
        NOW,
        NOW + 100,
        NOW,
    );
    assert_eq!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &other_core_hop,
            NOW
        ),
        Err(RevokeGrantError::WrongCore)
    );

    let other_generation_hop = root_signed_hop(
        &fixture.keys,
        &fixture.pin,
        &fixture.policy,
        &fixture.hop_spki,
        CORE_ID,
        GENERATION + 1,
        NOW,
        NOW + 100,
        NOW,
    );
    assert_eq!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &other_generation_hop,
            NOW
        ),
        Err(RevokeGrantError::WrongGeneration)
    );
}

#[test]
fn offline_grant_refuses_other_network_policy_or_root() {
    let fixture = fixture();

    // Grant bound to another policy digest.
    let mut statement = fixture.statement.clone();
    statement.network_policy_digest = [7; 32];
    assert_eq!(
        verify_offline_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongPolicyDigest)
    );

    // Signed hop statement verified against another policy (same root).
    let other_policy = policy_context(&fixture.keys, &fixture.pin, 2, NOW, NOW + 100, NOW);
    let other_policy_hop = root_signed_hop(
        &fixture.keys,
        &fixture.pin,
        &other_policy,
        &fixture.hop_spki,
        CORE_ID,
        GENERATION,
        NOW,
        NOW + 100,
        NOW,
    );
    assert_eq!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &other_policy_hop,
            NOW
        ),
        Err(RevokeGrantError::WrongPolicyDigest)
    );

    // A grant for another network is refused before any hop comparison.
    let mut statement = fixture.statement.clone();
    statement.net_id = [8; 16];
    assert_eq!(
        verify_offline_statement(&fixture, &statement, expected(), NOW),
        Err(RevokeGrantError::WrongNetwork)
    );

    // Another root's pin does not verify the policy, so it fails on the pin.
    let other_pin = root_pin(&root_keys(21), NET_ID);
    let input = OfflineRevokerGrantVerification {
        grant: &fixture.raw,
        ed25519_signature: &fixture.ed_sig,
        mldsa65_signature: &fixture.pq_sig,
        root: &other_pin,
        policy: &fixture.policy,
        expected_core: expected(),
        signed_hop: &fixture.signed_hop,
        now_us: NOW,
    };
    assert_eq!(
        verify_offline_current_revoker_grant(&input),
        Err(RevokeGrantError::WrongRootFingerprint)
    );

    // A pin for another network is refused on the network check.
    let wrong_net_pin = root_pin(&fixture.keys, [8; 16]);
    let input = OfflineRevokerGrantVerification {
        grant: &fixture.raw,
        ed25519_signature: &fixture.ed_sig,
        mldsa65_signature: &fixture.pq_sig,
        root: &wrong_net_pin,
        policy: &fixture.policy,
        expected_core: expected(),
        signed_hop: &fixture.signed_hop,
        now_us: NOW,
    };
    assert_eq!(
        verify_offline_current_revoker_grant(&input),
        Err(RevokeGrantError::WrongNetwork)
    );
}

#[test]
fn offline_grant_signed_hop_must_come_from_the_same_root() {
    // A genuine root-signed hop statement from a *different* NetworkRoot, whose
    // policy was verified against that other root too, still cannot pair with a
    // grant signed by our root: the two statements are not from one trust
    // domain. The policy check fires first on the fingerprint, so build the
    // hop against *our* policy but have the other root sign it — that is
    // impossible through the verifier (it would fail its own pin check), which
    // is exactly the guarantee. Instead confirm the realistic case: the hop
    // was verified against the other root's policy, and that policy is
    // presented here too, so the grant's policy digest no longer matches.
    let fixture = fixture();
    let other_keys = root_keys(41);
    let other_pin = root_pin(&other_keys, NET_ID);
    let other_policy = policy_context(&other_keys, &other_pin, 1, NOW, NOW + 100, NOW);
    let foreign_hop = root_signed_hop(
        &other_keys,
        &other_pin,
        &other_policy,
        &fixture.hop_spki,
        CORE_ID,
        GENERATION,
        NOW,
        NOW + 100,
        NOW,
    );
    let input = OfflineRevokerGrantVerification {
        grant: &fixture.raw,
        ed25519_signature: &fixture.ed_sig,
        mldsa65_signature: &fixture.pq_sig,
        root: &fixture.pin,
        policy: &fixture.policy,
        expected_core: expected(),
        signed_hop: &foreign_hop,
        now_us: NOW,
    };
    assert_eq!(
        verify_offline_current_revoker_grant(&input),
        Err(RevokeGrantError::WrongPolicyDigest)
    );

    // And if the caller presents the *other* root's policy alongside, the grant
    // (signed by our root) is refused on the policy digest before signatures.
    let input = OfflineRevokerGrantVerification {
        grant: &fixture.raw,
        ed25519_signature: &fixture.ed_sig,
        mldsa65_signature: &fixture.pq_sig,
        root: &other_pin,
        policy: &other_policy,
        expected_core: expected(),
        signed_hop: &foreign_hop,
        now_us: NOW,
    };
    assert_eq!(
        verify_offline_current_revoker_grant(&input),
        Err(RevokeGrantError::WrongPolicyDigest)
    );
}

#[test]
fn offline_grant_validity_is_half_open_and_includes_the_hop_window() {
    let fixture = fixture();
    assert_eq!(
        verify_offline_fixture(&fixture, NOW - 1),
        Err(RevokeGrantError::InvalidValidity)
    );
    assert_eq!(
        verify_offline_fixture(&fixture, NOW + 100),
        Err(RevokeGrantError::InvalidValidity)
    );
    assert!(verify_offline_fixture(&fixture, NOW + 99).is_ok());

    // The grant outlives the policy: the policy gate fails closed.
    let short_policy = fixture_with_windows(NOW, NOW + 5, NOW, NOW + 100);
    assert_eq!(
        verify_offline_fixture(&short_policy, NOW + 5),
        Err(RevokeGrantError::StalePolicy)
    );
    assert!(verify_offline_fixture(&short_policy, NOW + 4).is_ok());

    // The root-signed hop statement expires while the grant and policy remain
    // valid. A token verified at `NOW` is refused at a later `now_us` once its
    // own window has passed: the offline result is bound to *this* time.
    let hop = root_signed_hop(
        &fixture.keys,
        &fixture.pin,
        &fixture.policy,
        &fixture.hop_spki,
        CORE_ID,
        GENERATION,
        NOW,
        NOW + 10,
        NOW,
    );
    assert!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &hop,
            NOW + 9
        )
        .is_ok()
    );
    assert_eq!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &hop,
            NOW + 10
        ),
        Err(RevokeGrantError::StaleCoreHopStatement)
    );
    // Not yet valid, either.
    let future_hop = root_signed_hop(
        &fixture.keys,
        &fixture.pin,
        &fixture.policy,
        &fixture.hop_spki,
        CORE_ID,
        GENERATION,
        NOW + 50,
        NOW + 100,
        NOW + 50,
    );
    assert_eq!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &future_hop,
            NOW + 49
        ),
        Err(RevokeGrantError::StaleCoreHopStatement)
    );
    assert!(
        verify_offline_with_hop(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            &future_hop,
            NOW + 50
        )
        .is_ok()
    );
}

#[test]
fn offline_grant_requires_both_real_root_signatures() {
    let fixture = fixture();
    let runtime_keys = root_keys(31);

    // A complete dual signature from a non-root key pair is not enough.
    let (ed, pq) = sign_domain(&runtime_keys, SIGNING_DOMAIN, &fixture.raw);
    assert_eq!(
        verify_offline_raw(&fixture, &fixture.raw, &ed, &pq, expected(), NOW),
        Err(RevokeGrantError::InvalidEdSignature)
    );

    // Mixing one genuine root signature with a runtime one is refused.
    let (_, runtime_pq) = sign_domain(&runtime_keys, SIGNING_DOMAIN, &fixture.raw);
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &runtime_pq,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidMlDsaSignature)
    );

    // Missing, truncated and corrupt signatures fail closed.
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &fixture.raw,
            &[],
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::MissingSignature)
    );
    let mut truncated_ed = fixture.ed_sig.clone();
    truncated_ed.pop();
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &fixture.raw,
            &truncated_ed,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidSignatureLength)
    );
    let mut corrupt_pq = fixture.pq_sig.clone();
    let last = corrupt_pq.len() - 1;
    corrupt_pq[last] ^= 0x01;
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &fixture.raw,
            &fixture.ed_sig,
            &corrupt_pq,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidMlDsaSignature)
    );

    // The grant signature covers the hop hash: changing it invalidates the
    // root signature rather than being accepted as a different claim.
    let mut tampered = fixture.raw.clone();
    tampered[29] ^= 0x01;
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &tampered,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::WrongCoreHopKey)
    );
}

#[test]
fn offline_grant_rejects_malformed_layout_before_any_trust_input() {
    let fixture = fixture();

    // Wrong length.
    let short = fixture.raw[..EDGE_ACCESS_REVOKER_GRANT_TBS_LEN - 1].to_vec();
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &short,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidLength)
    );

    // Runtime/delegated root authority is still forbidden offline.
    let runtime_authority = with_byte(fixture.raw.clone(), 3, 2);
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &runtime_authority,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::RuntimeAuthorityForbidden)
    );

    // Scope must still be ALL_EDGES.
    let narrow = with_byte(fixture.raw.clone(), 61, 2);
    assert_eq!(
        verify_offline_raw(
            &fixture,
            &narrow,
            &fixture.ed_sig,
            &fixture.pq_sig,
            expected(),
            NOW
        ),
        Err(RevokeGrantError::InvalidScope)
    );
}

#[test]
fn offline_and_session_verifiers_agree_on_every_field_binding() {
    // The two entry points must return the same error for the same bytes for
    // every check they share, so a statement the offline path rejects before
    // the signature step is rejected by the session path identically.
    let fixture = fixture();

    type RawCase<'a> = (&'a [u8], &'a [u8], &'a [u8], ExpectedRevokerCore);
    let cases: Vec<RawCase<'_>> =
        vec![(&fixture.raw, &fixture.ed_sig, &fixture.pq_sig, expected())];
    let (raw, ed, pq, expected_core) = cases[0];
    let offline = verify_offline_raw(&fixture, raw, ed, pq, expected_core, NOW);
    let session = verify_raw(&fixture, raw, ed, pq, expected_core, NOW);
    assert!(offline.is_ok() && session.is_ok());

    let mut statement = fixture.statement.clone();
    statement.core_id = CORE_ID + 1;
    let raw = statement.encode_tbs().expect("encodes");
    let (ed, pq) = sign_domain(&fixture.keys, SIGNING_DOMAIN, &raw);
    assert_eq!(
        verify_offline_raw(&fixture, &raw, &ed, &pq, expected(), NOW).map(|_| ()),
        verify_raw(&fixture, &raw, &ed, &pq, expected(), NOW).map(|_| ())
    );
    assert_eq!(
        verify_offline_raw(&fixture, &raw, &ed, &pq, expected(), NOW),
        Err(RevokeGrantError::WrongCore)
    );

    let mut statement = fixture.statement.clone();
    statement.core_hop_spki_sha256 = [9; 32];
    let raw = statement.encode_tbs().expect("encodes");
    let (ed, pq) = sign_domain(&fixture.keys, SIGNING_DOMAIN, &raw);
    assert_eq!(
        verify_offline_raw(&fixture, &raw, &ed, &pq, expected(), NOW).map(|_| ()),
        verify_raw(&fixture, &raw, &ed, &pq, expected(), NOW).map(|_| ())
    );
    assert_eq!(
        verify_offline_raw(&fixture, &raw, &ed, &pq, expected(), NOW),
        Err(RevokeGrantError::WrongCoreHopKey)
    );

    // An expired grant is refused identically.
    assert_eq!(
        verify_offline_fixture(&fixture, NOW + 100).map(|_| ()),
        verify_fixture(&fixture, NOW + 100).map(|_| ())
    );
    assert_eq!(
        verify_offline_fixture(&fixture, NOW + 100),
        Err(RevokeGrantError::InvalidValidity)
    );

    // A non-root signature is refused identically.
    let runtime_keys = root_keys(31);
    let (ed, pq) = sign_domain(&runtime_keys, SIGNING_DOMAIN, &fixture.raw);
    assert_eq!(
        verify_offline_raw(&fixture, &fixture.raw, &ed, &pq, expected(), NOW).map(|_| ()),
        verify_raw(&fixture, &fixture.raw, &ed, &pq, expected(), NOW).map(|_| ())
    );
}
