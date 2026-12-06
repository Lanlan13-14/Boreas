//! Unit tests for the candidate named-inner-connection slice.
//!
//! These tests are deliberately limited to facts that can be decided without
//! native ML-DSA material: the strict profile matrix, bounded target values,
//! the test-only Edge binding fixture, anchor scope, statement shape and the
//! exporter context layout. A real handshake fixture (root-authorized IA
//! anchor, signed Core hop statement, real Edge binding) must be added to the
//! OpenSSL CI job; no fake binary, no BWG3 fallback and no unauthenticated
//! shortcut is used here.

use super::*;
use boreas_crypto::backend::EstablishedStream;
use boreas_crypto::{Aead, HybridGroup, IdentitySignature, NegotiatedParameters, TlsVersion};
use boreas_pki::management::{IssuerRecord, IssuerScope};
use boreas_pki::next_core_trust::{CORE_HOP_TBS_LEN, ExpectedCoreHop};
use boreas_pki::{Authority, NodeRole as PkiNodeRole};
use boreas_proto::objects::MldsaParameterSet;

use crate::next_transport::TransportSession;
use crate::stream::Duplex;

fn strict_facts() -> NegotiatedParameters {
    NegotiatedParameters {
        version: TlsVersion::Tls13,
        group: HybridGroup::X25519MlKem768,
        peer_signature: IdentitySignature::MlDsa65,
        aead: Aead::ChaCha20Poly1305Sha256,
        resumed: false,
        zero_rtt: false,
    }
}

#[test]
fn strict_profile_is_the_only_accepted_shape() {
    assert_eq!(require_profile(strict_facts()), Ok(()));

    let mut facts = strict_facts();
    facts.aead = Aead::Aes256GcmSha384;
    assert_eq!(require_profile(facts), Ok(()));

    let mut facts = strict_facts();
    facts.version = TlsVersion::Tls12;
    assert_eq!(require_profile(facts), Err(NamedInnerError::Profile));

    let mut facts = strict_facts();
    facts.group = HybridGroup::ClassicalOnly;
    assert_eq!(require_profile(facts), Err(NamedInnerError::Profile));

    let mut facts = strict_facts();
    facts.peer_signature = IdentitySignature::MlDsa87;
    assert_eq!(require_profile(facts), Err(NamedInnerError::Profile));

    let mut facts = strict_facts();
    facts.aead = Aead::Other;
    assert_eq!(require_profile(facts), Err(NamedInnerError::Profile));

    let mut facts = strict_facts();
    facts.resumed = true;
    assert_eq!(require_profile(facts), Err(NamedInnerError::Profile));

    let mut facts = strict_facts();
    facts.zero_rtt = true;
    assert_eq!(require_profile(facts), Err(NamedInnerError::Profile));
}

#[test]
fn expected_targets_reject_zero_and_out_of_range_values() {
    assert_eq!(
        ExpectedCoreHop::new(0, 1),
        Err(boreas_pki::next_core_trust::CoreHopTrustError::InvalidExpectedCore)
    );
    assert_eq!(
        ExpectedCoreHop::new(17, 1),
        Err(boreas_pki::next_core_trust::CoreHopTrustError::InvalidExpectedCore)
    );
    assert_eq!(
        ExpectedCoreHop::new(1, 0),
        Err(boreas_pki::next_core_trust::CoreHopTrustError::InvalidExpectedCore)
    );
    let core = ExpectedCoreHop::new(3, 9).expect("valid Core target");
    assert_eq!(core.core_id(), 3);
    assert_eq!(core.identity_generation(), 9);

    assert_eq!(
        ExpectedNamedEdge::new(0, 1),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        ExpectedNamedEdge::new(1, 0),
        Err(NamedInnerError::EdgeBinding)
    );
    let edge = ExpectedNamedEdge::new(0x0102, 7).expect("valid Edge target");
    assert_eq!(edge.node_id(), 0x0102);
    assert_eq!(edge.identity_generation(), 7);
}

#[test]
fn named_edge_fixture_is_typed_and_bounded() {
    let hash = [0x5a; 32];
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([0; 16], 1, 1, 1, hash, 1, 2),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([1; 16], 0, 1, 1, hash, 1, 2),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([1; 16], 1, 0, 1, hash, 1, 2),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([1; 16], 1, 1, 0, hash, 1, 2),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([1; 16], 1, 1, 17, hash, 1, 2),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([1; 16], 1, 1, 1, [0; 32], 1, 2),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([1; 16], 1, 1, 1, hash, 2, 2),
        Err(NamedInnerError::EdgeBinding)
    );
    assert_eq!(
        VerifiedNamedEdge::fixture_for_tests([1; 16], 0x0102, 7, 2, hash, 1, 2),
        Err(NamedInnerError::EdgeBinding)
    );

    let binding = VerifiedNamedEdge::fixture_for_tests([1; 16], 0x0102, 7, 1, hash, 10, 20)
        .expect("valid fixture binding");
    assert_eq!(binding.net_id(), [1; 16]);
    assert_eq!(binding.node_id(), 0x0102);
    assert_eq!(binding.identity_generation(), 7);
    assert_eq!(binding.home_core_id(), 1);
    assert_eq!(binding.hop_spki_sha256(), hash);
    assert_eq!(binding.validity(), (10, 20));
    assert_eq!(binding.require_valid(10), Ok(()));
    assert_eq!(binding.require_valid(19), Ok(()));
    assert_eq!(binding.require_valid(9), Err(NamedInnerError::Validity));
    assert_eq!(binding.require_valid(20), Err(NamedInnerError::Validity));
}

#[test]
fn home_core_mapping_is_bounded_and_edge_slots_only() {
    assert_eq!(home_core_of(0x0102), Some(1));
    assert_eq!(home_core_of(0x0ffb), Some(16));
    assert_eq!(home_core_of(0x0001), None);
    assert_eq!(home_core_of(0x0101), None);
    assert_eq!(home_core_of(0x01fc), None);
    assert_eq!(home_core_of(0x1002), None);
    assert_eq!(home_core_of(0), None);
}

#[test]
fn core_hop_evidence_requires_the_exact_statement_length() {
    let signature = [0x11; 64];
    assert_eq!(
        CoreHopEvidence::new(&[0; CORE_HOP_TBS_LEN - 1], &signature, &signature).err(),
        Some(NamedInnerError::CoreBinding)
    );
    assert_eq!(
        CoreHopEvidence::new(&[0; CORE_HOP_TBS_LEN + 1], &signature, &signature).err(),
        Some(NamedInnerError::CoreBinding)
    );
    assert_eq!(
        CoreHopEvidence::new(&[0; CORE_HOP_TBS_LEN], &[], &signature).err(),
        Some(NamedInnerError::CoreBinding)
    );
    assert_eq!(
        CoreHopEvidence::new(&[0; CORE_HOP_TBS_LEN], &signature, &[]).err(),
        Some(NamedInnerError::CoreBinding)
    );

    let evidence = CoreHopEvidence::new(&[0; CORE_HOP_TBS_LEN], &signature, &signature)
        .expect("bounded statement shape");
    assert_eq!(evidence.statement().len(), CORE_HOP_TBS_LEN);
    assert_eq!(evidence.ed25519_signature().len(), 64);
    assert_eq!(evidence.mldsa65_signature().len(), 64);
}

fn issuer(role: PkiNodeRole, home_core: u8) -> IssuerRecord {
    IssuerRecord {
        issuer_key_id: vec![0x21; 4],
        issuer_generation: 3,
        authority: Authority::IdentityAuthority,
        ed25519_public_key_der: vec![0x31; 44],
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: vec![0x41; 32],
        scope: IssuerScope {
            allowed_roles: vec![role],
            allowed_home_cores: vec![home_core],
            allowed_prefixes: Vec::new(),
        },
    }
}

#[test]
fn anchor_scope_requires_role_and_home_core_together() {
    let core_issuer = issuer(PkiNodeRole::Core, 3);
    assert!(scope_covers(&core_issuer, PkiNodeRole::Core, 3));
    assert!(!scope_covers(&core_issuer, PkiNodeRole::Core, 4));
    assert!(!scope_covers(&core_issuer, PkiNodeRole::Edge, 3));

    let edge_issuer = issuer(PkiNodeRole::Edge, 5);
    assert!(scope_covers(&edge_issuer, PkiNodeRole::Edge, 5));
    assert!(!scope_covers(&edge_issuer, PkiNodeRole::Edge, 6));
    assert!(!scope_covers(&edge_issuer, PkiNodeRole::Core, 5));

    let mut empty = issuer(PkiNodeRole::Core, 3);
    empty.scope.allowed_roles.clear();
    assert!(!scope_covers(&empty, PkiNodeRole::Core, 3));
}

#[test]
fn exporter_context_binds_version_network_target_and_generation() {
    let context = exporter_context([0x11; 16], 3, 9);
    let bytes = context.as_bytes();
    assert_eq!(bytes.len(), 27);
    assert_eq!(bytes[0], 1);
    assert_eq!(&bytes[1..17], &[0x11; 16][..]);
    assert_eq!(&bytes[17..19], &3u16.to_be_bytes()[..]);
    assert_eq!(&bytes[19..27], &9u64.to_be_bytes()[..]);

    let other_target = exporter_context([0x11; 16], 4, 9);
    assert_ne!(context.as_bytes(), other_target.as_bytes());
    let other_generation = exporter_context([0x11; 16], 3, 10);
    assert_ne!(context.as_bytes(), other_generation.as_bytes());
    let other_network = exporter_context([0x12; 16], 3, 9);
    assert_ne!(context.as_bytes(), other_network.as_bytes());
}

#[test]
fn refusals_are_static_and_do_not_echo_input() {
    for error in [
        NamedInnerError::Transport,
        NamedInnerError::Deadline,
        NamedInnerError::Handshake,
        NamedInnerError::Profile,
        NamedInnerError::LocalIdentity,
        NamedInnerError::TrustAnchor,
        NamedInnerError::Policy,
        NamedInnerError::PeerKey,
        NamedInnerError::CoreBinding,
        NamedInnerError::CoreScope,
        NamedInnerError::EdgeBinding,
        NamedInnerError::EdgeScope,
        NamedInnerError::Validity,
        NamedInnerError::Exporter,
    ] {
        assert_eq!(error.to_string(), error.message());
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn establishment_signatures_keep_the_verified_constructor_private() {
    // These function items are not called here; binding them proves the public
    // shape the integration agent is expected to consume without opening a
    // second constructor path for `VerifiedNamedInner`.
    let _client_connect: fn(
        &NamedEdgeClient,
        TransportSession,
        u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> = NamedEdgeClient::connect;
    let _server_accept: fn(
        &NamedCoreAcceptor,
        TransportSession,
        u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> = NamedCoreAcceptor::accept;
    let _into_established: fn(VerifiedNamedInner) -> EstablishedStream<Box<dyn Duplex>> =
        VerifiedNamedInner::into_established;
}
