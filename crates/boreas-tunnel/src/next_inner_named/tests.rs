//! Unit tests for the candidate named-inner-connection slice.
//!
//! These tests are deliberately limited to facts that can be decided without
//! native ML-DSA material: the strict profile matrix, bounded target values,
//! the Edge evidence length, anchor scope, statement shape and the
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

    assert!(ExpectedNamedEdgeHop::new(0, 1).is_err());
    assert!(ExpectedNamedEdgeHop::new(2, 0).is_err());
    let edge = ExpectedNamedEdgeHop::new(0x0102, 7).expect("valid Edge target");
    assert_eq!(edge.device_id(), 0x0102);
    assert_eq!(edge.home_core_id(), 2);
    assert_eq!(edge.identity_generation(), 7);
}

#[test]
fn named_edge_evidence_has_exact_lengths_but_is_not_a_verified_token() {
    let raw = [0; NAMED_EDGE_HOP_TBS_LEN];
    let ed = [1; 64];
    let pq = [2; 3309];
    for (statement, ed, pq) in [
        (&raw[..raw.len() - 1], ed.as_slice(), pq.as_slice()),
        (raw.as_slice(), &ed[..ed.len() - 1], pq.as_slice()),
        (raw.as_slice(), ed.as_slice(), &pq[..pq.len() - 1]),
    ] {
        assert_eq!(
            EdgeHopEvidence::new(statement, ed, pq).err(),
            Some(NamedInnerError::EdgeBinding)
        );
    }
    let evidence = EdgeHopEvidence::new(&raw, &ed, &pq).expect("bounded evidence");
    assert_eq!(evidence.statement, raw);
    assert_eq!(evidence.ed25519_signature, ed);
    assert_eq!(*evidence.mldsa65_signature, pq);
}

#[test]
fn home_core_mapping_is_bounded_and_edge_slots_only() {
    for (slot, home) in [(0x0002, 1), (0x0102, 2), (0x0ffb, 16)] {
        assert_eq!(
            ExpectedNamedEdgeHop::new(slot, 1).unwrap().home_core_id(),
            home
        );
    }
    for slot in [0x0001, 0x0101, 0x01fc, 0x1002, 0] {
        assert!(ExpectedNamedEdgeHop::new(slot, 1).is_err());
    }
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
