//! Pure planner tests. Fixtures are typed values only: no file, path, secret,
//! network, environment variable, or legacy parser is involved.

use super::*;

fn has(entries: &[ReviewEntry], reason: ReasonCode) -> bool {
    entries.iter().any(|entry| entry.reason == reason)
}

fn count(entries: &[ReviewEntry], reason: ReasonCode) -> usize {
    entries
        .iter()
        .filter(|entry| entry.reason == reason)
        .count()
}

fn entry(entries: &[ReviewEntry], object: ReviewObject) -> &ReviewEntry {
    entries
        .iter()
        .find(|entry| entry.object == object)
        .expect("expected review object")
}

fn v2_edge() -> LegacySnapshot {
    LegacySnapshot {
        version: 2,
        network: LegacyNetwork {
            net_id: Some([0x42; 16]),
            overlay_prefix: Some([10, 20]),
        },
        identity: Some(LegacyIdentity {
            role: LegacyRole::Edge,
            home_core_id: 3,
            vip_octet: 7,
            node_id: 0x0207,
            identity_generation: 4,
        }),
        security: Some(LegacySecurity {
            mode: LegacySecurityMode::E2eRequired,
            suite: LegacyCryptoSuite::Pq768,
        }),
        layout: vec![
            LegacyLayoutKind::IdentityKeyReference,
            LegacyLayoutKind::RootsReference,
            LegacyLayoutKind::StateDirectory,
            LegacyLayoutKind::Uplink,
        ],
        materials: vec![
            MaterialKind::NodeIdentityPublicKey,
            MaterialKind::NodeIdentitySigned,
            MaterialKind::IdentityPrivateKey,
        ],
        runtime: Vec::new(),
        unknown_fields: 0,
    }
}

fn v3_core() -> LegacySnapshot {
    let mut snapshot = LegacySnapshot::new(3);
    snapshot.layout = vec![
        LegacyLayoutKind::Bootstrap,
        LegacyLayoutKind::Recovery,
        LegacyLayoutKind::Listener,
        LegacyLayoutKind::ListenerKind,
        LegacyLayoutKind::Neighbor,
        LegacyLayoutKind::Tun,
        LegacyLayoutKind::Selection,
        LegacyLayoutKind::LegacyLimits,
        LegacyLayoutKind::MaterialsDirectory,
        LegacyLayoutKind::StateDirectory,
    ];
    snapshot.materials = vec![
        MaterialKind::NodeIdentityPublicKey,
        MaterialKind::NodeIdentitySigned,
        MaterialKind::CoreOperationalGrant,
        MaterialKind::StatusSignerGrant,
        MaterialKind::EdgeAccessRevokerGrant,
        MaterialKind::EnrollmentGrant,
        MaterialKind::NetworkPolicy,
        MaterialKind::CoreLsa,
        MaterialKind::IdentityPrivateKey,
    ];
    snapshot.runtime = vec![
        RuntimeStateKind::StateLedger,
        RuntimeStateKind::RevocationLedger,
    ];
    snapshot.security = Some(LegacySecurity {
        mode: LegacySecurityMode::E2eRequired,
        suite: LegacyCryptoSuite::Pq768,
    });
    snapshot
}

#[test]
fn versions_one_two_three_are_classified_and_v4_is_not_a_legacy_input() {
    for (version, expected, note) in [
        (1, LegacyVersion::V1, ReviewNote::V1LegacyLayout),
        (2, LegacyVersion::V2, ReviewNote::V2LegacyLayout),
        (3, LegacyVersion::V3, ReviewNote::V3MaterialsLayout),
    ] {
        let report = review(&LegacySnapshot::new(version)).unwrap();
        assert_eq!(report.source_version, expected);
        assert_eq!(expected.as_u8(), u8::try_from(version).unwrap());
        assert!(report.notes.contains(&note));
    }

    let error = review(&LegacySnapshot::new(4)).unwrap_err();
    assert_eq!(error, ReviewError::V4Downgrade);
    assert_eq!(error.as_str(), "E_MIGRATE_V4_DOWNGRADE");
    assert_eq!(
        review(&LegacySnapshot::new(5)).unwrap_err(),
        ReviewError::UnsupportedVersion
    );
    assert_eq!(
        review(&LegacySnapshot::new(0)).unwrap_err(),
        ReviewError::UnsupportedVersion
    );
}

#[test]
fn v2_declarations_are_preserved_but_node_id_is_not_decoded_into_a_vip() {
    let report = review(&v2_edge()).unwrap();
    assert!(has(
        &report.preserved,
        ReasonCode::PreserveNetworkIdDeclaration
    ));
    assert!(has(
        &report.preserved,
        ReasonCode::PreserveOverlayPrefixDeclaration
    ));
    assert!(has(
        &report.preserved,
        ReasonCode::PreserveRoleClaimNotAuthority
    ));
    assert!(has(
        &report.preserved,
        ReasonCode::PreserveNodeIdDeclarationNotVip
    ));
    assert!(has(
        &report.preserved,
        ReasonCode::PreserveIdentityGenerationDeclaration
    ));

    let vip = entry(&report.preserved, ReviewObject::VipClaim);
    assert_eq!(
        vip.reason,
        ReasonCode::PreserveStaticClaimRequiresIssuerNetworkReview
    );
    assert_eq!(
        vip.candidate_use,
        CandidateUse::RequiresIssuerAndNetworkReview
    );
    assert!(report.notes.contains(&ReviewNote::NodeIdIsNotVip));

    // The report has no address/prefix values at all, and changing NodeID alone
    // does not change the static claim.
    let debug = format!("{report:?}");
    assert!(!debug.contains("10.20"));
    assert!(!debug.contains("10.20.3.7"));
    let mut changed_node_id = v2_edge();
    changed_node_id.identity.as_mut().unwrap().node_id = 1;
    assert_eq!(review(&changed_node_id).unwrap(), report);
}

#[test]
fn core_vip_and_edge_without_prefix_are_not_static_candidates() {
    let mut core = v2_edge();
    {
        let identity = core.identity.as_mut().unwrap();
        identity.role = LegacyRole::Core;
        identity.vip_octet = 1;
        identity.node_id = 0x0201;
    }
    let report = review(&core).unwrap();
    let vip = entry(&report.preserved, ReviewObject::VipClaim);
    assert_eq!(vip.reason, ReasonCode::PreserveVipDeclaration);
    assert_eq!(vip.candidate_use, CandidateUse::NotEligible);
    assert!(
        !report
            .notes
            .contains(&ReviewNote::StaticAddressRequiresIssuerNetworkReview)
    );

    let mut edge_without_prefix = v2_edge();
    edge_without_prefix.network.overlay_prefix = None;
    let report = review(&edge_without_prefix).unwrap();
    let vip = entry(&report.preserved, ReviewObject::VipClaim);
    assert_eq!(vip.reason, ReasonCode::PreserveVipDeclaration);
    assert_eq!(vip.candidate_use, CandidateUse::NotEligible);
    assert!(
        report
            .notes
            .contains(&ReviewNote::StaticClaimNeedsOverlayPrefix)
    );
}

#[test]
fn material_kinds_get_fixed_preserve_resign_and_not_import_classes() {
    let mut snapshot = LegacySnapshot::new(3);
    snapshot.materials = vec![
        MaterialKind::NodeIdentityPublicKey,
        MaterialKind::NodeIdentitySigned,
        MaterialKind::CoreOperationalGrant,
        MaterialKind::StatusSignerGrant,
        MaterialKind::EdgeAccessRevokerGrant,
        MaterialKind::EnrollmentGrant,
        MaterialKind::NetworkPolicy,
        MaterialKind::CoreLsa,
        MaterialKind::RootsBundle,
        MaterialKind::TlsCertificate,
        MaterialKind::StaticAddressAssignment,
        MaterialKind::IdentityPrivateKey,
        MaterialKind::WssPrivateKey,
        MaterialKind::NetworkRootPrivateKey,
        MaterialKind::OtherPrivateKey,
        MaterialKind::Unknown,
    ];
    let report = review(&snapshot).unwrap();

    assert!(has(
        &report.preserved,
        ReasonCode::PreserveLongTermIdentityDeclaration
    ));
    for (kind, reason) in [
        (
            MaterialKind::NodeIdentitySigned,
            ReasonCode::ResignIdentityNewNetworkScope,
        ),
        (
            MaterialKind::CoreOperationalGrant,
            ReasonCode::ResignCoreOperationalNewNetworkScope,
        ),
        (
            MaterialKind::StatusSignerGrant,
            ReasonCode::ResignStatusSignerNewNetworkScope,
        ),
        (
            MaterialKind::EdgeAccessRevokerGrant,
            ReasonCode::ResignEdgeAccessRevokerNewNetworkScope,
        ),
        (
            MaterialKind::EnrollmentGrant,
            ReasonCode::ResignEnrollmentNewNetworkScope,
        ),
        (
            MaterialKind::NetworkPolicy,
            ReasonCode::ResignNetworkPolicyNewNetworkScope,
        ),
    ] {
        assert_eq!(
            entry(&report.resign, ReviewObject::Material(kind)).reason,
            reason
        );
    }

    for (kind, reason) in [
        (MaterialKind::CoreLsa, ReasonCode::NotImportCoreLsa),
        (
            MaterialKind::RootsBundle,
            ReasonCode::NotImportLegacyTrustMaterial,
        ),
        (
            MaterialKind::TlsCertificate,
            ReasonCode::NotImportLegacyTlsMaterial,
        ),
        (MaterialKind::Unknown, ReasonCode::NotImportUnknownMaterial),
    ] {
        assert_eq!(
            entry(&report.not_migratable, ReviewObject::Material(kind)).reason,
            reason
        );
    }
    for kind in [
        MaterialKind::IdentityPrivateKey,
        MaterialKind::WssPrivateKey,
        MaterialKind::NetworkRootPrivateKey,
        MaterialKind::OtherPrivateKey,
    ] {
        assert_eq!(
            entry(&report.not_migratable, ReviewObject::Material(kind)).reason,
            ReasonCode::NotImportPrivateKey
        );
    }

    let static_claim = entry(
        &report.preserved,
        ReviewObject::Material(MaterialKind::StaticAddressAssignment),
    );
    assert_eq!(
        static_claim.reason,
        ReasonCode::PreserveStaticClaimRequiresIssuerNetworkReview
    );
    assert_eq!(
        static_claim.candidate_use,
        CandidateUse::RequiresIssuerAndNetworkReview
    );
    assert!(report.notes.contains(&ReviewNote::PrivateKeysNeverRead));
    assert!(
        report
            .notes
            .contains(&ReviewNote::TrustMaterialRequiresIndependentProvisioning)
    );
    assert!(
        report
            .notes
            .contains(&ReviewNote::TlsMaterialRequiresReissuance)
    );

    // No path, key filename, or caller-supplied text can appear in the report.
    let debug = format!("{report:?}");
    for canary in [
        "identity.key",
        "outer.key",
        "root.key",
        "CANARY-SECRET-PATH",
    ] {
        assert!(!debug.contains(canary));
    }
}

#[test]
fn layout_and_refused_features_are_explicit() {
    let mut snapshot = LegacySnapshot::new(2);
    snapshot.layout = vec![
        LegacyLayoutKind::Bootstrap,
        LegacyLayoutKind::Recovery,
        LegacyLayoutKind::Uplink,
        LegacyLayoutKind::Listener,
        LegacyLayoutKind::ListenerKind,
        LegacyLayoutKind::Neighbor,
        LegacyLayoutKind::Tun,
        LegacyLayoutKind::Selection,
        LegacyLayoutKind::LegacyLimits,
        LegacyLayoutKind::Dns,
        LegacyLayoutKind::Ipv6,
        LegacyLayoutKind::AdvertiseRoutes,
        LegacyLayoutKind::AcceptRoutes,
        LegacyLayoutKind::EdgeDirect,
        LegacyLayoutKind::AllowEdges,
        LegacyLayoutKind::DefaultRoute,
        LegacyLayoutKind::WssFallback,
        LegacyLayoutKind::IdentityKeyReference,
        LegacyLayoutKind::RootsReference,
        LegacyLayoutKind::StateDirectory,
        LegacyLayoutKind::MaterialsDirectory,
    ];
    snapshot.security = Some(LegacySecurity {
        mode: LegacySecurityMode::HopOnly,
        suite: LegacyCryptoSuite::Pq1024,
    });
    let report = review(&snapshot).unwrap();

    for reason in [
        ReasonCode::NotImportBootstrapTopology,
        ReasonCode::NotImportRecoveryTopology,
        ReasonCode::NotImportUplink,
        ReasonCode::NotImportListenerTopology,
        ReasonCode::NotImportListenerKind,
        ReasonCode::NotImportNeighborGraph,
        ReasonCode::NotImportTunLayout,
        ReasonCode::NotImportSelection,
        ReasonCode::NotImportLegacyLimits,
        ReasonCode::NotImportPrivateKeyReference,
        ReasonCode::NotImportTrustReference,
        ReasonCode::NotImportStateDirectory,
        ReasonCode::NotImportMaterialsDirectory,
    ] {
        assert!(has(&report.not_migratable, reason), "missing {reason:?}");
    }
    for reason in [
        ReasonCode::RefuseDns,
        ReasonCode::RefuseIpv6,
        ReasonCode::RefuseAdvertiseRoutes,
        ReasonCode::RefuseAcceptRoutes,
        ReasonCode::RefuseEdgeDirect,
        ReasonCode::RefuseAllowEdges,
        ReasonCode::RefuseDefaultRoute,
        ReasonCode::RefuseWssFallback,
        ReasonCode::RefuseHopOnlySecurity,
        ReasonCode::RefusePq1024,
    ] {
        assert!(has(&report.refused_features, reason), "missing {reason:?}");
    }

    let mut unrecognized = LegacySnapshot::new(2);
    unrecognized.security = Some(LegacySecurity {
        mode: LegacySecurityMode::Unrecognized,
        suite: LegacyCryptoSuite::Unrecognized,
    });
    let report = review(&unrecognized).unwrap();
    assert!(has(
        &report.refused_features,
        ReasonCode::RefuseUnrecognizedSecurityMode
    ));
    assert!(has(
        &report.refused_features,
        ReasonCode::RefuseUnrecognizedSecuritySuite
    ));
}

#[test]
fn runtime_state_is_not_imported_and_revocations_need_separate_audit() {
    let mut snapshot = LegacySnapshot::new(2);
    snapshot.runtime = vec![
        RuntimeStateKind::StateLedger,
        RuntimeStateKind::Session,
        RuntimeStateKind::Attachment,
        RuntimeStateKind::Lease,
        RuntimeStateKind::RevocationLedger,
        RuntimeStateKind::Randomness,
        RuntimeStateKind::SessionKey,
        RuntimeStateKind::Unknown,
    ];
    let report = review(&snapshot).unwrap();
    for (kind, reason) in [
        (
            RuntimeStateKind::StateLedger,
            ReasonCode::NotImportStateLedger,
        ),
        (RuntimeStateKind::Session, ReasonCode::NotImportSessionState),
        (
            RuntimeStateKind::Attachment,
            ReasonCode::NotImportAttachmentState,
        ),
        (RuntimeStateKind::Lease, ReasonCode::NotImportAddressLease),
        (
            RuntimeStateKind::RevocationLedger,
            ReasonCode::NotImportRevocationLedger,
        ),
        (
            RuntimeStateKind::Randomness,
            ReasonCode::NotImportRandomness,
        ),
        (
            RuntimeStateKind::SessionKey,
            ReasonCode::NotImportSessionKey,
        ),
        (
            RuntimeStateKind::Unknown,
            ReasonCode::NotImportUnknownRuntimeState,
        ),
    ] {
        assert_eq!(
            entry(&report.not_migratable, ReviewObject::Runtime(kind)).reason,
            reason
        );
    }
    assert!(
        report
            .notes
            .contains(&ReviewNote::HistoricRevocationsRequireVerifiedAudit)
    );
    assert!(
        report
            .notes
            .contains(&ReviewNote::LegacyRuntimeStateNotImported)
    );
    assert!(
        !report
            .preserved
            .iter()
            .any(|entry| entry.object == ReviewObject::Runtime(RuntimeStateKind::RevocationLedger))
    );
}

#[test]
fn unknown_legacy_fields_are_a_count_not_a_name() {
    let mut snapshot = LegacySnapshot::new(2);
    snapshot.unknown_fields = 3;
    let report = review(&snapshot).unwrap();
    assert_eq!(
        entry(&report.not_migratable, ReviewObject::UnknownLegacyFields).reason,
        ReasonCode::NotImportUnknownLegacyFields
    );
    assert!(
        report
            .notes
            .contains(&ReviewNote::UnknownLegacyFieldCount(3))
    );
    let debug = format!("{report:?}");
    assert!(!debug.contains("CANARY_FIELD_NAME"));
    assert!(!debug.contains("CANARY-PATH"));
}

#[test]
fn v3_uses_material_kinds_and_marks_missing_material_facts() {
    let report = review(&v3_core()).unwrap();
    assert_eq!(report.source_version, LegacyVersion::V3);
    assert!(report.notes.contains(&ReviewNote::V3MaterialsLayout));
    assert!(has(
        &report.preserved,
        ReasonCode::PreserveLongTermIdentityDeclaration
    ));
    assert!(
        report
            .notes
            .contains(&ReviewNote::NetworkIdRequiresVerifiedMaterialReview)
    );
    assert!(
        report
            .notes
            .contains(&ReviewNote::IdentitySlotRequiresVerifiedMaterialReview)
    );
    assert_eq!(
        entry(
            &report.resign,
            ReviewObject::Material(MaterialKind::CoreOperationalGrant)
        )
        .reason,
        ReasonCode::ResignCoreOperationalNewNetworkScope
    );
    for reason in [
        ReasonCode::NotImportBootstrapTopology,
        ReasonCode::NotImportRecoveryTopology,
        ReasonCode::NotImportListenerTopology,
        ReasonCode::NotImportListenerKind,
        ReasonCode::NotImportNeighborGraph,
        ReasonCode::NotImportTunLayout,
        ReasonCode::NotImportSelection,
        ReasonCode::NotImportLegacyLimits,
        ReasonCode::NotImportMaterialsDirectory,
        ReasonCode::NotImportStateDirectory,
        ReasonCode::NotImportCoreLsa,
        ReasonCode::NotImportPrivateKey,
        ReasonCode::NotImportStateLedger,
        ReasonCode::NotImportRevocationLedger,
    ] {
        assert!(has(&report.not_migratable, reason), "missing {reason:?}");
    }
}

#[test]
fn bounds_invalid_values_and_v4_precedence_are_explicit() {
    let mut oversized_layout = LegacySnapshot::new(2);
    oversized_layout.layout = vec![LegacyLayoutKind::Dns; MAX_LAYOUT_KINDS + 1];
    assert_eq!(
        review(&oversized_layout).unwrap_err(),
        ReviewError::TooManyLayoutKinds
    );

    let mut oversized_materials = LegacySnapshot::new(2);
    oversized_materials.materials = vec![MaterialKind::Unknown; MAX_MATERIAL_KINDS + 1];
    assert_eq!(
        review(&oversized_materials).unwrap_err(),
        ReviewError::TooManyMaterialKinds
    );

    let mut oversized_runtime = LegacySnapshot::new(2);
    oversized_runtime.runtime = vec![RuntimeStateKind::Unknown; MAX_RUNTIME_STATES + 1];
    assert_eq!(
        review(&oversized_runtime).unwrap_err(),
        ReviewError::TooManyRuntimeStates
    );

    let mut oversized_unknown = LegacySnapshot::new(2);
    oversized_unknown.unknown_fields = MAX_UNKNOWN_FIELDS + 1;
    assert_eq!(
        review(&oversized_unknown).unwrap_err(),
        ReviewError::TooManyUnknownFields
    );

    let mut invalid_identity = v2_edge();
    invalid_identity.identity.as_mut().unwrap().home_core_id = 0;
    assert_eq!(
        review(&invalid_identity).unwrap_err(),
        ReviewError::InvalidIdentity
    );

    let mut invalid_prefix = v2_edge();
    invalid_prefix.network.overlay_prefix = Some([8, 8]);
    assert_eq!(
        review(&invalid_prefix).unwrap_err(),
        ReviewError::InvalidOverlayPrefix
    );

    // Version classification is checked before any bound, so v4 can never be
    // smuggled in as a "legacy" document with a large report.
    let mut v4 = LegacySnapshot::new(4);
    v4.layout = vec![LegacyLayoutKind::Dns; MAX_LAYOUT_KINDS + 1];
    assert_eq!(review(&v4).unwrap_err(), ReviewError::V4Downgrade);
}

#[test]
fn report_is_sorted_deduplicated_and_never_claims_side_effects() {
    let mut snapshot = LegacySnapshot::new(2);
    snapshot.layout = vec![LegacyLayoutKind::Dns, LegacyLayoutKind::Dns];
    snapshot.materials = vec![MaterialKind::Unknown, MaterialKind::Unknown];
    snapshot.runtime = vec![RuntimeStateKind::Session, RuntimeStateKind::Session];
    let report = review(&snapshot).unwrap();
    assert_eq!(count(&report.refused_features, ReasonCode::RefuseDns), 1);
    assert_eq!(
        count(&report.not_migratable, ReasonCode::NotImportUnknownMaterial),
        1
    );
    assert_eq!(
        count(&report.not_migratable, ReasonCode::NotImportSessionState),
        1
    );
    for entries in [
        &report.preserved,
        &report.resign,
        &report.not_migratable,
        &report.refused_features,
    ] {
        assert!(entries.windows(2).all(|pair| pair[0] <= pair[1]));
    }
    assert!(report.notes.windows(2).all(|pair| pair[0] <= pair[1]));
    const {
        assert!(!ReviewReport::APPLIED);
        assert!(!ReviewReport::ACTIVATED);
        assert!(!ReviewReport::VERIFIED);
        assert!(!ReviewReport::CANDIDATE_RENDERED);
    }
    assert!(report.notes.contains(&ReviewNote::CandidateNotRendered));
    assert!(report.notes.contains(&ReviewNote::NoRuntimeStarted));
    assert!(
        report
            .notes
            .contains(&ReviewNote::PreservedDeclarationsRemainUnverified)
    );
    assert!(
        report
            .notes
            .contains(&ReviewNote::IdentityContinuityNotPromised)
    );
}

#[test]
fn reason_code_strings_are_the_stable_api() {
    assert_eq!(
        ReasonCode::PreserveStaticClaimRequiresIssuerNetworkReview.as_str(),
        "P_STATIC_CLAIM_REQUIRES_ISSUER_NETWORK_REVIEW"
    );
    assert_eq!(
        ReasonCode::NotImportPrivateKey.as_str(),
        "N_PRIVATE_KEY_NEVER_READ"
    );
    assert_eq!(
        ReasonCode::NotImportRevocationLedger.as_str(),
        "N_REVOCATION_LEDGER_NOT_IMPORTED"
    );
    assert_eq!(
        ReasonCode::RefuseHopOnlySecurity.as_str(),
        "X_HOP_ONLY_SECURITY"
    );
    assert_eq!(
        ReviewNote::HistoricRevocationsRequireVerifiedAudit.as_str(),
        "N_HISTORIC_REVOCATIONS_REQUIRE_VERIFIED_AUDIT"
    );
    assert_eq!(ReviewError::V4Downgrade.as_str(), "E_MIGRATE_V4_DOWNGRADE");
}
