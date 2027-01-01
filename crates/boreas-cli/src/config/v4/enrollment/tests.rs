//! Boundary tests for [`super`].
//!
//! These tests exercise only the CLI admission boundary. They never open a
//! journal, never build a real CSR, never verify proof of possession, and
//! never mark anything delivered. The PKI one-time invite consumption and
//! durable prepare/commit behavior is owned by
//! `boreas_pki::enrollment` and its own tests; this file pins only the
//! typed refusals this boundary is responsible for.

use super::{
    ENROLLMENT_TTL_MAX_SECONDS, ENROLLMENT_TTL_MIN_SECONDS, EnrollmentAdmitError,
    MAX_ENROLL_REQUEST_BYTES, OnlineEnrollmentPolicy,
};
use crate::config::v4::model::{
    Addressing, Body, Config, Core, Enrollment, EnrollmentMode, Grant, Limits, NetworkId,
    PublicBlob, Role, Routing, Secret, Trust,
};
use crate::config::v4::schema::ENROLLMENT_CSR_POP_MLDSA65_PKCS10;
use boreas_pki::enrollment::CsrPolicy;
use std::path::Path;

fn online_enrollment() -> Enrollment {
    Enrollment {
        enabled: true,
        mode: EnrollmentMode::Online,
        state: Some("enrollment.journal".to_owned()),
        csr_pop: Some(ENROLLMENT_CSR_POP_MLDSA65_PKCS10.to_owned()),
        identity_ttl_seconds: Some(3600),
    }
}

fn core_config(enrollment: Enrollment, grant: bool) -> Config {
    Config {
        business: crate::config::v4::model::BusinessConfig::default(),
        role: Role::Core,
        instance: "test-core".to_owned(),
        wss_ping_interval: None,
        direct_ping_interval: None,
        trust: Trust {
            network: NetworkId::from_octets([0x42; 16]),
            root_pin: PublicBlob::from_validated("test-pin".to_owned()),
            policy: PublicBlob::from_validated("test-policy".to_owned()),
        },
        hop: None,
        control: None,
        routing: Routing::default(),
        body: Body::Core(Core {
            private: Secret::from_validated("test-private".to_owned()),
            certificate: None,
            root_grant: Grant::from_validated("test-root-grant".to_owned()),
            revocation_grant: Grant::from_validated("test-revocation-grant".to_owned()),
            enrollment_grant: grant
                .then(|| Grant::from_validated("test-enrollment-grant".to_owned())),
            listeners: Vec::new(),
            addressing: Addressing::default(),
            enrollment,
            limits: Limits::default(),
        }),
    }
}

fn online_config() -> Config {
    core_config(online_enrollment(), true)
}

fn admit_error(config: &Config) -> EnrollmentAdmitError {
    OnlineEnrollmentPolicy::from_config(config).expect_err("policy must be refused")
}

#[test]
fn csr_pop_closed_set_has_exactly_the_ml_dsa65_pkcs10_value() {
    assert_eq!(ENROLLMENT_CSR_POP_MLDSA65_PKCS10, "mldsa65-pkcs10");
}

#[test]
fn policy_accepts_only_a_fully_online_core() {
    let policy = OnlineEnrollmentPolicy::from_config(&online_config())
        .expect("online core must be accepted");
    assert_eq!(policy.journal_name(), "enrollment.journal");
    assert_eq!(policy.csr_pop(), ENROLLMENT_CSR_POP_MLDSA65_PKCS10);
    assert_eq!(policy.identity_ttl_us(), 3600 * 1_000_000);
    // The constructor never rewrites the opt-in to any other value.
    assert_eq!(policy.csr_pop(), "mldsa65-pkcs10");
}

#[test]
fn disabled_enrollment_returns_not_online() {
    let disabled = core_config(Enrollment::default(), false);
    let error = admit_error(&disabled);
    assert_eq!(error.code(), "E_ENROLL_NOT_ONLINE");
}

#[test]
fn half_present_online_fields_are_refused() {
    let mut enrollment = online_enrollment();
    enrollment.state = None;
    assert_eq!(
        admit_error(&core_config(enrollment, true)).code(),
        "E_ENROLL_INPUT"
    );
    let mut missing_pop = online_enrollment();
    missing_pop.csr_pop = None;
    assert_eq!(
        admit_error(&core_config(missing_pop, true)).code(),
        "E_ENROLL_INPUT"
    );
    let mut missing_ttl = online_enrollment();
    missing_ttl.identity_ttl_seconds = None;
    assert_eq!(
        admit_error(&core_config(missing_ttl, true)).code(),
        "E_ENROLL_INPUT"
    );
}

#[test]
fn missing_grant_returns_not_online() {
    let error = admit_error(&core_config(online_enrollment(), false));
    assert_eq!(error.code(), "E_ENROLL_NOT_ONLINE");
}

#[test]
fn other_csr_pop_values_are_rejected_not_rewritten() {
    // Closed set: the retired OID string, near-miss spellings and the empty
    // value are all refused, never rewritten to the ML-DSA-65 opt-in.
    for value in [
        "1.3.6.1.4.1.55555.1.1",
        "ed25519",
        "mldsa65",
        "MLDSA65-PKCS10",
        "",
    ] {
        let mut other = online_enrollment();
        other.csr_pop = Some(value.to_owned());
        assert_eq!(
            admit_error(&core_config(other, true)).code(),
            "E_ENROLL_CSR_POLICY",
            "csr-pop {value:?} must be refused"
        );
    }
}

#[test]
fn ttl_bounds_and_overflow_are_refused() {
    for ttl in [
        ENROLLMENT_TTL_MIN_SECONDS - 1,
        ENROLLMENT_TTL_MAX_SECONDS + 1,
        u64::MAX,
    ] {
        let mut candidate = online_enrollment();
        candidate.identity_ttl_seconds = Some(ttl);
        assert_eq!(
            admit_error(&core_config(candidate, true)).code(),
            "E_ENROLL_INPUT"
        );
    }
    for ttl in [ENROLLMENT_TTL_MIN_SECONDS, ENROLLMENT_TTL_MAX_SECONDS] {
        let mut candidate = online_enrollment();
        candidate.identity_ttl_seconds = Some(ttl);
        let policy = OnlineEnrollmentPolicy::from_config(&core_config(candidate, true))
            .expect("boundary TTL must be accepted");
        assert_eq!(policy.identity_ttl_us(), ttl * 1_000_000);
    }
}

#[test]
fn journal_name_rejects_separators_and_parent_segments() {
    for name in ["../journal", "a/b", "a\\b", ".journal", "", "..", "a..b"] {
        let mut candidate = online_enrollment();
        candidate.state = Some(name.to_owned());
        // `a/b` and `a\b` are rejected by the name validator; `..` and
        // `a..b` are rejected by the `..` clause. None may become an open path.
        assert_eq!(
            admit_error(&core_config(candidate, true)).code(),
            "E_ENROLL_INPUT",
            "journal name {name:?} must be refused"
        );
    }
}

#[test]
fn journal_path_accepts_absolute_state_root_and_refuses_unsafe_paths() {
    let policy = OnlineEnrollmentPolicy::from_config(&online_config())
        .expect("online core must be accepted");
    // Production shape: absolute multi-component StateRoot
    // (`<install-base>/state/v4/<network>/<core|edge>/<instance>`).
    assert_eq!(
        policy
            .journal_path(Path::new(
                "/var/lib/boreas/state/v4/42424242424242424242424242424242/core/test-core"
            ))
            .expect("absolute multi-component state root"),
        Path::new("/var/lib/boreas/state/v4/42424242424242424242424242424242/core/test-core")
            .join("enrollment.journal")
    );
    assert_eq!(
        policy
            .journal_path(Path::new("/state"))
            .expect("single absolute component"),
        Path::new("/state").join("enrollment.journal")
    );
    for refused in [
        // relative
        Path::new("state"),
        Path::new("state/child"),
        Path::new(""),
        Path::new("."),
        // parent traversal
        Path::new("../state"),
        Path::new("/abs/../state"),
        Path::new("/abs/state/../"),
        Path::new("/.."),
        // dot components
        Path::new("./state"),
        Path::new("/abs/./state"),
        Path::new("/abs/state/."),
        // empty-Tail root
        Path::new("/"),
    ] {
        assert_eq!(
            policy
                .journal_path(refused)
                .expect_err("path must be refused")
                .code(),
            "E_ENROLL_INPUT",
            "state dir {refused:?} must be refused"
        );
    }
}

#[test]
fn csr_policy_only_permits_online_issuance_for_the_ml_dsa65_opt_in() {
    let policy = OnlineEnrollmentPolicy::from_config(&online_config())
        .expect("online core must be accepted");
    let csr_policy = policy
        .csr_policy()
        .expect("configured opt-in must build the ML-DSA-65 policy");
    assert!(csr_policy.permits_online_issuance());
    assert!(csr_policy.is_ml_dsa65_pkcs10());
    assert_eq!(csr_policy, CsrPolicy::ml_dsa65_pkcs10());
    // Default/disabled stays fail-closed.
    let disabled = CsrPolicy::disabled();
    assert!(!disabled.permits_online_issuance());
    assert!(!disabled.is_ml_dsa65_pkcs10());
}

#[test]
fn request_bound_is_the_only_outer_size_limit() {
    assert_eq!(MAX_ENROLL_REQUEST_BYTES, 24 * 1024);
}

#[test]
fn admit_error_codes_cover_every_variant() {
    use EnrollmentAdmitError as E;
    let cases = [
        (E::NotOnline, "E_ENROLL_NOT_ONLINE"),
        (E::CsrPolicyRejected, "E_ENROLL_CSR_POLICY"),
        (E::InvalidInput, "E_ENROLL_INPUT"),
        (E::NotProvisioned, "E_ENROLL_NOT_PROVISIONED"),
        (E::Closed, "E_ENROLL_CLOSED"),
        (E::InFlight, "E_ENROLL_IN_FLIGHT"),
        (E::Clock, "E_ENROLL_CLOCK"),
    ];
    for (error, code) in cases {
        assert_eq!(error.code(), code);
    }
    // The store variant shares one code regardless of the inner error so
    // callers never need `PartialEq` on `EnrollmentAdmitError`.
    assert_eq!(
        E::Store(boreas_pki::enrollment::EnrollmentError::InvalidCsr).code(),
        "E_ENROLL_STORE"
    );
}
