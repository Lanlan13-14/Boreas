//! Positive and negative schema tests. Pure: no file, no network, no crypto.
//!
//! Fixtures are obviously fake strings; none of them is a key, a password or an
//! encoding claim.

use super::super::model::{self, Body, EndpointKind, Role, Transport};
use super::{ConfigError, ErrorCode, parse_document};
use toml::Table;

const EDGE: &str = r#"
version = 4
endpoint = "direct://203.0.113.10:7443"

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
"#;

const CORE_DIRECT: &str = r#"
version = 4

[node]
role = "core"
private = "fixture-node-private"
root-grant = "fixture-root-grant"
revocation-grant = "fixture-revocation-grant"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"
"#;

const CORE_WSS: &str = r#"
version = 4

[node]
role = "core"
private = "fixture-node-private"
root-grant = "fixture-root-grant"
revocation-grant = "fixture-revocation-grant"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com/"
certificate-chain = "fixture-certificate-chain"
private-key = "fixture-private-key"
"#;

fn load(source: &str) -> Result<model::Config, ConfigError> {
    let table: Table = toml::from_str(source).expect("fixture must be valid TOML");
    parse_document(&table)
}

fn accepted(source: &str) -> model::Config {
    match load(source) {
        Ok(config) => config,
        Err(error) => panic!("expected acceptance, got {error}"),
    }
}

fn rejected(source: &str) -> ConfigError {
    match load(source) {
        Ok(_) => panic!("expected rejection"),
        Err(error) => error,
    }
}

fn edge(config: &model::Config) -> &model::Edge {
    match &config.body {
        Body::Edge(edge) => edge,
        Body::Core(_) => panic!("expected an Edge document"),
    }
}

fn core(config: &model::Config) -> &model::Core {
    match &config.body {
        Body::Core(core) => core,
        Body::Edge(_) => panic!("expected a Core document"),
    }
}

fn wss_listener(transport: &str, address: &str, advertise: &str) -> String {
    format!(
        "\n[[listen]]\ntransport = \"{transport}\"\naddress = \"{address}\"\nadvertise = \"{advertise}\"\ncertificate-chain = \"fixture-certificate-chain\"\nprivate-key = \"fixture-private-key\"\n"
    )
}

fn direct_ping_seconds(config: &model::Config) -> Option<u64> {
    config
        .direct_ping_interval
        .map(|interval| interval.seconds())
}

fn wss_ping_seconds(config: &model::Config) -> Option<u64> {
    config.wss_ping_interval.map(|interval| interval.seconds())
}

fn wss_edge_source() -> String {
    EDGE.replace("direct://203.0.113.10:7443", "wss://core.example.com/")
}

#[test]
fn edge_dynamic_minimal_is_accepted() {
    let config = accepted(EDGE);
    assert_eq!(config.role, Role::Edge);
    assert_eq!(config.instance, "default");
    let edge = edge(&config);
    assert_eq!(edge.endpoint.as_str(), "direct://203.0.113.10:7443");
    assert_eq!(edge.endpoint.kind(), EndpointKind::Direct);
    assert_eq!(edge.address, None);
    assert!(!config.routing.accept_overlay);
    assert!(config.routing.accept.is_empty());
    assert!(config.routing.advertise.is_empty());
}

#[test]
fn edge_static_differs_only_by_address() {
    let dynamic = accepted(EDGE);
    let static_source = EDGE.replace(
        "endpoint = \"direct://203.0.113.10:7443\"",
        "endpoint = \"direct://203.0.113.10:7443\"\naddress = \"10.20.1.8/32\"",
    );
    let fixed = accepted(&static_source);
    assert_eq!(
        edge(&fixed).address,
        Some(std::net::Ipv4Addr::new(10, 20, 1, 8))
    );
    assert_eq!(edge(&fixed).endpoint, edge(&dynamic).endpoint);
    assert_eq!(edge(&fixed).credential, edge(&dynamic).credential);
    assert_eq!(fixed.trust, dynamic.trust);
}

#[test]
fn edge_wss_root_path_is_accepted_and_canonicalized() {
    // Owned by V4Endpoint: `wss://host` canonicalizes to `wss://host/`.
    let source = EDGE.replace("direct://203.0.113.10:7443", "wss://core.example.com/");
    let config = accepted(&source);
    let endpoint = &edge(&config).endpoint;
    assert_eq!(endpoint.kind(), EndpointKind::Wss);
    assert_eq!(endpoint.as_str(), "wss://core.example.com/");
    assert!(!config.routing.accept_overlay);
}

#[test]
fn edge_routing_intent_is_optional_and_empty_by_default() {
    let config = accepted(EDGE);
    assert!(!config.routing.accept_overlay);
    assert!(config.routing.accept.is_empty());

    let explicit = format!(
        "{EDGE}\n[routing]\naccept-overlay = true\naccept = [\"192.168.10.0/24\"]\nadvertise = [\"192.168.2.0/24\"]\n"
    );
    let config = accepted(&explicit);
    assert!(config.routing.accept_overlay);
    assert_eq!(config.routing.accept.len(), 1);
    assert_eq!(config.routing.advertise.len(), 1);
    assert_eq!(config.routing.accept[0].to_string(), "192.168.10.0/24");
}

#[test]
fn edge_rejects_core_only_sections() {
    for section in [
        "[[listen]]\ntransport = \"direct\"\naddress = \"0.0.0.0:7443\"\nadvertise = \"direct://203.0.113.10:7443\"\n",
        "[addressing]\ndynamic = false\n",
        "[enrollment]\nenabled = false\n",
        "[limits]\nsessions = 8\n",
    ] {
        let source = format!("{EDGE}\n{section}");
        assert_eq!(rejected(&source).code, ErrorCode::RoleForbiddenSection);
    }
}

#[test]
fn shape_is_decided_by_presence_not_by_a_role_claim() {
    let both = format!("{EDGE}\n[node]\nrole = \"core\"\n");
    assert_eq!(rejected(&both).code, ErrorCode::RoleShapeConflict);

    let neither = "version = 4\n";
    assert_eq!(rejected(neither).code, ErrorCode::RoleShapeConflict);
}

#[test]
fn core_direct_only_is_accepted_with_defaults() {
    let config = accepted(CORE_DIRECT);
    assert_eq!(config.role, Role::Core);
    let core = core(&config);
    assert_eq!(core.listeners.len(), 1);
    assert_eq!(core.listeners[0].transport, Transport::Direct);
    assert!(core.listeners[0].tls.is_none());
    assert_eq!(core.listeners[0].bind.port(), 7443);
    assert!(!core.addressing.dynamic);
    assert!(core.addressing.pool.is_empty());
    assert!(core.addressing.statics.is_empty());
    assert!(!core.enrollment.enabled);
    assert!(core.enrollment_grant.is_none());
    assert_eq!(core.limits.sessions, model::DEFAULT_SESSIONS);
    assert_eq!(
        core.limits.streams_per_session,
        model::DEFAULT_STREAMS_PER_SESSION
    );
    assert_eq!(core.limits.buffer_bytes, model::DEFAULT_BUFFER_BYTES);
}

#[test]
fn core_wss_only_is_accepted_with_inline_material() {
    let config = accepted(CORE_WSS);
    let core = core(&config);
    assert_eq!(core.listeners.len(), 1);
    let listener = &core.listeners[0];
    assert_eq!(listener.transport, Transport::Wss);
    assert_eq!(listener.advertise.as_str(), "wss://core.example.com/");
    let tls = listener.tls.as_ref().expect("wss listener carries tls");
    assert_eq!(tls.certificate_chain.as_str(), "fixture-certificate-chain");
}

#[test]
fn ping_interval_defaults_follow_the_selected_transports() {
    // A Direct Edge selects Direct only.
    let direct_edge = accepted(EDGE);
    assert_eq!(direct_ping_seconds(&direct_edge), Some(120));
    assert_eq!(wss_ping_seconds(&direct_edge), None);

    // A WSS Edge selects WSS only.
    let wss_edge = accepted(&wss_edge_source());
    assert_eq!(wss_ping_seconds(&wss_edge), Some(120));
    assert_eq!(direct_ping_seconds(&wss_edge), None);

    // A Core can dial either transport, so both defaults are effective even
    // when its listeners use only one of them.
    for source in [CORE_DIRECT, CORE_WSS] {
        let config = accepted(source);
        assert_eq!(direct_ping_seconds(&config), Some(120));
        assert_eq!(wss_ping_seconds(&config), Some(120));
    }
}

#[test]
fn ping_intervals_accept_the_bounds_and_independent_nondefaults() {
    for seconds in [1u64, 30, 86_400] {
        let edge = wss_edge_source().replace(
            "version = 4",
            &format!("version = 4\nwss-ping-interval-seconds = {seconds}"),
        );
        let config = accepted(&edge);
        assert_eq!(wss_ping_seconds(&config), Some(seconds));
        assert_eq!(direct_ping_seconds(&config), None);

        let direct_edge = EDGE.replace(
            "version = 4",
            &format!("version = 4\ndirect-ping-interval-seconds = {seconds}"),
        );
        let config = accepted(&direct_edge);
        assert_eq!(direct_ping_seconds(&config), Some(seconds));
        assert_eq!(wss_ping_seconds(&config), None);
    }

    let independent = CORE_DIRECT.replace(
        "version = 4",
        "version = 4\ndirect-ping-interval-seconds = 30\nwss-ping-interval-seconds = 86400",
    );
    let config = accepted(&independent);
    assert_eq!(direct_ping_seconds(&config), Some(30));
    assert_eq!(wss_ping_seconds(&config), Some(86_400));

    // Changing one transport's value must not change the other's default.
    let direct_only = CORE_DIRECT.replace(
        "version = 4",
        "version = 4\ndirect-ping-interval-seconds = 30",
    );
    let config = accepted(&direct_only);
    assert_eq!(direct_ping_seconds(&config), Some(30));
    assert_eq!(wss_ping_seconds(&config), Some(120));

    let wss_only =
        CORE_DIRECT.replace("version = 4", "version = 4\nwss-ping-interval-seconds = 30");
    let config = accepted(&wss_only);
    assert_eq!(direct_ping_seconds(&config), Some(120));
    assert_eq!(wss_ping_seconds(&config), Some(30));
}

#[test]
fn ping_interval_bounds_are_owned_by_the_ws_type() {
    for value in ["0", "86401", "-1", "-86400"] {
        let wss_edge = wss_edge_source().replace(
            "version = 4",
            &format!("version = 4\nwss-ping-interval-seconds = {value}"),
        );
        let error = rejected(&wss_edge);
        assert_eq!(error.code, ErrorCode::Range, "wss value {value}");
        assert_eq!(error.path.to_string(), "wss-ping-interval-seconds");

        let direct_edge = EDGE.replace(
            "version = 4",
            &format!("version = 4\ndirect-ping-interval-seconds = {value}"),
        );
        let error = rejected(&direct_edge);
        assert_eq!(error.code, ErrorCode::Range, "direct value {value}");
        assert_eq!(error.path.to_string(), "direct-ping-interval-seconds");
    }

    for key in ["direct-ping-interval-seconds", "wss-ping-interval-seconds"] {
        let core = CORE_DIRECT.replace("version = 4", &format!("version = 4\n{key} = 0"));
        let error = rejected(&core);
        assert_eq!(error.code, ErrorCode::Range, "core key {key}");
        assert_eq!(error.path.to_string(), key);
    }
}

#[test]
fn ping_interval_type_mismatch_is_reported_at_the_exact_key_path() {
    for literal in ["\"30\"", "30.0", "true"] {
        let wss_edge = wss_edge_source().replace(
            "version = 4",
            &format!("version = 4\nwss-ping-interval-seconds = {literal}"),
        );
        let error = rejected(&wss_edge);
        assert_eq!(error.code, ErrorCode::TypeMismatch, "wss literal {literal}");
        assert_eq!(error.path.to_string(), "wss-ping-interval-seconds");

        let direct_edge = EDGE.replace(
            "version = 4",
            &format!("version = 4\ndirect-ping-interval-seconds = {literal}"),
        );
        let error = rejected(&direct_edge);
        assert_eq!(
            error.code,
            ErrorCode::TypeMismatch,
            "direct literal {literal}"
        );
        assert_eq!(error.path.to_string(), "direct-ping-interval-seconds");
    }
}

#[test]
fn wrong_transport_ping_interval_is_refused_instead_of_ignored() {
    let direct_edge_with_wss =
        EDGE.replace("version = 4", "version = 4\nwss-ping-interval-seconds = 30");
    let error = rejected(&direct_edge_with_wss);
    assert_eq!(error.code, ErrorCode::WsKeepaliveScope);
    assert_eq!(error.path.to_string(), "wss-ping-interval-seconds");

    let wss_edge_with_direct = wss_edge_source().replace(
        "version = 4",
        "version = 4\ndirect-ping-interval-seconds = 30",
    );
    let error = rejected(&wss_edge_with_direct);
    assert_eq!(error.code, ErrorCode::DirectKeepaliveScope);
    assert_eq!(error.path.to_string(), "direct-ping-interval-seconds");
}

#[test]
fn the_retired_keepalive_key_is_not_an_alias() {
    let edge = EDGE.replace("version = 4", "version = 4\nws-keepalive-seconds = 120");
    assert_eq!(rejected(&edge).code, ErrorCode::UnknownField);

    let core = CORE_DIRECT.replace("version = 4", "version = 4\nws-keepalive-seconds = 120");
    assert_eq!(rejected(&core).code, ErrorCode::UnknownField);
}

#[test]
fn credential_certificate_is_optional_and_bounded() {
    let edge_source = EDGE.replace(
        "private = \"fixture-credential-not-a-real-key\"",
        "private = \"fixture-credential-not-a-real-key\"\ncertificate = \"fixture-edge-certificate\"",
    );
    let edge_config = accepted(&edge_source);
    assert_eq!(
        edge(&edge_config)
            .certificate
            .as_ref()
            .map(model::PublicBlob::as_str),
        Some("fixture-edge-certificate")
    );

    let core_source = CORE_DIRECT.replace(
        "private = \"fixture-node-private\"",
        "private = \"fixture-node-private\"\ncertificate = \"fixture-core-certificate\"",
    );
    let core_config = accepted(&core_source);
    assert_eq!(
        core(&core_config)
            .certificate
            .as_ref()
            .map(model::PublicBlob::as_str),
        Some("fixture-core-certificate")
    );

    let oversized = "x".repeat(model::TLS_CERTIFICATE_CHAIN_MAX + 1);
    let invalid = EDGE.replace(
        "private = \"fixture-credential-not-a-real-key\"",
        &format!("private = \"fixture-credential-not-a-real-key\"\ncertificate = \"{oversized}\""),
    );
    assert_eq!(rejected(&invalid).code, ErrorCode::Range);
}

#[test]
fn legacy_ed25519_private_fields_are_rejected() {
    for (config, section, field) in [
        (CORE_DIRECT, "node", "operational-ed25519-private"),
        (EDGE, "credential", "device-ed25519-private"),
    ] {
        let header = format!("[{section}]\n");
        let source = config.replacen(&header, &format!("{header}{field} = \"obsolete\"\n"), 1);
        assert_ne!(source, config);
        assert_eq!(rejected(&source).code, ErrorCode::UnknownField);
    }
}

#[test]
fn hop_is_an_optional_string_integer_table() {
    let source = EDGE.replace(
        "[trust]",
        "[hop]\nroots = \"fixture-roots\"\ncore-id = 4\n[trust]",
    );
    let config = accepted(&source);
    let hop = config.hop.as_ref().expect("hop table");
    assert_eq!(
        hop.get("roots").and_then(toml::Value::as_str),
        Some("fixture-roots")
    );
    assert_eq!(
        hop.get("core-id").and_then(toml::Value::as_integer),
        Some(4)
    );

    let nested = EDGE.replace("[trust]", "[hop]\nroots = [1]\n[trust]");
    let error = rejected(&nested);
    assert_eq!(error.code, ErrorCode::TypeMismatch);
    assert_eq!(error.path.to_string(), "hop");

    let not_table = EDGE.replacen("[credential]", "hop = \"not-a-table\"\n[credential]", 1);
    let error = rejected(&not_table);
    assert_eq!(error.code, ErrorCode::TypeMismatch);
    assert_eq!(error.path.to_string(), "hop");
}

#[test]
fn core_dual_entry_is_accepted() {
    let source = format!(
        "{CORE_DIRECT}{}",
        wss_listener("wss", "0.0.0.0:443", "wss://core.example.com/")
    );
    let config = accepted(&source);
    let core = core(&config);
    assert_eq!(core.listeners.len(), 2);
    assert_eq!(core.listeners[0].transport, Transport::Direct);
    assert_eq!(core.listeners[1].transport, Transport::Wss);
    assert!(!config.routing.accept_overlay);
}

#[test]
fn core_requires_revocation_and_root_grants() {
    for (needle, path) in [
        (
            "revocation-grant = \"fixture-revocation-grant\"\n",
            "node.revocation-grant",
        ),
        ("root-grant = \"fixture-root-grant\"\n", "node.root-grant"),
    ] {
        let source = CORE_DIRECT.replace(needle, "");
        let error = rejected(&source);
        assert_eq!(error.code, ErrorCode::MissingField);
        assert_eq!(error.path.to_string(), path);
    }
}

#[test]
fn enrollment_grant_must_match_the_switch() {
    let enabled_without_grant = format!("{CORE_DIRECT}\n[enrollment]\nenabled = true\n");
    let error = rejected(&enabled_without_grant);
    assert_eq!(error.code, ErrorCode::MissingField);
    assert_eq!(error.path.to_string(), "node.enrollment-grant");

    let disabled_with_grant = CORE_DIRECT.replace(
        "revocation-grant = \"fixture-revocation-grant\"",
        "revocation-grant = \"fixture-revocation-grant\"\nenrollment-grant = \"fixture-enrollment-grant\"",
    );
    assert_eq!(rejected(&disabled_with_grant).code, ErrorCode::UnusedSecret);

    let enabled_with_grant = format!("{disabled_with_grant}\n[enrollment]\nenabled = true\n");
    let core_config = accepted(&enabled_with_grant);
    assert!(core(&core_config).enrollment.enabled);
    assert!(core(&core_config).enrollment_grant.is_some());
}

const ONLINE_ENROLLMENT: &str = "\n[enrollment]\nenabled = true\nmode = \"online\"\nstate = \"enrollment.journal\"\nidentity-ttl-seconds = 3600\n";

#[test]
fn online_enrollment_requires_the_closed_set_csr_pop_opt_in() {
    // Missing csr-pop is refused at the csr-pop field.
    let missing = format!("{CORE_DIRECT}{ONLINE_ENROLLMENT}");
    let error = rejected(&missing);
    assert_eq!(error.code, ErrorCode::EnumValue);
    assert_eq!(error.path.to_string(), "enrollment.csr-pop");

    // Any value outside the closed set is refused, including the retired OID value.
    for value in [
        "1.3.6.1.4.1.55555.1.1",
        "ed25519",
        "mldsa65",
        "MLDSA65-PKCS10",
        "",
    ] {
        let source = format!("{CORE_DIRECT}{ONLINE_ENROLLMENT}csr-pop = \"{value}\"\n");
        let error = rejected(&source);
        assert_eq!(error.code, ErrorCode::EnumValue, "csr-pop {value:?}");
        assert_eq!(error.path.to_string(), "enrollment.csr-pop");
    }

    // The single closed-set value is accepted and carried into the model.
    // Online mode also requires the enrollment grant to be present.
    let granted = CORE_DIRECT.replace(
        "revocation-grant = \"fixture-revocation-grant\"",
        "revocation-grant = \"fixture-revocation-grant\"\nenrollment-grant = \"fixture-enrollment-grant\"",
    );
    let source = format!("{granted}{ONLINE_ENROLLMENT}csr-pop = \"mldsa65-pkcs10\"\n");
    let config = accepted(&source);
    let enrollment = &core(&config).enrollment;
    assert!(enrollment.enabled);
    assert_eq!(enrollment.mode, model::EnrollmentMode::Online);
    assert_eq!(enrollment.csr_pop.as_deref(), Some("mldsa65-pkcs10"));
    assert!(enrollment.is_online());
}

#[test]
fn retired_csr_pop_oid_key_is_rejected_without_alias() {
    // Offline/disabled shape: the old key is an unknown field, not an alias.
    let disabled_old = format!(
        "{CORE_DIRECT}\n[enrollment]\nenabled = false\ncsr-pop-oid = \"1.3.6.1.4.1.55555.1.1\"\n"
    );
    assert_eq!(rejected(&disabled_old).code, ErrorCode::UnknownField);

    // Online shape with the old key instead of csr-pop is likewise refused.
    let online_old =
        format!("{CORE_DIRECT}{ONLINE_ENROLLMENT}csr-pop-oid = \"1.3.6.1.4.1.55555.1.1\"\n");
    assert_eq!(rejected(&online_old).code, ErrorCode::UnknownField);

    // Even alongside the new key, the old key does not become an alias.
    let both = format!(
        "{CORE_DIRECT}{ONLINE_ENROLLMENT}csr-pop = \"mldsa65-pkcs10\"\ncsr-pop-oid = \"1.3.6.1.4.1.55555.1.1\"\n"
    );
    assert_eq!(rejected(&both).code, ErrorCode::UnknownField);
}

#[test]
fn csr_pop_without_online_mode_is_refused() {
    // enabled = false with csr-pop set is an unused-secret tail.
    let disabled =
        format!("{CORE_DIRECT}\n[enrollment]\nenabled = false\ncsr-pop = \"mldsa65-pkcs10\"\n");
    assert_eq!(rejected(&disabled).code, ErrorCode::UnusedSecret);

    // enabled = true without mode = "online" with csr-pop set is refused at mode.
    let no_mode =
        format!("{CORE_DIRECT}\n[enrollment]\nenabled = true\ncsr-pop = \"mldsa65-pkcs10\"\n");
    let error = rejected(&no_mode);
    assert_eq!(error.code, ErrorCode::EnumValue);
    assert_eq!(error.path.to_string(), "enrollment.mode");
}

#[test]
fn listener_count_and_transport_uniqueness() {
    let none = CORE_DIRECT.replace(
        "[[listen]]\ntransport = \"direct\"\naddress = \"0.0.0.0:7443\"\nadvertise = \"direct://203.0.113.10:7443\"\n",
        "",
    );
    assert_eq!(rejected(&none).code, ErrorCode::ListenerCount);

    let three = format!(
        "{CORE_DIRECT}{}{}",
        wss_listener("wss", "0.0.0.0:443", "wss://core.example.com/"),
        "\n[[listen]]\ntransport = \"direct\"\naddress = \"0.0.0.0:7444\"\nadvertise = \"direct://203.0.113.10:7444\"\n",
    );
    assert_eq!(rejected(&three).code, ErrorCode::ListenerCount);

    let duplicate = format!(
        "{CORE_DIRECT}\n[[listen]]\ntransport = \"direct\"\naddress = \"0.0.0.0:7444\"\nadvertise = \"direct://203.0.113.10:7444\"\n",
    );
    assert_eq!(
        rejected(&duplicate).code,
        ErrorCode::ListenerDuplicateTransport
    );
}

#[test]
fn listener_fields_are_scoped_to_their_transport() {
    let direct_with_tls = CORE_DIRECT.replace(
        "advertise = \"direct://203.0.113.10:7443\"",
        "advertise = \"direct://203.0.113.10:7443\"\ncertificate-chain = \"fixture-chain\"\nprivate-key = \"fixture-key\"",
    );
    assert_eq!(
        rejected(&direct_with_tls).code,
        ErrorCode::ListenerFieldScope
    );

    let wss_missing_key = CORE_WSS.replace("private-key = \"fixture-private-key\"\n", "");
    assert_eq!(
        rejected(&wss_missing_key).code,
        ErrorCode::ListenerCredentialPair
    );

    let wss_missing_chain =
        CORE_WSS.replace("certificate-chain = \"fixture-certificate-chain\"\n", "");
    assert_eq!(
        rejected(&wss_missing_chain).code,
        ErrorCode::ListenerCredentialPair
    );

    let direct_with_fallback = CORE_DIRECT.replace(
        "advertise = \"direct://203.0.113.10:7443\"",
        "advertise = \"direct://203.0.113.10:7443\"\nfallback-page = true",
    );
    assert_eq!(
        rejected(&direct_with_fallback).code,
        ErrorCode::ListenerFieldScope
    );
}

#[test]
fn random_path_is_pending_and_never_a_behaviour_claim() {
    let pending = CORE_WSS.replace(
        "private-key = \"fixture-private-key\"",
        "private-key = \"fixture-private-key\"\nrandom-path = true",
    );
    let error = rejected(&pending);
    assert_eq!(error.code, ErrorCode::PendingFeature);
    assert_eq!(error.path.to_string(), "listen[0].random-path");

    let explicit_false = CORE_WSS.replace(
        "private-key = \"fixture-private-key\"",
        "private-key = \"fixture-private-key\"\nrandom-path = false",
    );
    assert_eq!(accepted(&explicit_false).role, Role::Core);

    let on_direct = CORE_DIRECT.replace(
        "advertise = \"direct://203.0.113.10:7443\"",
        "advertise = \"direct://203.0.113.10:7443\"\nrandom-path = false",
    );
    assert_eq!(rejected(&on_direct).code, ErrorCode::ListenerFieldScope);
}

#[test]
fn bind_addresses_are_literal_and_conservatively_disjoint() {
    let port_zero = CORE_DIRECT.replace("0.0.0.0:7443", "0.0.0.0:0");
    assert_eq!(rejected(&port_zero).code, ErrorCode::ListenerBindInvalid);

    let hostname = CORE_DIRECT.replace("0.0.0.0:7443", "core.example.com:7443");
    assert_eq!(rejected(&hostname).code, ErrorCode::ListenerBindInvalid);

    let multicast = CORE_DIRECT.replace("0.0.0.0:7443", "239.1.1.1:7443");
    assert_eq!(rejected(&multicast).code, ErrorCode::ListenerBindInvalid);

    let same_socket = format!(
        "{CORE_DIRECT}{}",
        wss_listener("wss", "0.0.0.0:7443", "wss://core.example.com/"),
    );
    assert_eq!(
        rejected(&same_socket).code,
        ErrorCode::ListenerBindDuplicate
    );

    let cross_family_443 = format!(
        "{}{}",
        CORE_DIRECT
            .replace("0.0.0.0:7443", "0.0.0.0:443")
            .replace("direct://203.0.113.10:7443", "direct://203.0.113.10:443"),
        wss_listener("wss", "[::]:443", "wss://core.example.com/"),
    );
    assert_eq!(
        rejected(&cross_family_443).code,
        ErrorCode::ListenerBindOverlapUnproven
    );

    let wildcard_vs_specific = format!(
        "{}{}",
        CORE_DIRECT
            .replace("0.0.0.0:7443", "0.0.0.0:443")
            .replace("direct://203.0.113.10:7443", "direct://203.0.113.10:443"),
        wss_listener("wss", "192.0.2.10:443", "wss://core.example.com/"),
    );
    assert_eq!(
        rejected(&wildcard_vs_specific).code,
        ErrorCode::ListenerBindOverlapUnproven
    );

    // Different ports are fine even when both are wildcards.
    let different_ports = format!(
        "{CORE_DIRECT}{}",
        wss_listener("wss", "0.0.0.0:443", "wss://core.example.com/"),
    );
    assert_eq!(accepted(&different_ports).role, Role::Core);
}

#[test]
fn advertise_scheme_must_match_transport() {
    let direct_with_wss_advertise =
        CORE_DIRECT.replace("direct://203.0.113.10:7443", "wss://core.example.com/");
    assert_eq!(
        rejected(&direct_with_wss_advertise).code,
        ErrorCode::EndpointAdvertiseMismatch
    );

    let wss_with_direct_advertise =
        CORE_WSS.replace("wss://core.example.com/", "direct://203.0.113.10:443");
    assert_eq!(
        rejected(&wss_with_direct_advertise).code,
        ErrorCode::EndpointAdvertiseMismatch
    );
}

#[test]
fn locator_rejections_are_classified_into_three_classes() {
    for (locator, code) in [
        (
            "tls://core.example.com:443",
            ErrorCode::EndpointUnsupportedScheme,
        ),
        (
            "DIRECT://203.0.113.10:7443",
            ErrorCode::EndpointUnsupportedScheme,
        ),
        (
            "ws://core.example.com/",
            ErrorCode::EndpointUnsupportedScheme,
        ),
        (
            "direct://core.example.com",
            ErrorCode::EndpointInvalidDirect,
        ),
        (
            "direct://core.example.com:7443/path",
            ErrorCode::EndpointInvalidDirect,
        ),
        (
            "direct://-bad.example.com:7443",
            ErrorCode::EndpointInvalidDirect,
        ),
        (
            "direct://bad..example.com:7443",
            ErrorCode::EndpointInvalidDirect,
        ),
        ("direct://0.0.0.0:7443", ErrorCode::EndpointInvalidDirect),
        ("direct://203.0.113.10:0", ErrorCode::EndpointInvalidDirect),
        ("direct://[fe80::1]:7443", ErrorCode::EndpointInvalidDirect),
        ("wss://core.example.com/?x=1", ErrorCode::EndpointInvalidWss),
        (
            "wss://core.example.com/#fragment",
            ErrorCode::EndpointInvalidWss,
        ),
        (
            "wss://user:pass@core.example.com/",
            ErrorCode::EndpointInvalidWss,
        ),
    ] {
        let source = CORE_DIRECT.replace("direct://203.0.113.10:7443", locator);
        let error = rejected(&source);
        assert_eq!(error.code, code, "locator {locator}");
        assert_eq!(error.path.to_string(), "listen[0].advertise");
    }
}

#[test]
fn locator_canonical_forms_are_owned_by_v4_endpoint() {
    // These assertions describe V4Endpoint's canonicalization rules. A failure
    // here is a locator-module change, not a schema change.
    // Direct domain locators: Edge endpoint AND Core advertise both accept
    // them (the bind `address` stays an IP literal on the Core side).
    let domain_edge = accepted(&EDGE.replace(
        "direct://203.0.113.10:7443",
        "direct://vpn.example.test:7443",
    ));
    assert_eq!(
        edge(&domain_edge).endpoint.as_str(),
        "direct://vpn.example.test:7443"
    );
    let domain_core = accepted(&CORE_DIRECT.replace(
        "direct://203.0.113.10:7443",
        "direct://vpn.example.test:7443",
    ));
    assert_eq!(
        core(&domain_core).listeners[0].advertise.as_str(),
        "direct://vpn.example.test:7443"
    );
    // A hostname listen.address is still refused: binds are local sockets.
    let bad_bind = CORE_DIRECT.replace(
        "address = \"0.0.0.0:7443\"",
        "address = \"vpn.example.test:7443\"",
    );
    assert!(matches!(
        rejected(&bad_bind).code,
        ErrorCode::ListenerBindInvalid | ErrorCode::CanonicalForm | ErrorCode::TypeMismatch
    ));

    let wss = accepted(&EDGE.replace("direct://203.0.113.10:7443", "wss://core.example.com"));
    assert_eq!(edge(&wss).endpoint.as_str(), "wss://core.example.com/");

    let mapped = accepted(&EDGE.replace(
        "direct://203.0.113.10:7443",
        "direct://[::ffff:192.0.2.1]:7443",
    ));
    assert_eq!(edge(&mapped).endpoint.as_str(), "direct://192.0.2.1:7443");

    let trailing = accepted(&EDGE.replace(
        "direct://203.0.113.10:7443",
        "wss://core.example.com/tunnel/",
    ));
    assert_eq!(
        edge(&trailing).endpoint.as_str(),
        "wss://core.example.com/tunnel/"
    );
}

#[test]
fn addressing_pool_and_static_rules() {
    let pool_without_dynamic =
        format!("{CORE_DIRECT}\n[addressing]\npool = [\"10.20.128.0/17\"]\n");
    assert_eq!(
        rejected(&pool_without_dynamic).code,
        ErrorCode::PoolRequiresDynamic
    );

    let dynamic_without_pool = format!("{CORE_DIRECT}\n[addressing]\ndynamic = true\n");
    let error = rejected(&dynamic_without_pool);
    assert_eq!(error.code, ErrorCode::MissingField);
    assert_eq!(error.path.to_string(), "addressing.pool");

    let non_canonical =
        format!("{CORE_DIRECT}\n[addressing]\ndynamic = true\npool = [\"10.20.1.8/17\"]\n");
    assert_eq!(rejected(&non_canonical).code, ErrorCode::PoolNotCanonical);

    let overlapping = format!(
        "{CORE_DIRECT}\n[addressing]\ndynamic = true\npool = [\"10.20.0.0/16\", \"10.20.1.0/24\"]\n"
    );
    assert_eq!(rejected(&overlapping).code, ErrorCode::PoolOverlap);

    let duplicate = format!(
        "{CORE_DIRECT}\n[addressing]\ndynamic = true\npool = [\"10.20.0.0/16\", \"10.20.0.0/16\"]\n"
    );
    assert_eq!(rejected(&duplicate).code, ErrorCode::PoolOverlap);

    let static_in_pool = format!(
        "{CORE_DIRECT}\n[addressing]\ndynamic = true\npool = [\"10.20.0.0/16\"]\nstatic = [\"10.20.1.8/32=edge-a\"]\n"
    );
    assert_eq!(rejected(&static_in_pool).code, ErrorCode::StaticInPool);

    let duplicate_address = format!(
        "{CORE_DIRECT}\n[addressing]\nstatic = [\"10.20.1.8/32=edge-a\", \"10.20.1.8/32=edge-b\"]\n"
    );
    assert_eq!(
        rejected(&duplicate_address).code,
        ErrorCode::StaticDuplicate
    );

    let duplicate_device = format!(
        "{CORE_DIRECT}\n[addressing]\nstatic = [\"10.20.1.8/32=edge-a\", \"10.20.1.9/32=edge-a\"]\n"
    );
    assert_eq!(rejected(&duplicate_device).code, ErrorCode::StaticDuplicate);

    let good = format!(
        "{CORE_DIRECT}\n[addressing]\ndynamic = true\npool = [\"10.20.128.0/17\"]\nstatic = [\"10.20.1.8/32=edge-a\"]\n"
    );
    let config = accepted(&good);
    let core = core(&config);
    assert!(core.addressing.dynamic);
    assert_eq!(core.addressing.pool.len(), 1);
    assert_eq!(core.addressing.statics.len(), 1);
    assert_eq!(core.addressing.statics[0].device.as_str(), "edge-a");
}

#[test]
fn static_address_must_be_a_canonical_host() {
    let not_host = format!("{CORE_DIRECT}\n[addressing]\nstatic = [\"10.20.1.0/24=edge-a\"]\n");
    assert_eq!(rejected(&not_host).code, ErrorCode::AddressNotHost32);

    for bad in [
        "0.0.0.0/32=edge-a",
        "10.20.1.256/32=edge-a",
        "10.20.01.8/32=edge-a",
        "10.20.1.8/32=Edge-A",
        "10.20.1.8/32=",
    ] {
        let source = format!("{CORE_DIRECT}\n[addressing]\nstatic = [\"{bad}\"]\n");
        let code = rejected(&source).code;
        assert!(
            code == ErrorCode::AddressInvalid || code == ErrorCode::CanonicalForm,
            "unexpected code {code:?} for {bad}"
        );
    }

    let edge_not_host = EDGE.replace(
        "endpoint = \"direct://203.0.113.10:7443\"",
        "endpoint = \"direct://203.0.113.10:7443\"\naddress = \"10.20.1.0/24\"",
    );
    assert_eq!(rejected(&edge_not_host).code, ErrorCode::AddressNotHost32);
}

#[test]
fn routing_refuses_default_route_and_non_canonical_prefixes() {
    let default_route = format!("{CORE_DIRECT}\n[routing]\nallow-default = true\n");
    let error = rejected(&default_route);
    assert_eq!(error.code, ErrorCode::DefaultRouteUnsupported);
    assert_eq!(error.path.to_string(), "routing.allow-default");

    let zero_prefix = format!("{CORE_DIRECT}\n[routing]\naccept = [\"0.0.0.0/0\"]\n");
    assert_eq!(rejected(&zero_prefix).code, ErrorCode::RoutePrefix);

    let host_bits = format!("{CORE_DIRECT}\n[routing]\naccept = [\"192.168.10.1/24\"]\n");
    assert_eq!(rejected(&host_bits).code, ErrorCode::RoutePrefix);

    let duplicate =
        format!("{CORE_DIRECT}\n[routing]\naccept = [\"192.168.10.0/24\", \"192.168.10.0/24\"]\n");
    assert_eq!(rejected(&duplicate).code, ErrorCode::RouteDuplicate);
}

#[test]
fn limits_bounds_are_enforced_and_public_streams_is_gone() {
    let streams_too_high = format!("{CORE_DIRECT}\n[limits]\nstreams-per-session = 65\n");
    assert_eq!(rejected(&streams_too_high).code, ErrorCode::Range);

    let sessions_zero = format!("{CORE_DIRECT}\n[limits]\nsessions = 0\n");
    assert_eq!(rejected(&sessions_zero).code, ErrorCode::Range);

    let sessions_too_high = format!("{CORE_DIRECT}\n[limits]\nsessions = 1025\n");
    assert_eq!(rejected(&sessions_too_high).code, ErrorCode::Range);

    let buffer_too_small = format!("{CORE_DIRECT}\n[limits]\nbuffer-bytes = 1048575\n");
    assert_eq!(rejected(&buffer_too_small).code, ErrorCode::Range);

    let buffer_too_large = format!("{CORE_DIRECT}\n[limits]\nbuffer-bytes = 268435457\n");
    assert_eq!(rejected(&buffer_too_large).code, ErrorCode::Range);

    // Not claimed at all: class A/B work is transactional today, so a public
    // stream counter must not be silently accepted.
    let public_streams = format!("{CORE_DIRECT}\n[limits]\npublic-streams = 8\n");
    assert_eq!(rejected(&public_streams).code, ErrorCode::UnknownField);

    let accepted_limits = format!(
        "{CORE_DIRECT}\n[limits]\nsessions = 8\nstreams-per-session = 8\nbuffer-bytes = 1048576\n"
    );
    let core_config = accepted(&accepted_limits);
    assert_eq!(core(&core_config).limits.sessions, 8);
    assert_eq!(core(&core_config).limits.streams_per_session, 8);
    assert_eq!(core(&core_config).limits.buffer_bytes, 1048576);
}

#[test]
fn version_matrix_is_strict() {
    let missing = EDGE.replace("version = 4\n", "");
    assert_eq!(rejected(&missing).code, ErrorCode::VersionMissing);

    let stringly = EDGE.replace("version = 4", "version = \"4\"");
    assert_eq!(rejected(&stringly).code, ErrorCode::VersionNotInteger);

    let legacy = EDGE.replace("version = 4", "version = 3");
    assert_eq!(rejected(&legacy).code, ErrorCode::VersionLegacy);

    let future = EDGE.replace("version = 4", "version = 5");
    assert_eq!(rejected(&future).code, ErrorCode::VersionUnsupported);
}

#[test]
fn wrong_toml_types_are_reported_as_type_mismatch() {
    let single_listen = CORE_DIRECT.replace("[[listen]]", "[listen]");
    assert_eq!(rejected(&single_listen).code, ErrorCode::TypeMismatch);

    let numeric_private = EDGE.replace(
        "private = \"fixture-credential-not-a-real-key\"",
        "private = 5",
    );
    assert_eq!(rejected(&numeric_private).code, ErrorCode::TypeMismatch);

    let numeric_prefix = format!("{CORE_DIRECT}\n[routing]\naccept = [1]\n");
    assert_eq!(rejected(&numeric_prefix).code, ErrorCode::TypeMismatch);

    let string_sessions = format!("{CORE_DIRECT}\n[limits]\nsessions = \"8\"\n");
    assert_eq!(rejected(&string_sessions).code, ErrorCode::TypeMismatch);

    let table_pool = format!("{CORE_DIRECT}\n[addressing]\ndynamic = true\n[addressing.pool]\n");
    assert_eq!(rejected(&table_pool).code, ErrorCode::TypeMismatch);
}

#[test]
fn unknown_fields_never_echo_key_names_or_values() {
    let source = EDGE
        .replace(
            "private = \"fixture-credential-not-a-real-key\"",
            "private = \"CANARY-SECRET-DO-NOT-ECHO-7f3a\"",
        )
        .replace("[trust]", "bogus-key = 1\n\n[trust]");
    let error = rejected(&source);
    assert_eq!(error.code, ErrorCode::UnknownField);
    assert_eq!(error.path.to_string(), "credential.*");
    let text = error.to_string();
    assert!(!text.contains("bogus"));
    assert!(!text.contains("CANARY"));
}

#[test]
fn secrets_are_bounded_but_never_shape_guessed() {
    let empty = EDGE.replace(
        "private = \"fixture-credential-not-a-real-key\"",
        "private = \"\"",
    );
    assert_eq!(rejected(&empty).code, ErrorCode::SecretEmpty);

    let huge = "x".repeat(model::PRIVATE_CREDENTIAL_MAX + 1);
    let too_long = EDGE.replace(
        "private = \"fixture-credential-not-a-real-key\"",
        &format!("private = \"{huge}\""),
    );
    assert_eq!(rejected(&too_long).code, ErrorCode::SecretTooLong);

    // A NUL cannot be embedded through a fixture without relying on a
    // parser-specific escape, so exercise the bounded-text helper directly. The
    // helper is private to the schema module; this child module may call it.
    let path = super::top("credential.private");
    let nul_error =
        super::checked_secret_text("fixture\u{0}key", path, model::PRIVATE_CREDENTIAL_MAX)
            .expect_err("NUL must be refused");
    assert_eq!(nul_error.code, ErrorCode::SecretNul);

    let control_error =
        super::checked_secret_text("fixture\u{7}key", path, model::PRIVATE_CREDENTIAL_MAX)
            .expect_err("C0 control must be refused");
    assert_eq!(control_error.code, ErrorCode::SecretControl);

    // PEM-shaped and path-shaped values are opaque: bounds and control characters
    // only, no guess about the encoding.
    let pem = CORE_WSS.replace(
        "private-key = \"fixture-private-key\"",
        "private-key = \"\"\"-----BEGIN PRIVATE KEY-----\\nnot-a-key\\n-----END PRIVATE KEY-----\\n\"\"\"",
    );
    assert_eq!(accepted(&pem).role, Role::Core);

    let path_shaped = EDGE.replace(
        "private = \"fixture-credential-not-a-real-key\"",
        "private = \"/etc/boreas/keys/identity.key\"",
    );
    assert_eq!(accepted(&path_shaped).role, Role::Edge);
}

#[test]
fn debug_output_is_redacted() {
    let config = accepted(EDGE);
    let text = format!("{config:?}");
    assert!(text.contains("Secret(<redacted>)"));
    assert!(!text.contains("fixture-credential-not-a-real-key"));

    let core_config = accepted(CORE_DIRECT);
    let text = format!("{core_config:?}");
    assert_eq!(text.matches("Grant(<redacted>)").count(), 2);
    assert!(!text.contains("fixture-root-grant"));
    assert!(!text.contains("fixture-revocation-grant"));
    assert!(!text.contains("fixture-node-private"));
}

#[test]
fn trust_fields_are_canonical_and_bounded() {
    let uppercase = EDGE.replace(
        "network = \"00112233445566778899aabbccddeeff\"",
        "network = \"00112233445566778899AABBCCDDEEFF\"",
    );
    assert_eq!(rejected(&uppercase).code, ErrorCode::CanonicalForm);

    let short = EDGE.replace(
        "network = \"00112233445566778899aabbccddeeff\"",
        "network = \"00112233\"",
    );
    assert_eq!(rejected(&short).code, ErrorCode::CanonicalForm);

    let multiline_pin = EDGE.replace(
        "root-pin = \"fixture-root-pin\"",
        "root-pin = \"\"\"line one\\nline two\"\"\"",
    );
    assert_eq!(rejected(&multiline_pin).code, ErrorCode::CanonicalForm);

    let empty_policy = EDGE.replace("policy = \"fixture-policy\"", "policy = \"\"");
    assert_eq!(rejected(&empty_policy).code, ErrorCode::Range);
}

#[test]
fn instance_is_optional_but_syntax_checked() {
    let with_instance = EDGE.replace("version = 4", "version = 4\ninstance = \"group-a\"");
    assert_eq!(accepted(&with_instance).instance, "group-a");

    for bad in [
        "\"Group-A\"",
        "\"-group\"",
        "\"has space\"",
        "\"\"",
        "\"0123456789012345678901234567890123\"",
    ] {
        let source = EDGE.replace("version = 4", &format!("version = 4\ninstance = {bad}"));
        assert_eq!(
            rejected(&source).code,
            ErrorCode::CanonicalForm,
            "instance {bad}"
        );
    }
}

#[test]
fn core_rejects_edge_only_fields() {
    let with_endpoint = CORE_DIRECT.replace(
        "version = 4",
        "version = 4\nendpoint = \"direct://203.0.113.10:7443\"",
    );
    assert_eq!(rejected(&with_endpoint).code, ErrorCode::RoleShapeConflict);

    let with_credential = format!("{CORE_DIRECT}\n[credential]\nprivate = \"fixture\"\n");
    assert_eq!(
        rejected(&with_credential).code,
        ErrorCode::RoleForbiddenSection
    );

    let wrong_role = CORE_DIRECT.replace("role = \"core\"", "role = \"edge\"");
    assert_eq!(rejected(&wrong_role).code, ErrorCode::EnumValue);

    let missing_role = CORE_DIRECT.replace("role = \"core\"\n", "");
    assert_eq!(rejected(&missing_role).code, ErrorCode::MissingField);
}

#[test]
fn unknown_hop_paths_and_overrides_are_rejected_by_the_static_schema() {
    let edge = EDGE.replace(
        "[trust]",
        "[hop]\ninclude = \"/etc/boreas/override.toml\"\n[trust]",
    );
    let error = rejected(&edge);
    assert_eq!(error.code, ErrorCode::UnknownField);
    assert_eq!(error.path.to_string(), "hop.*");
    assert!(!error.to_string().contains("override.toml"));

    let core = CORE_DIRECT.replace(
        "[trust]",
        "[hop]\nexternal-path = \"$BOREAS_CONFIG_DIR/next.toml\"\n[trust]",
    );
    let error = rejected(&core);
    assert_eq!(error.code, ErrorCode::UnknownField);
    assert_eq!(error.path.to_string(), "hop.*");
    assert!(!error.to_string().contains("BOREAS_CONFIG_DIR"));
}

#[test]
fn accepted_hop_key_sets_are_role_specific_and_share_all_supported_fields() {
    for key in super::EDGE_HOP_KEYS {
        let source = EDGE.replace("[trust]", &format!("[hop]\n{key} = \"fixture\"\n[trust]"));
        assert_eq!(accepted(&source).role, Role::Edge, "edge key {key}");
    }
    for key in super::CORE_HOP_KEYS {
        let source =
            CORE_DIRECT.replace("[trust]", &format!("[hop]\n{key} = \"fixture\"\n[trust]"));
        assert_eq!(accepted(&source).role, Role::Core, "core key {key}");
    }
    assert!(!super::EDGE_HOP_KEYS.contains(&"membership"));
    assert!(super::CORE_HOP_KEYS.contains(&"membership"));
}

#[test]
fn removed_concepts_are_refused_not_ignored() {
    for section in [
        "materials = \"/etc/boreas/materials\"",
        "[tun]\nname = \"boreas0\"",
    ] {
        let source = CORE_DIRECT.replace("version = 4", &format!("version = 4\n{section}"));
        assert_eq!(rejected(&source).code, ErrorCode::UnknownField);
    }

    let neighbor = format!(
        "{CORE_DIRECT}\n[[neighbors]]\nidentity = \"/etc/boreas/pins/core2.signed\"\nendpoints = [\"direct://192.0.2.2:7443\"]\n"
    );
    assert_eq!(rejected(&neighbor).code, ErrorCode::UnknownField);

    let listener_kind = CORE_DIRECT.replace(
        "transport = \"direct\"",
        "transport = \"direct\"\nkind = \"control\"",
    );
    assert_eq!(rejected(&listener_kind).code, ErrorCode::UnknownField);
}

// `[core.control]` contract of the pure schema. This phase enforces only the
// outer shape, the closed key space and the encoded-size bound: it never
// cryptographically validates the evidence, which is why the values below are
// opaque fixture strings and not signatures. The exact decoder
// (`material::control_evidence`) runs later and refuses a table that is not
// the signed schema.

#[test]
fn core_control_is_structural_only_and_stored_verbatim() {
    // The schema does not look into an evidence object, so a leaf that only
    // passes the structural shape is accepted and stored as written.
    let source = format!(
        "{CORE_DIRECT}\n[core.control]\nmanifest = \"x\"\nmanifest-mldsa65 = \"fixture-not-a-signature\"\n"
    );
    let config = accepted(&source);
    let control = config
        .control
        .as_ref()
        .expect("core.control must be stored");
    assert_eq!(
        control
            .table()
            .get("manifest")
            .and_then(toml::Value::as_str),
        Some("x")
    );
    assert_eq!(
        control.encoded_len(),
        toml::to_string(&toml::Value::Table(control.table().clone()))
            .expect("re-encode")
            .len()
    );
    assert!(control.encoded_len() <= model::CORE_CONTROL_MAX);

    // An empty table is structurally valid: the later evidence decoder is
    // what reports the missing objects, so the schema must keep it.
    let empty = accepted(&format!("{CORE_DIRECT}\n[core.control]\n"));
    assert!(empty.control.is_some());

    // Without the section a Core still parses and carries no evidence.
    assert!(accepted(CORE_DIRECT).control.is_none());
}

#[test]
fn core_control_accepts_every_listed_key_and_no_private_material() {
    // The contract is exactly ten top-level keys in schema order;
    // `peer-hops` sits between `status` and `peers`, and `relay-grants`
    // (optional, Task C) closes the set after `fence`.
    assert_eq!(
        super::CORE_CONTROL_KEYS,
        &[
            "manifest",
            "manifest-mldsa65",
            "grants",
            "revokers",
            "key-bindings",
            "status",
            "peer-hops",
            "peers",
            "fence",
            "relay-grants",
        ]
    );
    // Every key of the closed set is accepted at the schema phase...
    for key in super::CORE_CONTROL_KEYS {
        let source = CORE_DIRECT.replace(
            "[trust]",
            &format!("[core.control]\n{key} = \"fixture\"\n[trust]"),
        );
        let config = accepted(&source);
        assert!(config.control.is_some(), "key {key}");
    }
    // ...and the closed set is exactly the public evidence objects: no name
    // in it is a private key, so a signing key can never be read from here.
    assert!(!super::CORE_CONTROL_KEYS.contains(&"private"));
    assert!(!super::CORE_CONTROL_KEYS.contains(&"private-key"));
    for key in super::CORE_CONTROL_KEYS {
        assert!(
            !key.contains("private") && !key.contains("secret"),
            "key {key} must be public"
        );
    }

    // A private key under a private-looking name is an unknown field, refused
    // at the exact path and never echoed.
    for key in ["private", "private-key", "node"] {
        let source = CORE_DIRECT.replace(
            "[trust]",
            &format!("[core.control]\nmanifest = \"x\"\n{key} = \"CANARY-DO-NOT-ECHO\"\n[trust]"),
        );
        let error = rejected(&source);
        assert_eq!(error.code, ErrorCode::UnknownField, "key {key}");
        assert_eq!(error.path.to_string(), "core.control.*");
        let text = error.to_string();
        assert!(!text.contains(key));
        assert!(!text.contains("CANARY"));
    }
}

#[test]
fn core_control_unknown_nested_field_is_rejected_at_core_control() {
    let source = CORE_DIRECT.replace(
        "[trust]",
        "[core.control]\nmanifest = \"x\"\nbogus-evidence = \"fixture\"\n[trust]",
    );
    let error = rejected(&source);
    assert_eq!(error.code, ErrorCode::UnknownField);
    assert_eq!(error.path.to_string(), "core.control.*");
    assert!(!error.to_string().contains("bogus"));

    // The section itself is closed too: a sibling of `control` is unknown.
    let sibling = CORE_DIRECT.replace("[trust]", "[core]\ncontrol = {}\nbogus = 1\n[trust]");
    let error = rejected(&sibling);
    assert_eq!(error.code, ErrorCode::UnknownField);
    assert_eq!(error.path.to_string(), "core.*");
    assert!(!error.to_string().contains("bogus"));

    // Not a table: a type mismatch at the exact section path.
    let scalar = CORE_DIRECT.replace("[trust]", "[core]\ncontrol = \"fixture\"\n[trust]");
    let error = rejected(&scalar);
    assert_eq!(error.code, ErrorCode::TypeMismatch);
    assert_eq!(error.path.to_string(), "core.control");
}

#[test]
fn core_control_peer_hops_is_a_closed_parallel_array_at_schema_level() {
    // The schema stores the parallel arrays verbatim (order and pairing are
    // the decoder's contract) but still enforces the closed nested key space
    // and the table shape of every array element.
    let hop =
        "{ statement = \"fixture-statement\", ed25519 = \"fixture-ed\", mldsa65 = \"fixture-pq\" }";
    let source = CORE_DIRECT.replace(
        "[trust]",
        &format!(
            "[core.control]\nmanifest = \"x\"\npeer-hops = [{hop}]\npeers = [{{ identity = \"fixture-identity\", endpoints = \"fixture-endpoints\" }}]\n[trust]"
        ),
    );
    let config = accepted(&source);
    let control = config
        .control
        .as_ref()
        .expect("core.control must be stored");
    assert_eq!(
        control
            .table()
            .get("peer-hops")
            .and_then(toml::Value::as_array)
            .map(|values: &Vec<toml::Value>| values.len()),
        Some(1)
    );

    // A misspelled sibling of `peer-hops` is an unknown field, refused at the
    // exact path and never echoed.
    for key in ["peer-hop", "peer_hops", "hop", "core-hop"] {
        let source = CORE_DIRECT.replace(
            "[trust]",
            &format!("[core.control]\nmanifest = \"x\"\n{key} = \"CANARY-DO-NOT-ECHO\"\n[trust]"),
        );
        let error = rejected(&source);
        assert_eq!(error.code, ErrorCode::UnknownField, "key {key}");
        assert_eq!(error.path.to_string(), "core.control.*");
        assert!(!error.to_string().contains("CANARY"));
    }
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#[test]
fn signature_prefix_mirrors_material_decoder_prefix() {
    assert_eq!(
        super::SIGNATURE_BASE64_PREFIX,
        crate::config::v4::material::SIG_BASE64_PREFIX
    );
}

#[test]
fn biz_signature_accepts_compact_and_legacy_rejects_mixed() {
    // Legacy lowercase hex spelling (unchanged).
    assert_eq!(super::biz_signature("00ff").unwrap(), vec![0u8, 255]);
    // Compact spelling of the same bytes.
    assert_eq!(super::biz_signature("base64:AP8=").unwrap(), vec![0u8, 255]);
    assert_eq!(
        super::biz_signature("base64:AAAA").unwrap(),
        vec![0u8, 0, 0]
    );
    for invalid in [
        "base64:AP8",    // length not a multiple of four
        "base64:AP9=",   // non-zero pad bit ('9' = 61, low 2 bits set)
        "base64:AP8=\n", // whitespace
        "base64:00f",    // payload length not a multiple of four
        "Base64:AP8=",   // prefix is case-sensitive
        "00FF",          // legacy path stays lowercase-only
        "base64:",       // empty payload
    ] {
        assert!(
            super::biz_signature(invalid).is_none(),
            "accepted {invalid:?}"
        );
    }
}

#[test]
fn core_control_relay_grants_is_optional_structural_array() {
    // Absent key: stored document unchanged (legacy path).
    assert!(accepted(CORE_DIRECT).control.is_none());
    let entry = "{ grant = \"fixture-grant\", ed25519 = \"fixture-ed\", mldsa65 = \"fixture-pq\" }";
    let source = CORE_DIRECT.replace(
        "[trust]",
        &format!("[core.control]\nmanifest = \"x\"\nrelay-grants = [{entry}]\n[trust]"),
    );
    let config = accepted(&source);
    let control = config.control.as_ref().expect("stored");
    assert_eq!(
        control
            .table()
            .get("relay-grants")
            .and_then(toml::Value::as_array)
            .map(|v| v.len()),
        Some(1)
    );
    // Misspellings are unknown fields at the exact path, never echoed.
    for key in ["relay-grant", "relay_grants", "relays"] {
        let bad = CORE_DIRECT.replace(
            "[trust]",
            &format!("[core.control]\nmanifest = \"x\"\n{key} = \"CANARY\"\n[trust]"),
        );
        let error = rejected(&bad);
        assert_eq!(error.code, ErrorCode::UnknownField, "key {key}");
        assert_eq!(error.path.to_string(), "core.control.*");
        assert!(!error.to_string().contains("CANARY"));
    }
}

#[test]
fn top_level_control_and_edge_core_section_are_rejected() {
    // `control` is not a document key: it exists only inside `[core]`.
    for section in ["control = \"fixture\"", "[control]\nmanifest = \"x\""] {
        let source = CORE_DIRECT.replace("version = 4", &format!("version = 4\n{section}"));
        let error = rejected(&source);
        assert_eq!(error.code, ErrorCode::UnknownField, "{section}");
        assert_eq!(error.path.to_string(), "*", "{section}");
        assert!(!error.to_string().contains("control"));
    }

    // An Edge never carries control evidence: `[core]` is outside its keys.
    let edge = EDGE.replace("[trust]", "[core]\ncontrol = {}\n[trust]");
    let error = rejected(&edge);
    assert_eq!(error.code, ErrorCode::UnknownField);
    assert_eq!(error.path.to_string(), "*");
    assert!(accepted(EDGE).control.is_none());
}


#[test]
fn multi_domain_endpoints_and_listener_aliases_validate() {
    let base_edge = r#"
version = 4
endpoint = "wss://cn-cdn.example.com/tunnel"
endpoints = ["wss://global-cdn.example.com/tunnel", "wss://backup-cdn.example.com/tunnel"]

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
"#;
    let cfg = accepted(base_edge);
    assert_eq!(edge(&cfg).endpoints.len(), 2);
    assert_eq!(edge(&cfg).ordered_endpoints().len(), 3);

    let plan = super::super::plan::RuntimePlan::new(&cfg).unwrap();
    let all = plan.as_edge().unwrap().outgoing_all();
    let hosts: Vec<&str> = all
        .iter()
        .map(|e| match e {
            super::super::plan::Egress::Wss { endpoint, .. } => endpoint.url().host(),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(hosts, vec!["cn-cdn.example.com", "global-cdn.example.com", "backup-cdn.example.com"]);

    // Legacy single endpoint unchanged: endpoints empty, one candidate.
    let legacy = accepted(&EDGE.replace("direct://203.0.113.10:7443", "wss://single.example.com/tunnel"));
    assert!(edge(&legacy).endpoints.is_empty());

    // Mixed scheme refused.
    let mixed = base_edge.replace("wss://backup-cdn.example.com/tunnel", "direct://127.0.0.1:7443");
    assert_eq!(rejected(&mixed).code, ErrorCode::EndpointAdvertiseMismatch);

    // Duplicate refused.
    let dup = base_edge.replace("wss://backup-cdn.example.com/tunnel", "wss://cn-cdn.example.com/tunnel");
    assert_eq!(rejected(&dup).code, ErrorCode::EndpointAdvertiseMismatch);

    // Non-array refused.
    let scalar = base_edge.replace("[\"wss://global-cdn.example.com/tunnel\", \"wss://backup-cdn.example.com/tunnel\"]", "\"wss://x.example.com/tunnel\"");
    assert_eq!(rejected(&scalar).code, ErrorCode::CanonicalForm);

    // >8 total (1 primary + 8 extra = 9) refused.
    let many = (2..=9).map(|i| format!("\"wss://cdn{i}.example.com/tunnel\"")).collect::<Vec<_>>().join(", ");
    let over = base_edge.replace(
        "[\"wss://global-cdn.example.com/tunnel\", \"wss://backup-cdn.example.com/tunnel\"]",
        &format!("[{many}]"),
    );
    assert_eq!(rejected(&over).code, ErrorCode::Range);

    // Core listener advertise-aliases: same path+port accepted; different path refused.
    let good_core = CORE_WSS.replace(
        "advertise = \"wss://core.example.com/\"",
        "advertise = \"wss://cn-cdn.example.com/tunnel\"\nadvertise-aliases = [\"wss://global-cdn.example.com/tunnel\", \"wss://edge2.example.com/tunnel\"]",
    );
    let core_cfg = accepted(&good_core);
    match &core_cfg.body {
        Body::Core(c) => {
            assert_eq!(c.listeners[0].advertise_aliases.len(), 2);
            assert_eq!(c.listeners[0].ordered_advertises().len(), 3);
            assert_eq!(c.public_locators_matching(true).len(), 3);
        }
        _ => unreachable!(),
    }
    let bad_path = good_core.replace("wss://edge2.example.com/tunnel", "wss://edge2.example.com/other-path");
    assert_eq!(rejected(&bad_path).code, ErrorCode::EndpointAdvertiseMismatch);
}
