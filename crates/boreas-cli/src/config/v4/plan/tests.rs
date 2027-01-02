//! Pure plan tests: validated `toml::Table` in, typed transport plan out.
//!
//! No file, socket, name resolution, TLS, timer or identity is touched.
//! The plan carries local intervals only; verified-role activation is outside
//! this module and is deliberately not exercised here.

use super::super::model::{Config, Role, Transport};
use super::super::schema::parse_document;
use super::{PlanError, RuntimePlan};
use boreas_tunnel::v4_endpoint::V4Endpoint;
use boreas_tunnel::ws::WsKeepaliveInterval;
use toml::Table;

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
wss-ping-interval-seconds = 30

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
advertise = "wss://core.example.com/tunnel"
certificate-chain = "fixture-certificate-chain"
private-key = "fixture-private-key"
"#;

const CORE_DUAL: &str = r#"
version = 4
direct-ping-interval-seconds = 45
wss-ping-interval-seconds = 30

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

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com/tunnel"
certificate-chain = "fixture-certificate-chain"
private-key = "fixture-private-key"
"#;

const EDGE_DIRECT: &str = r#"
version = 4
endpoint = "direct://203.0.113.10:7443"

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
"#;

const EDGE_DIRECT_CONFIGURED: &str = r#"
version = 4
endpoint = "direct://203.0.113.10:7443"
direct-ping-interval-seconds = 30

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
"#;

const EDGE_WSS: &str = r#"
version = 4
endpoint = "wss://core.example.com/tunnel"
wss-ping-interval-seconds = 30

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
"#;

const EDGE_WSS_DEFAULT: &str = r#"
version = 4
endpoint = "wss://core.example.com/tunnel"

[credential]
private = "fixture-credential-not-a-real-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-root-pin"
policy = "fixture-policy"
"#;

fn load(source: &str) -> Config {
    let table: Table = toml::from_str(source).expect("fixture must be valid TOML");
    parse_document(&table).expect("fixture must be a valid v4 document")
}

fn seconds(value: Option<WsKeepaliveInterval>) -> Option<u64> {
    value.map(|interval| interval.seconds())
}

#[test]
fn core_direct_ingress_keeps_both_local_intervals_for_core_to_core_egress() {
    let config = load(CORE_DIRECT);
    assert_eq!(seconds(config.direct_ping_interval), Some(120));
    assert_eq!(seconds(config.wss_ping_interval), Some(120));
    let plan = RuntimePlan::new(&config).expect("plan");
    assert_eq!(plan.role(), Role::Core);
    let core = plan.as_core().expect("Core plan");

    assert_eq!(core.ingress().len(), 1);
    let ingress = &core.ingress()[0];
    assert_eq!(ingress.bind(), "0.0.0.0:7443".parse().unwrap());
    assert_eq!(ingress.transport(), Transport::Direct);
    assert!(ingress.as_direct().is_some());
    assert!(ingress.as_wss().is_none());
    assert!(ingress.tls().is_none());
    assert_eq!(core.direct_ping_interval().seconds(), 120);
    assert_eq!(core.wss_ping_interval().seconds(), 120);

    let authorized_direct: V4Endpoint = "direct://198.51.100.9:7443".parse().unwrap();
    let egress = core.egress(&authorized_direct).expect("Direct egress");
    assert_eq!(egress.transport(), Transport::Direct);
    assert_eq!(
        egress.direct_address(),
        Some("198.51.100.9:7443".parse().unwrap())
    );
    assert_eq!(egress.direct_host_port(), Some(("198.51.100.9", 7443)));
    assert_eq!(egress.ping_interval().seconds(), 120);
    assert!(egress.wss().is_none());

    // A Direct-only ingress does not remove the local WSS policy for
    // Core-to-Core egress.
    let authorized_wss: V4Endpoint = "wss://peer.example:8443/core".parse().unwrap();
    let egress = core.egress(&authorized_wss).expect("WSS egress");
    assert_eq!(egress.transport(), Transport::Wss);
    assert_eq!(egress.ping_interval().seconds(), 120);
    let (endpoint, interval) = egress.wss().expect("WSS target");
    assert_eq!(endpoint.url().path(), "/core");
    assert_eq!(endpoint.url().port(), 8443);
    assert_eq!(endpoint.dial_address(), None);
    assert_eq!(interval.seconds(), 120);
}

#[test]
fn core_wss_ingress_keeps_configured_interval_and_redacts_borrowed_tls() {
    let config = load(CORE_WSS);
    assert_eq!(seconds(config.wss_ping_interval), Some(30));
    assert_eq!(seconds(config.direct_ping_interval), Some(120));
    let plan = RuntimePlan::new(&config).expect("plan");
    let core = plan.as_core().expect("Core plan");
    let ingress = &core.ingress()[0];

    assert_eq!(ingress.bind(), "0.0.0.0:443".parse().unwrap());
    assert_eq!(ingress.transport(), Transport::Wss);
    assert!(ingress.as_direct().is_none());
    let wss = ingress.as_wss().expect("WSS ingress");
    assert_eq!(wss.path(), "/tunnel");
    assert!(!wss.fallback_page());
    // The plan keeps the local value for later verified activation; the
    // ingress itself is response-only and this plan starts no timer.
    assert_eq!(core.direct_ping_interval().seconds(), 120);
    assert_eq!(core.wss_ping_interval().seconds(), 30);

    let tls = ingress.tls().expect("borrowed TLS material");
    assert_eq!(tls.certificate_chain(), "fixture-certificate-chain");
    assert_eq!(tls.private_key(), "fixture-private-key");

    let shown = format!("{plan:?} {tls:?}");
    assert!(!shown.contains("fixture-private-key"));
    assert!(!shown.contains("fixture-certificate-chain"));

    // WSS egress uses the WSS value; Direct egress keeps the independent
    // Direct value. Neither reads the peer or the other transport.
    let authorized_wss: V4Endpoint = "wss://peer.example/core".parse().unwrap();
    assert_eq!(
        core.egress(&authorized_wss)
            .expect("WSS egress")
            .ping_interval()
            .seconds(),
        30
    );
    let authorized_direct: V4Endpoint = "direct://198.51.100.9:7443".parse().unwrap();
    assert_eq!(
        core.egress(&authorized_direct)
            .expect("Direct egress")
            .ping_interval()
            .seconds(),
        120
    );
}

#[test]
fn core_dual_listeners_keep_declared_order_and_both_intervals() {
    let config = load(CORE_DUAL);
    let plan = RuntimePlan::new(&config).expect("plan");
    let core = plan.as_core().expect("Core plan");
    assert_eq!(core.ingress().len(), 2);
    assert_eq!(core.ingress()[0].transport(), Transport::Direct);
    assert_eq!(core.ingress()[0].bind(), "0.0.0.0:7443".parse().unwrap());
    assert_eq!(core.ingress()[1].transport(), Transport::Wss);
    assert_eq!(core.ingress()[1].bind(), "0.0.0.0:443".parse().unwrap());
    assert_eq!(
        core.ingress()[1].as_wss().expect("WSS ingress").path(),
        "/tunnel"
    );
    assert_eq!(core.direct_ping_interval().seconds(), 45);
    assert_eq!(core.wss_ping_interval().seconds(), 30);
    let direct: V4Endpoint = "direct://198.51.100.9:7443".parse().unwrap();
    assert_eq!(
        core.egress(&direct)
            .expect("Direct egress")
            .ping_interval()
            .seconds(),
        45
    );
    let wss: V4Endpoint = "wss://peer.example/core".parse().unwrap();
    assert_eq!(
        core.egress(&wss)
            .expect("WSS egress")
            .ping_interval()
            .seconds(),
        30
    );
}

#[test]
fn edge_direct_uses_selected_direct_interval_only() {
    let config = load(EDGE_DIRECT);
    assert_eq!(seconds(config.direct_ping_interval), Some(120));
    assert_eq!(config.wss_ping_interval, None);
    let plan = RuntimePlan::new(&config).expect("plan");
    assert_eq!(plan.role(), Role::Edge);
    let outgoing = plan.as_edge().expect("Edge plan").outgoing();

    assert_eq!(outgoing.transport(), Transport::Direct);
    assert_eq!(
        outgoing.direct_address(),
        Some("203.0.113.10:7443".parse().unwrap())
    );
    assert_eq!(outgoing.direct_host_port(), Some(("203.0.113.10", 7443)));
    assert_eq!(outgoing.ping_interval().seconds(), 120);
    assert!(outgoing.wss().is_none());
}

#[test]
fn edge_direct_domain_keeps_host_through_planning() {
    // A Direct domain locator must survive planning as host+port (no
    // SocketAddr is fabricated); resolution happens only at dial time.
    let source = EDGE_DIRECT.replace(
        "direct://203.0.113.10:7443",
        "direct://vpn.example.test:7443",
    );
    let config = load(&source);
    let plan = RuntimePlan::new(&config).expect("plan");
    let outgoing = plan.as_edge().expect("Edge plan").outgoing();
    assert_eq!(outgoing.transport(), Transport::Direct);
    assert_eq!(outgoing.direct_address(), None);
    assert_eq!(
        outgoing.direct_host_port(),
        Some(("vpn.example.test", 7443))
    );
    assert_eq!(outgoing.ping_interval().seconds(), 120);

    // Core-to-Core egress from a domain locator keeps the same shape.
    let core_config = load(CORE_DIRECT);
    let core_plan = RuntimePlan::new(&core_config).expect("plan");
    let core = core_plan.as_core().expect("Core plan");
    let domain_peer: V4Endpoint = "direct://peer.example.test:7443".parse().unwrap();
    let egress = core.egress(&domain_peer).expect("Direct domain egress");
    assert_eq!(egress.direct_address(), None);
    assert_eq!(
        egress.direct_host_port(),
        Some(("peer.example.test", 7443))
    );
}

#[test]
fn edge_direct_configured_interval_is_exact() {
    let config = load(EDGE_DIRECT_CONFIGURED);
    assert_eq!(seconds(config.direct_ping_interval), Some(30));
    assert_eq!(config.wss_ping_interval, None);
    let plan = RuntimePlan::new(&config).expect("plan");
    let outgoing = plan.as_edge().expect("Edge plan").outgoing();
    assert_eq!(outgoing.transport(), Transport::Direct);
    assert_eq!(outgoing.ping_interval().seconds(), 30);
}

#[test]
fn edge_wss_uses_configured_interval_without_freeform_overrides() {
    let config = load(EDGE_WSS);
    assert_eq!(seconds(config.wss_ping_interval), Some(30));
    assert_eq!(config.direct_ping_interval, None);
    let plan = RuntimePlan::new(&config).expect("plan");
    let outgoing = plan.as_edge().expect("Edge plan").outgoing();

    assert_eq!(outgoing.transport(), Transport::Wss);
    assert_eq!(outgoing.ping_interval().seconds(), 30);
    let (endpoint, interval) = outgoing.wss().expect("WSS target");
    assert_eq!(endpoint.url().to_string(), "wss://core.example.com/tunnel");
    assert_eq!(endpoint.url().path(), "/tunnel");
    assert_eq!(endpoint.url().host(), "core.example.com");
    assert_eq!(endpoint.ws_host().as_str(), "core.example.com");
    assert_eq!(endpoint.tls_name(), "core.example.com");
    assert_eq!(endpoint.dial_address(), None);
    assert_eq!(interval.seconds(), 30);
}

#[test]
fn edge_wss_without_explicit_setting_uses_the_validated_default() {
    let config = load(EDGE_WSS_DEFAULT);
    assert_eq!(seconds(config.wss_ping_interval), Some(120));
    assert_eq!(config.direct_ping_interval, None);
    let plan = RuntimePlan::new(&config).expect("plan");
    let outgoing = plan.as_edge().expect("Edge plan").outgoing();
    assert_eq!(outgoing.ping_interval().seconds(), 120);
}

#[test]
fn roles_are_partitioned_and_edge_never_listens() {
    let core_config = load(CORE_DIRECT);
    let core_plan = RuntimePlan::new(&core_config).expect("Core plan");
    assert_eq!(core_plan.role(), Role::Core);
    assert!(core_plan.as_core().is_some());
    assert!(core_plan.as_edge().is_none());

    let edge_config = load(EDGE_DIRECT);
    let edge_plan = RuntimePlan::new(&edge_config).expect("Edge plan");
    assert_eq!(edge_plan.role(), Role::Edge);
    assert!(edge_plan.as_core().is_none());
    assert!(edge_plan.as_edge().is_some());

    let mut mismatch = load(EDGE_DIRECT);
    mismatch.role = Role::Core;
    assert_eq!(
        RuntimePlan::new(&mismatch).unwrap_err(),
        PlanError::RoleBodyMismatch
    );
}

#[test]
fn missing_or_wrong_transport_interval_is_never_defaulted_or_crossed() {
    // Core needs both independent local values.
    let mut core = load(CORE_DIRECT);
    core.direct_ping_interval = None;
    assert_eq!(
        RuntimePlan::new(&core).unwrap_err(),
        PlanError::PingIntervalMissing
    );

    let mut core = load(CORE_DIRECT);
    core.wss_ping_interval = None;
    assert_eq!(
        RuntimePlan::new(&core).unwrap_err(),
        PlanError::PingIntervalMissing
    );

    // A Direct Edge never falls back to a populated WSS value.
    let mut direct_edge = load(EDGE_DIRECT);
    direct_edge.direct_ping_interval = None;
    direct_edge.wss_ping_interval = Some(WsKeepaliveInterval::new(30).unwrap());
    assert_eq!(
        RuntimePlan::new(&direct_edge).unwrap_err(),
        PlanError::PingIntervalMissing
    );

    // A WSS Edge never falls back to a populated Direct value.
    let mut wss_edge = load(EDGE_WSS);
    wss_edge.wss_ping_interval = None;
    wss_edge.direct_ping_interval = Some(WsKeepaliveInterval::new(30).unwrap());
    assert_eq!(
        RuntimePlan::new(&wss_edge).unwrap_err(),
        PlanError::PingIntervalMissing
    );
}
