//! Offline configuration and issuance tools.
#[cfg(feature = "openssl-inner-tls")]
mod sign;

#[cfg(feature = "openssl-inner-tls")]
pub mod address_owner;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod business_live;
mod canonical;
mod cli;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod control_provision;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod core_relay_runtime;
#[cfg(feature = "openssl-inner-tls")]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "issuing minimal documents is Linux-only")
)]
pub(crate) mod credential_bundle;
pub(crate) mod dynamic_runtime;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod edge_admission;
#[cfg(feature = "openssl-inner-tls")]
pub mod enrollment;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
mod linux_net;
pub(crate) mod load;
#[cfg(feature = "openssl-inner-tls")]
pub(crate) mod material;
pub(crate) mod merge;
mod migration;
pub(crate) mod model;
mod plan;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod provision_edge_cli;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod provision_mesh_cli;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod relay_controller;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod revocation_fence;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls", test))]
pub mod revocation_provider;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub mod revocation_runtime;
#[cfg(feature = "openssl-inner-tls")]
pub(crate) mod route_authority;
pub(crate) mod run;
pub(crate) mod schema;
pub(crate) mod source;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod static_reservation;
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
pub(crate) mod status_renewal;

pub(crate) use cli::run;

#[cfg(test)]
#[test]
fn assembled_parts_and_single_document_validate_to_the_same_model() {
    use load::validate;
    use merge::Part;
    use source::Shape;

    let node = r#"
version = 4

[node]
role = "core"
private = "private-fixture"
root-grant = "operational-fixture"
revocation-grant = "revocation-fixture"
"#;
    let trust = r#"
[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "trust-fixture"
policy = "policy-fixture"
"#;
    let listener = r#"
[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://192.0.2.7:7443"
"#;
    let hop = r#"
[hop]
identity-authority = "authority-candidate"
identity-authority-mldsa65 = "signature-pq"
local-identity = "signed-identity"
membership = "signed-membership"
operational-mldsa65 = "operational-pq-signature"
revocation-mldsa65 = "revocation-pq-signature"
"#;
    let single = [node, trust, listener, hop].concat();
    let single = validate(Shape::SingleFile, &[Part::new(0, "<single>", &single)]).unwrap();
    let merged = validate(
        Shape::Directory,
        &[
            Part::new(3, "30-hop.toml", hop),
            Part::new(2, "20-listen.toml", listener),
            Part::new(0, "00-node.toml", node),
            Part::new(1, "10-trust.toml", trust),
        ],
    )
    .unwrap();
    assert_eq!(single, merged);
    assert_eq!(
        canonical::canonical_toml_for_test(&single),
        canonical::canonical_toml_for_test(&merged),
        "single-file and split Core must emit byte-identical logical TOML"
    );
    assert_eq!(
        canonical::config_digest(&single),
        canonical::config_digest(&merged),
        "the one canonical digest (including unavailable backend) must be layout-independent"
    );
}

#[cfg(test)]
#[test]
fn edge_requires_single_file_even_if_directory_has_one_shard() {
    let edge = r#"
version = 4
endpoint = "direct://192.0.2.7:7443"
[credential]
private = "private-fixture"
[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "trust-fixture"
policy = "policy-fixture"
"#;
    assert!(
        load::validate(
            source::Shape::SingleFile,
            &[merge::Part::new(0, "<single>", edge)]
        )
        .is_ok()
    );
    assert!(matches!(
        load::validate(
            source::Shape::Directory,
            &[merge::Part::new(0, "edge.toml", edge)]
        ),
        Err(load::LoadError::EdgeDirectory)
    ));
}

#[cfg(test)]
#[test]
fn core_file_carries_local_ping_interval_independently_of_listener() {
    let core = r#"
version = 4
wss-ping-interval-seconds = 30
[node]
role = "core"
private = "private-fixture"
root-grant = "operational-fixture"
revocation-grant = "revocation-fixture"
[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "trust-fixture"
policy = "policy-fixture"
[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.test/tunnel"
certificate-chain = "certificate-fixture"
private-key = "tls-key-fixture"
"#;
    let config = load::validate(
        source::Shape::SingleFile,
        &[merge::Part::new(0, "<single>", core)],
    )
    .unwrap();
    assert_eq!(config.role, model::Role::Core);
    assert_eq!(config.wss_ping_interval.unwrap().seconds(), 30);
}
