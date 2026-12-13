//! Pure canonical-rendering and digest tests.
//!
//! Fixtures are obviously fake strings. No file, network, environment variable,
//! socket, or runtime is touched; the only feature-gated dependency is the
//! reviewed SHA-256 backend used by `config_digest`.

use super::{canonical_toml_for_test, config_digest, redacted_toml, write_quoted};
use crate::config::v4::model::Config;
use crate::config::v4::schema::parse_document;
use toml::Table;

fn parse(source: &str) -> Config {
    let table: Table = match toml::from_str(source) {
        Ok(table) => table,
        Err(_) => panic!("fixture must be valid TOML"),
    };
    match parse_document(&table) {
        Ok(config) => config,
        Err(error) => panic!("fixture must validate: {error}"),
    }
}

fn first_line(document: &str) -> &str {
    match document.split_once('\n') {
        Some((line, _)) => line,
        None => panic!("document must contain a newline"),
    }
}

fn quoted(value: &str) -> String {
    let mut out = String::new();
    write_quoted(value, |chunk| out.push_str(chunk));
    out
}

/// [`CORE_WSS`] with the only WSS listener replaced by a Direct one. A Core
/// carries both local policies regardless of listener transport, so this
/// document must render both.
fn direct_core_source() -> String {
    CORE_WSS.replace(
        "transport = \"wss\"\n\
         address = \"0.0.0.0:443\"\n\
         advertise = \"wss://core.example.com/\"\n\
         certificate-chain = \"certificate-chain-canary\"\n\
         private-key = \"private-key-canary\"",
        "transport = \"direct\"\n\
         address = \"0.0.0.0:7443\"\n\
         advertise = \"direct://203.0.113.10:7443\"",
    )
}

const EDGE: &str = r#"
version = 4
endpoint = "wss://edge.example.com/"
instance = "alpha"

[credential]
private = "canary-credential-not-a-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "canary-root-pin"
policy = "canary-policy"

[routing]
accept-overlay = true
accept = ["192.168.10.0/24", "10.20.0.0/16"]
advertise = ["172.16.0.0/12"]
"#;

const EDGE_REDACTED: &str = r#"# REDACTED v4: secret fields emptied; this file is not a loadable configuration
# opaque blobs (root-pin, policy, certificate-chain) are emptied too: their slots are unparsed and may hold a misplaced credential
version = 4
endpoint = "wss://edge.example.com/"
instance = "alpha"
wss-ping-interval-seconds = 120

[credential]
private = ""

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = ""
policy = ""

[routing]
accept-overlay = true
accept = ["192.168.10.0/24", "10.20.0.0/16"]
advertise = ["172.16.0.0/12"]
allow-default = false
"#;

/// Same logical document as [`EDGE`], with comments, reordered table keys,
/// different whitespace, and CRLF line endings.
const EDGE_REORDERED: &str = r#"
# a comment that must never reach the canonical form
version = 4
endpoint = "wss://edge.example.com/"
instance = "alpha"

[trust]
policy = "canary-policy"
root-pin = "canary-root-pin"
network = "00112233445566778899aabbccddeeff"

[routing]
advertise = ["172.16.0.0/12"]
accept = ["192.168.10.0/24", "10.20.0.0/16"]
accept-overlay = true

[credential]
private = "canary-credential-not-a-key"
"#;

const CORE_WSS: &str = r#"
version = 4

[node]
role = "core"
private = "node-private-canary"
root-grant = "root-grant-canary"
revocation-grant = "revocation-grant-canary"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "root-pin-canary"
policy = "policy-canary"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com/"
certificate-chain = "certificate-chain-canary"
private-key = "private-key-canary"
"#;

const CORE_WSS_REDACTED: &str = r#"# REDACTED v4: secret fields emptied; this file is not a loadable configuration
# opaque blobs (root-pin, policy, certificate-chain) are emptied too: their slots are unparsed and may hold a misplaced credential
version = 4
instance = "default"
direct-ping-interval-seconds = 120
wss-ping-interval-seconds = 120

[node]
role = "core"
private = ""
root-grant = ""
revocation-grant = ""

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = ""
policy = ""

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com/"
random-path = false
fallback-page = false
certificate-chain = ""
private-key = ""

[addressing]
dynamic = false
pool = []
static = []

[routing]
accept-overlay = false
accept = []
advertise = []
allow-default = false

[enrollment]
enabled = false

[limits]
sessions = 256
streams-per-session = 64
buffer-bytes = 33554432
"#;

const CORE_DUAL: &str = r#"
version = 4
instance = "core-a"

[node]
role = "core"
private = "node-private-canary"
root-grant = "root-grant-canary"
revocation-grant = "revocation-grant-canary"
enrollment-grant = "enrollment-grant-canary"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "root-pin-canary"
policy = "policy-canary"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com/"
certificate-chain = '''-----BEGIN CERTIFICATE-----
certificate-chain-canary
-----END CERTIFICATE-----'''
private-key = '''-----BEGIN PRIVATE KEY-----
private-key-canary
-----END PRIVATE KEY-----'''

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[addressing]
dynamic = true
pool = ["10.20.128.0/17"]
static = ["10.20.1.8/32=edge-example"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]

[enrollment]
enabled = true

[limits]
sessions = 512
streams-per-session = 32
buffer-bytes = 16777216
"#;

const CORE_DUAL_REDACTED: &str = r#"# REDACTED v4: secret fields emptied; this file is not a loadable configuration
# opaque blobs (root-pin, policy, certificate-chain) are emptied too: their slots are unparsed and may hold a misplaced credential
version = 4
instance = "core-a"
direct-ping-interval-seconds = 120
wss-ping-interval-seconds = 120

[node]
role = "core"
private = ""
root-grant = ""
revocation-grant = ""
enrollment-grant = ""

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = ""
policy = ""

[[listen]]
transport = "direct"
address = "0.0.0.0:7443"
advertise = "direct://203.0.113.10:7443"

[[listen]]
transport = "wss"
address = "0.0.0.0:443"
advertise = "wss://core.example.com/"
random-path = false
fallback-page = false
certificate-chain = ""
private-key = ""

[addressing]
dynamic = true
pool = ["10.20.128.0/17"]
static = ["10.20.1.8/32=edge-example"]

[routing]
accept-overlay = true
accept = ["10.20.0.0/16"]
advertise = []
allow-default = false

[enrollment]
enabled = true

[limits]
sessions = 512
streams-per-session = 32
buffer-bytes = 16777216
"#;

#[test]
fn edge_renders_contract_order_and_redacts_opaque_values() {
    let config = parse(EDGE);
    assert_eq!(redacted_toml(&config), EDGE_REDACTED);
}

#[test]
fn edge_static_writes_address_between_endpoint_and_instance() {
    let source = r#"
version = 4
endpoint = "direct://203.0.113.10:7443"
address = "10.20.1.8/32"

[credential]
private = "canary-credential-not-a-key"

[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "canary-root-pin"
policy = "canary-policy"
"#;
    let document = redacted_toml(&parse(source));
    assert!(document.contains(
        "endpoint = \"direct://203.0.113.10:7443\"\n\
         address = \"10.20.1.8/32\"\n\
         instance = \"default\"\n"
    ));
}

#[test]
fn core_single_wss_expands_every_default() {
    let config = parse(CORE_WSS);
    assert_eq!(redacted_toml(&config), CORE_WSS_REDACTED);
}

#[test]
fn core_dual_entry_orders_listeners_direct_then_wss() {
    let config = parse(CORE_DUAL);
    let document = redacted_toml(&config);
    assert_eq!(document, CORE_DUAL_REDACTED);
    let direct = match document.find("transport = \"direct\"") {
        Some(index) => index,
        None => panic!("direct listener must be rendered"),
    };
    let wss = match document.find("transport = \"wss\"") {
        Some(index) => index,
        None => panic!("wss listener must be rendered"),
    };
    assert!(direct < wss);
}

#[test]
fn ping_intervals_are_rendered_for_the_selected_transports() {
    // WSS Edge writes only the WSS interval.
    let wss_document = redacted_toml(&parse(EDGE));
    assert!(wss_document.contains("instance = \"alpha\"\nwss-ping-interval-seconds = 120\n"));
    assert!(!wss_document.contains("direct-ping-interval-seconds"));

    // Direct Edge writes only the Direct interval.
    let direct_edge = EDGE.replace("wss://edge.example.com/", "direct://203.0.113.10:7443");
    let direct_document = redacted_toml(&parse(&direct_edge));
    assert!(direct_document.contains("instance = \"alpha\"\ndirect-ping-interval-seconds = 120\n"));
    assert!(!direct_document.contains("wss-ping-interval-seconds"));

    // Core can dial either transport, so both are effective even when its own
    // listeners are Direct-only. Direct is written first.
    let core_document = redacted_toml(&parse(&direct_core_source()));
    assert!(core_document.contains(
        "instance = \"default\"\ndirect-ping-interval-seconds = 120\n\
         wss-ping-interval-seconds = 120\n"
    ));
}

#[test]
fn certificate_is_emitted_immediately_after_private() {
    let source = EDGE.replace(
        "private = \"canary-credential-not-a-key\"",
        "private = \"canary-credential-not-a-key\"\ncertificate = \"certificate-canary\"",
    );
    let document = redacted_toml(&parse(&source));
    assert!(
        document.contains("[credential]\nprivate = \"\"\ncertificate = \"certificate-canary\"\n")
    );

    let core_source = CORE_WSS.replace(
        "private = \"node-private-canary\"",
        "private = \"node-private-canary\"\ncertificate = \"core-certificate-canary\"",
    );
    let core_document = redacted_toml(&parse(&core_source));
    assert!(core_document.contains(
        "[node]\nrole = \"core\"\nprivate = \"\"\ncertificate = \"core-certificate-canary\"\n"
    ));
}

#[test]
fn operational_ed25519_private_is_redacted_after_private() {
    let core_source = CORE_WSS.replace(
        "private = \"node-private-canary\"",
        "private = \"node-private-canary\"\noperational-ed25519-private = \"op-private-canary\"",
    );
    let document = redacted_toml(&parse(&core_source));
    assert!(
        document.contains(
            "[node]\nrole = \"core\"\nprivate = \"\"\noperational-ed25519-private = \"\"\n"
        )
    );
    assert!(!document.contains("op-private-canary"));
}

#[test]
fn hop_is_emitted_after_trust_in_stable_key_order() {
    let source = EDGE.replace(
        "[trust]",
        "[hop]\nzzz = \"z\"\naaa = 1\nedge-hop = \"z\"\nroots = \"r\"\ncore-id = 4\n[trust]",
    );
    let document = redacted_toml(&parse(&source));
    let trust = document.find("[trust]").expect("trust");
    let hop = document.find("[hop]").expect("hop");
    let routing = document.find("[routing]").expect("routing");
    assert!(trust < hop && hop < routing);
    let roots = document.find("roots =").expect("roots");
    let core = document.find("core-id =").expect("core-id");
    let edge = document.find("edge-hop =").expect("edge-hop");
    let unknown_a = document.find("aaa =").expect("aaa");
    let unknown_z = document.find("zzz =").expect("zzz");
    assert!(roots < core && core < edge && edge < unknown_a && unknown_a < unknown_z);
}

#[test]
fn omitted_and_explicit_default_ping_intervals_render_identically() {
    let explicit_edge = EDGE.replace(
        "instance = \"alpha\"",
        "instance = \"alpha\"\nwss-ping-interval-seconds = 120",
    );
    assert_eq!(
        redacted_toml(&parse(EDGE)),
        redacted_toml(&parse(&explicit_edge))
    );

    let explicit_core = direct_core_source().replace(
        "version = 4",
        "version = 4\ndirect-ping-interval-seconds = 120\nwss-ping-interval-seconds = 120",
    );
    assert_eq!(
        redacted_toml(&parse(&direct_core_source())),
        redacted_toml(&parse(&explicit_core))
    );
}

#[test]
fn nondefault_ping_intervals_are_rendered_independently() {
    let edge = EDGE.replace(
        "instance = \"alpha\"",
        "instance = \"alpha\"\nwss-ping-interval-seconds = 30",
    );
    let document = redacted_toml(&parse(&edge));
    assert!(document.contains("instance = \"alpha\"\nwss-ping-interval-seconds = 30\n"));
    assert_ne!(document, redacted_toml(&parse(EDGE)));

    let direct_edge = EDGE.replace("wss://edge.example.com/", "direct://203.0.113.10:7443");
    let direct_edge = direct_edge.replace(
        "instance = \"alpha\"",
        "instance = \"alpha\"\ndirect-ping-interval-seconds = 30",
    );
    let document = redacted_toml(&parse(&direct_edge));
    assert!(document.contains("instance = \"alpha\"\ndirect-ping-interval-seconds = 30\n"));
    assert!(!document.contains("wss-ping-interval-seconds"));

    let core = direct_core_source().replace(
        "version = 4",
        "version = 4\ndirect-ping-interval-seconds = 30\nwss-ping-interval-seconds = 86400",
    );
    let core_document = redacted_toml(&parse(&core));
    assert!(core_document.contains(
        "instance = \"default\"\ndirect-ping-interval-seconds = 30\n\
         wss-ping-interval-seconds = 86400\n"
    ));
    assert_ne!(core_document, redacted_toml(&parse(&direct_core_source())));
}

#[test]
fn every_supported_hop_field_is_rendered_and_hashed() {
    let core_hop = super::super::schema::CORE_HOP_KEYS
        .iter()
        .map(|key| format!("{key} = \"fixture-{key}\"\n"))
        .collect::<String>();
    let source = CORE_WSS.replace("[trust]", &format!("[hop]\n{core_hop}[trust]"));
    let config = parse(&source);
    let canonical = canonical_toml_for_test(&config);
    for key in super::super::schema::CORE_HOP_KEYS {
        assert!(
            canonical.contains(format!("{key} = \"fixture-{key}\"").as_str()),
            "canonical output dropped Core hop field {key}"
        );
    }

    let edge_hop = super::super::schema::EDGE_HOP_KEYS
        .iter()
        .map(|key| format!("{key} = \"fixture-{key}\"\n"))
        .collect::<String>();
    let edge_source = EDGE.replace("[trust]", &format!("[hop]\n{edge_hop}[trust]"));
    let edge_config = parse(&edge_source);
    let edge_canonical = canonical_toml_for_test(&edge_config);
    for key in super::super::schema::EDGE_HOP_KEYS {
        assert!(
            edge_canonical.contains(format!("{key} = \"fixture-{key}\"").as_str()),
            "canonical output dropped Edge hop field {key}"
        );
    }

    let core_before = match config_digest(&config) {
        Some(digest) => digest,
        None => return,
    };
    let changed = parse(&source.replace(
        "membership = \"fixture-membership\"",
        "membership = \"rotated-membership\"",
    ));
    assert_ne!(Some(core_before), config_digest(&changed));
}

#[test]
fn opaque_canaries_never_appear_in_redacted_output() {
    let document = redacted_toml(&parse(CORE_DUAL));
    for canary in [
        "node-private-canary",
        "root-grant-canary",
        "revocation-grant-canary",
        "enrollment-grant-canary",
        "root-pin-canary",
        "policy-canary",
        "certificate-chain-canary",
        "private-key-canary",
    ] {
        assert!(
            !document.contains(canary),
            "redacted output leaked {canary}"
        );
    }

    let edge = redacted_toml(&parse(EDGE));
    for canary in [
        "canary-credential-not-a-key",
        "canary-root-pin",
        "canary-policy",
    ] {
        assert!(!edge.contains(canary), "redacted output leaked {canary}");
    }
}

#[test]
fn redacted_output_is_reparseable_toml_but_not_a_loadable_config() {
    for source in [EDGE, CORE_WSS, CORE_DUAL] {
        let document = redacted_toml(&parse(source));
        assert_eq!(first_line(&document), super::REDACTED_HEADER);
        assert!(document.starts_with(super::REDACTED_HEADER));
        assert!(document.ends_with('\n'));
        assert!(!document.ends_with("\n\n"));
        assert!(!document.contains('\r'));
        assert!(!document.contains('\u{feff}'));

        let table: Table = match toml::from_str(&document) {
            Ok(table) => table,
            Err(_) => panic!("redacted output must stay valid TOML structure"),
        };
        // Emptied secrets are exactly why §9.3 says the output is not loadable.
        assert!(parse_document(&table).is_err());
    }
}

#[test]
fn equivalent_formatting_and_key_order_render_identically() {
    let canonical = parse(EDGE);
    let reordered = parse(&EDGE_REORDERED.replace('\n', "\r\n"));
    assert_eq!(redacted_toml(&canonical), redacted_toml(&reordered));
    assert_eq!(
        super::canonical_toml_for_test(&canonical),
        super::canonical_toml_for_test(&reordered)
    );
}

#[test]
fn omitted_defaults_render_like_explicit_defaults() {
    let omitted = parse(CORE_WSS);
    let explicit = format!(
        "{}\n[addressing]\ndynamic = false\npool = []\nstatic = []\n\n\
         [routing]\naccept-overlay = false\naccept = []\nadvertise = []\n\
         allow-default = false\n\n\
         [enrollment]\nenabled = false\n\n\
         [limits]\nsessions = 256\nstreams-per-session = 64\n\
         buffer-bytes = 33554432\n",
        CORE_WSS.replace("version = 4\n", "version = 4\ninstance = \"default\"\n")
    );
    assert_eq!(redacted_toml(&omitted), redacted_toml(&parse(&explicit)));
}

#[test]
fn declared_array_order_is_not_sorted() {
    let canonical = parse(EDGE);
    let reversed = parse(&EDGE.replace(
        "accept = [\"192.168.10.0/24\", \"10.20.0.0/16\"]",
        "accept = [\"10.20.0.0/16\", \"192.168.10.0/24\"]",
    ));
    assert_ne!(redacted_toml(&canonical), redacted_toml(&reversed));
}

#[test]
fn quoted_values_follow_toml_basic_string_rules() {
    assert_eq!(quoted("plain / text"), "\"plain / text\"");
    assert_eq!(
        quoted("a\tb\nc\rd\"e\\f\u{7f}g\u{0}h"),
        r#""a\tb\nc\u000Dd\"e\\f\u007Fg\u0000h""#
    );
    assert_eq!(quoted("µ/λ"), "\"µ/λ\"");
}

#[cfg(not(feature = "openssl-inner-tls"))]
#[test]
fn digest_is_unavailable_without_the_backend_feature() {
    assert_eq!(config_digest(&parse(EDGE)), None);
}

#[cfg(feature = "openssl-inner-tls")]
fn hex(digest: [u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Known-answer vector: SHA-256 over the canonical bytes of [`EDGE`] with the
/// real secret and opaque bytes present (no header, LF line endings).
#[cfg(feature = "openssl-inner-tls")]
const EDGE_DIGEST: &str = "4efa8792077f7dced301879a5a861aeee651d6013735d1bc813a4f493a488b07";

#[cfg(feature = "openssl-inner-tls")]
#[test]
fn digest_matches_the_known_vector() {
    match config_digest(&parse(EDGE)) {
        Some(digest) => assert_eq!(hex(digest), EDGE_DIGEST),
        None => panic!("digest must be available with the backend feature"),
    }
}

#[cfg(feature = "openssl-inner-tls")]
#[test]
fn digest_ignores_formatting_comments_and_key_order() {
    let canonical = match config_digest(&parse(EDGE)) {
        Some(digest) => digest,
        None => panic!("digest must be available with the backend feature"),
    };
    let reordered = match config_digest(&parse(&EDGE_REORDERED.replace('\n', "\r\n"))) {
        Some(digest) => digest,
        None => panic!("digest must be available with the backend feature"),
    };
    assert_eq!(canonical, reordered);
    assert_eq!(hex(reordered), EDGE_DIGEST);
}

#[cfg(feature = "openssl-inner-tls")]
#[test]
fn digest_distinguishes_same_length_secret_bytes() {
    let left = parse(EDGE);
    let right = parse(&EDGE.replace("canary-credential-not-a-key", "canary-credential-not-a-KEY"));
    // Redaction hides the difference; the digest must not.
    assert_eq!(redacted_toml(&left), redacted_toml(&right));
    assert_ne!(config_digest(&left), config_digest(&right));
}

#[cfg(feature = "openssl-inner-tls")]
#[test]
fn digest_covers_grants_and_opaque_public_blobs() {
    let base = parse(CORE_DUAL);
    let changed_grant =
        parse(&CORE_DUAL.replace("revocation-grant-canary", "revocation-grant-CANARY"));
    let changed_blob = parse(&CORE_DUAL.replace("policy-canary", "policy-CANARY"));

    let base_digest = match config_digest(&base) {
        Some(digest) => digest,
        None => panic!("digest must be available with the backend feature"),
    };
    match config_digest(&changed_grant) {
        Some(digest) => assert_ne!(base_digest, digest),
        None => panic!("digest must be available with the backend feature"),
    }
    match config_digest(&changed_blob) {
        Some(digest) => assert_ne!(base_digest, digest),
        None => panic!("digest must be available with the backend feature"),
    }
}

#[cfg(feature = "openssl-inner-tls")]
#[test]
fn digest_preserves_declared_array_order() {
    let canonical = parse(EDGE);
    let reversed = parse(&EDGE.replace(
        "accept = [\"192.168.10.0/24\", \"10.20.0.0/16\"]",
        "accept = [\"10.20.0.0/16\", \"192.168.10.0/24\"]",
    ));
    assert_ne!(config_digest(&canonical), config_digest(&reversed));
}

#[cfg(feature = "openssl-inner-tls")]
#[test]
fn digest_tracks_the_effective_ping_interval_policy() {
    let default_edge = match config_digest(&parse(EDGE)) {
        Some(digest) => digest,
        None => panic!("digest must be available with the backend feature"),
    };
    let explicit_default = parse(&EDGE.replace(
        "instance = \"alpha\"",
        "instance = \"alpha\"\nwss-ping-interval-seconds = 120",
    ));
    assert_eq!(config_digest(&explicit_default), Some(default_edge));

    let nondefault = parse(&EDGE.replace(
        "instance = \"alpha\"",
        "instance = \"alpha\"\nwss-ping-interval-seconds = 30",
    ));
    assert_ne!(config_digest(&nondefault), Some(default_edge));

    // A Core carries both independent policies: changing either one must change
    // the digest, including when its listeners are Direct-only.
    let core_default = match config_digest(&parse(&direct_core_source())) {
        Some(digest) => digest,
        None => panic!("digest must be available with the backend feature"),
    };
    let core_direct_nondefault = parse(&direct_core_source().replace(
        "version = 4",
        "version = 4\ndirect-ping-interval-seconds = 30",
    ));
    assert_ne!(config_digest(&core_direct_nondefault), Some(core_default));
    let core_wss_nondefault = parse(
        &direct_core_source().replace("version = 4", "version = 4\nwss-ping-interval-seconds = 30"),
    );
    assert_ne!(config_digest(&core_wss_nondefault), Some(core_default));

    // A Direct Edge has the Direct policy only.
    let direct_edge = EDGE.replace("wss://edge.example.com/", "direct://203.0.113.10:7443");
    let direct_default = match config_digest(&parse(&direct_edge)) {
        Some(digest) => digest,
        None => panic!("digest must be available with the backend feature"),
    };
    let direct_nondefault = parse(&direct_edge.replace(
        "instance = \"alpha\"",
        "instance = \"alpha\"\ndirect-ping-interval-seconds = 30",
    ));
    assert_ne!(config_digest(&direct_nondefault), Some(direct_default));
}
