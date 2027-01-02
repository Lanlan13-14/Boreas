//! Deterministic canonical rendering and the single v4 configuration digest.
//!
//! Two clear consumers share one private emitter:
//!
//! * [`redacted_toml`] renders the `config show --redacted` document described by
//!   `docs/config-v4-contract.zh-CN.md` §6.2 and §9.3. Its first line is the
//!   fixed `REDACTED` sentence, its section and key order follow the contract,
//!   defaults are expanded, and every protected value becomes `""`. The result
//!   is complete, re-parseable TOML structure, but it is **never** a loadable
//!   configuration (every secret is empty).
//! * [`config_digest`] hashes the complete canonical document (no header, no
//!   comments) including the real bytes of every secret and signed grant. It is
//!   the only digest: no length-erased placeholder, no second algorithm.
//!
//! # Protected values
//!
//! Both functions handle `Secret`, `Grant` and every TLS private key as
//! protected. `redacted_toml` also empties the opaque public blobs `root-pin`,
//! `policy` and `certificate-chain`: the contract classifies them as public, but
//! their slots are never parsed, so an operator can paste a private credential
//! into one. Printing them raw would create a leak path the redaction layer
//! cannot detect, therefore the renderer never prints raw opaque bytes.
//! Structured, schema-checked fields (network id, locators, bind addresses,
//! CIDRs, device ids, limits) are rendered verbatim.
//! The optional `[hop]` table is public signed material: its string/integer
//! leaves are rendered verbatim in both forms, never silently dropped.
//!
//! # Buffers and lifetimes
//!
//! No function here materializes the full canonical document with real secrets.
//! The emitter hands borrowed chunks to a private `Sink`. The redacted sink
//! writes `""` and never copies a protected value; the digest sink writes each
//! borrowed chunk straight into `openssl::sha::Sha256`. A protected value only
//! lives in the caller-owned [`Config`]; on that path the only temporary buffer
//! is a short `String` holding one `\u00XX` escape for a control character.
//!
//! # Boundaries
//!
//! This module performs no I/O, reads no environment variable, starts no
//! runtime, opens no socket, verifies no signature and knows no credential
//! encoding. It only formats the typed model produced by
//! `crate::config::v4::schema::parse_document`.
//!
//! Default builds have no hash backend: [`config_digest`] returns `None`, as
//! §6.3 requires (`config_hash: null`, `hash_backend: unavailable`). With the
//! `openssl-inner-tls` feature it returns the SHA-256 of the canonical bytes.
//!
//! The digest is a **local-sensitive** value (§6.3): it is an equality oracle
//! for secrets and must never be logged, published, or emitted by `show`.

// The v4 module is not wired into the CLI yet (root integration owns `mod.rs`),
// so both entry points are currently consumed only by the next layer.
#![allow(dead_code)]

use std::fmt::Display;

use toml::Value;

use super::model::{
    Addressing, Body, Cidr, Config, Core, Edge, EnrollmentMode, Listener, Routing,
    StaticAssignment, Transport, Trust,
};

#[path = "canonical/control.rs"]
mod control;
use control::emit_control;

/// Fixed first line required by §9.3 of the contract.
const REDACTED_HEADER: &str =
    "# REDACTED v4: secret fields emptied; this file is not a loadable configuration";

/// Honest follow-up: opaque public slots are emptied as well, because their
/// contents are never parsed and may hold a misplaced credential.
const REDACTED_BLOB_NOTE: &str = "# opaque blobs (root-pin, policy, certificate-chain) are \
                                   emptied too: their slots are unparsed and may hold a \
                                   misplaced credential";

/// Render the canonical `show --redacted` document for one validated model.
///
/// Properties:
///
/// * the first line is exactly [`REDACTED_HEADER`];
/// * section order is the contract's canonical order and key order is the
///   schema declaration order; defaults are expanded;
/// * every secret, signed grant, TLS private key and opaque blob is written as
///   `""`; structured fields are written in their one canonical spelling;
/// * the public `[hop]` table's string/integer leaves are preserved verbatim;
/// * the public `[core.control]` block is emitted in canonical key order, with
///   every string leaf at every depth (arrays and nested tables included)
///   treated as protected in redacted output;
/// * arrays keep their declared order (deduplication is validation, not
///   normalization);
/// * lines end with LF, the file ends with exactly one LF, and there is no BOM
///   and no whitespace other than one space around `=` and after array commas.
///
/// The output is valid TOML structure. It is not a loadable configuration: the
/// emptied values are refused by the schema, and no secret material is present.
pub fn redacted_toml(config: &Config) -> String {
    let mut document = String::new();
    document.push_str(REDACTED_HEADER);
    document.push('\n');
    document.push_str(REDACTED_BLOB_NOTE);
    document.push('\n');
    {
        let mut sink = RedactedSink { out: &mut document };
        emit(config, &mut sink);
    }
    document
}

/// SHA-256 of the complete canonical document, or `None` without a backend.
///
/// With `openssl-inner-tls` the digest covers the exact canonical bytes of
/// §6.2, including every secret byte and signed grant. Two configurations that
/// differ only by a same-length secret therefore differ here, while comments,
/// formatting, shard names, and the single-file/directory layout do not change
/// it (they never reach [`Config`]).
///
/// Without the feature this returns `None`; the contract requires
/// `E_HASH_UNAVAILABLE` and forbids inventing a fallback hash.
///
/// The value is local-sensitive and must not be published.
#[cfg(feature = "openssl-inner-tls")]
pub fn config_digest(config: &Config) -> Option<[u8; 32]> {
    let mut sink = DigestSink {
        hasher: openssl::sha::Sha256::new(),
    };
    emit(config, &mut sink);
    Some(sink.hasher.finish())
}

/// SHA-256 of the complete canonical document, or `None` without a backend.
///
/// The default five-target build has no reviewed hash backend, so this always
/// returns `None`; the caller maps that to `E_HASH_UNAVAILABLE`. No substitute
/// digest is computed here, and no canonical bytes are produced.
#[cfg(not(feature = "openssl-inner-tls"))]
pub fn config_digest(config: &Config) -> Option<[u8; 32]> {
    let _ = config;
    None
}

#[cfg(test)]
pub(super) fn canonical_toml_for_test(config: &Config) -> String {
    let mut sink = TestSink { out: String::new() };
    emit(config, &mut sink);
    sink.out
}

#[cfg(test)]
struct TestSink {
    out: String,
}

#[cfg(test)]
impl Sink for TestSink {
    fn text(&mut self, text: &str) {
        self.out.push_str(text);
    }

    fn protected(&mut self, value: &str) {
        write_quoted(value, |chunk| self.out.push_str(chunk));
    }
}

/// Private output target: formatted text, or one protected value.
pub(super) trait Sink {
    /// Emit already canonical, non-secret text verbatim.
    fn text(&mut self, text: &str);

    /// Emit one quoted TOML string whose content must not be printed.
    ///
    /// The redacted sink writes an empty string; the digest sink quotes and
    /// escapes the borrowed bytes directly into the hasher.
    fn protected(&mut self, value: &str);
}

struct RedactedSink<'a> {
    out: &'a mut String,
}

impl Sink for RedactedSink<'_> {
    fn text(&mut self, text: &str) {
        self.out.push_str(text);
    }

    fn protected(&mut self, _value: &str) {
        // Deliberately ignores the value: no copy, no length, no prefix.
        self.out.push_str("\"\"");
    }
}

#[cfg(feature = "openssl-inner-tls")]
struct DigestSink {
    hasher: openssl::sha::Sha256,
}

#[cfg(feature = "openssl-inner-tls")]
impl Sink for DigestSink {
    fn text(&mut self, text: &str) {
        self.hasher.update(text.as_bytes());
    }

    fn protected(&mut self, value: &str) {
        let hasher = &mut self.hasher;
        write_quoted(value, |chunk| hasher.update(chunk.as_bytes()));
    }
}

/// Emit the canonical document without any header or comment.
fn emit(config: &Config, sink: &mut impl Sink) {
    sink.text("version = 4\n");
    match &config.body {
        Body::Edge(edge) => emit_edge(config, edge, sink),
        Body::Core(core) => emit_core(config, core, sink),
    }
}

/// Edge order per §6.2: `version, endpoint, address, instance,
/// direct-ping-interval-seconds, wss-ping-interval-seconds, [credential],
/// [trust], [hop], [routing]`.
fn emit_edge(config: &Config, edge: &Edge, sink: &mut impl Sink) {
    write_string(sink, "endpoint", edge.endpoint.as_str());
    write_endpoint_array(sink, "endpoints", &edge.endpoints);
    if let Some(address) = edge.address {
        write_string(sink, "address", &format!("{address}/32"));
    }
    write_string(sink, "instance", &config.instance);
    emit_ping_intervals(config, sink);

    section(sink, "[credential]");
    write_protected(sink, "private", edge.credential.expose());
    if let Some(certificate) = &edge.certificate {
        write_string(sink, "certificate", certificate.as_str());
    }
    if let Some(private) = &edge.device_mldsa65_private {
        write_protected(sink, "device-mldsa65-private", private.expose());
    }

    section(sink, "[trust]");
    emit_trust(&config.trust, sink);

    emit_hop(config, sink);

    section(sink, "[routing]");
    emit_routing(&config.routing, sink);
}

/// Core order per §6.2: `version, instance, direct-ping-interval-seconds,
/// wss-ping-interval-seconds, [node], [trust], [hop], [[listen]] (direct→wss),
/// [addressing], [routing], [enrollment], [limits]`.
fn emit_core(config: &Config, core: &Core, sink: &mut impl Sink) {
    write_string(sink, "instance", &config.instance);
    emit_ping_intervals(config, sink);

    section(sink, "[node]");
    write_string(sink, "role", "core");
    write_protected(sink, "private", core.private.expose());
    if let Some(certificate) = &core.certificate {
        write_string(sink, "certificate", certificate.as_str());
    }
    write_protected(sink, "root-grant", core.root_grant.expose());
    write_protected(sink, "revocation-grant", core.revocation_grant.expose());
    if let Some(grant) = &core.enrollment_grant {
        write_protected(sink, "enrollment-grant", grant.expose());
    }

    section(sink, "[trust]");
    emit_trust(&config.trust, sink);

    emit_hop(config, sink);
    emit_control(config, sink);

    // One listener per transport, direct before wss regardless of input order.
    // Filtering (not `find`) keeps an invalid hand-built duplicate visible
    // instead of silently dropping it; the schema never produces one.
    for transport in [Transport::Direct, Transport::Wss] {
        for listener in core
            .listeners
            .iter()
            .filter(|listener| listener.transport == transport)
        {
            emit_listener(listener, sink);
        }
    }

    section(sink, "[addressing]");
    emit_addressing(&core.addressing, sink);

    section(sink, "[routing]");
    emit_routing(&config.routing, sink);

    section(sink, "[enrollment]");
    write_scalar(sink, "enabled", core.enrollment.enabled);
    if core.enrollment.mode == EnrollmentMode::Online {
        write_scalar(sink, "mode", "online");
        write_scalar(
            sink,
            "state",
            core.enrollment.state.as_deref().unwrap_or_default(),
        );
        write_scalar(
            sink,
            "csr-pop",
            core.enrollment.csr_pop.as_deref().unwrap_or_default(),
        );
        write_scalar(
            sink,
            "identity-ttl-seconds",
            core.enrollment.identity_ttl_seconds.unwrap_or_default(),
        );
    }

    section(sink, "[limits]");
    write_scalar(sink, "sessions", core.limits.sessions);
    write_scalar(sink, "streams-per-session", core.limits.streams_per_session);
    write_scalar(sink, "buffer-bytes", core.limits.buffer_bytes);
}

/// Emit the effective intervals for the transports this document selects.
/// Direct precedes WSS; an Edge writes exactly one, while a Core can dial both
/// and therefore writes both.
fn emit_ping_intervals(config: &Config, sink: &mut impl Sink) {
    if let Some(interval) = config.direct_ping_interval {
        write_scalar(sink, "direct-ping-interval-seconds", interval.seconds());
    }
    if let Some(interval) = config.wss_ping_interval {
        write_scalar(sink, "wss-ping-interval-seconds", interval.seconds());
    }
}

fn emit_trust(trust: &Trust, sink: &mut impl Sink) {
    write_string(sink, "network", &trust.network.to_hex());
    write_protected(sink, "root-pin", trust.root_pin.as_str());
    write_protected(sink, "policy", trust.policy.as_str());
}

/// All accepted schema fields (including extensions used by downstream
/// material consumers) must have a deterministic canonical representation.
const HOP_KEY_ORDER: &[&str] = &[
    "roots",
    "identity-ca",
    "policy-mldsa65",
    "core-id",
    "core-generation",
    "core-hop",
    "core-hop-mldsa65",
    "access",
    "access-mldsa65",
    "core-operational",
    "operational-mldsa65",
    "revocation-mldsa65",
    "membership",
    "local-identity",
    "identity-authority",
    "identity-authority-mldsa65",
    "edge-device-id",
    "edge-identity-generation",
    "edge-hop",
    "edge-hop-mldsa65",
    "static-assignment",
    "static-assignment-mldsa65",
];

fn emit_hop(config: &Config, sink: &mut impl Sink) {
    let Some(hop) = config.hop.as_ref() else {
        return;
    };
    section(sink, "[hop]");
    for key in HOP_KEY_ORDER {
        if let Some(value) = hop.get(*key) {
            write_hop_entry(sink, key, value);
        }
    }
    let mut unknown: Vec<(&String, &Value)> = hop
        .iter()
        .filter(|(key, _)| !HOP_KEY_ORDER.contains(&key.as_str()))
        .collect();
    unknown.sort_by(|(left, _), (right, _)| left.as_str().cmp(right.as_str()));
    for (key, value) in unknown {
        write_hop_entry(sink, key.as_str(), value);
    }
}

fn write_hop_entry(sink: &mut impl Sink, key: &str, value: &Value) {
    write_hop_key(sink, key);
    sink.text(" = ");
    match value {
        Value::String(value) => {
            let mut quoted = String::new();
            write_quoted(value.as_str(), |chunk| quoted.push_str(chunk));
            sink.text(&quoted);
        }
        Value::Integer(value) => sink.text(&value.to_string()),
        // The structural schema rejects every other leaf before `Config`.
        _ => {}
    }
    sink.text("\n");
}

fn write_hop_key(sink: &mut impl Sink, key: &str) {
    let bare = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if bare {
        sink.text(key);
    } else {
        let mut quoted = String::new();
        write_quoted(key, |chunk| quoted.push_str(chunk));
        sink.text(&quoted);
    }
}

fn emit_routing(routing: &Routing, sink: &mut impl Sink) {
    write_scalar(sink, "accept-overlay", routing.accept_overlay);
    write_cidrs(sink, "accept", &routing.accept);
    write_cidrs(sink, "advertise", &routing.advertise);
    // `allow-default` is unrepresentable in the model; the emitter writes the
    // only value this phase accepts.
    write_scalar(sink, "allow-default", false);
}

fn emit_addressing(addressing: &Addressing, sink: &mut impl Sink) {
    write_scalar(sink, "dynamic", addressing.dynamic);
    write_cidrs(sink, "pool", &addressing.pool);
    write_statics(sink, "static", &addressing.statics);
}

fn emit_listener(listener: &Listener, sink: &mut impl Sink) {
    section(sink, "[[listen]]");
    write_string(
        sink,
        "transport",
        match listener.transport {
            Transport::Direct => "direct",
            Transport::Wss => "wss",
        },
    );
    write_string(sink, "address", &listener.bind.to_string());
    write_string(sink, "advertise", listener.advertise.as_str());
    write_endpoint_array(sink, "advertise-aliases", &listener.advertise_aliases);
    // `random-path` and `fallback-page` are wss-scoped fields. The model pins
    // `random-path` to false; `fallback-page` is emitted as accepted.
    if let Some(tls) = &listener.tls {
        write_scalar(sink, "random-path", false);
        write_scalar(sink, "fallback-page", listener.fallback_page);
        write_protected(sink, "certificate-chain", tls.certificate_chain.as_str());
        write_protected(sink, "private-key", tls.private_key.expose());
    }
}

pub(super) fn write_section(sink: &mut impl Sink, path: &[&str], array_table: bool) {
    sink.text("\n");
    sink.text(if array_table { "[[" } else { "[" });
    for (index, component) in path.iter().enumerate() {
        if index != 0 {
            sink.text(".");
        }
        write_hop_key(sink, component);
    }
    sink.text(if array_table { "]]\n" } else { "]\n" });
}

fn section(sink: &mut impl Sink, header: &str) {
    sink.text("\n");
    sink.text(header);
    sink.text("\n");
}

fn write_scalar(sink: &mut impl Sink, key: &str, value: impl Display) {
    sink.text(key);
    sink.text(" = ");
    sink.text(&value.to_string());
    sink.text("\n");
}

fn write_string(sink: &mut impl Sink, key: &str, value: &str) {
    sink.text(key);
    sink.text(" = ");
    let mut quoted = String::new();
    write_quoted(value, |chunk| quoted.push_str(chunk));
    sink.text(&quoted);
    sink.text("\n");
}

fn write_endpoint_array(sink: &mut impl Sink, key: &str, values: &[super::model::Endpoint]) {
    if values.is_empty() {
        return;
    }
    sink.text(key);
    sink.text(" = [");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            sink.text(", ");
        }
        write_quoted(value.as_str(), |chunk| sink.text(chunk));
    }
    sink.text("]\n");
}

fn write_protected(sink: &mut impl Sink, key: &str, value: &str) {
    sink.text(key);
    sink.text(" = ");
    sink.protected(value);
    sink.text("\n");
}

fn write_cidrs(sink: &mut impl Sink, key: &str, values: &[Cidr]) {
    sink.text(key);
    sink.text(" = [");
    for (index, cidr) in values.iter().enumerate() {
        if index > 0 {
            sink.text(", ");
        }
        let mut quoted = String::new();
        write_quoted(&cidr.to_string(), |chunk| quoted.push_str(chunk));
        sink.text(&quoted);
    }
    sink.text("]\n");
}

fn write_statics(sink: &mut impl Sink, key: &str, entries: &[StaticAssignment]) {
    sink.text(key);
    sink.text(" = [");
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            sink.text(", ");
        }
        let mut quoted = String::new();
        write_quoted(
            &format!("{}/32={}", entry.address, entry.device.as_str()),
            |chunk| quoted.push_str(chunk),
        );
        sink.text(&quoted);
    }
    sink.text("]\n");
}

/// Quote one TOML 1.2 basic string, streaming the escaped chunks to `emit`.
///
/// The contract's escape set is used: `\"`, `\\`, `\n`, `\t`, and `\u00XX` for
/// every other control character, including CR and DEL. Printable Unicode is
/// passed through byte-for-byte as UTF-8, so a PEM body stays lossless.
/// No copy of `value` is retained; each chunk borrows it and is consumed by the
/// caller's sink before the next character is inspected.
fn write_quoted<F>(value: &str, mut emit: F)
where
    F: FnMut(&str),
{
    const HEX: &[u8; 16] = b"0123456789ABCDEF";

    emit("\"");
    let mut plain_start = 0usize;
    for (index, ch) in value.char_indices() {
        let replacement: Option<&str> = match ch {
            '"' => Some("\\\""),
            '\\' => Some("\\\\"),
            '\n' => Some("\\n"),
            '\t' => Some("\\t"),
            '\u{0}'..='\u{1f}' | '\u{7f}' => {
                if plain_start < index {
                    emit(&value[plain_start..index]);
                }
                let code = u32::from(ch);
                let mut escaped = String::with_capacity(6);
                escaped.push_str("\\u00");
                escaped.push(char::from(HEX[((code >> 4) & 0x0f) as usize]));
                escaped.push(char::from(HEX[(code & 0x0f) as usize]));
                emit(&escaped);
                plain_start = index + ch.len_utf8();
                continue;
            }
            _ => None,
        };
        if let Some(replacement) = replacement {
            if plain_start < index {
                emit(&value[plain_start..index]);
            }
            emit(replacement);
            plain_start = index + ch.len_utf8();
        }
    }
    if plain_start < value.len() {
        emit(&value[plain_start..]);
    }
    emit("\"");
}

#[cfg(test)]
mod tests;
