//! Strict `version = 4` schema: a bounded `toml::Table` in, a typed model out.
//!
//! This module performs **no** I/O, no cryptography, no rendering, no CLI work and
//! no reload handling. It answers exactly one question: does this document match
//! the contract (`docs/config-v4-contract.zh-CN.md` §2–§5), and if so what is its
//! typed form?
//!
//! Refusals are a fixed [`ErrorCode`] plus a schema-owned [`FieldPath`]. User
//! supplied key names and values are never echoed: unknown keys report `*` under
//! their parent path, and messages are static text. `toml::de::Error` never enters
//! this module, so a parser snippet cannot leak an inline private key.
//!
//! Locator acceptance is delegated to
//! `boreas_tunnel::v4_endpoint::V4Endpoint`; this module only maps its three
//! public error classes and adds a schema path. Bind addresses are a separate
//! type and never go through the locator grammar.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use boreas_tunnel::v4_endpoint::{MAX_V4_ENDPOINT_BYTES, V4Endpoint, V4EndpointError, V4Transport};
use boreas_tunnel::ws::WsKeepaliveInterval;
use toml::{Table, Value};

/// Text prefix selecting the compact Base64 spelling of a large signature.
/// Must stay byte-identical to `material::SIG_BASE64_PREFIX` (asserted by a
/// unit test): the schema layer cannot depend on `material`, which is gated
/// behind `openssl-inner-tls`, so the constant is mirrored here.
pub(crate) const SIGNATURE_BASE64_PREFIX: &str = "base64:";

use super::model::{
    Addressing, BUFFER_BYTES_MAX, BUFFER_BYTES_MIN, BindAddr, Body, CORE_CONTROL_MAX, Cidr, Config,
    ControlEvidence, Core, DEFAULT_BUFFER_BYTES, DEFAULT_INSTANCE, DEFAULT_SESSIONS,
    DEFAULT_STREAMS_PER_SESSION, DEVICE_ID_MAX, DeviceId, Edge, Endpoint, EndpointKind, Enrollment,
    EnrollmentMode, GRANT_MAX, Grant, INSTANCE_MAX, Limits, Listener, NetworkId, POLICY_MAX,
    POOL_MAX, PRIVATE_CREDENTIAL_MAX, PublicBlob, ROOT_PIN_MAX, ROUTE_PREFIX_MAX, Role, Routing,
    SESSIONS_MAX, STATIC_MAX, STREAMS_PER_SESSION_MAX, Secret, StaticAssignment,
    TLS_CERTIFICATE_CHAIN_MAX, TLS_PRIVATE_KEY_MAX, TlsMaterial, Transport, Trust,
};

/// Stable, machine-readable refusal classes. `as_str` values are the codes used by
/// tests and by the future CLI; they must not drift with message wording.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    VersionMissing,
    VersionNotInteger,
    VersionLegacy,
    VersionUnsupported,
    UnknownField,
    MissingField,
    TypeMismatch,
    EnumValue,
    CanonicalForm,
    Range,
    RoleShapeConflict,
    RoleForbiddenSection,
    SecretEmpty,
    SecretTooLong,
    SecretNul,
    SecretControl,
    UnusedSecret,
    EndpointUnsupportedScheme,
    EndpointInvalidDirect,
    EndpointInvalidWss,
    EndpointAdvertiseMismatch,
    ListenerCount,
    ListenerDuplicateTransport,
    ListenerBindInvalid,
    ListenerBindDuplicate,
    ListenerBindOverlapUnproven,
    ListenerFieldScope,
    ListenerCredentialPair,
    WsKeepaliveScope,
    DirectKeepaliveScope,
    AddressNotHost32,
    AddressInvalid,
    PoolNotCanonical,
    PoolOverlap,
    PoolRequiresDynamic,
    StaticInPool,
    StaticDuplicate,
    RoutePrefix,
    RouteDuplicate,
    DefaultRouteUnsupported,
    PendingFeature,
}

impl ErrorCode {
    /// Stable code string (matches the contract's error-code index).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VersionMissing => "E_VERSION_MISSING",
            Self::VersionNotInteger => "E_VERSION_NOT_INTEGER",
            Self::VersionLegacy => "E_VERSION_LEGACY",
            Self::VersionUnsupported => "E_VERSION_UNSUPPORTED",
            Self::UnknownField => "E_UNKNOWN_FIELD",
            Self::MissingField => "E_MISSING_FIELD",
            Self::TypeMismatch => "E_TYPE_MISMATCH",
            Self::EnumValue => "E_ENUM",
            Self::CanonicalForm => "E_CANONICAL_FORM",
            Self::Range => "E_RANGE",
            Self::RoleShapeConflict => "E_ROLE_AMBIGUOUS",
            Self::RoleForbiddenSection => "E_ROLE_SECTION_FORBIDDEN",
            Self::SecretEmpty => "E_SECRET_EMPTY",
            Self::SecretTooLong => "E_SECRET_TOO_LONG",
            Self::SecretNul => "E_SECRET_NUL",
            Self::SecretControl => "E_SECRET_CONTROL",
            Self::UnusedSecret => "E_UNUSED_SECRET",
            Self::EndpointUnsupportedScheme => "E_ENDPOINT_UNSUPPORTED_SCHEME",
            Self::EndpointInvalidDirect => "E_ENDPOINT_INVALID_DIRECT",
            Self::EndpointInvalidWss => "E_ENDPOINT_INVALID_WSS",
            Self::EndpointAdvertiseMismatch => "E_ENDPOINT_ADVERTISE_MISMATCH",
            Self::ListenerCount => "E_CORE_LISTENER_COUNT",
            Self::ListenerDuplicateTransport => "E_CORE_LISTENER_DUPLICATE_TRANSPORT",
            Self::ListenerBindInvalid => "E_LISTENER_BIND",
            Self::ListenerBindDuplicate => "E_CORE_LISTENER_BIND_DUPLICATE",
            Self::ListenerBindOverlapUnproven => "E_CORE_LISTENER_BIND_OVERLAP_UNPROVEN",
            Self::ListenerFieldScope => "E_LISTENER_FIELD_SCOPE",
            Self::ListenerCredentialPair => "E_LISTENER_CREDENTIAL_PAIR",
            Self::WsKeepaliveScope => "E_WS_KEEPALIVE_SCOPE",
            Self::DirectKeepaliveScope => "E_DIRECT_KEEPALIVE_SCOPE",
            Self::AddressNotHost32 => "E_ADDRESS_NOT_HOST32",
            Self::AddressInvalid => "E_ADDRESS_INVALID",
            Self::PoolNotCanonical => "E_POOL_NOT_CANONICAL",
            Self::PoolOverlap => "E_POOL_OVERLAP",
            Self::PoolRequiresDynamic => "E_POOL_REQUIRES_DYNAMIC",
            Self::StaticInPool => "E_STATIC_IN_POOL",
            Self::StaticDuplicate => "E_STATIC_DUPLICATE",
            Self::RoutePrefix => "E_ROUTE_PREFIX",
            Self::RouteDuplicate => "E_ROUTE_DUPLICATE",
            Self::DefaultRouteUnsupported => "E_DEFAULT_ROUTE_UNSUPPORTED",
            Self::PendingFeature => "E_FEATURE_PENDING",
        }
    }

    /// Static message. Never contains document text.
    pub fn message(self) -> &'static str {
        match self {
            Self::VersionMissing => "the document must declare an integer `version`",
            Self::VersionNotInteger => "`version` must be a TOML integer, not a string or float",
            Self::VersionLegacy => {
                "this document declares a legacy version; v4 does not read v1/v2/v3 documents"
            }
            Self::VersionUnsupported => "unsupported `version`; only 4 is understood",
            Self::UnknownField => "unknown field; v4 rejects unlisted keys at every level",
            Self::MissingField => "required field is missing",
            Self::TypeMismatch => "field has the wrong TOML type",
            Self::EnumValue => "field value is not one of the accepted literals",
            Self::CanonicalForm => "field is not in its one canonical spelling",
            Self::Range => "field value is outside the accepted bound",
            Self::RoleShapeConflict => {
                "document must be either Edge (endpoint, no [node]) or Core ([node], no endpoint)"
            }
            Self::RoleForbiddenSection => "document shape does not allow this section",
            Self::SecretEmpty => "secret or authorization value must not be empty",
            Self::SecretTooLong => "secret or authorization value exceeds its byte bound",
            Self::SecretNul => "secret or authorization value contains a NUL byte",
            Self::SecretControl => "value contains a forbidden control character",
            Self::UnusedSecret => {
                "an authorization is present although the capability it grants is disabled"
            }
            Self::EndpointUnsupportedScheme => {
                "locator must be exact lowercase direct:// or wss://"
            }
            Self::EndpointInvalidDirect => {
                "direct locator is not a valid numeric IP or DNS hostname endpoint with a port"
            }
            Self::EndpointInvalidWss => "wss locator is not a valid explicit WSS endpoint",
            Self::EndpointAdvertiseMismatch => {
                "advertised locator scheme does not match the listener transport"
            }
            Self::ListenerCount => "a Core must declare exactly one or two listeners",
            Self::ListenerDuplicateTransport => "each transport may appear at most once",
            Self::ListenerBindInvalid => {
                "bind address must be a literal IPv4/IPv6 socket with a nonzero port"
            }
            Self::ListenerBindDuplicate => "two listeners bind the same socket",
            Self::ListenerBindOverlapUnproven => {
                "same port with a wildcard address; disjointness cannot be proven, so it is refused"
            }
            Self::ListenerFieldScope => "field belongs to the other transport",
            Self::ListenerCredentialPair => {
                "certificate-chain and private-key must both be present or both absent"
            }
            Self::WsKeepaliveScope => {
                "wss-ping-interval-seconds is only effective for a document with a local WSS \
                 stream; a Direct-only Edge has none"
            }
            Self::DirectKeepaliveScope => {
                "direct-ping-interval-seconds is only effective for a document with a local \
                 Direct stream; a WSS-only Edge has none"
            }
            Self::AddressNotHost32 => "static address must be a single host address with /32",
            Self::AddressInvalid => "address is not a valid host address",
            Self::PoolNotCanonical => {
                "pool entry must be a canonical IPv4 CIDR with zero host bits and prefix 8..=32"
            }
            Self::PoolOverlap => "pool entries must not overlap",
            Self::PoolRequiresDynamic => "a pool is only meaningful when dynamic allocation is on",
            Self::StaticInPool => "a static reservation must not fall inside a dynamic pool",
            Self::StaticDuplicate => "static address and device id must each be unique",
            Self::RoutePrefix => {
                "routing prefix must be canonical IPv4 with prefix 8..=32 and no default route"
            }
            Self::RouteDuplicate => "a routing prefix is listed more than once",
            Self::DefaultRouteUnsupported => {
                "allow-default is refused: a default route can cut management access"
            }
            Self::PendingFeature => {
                "field is a pending feature; it cannot be enabled in this phase"
            }
        }
    }
}

/// Schema-owned path: fixed table/field names plus an optional array index. It
/// never carries document text, so it is safe in logs and test assertions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FieldPath {
    parent: &'static str,
    index: Option<u16>,
    leaf: &'static str,
    unknown: bool,
}

impl FieldPath {
    pub const fn field(parent: &'static str, leaf: &'static str) -> Self {
        Self {
            parent,
            index: None,
            leaf,
            unknown: false,
        }
    }

    pub const fn indexed(parent: &'static str, index: u16, leaf: &'static str) -> Self {
        Self {
            parent,
            index: Some(index),
            leaf,
            unknown: false,
        }
    }

    pub const fn unknown(parent: &'static str) -> Self {
        Self {
            parent,
            index: None,
            leaf: "",
            unknown: true,
        }
    }

    pub const fn unknown_indexed(parent: &'static str, index: u16) -> Self {
        Self {
            parent,
            index: Some(index),
            leaf: "",
            unknown: true,
        }
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.parent.is_empty() {
            f.write_str(self.parent)?;
        }
        if let Some(index) = self.index {
            write!(f, "[{index}]")?;
        }
        if self.unknown {
            if !self.parent.is_empty() || self.index.is_some() {
                f.write_str(".")?;
            }
            return f.write_str("*");
        }
        if !self.leaf.is_empty() {
            if !self.parent.is_empty() || self.index.is_some() {
                f.write_str(".")?;
            }
            f.write_str(self.leaf)?;
        }
        Ok(())
    }
}

/// One refusal: stable code plus schema-owned path. No document text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError {
    pub code: ErrorCode,
    pub path: FieldPath,
}

impl ConfigError {
    pub const fn new(code: ErrorCode, path: FieldPath) -> Self {
        Self { code, path }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}: {}",
            self.code.as_str(),
            self.path,
            self.code.message()
        )
    }
}

impl std::error::Error for ConfigError {}

const fn fail(code: ErrorCode, path: FieldPath) -> ConfigError {
    ConfigError::new(code, path)
}

const fn top(leaf: &'static str) -> FieldPath {
    FieldPath::field("", leaf)
}

const fn child(parent: &'static str, leaf: &'static str) -> FieldPath {
    FieldPath::field(parent, leaf)
}

const fn item(parent: &'static str, index: u16, leaf: &'static str) -> FieldPath {
    FieldPath::indexed(parent, index, leaf)
}

const EDGE_KEYS: &[&str] = &[
    "version",
    "instance",
    "endpoint",
    "address",
    "direct-ping-interval-seconds",
    "wss-ping-interval-seconds",
    "credential",
    "trust",
    "routing",
    "business",
    "hop",
    "endpoints",
];
const CORE_KEYS: &[&str] = &[
    "version",
    "instance",
    "direct-ping-interval-seconds",
    "wss-ping-interval-seconds",
    "node",
    "trust",
    "listen",
    "addressing",
    "routing",
    "enrollment",
    "limits",
    "business",
    "hop",
    "core",
];

/// `[core]` holds only the self-contained public control evidence subtable.
/// The name is deliberately reserved so a future section cannot squat on the
/// merged document root and shadow `[core.control]`.
const CORE_SECTION_KEYS: &[&str] = &["control"];

/// Top-level keys of `[core.control]`: exactly the evidence objects the
/// revocation runtime consumes. Anything else is an unknown evidence field.
pub(crate) const CORE_CONTROL_PARENT: &str = "core.control";

pub(crate) const CORE_CONTROL_KEYS: &[&str] = &[
    "manifest",
    "manifest-mldsa65",
    "grants",
    "revokers",
    "key-bindings",
    "status",
    "peer-hops",
    "peers",
    "fence",
    // Optional root-signed Core-to-Core relay authorizations (Task C).
    // Absent means no relay (legacy single-Core/REVOKE unchanged); present
    // entries are validated all-or-none by `material::control_evidence`.
    "relay-grants",
];
const CREDENTIAL_KEYS: &[&str] = &["private", "certificate", "device-mldsa65-private"];
const TRUST_KEYS: &[&str] = &["network", "root-pin", "policy"];
const NODE_KEYS: &[&str] = &[
    "role",
    "private",
    "certificate",
    "root-grant",
    "revocation-grant",
    "enrollment-grant",
];
const LISTENER_KEYS: &[&str] = &[
    "transport",
    "address",
    "advertise",
    "advertise-aliases",
    "random-path",
    "fallback-page",
    "certificate-chain",
    "private-key",
];
const ADDRESSING_KEYS: &[&str] = &["dynamic", "pool", "static"];
const ROUTING_KEYS: &[&str] = &["accept-overlay", "accept", "advertise", "allow-default"];
const ENROLLMENT_KEYS: &[&str] = &[
    "enabled",
    "mode",
    "state",
    "csr-pop",
    "identity-ttl-seconds",
];

/// The only accepted `[enrollment].csr-pop` value: ML-DSA-65 PKCS#10
/// self-signature proof of possession. Closed set — there is no alias and the
/// retired `csr-pop-oid` key is rejected as an unknown field.
pub(crate) const ENROLLMENT_CSR_POP_MLDSA65_PKCS10: &str = "mldsa65-pkcs10";
const LIMITS_KEYS: &[&str] = &["sessions", "streams-per-session", "buffer-bytes"];

// `[hop]` is an opaque-to-schema payload only in value encoding, not in its
// key space. Keep the structural allowlists here so static check/show/digest
// reject include/path/override extensions before any runtime material decoder
// is available. `material` shares these lists for its defensive recheck.
pub(crate) const BUSINESS_KEYS: &[&str] = &[
    "enabled",
    "allowed-udp-ports",
    "allowed-tcp-ports",
    "renew-before-seconds",
    "route-grant",
    "route-grant-authorization",
    "route-grant-mldsa65",
];
pub(crate) const EDGE_HOP_KEYS: &[&str] = &[
    "roots",
    "identity-ca",
    "policy-mldsa65",
    "core-id",
    "core-generation",
    "core-hop",
    "core-hop-mldsa65",
    "access",
    "access-mldsa65",
    "edge-device-id",
    "edge-identity-generation",
    "edge-hop",
    "edge-hop-mldsa65",
    "core-operational",
    "operational-mldsa65",
    "static-assignment",
    "static-assignment-mldsa65",
    // Dynamic-address bundle. `material` verifies the set atomically and
    // only on the dynamic path; this list only names the static key space.
    "directory",
    "directory-mldsa65",
    "fence",
    "fence-mldsa65",
    "device-identity",
    "issuer-authorization",
    "issuer-mldsa65",
    "allocator-epoch",
    "ack-timeout-seconds",
    "lease-ttl-seconds",
    "hold-floor-seconds",
    "hold-ceiling-seconds",
    "release-hold-seconds",
    "issuer-epoch",
    "directory-head-sequence",
    "directory-head-hash",
    "fence-head-sequence",
    "fence-head-digest",
];
pub(crate) const CORE_HOP_KEYS: &[&str] = &[
    "roots",
    "identity-ca",
    "policy-mldsa65",
    "core-id",
    "core-generation",
    "core-hop",
    "core-hop-mldsa65",
    "access",
    "access-mldsa65",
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
    // Dynamic-address bundle (see `EDGE_HOP_KEYS` above).
    "directory",
    "directory-mldsa65",
    "fence",
    "fence-mldsa65",
    "device-identity",
    "issuer-authorization",
    "issuer-mldsa65",
    "allocator-epoch",
    "ack-timeout-seconds",
    "lease-ttl-seconds",
    "hold-floor-seconds",
    "hold-ceiling-seconds",
    "release-hold-seconds",
    "issuer-epoch",
    "directory-head-sequence",
    "directory-head-hash",
    "fence-head-sequence",
    "fence-head-digest",
];

/// Parse one already-merged `version = 4` document.
///
/// The caller owns reading the bytes, enforcing document-size bounds, rejecting
/// symlinks/permissions and mapping TOML syntax errors without echoing source
/// text. This function only inspects the given table.
pub fn parse_document(table: &Table) -> Result<Config, ConfigError> {
    version(table)?;
    match shape(table)? {
        Role::Edge => parse_edge_document(table),
        Role::Core => parse_core_document(table),
    }
}

fn version(table: &Table) -> Result<i64, ConfigError> {
    let path = top("version");
    let value = match table.get("version") {
        Some(value) => value,
        None => return Err(fail(ErrorCode::VersionMissing, path)),
    };
    match value.as_integer() {
        None => Err(fail(ErrorCode::VersionNotInteger, path)),
        Some(4) => Ok(4),
        Some(1..=3) => Err(fail(ErrorCode::VersionLegacy, path)),
        Some(_) => Err(fail(ErrorCode::VersionUnsupported, path)),
    }
}

/// Shape is decided by presence, never by a `role` claim on the Edge side.
fn shape(table: &Table) -> Result<Role, ConfigError> {
    let has_endpoint = table.get("endpoint").is_some();
    let has_node = table.get("node").is_some();
    match (has_endpoint, has_node) {
        (true, false) => Ok(Role::Edge),
        (false, true) => Ok(Role::Core),
        _ => Err(fail(ErrorCode::RoleShapeConflict, top("role"))),
    }
}

/// A self-contained Edge credential (see `credential_bundle`), which holds the
/// signed material a full document spells out and is therefore much larger
/// than a single private key.
const CREDENTIAL_BUNDLE_PREFIX: &str = "bvc2:";
const CREDENTIAL_BUNDLE_MAX: usize = 131_072 + CREDENTIAL_BUNDLE_PREFIX.len();

fn parse_edge_document(table: &Table) -> Result<Config, ConfigError> {
    if table.get("node").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("node")));
    }
    if table.get("listen").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("listen")));
    }
    if table.get("addressing").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("addressing")));
    }
    if table.get("enrollment").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("enrollment")));
    }
    if table.get("limits").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("limits")));
    }
    reject_unknown(table, EDGE_KEYS, "")?;
    let hop = hop(table, Role::Edge)?;

    let instance = instance(table)?;
    let endpoint = endpoint_field(table, "endpoint", top("endpoint"))?;
    let endpoints = endpoint_array_field(table, "endpoints", top("endpoints"))?;
    let endpoint_count = 1 + endpoints.len();
    if endpoint_count > super::model::MAX_ALTERNATE_LOCATORS {
        return Err(fail(ErrorCode::Range, top("endpoints")));
    }
    for alt in &endpoints {
        if alt.kind() != endpoint.kind() || alt == &endpoint || endpoints.iter().filter(|e| e == &alt).count() > 1 {
            return Err(fail(ErrorCode::EndpointAdvertiseMismatch, top("endpoints")));
        }
    }
    let requested_wss = parse_ping_interval(
        table,
        "wss-ping-interval-seconds",
        top("wss-ping-interval-seconds"),
    )?;
    let requested_direct = parse_ping_interval(
        table,
        "direct-ping-interval-seconds",
        top("direct-ping-interval-seconds"),
    )?;
    let (wss_ping_interval, direct_ping_interval) = match endpoint.kind() {
        EndpointKind::Wss => {
            if requested_direct.is_some() {
                return Err(fail(
                    ErrorCode::DirectKeepaliveScope,
                    top("direct-ping-interval-seconds"),
                ));
            }
            (Some(requested_wss.unwrap_or_default()), None)
        }
        EndpointKind::Direct => {
            if requested_wss.is_some() {
                return Err(fail(
                    ErrorCode::WsKeepaliveScope,
                    top("wss-ping-interval-seconds"),
                ));
            }
            (None, Some(requested_direct.unwrap_or_default()))
        }
    };
    let address = match table.get("address") {
        None => None,
        Some(value) => Some(static_host(
            string_at(value, top("address"))?,
            top("address"),
        )?),
    };
    let credential = required_table(table, "credential", top("credential"))?;
    reject_unknown(credential, CREDENTIAL_KEYS, "credential")?;
    let private_text = credential.get("private").and_then(Value::as_str);
    if private_text.is_some_and(|text| text.starts_with("bvc1:")) {
        return Err(fail(
            ErrorCode::VersionUnsupported,
            child("credential", "private"),
        ));
    }
    let bundled = private_text.is_some_and(|text| text.starts_with(CREDENTIAL_BUNDLE_PREFIX));
    let private = secret_field(
        credential,
        "private",
        child("credential", "private"),
        if bundled {
            CREDENTIAL_BUNDLE_MAX
        } else {
            PRIVATE_CREDENTIAL_MAX
        },
    )?;
    let certificate = optional_public_blob(
        credential,
        "certificate",
        child("credential", "certificate"),
        TLS_CERTIFICATE_CHAIN_MAX,
    )?;
    let device_mldsa65_private = optional_secret_field(
        credential,
        "device-mldsa65-private",
        child("credential", "device-mldsa65-private"),
        PRIVATE_CREDENTIAL_MAX,
    )?;
    let trust = trust(table)?;
    let routing = routing(table)?;

    let business = business_section(table)?;
    Ok(Config {
        business,
        role: Role::Edge,
        instance,
        trust,
        routing,
        body: Body::Edge(Edge {
            endpoint,
            endpoints,
            address,
            credential: private,
            certificate,
            device_mldsa65_private,
        }),
        wss_ping_interval,
        direct_ping_interval,
        hop,
        // An Edge document never carries control evidence: the whole `[core]`
        // section is outside `EDGE_KEYS`, so this is always `None` here.
        control: None,
    })
}

fn parse_core_document(table: &Table) -> Result<Config, ConfigError> {
    if table.get("endpoint").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("endpoint")));
    }
    if table.get("address").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("address")));
    }
    if table.get("credential").is_some() {
        return Err(fail(ErrorCode::RoleForbiddenSection, top("credential")));
    }
    reject_unknown(table, CORE_KEYS, "")?;
    let hop = hop(table, Role::Core)?;

    let instance = instance(table)?;
    // A Core can dial either transport, so both local policies are always
    // effective: an omitted value means that transport's default interval.
    let wss_ping_interval = parse_ping_interval(
        table,
        "wss-ping-interval-seconds",
        top("wss-ping-interval-seconds"),
    )?
    .unwrap_or_default();
    let direct_ping_interval = parse_ping_interval(
        table,
        "direct-ping-interval-seconds",
        top("direct-ping-interval-seconds"),
    )?
    .unwrap_or_default();
    let node = required_table(table, "node", top("node"))?;
    reject_unknown(node, NODE_KEYS, "node")?;
    let role = string_at(
        require(node, "role", child("node", "role"))?,
        child("node", "role"),
    )?;
    if role != "core" {
        return Err(fail(ErrorCode::EnumValue, child("node", "role")));
    }
    let private = secret_field(
        node,
        "private",
        child("node", "private"),
        PRIVATE_CREDENTIAL_MAX,
    )?;
    let certificate = optional_public_blob(
        node,
        "certificate",
        child("node", "certificate"),
        TLS_CERTIFICATE_CHAIN_MAX,
    )?;
    let root_grant = grant_field(node, "root-grant", child("node", "root-grant"))?;
    let revocation_grant =
        grant_field(node, "revocation-grant", child("node", "revocation-grant"))?;
    let enrollment_grant = match node.get("enrollment-grant") {
        None => None,
        Some(value) => Some(grant_value(
            string_at(value, child("node", "enrollment-grant"))?,
            child("node", "enrollment-grant"),
        )?),
    };
    let trust = trust(table)?;
    let listeners = listeners(table)?;
    let addressing = addressing(table)?;
    let routing = routing(table)?;
    let enrollment = enrollment(table)?;
    let limits = limits(table)?;
    // A Core document is self-contained: public control evidence is read from
    // this same document, never from a second file. An Edge has no control
    // section and `[core]` is refused there by `EDGE_KEYS`.
    let control = core_control(table)?;
    if enrollment.enabled && enrollment_grant.is_none() {
        return Err(fail(
            ErrorCode::MissingField,
            child("node", "enrollment-grant"),
        ));
    }
    if !enrollment.enabled && enrollment_grant.is_some() {
        return Err(fail(
            ErrorCode::UnusedSecret,
            child("node", "enrollment-grant"),
        ));
    }

    let business = business_section(table)?;
    Ok(Config {
        business,
        role: Role::Core,
        instance,
        trust,
        routing,
        body: Body::Core(Core {
            private,
            certificate,
            root_grant,
            revocation_grant,
            enrollment_grant,
            listeners,
            addressing,
            enrollment,
            limits,
        }),
        wss_ping_interval: Some(wss_ping_interval),
        direct_ping_interval: Some(direct_ping_interval),
        hop,
        control,
    })
}

/// Optional public `[core.control]` evidence subtable of a Core document.
///
/// The document must stay self-contained: the merged table is the only source
/// of control evidence, so this function refuses a key it does not know instead
/// of letting an unknown evidence object reach the runtime. Only the outer
/// shape, the key space and the encoded-size bound are enforced here; the exact
/// deterministic decoder (base64/hex decoding, per-object caps, duplicates) is
/// `material::control_evidence`, which runs on the stored table verbatim.
///
/// No private key is accepted in this section. Signing keys stay in `[node]`;
/// every accepted leaf is a public signed object or a public signature, and the
/// decoder refuses anything else.
fn core_control(table: &Table) -> Result<Option<ControlEvidence>, ConfigError> {
    let Some(value) = table.get("core") else {
        return Ok(None);
    };
    let section = table_at(value, top("core"))?;
    reject_unknown(section, CORE_SECTION_KEYS, "core")?;
    let control = match section.get("control") {
        Some(control) => table_at(control, child("core", "control"))?,
        None => return Ok(None),
    };
    reject_unknown(control, CORE_CONTROL_KEYS, CORE_CONTROL_PARENT)?;
    // Re-encode with the canonical TOML writer: the bound is on the evidence
    // block itself, independent of comments, key order or shard layout, so the
    // single-file and directory forms stay byte-identical in meaning.
    let encoded_len = toml::to_string(&toml::Value::Table(control.clone()))
        .map_err(|_| fail(ErrorCode::TypeMismatch, child("core", "control")))?
        .len();
    if encoded_len > CORE_CONTROL_MAX {
        return Err(fail(ErrorCode::Range, child("core", "control")));
    }
    Ok(Some(ControlEvidence::from_table(
        control.clone(),
        encoded_len,
    )))
}

fn instance(table: &Table) -> Result<String, ConfigError> {
    let path = top("instance");
    let raw = match optional_string(table, "instance", path)? {
        None => return Ok(String::from(DEFAULT_INSTANCE)),
        Some(value) => value,
    };
    if !instance_valid(raw) {
        return Err(fail(ErrorCode::CanonicalForm, path));
    }
    Ok(raw.to_owned())
}

fn instance_valid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > INSTANCE_MAX {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// Optional public `[hop]` table. Keys are role-enumerated; only string and
/// integer leaves are accepted. This ensures arbitrary unknown fields,
/// includes, overrides, and external-path directives cannot bypass the
/// top-level strict schema merely by being nested under `hop`.
fn hop(table: &Table, role: Role) -> Result<Option<Table>, ConfigError> {
    let Some(value) = table.get("hop") else {
        return Ok(None);
    };
    let hop = table_at(value, top("hop"))?;
    let allowed = match role {
        Role::Edge => EDGE_HOP_KEYS,
        Role::Core => CORE_HOP_KEYS,
    };
    if hop.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(fail(ErrorCode::UnknownField, FieldPath::unknown("hop")));
    }
    if hop
        .iter()
        .any(|(_, value)| !matches!(value, Value::String(_) | Value::Integer(_)))
    {
        return Err(fail(ErrorCode::TypeMismatch, top("hop")));
    }
    Ok(Some(hop.clone()))
}

/// Parse one optional top-level transport ping interval.
///
/// The accepted range (1..=86400) and the default are owned by
/// [`WsKeepaliveInterval`]; this function only rejects negatives before the
/// unsigned conversion and attaches the schema path. A non-integer value is a
/// type mismatch, never a silently ignored setting.
fn parse_ping_interval(
    table: &Table,
    key: &str,
    path: FieldPath,
) -> Result<Option<WsKeepaliveInterval>, ConfigError> {
    let value = match optional_integer(table, key, path)? {
        None => return Ok(None),
        Some(value) => value,
    };
    let seconds = u64::try_from(value).map_err(|_| fail(ErrorCode::Range, path))?;
    WsKeepaliveInterval::new(seconds)
        .map(Some)
        .map_err(|_| fail(ErrorCode::Range, path))
}

fn trust(table: &Table) -> Result<Trust, ConfigError> {
    let table = required_table(table, "trust", top("trust"))?;
    reject_unknown(table, TRUST_KEYS, "trust")?;
    let network = network_field(table)?;
    let root_pin = public_blob_field(
        table,
        "root-pin",
        child("trust", "root-pin"),
        ROOT_PIN_MAX,
        true,
    )?;
    let policy = public_blob_field(table, "policy", child("trust", "policy"), POLICY_MAX, false)?;
    Ok(Trust {
        network,
        root_pin,
        policy,
    })
}

fn network_field(table: &Table) -> Result<NetworkId, ConfigError> {
    let path = child("trust", "network");
    let raw = string_at(require(table, "network", path)?, path)?;
    let canonical_hex = raw
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase());
    if raw.len() != 32 || !canonical_hex {
        return Err(fail(ErrorCode::CanonicalForm, path));
    }
    let mut octets = [0u8; 16];
    for (index, pair) in raw.as_bytes().chunks(2).enumerate() {
        octets[index] = (hex_digit(pair[0]) << 4) | hex_digit(pair[1]);
    }
    Ok(NetworkId::from_octets(octets))
}

const fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

fn routing(table: &Table) -> Result<Routing, ConfigError> {
    let value = match table.get("routing") {
        Some(value) => value,
        None => return Ok(Routing::default()),
    };
    let table = table_at(value, top("routing"))?;
    reject_unknown(table, ROUTING_KEYS, "routing")?;
    let accept_overlay =
        optional_bool(table, "accept-overlay", child("routing", "accept-overlay"))?;
    if optional_bool(table, "allow-default", child("routing", "allow-default"))? {
        return Err(fail(
            ErrorCode::DefaultRouteUnsupported,
            child("routing", "allow-default"),
        ));
    }
    let accept = cidr_array_field(
        table,
        "accept",
        child("routing", "accept"),
        ROUTE_PREFIX_MAX,
        ErrorCode::RoutePrefix,
        ErrorCode::RouteDuplicate,
    )?;
    let advertise = cidr_array_field(
        table,
        "advertise",
        child("routing", "advertise"),
        ROUTE_PREFIX_MAX,
        ErrorCode::RoutePrefix,
        ErrorCode::RouteDuplicate,
    )?;
    Ok(Routing {
        accept_overlay,
        accept,
        advertise,
    })
}

fn enrollment(table: &Table) -> Result<Enrollment, ConfigError> {
    let value = match table.get("enrollment") {
        Some(value) => value,
        None => return Ok(Enrollment::default()),
    };
    let table = table_at(value, top("enrollment"))?;
    reject_unknown(table, ENROLLMENT_KEYS, "enrollment")?;
    let enabled = optional_bool(table, "enabled", child("enrollment", "enabled"))?;
    let mode = enrollment_mode(table)?;
    let state = optional_string(table, "state", child("enrollment", "state"))?;
    let csr_pop = optional_string(table, "csr-pop", child("enrollment", "csr-pop"))?;
    let identity_ttl_seconds = optional_integer(
        table,
        "identity-ttl-seconds",
        child("enrollment", "identity-ttl-seconds"),
    )?;
    match (enabled, mode) {
        (false, EnrollmentMode::Disabled) => {
            if state.is_some() || csr_pop.is_some() || identity_ttl_seconds.is_some() {
                return Err(fail(ErrorCode::UnusedSecret, top("enrollment")));
            }
            Ok(Enrollment::default())
        }
        (true, EnrollmentMode::Online) => {
            let state = match state {
                Some(value) if enrollment_state_name_valid(value) => value.to_owned(),
                _ => return Err(fail(ErrorCode::CanonicalForm, child("enrollment", "state"))),
            };
            let csr_pop = match csr_pop {
                Some(ENROLLMENT_CSR_POP_MLDSA65_PKCS10) => {
                    ENROLLMENT_CSR_POP_MLDSA65_PKCS10.to_owned()
                }
                _ => {
                    return Err(fail(ErrorCode::EnumValue, child("enrollment", "csr-pop")));
                }
            };
            let identity_ttl_seconds = match identity_ttl_seconds {
                Some(value) if (60..=86_400).contains(&value) => u64::try_from(value).unwrap_or(0),
                _ => {
                    return Err(fail(
                        ErrorCode::Range,
                        child("enrollment", "identity-ttl-seconds"),
                    ));
                }
            };
            Ok(Enrollment {
                enabled: true,
                mode: EnrollmentMode::Online,
                state: Some(state),
                csr_pop: Some(csr_pop),
                identity_ttl_seconds: Some(identity_ttl_seconds),
            })
        }
        (false, EnrollmentMode::Online) => {
            Err(fail(ErrorCode::EnumValue, child("enrollment", "mode")))
        }
        (true, EnrollmentMode::Disabled) => {
            // `mode` was omitted. Keep the document parseable so startup can
            // refuse it as enrollment that has no online policy. Online fields
            // without `mode = "online"` are still rejected.
            if state.is_some() || csr_pop.is_some() || identity_ttl_seconds.is_some() {
                return Err(fail(ErrorCode::EnumValue, child("enrollment", "mode")));
            }
            Ok(Enrollment {
                enabled: true,
                mode: EnrollmentMode::Disabled,
                state: None,
                csr_pop: None,
                identity_ttl_seconds: None,
            })
        }
    }
}

fn enrollment_mode(table: &Table) -> Result<EnrollmentMode, ConfigError> {
    match optional_string(table, "mode", child("enrollment", "mode"))? {
        None => Ok(EnrollmentMode::Disabled),
        Some("disabled") => Ok(EnrollmentMode::Disabled),
        Some("online") => Ok(EnrollmentMode::Online),
        Some(_) => Err(fail(ErrorCode::EnumValue, child("enrollment", "mode"))),
    }
}

/// A single relative journal file name. No separator, no parent, no hidden name.
fn enrollment_state_name_valid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0] != b'.'
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.'))
        && !raw.contains("..")
}

fn limits(table: &Table) -> Result<Limits, ConfigError> {
    let value = match table.get("limits") {
        Some(value) => value,
        None => return Ok(Limits::default()),
    };
    let table = table_at(value, top("limits"))?;
    reject_unknown(table, LIMITS_KEYS, "limits")?;
    let sessions = match optional_integer(table, "sessions", child("limits", "sessions"))? {
        None => DEFAULT_SESSIONS,
        Some(value) => to_u16_in_range(value, 1, SESSIONS_MAX, child("limits", "sessions"))?,
    };
    let streams_per_session = match optional_integer(
        table,
        "streams-per-session",
        child("limits", "streams-per-session"),
    )? {
        None => DEFAULT_STREAMS_PER_SESSION,
        Some(value) => to_u16_in_range(
            value,
            1,
            STREAMS_PER_SESSION_MAX,
            child("limits", "streams-per-session"),
        )?,
    };
    let buffer_bytes =
        match optional_integer(table, "buffer-bytes", child("limits", "buffer-bytes"))? {
            None => DEFAULT_BUFFER_BYTES,
            Some(value) => to_usize_in_range(
                value,
                BUFFER_BYTES_MIN,
                BUFFER_BYTES_MAX,
                child("limits", "buffer-bytes"),
            )?,
        };
    Ok(Limits {
        sessions,
        streams_per_session,
        buffer_bytes,
    })
}

fn addressing(table: &Table) -> Result<Addressing, ConfigError> {
    let value = match table.get("addressing") {
        Some(value) => value,
        None => return Ok(Addressing::default()),
    };
    let table = table_at(value, top("addressing"))?;
    reject_unknown(table, ADDRESSING_KEYS, "addressing")?;
    let dynamic = optional_bool(table, "dynamic", child("addressing", "dynamic"))?;
    let pool = cidr_array_field(
        table,
        "pool",
        child("addressing", "pool"),
        POOL_MAX,
        ErrorCode::PoolNotCanonical,
        ErrorCode::PoolOverlap,
    )?;
    let statics = static_array(table)?;
    if dynamic && pool.is_empty() {
        return Err(fail(ErrorCode::MissingField, child("addressing", "pool")));
    }
    if !dynamic && !pool.is_empty() {
        return Err(fail(
            ErrorCode::PoolRequiresDynamic,
            child("addressing", "pool"),
        ));
    }
    for (index, left) in pool.iter().enumerate() {
        for right in pool.iter().skip(index + 1) {
            if left.overlaps(right) {
                return Err(fail(ErrorCode::PoolOverlap, child("addressing", "pool")));
            }
        }
    }
    for entry in &statics {
        if pool.iter().any(|cidr| cidr.contains(entry.address)) {
            return Err(fail(ErrorCode::StaticInPool, child("addressing", "static")));
        }
    }
    Ok(Addressing {
        dynamic,
        pool,
        statics,
    })
}

fn static_array(table: &Table) -> Result<Vec<StaticAssignment>, ConfigError> {
    let path = child("addressing", "static");
    let value = match table.get("static") {
        Some(value) => value,
        None => return Ok(Vec::new()),
    };
    let entries = array_at(value, path)?;
    if entries.len() > STATIC_MAX {
        return Err(fail(ErrorCode::Range, path));
    }
    let mut out: Vec<StaticAssignment> = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = string_at(entry, path)?;
        let (address, device) = match raw.split_once('=') {
            Some(parts) => parts,
            None => return Err(fail(ErrorCode::CanonicalForm, path)),
        };
        let address = static_host(address, path)?;
        if !device_valid(device) {
            return Err(fail(ErrorCode::CanonicalForm, path));
        }
        let duplicate = out
            .iter()
            .any(|existing| existing.address == address || existing.device.as_str() == device);
        if duplicate {
            return Err(fail(ErrorCode::StaticDuplicate, path));
        }
        out.push(StaticAssignment {
            address,
            device: DeviceId::from_validated(device.to_owned()),
        });
    }
    Ok(out)
}

fn device_valid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > DEVICE_ID_MAX {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || *byte == b'.'
            || *byte == b'_'
            || *byte == b'-'
    })
}

/// A static host address: canonical `a.b.c.d/32` with a sane unicast address.
fn static_host(raw: &str, path: FieldPath) -> Result<Ipv4Addr, ConfigError> {
    let cidr = match parse_cidr(raw) {
        Some(cidr) => cidr,
        None => return Err(fail(ErrorCode::AddressInvalid, path)),
    };
    if cidr.prefix() != 32 {
        return Err(fail(ErrorCode::AddressNotHost32, path));
    }
    Ok(cidr.base())
}

fn listeners(table: &Table) -> Result<Vec<Listener>, ConfigError> {
    let path = top("listen");
    // A missing key is the same refusal as an empty list: a Core owns exactly one
    // or two ingress entries, and "no listener" is never a valid Core shape.
    let value = match table.get("listen") {
        Some(value) => value,
        None => return Err(fail(ErrorCode::ListenerCount, path)),
    };
    let entries = array_at(value, path)?;
    if entries.is_empty() || entries.len() > 2 {
        return Err(fail(ErrorCode::ListenerCount, path));
    }
    let mut out: Vec<Listener> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let index = match u16::try_from(index) {
            Ok(index) => index,
            Err(_) => return Err(fail(ErrorCode::ListenerCount, path)),
        };
        out.push(listener(entry, index)?);
    }
    for (index, left) in out.iter().enumerate() {
        for right in out.iter().skip(index + 1) {
            if left.transport == right.transport {
                return Err(fail(ErrorCode::ListenerDuplicateTransport, path));
            }
            // Same classifier the runtime `gate` re-checks. A hand-built model
            // must not be able to bind a pair this function already refused.
            match bind_conflict(left.bind.socket(), right.bind.socket()) {
                BindConflict::None => {}
                BindConflict::Duplicate => {
                    return Err(fail(ErrorCode::ListenerBindDuplicate, path));
                }
                BindConflict::Unproven => {
                    return Err(fail(ErrorCode::ListenerBindOverlapUnproven, path));
                }
            }
        }
    }
    Ok(out)
}

fn listener(entry: &Value, index: u16) -> Result<Listener, ConfigError> {
    let at = |leaf: &'static str| item("listen", index, leaf);
    let table = table_at(entry, at(""))?;
    reject_unknown_at(table, LISTENER_KEYS, index)?;
    let transport_value = require(table, "transport", at("transport"))?;
    let transport = match string_at(transport_value, at("transport"))? {
        "direct" => Transport::Direct,
        "wss" => Transport::Wss,
        _ => return Err(fail(ErrorCode::EnumValue, at("transport"))),
    };
    let bind = bind_field(table, "address", at("address"))?;
    let advertise = endpoint_field(table, "advertise", at("advertise"))?;
    let expected = match transport {
        Transport::Direct => EndpointKind::Direct,
        Transport::Wss => EndpointKind::Wss,
    };
    if advertise.kind() != expected {
        return Err(fail(ErrorCode::EndpointAdvertiseMismatch, at("advertise")));
    }
    let advertise_aliases = endpoint_array_field(table, "advertise-aliases", at("advertise-aliases"))?;
    if 1 + advertise_aliases.len() > super::model::MAX_ALTERNATE_LOCATORS {
        return Err(fail(ErrorCode::Range, at("advertise-aliases")));
    }
    for alt in &advertise_aliases {
        if alt.kind() != advertise.kind() || alt == &advertise || advertise_aliases.iter().filter(|e| e == &alt).count() > 1 {
            return Err(fail(ErrorCode::EndpointAdvertiseMismatch, at("advertise-aliases")));
        }
        let alt_loc: Result<boreas_tunnel::v4_endpoint::V4Endpoint, _> = alt.as_str().parse();
        let primary_loc: Result<boreas_tunnel::v4_endpoint::V4Endpoint, _> = advertise.as_str().parse();
        let same_origin = match (alt_loc.ok().and_then(|u| u.wss_url().cloned()), primary_loc.ok().and_then(|u| u.wss_url().cloned())) {
            (Some(a), Some(b)) => a.port() == b.port() && a.path() == b.path(),
            (None, None) => true,
            _ => false,
        };
        if !same_origin {
            return Err(fail(ErrorCode::EndpointAdvertiseMismatch, at("advertise-aliases")));
        }
    }
    if table.get("random-path").is_some() && transport != Transport::Wss {
        return Err(fail(ErrorCode::ListenerFieldScope, at("random-path")));
    }
    if optional_bool(table, "random-path", at("random-path"))? {
        // Pending: there is no entry-path management runtime yet, and the contract
        // forbids claiming rotation behaviour. Refuse instead of pretending.
        return Err(fail(ErrorCode::PendingFeature, at("random-path")));
    }
    if table.get("fallback-page").is_some() && transport != Transport::Wss {
        return Err(fail(ErrorCode::ListenerFieldScope, at("fallback-page")));
    }
    let fallback_page = optional_bool(table, "fallback-page", at("fallback-page"))?;
    let chain = optional_string(table, "certificate-chain", at("certificate-chain"))?;
    let key = optional_string(table, "private-key", at("private-key"))?;
    let tls = match (transport, chain, key) {
        (Transport::Direct, None, None) => None,
        (Transport::Direct, _, _) => {
            return Err(fail(ErrorCode::ListenerFieldScope, at("certificate-chain")));
        }
        (Transport::Wss, None, _) | (Transport::Wss, _, None) => {
            return Err(fail(
                ErrorCode::ListenerCredentialPair,
                at("certificate-chain"),
            ));
        }
        (Transport::Wss, Some(chain), Some(key)) => Some(TlsMaterial {
            certificate_chain: public_blob_value(
                chain,
                at("certificate-chain"),
                TLS_CERTIFICATE_CHAIN_MAX,
                false,
            )?,
            private_key: secret_value(key, at("private-key"), TLS_PRIVATE_KEY_MAX)?,
        }),
    };
    Ok(Listener {
        transport,
        bind,
        advertise,
        advertise_aliases,
        fallback_page,
        tls,
    })
}

pub(crate) enum BindConflict {
    None,
    Duplicate,
    Unproven,
}

/// Same-port conflict classification.
///
/// The OS bind is the real test; this is deliberately conservative. Two specified
/// addresses may be distinct, but a wildcard on either side of the same port can
/// overlap across families on dual-stack hosts (`[::]` accepting IPv4-mapped
/// sockets), so "cannot prove disjoint" is refused.
///
/// `::ffff:0.0.0.0` is unspecified, not a specified IPv4 address: mapping it to
/// `0.0.0.0` and then comparing equality would hide a wildcard-versus-wildcard
/// or wildcard-versus-specified pair. The runtime gate calls this same function.
pub(crate) fn bind_conflict(left: SocketAddr, right: SocketAddr) -> BindConflict {
    if left == right {
        return BindConflict::Duplicate;
    }
    if left.port() != right.port() {
        return BindConflict::None;
    }
    let left_v4 = normalized_v4(left.ip());
    let right_v4 = normalized_v4(right.ip());
    // `::ffff:0.0.0.0` normalizes to 0.0.0.0 but `IpAddr::is_unspecified` is
    // false for it. Unspecified is classified before mapped-address equality,
    // so this spelling is not accepted beside a real address on the same port.
    if left_v4.is_some_and(|address| address.is_unspecified())
        || right_v4.is_some_and(|address| address.is_unspecified())
        || ip_is_unspecified(left.ip())
        || ip_is_unspecified(right.ip())
    {
        return BindConflict::Unproven;
    }
    if let (Some(left_v4), Some(right_v4)) = (left_v4, right_v4)
        && left_v4 == right_v4
    {
        return BindConflict::Duplicate;
    }
    BindConflict::None
}

fn normalized_v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(address) => mapped_v4(address),
    }
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) addresses name the same socket as the IPv4
/// form; bind overlap must not be fooled by the spelling.
fn mapped_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = address.octets();
    let mapped_prefix =
        (0..10).all(|index| octets[index] == 0) && octets[10] == 0xff && octets[11] == 0xff;
    if mapped_prefix {
        Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ))
    } else {
        None
    }
}

fn ip_is_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => address.is_unspecified(),
        IpAddr::V6(address) => address.is_unspecified(),
    }
}

fn bind_field(table: &Table, key: &str, path: FieldPath) -> Result<BindAddr, ConfigError> {
    let raw = string_at(require(table, key, path)?, path)?;
    let socket: SocketAddr = match raw.parse() {
        Ok(socket) => socket,
        Err(_) => return Err(fail(ErrorCode::ListenerBindInvalid, path)),
    };
    if socket.port() == 0 {
        return Err(fail(ErrorCode::ListenerBindInvalid, path));
    }
    if let IpAddr::V4(address) = socket.ip()
        && (address.is_multicast() || address.is_broadcast())
    {
        return Err(fail(ErrorCode::ListenerBindInvalid, path));
    }
    if let SocketAddr::V6(address) = socket
        && address.scope_id() != 0
    {
        return Err(fail(ErrorCode::ListenerBindInvalid, path));
    }
    Ok(BindAddr::from_checked(socket))
}

fn endpoint_array_field(table: &Table, key: &str, path: FieldPath) -> Result<Vec<Endpoint>, ConfigError> {
    let Some(value) = table.get(key) else { return Ok(Vec::new()); };
    let arr = value.as_array().ok_or_else(|| fail(ErrorCode::CanonicalForm, path))?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let raw = string_at(entry, path)?;
        out.push(endpoint_value(raw, path)?);
    }
    Ok(out)
}

fn endpoint_field(table: &Table, key: &str, path: FieldPath) -> Result<Endpoint, ConfigError> {
    let raw = string_at(require(table, key, path)?, path)?;
    endpoint_value(raw, path)
}

fn endpoint_value(raw: &str, path: FieldPath) -> Result<Endpoint, ConfigError> {
    if raw.is_empty() || raw.len() > MAX_V4_ENDPOINT_BYTES || !raw.is_ascii() {
        return Err(fail(ErrorCode::CanonicalForm, path));
    }
    match raw.parse::<V4Endpoint>() {
        Ok(locator) => {
            let kind = match locator.transport() {
                V4Transport::Direct => EndpointKind::Direct,
                V4Transport::Wss => EndpointKind::Wss,
            };
            Ok(Endpoint::from_checked(locator.to_string(), kind))
        }
        Err(error) => Err(fail(map_locator_error(error), path)),
    }
}

/// One-to-one mapping of the locator module's public error enumeration. An added
/// variant must fail to compile here rather than silently fall into a default.
fn map_locator_error(error: V4EndpointError) -> ErrorCode {
    match error {
        V4EndpointError::UnsupportedScheme => ErrorCode::EndpointUnsupportedScheme,
        V4EndpointError::InvalidDirect => ErrorCode::EndpointInvalidDirect,
        V4EndpointError::InvalidWss => ErrorCode::EndpointInvalidWss,
    }
}

fn secret_field(
    table: &Table,
    key: &str,
    path: FieldPath,
    max: usize,
) -> Result<Secret, ConfigError> {
    let raw = string_at(require(table, key, path)?, path)?;
    secret_value(raw, path, max)
}

fn optional_secret_field(
    table: &Table,
    key: &str,
    path: FieldPath,
    max: usize,
) -> Result<Option<Secret>, ConfigError> {
    match table.get(key) {
        None => Ok(None),
        Some(value) => Ok(Some(secret_value(string_at(value, path)?, path, max)?)),
    }
}

fn secret_value(raw: &str, path: FieldPath, max: usize) -> Result<Secret, ConfigError> {
    Ok(Secret::from_validated(checked_secret_text(raw, path, max)?))
}

fn grant_field(table: &Table, key: &str, path: FieldPath) -> Result<Grant, ConfigError> {
    let raw = string_at(require(table, key, path)?, path)?;
    grant_value(raw, path)
}

fn grant_value(raw: &str, path: FieldPath) -> Result<Grant, ConfigError> {
    Ok(Grant::from_validated(checked_secret_text(
        raw, path, GRANT_MAX,
    )?))
}

/// Bound and control checks only. The encoding is unknown at this phase, so no
/// shape ("looks like a path", "looks like PEM") is ever guessed.
fn checked_secret_text(raw: &str, path: FieldPath, max: usize) -> Result<String, ConfigError> {
    if raw.is_empty() {
        return Err(fail(ErrorCode::SecretEmpty, path));
    }
    if raw.len() > max {
        return Err(fail(ErrorCode::SecretTooLong, path));
    }
    if raw.bytes().any(|byte| byte == 0) {
        return Err(fail(ErrorCode::SecretNul, path));
    }
    if raw
        .bytes()
        .any(|byte| byte < 0x20 && byte != b'\n' && byte != b'\r' && byte != b'\t')
    {
        return Err(fail(ErrorCode::SecretControl, path));
    }
    Ok(raw.to_owned())
}

fn public_blob_field(
    table: &Table,
    key: &str,
    path: FieldPath,
    max: usize,
    single_line: bool,
) -> Result<PublicBlob, ConfigError> {
    let raw = string_at(require(table, key, path)?, path)?;
    public_blob_value(raw, path, max, single_line)
}

fn optional_public_blob(
    table: &Table,
    key: &str,
    path: FieldPath,
    max: usize,
) -> Result<Option<PublicBlob>, ConfigError> {
    match table.get(key) {
        None => Ok(None),
        Some(value) => Ok(Some(public_blob_value(
            string_at(value, path)?,
            path,
            max,
            false,
        )?)),
    }
}

fn public_blob_value(
    raw: &str,
    path: FieldPath,
    max: usize,
    single_line: bool,
) -> Result<PublicBlob, ConfigError> {
    if raw.is_empty() || raw.len() > max {
        return Err(fail(ErrorCode::Range, path));
    }
    if raw.bytes().any(|byte| byte == 0) {
        return Err(fail(ErrorCode::CanonicalForm, path));
    }
    if single_line && raw.bytes().any(|byte| byte == b'\n' || byte == b'\r') {
        return Err(fail(ErrorCode::CanonicalForm, path));
    }
    if raw
        .bytes()
        .any(|byte| byte < 0x20 && byte != b'\n' && byte != b'\r' && byte != b'\t')
    {
        return Err(fail(ErrorCode::CanonicalForm, path));
    }
    Ok(PublicBlob::from_validated(raw.to_owned()))
}

fn cidr_array_field(
    table: &Table,
    key: &str,
    path: FieldPath,
    limit: usize,
    invalid: ErrorCode,
    duplicate: ErrorCode,
) -> Result<Vec<Cidr>, ConfigError> {
    let value = match table.get(key) {
        Some(value) => value,
        None => return Ok(Vec::new()),
    };
    let entries = array_at(value, path)?;
    if entries.len() > limit {
        return Err(fail(ErrorCode::Range, path));
    }
    let mut out: Vec<Cidr> = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = string_at(entry, path)?;
        let cidr = match parse_cidr(raw) {
            Some(cidr) => cidr,
            None => return Err(fail(invalid, path)),
        };
        if out.contains(&cidr) {
            return Err(fail(duplicate, path));
        }
        out.push(cidr);
    }
    Ok(out)
}

/// Strict canonical CIDR: exact IPv4 dotted quad, prefix 8..=32, zero host bits,
/// and a unicast network. Anything else is refused rather than repaired.
fn parse_cidr(raw: &str) -> Option<Cidr> {
    let (address, prefix) = raw.split_once('/')?;
    let base = parse_ipv4(address)?;
    let prefix = parse_prefix(prefix)?;
    if !(8..=32).contains(&prefix) {
        return None;
    }
    if host_bits(base, prefix) != 0 {
        return None;
    }
    if forbidden_network(base) {
        return None;
    }
    Some(Cidr::from_canonical(base, prefix))
}

fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut seen = 0usize;
    for part in text.split('.') {
        if seen >= octets.len() {
            return None;
        }
        octets[seen] = parse_octet(part)?;
        seen += 1;
    }
    if seen != octets.len() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

fn parse_octet(text: &str) -> Option<u8> {
    if text.is_empty() || text.len() > 3 {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let mut value: u16 = 0;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u16::from(byte - b'0');
        if value > 255 {
            return None;
        }
    }
    u8::try_from(value).ok()
}

fn parse_prefix(text: &str) -> Option<u8> {
    if text.is_empty() || text.len() > 2 {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    let mut value: u8 = 0;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (byte - b'0');
    }
    if value > 32 {
        return None;
    }
    Some(value)
}

fn host_bits(address: Ipv4Addr, prefix: u8) -> u32 {
    let shift = 32 - u32::from(prefix);
    if shift == 32 {
        return u32::from(address);
    }
    let mask = (1u32 << shift) - 1;
    u32::from(address) & mask
}

fn forbidden_network(address: Ipv4Addr) -> bool {
    let first = address.octets()[0];
    address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_loopback()
        || address.is_link_local()
        || first >= 240
}

fn to_u16_in_range(value: i64, min: u16, max: u16, path: FieldPath) -> Result<u16, ConfigError> {
    if value < i64::from(min) || value > i64::from(max) {
        return Err(fail(ErrorCode::Range, path));
    }
    u16::try_from(value).map_err(|_| fail(ErrorCode::Range, path))
}

fn to_usize_in_range(
    value: i64,
    min: usize,
    max: usize,
    path: FieldPath,
) -> Result<usize, ConfigError> {
    if value < 0 {
        return Err(fail(ErrorCode::Range, path));
    }
    let value = value as u64;
    let min = min as u64;
    let max = max as u64;
    if value < min || value > max {
        return Err(fail(ErrorCode::Range, path));
    }
    usize::try_from(value).map_err(|_| fail(ErrorCode::Range, path))
}

fn reject_unknown(
    table: &Table,
    allowed: &[&str],
    parent: &'static str,
) -> Result<(), ConfigError> {
    for (key, _) in table.iter() {
        if !allowed.contains(&key.as_str()) {
            return Err(fail(ErrorCode::UnknownField, FieldPath::unknown(parent)));
        }
    }
    Ok(())
}

fn reject_unknown_at(table: &Table, allowed: &[&str], index: u16) -> Result<(), ConfigError> {
    for (key, _) in table.iter() {
        if !allowed.contains(&key.as_str()) {
            return Err(fail(
                ErrorCode::UnknownField,
                FieldPath::unknown_indexed("listen", index),
            ));
        }
    }
    Ok(())
}

fn require<'a>(table: &'a Table, key: &str, path: FieldPath) -> Result<&'a Value, ConfigError> {
    match table.get(key) {
        Some(value) => Ok(value),
        None => Err(fail(ErrorCode::MissingField, path)),
    }
}

fn required_table<'a>(
    table: &'a Table,
    key: &str,
    path: FieldPath,
) -> Result<&'a Table, ConfigError> {
    table_at(require(table, key, path)?, path)
}

fn table_at(value: &Value, path: FieldPath) -> Result<&Table, ConfigError> {
    match value.as_table() {
        Some(table) => Ok(table),
        None => Err(fail(ErrorCode::TypeMismatch, path)),
    }
}

fn array_at(value: &Value, path: FieldPath) -> Result<&Vec<Value>, ConfigError> {
    match value.as_array() {
        Some(array) => Ok(array),
        None => Err(fail(ErrorCode::TypeMismatch, path)),
    }
}

fn string_at(value: &Value, path: FieldPath) -> Result<&str, ConfigError> {
    match value.as_str() {
        Some(text) => Ok(text),
        None => Err(fail(ErrorCode::TypeMismatch, path)),
    }
}

fn optional_string<'a>(
    table: &'a Table,
    key: &str,
    path: FieldPath,
) -> Result<Option<&'a str>, ConfigError> {
    match table.get(key) {
        None => Ok(None),
        Some(value) => match value.as_str() {
            Some(text) => Ok(Some(text)),
            None => Err(fail(ErrorCode::TypeMismatch, path)),
        },
    }
}

fn optional_bool(table: &Table, key: &str, path: FieldPath) -> Result<bool, ConfigError> {
    match table.get(key) {
        None => Ok(false),
        Some(value) => match value.as_bool() {
            Some(flag) => Ok(flag),
            None => Err(fail(ErrorCode::TypeMismatch, path)),
        },
    }
}

fn optional_integer(table: &Table, key: &str, path: FieldPath) -> Result<Option<i64>, ConfigError> {
    match table.get(key) {
        None => Ok(None),
        Some(value) => match value.as_integer() {
            Some(number) => Ok(Some(number)),
            None => Err(fail(ErrorCode::TypeMismatch, path)),
        },
    }
}

#[cfg(test)]
mod tests;

fn business_section(table: &Table) -> Result<super::model::BusinessConfig, ConfigError> {
    let mut out = super::model::BusinessConfig::default();
    let Some(value) = table.get("business") else {
        return Ok(out);
    };
    let bt = table_at(value, top("business"))?;
    reject_unknown(bt, BUSINESS_KEYS, "business")?;
    if bt.contains_key("enabled") {
        out.enabled = optional_bool(bt, "enabled", child("business", "enabled"))?;
    }
    for (key, target) in [
        ("allowed-udp-ports", &mut out.allowed_udp_ports),
        ("allowed-tcp-ports", &mut out.allowed_tcp_ports),
    ] {
        if let Some(arr) = bt.get(key) {
            let arr = array_at(arr, child("business", key))?;
            if arr.len() > 64 {
                return Err(fail(ErrorCode::Range, child("business", key)));
            }
            for v in arr {
                let n = v
                    .as_integer()
                    .ok_or_else(|| fail(ErrorCode::Range, child("business", key)))?;
                if !(1..=65535).contains(&n) {
                    return Err(fail(ErrorCode::Range, child("business", key)));
                }
                let port =
                    u16::try_from(n).map_err(|_| fail(ErrorCode::Range, child("business", key)))?;
                if !target.contains(&port) {
                    target.push(port);
                }
            }
        }
    }
    if let Some(v) = bt.get("renew-before-seconds") {
        let n = v
            .as_integer()
            .ok_or_else(|| fail(ErrorCode::Range, child("business", "renew-before-seconds")))?;
        if !(1..=3600).contains(&n) {
            return Err(fail(
                ErrorCode::Range,
                child("business", "renew-before-seconds"),
            ));
        }
        out.renew_before_seconds = u64::try_from(n)
            .map_err(|_| fail(ErrorCode::Range, child("business", "renew-before-seconds")))?;
    }
    if let Some(grant_val) = bt.get("route-grant") {
        let raw_envelope = biz_b64(grant_val, child("business", "route-grant"))?;
        let root_raw = bt
            .get("route-grant-authorization")
            .map(|v| biz_b64(v, child("business", "route-grant-authorization")))
            .transpose()?
            .ok_or_else(|| {
                fail(
                    ErrorCode::MissingField,
                    child("business", "route-grant-authorization"),
                )
            })?;
        let pq_hex = string_at(
            bt.get("route-grant-mldsa65").ok_or_else(|| {
                fail(
                    ErrorCode::MissingField,
                    child("business", "route-grant-mldsa65"),
                )
            })?,
            child("business", "route-grant-mldsa65"),
        )?;
        let pq_bytes = biz_signature(pq_hex).ok_or_else(|| {
            fail(
                ErrorCode::CanonicalForm,
                child("business", "route-grant-mldsa65"),
            )
        })?;
        out.route_grant = Some(super::model::RouteGrantConfig {
            envelope: raw_envelope,
            root_auth_raw: root_raw,
            root_auth_pq: pq_bytes,
        });
    }
    Ok(out)
}

fn biz_b64(value: &toml::Value, path: FieldPath) -> Result<Vec<u8>, ConfigError> {
    let s = string_at(value, path)?;
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let Some(idx) = alpha.iter().position(|&c| c == b) else {
            return Err(fail(ErrorCode::CanonicalForm, path));
        };
        buf = (buf << 6) | idx as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    if out.is_empty() {
        return Err(fail(ErrorCode::CanonicalForm, path));
    }
    Ok(out)
}

/// Decode the `[business].route-grant-mldsa65` leaf: legacy lowercase hex,
/// or the compact `base64:`-prefixed canonical Base64 spelling accepted by
/// `material::decode_signature_box`. The prefix is shared via
/// `material::SIG_BASE64_PREFIX` so the two layers can never drift; payload
/// length must be the exact canonical length and pad bits must be zero
/// (mirrors the material decoder; length is verified again there).
fn biz_signature(s: &str) -> Option<Vec<u8>> {
    if let Some(payload) = s.strip_prefix(SIGNATURE_BASE64_PREFIX) {
        if payload.is_empty() || !payload.len().is_multiple_of(4) {
            return None;
        }
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let val = |b: u8| alpha.iter().position(|&c| c == b);
        let bytes = payload.as_bytes();
        let chunks = bytes.len() / 4;
        let mut out = Vec::with_capacity(chunks * 3);
        for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let last = index + 1 == chunks;
            let a = val(chunk[0])? as u32;
            let b = val(chunk[1])? as u32;
            let (c, d, pad) = if chunk[2] == b'=' {
                if !last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                    return None;
                }
                (0, 0, 2)
            } else if chunk[3] == b'=' {
                if !last {
                    return None;
                }
                let c = val(chunk[2])? as u32;
                if (c & 0x03) != 0 {
                    return None;
                }
                (c, 0, 1)
            } else {
                (val(chunk[2])? as u32, val(chunk[3])? as u32, 0)
            };
            out.push(((a << 2) | (b >> 4)) as u8);
            if pad < 2 {
                out.push(((b << 4) | (c >> 2)) as u8);
            }
            if pad < 1 {
                out.push(((c << 6) | d) as u8);
            }
        }
        return Some(out);
    }
    biz_hex(s)
}

fn biz_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let chars: Vec<char> = s.chars().collect();
    for pair in chars.chunks(2) {
        let hi = pair[0].to_digit(16)?;
        let lo = pair[1].to_digit(16)?;
        if pair[0].is_ascii_uppercase() || pair[1].is_ascii_uppercase() {
            return None;
        }
        out.push((hi << 4 | lo) as u8);
    }
    Some(out)
}
