//! Typed, validated `version = 4` configuration model.
//!
//! This module owns **no** I/O: it never opens a file, never touches the network,
//! never verifies a signature and never renders a document. Values are built only
//! by [`crate::config::v4::schema::parse_document`] from an already-bounded
//! `toml::Table`. Constructing these types by hand bypasses every check in the
//! contract (`docs/config-v4-contract.zh-CN.md`), so production code must not do
//! it.
//!
//! Secret-bearing types ([`Secret`], [`Grant`]) implement `Debug` as
//! `<redacted>` and deliberately do **not** implement `Display`, so an accidental
//! `format!("{}")` on them does not compile. Their byte content is exposed only
//! through `pub(crate)` accessors for the future canonical/digest layer; that
//! layer must hash, never print.
//!
//! Locators ([`Endpoint`]) keep the canonical `Display` output of
//! `boreas_tunnel::v4_endpoint::V4Endpoint` plus its kind. Re-parsing that
//! canonical string is deterministic, so this module does not bake in any other
//! property of the locator type (no `Debug`, `Clone`, `Ord` assumptions on it).
//!
//! `random-path` and `allow-default` are **not** fields here: this phase pins both
//! to `false` (one is a pending feature, the other is refused outright), so they
//! are unrepresentable rather than silently accepted. The canonical emitter owns
//! writing `false` for them.

// The v4 module is not wired into the CLI yet (root integration owns `mod.rs`), so
// several accessors are only consumed by the next layer. Revisit this allowance
// when `mod.rs` is added rather than leaving dead surface unexplained.
#![allow(
    dead_code,
    reason = "the v4 orchestration module only consumes part of this surface today"
)]

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use boreas_tunnel::ws::WsKeepaliveInterval;
use toml::Table;

/// Maximum bytes of an inline private credential or node private value.
///
/// Aligned with the existing v3 reader bound for `identity.key` so the same
/// material fits without a new limit.
pub const PRIVATE_CREDENTIAL_MAX: usize = 32 * 1024;

/// Maximum bytes of one signed grant object.
pub const GRANT_MAX: usize = 16 * 1024;

/// Maximum bytes of an inline TLS private key.
///
/// Mirrors `boreas_crypto::backend::MAX_PRIVATE_KEY_PEM_BYTES`.
pub const TLS_PRIVATE_KEY_MAX: usize = 16 * 1024;

/// Maximum bytes of an inline certificate chain.
///
/// Mirrors `boreas_crypto::backend::MAX_CERTIFICATE_PEM_BYTES`.
pub const TLS_CERTIFICATE_CHAIN_MAX: usize = 64 * 1024;

/// Maximum bytes of the inline public network policy object.
pub const POLICY_MAX: usize = 32 * 1024;

/// Maximum bytes of the root pin.
pub const ROOT_PIN_MAX: usize = 512;

/// Maximum bytes of an instance name.
pub const INSTANCE_MAX: usize = 32;

/// Maximum number of dynamic pool entries.
pub const POOL_MAX: usize = 16;

/// Maximum number of static reservations.
pub const STATIC_MAX: usize = 256;

/// Maximum number of entries in one routing prefix array.
pub const ROUTE_PREFIX_MAX: usize = 64;

/// Maximum bytes of a static device identifier.
pub const DEVICE_ID_MAX: usize = 64;

/// Inclusive upper bound for `[limits].sessions`.
pub const SESSIONS_MAX: u16 = 1024;

/// Inclusive upper bound for `[limits].streams-per-session`.
///
/// Owned by the session contract's "64 concurrent streams" ceiling; configuration
/// must never raise it.
pub const STREAMS_PER_SESSION_MAX: u16 = 64;

/// Inclusive lower bound for `[limits].buffer-bytes`.
pub const BUFFER_BYTES_MIN: usize = 1024 * 1024;

/// Inclusive upper bound for `[limits].buffer-bytes`.
pub const BUFFER_BYTES_MAX: usize = 256 * 1024 * 1024;

/// Default `[limits].sessions`.
pub const DEFAULT_SESSIONS: u16 = 256;

/// Default `[limits].streams-per-session`.
pub const DEFAULT_STREAMS_PER_SESSION: u16 = STREAMS_PER_SESSION_MAX;

/// Default `[limits].buffer-bytes`.
pub const DEFAULT_BUFFER_BYTES: usize = 32 * 1024 * 1024;

/// Default `instance` value. Only used to separate runtime state of concurrent
/// instances; it never carries network semantics.
pub const DEFAULT_INSTANCE: &str = "default";

/// Which document shape the file declares. This is a *shape* discriminator, not
/// an authorization: the runtime must compare it with the verified signed role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Edge: `endpoint` present, no `[node]`.
    Edge,
    /// Core: `[node]` present, no `endpoint`.
    Core,
}

/// Listener transport. There is exactly one listener per transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Transport {
    /// Numeric TCP ingress.
    Direct,
    /// WSS ingress.
    Wss,
}

/// Kind of a parsed locator, derived from its canonical spelling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum EndpointKind {
    /// `direct://`
    Direct,
    /// `wss://`
    Wss,
}

/// A locator that `V4Endpoint` accepted, kept in canonical spelling.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Endpoint {
    canonical: String,
    kind: EndpointKind,
}

impl Endpoint {
    pub(crate) fn from_checked(canonical: String, kind: EndpointKind) -> Self {
        Self { canonical, kind }
    }

    /// Canonical spelling produced by `V4Endpoint`'s `Display`.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    pub fn kind(&self) -> EndpointKind {
        self.kind
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Endpoint({})", self.canonical)
    }
}

/// A private credential. Opaque: no format is defined here.
#[derive(Clone, Eq, PartialEq)]
pub struct Secret(String);

impl Secret {
    pub(crate) fn from_validated(value: String) -> Self {
        Self(value)
    }

    /// Byte content, only for hashing/decoding. Never render this.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// A signed authorization object (not a key). Opaque.
#[derive(Clone, Eq, PartialEq)]
pub struct Grant(String);

impl Grant {
    pub(crate) fn from_validated(value: String) -> Self {
        Self(value)
    }

    /// Byte content, only for runtime provisioning. Never render this.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Grant(<redacted>)")
    }
}

/// A public, bounded blob (root pin, network policy, certificate chain).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicBlob(String);

impl PublicBlob {
    pub(crate) fn from_validated(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PublicBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicBlob(<{} bytes>)", self.0.len())
    }
}

/// 16-byte public network identifier, lowercase hex in the document.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NetworkId([u8; 16]);

impl NetworkId {
    pub(crate) fn from_octets(octets: [u8; 16]) -> Self {
        Self(octets)
    }

    pub fn octets(&self) -> [u8; 16] {
        self.0
    }

    /// Lowercase hex, the only accepted document spelling.
    pub fn to_hex(self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            out.push(char::from(DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        out
    }
}

impl fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkId({})", self.to_hex())
    }
}

/// Static-reservation device identifier.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DeviceId(String);

impl DeviceId {
    pub(crate) fn from_validated(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.0)
    }
}

/// Canonical IPv4 prefix: host bits are zero and `base`/`prefix` are already
/// validated, so comparisons cannot be confused by non-canonical spelling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Cidr {
    base: Ipv4Addr,
    prefix: u8,
}

impl Cidr {
    pub(crate) fn from_canonical(base: Ipv4Addr, prefix: u8) -> Self {
        Self { base, prefix }
    }

    pub fn base(&self) -> Ipv4Addr {
        self.base
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn start(&self) -> u32 {
        u32::from(self.base)
    }

    pub fn end(&self) -> u32 {
        let host_mask = (1u64 << (32 - u32::from(self.prefix))) - 1;
        (u64::from(self.start()) | host_mask) as u32
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let value = u32::from(address);
        value >= self.start() && value <= self.end()
    }

    pub fn overlaps(&self, other: &Cidr) -> bool {
        self.start() <= other.end() && other.start() <= self.end()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// A listener bind address. Wildcards are allowed here and only here; locators
/// never accept them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BindAddr(SocketAddr);

impl BindAddr {
    pub(crate) fn from_checked(value: SocketAddr) -> Self {
        Self(value)
    }

    pub fn socket(&self) -> SocketAddr {
        self.0
    }

    pub fn ip(&self) -> IpAddr {
        self.0.ip()
    }

    pub fn port(&self) -> u16 {
        self.0.port()
    }
}

impl fmt::Display for BindAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let socket = self.0;
        write!(f, "{socket}")
    }
}

/// Upper bound for the encoded `[core.control]` evidence table.
///
/// Mirrors the previous external-evidence file ceiling
/// (`revocation_runtime::MAX_EVIDENCE`) so a document that fit the separate
/// `control.toml` still fits after the section moves inside the Core document.
/// The structural schema only enforces the bound; the semantic decoder in
/// `material::control_evidence` applies the per-object limits.
pub const CORE_CONTROL_MAX: usize = 1024 * 1024;

/// One parsed `version = 4` document.
#[derive(Clone, PartialEq)]
pub struct Config {
    pub role: Role,
    pub business: BusinessConfig,
    /// Derived state directory component; non-network semantics.
    pub instance: String,
    /// Effective ping interval for this document's local WSS policy.
    ///
    /// A WSS Edge uses it for its own WSS stream. A Core uses it for Core–Core
    /// WSS links only; an incoming Edge WSS peer is answered but never adopts
    /// the Core's initiating interval. `None` means the document does not select
    /// WSS (a Direct Edge): an explicitly supplied `wss-ping-interval-seconds`
    /// is refused instead of being kept as an inert value. A Core document is
    /// always `Some`, because Core–Core WSS links may exist even when both
    /// listeners are Direct.
    pub wss_ping_interval: Option<WsKeepaliveInterval>,
    /// Effective ping interval for this document's local Direct policy.
    ///
    /// A Direct Edge uses it for its own Direct stream. A Core uses it for
    /// Direct links. `None` means the document does not select Direct (a WSS
    /// Edge): an explicitly supplied `direct-ping-interval-seconds` is refused.
    /// A Core document is always `Some`, because Direct links may exist even
    /// when both listeners are WSS. The value is independent of
    /// [`Config::wss_ping_interval`]; both default to `WsKeepaliveInterval`'s
    /// default (120 seconds).
    pub direct_ping_interval: Option<WsKeepaliveInterval>,
    pub trust: Trust,
    /// Public signed `[hop]` material, stored exactly as accepted by the
    /// structural schema. It contains no private key; `material.rs` interprets
    /// and rejects unknown/role-invalid fields.
    pub hop: Option<Table>,
    /// Public `[core.control]` control evidence, present only for a Core.
    ///
    /// This is the self-contained replacement for the previously separate
    /// `control.toml` runtime read: the same single document that carries
    /// `[node]`/`[trust]` also carries the public trust and authorized evidence
    /// the revocation runtime consumes. Values are stored verbatim after
    /// bounding and shape checks; no signature is verified here and no private
    /// key is ever read from this table (signing keys live in `[node]` only).
    pub control: Option<ControlEvidence>,
    pub routing: Routing,
    pub body: Body,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("role", &self.role)
            .field("instance", &self.instance)
            .field("wss_ping_interval", &self.wss_ping_interval)
            .field("direct_ping_interval", &self.direct_ping_interval)
            .field("trust", &self.trust)
            // Public SPKIs can share bytes with private-key encodings. Never
            // dump entire opaque evidence blobs in a configuration debug view.
            .field("has_hop_evidence", &self.hop.is_some())
            .field("control", &self.control)
            .field("business_enabled", &self.business.enabled)
            .field("routing", &self.routing)
            .field("body", &self.body)
            .finish()
    }
}

/// Public control evidence block of a Core document.
///
/// `canonical` is the exact `[core.control]` TOML table as merged from the
/// document; `encoded_len` is its deterministic encoded size, used only to
/// enforce [`CORE_CONTROL_MAX`]. The semantic decoder
/// (`material::control_evidence`) re-checks every nested key so an unknown or
/// duplicated evidence object is refused rather than ignored.
#[derive(Clone, PartialEq)]
pub struct ControlEvidence {
    canonical: Table,
    encoded_len: usize,
}

impl fmt::Debug for ControlEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlEvidence")
            .field("table", &"<redacted>")
            .field("encoded_len", &self.encoded_len)
            .finish()
    }
}

impl ControlEvidence {
    pub(crate) fn from_table(canonical: Table, encoded_len: usize) -> Self {
        Self {
            canonical,
            encoded_len,
        }
    }

    /// Exact merged table, with the document's key spelling preserved.
    pub fn table(&self) -> &Table {
        &self.canonical
    }

    /// Encoded size that [`CORE_CONTROL_MAX`] bounds.
    pub fn encoded_len(&self) -> usize {
        self.encoded_len
    }
}

/// Role-specific body.
// The Core body is much larger than the Edge body. Boxing would only move the
// allocation to every Core parse; the enum is matched by reference in practice.
/// Maximum number of public locators (primary + alternatives) on an Edge or
/// Core listener, matching the signed `Endpoints` locator bound.
pub const MAX_ALTERNATE_LOCATORS: usize = 8;

impl Edge {
    /// Ordered candidate endpoints: primary `endpoint` first, then `endpoints`.
    pub fn ordered_endpoints(&self) -> Vec<&Endpoint> {
        std::iter::once(&self.endpoint)
            .chain(self.endpoints.iter())
            .collect()
    }
}

impl Core {
    /// Public locators on Core's WSS listeners (or Direct when `wss` is false),
    /// ordered with `listeners[0]` advertise first, deduplicated, bounded by
    /// `MAX_ALTERNATE_LOCATORS`.
    pub fn public_locators_matching(&self, wss: bool) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for listener in &self.listeners {
            let matches_scheme = if wss {
                listener.transport == Transport::Wss
            } else {
                listener.transport == Transport::Direct
            };
            if !matches_scheme {
                continue;
            }
            for ep in listener.ordered_advertises() {
                if !out.iter().any(|u| u == ep.as_str()) {
                    out.push(ep.as_str().to_owned());
                }
            }
        }
        out.truncate(MAX_ALTERNATE_LOCATORS);
        out
    }
}

impl Listener {
    /// Ordered public locators for this listener: `advertise` first.
    pub fn ordered_advertises(&self) -> Vec<&Endpoint> {
        std::iter::once(&self.advertise)
            .chain(self.advertise_aliases.iter())
            .collect()
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "one document is parsed per startup or reload, never in a hot loop"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Body {
    Edge(Edge),
    Core(Core),
}

/// Edge document body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Edge {
    pub endpoint: Endpoint,
    /// Additional ordered candidate locators after `endpoint` (all same
    /// transport class). Empty when no fallback domains are configured, so
    /// legacy configurations keep identical canonical bytes.
    pub endpoints: Vec<Endpoint>,
    /// `Some` means static, `None` means dynamic. Exactly the one-line difference.
    pub address: Option<Ipv4Addr>,
    pub credential: Secret,
    /// Optional peer-role leaf certificate PEM, bounded like other certificates.
    ///
    /// The named-hop assembly requires it; the structural schema only bounds it.
    pub certificate: Option<PublicBlob>,
    /// Device ML-DSA-65 private key used only for dynamic lease SignedAck PoP.
    /// This is distinct from the hop credential and is required on dynamic Edges.
    pub device_mldsa65_private: Option<Secret>,
}

/// Public trust material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Trust {
    pub network: NetworkId,
    pub root_pin: PublicBlob,
    pub policy: PublicBlob,
}

/// Core document body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Core {
    pub private: Secret,
    /// Optional peer-role leaf certificate PEM, bounded like other certificates.
    ///
    /// The named-hop assembly requires it; the structural schema only bounds it.
    pub certificate: Option<PublicBlob>,
    pub root_grant: Grant,
    /// Every Core must be able to revoke any Edge, so this is mandatory.
    pub revocation_grant: Grant,
    pub enrollment_grant: Option<Grant>,
    pub listeners: Vec<Listener>,
    pub addressing: Addressing,
    pub enrollment: Enrollment,
    pub limits: Limits,
}

/// One Core ingress. One listener per transport, 1..=2 total.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Listener {
    pub transport: Transport,
    pub bind: BindAddr,
    pub advertise: Endpoint,
    /// Additional public WSS/Direct domain aliases served by this exact same
    /// listener socket (for example multiple regional CDNs fronting one Core).
    pub advertise_aliases: Vec<Endpoint>,
    /// Accepted intent flag; `true` is refused in this phase, so this is `false`.
    pub fallback_page: bool,
    pub tls: Option<TlsMaterial>,
}

/// Inline WSS material. Present exactly for a `wss` listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsMaterial {
    pub certificate_chain: PublicBlob,
    pub private_key: Secret,
}

/// Address intent.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Addressing {
    pub dynamic: bool,
    pub pool: Vec<Cidr>,
    /// Static reservations, ordered as declared.
    pub statics: Vec<StaticAssignment>,
}

/// One static reservation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticAssignment {
    pub address: Ipv4Addr,
    pub device: DeviceId,
}

/// Local routing intent. `allow-default` is not representable: this phase refuses
/// it, and the canonical emitter writes `false`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Routing {
    pub accept_overlay: bool,
    pub accept: Vec<Cidr>,
    pub advertise: Vec<Cidr>,
}

/// How a Core treats the `[enrollment]` section.
///
/// `Disabled` is the only mode that starts the existing attach path. `Online`
/// names a journal, CSR policy and one-shot identity lifetime, but does not by
/// itself prove the journal exists, that an invite was provisioned, or that a
/// listener is running.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EnrollmentMode {
    #[default]
    Disabled,
    Online,
}

/// Enrollment policy carried by a Core document.
///
/// `enabled` stays the schema switch that must match `node.enrollment-grant`.
/// Online mode adds the journal path, the closed-set CSR proof-of-possession
/// opt-in (`csr-pop = "mldsa65-pkcs10"`), and the one-shot identity lifetime.
/// None of those fields open a socket or sign an identity;
/// [`crate::config::v4::enrollment`] admits requests only when a caller
/// supplies a live store and a verified issuer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Enrollment {
    pub enabled: bool,
    pub mode: EnrollmentMode,
    /// Relative journal file name. Present only for [`EnrollmentMode::Online`].
    pub state: Option<String>,
    /// Closed-set CSR proof-of-possession opt-in. Present only for online
    /// mode, and only `"mldsa65-pkcs10"` is later accepted by the service.
    pub csr_pop: Option<String>,
    /// One-shot signed-identity lifetime in seconds. Present only for online mode.
    pub identity_ttl_seconds: Option<u64>,
}

impl Default for Enrollment {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: EnrollmentMode::Disabled,
            state: None,
            csr_pop: None,
            identity_ttl_seconds: None,
        }
    }
}

impl Enrollment {
    /// Online policy is internally consistent: enabled, online mode, and every
    /// online field present. This does not authorize issuance.
    pub fn is_online(&self) -> bool {
        self.enabled
            && self.mode == EnrollmentMode::Online
            && self.state.is_some()
            && self.csr_pop.is_some()
            && self.identity_ttl_seconds.is_some()
    }
}

/// Resource limits. Window and frame sizes are owned by the session contract and
/// are deliberately absent here.
///
/// Runtime mapping (P2-2, stated exactly — no fake parameterization):
/// * `streams_per_session` IS enforced: it becomes HELLO `max_streams`
///   (`run.rs::hello_limits_for`), clipped against the peer's advertisement
///   via `clip_limits` and validated against the local ceiling by
///   `limits_within` in the HELLO exchange. Core-to-Core REVOKE/relay legs
///   in `revocation_runtime.rs` cap it further at their session baselines
///   (32), so a configured value above the baseline never widens those legs.
/// * `sessions` IS enforced on the dynamic multi-session Core
///   (`run_core_multi`): a slot is reserved on the control thread before
///   the attach worker spawns (hence before any durable ATTACH commit or
///   ADDRESS pool dispatch) and held until the session ends or the attach
///   fails; at the limit the Edge is refused before ATTACH while live
///   sessions keep running. Scope is exact: authenticated Edge sessions
///   of this Core process (live + attaching) on the BUSINESS-enabled
///   path. The business-disabled single-session path serves one session
///   by construction, so any schema-valid limit (>= 1) cannot bind there;
///   unauthenticated handshakes stay bounded by their own unrelated caps.
/// * `buffer_bytes` IS enforced, as the **per-session** receive/buffering
///   budget (not v3's retired process-global byte pool): it becomes the
///   HELLO `conn_window` (and proportionally `stream_window` and the lane
///   ceilings) in `run.rs::hello_limits_for`, clipped against the peer's
///   advertisement via `clip_limits` and validated by `limits_within` /
///   `check_limits`. Baseline 32 MiB reproduces the historical session
///   contract bit-for-bit; smaller values shrink the negotiated window
///   (the schema minimum 1 MiB is protocol-valid: HELLO requires only
///   `0 < stream_window <= conn_window`), larger values widen it up to the
///   256 MiB schema maximum without changing `max_frame`. The negotiated
///   `Limits` are the exact lane ceilings the session credit ledgers are
///   built from (`SessionIo::enable_credit` -> `IoCredit`, consumed by
///   `SessionBridge`), and the bridge's direction cap and `MuxQueue`
///   budgets derive from the same negotiated limits, so the configured
///   budget is the enforced in-flight STREAM_DATA budget per session —
///   not an allocator/memory cap (frame headers, TLS/WSS buffers and
///   queue overhead sit outside credit windows, as before). Edges have no
///   `[limits]` section and keep the 32 MiB baseline; a Core configured
///   smaller clips its ACKs to that smaller window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub sessions: u16,
    pub streams_per_session: u16,
    pub buffer_bytes: usize,
}

impl Limits {
    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    pub(super) fn provision_toml(&self) -> String {
        format!("\n[limits]\nsessions = {}\nstreams-per-session = {}\nbuffer-bytes = {}\n", self.sessions, self.streams_per_session, self.buffer_bytes)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: DEFAULT_SESSIONS,
            streams_per_session: DEFAULT_STREAMS_PER_SESSION,
            buffer_bytes: DEFAULT_BUFFER_BYTES,
        }
    }
}

/// Explicitly configured post-handoff BUSINESS data-plane policy.
/// `enabled` defaults to `true`: joining the network is what an Edge or Core
/// is for, and `enabled = false` opts out. Without port lists every
/// non-fragmented IPv4 packet between signed overlay members is allowed; any
/// listed port turns both lists into a strict service allow-list.
#[derive(Clone, Debug, PartialEq)]
pub struct BusinessConfig {
    pub enabled: bool,
    pub allowed_udp_ports: Vec<u16>,
    pub allowed_tcp_ports: Vec<u16>,
    /// Seconds before lease expiry at which Edge starts `Renew`.
    pub renew_before_seconds: u64,
    /// Optional root-authorized `RouteGrant` (envelope + issuer root authorization)
    /// authorizing overlay TUN routes when business data plane is enabled.
    pub route_grant: Option<RouteGrantConfig>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RouteGrantConfig {
    pub envelope: Vec<u8>,
    pub root_auth_raw: Vec<u8>,
    pub root_auth_pq: Vec<u8>,
}

impl Default for BusinessConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allowed_udp_ports: Vec::new(),
            allowed_tcp_ports: Vec::new(),
            renew_before_seconds: 20,
            route_grant: None,
        }
    }
}
