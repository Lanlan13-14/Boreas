#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Multi-Core endpoint failover decision core (P3-A; proposal §11.2 / §11.3).
//!
//! Pure, clock-free state machine: every directive describes a *fresh*
//! connection attempt that the caller must perform with **full
//! re-authentication**. No session handle is ever carried across a retry or
//! a candidate switch, and this module never opens a socket.
//!
//! # Security invariants
//!
//! * **Explicit candidates only.** The planner tries exactly the endpoints
//!   the caller configured, in order, wrapping around. It never *derives* a
//!   `direct://` candidate from a failed `wss://` candidate (or vice versa).
//!   A `direct://` endpoint is attempted only when the caller listed it as
//!   an independent explicit candidate.
//! * **Identity failures are terminal.** `IdentityOrPinMismatch`,
//!   `RevokedOrExpiredAuth` and `RefusedByPolicy` stop the planner
//!   permanently (`is_terminal`), regardless of any other configured
//!   candidate: an impersonating or revoked Core must never be bypassed by
//!   silently trying a different machine that might also be impersonating.
//! * **Bounded effort.** After `max_attempts_per_round` failed attempts the
//!   planner stops with `E_FAILOVER_ATTEMPT_BUDGET_EXHAUSTED` instead of
//!   looping forever.
//! * **Backoff with caller-supplied jitter.** Round-trip failures use
//!   exponential backoff capped at `max_delay_ms`, plus 0–19 % jitter from
//!   the caller's `jitter_basis` (values are taken modulo 200, then scaled
//!   per-mille). No `Instant::now()` is read here: time is injected via
//!   `elapsed_ms`, so the decisions are unit-testable pure functions.

use std::net::{IpAddr, SocketAddr};

/// Transport of one explicitly configured [`EndpointCandidate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CandidateTransport {
    /// Numeric IP literal only (no DNS name) plus an explicit port.
    Direct { host: String, port: u16 },
    /// Authority (`host[:port]`, IPv6 hosts bracketed) plus request path.
    /// `authority` keeps the caller's spelling; dial/TLS identity handling
    /// is this module's caller's concern, not the planner's.
    Wss { authority: String, path: String },
}

/// One explicitly configured endpoint, kept in the caller's spelling.
///
/// `raw` is the exact configured string. The planner only ever hands this
/// string back to the caller — it performs no rewriting or derivation, so
/// a candidate can never silently turn into another transport.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointCandidate {
    pub raw: String,
    pub transport: CandidateTransport,
}

/// Classification of one failed attempt, as reported by the caller.
///
/// Only the transient classes are retryable; the identity/policy classes
/// are terminal by design (see the module-level invariants).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FailureClass {
    /// Transport unreachable / timeout / connection refused / reset.
    /// Switch to the next explicit candidate.
    TransientTransport,
    /// Peer identity, NetworkRoot pin or certificate fingerprint mismatch.
    /// Terminal: never skip to another (possibly impersonating) Core.
    IdentityOrPinMismatch,
    /// Identity or access has been revoked or has expired. Terminal.
    RevokedOrExpiredAuth,
    /// Refused by (non-temporary) policy: configuration rights, ACL, …
    /// Terminal.
    RefusedByPolicy,
    /// Address pool of the connected Core is temporarily busy. Retry the
    /// *same* candidate after backoff; switching Core would not help
    /// (the pool belongs to the connected Core).
    TemporaryPoolBusy,
    /// Any other non-identity retryable error. Switches candidate like
    /// [`FailureClass::TransientTransport`].
    OtherTransient,
}

/// Instruction for the caller after a [`FailoverPlanner`] decision.
///
/// Every `Connect`/`WaitAndRetry` describes a brand-new attempt with full
/// re-authentication; a previous session is never reused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FailoverDirective {
    /// Immediately start a fresh, fully authenticated attempt against the
    /// candidate at `index`; `endpoint` is its configured raw string.
    Connect { index: usize, endpoint: String },
    /// Wait `delay_ms`, then start a fresh, fully authenticated attempt
    /// against candidate `next_index`.
    WaitAndRetry { delay_ms: u64, next_index: usize },
    /// Stop permanently (all candidates exhausted within budget, or a
    /// terminal security failure). `reason_code` is a stable `E_*` code.
    StopTerminal { reason_code: &'static str },
}

/// Backoff / budget tuning for [`FailoverPlanner`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FailoverPolicy {
    /// Base delay of the first backoff round, in milliseconds. Default 500.
    pub initial_delay_ms: u64,
    /// Hard cap for any single backoff delay (before jitter), in ms.
    /// Default 30_000.
    pub max_delay_ms: u64,
    /// Total failed-attempt budget before the planner stops terminally.
    /// Default 32 (the task text mentions 64 in passing; 32 is the
    /// constructor-contract default and is what `default_policy` uses).
    pub max_attempts_per_round: usize,
}

/// Terminal reason when the failed-attempt budget is exhausted.
pub const ATTEMPT_BUDGET_EXHAUSTED: &str = "E_FAILOVER_ATTEMPT_BUDGET_EXHAUSTED";
/// Terminal reason for identity / pin / certificate mismatch.
pub const IDENTITY_MISMATCH: &str = "E_FAILOVER_IDENTITY_MISMATCH";
/// Terminal reason for revoked or expired authentication.
pub const REVOKED_OR_EXPIRED: &str = "E_FAILOVER_REVOKED_OR_EXPIRED";
/// Terminal reason for a policy refusal.
pub const REFUSED_BY_POLICY: &str = "E_FAILOVER_REFUSED_BY_POLICY";
/// Terminal reason when the planner holds no candidates (defensive; the
/// constructor already rejects empty lists).
pub const NO_CANDIDATES: &str = "E_FAILOVER_NO_CANDIDATES";

impl FailoverPolicy {
    /// Contract defaults: 500 ms initial delay, 30 s cap, 32 attempts.
    pub fn default_policy() -> Self {
        Self {
            initial_delay_ms: 500,
            max_delay_ms: 30_000,
            max_attempts_per_round: 32,
        }
    }

    /// Saturating exponential backoff for `round` (0-based) plus jitter:
    /// `min(max, initial * 2^min(round,10)) * (1 + (jitter_basis % 200)/1000)`.
    /// Pure arithmetic, overflow-safe, and deterministic in tests.
    fn backoff_delay(&self, round: u32, jitter_basis: u16) -> u64 {
        let shift = round.min(10);
        let base = self
            .initial_delay_ms
            .checked_shl(shift)
            .unwrap_or(u64::MAX)
            .min(self.max_delay_ms);
        let jitter_permille = u64::from(jitter_basis % 200);
        base + base * jitter_permille / 1000
    }
}

/// Multi-endpoint failover state machine.
///
/// State transitions:
///
/// ```text
/// start()                      -> Connect{0}            (attempt counted)
/// report(None)                 -> Connect{current}      (session up; caller
///                                  owns it, call on_session_lost() on drop)
/// report(Transient/Other)      -> Connect{next}          (or WaitAndRetry{0}
///                                  + backoff when the round wrapped)
/// report(TemporaryPoolBusy)    -> WaitAndRetry{current}  (same index)
/// report(Identity/Revoked/    -> StopTerminal           (locked forever)
///        Policy)
/// budget exhausted             -> StopTerminal           (locked forever)
/// on_session_lost()           -> Connect{current}        (fresh auth)
/// ```
///
/// `attempts_made` counts every attempt the planner has *issued* (each
/// `Connect`/`WaitAndRetry` directive), including a successful one.
pub struct FailoverPlanner {
    candidates: Vec<EndpointCandidate>,
    policy: FailoverPolicy,
    current_index: usize,
    /// Number of completed wrap-around rounds (drives the backoff exponent).
    round: u32,
    /// Number of issued attempts (see type-level note).
    attempts: usize,
    /// True once a terminal directive has been issued; never resets.
    terminal: bool,
    /// The sticky terminal reason code (set together with `terminal`).
    terminal_reason: Option<&'static str>,
    /// Whether `start()` (or an implicit first directive) has been handed
    /// out, so `report_result` before any issued attempt is a no-op that
    /// still returns the first directive.
    issued: bool,
}

impl FailoverPlanner {
    /// Build a planner from configured endpoint strings.
    ///
    /// Every entry must pass [`Self::parse_candidate`]; duplicates (by raw
    /// string or by parsed transport) and an empty list are rejected, as is
    /// a zero attempt budget.
    pub fn from_endpoints(endpoints: &[String], policy: FailoverPolicy) -> Result<Self, String> {
        if endpoints.is_empty() {
            return Err("failover requires at least one endpoint candidate".into());
        }
        if policy.max_attempts_per_round == 0 {
            return Err("failover attempt budget must be at least 1".into());
        }
        let mut candidates: Vec<EndpointCandidate> = Vec::with_capacity(endpoints.len());
        for raw in endpoints {
            if candidates.iter().any(|c| &c.raw == raw) {
                return Err(format!("duplicate endpoint candidate: {raw}"));
            }
            let candidate = Self::parse_candidate(raw)?;
            if candidates
                .iter()
                .any(|c| c.transport == candidate.transport)
            {
                return Err(format!("duplicate endpoint candidate: {raw}"));
            }
            candidates.push(candidate);
        }
        Ok(Self {
            candidates,
            policy,
            current_index: 0,
            round: 0,
            attempts: 0,
            terminal: false,
            terminal_reason: None,
            issued: false,
        })
    }

    /// Parse one configured endpoint, mirroring the project schema rules
    /// (`config::v4::schema` → `boreas_tunnel::V4Endpoint`, and v3's
    /// `validate_locator`):
    ///
    /// * `direct://` — numeric `SocketAddr` only (IPv4, or bracketed IPv6),
    ///   explicit port `1..=65535`, usable unicast IP (not unspecified,
    ///   multicast, broadcast or link-local — same set as
    ///   `v4_endpoint::is_usable_ip`, plus no `%scope`), and **no**
    ///   path/query/fragment at all: the `SocketAddr` parse rejects them.
    ///   A DNS hostname is rejected: Direct never resolves names.
    /// * `wss://` — hostname or IP literal (bracketed IPv6 allowed), port
    ///   optional (default 443) but never 0; no userinfo (`@`), no
    ///   fragment (`#`), no backslash, no whitespace/control characters,
    ///   valid `%XX` escapes only; IP-literal hosts must additionally be
    ///   usable unicast (`v4_endpoint::is_usable_ip`, as in `V4Endpoint`).
    ///   The path is normalised like
    ///   `WsUrl::normalize_path` (`..`/`.` resolution, empty → `/`).
    ///   Structurally, a query (`?…`) is *accepted* here — v3 accepts
    ///   `wss://cdn.test/path?x=1`, whereas v4 forbids queries on
    ///   deployment locators; the query, if any, is preserved verbatim as
    ///   part of the returned `raw` string (the parsed `path` is the part
    ///   before `?`). Whole-string length is limited to 1024 bytes like
    ///   `MAX_V4_ENDPOINT_BYTES` (counting the scheme).
    ///
    /// Scheme matching is exact lowercase `direct://` / `wss://` (like
    /// `V4Endpoint::from_str`); aliases such as `ws://`, `https://`, `tls://`
    /// or uppercase schemes are rejected.
    pub fn parse_candidate(raw: &str) -> Result<EndpointCandidate, String> {
        if raw.is_empty() || raw.len() > 1024 || !raw.is_ascii() {
            return Err("endpoint candidate must be non-empty ASCII, at most 1024 bytes".into());
        }
        if let Some(authority) = raw.strip_prefix("direct://") {
            return Self::parse_direct(raw, authority);
        }
        if let Some(rest) = raw.strip_prefix("wss://") {
            return Self::parse_wss(raw, rest);
        }
        Err("endpoint requires exact lowercase direct:// or wss://".into())
    }

    fn parse_direct(raw: &str, authority: &str) -> Result<EndpointCandidate, String> {
        // SocketAddr rejects hostnames, missing ports, paths, queries and
        // fragments in one step; scope ids (%) are not portable locators.
        if authority.is_empty() || authority.len() > 64 || authority.contains('%') {
            return Err("invalid Direct endpoint; expected numeric address:port".into());
        }
        let address: SocketAddr = authority
            .parse()
            .map_err(|_| "Direct locator requires numeric address:port".to_string())?;
        if address.port() == 0 || !is_usable_ip(address.ip()) {
            return Err("invalid Direct endpoint; expected a usable unicast address".into());
        }
        let host = match address.ip() {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        Ok(EndpointCandidate {
            raw: raw.to_string(),
            transport: CandidateTransport::Direct {
                host,
                port: address.port(),
            },
        })
    }

    fn parse_wss(raw: &str, rest: &str) -> Result<EndpointCandidate, String> {
        // Reference hygiene first (WsUrl::validate_reference): no fragment,
        // backslash, whitespace/control or non-allowed characters, and every
        // '%' must introduce a valid hex escape.
        if rest.is_empty()
            || rest.contains(['#', '\\'])
            || !rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=%".contains(&b))
        {
            return Err("invalid WSS endpoint".into());
        }
        let bytes = rest.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'%'
                && (i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit())
            {
                return Err("invalid WSS endpoint: bad percent escape".into());
            }
        }
        // Authority ends at the first '/' or '?'.
        let boundary = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..boundary];
        if authority.contains('@') {
            return Err("invalid WSS endpoint: userinfo is not allowed".into());
        }
        let authority = canonical_wss_authority(authority)?;
        // Path (before '?') is dot-segment normalised; empty becomes "/"
        // (WsUrl::absolute inherits "/" for authority-only URLs). A query,
        // when present, stays part of `raw` only.
        let path_part = rest[boundary..].split('?').next().unwrap_or("");
        let path = if path_part.is_empty() {
            "/".to_string()
        } else {
            normalize_path(path_part)
        };
        Ok(EndpointCandidate {
            raw: raw.to_string(),
            transport: CandidateTransport::Wss { authority, path },
        })
    }

    /// First attempt directive: connect to candidate 0 with fresh auth.
    ///
    /// Idempotent before any result is reported (repeat calls return the
    /// same directive without double-counting); after progress has been
    /// made it describes the current candidate. Once terminal it returns
    /// the terminal stop.
    pub fn start(&mut self) -> FailoverDirective {
        if self.terminal {
            return self.terminal_directive();
        }
        if !self.issued {
            self.issued = true;
            self.attempts += 1;
            return self.connect(self.current_index);
        }
        self.connect(self.current_index)
    }

    /// Report the outcome of the currently issued attempt.
    ///
    /// * `None` — the attempt succeeded; the caller owns the session.
    ///   Returns `Connect{current}` (the established candidate) and resets
    ///   the backoff round, so a later [`Self::on_session_lost`] restarts
    ///   backoff from the base delay. `attempts_made` is not incremented
    ///   (no new attempt is issued by this report itself).
    /// * Transient classes — advance per the module rules; every returned
    ///   directive is a new, fully re-authenticated attempt and increments
    ///   `attempts_made`.
    /// * Terminal classes — latch `is_terminal` and return `StopTerminal`
    ///   forever after, whatever is reported next.
    ///
    /// `elapsed_ms` is accepted for caller-side logging/metrics and for
    /// future adaptive policy; the contract's backoff is a pure function
    /// of the round counter and `jitter_basis`, so it is intentionally not
    /// consulted by the decision. The parameter keeps core logic free of
    /// any internal clock read.
    pub fn report_result(
        &mut self,
        failure: Option<FailureClass>,
        elapsed_ms: u64,
        jitter_basis: u16,
    ) -> FailoverDirective {
        let _ = elapsed_ms; // decision is clock-free by contract; see docs.
        if self.terminal {
            return self.terminal_directive();
        }
        if self.candidates.is_empty() {
            self.terminal = true;
            return FailoverDirective::StopTerminal {
                reason_code: NO_CANDIDATES,
            };
        }
        if !self.issued {
            // A result reported before start(): treat start() as implicit
            // so the counters stay consistent.
            let _ = self.start();
        }
        match failure {
            None => {
                self.round = 0;
                self.connect(self.current_index)
            }
            Some(FailureClass::IdentityOrPinMismatch) => self.stop_terminal(IDENTITY_MISMATCH),
            Some(FailureClass::RevokedOrExpiredAuth) => self.stop_terminal(REVOKED_OR_EXPIRED),
            Some(FailureClass::RefusedByPolicy) => self.stop_terminal(REFUSED_BY_POLICY),
            Some(FailureClass::TemporaryPoolBusy) => {
                if self.budget_exhausted_after_failure() {
                    return self.stop_terminal(ATTEMPT_BUDGET_EXHAUSTED);
                }
                let delay = self.policy.backoff_delay(self.round, jitter_basis);
                self.round = self.round.saturating_add(1);
                self.attempts += 1;
                FailoverDirective::WaitAndRetry {
                    delay_ms: delay,
                    next_index: self.current_index,
                }
            }
            Some(FailureClass::TransientTransport | FailureClass::OtherTransient) => {
                if self.budget_exhausted_after_failure() {
                    return self.stop_terminal(ATTEMPT_BUDGET_EXHAUSTED);
                }
                let next = (self.current_index + 1) % self.candidates.len();
                self.attempts += 1;
                if next == 0 {
                    // A full round completed: back off, then restart at 0.
                    // (With a single candidate every failure lands here.)
                    let delay = self.policy.backoff_delay(self.round, jitter_basis);
                    self.round = self.round.saturating_add(1);
                    self.current_index = 0;
                    FailoverDirective::WaitAndRetry {
                        delay_ms: delay,
                        next_index: 0,
                    }
                } else {
                    self.current_index = next;
                    self.connect(next)
                }
            }
        }
    }

    /// A previously established session was lost.
    ///
    /// Begins a fresh, fully re-authenticated attempt at the *same*
    /// candidate (the one that proved reachable) and increments
    /// `attempts_made`. If that candidate then fails transiently, normal
    /// candidate rotation resumes. When the planner is terminal this
    /// stays terminal.
    pub fn on_session_lost(&mut self, jitter_basis: u16) -> FailoverDirective {
        let _ = jitter_basis; // no delay is inserted before an immediate reconnect.
        if self.terminal {
            return self.terminal_directive();
        }
        if self.candidates.is_empty() {
            self.terminal = true;
            return FailoverDirective::StopTerminal {
                reason_code: NO_CANDIDATES,
            };
        }
        self.issued = true;
        self.attempts += 1;
        self.connect(self.current_index)
    }

    /// True once a terminal directive has been issued. Terminal is sticky:
    /// no subsequent report (success or failure) clears it.
    pub fn is_terminal(&self) -> bool {
        self.terminal
    }

    /// Number of attempts issued so far (each `Connect`/`WaitAndRetry`
    /// counts once, including a successful establishing attempt).
    pub fn attempts_made(&self) -> usize {
        self.attempts
    }

    /// Current candidate index (diagnostics/tests; not part of the
    /// directive itself). Always within `0..candidates.len()`.
    pub fn current_index(&self) -> usize {
        self.current_index
    }

    /// The configured candidates, in order (diagnostics/tests).
    pub fn candidates(&self) -> &[EndpointCandidate] {
        &self.candidates
    }

    fn connect(&self, index: usize) -> FailoverDirective {
        FailoverDirective::Connect {
            index,
            endpoint: self.candidates[index].raw.clone(),
        }
    }

    /// The failed attempt just reported was attempt number `self.attempts`;
    /// once it reaches the budget no further attempt may be issued.
    fn budget_exhausted_after_failure(&self) -> bool {
        self.attempts >= self.policy.max_attempts_per_round
    }

    fn stop_terminal(&mut self, reason_code: &'static str) -> FailoverDirective {
        self.terminal = true;
        // Keep the original reason sticky: repeated reports must return the
        // same terminal directive rather than a generic budget/no-candidate
        // code, so the reason is encoded in `candidates`-independent state
        // via `terminal_reason` below.
        self.terminal_reason = Some(reason_code);
        FailoverDirective::StopTerminal { reason_code }
    }

    fn terminal_directive(&self) -> FailoverDirective {
        FailoverDirective::StopTerminal {
            reason_code: self.terminal_reason.unwrap_or(NO_CANDIDATES),
        }
    }
}

/// Usable unicast check mirroring `v4_endpoint::is_usable_ip` (canonical
/// form, excluding unspecified/multicast/broadcast/link-local).
fn is_usable_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(address) => !address.is_broadcast(),
        IpAddr::V6(address) => !address.is_unicast_link_local(),
    }
}

/// Canonical `host[:port]` for a WSS authority, mirroring
/// `ws_endpoint::parse_authority` + `format_authority`: host lowercased
/// (trailing dot stripped, IP literals canonicalised), `:443` elided,
/// IPv6 hosts bracketed, port 0 rejected, userinfo already rejected by
/// the caller.
fn canonical_wss_authority(authority: &str) -> Result<String, String> {
    if authority.is_empty() || authority.len() > 255 {
        return Err("invalid WSS endpoint: bad authority".into());
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "invalid WSS endpoint: bad IPv6 authority".to_string())?;
        let ip: std::net::Ipv6Addr = host
            .parse()
            .map_err(|_| "invalid WSS endpoint: bad IPv6 authority".to_string())?;
        if !is_usable_ip(IpAddr::V6(ip)) {
            return Err("invalid WSS endpoint: unusable IP host".into());
        }
        let port = if tail.is_empty() {
            443
        } else {
            parse_port(
                tail.strip_prefix(':')
                    .ok_or("invalid WSS endpoint: bad port")?,
            )?
        };
        (ip.to_string(), port)
    } else if let Some((host, port)) = authority.split_once(':') {
        (canonical_wss_host(host)?, parse_port(port)?)
    } else {
        (canonical_wss_host(authority)?, 443)
    };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    if port == 443 {
        Ok(host)
    } else {
        Ok(format!("{host}:{port}"))
    }
}

fn parse_port(port: &str) -> Result<u16, String> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid endpoint port".into());
    }
    port.parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| "invalid endpoint port".into())
}

fn canonical_wss_host(host: &str) -> Result<String, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_usable_ip(ip) {
            return Err("invalid WSS endpoint: unusable IP host".into());
        }
        return Ok(ip.to_string());
    }
    if host.is_empty() || host.len() > 253 {
        return Err("invalid WSS endpoint: bad host".into());
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.split('.').any(|part| {
        part.is_empty()
            || part.len() > 63
            || part.starts_with('-')
            || part.ends_with('-')
            || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err("invalid WSS endpoint: bad host".into());
    }
    Ok(host.to_ascii_lowercase())
}

/// RFC 3986 §5.2.4 dot-segment removal, as in `ws_endpoint::normalize_path`
/// (repeated slashes and escaped delimiters are preserved).
fn normalize_path(path: &str) -> String {
    let mut input = path.to_owned();
    let mut output = String::new();
    while !input.is_empty() {
        if input.starts_with("../") {
            input.drain(..3);
        } else if input.starts_with("./") || input.starts_with("/./") {
            input.drain(..2);
        } else if input == "/." {
            input = "/".into();
        } else if input.starts_with("/../") || input == "/.." {
            input = if input == "/.." {
                "/".into()
            } else {
                input[3..].to_owned()
            };
            output.truncate(output.rfind('/').unwrap_or(0));
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let start = usize::from(input.starts_with('/'));
            let end = input[start..]
                .find('/')
                .map(|i| i + start)
                .unwrap_or(input.len());
            output.push_str(&input[..end]);
            input.drain(..end);
        }
    }
    if output.is_empty() {
        "/".into()
    } else {
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn planner(endpoints: &[&str]) -> FailoverPlanner {
        FailoverPlanner::from_endpoints(
            &endpoints.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            FailoverPolicy::default_policy(),
        )
        .unwrap()
    }

    fn connect_index(directive: &FailoverDirective) -> usize {
        match directive {
            FailoverDirective::Connect { index, .. } => *index,
            other => panic!("expected Connect, got {other:?}"),
        }
    }

    #[test]
    fn parses_direct_ipv4_and_ipv6() {
        let v4 = FailoverPlanner::parse_candidate("direct://192.0.2.11:7443").unwrap();
        assert_eq!(
            v4.transport,
            CandidateTransport::Direct {
                host: "192.0.2.11".into(),
                port: 7443
            }
        );
        let v6 = FailoverPlanner::parse_candidate("direct://[2001:db8::1]:7443").unwrap();
        assert_eq!(
            v6.transport,
            CandidateTransport::Direct {
                host: "[2001:db8::1]".into(),
                port: 7443
            }
        );
        assert_eq!(v6.raw, "direct://[2001:db8::1]:7443");
    }

    #[test]
    fn parses_wss_host_port_and_path() {
        let c = FailoverPlanner::parse_candidate("wss://example.com/tunnel").unwrap();
        assert_eq!(
            c.transport,
            CandidateTransport::Wss {
                authority: "example.com".into(),
                path: "/tunnel".into()
            }
        );
        let ported = FailoverPlanner::parse_candidate("wss://cdn.example.net:8443/a/b").unwrap();
        assert_eq!(
            ported.transport,
            CandidateTransport::Wss {
                authority: "cdn.example.net:8443".into(),
                path: "/a/b".into()
            }
        );
        // Default port 443 and root path canonicalise like WsUrl.
        let bare = FailoverPlanner::parse_candidate("wss://host").unwrap();
        assert_eq!(
            bare.transport,
            CandidateTransport::Wss {
                authority: "host".into(),
                path: "/".into()
            }
        );
        // Canonical transport matches across spellings; `raw` keeps the
        // caller's exact configured string, so compare transports only.
        assert_eq!(
            bare.transport,
            FailoverPlanner::parse_candidate("wss://HOST:443/")
                .unwrap()
                .transport
        );
    }

    #[test]
    fn rejects_non_ip_direct_and_missing_or_zero_port() {
        for raw in [
            "direct://hostname.example:7443",
            "direct://192.0.2.1",
            "direct://192.0.2.1:0",
            "direct://192.0.2.1:65536",
            "direct://192.0.2.1:7443/path",
            "direct://192.0.2.1:7443?x=1",
            "direct://0.0.0.0:7443",
            "direct://[fe80::1]:7443",
            "direct://[ff01::1]:7443",
            "direct://255.255.255.255:7443",
            "direct://[fe80::1%1]:7443",
        ] {
            assert!(
                FailoverPlanner::parse_candidate(raw).is_err(),
                "accepted {raw}"
            );
        }
    }

    #[test]
    fn rejects_bad_wss_schemes_userinfo_fragment_and_whitespace() {
        for raw in [
            "ws://host/path",
            "https://host/path",
            "WSS://host/path",
            "tls://host:443",
            "wss://user:pass@host/",
            "wss://host/#fragment",
            "wss://host:0/path",
            "wss://host/pa th",
            "wss://host/%gg",
            "wss://host/\u{1}",
            "wss://",
            "wss://0.0.0.0/",
        ] {
            assert!(
                FailoverPlanner::parse_candidate(raw).is_err(),
                "accepted {raw}"
            );
        }
    }

    #[test]
    fn rejects_duplicates_empty_and_zero_budget() {
        let dup = vec![
            "wss://a.example/t".to_string(),
            "wss://a.example/t".to_string(),
        ];
        assert!(FailoverPlanner::from_endpoints(&dup, FailoverPolicy::default_policy()).is_err());
        // Same canonical transport under different raw spellings.
        let alias = vec![
            "wss://a.example/t".to_string(),
            "wss://A.example:443/t".to_string(),
        ];
        assert!(FailoverPlanner::from_endpoints(&alias, FailoverPolicy::default_policy()).is_err());
        assert!(FailoverPlanner::from_endpoints(&[], FailoverPolicy::default_policy()).is_err());
        let zero_budget = FailoverPolicy {
            max_attempts_per_round: 0,
            ..FailoverPolicy::default_policy()
        };
        assert!(
            FailoverPlanner::from_endpoints(&["wss://a.example/".to_string()], zero_budget)
                .is_err()
        );
    }

    #[test]
    fn rotates_through_candidates_then_waits_with_backoff() {
        let mut p = planner(&["wss://one.example/t", "direct://192.0.2.1:7443"]);
        assert_eq!(
            p.start(),
            FailoverDirective::Connect {
                index: 0,
                endpoint: "wss://one.example/t".into()
            }
        );
        assert_eq!(p.attempts_made(), 1);
        // Candidate 0 transient-fails -> immediate Connect to candidate 1.
        let d = p.report_result(Some(FailureClass::TransientTransport), 120, 0);
        assert_eq!(connect_index(&d), 1);
        assert_eq!(p.current_index(), 1);
        // Candidate 1 transient-fails -> round wrapped: WaitAndRetry to 0.
        let d = p.report_result(Some(FailureClass::TransientTransport), 120, 0);
        assert_eq!(
            d,
            FailoverDirective::WaitAndRetry {
                delay_ms: 500,
                next_index: 0
            }
        );
        assert_eq!(p.attempts_made(), 3);
        assert!(!p.is_terminal());
    }

    #[test]
    fn backoff_grows_monotonically_to_cap_with_jitter_band() {
        let mut p = planner(&["wss://one.example/t"]);
        let _ = p.start();
        let mut delays = Vec::new();
        for _ in 0..9 {
            match p.report_result(Some(FailureClass::TransientTransport), 10, 100) {
                FailoverDirective::WaitAndRetry {
                    delay_ms,
                    next_index,
                } => {
                    assert_eq!(next_index, 0);
                    delays.push(delay_ms);
                }
                other => panic!("expected WaitAndRetry, got {other:?}"),
            }
        }
        // jitter_basis=100 -> +10% exactly; base doubles 500,1000,... capped.
        let expected: Vec<u64> = [550, 1100, 2200, 4400, 8800, 17600, 33000, 33000, 33000]
            .into_iter()
            .collect();
        assert_eq!(delays, expected);
        for w in delays.windows(2) {
            assert!(w[1] >= w[0], "delay decreased: {delays:?}");
        }
        // Jitter extremes stay within [base, base*1.19].
        let lo = FailoverPolicy::default_policy().backoff_delay(2, 0);
        let hi = FailoverPolicy::default_policy().backoff_delay(2, 199);
        assert_eq!((lo, hi), (2000, 2398));
        // jitter_basis is taken mod 200: 400 == 0.
        assert_eq!(FailoverPolicy::default_policy().backoff_delay(0, 400), 500);
    }

    #[test]
    fn identity_mismatch_is_terminal_and_sticky() {
        let mut p = planner(&["wss://one.example/t", "wss://two.example/t"]);
        let _ = p.start();
        let d = p.report_result(Some(FailureClass::IdentityOrPinMismatch), 5, 0);
        assert_eq!(
            d,
            FailoverDirective::StopTerminal {
                reason_code: IDENTITY_MISMATCH
            }
        );
        assert!(p.is_terminal());
        // Nothing recovers it — not success, not transient, not session loss.
        for failure in [
            None,
            Some(FailureClass::TransientTransport),
            Some(FailureClass::TemporaryPoolBusy),
        ] {
            assert_eq!(
                p.report_result(failure, 5, 0),
                FailoverDirective::StopTerminal {
                    reason_code: IDENTITY_MISMATCH
                }
            );
        }
        assert_eq!(
            p.on_session_lost(0),
            FailoverDirective::StopTerminal {
                reason_code: IDENTITY_MISMATCH
            }
        );
        assert_eq!(
            p.start(),
            FailoverDirective::StopTerminal {
                reason_code: IDENTITY_MISMATCH
            }
        );
    }

    #[test]
    fn revoked_and_policy_refusal_are_terminal() {
        let mut revoked = planner(&["direct://192.0.2.1:7443"]);
        let _ = revoked.start();
        assert_eq!(
            revoked.report_result(Some(FailureClass::RevokedOrExpiredAuth), 5, 0),
            FailoverDirective::StopTerminal {
                reason_code: REVOKED_OR_EXPIRED
            }
        );
        assert!(revoked.is_terminal());

        let mut refused = planner(&["direct://192.0.2.1:7443"]);
        let _ = refused.start();
        assert_eq!(
            refused.report_result(Some(FailureClass::RefusedByPolicy), 5, 0),
            FailoverDirective::StopTerminal {
                reason_code: REFUSED_BY_POLICY
            }
        );
        assert!(refused.is_terminal());
    }

    #[test]
    fn temporary_pool_busy_retries_same_candidate_with_backoff() {
        let mut p = planner(&["wss://one.example/t", "wss://two.example/t"]);
        let _ = p.start();
        let d = p.report_result(Some(FailureClass::TemporaryPoolBusy), 5, 0);
        assert_eq!(
            d,
            FailoverDirective::WaitAndRetry {
                delay_ms: 500,
                next_index: 0
            }
        );
        assert_eq!(p.current_index(), 0);
        // Advance to candidate 1, then pool-busy must stay on candidate 1.
        let d = p.report_result(Some(FailureClass::TransientTransport), 5, 0);
        assert_eq!(connect_index(&d), 1);
        let d = p.report_result(Some(FailureClass::TemporaryPoolBusy), 5, 0);
        assert_eq!(
            d,
            FailoverDirective::WaitAndRetry {
                delay_ms: 1000,
                next_index: 1
            }
        );
        assert_eq!(p.current_index(), 1);
        assert!(!p.is_terminal());
    }

    #[test]
    fn never_derives_direct_from_failed_wss() {
        let mut p = planner(&["wss://one.example/t", "wss://two.example/t"]);
        let mut seen = vec![p.start()];
        for _ in 0..6 {
            let d = p.report_result(Some(FailureClass::TransientTransport), 5, 0);
            seen.push(d);
        }
        for d in &seen {
            match d {
                FailoverDirective::Connect { endpoint, .. } => {
                    assert!(
                        endpoint.starts_with("wss://"),
                        "planner derived a non-WSS endpoint: {endpoint}"
                    );
                }
                FailoverDirective::WaitAndRetry { next_index, .. } => {
                    assert!(!p.candidates()[*next_index].raw.starts_with("direct://"));
                }
                FailoverDirective::StopTerminal { .. } => {}
            }
        }
        // And the planner holds exactly the two configured candidates.
        assert_eq!(p.candidates().len(), 2);
    }

    #[test]
    fn explicitly_configured_direct_is_tried_in_list_order() {
        let mut p = planner(&["wss://one.example/t", "direct://192.0.2.9:7443"]);
        assert_eq!(connect_index(&p.start()), 0);
        let d = p.report_result(Some(FailureClass::OtherTransient), 5, 0);
        assert_eq!(
            d,
            FailoverDirective::Connect {
                index: 1,
                endpoint: "direct://192.0.2.9:7443".into()
            }
        );
    }

    #[test]
    fn attempt_budget_exhaustion_stops_terminally() {
        let policy = FailoverPolicy {
            initial_delay_ms: 100,
            max_delay_ms: 1000,
            max_attempts_per_round: 3,
        };
        let mut p =
            FailoverPlanner::from_endpoints(&["wss://one.example/t".to_string()], policy).unwrap();
        let _ = p.start(); // attempt 1
        let _ = p.report_result(Some(FailureClass::TransientTransport), 1, 0); // attempt 2
        let _ = p.report_result(Some(FailureClass::TransientTransport), 1, 0); // attempt 3
        let d = p.report_result(Some(FailureClass::TransientTransport), 1, 0);
        assert_eq!(
            d,
            FailoverDirective::StopTerminal {
                reason_code: ATTEMPT_BUDGET_EXHAUSTED
            }
        );
        assert!(p.is_terminal());
        assert_eq!(p.attempts_made(), 3);
        // Sticky afterwards.
        assert_eq!(
            p.report_result(None, 1, 0),
            FailoverDirective::StopTerminal {
                reason_code: ATTEMPT_BUDGET_EXHAUSTED
            }
        );
    }

    #[test]
    fn session_lost_reconnects_with_fresh_attempt_and_resets_backoff() {
        let mut p = planner(&["wss://one.example/t", "direct://192.0.2.1:7443"]);
        let _ = p.start(); // attempt 1 on 0
        let d = p.report_result(Some(FailureClass::TransientTransport), 5, 0);
        assert_eq!(connect_index(&d), 1); // attempt 2 on 1
                                          // Connected on candidate 1; success report keeps it and does not
                                          // count a new attempt.
        let before = p.attempts_made();
        let d = p.report_result(None, 900, 0);
        assert_eq!(connect_index(&d), 1);
        assert_eq!(p.attempts_made(), before);
        // Session drops: fresh fully-authenticated attempt, same candidate.
        let d = p.on_session_lost(0);
        assert_eq!(
            d,
            FailoverDirective::Connect {
                index: 1,
                endpoint: "direct://192.0.2.1:7443".into()
            }
        );
        assert_eq!(p.attempts_made(), before + 1);
        // Backoff was reset by the success: a wrap now waits only the base.
        let d = p.report_result(Some(FailureClass::TransientTransport), 5, 0);
        assert_eq!(
            d,
            FailoverDirective::WaitAndRetry {
                delay_ms: 500,
                next_index: 0
            }
        );
    }

    #[test]
    fn default_policy_matches_contract() {
        let p = FailoverPolicy::default_policy();
        assert_eq!(p.initial_delay_ms, 500);
        assert_eq!(p.max_delay_ms, 30_000);
        assert_eq!(p.max_attempts_per_round, 32);
    }

    #[test]
    fn start_is_idempotent_before_first_result() {
        let mut p = planner(&["wss://one.example/t"]);
        let first = p.start();
        assert_eq!(p.start(), first);
        assert_eq!(p.attempts_made(), 1);
    }
}