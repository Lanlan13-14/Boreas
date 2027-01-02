//! The two locator kinds used by Boreas Next configuration and signed objects.
//! Parsing is offline. A locator grants no membership, selects no network root,
//! and never substitutes for authenticating the target Core.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

/// IP-literal check used before the DNS-hostname path: a host that looks like an
/// IPv4 literal must parse as one (rejecting ambiguous spellings such as octal,
/// hex, leading-zero or short forms), never fall through to hostname validation.
fn looks_like_ipv4_literal(host: &str) -> bool {
    // A hostname label may also be all-numeric; only a host whose first label
    // is numeric and whose every label is decimal digits can be an attempted
    // IPv4 literal. `192.0.2.1` matches; `123.example` does not.
    host.split('.')
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
        && host.contains('.')
}

/// Canonical ASCII DNS hostname check shared with the locator parser: non-empty
/// labels, each 1..=63 chars, ASCII alphanumeric or `-`, never starting or
/// ending with `-`. An optional single trailing dot is stripped by the caller
/// (matching [`WsUrl`] canonicalization); `..` therefore still fails here
/// because a remaining empty label is rejected. More than 253 bytes fails.
fn canonical_dns_hostname(host: &str) -> Option<String> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(host.to_ascii_lowercase())
}

/// The dial target of a `direct://` locator: either a validated numeric IP
/// literal or a canonical (lowercase, trailing-dot-stripped) ASCII DNS
/// hostname. Display of the Address variant is byte-identical to the historical
/// `SocketAddr` form ([`IpAddr::to_canonical`] already applied at parse time).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum DirectTarget {
    Address(SocketAddr),
    Hostname { host: String, port: u16 },
}

impl DirectTarget {
    /// The host string suitable for resolution: canonical IP text for
    /// [`Self::Address`] (owned, since no text is stored), the stored
    /// lowercase hostname for [`Self::Hostname`] (borrowed).
    pub fn host(&self) -> std::borrow::Cow<'_, str> {
        match self {
            DirectTarget::Address(address) => {
                std::borrow::Cow::Owned(address.ip().to_string())
            }
            DirectTarget::Hostname { host, .. } => std::borrow::Cow::Borrowed(host.as_str()),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            DirectTarget::Address(address) => address.port(),
            DirectTarget::Hostname { port, .. } => *port,
        }
    }

    /// `Some(address)` only for an IP literal; `None` for a DNS hostname.
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            DirectTarget::Address(address) => Some(*address),
            DirectTarget::Hostname { .. } => None,
        }
    }

    pub fn is_hostname(&self) -> bool {
        matches!(self, DirectTarget::Hostname { .. })
    }
}

impl fmt::Display for DirectTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DirectTarget::Address(address) => write!(f, "{address}"),
            DirectTarget::Hostname { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

use crate::ws_endpoint::WsUrl;

/// Shared limit for v4 configuration and endpoint objects, including scheme.
pub const MAX_V4_ENDPOINT_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V4Transport {
    Direct,
    Wss,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct V4Endpoint(Locator);

#[derive(Clone, Eq, Hash, PartialEq)]
enum Locator {
    Direct(DirectTarget),
    Wss(WsUrl),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V4EndpointError {
    UnsupportedScheme,
    InvalidDirect,
    InvalidWss,
}

impl fmt::Display for V4EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedScheme => "endpoint requires direct:// or wss://",
            Self::InvalidDirect => {
                "invalid Direct endpoint; expected a numeric unicast address or DNS hostname and port"
            }
            Self::InvalidWss => "invalid WSS endpoint; expected wss://host[:port][/path]",
        })
    }
}

impl std::error::Error for V4EndpointError {}

impl V4Endpoint {
    pub fn transport(&self) -> V4Transport {
        match self.0 {
            Locator::Direct(_) => V4Transport::Direct,
            Locator::Wss(_) => V4Transport::Wss,
        }
    }

    /// Backward-compatible: `Some` only when the host is an IP literal.
    /// Domain hosts return `None`; such callers must not dial via this
    /// method — use [`Self::direct_host_port`] / [`Self::direct_target`]
    /// with resolution instead.
    pub fn direct_address(&self) -> Option<SocketAddr> {
        match &self.0 {
            Locator::Direct(target) => target.socket_addr(),
            Locator::Wss(_) => None,
        }
    }

    /// `(host, port)` for a Direct locator. For an IP literal the host is
    /// its canonical text; for a DNS hostname it is the lowercase,
    /// trailing-dot-stripped hostname. `None` for WSS.
    pub fn direct_host_port(&self) -> Option<(std::borrow::Cow<'_, str>, u16)> {
        match &self.0 {
            Locator::Direct(target) => Some((target.host(), target.port())),
            Locator::Wss(_) => None,
        }
    }

    /// The full Direct dial target (IP literal or DNS hostname). `None` for WSS.
    pub fn direct_target(&self) -> Option<&DirectTarget> {
        match &self.0 {
            Locator::Direct(target) => Some(target),
            Locator::Wss(_) => None,
        }
    }

    pub fn wss_url(&self) -> Option<&WsUrl> {
        match &self.0 {
            Locator::Direct(_) => None,
            Locator::Wss(url) => Some(url),
        }
    }
}

fn is_usable_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(address) => !address.is_broadcast(),
        // A link-local IPv6 destination needs a scope/interface id.
        IpAddr::V6(address) => !address.is_unicast_link_local(),
    }
}

impl FromStr for V4Endpoint {
    type Err = V4EndpointError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(authority) = value.strip_prefix("direct://") {
            if value.len() > MAX_V4_ENDPOINT_BYTES || authority.contains('%') {
                return Err(V4EndpointError::InvalidDirect);
            }
            // Bracketed form is always an IPv6 literal (SocketAddr itself
            // accepts numeric IPv6 scope ids; `%` is rejected above because
            // locators cannot depend on a local interface id).
            if authority.starts_with('[') {
                let address: SocketAddr = authority
                    .parse()
                    .map_err(|_| V4EndpointError::InvalidDirect)?;
                if address.port() == 0 || !is_usable_ip(address.ip()) {
                    return Err(V4EndpointError::InvalidDirect);
                }
                return Ok(Self(Locator::Direct(DirectTarget::Address(
                    SocketAddr::new(address.ip().to_canonical(), address.port()),
                ))));
            }
            // Reject any authority punctuation that cannot appear in an
            // `host:port` pair (userinfo, path, query, fragment, brackets).
            if authority.is_empty()
                || authority.bytes().any(|b| {
                    matches!(b, b'@' | b'?' | b'#' | b'/' | b'\\' | b'[' | b']')
                })
            {
                return Err(V4EndpointError::InvalidDirect);
            }
            let (host, port_str) = authority
                .rsplit_once(':')
                .ok_or(V4EndpointError::InvalidDirect)?;
            if host.contains(':') || host.is_empty() || port_str.is_empty() {
                return Err(V4EndpointError::InvalidDirect);
            }
            if !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(V4EndpointError::InvalidDirect);
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| V4EndpointError::InvalidDirect)?;
            if port == 0 {
                return Err(V4EndpointError::InvalidDirect);
            }
            // Numeric IPv4: require exact canonical form so ambiguous
            // spellings (leading zeros, short/hex forms) never silently
            // become hostnames.
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !is_usable_ip(ip) {
                    return Err(V4EndpointError::InvalidDirect);
                }
                return Ok(Self(Locator::Direct(DirectTarget::Address(
                    SocketAddr::new(ip.to_canonical(), port),
                ))));
            }
            if looks_like_ipv4_literal(host) {
                return Err(V4EndpointError::InvalidDirect);
            }
            let host = canonical_dns_hostname(host)
                .ok_or(V4EndpointError::InvalidDirect)?;
            return Ok(Self(Locator::Direct(DirectTarget::Hostname {
                host,
                port,
            })));
        }
        if value.starts_with("wss://") {
            if value.len() > MAX_V4_ENDPOINT_BYTES {
                return Err(V4EndpointError::InvalidWss);
            }
            let url = WsUrl::parse(value).map_err(|_| V4EndpointError::InvalidWss)?;
            // This is a deployment locator, not a redirect or an invitation
            // URL. In particular, no query or fragment carries a credential.
            if url.query().is_some()
                || url
                    .host()
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| !is_usable_ip(ip))
            {
                return Err(V4EndpointError::InvalidWss);
            }
            return Ok(Self(Locator::Wss(url)));
        }
        Err(V4EndpointError::UnsupportedScheme)
    }
}

impl fmt::Debug for V4Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("V4Endpoint")
            .field("transport", &self.transport())
            .finish_non_exhaustive()
    }
}

/// Returns the canonical locator for explicit serialization. It may contain
/// deployment-specific metadata and should not be used for diagnostic output.
impl fmt::Display for V4Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Locator::Direct(target) => write!(f, "direct://{target}"),
            Locator::Wss(url) => write!(f, "{url}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_distinct_transports_and_round_trips_canonical_locators() {
        for (input, canonical, transport) in [
            (
                "direct://127.0.0.1:7443",
                "direct://127.0.0.1:7443",
                V4Transport::Direct,
            ),
            (
                "direct://[2001:DB8::1]:7443",
                "direct://[2001:db8::1]:7443",
                V4Transport::Direct,
            ),
            (
                "direct://[::ffff:192.0.2.7]:7443",
                "direct://192.0.2.7:7443",
                V4Transport::Direct,
            ),
            (
                "direct://host:443",
                "direct://host:443",
                V4Transport::Direct,
            ),
            (
                "direct://CORE1.Example.Test.:7443",
                "direct://core1.example.test:7443",
                V4Transport::Direct,
            ),
            (
                "wss://CORE.example.:443/a/../node",
                "wss://core.example/node",
                V4Transport::Wss,
            ),
            (
                "wss://[2001:db8::1]:7443",
                "wss://[2001:db8::1]:7443/",
                V4Transport::Wss,
            ),
        ] {
            let endpoint: V4Endpoint = input.parse().unwrap();
            assert_eq!(endpoint.transport(), transport);
            assert_eq!(endpoint.to_string(), canonical);
            assert_eq!(canonical.parse::<V4Endpoint>().unwrap(), endpoint);
            // direct_address() is Some only for IP-literal Direct hosts.
            let expect_ip = transport == V4Transport::Direct
                && !input.starts_with("direct://host")
                && !input.contains("Example");
            assert_eq!(endpoint.direct_address().is_some(), expect_ip, "{input}");
            assert_eq!(
                endpoint.direct_host_port().is_some(),
                transport == V4Transport::Direct,
                "{input}"
            );
            assert_eq!(
                endpoint.direct_target().is_some(),
                transport == V4Transport::Direct,
                "{input}"
            );
            assert_eq!(
                endpoint.wss_url().is_some(),
                transport == V4Transport::Wss
            );
        }
    }

    #[test]
    fn rejects_unsupported_aliases_credentials_and_non_dialable_addresses() {
        for input in [
            "ws://host/path",
            "https://host/path",
            "WSS://host/path",
            "tls://host:443",
            "host:443",
            "direct://-bad:443",
            "direct://bad-.example:443",
            "direct://a..b:443",
            "direct://user@host:443",
            "direct://host:443/path",
            "direct://host:0",
            "direct://host",
            "direct://host:65536",
            "direct://ho_st:443",
            "direct://192.0.2.1",
            "direct://192.0.2.1:0",
            "direct://192.0.2.1:65536",
            "direct://192.0.2.1:4/path",
            "direct://192.0.2.1:4?query",
            "direct://0.0.0.0:4",
            "direct://[::]:4",
            "direct://[fe80::1]:4",
            "direct://[fe80::1%1]:4",
            "direct://[ff01::1]:4",
            "direct://[::ffff:224.0.0.1]:4",
            "direct://255.255.255.255:4",
            "wss://0.0.0.0/",
            "wss://[fe80::1]/",
            "wss://[ff01::1]/",
            "wss://host:0/path",
            "wss://host/path?",
            "wss://host/path?credential=x",
            "wss://host/path#secret",
            "wss://user:secret@host/path",
            "wss://host/%gg",
            "wss://host/\r\n",
        ] {
            assert!(input.parse::<V4Endpoint>().is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn direct_hostname_canonicalizes_case_and_trailing_dot_and_exposes_host_port() {
        let endpoint: V4Endpoint = "direct://CORE1.Example.Test.:7443".parse().unwrap();
        assert_eq!(endpoint.to_string(), "direct://core1.example.test:7443");
        assert_eq!(endpoint.direct_address(), None);
        let (host, port) = endpoint.direct_host_port().expect("direct");
        assert_eq!(host.as_ref(), "core1.example.test");
        assert_eq!(port, 7443);
        let target = endpoint.direct_target().expect("target");
        assert!(target.is_hostname());
        assert_eq!(target.socket_addr(), None);
        assert_eq!(target.port(), 7443);
        assert_eq!(target.host().as_ref(), "core1.example.test");
        // Round-trip: the canonical string parses to an equal endpoint, and
        // Display output is a fixed point of parse+Display.
        assert_eq!(
            endpoint.to_string().parse::<V4Endpoint>().unwrap(),
            endpoint
        );
        // Numeric forms keep direct_address() semantics.
        let numeric: V4Endpoint = "direct://127.0.0.1:7443".parse().unwrap();
        assert_eq!(
            numeric.direct_address(),
            Some("127.0.0.1:7443".parse::<SocketAddr>().unwrap())
        );
        let (host, port) = numeric.direct_host_port().expect("direct");
        assert_eq!(host.as_ref(), "127.0.0.1");
        assert_eq!(port, 7443);
    }

    #[test]
    fn wss_default_port_and_root_are_canonical_without_decoding_path() {
        fn parse(value: &str) -> V4Endpoint {
            value.parse().unwrap()
        }

        assert_eq!(parse("wss://host"), parse("wss://HOST:443/"));
        assert_ne!(parse("wss://host/path"), parse("wss://host/path/"));
        let escaped = parse("wss://host/%2e%2e/opaque%2Fsegment");
        assert_eq!(escaped.to_string(), "wss://host/%2e%2e/opaque%2Fsegment");
        assert_eq!(parse(&escaped.to_string()), escaped);
    }

    #[test]
    fn limits_entire_wss_locator_including_authority() {
        let prefix = "wss://host/";
        let path_bytes = MAX_V4_ENDPOINT_BYTES - prefix.len();
        let value = format!("{prefix}{}", "a".repeat(path_bytes));
        let endpoint = value.parse::<V4Endpoint>().unwrap();
        assert_eq!(endpoint.to_string(), value);
        assert_eq!(
            format!("{value}a").parse::<V4Endpoint>(),
            Err(V4EndpointError::InvalidWss)
        );
    }

    #[test]
    fn debug_and_parse_errors_omit_raw_locator_and_secret_like_content() {
        let endpoint: V4Endpoint = "wss://internal.example/opaque-segment".parse().unwrap();
        let shown = format!("{endpoint:?}");
        assert!(!shown.contains("opaque-segment") && !shown.contains("internal.example"));
        let err = "wss://host/path#sensitive"
            .parse::<V4Endpoint>()
            .unwrap_err();
        assert!(!format!("{err} {err:?}").contains("sensitive"));
    }
}
