//! The two locator kinds used by Boreas Next configuration and signed objects.
//! Parsing is offline. A locator grants no membership, selects no network root,
//! and never substitutes for authenticating the target Core.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use crate::ws_endpoint::WsUrl;

/// Shared limit for v4 configuration and endpoint objects, including scheme.
pub const MAX_NEXT_ENDPOINT_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextTransport {
    Direct,
    Wss,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct NextEndpoint(Locator);

#[derive(Clone, Eq, Hash, PartialEq)]
enum Locator {
    Direct(SocketAddr),
    Wss(WsUrl),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextEndpointError {
    UnsupportedScheme,
    InvalidDirect,
    InvalidWss,
}

impl fmt::Display for NextEndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedScheme => "endpoint requires direct:// or wss://",
            Self::InvalidDirect => {
                "invalid Direct endpoint; expected a numeric unicast address and port"
            }
            Self::InvalidWss => "invalid WSS endpoint; expected wss://host[:port][/path]",
        })
    }
}

impl std::error::Error for NextEndpointError {}

impl NextEndpoint {
    pub fn transport(&self) -> NextTransport {
        match self.0 {
            Locator::Direct(_) => NextTransport::Direct,
            Locator::Wss(_) => NextTransport::Wss,
        }
    }

    pub fn direct_address(&self) -> Option<SocketAddr> {
        match self.0 {
            Locator::Direct(address) => Some(address),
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

impl FromStr for NextEndpoint {
    type Err = NextEndpointError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(authority) = value.strip_prefix("direct://") {
            // SocketAddr itself accepts numeric IPv6 scope ids. Locators are
            // portable across peers and cannot depend on a local interface id.
            if authority.len() > 64 || authority.contains('%') {
                return Err(NextEndpointError::InvalidDirect);
            }
            let address: SocketAddr = authority
                .parse()
                .map_err(|_| NextEndpointError::InvalidDirect)?;
            if address.port() == 0 || !is_usable_ip(address.ip()) {
                return Err(NextEndpointError::InvalidDirect);
            }
            return Ok(Self(Locator::Direct(SocketAddr::new(
                address.ip().to_canonical(),
                address.port(),
            ))));
        }
        if value.starts_with("wss://") {
            if value.len() > MAX_NEXT_ENDPOINT_BYTES {
                return Err(NextEndpointError::InvalidWss);
            }
            let url = WsUrl::parse(value).map_err(|_| NextEndpointError::InvalidWss)?;
            // This is a deployment locator, not a redirect or an invitation
            // URL. In particular, no query or fragment carries a credential.
            if url.query().is_some()
                || url
                    .host()
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| !is_usable_ip(ip))
            {
                return Err(NextEndpointError::InvalidWss);
            }
            return Ok(Self(Locator::Wss(url)));
        }
        Err(NextEndpointError::UnsupportedScheme)
    }
}

impl fmt::Debug for NextEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NextEndpoint")
            .field("transport", &self.transport())
            .finish_non_exhaustive()
    }
}

/// Returns the canonical locator for explicit serialization. It may contain
/// deployment-specific metadata and should not be used for diagnostic output.
impl fmt::Display for NextEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Locator::Direct(address) => write!(f, "direct://{address}"),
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
                NextTransport::Direct,
            ),
            (
                "direct://[2001:DB8::1]:7443",
                "direct://[2001:db8::1]:7443",
                NextTransport::Direct,
            ),
            (
                "direct://[::ffff:192.0.2.7]:7443",
                "direct://192.0.2.7:7443",
                NextTransport::Direct,
            ),
            (
                "wss://CORE.example.:443/a/../node",
                "wss://core.example/node",
                NextTransport::Wss,
            ),
            (
                "wss://[2001:db8::1]:7443",
                "wss://[2001:db8::1]:7443/",
                NextTransport::Wss,
            ),
        ] {
            let endpoint: NextEndpoint = input.parse().unwrap();
            assert_eq!(endpoint.transport(), transport);
            assert_eq!(endpoint.to_string(), canonical);
            assert_eq!(canonical.parse::<NextEndpoint>().unwrap(), endpoint);
            assert_eq!(
                endpoint.direct_address().is_some(),
                transport == NextTransport::Direct
            );
            assert_eq!(
                endpoint.wss_url().is_some(),
                transport == NextTransport::Wss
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
            "direct://host:443",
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
            assert!(input.parse::<NextEndpoint>().is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn wss_default_port_and_root_are_canonical_without_decoding_path() {
        fn parse(value: &str) -> NextEndpoint {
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
        let path_bytes = MAX_NEXT_ENDPOINT_BYTES - prefix.len();
        let value = format!("{prefix}{}", "a".repeat(path_bytes));
        let endpoint = value.parse::<NextEndpoint>().unwrap();
        assert_eq!(endpoint.to_string(), value);
        assert_eq!(
            format!("{value}a").parse::<NextEndpoint>(),
            Err(NextEndpointError::InvalidWss)
        );
    }

    #[test]
    fn debug_and_parse_errors_omit_raw_locator_and_secret_like_content() {
        let endpoint: NextEndpoint = "wss://internal.example/opaque-segment".parse().unwrap();
        let shown = format!("{endpoint:?}");
        assert!(!shown.contains("opaque-segment") && !shown.contains("internal.example"));
        let err = "wss://host/path#sensitive"
            .parse::<NextEndpoint>()
            .unwrap_err();
        assert!(!format!("{err} {err:?}").contains("sensitive"));
    }
}
