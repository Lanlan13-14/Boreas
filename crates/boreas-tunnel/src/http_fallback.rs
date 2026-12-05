//! Immutable compiled-in HTTP fallback for explicitly enabled CDN listeners.
//!
//! Full responses are precomputed with the source. The hot path allocates no
//! response string/body, reads no file and compresses nothing. Only bounded
//! request parsing precedes one static response write and connection close.

use crate::ws::WsError;

const IDENTITY: &[u8] = include_bytes!("../assets/wss-fallback-identity.http");
const BROTLI: &[u8] = include_bytes!("../assets/wss-fallback-br.http");
const GZIP: &[u8] = include_bytes!("../assets/wss-fallback-gzip.http");
const BROTLI_HEAD: &[u8] = include_bytes!("../assets/wss-fallback-br.head");
const GZIP_HEAD: &[u8] = include_bytes!("../assets/wss-fallback-gzip.head");
const IDENTITY_HEAD: &[u8] = include_bytes!("../assets/wss-fallback-identity.head");
const NOT_MODIFIED: &[u8] = include_bytes!("../assets/wss-fallback-not-modified.head");
const ETAG: &str = "W/\"05a00fa5b6b7f8602f951f47855c22c2c4539afb4ff8b8bf0432ec3555ee9c84-boreas\"";
const NOT_ACCEPTABLE: &[u8] = concat!(
    "HTTP/1.1 406 Not Acceptable\r\nCache-Control: no-store\r\n",
    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n",
    "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n",
    "Referrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
).as_bytes();
pub(crate) const REJECTION_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 400 Bad Request\r\nCache-Control: no-store\r\n",
    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n",
    "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n",
    "Referrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
).as_bytes();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Encoding { Brotli, Gzip, Identity }
impl Encoding {
    fn name(self) -> &'static str { match self { Self::Brotli => "br", Self::Gzip => "gzip", Self::Identity => "identity" } }
    fn head(self) -> &'static [u8] { match self { Self::Brotli => BROTLI_HEAD, Self::Gzip => GZIP_HEAD, Self::Identity => IDENTITY_HEAD } }
    fn response(self) -> &'static [u8] { match self { Self::Brotli => BROTLI, Self::Gzip => GZIP, Self::Identity => IDENTITY } }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServerRoute { Tunnel, Page, Reject }

/// A canonical Boreas upgrade always wins. Invalid/wrong-path upgrades never
/// become an authenticated session. Ordinary requests cannot reach a backend.
pub(crate) fn classify_request(
    head: &crate::ws::HttpHead,
    expected_path: Option<&str>,
    fallback: bool,
) -> Result<ServerRoute, WsError> {
    let (method, target) = crate::ws::parse_request_line(head.start_line())?;
    if !matches!(method, "GET" | "HEAD") {
        return if fallback { Ok(ServerRoute::Reject) } else { Err(WsError::BadMethod) };
    }
    crate::ws::validate_path(target)?;
    if fallback && head.field("host")?.is_none_or(|host| crate::ws::validate_host(host).is_err()) {
        return Ok(ServerRoute::Reject);
    }
    if head.field("content-length")?.is_some() || head.field("transfer-encoding")?.is_some() {
        return if fallback { Ok(ServerRoute::Reject) } else { Err(WsError::RequestBody) };
    }
    let canonical_upgrade = || -> Result<bool, WsError> {
        if method != "GET" || head.field("sec-websocket-version")? != Some("13") {
            return Ok(false);
        }
        if head.field("upgrade")? != Some("websocket") {
            return Ok(false);
        }
        if !head.fields_named("connection")?.any(|(_, value)| crate::ws::header_has_token(value, "upgrade")) {
            return Ok(false);
        }
        let Some(key) = head.field("sec-websocket-key")? else { return Ok(false); };
        Ok(crate::ws::base64_decode(key).is_some_and(|key| key.len() == 16))
    };
    if expected_path.is_none_or(|path| path == target) && canonical_upgrade()? {
        if head.field("sec-websocket-extensions")?.is_some() {
            return Err(WsError::ExtensionOffered);
        }
        return Ok(ServerRoute::Tunnel);
    }
    if fallback && head.field("upgrade")?.is_none() {
        return Ok(ServerRoute::Page);
    }
    if !fallback {
        // Keep legacy error classes unchanged when the feature is off.
        if expected_path.is_some_and(|path| path != target) { return Err(WsError::InvalidTarget); }
        if head.field("sec-websocket-version")? != Some("13") { return Err(WsError::BadVersion); }
        if head.field("upgrade")? != Some("websocket") { return Err(WsError::BadUpgrade); }
        if !head.fields_named("connection")?.any(|(_, value)| crate::ws::header_has_token(value, "upgrade")) {
            return Err(WsError::BadConnectionHeader);
        }
        if head.field("sec-websocket-extensions")?.is_some() { return Err(WsError::ExtensionOffered); }
        if head.field("sec-websocket-key")?.is_none_or(|key| crate::ws::base64_decode(key).is_none_or(|key| key.len() != 16)) {
            return Err(WsError::BadKey);
        }
    }
    Ok(ServerRoute::Reject)
}

fn quality(item: &str) -> Option<u16> {
    let mut parts = item.trim().split(';');
    let name = parts.next()?.trim();
    let mut value = 1000;
    for parameter in parts {
        let (key, text) = parameter.trim().split_once('=')?;
        if !key.trim().eq_ignore_ascii_case("q") { return None; }
        value = match text.trim() {
            "0" | "0." | "0.0" | "0.00" | "0.000" => 0,
            "1" | "1." | "1.0" | "1.00" | "1.000" => 1000,
            text if text.starts_with("0.") && (1..=3).contains(&(text.len() - 2))
                && text[2..].bytes().all(|byte| byte.is_ascii_digit()) => {
                text[2..].bytes().fold(0u16, |value, byte| value * 10 + u16::from(byte - b'0'))
                    * 10u16.pow(3 - (text.len() as u32 - 2))
            }
            _ => return None,
        };
    }
    if name.is_empty() { None } else { Some(value) }
}

fn encoding(head: &crate::ws::HttpHead) -> Option<Encoding> {
    let mut best: Option<(u16, Encoding)> = None;
    for candidate in [Encoding::Brotli, Encoding::Gzip, Encoding::Identity] {
        let (mut wildcard, mut specific) = (None, None);
        for (_, value) in head.fields_named("accept-encoding").ok()? {
            for item in value.split(',') {
                let name = item.trim().split(';').next().unwrap_or_default().trim();
                if name.eq_ignore_ascii_case(candidate.name()) {
                    specific = quality(item);
                } else if name == "*" {
                    wildcard = quality(item);
                }
            }
        }
        let acceptable = specific.or(if candidate == Encoding::Identity { None } else { wildcard }).unwrap_or(1000);
        if acceptable > 0 && best.is_none_or(|(previous, _)| acceptable > previous) {
            best = Some((acceptable, candidate));
        }
    }
    best.map(|(_, coding)| coding)
}

fn etag_matches(head: &crate::ws::HttpHead) -> Result<bool, WsError> {
    let mut wildcard = false;
    for (_, value) in head.fields_named("if-none-match")? {
        for item in value.split(',') {
            let item = item.trim();
            if item == ETAG || item.strip_prefix("W/") == Some(ETAG) { return Ok(true); }
            wildcard |= item == "*";
        }
    }
    Ok(wildcard)
}

/// One immutable write. HEAD uses the matching complete response head but never
/// sends a body. ETags are representation-specific and Vary stays correct.
pub(crate) fn response(head: &crate::ws::HttpHead) -> Result<&'static [u8], WsError> {
    let (method, _) = crate::ws::parse_request_line(head.start_line())?;
    if etag_matches(head)? { return Ok(NOT_MODIFIED); }
    let Some(encoding) = encoding(head) else { return Ok(NOT_ACCEPTABLE); };
    Ok(if method == "HEAD" { encoding.head() } else { encoding.response() })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(text: &str) -> crate::ws::HttpHead {
        crate::ws::parse_head(text.strip_suffix("\r\n\r\n").unwrap()).unwrap()
    }
    fn get(headers: &str) -> crate::ws::HttpHead {
        request(&format!("GET / HTTP/1.1\r\nHost: public.example\r\n{headers}\r\n"))
    }
    const UPGRADE: &str = "GET /tunnel HTTP/1.1\r\nHost: hub\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    #[test]
    fn canonical_tunnel_is_never_a_page_and_invalid_tunnel_never_succeeds() {
        assert_eq!(classify_request(&request(UPGRADE), Some("/tunnel"), true).unwrap(), ServerRoute::Tunnel);
        for bad in [
            UPGRADE.replace("/tunnel", "/"),
            UPGRADE.replace("Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 12"),
            UPGRADE.replace("dGhlIHNhbXBsZSBub25jZQ==", "bad"),
            UPGRADE.replace("Upgrade: websocket", "Upgrade: h2c"),
            UPGRADE.replace("Host: hub", "Host: hub\r\nTransfer-Encoding: chunked"),
            UPGRADE.replace("GET", "HEAD"),
        ] {
            assert_ne!(classify_request(&request(&bad), Some("/tunnel"), true).unwrap(), ServerRoute::Tunnel, "{bad}");
        }
        assert_eq!(classify_request(&get(""), Some("/tunnel"), true).unwrap(), ServerRoute::Page);
        assert_eq!(classify_request(&get("Upgrade: h2c\r\n"), Some("/tunnel"), true).unwrap(), ServerRoute::Reject);
        assert!(classify_request(&get(""), Some("/tunnel"), false).is_err());
    }

    #[test]
    fn complete_static_responses_head_etags_and_refusals_are_deterministic() {
        for (header, coding) in [
            ("", IDENTITY), ("Accept-Encoding: br, gzip\r\n", BROTLI),
            ("Accept-Encoding: gzip\r\n", GZIP), ("Accept-Encoding: br;q=0, *;q=0.5\r\n", GZIP),
            ("Accept-Encoding: *;q=0\r\n", IDENTITY),
            ("Accept-Encoding: identity;q=0, br;q=0.001\r\n", BROTLI),
        ] {
            assert_eq!(response(&get(header)).unwrap(), coding);
        }
        assert_eq!(response(&get("Accept-Encoding: identity;q=0, br;q=0.001\r\n")).unwrap(), BROTLI);
        assert_eq!(response(&get("Accept-Encoding: identity;q=0, *;q=0\r\n")).unwrap(), NOT_ACCEPTABLE);
        let head = response(&request("HEAD / HTTP/1.1\r\nHost: h\r\nAccept-Encoding: br\r\n\r\n")).unwrap();
        assert_eq!(head, BROTLI_HEAD);
        assert!(head.ends_with(b"\r\n\r\n"));
        let not_modified = response(&request(&format!("GET / HTTP/1.1\r\nHost: h\r\nIf-None-Match: {ETAG}\r\n\r\n"))).unwrap();
        assert_eq!(not_modified, NOT_MODIFIED);
        assert!(BROTLI_HEAD.windows(15).any(|value| value == b"Content-Length:"));
    }
}
