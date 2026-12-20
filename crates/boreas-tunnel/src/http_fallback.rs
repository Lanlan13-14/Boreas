//! Minimal immutable HTTP/1.1 fallback for explicitly enabled CDN listeners.
//!
//! Deliberately no content compression, conditional requests, keep-alive,
//! dynamic files, backend API, or reverse proxy. A smaller protocol surface is
//! easier to audit than a partial general-purpose web server. The complete
//! identity response is precomputed and written as one immutable byte slice.

use crate::ws::WsError;

const IDENTITY: &[u8] = include_bytes!("../assets/wss-fallback-identity.http");
const IDENTITY_HEAD: &[u8] = include_bytes!("../assets/wss-fallback-identity.head");
const NOT_ACCEPTABLE: &[u8] = concat!(
    "HTTP/1.1 406 Not Acceptable\r\nCache-Control: no-store\r\n",
    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n",
    "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n",
    "Referrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
)
.as_bytes();
pub(crate) const REJECTION_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 400 Bad Request\r\nCache-Control: no-store\r\n",
    "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n",
    "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n",
    "Referrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
)
.as_bytes();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServerRoute {
    Tunnel,
    Page,
    Reject,
}

/// A canonical Boreas upgrade always wins. An invalid/wrong-path upgrade never
/// becomes a tunnel. With fallback disabled, retain legacy rejection classes.
pub(crate) fn classify_request(
    head: &crate::ws::HttpHead,
    expected_path: Option<&str>,
    fallback_page: bool,
) -> Result<ServerRoute, WsError> {
    let fallback = fallback_page;
    let (method, target) = crate::ws::parse_request_line(head.start_line())?;
    if !matches!(method, "GET" | "HEAD") || (!fallback && method != "GET") {
        return if fallback {
            Ok(ServerRoute::Reject)
        } else {
            Err(WsError::BadMethod)
        };
    }
    crate::ws::validate_path(target)?;
    if fallback
        && !matches!(head.field("host"), Ok(Some(host)) if crate::ws::validate_host(host).is_ok())
    {
        return Ok(ServerRoute::Reject);
    }
    if head.field("content-length")?.is_some() || head.field("transfer-encoding")?.is_some() {
        return if fallback {
            Ok(ServerRoute::Reject)
        } else {
            Err(WsError::RequestBody)
        };
    }
    let canonical_upgrade = || -> Result<bool, WsError> {
        if method != "GET" || head.field("sec-websocket-version")? != Some("13") {
            return Ok(false);
        }
        if head
            .field("upgrade")?
            .is_none_or(|value| !value.eq_ignore_ascii_case("websocket"))
        {
            return Ok(false);
        }
        if !head
            .list_values("connection")
            .any(|value| crate::ws::header_has_token(value, "upgrade"))
        {
            return Ok(false);
        }
        let Some(key) = head.field("sec-websocket-key")? else {
            return Ok(false);
        };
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
        if expected_path.is_some_and(|path| path != target) {
            return Err(WsError::InvalidTarget);
        }
        if head.field("sec-websocket-version")? != Some("13") {
            return Err(WsError::BadVersion);
        }
        if head
            .field("upgrade")?
            .is_none_or(|value| !value.eq_ignore_ascii_case("websocket"))
        {
            return Err(WsError::BadUpgrade);
        }
        if !head
            .list_values("connection")
            .any(|value| crate::ws::header_has_token(value, "upgrade"))
        {
            return Err(WsError::BadConnectionHeader);
        }
        if head.field("sec-websocket-extensions")?.is_some() {
            return Err(WsError::ExtensionOffered);
        }
        if head
            .field("sec-websocket-key")?
            .is_none_or(|key| crate::ws::base64_decode(key).is_none_or(|key| key.len() != 16))
        {
            return Err(WsError::BadKey);
        }
    }
    Ok(ServerRoute::Reject)
}

/// RFC 9110 qvalue, not a floating-point parser or an ad-hoc substring match.
fn quality(item: &str) -> Option<u16> {
    let mut parts = item.trim().split(';');
    if parts.next()?.trim().is_empty() {
        return None;
    }
    let Some(parameter) = parts.next() else {
        return Some(1000);
    };
    if parts.next().is_some() {
        return None;
    }
    let (key, value) = parameter.trim().split_once('=')?;
    if !key.trim().eq_ignore_ascii_case("q") {
        return None;
    }
    match value.trim() {
        "0" | "0." | "0.0" | "0.00" | "0.000" => Some(0),
        "1" | "1." | "1.0" | "1.00" | "1.000" => Some(1000),
        text if text.starts_with("0.")
            && (1..=3).contains(&(text.len() - 2))
            && text[2..].bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            let digits = text[2..]
                .bytes()
                .fold(0u16, |value, byte| value * 10 + u16::from(byte - b'0'));
            Some(digits * 10u16.pow(3 - (text.len() as u32 - 2)))
        }
        _ => None,
    }
}

/// Identity is acceptable unless specifically excluded by identity;q=0 or
/// *;q=0. Other codings need not be implemented: a client that permits identity
/// receives it, and a client that forbids every available representation gets
/// 406. Duplicate list fields are processed in wire order under the head cap.
fn identity_acceptable(head: &crate::ws::HttpHead) -> Result<bool, WsError> {
    let (mut identity, mut wildcard) = (None, None);
    for value in head.list_values("accept-encoding") {
        for item in value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            let name = item.split(';').next().unwrap_or_default().trim();
            let quality = quality(item).ok_or(WsError::HeadMalformed)?;
            if name.eq_ignore_ascii_case("identity") {
                identity = Some(quality);
            }
            if name == "*" {
                wildcard = Some(quality);
            }
        }
    }
    Ok(identity.or(wildcard).unwrap_or(1000) != 0)
}

/// One immutable identity response. HEAD has the same headers and no body.
pub(crate) fn response(head: &crate::ws::HttpHead) -> Result<&'static [u8], WsError> {
    let (method, _) = crate::ws::parse_request_line(head.start_line())?;
    if !identity_acceptable(head)? {
        return Ok(NOT_ACCEPTABLE);
    }
    Ok(if method == "HEAD" {
        IDENTITY_HEAD
    } else {
        IDENTITY
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(text: &str) -> crate::ws::HttpHead {
        crate::ws::parse_head(text.strip_suffix("\r\n\r\n").unwrap()).unwrap()
    }
    fn get(headers: &str) -> crate::ws::HttpHead {
        request(&format!(
            "GET / HTTP/1.1\r\nHost: public.example\r\n{headers}\r\n"
        ))
    }
    const UPGRADE: &str = "GET /tunnel HTTP/1.1\r\nHost: hub\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

    #[test]
    fn canonical_tunnel_wins_and_bad_upgrade_never_becomes_a_tunnel() {
        assert_eq!(
            classify_request(&request(UPGRADE), Some("/tunnel"), true).unwrap(),
            ServerRoute::Tunnel
        );
        for bad in [
            UPGRADE.replace("/tunnel", "/"),
            UPGRADE.replace("Sec-WebSocket-Version: 13", "Sec-WebSocket-Version: 12"),
            UPGRADE.replace("dGhlIHNhbXBsZSBub25jZQ==", "bad"),
            UPGRADE.replace("Upgrade: websocket", "Upgrade: h2c"),
            UPGRADE.replace("Host: hub", "Host: hub\r\nTransfer-Encoding: chunked"),
            UPGRADE.replace("GET", "HEAD"),
        ] {
            assert_ne!(
                classify_request(&request(&bad), Some("/tunnel"), true).unwrap(),
                ServerRoute::Tunnel,
                "{bad}"
            );
        }
        assert_eq!(
            classify_request(&get(""), Some("/tunnel"), true).unwrap(),
            ServerRoute::Page
        );
        assert_eq!(
            classify_request(&get("Upgrade: h2c\r\n"), Some("/tunnel"), true).unwrap(),
            ServerRoute::Reject
        );
        assert!(classify_request(&get(""), Some("/tunnel"), false).is_err());
    }

    #[test]
    fn upgrade_case_and_duplicate_host_do_not_change_authority() {
        for fallback in [false, true] {
            for value in ["websocket", "WebSocket", "WEBSOCKET"] {
                let wire = UPGRADE.replace("Upgrade: websocket", &format!("Upgrade: {value}"));
                assert_eq!(
                    classify_request(&request(&wire), Some("/tunnel"), fallback).unwrap(),
                    ServerRoute::Tunnel
                );
            }
        }
        for wire in [
            UPGRADE.replace("Host: hub", "Host: hub\r\nHost: other"),
            UPGRADE
                .replace("Host: hub", "Host: hub\r\nHost: other")
                .replace("GET", "HEAD"),
            "GET / HTTP/1.1\r\nHost: h\r\nHost: other\r\n\r\n".into(),
        ] {
            assert_eq!(
                classify_request(&request(&wire), Some("/tunnel"), true).unwrap(),
                ServerRoute::Reject
            );
        }
        assert_eq!(
            classify_request(&request(&UPGRADE.replace("GET", "HEAD")), None, false),
            Err(WsError::BadMethod)
        );
    }

    #[test]
    fn identity_head_and_encoding_exclusions_are_bounded_and_deterministic() {
        for header in [
            "",
            "Accept-Encoding: br, gzip\r\n",
            "Accept-Encoding: identity\r\n",
            "Accept-Encoding: *;q=0.5\r\n",
        ] {
            assert_eq!(response(&get(header)).unwrap(), IDENTITY, "{header}");
        }
        for header in [
            "Accept-Encoding: identity;q=0\r\n",
            "Accept-Encoding: *;q=0\r\n",
            "Accept-Encoding: gzip;q=0, identity;q=0\r\n",
        ] {
            assert_eq!(response(&get(header)).unwrap(), NOT_ACCEPTABLE, "{header}");
        }
        assert_eq!(
            response(&request("HEAD / HTTP/1.1\r\nHost: h\r\n\r\n")).unwrap(),
            IDENTITY_HEAD
        );
        assert_eq!(
            response(&get("Accept-Encoding: identity;wat\r\n")),
            Err(WsError::HeadMalformed)
        );
        assert!(IDENTITY_HEAD.ends_with(b"\r\n\r\n"));
        assert_eq!(
            IDENTITY.len(),
            IDENTITY_HEAD.len() + include_bytes!("../assets/wss-fallback.html").len()
        );
    }
}
