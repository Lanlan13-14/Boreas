use super::*;

#[test]
fn absolute_urls_separate_scheme_authority_path_and_query() {
    let url = WsUrl::parse("HTTPS://EXAMPLE.test:8443/a/../tunnel?x=1&y=%2F").unwrap();
    assert_eq!(url.scheme(), WsScheme::Wss);
    assert_eq!(url.host(), "example.test");
    assert_eq!(url.port(), 8443);
    assert_eq!(url.authority(), "example.test:8443");
    assert_eq!(url.request_target(), "/tunnel?x=1&y=%2F");
    assert_eq!(
        WsUrl::parse("ws://[::1]:80").unwrap().to_string(),
        "ws://[::1]/"
    );
    assert_eq!(
        WsUrl::parse("wss://Example.test.:443/")
            .unwrap()
            .to_string(),
        "wss://example.test/"
    );
}

#[test]
fn relative_locations_and_authority_only_preserve_explicit_path() {
    let base = WsUrl::parse("wss://first.test:8443/dir/tunnel?old=1").unwrap();
    for (reference, expected) in [
        ("../next?q=2", "wss://first.test:8443/next?q=2"),
        ("./next", "wss://first.test:8443/dir/next"),
        ("?q=2", "wss://first.test:8443/dir/tunnel?q=2"),
        ("?", "wss://first.test:8443/dir/tunnel?"),
        ("/", "wss://first.test:8443/"),
        ("/new//path/./a/../", "wss://first.test:8443/new//path/"),
        (
            "//second.test:9443",
            "wss://second.test:9443/dir/tunnel?old=1",
        ),
        ("https://second.test", "wss://second.test/dir/tunnel?old=1"),
        (
            "wss://second.test?new=2",
            "wss://second.test/dir/tunnel?new=2",
        ),
        ("https://second.test/", "wss://second.test/"),
        (
            "%2e%2e/opaque%2Fsegment",
            "wss://first.test:8443/dir/%2e%2e/opaque%2Fsegment",
        ),
    ] {
        assert_eq!(
            base.redirect(reference).unwrap().to_string(),
            expected,
            "{reference}"
        );
    }
}

#[test]
fn rejects_bad_urls_credentials_fragments_and_downgrades() {
    for value in [
        "",
        "wss://",
        "wss:///x",
        "wss://user:pw@host/x",
        "wss://host:0/x",
        "wss://host:65536/x",
        "wss://host:/x",
        "wss://host:abc/x",
        "wss://::1/x",
        "wss://[bad]/x",
        "wss://host/x#frag",
        "wss://host/ x",
        "wss://host/\\x",
        "wss://host/%",
        "wss://host/%gg",
        "wss://host\r\nX:y",
        "wss://host/ümlaut",
        "wss://-host/",
        "wss://a..b/",
        "wss://host/\"quoted\"",
        "wss://host/<tag>",
        "wss://host/{bad}|value^",
    ] {
        assert!(WsUrl::parse(value).is_err(), "accepted {value:?}");
    }
    let base = WsUrl::parse("wss://host/tunnel").unwrap();
    for value in ["http://host/", "ws://other/"] {
        assert_eq!(base.redirect(value), Err(WsEndpointError::InsecureRedirect));
    }
    for value in ["ftp://host/x", "file:///x", "javascript:alert(1)"] {
        assert!(base.redirect(value).is_err());
    }
    assert_eq!(
        WsUrl::parse("ws://host/tunnel")
            .unwrap()
            .redirect("https://host/next")
            .unwrap()
            .scheme(),
        WsScheme::Wss
    );
}

#[test]
fn origin_changes_clear_all_overrides_and_never_restore_them() {
    let address = "127.0.0.1:1234".parse().unwrap();
    let endpoint = WsEndpoint::parse("wss://first.test:443/private?q=1")
        .unwrap()
        .with_overrides(Some(address), Some("front.test:443"), Some("tls.test"))
        .unwrap();
    let same = endpoint.redirected("/other").unwrap();
    assert_eq!(same.dial_address(), Some(address));
    assert_eq!(same.ws_host(), "front.test");
    assert_eq!(same.tls_name(), "tls.test");
    for location in [
        "https://second.test:9443/new",
        "https://first.test:8443/new",
    ] {
        let next = endpoint.redirected(location).unwrap();
        assert_eq!(next.dial_address(), None);
        assert_eq!(next.ws_host(), next.url.authority());
        assert_eq!(next.tls_name(), next.url.host());
        let back = next.redirected("https://first.test/new").unwrap();
        assert_eq!(back.dial_address(), None);
        assert_eq!(back.tls_name(), "first.test");
    }
}

#[test]
fn detects_canonical_cycles_and_bounds_unique_redirects() {
    let endpoint = WsEndpoint::parse("wss://host/tunnel").unwrap();
    let mut chain = RedirectChain::new(&endpoint);
    assert_eq!(
        chain.follow(&endpoint, "https://HOST:443/a/../tunnel"),
        Err(WsEndpointError::RedirectLoop)
    );
    let mut current = endpoint;
    for n in 0..MAX_WS_REDIRECTS {
        current = chain.follow(&current, &format!("/next?n={n}")).unwrap();
    }
    assert_eq!(
        chain.follow(&current, "/one-too-many"),
        Err(WsEndpointError::TooManyRedirects)
    );
}

#[test]
fn expired_resolution_never_starts_or_returns_an_address() {
    assert_eq!(
        SystemWsEndpointResolver
            .resolve("127.0.0.1", 443, Instant::now())
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        SystemWsEndpointResolver
            .resolve(
                "::1",
                443,
                Instant::now() + std::time::Duration::from_secs(1)
            )
            .unwrap(),
        vec!["[::1]:443".parse::<SocketAddr>().unwrap()]
    );
}

#[test]
fn canonical_authority_omits_only_the_default_port_for_the_scheme() {
    let wss = WsScheme::Wss;
    assert_eq!(canonical_authority("front.test:443", wss).unwrap(), "front.test");
    assert_eq!(canonical_authority("front.test", wss).unwrap(), "front.test");
    assert_eq!(canonical_authority("front.test:8443", wss).unwrap(), "front.test:8443");
    assert_eq!(canonical_authority("front.test:80", wss).unwrap(), "front.test:80");
    assert_eq!(canonical_authority("front.test:80", WsScheme::Ws).unwrap(), "front.test");
    assert_eq!(canonical_authority("[::1]:443", wss).unwrap(), "[::1]");
    assert_eq!(canonical_authority("[::1]:8443", wss).unwrap(), "[::1]:8443");
    assert_eq!(canonical_authority("FRONT.test.:443", wss).unwrap(), "front.test");
    assert!(canonical_authority("front.test:0", wss).is_err());
    assert!(canonical_authority("user@front.test:443", wss).is_err());
}

#[test]
fn override_host_and_url_authority_agree_so_endpoint_matching_is_exact() {
    let endpoint = WsEndpoint::parse("wss://front.test/tunnel")
        .unwrap()
        .with_overrides(None, Some("front.test:443"), None)
        .unwrap();
    assert_eq!(endpoint.ws_host(), "front.test");
    assert_eq!(endpoint.ws_host(), endpoint.url().authority());
}
