#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Public-scanner exposure self-check and zero-oracle uniform response classification.
//!
//! Pure offline logic only: this module never opens a socket, never scans an
//! external address, and never performs DNS or TLS. A local self-check tool
//! (or CI) feeds it already-collected local facts — transport kind, whether
//! WSS sits behind a CDN, certificate subject/issuer/signature algorithm,
//! and the fallback page bytes currently served — and receives severity-rated
//! findings describing fingerprints a public scanner (Shodan/Censys style)
//! could use to identify Boreas nodes.
//!
//! The same module also renders a per-deployment customized fallback page
//! (so deployments do not all share one globally searchable body hash) and
//! classifies incoming HTTP heads into a uniform route, closing the
//! "different response for guessed path + Upgrade header" oracle.

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ExposureSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfaceFinding {
    pub code: &'static str,
    pub severity: ExposureSeverity,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerExposureInput {
    pub transport: String,
    pub public_wss_has_cdn: bool,
    pub fallback_page_enabled: bool,
    pub cert_subject_cn: String,
    pub cert_issuer_cn: String,
    pub cert_sig_alg_oid: String,
    pub fallback_html_body: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Exposure assessment
// ---------------------------------------------------------------------------

/// Known ML-DSA signature-algorithm OIDs (NIST CSOR arc
/// 2.16.840.1.101.3.4.3): ML-DSA-44 (.17), ML-DSA-65 (.18), ML-DSA-87 (.19).
const ML_DSA_OIDS: [&str; 3] = [
    "2.16.840.1.101.3.4.3.17",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
];

/// Length of the historical fixed default fallback page. A body of exactly
/// this length is itself a (weak) fingerprint even after text replacement.
const DEFAULT_FALLBACK_BODY_LEN: usize = 19031;

fn is_pq_signature_oid(oid: &str) -> bool {
    let t = oid.trim().to_ascii_lowercase();
    if t.is_empty() {
        return false;
    }
    ML_DSA_OIDS.contains(&t.as_str())
        // Accept a dotted OID with a trailing component / parameter suffix.
        || ML_DSA_OIDS.iter().any(|base| {
            t.strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('.'))
        })
        // Tolerate callers passing an algorithm name instead of an OID.
        || t.contains("ml-dsa")
        || t.contains("ml_dsa")
        || t.contains("slh-dsa")
}

fn contains_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

fn body_contains_boreas(body: &[u8]) -> bool {
    contains_case_insensitive(&String::from_utf8_lossy(body), "boreas")
}

/// Assess scanner exposure for one listener from locally collected facts.
///
/// Pure function: no network access of any kind.
pub fn assess_listener_exposure(input: &ListenerExposureInput) -> Vec<SurfaceFinding> {
    let mut findings: Vec<SurfaceFinding> = Vec::new();

    let transport = input.transport.trim().to_ascii_lowercase();
    let pq = is_pq_signature_oid(&input.cert_sig_alg_oid);
    let boreas_in_cert = contains_case_insensitive(&input.cert_subject_cn, "boreas")
        || contains_case_insensitive(&input.cert_issuer_cn, "boreas");
    let boreas_in_body = body_contains_boreas(&input.fallback_html_body);

    // --- Transport / certificate exposure ---------------------------------
    match transport.as_str() {
        "direct" => {
            // Direct: no outer TLS / CDN camouflage — the inner certificate
            // is presented straight to whoever connects.
            if pq && boreas_in_cert {
                findings.push(SurfaceFinding {
                    code: "direct_pq_boreas_cert_exposed",
                    severity: ExposureSeverity::Critical,
                    detail: "Direct listener publicly exposes a post-quantum \
                             (ML-DSA) certificate naming Boreas (subject/issuer CN \
                             contains \"boreas\"): a scanner can fingerprint this \
                             node in one handshake by the rare PQ signature OID \
                             alone. Put an outer TLS/CDN camouflage layer in \
                             front, or restrict the source IPs allowed to connect."
                        .to_string(),
                });
            } else if pq {
                findings.push(SurfaceFinding {
                    code: "direct_pq_cert_exposed",
                    severity: ExposureSeverity::Critical,
                    detail: "Direct listener publicly exposes a post-quantum \
                             (ML-DSA) certificate: the PQ signature OID is a \
                             rare, globally searchable fingerprint with no outer \
                             TLS camouflage. Put an outer TLS/CDN camouflage \
                             layer in front, or restrict the source IPs allowed \
                             to connect."
                        .to_string(),
                });
            } else if boreas_in_cert {
                findings.push(SurfaceFinding {
                    code: "direct_boreas_cert_exposed",
                    severity: ExposureSeverity::High,
                    detail: "Direct listener publicly exposes a certificate naming \
                             Boreas (subject/issuer CN contains \"boreas\") with no \
                             outer TLS/CDN camouflage. Rename the exposed identity \
                             or place the listener behind a camouflage layer / \
                             source-IP allowlist."
                        .to_string(),
                });
            } else {
                findings.push(SurfaceFinding {
                    code: "direct_listener_no_outer_camouflage",
                    severity: ExposureSeverity::Medium,
                    detail: "Direct transport has no outer TLS/CDN camouflage: the \
                             inner handshake is reachable and fingerprintable by \
                             any public scanner that connects. Consider a WSS \
                             listener behind a CDN, or restricting source IPs."
                        .to_string(),
                });
            }
        }
        "wss" => {
            if !input.public_wss_has_cdn {
                // Origin is directly reachable: its TLS certificate and the
                // absence of a fallback page are both scanner-visible.
                if pq && boreas_in_cert {
                    findings.push(SurfaceFinding {
                        code: "wss_public_pq_boreas_cert_exposed",
                        severity: ExposureSeverity::High,
                        detail: "Public WSS listener without a CDN presents a \
                                 post-quantum (ML-DSA) certificate naming Boreas: \
                                 the origin certificate (rare PQ OID + Boreas CN) \
                                 is directly fingerprintable by scanners. Front \
                                 the origin with a CDN and/or use a neutral \
                                 publicly-trusted certificate."
                            .to_string(),
                    });
                } else if pq || boreas_in_cert {
                    findings.push(SurfaceFinding {
                        code: "wss_public_identifying_cert_exposed",
                        severity: ExposureSeverity::High,
                        detail: "Public WSS listener without a CDN presents an \
                                 identifying certificate (post-quantum signature \
                                 OID and/or a Boreas subject/issuer CN) that \
                                 scanners can fingerprint directly. Front the \
                                 origin with a CDN and/or use a neutral \
                                 publicly-trusted certificate."
                            .to_string(),
                    });
                }
                if !input.fallback_page_enabled {
                    findings.push(SurfaceFinding {
                        code: "wss_public_no_fallback_page",
                        severity: ExposureSeverity::High,
                        detail: "WSS listener is directly reachable on the public \
                                 internet (no CDN) and has no fallback page \
                                 enabled: probes to non-upgrade paths get a \
                                 non-camouflaged response that distinguishes this \
                                 listener from an ordinary web server. Enable a \
                                 uniform fallback page and/or front it with a CDN."
                            .to_string(),
                    });
                } else if !pq && !boreas_in_cert {
                    findings.push(SurfaceFinding {
                        code: "wss_public_no_cdn",
                        severity: ExposureSeverity::Medium,
                        detail: "WSS listener is directly reachable on the public \
                                 internet without a CDN: the origin IP and TLS \
                                 handshake are exposed to scanners even with a \
                                 neutral certificate and fallback page. Front it \
                                 with a CDN where possible."
                            .to_string(),
                    });
                }
            } else if pq || boreas_in_cert {
                // Behind a CDN the publicly presented certificate is the
                // CDN's; the origin cert only matters if the origin address
                // leaks (DNS history, certificate-transparency, origin IP
                // discovery). Low: no High/Critical while the CDN holds.
                findings.push(SurfaceFinding {
                    code: "wss_cdn_origin_cert_identifying",
                    severity: ExposureSeverity::Low,
                    detail: "WSS origin certificate is identifying (post-quantum \
                             signature OID and/or a Boreas subject/issuer CN). It \
                             is not presented while the CDN fronts the listener, \
                             but would fingerprint the node if the origin address \
                             is discovered and probed directly. Keep the origin \
                             address secret / allowlist CDN egress."
                        .to_string(),
                });
            }
        }
        other => {
            findings.push(SurfaceFinding {
                code: "unknown_transport",
                severity: ExposureSeverity::Low,
                detail: format!(
                    "Unrecognised transport {other:?} (expected \"direct\" or \
                     \"wss\"); scanner exposure could not be classified."
                ),
            });
        }
    }

    // --- Fallback page fingerprint -----------------------------------------
    // Independent of transport: the page is served to unauthenticated
    // scanners, so a fixed body containing the brand is a globally
    // searchable body-hash fingerprint.
    if boreas_in_body {
        findings.push(SurfaceFinding {
            code: "fallback_page_boreas_fingerprint",
            severity: ExposureSeverity::High,
            detail: "Fallback page body contains \"Boreas\" (e.g. \"Boreas \
                     Telemetry\"): every deployment serving the identical \
                     default page shares one body hash a scanner can search \
                     globally to enumerate all nodes. Serve a per-deployment \
                     customized page (see render_customized_fallback_html) \
                     with a neutral site name and title."
                .to_string(),
        });
    }
    if input.fallback_html_body.len() == DEFAULT_FALLBACK_BODY_LEN {
        findings.push(SurfaceFinding {
            code: "fallback_page_default_length_fingerprint",
            severity: ExposureSeverity::Medium,
            detail: "Fallback page body is exactly 19031 bytes, the length of \
                     the historical fixed default page: response length alone \
                     is a fingerprint even if the text was edited. Serve a \
                     customized page whose length differs per deployment."
                .to_string(),
        });
    }

    findings
}

// ---------------------------------------------------------------------------
// Customized fallback page rendering
// ---------------------------------------------------------------------------

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn validate_site_name(site_name: &str) -> Result<(), String> {
    if site_name.trim().is_empty() {
        return Err("site_name must be non-empty".to_string());
    }
    // Pure alphanumeric / space / '-' / '_' — this charset inherently bans
    // every HTML-injection character (< > & " '), slashes and controls.
    for c in site_name.chars() {
        if !(c.is_alphanumeric() || c == ' ' || c == '-' || c == '_') {
            return Err(format!(
                "site_name contains forbidden character {c:?}: only letters, \
                 digits, spaces, '-' and '_' are allowed"
            ));
        }
    }
    Ok(())
}

fn validate_title_text(title_text: &str) -> Result<(), String> {
    // Title text is HTML-escaped before insertion (defense in depth), so
    // markup characters are neutralised rather than rejected; control
    // characters are never legitimate in a title.
    if title_text.chars().any(|c| c.is_control()) {
        return Err("title_text contains control characters".to_string());
    }
    Ok(())
}

/// Case-insensitive substring search returning the first byte index.
fn find_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    h.find(&n)
}

/// Replace every case-insensitive occurrence of `needle` in `haystack`.
fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower_h = haystack.to_ascii_lowercase();
    let lower_n = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower_h[cursor..].find(&lower_n) {
        let start = cursor + rel;
        out.push_str(&haystack[cursor..start]);
        out.push_str(replacement);
        cursor = start + needle.len();
    }
    out.push_str(&haystack[cursor..]);
    out
}

/// Replace the contents of the first `<title>...</title>` element
/// (case-insensitive tags) with `replacement`.
fn replace_title_contents(html: &str, replacement: &str) -> String {
    let Some(open_start) = find_case_insensitive(html, "<title") else {
        return html.to_string();
    };
    let Some(close_of_open_tag_rel) = html[open_start..].find('>') else {
        return html.to_string();
    };
    let content_start = open_start + close_of_open_tag_rel + 1;
    let Some(close_rel) = find_case_insensitive(&html[content_start..], "</title>") else {
        return html.to_string();
    };
    let content_end = content_start + close_rel;
    let mut out = String::with_capacity(html.len());
    out.push_str(&html[..content_start]);
    out.push_str(replacement);
    out.push_str(&html[content_end..]);
    out
}

/// Render a per-deployment customized fallback page from the bundled
/// template: replace the default title and every "Boreas" brand mention
/// with caller-supplied neutral text, so no two deployments (and no
/// deployment vs. the historical default) share one fixed body hash.
///
/// Errors when `site_name` is empty or contains characters outside
/// letters/digits/space/`-`/`_`, when `title_text` contains control
/// characters, when the template is not valid UTF-8, or when the template
/// itself contains dangerous markup (`<script...`, `javascript:` URLs,
/// inline event-handler attributes). Inserted values are HTML-escaped
/// regardless of the charset restriction.
pub fn render_customized_fallback_html(
    template_html: &[u8],
    site_name: &str,
    title_text: &str,
) -> Result<Vec<u8>, String> {
    validate_site_name(site_name)?;
    validate_title_text(title_text)?;

    let template = match std::str::from_utf8(template_html) {
        Ok(s) => s,
        Err(_) => return Err("template_html is not valid UTF-8".to_string()),
    };

    // Reject dangerous template markup. A `$site_name` placeholder is fine
    // (it is substituted, escaped, below); actual script markup is not.
    let lower = template.to_ascii_lowercase();
    for needle in ["<script", "javascript:", "vbscript:"] {
        if lower.contains(needle) {
            return Err(format!(
                "template_html contains forbidden markup ({needle}...): \
                 fallback templates must not embed scripts"
            ));
        }
    }
    // Inline event handlers (` onerror=`, ` onclick=`, ...) execute script
    // without a <script> tag. Scan for common handler attribute names.
    for handler in [
        " onerror=",
        " onclick=",
        " onload=",
        " onmouseover=",
        " onfocus=",
        " oninput=",
    ] {
        if lower.contains(handler) {
            return Err(
                "template_html contains an inline event-handler attribute: \
                 fallback templates must not embed scripts"
                    .to_string(),
            );
        }
    }

    let escaped_site = html_escape(site_name);
    let escaped_title = html_escape(title_text);

    // 1. Default title -> caller's title text.
    let mut rendered = replace_title_contents(template, &escaped_title);

    // 2. Explicit placeholders ($site_name / $title_text / $title, and the
    //    {{...}} spellings) -> escaped caller values. Longest token first
    //    so `$title_text` is not partially consumed by `$title`.
    for (token, value) in [
        ("$title_text", &escaped_title),
        ("$site_name", &escaped_site),
        ("$title", &escaped_title),
        ("{{title_text}}", &escaped_title),
        ("{{site_name}}", &escaped_site),
        ("{{title}}", &escaped_title),
    ] {
        if rendered.contains(token) {
            rendered = rendered.replace(token, value);
        }
    }

    // 3. Every remaining brand mention ("Boreas", "boreas", "BOREAS", ...)
    //    -> escaped site name, erasing the default-page fingerprint.
    rendered = replace_case_insensitive(&rendered, "boreas", &escaped_site);

    Ok(rendered.into_bytes())
}

// ---------------------------------------------------------------------------
// Zero-oracle uniform route classification
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UniformRoute {
    /// Fully valid WebSocket upgrade on the expected path: proceed to the
    /// tunnel handshake (the encrypted layer still authenticates after this).
    TunnelUpgrade,
    /// Return the one uniform static fallback page (HTTP 200, identical
    /// bytes) regardless of what the probe got wrong. A scanner cannot
    /// distinguish correct-path / incorrect-path / upgrade / no-upgrade
    /// probes by status code or length.
    UniformStaticPage,
    /// Strict (non-fallback) mode only: reject anything that is not a fully
    /// valid upgrade on the expected path.
    StrictReject,
}

#[derive(Clone, Copy, Debug)]
pub struct HttpHeadSummary<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub has_valid_ws_key_16: bool,
    pub ws_version_13: bool,
    pub upgrade_token_present: bool,
    pub connection_upgrade_token: bool,
    pub extensions_offered: bool,
}

fn path_matches(target: &str, expected_path: Option<&str>) -> bool {
    let Some(expected) = expected_path else {
        return true;
    };
    let target_path = target.split(['?', '#']).next().unwrap_or(target);
    let expected_path_part = expected.split(['?', '#']).next().unwrap_or(expected);
    target_path == expected_path_part
}

fn is_valid_upgrade(head: &HttpHeadSummary<'_>, expected_path: Option<&str>) -> bool {
    head.method == "GET"
        && head.has_valid_ws_key_16
        && head.ws_version_13
        && head.upgrade_token_present
        && head.connection_upgrade_token
        && !head.extensions_offered
        && path_matches(head.target, expected_path)
}

/// Classify an incoming HTTP head for the WSS listener.
///
/// * Fallback enabled (zero-oracle mode): only a fully valid upgrade on the
///   expected path *without* `Sec-WebSocket-Extensions` yields
///   [`UniformRoute::TunnelUpgrade`]; every other probe — wrong path,
///   missing/wrong-version key material, POST, correct path with offered
///   extensions — yields the identical [`UniformRoute::UniformStaticPage`],
///   so response status/length cannot reveal whether the guessed path was
///   correct. In particular a correct-path probe *with* extensions gets the
///   same static page as a wrong-path probe, removing that oracle too.
/// * Fallback disabled (strict mode): the same fully-valid condition yields
///   `TunnelUpgrade`; everything else yields [`UniformRoute::StrictReject`].
pub fn classify_uniform_route(
    head: &HttpHeadSummary<'_>,
    expected_path: Option<&str>,
    fallback_enabled: bool,
) -> UniformRoute {
    if is_valid_upgrade(head, expected_path) {
        UniformRoute::TunnelUpgrade
    } else if fallback_enabled {
        UniformRoute::UniformStaticPage
    } else {
        UniformRoute::StrictReject
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_wss_cdn_input() -> ListenerExposureInput {
        ListenerExposureInput {
            transport: "wss".to_string(),
            public_wss_has_cdn: true,
            fallback_page_enabled: true,
            cert_subject_cn: "www.example.com".to_string(),
            cert_issuer_cn: "Example CA".to_string(),
            // sha256WithRSAEncryption
            cert_sig_alg_oid: "1.2.840.113549.1.1.11".to_string(),
            fallback_html_body: b"<html><head><title>Example</title></head><body>hello</body></html>".to_vec(),
        }
    }

    fn has_severity(findings: &[SurfaceFinding], sev: ExposureSeverity) -> bool {
        findings.iter().any(|f| f.severity == sev)
    }

    fn max_severity(findings: &[SurfaceFinding]) -> Option<ExposureSeverity> {
        findings.iter().map(|f| f.severity).max()
    }

    // ---- assess_listener_exposure ----------------------------------------

    #[test]
    fn direct_pq_boreas_cert_is_critical() {
        let mut input = clean_wss_cdn_input();
        input.transport = "direct".to_string();
        input.public_wss_has_cdn = false;
        input.fallback_page_enabled = false;
        input.cert_subject_cn = "boreas.internal".to_string();
        input.cert_issuer_cn = "Boreas Provisioned IdentityAuthority".to_string();
        input.cert_sig_alg_oid = "2.16.840.1.101.3.4.3.18".to_string(); // ML-DSA-65
        input.fallback_html_body = Vec::new();
        let findings = assess_listener_exposure(&input);
        assert!(
            has_severity(&findings, ExposureSeverity::Critical),
            "expected a Critical finding, got {findings:?}"
        );
        let crit = findings
            .iter()
            .find(|f| f.severity == ExposureSeverity::Critical)
            .unwrap();
        assert!(crit.code.contains("direct"), "code: {}", crit.code);
        assert!(!crit.detail.is_empty());
    }

    #[test]
    fn direct_pq_cert_without_boreas_name_is_critical() {
        let mut input = clean_wss_cdn_input();
        input.transport = "direct".to_string();
        input.cert_subject_cn = "node.example.com".to_string();
        input.cert_issuer_cn = "Example CA".to_string();
        input.cert_sig_alg_oid = "2.16.840.1.101.3.4.3.18".to_string();
        let findings = assess_listener_exposure(&input);
        assert!(has_severity(&findings, ExposureSeverity::Critical), "{findings:?}");
    }

    #[test]
    fn wss_behind_cdn_clean_cert_has_no_high_or_critical() {
        let findings = assess_listener_exposure(&clean_wss_cdn_input());
        assert!(
            !has_severity(&findings, ExposureSeverity::High)
                && !has_severity(&findings, ExposureSeverity::Critical),
            "clean CDN input must yield no High/Critical, got {findings:?}"
        );
        // In fact the clean input should produce no findings at all.
        assert!(findings.is_empty(), "got {findings:?}");
    }

    #[test]
    fn wss_public_without_fallback_is_medium_or_high() {
        let mut input = clean_wss_cdn_input();
        input.public_wss_has_cdn = false;
        input.fallback_page_enabled = false;
        let findings = assess_listener_exposure(&input);
        let top = max_severity(&findings).expect("expected at least one finding");
        assert!(
            top == ExposureSeverity::Medium || top == ExposureSeverity::High,
            "expected Medium/High top severity, got {top:?} from {findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.code.contains("fallback")),
            "{findings:?}"
        );
    }

    #[test]
    fn fallback_body_with_boreas_telemetry_is_fingerprint_finding() {
        let mut input = clean_wss_cdn_input();
        input.fallback_html_body = b"<html><title>Boreas Telemetry</title></html>".to_vec();
        let findings = assess_listener_exposure(&input);
        assert!(
            findings.iter().any(|f| f.code.contains("fallback")),
            "expected a fallback fingerprint finding, got {findings:?}"
        );
        assert!(
            has_severity(&findings, ExposureSeverity::High),
            "expected High severity, got {findings:?}"
        );
    }

    #[test]
    fn fallback_body_default_length_is_finding() {
        let mut input = clean_wss_cdn_input();
        input.fallback_html_body = vec![b'x'; 19031];
        let findings = assess_listener_exposure(&input);
        assert!(
            findings.iter().any(|f| f.code.contains("fallback")),
            "expected fallback length finding, got {findings:?}"
        );
    }

    #[test]
    fn wss_public_pq_boreas_cert_is_high() {
        let mut input = clean_wss_cdn_input();
        input.public_wss_has_cdn = false;
        input.cert_subject_cn = "boreas.example.com".to_string();
        input.cert_sig_alg_oid = "2.16.840.1.101.3.4.3.19".to_string(); // ML-DSA-87
        let findings = assess_listener_exposure(&input);
        assert!(has_severity(&findings, ExposureSeverity::High), "{findings:?}");
        assert!(
            !has_severity(&findings, ExposureSeverity::Critical),
            "WSS cert exposure should top out at High, got {findings:?}"
        );
    }

    // ---- render_customized_fallback_html ----------------------------------

    const TEMPLATE: &[u8] = b"<!DOCTYPE html><html><head><title>Boreas</title></head>\
        <body><h1>Boreas Telemetry</h1><p>Powered by Boreas.</p></body></html>";

    #[test]
    fn render_replaces_brand_and_title_and_changes_length() {
        let out = render_customized_fallback_html(TEMPLATE, "Example Site", "Welcome Home")
            .expect("valid inputs must render");
        let text = String::from_utf8(out.clone()).unwrap();
        assert!(!text.contains("Boreas"), "brand must be gone: {text}");
        assert!(!text.to_ascii_lowercase().contains("boreas"), "{text}");
        assert!(text.contains("Example Site"), "site name missing: {text}");
        assert!(text.contains("Welcome Home"), "title missing: {text}");
        assert_ne!(out.len(), TEMPLATE.len());
    }

    #[test]
    fn render_rejects_script_in_site_name() {
        assert!(render_customized_fallback_html(TEMPLATE, "<script>alert(1)</script>", "t").is_err());
        assert!(render_customized_fallback_html(TEMPLATE, "a<b", "t").is_err());
        assert!(render_customized_fallback_html(TEMPLATE, "a\"b", "t").is_err());
        assert!(render_customized_fallback_html(TEMPLATE, "a&b", "t").is_err());
    }

    #[test]
    fn render_rejects_empty_site_name() {
        assert!(render_customized_fallback_html(TEMPLATE, "", "t").is_err());
        assert!(render_customized_fallback_html(TEMPLATE, "   ", "t").is_err());
    }

    #[test]
    fn render_rejects_template_with_script() {
        let evil: &[u8] = b"<html><head><title>Boreas</title></head>\
            <body><script src=\"https://evil.example/x.js\"></script></body></html>";
        assert!(render_customized_fallback_html(evil, "Example", "t").is_err());
        let evil_inline: &[u8] = b"<html><body><SCRIPT>alert(1)</SCRIPT></body></html>";
        assert!(render_customized_fallback_html(evil_inline, "Example", "t").is_err());
    }

    #[test]
    fn render_escapes_title_markup() {
        let out = render_customized_fallback_html(TEMPLATE, "Example", "<b>Tom & Jerry</b>")
            .expect("title markup must be escaped, not injected");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("&lt;b&gt;Tom &amp; Jerry&lt;/b&gt;"), "{text}");
        assert!(!text.contains("<b>Tom"), "{text}");
    }

    #[test]
    fn render_substitutes_site_name_placeholder() {
        let tpl: &[u8] = b"<html><head><title>$site_name</title></head><body>$site_name</body></html>";
        let out = render_customized_fallback_html(tpl, "Acme Corp", "Ignored Title")
            .expect("placeholder template must render");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Acme Corp"), "{text}");
        assert!(!text.contains("$site_name"), "{text}");
        assert!(!text.contains("Boreas"), "{text}");
    }

    // ---- classify_uniform_route -------------------------------------------

    fn valid_head<'a>(target: &'a str) -> HttpHeadSummary<'a> {
        HttpHeadSummary {
            method: "GET",
            target,
            has_valid_ws_key_16: true,
            ws_version_13: true,
            upgrade_token_present: true,
            connection_upgrade_token: true,
            extensions_offered: false,
        }
    }

    #[test]
    fn valid_upgrade_on_expected_path_is_tunnel() {
        let head = valid_head("/tunnel");
        assert_eq!(
            classify_uniform_route(&head, Some("/tunnel"), true),
            UniformRoute::TunnelUpgrade
        );
        assert_eq!(
            classify_uniform_route(&head, Some("/tunnel"), false),
            UniformRoute::TunnelUpgrade
        );
    }

    #[test]
    fn fallback_mode_all_probes_get_uniform_static_page() {
        let plain_root = HttpHeadSummary {
            method: "GET",
            target: "/",
            has_valid_ws_key_16: false,
            ws_version_13: false,
            upgrade_token_present: false,
            connection_upgrade_token: false,
            extensions_offered: false,
        };
        let plain_unknown = HttpHeadSummary { target: "/random-unknown", ..plain_root };
        let unknown_with_upgrade = valid_head("/random-unknown");
        let mut with_extensions = valid_head("/tunnel");
        with_extensions.extensions_offered = true;
        let mut version12 = valid_head("/tunnel");
        version12.ws_version_13 = false;
        let mut post = valid_head("/tunnel");
        post.method = "POST";

        let probes = [plain_root, plain_unknown, unknown_with_upgrade, with_extensions, version12, post];
        let results: Vec<UniformRoute> = probes
            .iter()
            .map(|h| classify_uniform_route(h, Some("/tunnel"), true))
            .collect();
        for r in &results {
            assert_eq!(*r, UniformRoute::UniformStaticPage, "all probes must be uniform");
        }
        // And pairwise identical: no oracle distinguishing any two probes.
        assert!(results.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn strict_mode_rejects_invalid_requests() {
        let plain = HttpHeadSummary {
            method: "GET",
            target: "/",
            has_valid_ws_key_16: false,
            ws_version_13: false,
            upgrade_token_present: false,
            connection_upgrade_token: false,
            extensions_offered: false,
        };
        assert_eq!(
            classify_uniform_route(&plain, Some("/tunnel"), false),
            UniformRoute::StrictReject
        );
        let mut with_extensions = valid_head("/tunnel");
        with_extensions.extensions_offered = true;
        assert_eq!(
            classify_uniform_route(&with_extensions, Some("/tunnel"), false),
            UniformRoute::StrictReject
        );
        let mut bad_key = valid_head("/tunnel");
        bad_key.has_valid_ws_key_16 = false;
        assert_eq!(
            classify_uniform_route(&bad_key, Some("/tunnel"), false),
            UniformRoute::StrictReject
        );
    }

    #[test]
    fn no_expected_path_accepts_any_valid_upgrade_path() {
        let head = valid_head("/anything");
        assert_eq!(
            classify_uniform_route(&head, None, true),
            UniformRoute::TunnelUpgrade
        );
        let mut bad = valid_head("/anything");
        bad.upgrade_token_present = false;
        assert_eq!(
            classify_uniform_route(&bad, None, true),
            UniformRoute::UniformStaticPage
        );
    }

    #[test]
    fn query_string_does_not_break_path_match() {
        let head = valid_head("/tunnel?session=abc");
        assert_eq!(
            classify_uniform_route(&head, Some("/tunnel"), true),
            UniformRoute::TunnelUpgrade
        );
    }
}