#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Multi-endpoint failover **configuration parsing + error-classification
//! bridge** (P3-B).
//!
//! This module deliberately does *not* re-implement the failover state
//! machine: [`super::failover_core::FailoverPlanner`] owns every decision
//! (rotation, backoff, attempt budget, terminal latching). What lives here
//! is only the bridge between how endpoints are *written* in a v4 Edge TOML
//! document (or in an already-merged `toml::Table`) and the planner, plus
//! the translation of production `boreas` runtime error text/codes into the
//! [`FailureClass`] values the planner understands.
//!
//! # Why a separate module
//!
//! `model::Edge.endpoint` is a single string and `schema.rs` must not be
//! touched here (parallel work owns it). This module therefore reads the
//! raw TOML `endpoint` / `endpoints` keys itself, validates every candidate
//! with the planner's own
//! [`FailoverPlanner::parse_candidate`](super::failover_core::FailoverPlanner::parse_candidate)
//! rules (the same `direct://` numeric-locator and `wss://` rules the v4
//! schema enforces), and hands the resulting ordered list to the planner.
//! The planner in turn guarantees the security invariants: it only ever
//! tries explicitly listed candidates in order, never derives a `direct://`
//! from a failed `wss://` (or vice versa), and treats identity failures as
//! terminal. This wrapper adds no retry logic of its own.
//!
//! # Accepted TOML shapes (top level, mutually exclusive)
//!
//! ```toml
//! endpoint = "direct://192.0.2.10:7443"            # legacy single-value form
//! # …or…
//! endpoints = ["direct://192.0.2.10:7443", "wss://core.example.net/boreas"]
//! ```
//!
//! Writing both keys, an empty `endpoints` array, more than
//! [`MAX_ENDPOINT_CANDIDATES`] candidates, a wrong-typed value, or a
//! candidate that fails `parse_candidate` validation is an `Err`. Other
//! top-level keys (e.g. `version`, `[tun]`, materials paths) are ignored:
//! the config document is normally much larger than these two keys.

use super::failover_core::{FailoverPlanner, FailoverPolicy, FailureClass};

/// Maximum number of `endpoints` candidates accepted from configuration.
///
/// Bounds the failover sweep: with the default 32-attempt budget every
/// candidate still gets several full rounds, and a typo cannot turn the
/// planner into an unbounded dialling loop over hundreds of hosts.
pub const MAX_ENDPOINT_CANDIDATES: usize = 8;

/// Extract the ordered endpoint candidate list from a raw TOML document.
///
/// See the module docs for the two accepted shapes. Candidates keep the
/// caller's exact spelling and order; each is validated with
/// [`FailoverPlanner::parse_candidate`].
pub fn endpoints_from_toml_str(toml_text: &str) -> Result<Vec<String>, String> {
    let table: toml::Table =
        toml::from_str(toml_text).map_err(|e| format!("invalid TOML document: {e}"))?;
    endpoints_from_table(&table)
}

/// Extract the ordered endpoint candidate list from an already-parsed
/// (possibly merged) TOML table. Only the top-level `endpoint` /
/// `endpoints` keys are consulted; every other key is ignored.
pub fn endpoints_from_table(table: &toml::Table) -> Result<Vec<String>, String> {
    let single = table.get("endpoint");
    let multi = table.get("endpoints");
    match (single, multi) {
        (Some(_), Some(_)) => Err(
            "endpoint and endpoints are mutually exclusive; configure one form only".into(),
        ),
        (None, None) => Err("missing endpoint/endpoints in Edge configuration".into()),
        (Some(value), None) => {
            let raw = value
                .as_str()
                .ok_or_else(|| "endpoint must be a string".to_string())?;
            FailoverPlanner::parse_candidate(raw)?;
            Ok(vec![raw.to_string()])
        }
        (None, Some(value)) => {
            let array = value
                .as_array()
                .ok_or_else(|| "endpoints must be an array of strings".to_string())?;
            if array.is_empty() {
                return Err("endpoints must contain at least one candidate".into());
            }
            if array.len() > MAX_ENDPOINT_CANDIDATES {
                return Err(format!(
                    "endpoints has {} candidates; at most {MAX_ENDPOINT_CANDIDATES} are allowed",
                    array.len()
                ));
            }
            let mut endpoints = Vec::with_capacity(array.len());
            for item in array {
                let raw = item
                    .as_str()
                    .ok_or_else(|| "every endpoints entry must be a string".to_string())?;
                FailoverPlanner::parse_candidate(raw)?;
                endpoints.push(raw.to_string());
            }
            Ok(endpoints)
        }
    }
}

/// Parse a TOML document and build a [`FailoverPlanner`] with the default
/// [`FailoverPolicy`]. Duplicate candidates are rejected here by the
/// planner constructor.
pub fn planner_from_toml_str(toml_text: &str) -> Result<FailoverPlanner, String> {
    let endpoints = endpoints_from_toml_str(toml_text)?;
    FailoverPlanner::from_endpoints(&endpoints, FailoverPolicy::default_policy())
}

/// Classify a production runtime error (error text and/or `RunError::code()`
/// string such as `E_RUNTIME_DEADLINE`) into the planner's [`FailureClass`].
///
/// Matching is case-insensitive substring matching over the whole text, so
/// both Debug-style tokens (`ConnectionRefused`, `RootPinMismatch`) and
/// spaced display text (`connection refused`) work. Priority order is
/// seguridad-first:
///
/// 1. **Identity / pin / signature** tokens → `IdentityOrPinMismatch`
///    (terminal). This outranks every transient token: a string that
///    mentions a pin/signature/certificate failure must never be treated
///    as a retryable network error that loops forever against a possibly
///    impersonating Core.
/// 2. **Revoked / expired auth** tokens → `RevokedOrExpiredAuth`
///    (terminal). Revocation is checked before expiry (both land in the
///    same terminal class; the class name records that revocation wins).
/// 3. **Transient transport** tokens → `TransientTransport`. Checked
///    before the policy tokens because `ConnectionRefused` itself
///    contains `Refused`, and a refused *connection* is retryable even
///    though a policy *refusal* is not.
/// 4. **Temporary pool** tokens → `TemporaryPoolBusy`.
/// 5. **Attach / policy / denied / refused** tokens →
///    `RefusedByPolicy` (terminal), for anything not already claimed by
///    the transient classes above.
/// 6. Everything else → `OtherTransient`. Unknown errors are assumed
///    retryable rather than fatal: they must never be guessed into a
///    terminal identity failure (which would take the node permanently
///    offline), while genuinely dangerous security failures are always
///    named explicitly by the tokens in step 1 *before* this default.
pub fn classify_runtime_error(error_text: &str) -> FailureClass {
    let text = error_text.to_ascii_lowercase();
    let hit = |tokens: &[&str]| tokens.iter().any(|t| text.contains(t));

    // 1. Security/identity failures are terminal, no matter what else the
    //    text mentions (e.g. "Deadline … RootPinMismatch").
    if hit(&[
        "pin",
        "rootmismatch",
        "root mismatch",
        "rootpin",
        "certificate",
        "spkimismatch",
        "spki mismatch",
        "wrongnetwork",
        "wrong network",
        "nottrusted",
        "not trusted",
        "untrusted",
        "signature",
        "identitymismatch",
        "identity mismatch",
    ]) {
        return FailureClass::IdentityOrPinMismatch;
    }
    // 2. Revoked (or expired) authentication is terminal; `expir` covers
    //    Expired/Expiry/Expiration and short-circuits after revocation.
    if hit(&["revoked", "revocation", "expir"]) {
        return FailureClass::RevokedOrExpiredAuth;
    }
    // 3. Plain transport trouble: switch candidate / retry. Includes the
    //    spaced display forms of the io::ErrorKind names, and `timeout`
    //    alongside the canonical `TimedOut` (which it subsumes).
    if hit(&[
        "deadline",
        "connectionrefused",
        "connection refused",
        "connectionreset",
        "connection reset",
        "timedout",
        "timed out",
        "timeout",
        "unreachable",
        "connectionaborted",
        "connection aborted",
    ]) {
        return FailureClass::TransientTransport;
    }
    // 4. The connected Core's address pool is temporarily busy/full:
    //    retry the same candidate after backoff.
    if hit(&["poolbusy", "pool busy", "quarantined", "exhausted", "poolcapacity", "pool capacity"]) {
        return FailureClass::TemporaryPoolBusy;
    }
    // 5. Explicit policy/attach refusals (terminal). `ConnectionRefused`
    //    can no longer reach this branch — step 3 claimed it.
    if hit(&["attach", "policy", "denied", "refused"]) {
        return FailureClass::RefusedByPolicy;
    }
    // 6. Conservative default: retryable, never a guessed identity failure.
    FailureClass::OtherTransient
}

/// True iff `endpoints` is non-empty and every candidate is a `wss://`
/// endpoint. Callers can use this to assert a configuration will never
/// silently fall back to a plaintext-identity `direct://` transport. An
/// empty list is *not* WSS-only (it contains no WSS candidate at all).
pub fn is_wss_only(endpoints: &[String]) -> bool {
    !endpoints.is_empty() && endpoints.iter().all(|e| e.starts_with("wss://"))
}

#[cfg(test)]
mod tests {
    use super::super::failover_core::FailoverDirective;
    use super::*;

    const SINGLE_DIRECT: &str = r#"endpoint = "direct://192.0.2.10:7443""#;

    fn table(text: &str) -> toml::Table {
        toml::from_str(text).expect("test TOML must parse")
    }

    #[test]
    fn single_direct_endpoint_parses_to_one_candidate() {
        let got = endpoints_from_toml_str(SINGLE_DIRECT).unwrap();
        assert_eq!(got, vec!["direct://192.0.2.10:7443".to_string()]);
    }

    #[test]
    fn single_wss_endpoint_parses_to_one_candidate() {
        let got = endpoints_from_toml_str(r#"endpoint = "wss://core.example.net/boreas""#).unwrap();
        assert_eq!(got, vec!["wss://core.example.net/boreas".to_string()]);
        assert!(is_wss_only(&got));
    }

    #[test]
    fn endpoints_array_preserves_mixed_order() {
        let text = r#"
            endpoints = [
              "wss://cdn.example.net/boreas",
              "direct://192.0.2.10:7443",
              "wss://[2001:db8::7]:8443/tunnel",
            ]
        "#;
        let got = endpoints_from_toml_str(text).unwrap();
        assert_eq!(
            got,
            vec![
                "wss://cdn.example.net/boreas".to_string(),
                "direct://192.0.2.10:7443".to_string(),
                "wss://[2001:db8::7]:8443/tunnel".to_string(),
            ]
        );
        assert!(!is_wss_only(&got));
    }

    #[test]
    fn both_endpoint_and_endpoints_is_an_error() {
        let text = r#"
            endpoint = "direct://192.0.2.10:7443"
            endpoints = ["wss://core.example.net/boreas"]
        "#;
        assert!(endpoints_from_toml_str(text).is_err());
        assert!(endpoints_from_table(&table(text)).is_err());
        assert!(planner_from_toml_str(text).is_err());
    }

    #[test]
    fn empty_endpoints_array_is_an_error() {
        assert!(endpoints_from_toml_str("endpoints = []").is_err());
        assert!(planner_from_toml_str("endpoints = []").is_err());
    }

    #[test]
    fn more_than_eight_candidates_is_an_error_but_eight_is_ok() {
        let mut nine = String::from("endpoints = [");
        for i in 0..9 {
            nine.push_str(&format!(r#""wss://h{i}.example.net/t","#));
        }
        nine.push(']');
        assert!(endpoints_from_toml_str(&nine).is_err());

        let mut eight = String::from("endpoints = [");
        for i in 0..8 {
            eight.push_str(&format!(r#""wss://h{i}.example.net/t","#));
        }
        eight.push(']');
        assert_eq!(endpoints_from_toml_str(&eight).unwrap().len(), 8);
    }

    #[test]
    fn non_string_candidates_and_wrong_types_are_errors() {
        // endpoint = 123: numeric, not a string.
        assert!(endpoints_from_toml_str("endpoint = 123").is_err());
        // endpoints not an array.
        assert!(endpoints_from_toml_str(r#"endpoints = "direct://192.0.2.10:7443""#).is_err());
        // Non-string element inside the array.
        assert!(endpoints_from_toml_str(r#"endpoints = ["direct://192.0.2.10:7443", 42]"#).is_err());
        assert!(endpoints_from_toml_str("endpoints = [true]").is_err());
        // Neither key present.
        assert!(endpoints_from_toml_str("version = 4").is_err());
        assert!(endpoints_from_table(&table("version = 4")).is_err());
    }

    #[test]
    fn invalid_candidate_formats_are_errors() {
        // Wrong scheme, DNS name for direct, missing direct port, empty.
        for text in [
            r#"endpoint = "ws://core.example.net/t""#,
            r#"endpoint = "https://core.example.net/t""#,
            r#"endpoint = "direct://core.example.net:7443""#,
            r#"endpoint = "direct://192.0.2.10""#,
            r#"endpoint = """#,
            r#"endpoints = ["direct://192.0.2.10:7443", "wss://bad host/t"]"#,
        ] {
            assert!(
                endpoints_from_toml_str(text).is_err(),
                "accepted invalid config: {text}"
            );
        }
    }

    #[test]
    fn unrelated_top_level_keys_do_not_affect_extraction() {
        // A realistic v4 Edge document: version/materials/state plus a
        // [tun] table section must not disturb endpoint extraction.
        let text = r#"
            version = 4
            endpoint = "direct://192.0.2.10:7443"
            materials = "/etc/boreas/materials"
            state-dir = "/var/lib/boreas/node"

            [tun]
            name = "boreas0"
            mtu = 1360
        "#;
        assert_eq!(
            endpoints_from_toml_str(text).unwrap(),
            vec!["direct://192.0.2.10:7443".to_string()]
        );
        // Same via the table entry point (merged-config fragment).
        assert_eq!(
            endpoints_from_table(&table(text)).unwrap(),
            vec!["direct://192.0.2.10:7443".to_string()]
        );
    }

    #[test]
    fn planner_from_toml_str_builds_planner_and_rejects_duplicates() {
        let mut planner =
            planner_from_toml_str(r#"endpoints = ["wss://a.example/t", "direct://192.0.2.1:7443"]"#)
                .unwrap();
        assert_eq!(planner.candidates().len(), 2);
        assert_eq!(
            planner.start(),
            FailoverDirective::Connect {
                index: 0,
                endpoint: "wss://a.example/t".into()
            }
        );
        // Duplicates extract fine but the planner constructor rejects them.
        assert!(
            planner_from_toml_str(
                r#"endpoints = ["wss://a.example/t", "wss://a.example/t"]"#
            )
            .is_err()
        );
    }

    #[test]
    fn classify_transient_transport_tokens() {
        for text in [
            "E_RUNTIME_DEADLINE",
            "dial failed: ConnectionRefused (os error 111)",
            "ConnectionReset by peer",
            "io: TimedOut after 30s",
            "host unreachable",
            "ConnectionAborted",
            "connect: connection refused",
            "connection reset by peer",
            // Real production code (RunError::AttachTimeout): a timeout is
            // transient even though the text also contains "Attach".
            "E_RUNTIME_ATTACH_TIMEOUT",
        ] {
            assert_eq!(
                classify_runtime_error(text),
                FailureClass::TransientTransport,
                "text: {text}"
            );
        }
    }

    #[test]
    fn classify_identity_and_pin_tokens_are_terminal() {
        for text in [
            "E_RUNTIME_OUTER_TLS: Certificate fingerprint mismatch",
            "RootPinMismatch for NetworkRoot",
            "NetworkRootPin does not match provisioned pin",
            "SpkiMismatch on peer certificate",
            "WrongNetwork: expected boreas-prod",
            "peer NotTrusted by local policy store",
            "Signature verification failed for hello",
            "IdentityMismatch: core spki differs",
            // Security priority: identity beats transient wording, so a
            // pin failure that also mentions a deadline stays terminal
            // instead of retrying forever.
            "Deadline exceeded while checking RootPinMismatch",
            "E_RUNTIME_NAMED_INNER SignatureInvalid",
        ] {
            assert_eq!(
                classify_runtime_error(text),
                FailureClass::IdentityOrPinMismatch,
                "text: {text}"
            );
        }
    }

    #[test]
    fn classify_revoked_and_expired_auth() {
        for text in [
            "IdentityRevoked by issuer",
            "E_RUNTIME_REVOCATION_STARTUP",
            "E_RUNTIME_REVOCATION_RECONCILIATION_UNAVAILABLE",
            "access token expired",
            // Revoked + expired together classify as the (single) revoked
            // class — revocation, not expiry, is the recorded reason.
            "Revoked: credential expired at shard 3",
        ] {
            assert_eq!(
                classify_runtime_error(text),
                FailureClass::RevokedOrExpiredAuth,
                "text: {text}"
            );
        }
    }

    #[test]
    fn classify_policy_refusals_and_pool_busy() {
        for text in [
            "E_RUNTIME_ATTACH",
            "E_RUNTIME_ATTACH_PROTOCOL",
            "attach denied by policy",
            "PolicyDeny: role mismatch for endpoint key",
            "request Denied by Core ACL",
        ] {
            assert_eq!(
                classify_runtime_error(text),
                FailureClass::RefusedByPolicy,
                "text: {text}"
            );
        }
        for text in [
            "PoolBusy: no free address in pool",
            "endpoint Quarantined until probe succeeds",
            "address pool Exhausted on connected Core",
            "PoolCapacity reached, retry later",
        ] {
            assert_eq!(
                classify_runtime_error(text),
                FailureClass::TemporaryPoolBusy,
                "text: {text}"
            );
        }
        // ConnectionRefused contains "Refused" but is a transport error.
        assert_eq!(
            classify_runtime_error("ConnectionRefused"),
            FailureClass::TransientTransport
        );
    }

    #[test]
    fn classify_unknown_errors_default_to_other_transient() {
        for text in [
            "E_RUNTIME_TRANSPORT",
            "E_RUNTIME_OUTER_TLS",
            "something unexpected happened",
            "",
        ] {
            assert_eq!(
                classify_runtime_error(text),
                FailureClass::OtherTransient,
                "text: {text}"
            );
        }
    }

    #[test]
    fn pure_wss_planner_never_emits_direct() {
        let text = r#"
            endpoints = [
              "wss://one.example.net/boreas",
              "wss://two.example.net:8443/boreas",
              "wss://three.example.net/boreas",
            ]
        "#;
        let endpoints = endpoints_from_toml_str(text).unwrap();
        assert!(is_wss_only(&endpoints));

        let mut planner = planner_from_toml_str(text).unwrap();
        assert!(is_wss_only(
            &planner
                .candidates()
                .iter()
                .map(|c| c.raw.clone())
                .collect::<Vec<_>>()
        ));

        let mut directives = vec![planner.start()];
        for _ in 0..12 {
            let failure = classify_runtime_error("E_RUNTIME_DEADLINE");
            assert_eq!(failure, FailureClass::TransientTransport);
            directives.push(planner.report_result(Some(failure), 250, 7));
        }
        // Every Connect names a WSS endpoint; every WaitAndRetry points at
        // a WSS candidate; nothing ever derives a direct:// fallback.
        for directive in &directives {
            match directive {
                FailoverDirective::Connect { endpoint, .. } => {
                    assert!(
                        endpoint.starts_with("wss://"),
                        "non-WSS endpoint emitted: {endpoint}"
                    );
                }
                FailoverDirective::WaitAndRetry { next_index, .. } => {
                    assert!(
                        planner.candidates()[*next_index]
                            .raw
                            .starts_with("wss://"),
                        "WaitAndRetry targets a non-WSS candidate"
                    );
                }
                FailoverDirective::StopTerminal { .. } => {
                    panic!("pure-WSS transient rotation must not stop terminally within budget")
                }
            }
        }
        assert!(!planner.is_terminal());
    }

    #[test]
    fn is_wss_only_requires_nonempty_all_wss() {
        assert!(!is_wss_only(&[]));
        assert!(is_wss_only(&["wss://a.example/t".to_string()]));
        assert!(!is_wss_only(&[
            "wss://a.example/t".to_string(),
            "direct://192.0.2.1:7443".to_string(),
        ]));
        assert!(!is_wss_only(&["direct://192.0.2.1:7443".to_string()]));
    }
}