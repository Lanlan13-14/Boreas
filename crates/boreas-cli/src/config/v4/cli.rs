//! Operator commands for shape validation, redacted preview, and local hash.
//! User-controlled strings from inputs never enter the JSON diagnostics.

use std::{fmt::Write, path::Path};

use super::{
    canonical::{config_digest, redacted_toml},
    load::{LoadError, Loaded, load},
    model::Role,
    source::Shape,
};

const USAGE: &str = "boreas config provision-core <out-dir> [<core-state-dir>] [--advertise <endpoint>] [--certificate-chain <pem> --private-key <pem>] [--port <port>] [--validity-hours <N>] [--static] [--force]
                     boreas config renew-status <core-toml> --signing-dir <dir>
                     boreas config issue-dynamic-edge <existing-core-toml> <out-dir> --signing-dir <dir> --device-id <u16> [--device-label <label>] [--static-address <ipv4>] [--static-reserve-ip <ipv4>] [--validity-hours <N>] [--lease-ttl-seconds <S>] [--udp-port <port>] [--root-keys-dir <dir>] [--ia-keys-dir <dir>] [--full-materials] [--force]
                     boreas config issue-static-edge <existing-core-toml> <out-dir> --static-address <ipv4> --signing-dir <dir> --device-id <u16> [--device-label <label>] [--validity-hours <N>] [--udp-port <port>] [--root-keys-dir <dir>] [--ia-keys-dir <dir>] [--full-materials] [--force]
                     boreas config minimize-edge <edge-toml> <out-toml>
                     boreas config admit-edge <core-toml> <edge-N.admission.toml>
                     boreas config sign-revocation <core-config> <event.tbs> <binding> <root-mldsa65.sig> <mldsa65.der> (openssl-inner-tls; hex envelope)\n\
                     boreas config check <path>\n\
                     boreas config show <path> --redacted\n\
                     boreas config digest <path>\n\
                     boreas config legacy-verify <candidate.toml> --identity <local.signed>\n\n\
                     check/show/digest accept native v4 only. v1/v2/v3 parse/review/candidate\n\
                     tools are retired from this v4 entry point. legacy-verify accepts only an\n\
                     independently reviewed v4 candidate and does not parse legacy sources.\n\
                     Offline tools; check/show/digest do not verify signatures or start a node.\n\
                     Check and digest can include a local-sensitive fingerprint: do not publish it.
                     provision-core lab-only: generates a dynamic Core+Edge by default; --static instead generates a static Core+Edge (no dynamic allocator or device signing key). issue-dynamic-edge requires a dynamic Core; issue-static-edge issues a further static Edge against a static (or dynamic) Core and atomically reserves its address in the Core state's reservation store — the Core TOML's single [addressing].static row stays the named Edge's anchor, so install the returned admission record with admit-edge afterwards. The Core listens on 127.0.0.1 unless --advertise names the address Edges connect to, direct://<ip>:<port> or wss://<host>[:<port>][/<path>] (this one with the PEM files of its TLS certificate); the address is signed, and --port sets the local port if it differs, as behind a CDN. Without <core-state-dir> the Core checkpoint is written to the production state root /var/lib/boreas/v4/52525252525252525252525252525252/core/default (0700 chain). Every run generates a fresh random lab root + IdentityAuthority and persists their private keys under <out-dir>/root-keys/ and <out-dir>/ia-keys/ (0600) for later issue-dynamic-edge calls. Everything it signs is valid for --validity-hours (default 24), except the Core's status snapshot, which never lasts longer than 24 hours: renew-status signs the next one with <out-dir>/status-keys/ and installs it in the Core state directory, where a running Core picks it up without a restart. An explicit <core-state-dir> must equal that production path or the command fails with E_PROVISION_STATE_PATH_MISMATCH. issue-dynamic-edge reuses the existing Core root/IA keys (--signing-dir may be the provision-core <out-dir>, a flat dir with both ML-DSA-65 PEMs, or --root-keys-dir/--ia-keys-dir); it never rotates the root and self-verifies the new Edge before writing (0600). It also writes edge-<id>.admission.toml, a public record without private keys: install it on the Core host with admit-edge, which a running Core picks up without a restart.";

#[derive(Clone, Copy)]
enum Command {
    Check,
    Show,
    Digest,
}

pub(crate) fn run(args: &[String]) -> (u8, String, String) {
    #[cfg(feature = "openssl-inner-tls")]
    if let [action, paths @ ..] = args
        && action == "sign-revocation"
    {
        return super::sign::run(paths);
    }
    if let Some(rest) = args.strip_prefix(&["provision-core".to_owned()]) {
        return run_provision_core(rest);
    }
    if let Some(rest) = args.strip_prefix(&["issue-static-edge".to_owned()]) {
        #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
        {
            return super::provision_edge_cli::run_static(rest);
        }
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let _ = rest;
            return (2, String::new(), "E_ISSUE_PLATFORM_UNSUPPORTED".into());
        }
    }
    if let Some(rest) = args.strip_prefix(&["issue-dynamic-edge".to_owned()]) {
        #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
        {
            return super::provision_edge_cli::run(rest);
        }
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let _ = rest;
            return (2, String::new(), "E_ISSUE_PLATFORM_UNSUPPORTED".into());
        }
    }
    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    if let Some(rest) = args.strip_prefix(&["minimize-edge".to_owned()]) {
        return super::provision_edge_cli::run_minimize(rest);
    }
    if let Some(rest) = args.strip_prefix(&["admit-edge".to_owned()]) {
        #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
        {
            return super::edge_admission::run(rest);
        }
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let _ = rest;
            return (2, String::new(), "E_ADMIT_PLATFORM_UNSUPPORTED".into());
        }
    }
    if let Some(rest) = args.strip_prefix(&["renew-status".to_owned()]) {
        #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
        {
            return super::status_renewal::run(rest);
        }
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let _ = rest;
            return (2, String::new(), "E_STATUS_PLATFORM_UNSUPPORTED".into());
        }
    }
    if args.first().is_some_and(|action| action == "legacy-verify") {
        return super::migration::run(args);
    }
    if args
        .first()
        .is_some_and(|action| matches!(action.as_str(), "legacy-review" | "legacy-candidate"))
    {
        return (2, String::new(), "E_LEGACY_PARSER_UNAVAILABLE".into());
    }
    let (command, file) = match args {
        [flag] if matches!(flag.as_str(), "--help" | "-h") => {
            return (0, USAGE.into(), String::new());
        }
        [action, file] if action == "check" => (Command::Check, file),
        [action, file, flag] if action == "show" && flag == "--redacted" => (Command::Show, file),
        [action, file] if action == "digest" => (Command::Digest, file),
        _ => return (2, String::new(), format!("E_CONFIG_USAGE\n{USAGE}")),
    };
    if file.is_empty() || file.starts_with('-') || file.chars().any(char::is_control) {
        return fail(command, "E_ENTRY_PATH_AMBIGUOUS");
    }
    let loaded = match load(Path::new(file)) {
        Ok(loaded) => loaded,
        Err(error) => return fail_load(command, &error),
    };
    let result = match command {
        Command::Check => check(&loaded),
        Command::Show => redacted_toml(&loaded.config),
        Command::Digest => match config_digest(&loaded.config) {
            Some(digest) => hex_digest(digest),
            None => return fail(command, "E_HASH_UNAVAILABLE"),
        },
    };
    (0, result, String::new())
}

fn check(loaded: &Loaded) -> String {
    let role = match loaded.config.role {
        Role::Edge => "edge",
        Role::Core => "core",
    };
    let shape = match loaded.shape {
        Shape::Directory => "directory",
        Shape::SingleFile => "single-file",
    };
    let (hash, backend) = match config_digest(&loaded.config) {
        Some(digest) => (format!("\"{}\"", hex_digest(digest)), "sha256"),
        None => ("null".into(), "unavailable"),
    };
    format!(
        concat!(
            "{{\"schema\":\"boreas-config-v4\",\"version\":4,\"role\":\"{}\",",
            "\"representation\":\"{}\",\"shard_count\":{},\"ignored_entries\":{},",
            "\"config_hash\":{},\"hash_backend\":\"{}\",",
            "\"config_hash_scope\":\"local-sensitive-do-not-publish\",",
            "\"verified_signatures\":false,\"runtime_started\":false,\"ready\":null,",
            "\"not_verified\":[\"credential-encoding\",\"signature\",\"grant-scope\",",
            "\"policy-authorization\",\"runtime\"]}}",
        ),
        role, shape, loaded.shards, loaded.ignored_entries, hash, backend,
    )
}

fn hex_digest(digest: [u8; 32]) -> String {
    let mut text = String::with_capacity(71);
    text.push_str("sha256:");
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn fail(command: Command, code: &'static str) -> (u8, String, String) {
    if matches!(command, Command::Check) {
        return (
            2,
            format!("{{\"errors\":[{{\"code\":\"{code}\"}}]}}"),
            String::new(),
        );
    }
    (2, String::new(), code.into())
}

fn fail_load(command: Command, error: &LoadError) -> (u8, String, String) {
    if !matches!(command, Command::Check) {
        return (2, String::new(), error.to_string());
    }
    match error {
        LoadError::Source(error) => fail(command, error.code()),
        LoadError::Merge(error) => {
            fn number_or_null(value: Option<impl ToString>) -> String {
                value.map_or_else(|| "null".into(), |value| value.to_string())
            }
            (
                2,
                format!(
                    "{{\"errors\":[{{\"code\":\"{}\",\"shard\":{},\"first_shard\":{},\"line\":{},\"column\":{}}}]}}",
                    error.code_str(),
                    number_or_null(error.shard()),
                    number_or_null(error.first_shard()),
                    number_or_null(error.line()),
                    number_or_null(error.column()),
                ),
                String::new(),
            )
        }
        LoadError::Schema(error) => (
            2,
            format!(
                "{{\"errors\":[{{\"code\":\"{}\",\"path\":\"{}\"}}]}}",
                error.code.as_str(),
                error.path,
            ),
            String::new(),
        ),
        #[cfg(feature = "openssl-inner-tls")]
        LoadError::Credential(_) => fail(command, "E_CREDENTIAL_BUNDLE"),
        LoadError::EdgeDirectory => fail(command, "E_DIR_EDGE_SINGLE_FILE"),
    }
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn run_provision_core(args: &[String]) -> (u8, String, String) {
    use super::control_provision::{Entrance, MAX_VALIDITY_HOURS, ProvisionOptions};
    use boreas_tunnel::v4_endpoint::V4Endpoint;
    use std::path::{Path, PathBuf};
    let expected_state = super::control_provision::default_core_state_dir();
    let mut positional: Vec<&str> = Vec::new();
    let mut port = None;
    let mut advertise = None;
    let (mut chain, mut key) = (None, None);
    let mut validity_hours = ProvisionOptions::default().validity_hours;
    let mut dynamic = true;
    let mut force = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_INVALID_PORT".into());
                };
                let Ok(parsed) = raw.parse::<u16>() else {
                    return (2, String::new(), "E_PROVISION_INVALID_PORT".into());
                };
                if parsed == 0 {
                    return (2, String::new(), "E_PROVISION_INVALID_PORT".into());
                }
                port = Some(parsed);
            }
            "--advertise" => {
                i += 1;
                let Some(Ok(endpoint)) = args.get(i).map(|raw| raw.parse::<V4Endpoint>()) else {
                    return (2, String::new(), "E_PROVISION_INVALID_ADVERTISE: expected direct://<ip>:<port> or wss://<host>[:<port>][/<path>]".into());
                };
                advertise = Some(endpoint);
            }
            flag @ ("--certificate-chain" | "--private-key") => {
                i += 1;
                let Some(Ok(pem)) = args.get(i).map(std::fs::read_to_string) else {
                    return (2, String::new(), format!("E_PROVISION_UNREADABLE: {flag}"));
                };
                *(if flag == "--private-key" {
                    &mut key
                } else {
                    &mut chain
                }) = Some(pem);
            }
            "--validity-hours" => {
                i += 1;
                let Some(parsed) = args
                    .get(i)
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .filter(|hours| (1..=MAX_VALIDITY_HOURS).contains(hours))
                else {
                    return (2, String::new(), "E_PROVISION_INVALID_VALIDITY".into());
                };
                validity_hours = parsed;
            }
            "--static" => dynamic = false,
            "--force" => force = true,
            other if other.starts_with('-') => {
                return (2, String::new(), "E_PROVISION_USAGE".into());
            }
            other => positional.push(other),
        }
        i += 1;
    }
    if positional.is_empty() || positional.len() > 2 {
        return (2, String::new(), "E_PROVISION_USAGE".into());
    }
    let tls = match (chain, key) {
        (None, None) => None,
        (Some(chain), Some(key)) => Some((chain, key)),
        _ => {
            return (
                2,
                String::new(),
                "E_PROVISION_USAGE: --certificate-chain and --private-key belong together".into(),
            );
        }
    };
    let entrance = match &advertise {
        None if tls.is_some() => {
            return (
                2,
                String::new(),
                "E_PROVISION_USAGE: --certificate-chain needs --advertise wss://...".into(),
            );
        }
        None => Entrance::loopback(port.unwrap_or(19443)),
        Some(endpoint) => match Entrance::public(endpoint, port, tls) {
            Ok(entrance) => entrance,
            Err(error) => return (2, String::new(), format!("E_PROVISION_USAGE: {error}")),
        },
    };
    let out_dir = PathBuf::from(positional[0]);
    let state_dir: PathBuf = if positional.len() == 2 {
        let given = PathBuf::from(positional[1]);
        if given != expected_state {
            return (
                2,
                String::new(),
                format!(
                    "E_PROVISION_STATE_PATH_MISMATCH: expected core state dir {}",
                    expected_state.display()
                ),
            );
        }
        given
    } else {
        expected_state.clone()
    };
    match super::control_provision::provision_to_dir_opts(
        Path::new(&out_dir),
        Path::new(&state_dir),
        &ProvisionOptions {
            entrance,
            validity_hours,
            dynamic,
            force,
            ..Default::default()
        },
    ) {
        Ok((core, edge)) => (
            0,
            format!(
                "core={}\nedge={}\ncore-state={}\nroot-keys={} ia-keys={} (offline lab root + IdentityAuthority private keys, 0600; keep offline and reuse with issue-dynamic-edge)\nstatus-keys={} (status signer private key, 0600; the Core needs a new status snapshot at least every 24 hours, see renew-status)\nvalid-for={validity_hours}h (core.toml and edge.toml; provision again before that)\n",
                core.display(),
                edge.display(),
                state_dir.display(),
                out_dir.join("root-keys").display(),
                out_dir.join("ia-keys").display(),
                out_dir.join(super::status_renewal::KEY_DIRECTORY).display(),
            ),
            String::new(),
        ),
        Err(e) => (1, String::new(), format!("E_PROVISION_FAILED: {e}")),
    }
}

#[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
fn run_provision_core(_args: &[String]) -> (u8, String, String) {
    (2, String::new(), "E_PROVISION_PLATFORM_UNSUPPORTED".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(args: &[&str]) -> (u8, String, String) {
        let args = args.iter().copied().map(String::from).collect::<Vec<_>>();
        run(&args)
    }

    #[test]
    fn show_requires_explicit_redaction_before_reading() {
        let (status, stdout, stderr) = call(&["show", "CANARY-SECRET"]);
        assert_eq!(status, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("E_CONFIG_USAGE"));
        assert!(!stderr.contains("CANARY-SECRET"));
    }

    #[test]
    fn check_path_errors_are_json_and_do_not_echo_input() {
        let (status, stdout, stderr) = call(&["check", "-CANARY-SECRET"]);
        assert_eq!(status, 2);
        assert_eq!(stdout, r#"{"errors":[{"code":"E_ENTRY_PATH_AMBIGUOUS"}]}"#);
        assert!(stderr.is_empty());
    }

    #[test]
    fn retired_legacy_review_commands_fail_without_reading_path() {
        for command in ["legacy-review", "legacy-candidate"] {
            let (status, stdout, stderr) = call(&[command, "/missing/CANARY-SECRET.toml"]);
            assert_eq!(status, 2);
            assert!(stdout.is_empty());
            assert_eq!(stderr, "E_LEGACY_PARSER_UNAVAILABLE");
            assert!(!stderr.contains("CANARY-SECRET"));
        }
    }

    #[test]
    fn help_does_not_advertise_retired_legacy_parser_commands() {
        let (status, stdout, stderr) = call(&["--help"]);
        assert_eq!(status, 0);
        assert!(stderr.is_empty());
        assert!(stdout.contains("legacy-verify"));
        assert!(!stdout.contains("legacy-review"));
        assert!(!stdout.contains("legacy-candidate"));
        assert!(stdout.contains("retired from this v4 entry point"));
    }

    #[test]
    fn check_marks_unverified_signatures_and_runtime() {
        use super::super::{load::validate, merge::Part};

        let file = r#"
version = 4
endpoint = "direct://192.0.2.7:7443"
[credential]
private = "CANARY-SECRET"
[trust]
network = "00112233445566778899aabbccddeeff"
root-pin = "fixture-pin"
policy = "fixture-policy"
"#;
        let shape = Shape::SingleFile;
        let config = validate(shape, &[Part::new(0, "<single>", file)]).unwrap();
        let stdout = check(&Loaded {
            config,
            runtime: None,
            shape,
            shards: 1,
            ignored_entries: 0,
        });
        assert!(!stdout.contains("CANARY-SECRET"));
        assert!(stdout.contains(r#""verified_signatures":false"#));
        assert!(stdout.contains(r#""runtime_started":false"#));
        assert!(stdout.contains(r#""ready":null"#));
    }
}
