//! Operator commands for shape validation, redacted preview, and local hash.
//! User-controlled strings from inputs never enter the JSON diagnostics.

use std::{fmt::Write, path::Path};

use super::{
    canonical::{config_digest, redacted_toml},
    load::{LoadError, Loaded, load},
    model::Role,
    source::Shape,
};

const USAGE: &str = "boreas config provision-core <out-dir> [<core-state-dir>] [--advertise <endpoint>] [--advertise-alias <endpoint>] [--certificate-chain <pem> --private-key <pem>] [--port <port>] [--validity-hours <N>] [--net-id <32hex>] [--core-id <1..16>] [--overlay-prefix <A.B.C.D/16>] [--static] [--static-address <ipv4>] [--pool-range <first>-<last>] [--reuse-keys-from <provision-out-dir> | --root-keys-dir <dir> --ia-keys-dir <dir> --status-keys-dir <dir>] [--force]
                     boreas config provision-mesh <out-dir> --state-base /var/lib/boreas --core <id>:<host-ip>:<port> --core <id>:<host-ip>:<port> (2..=16 Cores) [--range <id>:<first>-<last>] [--relay <a>-<b>] [--limits-sessions <n>] [--limits-streams-per-session <n>] [--limits-buffer-bytes <n>] [--no-edge] [--force]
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
                     provision-core: dynamic by default; --static generates a static-only pair. `issue-dynamic-edge` needs a dynamic Core; for static Cores use `issue-static-edge` then `admit-edge`. The Core listens on 127.0.0.1 unless --advertise names the address Edges connect to, direct://<ip-or-hostname>:<port> or wss://<host>[:<port>][/<path>] (this one with the PEM files of its TLS certificate); the address is signed, and --port sets the local port if it differs, as behind a CDN. A Direct hostname advertise binds 0.0.0.0 on the advertised port (or --port) and is signed verbatim; Edges resolve it (A/AAAA/CNAME) and race all resolved IPs exactly like WSS. Without <core-state-dir> the Core checkpoint is written to the production state root /var/lib/boreas/v4/52525252525252525252525252525252/core/default (0700 chain). By default every run generates a fresh random lab root + IdentityAuthority (+ status signer) and persists their private keys under <out-dir>/root-keys/, <out-dir>/ia-keys/ and <out-dir>/status-keys/ (0600) for later issue-dynamic-edge / renew-status calls. --net-id, --core-id, --overlay-prefix (any RFC1918 /16; signed into the policy and bound into fresh identities), --static-address (the bootstrap/sample Edge named by the generated Core; distinct from issue-dynamic-edge --static-address, which signs an additional Edge) and --pool-range parameterize the generated network; all defaults preserve the historical lab profile. --reuse-keys-from <prior provision out-dir> (or all three of --root-keys-dir/--ia-keys-dir/--status-keys-dir) reuses the existing root+IA+status keys for a same-root rebuild: all-or-nothing, verified before writing, the root pin is preserved, and an existing manifest checkpoint in the target state dir is never overwritten. The generated edge.toml is a sample bootstrap Edge document, not an admission record: use issue-dynamic-edge or issue-static-edge and then admit-edge. Everything it signs is valid for --validity-hours (default 24), except the Core's status snapshot, which never lasts longer than 24 hours: renew-status signs the next one with <out-dir>/status-keys/ and installs it in the Core state directory, where a running Core picks it up without a restart. An explicit <core-state-dir> must equal that production path or the command fails with E_PROVISION_STATE_PATH_MISMATCH. issue-dynamic-edge reuses the existing Core root/IA keys (--signing-dir may be the provision-core <out-dir>, a flat dir with both ML-DSA-65 PEMs, or --root-keys-dir/--ia-keys-dir); it never rotates the root and self-verifies the new Edge before writing (0600). It also writes edge-<id>.admission.toml, a public record without private keys: install it on the Core host with admit-edge, which a running Core picks up without a restart.";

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
    if let Some(rest) = args.strip_prefix(&["provision-mesh".to_owned()]) {
        #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
        {
            return super::provision_mesh_cli::run(rest);
        }
        #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
        {
            let _ = rest;
            return (2, String::new(), "E_MESH_PLATFORM_UNSUPPORTED".into());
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

/// Success stdout for `provision-core` (P2-3/P2-4): the sample bootstrap
/// Edge is labelled as such (it is not an admission record), and the hard
/// 24-hour status-snapshot expiry plus a text-only timer recipe are printed
/// explicitly. Nothing here installs a timer or any system file.
#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn provision_stdout(
    core: &Path,
    edge_sample: &Path,
    state_dir: &Path,
    out_dir: &Path,
    validity_hours: u64,
) -> String {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let hard_expiry = now_s + (24 * 3600).min(validity_hours * 3600);
    format!(
        concat!(
            "core={core}\n",
            "edge-sample={edge} (sample bootstrap Edge named by core.toml; not an admission record -- ",
            "add further Edges with issue-dynamic-edge + admit-edge)\n",
            "core-state={state}\n",
            "root-keys={root} ia-keys={ia} (offline root + IdentityAuthority private keys, 0600; keep offline and reuse with issue-dynamic-edge)\n",
            "status-keys={status} (status signer private key, 0600)\n",
            "valid-for={validity}h (core.toml and the sample edge; provision again before that)\n",
            "status-snapshot-hard-expiry={hard_expiry} (unix seconds; the signed status snapshot never lasts longer than 24 hours, ",
            "even when valid-for is longer)\n",
            "renew-status=boreas config renew-status {core} --signing-dir {out} (run before the hard expiry above, at least daily; a running Core picks the new snapshot up without a restart)\n",
            "timer=example only, NOT installed by this command: systemd boreas-status.timer with OnCalendar=daily and ",
            "ExecStart=/usr/local/bin/boreas config renew-status {core} --signing-dir {out} (adjust the binary path; install the unit yourself)\n",
        ),
        core = core.display(),
        edge = edge_sample.display(),
        state = state_dir.display(),
        root = out_dir.join("root-keys").display(),
        ia = out_dir.join("ia-keys").display(),
        status = out_dir.join(super::status_renewal::KEY_DIRECTORY).display(),
        validity = validity_hours,
        hard_expiry = hard_expiry,
        out = out_dir.display(),
    )
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn run_provision_core(args: &[String]) -> (u8, String, String) {
    use super::control_provision::{Entrance, MAX_VALIDITY_HOURS, ProvisionOptions};
    use boreas_tunnel::v4_endpoint::V4Endpoint;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    let defaults = ProvisionOptions::default();
    let mut positional: Vec<&str> = Vec::new();
    let mut port = None;
    let mut advertise = None;
    let mut advertise_aliases: Vec<String> = Vec::new();
    let (mut chain, mut key) = (None, None);
    let mut validity_hours = defaults.validity_hours;
    let mut net_id = defaults.net_id;
    let mut core_id = defaults.core_id;
    let mut overlay_base = defaults.overlay_base;
    let mut static_ip = defaults.static_ip;
    let mut pool_first = defaults.pool_first;
    let mut pool_last = defaults.pool_last;
    let mut reuse_from: Option<PathBuf> = None;
    let mut root_keys_dir: Option<PathBuf> = None;
    let mut ia_keys_dir: Option<PathBuf> = None;
    let mut status_keys_dir: Option<PathBuf> = None;
    let mut dynamic = defaults.dynamic;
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
                    return (2, String::new(), "E_PROVISION_INVALID_ADVERTISE: expected direct://<ip-or-hostname>:<port> or wss://<host>[:<port>][/<path>]".into());
                };
                advertise = Some(endpoint);
            }
            "--advertise-alias" => {
                i += 1;
                let Some(Ok(endpoint)) = args.get(i).map(|raw| raw.parse::<V4Endpoint>()) else {
                    return (2, String::new(), "E_PROVISION_INVALID_ADVERTISE_ALIAS: expected wss://host[:port]/path or direct://ip-or-host:port".into());
                };
                advertise_aliases.push(endpoint.to_string());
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
            "--net-id" => {
                i += 1;
                let Some(raw) = args.get(i).map(|r| r.strip_prefix("0x").unwrap_or(r)) else {
                    return (2, String::new(), "E_PROVISION_INVALID_NET_ID".into());
                };
                if raw.len() != 32
                    || !raw.bytes().all(|b| b.is_ascii_hexdigit())
                    || raw.bytes().all(|b| b == b'0')
                {
                    return (2, String::new(), "E_PROVISION_INVALID_NET_ID: expected 32 hex chars, non-zero".into());
                }
                let mut bytes = [0u8; 16];
                for (j, chunk) in raw.as_bytes().chunks(2).enumerate() {
                    let pair = std::str::from_utf8(chunk).unwrap_or("");
                    bytes[j] = u8::from_str_radix(pair, 16).unwrap_or(0);
                }
                net_id = bytes;
            }
            "--core-id" => {
                i += 1;
                let Some(parsed) = args
                    .get(i)
                    .and_then(|raw| raw.parse::<u8>().ok())
                    .filter(|id| (1..=16).contains(id))
                else {
                    return (2, String::new(), "E_PROVISION_INVALID_CORE_ID: expected 1..=16".into());
                };
                core_id = parsed;
            }
            "--overlay-prefix" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_INVALID_OVERLAY_PREFIX".into());
                };
                let Some((addr, len)) = raw.split_once('/') else {
                    return (2, String::new(), "E_PROVISION_INVALID_OVERLAY_PREFIX: expected <A.B.C.D>/16".into());
                };
                let parsed = addr.parse::<Ipv4Addr>().ok().filter(|_| len == "16");
                match parsed {
                    Some(ip) => overlay_base = ip.octets(),
                    None => {
                        return (2, String::new(), "E_PROVISION_INVALID_OVERLAY_PREFIX: expected an RFC1918 /16 network address".into());
                    }
                }
            }
            "--static-address" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_INVALID_STATIC_ADDRESS".into());
                };
                match raw.strip_suffix("/32").unwrap_or(raw).parse::<Ipv4Addr>() {
                    Ok(ip) => static_ip = ip.octets(),
                    Err(_) => {
                        return (2, String::new(), "E_PROVISION_INVALID_STATIC_ADDRESS: expected an IPv4 address".into());
                    }
                }
            }
            "--pool-range" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_INVALID_POOL_RANGE".into());
                };
                let parsed = raw.split_once('-').and_then(|(a, b)| {
                    let first = a.parse::<Ipv4Addr>().ok()?;
                    let last = b.parse::<Ipv4Addr>().ok()?;
                    Some((first.octets(), last.octets()))
                });
                match parsed {
                    Some((first, last)) => {
                        pool_first = first;
                        pool_last = last;
                    }
                    None => {
                        return (2, String::new(), "E_PROVISION_INVALID_POOL_RANGE: expected <first>-<last>".into());
                    }
                }
            }
            "--reuse-keys-from" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_REUSE_INCOMPLETE".into());
                };
                reuse_from = Some(PathBuf::from(raw));
            }
            "--root-keys-dir" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_REUSE_INCOMPLETE".into());
                };
                root_keys_dir = Some(PathBuf::from(raw));
            }
            "--ia-keys-dir" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_REUSE_INCOMPLETE".into());
                };
                ia_keys_dir = Some(PathBuf::from(raw));
            }
            "--status-keys-dir" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    return (2, String::new(), "E_PROVISION_REUSE_INCOMPLETE".into());
                };
                status_keys_dir = Some(PathBuf::from(raw));
            }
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
    // Reuse is all-or-nothing: either --reuse-keys-from, or all three
    // explicit key dirs. A partial selection must never silently mint a
    // fresh replacement key for the missing role.
    let reuse_dirs = match (&reuse_from, &root_keys_dir, &ia_keys_dir, &status_keys_dir) {
        (Some(from), None, None, None) => Some((
            from.join("root-keys"),
            from.join("ia-keys"),
            from.join(super::status_renewal::KEY_DIRECTORY),
        )),
        (None, Some(root), Some(ia), Some(status)) => {
            Some((root.clone(), ia.clone(), status.clone()))
        }
        (None, None, None, None) => None,
        _ => {
            return (
                2,
                String::new(),
                "E_PROVISION_REUSE_INCOMPLETE: pass --reuse-keys-from <dir> or all of --root-keys-dir/--ia-keys-dir/--status-keys-dir"
                    .into(),
            );
        }
    };
    // Keys are loaded and verified inside provision_to_dir_opts (single
    // clock, before any write); the CLI only resolves the directories.
    let expected_state = super::control_provision::default_core_state_dir_for(net_id, core_id);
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
            net_id,
            core_id,
            overlay_base,
            static_ip,
            pool_first,
            pool_last,
            reuse_dirs,
            force,
            advertise_aliases,
            ..Default::default()
        },
    ) {
        Ok((core, edge)) => (
            0,
            provision_stdout(&core, &edge, &state_dir, &out_dir, validity_hours),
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

    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    #[test]
    fn provision_core_rejects_bad_parameter_values() {
        // Parse-level validation runs before any filesystem write.
        let cases: &[(&[&str], &str)] = &[
            (&["provision-core", "/nope/out", "--net-id", "xyz"], "E_PROVISION_INVALID_NET_ID"),
            (&["provision-core", "/nope/out", "--net-id", "00000000000000000000000000000000"], "E_PROVISION_INVALID_NET_ID"),
            (&["provision-core", "/nope/out", "--core-id", "17"], "E_PROVISION_INVALID_CORE_ID"),
            (&["provision-core", "/nope/out", "--overlay-prefix", "10.20.0.0/24"], "E_PROVISION_INVALID_OVERLAY_PREFIX"),
            (&["provision-core", "/nope/out", "--static-address", "not-an-ip"], "E_PROVISION_INVALID_STATIC_ADDRESS"),
            (&["provision-core", "/nope/out", "--pool-range", "10.20.50.10"], "E_PROVISION_INVALID_POOL_RANGE"),
            (&["provision-core", "/nope/out", "--root-keys-dir", "/nope/r"], "E_PROVISION_REUSE_INCOMPLETE"),
            (
                &["provision-core", "/nope/out", "--reuse-keys-from", "/nope/a", "--ia-keys-dir", "/nope/i"],
                "E_PROVISION_REUSE_INCOMPLETE",
            ),
        ];
        for (args, code) in cases {
            let (status, stdout, stderr) = call(args);
            assert_eq!(status, 2, "{args:?} -> {stderr}");
            assert!(stdout.is_empty(), "{args:?}");
            assert!(stderr.contains(code), "{args:?} -> {stderr}");
        }
    }

    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    #[test]
    fn provision_stdout_marks_sample_edge_and_hard_status_expiry() {
        let out = provision_stdout(
            std::path::Path::new("/tmp/lab/core.toml"),
            std::path::Path::new("/tmp/lab/edge.toml"),
            std::path::Path::new("/tmp/lab-state"),
            std::path::Path::new("/tmp/lab"),
            72,
        );
        assert!(out.contains("edge-sample=/tmp/lab/edge.toml"), "{out}");
        assert!(out.contains("not an admission record"), "{out}");
        assert!(out.contains("status-snapshot-hard-expiry="), "{out}");
        assert!(out.contains("renew-status=boreas config renew-status"), "{out}");
        assert!(out.contains("NOT installed by this command"), "{out}");
        // The historical unqualified edge= key must not return (P2-4).
        assert!(!out.lines().any(|l| l.starts_with("edge=")), "{out}");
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
