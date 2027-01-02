#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Strict argument parsing for the Next `boreas` subcommands.
//!
//! This module is a pure parsing layer: it validates arguments and builds
//! typed argument structs, but never performs network I/O, file I/O, or any
//! other side effect.  The caller (`main.rs`) may call [`parse_next_cli`]
//! first; a `NOT_NEXT_COMMAND` error means the arguments do not belong to
//! any Next subcommand and should fall through to the existing v4 logic.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::str::FromStr;

/// Sentinel error returned when `args` belongs to none of the Next commands.
pub const NOT_NEXT_COMMAND: &str = "NOT_NEXT_COMMAND";

#[derive(Clone, Debug, Eq, PartialEq, Copy, Hash)]
pub enum InviteMode {
    Dynamic,
    Static,
    Group,
}

impl InviteMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            InviteMode::Dynamic => "dynamic",
            InviteMode::Static => "static",
            InviteMode::Group => "group",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Copy, Hash)]
pub enum RevokeKind {
    Access,
    Identity,
}

impl RevokeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RevokeKind::Access => "access",
            RevokeKind::Identity => "identity",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteCreateArgs {
    pub core_config: PathBuf,
    pub max_uses: u32,
    pub ttl_hours: u64,
    /// Canonical `a.b.c.d/32` form; only present for static mode.
    pub address: Option<String>,
    pub label: Option<String>,
    pub mode: InviteMode,
    pub recovery_hours: u64,
    /// Optional directory holding `root-keys/` and `ia-keys/` (defaults to
    /// the Core TOML's directory).
    pub signing_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteListArgs {
    pub core_config: PathBuf,
    pub json: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteRevokeArgs {
    pub core_config: PathBuf,
    /// Normalised to lowercase.
    pub id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollCliArgs {
    pub url: String,
    pub output: PathBuf,
    pub force: bool,
    pub start: bool,
    pub state_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokeStartArgs {
    pub core_config: PathBuf,
    pub device_id: Option<u16>,
    /// Normalised to lowercase when present.
    pub session: Option<String>,
    pub kind: RevokeKind,
    pub signing_dir: Option<PathBuf>,
    pub reason: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokeStatusArgs {
    pub core: PathBuf,
    /// Normalised to lowercase.
    pub event_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NextCliCommand {
    InviteCreate(InviteCreateArgs),
    InviteList(InviteListArgs),
    InviteRevoke(InviteRevokeArgs),
    Enroll(EnrollCliArgs),
    RevokeStart(RevokeStartArgs),
    RevokeStatus(RevokeStatusArgs),
    MigrateInspect { source: PathBuf },
    MigratePlan { source: PathBuf, out_dir: PathBuf },
}

// ---------------------------------------------------------------------------
// Small generic flag iterator
// ---------------------------------------------------------------------------

struct FlagSpec {
    name: &'static str,
    takes_value: bool,
}

const fn value_flag(name: &'static str) -> FlagSpec {
    FlagSpec { name, takes_value: true }
}

const fn bool_flag(name: &'static str) -> FlagSpec {
    FlagSpec { name, takes_value: false }
}

#[derive(Default)]
struct Parsed {
    positionals: Vec<String>,
    /// `Some(Some(value))` for value flags, `Some(None)` for bool flags.
    values: HashMap<String, Option<String>>,
}

impl Parsed {
    fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(|v| v.as_deref())
    }
}

/// Parse `tokens` against `specs`, supporting both `--flag value` and
/// `--flag=value`.  Rejects unknown flags, duplicated flags, boolean flags
/// given a value, and value flags missing their value.
fn parse_tokens(tokens: &[String], specs: &[FlagSpec]) -> Result<Parsed, String> {
    let mut parsed = Parsed::default();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            // Everything after `--` is positional.
            parsed.positionals.extend(tokens[i + 1..].iter().cloned());
            break;
        }
        if tok.len() > 2 && tok.starts_with("--") {
            let body = &tok[2..];
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let spec = specs
                .iter()
                .find(|s| s.name == name)
                .ok_or_else(|| format!("unknown flag: --{name}"))?;
            if parsed.values.contains_key(name) {
                return Err(format!("duplicate flag: --{name}"));
            }
            if spec.takes_value {
                let value = match inline {
                    Some(v) => {
                        if v.is_empty() {
                            return Err(format!("missing value for --{name}"));
                        }
                        v
                    }
                    None => {
                        i += 1;
                        let next = tokens
                            .get(i)
                            .ok_or_else(|| format!("missing value for --{name}"))?;
                        next.clone()
                    }
                };
                parsed.values.insert(name.to_string(), Some(value));
            } else {
                if inline.is_some() {
                    return Err(format!("flag --{name} does not take a value"));
                }
                parsed.values.insert(name.to_string(), None);
            }
        } else if tok.len() > 1 && tok.starts_with('-') {
            return Err(format!("unknown flag: {tok}"));
        } else {
            parsed.positionals.push(tok.clone());
        }
        i += 1;
    }
    Ok(parsed)
}

fn expect_positionals<'a>(parsed: &'a Parsed, count: usize, usage: &str) -> Result<&'a [String], String> {
    if parsed.positionals.len() != count {
        return Err(format!(
            "expected {count} positional argument(s), got {}: {usage}",
            parsed.positionals.len()
        ));
    }
    for p in &parsed.positionals {
        if p.is_empty() {
            return Err(format!("empty positional argument: {usage}"));
        }
    }
    Ok(&parsed.positionals)
}

fn non_empty_path(raw: &str, what: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    Ok(PathBuf::from(raw))
}

/// Strict unsigned decimal: digits only (rejects sign, spaces, overflow
/// is checked by the later parse), then range-checked to `min..=max`.
fn parse_ranged_u64(raw: &str, flag: &str, min: u64, max: u64) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{flag} must be an unsigned integer, got {raw:?}"));
    }
    let value: u64 = raw
        .parse()
        .map_err(|_| format!("{flag} is out of range: {raw:?}"))?;
    if value < min || value > max {
        return Err(format!("{flag} must be in {min}..={max}, got {value}"));
    }
    Ok(value)
}

fn parse_hex32(raw: &str, flag: &str) -> Result<String, String> {
    if raw.len() != 32 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{flag} must be exactly 32 hex characters"));
    }
    Ok(raw.to_ascii_lowercase())
}

fn parse_ipv4_32(raw: &str, flag: &str) -> Result<String, String> {
    let ip_part = raw
        .strip_suffix("/32")
        .ok_or_else(|| format!("{flag} must be an IPv4 address with /32 prefix, got {raw:?}"))?;
    if ip_part.is_empty() || ip_part.contains('/') {
        return Err(format!("{flag} must be an IPv4 address with /32 prefix, got {raw:?}"));
    }
    let ip = Ipv4Addr::from_str(ip_part)
        .map_err(|_| format!("{flag} must be a valid IPv4 address with /32 prefix, got {raw:?}"))?;
    Ok(format!("{ip}/32"))
}

fn validate_label(raw: &str) -> Result<String, String> {
    if raw.chars().count() > 64 {
        return Err("--label must be at most 64 characters".to_string());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("--label must not contain control characters".to_string());
    }
    Ok(raw.to_string())
}

// ---------------------------------------------------------------------------
// Subcommand parsers (tokens after the subcommand words)
// ---------------------------------------------------------------------------

fn parse_invite_create(tokens: &[String]) -> Result<NextCliCommand, String> {
    let parsed = parse_tokens(
        tokens,
        &[
            value_flag("max-uses"),
            value_flag("ttl-hours"),
            value_flag("mode"),
            value_flag("address"),
            value_flag("label"),
            value_flag("recovery-hours"),
            value_flag("signing-dir"),
        ],
    )?;
    let pos = expect_positionals(&parsed, 1, "boreas invite create <core-config.toml>")?;
    let core_config = non_empty_path(&pos[0], "core-config")?;

    let max_uses = match parsed.get("max-uses") {
        Some(v) => parse_ranged_u64(v, "--max-uses", 1, 10_000)? as u32,
        None => 1,
    };
    let ttl_hours = match parsed.get("ttl-hours") {
        Some(v) => parse_ranged_u64(v, "--ttl-hours", 1, 87_600)?,
        None => 24,
    };
    let mode = match parsed.get("mode") {
        Some("dynamic") => InviteMode::Dynamic,
        Some("static") => InviteMode::Static,
        Some("group") => InviteMode::Group,
        Some(other) => {
            return Err(format!("--mode must be dynamic, static or group, got {other:?}"));
        }
        None => InviteMode::Dynamic,
    };
    let address = match parsed.get("address") {
        Some(v) => Some(parse_ipv4_32(v, "--address")?),
        None => None,
    };
    match (mode, &address) {
        (InviteMode::Static, None) => {
            return Err("--mode static requires --address <ipv4/32>".to_string());
        }
        (InviteMode::Dynamic, Some(_)) | (InviteMode::Group, Some(_)) => {
            return Err("--address is only allowed with --mode static".to_string());
        }
        _ => {}
    }
    let label = match parsed.get("label") {
        Some(v) => Some(validate_label(v)?),
        None => None,
    };
    let recovery_hours = match parsed.get("recovery-hours") {
        Some(v) => parse_ranged_u64(v, "--recovery-hours", 1, 87_600)?,
        None => 6,
    };
    if recovery_hours > ttl_hours {
        return Err(format!(
            "--recovery-hours ({recovery_hours}) must not exceed --ttl-hours ({ttl_hours})"
        ));
    }

    Ok(NextCliCommand::InviteCreate(InviteCreateArgs {
        core_config,
        max_uses,
        ttl_hours,
        address,
        label,
        mode,
        recovery_hours,
        signing_dir: parsed.get("signing-dir").map(|v| non_empty_path(v, "signing-dir")).transpose()?,
    }))
}

fn parse_invite_list(tokens: &[String]) -> Result<NextCliCommand, String> {
    let parsed = parse_tokens(tokens, &[bool_flag("json")])?;
    let pos = expect_positionals(&parsed, 1, "boreas invite list <core-config.toml>")?;
    Ok(NextCliCommand::InviteList(InviteListArgs {
        core_config: non_empty_path(&pos[0], "core-config")?,
        json: parsed.has("json"),
    }))
}

fn parse_invite_revoke(tokens: &[String]) -> Result<NextCliCommand, String> {
    let parsed = parse_tokens(tokens, &[value_flag("id")])?;
    let pos = expect_positionals(&parsed, 1, "boreas invite revoke <core-config.toml> --id <32hex>")?;
    let raw_id = parsed
        .get("id")
        .ok_or_else(|| "invite revoke requires --id <32hex>".to_string())?;
    let id = parse_hex32(raw_id, "--id")?;
    Ok(NextCliCommand::InviteRevoke(InviteRevokeArgs {
        core_config: non_empty_path(&pos[0], "core-config")?,
        id,
    }))
}

fn parse_enroll(tokens: &[String]) -> Result<NextCliCommand, String> {
    let parsed = parse_tokens(
        tokens,
        &[
            value_flag("output"),
            bool_flag("force"),
            bool_flag("start"),
            value_flag("state-dir"),
        ],
    )?;
    let pos = expect_positionals(&parsed, 1, "boreas enroll <boreas-enroll://...>")?;
    let url = pos[0].clone();
    let rest = url.strip_prefix("boreas-enroll://").ok_or_else(|| {
        "enroll link must start with boreas-enroll://".to_string()
    })?;
    if rest.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("enroll link must start with boreas-enroll:// followed by a non-empty link body".to_string());
    }
    let output = match parsed.get("output") {
        Some(v) => non_empty_path(v, "--output")?,
        None => PathBuf::from("boreas-edge.toml"),
    };
    let state_dir = match parsed.get("state-dir") {
        Some(v) => Some(non_empty_path(v, "--state-dir")?),
        None => None,
    };
    Ok(NextCliCommand::Enroll(EnrollCliArgs {
        url,
        output,
        force: parsed.has("force"),
        start: parsed.has("start"),
        state_dir,
    }))
}

fn parse_revoke_start(tokens: &[String]) -> Result<NextCliCommand, String> {
    let parsed = parse_tokens(
        tokens,
        &[
            value_flag("device-id"),
            value_flag("session"),
            value_flag("kind"),
            value_flag("signing-dir"),
            value_flag("reason"),
        ],
    )?;
    let pos = expect_positionals(
        &parsed,
        1,
        "boreas revoke <core-config.toml> (--device-id <u16> | --session <32hex>) --kind <access|identity>",
    )?;
    let core_config = non_empty_path(&pos[0], "core-config")?;

    let device_id = match parsed.get("device-id") {
        Some(v) => Some(parse_ranged_u64(v, "--device-id", 1, 65_535)? as u16),
        None => None,
    };
    let session = match parsed.get("session") {
        Some(v) => Some(parse_hex32(v, "--session")?),
        None => None,
    };
    match (device_id, &session) {
        (Some(_), Some(_)) => {
            return Err("revoke: --device-id and --session are mutually exclusive".to_string());
        }
        (None, None) => {
            return Err("revoke requires exactly one of --device-id <u16> or --session <32hex>".to_string());
        }
        _ => {}
    }

    let kind = match parsed.get("kind") {
        Some("access") => RevokeKind::Access,
        Some("identity") => RevokeKind::Identity,
        Some(other) => {
            return Err(format!("--kind must be access or identity, got {other:?}"));
        }
        None => {
            return Err("revoke requires an explicit --kind <access|identity>".to_string());
        }
    };

    let reason = match parsed.get("reason") {
        Some(v) => parse_ranged_u64(v, "--reason", 0, 255)? as u8,
        None => 0,
    };
    let signing_dir = match parsed.get("signing-dir") {
        Some(v) => Some(non_empty_path(v, "--signing-dir")?),
        None => None,
    };

    Ok(NextCliCommand::RevokeStart(RevokeStartArgs {
        core_config,
        device_id,
        session,
        kind,
        signing_dir,
        reason,
    }))
}

fn parse_revoke_status(tokens: &[String]) -> Result<NextCliCommand, String> {
    let parsed = parse_tokens(tokens, &[value_flag("core"), value_flag("event-id")])?;
    expect_positionals(&parsed, 0, "boreas revoke status --core <core-config.toml> --event-id <32hex>")?;
    let raw_core = parsed
        .get("core")
        .ok_or_else(|| "revoke status requires --core <core-config.toml>".to_string())?;
    let core = non_empty_path(raw_core, "--core")?;
    let raw_event = parsed
        .get("event-id")
        .ok_or_else(|| "revoke status requires --event-id <32hex>".to_string())?;
    let event_id = parse_hex32(raw_event, "--event-id")?;
    Ok(NextCliCommand::RevokeStatus(RevokeStatusArgs { core, event_id }))
}

fn parse_migrate(tokens: &[String]) -> Result<NextCliCommand, String> {
    let (sub, rest) = tokens
        .split_first()
        .ok_or_else(|| "migrate requires a subcommand: inspect or plan".to_string())?;
    match sub.as_str() {
        "inspect" => {
            let parsed = parse_tokens(rest, &[])?;
            let pos = expect_positionals(&parsed, 1, "boreas migrate inspect <old-config-or-dir>")?;
            Ok(NextCliCommand::MigrateInspect {
                source: non_empty_path(&pos[0], "source")?,
            })
        }
        "plan" => {
            let parsed = parse_tokens(rest, &[value_flag("out-dir")])?;
            let pos = expect_positionals(
                &parsed,
                1,
                "boreas migrate plan <old-config-or-dir> --out-dir <dir>",
            )?;
            let raw_out = parsed
                .get("out-dir")
                .ok_or_else(|| "migrate plan requires an explicit --out-dir <dir>".to_string())?;
            Ok(NextCliCommand::MigratePlan {
                source: non_empty_path(&pos[0], "source")?,
                out_dir: non_empty_path(raw_out, "--out-dir")?,
            })
        }
        other => Err(format!("unknown migrate subcommand: {other} (expected inspect or plan)")),
    }
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Parse the full argument slice excluding the program name, e.g.
/// `["invite", "create", "/etc/boreas/core.toml", "--max-uses", "5"]`.
///
/// If `args` is not one of the Next subcommands, returns
/// `Err("NOT_NEXT_COMMAND")` so the caller can fall through to legacy logic.
pub fn parse_next_cli(args: &[String]) -> Result<NextCliCommand, String> {
    let Some(first) = args.first() else {
        return Err(NOT_NEXT_COMMAND.to_string());
    };
    match first.as_str() {
        "invite" => {
            let (sub, rest) = args[1..]
                .split_first()
                .ok_or_else(|| "invite requires a subcommand: create, list or revoke".to_string())?;
            match sub.as_str() {
                "create" => parse_invite_create(rest),
                "list" => parse_invite_list(rest),
                "revoke" => parse_invite_revoke(rest),
                other => Err(format!("unknown invite subcommand: {other} (expected create, list or revoke)")),
            }
        }
        "enroll" => parse_enroll(&args[1..]),
        "revoke" => {
            if args.get(1).map(|s| s.as_str()) == Some("status") {
                parse_revoke_status(&args[2..])
            } else {
                parse_revoke_start(&args[1..])
            }
        }
        "migrate" => parse_migrate(&args[1..]),
        _ => Err(NOT_NEXT_COMMAND.to_string()),
    }
}

pub fn next_cli_help() -> &'static str {
    "boreas Next subcommands:\n\
     \n\
     invite create <core-config.toml> [--max-uses <u32>] [--ttl-hours <u64>] [--mode <dynamic|static|group>] [--address <ipv4/32>] [--signing-dir <dir>] [--label <string>] [--recovery-hours <u64>]\n\
     \x20 invite create issues an enrollment invitation. Defaults: --max-uses 1 (range 1..=10000), --ttl-hours 24 (range 1..=87600), --mode dynamic, --recovery-hours 6 (must be <= --ttl-hours). --address is required with --mode static and forbidden otherwise; it must be a valid IPv4 address with a /32 prefix (allowed on both static-only and dynamic Cores). --mode dynamic requires a Core with a dynamic pool. --signing-dir overrides the directory holding root-keys/ and ia-keys/ (defaults to the Core TOML directory). --label is at most 64 characters with no control characters.\n\
     invite list <core-config.toml> [--json]\n\
     \x20 invite list lists outstanding invitations for the given core config.\n\
     invite revoke <core-config.toml> --id <32hex>\n\
     \x20 invite revoke revokes one invitation by its 32-character hex id.\n\
     enroll <boreas-enroll://...> [--output <path>] [--force] [--start] [--state-dir <path>]\n\
     \x20 enroll consumes an enrollment link (must start with boreas-enroll://). Default --output is boreas-edge.toml. --force allows overwriting an existing output file. --start launches the enrolled config after writing it. --state-dir selects the private in-flight transaction directory.\n\
     revoke <core-config.toml> (--device-id <u16> | --session <32hex>) --kind <access|identity> [--signing-dir <dir>] [--reason <u8>]\n\
     \x20 revoke starts a device/session revocation. Exactly one of --device-id (range 1..=65535) or --session must be given. --kind is required and has no default. --reason defaults to 0.\n\
     revoke status --core <core-config.toml> --event-id <32hex>\n\
     \x20 revoke status reports the per-core acknowledgement state of a revocation event.\n\
     migrate inspect <old-config-or-dir>\n\
     \x20 migrate inspect reads an old config or directory and reports what would be migrated.\n\
     migrate plan <old-config-or-dir> --out-dir <dir>\n\
     \x20 migrate plan writes a migration plan into the explicitly given --out-dir (required).\n\
     \n\
     All value flags accept both --flag value and --flag=value forms.\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const HEX32_LOWER: &str = "0123456789abcdef0123456789abcdef";
    const HEX32_UPPER: &str = "0123456789ABCDEF0123456789ABCDEF";

    // -- invite create ----------------------------------------------------

    #[test]
    fn invite_create_defaults() {
        let cmd = parse_next_cli(&args(&["invite", "create", "/etc/boreas/core.toml"])).unwrap();
        assert_eq!(
            cmd,
            NextCliCommand::InviteCreate(InviteCreateArgs {
                core_config: PathBuf::from("/etc/boreas/core.toml"),
                max_uses: 1,
                ttl_hours: 24,
                address: None,
                label: None,
                mode: InviteMode::Dynamic,
                recovery_hours: 6,
                signing_dir: None,
            })
        );
    }

    #[test]
    fn invite_create_all_flags_separate_form() {
        let cmd = parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--max-uses", "5", "--ttl-hours", "48", "--mode",
            "group", "--label", "edge-01", "--recovery-hours", "12",
        ]))
        .unwrap();
        let NextCliCommand::InviteCreate(a) = cmd else { panic!("wrong variant") };
        assert_eq!(a.max_uses, 5);
        assert_eq!(a.ttl_hours, 48);
        assert_eq!(a.mode, InviteMode::Group);
        assert_eq!(a.label.as_deref(), Some("edge-01"));
        assert_eq!(a.recovery_hours, 12);
        assert_eq!(a.address, None);
    }

    #[test]
    fn invite_create_equals_form_matches_separate_form() {
        let sep = parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--max-uses", "5", "--ttl-hours", "48", "--mode",
            "static", "--address", "10.0.0.5/32", "--recovery-hours", "48",
        ]))
        .unwrap();
        let eq = parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--max-uses=5", "--ttl-hours=48", "--mode=static",
            "--address=10.0.0.5/32", "--recovery-hours=48",
        ]))
        .unwrap();
        assert_eq!(sep, eq);
        let NextCliCommand::InviteCreate(a) = eq else { panic!("wrong variant") };
        assert_eq!(a.address.as_deref(), Some("10.0.0.5/32"));
    }

    #[test]
    fn invite_create_flags_may_precede_positional() {
        let cmd = parse_next_cli(&args(&["invite", "create", "--max-uses", "3", "core.toml"])).unwrap();
        let NextCliCommand::InviteCreate(a) = cmd else { panic!("wrong variant") };
        assert_eq!(a.max_uses, 3);
        assert_eq!(a.core_config, PathBuf::from("core.toml"));
    }

    #[test]
    fn invite_create_static_without_address_rejected() {
        let err = parse_next_cli(&args(&["invite", "create", "core.toml", "--mode", "static"])).unwrap_err();
        assert!(err.contains("--address"), "err={err}");
    }

    #[test]
    fn invite_create_dynamic_or_group_with_address_rejected() {
        // dynamic is the default mode.
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--address", "10.0.0.5/32"])).is_err());
        assert!(parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--mode", "dynamic", "--address", "10.0.0.5/32"
        ]))
        .is_err());
        assert!(parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--mode", "group", "--address", "10.0.0.5/32"
        ]))
        .is_err());
    }

    #[test]
    fn invite_create_bad_address_rejected() {
        for bad in ["10.0.0.5", "10.0.0.5/24", "999.0.0.5/32", "10.0.0/32", "10.0.0.5/32/1", "/32"] {
            let err = parse_next_cli(&args(&[
                "invite", "create", "core.toml", "--mode", "static", "--address", bad,
            ]))
            .unwrap_err();
            assert!(err.contains("--address"), "bad={bad} err={err}");
        }
    }

    #[test]
    fn invite_create_numeric_bounds_enforced() {
        for bad_args in [
            vec!["invite", "create", "core.toml", "--max-uses", "0"],
            vec!["invite", "create", "core.toml", "--max-uses", "10001"],
            vec!["invite", "create", "core.toml", "--max-uses", "-1"],
            vec!["invite", "create", "core.toml", "--max-uses", "abc"],
            vec!["invite", "create", "core.toml", "--max-uses", "99999999999999999999999999"],
            vec!["invite", "create", "core.toml", "--ttl-hours", "0"],
            vec!["invite", "create", "core.toml", "--ttl-hours", "87601"],
            vec!["invite", "create", "core.toml", "--recovery-hours", "0"],
        ] {
            let argv: Vec<String> = bad_args.iter().map(|s| s.to_string()).collect();
            assert!(parse_next_cli(&argv).is_err(), "should reject: {argv:?}");
        }
        // Upper bounds themselves are accepted.
        assert!(parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--max-uses", "10000", "--ttl-hours", "87600",
            "--recovery-hours", "87600"
        ]))
        .is_ok());
    }

    #[test]
    fn invite_create_recovery_must_not_exceed_ttl() {
        let err = parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--ttl-hours", "10", "--recovery-hours", "11"
        ]))
        .unwrap_err();
        assert!(err.contains("--recovery-hours"), "err={err}");
        // Default recovery (6) exceeding a tiny explicit TTL is also rejected.
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--ttl-hours", "2"])).is_err());
    }

    #[test]
    fn invite_create_label_validation() {
        let too_long = "x".repeat(65);
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--label", &too_long])).is_err());
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--label", "bad\tlabel"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--label", "bad\nlabel"])).is_err());
        // 64 multibyte characters are within the character (not byte) limit.
        let ok64 = "é".repeat(64);
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--label", &ok64])).is_ok());
        let bad65 = "é".repeat(65);
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--label", &bad65])).is_err());
    }

    #[test]
    fn invite_create_invalid_mode_rejected() {
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--mode", "forever"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--mode", "Static"])).is_err());
    }

    #[test]
    fn duplicate_flag_rejected() {
        // Mixed `=` and separate forms still count as duplicates.
        let err = parse_next_cli(&args(&[
            "invite", "create", "core.toml", "--max-uses", "5", "--max-uses=6"
        ]))
        .unwrap_err();
        assert!(err.contains("duplicate"), "err={err}");
        // Duplicate bool flag.
        assert!(parse_next_cli(&args(&["invite", "list", "core.toml", "--json", "--json"])).is_err());
    }

    #[test]
    fn unknown_flag_missing_value_and_extra_positional_rejected() {
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--bogus", "1"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--max-uses"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "extra"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "create"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "create", "core.toml", "--max-uses="])).is_err());
        // Bool flag given a value via `=`.
        assert!(parse_next_cli(&args(&["invite", "list", "core.toml", "--json=true"])).is_err());
    }

    // -- invite list / revoke ----------------------------------------------

    #[test]
    fn invite_list_parses_with_and_without_json() {
        let plain = parse_next_cli(&args(&["invite", "list", "core.toml"])).unwrap();
        assert_eq!(
            plain,
            NextCliCommand::InviteList(InviteListArgs { core_config: PathBuf::from("core.toml"), json: false })
        );
        let json = parse_next_cli(&args(&["invite", "list", "core.toml", "--json"])).unwrap();
        assert_eq!(
            json,
            NextCliCommand::InviteList(InviteListArgs { core_config: PathBuf::from("core.toml"), json: true })
        );
        assert!(parse_next_cli(&args(&["invite", "list"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "list", "core.toml", "extra"])).is_err());
    }

    #[test]
    fn invite_revoke_normalizes_hex_id() {
        let cmd = parse_next_cli(&args(&["invite", "revoke", "core.toml", "--id", HEX32_UPPER])).unwrap();
        assert_eq!(
            cmd,
            NextCliCommand::InviteRevoke(InviteRevokeArgs {
                core_config: PathBuf::from("core.toml"),
                id: HEX32_LOWER.to_string(),
            })
        );
        // `=` form.
        let eq = format!("--id={HEX32_UPPER}");
        assert!(parse_next_cli(&args(&["invite", "revoke", "core.toml", &eq])).is_ok());
    }

    #[test]
    fn invite_revoke_bad_id_rejected() {
        assert!(parse_next_cli(&args(&["invite", "revoke", "core.toml"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "revoke", "core.toml", "--id", "abcd"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "revoke", "core.toml", "--id", "0123456789abcdef0123456789abcdeg"])).is_err());
        assert!(parse_next_cli(&args(&["invite", "revoke", "core.toml", "--id", "0123456789abcdef0123456789abcdef00"])).is_err());
    }

    // -- enroll --------------------------------------------------------------

    #[test]
    fn enroll_defaults() {
        let cmd = parse_next_cli(&args(&["enroll", "boreas-enroll://link-body"])).unwrap();
        assert_eq!(
            cmd,
            NextCliCommand::Enroll(EnrollCliArgs {
                url: "boreas-enroll://link-body".to_string(),
                output: PathBuf::from("boreas-edge.toml"),
                force: false,
                start: false,
                state_dir: None,
            })
        );
    }

    #[test]
    fn enroll_all_flags_equals_form() {
        let cmd = parse_next_cli(&args(&[
            "enroll", "boreas-enroll://abc", "--output=edge.toml", "--force", "--start",
            "--state-dir=/tmp/state",
        ]))
        .unwrap();
        let NextCliCommand::Enroll(a) = cmd else { panic!("wrong variant") };
        assert_eq!(a.output, PathBuf::from("edge.toml"));
        assert!(a.force);
        assert!(a.start);
        assert_eq!(a.state_dir, Some(PathBuf::from("/tmp/state")));
    }

    #[test]
    fn enroll_rejects_non_enroll_link() {
        assert!(parse_next_cli(&args(&["enroll", "https://example.invalid/x"])).is_err());
        assert!(parse_next_cli(&args(&["enroll", "boreas-enroll://"])).is_err());
        assert!(parse_next_cli(&args(&["enroll", "boreas-enroll:/one-slash"])).is_err());
        assert!(parse_next_cli(&args(&["enroll"])).is_err());
        assert!(parse_next_cli(&args(&["enroll", "boreas-enroll://x", "extra"])).is_err());
        assert!(parse_next_cli(&args(&["enroll", "boreas-enroll://x", "--output"])).is_err());
    }

    // -- revoke ----------------------------------------------------------------

    #[test]
    fn revoke_start_by_device_id() {
        let cmd = parse_next_cli(&args(&[
            "revoke", "core.toml", "--device-id", "7", "--kind", "access"
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            NextCliCommand::RevokeStart(RevokeStartArgs {
                core_config: PathBuf::from("core.toml"),
                device_id: Some(7),
                session: None,
                kind: RevokeKind::Access,
                signing_dir: None,
                reason: 0,
            })
        );
    }

    #[test]
    fn revoke_start_by_session_with_signing_dir_and_reason() {
        let cmd = parse_next_cli(&args(&[
            "revoke", "core.toml", "--session", HEX32_UPPER, "--kind=identity",
            "--signing-dir", "/keys", "--reason", "3",
        ]))
        .unwrap();
        let NextCliCommand::RevokeStart(a) = cmd else { panic!("wrong variant") };
        assert_eq!(a.device_id, None);
        assert_eq!(a.session.as_deref(), Some(HEX32_LOWER));
        assert_eq!(a.kind, RevokeKind::Identity);
        assert_eq!(a.signing_dir, Some(PathBuf::from("/keys")));
        assert_eq!(a.reason, 3);
    }

    #[test]
    fn revoke_start_requires_kind() {
        let err = parse_next_cli(&args(&["revoke", "core.toml", "--device-id", "7"])).unwrap_err();
        assert!(err.contains("--kind"), "err={err}");
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--device-id", "7", "--kind", "bogus"])).is_err());
    }

    #[test]
    fn revoke_start_device_and_session_mutually_exclusive() {
        assert!(parse_next_cli(&args(&[
            "revoke", "core.toml", "--device-id", "7", "--session", HEX32_LOWER, "--kind", "access"
        ]))
        .is_err());
        // Neither given.
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--kind", "access"])).is_err());
    }

    #[test]
    fn revoke_start_numeric_bounds() {
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--device-id", "0", "--kind", "access"])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--device-id", "65536", "--kind", "access"])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--device-id", "65535", "--kind", "access"])).is_ok());
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--device-id", "1", "--kind", "access", "--reason", "256"])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--device-id", "1", "--kind", "access", "--reason", "-1"])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "core.toml", "--session", "xyz", "--kind", "access"])).is_err());
    }

    #[test]
    fn revoke_status_parses() {
        let cmd = parse_next_cli(&args(&[
            "revoke", "status", "--core", "core.toml", "--event-id", HEX32_UPPER
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            NextCliCommand::RevokeStatus(RevokeStatusArgs {
                core: PathBuf::from("core.toml"),
                event_id: HEX32_LOWER.to_string(),
            })
        );
        // `=` form and flag order swapped.
        assert!(parse_next_cli(&args(&[
            "revoke", "status", &format!("--event-id={HEX32_LOWER}"), "--core=core.toml"
        ]))
        .is_ok());
    }

    #[test]
    fn revoke_status_missing_fields_rejected() {
        assert!(parse_next_cli(&args(&["revoke", "status", "--event-id", HEX32_LOWER])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "status", "--core", "core.toml"])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "status"])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "status", "--core", "core.toml", "--event-id", "short"])).is_err());
        assert!(parse_next_cli(&args(&["revoke", "status", "--core", "core.toml", "--event-id", HEX32_LOWER, "extra"])).is_err());
    }

    // -- migrate -----------------------------------------------------------------

    #[test]
    fn migrate_inspect_parses() {
        let cmd = parse_next_cli(&args(&["migrate", "inspect", "/old/dir"])).unwrap();
        assert_eq!(
            cmd,
            NextCliCommand::MigrateInspect { source: PathBuf::from("/old/dir") }
        );
        assert!(parse_next_cli(&args(&["migrate", "inspect"])).is_err());
        assert!(parse_next_cli(&args(&["migrate", "inspect", "/old", "extra"])).is_err());
        assert!(parse_next_cli(&args(&["migrate", "inspect", "/old", "--bogus"])).is_err());
    }

    #[test]
    fn migrate_plan_requires_out_dir() {
        let cmd = parse_next_cli(&args(&["migrate", "plan", "/old", "--out-dir", "/new"])).unwrap();
        assert_eq!(
            cmd,
            NextCliCommand::MigratePlan {
                source: PathBuf::from("/old"),
                out_dir: PathBuf::from("/new"),
            }
        );
        assert!(parse_next_cli(&args(&["migrate", "plan", "/old", "--out-dir=/new"])).is_ok());
        let err = parse_next_cli(&args(&["migrate", "plan", "/old"])).unwrap_err();
        assert!(err.contains("--out-dir"), "err={err}");
        assert!(parse_next_cli(&args(&["migrate"])).is_err());
        assert!(parse_next_cli(&args(&["migrate", "bogus", "/old"])).is_err());
    }

    // -- fallthrough & help --------------------------------------------------------

    #[test]
    fn non_next_commands_return_not_next_command() {
        for argv in [
            args(&[]),
            args(&["/etc/boreas/core.toml"]),
            args(&["--help"]),
            args(&["serve", "--config", "core.toml"]),
            args(&["enrollx", "boreas-enroll://x"]),
            args(&["migratex", "inspect", "/old"]),
        ] {
            assert_eq!(parse_next_cli(&argv), Err("NOT_NEXT_COMMAND".to_string()), "argv={argv:?}");
        }
    }

    #[test]
    fn malformed_next_subcommands_do_not_fall_through() {
        // Recognised Next verbs with a bogus/missing sub-subcommand are usage
        // errors, not NOT_NEXT_COMMAND fallthrough.
        for argv in [
            args(&["invite"]),
            args(&["invite", "bogus", "core.toml"]),
            args(&["migrate"]),
            args(&["migrate", "bogus", "/old"]),
        ] {
            let err = parse_next_cli(&argv).unwrap_err();
            assert_ne!(err, "NOT_NEXT_COMMAND", "argv={argv:?}");
        }
    }

    #[test]
    fn help_lists_all_main_commands_without_secrets() {
        let help = next_cli_help();
        for needle in [
            "invite create",
            "invite list",
            "invite revoke",
            "enroll",
            "revoke",
            "revoke status",
            "migrate",
            "migrate inspect",
            "migrate plan",
        ] {
            assert!(help.contains(needle), "help missing {needle:?}");
        }
        // No credential-shaped material in the help text.
        for forbidden in ["BEGIN ", "password", "secret=", "token=", "sk-", "api_key", "api-key"] {
            assert!(!help.to_ascii_lowercase().contains(forbidden), "help leaks {forbidden:?}");
        }
    }
}