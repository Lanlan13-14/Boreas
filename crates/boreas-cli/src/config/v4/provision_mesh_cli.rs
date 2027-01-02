//! Native v4 multi-Core (`provision-mesh`) operator command.
//!
//! ONE shared NetworkRoot + IdentityAuthority for 2..=MAX_MESH_CORES Cores (the
//! `control_provision::provision_multi_core` joint path). This is the ONLY
//! multi-Core provisioning surface: it never uses the retired v3 PKI flow.
//!
//! Safety contract:
//! * Every Core gets a unique state dir
//!   `/var/lib/boreas/v4/<net-hex>/core/core-<id>` and its document carries
//!   `instance = "core-<id>"` so `StateRoot::derive` lands exactly there.
//!   Production accepts ONLY `--state-base /var/lib/boreas` (the runtime's
//!   `INSTALL_BASE`): any other base would generate documents the runtime
//!   cannot run. Internal tests bypass the parser with `MeshArgs` directly
//!   and are NOT production-runnable evidence.
//! * `[business]` RouteGrant + ACL is added to every generated Core/Edge
//!   document (see `business_block`): the grant subject is the paired
//!   bootstrap Edge's `slot.device_id` on both documents. On the Edge
//!   this is the self-bound subject; on the Core it names that Edge for
//!   policy fallback (a Core never presents the Edge grant as its own).
//! * Refuses BEFORE generating keys or writing anything when any target
//!   `manifest.checkpoint` (or its `.lock`/`.staging` sidecars) already
//!   exists: existing files mean foreign/live runtime state, which this
//!   command must never overwrite. `--force` replaces only freshly written
//!   output documents/keys; it never touches checkpoints.
//! * Every rendered Core AND paired-Edge document is re-loaded through the
//!   real `load::runtime_from_text` and `Material::provision(now_us)`
//!   self-verification (role-checked) before anything is written.
//! * Output-path preflight is PURE (creates nothing) and runs BEFORE
//!   `provision_multi_core` and before any state dir is created, so a
//!   bad output path leaves no pinned checkpoint behind.
//! * Output writes are symlink-safe and staged: all target paths (out-dir,
//!   key dirs, every doc/key file) are preflighted for symlink/non-regular
//!   hazards, then written into a fresh sibling staging dir and atomically
//!   renamed per-file into place, so `--force` can never truncate through a
//!   symlink and a mid-write failure never leaves a half-written live doc.
//! * Joint relay grants are already embedded by `provision_multi_core` in
//!   each Core's `[core.control]`; this module never appends a second copy.
//!
//! Limits: `--limits-sessions`, `--limits-streams-per-session` and
//! `--limits-buffer-bytes` are validated against the model bounds and
//! rendered verbatim into each Core document's `[limits]` table; all three
//! are enforced at runtime (`sessions` at admission before ATTACH,
//! `streams-per-session` and `buffer-bytes` via negotiated HELLO windows).

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use super::{
    control_provision::{
        DynamicLeasePolicy, Entrance, MultiCoreSpec, ProvisionedMultiCore,
        dynamic_edge_device_identity, gen_mldsa65, issue_edge_bootstrap_slot,
        provision_multi_core, render_core_toml, render_edge_toml, sig_compact,
    },
    load,
    model::{Limits, Role, BUFFER_BYTES_MAX, BUFFER_BYTES_MIN, SESSIONS_MAX, STREAMS_PER_SESSION_MAX},
};

/// Production state base: the runtime derives every state root under this
/// exact prefix (`run.rs` `INSTALL_BASE`). Any other `--state-base` would
/// produce documents the production runtime cannot run, so it is refused.
pub const PRODUCTION_STATE_BASE: &str = "/var/lib/boreas";

/// `MAX_MEMBERS` in `material/control_evidence.rs` caps each Core's peer
/// and grant arrays at 16, and `provision_multi_core` accepts 2..=16 Cores.
/// The v4 document budget is 1 MiB (`source::MAX_DOCUMENT_BYTES`), aligned
/// with `[core.control]`'s own `CORE_CONTROL_MAX` (1 MiB).
pub const MAX_MESH_CORES: usize = 16;

/// Safety margin kept under `source::MAX_DOCUMENT_BYTES` (1 MiB) for
/// rendered Core/Edge documents.
pub const MESH_DOC_SAFETY_MARGIN_BYTES: usize = 4 * 1024;

/// Single-file document budget rendered mesh documents must respect
/// (`source::MAX_DOCUMENT_BYTES` / `merge::MAX_SINGLE_FILE_BYTES`).
pub const MESH_MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

pub(super) const USAGE: &str = "boreas config provision-mesh <out-dir> --state-base /var/lib/boreas --core <id>:<host-ip>:<port>[:<generation>] [--core ...] [--range <id>:<first>-<last>] [--relay <a>-<b>] [--validity-hours <N>] [--lease-ttl-seconds <S>] [--limits-sessions <N>] [--limits-streams-per-session <N>] [--limits-buffer-bytes <N>] [--no-edge] [--force]\n\
provision-mesh: 2..=16 Cores under ONE shared NetworkRoot + IdentityAuthority (native v4 only, never the retired v3 PKI flow). Each Core is written to <out-dir>/core-<id>.toml (+ edge-<id>.toml unless --no-edge) with instance = \"core-<id>\", and its checkpoints are pre-pinned under <state-base>/v4/<net-hex>/core/core-<id> (0700 chain). Shared offline root/IA/status keys are written under <out-dir>/root-keys/, <out-dir>/ia-keys/ and <out-dir>/status-keys/ (0600). --core advertises direct://<host-ip>:<port> (the signed Endpoints locator) and binds that host; generation defaults to 1. NOTE: mesh `--core` host stays an IP literal by design (it is the local bind); DNS-hostname Direct locators are supported by single-Core provisioning (`provision-core --advertise direct://<domain>:<port>`, binds 0.0.0.0:<port>) and by hand-written Edge/Core documents, not by `--core`. --range defaults to one aligned span per Core (10.20.<n>.128-254, epoch 1). --relay <a>-<b> authorizes a directed relay grant (repeat for both directions). Everything is valid for --validity-hours (default 24) except the status snapshot (<=24h; renew per Core with renew-status). Refuses when any target manifest.checkpoint already exists; --force replaces only output documents/keys, never checkpoints. [limits] flags are range-validated and rendered verbatim; streams-per-session (HELLO max_streams), sessions (admission before ATTACH on the multi-session Core) and buffer-bytes (HELLO window budget) are all enforced at runtime.";

/// One `--core <id>:<host-ip>:<port>[:<generation>]` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeshCoreEntry {
    pub core_id: u8,
    pub generation: u64,
    pub port: u16,
    pub host: Ipv4Addr,
}

/// Parsed `provision-mesh` arguments (pure; unit-testable without I/O).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshArgs {
    pub out_dir: PathBuf,
    pub state_base: PathBuf,
    pub cores: Vec<MeshCoreEntry>,
    /// Explicit `(core_id, allocator_epoch=1, first, last)`; empty = derived.
    pub ranges: Vec<(u8, u64, u32, u32)>,
    pub relay_pairs: Vec<(u8, u8)>,
    pub validity_hours: u64,
    pub lease_ttl_seconds: u64,
    /// `None` = omit `[limits]` (model defaults apply at parse time).
    pub limits: Option<Limits>,
    pub with_edge: bool,
    pub force: bool,
}

fn parse_core_entry(raw: &str) -> Result<MeshCoreEntry, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err("E_MESH_INVALID_CORE: expected <id>:<host-ip>:<port>[:<generation>]".into());
    }
    let core_id: u8 = parts[0].parse().map_err(|_| "E_MESH_INVALID_CORE: bad core id".to_string())?;
    if core_id == 0 || core_id > 16 {
        return Err("E_MESH_INVALID_CORE: core id must be 1..=16".into());
    }
    let host: Ipv4Addr = parts[1].parse().map_err(|_| "E_MESH_INVALID_CORE: bad host ip".to_string())?;
    if host.is_unspecified() || host.is_multicast() || host.is_broadcast() {
        return Err("E_MESH_INVALID_CORE: host ip is not a usable unicast address".into());
    }
    let port: u16 = parts[2].parse().map_err(|_| "E_MESH_INVALID_CORE: bad port".to_string())?;
    if port == 0 {
        return Err("E_MESH_INVALID_CORE: port must be non-zero".into());
    }
    let generation: u64 = if parts.len() == 4 {
        let generation: u64 = parts[3].parse().map_err(|_| "E_MESH_INVALID_CORE: bad generation".to_string())?;
        if generation == 0 {
            return Err("E_MESH_INVALID_CORE: generation must be non-zero".into());
        }
        generation
    } else {
        1
    };
    Ok(MeshCoreEntry { core_id, generation, port, host })
}

fn parse_range_entry(raw: &str) -> Result<(u8, u64, u32, u32), String> {
    // <id>:<first-ip>-<last-ip>
    let (id_raw, span) = raw.split_once(':').ok_or("E_MESH_INVALID_RANGE: expected <id>:<first>-<last>")?;
    let core_id: u8 = id_raw.parse().map_err(|_| "E_MESH_INVALID_RANGE: bad core id".to_string())?;
    let (first_raw, last_raw) = span.split_once('-').ok_or("E_MESH_INVALID_RANGE: expected <first>-<last>")?;
    let first: Ipv4Addr = first_raw.parse().map_err(|_| "E_MESH_INVALID_RANGE: bad first ip".to_string())?;
    let last: Ipv4Addr = last_raw.parse().map_err(|_| "E_MESH_INVALID_RANGE: bad last ip".to_string())?;
    let (first, last) = (u32::from(first), u32::from(last));
    if first > last {
        return Err("E_MESH_INVALID_RANGE: first > last".into());
    }
    if core_id == 0 || core_id > 16 {
        return Err("E_MESH_INVALID_RANGE: core id must be 1..=16".into());
    }
    validate_single_range(first, last)?;
    Ok((core_id, 1, first, last))
}

fn parse_relay_entry(raw: &str) -> Result<(u8, u8), String> {
    let (a, b) = raw.split_once('-').ok_or("E_MESH_INVALID_RELAY: expected <a>-<b>")?;
    let local: u8 = a.parse().map_err(|_| "E_MESH_INVALID_RELAY: bad local core".to_string())?;
    let peer: u8 = b.parse().map_err(|_| "E_MESH_INVALID_RELAY: bad peer core".to_string())?;
    if local == 0 || local > 16 || peer == 0 || peer > 16 {
        return Err("E_MESH_INVALID_RELAY: core ids must be 1..=16".into());
    }
    if local == peer {
        return Err("E_MESH_INVALID_RELAY: self-pair is meaningless".into());
    }
    Ok((local, peer))
}

fn parse_u16_flag(raw: Option<&String>, code: &str, max: u16) -> Result<Option<u16>, String> {
    match raw {
        None => Ok(None),
        Some(raw) => {
            let value: u16 = raw.parse().map_err(|_| code.to_string())?;
            if value == 0 || value > max {
                return Err(code.to_string());
            }
            Ok(Some(value))
        }
    }
}

/// Overlay prefix every dynamic range must live in (`overlay_base` of the
/// mesh policy). `Directory::verify` rejects ranges outside the first two
/// octets, so we refuse them at parse time instead of failing deep inside
/// provisioning after state dirs were created.
const OVERLAY_FIRST_TWO: [u8; 2] = [10, 20];
/// Host octets that must never be leased: network (`.0`) and broadcast
/// (`.255`) of each /24. The bootstrap static Edge (`.7` below) and the
/// derived pool (`.128-.254`) stay clear of both.
const FORBIDDEN_HOST_OCTETS: [u8; 2] = [0, 255];

/// Validate one range against the v4 Directory constraints that are
/// knowable before signing: inside 10.20.0.0/16, no network/broadcast
/// host octet at either end OR inside (a span crossing a `.0`/`.255`
/// boundary would lease a network/broadcast address), leasable per
/// `LeaseAddress` (unspecified/multicast/broadcast refused).
fn validate_single_range(first: u32, last: u32) -> Result<(), String> {
    for value in [first, last] {
        let octets = Ipv4Addr::from(value).octets();
        if octets[0] != OVERLAY_FIRST_TWO[0] || octets[1] != OVERLAY_FIRST_TWO[1] {
            return Err("E_MESH_INVALID_RANGE: outside overlay 10.20.0.0/16".into());
        }
        if FORBIDDEN_HOST_OCTETS.contains(&octets[3]) {
            return Err("E_MESH_INVALID_RANGE: network/broadcast host octet is not leasable".into());
        }
    }
    // Any `.0`/`.255` strictly inside would be leased by the allocator.
    let crosses_forbidden = |start: u32, end: u32| -> bool {
        let mut host = start & 0xff;
        loop {
            if FORBIDDEN_HOST_OCTETS.contains(&(host as u8)) {
                return true;
            }
            if host >= end {
                return false;
            }
            host += 1;
        }
    };
    // Only the host octet rolls within a /24; a multi-/24 span necessarily
    // contains `.0` and `.255` of intermediate subnets.
    if first >> 8 != last >> 8 || crosses_forbidden(first & 0xff, last & 0xff) {
        return Err("E_MESH_INVALID_RANGE: span contains network/broadcast addresses".into());
    }
    let count = u64::from(last) - u64::from(first) + 1;
    if count > 4096 {
        return Err("E_MESH_INVALID_RANGE: exceeds MAX_POOL_ADDRESSES (4096)".into());
    }
    Ok(())
}

/// Validate a full range set: every Core covered exactly once, spans
/// pairwise disjoint, total pool within `MAX_POOL_ADDRESSES`. Caller
/// passes explicit or derived ranges; both are checked identically.
fn validate_range_set(
    ranges: &[(u8, u64, u32, u32)],
    core_ids: &BTreeSet<u8>,
) -> Result<(), String> {
    if ranges.len() != core_ids.len() {
        return Err("E_MESH_INVALID_RANGE: ranges must cover every core exactly once".into());
    }
    let mut owners: BTreeSet<u8> = BTreeSet::new();
    let mut spans: Vec<(u32, u32)> = Vec::new();
    let mut total: u64 = 0;
    for (core, epoch, first, last) in ranges {
        if *core == 0 || *core > 16 || !core_ids.contains(core) || !owners.insert(*core) {
            return Err("E_MESH_INVALID_RANGE: ranges must cover every core exactly once".into());
        }
        if *epoch == 0 {
            return Err("E_MESH_INVALID_RANGE: allocator epoch must be non-zero".into());
        }
        for (f, l) in &spans {
            if *first <= *l && *f <= *last {
                return Err("E_MESH_INVALID_RANGE: ranges overlap".into());
            }
        }
        spans.push((*first, *last));
        total += u64::from(*last) - u64::from(*first) + 1;
    }
    if total > 4096 {
        return Err("E_MESH_INVALID_RANGE: joint pool exceeds MAX_POOL_ADDRESSES (4096)".into());
    }
    Ok(())
}

/// Pure argument parser. On error returns a stable `E_MESH_*` code; operator
/// text is never echoed into diagnostics.
pub fn parse_mesh_args(args: &[String]) -> Result<MeshArgs, String> {
    let mut positional: Vec<&str> = Vec::new();
    let mut state_base: Option<PathBuf> = None;
    let mut cores: Vec<MeshCoreEntry> = Vec::new();
    let mut ranges: Vec<(u8, u64, u32, u32)> = Vec::new();
    let mut relay_pairs: Vec<(u8, u8)> = Vec::new();
    let mut validity_hours: Option<u64> = None;
    let mut lease_ttl_seconds: Option<u64> = None;
    let mut limits_sessions: Option<String> = None;
    let mut limits_streams: Option<String> = None;
    let mut limits_buffer: Option<String> = None;
    let mut with_edge = true;
    let mut force = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let take = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| "E_MESH_USAGE".to_string())
        };
        match arg {
            "--state-base" => state_base = Some(PathBuf::from(take(&mut i)?)),
            "--core" => cores.push(parse_core_entry(&take(&mut i)?)?),
            "--range" => ranges.push(parse_range_entry(&take(&mut i)?)?),
            "--relay" => relay_pairs.push(parse_relay_entry(&take(&mut i)?)?),
            "--validity-hours" => validity_hours = Some(take(&mut i)?.parse().map_err(|_| "E_MESH_INVALID_VALIDITY".to_string())?),
            "--lease-ttl-seconds" => lease_ttl_seconds = Some(take(&mut i)?.parse().map_err(|_| "E_MESH_INVALID_LEASE_TTL".to_string())?),
            "--limits-sessions" => limits_sessions = Some(take(&mut i)?),
            "--limits-streams-per-session" => limits_streams = Some(take(&mut i)?),
            "--limits-buffer-bytes" => limits_buffer = Some(take(&mut i)?),
            "--no-edge" => with_edge = false,
            "--force" => force = true,
            other if other.starts_with('-') => return Err("E_MESH_USAGE".into()),
            other => positional.push(other),
        }
        i += 1;
    }
    if positional.len() != 1 {
        return Err("E_MESH_USAGE".into());
    }
    let out_dir = PathBuf::from(positional[0]);
    if !out_dir.is_absolute() {
        return Err("E_MESH_OUT_DIR_NOT_ABSOLUTE".into());
    }
    let state_base = state_base.ok_or("E_MESH_USAGE: --state-base <dir> is required")?;
    if !state_base.is_absolute() {
        return Err("E_MESH_STATE_BASE_NOT_ABSOLUTE".into());
    }
    if state_base.as_path() != Path::new(PRODUCTION_STATE_BASE) {
        return Err("E_MESH_STATE_BASE_NOT_PRODUCTION".into());
    }
    if cores.len() < 2 || cores.len() > MAX_MESH_CORES {
        return Err(format!(
            "E_MESH_CORE_COUNT: multi-core requires 2..={MAX_MESH_CORES} cores"
        ));
    }
    let mut ids: BTreeSet<u8> = BTreeSet::new();
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    for core in &cores {
        if !ids.insert(core.core_id) {
            return Err("E_MESH_DUPLICATE_CORE".into());
        }
        if !ports.insert(core.port) {
            return Err("E_MESH_DUPLICATE_PORT".into());
        }
    }
    if !ranges.is_empty() {
        validate_range_set(&ranges, &ids)?;
    }
    let mut seen_pairs: BTreeSet<(u8, u8)> = BTreeSet::new();
    for pair in &relay_pairs {
        if !ids.contains(&pair.0) || !ids.contains(&pair.1) {
            return Err("E_MESH_INVALID_RELAY: pair names an unknown core".into());
        }
        if !seen_pairs.insert(*pair) {
            return Err("E_MESH_INVALID_RELAY: duplicate pair".into());
        }
    }
    let validity_hours = validity_hours.unwrap_or(24);
    if validity_hours == 0 || validity_hours > super::control_provision::MAX_VALIDITY_HOURS {
        return Err("E_MESH_INVALID_VALIDITY".into());
    }
    let lease_ttl_seconds = lease_ttl_seconds.unwrap_or(300);
    if lease_ttl_seconds == 0 || lease_ttl_seconds < 5 {
        // AllocatorContext requires ack_timeout (5s) <= lease TTL; smaller
        // TTLs would fail deep inside bundle generation.
        return Err("E_MESH_INVALID_LEASE_TTL".into());
    }
    let mut limits: Option<Limits> = None;
    if limits_sessions.is_some() || limits_streams.is_some() || limits_buffer.is_some() {
        let defaults = Limits::default();
        let sessions = parse_u16_flag(limits_sessions.as_ref(), "E_MESH_INVALID_LIMITS_SESSIONS", SESSIONS_MAX)?.unwrap_or(defaults.sessions);
        let streams = parse_u16_flag(limits_streams.as_ref(), "E_MESH_INVALID_LIMITS_STREAMS", STREAMS_PER_SESSION_MAX)?.unwrap_or(defaults.streams_per_session);
        let buffer = match &limits_buffer {
            None => defaults.buffer_bytes,
            Some(raw) => {
                let value: usize = raw.parse().map_err(|_| "E_MESH_INVALID_LIMITS_BUFFER".to_string())?;
                if !(BUFFER_BYTES_MIN..=BUFFER_BYTES_MAX).contains(&value) {
                    return Err("E_MESH_INVALID_LIMITS_BUFFER".into());
                }
                value
            }
        };
        limits = Some(Limits { sessions, streams_per_session: streams, buffer_bytes: buffer });
    }
    Ok(MeshArgs {
        out_dir,
        state_base,
        cores,
        ranges,
        relay_pairs,
        validity_hours,
        lease_ttl_seconds,
        limits,
        with_edge,
        force,
    })
}

/// Derived joint ranges when the operator gave none: one aligned 127-address
/// span per Core inside the overlay, keyed by CORE ID (not position):
/// `10.20.<core_id>.128-254`, allocator epoch 1. Keying by id keeps ranges
/// stable regardless of `--core` order and disjoint for distinct ids.
pub fn derived_ranges(cores: &[MeshCoreEntry]) -> Vec<(u8, u64, u32, u32)> {
    cores
        .iter()
        .map(|core| {
            let first = u32::from_be_bytes([10, 20, core.core_id, 128]);
            (core.core_id, 1, first, first + 126)
        })
        .collect()
}

/// Bootstrap static Edge address for one Core: `10.20.<core_id>.7`.
/// Unique per Core (keyed by core id), inside the overlay, and below the
/// derived pool (`.128+`); `provision_mesh` re-checks it against the
/// effective ranges before issuing so an explicit range covering `.7`
/// is refused instead of silently colliding with the dynamic pool.
fn bootstrap_static_ipv4(core_id: u8) -> [u8; 4] {
    [10, 20, core_id, 7]
}



/// Render the `[business]` block appended to every generated Core AND
/// paired-Edge document, mirroring the `provision-core` business block:
/// a root-authorized RouteGrant (subject = the bootstrap Edge's
/// `slot.device_id`, i.e. the ATTACH peer node id) covering the signed
/// overlay /16 `10.20.0.0/16`, plus the ACL (`allowed-udp-ports`).
/// The Edge presents this grant as its own self-bound subject; the Core
/// carries the same grant naming its bootstrap Edge (the Core itself
/// uses the policy fallback and never presents the Edge grant as its
/// own subject). Identical text on both documents keeps their ACL and
/// RouteGrant in lock-step. `overlay_base` is the mesh `/16` network.
fn business_block(
    pc: &super::control_provision::ProvisionedCoreControl,
    root_pq: &openssl::pkey::PKey<openssl::pkey::Private>,
    slot_device_id: u16,
    net_id: [u8; 16],
    overlay_base: [u8; 4],
    now_us: u64,
    expires_us: u64,
) -> Result<String, String> {
    let (_root_auth, route_ra_raw, route_ra_pq, route_grant_env) =
        super::route_authority::issue_route_authority_and_grant(
            net_id,
            slot_device_id,
            Ipv4Addr::from(overlay_base),
            16,
            now_us,
            expires_us,
            root_pq,
            &pc.root_pin,
        )?;
    Ok(format!(
        "\n[business]\nenabled = true\nallowed-udp-ports = [51820]\nrenew-before-seconds = 8\nroute-grant = \"{}\"\nroute-grant-authorization = \"{}\"\nroute-grant-mldsa65 = \"{}\"\n",
        super::control_provision::b64(&route_grant_env),
        super::control_provision::b64(&route_ra_raw),
        sig_compact(&route_ra_pq),
    ))
}

/// Pure (non-creating) preflight of every output path the commit phase
/// will touch: out-dir, key dirs, every doc/key leaf. Symlink/non-regular
/// hazards and (without `--force`) existing leaves abort here. Runs
/// BEFORE `provision_multi_core`, before any state dir is created, and
/// before any checkpoint is pinned, so bad inputs leave no state behind.
/// Returns the key dirs / key files for the commit phase to reuse.
/// `core_ids` gives the doc/key leaf names (derived from `args.cores`,
/// known before rendering: `args.with_edge` decides Edge leaves).
fn preflight_output_paths(
    args: &MeshArgs,
    core_ids: &[u8],
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    preflight_no_symlink(&args.out_dir, true)?;
    let mut doc_targets: Vec<PathBuf> = Vec::new();
    let mut key_dirs: Vec<PathBuf> = vec![
        args.out_dir.join("root-keys"),
        args.out_dir.join("ia-keys"),
    ];
    for core_id in core_ids {
        doc_targets.push(args.out_dir.join(format!("core-{core_id}.toml")));
        if args.with_edge {
            doc_targets.push(args.out_dir.join(format!("edge-{core_id}.toml")));
        }
    }
    for core_id in core_ids {
        key_dirs.push(args.out_dir.join(super::status_renewal::KEY_DIRECTORY).join(instance_for(*core_id)));
    }
    for target in &doc_targets {
        preflight_no_symlink(target, false)?;
        if target.exists() && !args.force {
            return Err(format!("refusing to overwrite existing file: {}", target.display()));
        }
    }
    for dir in &key_dirs {
        preflight_no_symlink(dir, true)?;
    }
    let mut key_files: Vec<PathBuf> = vec![
        args.out_dir.join("root-keys").join("network-root-mldsa65.pem"),
        args.out_dir.join("ia-keys").join("identity-authority-mldsa65.pem"),
    ];
    for core_id in core_ids {
        key_files.push(
            args.out_dir
                .join(super::status_renewal::KEY_DIRECTORY)
                .join(instance_for(*core_id))
                .join(super::status_renewal::KEY_FILE),
        );
    }
    for target in &key_files {
        preflight_no_symlink(target, false)?;
        if target.exists() && !args.force {
            return Err(format!("refusing to overwrite existing file: {}", target.display()));
        }
    }
    // Checkpoint preflight belongs here too: no state dir may be created
    // (and certainly no checkpoint pinned) when one already exists.
    Ok((key_dirs, key_files))
}

fn instance_for(core_id: u8) -> String {
    format!("core-{core_id}")
}

fn mesh_checkpoint_exists(dir: &Path) -> bool {
    let checkpoint = dir.join("manifest.checkpoint");
    checkpoint.exists()
        || PathBuf::from(format!("{}.lock", checkpoint.display())).exists()
        || dir.join("manifest.checkpoint.staging").exists()
}

/// Refuse symlinks/non-directories along an existing path prefix, and
/// refuse a symlink/non-regular existing leaf. `create_dir_all` would
/// happily follow a symlinked component, so every output ancestor is
/// checked here BEFORE any write.
fn preflight_no_symlink(path: &Path, want_dir: bool) -> Result<(), String> {
    let mut ancestors: Vec<&Path> = Vec::new();
    let mut cursor = Some(path);
    while let Some(current) = cursor {
        ancestors.push(current);
        cursor = current.parent();
        if cursor.is_none() || cursor == Some(Path::new("/")) {
            break;
        }
    }
    for ancestor in ancestors {
        match std::fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(format!("refusing symlink path: {}", ancestor.display()));
                }
                if ancestor == path {
                    if want_dir && !metadata.is_dir() {
                        return Err(format!("refusing non-directory: {}", ancestor.display()));
                    }
                    if !want_dir && !metadata.is_file() {
                        return Err(format!("refusing non-regular file: {}", ancestor.display()));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Not-yet-created components are created fresh by us.
            }
            Err(error) => return Err(format!("cannot inspect {}: {error}", ancestor.display())),
        }
    }
    Ok(())
}

/// Write `content` to a fresh file inside `staging_dir` (0600, create-new,
/// fsync) and return its path. Staging files are never symlinks because the
/// staging dir itself was created fresh by `provision_mesh`.
fn stage_file(staging_dir: &Path, name: &str, content: &str) -> Result<PathBuf, String> {
    use std::{fs::OpenOptions, io::Write as _};
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let path = staging_dir.join(name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    file.write_all(content.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(path)
}

/// Fresh sibling staging dir next to `out_dir` (same filesystem so the
/// per-file `rename` into place is atomic). Refuses symlink parents.
fn fresh_staging_dir(out_dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let parent = out_dir.parent().ok_or_else(|| format!("out-dir has no parent: {}", out_dir.display()))?;
    preflight_no_symlink(parent, true)?;
    std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    static STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for _ in 0..16 {
        let seq = STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(".boreas-mesh-staging-{}-{seq}", std::process::id()));
        match std::fs::create_dir(&candidate) {
            Ok(()) => {
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("chmod {}: {e}", candidate.display()))?;
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("mkdir staging {}: {error}", candidate.display())),
        }
    }
    Err(format!("cannot create staging dir next to {}", out_dir.display()))
}

/// Move a staged file to its final path. Without `--force` the rename is
/// refused when the target already exists (create-new semantics without a
/// truncate window); with `--force` an existing regular non-symlink file
/// is atomically replaced. Symlink/non-regular targets are always refused
/// (preflighted again by the caller).
fn commit_file(staged: &Path, target: &Path, force: bool) -> Result<(), String> {
    if std::fs::symlink_metadata(target).is_ok_and(|md| md.file_type().is_symlink()) {
        return Err(format!("refusing symlink file: {}", target.display()));
    }
    if target.exists() && !force {
        return Err(format!("refusing to overwrite existing file: {}", target.display()));
    }
    std::fs::rename(staged, target).map_err(|e| format!("commit {} -> {}: {e}", staged.display(), target.display()))
}

/// Provision the mesh described by `args` and write documents/keys.
/// Returns the written Core document paths in `--core` order.
pub fn provision_mesh(args: &MeshArgs) -> Result<Vec<PathBuf>, String> {
    use boreas_tunnel::v4_endpoint::V4Endpoint;
    use std::os::unix::fs::PermissionsExt;
    use std::str::FromStr;
    // Re-validate the programmatic shape before ANY directory creation:
    // `MeshArgs` can be built directly (internal tests), so parser-level
    // guarantees (ids 1..=16, disjoint in-overlay ranges, no bootstrap
    // collision) are re-checked here against the EFFECTIVE ranges.
    if args.cores.len() < 2 || args.cores.len() > MAX_MESH_CORES {
        return Err(format!(
            "E_MESH_CORE_COUNT: multi-core requires 2..={MAX_MESH_CORES} cores"
        ));
    }
    let core_ids: BTreeSet<u8> = args.cores.iter().map(|c| c.core_id).collect();
    if core_ids.len() != args.cores.len() || core_ids.contains(&0) || core_ids.iter().any(|id| *id > 16) {
        return Err("E_MESH_INVALID_CORE: core ids must be unique and 1..=16".into());
    }
    let ranges = if args.ranges.is_empty() { derived_ranges(&args.cores) } else { args.ranges.clone() };
    for (_, _, first, last) in &ranges {
        validate_single_range(*first, *last)?;
    }
    validate_range_set(&ranges, &core_ids)?;
    for core in &args.cores {
        let bootstrap = u32::from_be_bytes(bootstrap_static_ipv4(core.core_id));
        if ranges.iter().any(|(_, _, f, l)| bootstrap >= *f && bootstrap <= *l) {
            return Err(format!("E_MESH_INVALID_RANGE: bootstrap static for core {} collides with a dynamic range", core.core_id));
        }
    }
    // Validate every advertised endpoint up front (same locator that is
    // signed into Endpoints and bound by Entrance::public below).
    for core in &args.cores {
        let locator = format!("direct://{}:{}", core.host, core.port);
        V4Endpoint::from_str(&locator).map_err(|_| format!("E_MESH_INVALID_CORE: unusable locator for core {}", core.core_id))?;
    }
    let net_id: [u8; 16] = [0x52; 16];
    let net_hex: String = net_id.iter().map(|b| format!("{b:02x}")).collect();
    let state_dirs: Vec<PathBuf> = args
        .cores
        .iter()
        .map(|core| args.state_base.join("v4").join(&net_hex).join("core").join(instance_for(core.core_id)))
        .collect();
    if state_dirs.iter().collect::<BTreeSet<_>>().len() != state_dirs.len() {
        return Err("E_MESH_STATE_DIRS_NOT_UNIQUE".into());
    }
    // Preflight BEFORE creating dirs/keys: any existing checkpoint means
    // live/foreign state that must never be overwritten (force included).
    for dir in &state_dirs {
        if mesh_checkpoint_exists(dir) {
            return Err(format!("refusing to overwrite existing manifest.checkpoint in {}", dir.display()));
        }
    }
    // Pure output-path preflight (creates nothing) BEFORE
    // `provision_multi_core` pins checkpoints: a symlinked/non-regular
    // or (without --force) existing output target aborts here and leaves
    // NO state dir / checkpoint behind. State dirs are created only
    // after this passes (see ensure_0700_chain below, after the spec).
    let (key_dirs, _key_files) = preflight_output_paths(
        args,
        &args.cores.iter().map(|c| c.core_id).collect::<Vec<_>>(),
    )?;
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_micros() as u64;
    let root_pq = gen_mldsa65();
    let spec = MultiCoreSpec {
        net_id,
        overlay_base: [10, 20, 0, 0],
        cores: args.cores.iter().map(|c| (c.core_id, c.generation, c.port)).collect(),
        now_us,
        validity_us: args.validity_hours * 3600 * 1_000_000,
        ranges,
        relay_pairs: args.relay_pairs.clone(),
        state_dirs,
        core_hosts: args.cores.iter().map(|c| c.host).collect(),
        root_keys: Some(root_pq.clone()),
        // A bootstrap slot is always issued: render_core_toml needs its
        // [hop] identity fields even for a Core document. --no-edge only
        // suppresses writing the paired edge-<id>.toml file. The static
        // address is per-Core unique (10.20.<core_id>.7); host octet 7 is
        // also unique per Core because the derived device_id embeds it.
        edge_slots: vec![(7u8, 1, [10, 20, 1, 7])],
    };
    // Only now — full preflight passed — create the state dirs.
    // `provision_multi_core` pins checkpoints inside them; nothing before
    // this point may create state.
    for dir in &spec.state_dirs {
        super::control_provision::ensure_0700_chain(dir)?;
    }
    let provisioned: Vec<ProvisionedMultiCore> = provision_multi_core(&spec)?;
    let lease_policy = DynamicLeasePolicy {
        ack_timeout_seconds: 5,
        lease_ttl_seconds: args.lease_ttl_seconds,
        hold_floor_seconds: 10,
        hold_ceiling_seconds: 60,
        release_hold_seconds: 10,
    };

    // Render + self-check EVERYTHING before writing any document.
    struct Rendered {
        core_id: u8,
        core_text: String,
        edge_text: Option<String>,
    }
    let mut rendered: Vec<Rendered> = Vec::with_capacity(provisioned.len());
    for (index, member) in provisioned.iter().enumerate() {
        let entry = args.cores[index];
        let pc = &member.control;
        // Bind the operator's host:port and advertise the SAME signed
        // locator (direct://host:port). `Entrance::public` binds the
        // wildcard on that port with the advertised locator — never a
        // loopback bind under a non-loopback advertisement. For a
        // loopback host this degenerates to the loopback shortcut.
        let endpoint: V4Endpoint = format!("direct://{}:{}", entry.host, entry.port)
            .parse()
            .map_err(|_| format!("E_MESH_INVALID_CORE: unusable locator for core {}", entry.core_id))?;
        let entrance = if entry.host.is_loopback() {
            Entrance::loopback(entry.port)
        } else {
            Entrance::public(&endpoint, None, None)
                .map_err(|error| format!("core {} entrance: {error}", entry.core_id))?
        };
        let instance_line = format!("instance = \"{}\"\n", instance_for(entry.core_id));
        let (core_text, edge_text) = if member.slots.is_empty() {
            return Err(format!("core {} has no Edge bootstrap slot", entry.core_id));
        } else {
            // `provision_multi_core` issued the same template slot for
            // every Core (same static_ipv4). Re-issue THIS Core's slot
            // with its unique bootstrap address 10.20.<core_id>.7; the
            // device_id/host octet stay identical, only the static lease
            // (and the keypair bound to it) becomes per-Core unique. The
            // joint membership/manifest/control evidence does not embed
            // slot static addresses, so this does not disturb them.
            let mut slot = {
                use openssl::{pkey::PKey, x509::X509};
                let ia_key = PKey::private_key_from_pem(pc.ia_pq_key_pem.as_bytes())
                    .map_err(|e| e.to_string())?;
                let ia_cert = X509::from_der(&pc.ia_cert_der).map_err(|e| e.to_string())?;
                issue_edge_bootstrap_slot(
                    &root_pq,
                    &ia_key,
                    &ia_cert,
                    &pc.root_pin,
                    &pc.policy,
                    net_id,
                    entry.core_id,
                    entry.generation,
                    &pc.core_spki_der,
                    (u16::from(entry.core_id - 1) << 8) | 7,
                    1,
                    bootstrap_static_ipv4(entry.core_id),
                    now_us.saturating_sub(120_000_000),
                    now_us + spec.validity_us,
                )
            };
            let dev_keys = dynamic_edge_device_identity(
                pc,
                &slot,
                now_us.saturating_sub(60_000_000),
                now_us + spec.validity_us,
            );
            slot.device_identity = Some(dev_keys.clone());
            let static_ip = slot.static_ipv4;
            let static_entry = format!("{}.{}.{}.{}/32=edge1", static_ip[0], static_ip[1], static_ip[2], static_ip[3]);
            let pool_cidr = member.bundle.pool_cidr();
            let mut text = render_core_toml(pc, &slot, Some((&member.bundle, lease_policy, &dev_keys.0)), &static_entry, &entrance, &pool_cidr);
            // Joint provisions embed relay grants in control_toml already
            // (see joint_control_toml); appending member.relay_entries via
            // with_relay_grants here would duplicate them. Deliberately not
            // called on the rendered document.
            // instance must be a top-level key: insert right after `version = 4`.
            match text.find("version = 4\n") {
                Some(at) => text.insert_str(at + "version = 4\n".len(), &instance_line),
                None => return Err(format!("core {} rendered document has no version line", entry.core_id)),
            }
            if let Some(limits) = &args.limits {
                text.push_str(&limits.provision_toml());
            }
            // [business] RouteGrant+ACL: subject = this Core's bootstrap
            // Edge device id (same grant text on Core and Edge; see
            // `business_block`). Appended before the hard-size guard and
            // the real loader+Material::provision self-check below.
            let biz = business_block(
                pc,
                &root_pq,
                slot.device_id,
                net_id,
                [10, 20, 0, 0],
                now_us,
                now_us + spec.validity_us,
            )?;
            text.push_str(&biz);
            if text.len() > MESH_MAX_DOCUMENT_BYTES - MESH_DOC_SAFETY_MARGIN_BYTES {
                return Err(format!(
                    "core {} rendered document {}B exceeds {}B safety budget under the {}B document limit",
                    entry.core_id,
                    text.len(),
                    MESH_MAX_DOCUMENT_BYTES - MESH_DOC_SAFETY_MARGIN_BYTES,
                    MESH_MAX_DOCUMENT_BYTES,
                ));
            }
            let edge = if args.with_edge {
                let mut edge_text = render_edge_toml(pc, &slot, Some(dev_keys), Some(&member.bundle), true, &entrance);
                edge_text.push_str(&biz);
                if edge_text.len() > MESH_MAX_DOCUMENT_BYTES - MESH_DOC_SAFETY_MARGIN_BYTES {
                    return Err(format!(
                        "edge {} rendered document {}B exceeds {}B safety budget under the {}B document limit",
                        entry.core_id,
                        edge_text.len(),
                        MESH_MAX_DOCUMENT_BYTES - MESH_DOC_SAFETY_MARGIN_BYTES,
                        MESH_MAX_DOCUMENT_BYTES,
                    ));
                }
                Some(edge_text)
            } else {
                None
            };
            (text, edge)
        };
        // Real loader self-check (structural). Material::provision below
        // adds the cryptographic gate on the written files' contents.
        let config = load::runtime_from_text(&core_text)
            .map_err(|e| format!("core {} rendered document failed load: {e}", entry.core_id))?;
        if config.instance != instance_for(entry.core_id) {
            return Err(format!("core {} rendered instance mismatch", entry.core_id));
        }
        let core_material = crate::config::v4::material::Material::from_config(&config)
            .map_err(|e| format!("core {} material decode: {e:?}", entry.core_id))?
            .provision(now_us)
            .map_err(|_| format!("core {} material provision failed", entry.core_id))?;
        if core_material.role() != Role::Core {
            return Err(format!("core {} rendered document did not provision as Core", entry.core_id));
        }
        // Paired Edge is verified exactly like the Core: load + full
        // Material::provision + role check, all before any write.
        if let Some(edge) = &edge_text {
            let edge_config = load::runtime_from_text(edge)
                .map_err(|e| format!("edge {} rendered document failed load: {e}", entry.core_id))?;
            let edge_material = crate::config::v4::material::Material::from_config(&edge_config)
                .map_err(|e| format!("edge {} material decode: {e:?}", entry.core_id))?
                .provision(now_us)
                .map_err(|_| format!("edge {} material provision failed", entry.core_id))?;
            if edge_material.role() != Role::Edge {
                return Err(format!("edge {} rendered document did not provision as Edge", entry.core_id));
            }
            if edge_material.as_edge().is_none() {
                return Err(format!("edge {} material has no Edge view", entry.core_id));
            }
        }
        rendered.push(Rendered { core_id: entry.core_id, core_text, edge_text });
    }

    // Output paths were preflighted purely BEFORE `provision_multi_core`
    // (see `preflight_output_paths`); the commit phase below re-checks
    // each dir/leaf symlink-safely as it creates them (TOCTOU defense),
    // but a bad input now aborts before any checkpoint is pinned.
    let _ = &key_dirs;

    // ---- Stage everything in a fresh sibling dir, then commit --------
    let staging = fresh_staging_dir(&args.out_dir)?;
    let staged_result = (|| -> Result<Vec<PathBuf>, String> {
        std::fs::create_dir_all(&args.out_dir).map_err(|e| format!("mkdir {}: {e}", args.out_dir.display()))?;
        std::fs::set_permissions(&args.out_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod {}: {e}", args.out_dir.display()))?;
        for dir in &key_dirs {
            preflight_no_symlink(dir, true)?;
            std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod {}: {e}", dir.display()))?;
        }
        // Stage docs under staging/<name>, keys under staging/keys/<rel>.
        let mut commits: Vec<(PathBuf, PathBuf)> = Vec::new();
        for item in &rendered {
            let name = format!("core-{}.toml", item.core_id);
            let staged = stage_file(&staging, &name, &item.core_text)?;
            commits.push((staged, args.out_dir.join(&name)));
            if let Some(edge_text) = &item.edge_text {
                let name = format!("edge-{}.toml", item.core_id);
                let staged = stage_file(&staging, &name, edge_text)?;
                commits.push((staged, args.out_dir.join(&name)));
            }
        }
        let root_pem = String::from_utf8(
            root_pq.private_key_to_pem_pkcs8().map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let mut stage_key = |rel: &str, pem: &str| -> Result<(), String> {
            let staged_dir = staging.join("keys").join(Path::new(rel).parent().unwrap_or(Path::new("")));
            std::fs::create_dir_all(&staged_dir).map_err(|e| format!("mkdir {}: {e}", staged_dir.display()))?;
            let file_name = Path::new(rel).file_name().and_then(|n| n.to_str()).ok_or("bad key rel path")?;
            let staged = stage_file(&staged_dir, file_name, pem)?;
            commits.push((staged, args.out_dir.join(rel)));
            Ok(())
        };
        stage_key("root-keys/network-root-mldsa65.pem", &root_pem)?;
        if let Some(first) = provisioned.first() {
            stage_key("ia-keys/identity-authority-mldsa65.pem", first.control.ia_pq_private_key_pem())?;
            for (index, member) in provisioned.iter().enumerate() {
                let rel = format!("{}/{}/{}", super::status_renewal::KEY_DIRECTORY, instance_for(args.cores[index].core_id), super::status_renewal::KEY_FILE);
                stage_key(&rel, &member.control.status_pq_key_pem)?;
            }
        }
        // All staged + fsynced: commit one by one (atomic rename each).
        let mut written = Vec::new();
        for (staged, target) in &commits {
            commit_file(staged, target, args.force)?;
            if target.file_name().is_some_and(|n| n.to_string_lossy().starts_with("core-")) {
                written.push(target.clone());
            }
        }
        Ok(written)
    })();
    if staged_result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
        return staged_result;
    }
    let written = staged_result?;
    // Sweep staging leftovers (subdir skeletons only; files were renamed out).
    let _ = std::fs::remove_dir_all(&staging);
    Ok(written)
}

/// CLI entry: `boreas config provision-mesh ...`.
pub fn run(args: &[String]) -> (u8, String, String) {
    let parsed = match parse_mesh_args(args) {
        Ok(parsed) => parsed,
        Err(code) => return (2, String::new(), if code == "E_MESH_USAGE" { format!("E_MESH_USAGE\n{USAGE}") } else { code }),
    };
    match provision_mesh(&parsed) {
        Ok(paths) => {
            let mut stdout = String::new();
            for (index, path) in paths.iter().enumerate() {
                let entry = &parsed.cores[index];
                stdout.push_str(&format!(
                    "core-{}={}\ncore-{}-state={}\n",
                    entry.core_id,
                    path.display(),
                    entry.core_id,
                    parsed.state_base.join("v4").join("52525252525252525252525252525252").join("core").join(instance_for(entry.core_id)).display(),
                ));
                if parsed.with_edge {
                    stdout.push_str(&format!("edge-{}={}\n", entry.core_id, parsed.out_dir.join(format!("edge-{}.toml", entry.core_id)).display()));
                }
            }
            stdout.push_str(&format!(
                "root-keys={} ia-keys={} status-keys={} (offline shared signing keys, 0600; keep the root offline)\nvalid-for={}h (core/edge documents; re-provision into FRESH state dirs before that — this command refuses existing checkpoints)\n",
                parsed.out_dir.join("root-keys").display(),
                parsed.out_dir.join("ia-keys").display(),
                parsed.out_dir.join(super::status_renewal::KEY_DIRECTORY).display(),
                parsed.validity_hours,
            ));
            if parsed.limits.is_some() {
                stdout.push_str("limits=rendered (streams-per-session via HELLO max_streams, sessions at admission, and buffer-bytes via negotiated HELLO windows enforced)\n");
            }
            (0, stdout, String::new())
        }
        Err(error) => (1, String::new(), format!("E_MESH_PROVISION_FAILED: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(args: &[&str]) -> (u8, String, String) {
        let args = args.iter().copied().map(String::from).collect::<Vec<_>>();
        run(&args)
    }

    #[test]
    fn mesh_parse_requires_two_to_sixteen_cores_and_absolute_dirs() {
        // One core: refused. (Production base is used verbatim here so the
        // count check is what fires; /var/lib/boreas is never touched by
        // parse-only tests.)
        let (status, stdout, stderr) = call(&["/nonexistent/mesh-out", "--state-base", "/var/lib/boreas", "--core", "1:10.210.0.1:19501"]);
        assert_eq!(status, 2);
        assert!(stdout.is_empty());
        assert!(stderr.contains("E_MESH_CORE_COUNT"), "{stderr}");
        // Relative out-dir: refused.
        let (status, _, stderr) = call(&["mesh-relative-out", "--state-base", "/var/lib/boreas", "--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502"]);
        assert_eq!(status, 2);
        assert!(stderr.contains("E_MESH_OUT_DIR_NOT_ABSOLUTE"), "{stderr}");
        // Missing --state-base: usage.
        let (status, _, stderr) = call(&["/nonexistent/mesh-out", "--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502"]);
        assert_eq!(status, 2);
        assert!(stderr.contains("E_MESH_USAGE"), "{stderr}");
        // Non-production state base: refused (runtime derives only under
        // /var/lib/boreas, so other bases would be unrunnable).
        let (status, _, stderr) = call(&["/nonexistent/mesh-out", "--state-base", "/nonexistent/mesh-state", "--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502"]);
        assert_eq!(status, 2);
        assert!(stderr.contains("E_MESH_STATE_BASE_NOT_PRODUCTION"), "{stderr}");
        // No CANARY echo in diagnostics.
        assert!(!stderr.contains("CANARY"));
    }

    #[test]
    fn mesh_parse_rejects_duplicates_bad_ranges_and_bad_relays() {
        let base: &[&str] = &["/nonexistent/mesh-out", "--state-base", "/var/lib/boreas"];
        // Duplicate core id.
        let args: Vec<String> = [base, &["--core", "1:10.210.0.1:19501", "--core", "1:10.210.0.2:19502"]].concat().iter().map(|s| s.to_string()).collect();
        let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(stderr.contains("E_MESH_DUPLICATE_CORE"), "{stderr}");
        // Duplicate port.
        let args: Vec<String> = [base, &["--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19501"]].concat().iter().map(|s| s.to_string()).collect();
        let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(stderr.contains("E_MESH_DUPLICATE_PORT"), "{stderr}");
        // Overlapping ranges.
        let args: Vec<String> = [base, &["--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502", "--range", "1:10.20.1.128-10.20.1.254", "--range", "2:10.20.1.200-10.20.2.10"]].concat().iter().map(|s| s.to_string()).collect();
        let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(stderr.contains("E_MESH_INVALID_RANGE"), "{stderr}");
        // Core id above 16: refused at parse time.
        let args: Vec<String> = [base, &["--core", "17:10.210.0.17:19517", "--core", "2:10.210.0.2:19502"]].concat().iter().map(|s| s.to_string()).collect();
        let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(stderr.contains("E_MESH_INVALID_CORE"), "{stderr}");
        // Out-of-overlay range: refused before anything is created.
        let args: Vec<String> = [base, &["--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502", "--range", "1:192.168.1.10-192.168.1.20", "--range", "2:10.20.2.128-10.20.2.254"]].concat().iter().map(|s| s.to_string()).collect();
        let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(stderr.contains("E_MESH_INVALID_RANGE"), "{stderr} (out-of-overlay)");
        // Reserved network/broadcast endpoints: refused.
        for bad_range in ["1:10.20.1.0-10.20.1.20", "1:10.20.1.250-10.20.1.255", "1:10.20.1.248-10.20.2.2"] {
            let args: Vec<String> = [base, &["--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502", "--range", bad_range, "--range", "2:10.20.9.128-10.20.9.254"]].concat().iter().map(|s| s.to_string()).collect();
            let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
            assert!(stderr.contains("E_MESH_INVALID_RANGE"), "{bad_range}: {stderr}");
        }
        // Unknown relay peer + self pair.
        let args: Vec<String> = [base, &["--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502", "--relay", "1-9"]].concat().iter().map(|s| s.to_string()).collect();
        let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(stderr.contains("E_MESH_INVALID_RELAY"), "{stderr}");
        let args: Vec<String> = [base, &["--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502", "--relay", "1-1"]].concat().iter().map(|s| s.to_string()).collect();
        let (_, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(stderr.contains("E_MESH_INVALID_RELAY"), "{stderr}");
    }

    #[test]
    fn mesh_parse_validates_limits_bounds() {
        let base: &[&str] = &["/nonexistent/mesh-out", "--state-base", "/var/lib/boreas", "--core", "1:10.210.0.1:19501", "--core", "2:10.210.0.2:19502"];
        for (flag, bad, code) in [
            ("--limits-sessions", "0", "E_MESH_INVALID_LIMITS_SESSIONS"),
            ("--limits-sessions", "1025", "E_MESH_INVALID_LIMITS_SESSIONS"),
            ("--limits-streams-per-session", "65", "E_MESH_INVALID_LIMITS_STREAMS"),
            ("--limits-streams-per-session", "0", "E_MESH_INVALID_LIMITS_STREAMS"),
            ("--limits-buffer-bytes", "1048575", "E_MESH_INVALID_LIMITS_BUFFER"),
            ("--limits-buffer-bytes", "268435457", "E_MESH_INVALID_LIMITS_BUFFER"),
        ] {
            let args: Vec<String> = [base, &[flag, bad]].concat().iter().map(|s| s.to_string()).collect();
            let (status, _, stderr) = call(&args.iter().map(String::as_str).collect::<Vec<_>>());
            assert_eq!(status, 2, "{flag}={bad}");
            assert!(stderr.contains(code), "{flag}={bad}: {stderr}");
        }
        // Valid triple parses and fills defaults for omitted fields.
        let args: Vec<String> = [base, &["--limits-streams-per-session", "8"]].concat().iter().map(|s| s.to_string()).collect();
        let parsed = parse_mesh_args(&args).expect("valid limits parse");
        let limits = parsed.limits.expect("limits present");
        assert_eq!(limits.streams_per_session, 8);
        assert_eq!(limits.sessions, super::super::model::DEFAULT_SESSIONS);
        assert_eq!(limits.buffer_bytes, super::super::model::DEFAULT_BUFFER_BYTES);
    }

    #[test]
    fn mesh_provision_writes_loadable_cores_with_limits_and_refuses_reprovision() {
        use std::os::unix::fs::PermissionsExt;
        if openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
        let base = home.join(format!(".boreas-mesh-cli-test-{}-{}", std::process::id(), {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        }));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let out_dir = base.join("out");
        let state_base = base.join("state");
        let args = MeshArgs {
            out_dir: out_dir.clone(),
            state_base: state_base.clone(),
            cores: vec![
                MeshCoreEntry { core_id: 1, generation: 1, port: 19511, host: Ipv4Addr::new(127, 0, 0, 1) },
                MeshCoreEntry { core_id: 2, generation: 1, port: 19512, host: Ipv4Addr::new(127, 0, 0, 1) },
            ],
            ranges: Vec::new(),
            relay_pairs: vec![(1, 2), (2, 1)],
            validity_hours: 1,
            lease_ttl_seconds: 300,
            limits: Some(Limits { sessions: 8, streams_per_session: 8, buffer_bytes: 2 * 1024 * 1024 }),
            with_edge: true,
            force: false,
        };
        let written = provision_mesh(&args).expect("provision 2-core mesh");
        assert_eq!(written.len(), 2);
        for (index, path) in written.iter().enumerate() {
            let text = std::fs::read_to_string(path).unwrap();
            assert!(text.contains("[limits]\nsessions = 8\nstreams-per-session = 8\nbuffer-bytes = 2097152"), "core {} limits rendered", index + 1);
            assert!(text.contains(&format!("instance = \"core-{}\"", index + 1)), "core {} instance", index + 1);
            let loaded = load::load(path).unwrap_or_else(|e| panic!("core {} on-disk load: {e:?}", index + 1));
            assert_eq!(loaded.config.instance, format!("core-{}", index + 1));
            let limits = match &loaded.config.body {
                super::super::model::Body::Core(core) => core.limits,
                other => panic!("expected Core body, got {other:?}"),
            };
            assert_eq!((limits.sessions, limits.streams_per_session, limits.buffer_bytes), (8, 8, 2 * 1024 * 1024));
            // Per-Core unique bootstrap static: 10.20.<id>.7 — core 1 and
            // core 2 must NOT share 10.20.1.7.
            assert!(text.contains(&format!("10.20.{}.7/32=edge1", index + 1)), "core {} bootstrap static", index + 1);
            // Paired Edge exists AND provisions as Edge from disk.
            let edge_path = out_dir.join(format!("edge-{}.toml", index + 1));
            assert!(edge_path.exists(), "edge {} written", index + 1);
            let edge_loaded = load::load(&edge_path).unwrap_or_else(|e| panic!("edge {} load: {e:?}", index + 1));
            assert_eq!(edge_loaded.config.role, super::super::model::Role::Edge);
            let edge_material = crate::config::v4::material::Material::from_config(&edge_loaded.config)
                .expect("edge material decode")
                .provision(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64)
                .unwrap_or_else(|error| panic!("edge {} material provision: {error}", index + 1));
            assert_eq!(edge_material.role(), super::super::model::Role::Edge);
        }
        // Shared offline keys exist and are 0600.
        let root_key = out_dir.join("root-keys").join("network-root-mldsa65.pem");
        let mode = std::fs::metadata(&root_key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Re-provision into the same state dirs must refuse (live checkpoints).
        let error = provision_mesh(&args).expect_err("second provision must refuse");
        assert!(error.contains("refusing to overwrite existing manifest.checkpoint"), "{error}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mesh_provision_binds_advertised_host_not_loopback() {
        use std::os::unix::fs::PermissionsExt;
        if openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = home.join(format!(".boreas-mesh-bind-test-{}-{}", std::process::id(), COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let args = MeshArgs {
            out_dir: base.join("out"),
            state_base: base.join("state"),
            cores: vec![
                MeshCoreEntry { core_id: 1, generation: 1, port: 19521, host: Ipv4Addr::new(10, 210, 0, 1) },
                MeshCoreEntry { core_id: 2, generation: 1, port: 19522, host: Ipv4Addr::new(10, 210, 0, 2) },
            ],
            ranges: Vec::new(),
            relay_pairs: Vec::new(),
            validity_hours: 1,
            lease_ttl_seconds: 300,
            limits: None,
            with_edge: true,
            force: false,
        };
        let written = provision_mesh(&args).expect("provision non-loopback mesh");
        for (index, path) in written.iter().enumerate() {
            let text = std::fs::read_to_string(path).unwrap();
            let host = args.cores[index].host;
            // Advertise must be the operator host (signed locator host)…
            assert!(text.contains(&format!("advertise = \"direct://{host}:{}\"", args.cores[index].port)), "core {} advertise", index + 1);
            // …and the bind must NOT be loopback (wildcard via
            // Entrance::public or the host itself).
            assert!(!text.contains(&format!("address = \"127.0.0.1:{}\"", args.cores[index].port)), "core {} must not bind loopback under non-loopback advertise", index + 1);
            assert!(text.contains(&format!("address = \"0.0.0.0:{}\"", args.cores[index].port)) || text.contains(&format!("address = \"{host}:{}\"", args.cores[index].port)), "core {} bind", index + 1);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mesh_provision_refuses_symlink_output_and_never_truncates_through_it() {
        use std::os::unix::fs::PermissionsExt;
        if openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = home.join(format!(".boreas-mesh-symlink-test-{}-{}", std::process::id(), COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let out_dir = base.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        // Victim file + symlink doc target. --force must refuse and leave
        // the victim untouched.
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "VICTIM").unwrap();
        std::os::unix::fs::symlink(&victim, out_dir.join("core-1.toml")).unwrap();
        let args = MeshArgs {
            out_dir: out_dir.clone(),
            state_base: base.join("state"),
            cores: vec![
                MeshCoreEntry { core_id: 1, generation: 1, port: 19531, host: Ipv4Addr::new(127, 0, 0, 1) },
                MeshCoreEntry { core_id: 2, generation: 1, port: 19532, host: Ipv4Addr::new(127, 0, 0, 1) },
            ],
            ranges: Vec::new(),
            relay_pairs: Vec::new(),
            validity_hours: 1,
            lease_ttl_seconds: 300,
            limits: None,
            with_edge: true,
            force: true,
        };
        let error = provision_mesh(&args).expect_err("symlink target must refuse");
        assert!(error.contains("symlink"), "{error}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM");
        let _ = std::fs::remove_dir_all(&base);
    }
    fn mesh_test_base(tag: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/root"), PathBuf::from);
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = home.join(format!(".boreas-mesh-{tag}-test-{}-{}", std::process::id(), COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        base
    }

    fn free_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn mesh_args_3core_max_shape(base: &Path, out_dir: PathBuf, state_base: PathBuf) -> MeshArgs {
        let _ = base;
        MeshArgs {
            out_dir,
            state_base,
            cores: vec![
                MeshCoreEntry { core_id: 1, generation: 1, port: free_loopback_port(), host: Ipv4Addr::new(127, 0, 0, 1) },
                MeshCoreEntry { core_id: 2, generation: 1, port: free_loopback_port(), host: Ipv4Addr::new(127, 0, 0, 1) },
                MeshCoreEntry { core_id: 3, generation: 1, port: free_loopback_port(), host: Ipv4Addr::new(127, 0, 0, 1) },
            ],
            ranges: Vec::new(),
            // Every directed relay pair (maximum relay shape) so Core 1
            // carries two relay grants and Cores 2/3 carry one each.
            relay_pairs: vec![(1, 2), (2, 1), (1, 3), (3, 1), (2, 3), (3, 2)],
            validity_hours: 24,
            lease_ttl_seconds: 300,
            limits: Some(Limits { sessions: 8, streams_per_session: 8, buffer_bytes: 2 * 1024 * 1024 }),
            with_edge: true,
            force: false,
        }
    }

    #[test]
    fn mesh_3core_max_shape_provisions_from_disk_under_document_limit() {
        use std::os::unix::fs::PermissionsExt;
        if openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let base = mesh_test_base("3core-max");
        let out_dir = base.join("out");
        let state_base = base.join("state");
        let mut args = mesh_args_3core_max_shape(&base, out_dir.clone(), state_base.clone());
        for i in 0..args.cores.len() {
            loop {
                let port = free_loopback_port();
                if port >= 1024 && !args.cores[..i].iter().any(|c| c.port == port) {
                    args.cores[i].port = port;
                    break;
                }
            }
        }
        let written = provision_mesh(&args).expect("provision 3-core maximum-shape mesh");
        assert_eq!(written.len(), 3);
        let now_us = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let mut max_core_len = 0usize;
        for (index, path) in written.iter().enumerate() {
            let core_id = index + 1;
            // Doc/key files are 0600; out + key + state dirs are 0700.
            let doc_mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(doc_mode & 0o777, 0o600, "core {core_id} doc mode");
            let out_mode = std::fs::metadata(&out_dir).unwrap().permissions().mode();
            assert_eq!(out_mode & 0o777, 0o700, "out dir mode");
            let text = std::fs::read_to_string(path).unwrap();
            max_core_len = max_core_len.max(text.len());
            assert!(
                text.len() < MESH_MAX_DOCUMENT_BYTES,
                "core {core_id} {}B must stay under 1 MiB",
                text.len()
            );
            assert!(
                text.len() <= MESH_MAX_DOCUMENT_BYTES - MESH_DOC_SAFETY_MARGIN_BYTES,
                "core {core_id} {}B must respect safety margin",
                text.len()
            );
            // Relay grants non-empty: every Core in the full mesh relays.
            assert!(text.contains("relay-grants"), "core {core_id} relay grants present");
            assert!(text.contains("[[core.control.relay-grants]]"), "core {core_id} relay entries");
            // Business RouteGrant + ACL present on the Core document.
            assert!(text.contains("[business]"), "core {core_id} business block");
            assert!(text.contains("route-grant = \""), "core {core_id} route grant");
            assert!(text.contains("allowed-udp-ports = [51820]"), "core {core_id} ACL");
            // Real on-disk load + Material::provision (not text parse).
            let loaded = load::load(path).unwrap_or_else(|e| panic!("core {core_id} load::load: {e:?}"));
            assert_eq!(loaded.config.instance, format!("core-{core_id}"));
            assert!(
                loaded.config.business.route_grant.is_some(),
                "core {core_id} business RouteGrant decoded"
            );
            let material = crate::config::v4::material::Material::from_config(&loaded.config)
                .expect("core material decode")
                .provision(now_us)
                .unwrap_or_else(|error| panic!("core {core_id} Material::provision: {error}"));
            assert_eq!(material.role(), super::super::model::Role::Core);
            // Paired Edge: same checks from disk; its RouteGrant ACL must
            // match the Core's (identical [business] block text).
            let edge_path = out_dir.join(format!("edge-{core_id}.toml"));
            let edge_mode = std::fs::metadata(&edge_path).unwrap().permissions().mode();
            assert_eq!(edge_mode & 0o777, 0o600, "edge {core_id} doc mode");
            let edge_text = std::fs::read_to_string(&edge_path).unwrap();
            assert!(edge_text.len() < MESH_MAX_DOCUMENT_BYTES, "edge {core_id} {}B under limit", edge_text.len());
            assert!(edge_text.contains("[business]"), "edge {core_id} business block");
            let biz_of = |doc: &str| -> String {
                let start = doc.find("\n[business]").expect("business block");
                doc[start..].trim_end().to_string()
            };
            assert_eq!(biz_of(&edge_text), biz_of(&text), "core {core_id} Edge business ACL/RouteGrant match");
            let edge_loaded = load::load(&edge_path).unwrap_or_else(|e| panic!("edge {core_id} load::load: {e:?}"));
            assert!(edge_loaded.config.business.route_grant.is_some(), "edge {core_id} RouteGrant decoded");
            let edge_material = crate::config::v4::material::Material::from_config(&edge_loaded.config)
                .expect("edge material decode")
                .provision(now_us)
                .unwrap_or_else(|error| panic!("edge {core_id} Material::provision: {error}"));
            assert_eq!(edge_material.role(), super::super::model::Role::Edge);
            // State dir exists, 0700, with a pinned checkpoint.
            let state_dir = state_base.join("v4").join("52525252525252525252525252525252").join("core").join(format!("core-{core_id}"));
            let state_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode();
            assert_eq!(state_mode & 0o777, 0o700, "core {core_id} state dir mode");
            assert!(state_dir.join("manifest.checkpoint").exists(), "core {core_id} checkpoint pinned");
        }
        eprintln!("MEASURE mesh 3-core max-shape largest core doc = {max_core_len}B (limit {MESH_MAX_DOCUMENT_BYTES}B)");
        let _ = std::fs::remove_dir_all(&base);
    }


    #[test]
    fn mesh_16core_full_mesh_provisions_loads_and_provisions_under_1mib_limit() {
        use std::os::unix::fs::PermissionsExt;
        if openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let base = mesh_test_base("16core-full");
        let out_dir = base.join("out");
        let state_base = base.join("state");
        let mut relay_pairs = Vec::new();
        for a in 1..=16u8 {
            for b in 1..=16u8 {
                if a != b {
                    relay_pairs.push((a, b));
                }
            }
        }
        let cores: Vec<MeshCoreEntry> = (1..=16u8)
            .map(|id| MeshCoreEntry {
                core_id: id,
                generation: 1,
                port: 19500 + u16::from(id),
                host: Ipv4Addr::new(10, 210, 0, id),
            })
            .collect();
        let args = MeshArgs {
            out_dir: out_dir.clone(),
            state_base: state_base.clone(),
            cores,
            ranges: Vec::new(),
            relay_pairs,
            validity_hours: 24,
            lease_ttl_seconds: 300,
            limits: Some(Limits { sessions: 256, streams_per_session: 32, buffer_bytes: 32 * 1024 * 1024 }),
            with_edge: true,
            force: false,
        };
        let written = provision_mesh(&args).expect("16-core full-mesh provision must succeed");
        assert_eq!(written.len(), 16);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        for (index, path) in written.iter().enumerate() {
            let text = std::fs::read_to_string(path).unwrap();
            eprintln!("MEASURE core-{} full-mesh bytes={} (limit={})", index + 1, text.len(), MESH_MAX_DOCUMENT_BYTES);
            assert!(text.len() <= MESH_MAX_DOCUMENT_BYTES, "core {} must fit in 1 MiB", index + 1);
            assert!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777 == 0o600);
            let loaded = load::load(path).expect("real on-disk loader accepts generated 16-core document");
            let mat = crate::config::v4::material::Material::from_config(&loaded.config).unwrap().provision(now).unwrap();
            assert_eq!(mat.role(), Role::Core);
            let edge_path = out_dir.join(format!("edge-{}.toml", index + 1));
            let edge_loaded = load::load(&edge_path).expect("edge document loads");
            let edge_mat = crate::config::v4::material::Material::from_config(&edge_loaded.config).unwrap().provision(now).unwrap();
            assert_eq!(edge_mat.role(), Role::Edge);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mesh_core_count_above_limit_rejected_before_any_state_created() {
        if openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let base = mesh_test_base("over-limit");
        let out_dir = base.join("out");
        let state_base = base.join("state");
        // Parser: 17 cores refused with E_MESH_CORE_COUNT (16 is supported).
        let mut cli_args = vec![out_dir.to_str().unwrap().to_owned(), "--state-base".to_owned(), "/var/lib/boreas".to_owned()];
        for i in 0..17u8 {
            cli_args.push("--core".to_owned());
            cli_args.push(format!("{}:127.0.0.1:{}", (i % 16) + 1, 19600 + u16::from(i)));
        }
        let refs: Vec<&str> = cli_args.iter().map(String::as_str).collect();
        let (status, _, stderr) = call(&refs);
        assert_eq!(status, 2);
        assert!(stderr.contains("E_MESH_CORE_COUNT"), "{stderr}");
        // Programmatic MeshArgs with 17 cores: refused in provision_mesh
        // BEFORE any state dir / checkpoint / out dir is created.
        let args = MeshArgs {
            out_dir: out_dir.clone(),
            state_base: state_base.clone(),
            cores: (0..17u8).map(|i| MeshCoreEntry { core_id: (i % 16) + 1, generation: 1, port: 19600 + u16::from(i), host: Ipv4Addr::new(127, 0, 0, 1) }).collect(),
            ranges: Vec::new(),
            relay_pairs: Vec::new(),
            validity_hours: 1,
            lease_ttl_seconds: 300,
            limits: None,
            with_edge: true,
            force: false,
        };
        let error = provision_mesh(&args).expect_err("17-core mesh must refuse");
        assert!(error.contains("E_MESH_CORE_COUNT"), "{error}");
        assert!(!state_base.exists(), "no state base created: {}", state_base.display());
        assert!(!out_dir.exists(), "no out dir created: {}", out_dir.display());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mesh_bad_output_path_leaves_no_checkpoint() {
        if openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let base = mesh_test_base("bad-output");
        let out_dir = base.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "VICTIM").unwrap();
        std::os::unix::fs::symlink(&victim, out_dir.join("core-2.toml")).unwrap();
        let state_base = base.join("state");
        let args = MeshArgs {
            out_dir: out_dir.clone(),
            state_base: state_base.clone(),
            cores: vec![
                MeshCoreEntry { core_id: 1, generation: 1, port: 19561, host: Ipv4Addr::new(127, 0, 0, 1) },
                MeshCoreEntry { core_id: 2, generation: 1, port: 19562, host: Ipv4Addr::new(127, 0, 0, 1) },
                MeshCoreEntry { core_id: 3, generation: 1, port: 19563, host: Ipv4Addr::new(127, 0, 0, 1) },
            ],
            ranges: Vec::new(),
            relay_pairs: vec![(1, 2), (2, 1)],
            validity_hours: 1,
            lease_ttl_seconds: 300,
            limits: None,
            with_edge: true,
            force: true,
        };
        let error = provision_mesh(&args).expect_err("symlinked output must refuse in preflight");
        assert!(error.contains("symlink"), "{error}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM");
        // Preflight ran BEFORE provision_multi_core: no state dir, no
        // checkpoint, and no other doc was written.
        assert!(!state_base.exists(), "no state created on preflight refusal: {}", state_base.display());
        assert!(!out_dir.join("core-1.toml").exists(), "no doc written on preflight refusal");
        assert!(!out_dir.join("manifest.checkpoint").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Real-process cold start of every generated Core from the 3-Core
    /// maximum-shape mesh. Uses this test binary as the child process and
    /// calls the production `run::start` entry point, with `cfg(test)`'s
    /// `BOREAS_TEST_STATE_BASE` pointing at the mesh's pre-pinned state base.
    /// BUSINESS is disabled only for TUN-less unit-test sandboxes; kernel TUN
    /// business forwarding is covered by `three_core_business_relay_over_kernel_tun`
    /// in the privileged CI acceptance job.
    #[test]
    fn mesh_generated_cores_cold_start_and_bind_listeners() {
        if std::env::var_os("BOREAS_MESH_COLD_CHILD").is_some() {
            let cfg = std::env::var("BOREAS_MESH_COLD_CONFIG").expect("child config path");
            let result = super::super::run::start(&[cfg]);
            panic!("generated Core exited unexpectedly during cold start: {result:?}");
        }
        if openssl::pkey::PKey::private_key_from_seed(
            None,
            openssl::pkey::KeyType::ML_DSA_65,
            None,
            &[3; 32],
        )
        .is_err()
        {
            return;
        }
        let base = mesh_test_base("cold-start");
        let out_dir = base.join("out");
        let state_base = base.join("state");
        let args = mesh_args_3core_max_shape(&base, out_dir.clone(), state_base.clone());
        let written = provision_mesh(&args).expect("provision 3-core mesh for cold start");
        assert_eq!(written.len(), 3);

        let mut children: Vec<(std::process::Child, std::net::SocketAddr)> = Vec::new();
        use std::os::unix::fs::PermissionsExt as _;
        let exe = std::env::current_exe().expect("current test executable");
        for (index, core_path) in written.iter().enumerate() {
            // Disable BUSINESS packet forwarding in a scratch copy of the
            // config so non-root runners without /dev/net/tun can cold boot.
            let raw = std::fs::read_to_string(core_path).unwrap();
            let mut tbl: toml::Table = toml::from_str(&raw).unwrap();
            if let Some(biz) = tbl.get_mut("business").and_then(toml::Value::as_table_mut) {
                biz.insert("enabled".to_owned(), toml::Value::Boolean(false));
            }
            let scratch = core_path.with_file_name(format!("core-cold-{}.toml", index + 1));
            std::fs::write(&scratch, toml::to_string(&tbl).unwrap()).unwrap();
            std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o600)).unwrap();

            let config = load::load(&scratch).unwrap().config;
            let bind_addr = match &config.body {
                super::super::model::Body::Core(body) => {
                    body.listeners[0].bind.socket()
                }
                _ => unreachable!(),
            };
            let child = std::process::Command::new(&exe)
                .arg("--exact")
                .arg("config::v4::provision_mesh_cli::tests::mesh_generated_cores_cold_start_and_bind_listeners")
                .arg("--nocapture")
                .env("BOREAS_MESH_COLD_CHILD", "1")
                .env("BOREAS_MESH_COLD_CONFIG", &scratch)
                .env("BOREAS_TEST_STATE_BASE", &state_base)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn generated Core cold-boot child");
            children.push((child, bind_addr));
        }

        let mut failures = Vec::new();
        for (index, (child, addr)) in children.iter_mut().enumerate() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            let mut bound = false;
            while std::time::Instant::now() < deadline {
                if let Ok(Some(status)) = child.try_wait() {
                    let mut err = String::new();
                    if let Some(mut se) = child.stderr.take() {
                        use std::io::Read as _;
                        let _ = se.read_to_string(&mut err);
                    }
                    failures.push(format!("core {} exited early ({status}): {err}", index + 1));
                    break;
                }
                if std::net::TcpStream::connect_timeout(addr, std::time::Duration::from_millis(150)).is_ok() {
                    bound = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if !bound && failures.len() <= index {
                failures.push(format!("core {} did not bind {addr}", index + 1));
            }
        }
        for (child, _) in children.iter_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&base);
        assert!(failures.is_empty(), "mesh cold-start failures:\n{}", failures.join("\n"));
    }

}
