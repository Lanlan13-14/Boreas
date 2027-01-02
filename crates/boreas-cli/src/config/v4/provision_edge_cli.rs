//! Offline issuance of additional dynamic Edges against an existing Core
//! material bundle, without rotating the network root or the dynamic pool.
//!
//! The operator supplies an existing dynamic Core TOML plus a signing
//! directory holding the lab root and IdentityAuthority private keys (as
//! persisted by `provision-core`). The new Edge reuses the Core's verified
//! dynamic bundle (directory/fence/issuer-authorization/heads) verbatim,
//! receives a fresh bootstrap slot + device identity + RouteGrant for the
//! requested `device-id`, and is self-verified in-process
//! (`load` + `Material::from_config` + `provision(now_us)`) before anything
//! is written to disk.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

use std::fs;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::pkey::{PKey, Private};
use openssl::x509::X509;

use super::control_provision::{
    DynamicLeasePolicy, hex, issue_edge_bootstrap_slot,
};
use super::load::load;
use super::material::{Material, ProvisionedMaterial};
use super::model::{Body, Role};

const ROOT_PQ_FILE: &str = "network-root-mldsa65.pem";
const IA_PQ_FILE: &str = "identity-authority-mldsa65.pem";

/// Parsed `issue-dynamic-edge` invocation.
#[derive(Clone, Debug)]
pub struct IssueEdgeArgs {
    pub core_toml: PathBuf,
    pub out_dir: PathBuf,
    pub signing_dir: PathBuf,
    pub root_keys_dir: Option<PathBuf>,
    pub ia_keys_dir: Option<PathBuf>,
    pub device_id: u16,
    #[allow(dead_code)]
    pub device_label: Option<String>,
    pub static_reserve_ip: Option<Ipv4Addr>,
    /// Issue a static Edge with this root-signed address instead of a lease.
    pub static_address: Option<Ipv4Addr>,
    pub validity_hours: u64,
    pub lease_ttl_seconds: Option<u64>,
    /// Allowed UDP service ports. Empty: any overlay traffic.
    pub udp_ports: Vec<u16>,
    /// Spell out every signed object instead of the minimal bundled form.
    pub full_materials: bool,
    pub force: bool,
}

impl IssueEdgeArgs {
    /// Parse CLI tokens after `issue-dynamic-edge`. `Err` is a stable
    /// machine-readable error code (no user input echoed).
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut positional: Vec<String> = Vec::new();
        let mut signing_dir: Option<PathBuf> = None;
        let mut root_keys_dir: Option<PathBuf> = None;
        let mut ia_keys_dir: Option<PathBuf> = None;
        let mut device_id: Option<u16> = None;
        let mut device_label: Option<String> = None;
        let mut static_reserve_ip: Option<Ipv4Addr> = None;
        let mut static_address: Option<Ipv4Addr> = None;
        let mut validity_hours: u64 = 24;
        let mut lease_ttl_seconds: Option<u64> = None;
        let mut udp_ports: Vec<u16> = Vec::new();
        let mut full_materials = false;
        let mut force = false;
        let mut i = 0usize;
        while i < args.len() {
            let a = args[i].as_str();
            let take = |i: &mut usize| -> Result<String, String> {
                *i += 1;
                args.get(*i)
                    .cloned()
                    .ok_or_else(|| "E_ISSUE_USAGE".to_owned())
            };
            match a {
                "--signing-dir" => signing_dir = Some(PathBuf::from(take(&mut i)?)),
                "--root-keys-dir" | "--root-keys" => {
                    root_keys_dir = Some(PathBuf::from(take(&mut i)?))
                }
                "--ia-keys-dir" | "--ia-keys" => ia_keys_dir = Some(PathBuf::from(take(&mut i)?)),
                "--device-id" | "--device" => {
                    let v = take(&mut i)?;
                    let parsed = v
                        .strip_prefix("0x")
                        .map_or_else(|| v.parse::<u32>(), |h| u32::from_str_radix(h, 16));
                    device_id = Some(
                        parsed
                            .ok()
                            .and_then(|n| u16::try_from(n).ok())
                            .ok_or_else(|| "E_ISSUE_INVALID_DEVICE_ID".to_owned())?,
                    );
                }
                "--device-label" => device_label = Some(take(&mut i)?),
                "--static-reserve-ip" => {
                    let v = take(&mut i)?;
                    static_reserve_ip = Some(
                        v.parse::<Ipv4Addr>()
                            .map_err(|_| "E_ISSUE_INVALID_IP".to_owned())?,
                    );
                }
                "--static-address" => {
                    let v = take(&mut i)?;
                    // Accept the exact form the Edge document uses, too.
                    static_address = Some(
                        v.strip_suffix("/32")
                            .unwrap_or(&v)
                            .parse::<Ipv4Addr>()
                            .map_err(|_| "E_ISSUE_INVALID_IP".to_owned())?,
                    );
                }
                "--validity-hours" => {
                    let v = take(&mut i)?;
                    validity_hours = v
                        .parse::<u64>()
                        .map_err(|_| "E_ISSUE_INVALID_VALIDITY".to_owned())?;
                }
                "--lease-ttl-seconds" => {
                    let v = take(&mut i)?;
                    let parsed = v
                        .parse::<u64>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("E_ISSUE_INVALID_LEASE_TTL")?;
                    lease_ttl_seconds = Some(parsed);
                }
                "--udp-port" => {
                    let v = take(&mut i)?;
                    let p: u16 = v
                        .parse()
                        .map_err(|_| "E_ISSUE_INVALID_UDP_PORT".to_owned())?;
                    if p == 0 {
                        return Err("E_ISSUE_INVALID_UDP_PORT".into());
                    }
                    udp_ports.push(p);
                }
                "--full-materials" => full_materials = true,
                "--minimal" => full_materials = false,
                "--force" => force = true,
                _ if a.starts_with('-') => return Err("E_ISSUE_USAGE".into()),
                _ => positional.push(a.to_owned()),
            }
            i += 1;
        }
        if positional.len() != 2 {
            return Err("E_ISSUE_USAGE".into());
        }
        let device_id = device_id.ok_or("E_ISSUE_USAGE")?;
        if device_id == 0 {
            return Err("E_ISSUE_INVALID_DEVICE_ID".into());
        }
        let signing_dir = signing_dir.or_else(|| {
            if root_keys_dir.is_some() && ia_keys_dir.is_some() {
                root_keys_dir
                    .as_ref()
                    .and_then(|r| r.parent().map(Path::to_path_buf))
            } else {
                None
            }
        });
        if signing_dir.is_none() && !(root_keys_dir.is_some() && ia_keys_dir.is_some()) {
            return Err("E_ISSUE_USAGE".into());
        }
        if validity_hours == 0 || lease_ttl_seconds == Some(0) {
            return Err("E_ISSUE_USAGE".into());
        }
        Ok(Self {
            core_toml: PathBuf::from(&positional[0]),
            out_dir: PathBuf::from(&positional[1]),
            signing_dir: signing_dir.unwrap_or_default(),
            root_keys_dir,
            ia_keys_dir,
            device_id,
            device_label,
            static_reserve_ip,
            static_address,
            validity_hours,
            lease_ttl_seconds,
            udp_ports,
            full_materials,
            force,
        })
    }
}

fn now_us() -> Result<u64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_micros() as u64)
}

/// Reject symlinked directories/files and group/other-readable key files.
fn read_signing_key(path: &Path) -> Result<String, String> {
    let md =
        fs::symlink_metadata(path).map_err(|e| format!("signing key {}: {e}", path.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("E_ISSUE_KEY_SYMLINK: {}", path.display()));
    }
    if !md.is_file() {
        return Err(format!("E_ISSUE_KEY_NOT_FILE: {}", path.display()));
    }
    let mode = md.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "E_ISSUE_KEY_PERMISSIONS: {} must be mode 0600",
            path.display()
        ));
    }
    fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

fn check_dir_not_symlink(path: &Path) -> Result<(), String> {
    let md =
        fs::symlink_metadata(path).map_err(|e| format!("signing dir {}: {e}", path.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("E_ISSUE_KEY_SYMLINK: {}", path.display()));
    }
    Ok(())
}

/// Resolve the four signing-key file locations. Precedence: explicit
/// `--root-keys-dir`/`--ia-keys-dir`, then `<signing-dir>/root-keys` +
/// `<signing-dir>/ia-keys` subdirectories, then flat files directly under
/// `--signing-dir`.
fn resolve_key_paths(args: &IssueEdgeArgs) -> (PathBuf, PathBuf) {
    let root_dir = args.root_keys_dir.clone().unwrap_or_else(|| {
        let nested = args.signing_dir.join("root-keys");
        if nested.is_dir() {
            nested
        } else {
            args.signing_dir.clone()
        }
    });
    let ia_dir = args.ia_keys_dir.clone().unwrap_or_else(|| {
        let nested = args.signing_dir.join("ia-keys");
        if nested.is_dir() {
            nested
        } else {
            args.signing_dir.clone()
        }
    });
    (root_dir.join(ROOT_PQ_FILE), ia_dir.join(IA_PQ_FILE))
}

struct SigningKeys {
    root_pq: PKey<Private>,
    ia_pq_pem: String,
}

fn load_signing_keys(args: &IssueEdgeArgs) -> Result<SigningKeys, String> {
    check_dir_not_symlink(&args.signing_dir)?;
    if let Some(d) = &args.root_keys_dir {
        check_dir_not_symlink(d)?;
    }
    if let Some(d) = &args.ia_keys_dir {
        check_dir_not_symlink(d)?;
    }
    let (root_pq_path, ia_pq_path) = resolve_key_paths(args);
    let root_pq_pem = read_signing_key(&root_pq_path)?;
    let ia_pq_pem = read_signing_key(&ia_pq_path)?;
    let root_pq = PKey::private_key_from_pem(root_pq_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
    // Validate IA PEM parses before any signing happens.
    PKey::private_key_from_pem(ia_pq_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
    Ok(SigningKeys { root_pq, ia_pq_pem })
}

/// Overlay prefix for the new Edge's RouteGrant, derived from the Core's
/// verified signed policy — never from the (unsigned, or any fixed
/// default) config text. The signed policy names exactly one overlay
/// `/16`; the grant must cover that prefix and nothing wider.
fn route_prefix_from_core(
    policy: &boreas_pki::VerifiedNetworkContext,
) -> Result<(Ipv4Addr, u8), String> {
    let overlay = boreas_pki::OverlayPrefix::new(
        policy.overlay_base(),
        boreas_pki::OverlayPrefix::PREFIX_LEN,
    )
    .map_err(|_| "E_ISSUE_POLICY_OVERLAY".to_owned())?;
    Ok((Ipv4Addr::from(overlay.base()), overlay.prefix_len()))
}

/// Issue a RouteAuthority grant scoped to the signed-policy overlay only.
///
fn b64_std(bytes: &[u8]) -> String {
    super::control_provision::b64(bytes)
}

fn hex_lo(bytes: &[u8]) -> String {
    hex(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum IssueMode {
    Dynamic,
    Static,
}

/// Core issuing logic, path-parameterised for tests. Returns the written
/// Edge TOML path on success.
pub fn issue_dynamic_edge(args: &IssueEdgeArgs) -> Result<PathBuf, String> {
    issue_edge_inner(args, IssueMode::Dynamic, None)
}

/// Issue one additional static Edge against an existing Core.
///
/// The Core may be static (`dynamic = false`) or dynamic; the new Edge
/// always carries a root-signed static assignment and no dynamic
/// material. The address + device are atomically reserved in the
/// Core state's reservation store (see `static_reservation`) before
/// anything is written, and the signed admission record is re-verified
/// against the verified Core before the reservation is committed.
pub fn issue_static_edge(args: &IssueEdgeArgs) -> Result<PathBuf, String> {
    issue_static_edge_inner(args, None)
}

#[cfg(test)]
pub(crate) fn issue_static_edge_with_state_root_for_test(
    args: &IssueEdgeArgs,
    state_root: &Path,
) -> Result<PathBuf, String> {
    issue_static_edge_inner(args, Some(state_root.to_path_buf()))
}
fn issue_static_edge_inner(
    args: &IssueEdgeArgs,
    state_root_override: Option<PathBuf>,
) -> Result<PathBuf, String> {
    if args.static_address.is_none() {
        return Err("E_ISSUE_STATIC_ADDRESS_REQUIRED".into());
    }
    if args.static_reserve_ip.is_some() {
        return Err("E_ISSUE_STATIC_RESERVE_UNSUPPORTED".into());
    }
    if args.lease_ttl_seconds.is_some() {
        return Err("E_ISSUE_STATIC_LEASE_TTL_UNSUPPORTED".into());
    }
    issue_edge_inner(args, IssueMode::Static, state_root_override)
}

fn issue_edge_inner(
    args: &IssueEdgeArgs,
    mode: IssueMode,
    state_root_override: Option<PathBuf>,
) -> Result<PathBuf, String> {
    if args.device_id == 0 {
        return Err("E_ISSUE_INVALID_DEVICE_ID".into());
    }
    if mode == IssueMode::Static
        && args.validity_hours > super::control_provision::MAX_VALIDITY_HOURS
    {
        return Err("E_ISSUE_INVALID_VALIDITY".into());
    }
    let keys = load_signing_keys(args)?;

    // 1. Load + verify the existing Core material.
    let loaded = load(&args.core_toml).map_err(|e| e.to_string())?;
    let config = &loaded.config;
    if config.role != Role::Core {
        return Err("E_ISSUE_CORE_REQUIRED".into());
    }
    let material =
        Material::from_config(config).map_err(|e| format!("E_ISSUE_CORE_MATERIAL: {e:?}"))?;
    let now = now_us()?;
    let provisioned = material
        .provision(now)
        .map_err(|e| format!("E_ISSUE_CORE_PROVISION: {e:?}"))?;
    let core = provisioned.as_core().ok_or("E_ISSUE_CORE_REQUIRED")?;
    // Static issuance is the path for static Cores (`dynamic_context`
    // is `None` there by construction). On a dynamic Core the static
    // path is still available but the address must not fall in the pool.
    let dynamic_opt = core.dynamic_context().cloned();
    if mode == IssueMode::Dynamic && dynamic_opt.is_none() {
        return Err("E_ISSUE_CORE_NOT_DYNAMIC".into());
    }
    let policy = core.policy();
    let pin = core.network_root_pin().clone();
    let net_id = config.trust.network.octets();

    // Static pre-checks against the *verified* Core and its named Edge.
    // A reservation alone grants nothing; these only fail fast before
    // signing so a doomed issuance leaves no files behind.
    let mut reservation_guard: Option<(
        PathBuf,
        super::static_reservation::ReservationLock,
        super::static_reservation::ReservationStore,
    )> = None;
    if mode == IssueMode::Static {
        let address = args
            .static_address
            .ok_or("E_ISSUE_STATIC_ADDRESS_REQUIRED")?;
        check_static_intent(config, core, args.device_id, address, now)?;
        // Serialize reservation commits per Core state root, then
        // re-read both the reservation store and the installed
        // admission directory under the lock before signing anything.
        let state_root = if let Some(path) = state_root_override.as_ref() {
            fs::create_dir_all(path)
                .map_err(|e| format!("E_ISSUE_STATIC_STATE_ROOT: {e}"))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("E_ISSUE_STATIC_STATE_ROOT: {e}"))?;
            path.clone()
        } else {
            super::run::core_state_root(config)
                .map_err(|e| format!("E_ISSUE_STATIC_STATE_ROOT: {e}"))?
        };
        let lock = super::static_reservation::lock(&state_root)?;
        let store = super::static_reservation::read(&state_root)?;
        check_reservation_available(&store, args.device_id, address)?;
        check_admission_directory_available(config, &state_root, args.device_id, address, now)?;
        reservation_guard = Some((state_root, lock, store));
    }

    // 2. Root pin equality: signing root must be the Core's root.
    let signing_pin = boreas_pki::root_authorization::NetworkRootPin::provisioned(
        net_id,
        boreas_proto::objects::MldsaParameterSet::Mldsa65,
        keys.root_pq
            .public_key_to_der()
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("E_ISSUE_ROOT_PIN: {e:?}"))?;
    let signing_fp = signing_pin
        .fingerprint()
        .map_err(|e| format!("E_ISSUE_ROOT_PIN: {e:?}"))?;
    let core_fp = pin
        .fingerprint()
        .map_err(|e| format!("E_ISSUE_ROOT_PIN: {e:?}"))?;
    if signing_fp != core_fp {
        return Err("E_ISSUE_ROOT_PIN_MISMATCH".into());
    }

    // 3+4. Mode-specific addressing material. Dynamic copies the Core's
    // already-verified directory/fence/issuer-authorization/heads/epoch/
    // lease fields verbatim (see the render step: every dynamic `[hop]`
    // field except `device-identity` comes straight from the Core's
    // verified `[hop]`) and signs a fresh DeviceIdentity. Regenerating a
    // directory here would only be deterministic for a single-range
    // Core; a joint multi-Core directory carries every Core's range, so
    // it must be copied exactly, never re-issued. Static needs neither:
    // its only authority is the root-signed assignment in the slot below,
    // with the validity window capped by the verified policy.
    #[allow(clippy::type_complexity)]
    let (home_core_id, core_generation, start, expires, dynamic_parts): (
        u8,
        u64,
        u64,
        u64,
        Option<(DynamicLeasePolicy, u64, (Vec<u8>, String), [u8; 4])>,
    ) = if mode == IssueMode::Static {
        let dynamic = dynamic_opt.as_ref();
        let home_core_id = core.own_core().core_id();
        let core_generation = core.own_core().identity_generation();
        let (policy_start, policy_expiry) = policy.validity();
        let validity_us = args
            .validity_hours
            .checked_mul(3600 * 1_000_000)
            .ok_or("E_ISSUE_INVALID_VALIDITY")?;
        let expires = now
            .checked_add(validity_us)
            .ok_or("E_ISSUE_INVALID_VALIDITY")?
            .min(policy_expiry);
        if expires <= now || expires <= policy_start {
            return Err("E_ISSUE_VALIDITY_WINDOW".into());
        }
        let start = now.saturating_sub(120_000_000).max(policy_start).max(1);
        let first = dynamic.map_or(args.static_address.unwrap().octets(), |d| {
            d.pool().addresses()[0].address().octets()
        });
        (home_core_id, core_generation, start, expires, {
            let _ = first;
            None
        })
    } else {
        let dynamic = dynamic_opt.as_ref().expect("dynamic checked above");
        let identity_stmt = dynamic.identity().statement().clone();
        let issuer_record = dynamic.issuer_authorization().issuer_record();
        if identity_stmt.issuer_authorization_epoch != dynamic.issuer_epoch() {
            return Err("E_ISSUE_ISSUER_EPOCH_MISMATCH".into());
        }
        let issuer_epoch = dynamic.issuer_epoch();
        let home_core_id = identity_stmt.home_core_id;
        let core_generation = core.own_core().identity_generation();
        let lease = dynamic.lease_policy();
        let to_secs = |d: boreas_pki::v4_lease::LeaseDuration| d.micros() / 1_000_000;
        let lease_policy = DynamicLeasePolicy {
            ack_timeout_seconds: to_secs(lease.0).max(1),
            // Pool context (ack/ttl/hold windows) MUST equal Core's verified pool.
            lease_ttl_seconds: args
                .lease_ttl_seconds
                .unwrap_or_else(|| to_secs(lease.1).max(1)),
            hold_floor_seconds: to_secs(lease.2).max(1),
            hold_ceiling_seconds: to_secs(lease.3).max(1),
            release_hold_seconds: to_secs(lease.4).max(1),
        };
        if lease_policy.lease_ttl_seconds != to_secs(lease.1).max(1) {
            // A dynamic pool has one allocator context on Core. Emitting a
            // different TTL on a new Edge would desynchronize pool context checks.
            return Err("E_ISSUE_TTL_MISMATCH".into());
        }
        let addresses = dynamic.pool().addresses();
        if addresses.is_empty() {
            return Err("E_ISSUE_POOL_EMPTY".into());
        }
        let first = addresses[0].address();
        let last = addresses[addresses.len() - 1].address();
        let mut first_oct = first.octets();
        let mut last_oct = last.octets();
        if u32::from_be_bytes(first_oct) > u32::from_be_bytes(last_oct) {
            std::mem::swap(&mut first_oct, &mut last_oct);
        }

        // The signed directory/fence/issuer objects were issued for a
        // fixed validity window; the copied bundle stays inside it, and
        // the fresh identity/slot/grant windows are capped by it too.
        let (bundle_start, bundle_expiry) = dynamic.directory_validity();
        let (fence_start, fence_expiry) = dynamic.fence_validity();
        let (identity_start, identity_expiry) = dynamic.identity_validity();
        let window_start = bundle_start.max(fence_start).max(identity_start);
        let window_expiry = bundle_expiry.min(fence_expiry).min(identity_expiry);
        let validity_us = args
            .validity_hours
            .checked_mul(3600 * 1_000_000)
            .ok_or("E_ISSUE_INVALID_VALIDITY")?;
        let expires = now
            .checked_add(validity_us)
            .ok_or("E_ISSUE_INVALID_VALIDITY")?
            .min(window_expiry);
        if expires <= now || expires <= window_start {
            return Err("E_ISSUE_VALIDITY_WINDOW".into());
        }
        let start = now.saturating_sub(120_000_000).max(window_start).max(1);

        // The Core's verified directory must be the signed joint
        // directory: it carries this Core's range at the verified
        // allocator epoch (extra peer ranges are expected on a joint
        // Core and are copied verbatim below). Anything else is a Core
        // whose dynamic material does not bind to itself — refuse
        // rather than mint an Edge against a mismatched directory.
        let own_range = dynamic
            .directory()
            .ranges()
            .iter()
            .find(|r| r.core == home_core_id)
            .ok_or("E_ISSUE_DIRECTORY_CORE_RANGE")?;
        if own_range.allocator_epoch != dynamic.allocator_epoch()
            || u32::from_be_bytes(first_oct) != own_range.first
            || u32::from_be_bytes(last_oct) != own_range.last
            || dynamic.directory().sequence() != dynamic.directory_head_sequence()
            || dynamic.directory().hash() != dynamic.directory_head_hash()
        {
            return Err("E_ISSUE_DIRECTORY_MISMATCH".into());
        }
        let fence_stmt = dynamic.fence().statement();
        if fence_stmt.core != home_core_id
            || fence_stmt.allocator_epoch != dynamic.allocator_epoch()
            || fence_stmt.sequence != dynamic.fence_head_sequence()
            || fence_stmt.directory_hash != dynamic.directory_head_hash()
            || fence_stmt.directory_sequence != dynamic.directory_head_sequence()
        {
            return Err("E_ISSUE_FENCE_MISMATCH".into());
        }

        // The supplied IA signing key must be the key the Core's verified
        // issuer authorization names; otherwise the fresh identity below
        // could never verify against that authorization.
        {
            let ia_pq = PKey::private_key_from_pem(keys.ia_pq_pem.as_bytes())
                .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
            let ia_der = ia_pq
                .public_key_to_der()
                .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
            if ia_der != issuer_record.mldsa_public_key_der {
                return Err("E_ISSUE_IA_KEY_MISMATCH".into());
            }
        }

        // Fresh device identity (epoch taken from the Core bundle).
        let dev_keys: (Vec<u8>, String) = {
            let ia_pq = PKey::private_key_from_pem(keys.ia_pq_pem.as_bytes())
                .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
            let dev_pq = super::control_provision::gen_mldsa65();
            let stmt = boreas_proto::v4_device_identity::DeviceIdentity {
                net_id,
                issuer_key_id: issuer_record.issuer_key_id.clone(),
                issuer_generation: issuer_record.issuer_generation,
                issuer_authorization_epoch: issuer_epoch,
                device_id: args.device_id,
                identity_generation: 1,
                seq: 1,
                not_before: start,
                expires,
                previous_object_hash: None,
                home_core_id,
                mldsa_pub: dev_pq.raw_public_key().map_err(|e| e.to_string())?,
                policy_epoch: policy.seq(),
                scope: vec![1],
            };
            let tbs = stmt
                .encode()
                .map_err(|e| format!("E_ISSUE_IDENTITY: {e:?}"))?;
            let input = boreas_proto::v4_device_identity::signature_input(&tbs)
                .map_err(|e| format!("E_ISSUE_IDENTITY: {e:?}"))?;
            let envelope = boreas_proto::v4_device_identity::Envelope {
                tbs,
                mldsa65: super::control_provision::sign1(&ia_pq, &input),
            }
            .encode()
            .map_err(|e| format!("E_ISSUE_IDENTITY: {e:?}"))?;
            let pq_pem = String::from_utf8(
                dev_pq
                    .private_key_to_pem_pkcs8()
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            (envelope, pq_pem)
        };
        (
            home_core_id,
            core_generation,
            start,
            expires,
            Some((lease_policy, issuer_epoch, dev_keys, first_oct)),
        )
    };
    let is_static = mode == IssueMode::Static || args.static_address.is_some();

    // 5. Bootstrap slot + RouteGrant for the new device.
    let ia_pq_key = PKey::private_key_from_pem(keys.ia_pq_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
    let ia_cert_pem = {
        let hop = config.hop.as_ref().ok_or("E_ISSUE_CORE_MATERIAL")?;
        hop.get("identity-ca")
            .and_then(|v| v.as_str())
            .ok_or("E_ISSUE_CORE_MATERIAL")?
            .to_owned()
    };
    let ia_cert =
        X509::from_pem(ia_cert_pem.as_bytes()).map_err(|e| format!("E_ISSUE_IA_CERT: {e}"))?;
    if args.static_address.is_some() && args.static_reserve_ip.is_some() {
        return Err("E_ISSUE_USAGE".into());
    }
    let static_ip = if mode == IssueMode::Static {
        args.static_address.expect("static checked above").octets()
    } else if let Some(ip) = args.static_address.or(args.static_reserve_ip) {
        ip.octets()
    } else {
        dynamic_parts.as_ref().expect("dynamic parts").3
    };
    let slot = issue_edge_bootstrap_slot(
        &keys.root_pq,
        &ia_pq_key,
        &ia_cert,
        &pin,
        &policy,
        net_id,
        home_core_id,
        core_generation,
        &[],
        args.device_id,
        1,
        static_ip,
        start,
        expires,
    );

    let (prefix_ip, prefix_len) = route_prefix_from_core(&policy)?;
    let (_route_auth, ra_raw, ra_pq, grant_env) =
        super::route_authority::issue_route_authority_and_grant_in_overlay(
            net_id, args.device_id, prefix_ip, prefix_len, policy.overlay_base(),
            now, expires, &keys.root_pq, &pin,
        )?;

    // 6. Render the Edge TOML. The [hop] dynamic fields are copied from the
    //    verified Core bundle verbatim (only device-identity is new).
    let endpoint = match &config.body {
        Body::Core(core_body) => core_body
            .listeners
            .first()
            .map_or_else(|| "127.0.0.1:7443".to_owned(), |l| l.advertise.to_string()),
        Body::Edge(_) => return Err("E_ISSUE_CORE_REQUIRED".into()),
    };
    let port_list = args
        .udp_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let ports = if port_list.is_empty() {
        String::new()
    } else {
        format!("allowed-udp-ports = [{port_list}]\n")
    };
    let biz = format!(
        "\n[business]\nenabled = true\n{ports}route-grant = \"{}\"\nroute-grant-authorization = \"{}\"\nroute-grant-mldsa65 = \"{}\"\n",
        b64_std(&grant_env),
        b64_std(&ra_raw),
        hex_lo(&ra_pq),
    );

    let hop = config.hop.as_ref().ok_or("E_ISSUE_CORE_MATERIAL")?;
    let get_str = |key: &str| -> Result<String, String> {
        hop.get(key)
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
            .ok_or_else(|| "E_ISSUE_CORE_MATERIAL".to_owned())
    };
    let get_u64 = |key: &str| -> Result<u64, String> {
        hop.get(key)
            .and_then(|v| v.as_integer())
            .map(|n| n as u64)
            .ok_or_else(|| "E_ISSUE_CORE_MATERIAL".to_owned())
    };
    let toml_q = |v: &str| -> String {
        let escaped = v
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "");
        format!("\"{escaped}\"")
    };

    let (dev_keys_opt, lease_policy_opt, issuer_epoch_opt) = match &dynamic_parts {
        Some((lease_policy, issuer_epoch, dev_keys, _)) => {
            (Some(dev_keys), Some(*lease_policy), Some(*issuer_epoch))
        }
        None => (None, None, None),
    };
    let device_identity_b64 =
        dev_keys_opt.map_or_else(String::new, |dev_keys| b64_std(&dev_keys.0));
    let mut text = String::new();
    text.push_str("version = 4\n");
    text.push_str(&format!("endpoint = {}\n", toml_q(&endpoint)));
    let is_wss = endpoint.starts_with("wss://");
    let alternates: Vec<String> = match &config.body {
        Body::Core(core_body) => core_body
            .public_locators_matching(is_wss)
            .into_iter()
            .filter(|u| u != &endpoint)
            .collect(),
        _ => Vec::new(),
    };
    if !alternates.is_empty() {
        let items: Vec<String> = alternates.iter().map(|a| toml_q(a)).collect();
        text.push_str(&format!("endpoints = [{}]\n", items.join(", ")));
    }
    if let Some(address) = args.static_address {
        text.push_str(&format!("address = \"{address}/32\"\n"));
    }
    text.push_str("[credential]\n");
    text.push_str(&format!("private = {}\n", toml_q(&slot.edge_tls_key_pem)));
    text.push_str(&format!(
        "certificate = {}\n",
        toml_q(&slot.edge_tls_cert_pem)
    ));
    if !is_static {
        let dev_keys = dev_keys_opt.expect("dynamic device keys");
        text.push_str(&format!(
            "device-mldsa65-private = {}\n",
            toml_q(&dev_keys.1)
        ));
    }
    text.push_str("[trust]\n");
    text.push_str(&format!("network = \"{}\"\n", hex(&net_id)));
    text.push_str(&format!("root-pin = \"{}\"\n", hex(&core_fp)));
    text.push_str(&format!(
        "policy = {}\n",
        toml_q(config.trust.policy.as_str())
    ));
    text.push_str("[hop]\n");
    for key in [
        "roots",
        "policy-mldsa65",
        "core-hop",
        "core-hop-mldsa65",
        "operational-mldsa65",
    ] {
        text.push_str(&format!("{key} = \"{}\"\n", get_str(key)?));
    }
    text.push_str(&format!(
        "core-id = {}\ncore-generation = {}\n",
        get_u64("core-id")?,
        get_u64("core-generation")?
    ));
    text.push_str(&format!(
        "identity-ca = {}\n",
        toml_q(&get_str("identity-ca")?)
    ));
    // Edge `core-operational` is the Core's root operational grant, which
    // the Core document carries as [node].root-grant (not a [hop] key).
    let core_operational_b64 = match &config.body {
        Body::Core(core_body) => core_body.root_grant.expose().to_owned(),
        Body::Edge(_) => return Err("E_ISSUE_CORE_REQUIRED".into()),
    };
    text.push_str(&format!("core-operational = \"{core_operational_b64}\"\n"));
    // access + edge-hop from the fresh slot
    text.push_str(&format!(
        "access = \"{}\"\n",
        b64_std(&slot.initial_access_tbs)
    ));
    text.push_str(&format!(
        "access-mldsa65 = \"{}\"\n",
        slot.initial_access_pq_hex
    ));
    text.push_str(&format!("edge-device-id = {}\n", args.device_id));
    text.push_str("edge-identity-generation = 1\n");
    text.push_str(&format!("edge-hop = \"{}\"\n", b64_std(&slot.edge_hop_tbs)));
    text.push_str(&format!(
        "edge-hop-mldsa65 = \"{}\"\n",
        slot.edge_hop_pq_hex
    ));
    if is_static {
        text.push_str(&super::control_provision::render_static_assignment_hop(
            &slot,
        ));
    } else {
        let lease_policy = lease_policy_opt.expect("dynamic lease policy");
        let issuer_epoch = issuer_epoch_opt.expect("dynamic issuer epoch");
        // Dynamic bundle: the Core's already-verified public directory,
        // fence, issuer-authorization and heads are copied verbatim from
        // its `[hop]` (single-range or joint multi-range directory
        // alike); only `device-identity` above is newly signed.
        for key in [
            "directory",
            "directory-mldsa65",
            "fence",
            "fence-mldsa65",
            "issuer-authorization",
            "issuer-mldsa65",
            "directory-head-hash",
            "fence-head-digest",
        ] {
            text.push_str(&format!("{key} = \"{}\"\n", get_str(key)?));
        }
        text.push_str(&format!("device-identity = \"{device_identity_b64}\"\n"));
        text.push_str(&format!(
            "allocator-epoch = {}\n",
            get_u64("allocator-epoch")?
        ));
        text.push_str(&format!(
            "ack-timeout-seconds = {}\n",
            get_u64("ack-timeout-seconds")?
        ));
        text.push_str(&format!(
            "lease-ttl-seconds = {}\n",
            lease_policy.lease_ttl_seconds
        ));
        text.push_str(&format!(
            "hold-floor-seconds = {}\n",
            get_u64("hold-floor-seconds")?
        ));
        text.push_str(&format!(
            "hold-ceiling-seconds = {}\n",
            get_u64("hold-ceiling-seconds")?
        ));
        text.push_str(&format!(
            "release-hold-seconds = {}\n",
            get_u64("release-hold-seconds")?
        ));
        text.push_str(&format!("issuer-epoch = {}\n", issuer_epoch));
        text.push_str(&format!(
            "directory-head-sequence = {}\n",
            get_u64("directory-head-sequence")?
        ));
        text.push_str(&format!(
            "fence-head-sequence = {}\n",
            get_u64("fence-head-sequence")?
        ));
    }
    text.push_str(&biz);

    // 7. Stage inside the private out_dir (never /tmp, which is 01777 and
    // shared with other users on real Linux hosts), self-verify the exact
    // staged file through the real loader + Material::provision, then
    // atomically rename into place on success.
    let out_path = args.out_dir.join(format!("edge-{}.toml", args.device_id));
    if !args.full_materials {
        let full: toml::Table = text.parse().map_err(|_| "E_ISSUE_RENDER")?;
        text = super::credential_bundle::minimize(&full).map_err(|e| e.to_string())?;
    }
    // Verify the Core's side of this Edge before leaving any file behind.
    let record = admission_record(config, &text, &slot.edge_tls_cert_pem, now)?;
    write_verified_edge(&args.out_dir, &out_path, &text, now, args.force)?;
    super::edge_admission::write_private(&admission_path(&out_path), &record.encode())
        .map_err(|e| format!("E_ISSUE_ADMISSION: {e}"))?;
    if let Some((state_root, _lock, _store)) = reservation_guard {
        // Re-read under the lock: another issuer may have committed
        // while this one was signing. The Edge files above are already
        // renamed, so a late conflict here must roll them back rather
        // than strand an unreserved (therefore unadmittable) Edge.
        // A malformed or unreadable store is fatal: reusing the
        // in-memory snapshot could double-book an address written by
        // another issuer between the pre-check and this commit.
        let mut fresh = match super::static_reservation::read(&state_root) {
            Ok(store) => store,
            Err(e) => {
                let _ = fs::remove_file(&out_path);
                let _ = fs::remove_file(admission_path(&out_path));
                return Err(e);
            }
        };
        let reservation = super::static_reservation::Reservation {
            device_id: args.device_id,
            identity_generation: 1,
            address: Ipv4Addr::from(static_ip),
            core_id: home_core_id,
            core_generation,
            assignment_epoch: 1,
            policy_digest: policy.policy_digest(),
            not_before: start,
            expires,
        };
        match fresh.upsert(reservation) {
            Ok(()) => {
                if let Err(e) = super::static_reservation::write(&state_root, &fresh) {
                    let _ = fs::remove_file(&out_path);
                    let _ = fs::remove_file(admission_path(&out_path));
                    return Err(e);
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&out_path);
                let _ = fs::remove_file(admission_path(&out_path));
                return Err(e);
            }
        }
    }
    Ok(out_path)
}

/// Fail-fast checks of a requested static address against the verified
/// Core: overlay membership, Core VIP, the named Edge, and (on a
/// dynamic Core) the verified pool. Mirrors `edge_admission`'s
/// `check_static_address`; the signed assignment is still the only
/// authority, this just refuses before signing.
fn check_static_intent(
    config: &super::model::Config,
    core: &super::material::ProvisionedCore,
    device_id: u16,
    address: Ipv4Addr,
    _now: u64,
) -> Result<(), String> {
    let policy = core.policy();
    let prefix = boreas_pki::OverlayPrefix::PREFIX_LEN;
    let mask = u32::MAX << (32 - u32::from(prefix));
    let (raw, base) = (
        u32::from(address),
        u32::from(Ipv4Addr::from(policy.overlay_base())),
    );
    if raw & mask != base || raw == base || raw | mask == u32::MAX {
        return Err("E_ISSUE_STATIC_ADDRESS_NOT_OVERLAY".into());
    }
    let own = core.own_core();
    // Derive the Core VIP inside the signed-policy overlay, never the
    // hardcoded default overlay: on a non-default overlay the default
    // VIP would point at a different network entirely.
    let overlay = boreas_pki::OverlayPrefix::new(
        policy.overlay_base(),
        boreas_pki::OverlayPrefix::PREFIX_LEN,
    )
    .map_err(|_| "E_ISSUE_STATIC_CORE_VIP".to_owned())?;
    let vip = boreas_pki::expected_vip_in(overlay, own.core_id(), 1, boreas_pki::NodeRole::Core)
        .map_err(|_| "E_ISSUE_STATIC_CORE_VIP".to_owned())?;
    if address == Ipv4Addr::from(vip) {
        return Err("E_ISSUE_STATIC_ADDRESS_IS_CORE".into());
    }
    if device_id == core.initial_access().device_id() {
        return Err("E_ISSUE_STATIC_DEVICE_IS_NAMED_EDGE".into());
    }
    if let Some(named) = core.static_assignment()
        && Ipv4Addr::from(named.address().octets()) == address
    {
        return Err("E_ISSUE_STATIC_ADDRESS_IS_NAMED_EDGE".into());
    }
    let is_dynamic_core = matches!(&config.body, Body::Core(c) if c.addressing.dynamic);
    if is_dynamic_core
        && core
            .dynamic_context()
            .is_some_and(|d| d.pool().addresses().iter().any(|a| a.address() == address))
    {
        return Err("E_ISSUE_STATIC_ADDRESS_IN_POOL".into());
    }
    Ok(())
}

fn check_reservation_available(
    store: &super::static_reservation::ReservationStore,
    device_id: u16,
    address: Ipv4Addr,
) -> Result<(), String> {
    if store.get_device(device_id).is_some() {
        return Err(format!(
            "E_ISSUE_STATIC_DEVICE_RESERVED: device {device_id} already has a static reservation"
        ));
    }
    if let Some(holder) = store.get_address(address) {
        return Err(format!(
            "E_ISSUE_STATIC_ADDRESS_TAKEN: {address} already reserved by device {}",
            holder.device_id
        ));
    }
    Ok(())
}

/// Refuse when an already-installed admission record holds this
/// address (or this device) — the reservation store and the admission
/// directory must never disagree about a live holder.
fn check_admission_directory_available(
    config: &super::model::Config,
    state_root: &Path,
    device_id: u16,
    address: Ipv4Addr,
    now: u64,
) -> Result<(), String> {
    let directory = state_root.join(super::edge_admission::DIRECTORY);
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("E_ISSUE_STATIC_ADMISSION_DIR: {e}")),
    };
    for entry in entries {
        let path = entry
            .map_err(|e| format!("E_ISSUE_STATIC_ADMISSION_DIR: {e}"))?
            .path();
        let Some(text) = super::edge_admission::read_private(&path) else {
            continue;
        };
        let Some(record) = super::edge_admission::EdgeAdmission::parse(&text) else {
            continue;
        };
        // Only still-valid holders block: an expired record is dead
        // weight, and `verify` re-checks the window. Parse failures
        // above are ignored for the same reason `lookup` ignores them.
        if record.verify(config, now).is_err() {
            continue;
        }
        if record.static_address() == Some(address) {
            return Err(format!(
                "E_ISSUE_STATIC_ADDRESS_TAKEN: {address} already admitted by {}",
                path.display()
            ));
        }
        if record.device_id() == Some(i64::from(device_id)) {
            return Err(format!(
                "E_ISSUE_STATIC_DEVICE_ADMITTED: device {device_id} already admitted by {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn ensure_private_out_dir(dir: &Path, _force: bool) -> Result<(), String> {
    if fs::symlink_metadata(dir).is_ok_and(|md| md.file_type().is_symlink()) {
        return Err(format!("E_ISSUE_OUT_SYMLINK: {}", dir.display()));
    }
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| format!("E_ISSUE_OUT_DIR: mkdir: {e}"))?;
    }
    // Restrict only the output directory itself (and newly created missing
    // parents under a private staging root) to 0700; never chmod system or
    // pre-existing parent directories such as $HOME (0755 is safe for load()).
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("E_ISSUE_OUT_DIR: chmod: {e}"))?;
    let md = fs::metadata(dir).map_err(|e| format!("E_ISSUE_OUT_DIR: metadata: {e}"))?;
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        return Err("E_ISSUE_OUT_DIR: directory not owned by current user".into());
    }
    Ok(())
}

fn write_verified_edge(
    out_dir: &Path,
    out_path: &Path,
    text: &str,
    now: u64,
    force: bool,
) -> Result<(), String> {
    ensure_private_out_dir(out_dir, force)?;
    if fs::symlink_metadata(out_path).is_ok_and(|md| md.file_type().is_symlink()) {
        return Err("E_ISSUE_OUT_SYMLINK".into());
    }
    if !force && fs::symlink_metadata(out_path).is_ok() {
        return Err(format!(
            "E_ISSUE_WRITE: target exists (pass --force to replace): {}",
            out_path.display()
        ));
    }

    // Random 128-bit name inside the already-private 0700 out_dir; create_new
    // plus O_NOFOLLOW prevents pre-creation, symlink redirection and collisions.
    let mut rand_bytes = [0u8; 16];
    openssl::rand::rand_bytes(&mut rand_bytes).map_err(|e| format!("E_ISSUE_WRITE: rng: {e}"))?;
    let rand_hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let staging = out_dir.join(format!(".edge-staging-{rand_hex}.toml"));

    let cleanup = |path: &Path| {
        let _ = fs::remove_file(path);
    };

    let write_result = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
        let mut f = opts
            .open(&staging)
            .map_err(|e| format!("E_ISSUE_WRITE: staging create: {e}"))?;
        f.write_all(text.as_bytes())
            .map_err(|e| format!("E_ISSUE_WRITE: write: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("E_ISSUE_WRITE: sync: {e}"))?;
        drop(f);
        Ok(())
    })();
    if let Err(e) = write_result {
        cleanup(&staging);
        return Err(e);
    }

    // Self-verify the exact staged bytes through the real loader (0600 file in
    // 0700 private directory chain) and Material::from_config + provision.
    let verify_result = (|| -> Result<(), String> {
        let config = load(&staging).map_err(|e| e.to_string())?.into_runtime();
        let material = Material::from_config(&config).map_err(|e| format!("{e:?}"))?;
        let provisioned = material
            .provision(now)
            .map_err(|e| format!("E_ISSUE_SELF_VERIFY: {e:?}"))?;
        match provisioned {
            ProvisionedMaterial::Edge(_) => Ok(()),
            ProvisionedMaterial::Core(_) => Err("E_ISSUE_SELF_VERIFY: not an Edge".into()),
        }
    })();
    if let Err(e) = verify_result {
        cleanup(&staging);
        return Err(e);
    }

    if !force && fs::symlink_metadata(out_path).is_ok() {
        cleanup(&staging);
        return Err(format!(
            "E_ISSUE_WRITE: target exists (pass --force to replace): {}",
            out_path.display()
        ));
    }
    fs::rename(&staging, out_path).map_err(|e| {
        cleanup(&staging);
        format!("E_ISSUE_WRITE: rename: {e}")
    })?;
    fs::set_permissions(out_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("E_ISSUE_WRITE: chmod: {e}"))?;
    Ok(())
}

/// Path of the public admission record written beside `edge-<id>.toml`.
pub fn admission_path(edge_toml: &Path) -> PathBuf {
    edge_toml.with_extension("admission.toml")
}

/// Derive the public record from the finished Edge document and verify it
/// exactly as the target Core will.
fn admission_record(
    core: &super::model::Config,
    edge_text: &str,
    edge_cert_pem: &str,
    now: u64,
) -> Result<super::edge_admission::EdgeAdmission, String> {
    let edge =
        super::load::runtime_from_text(edge_text).map_err(|e| format!("E_ISSUE_ADMISSION: {e}"))?;
    let address = match &edge.body {
        Body::Edge(body) => body.address,
        Body::Core(_) => return Err("E_ISSUE_ADMISSION: role".into()),
    };
    let spki = X509::from_pem(edge_cert_pem.as_bytes())
        .and_then(|cert| cert.public_key())
        .and_then(|key| key.public_key_to_der())
        .map_err(|_| "E_ISSUE_ADMISSION: certificate")?;
    let record = edge
        .hop
        .as_ref()
        .and_then(|hop| super::edge_admission::EdgeAdmission::from_edge_hop(hop, &spki, address))
        .ok_or("E_ISSUE_ADMISSION: evidence")?;
    record
        .verify(core, now)
        .map_err(|e| format!("E_ISSUE_ADMISSION: {e}"))?;
    Ok(record)
}

/// `minimize-edge <edge.toml> <out.toml>`: rewrite a full Edge document in the
/// minimal form. The result is verified like a newly issued one; the source
/// file is left untouched.
pub fn run_minimize(args: &[String]) -> (u8, String, String) {
    let [source, target] = args else {
        return (
            2,
            String::new(),
            "E_MINIMIZE_USAGE: minimize-edge <edge-toml> <out-toml>".into(),
        );
    };
    let (source, target) = (Path::new(source), Path::new(target));
    let result = (|| {
        load(source).map_err(|e| e.to_string())?;
        let full: toml::Table = fs::read_to_string(source)
            .map_err(|e| format!("E_MINIMIZE_READ: {e}"))?
            .parse()
            .map_err(|_| "E_MINIMIZE_READ")?;
        let text = super::credential_bundle::minimize(&full).map_err(|e| e.to_string())?;
        let out_dir = target
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        write_verified_edge(out_dir, target, &text, now_us()?, false)
    })();
    match result {
        Ok(()) => (0, format!("edge={}\n", target.display()), String::new()),
        Err(error) => (1, String::new(), error),
    }
}

/// CLI entrypoint: `issue-dynamic-edge <core.toml> <out-dir> --signing-dir ..`.
pub fn run(args: &[String]) -> (u8, String, String) {
    run_issue(args, false)
}

/// CLI entrypoint: `issue-static-edge <core.toml> <out-dir> --static-address <ipv4> --signing-dir ..`.
pub fn run_static(args: &[String]) -> (u8, String, String) {
    run_issue(args, true)
}

fn run_issue(args: &[String], static_mode: bool) -> (u8, String, String) {
    let parsed = match IssueEdgeArgs::parse(args) {
        Ok(v) => v,
        Err(code) => return (2, String::new(), code),
    };
    if static_mode {
        if parsed.static_address.is_none() {
            return (2, String::new(), "E_ISSUE_STATIC_ADDRESS_REQUIRED".into());
        }
        if parsed.static_reserve_ip.is_some() || parsed.lease_ttl_seconds.is_some() {
            return (2, String::new(), "E_ISSUE_USAGE".into());
        }
    }
    let result = if static_mode {
        issue_static_edge(&parsed)
    } else {
        issue_dynamic_edge(&parsed)
    };
    match result {
        Ok(path) => (
            0,
            format!(
                "edge={}\nadmission={}\n",
                path.display(),
                admission_path(&path).display()
            ),
            String::new(),
        ),
        Err(e) => {
            if let Some(code) = e.split(':').next().filter(|c| c.starts_with("E_ISSUE")) {
                (1, String::new(), format!("{code}: {e}"))
            } else {
                (1, String::new(), format!("E_ISSUE_FAILED: {e}"))
            }
        }
    }
}

#[cfg(test)]
mod tests;
