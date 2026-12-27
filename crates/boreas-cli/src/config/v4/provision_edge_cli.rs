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
    DynamicBundleSet, DynamicLeasePolicy, hex, issue_edge_bootstrap_slot,
};
use super::load::load;
use super::material::{Material, ProvisionedMaterial};
use super::model::{Body, Role};

const ROOT_ED_FILE: &str = "network-root-ed25519.pem";
const ROOT_PQ_FILE: &str = "network-root-mldsa65.pem";
const IA_ED_FILE: &str = "identity-authority-ed25519.pem";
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
                args.get(*i).cloned().ok_or_else(|| "E_ISSUE_USAGE".to_owned())
            };
            match a {
                "--signing-dir" => signing_dir = Some(PathBuf::from(take(&mut i)?)),
                "--root-keys-dir" | "--root-keys" => {
                    root_keys_dir = Some(PathBuf::from(take(&mut i)?))
                }
                "--ia-keys-dir" | "--ia-keys" => {
                    ia_keys_dir = Some(PathBuf::from(take(&mut i)?))
                }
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
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("signing key {}: {e}", path.display()))?;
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
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("signing dir {}: {e}", path.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("E_ISSUE_KEY_SYMLINK: {}", path.display()));
    }
    Ok(())
}

/// Resolve the four signing-key file locations. Precedence: explicit
/// `--root-keys-dir`/`--ia-keys-dir`, then `<signing-dir>/root-keys` +
/// `<signing-dir>/ia-keys` subdirectories, then flat files directly under
/// `--signing-dir`.
fn resolve_key_paths(args: &IssueEdgeArgs) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let root_dir = args.root_keys_dir.clone().unwrap_or_else(|| {
        let nested = args.signing_dir.join("root-keys");
        if nested.is_dir() { nested } else { args.signing_dir.clone() }
    });
    let ia_dir = args.ia_keys_dir.clone().unwrap_or_else(|| {
        let nested = args.signing_dir.join("ia-keys");
        if nested.is_dir() { nested } else { args.signing_dir.clone() }
    });
    (
        root_dir.join(ROOT_ED_FILE),
        root_dir.join(ROOT_PQ_FILE),
        ia_dir.join(IA_ED_FILE),
        ia_dir.join(IA_PQ_FILE),
    )
}

struct SigningKeys {
    root_ed: PKey<Private>,
    root_pq: PKey<Private>,
    ia_ed_pem: String,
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
    let (root_ed_path, root_pq_path, ia_ed_path, ia_pq_path) = resolve_key_paths(args);
    let root_ed_pem = read_signing_key(&root_ed_path)?;
    let root_pq_pem = read_signing_key(&root_pq_path)?;
    let ia_ed_pem = read_signing_key(&ia_ed_path)?;
    let ia_pq_pem = read_signing_key(&ia_pq_path)?;
    let root_ed = PKey::private_key_from_pem(root_ed_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
    let root_pq = PKey::private_key_from_pem(root_pq_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
    // Validate IA PEMs parse before any signing happens.
    PKey::private_key_from_pem(ia_ed_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
    PKey::private_key_from_pem(ia_pq_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
    Ok(SigningKeys { root_ed, root_pq, ia_ed_pem, ia_pq_pem })
}

fn route_prefix_from_core(config: &super::model::Config) -> (Ipv4Addr, u8) {
    if let Some(cfg) = config.business.route_grant.as_ref()
        && let Ok(signed) = boreas_proto::messages::SignedObject::decode(&cfg.envelope)
        && let Ok(mo) = boreas_proto::objects::decode_tbs(&signed.raw_tbs)
        && let boreas_proto::objects::ObjectBody::RouteGrant(rg) = &mo.body
        && rg.prefix.len() == 4
    {
        return (
            Ipv4Addr::new(rg.prefix[0], rg.prefix[1], rg.prefix[2], rg.prefix[3]),
            rg.prefix_len,
        );
    }
    (Ipv4Addr::new(10, 20, 0, 0), 16)
}

fn b64_std(bytes: &[u8]) -> String {
    super::control_provision::b64(bytes)
}

fn hex_lo(bytes: &[u8]) -> String {
    hex(bytes)
}

/// Core issuing logic, path-parameterised for tests. Returns the written
/// Edge TOML path on success.
pub fn issue_dynamic_edge(args: &IssueEdgeArgs) -> Result<PathBuf, String> {
    if args.device_id == 0 {
        return Err("E_ISSUE_INVALID_DEVICE_ID".into());
    }
    let keys = load_signing_keys(args)?;

    // 1. Load + verify the existing Core material.
    let loaded = load(&args.core_toml).map_err(|e| e.to_string())?;
    let config = &loaded.config;
    if config.role != Role::Core {
        return Err("E_ISSUE_CORE_REQUIRED".into());
    }
    let material = Material::from_config(config).map_err(|e| format!("E_ISSUE_CORE_MATERIAL: {e:?}"))?;
    let now = now_us()?;
    let provisioned = material.provision(now).map_err(|e| format!("E_ISSUE_CORE_PROVISION: {e:?}"))?;
    let core = provisioned.as_core().ok_or("E_ISSUE_CORE_REQUIRED")?;
    let dynamic = core
        .dynamic_context()
        .ok_or("E_ISSUE_CORE_NOT_DYNAMIC")?
        .clone();
    let policy = core.policy();
    let pin = core.network_root_pin().clone();
    let net_id = config.trust.network.octets();

    // 2. Root pin equality: signing root must be the Core's root.
    let signing_pin = boreas_pki::root_authorization::NetworkRootPin::provisioned(
        net_id,
        keys.root_ed
            .public_key_to_der()
            .map_err(|e| e.to_string())?,
        boreas_proto::objects::MldsaParameterSet::Mldsa65,
        keys.root_pq
            .public_key_to_der()
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("E_ISSUE_ROOT_PIN: {e:?}"))?;
    let signing_fp = signing_pin.fingerprint().map_err(|e| format!("E_ISSUE_ROOT_PIN: {e:?}"))?;
    let core_fp = pin.fingerprint().map_err(|e| format!("E_ISSUE_ROOT_PIN: {e:?}"))?;
    if signing_fp != core_fp {
        return Err("E_ISSUE_ROOT_PIN_MISMATCH".into());
    }

    // 3. Bundle parameters from the verified Core bundle.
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

    // The Core's dynamic bundle was issued for a fixed validity window;
    // reuse the directory validity so re-signing stays inside it.
    let (bundle_start, bundle_expiry) = dynamic.directory_validity();
    let validity_us = args
        .validity_hours
        .checked_mul(3600 * 1_000_000)
        .ok_or("E_ISSUE_INVALID_VALIDITY")?;
    let expires = now
        .checked_add(validity_us)
        .ok_or("E_ISSUE_INVALID_VALIDITY")?
        .min(bundle_expiry);
    if expires <= now {
        return Err("E_ISSUE_VALIDITY_WINDOW".into());
    }
    let start = now.saturating_sub(120_000_000).max(bundle_start).max(1);

    // Re-issue an identical directory+fence with the signing root (same
    // range/epochs/heads because the statement bytes are deterministic in
    // those inputs and the root is pin-equal).
    let bundle = DynamicBundleSet::generate_with_lease_policy(
        &keys.root_ed,
        &keys.root_pq,
        &signing_pin,
        &policy,
        home_core_id,
        core_generation,
        first_oct,
        last_oct,
        bundle_start,
        bundle_expiry,
        now,
        lease_policy,
    )?;
    // Heads equality below proves the reproduced directory/fence statements
    // are byte-identical to the verified Core bundle.
    if bundle.directory_head_hash != dynamic.directory_head_hash()
        || bundle.directory_sequence != dynamic.directory_head_sequence()
        || bundle.fence_head_digest != dynamic.fence_head_digest()
        || bundle.fence_sequence != dynamic.fence_head_sequence()
        || bundle.allocator_epoch != dynamic.allocator_epoch()
    {
        return Err("E_ISSUE_BUNDLE_MISMATCH".into());
    }

    // 4. Fresh device identity for the new device (epoch taken from the
    //    Core bundle, not assumed).
    let dev_keys: (Vec<u8>, String, String) = {
        // Manual issuance so issuer_authorization_epoch = Core bundle epoch.
        let ia_ed = PKey::private_key_from_pem(keys.ia_ed_pem.as_bytes())
            .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
        let ia_pq = PKey::private_key_from_pem(keys.ia_pq_pem.as_bytes())
            .map_err(|e| format!("E_ISSUE_KEY_PARSE: {e}"))?;
        let dev_ed = PKey::generate_ed25519().map_err(|e| e.to_string())?;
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
            ed25519_pub: dev_ed
                .raw_public_key()
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "E_ISSUE_DEVICE_KEY")?,
            mldsa_pub: dev_pq.raw_public_key().map_err(|e| e.to_string())?,
            policy_epoch: policy.seq(),
            scope: vec![1],
        };
        let tbs = stmt.encode().map_err(|e| format!("E_ISSUE_IDENTITY: {e:?}"))?;
        let input = boreas_proto::v4_device_identity::signature_input(&tbs)
            .map_err(|e| format!("E_ISSUE_IDENTITY: {e:?}"))?;
        let envelope = boreas_proto::v4_device_identity::Envelope {
            tbs,
            ed25519: super::control_provision::sign1(&ia_ed, &input),
            mldsa65: super::control_provision::sign1(&ia_pq, &input),
        }
        .encode()
        .map_err(|e| format!("E_ISSUE_IDENTITY: {e:?}"))?;
        let ed_pem = String::from_utf8(
            dev_ed
                .private_key_to_pem_pkcs8()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let pq_pem = String::from_utf8(
            dev_pq
                .private_key_to_pem_pkcs8()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        (envelope, ed_pem, pq_pem)
    };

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
    let ia_cert = X509::from_pem(ia_cert_pem.as_bytes())
        .map_err(|e| format!("E_ISSUE_IA_CERT: {e}"))?;
    if args.static_address.is_some() && args.static_reserve_ip.is_some() {
        return Err("E_ISSUE_USAGE".into());
    }
    let static_ip = args
        .static_address
        .or(args.static_reserve_ip)
        .map_or(first_oct, |ip| ip.octets());
    let slot = issue_edge_bootstrap_slot(
        &keys.root_ed,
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

    let (prefix_ip, prefix_len) = route_prefix_from_core(config);
    let (_route_auth, ra_raw, ra_ed, ra_pq, grant_env) =
        super::route_authority::issue_route_authority_and_grant(
            net_id,
            args.device_id,
            prefix_ip,
            prefix_len,
            now,
            expires,
            &keys.root_ed,
            &keys.root_pq,
            &pin,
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
        "\n[business]\nenabled = true\n{ports}route-grant = \"{}\"\nroute-grant-authorization = \"{}\"\nroute-grant-ed25519 = \"{}\"\nroute-grant-mldsa65 = \"{}\"\n",
        b64_std(&grant_env),
        b64_std(&ra_raw),
        hex_lo(&ra_ed),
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

    let device_identity_b64 = b64_std(&dev_keys.0);
    let mut text = String::new();
    text.push_str("version = 4\n");
    text.push_str(&format!("endpoint = {}\n", toml_q(&endpoint)));
    if let Some(address) = args.static_address {
        text.push_str(&format!("address = \"{address}/32\"\n"));
    }
    text.push_str("[credential]\n");
    text.push_str(&format!("private = {}\n", toml_q(&slot.edge_tls_key_pem)));
    text.push_str(&format!("certificate = {}\n", toml_q(&slot.edge_tls_cert_pem)));
    if args.static_address.is_none() {
        text.push_str(&format!(
            "device-ed25519-private = {}\n",
            toml_q(&dev_keys.1)
        ));
        text.push_str(&format!(
            "device-mldsa65-private = {}\n",
            toml_q(&dev_keys.2)
        ));
    }
    text.push_str("[trust]\n");
    text.push_str(&format!("network = \"{}\"\n", hex(&net_id)));
    text.push_str(&format!(
        "root-pin = \"{}\"\n",
        hex(&core_fp)
    ));
    text.push_str(&format!(
        "policy = {}\n",
        toml_q(config.trust.policy.as_str())
    ));
    text.push_str("[hop]\n");
    for key in [
        "roots",
        "policy-ed25519",
        "policy-mldsa65",
        "core-hop",
        "core-hop-ed25519",
        "core-hop-mldsa65",
        "operational-ed25519",
        "operational-mldsa65",
    ] {
        text.push_str(&format!("{key} = \"{}\"\n", get_str(key)?));
    }
    text.push_str(&format!(
        "core-id = {}\ncore-generation = {}\n",
        get_u64("core-id")?,
        get_u64("core-generation")?
    ));
    text.push_str(&format!("identity-ca = {}\n", toml_q(&get_str("identity-ca")?)));
    // Edge `core-operational` is the Core's root operational grant, which
    // the Core document carries as [node].root-grant (not a [hop] key).
    let core_operational_b64 = match &config.body {
        Body::Core(core_body) => core_body.root_grant.expose().to_owned(),
        Body::Edge(_) => return Err("E_ISSUE_CORE_REQUIRED".into()),
    };
    text.push_str(&format!("core-operational = \"{core_operational_b64}\"\n"));
    // access + edge-hop from the fresh slot
    text.push_str(&format!("access = \"{}\"\n", b64_std(&slot.initial_access_tbs)));
    text.push_str(&format!("access-ed25519 = \"{}\"\n", slot.initial_access_ed_hex));
    text.push_str(&format!("access-mldsa65 = \"{}\"\n", slot.initial_access_pq_hex));
    text.push_str(&format!("edge-device-id = {}\n", args.device_id));
    text.push_str("edge-identity-generation = 1\n");
    text.push_str(&format!("edge-hop = \"{}\"\n", b64_std(&slot.edge_hop_tbs)));
    text.push_str(&format!("edge-hop-ed25519 = \"{}\"\n", slot.edge_hop_ed_hex));
    text.push_str(&format!("edge-hop-mldsa65 = \"{}\"\n", slot.edge_hop_pq_hex));
    if args.static_address.is_some() {
        text.push_str(&super::control_provision::render_static_assignment_hop(&slot));
    } else {
        // dynamic bundle: copied verbatim except device-identity
        for key in [
            "directory",
            "directory-ed25519",
            "directory-mldsa65",
            "fence",
            "fence-ed25519",
            "fence-mldsa65",
            "issuer-authorization",
            "issuer-ed25519",
            "issuer-mldsa65",
            "directory-head-hash",
            "fence-head-digest",
        ] {
            text.push_str(&format!("{key} = \"{}\"\n", get_str(key)?));
        }
        text.push_str(&format!("device-identity = \"{device_identity_b64}\"\n"));
        text.push_str(&format!("allocator-epoch = {}\n", get_u64("allocator-epoch")?));
        text.push_str(&format!("ack-timeout-seconds = {}\n", get_u64("ack-timeout-seconds")?));
        text.push_str(&format!("lease-ttl-seconds = {}\n", lease_policy.lease_ttl_seconds));
        text.push_str(&format!("hold-floor-seconds = {}\n", get_u64("hold-floor-seconds")?));
        text.push_str(&format!("hold-ceiling-seconds = {}\n", get_u64("hold-ceiling-seconds")?));
        text.push_str(&format!("release-hold-seconds = {}\n", get_u64("release-hold-seconds")?));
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
    let out_path = args
        .out_dir
        .join(format!("edge-{}.toml", args.device_id));
    if !args.full_materials {
        let full: toml::Table = text.parse().map_err(|_| "E_ISSUE_RENDER")?;
        text = super::credential_bundle::minimize(&full).map_err(|e| e.to_string())?;
    }
    // Verify the Core's side of this Edge before leaving any file behind.
    let record = admission_record(config, &text, &slot.edge_tls_cert_pem, now)?;
    write_verified_edge(&args.out_dir, &out_path, &text, now, args.force)?;
    super::edge_admission::write_private(&admission_path(&out_path), &record.encode())
        .map_err(|e| format!("E_ISSUE_ADMISSION: {e}"))?;
    Ok(out_path)
}


fn ensure_private_out_dir(dir: &Path, _force: bool) -> Result<(), String> {
    if fs::symlink_metadata(dir).is_ok_and(|md| md.file_type().is_symlink()) {
        return Err(format!("E_ISSUE_OUT_SYMLINK: {}", dir.display()));
    }
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("E_ISSUE_OUT_DIR: mkdir: {e}"))?;
    }
    // Restrict only the output directory itself (and newly created missing
    // parents under a private staging root) to 0700; never chmod system or
    // pre-existing parent directories such as $HOME (0755 is safe for load()).
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("E_ISSUE_OUT_DIR: chmod: {e}"))?;
    let md = fs::metadata(dir)
        .map_err(|e| format!("E_ISSUE_OUT_DIR: metadata: {e}"))?;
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
    openssl::rand::rand_bytes(&mut rand_bytes)
        .map_err(|e| format!("E_ISSUE_WRITE: rng: {e}"))?;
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
        let material =
            Material::from_config(&config).map_err(|e| format!("{e:?}"))?;
        let provisioned = material
            .provision(now)
            .map_err(|e| format!("E_ISSUE_SELF_VERIFY: {e:?}"))?;
        match provisioned {
            ProvisionedMaterial::Edge(_) => Ok(()),
            ProvisionedMaterial::Core(_) => {
                Err("E_ISSUE_SELF_VERIFY: not an Edge".into())
            }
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
    let edge = super::load::runtime_from_text(edge_text)
        .map_err(|e| format!("E_ISSUE_ADMISSION: {e}"))?;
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
        return (2, String::new(), "E_MINIMIZE_USAGE: minimize-edge <edge-toml> <out-toml>".into());
    };
    let (source, target) = (Path::new(source), Path::new(target));
    let result = (|| {
        load(source).map_err(|e| e.to_string())?;
        let full: toml::Table = fs::read_to_string(source)
            .map_err(|e| format!("E_MINIMIZE_READ: {e}"))?
            .parse()
            .map_err(|_| "E_MINIMIZE_READ")?;
        let text = super::credential_bundle::minimize(&full).map_err(|e| e.to_string())?;
        let out_dir = target.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
        write_verified_edge(out_dir, target, &text, now_us()?, false)
    })();
    match result {
        Ok(()) => (0, format!("edge={}\n", target.display()), String::new()),
        Err(error) => (1, String::new(), error),
    }
}

/// CLI entrypoint: `issue-dynamic-edge <core.toml> <out-dir> --signing-dir ..`.
pub fn run(args: &[String]) -> (u8, String, String) {
    let parsed = match IssueEdgeArgs::parse(args) {
        Ok(v) => v,
        Err(code) => return (2, String::new(), code),
    };
    match issue_dynamic_edge(&parsed) {
        Ok(path) => (
            0,
            format!("edge={}\nadmission={}\n", path.display(), admission_path(&path).display()),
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
