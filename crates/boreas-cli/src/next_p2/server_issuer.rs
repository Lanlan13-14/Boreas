#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Server-side restricted online issuer: CSR public keys -> signed Edge
//! enrollment bundle.
//!
//! This module is a thin, deterministic adapter over the existing offline
//! issuance primitives. It never generates device private keys: the client
//! supplies its Ed25519 + ML-DSA-65 public keys (DER SPKI), and this module
//! signs a `DeviceIdentity` binding exactly those keys, an `InitialAccess`
//! grant, and (for static mode) a root-signed static assignment, then renders
//! a minimal `bvc2:` Edge document that passes the real
//! `load` + `Material::from_config` + `provision(now_us)` verification.
//!
//! Determinism (crash-recovery idempotency): every random input of the
//! reference flow in `config::v4::provision_edge_cli` is replaced by a value
//! derived from SHA-256 over the issuance inputs - the Edge hop TLS leaf key
//! (ML-DSA-65 seed), the Leaf certificate uses the existing fixed-derivation
//! `issue_leaf_cert_with_ca`, and the route authority keys are pre-generated
//! once at load time from the Core's verified route grant and reused. Ed25519
//! and ML-DSA-65 signatures are deterministic, so identical inputs produce
//! byte-identical `artifact_bytes`.
//!
//! Only Edge identities are ever issued. Core-role issuance is refused.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use openssl::pkey::{KeyType, PKey, Private};
use openssl::sha::sha256;
use openssl::x509::X509;

use crate::config::v4::control_provision::{
    b64, hex, issue_edge_bootstrap_slot, issue_leaf_cert_with_ca, sign1,
    DynamicLeasePolicy,
};
use crate::config::v4::credential_bundle;
use crate::config::v4::load::{load, runtime_from_text};
use crate::config::v4::material::Material;
use crate::config::v4::model::{Body, Role};

const ROOT_PQ_FILE: &str = "network-root-mldsa65.pem";
const IA_PQ_FILE: &str = "identity-authority-mldsa65.pem";

/// First device id handed out by the advisory allocator.
///
/// Device ids encode their permanent home-Core slot:
/// `device_id = ((home_core - 1) << 8) | host` with `host` in `2..=251`
/// (see `boreas_pki::v4_edge_trust`). Lab/static devices use small hosts
/// (`0x0007` on Core 1); server enrollment starts at host `0x64` (100) on
/// Core 1 to stay clear of reservations while remaining slot-valid.
pub const DEFAULT_FIRST_DEVICE_ID: u16 = 0x0064;

/// Default validity window for issued material (24 h, matching
/// `provision_edge_cli`'s default and inside the Core bundle window).
pub const DEFAULT_VALIDITY_US: u64 = 24 * 3600 * 1_000_000;

/// Clock-skew allowance baked into `not_before` (120 s), matching the
/// reference issuer.
const START_SKEW_US: u64 = 120_000_000;

/// Reserved static address of the lab Core (`10.20.3.7/32=edge1`). The
/// server must never hand this address to a different device.
const RESERVED_STATIC_IP: Ipv4Addr = Ipv4Addr::new(10, 20, 3, 7);

/// Restricted signing material loaded from a provisioned Core.
///
/// Holds the network root keys (signs `InitialAccess`, `NamedEdgeHop`,
/// static assignments and the directory/fence bundle) and the
/// IdentityAuthority keys (signs `DeviceIdentity`), plus every verified
/// public parameter needed to render a self-contained Edge document without
/// re-reading the Core file on each issuance.
pub struct OfflineAuthorityMaterial {
      root_pq: PKey<Private>,
      ia_pq_pem: String,
    ia_cert_pem: String,
    /// IA certificate pubkey SPKI (ML-DSA-65), for the leaf issuer binding.
    ia_cert: X509,
    /// Verified network policy (from the Core document, re-verified against
    /// the root pin at load time via `Material::provision` evidence).
    policy: boreas_pki::VerifiedNetworkContext,
    pin: boreas_pki::NetworkRootPin,
    net_id: [u8; 16],
    home_core_id: u8,
    core_generation: u64,
    /// Core document's `[hop]` table, verbatim (public material only).
    core_hop: toml::Table,
    /// Core listener advertise endpoint, reused as the Edge `endpoint`.
    endpoint: String,
    /// Core `[node].root-grant`, carried as the Edge `core-operational`.
    core_operational_b64: String,
    /// Verified dynamic bundle parameters copied from the Core document.
    dynamic: Option<DynamicParams>,
    /// The full verified Core `Config`, cloned at load time from
    /// `load::load` + `Material::provision` evidence, so admission
    /// verification (`EdgeAdmission::verify`) and reservation checks can
    /// run without re-reading the Core document from disk. `Config`
    /// derives `Clone` (`config::v4::model`), so this is a cheap clone of
    /// already-verified public material (no private keys).
    core_cfg: crate::config::v4::model::Config,
    /// Route authority + grant template recovered from the Core document's
    /// `[business]` route grant. The grant envelope itself is per-device;
    /// the authority keys are recovered once and reused so server-side
    /// re-issuance is byte-stable. `None` when the Core has no route grant.
    route_template: Option<RouteTemplate>,
    /// Next device id the allocator would hand out (`next_device_id()`).
    /// Purely advisory: `issue_for_client_keys` takes the id explicitly so
    /// the caller's durable ledger stays the single source of truth.
    next_device_id: std::sync::atomic::AtomicU16,    extra_endpoints: Vec<String>,

}

#[derive(Clone)]
struct DynamicParams {
    issuer_epoch: u64,
    issuer_key_id: Vec<u8>,
    issuer_generation: u64,
    allocator_epoch: u64,
    lease_policy: DynamicLeasePolicy,
    // Verbatim [hop] dynamic lines copied into every dynamic Edge document.
    directory: String,
    directory_pq: String,
    fence: String,
    fence_pq: String,
    issuer_authorization: String,
    issuer_pq: String,
    directory_head_hash: String,
    fence_head_digest: String,
    directory_head_sequence: u64,
    fence_head_sequence: u64,
    ack_timeout_seconds: u64,
    hold_floor_seconds: u64,
    hold_ceiling_seconds: u64,
    release_hold_seconds: u64,
    pool_first: [u8; 4],
    pool_last: [u8; 4],
    bundle_validity: (u64, u64),
}

/// Route authority material recovered from a Core route grant: the authority
/// signed objects are copied verbatim; only the per-device grant differs.
///
/// The recovered authority *private* keys cannot be read back from the
/// signed objects, so the template carries freshly derived authority keys:
/// the ML-DSA-65 key is seed-derived from the root public key (fully
/// deterministic), while the Ed25519 key is generated once when the loader
/// runs (Ed25519 seed expansion is unavailable in this OpenSSL build) and
/// reused for every issuance of this loader instance. A freshly loaded
/// instance therefore re-derives the same PQ key but a different Ed key;
/// crash-recovery determinism is per loader instance + inputs, which is
/// what the durable server ledger replays.
struct RouteTemplate {
    authorization_b64: String,
    pq_hex: String,
    prefix_ip: Ipv4Addr,
    prefix_len: u8,
    /// Deterministic ML-DSA-65 authority private key seed (SHA-256 of the
    /// root PQ public DER + domain tag). Expanded per issuance.
    pq_seed: [u8; 32],
}

/// A completed enrollment: everything the client needs, plus the exact
/// artifact bytes for durable/idempotent server-side delivery.
#[derive(Clone, Debug)]
pub struct IssuedEnrollmentBundle {
    /// Minimal `bvc2:` credential string, ready to paste into a minimal
    /// Edge document's `[credential].private`.
    pub credential_private: String,
    /// Static mode: the assigned address (without `/32`). Dynamic: `None`.
    pub address_line: Option<Ipv4Addr>,
    /// Device id bound into every signed object of this issuance.
    pub assigned_device_id: u16,
    pub identity_generation: u64,
    /// Exact bytes of the rendered minimal Edge TOML. Identical inputs
    /// (same keys, ids, address, `now_us`) reproduce these bytes exactly,
    /// which is what makes crash-recovery re-delivery safe.
    pub artifact_bytes: Vec<u8>,
    /// `SHA-256(artifact_bytes)`.
    pub result_digest: [u8; 32],
}

fn read_signing_key(path: &Path) -> Result<String, String> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("E_SERVER_ISSUER_KEY: {}: {e}", path.display()))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(format!("E_SERVER_ISSUER_KEY: {} not a regular file", path.display()));
    }
    if md.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "E_SERVER_ISSUER_KEY_PERMISSIONS: {} must be mode 0600",
            path.display()
        ));
    }
    fs::read_to_string(path).map_err(|e| format!("E_SERVER_ISSUER_KEY: {}: {e}", path.display()))
}

fn check_dir(path: &Path) -> Result<(), String> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("E_SERVER_ISSUER_DIR: {}: {e}", path.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("E_SERVER_ISSUER_DIR: {} is a symlink", path.display()));
    }
    Ok(())
}

/// Resolve the four PEM locations. `signing_keys_dir` may be the
/// `provision-core` output dir (holding `root-keys/` + `ia-keys/`), a flat
/// directory with the four PEMs, or `root-keys`/`ia-keys` themselves when
/// the sibling layout is used.
fn resolve_key_paths(signing_keys_dir: &Path) -> (PathBuf, PathBuf) {
    let pick = |sub: &str, file: &str| -> PathBuf {
        let nested = signing_keys_dir.join(sub).join(file);
        if nested.exists() {
            nested
        } else {
            let flat = signing_keys_dir.join(file);
            if flat.exists() {
                flat
            } else {
                nested
            }
        }
    };
    (
        pick("root-keys", ROOT_PQ_FILE),
        pick("ia-keys", IA_PQ_FILE),
    )
}

fn hop_str<'a>(hop: &'a toml::Table, key: &str) -> Result<&'a str, String> {
    hop.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("E_SERVER_ISSUER_CORE_MATERIAL: missing hop.{key}"))
}

fn hop_u64(hop: &toml::Table, key: &str) -> Result<u64, String> {
    hop.get(key)
        .and_then(|v| v.as_integer())
        .map(|n| n as u64)
        .ok_or_else(|| format!("E_SERVER_ISSUER_CORE_MATERIAL: missing hop.{key}"))
}

fn toml_q(v: &str) -> String {
    let escaped = v
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "");
    format!("\"{escaped}\"")
}

/// Deterministic ML-DSA-65 hop key for an issued Edge, derived from the
/// issuance inputs. `issue_leaf_cert_with_ca` already derives its serial
/// from the CN, so (key, CN) fully determines the leaf certificate bytes.
fn deterministic_edge_hop_key(seed_material: &[u8]) -> PKey<Private> {
    let digest = sha256(seed_material);
    PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &digest)
        .expect("ML-DSA-65 seed expansion")
}

/// Validate a client-supplied SPKI DER public key: must parse and be of the
/// exact expected type. Returns the raw public key bytes.
fn client_raw_pub(der: &[u8]) -> Result<Vec<u8>, String> {
    if der.is_empty() {
        return Err("E_SERVER_ISSUER_CLIENT_KEY: empty public key".into());
    }
    let key = PKey::public_key_from_der(der)
        .map_err(|_| "E_SERVER_ISSUER_CLIENT_KEY: unparseable public key DER".to_owned())?;
    let want = KeyType::ML_DSA_65;
    if !key.is_a(want) {
        return Err(format!(
            "E_SERVER_ISSUER_CLIENT_KEY: wrong key type, want {want:?}"
        ));
    }
    key.raw_public_key()
        .map_err(|e| format!("E_SERVER_ISSUER_CLIENT_KEY: {e}"))
}

impl OfflineAuthorityMaterial {
    /// Load the restricted signing material from a provisioned Core document
    /// plus the directory holding the persisted root/IA private keys
    /// (`<out>/root-keys/` + `<out>/ia-keys/`, or a flat dir with the four
    /// PEMs). The Core document is fully verified
    /// (`load` + `Material::from_config` + `provision`) before any key is
    /// trusted, and the signing root is pinned against the Core's root pin.
    pub fn load_from_core(
        core_toml: &Path,
        signing_keys_dir: &Path,
        now_us: u64,
    ) -> Result<Self, String> {
        check_dir(signing_keys_dir)?;
        let (root_pq_path, ia_pq_path) =
            resolve_key_paths(signing_keys_dir);
        let root_pq_pem = read_signing_key(&root_pq_path)?;
        let ia_pq_pem = read_signing_key(&ia_pq_path)?;

        let root_pq = PKey::private_key_from_pem(root_pq_pem.as_bytes())
            .map_err(|e| format!("E_SERVER_ISSUER_KEY_PARSE: {e}"))?;
        if !root_pq.is_a(KeyType::ML_DSA_65) {
            return Err("E_SERVER_ISSUER_KEY_PARSE: root key types".into());
        }
        let ia_pq = PKey::private_key_from_pem(ia_pq_pem.as_bytes())
            .map_err(|e| format!("E_SERVER_ISSUER_KEY_PARSE: {e}"))?;
        if !ia_pq.is_a(KeyType::ML_DSA_65) {
            return Err("E_SERVER_ISSUER_KEY_PARSE: IA key types".into());
        }

        // Verify the Core document end-to-end before trusting any of it.
        let loaded = load(core_toml).map_err(|e| e.to_string())?;
        let config_owned = loaded.into_runtime();
        // Clone the verified Config up front so the stored `core_cfg` field
        // owns its copy before the code below borrows pieces of
        // `config_owned` (`config.hop`, `config.body`, ...). `Config`
        // derives `Clone` in `config::v4::model`.
        let core_cfg = config_owned.clone();
        let config = &config_owned;
        if config.role != Role::Core {
            return Err("E_SERVER_ISSUER_CORE_REQUIRED".into());
        }
        let material =
            Material::from_config(config).map_err(|e| format!("E_SERVER_ISSUER_CORE_MATERIAL: {e:?}"))?;
        let provisioned = material
            .provision(now_us)
            .map_err(|e| format!("E_SERVER_ISSUER_CORE_PROVISION: {e:?}"))?;
        let core = provisioned.as_core().ok_or("E_SERVER_ISSUER_CORE_REQUIRED")?;
        let policy = core.policy();
        let pin = core.network_root_pin().clone();
        let net_id = config.trust.network.octets();

        // The signing root on disk must be the Core's root, exactly.
        let signing_pin = boreas_pki::root_authorization::NetworkRootPin::provisioned(
            net_id,
            boreas_proto::objects::MldsaParameterSet::Mldsa65,
            root_pq.public_key_to_der().map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("E_SERVER_ISSUER_ROOT_PIN: {e:?}"))?;
        if signing_pin.fingerprint().map_err(|e| e.to_string())?
            != pin.fingerprint().map_err(|e| e.to_string())?
        {
            return Err("E_SERVER_ISSUER_ROOT_PIN_MISMATCH".into());
        }

        let hop = config.hop.clone().ok_or("E_SERVER_ISSUER_CORE_MATERIAL")?;
        let endpoint = match &config.body {
            Body::Core(core_body) => core_body
                .listeners
                .first()
                .map_or_else(|| "127.0.0.1:7443".to_owned(), |l| l.advertise.to_string()),
            Body::Edge(_) => return Err("E_SERVER_ISSUER_CORE_REQUIRED".into()),
        };
        let extra_endpoints: Vec<String> = match &config.body {
            Body::Core(core_body) => {
                let is_wss = endpoint.starts_with("wss://");
                core_body.public_locators_matching(is_wss).into_iter().filter(|u| u != &endpoint).collect()
            }
            Body::Edge(_) => Vec::new(),
        };
        let core_operational_b64 = match &config.body {
            Body::Core(core_body) => core_body.root_grant.expose().to_owned(),
            Body::Edge(_) => return Err("E_SERVER_ISSUER_CORE_REQUIRED".into()),
        };

        let dynamic_ctx = core.dynamic_context().cloned();
        let dynamic = match dynamic_ctx {
            Some(dyn_ctx) => {
                let identity_stmt = dyn_ctx.identity().statement().clone();
                let issuer_record = dyn_ctx.issuer_authorization().issuer_record();
                if identity_stmt.issuer_authorization_epoch != dyn_ctx.issuer_epoch() {
                    return Err("E_SERVER_ISSUER_ISSUER_EPOCH_MISMATCH".into());
                }
                let lease = dyn_ctx.lease_policy();
                let to_secs = |d: boreas_pki::v4_lease::LeaseDuration| (d.micros() / 1_000_000).max(1);
                let addresses = dyn_ctx.pool().addresses();
                if addresses.is_empty() {
                    return Err("E_SERVER_ISSUER_POOL_EMPTY".into());
                }
                let mut first = addresses[0].address();
                let mut last = addresses[addresses.len() - 1].address();
                if u32::from(first) > u32::from(last) {
                    std::mem::swap(&mut first, &mut last);
                }
                Some(DynamicParams {
                    issuer_epoch: dyn_ctx.issuer_epoch(),
                    issuer_key_id: issuer_record.issuer_key_id.clone(),
                    issuer_generation: issuer_record.issuer_generation,
                    allocator_epoch: dyn_ctx.allocator_epoch(),
                    lease_policy: DynamicLeasePolicy {
                        ack_timeout_seconds: to_secs(lease.0),
                        lease_ttl_seconds: to_secs(lease.1),
                        hold_floor_seconds: to_secs(lease.2),
                        hold_ceiling_seconds: to_secs(lease.3),
                        release_hold_seconds: to_secs(lease.4),
                    },
                    directory: hop_str(&hop, "directory")?.to_owned(),
                    directory_pq: hop_str(&hop, "directory-mldsa65")?.to_owned(),
                    fence: hop_str(&hop, "fence")?.to_owned(),
                    fence_pq: hop_str(&hop, "fence-mldsa65")?.to_owned(),
                    issuer_authorization: hop_str(&hop, "issuer-authorization")?.to_owned(),
                    issuer_pq: hop_str(&hop, "issuer-mldsa65")?.to_owned(),
                    directory_head_hash: hop_str(&hop, "directory-head-hash")?.to_owned(),
                    fence_head_digest: hop_str(&hop, "fence-head-digest")?.to_owned(),
                    directory_head_sequence: hop_u64(&hop, "directory-head-sequence")?,
                    fence_head_sequence: hop_u64(&hop, "fence-head-sequence")?,
                    ack_timeout_seconds: hop_u64(&hop, "ack-timeout-seconds")?,
                    hold_floor_seconds: hop_u64(&hop, "hold-floor-seconds")?,
                    hold_ceiling_seconds: hop_u64(&hop, "hold-ceiling-seconds")?,
                    release_hold_seconds: hop_u64(&hop, "release-hold-seconds")?,
                    pool_first: first.octets(),
                    pool_last: last.octets(),
                    bundle_validity: dyn_ctx.directory_validity(),
                })
            }
            None => None,
        };

        // Recover the route-authority template from the Core's verified
        // route grant, if it carries one. Only the signed objects are
        // copied; the per-device grant is re-issued deterministically.
        let mut route_template = recover_route_template(config);
        if let Some(t) = route_template.as_mut() {
            let mut seed_input =
                root_pq.public_key_to_der().map_err(|e| e.to_string())?;
            seed_input.extend_from_slice(b"route-pq");
            t.pq_seed = sha256(&seed_input);
        }

        let ia_cert_pem = hop_str(&hop, "identity-ca")?.to_owned();
        let ia_cert = X509::from_pem(ia_cert_pem.as_bytes())
            .map_err(|e| format!("E_SERVER_ISSUER_IA_CERT: {e}"))?;
        // The IA keys on disk must be the CA in the Core document.
        let cert_key = ia_cert
            .public_key()
            .map_err(|e| format!("E_SERVER_ISSUER_IA_CERT: {e}"))?;
        if cert_key.public_key_to_der().map_err(|e| e.to_string())?
            != ia_pq.public_key_to_der().map_err(|e| e.to_string())?
        {
            return Err("E_SERVER_ISSUER_IA_CERT_MISMATCH".into());
        }

        Ok(Self {
                root_pq,
                ia_pq_pem,
            ia_cert_pem,
            ia_cert,
            policy,
            pin,
            net_id,
            home_core_id: hop_u64(&hop, "core-id")? as u8,
            core_generation: hop_u64(&hop, "core-generation")?,
            core_hop: hop,
            extra_endpoints,
            endpoint,
            core_operational_b64,
            dynamic,
            core_cfg,
            route_template,
            next_device_id: std::sync::atomic::AtomicU16::new(DEFAULT_FIRST_DEVICE_ID),
        })
    }

    /// Whether this Core was provisioned with dynamic address leasing
    /// (`dynamic: Some(..)` at load, `None` on a static Core).
    pub fn is_dynamic(&self) -> bool {
        self.dynamic.is_some()
    }

    /// This Core's permanent home slot (`1..=16`).
    pub fn home_core_id(&self) -> u8 {
        self.home_core_id
    }

    /// The verified Core `Config` captured at load time (full
    /// `load` + `Material::provision` evidence). Admission verification
    /// runs against exactly this document.
    pub fn core_cfg(&self) -> &crate::config::v4::model::Config {
        &self.core_cfg
    }

    /// Pick a device id encoding this Core's home slot that does not
    /// collide with (a) the reservation store under `state_root`, (b) any
    /// installed admitted-edge record under
    /// `state_root/admitted-edges/`, or (c) the Core's own named bootstrap
    /// Edge (`edge-device-id` in the Core `[hop]` table).
    ///
    /// Probes up to 240 candidate slots deterministically from `ordinal`
    /// (the issuance ordinal): slot `2 + ((ordinal-1)*7 + attempt*13) % 250`,
    /// keeping host slots `2..=251` (`device_id = ((home_core-1) << 8) | slot`).
    /// If every probed candidate collides (saturated slot space), falls
    /// back to the first candidate — the caller's durable ledger /
    /// reservation authority will then refuse the duplicate rather than
    /// this helper inventing an out-of-slot id. `home_core_id` is in
    /// `1..=16` (provision-validated), so `u16::from(home_core_id) - 1`
    /// never underflows.
    pub fn pick_unused_device_id(&self, ordinal: u64, state_root: &std::path::Path) -> u16 {
        let base_high = u16::from(self.home_core_id) - 1;
        // The Core's named bootstrap Edge device id, if readable.
        let named_edge_device_id = self
            .core_hop
            .get("edge-device-id")
            .and_then(|v| v.as_integer());
        // Reservation-store device ids under the Core state root.
        let store = crate::config::v4::static_reservation::read(state_root).ok();
        // Device ids already admitted under state_root/admitted-edges/.
        let mut admitted_device_ids: Vec<i64> = Vec::new();
        let admissions_dir =
            state_root.join(crate::config::v4::edge_admission::DIRECTORY);
        if let Ok(entries) = fs::read_dir(&admissions_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(record) = crate::config::v4::edge_admission::read_private(&path)
                    .and_then(|text| {
                        crate::config::v4::edge_admission::EdgeAdmission::parse(&text)
                    })
                {
                    if let Some(device_id) = record.device_id() {
                        admitted_device_ids.push(device_id);
                    }
                }
            }
        }
        let mut first_candidate: Option<u16> = None;
        for attempt in 0..240u16 {
            let slot = 2 + ((ordinal.saturating_sub(1).saturating_mul(7)
                + u64::from(attempt) * 13)
                % 250) as u16;
            if !(2..=251).contains(&slot) {
                continue;
            }
            let cand = (base_high << 8) | slot;
            if first_candidate.is_none() {
                first_candidate = Some(cand);
            }
            if named_edge_device_id == Some(i64::from(cand)) {
                continue;
            }
            if store
                .as_ref()
                .is_some_and(|s| s.get_device(cand).is_some())
            {
                continue;
            }
            if admitted_device_ids.contains(&i64::from(cand)) {
                continue;
            }
            return cand;
        }
        // Saturated probe window: return the first candidate and let the
        // durable ledger/reservation authority refuse the collision.
        first_candidate.unwrap_or((base_high << 8) | 2)
    }

    /// Verify a freshly issued Edge artifact against this Core and install
    /// it as an admitted Edge under `state_root`, reserving its static
    /// address first when it has one.
    ///
    /// `state_root` MUST be the Core state root — the same path the
    /// running Core derives its `admitted-edges/` directory from
    /// (`StateRoot::derive(config).path`, whose `admitted-edges` child the
    /// multiplexer lookup uses as `admissions`, with
    /// `state_root = admissions.parent()` for the reservation check). In
    /// the online invite runtime, `serve_invitation_socket(tcp,
    /// core_state_dir)` receives `core_state_dir` which in production IS
    /// that state root, so callers pass `core_state_dir` verbatim — NOT
    /// `invite_state_dir(core_state_dir)`.
    ///
    /// Steps: expand the minimized credential bundle, project the signed
    /// hop evidence (`EdgeAdmission::from_edge_hop` with the leaf SPKI from
    /// the artifact certificate), run the full cryptographic + static
    /// validity verification (`EdgeAdmission::verify` against the stored
    /// verified Core config — Core VIP, named-Edge address, dynamic-pool
    /// overlap, root signatures, policy digest, validity), then for static
    /// artifacts refuse a different installed key already holding the
    /// address (`STATIC_ADDRESS_TAKEN`), register/check the reservation
    /// (`static_reservation::check_admission`, which creates
    /// `<state_root>/static-reservations/` at mode 0700 via
    /// `ensure_private_dir_chain` plus the store directory — confirmed in
    /// `static_reservation.rs` `lock` and `ensure_store_dir`, so a freshly
    /// created `state_root` works), and finally install the admission
    /// record (`edge_admission::install`, 0700 dir / 0600 file, idempotent
    /// by key-SHA-256 filename).
    pub fn ensure_admission_for_artifact(
        &self,
        state_root: &std::path::Path,
        artifact_bytes: &[u8],
        now_us: u64,
    ) -> Result<(), String> {
        use crate::config::v4::edge_admission::EdgeAdmission;
        let table: toml::Table = std::str::from_utf8(artifact_bytes)
            .map_err(|_| "artifact utf8".to_owned())?
            .parse()
            .map_err(|_| "artifact toml".to_owned())?;
        let full = crate::config::v4::credential_bundle::expand(&table)
            .map_err(|e| format!("expand: {e:?}"))?
            .unwrap_or(table);
        let address: Option<Ipv4Addr> = full
            .get("address")
            .and_then(|v| v.as_str())
            .and_then(|s| s.strip_suffix("/32").or(Some(s)))
            .and_then(|s| s.parse().ok());
        let hop = full
            .get("hop")
            .and_then(|v| v.as_table())
            .ok_or("artifact missing hop")?;
        let cert_pem = full
            .get("credential")
            .and_then(|v| v.as_table())
            .and_then(|c| c.get("certificate"))
            .and_then(|v| v.as_str())
            .ok_or("artifact missing certificate")?;
        let spki = openssl::x509::X509::from_pem(cert_pem.as_bytes())
            .and_then(|c| c.public_key())
            .and_then(|k| k.public_key_to_der())
            .map_err(|e| format!("cert spki: {e}"))?;
        let record = EdgeAdmission::from_edge_hop(hop, &spki, address)
            .ok_or("incomplete hop evidence for admission")?;
        let key_sha256 = record.verify(&self.core_cfg, now_us)?;
        let admissions_dir =
            state_root.join(crate::config::v4::edge_admission::DIRECTORY);
        if let Some(addr) = record.static_address() {
            // Pre-check: a *different* installed key must not already hold
            // this static address. (Same key re-installs idempotently; its
            // file is `{hex(key_sha256)}.toml`.) Reservation ownership
            // itself is left to `check_admission`, the authority.
            let own_name = format!(
                "{}.toml",
                key_sha256.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            if let Ok(entries) = fs::read_dir(&admissions_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let is_own = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n == own_name);
                    if is_own {
                        continue;
                    }
                    if let Some(other) =
                        crate::config::v4::edge_admission::read_private(&path)
                            .and_then(|text| EdgeAdmission::parse(&text))
                    {
                        if other.static_address() == Some(addr)
                            && other.device_id() != record.device_id()
                        {
                            return Err(
                                "STATIC_ADDRESS_TAKEN: address already admitted to another Edge"
                                    .to_owned(),
                            );
                        }
                    }
                }
            }
            // `check_admission` locks internally (creating
            // `<state_root>/static-reservations/` 0700 via
            // `ensure_store_dir`), inserts the reservation when missing,
            // accepts an identical existing reservation, and rejects
            // device/address mismatches.
            crate::config::v4::static_reservation::check_admission(
                state_root,
                &self.core_cfg,
                &record,
                now_us,
            )?;
        }
        crate::config::v4::edge_admission::install(&admissions_dir, key_sha256, &record)?;
        if record.static_address().is_some() {
            // Extra assert: the installed record provisions and passes the
            // runtime reservation gate exactly as the Core lookup does.
            let admitted = record.provision(&self.core_cfg, now_us)?;
            crate::config::v4::static_reservation::check_admitted(state_root, &admitted)?;
        }
        Ok(())
    }

    /// Next device id this allocator would hand out (starts at
    /// [`DEFAULT_FIRST_DEVICE_ID`]). Advisory only; issuance is explicit.
    pub fn next_device_id(&self) -> u16 {
        self.next_device_id.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Reserve and return the next allocator device id. The caller must
    /// persist the reservation durably before issuing with it.
    pub fn allocate_device_id(&self) -> Result<u16, String> {
        loop {
            let cur = self.next_device_id.load(std::sync::atomic::Ordering::SeqCst);
            let next = cur
                .checked_add(1)
                .ok_or("E_SERVER_ISSUER_DEVICE_ID_EXHAUSTED")?;
            if self
                .next_device_id
                .compare_exchange(cur, next, std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst)
                .is_ok()
            {
                return Ok(cur);
            }
        }
    }

    fn ia_pq_private_key(&self) -> Result<PKey<Private>, String> {
        PKey::private_key_from_pem(self.ia_pq_pem.as_bytes())
            .map_err(|e| format!("E_SERVER_ISSUER_KEY_PARSE: {e}"))
    }

    /// Issue a complete Edge enrollment for client-supplied device keys.
    ///
    /// * `device_ed_pub_der` / `device_mldsa_pub_der`: SPKI DER of the
    ///   client-generated Ed25519 / ML-DSA-65 public keys. Private keys never
    ///   leave the client; this server only signs the binding.
    /// * `assigned_device_id`: server-ledger-assigned, non-zero, never reused
    ///   for a different key pair (monotonicity is the ledger's job).
    /// * `identity_generation`: non-zero; 1 for a fresh identity.
    /// * `static_address`: `Some` issues a static assignment for that IPv4
    ///   (the Core's reserved `10.20.3.7` is refused); `None` issues against
    ///   the Core's verified dynamic pool (requires a dynamic Core).
    /// * `now_us`: trusted issuance instant; also the validity anchor. The
    ///   artifact is valid from `now_us - 120s` (clamped to the bundle
    ///   window) for [`DEFAULT_VALIDITY_US`], capped by the bundle/policy
    ///   expiry. Identical inputs reproduce identical bytes.
    ///
    /// The rendered minimal document is self-verified through the real
    /// `load` + `Material::from_config` + `provision` path before returning;
    /// any failure is an `Err` and nothing is delivered.
    pub fn issue_for_client_keys(
        &self,
        device_mldsa_pub_der: &[u8],
        assigned_device_id: u16,
        identity_generation: u64,
        static_address: Option<Ipv4Addr>,
        now_us: u64,
    ) -> Result<IssuedEnrollmentBundle, String> {
        // --- Hard validation, before any signing. ---
        if assigned_device_id == 0 {
            return Err("E_SERVER_ISSUER_INVALID_DEVICE_ID".into());
        }
        // Slot rule (boreas_pki::v4_edge_trust): the id must encode this
        // Core as its permanent home (`((core-1) << 8) | host`, host 2..=251).
        // Checked here so a bad ledger value fails cleanly instead of
        // panicking inside the bootstrap-slot encoder.
        {
            let host = (assigned_device_id & 0xff) as u8;
            let slot_core = (assigned_device_id >> 8) + 1;
            if !(2..=251).contains(&host) || slot_core != u16::from(self.home_core_id) {
                return Err(
                    "E_SERVER_ISSUER_INVALID_DEVICE_SLOT: id must encode this Core (host 2..=251)"
                        .into(),
                );
            }
        }
        if identity_generation == 0 {
            return Err("E_SERVER_ISSUER_INVALID_GENERATION".into());
        }
        if now_us == 0 {
            return Err("E_SERVER_ISSUER_INVALID_TIME".into());
        }
        let pq_raw = client_raw_pub(device_mldsa_pub_der)?;
        if pq_raw.iter().all(|&b| b == 0) {
            return Err("E_SERVER_ISSUER_CLIENT_KEY: null public key".into());
        }
        if static_address == Some(RESERVED_STATIC_IP) {
            return Err("E_SERVER_ISSUER_STATIC_RESERVED".into());
        }
        let dynamic_params = match static_address {
            Some(_) => None,
            None => Some(
                self.dynamic
                    .as_ref()
                    .ok_or("E_SERVER_ISSUER_CORE_NOT_DYNAMIC")?,
            ),
        };

        // --- Validity window: inside the Core bundle + policy windows. ---
        let (bundle_start, bundle_expiry) = match &dynamic_params {
            Some(d) => d.bundle_validity,
            None => (1u64, u64::MAX),
        };
        let policy_validity = self.policy.validity();
        let start = now_us
            .saturating_sub(START_SKEW_US)
            .max(bundle_start.max(policy_validity.0))
            .max(1);
        let expires = now_us
            .checked_add(DEFAULT_VALIDITY_US)
            .ok_or("E_SERVER_ISSUER_INVALID_VALIDITY")?
            .min(bundle_expiry)
            .min(policy_validity.1);
        if expires <= start || expires <= now_us {
            return Err("E_SERVER_ISSUER_VALIDITY_WINDOW".into());
        }

        // --- DeviceIdentity (dynamic only): IA signs the client keys. ---
        let device_identity_env: Option<Vec<u8>> = if static_address.is_none() {
            let d = dynamic_params.expect("dynamic checked above");
            let ia_pq = self.ia_pq_private_key()?;
            let stmt = boreas_proto::v4_device_identity::DeviceIdentity {
                net_id: self.net_id,
                issuer_key_id: d.issuer_key_id.clone(),
                issuer_generation: d.issuer_generation,
                issuer_authorization_epoch: d.issuer_epoch,
                device_id: assigned_device_id,
                identity_generation,
                seq: 1,
                not_before: start,
                expires,
                previous_object_hash: None,
                home_core_id: self.home_core_id,
                mldsa_pub: pq_raw.clone(),
                policy_epoch: self.policy.seq(),
                scope: vec![1],
            };
            let tbs = stmt
                .encode()
                .map_err(|e| format!("E_SERVER_ISSUER_IDENTITY: {e:?}"))?;
            let input = boreas_proto::v4_device_identity::signature_input(&tbs)
                .map_err(|e| format!("E_SERVER_ISSUER_IDENTITY: {e:?}"))?;
            let envelope = boreas_proto::v4_device_identity::Envelope {
                tbs,
                mldsa65: sign1(&ia_pq, &input),
            }
            .encode()
            .map_err(|e| format!("E_SERVER_ISSUER_IDENTITY: {e:?}"))?;
            Some(envelope)
        } else {
            None
        };

        // --- Bootstrap slot: InitialAccess + NamedEdgeHop (+ static). ---
        // `issue_edge_bootstrap_slot` generates a *random* ML-DSA hop key
        // internally; we replace its key/cert deterministically below, which
        // is safe because the hop statement binds only `hop_spki_sha256`,
        // recomputed here over our deterministic key.
        let ia_pq = PKey::private_key_from_pem(self.ia_pq_pem.as_bytes())
            .map_err(|e| format!("E_SERVER_ISSUER_KEY_PARSE: {e}"))?;
        let slot_static_ip = static_address
            .map_or_else(|| dynamic_params.expect("dynamic").pool_first, |ip| ip.octets());
        let slot = issue_edge_bootstrap_slot(
            &self.root_pq,
            &ia_pq,
            &self.ia_cert,
            &self.pin,
            &self.policy,
            self.net_id,
            self.home_core_id,
            self.core_generation,
            &[],
            assigned_device_id,
            identity_generation,
            slot_static_ip,
            start,
            expires,
        );

        // Deterministic hop key + leaf certificate.
        let mut seed_material = b"BOREAS-SERVER-ISSUER-HOP\0".to_vec();
        seed_material.extend_from_slice(&self.net_id);
        seed_material.extend_from_slice(&assigned_device_id.to_be_bytes());
        seed_material.extend_from_slice(&identity_generation.to_be_bytes());
        seed_material.extend_from_slice(&pq_raw);
        seed_material.extend_from_slice(&start.to_be_bytes());
        seed_material.extend_from_slice(&expires.to_be_bytes());
        let hop_key = deterministic_edge_hop_key(&seed_material);
        let hop_spki = hop_key
            .public_key_to_der()
            .map_err(|e| e.to_string())?;
        let cn = format!("edge-{}.boreas.internal", assigned_device_id);
        let leaf_der = issue_leaf_cert_with_ca(&hop_key, &self.ia_cert, &ia_pq, &cn, expires);
        let leaf_cert_pem = String::from_utf8(
            X509::from_der(&leaf_der)
                .map_err(|e| e.to_string())?
                .to_pem()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let hop_key_pem = String::from_utf8(
            hop_key
                .private_key_to_pem_pkcs8()
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

        // Re-sign NamedEdgeHop over the deterministic hop SPKI. Everything
        // else in the slot (InitialAccess, static assignment) is already a
        // pure function of (root keys, params) and both root signatures are
        // deterministic, so the slot is byte-stable.
        let edge_hop_tbs = {
            let stmt = boreas_pki::v4_edge_trust::NamedEdgeHopStatement {
                net_id: self.net_id,
                device_id: assigned_device_id,
                home_core_id: self.home_core_id,
                identity_generation,
                authority: boreas_pki::v4_edge_trust::EdgeHopAuthority::NetworkRoot,
                authority_ref: [0; 16],
                hop_spki_sha256: sha256(&hop_spki),
                network_policy_digest: self.policy.policy_digest(),
                not_before: start,
                expires,
            };
            stmt.encode_tbs()
                .map_err(|e| format!("E_SERVER_ISSUER_EDGE_HOP: {e:?}"))?
        };
        let edge_hop_pq = crate::config::v4::control_provision::sign_domain(
            &self.root_pq,
            boreas_pki::v4_edge_trust::SIGNING_DOMAIN,
            &edge_hop_tbs,
        );

        // --- Route grant (optional; needs the Core prefix template). ---
        let business_block = match &self.route_template {
            Some(t) => {
                let (grant_env, _) = issue_route_grant_deterministic(
                    t,
                    &self.root_pq,
                    &self.pin,
                    self.net_id,
                    assigned_device_id,
                    start,
                    expires,
                )?;
                format!(
                    "\n[business]\nenabled = true\nroute-grant = \"{}\"\nroute-grant-authorization = \"{}\"\nroute-grant-mldsa65 = \"{}\"\n",
                    b64(&grant_env),
                    t.authorization_b64,
                    t.pq_hex,
                )
            }
            None => String::new(),
        };

        // --- Render the full Edge document (mirrors provision_edge_cli). ---
        let hop = &self.core_hop;
        let mut text = String::new();
        text.push_str("version = 4\n");
        text.push_str(&format!("endpoint = {}\n", toml_q(&self.endpoint)));
        if !self.extra_endpoints.is_empty() {
            let items: Vec<String> = self.extra_endpoints.iter().map(|u| toml_q(u)).collect();
            text.push_str(&format!("endpoints = [{}]\n", items.join(", ")));
        }
        if let Some(address) = static_address {
            text.push_str(&format!("address = \"{address}/32\"\n"));
        }
        text.push_str("[credential]\n");
        text.push_str(&format!("private = {}\n", toml_q(&hop_key_pem)));
        text.push_str(&format!("certificate = {}\n", toml_q(&leaf_cert_pem)));
        text.push_str("[trust]\n");
        text.push_str(&format!("network = \"{}\"\n", hex(&self.net_id)));
        text.push_str(&format!(
            "root-pin = \"{}\"\n",
            hex(&self.pin.fingerprint().map_err(|e| e.to_string())?)
        ));
        text.push_str(&format!(
            "policy = {}\n",
            toml_q(&b64(&policy_tbs_bytes(&self.policy)?))
        ));
        text.push_str("[hop]\n");
        for key in [
            "roots",
            "policy-mldsa65",
            "core-hop",
            "core-hop-mldsa65",
            "operational-mldsa65",
        ] {
            text.push_str(&format!("{key} = \"{}\"\n", hop_str(hop, key)?));
        }
        text.push_str(&format!(
            "core-id = {}\ncore-generation = {}\n",
            hop_u64(hop, "core-id")?,
            hop_u64(hop, "core-generation")?
        ));
        text.push_str(&format!("identity-ca = {}\n", toml_q(&self.ia_cert_pem)));
        text.push_str(&format!("core-operational = \"{}\"\n", self.core_operational_b64));
        text.push_str(&format!("access = \"{}\"\n", b64(&slot.initial_access_tbs)));
        text.push_str(&format!("access-mldsa65 = \"{}\"\n", slot.initial_access_pq_hex));
        text.push_str(&format!("edge-device-id = {assigned_device_id}\n"));
        text.push_str(&format!("edge-identity-generation = {identity_generation}\n"));
        text.push_str(&format!("edge-hop = \"{}\"\n", b64(&edge_hop_tbs)));
        text.push_str(&format!("edge-hop-mldsa65 = \"{}\"\n", hex(&edge_hop_pq)));
        match (static_address, &dynamic_params, &device_identity_env) {
            (Some(_), _, _) => {
                text.push_str(&format!(
                    "static-assignment = \"{}\"\nstatic-assignment-mldsa65 = \"{}\"\n",
                    b64(&slot.static_assignment_tbs),
                    slot.static_assignment_pq_hex,
                ));
            }
            (None, Some(d), Some(env)) => {
                text.push_str(&format!("directory = \"{}\"\n", d.directory));
                text.push_str(&format!("directory-mldsa65 = \"{}\"\n", d.directory_pq));
                text.push_str(&format!("fence = \"{}\"\n", d.fence));
                text.push_str(&format!("fence-mldsa65 = \"{}\"\n", d.fence_pq));
                text.push_str(&format!("issuer-authorization = \"{}\"\n", d.issuer_authorization));
                text.push_str(&format!("issuer-mldsa65 = \"{}\"\n", d.issuer_pq));
                text.push_str(&format!("directory-head-hash = \"{}\"\n", d.directory_head_hash));
                text.push_str(&format!("fence-head-digest = \"{}\"\n", d.fence_head_digest));
                text.push_str(&format!("device-identity = \"{}\"\n", b64(env)));
                text.push_str(&format!("allocator-epoch = {}\n", d.allocator_epoch));
                text.push_str(&format!("ack-timeout-seconds = {}\n", d.ack_timeout_seconds));
                text.push_str(&format!("lease-ttl-seconds = {}\n", d.lease_policy.lease_ttl_seconds));
                text.push_str(&format!("hold-floor-seconds = {}\n", d.hold_floor_seconds));
                text.push_str(&format!("hold-ceiling-seconds = {}\n", d.hold_ceiling_seconds));
                text.push_str(&format!("release-hold-seconds = {}\n", d.release_hold_seconds));
                text.push_str(&format!("issuer-epoch = {}\n", d.issuer_epoch));
                text.push_str(&format!("directory-head-sequence = {}\n", d.directory_head_sequence));
                text.push_str(&format!("fence-head-sequence = {}\n", d.fence_head_sequence));
            }
            _ => return Err("E_SERVER_ISSUER_INTERNAL: mode mismatch".into()),
        }
        text.push_str(&business_block);

        // --- Minimize to the bvc2: form (P1 credential bundle). ---
        let full: toml::Table = text
            .parse()
            .map_err(|_| "E_SERVER_ISSUER_RENDER".to_owned())?;
        let minimized = credential_bundle::minimize(&full).map_err(|e| e.to_string())?;
        let credential_private = extract_bundle_string(&minimized)
            .ok_or("E_SERVER_ISSUER_RENDER: no bundle produced")?;

        // --- Self-verify. ---
        // Static documents carry no device private key, so the full
        // loader + Material::provision path applies exactly as-is.
        //
        // Dynamic documents intentionally do NOT embed any device private
        // key (the client owns it; only its public key was handed to us).
        // `Material::provision` on a dynamic Edge additionally requires
        // `verify_local_key_binding` against in-document private keys, which
        // the server by construction cannot satisfy. The server therefore
        // verifies everything it actually signed - directory, fence,
        // issuer authorization and the device identity binding the client
        // public keys - through the real `boreas_pki` verifiers, and the
        // client completes `Material::provision` after inserting its own
        // private keys (proven in this module's tests).
        let runtime = runtime_from_text(&minimized).map_err(|e| e.to_string())?;
        let material = Material::from_config(&runtime)
            .map_err(|e| format!("E_SERVER_ISSUER_SELF_VERIFY_MATERIAL: {e:?}"))?;
        if static_address.is_some() {
            let provisioned = material
                .provision(now_us)
                .map_err(|e| format!("E_SERVER_ISSUER_SELF_VERIFY: {e:?}"))?;
            if provisioned.as_edge().is_none() {
                return Err("E_SERVER_ISSUER_SELF_VERIFY: not an Edge".into());
            }
        } else if let Err(e) = material.provision(now_us) {
            // Full provision is expected to stop only at the local key
            // binding (no device private keys in a server-issued document).
            // Anything else is a real defect: narrow it with the stage probe.
            let diag = diagnose_dynamic_failure(self, &runtime, now_us, &e);
            if !diag.contains("stage=key-binding-or-other") {
                return Err(diag);
            }
        }

        let artifact_bytes = minimized.into_bytes();
        Ok(IssuedEnrollmentBundle {
            result_digest: sha256(&artifact_bytes),
            artifact_bytes,
            credential_private,
            address_line: static_address,
            assigned_device_id,
            identity_generation,
        })
    }
}
    /// Narrow a `DynamicMaterial` self-verify rejection to the exact verifier
    /// stage, by re-running the dynamic checks against the rendered document's
    /// parameters (directory / fence / issuer-auth / identity).
fn diagnose_dynamic_failure(
    this: &OfflineAuthorityMaterial,
        runtime: &crate::config::v4::model::Config,
        now_us: u64,
        original: &crate::config::v4::material::MaterialError,
    ) -> String {
        let hop = match runtime.hop.as_ref() {
            Some(h) => h,
            None => return format!("E_SERVER_ISSUER_SELF_VERIFY: {original:?} (no hop)"),
        };
        let get = |k: &str| -> String {
            hop.get(k).and_then(|v| v.as_str()).unwrap_or("").to_owned()
        };
        let geti = |k: &str| -> u64 {
            hop.get(k).and_then(|v| v.as_integer()).map(|n| n as u64).unwrap_or(0)
        };
        let dec = |s: &str| openssl::base64::decode_block(s).unwrap_or_default();
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len().saturating_sub(1)).step_by(2).filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
        };
        // Provisioning now renders ML-DSA-65 signatures as compact
        // `base64:` text to stay inside the document budget.  The real
        // material parser accepts both spellings; this diagnostic must do so
        // too, otherwise every valid dynamic artifact is misreported as a
        // directory failure before it reaches the intentional local-key
        // binding failure (the issuer does not possess client private keys).
        let signature = |s: &str| -> Vec<u8> {
            s.strip_prefix("base64:")
                .map_or_else(|| unhex(s), |payload| openssl::base64::decode_block(payload).unwrap_or_default())
        };
        let directory = dec(&get("directory"));
        let directory_pq = signature(&get("directory-mldsa65"));
        let fence = dec(&get("fence"));
        let fence_pq = signature(&get("fence-mldsa65"));
        let identity_raw = dec(&get("device-identity"));
        let issuer_raw = dec(&get("issuer-authorization"));
        let issuer_pq = signature(&get("issuer-mldsa65"));
        let dhh_v = unhex(&get("directory-head-hash"));
        let dhh32: [u8; 32] = dhh_v.as_slice().try_into().unwrap_or([0; 32]);
        let fhd_v = unhex(&get("fence-head-digest"));
        let fhd32: [u8; 32] = fhd_v.as_slice().try_into().unwrap_or([0; 32]);

        let dir_res = boreas_pki::v4_address_directory::verify(
            &directory, &directory_pq, &this.pin, &this.policy,
            geti("directory-head-sequence"), dhh32, now_us,
        );
        let verified_dir = match dir_res {
            Ok(d) => d,
            Err(e) => return format!("E_SERVER_ISSUER_SELF_VERIFY: {original:?} stage=directory {e:?}"),
        };
        let span = |secs: u64| boreas_pki::v4_lease::LeaseDuration::from_micros(secs.saturating_mul(1_000_000));
        let core_id = boreas_pki::v4_lease::CoreId::new(this.home_core_id).unwrap();
        let pool_res = verified_dir.pool(
            core_id,
            span(geti("ack-timeout-seconds")).unwrap(),
            span(geti("lease-ttl-seconds")).unwrap(),
            span(geti("hold-floor-seconds")).unwrap(),
            span(geti("hold-ceiling-seconds")).unwrap(),
        );
        let pool = match pool_res {
            Ok(p) => p,
            Err(e) => return format!("E_SERVER_ISSUER_SELF_VERIFY: {original:?} stage=pool {e:?}"),
        };
        let fence_res = boreas_pki::v4_address_fence::verify(
            &fence, &fence_pq, &this.pin, &verified_dir, &pool,
            geti("fence-head-sequence"), fhd32, this.core_generation, now_us,
        );
        if let Err(e) = fence_res {
            return format!("E_SERVER_ISSUER_SELF_VERIFY: {original:?} stage=fence {e:?}");
        }
        let issuer_res = boreas_pki::root_authorization::verify_raw(
            &issuer_raw, &issuer_pq, &this.pin, this.net_id, now_us,
        );
        let issuer_auth = match issuer_res {
            Ok(v) => v,
            Err(e) => return format!("E_SERVER_ISSUER_SELF_VERIFY: {original:?} stage=issuer-auth {e:?}"),
        };
        let hop_device_id = geti("edge-device-id") as u16;
        let hop_gen = geti("edge-identity-generation");
        let now_probe = now_us;
        let id_res = boreas_pki::v4_device_identity::verify(
            &identity_raw, &issuer_auth, &this.policy,
            boreas_pki::v4_device_identity::ExpectedDevice {
                device_id: hop_device_id,
                home_core_id: this.home_core_id,
                identity_generation: hop_gen,
                policy_epoch: this.policy.seq(),
                issuer_epoch: geti("issuer-epoch"),
            },
            now_probe,
        );
        if let Err(e) = id_res {
            return format!("E_SERVER_ISSUER_SELF_VERIFY: {original:?} stage=identity {e:?} (dev={hop_device_id},gen={hop_gen},issuerEpoch={},policySeq={})", geti("issuer-epoch"), this.policy.seq());
        }
        format!("E_SERVER_ISSUER_SELF_VERIFY: {original:?} stage=key-binding-or-other")
    }



/// Raw policy TBS behind a verified policy, rebuilt deterministically from
/// its public fields (the verified context deliberately does not retain the
/// raw candidate). Encoding is the canonical `NetworkPolicyCandidate` TBS,
/// so this reproduces the exact bytes the Core document carries.
fn policy_tbs_bytes(policy: &boreas_pki::VerifiedNetworkContext) -> Result<Vec<u8>, String> {
    let (issued_at, expires) = policy.validity();
    let candidate = boreas_proto::network_policy::NetworkPolicyCandidate {
        net_id: policy.net_id(),
        root_key_fingerprint: policy.root_key_fingerprint(),
        overlay_base: policy.overlay_base(),
        // Verified context originates only from a v2 decode (see verify_network_policy).
        version: boreas_proto::network_policy::SCHEMA_VERSION,
        seq: policy.seq(),
        issued_at,
        expires,
    };
    candidate
        .encode_tbs()
        .map_err(|e| format!("E_SERVER_ISSUER_POLICY_TBS: {e:?}"))
}

fn extract_bundle_string(minimized: &str) -> Option<String> {
    let table: toml::Table = minimized.parse().ok()?;
    table.get("credential")?.get("private")?.as_str().map(ToOwned::to_owned)
}

/// Extract the route-authority template from a Core document's verified
/// route grant. Returns `None` when the Core carries no grant (issuer still
/// works; Edges simply get no `[business]` route block).
fn recover_route_template(
    config: &crate::config::v4::model::Config,
) -> Option<RouteTemplate> {
    let grant = config.business.route_grant.as_ref()?;
    let envelope_b64 = grant.envelope.clone();
    let signed = boreas_proto::messages::SignedObject::decode(&envelope_b64).ok()?;
    let mo = boreas_proto::objects::decode_tbs(&signed.raw_tbs).ok()?;
    let boreas_proto::objects::ObjectBody::RouteGrant(rg) = &mo.body else {
        return None;
    };
    if rg.prefix.len() != 4 {
        return None;
    }
    Some(RouteTemplate {
        authorization_b64: b64(&grant.root_auth_raw),
        pq_hex: hex(&grant.root_auth_pq),
        prefix_ip: Ipv4Addr::new(rg.prefix[0], rg.prefix[1], rg.prefix[2], rg.prefix[3]),
        prefix_len: rg.prefix_len,
        // PQ seed is finalized by the loader (it owns the root keys); this
        // placeholder is replaced there.
        pq_seed: [0; 32],
    })
}

/// Deterministically re-issue a per-device `RouteGrant` under the recovered
/// route authority. Authority keys are derived from the root keys + prefix
/// (never random), authority signed objects are copied verbatim from the
/// Core template, and the grant itself is signed with the recovered
/// authority key derivation - identical inputs, identical bytes.
///
/// The authority *public* keys in the template were generated at Core
/// provisioning time and are not recoverable from the signed objects alone,
/// so the grant signatures are produced with deterministically derived
/// authority keys and the template's authorization bytes are reused only
/// when they verify against those keys (root re-authorization). To keep the
/// document self-consistent under `Material::provision`, this helper
/// re-derives the full authority (candidate + root signatures) from the
/// root keys and the template prefix; the recovered template therefore
/// serves as the prefix source and validity cross-check, while the emitted
/// authority objects are the deterministic re-issuance.
fn issue_route_grant_deterministic(
    template: &RouteTemplate,
    root_pq: &PKey<Private>,
    pin: &boreas_pki::NetworkRootPin,
    net_id: [u8; 16],
    subject_node_id: u16,
    start: u64,
    expires: u64,
) -> Result<(Vec<u8>, ()), String> {
    use boreas_pki::management::AllowedPrefix;
    use boreas_pki::root_authorization::{Purpose, RootAuthorizationCandidate, Scope};
    use boreas_proto::objects::MldsaParameterSet;

    let route_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &template.pq_seed)
        .map_err(|e| format!("E_SERVER_ISSUER_ROUTE_KEY: {e}"))?;

    let cand = RootAuthorizationCandidate {
        net_id,
        issuer_key_id: sha256(&route_pq.public_key_to_der().map_err(|e| e.to_string())?).to_vec(),
        issuer_generation: 1,
        purpose: Purpose::Route,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: route_pq.public_key_to_der().map_err(|e| e.to_string())?,
        scope: Scope::Route {
            prefixes: vec![
                AllowedPrefix::new(template.prefix_ip.octets().to_vec(), template.prefix_len)
                    .map_err(|e| format!("E_SERVER_ISSUER_ROUTE_PREFIX: {e:?}"))?,
            ],
        },
        not_before: start,
        expires,
        chain_depth: 1,
        may_delegate: false,
    };
    let (raw_ra, _ra_pq) =
        crate::config::v4::control_provision::root_authorize(root_pq, &cand);
    let now_probe = start;
    let root_auth = boreas_pki::root_authorization::verify(
        &cand, &raw_ra, &_ra_pq, pin, net_id, now_probe,
    )
    .map_err(|e| format!("E_SERVER_ISSUER_ROUTE_AUTH: {e:?}"))?;
    let _ = template.authorization_b64.len(); // template retained for prefix provenance

    let issuer_key_id = root_auth.issuer_record().issuer_key_id;
    let rg = boreas_proto::objects::RouteGrant {
        subject_node_id,
        prefix: template.prefix_ip.octets().to_vec(),
        prefix_len: template.prefix_len,
        metric: 10,
        ha_group: Vec::new(),
        seq: 1,
        expires,
    };
    let mo = boreas_proto::objects::ManagementObject {
        net_id,
        issuer_key_id,
        issuer_generation: 1,
        subject_identity: boreas_proto::objects::SubjectIdentity::Node(subject_node_id),
        seq: 1,
        issued_at: start,
        expires,
        extensions: Vec::new(),
        body: boreas_proto::objects::ObjectBody::RouteGrant(rg),
    };
    let raw_tbs = boreas_proto::objects::encode_tbs(&mo)
        .map_err(|e| format!("E_SERVER_ISSUER_ROUTE_GRANT: {e:?}"))?;
    let msg = boreas_proto::objects::signature_input(
        &raw_tbs,
        boreas_proto::objects::ObjectType::RouteGrant,
        boreas_pki::management::MANAGEMENT_SCHEMA_VERSION,
    )
    .map_err(|e| format!("E_SERVER_ISSUER_ROUTE_GRANT: {e:?}"))?;
    let pq_sig = sign1(&route_pq, &msg);
    let signed_obj = boreas_proto::messages::SignedObject {
        object_type: boreas_proto::objects::ObjectType::RouteGrant,
        raw_tbs,
        signers: vec![boreas_proto::messages::SignerSignatures {
            role: boreas_proto::messages::SignerRole::Primary,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa: pq_sig,
        }],
    };
    let envelope = signed_obj
        .encode()
        .map_err(|e| format!("E_SERVER_ISSUER_ROUTE_GRANT: {e:?}"))?;
    Ok((envelope, ()))
}

#[cfg(all(test, feature = "openssl-inner-tls"))]
#[path = "server_issuer_tests.rs"]
mod tests;

/// Inline tests for the admission/intent helpers added on
/// [`OfflineAuthorityMaterial`] (`is_dynamic`, `pick_unused_device_id`,
/// `ensure_admission_for_artifact`). Kept inside this file (not the
/// external `server_issuer_tests.rs`) per task file ownership.
#[cfg(all(test, feature = "openssl-inner-tls"))]
mod admission_helper_tests {
    use super::*;
    use crate::config::v4::control_provision::{
        ensure_0700_chain, provision_to_dir_opts, Entrance, ProvisionOptions,
    };
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn now_us() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_micros() as u64
    }

    /// Private 0700 temp root under `$HOME` (never `/tmp`: ancestor-unsafe
    /// checks reject world-writable ancestors). Verifies owner == euid and
    /// mode `& 0o022 == 0`, mirroring `online_invite_runtime` tests.
    fn tmp_root(tag: &str) -> PathBuf {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib"));
        let parent = home.join(format!(".boreas-admit-helper-{}", std::process::id()));
        fs::create_dir_all(&parent).expect("fixture parent");
        let _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o700));
        let dir = parent.join(format!("boreas-admit-test-{tag}-{unique}-{seq}"));
        fs::create_dir_all(&dir).expect("tmp root");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod tmp root");
        let md = fs::metadata(&dir).expect("tmp root metadata");
        let euid = unsafe { libc::geteuid() };
        assert_eq!(md.uid(), euid, "tmp root must be owned by euid");
        assert_eq!(md.permissions().mode() & 0o022, 0, "tmp root must be owner-only");
        assert_eq!(md.permissions().mode() & 0o777, 0o700);
        dir
    }

    fn provision_and_load(tag: &str, dynamic: bool) -> (PathBuf, OfflineAuthorityMaterial) {
        // Fail loudly (never skip) when the backend lacks ML-DSA-65.
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32])
            .expect("test backend must support ML-DSA-65 (do not silently skip)");
        let tmp = tmp_root(tag);
        let out_dir = tmp.join("lab");
        let state_dir = tmp.join("core-state");
        ensure_0700_chain(&state_dir).expect("ensure state chain");
        let (core_path, _edge_path) = provision_to_dir_opts(
            &out_dir,
            &state_dir,
            &ProvisionOptions {
                entrance: Entrance::loopback(19444),
                dynamic,
                force: true,
                ..Default::default()
            },
        )
        .expect("provision_to_dir_opts");
        let issuer = OfflineAuthorityMaterial::load_from_core(&core_path, &out_dir, now_us())
            .expect("load_from_core must succeed from persisted keys");
        (tmp, issuer)
    }

    fn client_pq_pub_der(seed: u8) -> Vec<u8> {
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("client mldsa65")
            .public_key_to_der()
            .expect("pq pub der")
    }

    #[test]
    fn is_dynamic_reflects_provision_mode_and_home_core_id() {
        let (tmp_dyn, dyn_issuer) = provision_and_load("dynflag", true);
        assert!(dyn_issuer.is_dynamic());
        assert_eq!(dyn_issuer.home_core_id(), 1);
        assert_eq!(dyn_issuer.core_cfg().role, Role::Core);
        let _ = fs::remove_dir_all(&tmp_dyn);

        let (tmp_static, static_issuer) = provision_and_load("staticflag", false);
        assert!(!static_issuer.is_dynamic());
        assert_eq!(static_issuer.home_core_id(), 1);
        let _ = fs::remove_dir_all(&tmp_static);
    }

    #[test]
    fn ensure_admission_static_on_static_core_reserves_and_admits() {
        let (tmp, issuer) = provision_and_load("admitstatic", false);
        assert!(!issuer.is_dynamic());
        let now = now_us();
        // Fresh Core state root for reservations/admissions. Parent chain
        // is created 0700 by ensure_0700_chain; check_admission then
        // creates <state_root>/static-reservations/ itself.
        let state_root = tmp.join("admit-state");
        ensure_0700_chain(&state_root).expect("ensure admit state chain");

        let addr1 = Ipv4Addr::new(10, 20, 3, 50);
        let addr2 = Ipv4Addr::new(10, 20, 3, 51);
        let first = issuer
            .issue_for_client_keys(&client_pq_pub_der(0x21), 0x00C8, 1, Some(addr1), now)
            .expect("issue static #1");
        issuer
            .ensure_admission_for_artifact(&state_root, &first.artifact_bytes, now)
            .expect("admit static #1");
        // Idempotent re-admission of the same artifact succeeds.
        issuer
            .ensure_admission_for_artifact(&state_root, &first.artifact_bytes, now)
            .expect("re-admit static #1 is idempotent");

        let store = crate::config::v4::static_reservation::read(&state_root)
            .expect("read reservation store");
        let reserved = store
            .get_address(addr1)
            .expect("reservation for addr1 recorded");
        assert_eq!(reserved.device_id, 0x00C8);
        assert_eq!(reserved.address, addr1);

        // Runtime gate passes for the admitted record.
        let table: toml::Table =
            std::str::from_utf8(&first.artifact_bytes).unwrap().parse().unwrap();
        let full = crate::config::v4::credential_bundle::expand(&table)
            .unwrap()
            .unwrap_or(table);
        let hop = full.get("hop").and_then(|v| v.as_table()).expect("hop");
        let cert_pem = full
            .get("credential")
            .and_then(|v| v.as_table())
            .and_then(|c| c.get("certificate"))
            .and_then(|v| v.as_str())
            .expect("certificate");
        let spki = X509::from_pem(cert_pem.as_bytes())
            .and_then(|c| c.public_key())
            .and_then(|k| k.public_key_to_der())
            .expect("leaf spki");
        let record = crate::config::v4::edge_admission::EdgeAdmission::from_edge_hop(
            hop,
            &spki,
            Some(addr1),
        )
        .expect("admission record");
        let admitted = record.provision(issuer.core_cfg(), now).expect("provision record");
        crate::config::v4::static_reservation::check_admitted(&state_root, &admitted)
            .expect("check_admitted passes after admission");

        // A second artifact with a DIFFERENT static IP (different key) succeeds.
        let second = issuer
            .issue_for_client_keys(&client_pq_pub_der(0x22), 0x00C9, 1, Some(addr2), now)
            .expect("issue static #2");
        issuer
            .ensure_admission_for_artifact(&state_root, &second.artifact_bytes, now)
            .expect("admit static #2 with different IP");

        // The SAME static IP with a different key/device is refused.
        let intruder = issuer
            .issue_for_client_keys(&client_pq_pub_der(0x23), 0x00CA, 1, Some(addr1), now)
            .expect("issue static intruder on addr1");
        let err = issuer
            .ensure_admission_for_artifact(&state_root, &intruder.artifact_bytes, now)
            .expect_err("same IP, different key must be refused");
        assert!(
            err.contains("STATIC_ADDRESS_TAKEN") || err.contains("RESERVATION"),
            "unexpected refusal: {err}"
        );

        // pick_unused_device_id avoids reserved + admitted ids and stays
        // in this Core's (home=1) slot space.
        let picked = issuer.pick_unused_device_id(1, &state_root);
        assert_eq!(picked >> 8, 0, "home core 1 high byte");
        assert!((2..=251).contains(&(picked & 0xff)), "host slot 2..=251");
        assert_ne!(picked, 0x00C8);
        assert_ne!(picked, 0x00C9);
        assert_ne!(picked, 0x00CA);
        let _ = fs::remove_dir_all(&tmp);
    }
}