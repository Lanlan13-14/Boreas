//! Public admission records for additional Edges.
//!
//! A Core document names exactly one Edge. A record admits one more, either with
//! a root-signed static address or with the right to a pool lease, never both.
//! `issue-dynamic-edge` writes, next to
//! each further Edge's private document, one *admission record*: the
//! root/IdentityAuthority-signed public objects a Core needs to recognise that
//! Edge, and no private key. The operator installs it with `admit-edge` under
//! the Core's private state root, named by the SHA-256 of the Edge's TLS key.
//! A running Core looks a record up only after a peer proved possession of that
//! key in the strict mTLS handshake, so admission needs no restart.
//!
//! A record is evidence, not authority: every signature, binding and validity
//! check runs again for each connection. Deleting a record stops new
//! connections; revoking an Edge remains the job of a signed revocation.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read as _, Write as _},
    net::Ipv4Addr,
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};

use toml::Table;

use super::{
    load::load,
    material::{Material, ProvisionedCore, ProvisionedMaterial},
    model::Config,
};

/// Directory below the Core state root.
pub const DIRECTORY: &str = "admitted-edges";
const KIND: &str = "boreas-edge-admission";
const RECORD_VERSION: i64 = 2;
const MAX_RECORD: u64 = 64 * 1024;
const COMMON_KEYS: [&str; 5] = [
    "edge-hop",
    "edge-hop-mldsa65",
    "access",
    "access-mldsa65",
    "edge-spki",
];
/// A pool lease needs the device's own signing identity.
const DYNAMIC_KEYS: [&str; 1] = ["device-identity"];
/// A fixed address needs the root's signature on it.
const STATIC_KEYS: [&str; 3] = [
    "static-address",
    "static-assignment",
    "static-assignment-mldsa65",
];
const INTEGER_KEYS: [&str; 2] = ["edge-device-id", "edge-identity-generation"];

/// One parsed, still unverified admission record.
#[derive(Clone, Debug, PartialEq)]
pub struct EdgeAdmission {
    evidence: Table,
}

impl EdgeAdmission {
    fn address_keys(is_static: bool) -> &'static [&'static str] {
        if is_static {
            &STATIC_KEYS
        } else {
            &DYNAMIC_KEYS
        }
    }

    /// Project the public evidence out of an Edge `[hop]` table. Only the
    /// allow-listed signed objects are copied, never a credential.
    pub fn from_edge_hop(
        hop: &Table,
        edge_spki_der: &[u8],
        static_address: Option<Ipv4Addr>,
    ) -> Option<Self> {
        let mut evidence = Table::new();
        evidence.insert("edge-spki".to_owned(), hex(edge_spki_der).into());
        if let Some(address) = static_address {
            evidence.insert("static-address".to_owned(), address.to_string().into());
        }
        let keys = COMMON_KEYS
            .iter()
            .chain(Self::address_keys(static_address.is_some()))
            .chain(&INTEGER_KEYS);
        for key in keys {
            if !evidence.contains_key(*key) {
                evidence.insert((*key).to_owned(), hop.get(*key)?.clone());
            }
        }
        Some(Self { evidence })
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut table: Table = text.parse().ok()?;
        if table.remove("version")?.as_integer() != Some(RECORD_VERSION)
            || table.remove("kind")?.as_str() != Some(KIND)
        {
            return None;
        }
        let address = Self::address_keys(table.contains_key("static-address"));
        let mut texts = COMMON_KEYS.iter().chain(address);
        if table.len() != COMMON_KEYS.len() + address.len() + INTEGER_KEYS.len()
            || !texts.all(|key| table.get(*key).is_some_and(toml::Value::is_str))
            || !INTEGER_KEYS
                .iter()
                .all(|key| table.get(*key).is_some_and(toml::Value::is_integer))
        {
            return None;
        }
        let record = Self { evidence: table };
        // A present but unreadable address must not silently mean "dynamic".
        (!record.evidence.contains_key("static-address") || record.static_address().is_some())
            .then_some(record)
    }

    /// The fixed address this record asks for; the signed assignment must name
    /// the same one. `None` for a dynamic Edge.
    pub fn static_address(&self) -> Option<Ipv4Addr> {
        self.evidence.get("static-address")?.as_str()?.parse().ok()
    }

    pub fn device_id(&self) -> Option<i64> {
        self.evidence.get("edge-device-id")?.as_integer()
    }

    pub fn encode(&self) -> String {
        format!(
            "version = {RECORD_VERSION}\nkind = \"{KIND}\"\n{}",
            self.evidence
        )
    }

    /// Evidence keys, spelled exactly as in a v4 `[hop]` table.
    pub fn evidence(&self) -> &Table {
        &self.evidence
    }

    fn edge_spki(&self) -> Option<Vec<u8>> {
        let text = self.evidence.get("edge-spki")?.as_str()?;
        if text.is_empty() || !text.len().is_multiple_of(2) {
            return None;
        }
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
            .collect()
    }

    /// Run the Core's complete verification for this Edge at `now_us`.
    pub fn provision(&self, config: &Config, now_us: u64) -> Result<Box<ProvisionedCore>, String> {
        let material = Material::for_admitted_edge(config, self).map_err(|e| format!("{e:?}"))?;
        match material.provision(now_us).map_err(|e| format!("{e:?}"))? {
            ProvisionedMaterial::Core(core) => Ok(core),
            ProvisionedMaterial::Edge(_) => Err("not a Core document".into()),
        }
    }

    /// Everything [`Self::provision`] checks plus the root signature over the
    /// Edge TLS key, which a live Core checks against the real handshake key.
    /// Returns that key's SHA-256, the record's file name.
    pub fn verify(&self, config: &Config, now_us: u64) -> Result<[u8; 32], String> {
        let core = self.provision(config, now_us)?;
        if let Some(address) = self.static_address() {
            check_static_address(config, &core, address, now_us)?;
        }
        let spki = self.edge_spki().ok_or("edge-spki")?;
        core.verify_edge_key(&spki, now_us)
            .map_err(|e| format!("{e:?}"))
    }
}

/// A signed fixed address must also make sense on this Core: a usable overlay
/// member that is neither the Core itself, nor handed out by the pool, nor the
/// address of the Edge the Core document names.
fn check_static_address(
    config: &Config,
    admitted: &ProvisionedCore,
    address: Ipv4Addr,
    now_us: u64,
) -> Result<(), String> {
    let policy = admitted.policy();
    let prefix = boreas_pki::OverlayPrefix::PREFIX_LEN;
    let mask = u32::MAX << (32 - u32::from(prefix));
    let (raw, base) = (
        u32::from(address),
        u32::from(Ipv4Addr::from(policy.overlay_base())),
    );
    if raw & mask != base || raw == base || raw | mask == base | !mask {
        return Err("static address is not a member of the signed overlay".into());
    }
    let named = match Material::from_config(config).and_then(|m| m.provision(now_us)) {
        Ok(ProvisionedMaterial::Core(core)) => core,
        _ => return Err("Core document does not verify".into()),
    };
    let vip = boreas_pki::expected_vip_in(
        boreas_pki::OverlayPrefix::new(policy.overlay_base(), boreas_pki::OverlayPrefix::PREFIX_LEN)
            .map_err(|_| "Core policy overlay")?,
        named.own_core().core_id(),
        1,
        boreas_pki::NodeRole::Core,
    )
    .map_err(|_| "Core address")?;
    if address == Ipv4Addr::from(vip) {
        return Err("static address is the Core's own".into());
    }
    if named
        .static_assignment()
        .is_some_and(|taken| taken.address().octets() == address.octets())
        && named.initial_access().device_id() != admitted.initial_access().device_id()
    {
        return Err("static address belongs to the Edge the Core document names".into());
    }
    if named.dynamic_context().is_some_and(|dynamic| {
        dynamic
            .pool()
            .addresses()
            .iter()
            .any(|leased| leased.address() == address)
    }) {
        return Err("static address is inside the dynamic pool".into());
    }
    Ok(())
}

/// Refuse a fixed address another installed device already holds.
fn check_unclaimed(directory: &Path, record: &EdgeAdmission) -> Result<(), String> {
    let Some(address) = record.static_address() else {
        return Ok(());
    };
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("E_ADMIT_DIRECTORY: {e}")),
    };
    for entry in entries {
        let path = entry.map_err(|e| format!("E_ADMIT_DIRECTORY: {e}"))?.path();
        let other = read_private(&path).and_then(|text| EdgeAdmission::parse(&text));
        if other.is_some_and(|other| {
            other.static_address() == Some(address) && other.device_id() != record.device_id()
        }) {
            return Err(format!("E_ADMIT_ADDRESS_TAKEN: {}", path.display()));
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn record_path(directory: &Path, key_sha256: [u8; 32]) -> PathBuf {
    directory.join(format!("{}.toml", hex(&key_sha256)))
}

/// Read one bounded, owner-only regular file without following a symlink.
pub fn read_private(path: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    // SAFETY: `geteuid` is a pure getter with no arguments or preconditions.
    let euid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != euid || meta.mode() & 0o077 != 0 || meta.len() > MAX_RECORD
    {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_RECORD + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= MAX_RECORD).then_some(text)
}

/// The installed record for one TLS key. Absent, unreadable, malformed or
/// misfiled records are all "not admitted".
pub fn lookup(directory: &Path, key_sha256: [u8; 32]) -> Option<EdgeAdmission> {
    EdgeAdmission::parse(&read_private(&record_path(directory, key_sha256))?)
}

/// Atomically install a verified record. Reinstalling the same key replaces it.
pub fn install(
    directory: &Path,
    key_sha256: [u8; 32],
    record: &EdgeAdmission,
) -> Result<PathBuf, String> {
    let io = |e: std::io::Error| format!("E_ADMIT_WRITE: {e}");
    match DirBuilder::new().mode(0o700).create(directory) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(io(e)),
        _ => {}
    }
    let meta = fs::symlink_metadata(directory).map_err(io)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err("E_ADMIT_DIRECTORY".into());
    }
    let target = record_path(directory, key_sha256);
    write_private(&target, &record.encode()).map_err(io)?;
    File::open(directory)
        .and_then(|d| d.sync_all())
        .map_err(io)?;
    Ok(target)
}

/// Write a 0600 file through a fresh sibling and an atomic rename.
pub fn write_private(target: &Path, text: &str) -> std::io::Result<()> {
    let mut nonce = [0u8; 16];
    openssl::rand::rand_bytes(&mut nonce).map_err(std::io::Error::other)?;
    let staging = target.with_file_name(format!(".admission-{}", hex(&nonce)));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staging)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&staging, target));
    if written.is_err() {
        let _ = fs::remove_file(&staging);
    }
    written
}

/// `admit-edge <core.toml> <edge-N.admission.toml>`: verify, then install.
pub fn admit_edge(core_toml: &Path, record: &Path, now_us: u64) -> Result<PathBuf, String> {
    let config = load(core_toml)
        .map_err(|e| format!("E_ADMIT_CORE: {e}"))?
        .config;
    let record = read_private(record)
        .and_then(|text| EdgeAdmission::parse(&text))
        .ok_or("E_ADMIT_RECORD")?;
    let key = record
        .verify(&config, now_us)
        .map_err(|e| format!("E_ADMIT_VERIFY: {e}"))?;
    if record.static_address().is_some() {
        let root = super::run::core_state_root_for_config(&config)
            .map_err(|e| format!("E_ADMIT_STATE_ROOT: {e}"))?;
        super::static_reservation::check_admission(&root, &config, &record, now_us)?;
    }
    let directory = super::run::admitted_edges_directory(&config).ok_or("E_ADMIT_STATE_ROOT")?;
    check_unclaimed(&directory, &record)?;
    install(&directory, key, &record)
}

pub fn run(args: &[String]) -> (u8, String, String) {
    let [core, record] = args else {
        return (
            2,
            String::new(),
            "E_ADMIT_USAGE: admit-edge <core-toml> <edge-admission-toml>".into(),
        );
    };
    let now_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_micros()).ok());
    let Some(now_us) = now_us else {
        return (1, String::new(), "E_ADMIT_TIME".into());
    };
    match admit_edge(Path::new(core), Path::new(record), now_us) {
        Ok(path) => (0, format!("admitted={}\n", path.display()), String::new()),
        Err(error) => (1, String::new(), error),
    }
}

#[cfg(test)]
mod tests;
