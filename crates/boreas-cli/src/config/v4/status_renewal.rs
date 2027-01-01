//! Renewal of the Core's signed status snapshot.
//!
//! A Core accepts Edges only while it holds a current status snapshot, and the
//! protocol limits a snapshot to 24 hours. The one in the Core document
//! therefore only covers the first day. `renew-status` signs the next one with
//! the status signer's key, which the network root authorized for nothing
//! else, and installs it in the Core's private state directory. A running Core
//! notices the file; a starting Core prefers it to the document's snapshot.
//!
//! The installed file is evidence, not authority: the Core verifies signature,
//! signer, sequence and validity again before its status store accepts it.

use std::{
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

use boreas_pki::management::ManagementTrust;
use boreas_proto::{
    messages::{SignedObject, SignerRole, SignerSignatures},
    objects::{MldsaParameterSet, ObjectBody, ObjectType, decode_tbs},
};
use openssl::{asn1::Asn1Time, pkey::PKey};
use toml::Table;

use super::{
    control_provision::{b64, sig_compact, sign_status_snapshot},
    edge_admission::{read_private, write_private},
    load::load,
    material::control_evidence::status_object,
    model::Config,
    revocation_runtime::start_reconciliation,
};

/// Where `provision-core` keeps the status signer's key.
pub const KEY_DIRECTORY: &str = "status-keys";
pub const KEY_FILE: &str = "status-signer-mldsa65.pem";
/// The installed renewal, below the Core state root.
const FILE: &str = "status-renewal.toml";
const KIND: &str = "boreas-status-snapshot";
const RECORD_VERSION: i64 = 1;

/// One signed, still unverified status snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct SignedStatus {
    tbs: Vec<u8>,
    mldsa65: Vec<u8>,
}

impl SignedStatus {
    pub fn new(tbs: Vec<u8>, mldsa65: Vec<u8>) -> Self {
        Self { tbs, mldsa65 }
    }

    fn parse(text: &str) -> Option<Self> {
        let mut table: Table = text.parse().ok()?;
        if table.remove("version")?.as_integer() != Some(RECORD_VERSION)
            || table.remove("kind")?.as_str() != Some(KIND)
        {
            return None;
        }
        let (tbs, mldsa65) = status_object(&table).ok()?;
        Some(Self::new(tbs, mldsa65.to_vec()))
    }

    fn encode(&self) -> String {
        format!(
            "version = {RECORD_VERSION}\nkind = \"{KIND}\"\nsnapshot = \"{}\"\nmldsa65 = \"{}\"\n",
            b64(&self.tbs),
            sig_compact(&self.mldsa65),
        )
    }

    /// The exact management envelope the status store verifies.
    pub fn envelope(&self) -> Option<Vec<u8>> {
        SignedObject {
            object_type: ObjectType::StatusSnapshot,
            raw_tbs: self.tbs.clone(),
            signers: vec![SignerSignatures {
                role: SignerRole::Primary,
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa: self.mldsa65.clone(),
            }],
        }
        .encode()
        .ok()
    }

    /// Sequence the snapshot claims; only good for choosing what to verify.
    pub fn sequence(&self) -> Option<u64> {
        match decode_tbs(&self.tbs).ok()?.body {
            ObjectBody::StatusSnapshot(snapshot) => Some(snapshot.sequence),
            _ => None,
        }
    }
}

/// The renewal installed in `state_dir`, if any. A file that is there but
/// cannot be used is an error, never "no renewal".
pub fn installed(state_dir: &Path) -> io::Result<Option<SignedStatus>> {
    let path = state_dir.join(FILE);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    read_private(&path)
        .and_then(|text| SignedStatus::parse(&text))
        .map(Some)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// Notices a renewal that was installed while the Core runs.
#[derive(Debug)]
pub struct Watch {
    state_dir: PathBuf,
    seen: Option<(u64, i64, i64)>,
}

impl Watch {
    /// The first look reports whatever is installed, so nothing that arrived
    /// while the Core was starting is missed.
    pub fn new(state_dir: &Path) -> Self {
        Self { state_dir: state_dir.to_owned(), seen: None }
    }

    /// The installed renewal, once for every time the file is replaced.
    pub fn poll(&mut self) -> io::Result<Option<SignedStatus>> {
        let stamp = fs::symlink_metadata(self.state_dir.join(FILE))
            .ok()
            .map(|meta| (meta.ino(), meta.mtime(), meta.mtime_nsec()));
        if stamp.is_none() || stamp == self.seen {
            return Ok(None);
        }
        self.seen = stamp;
        installed(&self.state_dir)
    }
}

/// Sign, verify and install the next snapshot of the Core `config` describes.
/// Returns the installed file and the end of its validity.
fn renew(
    config: &Config,
    state_dir: &Path,
    signing_dir: &Path,
    now_us: u64,
) -> Result<(PathBuf, u64), String> {
    let prepared = start_reconciliation(config, now_us)
        .map_err(|e| format!("E_STATUS_CORE_MATERIAL: {} (is it still valid?)", e.text()))?;
    let signer = prepared.status_grant().ok_or("E_STATUS_SIGNER_MISSING")?;
    let record = signer.issuer_record();

    let nested = signing_dir.join(KEY_DIRECTORY);
    let key_path = if nested.is_dir() { nested } else { signing_dir.to_owned() }.join(KEY_FILE);
    let key = read_private(&key_path)
        .ok_or_else(|| format!("E_STATUS_KEY: {} must be a private file (0600)", key_path.display()))?;
    let key = PKey::private_key_from_pem(key.as_bytes()).map_err(|_| "E_STATUS_KEY_PARSE")?;
    if key.public_key_to_der().ok() != Some(record.mldsa_public_key_der.clone()) {
        return Err("E_STATUS_KEY_MISMATCH: this Core does not name that status signer".into());
    }

    let configured = prepared.configured_status();
    let previous = installed(state_dir)
        .map_err(|e| format!("E_STATUS_INSTALLED: {}: {e}", state_dir.join(FILE).display()))?;
    let last = previous.iter().chain([&configured]).filter_map(SignedStatus::sequence).max();
    // The clock keeps the sequence rising even if the previous file was lost:
    // two different snapshots with one sequence would freeze the status store.
    let sequence = last.map_or(1, |last| last.saturating_add(1)).max(now_us);
    let net_id = prepared.core().policy().net_id();
    let (tbs, signature) = sign_status_snapshot(
        &key,
        net_id,
        record.issuer_key_id.clone(),
        record.issuer_generation,
        sequence,
        now_us,
        signer.validity().1,
    )
    .map_err(|e| format!("E_STATUS_SIGN: {e}"))?;
    let status = SignedStatus::new(tbs, signature);

    let mut trust = ManagementTrust::new(net_id);
    trust.add_verified_issuer(signer).map_err(|e| format!("E_STATUS_VERIFY: {e:?}"))?;
    let envelope = status.envelope().ok_or("E_STATUS_ENCODE")?;
    let verified = trust
        .verify_and_authorize(&envelope, now_us)
        .map_err(|e| format!("E_STATUS_VERIFY: {e:?}"))?;

    let target = state_dir.join(FILE);
    write_private(&target, &status.encode())
        .and_then(|()| File::open(state_dir)?.sync_all())
        .map_err(|e| format!("E_STATUS_WRITE: {}: {e}", target.display()))?;
    Ok((target, verified.valid_until()))
}

fn renew_core(core_toml: &Path, signing_dir: &Path, now_us: u64) -> Result<(PathBuf, u64), String> {
    let config = load(core_toml).map_err(|e| format!("E_STATUS_CORE: {e}"))?.config;
    let state_dir = super::run::core_state_root(&config)
        .map_err(|e| format!("E_STATUS_STATE_ROOT: {e}"))?;
    renew(&config, &state_dir, signing_dir, now_us)
}

pub fn run(args: &[String]) -> (u8, String, String) {
    let (core, signing_dir) = match args {
        [core, flag, dir] | [flag, dir, core] if flag == "--signing-dir" => (core, dir),
        _ => {
            return (2, String::new(), "E_STATUS_USAGE: renew-status <core-toml> --signing-dir <dir>".into());
        }
    };
    let now_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_micros()).ok());
    let Some(now_us) = now_us else {
        return (1, String::new(), "E_STATUS_TIME".into());
    };
    match renew_core(Path::new(core), Path::new(signing_dir), now_us) {
        Ok((path, until)) => {
            let until = i64::try_from(until / 1_000_000)
                .ok()
                .and_then(|seconds| Asn1Time::from_unix(seconds).ok())
                .map_or_else(String::new, |time| format!("valid-until={}\n", *time));
            (0, format!("status={}\n{until}", path.display()), String::new())
        }
        Err(error) => (1, String::new(), error),
    }
}

#[cfg(test)]
mod tests;
