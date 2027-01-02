//! Persistent static-address reservations for additional Edges.
//!
//! A Core document names exactly one Edge and exactly one
//! `[addressing].static` reservation for it (`material.rs` treats that
//! single row as the named Edge's anchor). Appending more rows to the
//! Core TOML would widen what an unsigned intent list may claim, so
//! additional static reservations made by `issue-static-edge` live in
//! this separate, owner-only state file instead. A reservation here is
//! never authority by itself: the runtime still admits an Edge only
//! through a root-signed `EdgeAdmission` record whose
//! `VerifiedStaticAssignment` matches the reservation exactly
//! (device, identity generation, address, anchor Core + generation,
//! network-policy digest, assignment epoch, validity window).
//!
//! The file sits below the derived Core state root (next to
//! `admitted-edges/`), 0600, written atomically under an exclusive
//! flock so concurrent `issue-static-edge` runs cannot double-book an
//! address or a device.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Seek, SeekFrom},
    net::Ipv4Addr,
    os::unix::{fs::OpenOptionsExt as _, io::AsRawFd as _},
    path::{Path, PathBuf},
};

use super::edge_admission::read_private;
use super::material::ProvisionedCore;

/// Sub-directory name container below the Core state root. The store is a
/// single file, `static-reservations.toml`, inside it.
pub const DIRECTORY: &str = "static-reservations";
const FILE_NAME: &str = "static-reservations.toml";
const LOCK_NAME: &str = "static-reservations.lock";
const KIND: &str = "boreas-static-reservations";
const STORE_VERSION: i64 = 1;
/// Cap on stored reservations (the schema caps `[addressing].static` at
/// 256; keep the same bound here).
const MAX_RESERVATIONS: usize = 256;

/// One reservation: the signed static assignment's public coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub device_id: u16,
    pub identity_generation: u64,
    pub address: Ipv4Addr,
    pub core_id: u8,
    pub core_generation: u64,
    pub assignment_epoch: u64,
    pub policy_digest: [u8; 32],
    pub not_before: u64,
    pub expires: u64,
}

/// Parsed store: at most one reservation per device and per address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReservationStore {
    by_device: BTreeMap<u16, Reservation>,
    by_address: BTreeMap<Ipv4Addr, u16>,
}

impl ReservationStore {
    pub fn get_device(&self, device_id: u16) -> Option<&Reservation> {
        self.by_device.get(&device_id)
    }

    pub fn get_address(&self, address: Ipv4Addr) -> Option<&Reservation> {
        self.by_address
            .get(&address)
            .and_then(|id| self.by_device.get(id))
    }

    pub fn upsert(&mut self, reservation: Reservation) -> Result<(), String> {
        if let Some(holder) = self.by_address.get(&reservation.address)
            && *holder != reservation.device_id
        {
            return Err(format!(
                "E_ISSUE_STATIC_ADDRESS_TAKEN: {} already reserved by device {}",
                reservation.address, holder
            ));
        }
        if !self.by_device.contains_key(&reservation.device_id)
            && self.by_device.len() >= MAX_RESERVATIONS
        {
            return Err("E_ISSUE_STATIC_RESERVATION_LIMIT".into());
        }
        if let Some(old) = self
            .by_device
            .insert(reservation.device_id, reservation.clone())
        {
            self.by_address.remove(&old.address);
        }
        self.by_address
            .insert(reservation.address, reservation.device_id);
        Ok(())
    }

    pub fn encode(&self) -> String {
        let mut out = format!("version = {STORE_VERSION}\nkind = \"{KIND}\"\n");
        for (index, reservation) in self.by_device.values().enumerate() {
            out.push_str(&format!(
                "[[reservation]]\n\
                 device-id = {}\n\
                 identity-generation = {}\n\
                 address = \"{}/32\"\n\
                 core-id = {}\n\
                 core-generation = {}\n\
                 assignment-epoch = {}\n\
                 policy-digest = \"{}\"\n\
                 not-before = {}\n\
                 expires = {}\n",
                reservation.device_id,
                reservation.identity_generation,
                reservation.address,
                reservation.core_id,
                reservation.core_generation,
                reservation.assignment_epoch,
                hex(&reservation.policy_digest),
                reservation.not_before,
                reservation.expires,
            ));
            let _ = index;
        }
        out
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut table: toml::Table = text.parse().ok()?;
        if table.remove("version")?.as_integer()? != STORE_VERSION
            || table.remove("kind")?.as_str()? != KIND
        {
            return None;
        }
        let entries = table.remove("reservation")?.as_array()?.clone();
        if !table.is_empty() || entries.len() > MAX_RESERVATIONS {
            return None;
        }
        let mut store = Self::default();
        for entry in &entries {
            let entry = entry.as_table()?;
            if entry.len() != 9 {
                return None;
            }
            let device_id = u16::try_from(entry.get("device-id")?.as_integer()?).ok()?;
            let identity_generation =
                u64::try_from(entry.get("identity-generation")?.as_integer()?).ok()?;
            let address = entry
                .get("address")?
                .as_str()?
                .strip_suffix("/32")?
                .parse::<Ipv4Addr>()
                .ok()?;
            let core_id = u8::try_from(entry.get("core-id")?.as_integer()?).ok()?;
            let core_generation =
                u64::try_from(entry.get("core-generation")?.as_integer()?).ok()?;
            let assignment_epoch =
                u64::try_from(entry.get("assignment-epoch")?.as_integer()?).ok()?;
            let policy_digest = unhex::<32>(entry.get("policy-digest")?.as_str()?)?;
            let not_before = u64::try_from(entry.get("not-before")?.as_integer()?).ok()?;
            let expires = u64::try_from(entry.get("expires")?.as_integer()?).ok()?;
            if device_id == 0
                || identity_generation == 0
                || assignment_epoch == 0
                || expires <= not_before
            {
                return None;
            }
            store
                .upsert(Reservation {
                    device_id,
                    identity_generation,
                    address,
                    core_id,
                    core_generation,
                    assignment_epoch,
                    policy_digest,
                    not_before,
                    expires,
                })
                .ok()?;
        }
        // Re-encoding must be a fixed point, so a hand-edited or
        // truncated store never parses as if it were the written one.
        (store.encode() == text).then_some(store)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[index] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Path of the reservation store for a derived Core state root.
pub fn store_path(state_root: &Path) -> PathBuf {
    state_root.join(DIRECTORY).join(FILE_NAME)
}

fn lock_path(state_root: &Path) -> PathBuf {
    state_root.join(DIRECTORY).join(LOCK_NAME)
}

fn ensure_store_dir(state_root: &Path) -> Result<PathBuf, String> {
    super::run::ensure_private_dir_chain(state_root)
        .map_err(|e| format!("E_ISSUE_RESERVATION_STATE: {e}"))?;
    let dir = state_root.join(DIRECTORY);
    match std::fs::create_dir(&dir) {
        Ok(()) => {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("E_ISSUE_RESERVATION_STATE: {e}"))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("E_ISSUE_RESERVATION_STATE: {e}")),
    }
    let md =
        std::fs::symlink_metadata(&dir).map_err(|e| format!("E_ISSUE_RESERVATION_STATE: {e}"))?;
    let euid = unsafe { libc::geteuid() };
    if md.file_type().is_symlink() || !md.is_dir() || md.uid() != euid || md.mode() & 0o077 != 0 {
        return Err("E_ISSUE_RESERVATION_STATE: directory is not owner-only".into());
    }
    Ok(dir)
}

use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// Exclusive reservation lock. Held for the whole sign-and-record
/// transaction of one `issue-static-edge` run.
pub struct ReservationLock {
    _file: File,
}

pub fn lock(state_root: &Path) -> Result<ReservationLock, String> {
    ensure_store_dir(state_root)?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path(state_root))
        .map_err(|e| format!("E_ISSUE_RESERVATION_LOCK: {e}"))?;
    let md = file
        .metadata()
        .map_err(|e| format!("E_ISSUE_RESERVATION_LOCK: {e}"))?;
    let euid = unsafe { libc::geteuid() };
    if !md.is_file() || md.uid() != euid || md.mode() & 0o077 != 0 {
        return Err("E_ISSUE_RESERVATION_LOCK: lock file is not owner-only".into());
    }
    // SAFETY: fd is a valid owned descriptor.
    let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if locked != 0 {
        return Err("E_ISSUE_RESERVATION_LOCK: flock failed".into());
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("E_ISSUE_RESERVATION_LOCK: {e}"))?;
    Ok(ReservationLock { _file: file })
}

/// Read the current store. A missing store is an empty one; a malformed
/// or unreadable store is an error, never a silent empty read.
pub fn read(state_root: &Path) -> Result<ReservationStore, String> {
    let path = store_path(state_root);
    match read_private(&path) {
        Some(text) => ReservationStore::parse(&text)
            .ok_or_else(|| "E_ISSUE_RESERVATION_STORE: malformed".to_owned()),
        None => {
            if path.exists() {
                Err("E_ISSUE_RESERVATION_STORE: unreadable".into())
            } else {
                Ok(ReservationStore::default())
            }
        }
    }
}

/// Atomically replace the store (0600, fsynced, directory fsynced).
/// Callers must hold [`lock`].
pub fn write(state_root: &Path, store: &ReservationStore) -> Result<(), String> {
    let target = store_path(state_root);
    super::edge_admission::write_private(&target, &store.encode())
        .map_err(|e| format!("E_ISSUE_RESERVATION_WRITE: {e}"))?;
    let dir = target
        .parent()
        .ok_or("E_ISSUE_RESERVATION_WRITE: no parent")?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("E_ISSUE_RESERVATION_WRITE: {e}"))?;
    Ok(())
}

/// Does this reservation describe exactly the verified assignment the
/// admitted Edge presented? Used by the runtime lookup path.
pub fn matches(admitted: &ProvisionedCore, reservation: &Reservation) -> bool {
    let Some(assignment) = admitted.static_assignment() else {
        return false;
    };
    let access = admitted.initial_access();
    let anchor = assignment.anchor();
    reservation.device_id == access.device_id()
        && reservation.identity_generation == access.identity_generation()
        && reservation.address.octets() == assignment.address().octets()
        && reservation.core_id == anchor.core_id
        && reservation.core_generation == anchor.generation
        && reservation.assignment_epoch == assignment.assignment_epoch()
        && reservation.policy_digest == assignment.network_policy_digest()
        && reservation.not_before == assignment.validity().0
        && reservation.expires == assignment.validity().1
}

/// Runtime gate for an already verified admitted static Edge.
pub fn check_admitted(state_root: &Path, admitted: &ProvisionedCore) -> Result<(), String> {
    let assignment = admitted
        .static_assignment()
        .ok_or("E_ADMIT_RESERVATION_NOT_STATIC")?;
    let address = Ipv4Addr::from(assignment.address().octets());
    let device_id = admitted.initial_access().device_id();
    let store = read(state_root).map_err(|e| format!("E_ADMIT_RESERVATION_STORE: {e}"))?;
    match (store.get_device(device_id), store.get_address(address)) {
        (Some(by_device), Some(by_address))
            if by_device == by_address && matches(admitted, by_device) =>
        {
            Ok(())
        }
        (None, _) | (_, None) => Err("E_ADMIT_RESERVATION_MISSING".into()),
        _ => Err("E_ADMIT_RESERVATION_MISMATCH".into()),
    }
}

/// Admission-time check: verify the record against the Core, then make
/// sure its exact static assignment is reserved before installation.
///
/// `issue-static-edge` already writes the reservation, so in that flow
/// this is a pure equality check. But a static Edge issued through
/// `issue_dynamic_edge(static_address = Some(..))` — the legacy lab
/// path, e.g. a dynamic Core handing out a fixed address — never
/// touches this store, and `admit-edge` is the first moment the Core
/// sees the signed assignment. To stay backward compatible, a missing
/// reservation is therefore registered here, atomically under the
/// reservation lock, from the already-verified assignment. An existing
/// reservation for the device or the address that does not match the
/// verified assignment exactly is a conflict and is rejected; an
/// identical one is an idempotent no-op (re-admitting the same record).
/// The runtime gate [`check_admitted`] stays strict: once admitted, a
/// static Edge is only accepted while its reservation matches exactly.
pub fn check_admission(
    state_root: &Path,
    config: &super::model::Config,
    record: &super::edge_admission::EdgeAdmission,
    now_us: u64,
) -> Result<(), String> {
    let address = record
        .static_address()
        .ok_or("E_ADMIT_RESERVATION_NOT_STATIC")?;
    let admitted = record
        .provision(config, now_us)
        .map_err(|e| format!("E_ADMIT_RESERVATION_VERIFY: {e}"))?;
    let assignment = admitted
        .static_assignment()
        .ok_or("E_ADMIT_RESERVATION_NOT_STATIC")?;
    let access = admitted.initial_access();
    let assigned_address = Ipv4Addr::from(assignment.address().octets());
    if assigned_address != address {
        return Err("E_ADMIT_RESERVATION_MISMATCH".into());
    }
    // The reservation this verified assignment describes, spelled the
    // same way `issue-static-edge` writes it and `matches` compares it.
    let anchor = assignment.anchor();
    let (not_before, expires) = assignment.validity();
    if not_before >= expires {
        return Err("E_ADMIT_RESERVATION_MISMATCH".into());
    }
    let reservation = Reservation {
        device_id: access.device_id(),
        identity_generation: access.identity_generation(),
        address,
        core_id: anchor.core_id,
        core_generation: anchor.generation,
        assignment_epoch: assignment.assignment_epoch(),
        policy_digest: assignment.network_policy_digest(),
        not_before,
        expires,
    };
    let _lock = lock(state_root)?;
    let mut store = read(state_root).map_err(|e| format!("E_ADMIT_RESERVATION_STORE: {e}"))?;
    match (
        store.get_device(reservation.device_id),
        store.get_address(address),
    ) {
        (None, None) => {
            // Never reserved (existing static issuance on a dynamic
            // Core): register the verified assignment. `upsert`
            // re-checks uniqueness under the lock.
            store
                .upsert(reservation)
                .map_err(|e| format!("E_ADMIT_RESERVATION_MISMATCH: {e}"))?;
            write(state_root, &store).map_err(|e| format!("E_ADMIT_RESERVATION_STORE: {e}"))?;
            Ok(())
        }
        (Some(by_device), Some(by_address))
            if by_device == by_address && *by_device == reservation =>
        {
            // Already reserved by `issue-static-edge` (or a previous
            // admission of this same record): idempotent.
            Ok(())
        }
        _ => Err("E_ADMIT_RESERVATION_MISMATCH".into()),
    }
}

#[cfg(test)]
mod tests;
