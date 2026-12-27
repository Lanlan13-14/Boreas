#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Local operator revocation list persisted on the Core host (0600 private state file).
//! Core checks this file both before starting new Edge attachments and on its 100 ms freshness tick,
//! so a local `boreas revoke` immediately fences matching online sessions and blocks future reconnects.

use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalBan {
    pub device_id: u64,
    pub generation: u64, // 0 means any generation for this device_id
    pub kind: u8,        // 1 = access, 2 = identity
}

fn list_path(state_dir: &Path) -> PathBuf {
    state_dir.join("revoked-devices.txt")
}

pub fn load_bans(state_dir: &Path) -> Vec<LocalBan> {
    let Ok(text) = std::fs::read_to_string(list_path(state_dir)) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let mut p = line.split(',');
            let d: u64 = p.next()?.trim().parse().ok()?;
            let g: u64 = p.next()?.trim().parse().ok()?;
            let k: u8 = p.next().unwrap_or("1").trim().parse().ok()?;
            if d == 0 { None } else { Some(LocalBan { device_id: d, generation: g, kind: k }) }
        })
        .collect()
}

pub fn is_banned(state_dir: &Path, device_id: u64, generation: u64) -> bool {
    load_bans(state_dir).iter().any(|b| {
        b.device_id == device_id && (b.generation == 0 || b.generation == generation)
    })
}

pub fn add_ban(state_dir: &Path, ban: &LocalBan) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(state_dir).map_err(|e| e.to_string())?;
    std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700)).ok();
    let mut all = load_bans(state_dir);
    all.retain(|b| !(b.device_id == ban.device_id && b.generation == ban.generation && b.kind == ban.kind));
    all.push(ban.clone());
    write_all(state_dir, &all)
}

pub fn remove_ban(state_dir: &Path, device_id: u64, generation: u64) -> Result<bool, String> {
    let mut all = load_bans(state_dir);
    let before = all.len();
    all.retain(|b| !(b.device_id == device_id && (generation == 0 || b.generation == generation)));
    let changed = all.len() != before;
    if changed {
        write_all(state_dir, &all)?;
    }
    Ok(changed)
}

fn write_all(state_dir: &Path, bans: &[LocalBan]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = state_dir.join("revoked-devices.txt.tmp");
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(|e| e.to_string())?;
        for b in bans {
            writeln!(f, "{},{},{}", b.device_id, b.generation, b.kind).map_err(|e| e.to_string())?;
        }
        f.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, list_path(state_dir)).map_err(|e| e.to_string())?;
    Ok(())
}