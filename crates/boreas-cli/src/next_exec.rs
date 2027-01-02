//! Unified dispatcher for Next P2–P5 subcommands (`invite`, `enroll`, `revoke`, `migrate`).

use std::path::Path;
#[allow(unused_imports)]
use std::path::PathBuf;

use crate::next_p4::migration_core::{self, MigrationAction, MigrationReport};
use crate::next_p4::next_cli_spec::{self, NextCliCommand};

pub fn try_dispatch(args: &[String]) -> Option<(u8, String, String)> {
    let cmd = match next_cli_spec::parse_next_cli(args) {
        Ok(cmd) => cmd,
        Err(e) if e == next_cli_spec::NOT_NEXT_COMMAND => return None,
        Err(e) => return Some((2, String::new(), e)),
    };
    Some(execute(cmd))
}

fn execute(cmd: NextCliCommand) -> (u8, String, String) {
    match cmd {
        NextCliCommand::MigrateInspect { source } => match migration_core::inspect_source(&source) {
            Ok(report) => (0, render_report_text(&report), String::new()),
            Err(e) => (1, String::new(), e),
        },
        NextCliCommand::MigratePlan { source, out_dir } => match migration_core::inspect_source(&source) {
            Ok(report) => match write_migration_plan(&out_dir, &report) {
                Ok(()) => (0, format!("drafts written under {}\n", out_dir.display()), String::new()),
                Err(e) => (1, String::new(), e),
            },
            Err(e) => (1, String::new(), e),
        },
        NextCliCommand::InviteCreate(a) => {
            #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
            {
                invite_create(a).map(|link| (0, format!("{link}\n"), String::new())).unwrap_or_else(|e| (1, String::new(), e))
            }
            #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
            { let _ = a; (2, String::new(), "invite requires Linux openssl-inner-tls build".into()) }
        }
        NextCliCommand::InviteList(a) => {
            #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
            { invite_list(&a.core_config, a.json) }
            #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
            { let _ = a; (2, String::new(), "invite requires Linux openssl-inner-tls build".into()) }
        }
        NextCliCommand::InviteRevoke(a) => {
            #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
            { invite_revoke(&a.core_config, &a.id) }
            #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
            { let _ = a; (2, String::new(), "invite requires Linux openssl-inner-tls build".into()) }
        }
        NextCliCommand::Enroll(a) => {
            #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
            { enroll_cmd(&a.url, &a.output, a.state_dir.as_deref(), a.force, a.start) }
            #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
            { let _ = a; (2, String::new(), "enroll requires Linux openssl-inner-tls build".into()) }
        }
        NextCliCommand::RevokeStart(a) => {
            revoke_start(&a)
        }
        NextCliCommand::RevokeStatus(a) => {
            revoke_status(&a.core, &a.event_id)
        }
    }
}

fn render_report_text(report: &MigrationReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("detected_format={}\n", report.detected_format));
    out.push_str(&format!("contains_private_key_material={}\n", report.contains_private_key_material));
    for f in &report.findings {
        let action = match f.action {
            MigrationAction::Preservable => "PRESERVABLE",
            MigrationAction::NeedsResign => "NEEDS_RESIGN",
            MigrationAction::CannotConvert => "CANNOT_CONVERT",
        };
        out.push_str(&format!("  [{action}] {} — {}\n", f.item, f.detail));
    }
    out
}

fn write_migration_plan(out_dir: &Path, report: &MigrationReport) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if out_dir.exists() {
        let md = std::fs::symlink_metadata(out_dir).map_err(|e| e.to_string())?;
        if !md.is_dir() || md.file_type().is_symlink() {
            return Err("out_dir must be an existing non-symlink directory".into());
        }
    } else {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(out_dir).map_err(|e| e.to_string())?;
    }
    let review = render_review_markdown(report);
    for (name, content) in [
        ("core.draft.toml", &report.draft_core_toml),
        ("edge.draft.toml", &report.draft_edge_toml),
        ("MIGRATION-REVIEW.md", &review),
    ] {
        let path = out_dir.join(name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        let mut f = opts.open(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
        f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn render_review_markdown(report: &MigrationReport) -> String {
    let mut s = String::from("# Boreas 迁移审核清单（草稿，未自动激活）\n\n");
    s.push_str(&format!("- 识别格式：`{}`\n\n| 项目 | 建议 | 说明 |\n|---|---|---|\n", report.detected_format));
    for f in &report.findings {
        let a = match f.action {
            MigrationAction::Preservable => "保留",
            MigrationAction::NeedsResign => "离线重签",
            MigrationAction::CannotConvert => "需手动改造",
        };
        s.push_str(&format!("| {} | {} | {} |\n", f.item, a, f.detail.replace('|', "/")));
    }
    s
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
mod live_cmds {
    use super::*;

    pub fn core_state_dir(core_config: &Path) -> Result<PathBuf, String> {
        let cfg = crate::config::v4::load::load(core_config)
            .map_err(|e| format!("load core config: {e}"))?
            .into_runtime();
        crate::config::v4::run::core_state_root_for_config(&cfg)
    }

    pub fn signing_dir_for(core_config: &Path, explicit: Option<&Path>) -> PathBuf {
        if let Some(p) = explicit {
            return p.to_path_buf();
        }
        core_config.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    }

    pub fn issuer_for(core_config: &Path, signing_dir: &Path) -> Result<crate::next_p2::server_issuer::OfflineAuthorityMaterial, String> {
        let dir = core_state_dir(core_config)?;
        let now_us = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_err(|e| e.to_string())?.as_micros() as u64;
        let auth = crate::next_p2::server_issuer::OfflineAuthorityMaterial::load_from_core(core_config, signing_dir, now_us)?;
        // Persist where to find issuer keys so the Core listener process can load it too.
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok();
        let meta_path = dir.join("issuer-meta.txt");
        std::fs::write(&meta_path, format!("{}\n{}\n", core_config.display(), signing_dir.display()))
            .map_err(|e| format!("persist issuer-meta.txt: {e}"))?;
        std::fs::set_permissions(&meta_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod issuer-meta.txt: {e}"))?;
        crate::next_p2::online_invite_runtime::register_offline_issuer(&dir, auth);
        crate::next_p2::server_issuer::OfflineAuthorityMaterial::load_from_core(core_config, signing_dir, now_us)
    }

    use std::time::SystemTime;
    use std::os::unix::fs::PermissionsExt;
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn invite_create(a: crate::next_p4::next_cli_spec::InviteCreateArgs) -> Result<String, String> {
    use live_cmds::*;
    let dir = core_state_dir(&a.core_config)?;
    let sdir = a.signing_dir.clone().unwrap_or_else(|| signing_dir_for(&a.core_config, None));
    // Lightweight preflight of static intent before persisting issuer-meta or
    // creating an invitation record, so operators never emit unusable links.
    if matches!(a.mode, crate::next_p4::next_cli_spec::InviteMode::Static) {
        let raw = a.address.as_deref().ok_or("--mode static requires --address <ipv4/32>")?;
        let ip_str = raw.strip_suffix("/32").unwrap_or(raw);
        let ip: std::net::Ipv4Addr = ip_str.parse().map_err(|_| "invalid --address")?;
        let cfg = crate::config::v4::load::load(&a.core_config)
            .map_err(|e| format!("load core config: {e}"))?
            .config;
        let core_mat = crate::config::v4::material::Material::from_config(&cfg)
            .map_err(|e| format!("core material: {e:?}"))?;
        let core_prov = match core_mat.provision(now_unix_us()?).map_err(|e| format!("core provision: {e:?}"))? {
            crate::config::v4::material::ProvisionedMaterial::Core(c) => c,
            _ => return Err("config is not a Core".into()),
        };
        let policy = core_prov.policy();
        let overlay = boreas_pki::OverlayPrefix::new(policy.overlay_base(), boreas_pki::OverlayPrefix::PREFIX_LEN)
            .map_err(|_| "core overlay")?;
        let oct = ip.octets();
        let base = overlay.base();
        let mask = u32::MAX << (32 - u32::from(overlay.prefix_len()));
        if (u32::from(ip) & mask) != u32::from(std::net::Ipv4Addr::from(base)) || oct[3] == 0 || oct[3] == 255 {
            return Err(format!("static address {ip} is not a usable host address inside the Core overlay {overlay}"));
        }
        let core_vip = boreas_pki::expected_vip_in(overlay, core_prov.own_core().core_id(), 1, boreas_pki::NodeRole::Core)
            .map_err(|_| "core vip")?;
        if ip == std::net::Ipv4Addr::from(core_vip) {
            return Err(format!("static address {ip} is the Core's own VIP"));
        }
        if core_prov.dynamic_context().is_some_and(|d| d.pool().addresses().iter().any(|l| l.address() == ip)) {
            return Err(format!("static address {ip} overlaps the Core's dynamic pool"));
        }
        if core_prov.static_assignment().is_some_and(|t| std::net::Ipv4Addr::from(t.address().octets()) == ip) {
            return Err(format!("static address {ip} belongs to the Edge named by the Core config"));
        }
        let state_root = crate::config::v4::run::core_state_root_for_config(&cfg).map_err(|e| format!("core state root: {e}"))?;
        let reservations = crate::config::v4::static_reservation::read(&state_root)?;
        if reservations.get_address(ip).is_some() {
            return Err(format!("static address {ip} is already reserved on this Core"));
        }
        let admitted_dir = state_root.join(crate::config::v4::edge_admission::DIRECTORY);
        if let Ok(entries) = std::fs::read_dir(&admitted_dir) {
            for entry in entries.flatten() {
                if let Some(rec) = crate::config::v4::edge_admission::read_private(&entry.path())
                    .and_then(|t| crate::config::v4::edge_admission::EdgeAdmission::parse(&t))
                    && rec.static_address() == Some(ip)
                {
                    return Err(format!("static address {ip} is already admitted on this Core"));
                }
            }
        }
    }
    let issuer = issuer_for(&a.core_config, &sdir)?;
    if matches!(a.mode, crate::next_p4::next_cli_spec::InviteMode::Dynamic) && !issuer.is_dynamic() {
        return Err("static Core has no dynamic pool; use --mode static --address <ipv4/32>".into());
    }
    // Extract network hex and root pin hex from core TOML via regex-free parsing.
    let text = std::fs::read_to_string(&a.core_config).map_err(|e| e.to_string())?;
    let table: toml::Table = toml::from_str(&text).map_err(|e| e.to_string())?;
    let trust = table.get("trust").and_then(|v| v.as_table()).ok_or("core missing [trust]")?;
    let network_hex = trust.get("network").and_then(|v| v.as_str()).ok_or("missing trust.network")?.to_owned();
    let root_pin_hex = trust.get("root-pin").and_then(|v| v.as_str()).ok_or("missing trust.root-pin")?.to_owned();
    // Core listener endpoint from [[listen]].advertise or first endpoint hint.
    let endpoint = table.get("listen").and_then(|v| v.as_array()).and_then(|arr| arr.first())
        .and_then(|v| v.get("advertise")).and_then(|v| v.as_str()).unwrap_or("direct://127.0.0.1:7443").to_owned();

    let intent = match a.mode {
        crate::next_p4::next_cli_spec::InviteMode::Static => {
            let raw = a.address.as_deref().ok_or("--mode static requires --address <ipv4/32>")?;
            let ip_str = raw.strip_suffix("/32").unwrap_or(raw);
            let ip: std::net::Ipv4Addr = ip_str.parse().map_err(|_| "invalid --address")?;
            crate::next_p2::invite_service_loop::EnrollmentIntent::Static { address: ip }
        }
        crate::next_p4::next_cli_spec::InviteMode::Dynamic => {
            crate::next_p2::invite_service_loop::EnrollmentIntent::Dynamic { group: false }
        }
        crate::next_p4::next_cli_spec::InviteMode::Group => {
            crate::next_p2::invite_service_loop::EnrollmentIntent::Dynamic { group: true }
        }
    };
    let coord_dir = crate::next_p2::online_invite_runtime::invite_state_dir(&dir);
    let coord = crate::next_p2::online_invite_runtime::coordinator_for_dir(&coord_dir)?;
    let mut c = coord.lock().map_err(|_| "lock".to_owned())?;
    let _dir_lock = crate::next_p2::online_invite_runtime::lock_coordinator_dir(&coord_dir)?;
    c.reload_from_disk(now_unix_us()?)?;
    c.create_invitation_with_intent(&endpoint, &network_hex, &root_pin_hex, intent, a.max_uses, a.ttl_hours.saturating_mul(3600), now_unix_us()?)
}

fn now_unix_us() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .map_err(|e| e.to_string())
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn invite_list(core_config: &Path, json: bool) -> (u8, String, String) {
    let Ok(dir) = live_cmds::core_state_dir(core_config) else {
        return (1, String::new(), "cannot resolve Core state directory".into());
    };
    let sdir = crate::next_p2::online_invite_runtime::invite_state_dir(&dir);
    let Ok(store) = crate::next_p2::invite_service_loop::InviteSecretStore::open(&sdir) else {
        return (0, "[]\n".into(), String::new());
    };
    let entries = store.list_entries();
    if json {
        let items: Vec<String> = entries.iter().map(|(id, ep, exp, rev)| {
            let id_hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            format!("{{\"invite_id\":\"{id_hex}\",\"endpoint\":\"{ep}\",\"expires_unix\":{exp},\"revoked\":{rev}}}")
        }).collect();
        (0, format!("[{}]\n", items.join(",")), String::new())
    } else {
        let mut out = String::new();
        for (id, ep, exp, rev) in entries {
            let id_hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            out.push_str(&format!("{id_hex}  endpoint={ep}  expires_unix={exp}  revoked={rev}\n"));
        }
        if out.is_empty() { out = "(no invitations)\n".into(); }
        (0, out, String::new())
    }
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn invite_revoke(core_config: &Path, id_hex: &str) -> (u8, String, String) {
    let Ok(dir) = live_cmds::core_state_dir(core_config) else {
        return (1, String::new(), "cannot resolve Core state directory".into());
    };
    let mut invite_id = [0u8; 16];
    for i in 0..16 {
        invite_id[i] = u8::from_str_radix(&id_hex[2 * i..2 * i + 2], 16).unwrap_or(0);
    }
    let sdir = crate::next_p2::online_invite_runtime::invite_state_dir(&dir);
    let Ok(coord) = crate::next_p2::online_invite_runtime::coordinator_for_dir(&sdir) else {
        return (1, String::new(), "cannot open invite store".into());
    };
    let now = now_unix_us().unwrap_or(1);
    match coord.lock() {
        Ok(mut c) => {
            let _dir_lock = match crate::next_p2::online_invite_runtime::lock_coordinator_dir(&sdir) {
                Ok(l) => l,
                Err(e) => return (1, String::new(), e),
            };
            if let Err(e) = c.reload_from_disk(now) {
                return (1, String::new(), e);
            }
            match c.revoke_invitation(&invite_id, now) {
                Ok(()) => (0, format!("invitation {id_hex} revoked\n"), String::new()),
                Err(e) => (1, String::new(), e),
            }
        }
        Err(_) => (1, String::new(), "lock poisoned".into()),
    }
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn enroll_cmd(url: &str, output: &Path, state_dir: Option<&Path>, force: bool, start: bool) -> (u8, String, String) {
    let default_dir;
    let sdir = match state_dir {
        Some(d) => d,
        None => {
            default_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(".boreas-enroll-state");
            &default_dir
        }
    };
    match crate::next_p2::online_invite_runtime::client_enroll_online(url, output, sdir, force) {
        Ok(()) => {
            if start {
                let args = vec![output.display().to_string()];
                return crate::config::v4::run::start(&args);
            }
            (0, format!("wrote {}\n", output.display()), String::new())
        }
        Err(e) => (1, String::new(), e),
    }
}

fn revoke_start(a: &crate::next_p4::next_cli_spec::RevokeStartArgs) -> (u8, String, String) {
    let Ok(dir) = resolve_core_state_dir(&a.core_config) else {
        return (1, String::new(), "cannot resolve Core state directory".into());
    };
    let mut tag: u64 = a.device_id.unwrap_or(0) as u64;
    if tag == 0 && let Some(sid) = &a.session {
        let mut h: u64 = 0x8000_0000_0000_0000;
        for b in sid.as_bytes() { h = h.wrapping_mul(131).wrapping_add(*b as u64); }
        tag = h;
    }
    if tag == 0 {
        return (1, String::new(), "missing device id or session".into());
    }
    let ban = crate::next_p2::local_ban_list::LocalBan {
        device_id: tag,
        generation: 0,
        kind: match a.kind {
            crate::next_p4::next_cli_spec::RevokeKind::Identity => 2,
            _ => 1,
        },
    };
    match crate::next_p2::local_ban_list::add_ban(&dir, &ban) {
        Ok(()) => (0, format!("revocation persisted for id={} (kind={})\n", ban.device_id, ban.kind), String::new()),
        Err(e) => (1, String::new(), e),
    }
}

fn revoke_status(core_config: &Path, event_id_hex: &str) -> (u8, String, String) {
    let Ok(dir) = resolve_core_state_dir(core_config) else {
        return (1, String::new(), "cannot resolve Core state directory".into());
    };
    let bans = crate::next_p2::local_ban_list::load_bans(&dir);
    if bans.is_empty() {
        return (0, format!("event_query={event_id_hex} active_bans=0\n"), String::new());
    }
    let mut out = format!("event_query={event_id_hex} active_bans={}\n", bans.len());
    for b in bans {
        out.push_str(&format!("  id={} generation={} kind={}\n", b.device_id, b.generation, b.kind));
    }
    (0, out, String::new())
}

fn resolve_core_state_dir(core_config: &Path) -> Result<PathBuf, String> {
    if let Ok(base) = std::env::var("BOREAS_LOCAL_STATE_BASE") {
        let mut p = PathBuf::from(base);
        p.push("core-v4-local");
        std::fs::create_dir_all(&p).map_err(|e| e.to_string())?;
        return Ok(p);
    }
    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    {
        live_cmds::core_state_dir(core_config)
    }
    #[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
    {
        // Default-feature CLI tests: derive deterministic local directory from config hash.
        let raw = std::fs::read(core_config).unwrap_or_default();
        let digest = format!("{:016x}", raw.iter().fold(0u64, |acc, b| acc.wrapping_mul(131).wrapping_add(*b as u64)));
        let home = std::env::var_os("HOME").unwrap_or_else(|| std::ffi::OsString::from("/tmp"));
        let mut p = PathBuf::from(home).join(".local/share/boreas/state/v4").join(digest);
        p.push("core/default");
        std::fs::create_dir_all(&p).map_err(|e| e.to_string())?;
        Ok(p)
    }
}


fn trusted_test_home() -> PathBuf {
    let euid = unsafe { libc::geteuid() };
    for c in [if euid == 0 { "/root".to_owned() } else { String::new() }, std::env::var("HOME").unwrap_or_default()] {
        if c.is_empty() { continue; }
        if let Ok(m) = std::fs::metadata(&c)
            && m.is_dir() && std::os::unix::fs::MetadataExt::uid(&m) == euid && (std::os::unix::fs::MetadataExt::mode(&m) & 0o022) == 0
        {
            return PathBuf::from(c);
        }
    }
    panic!("no trusted test home for euid={euid}");
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn migrate_inspect_and_plan_write_drafts_safely() {
        let home = trusted_test_home();
        let base = home.join(format!(".boreas-nextexec-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&base).unwrap();
        let src = base.join("old-core.toml");
        std::fs::write(&src, "version = 4\nendpoint = \"direct://1.2.3.4:7443\"\nprivate = \"PEMSECRET\"\n").unwrap();

        let args = vec!["migrate".to_owned(), "inspect".to_owned(), src.display().to_string()];
        let (rc, out, err) = try_dispatch(&args).expect("migrate handled");
        assert_eq!(rc, 0, "err={err}");
        assert!(!out.contains("PEMSECRET"));

        let out_dir = base.join("out");
        let args2 = vec![
            "migrate".to_owned(), "plan".to_owned(), src.display().to_string(),
            "--out-dir".to_owned(), out_dir.display().to_string(),
        ];
        let (rc2, _, err2) = try_dispatch(&args2).expect("migrate plan handled");
        assert_eq!(rc2, 0, "err2={err2}");
        assert!(out_dir.join("core.draft.toml").exists());
        let (rc3, _, _) = try_dispatch(&args2).unwrap();
        assert_ne!(rc3, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
    #[test]
    fn invite_create_dynamic_on_static_core_rejected() {
        use crate::config::v4::control_provision::{Entrance, ProvisionOptions, ensure_0700_chain, provision_to_dir_opts};
        use std::os::unix::fs::PermissionsExt as _;
        let home = trusted_test_home();
        let base = home.join(format!(".boreas-invite-static-cli-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&base).unwrap();
        let state_base = base.join("state-base");
        let core_state_root = state_base.join("v4").join("52525252525252525252525252525252").join("core").join("default");
        ensure_0700_chain(&core_state_root).unwrap();
        let cfg_dir = base.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let free_port = { let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap(); l.local_addr().unwrap().port() };
        let (core_toml, _) = provision_to_dir_opts(
            &cfg_dir,
            &core_state_root,
            &ProvisionOptions { entrance: Entrance::loopback(free_port), dynamic: false, ..Default::default() },
        ).expect("provision static core");
        // SAFETY: scoped to this synchronous test block and restored immediately after.
        unsafe { std::env::set_var("BOREAS_TEST_STATE_BASE", &state_base); }
        let args = vec!["invite".to_owned(), "create".to_owned(), core_toml.display().to_string()];
        let (rc, _out, err) = try_dispatch(&args).expect("invite handled");
        let args2 = vec!["invite".to_owned(), "create".to_owned(), core_toml.display().to_string(), "--mode".to_owned(), "static".to_owned()];
        let (_rc2, _o2, err2) = try_dispatch(&args2).expect("invite static handled");
        unsafe { std::env::remove_var("BOREAS_TEST_STATE_BASE"); }
        assert_ne!(rc, 0);
        assert!(err.contains("static Core has no dynamic pool"), "err={err}");
        assert!(err2.contains("--mode static requires --address"), "err2={err2}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn non_next_args_return_none() {
        assert!(try_dispatch(&["config".into(), "check".into()]).is_none());
        assert!(try_dispatch(&["/etc/boreas/core.toml".into()]).is_none());
    }

    #[test]
    fn revoke_persist_and_status_roundtrip() {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap();
        let home = trusted_test_home();
        let base = home.join(format!(".boreas-revoke-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&base).unwrap();
        let core_toml = base.join("core.toml");
        std::fs::write(&core_toml, "version = 4\n").unwrap();
        unsafe { std::env::set_var("BOREAS_LOCAL_STATE_BASE", &base); }
        let args = vec![
            "revoke".to_owned(), core_toml.display().to_string(),
            "--device-id".to_owned(), "42".to_owned(), "--kind".to_owned(), "access".to_owned(),
        ];
        let res = try_dispatch(&args).expect("revoke command parsed");
        let status_args = vec![
            "revoke".to_owned(), "status".to_owned(),
            "--core".to_owned(), core_toml.display().to_string(),
            "--event-id".to_owned(), "ab".repeat(16),
        ];
        let st_res = try_dispatch(&status_args).expect("revoke status parsed");
        unsafe { std::env::remove_var("BOREAS_LOCAL_STATE_BASE"); }
        assert_eq!(res.0, 0, "revoke err: {}", res.2);
        assert_eq!(st_res.0, 0, "status err: {}", st_res.2);
        assert!(st_res.1.contains("active_bans=1"), "status out: {}", st_res.1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(all(test, target_os = "linux", feature = "openssl-inner-tls"))]
    pub(crate) fn invite_create_for_test(
        core_config: &std::path::Path,
        static_ip: Option<std::net::Ipv4Addr>,
        signing_dir: Option<&str>,
    ) -> Result<String, String> {
        let (mode, address) = match static_ip {
            Some(ip) => (
                crate::next_p4::next_cli_spec::InviteMode::Static,
                Some(format!("{ip}/32")),
            ),
            None => (crate::next_p4::next_cli_spec::InviteMode::Dynamic, None),
        };
        invite_create(crate::next_p4::next_cli_spec::InviteCreateArgs {
            core_config: core_config.to_path_buf(),
            max_uses: 1,
            ttl_hours: 1,
            address,
            label: None,
            mode,
            recovery_hours: 1,
            signing_dir: signing_dir.map(std::path::PathBuf::from),
        })
    }
}
