//! Unified dispatcher for Next P2–P5 subcommands (`invite`, `enroll`, `revoke`, `migrate`).

use crate::next_p4::migration_core;
use crate::next_p4::next_cli_spec::{self, NextCliCommand};

/// Returns `None` when `args` is not a Next subcommand so the legacy/v4 dispatch continues.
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
            Ok(report) => {
                let mut out = String::new();
                out.push_str(&format!("detected_format={}\n", report.detected_format));
                out.push_str(&format!("files_read={}\n", report.source_files_read.len()));
                out.push_str(&format!("contains_private_key_material={}\n", report.contains_private_key_material));
                for f in &report.findings {
                    let action = match f.action {
                        migration_core::MigrationAction::Preservable => "PRESERVABLE",
                        migration_core::MigrationAction::NeedsResign => "NEEDS_RESIGN",
                        migration_core::MigrationAction::CannotConvert => "CANNOT_CONVERT",
                    };
                    out.push_str(&format!("  [{}] {} — {}\n", action, f.item, f.detail));
                }
                (0, out, String::new())
            }
            Err(e) => (1, String::new(), e),
        },
        NextCliCommand::MigratePlan { source, out_dir } => match migration_core::inspect_source(&source) {
            Ok(report) => match write_migration_plan(&out_dir, &report) {
                Ok(()) => (
                    0,
                    format!(
                        "drafts written under {} (not activated; review and re-sign offline before use)\n",
                        out_dir.display()
                    ),
                    String::new(),
                ),
                Err(e) => (1, String::new(), e),
            },
            Err(e) => (1, String::new(), e),
        },
        other => (
            2,
            String::new(),
            format!("E_NEXT_COMMAND_PENDING_WIRING: {other:?}"),
        ),
    }
}

fn write_migration_plan(out_dir: &std::path::Path, report: &migration_core::MigrationReport) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if out_dir.exists() {
        let md = std::fs::symlink_metadata(out_dir).map_err(|e| e.to_string())?;
        if !md.is_dir() || md.file_type().is_symlink() {
            return Err("out_dir must be an existing non-symlink directory".into());
        }
    } else {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(out_dir)
            .map_err(|e| format!("create out_dir: {e}"))?;
    }
    for (name, content) in [
        ("core.draft.toml", &report.draft_core_toml),
        ("edge.draft.toml", &report.draft_edge_toml),
        ("MIGRATION-REVIEW.md", &render_review_markdown(report)),
    ] {
        let path = out_dir.join(name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        use std::io::Write;
        let mut f = opts.open(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
        f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn render_review_markdown(report: &migration_core::MigrationReport) -> String {
    let mut s = String::from("# Boreas 迁移审核清单（草稿，未自动激活）\n\n");
    s.push_str(&format!("- 识别格式：`{}`\n", report.detected_format));
    s.push_str(&format!("- 含私钥材料（已脱敏处理）：{}\n\n", report.contains_private_key_material));
    s.push_str("| 项目 | 处理建议 | 说明 |\n|---|---|---|\n");
    for f in &report.findings {
        let a = match f.action {
            migration_core::MigrationAction::Preservable => "保留",
            migration_core::MigrationAction::NeedsResign => "离线重签",
            migration_core::MigrationAction::CannotConvert => "无法自动转换（需手动改造）",
        };
        s.push_str(&format!("| {} | {} | {} |\n", f.item, a, f.detail.replace('|', "/")));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn migrate_inspect_and_plan_write_drafts_safely() {
        let home = std::env::var_os("HOME").unwrap();
        let base = std::path::PathBuf::from(home).join(format!(".boreas-nextexec-test-{}", std::process::id()));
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
        // Running plan a second time without overwrite support must refuse, never clobber.
        let (rc3, _, _) = try_dispatch(&args2).unwrap();
        assert_ne!(rc3, 0, "existing drafts are never silently overwritten");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn non_next_args_return_none() {
        assert!(try_dispatch(&["config".into(), "check".into()]).is_none());
        assert!(try_dispatch(&["/etc/boreas/core.toml".into()]).is_none());
    }
}
