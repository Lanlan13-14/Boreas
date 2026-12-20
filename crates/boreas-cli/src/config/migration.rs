//! Explicit legacy-to-v3 candidate migration. Never activates configuration,
//! converts a bare endpoint into a transport, or treats old TOML as authority.
use super::v3::{ListenerKind, NodeConfig, Selection, Transport};
use super::{Config, CryptoSuite, NodeRole, RuntimeCapabilities, SchemaVersion, SecurityMode};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct MigrationOptions {
    /// Complete operator-reviewed v3 template: materials, durable state,
    /// explicit locators/transports, Core listeners/pins and resource limits.
    pub target: NodeConfig,
}

#[derive(Clone, Debug)]
pub struct MigrationCandidate {
    /// Basename under the existing private boreas/candidates directory.
    pub basename: String,
    pub document: NodeConfig,
}

/// Only accepts a declared v2 input. The separate legacy API also accepts v1.
/// Both read the source safely and write a NEW private candidate, never source.
pub fn migrate_v2_to_v3(
    source: &Path,
    options: MigrationOptions,
    capabilities: RuntimeCapabilities,
) -> Result<MigrationCandidate, String> {
    migrate(source, options, capabilities, true)
}

pub fn migrate_legacy_to_v3(
    source: &Path,
    options: MigrationOptions,
    capabilities: RuntimeCapabilities,
) -> Result<MigrationCandidate, String> {
    migrate(source, options, capabilities, false)
}

fn migrate(
    source: &Path,
    options: MigrationOptions,
    capabilities: RuntimeCapabilities,
    v2_only: bool,
) -> Result<MigrationCandidate, String> {
    let legacy = match super::v3::load_runtime_config(source, capabilities)? {
        super::v3::NodeDocument::Legacy(legacy) => legacy,
        _ => return Err("migration source must declare version 1 or 2".into()),
    };
    if v2_only && legacy.schema != SchemaVersion::V2 {
        return Err("migration requires a declared v2 source".into());
    }
    let text = candidate_toml(&legacy, &options.target)?;
    let basename = super::save_candidate_bytes(&text).map_err(|e| e.to_string())?;
    Ok(MigrationCandidate {
        basename,
        document: options.target,
    })
}

/// Candidate creation is not identity migration: v3 obtains ALL identity,
/// network, permanent VIP and role bindings from signed materials at startup.
/// A complete explicit template is mandatory because v2 host:port has no
/// transport/graph semantics and cannot safely be inferred as Direct or CDN.
fn candidate_toml(legacy: &Config, target: &NodeConfig) -> Result<String, String> {
    legacy
        .validate(RuntimeCapabilities::NO_RUNTIME)
        .map_err(|e| e.to_string())?;
    if legacy.security.mode != SecurityMode::E2eRequired
        || legacy.security.suite != CryptoSuite::Pq768
    {
        return Err("v3 migration requires pq768 e2e-required; no silent security changes".into());
    }
    let limits = &legacy.limits;
    if legacy.dns.is_some()
        || limits.ipv6
        || limits.advertise_routes
        || limits.accept_routes
        || limits.edge_direct
        || limits.default_route
    {
        return Err(
            "legacy DNS/routes/IPv6/direct-grant intent has no v3 mapping; migrate explicitly"
                .into(),
        );
    }
    target.validate()?;
    target.validate_role(legacy.identity.role)?;
    if legacy.identity.role == NodeRole::Edge && !target.listen.is_empty() {
        return Err("thin Edge migration requires no listener or Core graph".into());
    }
    // Core admission is authorization, not a TOML listener property. Never
    // silently preserve an old allow-edges claim as signed attachment authority.
    if limits.allow_edges {
        return Err(
            "legacy allow_edges is not signed v3 attachment admission; provision grants explicitly"
                .into(),
        );
    }
    let mut text = format!(
        "# CANDIDATE ONLY: not installed, activated or reloaded.\n\
         # Explicit v{} -> v3 migration; old uplinks/path counts are NOT copied.\n\
         # Source TOML identity claims are not verified Directory authority.\n\
         # Before install verify signed materials bind the SAME network, VIP,\n\
         # node identity/generation, root pin and policy; retain old state.\n\
         # Claimed source net_id={}, node_id={}, identity_generation={}.\n",
        legacy.schema.as_u32(),
        legacy.network.net_id,
        legacy.identity.node_id,
        legacy.identity.identity_generation,
    );
    text.push_str(&to_v3_toml(target)?);
    if text.len() > super::MAX_CONFIG_BYTES {
        return Err("migration candidate too large".into());
    }
    // Reparse the exact emitted bytes before any durable write.
    NodeConfig::parse(&text)?;
    Ok(text)
}

/// Serialize the independent v3 document without legacy Uplink/paths/roles.
/// Uses TOML's string encoder for every operator-supplied string.
pub fn to_v3_toml(config: &NodeConfig) -> Result<String, String> {
    config.validate()?;
    let quoted = |value: &str| toml::Value::String(value.to_owned()).to_string();
    let path = |value: &Path| -> Result<String, String> {
        value
            .to_str()
            .map(quoted)
            .ok_or_else(|| "v3 paths must be UTF-8".into())
    };
    let urls = |values: &[String]| {
        values
            .iter()
            .map(|v| quoted(v))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let selection = match config.selection {
        Selection::NearestHealthy => "nearest-healthy",
    };
    let mut text = format!(
        "version = 3\nmaterials = {}\nstate-dir = {}\nbootstrap = [{}]\nrecovery = [{}]\nselection = {}\n\
         \n[security]\nmode = \"e2e-required\"\nsuite = \"pq768\"\n\
         \n[tun]\nname = {}\nmtu = {}\n\
         \n[limits]\nconnections = {}\nbuffer-bytes = {}\n",
        path(&config.materials)?,
        path(&config.state_dir)?,
        urls(&config.bootstrap),
        urls(&config.recovery),
        quoted(selection),
        quoted(&config.tun.name),
        config.tun.mtu,
        config.limits.connections,
        config.limits.buffer_bytes,
    );
    for listener in &config.listen {
        let transport = match listener.transport {
            Transport::Direct => "direct",
            Transport::CdnWss => "cdn-wss",
        };
        let kind = match listener.kind {
            ListenerKind::Control => "control",
            ListenerKind::Business => "business",
            ListenerKind::Bootstrap => "bootstrap",
            ListenerKind::Recovery => "recovery",
            ListenerKind::Attachment => "attachment",
            ListenerKind::IdentityPrelude => "identity-prelude",
        };
        text.push_str(&format!(
            "\n[[listen]]\naddress = {}\ntransport = {}\nkind = {}\nadvertise = [{}]\n",
            quoted(&listener.address.to_string()),
            quoted(transport),
            quoted(kind),
            urls(&listener.advertise),
        ));
    }
    for peer in &config.neighbors {
        text.push_str(&format!(
            "\n[[neighbors]]\nidentity = {}\nendpoints = [{}]\n",
            path(&peer.identity)?,
            urls(&peer.endpoints),
        ));
    }
    if text.len() > super::MAX_CONFIG_BYTES {
        return Err("v3 document too large".into());
    }
    NodeConfig::parse(&text)?;
    Ok(text)
}

/// CLI adapter. One-argument v1/v2 -> v2 stdout behavior is unchanged.
/// V3 requires --to-v3 TEMPLATE --confirm SAVE and emits redacted JSON only.
pub fn run_cli(args: &[String], capabilities: RuntimeCapabilities) -> (u8, String, String) {
    if let [source] = args {
        return match Config::read_file(Path::new(source), capabilities) {
            Ok(legacy) => (0, legacy.to_v2_toml(), String::new()),
            Err(e) => (
                2,
                String::new(),
                format!("error: configuration rejected: {e}"),
            ),
        };
    }
    let result = (|| {
        let [source, flag, template, confirm, phrase] = args else {
            return Err("config-migrate <source> [--to-v3 <template> --confirm SAVE]".into());
        };
        if flag != "--to-v3" || confirm != "--confirm" || phrase != "SAVE" {
            return Err(
                "v3 migration requires --to-v3 <template> --confirm SAVE; nothing saved".into(),
            );
        }
        let target = match super::v3::load_runtime_config(Path::new(template), capabilities)? {
            super::v3::NodeDocument::V3(target) => target,
            _ => return Err("migration template must explicitly declare version 3".into()),
        };
        migrate_legacy_to_v3(Path::new(source), MigrationOptions { target }, capabilities)
    })();
    match result {
        Ok(candidate) => (
            0,
            format!(
                "{{\"saved\":true,\"applied\":false,\"activated\":false,\"version\":3,\"candidate\":\"{}\"}}",
                candidate.basename,
            ),
            String::new(),
        ),
        Err(e) => (2, String::new(), format!("error: migration rejected: {e}")),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    const EDGE: &str = "version=3\nmaterials='/etc/boreas/materials'\nstate-dir='/var/lib/boreas/node'\nbootstrap=['direct://192.0.2.1:7443','wss://bootstrap.example.test/tunnel']\n[tun]\nname='bor0'\n";
    fn legacy(role: &str) -> Config {
        let vip = if role == "core" { 1 } else { 2 };
        let source = format!(
            "version=2\n[node]\nnet_id='01010101010101010101010101010101'\nrole='{role}'\nhome_core_id=1\nvip_octet={vip}\nnode_id={vip}\nidentity_generation=2\n[paths]\nidentity_key='/old/identity.key'\nroots='/old/roots.cbor'\nstate_dir='/old/state'\n[uplink]\nprimary='legacy-untyped.example.test:443'\n"
        );
        Config::parse_toml_inner(&source, RuntimeCapabilities::NO_RUNTIME, false).unwrap()
    }
    #[test]
    fn thin_edge_candidate_has_no_uplink_or_fabricated_graph() {
        let target = NodeConfig::parse(EDGE).unwrap();
        let text = candidate_toml(&legacy("edge"), &target).unwrap();
        let parsed = NodeConfig::parse(&text).unwrap();
        assert!(parsed.neighbors.is_empty());
        assert!(parsed.listen.is_empty());
        assert!(text.contains("CANDIDATE ONLY"));
        assert!(!text.contains("[uplink]"));
        assert!(!text.contains("legacy-untyped"));
        assert!(!text.contains("/old/identity.key"));
        assert!(text.contains("identity_generation=2"));
    }
    #[test]
    fn explicit_core_graph_and_cdn_roundtrip_without_role_claim() {
        let text = format!(
            "{EDGE}\n[[listen]]\naddress='0.0.0.0:443'\ntransport='cdn-wss'\nkind='control'\nadvertise=['wss://core.example.test/tunnel']\n[[neighbors]]\nidentity='/etc/boreas/pins/core2.signed'\nendpoints=['direct://192.0.2.2:7443']\n"
        );
        let target = NodeConfig::parse(&text).unwrap();
        let output = candidate_toml(&legacy("core"), &target).unwrap();
        assert!(output.contains("cdn-wss"));
        assert!(output.contains("core2.signed"));
        let parsed = NodeConfig::parse(&output).unwrap();
        assert_eq!(parsed.neighbors[0].endpoints, target.neighbors[0].endpoints);
        assert!(parsed.validate_role(NodeRole::Core).is_ok());
        assert!(candidate_toml(&legacy("edge"), &target).is_err());
    }
    #[test]
    fn no_lossy_legacy_security_dns_routes_or_admission() {
        let target = NodeConfig::parse(EDGE).unwrap();
        let base = legacy("edge");
        let mut changed = base.clone();
        changed.security.mode = SecurityMode::HopOnly;
        assert!(candidate_toml(&changed, &target).is_err());
        let mut changed = base.clone();
        changed.limits.ipv6 = true;
        assert!(candidate_toml(&changed, &target).is_err());
        let mut changed = base.clone();
        changed.limits.advertise_routes = true;
        assert!(candidate_toml(&changed, &target).is_err());
        let mut changed = base.clone();
        changed.dns = Some(super::super::DnsConfig::default());
        assert!(candidate_toml(&changed, &target).is_err());
        let core =
            NodeConfig::parse(&format!("{EDGE}\n[[listen]]\naddress='0.0.0.0:7443'\n")).unwrap();
        let mut changed = legacy("core");
        changed.limits.allow_edges = true;
        assert!(candidate_toml(&changed, &core).is_err());
        assert!(candidate_toml(&legacy("core"), &target).is_err());
    }
    #[test]
    fn v1_normalized_migration_is_explicit_not_automatic() {
        let mut source = legacy("edge");
        source.schema = SchemaVersion::LegacyV1;
        let text = candidate_toml(&source, &NodeConfig::parse(EDGE).unwrap()).unwrap();
        assert!(text.contains("v1 -> v3"));
        NodeConfig::parse(&text).unwrap();
    }
    #[test]
    fn migration_cli_bad_confirmation_does_not_read_or_write() {
        for values in [
            vec![],
            vec!["x", "--to-v3", "y"],
            vec!["x", "--to-v3", "y", "--confirm", "save"],
            vec!["x", "--to-v3", "y", "--confirm", "SAVE", "extra"],
        ] {
            let values: Vec<String> = values.into_iter().map(str::to_string).collect();
            let (code, out, error) = run_cli(&values, RuntimeCapabilities::NO_RUNTIME);
            assert_eq!(code, 2);
            assert!(out.is_empty());
            assert!(!error.contains("/etc/"));
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn v3_candidate_private_durable_storage_preserves_source() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = std::env::current_dir().unwrap().join(format!(
            ".v3-migrate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = root.join("old.toml");
        let original = legacy("edge").to_v2_toml();
        std::fs::write(&source, &original).unwrap();
        let text = candidate_toml(&legacy("edge"), &NodeConfig::parse(EDGE).unwrap()).unwrap();
        let name = super::super::save_candidate_at_root(&text, &root).unwrap();
        let saved = root.join("boreas/candidates").join(name);
        let meta = std::fs::metadata(&saved).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.nlink(), 1);
        let loaded =
            super::super::v3::load_runtime_config(&saved, RuntimeCapabilities::NO_RUNTIME).unwrap();
        assert!(matches!(loaded, super::super::v3::NodeDocument::V3(_)));
        assert_eq!(std::fs::read_to_string(&source).unwrap(), original);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod api_tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    #[test]
    fn v1_v2_api_creates_candidates_without_activating_or_rewriting() {
        const CHILD: &str = "BOREAS_MIGRATION_TEST_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let root = std::path::PathBuf::from(root);
            let source = root.join("legacy.toml");
            let old = include_str!("fixtures/legacy-v1.toml");
            fs::write(&source, old).unwrap();
            fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
            let target = NodeConfig::parse(include_str!(
                "../../../../crates/boreas-cli/src/config/fixtures/core-v3.toml"
            ))
            .unwrap();
            let options = MigrationOptions {
                target: target.clone(),
            };
            assert!(
                migrate_v2_to_v3(&source, options.clone(), RuntimeCapabilities::NO_RUNTIME)
                    .is_err()
            );
            let v1 =
                migrate_legacy_to_v3(&source, options.clone(), RuntimeCapabilities::NO_RUNTIME)
                    .unwrap();
            assert_eq!(fs::read_to_string(&source).unwrap(), old);
            let legacy = Config::read_file(&source, RuntimeCapabilities::NO_RUNTIME).unwrap();
            let v2_text = legacy.to_v2_toml();
            fs::write(&source, &v2_text).unwrap();
            let v2 = migrate_v2_to_v3(&source, options.clone(), RuntimeCapabilities::NO_RUNTIME)
                .unwrap();
            assert_ne!(v1.basename, v2.basename);
            assert_eq!(v2.document.bootstrap, target.bootstrap);
            assert_eq!(fs::read_to_string(&source).unwrap(), v2_text);
            for candidate in [v1, v2] {
                let saved = root.join("boreas/candidates").join(candidate.basename);
                let document =
                    super::super::v3::load_runtime_config(&saved, RuntimeCapabilities::NO_RUNTIME)
                        .unwrap();
                assert!(matches!(document, super::super::v3::NodeDocument::V3(_)));
            }
            let hardlink = root.join("hardlink");
            fs::hard_link(&source, &hardlink).unwrap();
            assert!(
                migrate_v2_to_v3(&source, options.clone(), RuntimeCapabilities::NO_RUNTIME)
                    .is_err()
            );
            fs::remove_file(&hardlink).unwrap();
            let alias = root.join("alias");
            std::os::unix::fs::symlink(&source, &alias).unwrap();
            assert!(
                migrate_v2_to_v3(&alias, options.clone(), RuntimeCapabilities::NO_RUNTIME).is_err()
            );
            fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(migrate_v2_to_v3(&source, options, RuntimeCapabilities::NO_RUNTIME).is_err());
            return;
        }
        // Child-only environment avoids mutating the concurrent test process.
        let root = std::env::current_dir().unwrap().join(format!(
            ".v3-api-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let status = Command::new(std::env::current_exe().unwrap()).args(["--exact", "config::migration::api_tests::v1_v2_api_creates_candidates_without_activating_or_rewriting", "--nocapture"]).env(CHILD, &root).env("XDG_CONFIG_HOME", &root).status().unwrap();
        fs::remove_dir_all(root).unwrap();
        assert!(status.success());
    }

    #[test]
    fn shipped_thin_edge_and_core_examples_roundtrip_without_uplink() {
        for source in [
            include_str!("../../../../crates/boreas-cli/src/config/fixtures/edge-v3.toml"),
            include_str!("../../../../crates/boreas-cli/src/config/fixtures/core-v3.toml"),
        ] {
            let config = NodeConfig::parse(source).unwrap();
            let emitted = to_v3_toml(&config).unwrap();
            let roundtrip = NodeConfig::parse(&emitted).unwrap();
            assert_eq!(roundtrip.bootstrap, config.bootstrap);
            assert_eq!(roundtrip.listen.len(), config.listen.len());
            assert!(!emitted.contains("[uplink]"));
        }
    }
}
