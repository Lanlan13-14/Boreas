//! Independent node document. Legacy Config remains intact for old diagnostic
//! profiles; v3 never synthesizes an Uplink or trusts a TOML peer as membership.
use super::{
    Config, CryptoSuite, MAX_CONFIG_BYTES, NodeRole, RuntimeCapabilities, SecurityConfig,
    SecurityMode,
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct NodeConfig {
    pub version: u8,
    pub materials: PathBuf,
    pub state_dir: PathBuf,
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub recovery: Vec<String>,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub listen: Vec<Listener>,
    pub tun: Tun,
    #[serde(default)]
    pub selection: Selection,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub neighbors: Vec<Neighbor>,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Selection {
    #[default]
    NearestHealthy,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    #[default]
    Direct,
    CdnWss,
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ListenerKind {
    #[default]
    Control,
    Business,
    Bootstrap,
    Recovery,
    Attachment,
    IdentityPrelude,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Listener {
    pub address: SocketAddr,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub kind: ListenerKind,
    #[serde(default)]
    pub advertise: Vec<String>,
    #[serde(default)]
    pub wss_fallback: bool,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Tun {
    pub name: String,
    #[serde(default = "mtu")]
    pub mtu: u16,
}
fn mtu() -> u16 {
    1360
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Neighbor {
    pub identity: PathBuf,
    pub endpoints: Vec<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Limits {
    #[serde(default = "connections")]
    pub connections: usize,
    #[serde(default = "memory")]
    pub buffer_bytes: usize,
}
fn connections() -> usize {
    64
}
fn memory() -> usize {
    32 * 1024 * 1024
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: connections(),
            buffer_bytes: memory(),
        }
    }
}
#[derive(Debug)]
pub enum NodeDocument {
    Legacy(Config),
    V3(NodeConfig),
}
fn path_valid(path: &Path) -> bool {
    // v3 describes a Linux deployment even when validated by a Windows/macOS
    // release tool. Validate its target grammar, not the checking host's root.
    let Some(value) = path.to_str() else {
        return false;
    };
    value.starts_with('/')
        && value.len() > 1
        && !value.contains('\\')
        && !value.chars().any(char::is_control)
        && value[1..]
            .split('/')
            .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
}
/// No DNS/network operation is done by this parser. Direct is numeric TCP;
/// WSS is explicit CDN ingress. Bare TLS/WS aliases are not silently accepted.
pub fn validate_locator(value: &str) -> Result<(), String> {
    if let Some(address) = value.strip_prefix("direct://") {
        let address: SocketAddr = address
            .parse()
            .map_err(|_| "Direct locator requires numeric address:port")?;
        if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
            return Err("invalid Direct locator".into());
        }
        return Ok(());
    }
    if !value.starts_with("wss://") {
        return Err("locator requires direct:// or explicit CDN wss://".into());
    }
    let url = boreas_tunnel::ws_endpoint::WsUrl::parse(value).map_err(|_| "invalid CDN URL")?;
    if url.port() == 0 || url.scheme() != boreas_tunnel::ws_endpoint::WsScheme::Wss {
        return Err("invalid CDN URL".into());
    }
    Ok(())
}
impl NodeConfig {
    pub fn parse(input: &str) -> Result<Self, String> {
        if input.len() > MAX_CONFIG_BYTES {
            return Err("configuration too large".into());
        }
        let config: Self = toml::from_str(input).map_err(|_| "invalid strict v3 document")?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<(), String> {
        match self.selection {
            Selection::NearestHealthy => {}
        }
        if self.version != 3
            || !path_valid(&self.materials)
            || !path_valid(&self.state_dir)
            || self.materials == self.state_dir
        {
            return Err("v3 requires separate absolute materials/state directories".into());
        }
        if self.security.mode != SecurityMode::E2eRequired
            || self.security.suite != CryptoSuite::Pq768
        {
            return Err("v3 requires pq768 e2e-required".into());
        }
        if self.bootstrap.is_empty()
            || self.bootstrap.len() > 16
            || self.recovery.len() > 16
            || self.listen.len() > 8
            || self.neighbors.len() > 16
        {
            return Err("v3 bounded bootstrap/listener/neighbor limit".into());
        }
        if self.tun.name.is_empty()
            || self.tun.name.len() >= 16
            || matches!(self.tun.name.as_str(), "." | "..")
            || !self
                .tun
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !(576..=1500).contains(&self.tun.mtu)
        {
            return Err("invalid v3 TUN configuration".into());
        }
        if !(1..=64).contains(&self.limits.connections)
            || !(1024 * 1024..=256 * 1024 * 1024).contains(&self.limits.buffer_bytes)
        {
            return Err("v3 resource limit".into());
        }
        let mut locators = BTreeSet::new();
        for value in &self.bootstrap {
            validate_locator(value)?;
            if !locators.insert(value) {
                return Err("duplicate bootstrap".into());
            }
        }
        let mut recovery = BTreeSet::new();
        for value in &self.recovery {
            validate_locator(value)?;
            if !value.starts_with("direct://") || !recovery.insert(value) {
                return Err("public recovery requires distinct Direct locators".into());
            }
        }
        let mut listeners = BTreeSet::new();
        for listener in &self.listen {
            match listener.kind {
                ListenerKind::Control
                | ListenerKind::Business
                | ListenerKind::Bootstrap
                | ListenerKind::Recovery
                | ListenerKind::Attachment
                | ListenerKind::IdentityPrelude => {}
            }
            if listener.wss_fallback
                && (listener.transport != Transport::CdnWss
                    || listener.kind != ListenerKind::Business)
            {
                return Err("wss-fallback requires a CDN business listener".into());
            }
            if listener.kind == ListenerKind::Recovery
                && (listener.transport != Transport::Direct || !listener.advertise.is_empty())
            {
                return Err("recovery listener is separate public Direct-only protocol".into());
            }
            if listener.address.port() == 0
                || listener.address.ip().is_multicast()
                || !listeners.insert(listener.address)
                || listener.advertise.len() > 8
            {
                return Err("invalid or duplicate listener".into());
            }
            for value in &listener.advertise {
                validate_locator(value)?;
                let cdn = value.starts_with("wss://");
                if cdn != (listener.transport == Transport::CdnWss) {
                    return Err("advertised transport differs from listener".into());
                }
            }
        }
        let mut peers = BTreeSet::new();
        for peer in &self.neighbors {
            if !path_valid(&peer.identity)
                || !peers.insert(&peer.identity)
                || peer.endpoints.is_empty()
                || peer.endpoints.len() > 8
            {
                return Err("invalid neighbor references".into());
            }
            for value in &peer.endpoints {
                validate_locator(value)?;
            }
        }
        if self.listen.is_empty() {
            self.validate_role(NodeRole::Edge)?;
        }
        Ok(())
    }
    /// Role is the verified signed identity role, not a TOML self-assertion.
    pub fn validate_role(&self, role: NodeRole) -> Result<(), String> {
        match role {
            NodeRole::Core if self.listen.is_empty() => Err("Core needs explicit ingress".into()),
            NodeRole::Edge
                if !self.neighbors.is_empty()
                    || self.listen.iter().any(|l| !l.advertise.is_empty()) =>
            {
                Err("thin Edge cannot declare Core graph/advertisement".into())
            }
            NodeRole::EnrollmentService => Err("enrollment is not a node v3 runtime role".into()),
            _ => Ok(()),
        }
    }
    #[cfg_attr(feature = "openssl-inner-tls", allow(dead_code, reason = "redacted v3 JSON is exercised by tests; no current CLI subcommand calls it"))]
    pub fn redacted_json(&self) -> String {
        format!(
            "{{\"version\":3,\"runtime_started\":false,\"materials\":\"<redacted>\",\"state_dir\":\"<redacted>\",\"bootstrap_count\":{},\"listener_count\":{},\"suite\":\"pq768\",\"security_mode\":\"e2e-required\"}}",
            self.bootstrap.len(),
            self.listen.len()
        )
    }
}

pub fn parse_runtime_config(
    input: &str,
    capabilities: RuntimeCapabilities,
) -> Result<NodeDocument, String> {
    if input.len() > MAX_CONFIG_BYTES {
        return Err("configuration too large".into());
    }
    let value: toml::Value = toml::from_str(input).map_err(|_| "invalid document")?;
    match value.get("version").and_then(toml::Value::as_integer) {
        Some(3) => NodeConfig::parse(input).map(NodeDocument::V3),
        Some(1 | 2) => Config::parse_toml_inner(input, capabilities, false)
            .map(NodeDocument::Legacy)
            .map_err(|e| e.to_string()),
        _ => Err("explicit configuration version 1, 2 or 3 required".into()),
    }
}
pub fn load_runtime_config(
    path: &Path,
    capabilities: RuntimeCapabilities,
) -> Result<NodeDocument, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options
        .open(path)
        .map_err(|_| "configuration could not be read")?;
    let metadata = file
        .metadata()
        .map_err(|_| "configuration could not be read")?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_CONFIG_BYTES as u64 {
        return Err("invalid configuration file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::geteuid() };
        if metadata.mode() & 0o077 != 0 {
            return Err("configuration is group- or world-accessible; use 0600".into());
        }
        if (metadata.uid() != uid && metadata.uid() != 0) || metadata.nlink() != 1 {
            return Err("unsafe configuration file owner or link count".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read configuration")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "configuration must be UTF-8")?;
    parse_runtime_config(text, capabilities)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn edge() -> String {
        "version = 3\nmaterials = '/etc/boreas/materials'\nstate-dir = '/var/lib/boreas'\nbootstrap = ['direct://127.0.0.1:7443', 'wss://cdn.example.test/tunnel']\n[tun]\nname = 'boreas0'\n".into()
    }
    #[cfg(unix)]
    #[test]
    fn v3_thin_edge_requires_no_uplink_graph_or_role_self_claim() {
        let config = NodeConfig::parse(&edge()).unwrap();
        config.validate_role(NodeRole::Edge).unwrap();
        assert!(config.validate_role(NodeRole::Core).is_err());
        assert!(matches!(
            parse_runtime_config(&edge(), RuntimeCapabilities::NO_RUNTIME).unwrap(),
            NodeDocument::V3(_)
        ));
        assert!(!config.redacted_json().contains("/etc/"));
    }
    #[test]
    fn v3_strict_unknown_versions_downgrades_paths_and_limits() {
        for rejected in [
            edge().replace("version = 3", "version = 4"),
            edge().replace("version = 3", "role = 'core'\nversion = 3"),
            edge().replace("/var/lib/boreas", "/var/../boreas"),
            edge().replace("name = 'boreas0'", "name = '../tun'"),
            edge().replace("[tun]", "[security]\nmode='hop-only'\n[tun]"),
            edge().replace("[tun]", "[limits]\nconnections=100\n[tun]"),
        ] {
            assert!(NodeConfig::parse(&rejected).is_err(), "accepted {rejected}");
        }
    }
    #[test]
    fn v3_numeric_direct_and_explicit_cdn_only() {
        for value in [
            "direct://127.0.0.1:443",
            "direct://[::1]:7443",
            "wss://cdn.test/path?x=1",
        ] {
            validate_locator(value).unwrap();
        }
        for value in [
            "tls://host:443",
            "https://cdn.test/",
            "ws://host/",
            "direct://host:443",
            "direct://127.0.0.1:0",
            "wss://user:pass@host/",
            "wss://host/#fragment",
            "direct://0.0.0.0:4",
        ] {
            assert!(validate_locator(value).is_err(), "accepted {value}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn v3_core_explicit_listener_and_transport_binding() {
        let core = format!(
            "{}\n[[listen]]\naddress='0.0.0.0:7443'\nadvertise=['direct://127.0.0.1:7443']\n",
            edge()
        );
        let config = NodeConfig::parse(&core).unwrap();
        config.validate_role(NodeRole::Core).unwrap();
        assert!(config.validate_role(NodeRole::Edge).is_err());
        assert!(
            NodeConfig::parse(&core.replace("direct://127.0.0.1:7443']", "wss://cdn.test/']"))
                .is_err()
        );
    }
    #[test]
    fn v3_wss_fallback_is_business_cdn_only() {
        let listener = "[[listen]]\naddress='0.0.0.0:7443'\ntransport='cdn-wss'\nkind='business'\nadvertise=['wss://cdn.test/tunnel']\nwss-fallback=true\n";
        let valid = format!("{}\n{}", edge(), listener);
        let config = NodeConfig::parse(&valid).unwrap();
        assert!(config.listen[0].wss_fallback);
        for invalid in [
            valid.replace("transport='cdn-wss'", "transport='direct'"),
            valid.replace("kind='business'", "kind='identity-prelude'"),
        ] {
            assert!(NodeConfig::parse(&invalid).is_err(), "accepted {invalid}");
        }
        let default = format!(
            "{}\n{}",
            edge(),
            listener.replace("wss-fallback=true\n", "")
        );
        assert!(!NodeConfig::parse(&default).unwrap().listen[0].wss_fallback);
    }
    #[cfg(unix)]
    #[test]
    fn v3_public_recovery_is_distinct_direct_protocol() {
        let source = edge().replace("[tun]", "recovery=['direct://127.0.0.1:7444']\n[tun]");
        NodeConfig::parse(&source).unwrap();
        assert!(
            NodeConfig::parse(&source.replace("direct://127.0.0.1:7444", "wss://cdn.test/"))
                .is_err()
        );
    }
}

#[cfg(all(test, unix))]
mod file_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn v3_loader_refuses_world_readable_and_symlink_without_reading_secrets() {
        let base = std::env::temp_dir().join(format!(
            "v3-config-safe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&base).unwrap();
        let path = base.join("node.toml");
        std::fs::write(&path,"version=3\nmaterials='/etc/boreas/materials'\nstate-dir='/var/lib/boreas'\nbootstrap=['direct://127.0.0.1:9']\n[tun]\nname='bor0'\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        load_runtime_config(&path, RuntimeCapabilities::NO_RUNTIME).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_runtime_config(&path, RuntimeCapabilities::NO_RUNTIME)
                .unwrap_err()
                .contains("group- or world-accessible")
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(load_runtime_config(&alias, RuntimeCapabilities::NO_RUNTIME).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}
