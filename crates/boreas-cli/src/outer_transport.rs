//! Shared outer transport primitives used by v4 and the Linux daemon.
#[cfg(feature = "openssl-inner-tls")]
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize)]
#[allow(dead_code)]
pub(crate) enum OuterTransport {
    #[serde(rename = "cdn-wss")]
    Wss,
    #[default]
    #[serde(rename = "direct")]
    Direct,
}

impl OuterTransport {
    #[cfg(feature = "openssl-inner-tls")]
    pub(crate) fn link_client(
        self,
        dir: &Path,
        inner: Box<dyn boreas_tunnel::InnerTlsConnector>,
    ) -> Result<boreas_tunnel::LinkClient, String> {
        match self {
            Self::Wss => Ok(boreas_tunnel::LinkClient::new(
                Box::new(outer_connector(dir)?),
                inner,
            )),
            Self::Direct => Ok(boreas_tunnel::LinkClient::new_direct(inner)),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "cdn-wss" => Ok(Self::Wss),
            "wss" => Err("bare wss is not a transport class; explicitly provision CDN ingress/origin with --transport cdn-wss".into()),
            "direct" => Ok(Self::Direct),
            _ => Err("--transport must be `cdn-wss` or `direct`".into()),
        }
    }
}

/// Inspect directory entries rather than following symlinks: a dangling CA or
/// certificate symlink is configured material, not permission to downgrade.
#[cfg(feature = "openssl-inner-tls")]
fn material_present(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect `{}`: {e}", path.display())),
    }
}

/// Immutable outer-TLS client context for one material directory.
///
/// Built once from optional `outer-ca.pem` plus the platform web PKI. Later
/// dials clone the `SslConnector` (the underlying `SSL_CTX` is reference
/// counted) and each clone's `connect` allocates a fresh `Ssl`. Nothing here
/// stores a live TLS session. An explicit [`Self::reload`] is the only path
/// that reads the CA again and replaces the context; ordinary dials do not.
#[cfg(feature = "openssl-inner-tls")]
#[derive(Clone)]
pub(crate) struct OuterTlsContext {
    dir: std::path::PathBuf,
    connector: std::sync::Arc<boreas_tunnel::OpenSslOuterTlsConnector>,
}

#[cfg(feature = "openssl-inner-tls")]
impl OuterTlsContext {
    /// Read optional CA material and build the context. Absence of
    /// `outer-ca.pem` keeps platform web-PKI trust; a present but invalid file
    /// is still rejected. This is the startup constructor, not a dial path.
    pub(crate) fn load(dir: &Path) -> Result<Self, String> {
        Ok(Self {
            dir: dir.to_path_buf(),
            connector: std::sync::Arc::new(build_outer_connector(dir)?),
        })
    }

    /// Explicit config reload: re-read `outer-ca.pem` and replace the context.
    /// A failed reload leaves the previous context untouched.
    #[allow(
        dead_code,
        reason = "reload hook is reserved for node runtime hot reload; current lifecycle reloads through process restart"
    )]
    pub(crate) fn reload(&mut self) -> Result<(), String> {
        let next = std::sync::Arc::new(build_outer_connector(&self.dir)?);
        self.connector = next;
        Ok(())
    }

    /// Clone the immutable connector for one dial. Does not touch the
    /// filesystem and does not reuse an `Ssl` session.
    pub(crate) fn connector(&self) -> boreas_tunnel::OpenSslOuterTlsConnector {
        (*self.connector).clone()
    }
}

#[cfg(feature = "openssl-inner-tls")]
pub(crate) fn outer_connector(
    dir: &Path,
) -> Result<boreas_tunnel::OpenSslOuterTlsConnector, String> {
    build_outer_connector(dir)
}

/// One-shot CA read used by startup, by explicit reload, and by the one-shot
/// `node connect` / `link_client` path. The long-lived v3 factory does not call
/// this on every dial; it clones [`OuterTlsContext`].
#[cfg(feature = "openssl-inner-tls")]
fn build_outer_connector(dir: &Path) -> Result<boreas_tunnel::OpenSslOuterTlsConnector, String> {
    use boreas_tunnel::OpenSslOuterTlsConnector;
    let ca = dir.join("outer-ca.pem");
    if material_present(&ca)? {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let file = options
            .open(&ca)
            .map_err(|_| format!("error: cannot read `{}`", ca.display()))?;
        let metadata = file
            .metadata()
            .map_err(|_| format!("error: cannot stat `{}`", ca.display()))?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_OUTER_CA_FILE as u64 {
            return Err(
                "error: outer-ca.pem must be a non-empty regular file at most 1 MiB".into(),
            );
        }
        use std::io::Read;
        let mut pem = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_OUTER_CA_FILE as u64 + 1)
            .read_to_end(&mut pem)
            .map_err(|_| "error: cannot read outer-ca.pem".to_string())?;
        if pem.is_empty() || pem.len() > MAX_OUTER_CA_FILE {
            return Err("error: outer-ca.pem exceeds size bounds".into());
        }
        OpenSslOuterTlsConnector::with_web_pki_and_roots(&pem)
            .map_err(|e| format!("outer-ca.pem rejected: {e}"))
    } else {
        OpenSslOuterTlsConnector::web_pki()
            .map_err(|e| format!("OpenSSL default trust paths unavailable: {e}"))
    }
}

#[cfg(feature = "openssl-inner-tls")]
pub(crate) fn outer_acceptor(
    dir: &Path,
    transport: OuterTransport,
) -> Result<Option<boreas_tunnel::OpenSslOuterTlsAcceptor>, String> {
    if transport == OuterTransport::Direct {
        // Unrelated TLS files cannot select, initialize or gate Direct TCP.
        return Ok(None);
    }
    let cert = dir.join("outer.pem");
    let key = dir.join("outer.key");
    let present = (material_present(&cert)?, material_present(&key)?);
    if present.0 != present.1 {
        return Err(
            "outer.pem and outer.key must both be installed; partial credentials are rejected"
                .into(),
        );
    }
    match transport {
        OuterTransport::Direct => Ok(None),
        OuterTransport::Wss if !present.0 => {
            Err("WSS requires both outer.pem and outer.key".into())
        }
        OuterTransport::Wss => boreas_tunnel::OpenSslOuterTlsAcceptor::from_pem_files(cert, key)
            .map(Some)
            .map_err(|e| format!("outer TLS acceptor rejected: {e}")),
    }
}

#[cfg(feature = "openssl-inner-tls")]
const MAX_OUTER_CA_FILE: usize = 1024 * 1024;

#[cfg(any(test, feature = "openssl-inner-tls"))]
pub(crate) fn valid_tls_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.contains(':')
        && !name.contains('/')
        && !name.contains(' ')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
}

#[cfg(all(test, feature = "openssl-inner-tls"))]
#[path = "node_outer_tls_tests.rs"]
mod outer_tls_tests;
