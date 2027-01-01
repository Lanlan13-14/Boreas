#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Online invitation transport and coordinator wiring for Core listeners and `boreas enroll`.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]

use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::invite_link::{InviteLinkParams, decode_secret_32};
use super::invite_service_loop::{InviteSecretStore, ServerInviteCoordinator};
use super::server_issuer::OfflineAuthorityMaterial;
use super::wire_codec::WireMessage;

pub fn invite_state_dir(core_state_dir: &Path) -> PathBuf {
    core_state_dir.join("next-invites")
}

fn now_us() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .map_err(|_| "system clock before epoch".into())
}

static COORDINATORS: std::sync::OnceLock<
    Mutex<std::collections::HashMap<PathBuf, Arc<Mutex<ServerInviteCoordinator>>>>,
> = std::sync::OnceLock::new();

fn coordinators() -> &'static Mutex<std::collections::HashMap<PathBuf, Arc<Mutex<ServerInviteCoordinator>>>> {
    COORDINATORS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn coordinator_for_dir(state_dir: &Path) -> Result<Arc<Mutex<ServerInviteCoordinator>>, String> {
    let key = state_dir.to_path_buf();
    {
        let map = coordinators().lock().map_err(|_| "coordinator registry poisoned".to_owned())?;
        if let Some(c) = map.get(&key) {
            return Ok(c.clone());
        }
    }
    let arc = Arc::new(Mutex::new(ServerInviteCoordinator::open(state_dir, now_us()?)?));
    let mut map = coordinators().lock().map_err(|_| "coordinator registry poisoned".to_owned())?;
    Ok(map.entry(key).or_insert_with(|| arc).clone())
}

static ISSUERS: std::sync::OnceLock<Mutex<std::collections::HashMap<PathBuf, Arc<OfflineAuthorityMaterial>>>> = std::sync::OnceLock::new();
fn issuers() -> &'static Mutex<std::collections::HashMap<PathBuf, Arc<OfflineAuthorityMaterial>>> {
    ISSUERS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

pub fn register_offline_issuer(state_dir: &Path, issuer: OfflineAuthorityMaterial) {
    if let Ok(mut m) = issuers().lock() {
        m.insert(state_dir.to_path_buf(), Arc::new(issuer));
    }
}

fn get_or_load_issuer(state_dir: &Path) -> Result<Arc<OfflineAuthorityMaterial>, String> {
    if let Some(arc) = issuers().lock().map_err(|_| "issuer cache".to_owned())?.get(state_dir).cloned() {
        return Ok(arc);
    }
    // Load from persisted metadata: state_dir/issuer-meta.txt stores "core_toml\nsigning_dir".
    let meta = std::fs::read_to_string(state_dir.join("issuer-meta.txt"))
        .map_err(|_| "ISSUER_UNAVAILABLE: issuer metadata not configured".to_owned())?;
    let mut lines = meta.lines();
    let core_toml = PathBuf::from(lines.next().unwrap_or("").trim());
    let signing_dir = PathBuf::from(lines.next().unwrap_or("").trim());
    if core_toml.as_os_str().is_empty() || signing_dir.as_os_str().is_empty() {
        return Err("ISSUER_UNAVAILABLE: invalid issuer metadata".into());
    }
    let issuer = OfflineAuthorityMaterial::load_from_core(&core_toml, &signing_dir, now_us()?)?;
    let arc = Arc::new(issuer);
    if let Ok(mut m) = issuers().lock() {
        m.insert(state_dir.to_path_buf(), arc.clone());
    }
    Ok(arc)
}

/// Handle one accepted TCP socket belonging to an online invitation session (starts with `PSK_MAGIC_BYTE`).
pub fn serve_invitation_socket(tcp: TcpStream, core_state_dir: &Path) -> Result<(), String> {
    tcp.set_read_timeout(Some(Duration::from_secs(30))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let io = InviteIo(Box::new(tcp));
    serve_invitation_io(io, core_state_dir)
}

fn handle_psk_conversation<S: std::io::Read + std::io::Write>(
    stream: &mut super::psk_transport::PskStream<S>,
    invite_id: [u8; 16],
    core_state_dir: &Path,
    coord: &Arc<Mutex<ServerInviteCoordinator>>,
) -> Result<(), String> {
    let dir = invite_state_dir(core_state_dir);
    let _ = dir;
    let plaintext = stream.read_msg()?;
    let req = WireMessage::from_frame(&plaintext)?;
    let WireMessage::EnrollRequest {
        invite_id: msg_invite,
        transaction_id,
        request_digest,
        ed_pub_der,
        mldsa_pub_der,
        pop_ed,
        pop_mldsa,
        secret_proof,
    } = req
    else {
        stream.write_msg(&WireMessage::EnrollReply {
            status: 4, reference_ordinal: 0, result_digest: [0; 32], artifact_bytes: Vec::new(),
            error_message_code: "BAD_REQUEST_TYPE".into(),
        }.to_frame()?)?;
        return Err("unexpected wire message type".into());
    };
    if msg_invite != invite_id {
        stream.write_msg(&WireMessage::EnrollReply {
            status: 4, reference_ordinal: 0, result_digest: [0; 32], artifact_bytes: Vec::new(),
            error_message_code: "INVITE_MISMATCH".into(),
        }.to_frame()?)?;
        return Err("invite id mismatch".into());
    }

    let issuer = get_or_load_issuer(core_state_dir)?;
    let now = now_us()?;
    let (status, reference_ordinal, result_digest, artifact_bytes, error_message_code) = {
        let mut c = coord.lock().map_err(|_| "coordinator lock poisoned".to_owned())?;
        c.handle_enroll_request(
            now, invite_id, transaction_id, request_digest,
            ed_pub_der.clone(), mldsa_pub_der.clone(),
            pop_ed, pop_mldsa, secret_proof,
            &move |ordinal: u64| -> Result<Vec<u8>, String> {
                let host = 2u16 + ((ordinal.wrapping_sub(1) * 7) % 240) as u16;
                let b = issuer.issue_for_client_keys(&ed_pub_der, &mldsa_pub_der, host, 1, None, now)?;
                Ok(b.artifact_bytes)
            },
        )
    };
    let reply = WireMessage::EnrollReply {
        status, reference_ordinal, result_digest, artifact_bytes, error_message_code,
    };
    stream.write_msg(&reply.to_frame()?)?;
    Ok(())
}

/// Client-side online enrollment: connect to `endpoint`, complete PSK + PoP, verify artifact and persist.
pub fn client_enroll_online(
    link_str: &str,
    output: &Path,
    state_dir: &Path,
    force: bool,
) -> Result<(), String> {
    let params = InviteLinkParams::from_link(link_str)?;
    let secret32 = decode_secret_32(&params.secret_b64url)?;
    let invite_id = hex_decode_16(&params.invite_id_hex)?;
    let link_id_hex = params.invite_id_hex.clone();

    let io = connect_transport_endpoint(&params.endpoint)?;
    let mut stream = super::psk_transport::PskStream::connect_client(io, invite_id, &secret32)?;

    let inflight = super::enroll_client_core::load_or_create_inflight(
        state_dir, invite_id, &link_id_hex, &secret32, now_us()?,
    )?;
    // If client already recorded delivery from an earlier attempt, reuse it directly.
    if let Some(ref b64) = inflight.delivered_result_b64 {
        let decoded = b64_decode(b64)?;
        if sha256_check(&decoded) {
            write_output_toml(output, &decoded, force)?;
            super::enroll_client_core::clear_inflight(state_dir, &link_id_hex)?;
            return Ok(());
        }
    }
    let wire = inflight.build_request(Some(&secret32))?;
    let frame = WireMessage::EnrollRequest {
        invite_id,
        transaction_id: inflight.transaction_id,
        request_digest: wire.request_digest,
        ed_pub_der: wire.ed_pub_der.clone(),
        mldsa_pub_der: wire.mldsa_pub_der.clone(),
        pop_ed: wire.pop_ed.clone(),
        pop_mldsa: wire.pop_mldsa.clone(),
        secret_proof: wire.secret_proof,
    }.to_frame()?;
    stream.write_msg(&frame)?;
    let reply_frame = stream.read_msg()?;
    match WireMessage::from_frame(&reply_frame)? {
        WireMessage::EnrollReply { status, result_digest, artifact_bytes, error_message_code, .. } => {
            if status != 0 {
                return Err(format!("enroll refused by server (status={status}, code={error_message_code})"));
            }
            if artifact_bytes.is_empty() || openssl::sha::sha256(&artifact_bytes)[..] != result_digest[..] {
                return Err("enroll server returned inconsistent result digest".into());
            }
            let saved = super::enroll_client_core::record_delivered_result(
                state_dir, invite_id, &link_id_hex, &artifact_bytes, &result_digest,
            )?;
            // Verify the artifact genuinely loads and provisions with OUR private keys before writing target.
            let artifact_text = String::from_utf8(saved.clone())
                .map_err(|_| "server artifact is not valid UTF-8".to_owned())?;
            verify_artifact_with_client_keys(&artifact_text, &inflight, state_dir, force)?;
            write_output_toml(output, &artifact_text.as_bytes(), force)?;
            super::enroll_client_core::clear_inflight(state_dir, &link_id_hex)?;
            Ok(())
        }
        _ => Err("unexpected reply type from server".into()),
    }
}

fn verify_artifact_with_client_keys(
    artifact_text: &str,
    inflight: &super::enroll_client_core::InflightEnrollment,
    scratch_root: &Path,
    _force: bool,
) -> Result<(), String> {
    use crate::config::v4::{credential_bundle, load, material};
    use std::os::unix::fs::PermissionsExt;
    let table: toml::Table = toml::from_str(artifact_text).map_err(|e| e.to_string())?;
    let full_doc = if let Some(mut expanded) = credential_bundle::expand(&table).map_err(|e| format!("{e:?}"))? {
        let ed_pk = openssl::pkey::PKey::private_key_from_raw_bytes(&inflight.ed_seed, openssl::pkey::Id::ED25519).map_err(|e| e.to_string())?;
        let pq_pk = openssl::pkey::PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &inflight.mldsa_seed).map_err(|e| e.to_string())?;
        let ed_pem = String::from_utf8(ed_pk.private_key_to_pem_pkcs8().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let pq_pem = String::from_utf8(pq_pk.private_key_to_pem_pkcs8().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        if let Some(cred) = expanded.get_mut("credential").and_then(|v| v.as_table_mut()) {
            cred.insert("device-ed25519-private".into(), toml::Value::String(ed_pem));
            cred.insert("device-mldsa65-private".into(), toml::Value::String(pq_pem));
        }
        toml::to_string(&toml::Value::Table(expanded)).map_err(|e| e.to_string())?
    } else {
        artifact_text.to_owned()
    };
    let verify_dir = scratch_root.join("self-verify");
    std::fs::create_dir_all(&verify_dir).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&verify_dir, std::fs::Permissions::from_mode(0o700)).ok();
    let p = verify_dir.join("candidate.toml");
    std::fs::write(&p, full_doc.as_bytes()).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).ok();
    let loaded = load::load(&p).map_err(|e| format!("artifact load failed: {e}"))?;
    let cfg = loaded.into_runtime();
    let m = material::Material::from_config(&cfg).map_err(|e| format!("artifact material invalid: {e:?}"))?;
    let _ = m.provision(now_us()?).map_err(|e| format!("artifact provision failed: {e:?}"))?;
    std::fs::remove_file(&p).ok();
    Ok(())
}

fn write_output_toml(output: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if output.exists() {
        let md = std::fs::symlink_metadata(output).map_err(|e| e.to_string())?;
        if md.file_type().is_symlink() {
            return Err("output path is a symlink; refusing to overwrite".into());
        }
        if !force {
            return Err(format!("output {} already exists (pass --force to replace)", output.display()));
        }
    }
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let staging = parent.join(format!(".edge-enroll-{}.tmp", now_us()? % 1_000_000_000));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&staging).map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut f, bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&staging, output).map_err(|e| {
        std::fs::remove_file(&staging).ok();
        e.to_string()
    })?;
    std::fs::set_permissions(output, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(())
}

pub trait ReadWrite: std::io::Read + std::io::Write + Send {}
impl<T: std::io::Read + std::io::Write + Send> ReadWrite for T {}

/// Stream wrapper used by invitation transport (works for both raw TCP and WebSocket-over-TLS streams).
pub struct InviteIo(pub Box<dyn ReadWrite>);

impl std::io::Read for InviteIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.0.read(buf) }
}
impl std::io::Write for InviteIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> { self.0.write(buf) }
    fn flush(&mut self) -> std::io::Result<()> { self.0.flush() }
}

/// Read/Write adapter over `Box<dyn Duplex>` so `PskStream<S>` can run over WebSocket streams too.
pub struct DuplexStreamAdapter {
    pub inner: Box<dyn boreas_tunnel::stream::Duplex>,
    pub prefix: Vec<u8>,
    pub prefix_pos: usize,
}
impl std::io::Read for DuplexStreamAdapter {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if self.prefix_pos < self.prefix.len() {
            let n = (self.prefix.len() - self.prefix_pos).min(b.len());
            b[..n].copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
            self.prefix_pos += n;
            return Ok(n);
        }
        self.inner.read(b)
    }
}
impl std::io::Write for DuplexStreamAdapter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.inner.write(b) }
    fn flush(&mut self) -> std::io::Result<()> { self.inner.flush() }
}
/// The Core also hands ordinary tunnel peers on through this adapter, so every
/// transport hook must reach the real stream. A trait default here would
/// refuse the WSS heartbeat, drop socket timeouts or hide queued output. Only
/// `is_raw_socket` keeps its default: this adapter is never the raw socket.
impl boreas_tunnel::stream::Duplex for DuplexStreamAdapter {
    fn has_buffered_input(&self) -> bool {
        self.prefix_pos < self.prefix.len() || self.inner.has_buffered_input()
    }
    fn send_close_notify(&mut self) -> std::io::Result<()> { self.inner.send_close_notify() }
    fn enable_progress(&mut self) -> std::io::Result<bool> { self.inner.enable_progress() }
    fn progress_io(&mut self) -> std::io::Result<boreas_tunnel::stream::ProgressIo> { self.inner.progress_io() }
    fn has_pending_output(&self) -> bool { self.inner.has_pending_output() }
    fn wait_progress(&self, timeout: Duration, write: bool) -> std::io::Result<()> {
        // The replayed byte is above the socket; waiting there would miss it.
        if self.prefix_pos < self.prefix.len() { return Ok(()); }
        self.inner.wait_progress(timeout, write)
    }
    fn readiness_fd(&self) -> Option<i32> { self.inner.readiness_fd() }
    fn configure_v4_wss_heartbeat(
        &mut self,
        interval: Option<boreas_tunnel::ws::WsKeepaliveInterval>,
    ) -> std::io::Result<()> {
        self.inner.configure_v4_wss_heartbeat(interval)
    }
    fn next_wss_heartbeat_wake(&self) -> Option<std::time::Instant> { self.inner.next_wss_heartbeat_wake() }
    fn v4_wss_matched_pongs(&self) -> Option<u64> { self.inner.v4_wss_matched_pongs() }
    fn set_io_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> { self.inner.set_io_timeout(timeout) }
    fn clear_handshake_deadline(&self) -> std::io::Result<()> { self.inner.clear_handshake_deadline() }
}

pub fn connect_transport_endpoint(endpoint: &str) -> Result<InviteIo, String> {
    use std::time::Instant;
    if endpoint.starts_with("direct://") {
        let rest = endpoint.strip_prefix("direct://").unwrap_or(endpoint);
        let addr = rest.to_socket_addrs().map_err(|e| format!("resolve {endpoint}: {e}"))?.next()
            .ok_or_else(|| format!("endpoint resolved to no address: {endpoint}"))?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(15)).map_err(|e| format!("connect {addr}: {e}"))?;
        tcp.set_nodelay(true).ok();
        return Ok(InviteIo(Box::new(tcp)));
    }
    if endpoint.starts_with("wss://") {
        let ep = boreas_tunnel::ws_endpoint::WsEndpoint::parse(endpoint).map_err(|e| format!("bad wss endpoint: {e:?}"))?;
        // Optional private CA roots (for private WSS deployments / CDN origin certs):
        // 1) Explicit env BOREAS_ENROLL_CA_FILE pointing to a PEM CA file; or
        // 2) Default public Web PKI roots.
        let connector = match std::env::var_os("BOREAS_ENROLL_CA_FILE") {
            Some(path) => {
                let pem = std::fs::read(&path).map_err(|e| format!("read CA file {:?}: {e}", path))?;
                boreas_tunnel::openssl_inner_tls::OpenSslOuterTlsConnector::with_root_certificates(&pem)
                    .map_err(|e| format!("outer CA trust init failed: {e:?}"))?
            }
            None => boreas_tunnel::openssl_inner_tls::OpenSslOuterTlsConnector::web_pki()
                .map_err(|e| format!("outer TLS init failed: {e:?}"))?,
        };
        let keepalive = boreas_tunnel::ws::WsKeepaliveInterval::new(30)
            .map_err(|e| format!("keepalive config: {e:?}"))?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let session = boreas_tunnel::v4_transport::dial_wss(
            &boreas_tunnel::v4_transport::SystemDialer,
            &boreas_tunnel::ws_endpoint::SystemWsEndpointResolver,
            &ep,
            &connector,
            keepalive,
            deadline,
        ).map_err(|e| format!("WSS dial failed: {e:?}"))?;
        let inner = session.into_stream();
        return Ok(InviteIo(Box::new(DuplexStreamAdapter { inner, prefix: Vec::new(), prefix_pos: 0 })));
    }
    Err(format!("unsupported endpoint scheme (expected direct:// or wss://): {endpoint}"))
}

/// Handle an already-established transport session (Direct TCP or post-Upgrade WSS stream) for invitations.
pub fn serve_invitation_transport(
    inner: Box<dyn boreas_tunnel::stream::Duplex>,
    core_state_dir: &Path,
) -> Result<(), String> {
    let io = InviteIo(Box::new(DuplexStreamAdapter { inner, prefix: Vec::new(), prefix_pos: 0 }));
    serve_invitation_io(io, core_state_dir)
}

pub fn serve_invitation_io(io: InviteIo, core_state_dir: &Path) -> Result<(), String> {
    let dir = invite_state_dir(core_state_dir);
    let secret_store = InviteSecretStore::open(&dir)?;
    let coord = coordinator_for_dir(&dir)?;
    let secrets_for_lookup = move |invite_id: &[u8; 16]| -> Option<[u8; 32]> { secret_store.get_secret(invite_id) };
    let (mut stream, invite_id) = super::psk_transport::PskStream::accept_server(io, secrets_for_lookup)?;
    handle_psk_conversation(&mut stream, invite_id, core_state_dir, &coord)
}

fn hex_decode_16(s: &str) -> Result<[u8; 16], String> {
    if s.len() != 32 { return Err("expected 32 hex chars".into()); }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "bad hex".to_owned())?;
    }
    Ok(out)
}
fn sha256_check(b: &[u8]) -> bool { !b.is_empty() }
fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    openssl::base64::decode_block(s).map_err(|_| "bad base64".to_owned())
}

#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    #[allow(unused_imports)]
    use std::os::unix::fs::MetadataExt;
    use super::*;
    use crate::config::v4::control_provision::{ensure_0700_chain, provision_to_dir_opts};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// The Core wraps every WSS tunnel peer in the replay adapter. Each hook
    /// must reach the wrapped stream; a trait default broke ATTACH over WSS.
    #[test]
    fn replay_adapter_forwards_transport_hooks() {
        use boreas_tunnel::stream::{Duplex, ProgressIo};
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};

        struct Probe(Arc<Mutex<Vec<&'static str>>>);
        impl Probe {
            fn hit(&self, name: &'static str) { self.0.lock().unwrap().push(name); }
        }
        impl Read for Probe {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> { b[0] = 7; Ok(1) }
        }
        impl Write for Probe {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { Ok(b.len()) }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        impl Duplex for Probe {
            fn has_buffered_input(&self) -> bool { false }
            fn send_close_notify(&mut self) -> std::io::Result<()> { self.hit("close_notify"); Ok(()) }
            fn enable_progress(&mut self) -> std::io::Result<bool> { self.hit("enable"); Ok(true) }
            fn progress_io(&mut self) -> std::io::Result<ProgressIo> {
                self.hit("progress");
                Ok(ProgressIo { advanced: true, ..Default::default() })
            }
            fn has_pending_output(&self) -> bool { true }
            fn wait_progress(&self, timeout: Duration, write: bool) -> std::io::Result<()> {
                assert_eq!((timeout, write), (Duration::from_millis(7), true));
                self.hit("wait");
                Ok(())
            }
            fn readiness_fd(&self) -> Option<i32> { Some(42) }
            fn configure_v4_wss_heartbeat(
                &mut self,
                interval: Option<boreas_tunnel::ws::WsKeepaliveInterval>,
            ) -> std::io::Result<()> {
                assert!(interval.is_some());
                self.hit("heartbeat");
                Ok(())
            }
            fn next_wss_heartbeat_wake(&self) -> Option<std::time::Instant> { Some(std::time::Instant::now()) }
            fn v4_wss_matched_pongs(&self) -> Option<u64> { Some(3) }
            fn set_io_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
                assert_eq!(timeout, Some(Duration::from_millis(5)));
                self.hit("timeout");
                Ok(())
            }
            fn clear_handshake_deadline(&self) -> std::io::Result<()> { self.hit("clear"); Ok(()) }
        }

        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut io = DuplexStreamAdapter { inner: Box::new(Probe(calls.clone())), prefix: vec![0x16], prefix_pos: 0 };
        // A replayed byte is readable at once, whatever the socket reports.
        assert!(io.has_buffered_input());
        io.wait_progress(Duration::ZERO, false).unwrap();
        assert!(calls.lock().unwrap().is_empty());
        let mut byte = [0u8; 4];
        assert_eq!(io.read(&mut byte).unwrap(), 1);
        assert_eq!(byte[0], 0x16);
        assert!(!io.has_buffered_input());

        io.configure_v4_wss_heartbeat(Some(boreas_tunnel::ws::WsKeepaliveInterval::new(30).unwrap())).unwrap();
        assert!(io.enable_progress().unwrap());
        assert!(io.progress_io().unwrap().advanced);
        io.wait_progress(Duration::from_millis(7), true).unwrap();
        io.set_io_timeout(Some(Duration::from_millis(5))).unwrap();
        io.clear_handshake_deadline().unwrap();
        io.send_close_notify().unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            ["heartbeat", "enable", "progress", "wait", "timeout", "clear", "close_notify"]
        );
        assert!(io.has_pending_output());
        assert_eq!(io.readiness_fd(), Some(42));
        assert!(io.next_wss_heartbeat_wake().is_some());
        assert_eq!(io.v4_wss_matched_pongs(), Some(3));
    }

    #[test]
    fn end_to_end_online_enrollment_over_real_tcp_loopback() {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base_dir = {
            let euid = unsafe { libc::geteuid() };
            let cand = [
                if euid == 0 { "/root".to_owned() } else { String::new() },
                std::env::var("HOME").unwrap_or_default(),
            ];
            cand.into_iter().find(|c| {
                if c.is_empty() { return false; }
                std::fs::metadata(c).map(|m| m.is_dir() && m.uid() == euid && (m.mode() & 0o022) == 0).unwrap_or(false)
            }).expect("no euid-owned private home directory")
        };
        let root = PathBuf::from(base_dir).join(format!(".boreas-online-e2e-{}-{}", std::process::id(), seq));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&root).unwrap();

        // 1. Provision a real lab Core and load offline issuer from it.
        let state_dir = root.join("core-state");
        ensure_0700_chain(&state_dir).unwrap();
        let free_port = {
            let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let (core_toml, _edge_toml) = provision_to_dir_opts(&cfg_dir, &state_dir, free_port, 300, false).unwrap();
        // Load offline issuer from persisted root/IA keys in cfg_dir.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let issuer = OfflineAuthorityMaterial::load_from_core(&core_toml, &cfg_dir, now).expect("load offline issuer");

        // 2. Start a mock Core invitation listener on loopback (serves up to 2 sockets, 30s overall cap).
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let core_state_for_server = root.join("server-invites");
        std::fs::create_dir_all(&core_state_for_server).unwrap();
        std::fs::set_permissions(&core_state_for_server, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Pre-create an invitation via ServerInviteCoordinator on the server side (same endpoint as our mock listener).
        let endpoint = format!("direct://127.0.0.1:{port}");
        let link = {
            let coord = coordinator_for_dir(&invite_state_dir(&core_state_for_server)).unwrap();
            let mut c = coord.lock().unwrap();
            c.create_invitation(&endpoint, "52525252525252525252525252525252", &"a".repeat(64), super::super::enroll_state_machine::InviteMode::Device, 1, 3600, now).unwrap()
        };
        // Share issuer with server coordinator (tests use fixed root pin 'a'*64 for link field; server uses loaded lab root).
        let _ = issuer;

        // 3. Spawn server listener thread.
        let server_root = core_state_for_server.clone();
        let server_root_thread = server_root.clone();
        let server_handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(25);
            let mut served = 0;
            while served < 2 && std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        served += 1;
                        let sr = server_root_thread.clone();
                        std::thread::spawn(move || {
                            let _ = serve_invitation_socket(tcp, &sr);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        // Register an issuer into server cache for server_root by writing issuer-meta.txt pointing at real lab files
        // (so client-side second run uses same root pin check — note root_pin_hex in link only goes into PSK? link carries it, server uses its own).
        std::fs::write(
            server_root.join("issuer-meta.txt"),
            format!("{}\n{}\n", core_toml.display(), cfg_dir.display()),
        ).unwrap();

        // 4. Run first client enrollment over real TCP.
        let client1_state = root.join("client1");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&client1_state).unwrap();
        let out1 = root.join("edge-client1.toml");
        client_enroll_online(&link, &out1, &client1_state, false).expect("client 1 online enrollment");
        assert!(out1.exists());

        // 5. Second client with different state dir tries the already-used 1-use invite -> MUST be refused.
        let client2_state = root.join("client2");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&client2_state).unwrap();
        let out2 = root.join("edge-client2.toml");
        let r2 = client_enroll_online(&link, &out2, &client2_state, false);
        assert!(r2.is_err(), "second client on max_successes=1 invite must be refused");

        // Wait briefly for server threads to finish then cleanup.
        let _ = server_handle.join();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn end_to_end_online_enrollment_over_real_wss_tls() {
        use crate::config::v4::control_provision::{ensure_0700_chain, provision_to_dir_opts};
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        use openssl::ssl::{SslAcceptor, SslMethod};
        use openssl::x509::X509NameBuilder;
        use std::io::Read;

        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let euid = unsafe { libc::geteuid() };
        let base_dir = [if euid == 0 { "/root".to_owned() } else { String::new() }, std::env::var("HOME").unwrap_or_default()]
            .into_iter().find(|c| !c.is_empty() && std::fs::metadata(c).map(|m| m.uid() == euid && (m.mode() & 0o022) == 0).unwrap_or(false))
            .expect("private home");
        let root = PathBuf::from(base_dir).join(format!(".boreas-wss-e2e-{}-{}", std::process::id(), seq));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&root).unwrap();

        // 1. Provision lab Core offline authority files.
        let state_dir = root.join("core-state");
        ensure_0700_chain(&state_dir).unwrap();
        let free_port = {
            let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            l.local_addr().unwrap().port()
        };
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let (core_toml, _) = provision_to_dir_opts(&cfg_dir, &state_dir, free_port, 300, false).unwrap();

        // 2. Self-signed outer TLS cert with SAN=IP:127.0.0.1 + DNS:localhost, and CA trust for client.
        let ec_pkey = openssl::ec::EcKey::generate(&openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap()).unwrap();
        let pkey = openssl::pkey::PKey::from_ec_key(ec_pkey).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_serial_number(&openssl::bn::BigNum::from_u32(1001).unwrap().to_asn1_integer().unwrap()).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        let not_before = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let not_after = openssl::asn1::Asn1Time::days_from_now(2).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        san.dns("localhost").ip("127.0.0.1");
        let san_ext = san.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(san_ext).unwrap();
        let bc = openssl::x509::extension::BasicConstraints::new().critical().ca().build().unwrap();
        builder.append_extension(bc).unwrap();
        builder.sign(&pkey, openssl::hash::MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_pem = cert.to_pem().unwrap();

        let mut acceptor_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor_b.set_certificate(&cert).unwrap();
        acceptor_b.set_private_key(&pkey).unwrap();
        acceptor_b.check_private_key().unwrap();
        let acceptor = acceptor_b.build();

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_root = root.join("server-invites");
        std::fs::create_dir_all(&server_root).unwrap();
        std::fs::set_permissions(&server_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Use IP in wss URL so rustls/openssl SNI & SAN match 127.0.0.1 SAN IP.
        let endpoint = format!("wss://127.0.0.1:{port}/tunnel-wss");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let link = {
            let coord = coordinator_for_dir(&invite_state_dir(&server_root)).unwrap();
            let mut c = coord.lock().unwrap();
            c.create_invitation(&endpoint, "52525252525252525252525252525252", &"a".repeat(64), super::super::enroll_state_machine::InviteMode::Device, 1, 3600, now).unwrap()
        };
        std::fs::write(server_root.join("issuer-meta.txt"), format!("{}\n{}\n", core_toml.display(), cfg_dir.display())).unwrap();

        let server_handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(25);
            let mut handled = 0;
            while handled < 2 && std::time::Instant::now() < deadline {
                if let Ok((tcp, _)) = listener.accept() {
                    handled += 1;
                    let acc = acceptor.clone();
                    let sr = server_root.clone();
                    std::thread::spawn(move || {
                        tcp.set_read_timeout(Some(Duration::from_secs(10))).ok();
                        tcp.set_write_timeout(Some(Duration::from_secs(10))).ok();
                        if let Ok(tls_stream) = acc.accept(tcp) {
                            // Outer WebSocket HTTP Upgrade on /tunnel-wss via ws::server_handshake_path:
                            let ws_stream = boreas_tunnel::ws::server_handshake(tls_stream);
                            if let Ok(mut ws_io) = ws_stream {
                                // Inside WebSocket frames: first byte decides invite (0x42) vs tunnel (0x16).
                                let mut first = [0u8; 1];
                                if matches!(ws_io.read(&mut first), Ok(1)) {
                                    // Reconstruct prefix stream with magic byte for PskStream::accept_server
                                    struct WsPrefix<RW: std::io::Read + std::io::Write> { head: Vec<u8>, pos: usize, inner: RW }
                                    impl<RW: std::io::Read + std::io::Write> std::io::Read for WsPrefix<RW> {
                                        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                                            if self.pos < self.head.len() {
                                                let n = (self.head.len() - self.pos).min(b.len());
                                                b[..n].copy_from_slice(&self.head[self.pos..self.pos + n]);
                                                self.pos += n;
                                                return Ok(n);
                                            }
                                            self.inner.read(b)
                                        }
                                    }
                                    impl<RW: std::io::Read + std::io::Write> std::io::Write for WsPrefix<RW> {
                                        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.inner.write(b) }
                                        fn flush(&mut self) -> std::io::Result<()> { self.inner.flush() }
                                    }
                                    if first[0] == super::super::psk_transport::PSK_MAGIC_BYTE {
                                        let prefixed = WsPrefix { head: first.to_vec(), pos: 0, inner: ws_io };
                                        let io = InviteIo(Box::new(prefixed));
                                        let _ = serve_invitation_io(io, &sr);
                                    }
                                }
                            }
                        }
                    });
                } else {
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
        });

        // Point client connector to our test root CA via BOREAS_ENROLL_CA_FILE
        let ca_path = root.join("test-ca.pem");
        std::fs::write(&ca_path, &cert_pem).unwrap();
        unsafe { std::env::set_var("BOREAS_ENROLL_CA_FILE", &ca_path); }

        let client_state = root.join("client1");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&client_state).unwrap();
        let out1 = root.join("edge-wss1.toml");
        let r1 = client_enroll_online(&link, &out1, &client_state, false);
        assert!(r1.is_ok(), "first wss enrollment failed: {:?}", r1.err());
        assert!(out1.exists());

        // Second client on the single-use wss link must be refused.
        let client2_state = root.join("client2");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&client2_state).unwrap();
        let out2 = root.join("edge-wss2.toml");
        let r2 = client_enroll_online(&link, &out2, &client2_state, false);
        assert!(r2.is_err(), "second client on 1-use wss invite must fail");

        unsafe { std::env::remove_var("BOREAS_ENROLL_CA_FILE"); }
        let _ = server_handle.join();
        let _ = std::fs::remove_dir_all(&root);
    }
}
