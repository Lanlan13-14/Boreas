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

fn enrollment_intent_dynamic() -> super::invite_service_loop::EnrollmentIntent {
    crate::next_p2::invite_service_loop::EnrollmentIntent::Dynamic { group: false }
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

/// Cross-process exclusive lock on an invitation coordinator directory.
///
/// A long-running Core and `boreas invite create` / `invite revoke` run in
/// separate processes and share `policies.bin` / `ops.log` / `invite-secrets.bin`.
/// Always acquire the in-process coordinator `Mutex` first, then this flock,
/// then call `reload_from_disk` before mutating or reading the ledger.
pub struct CoordinatorDirLock {
    file: std::fs::File,
}

impl Drop for CoordinatorDirLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: valid owned file descriptor; lock released best-effort on close.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn lock_coordinator_dir(state_dir: &Path) -> Result<CoordinatorDirLock, String> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::os::unix::io::AsRawFd as _;
    std::fs::create_dir_all(state_dir).map_err(|e| format!("create invite state dir: {e}"))?;
    std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))
    .map_err(|e| format!("chmod invite state dir: {e}"))?;
    let path = state_dir.join(".coordinator.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("open coordinator lock: {e}"))?;
    // SAFETY: valid file descriptor, blocking exclusive flock.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(format!("flock coordinator lock failed: {}", std::io::Error::last_os_error()));
    }
    Ok(CoordinatorDirLock { file })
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
    // Load from persisted metadata: state_dir/issuer-meta.txt stores "core_toml\nsigning_dir".
    // Always re-read from disk (invitation is a low-frequency operation): a
    // separate `boreas invite create` process updates `issuer-meta.txt` after
    // this Core process already cached an issuer.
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
        mldsa_pub_der,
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
    let mut guard = coord.lock().map_err(|_| "coordinator lock poisoned".to_owned())?;
    let coord_dir = invite_state_dir(core_state_dir);
    let _dir_lock = lock_coordinator_dir(&coord_dir)?;
    if let Err(_e) = guard.reload_from_disk(now) {
        drop(guard);
        stream.write_msg(&WireMessage::EnrollReply {
            status: 2, reference_ordinal: 0, result_digest: [0; 32], artifact_bytes: Vec::new(),
            error_message_code: "LEDGER_UNAVAILABLE".into(),
        }.to_frame()?)?;
        return Ok(());
    }
    let intent = guard.intent_for(&invite_id).unwrap_or(enrollment_intent_dynamic());
    if matches!(intent, super::invite_service_loop::EnrollmentIntent::Dynamic { .. }) && !issuer.is_dynamic() {
        drop(guard);
        stream.write_msg(&WireMessage::EnrollReply {
            status: 2, reference_ordinal: 0, result_digest: [0; 32], artifact_bytes: Vec::new(),
            error_message_code: "CORE_NOT_DYNAMIC".into(),
        }.to_frame()?)?;
        return Ok(());
    }
    let owned_pub = mldsa_pub_der.clone();
    let issuer_inner = issuer.clone();
    let (status0, reference_ordinal0, result_digest0, artifact_bytes0, error_message_code0) = guard.handle_enroll_request(
        now, invite_id, transaction_id, request_digest,
        mldsa_pub_der.clone(),
        pop_mldsa, secret_proof,
        &move |ordinal: u64| -> Result<Vec<u8>, String> {
            let static_ip = match intent {
                super::invite_service_loop::EnrollmentIntent::Static { address } => Some(address),
                super::invite_service_loop::EnrollmentIntent::Dynamic { .. } => None,
            };
            let device_id = issuer_inner.pick_unused_device_id(ordinal, core_state_dir);
            let b = issuer_inner.issue_for_client_keys(&owned_pub, device_id, 1, static_ip, now)?;
            Ok(b.artifact_bytes)
        },
    );
    drop(guard);
    drop(_dir_lock);
    let (mut status, reference_ordinal, result_digest, mut artifact_bytes, mut error_message_code) =
        (status0, reference_ordinal0, result_digest0, artifact_bytes0, error_message_code0);
    if status == 0 {
        if issuer.ensure_admission_for_artifact(core_state_dir, &artifact_bytes, now_us()?).is_err() {
            status = 2;
            artifact_bytes = Vec::new();
            error_message_code = "ADMISSION_FAILED".into();
        }
    }
    let reply = WireMessage::EnrollReply {
        status,
        reference_ordinal: if status == 0 { reference_ordinal } else { 0 },
        result_digest: if status == 0 { result_digest } else { [0; 32] },
        artifact_bytes,
        error_message_code,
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

    let inflight = super::enroll_client_core::load_or_create_inflight(
        state_dir, invite_id, &link_id_hex, &secret32, now_us()?,
    )?;
    // If client already recorded delivery from an earlier attempt, reuse it directly.
    if let Some(ref b64) = inflight.delivered_result_b64 {
        let decoded = super::enroll_client_core::b64_decode(b64)?;
        let text = std::str::from_utf8(&decoded).map_err(|_| "saved artifact is not valid UTF-8")?;
        let ready = prepare_artifact_with_client_key(text, &inflight, &params)?;
        write_output_toml(output, ready.as_bytes(), force)?;
        super::enroll_client_core::clear_inflight(state_dir, &link_id_hex)?;
        return Ok(());
    }
    let io = connect_transport_endpoint(&params.endpoint)?;
    let mut stream = super::psk_transport::PskStream::connect_client(io, invite_id, &secret32)?;
    let wire = inflight.build_request(Some(&secret32))?;
    let frame = WireMessage::EnrollRequest {
        invite_id,
        transaction_id: inflight.transaction_id,
        request_digest: wire.request_digest,
        mldsa_pub_der: wire.mldsa_pub_der.clone(),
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
            let text = std::str::from_utf8(&artifact_bytes)
                .map_err(|_| "server artifact is not valid UTF-8")?;
            let ready = prepare_artifact_with_client_key(text, &inflight, &params)?;
            super::enroll_client_core::record_delivered_result(
                state_dir, invite_id, &link_id_hex, &artifact_bytes, &result_digest,
            )?;
            write_output_toml(output, ready.as_bytes(), force)?;
            super::enroll_client_core::clear_inflight(state_dir, &link_id_hex)?;
            Ok(())
        }
        _ => Err("unexpected reply type from server".into()),
    }
}

fn prepare_artifact_with_client_key(
    artifact_text: &str,
    inflight: &super::enroll_client_core::InflightEnrollment,
    params: &InviteLinkParams,
) -> Result<String, String> {
    use crate::config::v4::{credential_bundle, load, material};
    let table: toml::Table = toml::from_str(artifact_text).map_err(|e| e.to_string())?;
    let mut full = credential_bundle::expand(&table).map_err(|e| format!("{e:?}"))?
        .unwrap_or(table);
    let is_static = full.get("address").is_some();
    let credential = full.get_mut("credential").and_then(toml::Value::as_table_mut)
        .ok_or("server artifact missing credential table")?;
    if credential.contains_key("device-mldsa65-private") {
        return Err("server artifact includes a device private key".into());
    }
    if is_static {
        if !credential.contains_key("private") || !credential.contains_key("certificate") {
            return Err("server static artifact missing credential private/certificate".into());
        }
    } else {
        let key = openssl::pkey::PKey::private_key_from_seed(
            None, openssl::pkey::KeyType::ML_DSA_65, None, &inflight.mldsa_seed,
        ).map_err(|e| e.to_string())?;
        let pem = String::from_utf8(key.private_key_to_pem_pkcs8().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        credential.insert("device-mldsa65-private".into(), toml::Value::String(pem));
    }
    let ready = credential_bundle::minimize(&full).map_err(|e| e.to_string())?;
    let cfg = load::runtime_from_text(&ready).map_err(|e| format!("artifact load failed: {e}"))?;
    if !cfg.trust.root_pin.as_str().eq_ignore_ascii_case(&params.root_pin_hex) {
        return Err("enroll artifact root-pin does not match invite link".into());
    }
    if !cfg.trust.network.to_hex().eq_ignore_ascii_case(&params.network_hex) {
        return Err("enroll artifact network does not match invite link".into());
    }
    let m = material::Material::from_config(&cfg).map_err(|e| format!("artifact material invalid: {e:?}"))?;
    let p = m.provision(now_us()?).map_err(|e| format!("artifact provision failed: {e:?}"))?;
    if p.as_edge().is_none() {
        return Err("artifact is not an Edge".into());
    }
    Ok(ready)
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
#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    #[allow(unused_imports)]
    use std::os::unix::fs::MetadataExt;
    use super::*;
    use crate::config::v4::control_provision::{Entrance, ProvisionOptions, ensure_0700_chain, provision_to_dir_opts};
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
        let (core_toml, _edge_toml) = provision_to_dir_opts(&cfg_dir, &state_dir, &ProvisionOptions { entrance: Entrance::loopback(free_port), ..Default::default() }).unwrap();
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
            let (net_hex, pin_hex) = core_net_pin(&core_toml);
            c.create_invitation(&endpoint, &net_hex, &pin_hex, super::super::enroll_state_machine::InviteMode::Device, 1, 3600, now).unwrap()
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
        use crate::config::v4::control_provision::{Entrance, ProvisionOptions, ensure_0700_chain, provision_to_dir_opts};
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
        let (core_toml, _) = provision_to_dir_opts(&cfg_dir, &state_dir, &ProvisionOptions { entrance: Entrance::loopback(free_port), ..Default::default() }).unwrap();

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
            let (net_hex, pin_hex) = core_net_pin(&core_toml);
            c.create_invitation(&endpoint, &net_hex, &pin_hex, super::super::enroll_state_machine::InviteMode::Device, 1, 3600, now).unwrap()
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
    fn core_net_pin(core_toml: &Path) -> (String, String) {
        let text = std::fs::read_to_string(core_toml).unwrap();
        let table: toml::Table = toml::from_str(&text).unwrap();
        let trust = table.get("trust").and_then(|v| v.as_table()).expect("trust");
        let net = trust.get("network").and_then(|v| v.as_str()).unwrap().to_owned();
        let pin = trust.get("root-pin").and_then(|v| v.as_str()).unwrap().to_owned();
        (net, pin)
    }

    fn trusted_test_root(tag: &str) -> PathBuf {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let euid = unsafe { libc::geteuid() };
        let base_dir = {
            let cand = [
                if euid == 0 { "/root".to_owned() } else { String::new() },
                std::env::var("HOME").unwrap_or_default(),
            ];
            cand.into_iter().find(|c| {
                if c.is_empty() { return false; }
                std::fs::metadata(c).map(|m| m.is_dir() && m.uid() == euid && (m.mode() & 0o022) == 0).unwrap_or(false)
            }).unwrap_or_else(|| {
                if euid == 0 { "/root".to_owned() } else { panic!("no private home") }
            })
        };
        let root = PathBuf::from(base_dir).join(format!(".boreas-invite-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&root).unwrap();
        root
    }

    fn spawn_invite_server(listener: std::net::TcpListener, server_root: PathBuf, count: usize) -> std::thread::JoinHandle<()> {
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(25);
            let mut served = 0;
            while served < count && std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        served += 1;
                        let sr = server_root.clone();
                        std::thread::spawn(move || { let _ = serve_invitation_socket(tcp, &sr); });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
        })
    }

    fn setup_static_test(tag: &str, dynamic: bool) -> (PathBuf, PathBuf, PathBuf, PathBuf, String, String) {
        let root = trusted_test_root(tag);
        let state_dir = root.join("core-state");
        ensure_0700_chain(&state_dir).unwrap();
        let free_port = { let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap(); l.local_addr().unwrap().port() };
        let cfg_dir = root.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let (core_toml, _edge) = provision_to_dir_opts(&cfg_dir, &state_dir, &ProvisionOptions { entrance: Entrance::loopback(free_port), dynamic, ..Default::default() }).unwrap();
        let server_root = root.join("server-invites");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&server_root).unwrap();
        std::fs::write(server_root.join("issuer-meta.txt"), format!("{}\n{}\n", core_toml.display(), cfg_dir.display())).unwrap();
        let (net, pin) = core_net_pin(&core_toml);
        (root, core_toml, cfg_dir, server_root, net, pin)
    }

    #[test]
    fn static_invite_on_static_core_enrolls_admits_and_attaches_real_tls() {
        use std::net::Ipv4Addr;
        let (root, core_toml, cfg_dir, server_root, net_hex, pin_hex) = setup_static_test("static-static", false);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let issuer = OfflineAuthorityMaterial::load_from_core(&core_toml, &cfg_dir, now).expect("load issuer");
        assert!(!issuer.is_dynamic());
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("direct://127.0.0.1:{port}");
        let link = {
            let coord = coordinator_for_dir(&invite_state_dir(&server_root)).unwrap();
            let mut c = coord.lock().unwrap();
            c.create_invitation_with_intent(&endpoint, &net_hex, &pin_hex, super::super::invite_service_loop::EnrollmentIntent::Static { address: Ipv4Addr::new(10, 20, 3, 44) }, 1, 3600, now).unwrap()
        };
        let handle = spawn_invite_server(listener, server_root.clone(), 1);
        let client_state = root.join("client1");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&client_state).unwrap();
        let out_edge = root.join("edge-static.toml");
        client_enroll_online(&link, &out_edge, &client_state, false).expect("static enroll on static core");
        let _ = handle.join();
        let text = std::fs::read_to_string(&out_edge).unwrap();
        assert!(text.contains("10.20.3.44/32"), "static address in output: {text}");
        assert!(!text.contains("device-mldsa65-private"), "static must not carry device private key");
        let mode = std::fs::metadata(&out_edge).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        let cfg = crate::config::v4::load::runtime_from_text(&text).unwrap();
        let prov = crate::config::v4::material::Material::from_config(&cfg).unwrap().provision(now).unwrap();
        assert!(prov.as_edge().is_some());
        // admission record
        let admitted_dir = server_root.join("admitted-edges");
        let tomls: Vec<PathBuf> = std::fs::read_dir(&admitted_dir).unwrap().filter_map(|e| { let p = e.ok()?.path(); (p.extension().is_some_and(|x| x == "toml")).then_some(p) }).collect();
        assert_eq!(tomls.len(), 1, "exactly one admission record");
        let rec_text = std::fs::read_to_string(&tomls[0]).unwrap();
        let record = crate::config::v4::edge_admission::EdgeAdmission::parse(&rec_text).expect("parse admission");
        assert_eq!(record.static_address(), Some(Ipv4Addr::new(10, 20, 3, 44)));
        // static reservation store present
        let res_path = server_root.join(crate::config::v4::static_reservation::DIRECTORY);
        assert!(res_path.exists(), "static-reservations dir exists");
        let store = crate::config::v4::static_reservation::read(&server_root).expect("read reservation store");
        assert!(store.get_address(Ipv4Addr::new(10, 20, 3, 44)).is_some(), "address reserved");
        // Real mTLS attach proof
        let core_cfg = crate::config::v4::load::load(&core_toml).unwrap().into_runtime();
        let core_prov = crate::config::v4::material::Material::from_config(&core_cfg).unwrap().provision(now).unwrap();
        assert!(core_prov.as_edge().is_none());
        let acceptor = match &core_prov { crate::config::v4::material::ProvisionedMaterial::Core(c) => c.core_acceptor().unwrap(), _ => panic!("core") };
        let edge_prov = prov.as_edge().unwrap();
        let edge_client = edge_prov.edge_client().unwrap();
        let mtls_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mtls_addr = mtls_listener.local_addr().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let client_transport = boreas_tunnel::v4_transport::dial_direct(&boreas_tunnel::v4_transport::SystemDialer, mtls_addr, deadline).unwrap();
        let (tcp, _) = mtls_listener.accept().unwrap();
        let server_transport = boreas_tunnel::v4_transport::DirectIngress::new().accept(tcp, deadline).unwrap();
        let admissions = admitted_dir.clone();
        let core_cfg2 = core_cfg.clone();
        let (server_res, client_res) = std::thread::scope(|s| {
            let srv = s.spawn(move || {
                let now2 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
                let admitted = std::cell::RefCell::new(None::<Box<crate::config::v4::material::ProvisionedCore>>);
                let lookup = |key: [u8; 32]| {
                    let record = crate::config::v4::edge_admission::lookup(&admissions, key)?;
                    let material = record.provision(&core_cfg2, now2).ok()?;
                    if record.static_address().is_some() {
                        let state_root = admissions.parent()?;
                        if crate::config::v4::static_reservation::check_admitted(state_root, &material).is_err() { return None; }
                    }
                    let evidence = material.edge_hop_evidence().ok()?;
                    *admitted.borrow_mut() = Some(material);
                    Some(evidence)
                };
                acceptor.accept_with_admitted_edges(server_transport, now2, &lookup)
            });
            let c = edge_client.connect(client_transport, now);
            (srv.join().unwrap(), c)
        });
        assert!(server_res.is_ok(), "core mTLS accept admitted: {:?}", server_res.err());
        assert!(client_res.is_ok(), "edge mTLS connect: {:?}", client_res.err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn static_invite_on_dynamic_core_works_and_duplicate_address_refused() {
        use std::net::Ipv4Addr;
        let (root, _core_toml, _cfg_dir, server_root, net_hex, pin_hex) = setup_static_test("static-dyn", true);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let addr = Ipv4Addr::new(10, 20, 3, 77);
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("direct://127.0.0.1:{port}");
        let link1 = {
            let coord = coordinator_for_dir(&invite_state_dir(&server_root)).unwrap();
            let mut c = coord.lock().unwrap();
            c.create_invitation_with_intent(&endpoint, &net_hex, &pin_hex, super::super::invite_service_loop::EnrollmentIntent::Static { address: addr }, 1, 3600, now).unwrap()
        };
        let handle = spawn_invite_server(listener, server_root.clone(), 2);
        let c1 = root.join("client1");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&c1).unwrap();
        let out1 = root.join("edge1.toml");
        client_enroll_online(&link1, &out1, &c1, false).expect("static on dynamic core enrolls");
        let text1 = std::fs::read_to_string(&out1).unwrap();
        assert!(text1.contains("10.20.3.77/32"));
        let cfg1 = crate::config::v4::load::runtime_from_text(&text1).unwrap();
        let _ = crate::config::v4::material::Material::from_config(&cfg1).unwrap().provision(now).unwrap();
        // second invite same address, different client state
        let link2 = {
            let coord = coordinator_for_dir(&invite_state_dir(&server_root)).unwrap();
            let mut c = coord.lock().unwrap();
            c.create_invitation_with_intent(&endpoint, &net_hex, &pin_hex, super::super::invite_service_loop::EnrollmentIntent::Static { address: addr }, 1, 3600, now).unwrap()
        };
        let c2 = root.join("client2");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&c2).unwrap();
        let out2 = root.join("edge2.toml");
        let r2 = client_enroll_online(&link2, &out2, &c2, false);
        assert!(r2.is_err(), "duplicate static address must be refused: {r2:?}");
        assert!(!out2.exists(), "duplicate output must not be written");
        let _ = handle.join();
        let admitted_dir = server_root.join("admitted-edges");
        let count = std::fs::read_dir(&admitted_dir).map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == "toml")).count()).unwrap_or(0);
        assert_eq!(count, 1, "only first admission remains");
        let store = crate::config::v4::static_reservation::read(&server_root).expect("store");
        assert!(store.get_address(addr).is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn enroll_refuses_artifact_when_link_root_pin_differs() {
        let (root, _core_toml, _cfg_dir, server_root, net_hex, pin_hex) = setup_static_test("pin-mismatch", true);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("direct://127.0.0.1:{port}");
        let link = {
            let coord = coordinator_for_dir(&invite_state_dir(&server_root)).unwrap();
            let mut c = coord.lock().unwrap();
            c.create_invitation_with_intent(&endpoint, &net_hex, &pin_hex, crate::next_p2::invite_service_loop::EnrollmentIntent::Dynamic { group: false }, 1, 3600, now).unwrap()
        };
        let handle = spawn_invite_server(listener, server_root.clone(), 1);
        let mut bad_pin = pin_hex.clone();
        let first = bad_pin.chars().next().unwrap();
        let repl = if first == '0' { '1' } else { '0' };
        bad_pin.replace_range(..1, &repl.to_string());
        let bad_link = link.replace(&format!("pin={pin_hex}"), &format!("pin={bad_pin}"));
        assert_ne!(bad_link, link, "link pin param replaced");
        let cs = root.join("client1");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&cs).unwrap();
        let out = root.join("edge.toml");
        let r = client_enroll_online(&bad_link, &out, &cs, false);
        let _ = handle.join();
        assert!(r.is_err() && r.as_ref().unwrap_err().contains("root-pin"), "pin mismatch refused: {r:?}");
        assert!(!out.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dynamic_invite_on_static_core_is_refused() {
        let (root, _core_toml, _cfg_dir, server_root, net_hex, pin_hex) = setup_static_test("dyn-on-static", false);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("direct://127.0.0.1:{port}");
        let link = {
            let coord = coordinator_for_dir(&invite_state_dir(&server_root)).unwrap();
            let mut c = coord.lock().unwrap();
            c.create_invitation_with_intent(&endpoint, &net_hex, &pin_hex, crate::next_p2::invite_service_loop::EnrollmentIntent::Dynamic { group: false }, 1, 3600, now).unwrap()
        };
        let handle = spawn_invite_server(listener, server_root.clone(), 1);
        let cs = root.join("client1");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&cs).unwrap();
        let out = root.join("edge.toml");
        let r = client_enroll_online(&link, &out, &cs, false);
        let _ = handle.join();
        assert!(r.is_err(), "dynamic on static core refused: {r:?}");
        assert!(!out.exists());
        let _ = std::fs::remove_dir_all(&root);
    }


    #[test]
    fn running_core_cached_coordinator_sees_invites_created_by_another_process() {
        let (root, _core_toml, _cfg_dir, server_root, net_hex, pin_hex) = setup_static_test("xproc", false);
        // 1. Simulate an already-running Core process that has cached its coordinator
        //    (empty ledger) BEFORE any invitation exists.
        let cached_core_coord = coordinator_for_dir(&invite_state_dir(&server_root)).unwrap();
        // Touch the cache so it definitely holds the empty in-memory state.
        {
            let guard = cached_core_coord.lock().unwrap();
            assert!(guard.intent_for(&[0x42; 16]).is_none());
        }
        // 2. Simulate a SEPARATE `boreas invite create` process that opens the on-disk
        //    state independently (fresh instance, no shared memory), writes under flock.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("direct://127.0.0.1:{port}");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let link = {
            let mut fresh_cli_proc = ServerInviteCoordinator::open(&invite_state_dir(&server_root), now).unwrap();
            let _flock = lock_coordinator_dir(&invite_state_dir(&server_root)).unwrap();
            fresh_cli_proc.reload_from_disk(now).unwrap();
            fresh_cli_proc.create_invitation_with_intent(
                &endpoint, &net_hex, &pin_hex,
                super::super::invite_service_loop::EnrollmentIntent::Static { address: std::net::Ipv4Addr::new(10, 20, 3, 88) },
                1, 3600, now,
            ).unwrap()
        };
        // 3. Core serves the enrollment using its previously-cached coordinator handle.
        let handle = spawn_invite_server(listener, server_root.clone(), 1);
        let cs = root.join("client");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&cs).unwrap();
        let out = root.join("edge.toml");
        let r = client_enroll_online(&link, &out, &cs, false);
        let _ = handle.join();
        assert!(r.is_ok(), "running Core with cached coordinator must see cross-process invite: {r:?}");
        assert!(out.exists());
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("10.20.3.88"), "enrolled static IP present");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn real_running_core_process_serves_invite_created_after_core_started() {
        if std::env::var_os("BOREAS_INVITE_CHILD_CORE").is_some() {
            let cfg = std::env::var("BOREAS_INVITE_CHILD_CONFIG").expect("child config path");
            let result = crate::config::v4::run::start(&[cfg]);
            panic!("real invite test Core exited: {result:?}");
        }
        let base_root = trusted_test_root("realcore-live");
        let runtime_state_base = base_root.join("state-base");
        let net_hex = "52525252525252525252525252525252";
        let core_state_root = runtime_state_base
            .join("v4")
            .join(net_hex)
            .join("core")
            .join("default");
        ensure_0700_chain(&core_state_root).unwrap();
        let free_port = { let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap(); l.local_addr().unwrap().port() };
        let cfg_dir = base_root.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let (core_toml, _edge) = provision_to_dir_opts(
            &cfg_dir,
            &core_state_root,
            &ProvisionOptions { dynamic: false, entrance: Entrance::loopback(free_port), ..Default::default() },
        )
        .unwrap();
        // Business disabled so this real Core process runs in the sandbox without a kernel TUN;
        // its listener still serves invitations via accept_core PSK sniffing.
        let raw = std::fs::read_to_string(&core_toml).unwrap();
        let mut tbl: toml::Table = toml::from_str(&raw).unwrap();
        if let Some(biz) = tbl.get_mut("business").and_then(toml::Value::as_table_mut) {
            biz.insert("enabled".to_owned(), toml::Value::Boolean(false));
        }
        std::fs::write(&core_toml, toml::to_string(&tbl).unwrap()).unwrap();
        std::fs::set_permissions(&core_toml, std::fs::Permissions::from_mode(0o600)).unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut child = std::process::Command::new(exe)
            .args(["next_p2::online_invite_runtime::tests::real_running_core_process_serves_invite_created_after_core_started", "--exact", "--nocapture"])
            .env("BOREAS_INVITE_CHILD_CORE", "1")
            .env("BOREAS_INVITE_CHILD_CONFIG", &core_toml)
            .env("BOREAS_TEST_STATE_BASE", &runtime_state_base)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn real Core child process");

        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], free_port));
        let mut up = false;
        for _ in 0..80 {
            if let Ok(Some(status)) = child.try_wait() {
                let mut err = String::new();
                if let Some(mut se) = child.stderr.take() { use std::io::Read as _; let _ = se.read_to_string(&mut err); }
                panic!("Core child exited early ({status}) before serving invitations: {err}");
            }
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                up = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(up, "real Core listener did not bind in time");

        // Operator creates a static invitation AFTER the Core process has already started.
        // SAFETY: set and cleared synchronously on this test thread before any other thread reads it.
        unsafe { std::env::set_var("BOREAS_TEST_STATE_BASE", &runtime_state_base); }
        let link_res = crate::next_exec::tests::invite_create_for_test(&core_toml, Some(std::net::Ipv4Addr::new(10, 20, 3, 95)), cfg_dir.to_str());
        unsafe { std::env::remove_var("BOREAS_TEST_STATE_BASE"); }
        let link = match link_res {
            Ok(l) => l,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("invite_create after Core started failed: {e}");
            }
        };

        let cs = base_root.join("client-state");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&cs).unwrap();
        let out = base_root.join("enrolled-edge.toml");
        let enroll_result = client_enroll_online(&link, &out, &cs, false);
        if let Err(ref e) = enroll_result {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            panic!("client_enroll_online against live Core failed: {e}; child stderr: {stderr}");
        }
        enroll_result.unwrap();
        assert!(out.exists(), "enrolled Edge file written");

        // Admission record must exist inside the LIVE Core's real state root.
        let admissions_dir = core_state_root.join(crate::config::v4::edge_admission::DIRECTORY);
        let entries: Vec<_> = std::fs::read_dir(&admissions_dir)
            .expect("live Core state root has admitted-edges")
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "toml"))
            .collect();
        assert_eq!(entries.len(), 1, "exactly one admitted record installed in live Core state root");

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&base_root);
    }

}
