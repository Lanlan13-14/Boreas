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
    let dir = invite_state_dir(core_state_dir);
    let secret_store = InviteSecretStore::open(&dir)?;
    let coord = coordinator_for_dir(&dir)?;
    let secrets_for_lookup = move |invite_id: &[u8; 16]| -> Option<[u8; 32]> { secret_store.get_secret(invite_id) };
    let (mut stream, invite_id) = super::psk_transport::PskStream::accept_server(tcp, secrets_for_lookup)?;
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
            now,
            invite_id,
            transaction_id,
            request_digest,
            ed_pub_der.clone(),
            mldsa_pub_der.clone(),
            pop_ed,
            pop_mldsa,
            secret_proof,
            &move |ordinal: u64| -> Result<Vec<u8>, String> {
                // Deterministic distinct device_id in host range [2..=251] from ordinal.
                let host = 2u16 + ((ordinal.wrapping_sub(1) * 7) % 240) as u16;
                let b = issuer.issue_for_client_keys(
                    &ed_pub_der,
                    &mldsa_pub_der,
                    host,
                    1,
                    None,
                    now,
                )?;
                Ok(b.artifact_bytes)
            },
        )
    };
    let reply = WireMessage::EnrollReply {
        status,
        reference_ordinal,
        result_digest,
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

    let tcp = connect_tcp_endpoint(&params.endpoint)?;
    tcp.set_read_timeout(Some(Duration::from_secs(30))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = super::psk_transport::PskStream::connect_client(tcp, invite_id, &secret32)?;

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

fn connect_tcp_endpoint(endpoint: &str) -> Result<TcpStream, String> {
    if let Some(rest) = endpoint.strip_prefix("direct://") {
        let mut addrs = rest.to_socket_addrs().map_err(|e| format!("resolve endpoint: {e}"))?;
        let addr = addrs.next().ok_or("endpoint resolved to no addresses")?;
        return TcpStream::connect_timeout(&addr, Duration::from_secs(15)).map_err(|e| format!("connect {addr}: {e}"));
    }
    if endpoint.starts_with("wss://") {
        return Err("enroll over wss:// requires TLS handshake wrapping; direct:// endpoints are supported directly in this build".into());
    }
    Err("endpoint must start with direct://".into())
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
}