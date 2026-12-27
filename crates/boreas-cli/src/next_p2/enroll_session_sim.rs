#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Full-link in-memory simulation for invite enrollment sessions.
//!
//! This module wires the real client core (`enroll_client_core`), the real
//! persistent invite service (`enroll_state_machine`) and the real invite
//! link codec (`invite_link`) together through a *virtual network channel*
//! ([`SimulatedChannel`]) — no sockets, pure function-level integration.
//! The simulated issuance closure embeds its ordinal in the artifact bytes,
//! so a (buggy) re-issuance would produce different bytes; equality of the
//! recovered bytes plus a zero closure-call count proves idempotent recovery
//! without re-signing.

use super::enroll_client_core::{
    load_or_create_inflight, record_delivered_result, sha256, EnrollRequestWire, InflightEnrollment,
};
use super::enroll_state_machine::{EnrollReplyData, EnrollRequestData, PersistentInviteService};
use super::invite_link::{decode_secret_32, InviteLinkParams};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Network delivery behaviour of a [`SimulatedChannel`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryMode {
    /// Every request and response is delivered.
    DeliverAll,
    /// The first successful server response is dropped on the wire: the
    /// server has fully committed the issuance, but the client times out
    /// and never records the result. The next retry is delivered normally.
    DropFirstResponse,
    /// Many clients share one channel/server concurrently (no drops).
    ConcurrentClients,
}

/// In-memory network between simulated clients and one real
/// [`PersistentInviteService`]. Clone the `Arc<SimulatedChannel>` (or share
/// by reference via `thread::scope`) to run many clients over it.
pub struct SimulatedChannel {
    mode: DeliveryMode,
    server: Arc<Mutex<PersistentInviteService>>,
    server_dir: PathBuf,
    issue_calls: Arc<AtomicUsize>,
    dropped_first_response: AtomicBool,
    last_server_response: Mutex<Option<(u64, [u8; 32], Vec<u8>)>>,
}

impl SimulatedChannel {
    pub fn new(
        mode: DeliveryMode,
        server: Arc<Mutex<PersistentInviteService>>,
        server_dir: PathBuf,
    ) -> Self {
        Self {
            mode,
            server,
            server_dir,
            issue_calls: Arc::new(AtomicUsize::new(0)),
            dropped_first_response: AtomicBool::new(false),
            last_server_response: Mutex::new(None),
        }
    }

    pub fn mode(&self) -> DeliveryMode {
        self.mode
    }

    /// How many times the simulated issuance closure actually ran.
    pub fn issue_calls(&self) -> usize {
        self.issue_calls.load(Ordering::SeqCst)
    }

    /// The last `(ordinal, digest, bytes)` the server produced, recorded
    /// *before* any simulated wire drop — i.e. server-side truth even when
    /// the client never saw the response.
    pub fn last_server_response(&self) -> Option<(u64, [u8; 32], Vec<u8>)> {
        self.last_server_response
            .lock()
            .expect("channel mutex")
            .clone()
    }

    /// Send one enrollment request over the virtual wire and return the
    /// server's `(ordinal, result_digest, artifact_bytes)`. Under
    /// [`DeliveryMode::DropFirstResponse`] the first successful server
    /// response is swallowed and `Err("simulated timeout…")` is returned.
    pub fn deliver(
        &self,
        req: &EnrollRequestData,
        wire: &EnrollRequestWire,
        now_us: u64,
    ) -> Result<(u64, [u8; 32], Vec<u8>), String> {
        let result = {
            let mut svc = self.server.lock().expect("server mutex poisoned");
            server_handle_enroll(
                &mut svc,
                &self.server_dir,
                req,
                wire,
                now_us,
                &self.issue_calls,
            )?
        };
        if let Ok(snapshot) = self.last_server_response.lock() {
            let mut guard = snapshot;
            *guard = Some(result.clone());
        }
        if self.mode == DeliveryMode::DropFirstResponse
            && !self.dropped_first_response.swap(true, Ordering::SeqCst)
        {
            return Err("simulated timeout: first server response dropped on the wire".to_string());
        }
        Ok(result)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Build the server-side request data from a verified client wire request.
/// The public-key binding is `sha256(ed_pub_der)` — the same convention the
/// integration tests use — so the ledger binds the transaction to the exact
/// Ed25519 public key that produced the PoP.
pub fn request_data_from_wire(wire: &EnrollRequestWire) -> EnrollRequestData {
    EnrollRequestData {
        invite_id: wire.invite_id,
        transaction_id: wire.transaction_id,
        request_digest: wire.request_digest,
        public_key_binding: sha256(&wire.ed_pub_der),
    }
}

/// Server side of one enrollment, over the real persistent service:
///
/// 1. `InflightEnrollment::verify_request` — the PoP signatures (Ed25519 +
///    ML-DSA-65) and the request digest are verified against the wire keys
///    *before* the invite ledger is touched. The `public_key_binding` and
///    the ids/digest in `req` must also match the wire exactly; a forged
///    binding is rejected here with zero ledger consumption.
/// 2. `submit_request` runs the simulated issuance closure, which mints
///    ordinal-tagged artifact bytes and archives them under
///    `svc_dir/artifacts/<ordinal>.bin`.
/// 3. On a `Recovered` reply (empty bytes) the archived artifact is read
///    back and its digest checked, returning the original bytes.
pub fn server_handle_enroll(
    svc: &mut PersistentInviteService,
    svc_dir: &Path,
    req: &EnrollRequestData,
    wire: &EnrollRequestWire,
    now_us: u64,
    issue_calls: &AtomicUsize,
) -> Result<(u64, [u8; 32], Vec<u8>), String> {
    InflightEnrollment::verify_request(wire)
        .map_err(|e| format!("PoP verification failed: {e}"))?;
    if req.invite_id != wire.invite_id
        || req.transaction_id != wire.transaction_id
        || req.request_digest != wire.request_digest
    {
        return Err("request data does not match PoP wire request".to_string());
    }
    if req.public_key_binding != sha256(&wire.ed_pub_der) {
        return Err(
            "public_key_binding mismatch: forged binding rejected before ledger".to_string(),
        );
    }

    let artifacts_dir = svc_dir.join("artifacts");
    let reply = svc.submit_request(*req, now_us, move |ordinal| {
        issue_calls.fetch_add(1, Ordering::SeqCst);
        let base = format!("SIMULATED_SIGNED_IDENTITY_ORDINAL_{ordinal}");
        let artifact =
            format!("{}_DIGEST_{}", base, hex_lower(&sha256(base.as_bytes()))).into_bytes();
        let digest = sha256(&artifact);
        std::fs::create_dir_all(&artifacts_dir)
            .map_err(|e| format!("create artifacts dir: {e}"))?;
        std::fs::write(artifacts_dir.join(format!("{ordinal}.bin")), &artifact)
            .map_err(|e| format!("archive artifact {ordinal}: {e}"))?;
        Ok((artifact, digest))
    })?;

    match reply {
        EnrollReplyData::Issued {
            reference_ordinal,
            result_digest,
            result_bytes,
            ..
        } => {
            if result_bytes.is_empty() || sha256(&result_bytes) != result_digest {
                return Err("issued reply digest mismatch".to_string());
            }
            Ok((reference_ordinal, result_digest, result_bytes))
        }
        EnrollReplyData::Recovered {
            reference_ordinal,
            result_digest,
            result_bytes,
            ..
        } => {
            let bytes = if result_bytes.is_empty() {
                let path = svc_dir.join(format!("artifacts/{reference_ordinal}.bin"));
                std::fs::read(&path)
                    .map_err(|e| format!("read archived artifact {}: {e}", path.display()))?
            } else {
                result_bytes
            };
            if sha256(&bytes) != result_digest {
                return Err("recovered artifact digest mismatch".to_string());
            }
            Ok((reference_ordinal, result_digest, bytes))
        }
    }
}

fn decode_hex16(hex: &str) -> Result<[u8; 16], String> {
    if hex.len() != 32 {
        return Err(format!(
            "invite_id_hex: expected 32 chars, got {}",
            hex.len()
        ));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invite_id_hex: non-hex character".to_string())?;
    }
    Ok(out)
}

/// Standard-alphabet padded base64 decoding for the client's persisted
/// `delivered_result_b64` (the client core keeps that encoding private).
fn decode_b64_std(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let val = |c: u8| -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            b'=' => Ok(0),
            _ => Err("invalid base64 character".to_string()),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let mut v: u32 = 0;
        for &c in chunk {
            v = (v << 6) | val(c)?;
        }
        out.push((v >> 16) as u8);
        if pad < 2 {
            out.push((v >> 8) as u8);
        }
        if pad < 1 {
            out.push(v as u8);
        }
    }
    Ok(out)
}

/// Client side of one enrollment attempt over a [`SimulatedChannel`]:
/// parse the link, load-or-create the persisted inflight transaction, short
/// -circuit from the persisted delivered result when present (never touches
/// the server, never consumes another success), otherwise build the signed
/// PoP request, deliver it, and persist the result before returning.
pub fn client_enroll_once(
    link_str: &str,
    client_dir: &Path,
    channel: &SimulatedChannel,
    now_us: u64,
) -> Result<Vec<u8>, String> {
    let params = InviteLinkParams::from_link(link_str)?;
    let secret32 = decode_secret_32(&params.secret_b64url)?;
    let invite_id = decode_hex16(&params.invite_id_hex)?;
    let link_id_hex = params.invite_id_hex.clone();

    let inflight = load_or_create_inflight(client_dir, invite_id, &link_id_hex, &secret32, now_us)?;
    if let Some(delivered_b64) = &inflight.delivered_result_b64 {
        // Already delivered and persisted on this device: return from the
        // local cache without any server contact or re-issuance.
        return decode_b64_std(delivered_b64);
    }

    let wire = inflight.build_request(Some(&secret32))?;
    let req = request_data_from_wire(&wire);
    let (_ordinal, digest, bytes) = channel.deliver(&req, &wire, now_us)?;
    record_delivered_result(client_dir, invite_id, &link_id_hex, &bytes, &digest)
}

#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    use super::*;
    use crate::next_p2::enroll_state_machine::{InviteMode, InviteSpec};
    use std::sync::atomic::AtomicU64;

    const NOW_US: u64 = 1_800_000_000_000_000;

    fn fresh_root(tag: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let home = std::env::var_os("HOME").expect("HOME must be set");
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = PathBuf::from(home).join(format!(
            ".boreas-enroll-sim-{}-{}-{}-{}",
            tag,
            std::process::id(),
            seq,
            nanos
        ));
        std::fs::create_dir_all(&root).expect("create temp root");
        #[cfg(unix)]
        std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .expect("chmod 0700 temp root");
        root
    }

    fn b64url_nopad(bytes: &[u8]) -> String {
        const ALPHA: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHA[((n >> 18) & 63) as usize] as char);
            out.push(ALPHA[((n >> 12) & 63) as usize] as char);
            if chunk.len() >= 2 {
                out.push(ALPHA[((n >> 6) & 63) as usize] as char);
            }
            if chunk.len() == 3 {
                out.push(ALPHA[(n & 63) as usize] as char);
            }
        }
        out
    }

    fn make_link(invite_id: [u8; 16], secret32: &[u8; 32]) -> String {
        InviteLinkParams {
            endpoint: "direct://127.0.0.1:4433/boreas-sim".to_string(),
            network_hex: hex_lower(&[0x22; 16]),
            root_pin_hex: hex_lower(&[0x11; 32]),
            invite_id_hex: hex_lower(&invite_id),
            secret_b64url: b64url_nopad(secret32),
            expires_unix: NOW_US / 1_000_000 + 3600,
        }
        .to_link()
        .expect("encode invite link")
    }

    fn make_spec(invite_id: [u8; 16], max_successes: u32) -> InviteSpec {
        InviteSpec {
            invite_id,
            mode: InviteMode::Device,
            not_before_us: NOW_US - 1_000_000,
            expires_us: NOW_US + 3_600_000_000,
            max_successes,
            max_inflight: 16,
            recovery_window_us: 600_000_000,
            prepare_window_us: 120_000_000,
            policy_epoch: 1,
        }
    }

    fn setup_server(
        root: &Path,
        invite_id: [u8; 16],
        max_successes: u32,
    ) -> (PathBuf, Arc<Mutex<PersistentInviteService>>) {
        let server_dir = root.join("server");
        let mut svc = PersistentInviteService::open(&server_dir, NOW_US).expect("open service");
        svc.create_invitation(make_spec(invite_id, max_successes), NOW_US)
            .expect("create invitation");
        (server_dir, Arc::new(Mutex::new(svc)))
    }

    fn issued_count(server: &Arc<Mutex<PersistentInviteService>>, invite_id: [u8; 16]) -> u32 {
        server
            .lock()
            .expect("svc lock")
            .counters(invite_id)
            .expect("counters")
            .0
    }

    #[test]
    fn normal_enroll_once_then_served_from_local_cache() {
        let root = fresh_root("normal");
        let invite_id = [0xA1; 16];
        let secret32 = [0x5A; 32];
        let link = make_link(invite_id, &secret32);
        let (server_dir, server) = setup_server(&root, invite_id, 2);
        let channel =
            SimulatedChannel::new(DeliveryMode::DeliverAll, server.clone(), server_dir.clone());
        let client_dir = root.join("client");

        let bytes = client_enroll_once(&link, &client_dir, &channel, NOW_US).expect("first enroll");
        assert!(!bytes.is_empty(), "artifact must be non-empty");
        assert!(
            String::from_utf8_lossy(&bytes)
                .starts_with("SIMULATED_SIGNED_IDENTITY_ORDINAL_1_DIGEST_"),
            "unexpected artifact: {}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(channel.issue_calls(), 1);
        assert_eq!(issued_count(&server, invite_id), 1);

        // The delivered result is persisted in the inflight state on disk.
        let link_id = hex_lower(&invite_id);
        let inflight = load_or_create_inflight(
            &client_dir,
            invite_id,
            &link_id,
            &secret32,
            NOW_US + 1_000_000,
        )
        .expect("reload inflight");
        assert!(
            inflight.delivered_result_b64.is_some(),
            "delivered result must be persisted"
        );

        // Second call: served purely from the local delivered cache — no
        // server contact, no new closure run, counter stays at 1.
        let cached = client_enroll_once(&link, &client_dir, &channel, NOW_US + 2_000_000)
            .expect("cached enroll");
        assert_eq!(cached, bytes);
        assert_eq!(channel.issue_calls(), 1, "cached path must not re-issue");
        assert_eq!(issued_count(&server, invite_id), 1);

        // Delivery acknowledgement still works and does not change `issued`.
        let (ordinal, _, _) = channel.last_server_response().expect("server response");
        server
            .lock()
            .expect("svc lock")
            .mark_delivered(
                invite_id,
                inflight.transaction_id,
                ordinal,
                NOW_US + 3_000_000,
            )
            .expect("mark delivered");
        let detailed = server
            .lock()
            .expect("svc lock")
            .detailed_counters(invite_id)
            .expect("detailed counters");
        assert_eq!((detailed.issued, detailed.delivered), (1, 1));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn drop_first_response_recovers_same_artifact_without_resigning() {
        let root = fresh_root("drop-first");
        let invite_id = [0xB2; 16];
        let secret32 = [0x6B; 32];
        let link = make_link(invite_id, &secret32);
        let (server_dir, server) = setup_server(&root, invite_id, 1);
        let channel = SimulatedChannel::new(
            DeliveryMode::DropFirstResponse,
            server.clone(),
            server_dir.clone(),
        );
        let client_dir = root.join("client");

        // First attempt: server commits the issuance, wire drops the reply,
        // client records nothing and sees a timeout.
        let first = client_enroll_once(&link, &client_dir, &channel, NOW_US);
        assert!(
            first.is_err(),
            "first response must be dropped, got {first:?}"
        );
        let (ordinal1, _digest1, bytes1) = channel
            .last_server_response()
            .expect("server did issue before the drop");
        assert_eq!(ordinal1, 1);
        assert_eq!(channel.issue_calls(), 1);
        assert_eq!(issued_count(&server, invite_id), 1);

        // Retry: same persisted transaction/keys, WAL recovery path returns
        // the identical ordinal and bytes. The closure must not run again.
        let retry = client_enroll_once(&link, &client_dir, &channel, NOW_US + 5_000_000)
            .expect("retry after drop");
        assert_eq!(
            retry, bytes1,
            "recovery must return the original artifact bytes"
        );
        let (ordinal2, _digest2, bytes2) = channel.last_server_response().expect("server response");
        assert_eq!(ordinal2, ordinal1);
        assert_eq!(bytes2, bytes1);
        assert_eq!(channel.issue_calls(), 1, "recovery must never re-sign");
        assert_eq!(
            issued_count(&server, invite_id),
            1,
            "recovery consumes no success unit"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn server_and_client_crash_restart_recovers_same_result() {
        let root = fresh_root("crash-restart");
        let invite_id = [0xC3; 16];
        let secret32 = [0x7C; 32];
        let link = make_link(invite_id, &secret32);
        let link_id = hex_lower(&invite_id);
        let (server_dir, server) = setup_server(&root, invite_id, 1);
        let client_dir = root.join("client");

        // Capture the client's persisted transaction identity up front.
        let tx_before =
            load_or_create_inflight(&client_dir, invite_id, &link_id, &secret32, NOW_US)
                .expect("create inflight")
                .transaction_id;

        // First issuance completes server-side, response is dropped, and the
        // delivery is never marked on either side.
        let channel = SimulatedChannel::new(
            DeliveryMode::DropFirstResponse,
            server.clone(),
            server_dir.clone(),
        );
        assert!(client_enroll_once(&link, &client_dir, &channel, NOW_US).is_err());
        let (ordinal1, _digest1, bytes1) = channel.last_server_response().expect("issued");
        drop(channel);
        drop(server); // svc dropped: simulates server crash after WAL sync

        // Client "restarts": same transaction id reloaded from disk.
        let tx_after = load_or_create_inflight(
            &client_dir,
            invite_id,
            &link_id,
            &secret32,
            NOW_US + 10_000_000,
        )
        .expect("reload inflight after crash")
        .transaction_id;
        assert_eq!(
            tx_before, tx_after,
            "client must reuse its persisted transaction"
        );

        // Server "restarts" from its WAL; the retry recovers the original
        // artifact without ever running the issuance closure on this boot.
        let svc2 = PersistentInviteService::open(&server_dir, NOW_US + 10_000_000)
            .expect("reopen service after crash");
        assert_eq!(svc2.counters(invite_id).expect("counters"), (1, 1));
        let server2 = Arc::new(Mutex::new(svc2));
        let channel2 = SimulatedChannel::new(
            DeliveryMode::DeliverAll,
            server2.clone(),
            server_dir.clone(),
        );
        let recovered = client_enroll_once(&link, &client_dir, &channel2, NOW_US + 20_000_000)
            .expect("enroll after restart");
        assert_eq!(
            recovered, bytes1,
            "post-crash recovery must be byte-identical"
        );
        let (ordinal2, _, _) = channel2.last_server_response().expect("recovered response");
        assert_eq!(ordinal2, ordinal1);
        assert_eq!(channel2.issue_calls(), 0, "recovered boot must not re-sign");
        assert_eq!(issued_count(&server2, invite_id), 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_clients_exactly_max_successes_win() {
        let root = fresh_root("concurrent");
        let invite_id = [0xD4; 16];
        let secret32 = [0x8D; 32];
        let link = make_link(invite_id, &secret32);
        let (server_dir, server) = setup_server(&root, invite_id, 3);
        let channel = Arc::new(SimulatedChannel::new(
            DeliveryMode::ConcurrentClients,
            server.clone(),
            server_dir.clone(),
        ));

        let results: Vec<Result<Vec<u8>, String>> = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for i in 0..10 {
                let channel = Arc::clone(&channel);
                let client_dir = root.join(format!("client-{i}"));
                let link = link.clone();
                handles.push(scope.spawn(move || {
                    // Identical timestamp for every thread: lock acquisition
                    // order is arbitrary, so per-thread timestamps could
                    // regress the ledger clock.
                    client_enroll_once(&link, &client_dir, &channel, NOW_US)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("worker panicked"))
                .collect()
        });

        let oks: Vec<&Vec<u8>> = results
            .iter()
            .filter_map(|r| match r {
                Ok(b) => Some(b),
                Err(_) => None,
            })
            .collect();
        let errs: Vec<&String> = results
            .iter()
            .filter_map(|r| match r {
                Ok(_) => None,
                Err(e) => Some(e),
            })
            .collect();
        assert_eq!(
            oks.len(),
            3,
            "exactly 3 winners expected, results: {results:?}"
        );
        assert_eq!(
            errs.len(),
            7,
            "exactly 7 losers expected, results: {results:?}"
        );
        assert!(oks.iter().all(|b| !b.is_empty()));
        let mut ordinals: Vec<String> = oks
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        ordinals.sort();
        // Three distinct ordinals 1,2,3 (ledger ordinals are 1-based) — no
        // duplicate issuance, none skipped.
        for (idx, artifact) in ordinals.iter().enumerate() {
            let expected = idx + 1;
            assert!(
                artifact.starts_with(&format!(
                    "SIMULATED_SIGNED_IDENTITY_ORDINAL_{expected}_DIGEST_"
                )),
                "ordinal {expected} missing from winners: {ordinals:?}"
            );
        }
        assert_eq!(channel.issue_calls(), 3);
        assert_eq!(
            issued_count(&server, invite_id),
            3,
            "issued must be exactly max_successes"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn forged_public_key_binding_and_tampered_pop_rejected_without_consuming() {
        let root = fresh_root("pop-forge");
        let invite_id = [0xE5; 16];
        let secret32 = [0x9E; 32];
        let link = make_link(invite_id, &secret32);
        let link_id = hex_lower(&invite_id);
        let (server_dir, server) = setup_server(&root, invite_id, 1);
        let channel =
            SimulatedChannel::new(DeliveryMode::DeliverAll, server.clone(), server_dir.clone());
        let client_dir = root.join("client");

        let parsed = InviteLinkParams::from_link(&link).expect("parse link");
        let secret = decode_secret_32(&parsed.secret_b64url).expect("secret");
        let inflight = load_or_create_inflight(&client_dir, invite_id, &link_id, &secret, NOW_US)
            .expect("inflight");
        let wire = inflight
            .build_request(Some(&secret32))
            .expect("build request");
        let valid_req = request_data_from_wire(&wire);

        // (a) Public-key binding swapped for an attacker's value while the
        // genuine PoP wire is replayed: rejected, ledger untouched.
        let forged_binding = EnrollRequestData {
            public_key_binding: sha256(b"attacker-controlled-ed25519-key"),
            ..valid_req
        };
        let err = channel
            .deliver(&forged_binding, &wire, NOW_US)
            .expect_err("forged binding must be rejected");
        assert!(err.contains("binding"), "unexpected error: {err}");
        assert_eq!(issued_count(&server, invite_id), 0);
        assert_eq!(channel.issue_calls(), 0);

        // (b) Tampered PoP signature: verify_request rejects before the ledger.
        let mut tampered_wire = wire.clone();
        tampered_wire.pop_ed[0] ^= 0xFF;
        let err = channel
            .deliver(&valid_req, &tampered_wire, NOW_US)
            .expect_err("tampered PoP must be rejected");
        assert!(err.contains("PoP"), "unexpected error: {err}");
        assert_eq!(issued_count(&server, invite_id), 0);
        assert_eq!(channel.issue_calls(), 0);

        // (c) Tampered wire public key with the original signatures: the
        // request digest no longer binds the keys.
        let mut tampered_key_wire = wire.clone();
        tampered_key_wire.ed_pub_der[10] ^= 0x01;
        assert!(channel
            .deliver(&valid_req, &tampered_key_wire, NOW_US)
            .is_err());
        assert_eq!(issued_count(&server, invite_id), 0);
        assert_eq!(channel.issue_calls(), 0);

        // The genuine request still succeeds exactly once afterwards.
        let (ordinal, _digest, bytes) = channel
            .deliver(&valid_req, &wire, NOW_US)
            .expect("valid enroll");
        assert_eq!(ordinal, 1);
        assert!(!bytes.is_empty());
        assert_eq!(issued_count(&server, invite_id), 1);
        assert_eq!(channel.issue_calls(), 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expired_and_revoked_invitations_reject_new_requests() {
        let root = fresh_root("expiry-revoke");
        let expired_id = [0xF6; 16];
        let revoked_id = [0xF7; 16];
        let secret32 = [0xAF; 32];
        let server_dir = root.join("server");
        let mut svc = PersistentInviteService::open(&server_dir, NOW_US).expect("open service");

        // Invitation whose expiry passes before the (monotonic) attempt time.
        let mut expired_spec = make_spec(expired_id, 1);
        expired_spec.expires_us = NOW_US + 10_000_000; // +10s
        svc.create_invitation(expired_spec, NOW_US)
            .expect("create expiring invite");
        svc.create_invitation(make_spec(revoked_id, 1), NOW_US)
            .expect("create revocable invite");
        let server = Arc::new(Mutex::new(svc));
        let channel =
            SimulatedChannel::new(DeliveryMode::DeliverAll, server.clone(), server_dir.clone());

        // Expired: attempt at +20s is past expires_us (+10s).
        let expired_link = make_link(expired_id, &secret32);
        let err = client_enroll_once(
            &expired_link,
            &root.join("client-expired"),
            &channel,
            NOW_US + 20_000_000,
        )
        .expect_err("expired invitation must reject");
        assert!(!err.is_empty());
        assert_eq!(issued_count(&server, expired_id), 0);
        assert_eq!(channel.issue_calls(), 0);

        // Revoked: close the invitation, then a fresh client must be refused.
        server
            .lock()
            .expect("svc lock")
            .revoke_invitation(revoked_id, NOW_US + 21_000_000)
            .expect("revoke invitation");
        let revoked_link = make_link(revoked_id, &secret32);
        assert!(
            client_enroll_once(
                &revoked_link,
                &root.join("client-revoked"),
                &channel,
                NOW_US + 22_000_000
            )
            .is_err(),
            "revoked invitation must reject new requests"
        );
        assert_eq!(issued_count(&server, revoked_id), 0);
        assert_eq!(
            channel.issue_calls(),
            0,
            "neither rejection may run the issuance closure"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}