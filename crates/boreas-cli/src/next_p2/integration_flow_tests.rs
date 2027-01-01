#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Cross-module integration tests wiring the independent P2/P3/P5 islands together.
//! (Module declared once on the local integration branch; never touches P1 files.)

use super::enroll_client_core::{
    clear_inflight, load_or_create_inflight, record_delivered_result,
    InflightEnrollment,
};
use super::enroll_state_machine::{
    EnrollReplyData, EnrollRequestData, InviteMode, InviteSpec, PersistentInviteService,
};
use crate::next_p3::group_session_core::{GroupId, GroupSessionTable};
use super::invite_link::InviteLinkParams;
use super::revocation_hold::{
    clear_hold_if_satisfied, save_hold, HoldKind, LocalIdentityView, RevocationHold,
};
use super::session_revoke_registry::{
    RevokeSelector, SessionRegistration, SessionRevokeRegistry,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let home = std::env::var_os("HOME").expect("HOME");
    let base = std::path::PathBuf::from(home).join(format!(".boreas-xmod-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let _ = std::fs::set_permissions(
        &base,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    );
    let dir = base.join(format!("{}-{}", tag, super::enroll_client_core::sha256(&std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos().to_be_bytes())[0..6].iter().map(|b| format!("{b:02x}")).collect::<String>()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    dir
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn end_to_end_invite_crash_recovery_client_server_artifacts_roundtrip() {
    let root = temp_dir("invite-xmod");
    let now_us = 1_800_000_000_000_000u64;
    let invite_id = [0x42; 16];
    let secret32 = [0x77; 32];
    let pin_hex = hex_lower(&[0x11; 32]);
    let net_hex = hex_lower(&[0x22; 16]);

    // 1. Admin constructs a link; link secret never appears before '#'.
    let link = InviteLinkParams {
        endpoint: "wss://core.example.com/rnd-path".to_owned(),
        network_hex: net_hex.clone(),
        root_pin_hex: pin_hex.clone(),
        invite_id_hex: hex_lower(&invite_id),
        secret_b64url: b64url(&secret32),
        expires_unix: 1_900_000_000,
    }
    .to_link()
    .expect("encode link");

    // 2. Client parses link and creates persistent inflight state (survives restart).
    let parsed = InviteLinkParams::from_link(&link).expect("parse link");
    assert_eq!(parsed.endpoint, "wss://core.example.com/rnd-path");
    let secret_b64url = parsed.secret_b64url.clone();
    let s_dec = decode_b64url(&secret_b64url);
    assert_eq!(s_dec, secret32.to_vec());
    let id_hex = parsed.invite_id_hex.clone();

    let client_state_dir = root.join("client-state");
    let inflight = load_or_create_inflight(&client_state_dir, invite_id, &id_hex, &secret32, now_us).unwrap();
    let wire = inflight.build_request(Some(&secret32)).unwrap();
    InflightEnrollment::verify_request(&wire).expect("PoP verify");

    // 3. Server persistent invite service with max_successes = 1.
    let server_dir = root.join("server-invites");
    let mut svc = PersistentInviteService::open(&server_dir, now_us).unwrap();
    svc.create_invitation(InviteSpec {
        invite_id,
        mode: InviteMode::Device,
        not_before_us: now_us - 1,
        expires_us: now_us + 3600 * 1_000_000,
        max_successes: 1,
        max_inflight: 4,
        recovery_window_us: 600 * 1_000_000,
        prepare_window_us: 120 * 1_000_000,
        policy_epoch: 1,
    }, now_us).unwrap();

    let closure_calls = Arc::new(AtomicUsize::new(0));
    let c1 = closure_calls.clone();
    let s_dir_for_closure = server_dir.clone();
    // Simulate issuance and persist artifact bytes by ordinal (wiring what the ledger leaves to caller).
    let issue1 = move |ordinal: u64| -> Result<(Vec<u8>, [u8; 32]), String> {
        c1.fetch_add(1, Ordering::SeqCst);
        let artifact = format!("signed-minimal-edge-document-for-ordinal-{ordinal}").into_bytes();
        let adir = s_dir_for_closure.join("artifacts");
        std::fs::create_dir_all(&adir).map_err(|e| e.to_string())?;
        std::fs::write(adir.join(format!("{ordinal}.bin")), &artifact).map_err(|e| e.to_string())?;
        let d = sha256_of(&artifact);
        Ok((artifact, d))
    };

    let req1 = EnrollRequestData {
        invite_id,
        transaction_id: inflight.transaction_id,
        request_digest: wire.request_digest,
        public_key_binding: sha256_of(&wire.mldsa_pub_der),
    };
    let reply1 = svc.submit_request(req1, now_us, issue1).expect("first issuance");
    let (ordinal1, bytes1, digest1) = match reply1 {
        EnrollReplyData::Issued { reference_ordinal, result_digest, result_bytes, .. } => (reference_ordinal, result_bytes, result_digest),
        _ => panic!("expected fresh Issued"),
    };
    assert_eq!(closure_calls.load(Ordering::SeqCst), 1);
    // Client persists delivered result before any network ack assumption.
    record_delivered_result(&client_state_dir, invite_id, &id_hex, &bytes1, &digest1).unwrap();

    // 4. Simulate crash of server AND client BEFORE server marks delivered.
    let orig_tx = inflight.transaction_id;
    let orig_seed = inflight.mldsa_seed;
    drop(svc);
    drop(inflight);

    // Client restarts: must get SAME transaction_id and same key seeds!
    let reopened_client = load_or_create_inflight(&client_state_dir, invite_id, &id_hex, &secret32, now_us + 10_000_000).unwrap();
    assert_eq!(reopened_client.transaction_id, orig_tx);
    assert_eq!(reopened_client.mldsa_seed, orig_seed);

    // Server restarts from WAL: counter and recover binding preserved!
    let mut reopened_svc = PersistentInviteService::open(&server_dir, now_us + 10_000_000).unwrap();
    let c2 = closure_calls.clone();
    let reply2 = reopened_svc.submit_request(req1, now_us + 10_000_000, move |_| {
        c2.fetch_add(1, Ordering::SeqCst);
        Err("MUST NOT REISSUE".into())
    }).expect("recover existing issuance");
    let (ordinal2, _reply_bytes2, digest2) = match reply2 {
        EnrollReplyData::Recovered { reference_ordinal, result_digest, .. } => (reference_ordinal, Vec::new(), result_digest),
        EnrollReplyData::Issued { reference_ordinal, result_digest, result_bytes, .. } => (reference_ordinal, result_bytes, result_digest),
    };
    assert_eq!(ordinal1, ordinal2);
    assert_eq!(digest1, digest2);
    assert_eq!(closure_calls.load(Ordering::SeqCst), 1, "must never re-run issuance closure on recovery");
    // Orchestrator-side durable artifact store returns the persisted artifact bytes to send back to client.
    let recovered_artifact = std::fs::read(server_dir.join(format!("artifacts/{ordinal2}.bin"))).unwrap();
    assert_eq!(recovered_artifact, bytes1);
    assert_eq!(sha256_of(&recovered_artifact), digest2);

    // 5. Another device cannot steal the exhausted invitation with a different tx.
    let other_tx = [0x99; 16];
    let other_d = [0x55; 32];
    let req_other = EnrollRequestData {
        invite_id,
        transaction_id: other_tx,
        request_digest: other_d,
        public_key_binding: [0x66; 32],
    };
    assert!(reopened_svc.submit_request(req_other, now_us + 20_000_000, |_| {
        Ok((b"should-not-sign".to_vec(), [0x11; 32]))
    }).is_err(), "exhausted single-use invite must refuse different device");

    // Cleanup client inflight after delivering config.
    clear_inflight(&client_state_dir, &id_hex).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn group_sessions_revoke_registry_and_hold_rules_align() {
    // 3 instances of group G1 + 1 independent device 99.
    let mut table = GroupSessionTable::new();
    let g1 = GroupId([0xA1; 16]);
    let pool: Vec<std::net::Ipv4Addr> = (10..=20).map(|i| std::net::Ipv4Addr::new(10, 20, 50, i)).collect();
    let s1 = table.admit(g1, None, None, &pool, 100).unwrap();
    let s2 = table.admit(g1, None, None, &pool, 101).unwrap();
    let s3 = table.admit(g1, None, None, &pool, 102).unwrap();
    assert_ne!(s1.address, s2.address);
    assert_ne!(s2.address, s3.address);

    let reg = SessionRevokeRegistry::new();
    let mk = |sid: [u8; 16], dev: Option<u16>, grp: Option<[u8; 16]>| SessionRegistration {
        session_id: sid, device_id: dev, identity_generation: 1, group_id: grp, group_generation: 1,
    };
    let (h1, _g1) = reg.register(mk(s1.session_id.0, None, Some(g1.0))).unwrap();
    let (h2, _g2) = reg.register(mk(s2.session_id.0, None, Some(g1.0))).unwrap();
    let (h3, _g3) = reg.register(mk(s3.session_id.0, None, Some(g1.0))).unwrap();
    let (h_dev, _gd) = reg.register(mk([0xFF; 16], Some(99), None)).unwrap();

    // Single session revoke: only s2 stops.
    assert_eq!(reg.revoke_matching(&RevokeSelector::Session(s2.session_id.0)).unwrap(), 1);
    assert!(!h1.halt.load(Ordering::SeqCst));
    assert!(h2.halt.load(Ordering::SeqCst));
    table.remove_session(&s2.session_id).unwrap();

    // Group revoke: remaining s1 and s3 stop, independent device 99 stays up!
    assert_eq!(reg.revoke_matching(&RevokeSelector::Group { group_id: g1.0, generation: 1 }).unwrap(), 2);
    assert!(h1.halt.load(Ordering::SeqCst) && h3.halt.load(Ordering::SeqCst));
    assert!(!h_dev.halt.load(Ordering::SeqCst), "independent device must NOT be halted by group revoke");
    table.revoke_group(g1);
    assert_eq!(table.len(), 0);

    // RevokeAccess hold rule cross-check with hold module.
    let hdir = temp_dir("hold-xmod");
    let hold = RevocationHold {
        kind: HoldKind::RevokeAccess,
        device_id: 99,
        identity_generation: 1,
        revoked_access_epoch: 5,
        event_digest: [0x12; 32],
        recorded_at_us: 1000,
        identity_public_key_hash: [0x34; 32],
    };
    save_hold(&hdir, &hold).unwrap();
    let stale_view = LocalIdentityView {
        device_id: 99, identity_generation: 1, access_epoch: 5,
        references_revocation_digest: None, identity_public_key_hash: [0x34; 32],
    };
    assert!(clear_hold_if_satisfied(&hdir, &stale_view).is_err());
    let ok_view = LocalIdentityView {
        access_epoch: 6, references_revocation_digest: Some([0x12; 32]), ..stale_view
    };
    assert!(clear_hold_if_satisfied(&hdir, &ok_view).unwrap());
    let _ = std::fs::remove_dir_all(&hdir);
}

fn b64url(b: &[u8]) -> String {
    use base64_impl::*;
    encode_url(b)
}
fn decode_b64url(s: &str) -> Vec<u8> {
    base64_impl::decode_url(s).unwrap()
}
fn sha256_of(b: &[u8]) -> [u8; 32] {
    super::enroll_client_core::sha256(b)
}

mod base64_impl {
    pub fn encode_url(bytes: &[u8]) -> String {
        const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHA[((n >> 18) & 63) as usize] as char);
            out.push(ALPHA[((n >> 12) & 63) as usize] as char);
            if chunk.len() >= 2 { out.push(ALPHA[((n >> 6) & 63) as usize] as char); }
            if chunk.len() == 3 { out.push(ALPHA[(n & 63) as usize] as char); }
        }
        out
    }
    pub fn decode_url(s: &str) -> Result<Vec<u8>, String> {
        let mut vals = Vec::new();
        for c in s.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err("bad b64".into()),
            };
            vals.push(v as u32);
        }
        let mut out = Vec::new();
        for chunk in vals.chunks(4) {
            if chunk.len() == 4 {
                let n = (chunk[0]<<18)|(chunk[1]<<12)|(chunk[2]<<6)|chunk[3];
                out.push((n >> 16) as u8); out.push((n >> 8) as u8); out.push(n as u8);
            } else if chunk.len() == 3 {
                let n = (chunk[0]<<18)|(chunk[1]<<12)|(chunk[2]<<6);
                out.push((n >> 16) as u8); out.push((n >> 8) as u8);
            } else if chunk.len() == 2 {
                let n = (chunk[0]<<18)|(chunk[1]<<12);
                out.push((n >> 16) as u8);
            } else { return Err("bad b64 len".into()); }
        }
        Ok(out)
    }
}

#[test]
fn revocation_hold_blocks_edge_startup_until_reauthorized() {
    // Directly exercise the exact rule used by run_path startup gate.
    let dir = temp_dir("runpath-hold");
    let sdir = dir.join("edge-hold");
    let hold = RevocationHold {
        kind: HoldKind::RevokeAccess,
        device_id: 42,
        identity_generation: 1,
        revoked_access_epoch: 3,
        event_digest: [0x99; 32],
        recorded_at_us: 1_000_000,
        identity_public_key_hash: [0x88; 32],
    };
    super::revocation_hold::save_hold(&sdir, &hold).unwrap();

    // Old credentials (access_epoch == 3, no revocation reference) must NOT clear hold.
    let old_view = LocalIdentityView {
        device_id: 42, identity_generation: 1, access_epoch: 3,
        references_revocation_digest: None, identity_public_key_hash: [0x88; 32],
    };
    assert!(clear_hold_if_satisfied(&sdir, &old_view).is_err());
    assert!(super::revocation_hold::load_hold(&sdir).unwrap().is_some());

    // Credentials from before the revocation (access_epoch = 2) also must NOT clear it.
    let pre_view = LocalIdentityView { access_epoch: 2, ..old_view };
    assert!(clear_hold_if_satisfied(&sdir, &pre_view).is_err());

    // Explicit re-authorization (higher epoch + revocation reference) unlocks.
    let reauth_view = LocalIdentityView {
        access_epoch: 4, references_revocation_digest: Some([0x99; 32]), ..old_view
    };
    assert!(clear_hold_if_satisfied(&sdir, &reauth_view).unwrap());
    assert!(super::revocation_hold::load_hold(&sdir).unwrap().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}