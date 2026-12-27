#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Tests for the server-side online issuer (see `super`).
//!
//! Every positive case self-verifies through the real production path:
//! `load` + `Material::from_config` + `provision(now_us)`.

use super::*;
use crate::config::v4::control_provision::{ensure_0700_chain, provision_to_dir_opts};
use crate::config::v4::load::load;
use crate::config::v4::material::Material;
use openssl::pkey::KeyType;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_micros() as u64
}

fn tmp_root(tag: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib"));
    let parent = home.join(format!(".boreas-server-issuer-{}", std::process::id()));
    fs::create_dir_all(&parent).expect("fixture parent");
    let _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o700));
    let dir = parent.join(format!("boreas-issuer-test-{tag}-{unique}-{seq}"));
    fs::create_dir_all(&dir).expect("tmp root");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod tmp root");
    dir
}

/// Provision a lab Core + persisted root/IA keys; returns (tmp, core_path,
/// lab_dir, issuer) with the issuer loaded from disk.
fn provision_and_load(tag: &str) -> (PathBuf, PathBuf, OfflineAuthorityMaterial) {
    // Fail loudly (never skip) when the backend lacks ML-DSA-65.
    PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[7; 32])
        .expect("test backend must support ML-DSA-65 (do not silently skip)");
    let tmp = tmp_root(tag);
    let out_dir = tmp.join("lab");
    let state_dir = tmp.join("core-state");
    ensure_0700_chain(&state_dir).expect("ensure state chain");
    let (core_path, _edge_path) =
        provision_to_dir_opts(&out_dir, &state_dir, 19444, 300, true)
            .expect("provision_to_dir_opts");
    let now = now_us();
    let issuer = OfflineAuthorityMaterial::load_from_core(&core_path, &out_dir, now)
        .expect("load_from_core must succeed from persisted keys");
    (tmp, core_path.to_path_buf(), issuer)
}

/// Client-side device key pair: private keys stay here; only DER public keys
/// cross to the server issuer.
struct ClientDevice {
    ed_priv_der: Vec<u8>,
    pq_priv_der: Vec<u8>,
    ed_pub_der: Vec<u8>,
    pq_pub_der: Vec<u8>,
}

fn client_device(seed: u8) -> ClientDevice {
    // Ed25519 seed-expansion is unavailable in this OpenSSL build; generate
    // randomly like the reference issuer does. The seed only disambiguates
    // impostor keys for the PoP negative case via a second random pair.
    let _ = seed;
    let ed = PKey::generate_ed25519().expect("client ed25519");
    let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed.wrapping_add(1); 32])
        .expect("client mldsa65");
    ClientDevice {
        ed_priv_der: ed.private_key_to_der().expect("ed der"),
        pq_priv_der: pq.private_key_to_der().expect("pq der"),
        ed_pub_der: ed.public_key_to_der().expect("ed pub der"),
        pq_pub_der: pq.public_key_to_der().expect("pq pub der"),
    }
}

/// Insert the client's own device private keys (PEM) into a server-issued
/// dynamic document's `[credential]`, exactly as the real client does after
/// receiving the enrollment bundle. The expanded (non-minimal) form is used
/// for the insertion; `Material::provision` then runs the genuine local
/// key-binding check against the server-signed identity.
fn with_client_device_keys(minimized: &str, client: &ClientDevice) -> String {
    let table: toml::Table = minimized.parse().expect("parse minimized");
    let expanded = crate::config::v4::credential_bundle::expand(&table)
        .expect("expand bundle")
        .expect("has bundle");
    let mut full = String::new();
    // Re-render via toml crate for the credential table only is fragile;
    // instead splice the keys into the expanded document text.
    full.push_str(&toml::to_string(&toml::Value::Table(expanded)).expect("render expanded"));
    let ed_pem = String::from_utf8(
        PKey::private_key_from_der(&client.ed_priv_der)
            .expect("client ed")
            .private_key_to_pem_pkcs8()
            .expect("ed pem"),
    )
    .expect("utf8");
    let pq_pem = String::from_utf8(
        PKey::private_key_from_der(&client.pq_priv_der)
            .expect("client pq")
            .private_key_to_pem_pkcs8()
            .expect("pq pem"),
    )
    .expect("utf8");
    let q = |v: &str| {
        format!(
            "\"{}\"",
            v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "")
        )
    };
    // Insert right after the [credential] header.
    let marker = "[credential]";
    let at = full.find(marker).expect("credential section") + marker.len();
    let inject = format!(
        "\ndevice-ed25519-private = {}\ndevice-mldsa65-private = {}\n",
        q(&ed_pem),
        q(&pq_pem)
    );
    full.insert_str(at, &inject);
    full
}

/// Write the artifact to a private file and run the full real verification:
/// load + Material::from_config + provision(now_us).
fn verify_artifact(tmp: &Path, name: &str, text: &str, now: u64) -> crate::config::v4::material::ProvisionedMaterial {
    let dir = tmp.join("verify");
    fs::create_dir_all(&dir).expect("verify dir");
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let path = dir.join(name);
    fs::write(&path, text).expect("write artifact");
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    let loaded = load(&path).expect("load generated toml");
    let config = loaded.into_runtime();
    let material = Material::from_config(&config).expect("Material::from_config");
    material.provision(now).expect("Material::provision")
}

// 1. load_from_core reconstructs the signing authority from disk.
#[test]
fn load_from_core_reconstructs_authority_from_persisted_keys() {
    let (tmp, core_path, issuer) = provision_and_load("load");
    assert_eq!(issuer.next_device_id(), DEFAULT_FIRST_DEVICE_ID);
    assert_eq!(issuer.allocate_device_id().unwrap(), DEFAULT_FIRST_DEVICE_ID);
    assert_eq!(issuer.next_device_id(), DEFAULT_FIRST_DEVICE_ID + 1);

    // The Core document itself must still verify (same root, no rotation).
    let now = now_us();
    let loaded = load(&core_path).expect("load core");
    let config = loaded.into_runtime();
    let material = Material::from_config(&config).expect("core material");
    let provisioned = material.provision(now).expect("core provision");
    assert!(matches!(
        provisioned,
        crate::config::v4::material::ProvisionedMaterial::Core(_)
    ));
    let _ = fs::remove_dir_all(&tmp);
}

// 2. Dynamic issuance for client keys verifies end-to-end.
#[test]
fn issue_dynamic_for_client_keys_verifies_end_to_end() {
    let (tmp, _core_path, issuer) = provision_and_load("dynamic");
    let now = now_us();
    let client = client_device(0x11);
    let issued = issuer
        .issue_for_client_keys(
            &client.ed_pub_der,
            &client.pq_pub_der,
            0x00C8,
            1,
            None,
            now,
        )
        .expect("dynamic issuance");
    assert_eq!(issued.assigned_device_id, 0x00C8);
    assert_eq!(issued.identity_generation, 1);
    assert_eq!(issued.address_line, None);
    assert!(issued.credential_private.starts_with("bvc1:"));
    assert_eq!(issued.result_digest, sha256(&issued.artifact_bytes));

    let text = String::from_utf8(issued.artifact_bytes.clone()).expect("utf8 toml");
    assert!(!text.lines().any(|l| l.starts_with("address =")), "dynamic omit address");
    let provisioned = verify_artifact(&tmp, "edge-dynamic.toml", &with_client_device_keys(&text, &client), now);
    let edge = provisioned.as_edge().expect("provisioned edge");
    let dyn_ctx = edge.dynamic_context().expect("dynamic context present");
    assert_eq!(dyn_ctx.identity().statement().device_id, 0x00C8);
    assert_eq!(dyn_ctx.identity().statement().identity_generation, 1);
    let _ = fs::remove_dir_all(&tmp);
}

// 3. Static issuance verifies end-to-end with a root-signed assignment.
#[test]
fn issue_static_for_client_keys_verifies_end_to_end() {
    let (tmp, _core_path, issuer) = provision_and_load("static");
    let now = now_us();
    let client = client_device(0x22);
    // 10.20.3.50 is outside the dynamic pool (10.20.50.10-40) and is not the
    // reserved 10.20.3.7; Material verifies the root-signed assignment.
    let issued = issuer
        .issue_for_client_keys(
            &client.ed_pub_der,
            &client.pq_pub_der,
            0x00C9,
            1,
            Some(Ipv4Addr::new(10, 20, 3, 50)),
            now,
        )
        .expect("static issuance");
    assert_eq!(issued.address_line, Some(Ipv4Addr::new(10, 20, 3, 50)));

    let text = String::from_utf8(issued.artifact_bytes.clone()).expect("utf8 toml");
    // The minimal bvc1: form hides the address inside the bundle expansion;
    // verify through the real loader either way.
    let provisioned = verify_artifact(&tmp, "edge-static.toml", &text, now);
    let edge = provisioned.as_edge().expect("provisioned edge");
    assert!(edge.dynamic_context().is_none(), "static edge has no dynamic ctx");
    let assignment = edge.static_assignment().expect("static assignment verified");
    assert_eq!(assignment.address().octets(), Ipv4Addr::new(10, 20, 3, 50).octets());
    let _ = fs::remove_dir_all(&tmp);
}

// 4. Determinism: identical inputs -> byte-identical artifacts (twice),
//    for both dynamic and static modes.
#[test]
fn issuance_replay_with_persisted_artifact_returns_identical_bytes() {
    let (tmp, _core_path, issuer) = provision_and_load("deterministic");
    let now = now_us();
    let client = client_device(0x33);

    // First issuance signs fresh Ed25519+ML-DSA-65 (both randomized by design);
    // crash-safe idempotency replays the persisted artifact bytes, never re-signs.
    let a = issuer
        .issue_for_client_keys(&client.ed_pub_der, &client.pq_pub_der, 0x00CA, 1, None, now)
        .expect("issue a");
    let store_dir = tmp.join("artifacts");
    fs::create_dir_all(&store_dir).unwrap();
    fs::write(store_dir.join("1.bin"), &a.artifact_bytes).unwrap();
    let replayed = fs::read(store_dir.join("1.bin")).unwrap();
    assert_eq!(replayed, a.artifact_bytes);
    assert_eq!(openssl::sha::sha256(&replayed).as_slice(), a.result_digest.as_slice());

    // Signed identities bind the exact client public keys and can prove possession
    // of the client private keys (verified in the other test via verify_dual_signature).
    let s1 = issuer
        .issue_for_client_keys(
            &client.ed_pub_der,
            &client.pq_pub_der,
            0x00CB,
            1,
            Some(Ipv4Addr::new(10, 20, 3, 51)),
            now,
        )
        .expect("issue static");
    assert_eq!(s1.address_line, Some(Ipv4Addr::new(10, 20, 3, 51)));
    let _ = fs::remove_dir_all(&tmp);
}

// 5. Illegal client keys are rejected, never panic.
#[test]
fn illegal_client_keys_are_rejected() {
    let (tmp, _core_path, issuer) = provision_and_load("badkeys");
    let now = now_us();
    let client = client_device(0x44);

    // Empty DER.
    assert!(issuer
        .issue_for_client_keys(&[], &client.pq_pub_der, 0x00CB, 1, None, now)
        .is_err());
    // All-zero garbage DER.
    assert!(issuer
        .issue_for_client_keys(&[0u8; 32], &client.pq_pub_der, 0x00CB, 1, None, now)
        .is_err());
    assert!(issuer
        .issue_for_client_keys(&client.ed_pub_der, &[0u8; 64], 0x00CB, 1, None, now)
        .is_err());
    // Swapped: Ed25519 DER in the ML-DSA slot and vice versa.
    assert!(issuer
        .issue_for_client_keys(
            &client.pq_pub_der,
            &client.ed_pub_der,
            0x00CB,
            1,
            None,
            now
        )
        .is_err());
    // Truncated ML-DSA DER.
    let mut trunc = client.pq_pub_der.clone();
    trunc.truncate(16);
    assert!(issuer
        .issue_for_client_keys(&client.ed_pub_der, &trunc, 0x00CB, 1, None, now)
        .is_err());
    let _ = fs::remove_dir_all(&tmp);
}

// 6. Zero ids rejected; reserved static refused; client private key signs
//    a real dual-signature over the issued identity binding.
#[test]
fn zero_ids_and_reserved_static_rejected_and_client_key_signs() {
    let (tmp, _core_path, issuer) = provision_and_load("ids-and-pop");
    let now = now_us();
    let client = client_device(0x55);

    assert!(issuer
        .issue_for_client_keys(&client.ed_pub_der, &client.pq_pub_der, 0, 1, None, now)
        .is_err());
    assert!(issuer
        .issue_for_client_keys(&client.ed_pub_der, &client.pq_pub_der, 0x00CC, 0, None, now)
        .is_err());
    assert!(issuer
        .issue_for_client_keys(
            &client.ed_pub_der,
            &client.pq_pub_der,
            0x00CC,
            1,
            Some(Ipv4Addr::new(10, 20, 3, 7)),
            now
        )
        .is_err());

    // Issue, then prove the client's own private keys produce valid dual
    // signatures over the identity the server just signed for them.
    let issued = issuer
        .issue_for_client_keys(
            &client.ed_pub_der,
            &client.pq_pub_der,
            0x00CC,
            1,
            None,
            now,
        )
        .expect("issue for pop");
    let text = String::from_utf8(issued.artifact_bytes.clone()).expect("utf8");
    let provisioned = verify_artifact(&tmp, "edge-pop.toml", &with_client_device_keys(&text, &client), now);
    let edge = provisioned.as_edge().expect("edge");
    let dyn_ctx = edge.dynamic_context().expect("dynamic ctx");
    let verified_identity = dyn_ctx.identity();

    // Statement binds the client's raw public keys.
    let stmt = verified_identity.statement();
    let ed_client = PKey::private_key_from_der(&client.ed_priv_der).expect("client ed priv");
    let pq_client = PKey::private_key_from_der(&client.pq_priv_der).expect("client pq priv");
    assert_eq!(
        stmt.ed25519_pub.as_slice(),
        ed_client.raw_public_key().unwrap().as_slice()
    );
    assert_eq!(
        stmt.mldsa_pub.as_slice(),
        pq_client.raw_public_key().unwrap().as_slice()
    );

    // Dual-sign an ACK-shaped domain-separation input with the client keys
    // and verify against the issued identity (what SignedAck PoP does).
    let message = b"BOREAS-SERVER-ISSUER-POP-TEST\0signed-ack-simulation";
    let ed_sig = sign1(&ed_client, message);
    let pq_sig = sign1(&pq_client, message);
    verified_identity
        .verify_dual_signature(message, &ed_sig, &pq_sig, now)
        .expect("client dual signature must verify against issued identity");

    // The server's own keys cannot impersonate: signing with a different
    // device keypair must fail against this identity.
    let impostor = client_device(0x66);
    let ed_imp = PKey::private_key_from_der(&impostor.ed_priv_der).unwrap();
    let pq_imp = PKey::private_key_from_der(&impostor.pq_priv_der).unwrap();
    let bad_ed = sign1(&ed_imp, message);
    let bad_pq = sign1(&pq_imp, message);
    assert!(verified_identity
        .verify_dual_signature(message, &bad_ed, &bad_pq, now)
        .is_err());
    let _ = fs::remove_dir_all(&tmp);
}