#![allow(dead_code, unreachable_code, unused_variables, unused_imports, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::needless_borrow, clippy::too_many_arguments, clippy::type_complexity)]

//! Server-side invitation coordination: a durable private secret store plus
//! the request-handling loop that binds PoP verification to the persistent
//! invitation ledger.
//!
//! The coordinator owns two durable stores under one state directory:
//!
//! * `ledger/` — the [`PersistentInviteService`] write-ahead-logged policy /
//!   operation history (`policies.bin` + `ops.log`).
//! * `invite-secrets.bin` — the private secret library written by
//!   [`InviteSecretStore`], recording for every invitation id the 32-byte
//!   secret used to establish the encrypted channel, the endpoint string,
//!   its expiry (unix seconds), and a revoked flag.
//! * `artifacts/<ordinal>.bin` — the exact signed artifact bytes for every
//!   issuance ordinal, so a lost first response can be replayed byte-for-byte
//!   after a restart without re-running the signer.
//!
//! Request handling is deliberately ordered: proof-of-possession is verified
//! (dual Ed25519 / ML-DSA-65 signatures plus the request-digest binding)
//! *before* the ledger is touched, so a forged request can never consume an
//! issuance slot. Only after PoP passes does the ledger claim / propose /
//! commit run, with the caller-supplied signer producing the artifact bytes
//! inside the ledger's issuance closure; those bytes are persisted under the
//! issuance ordinal before the reply is returned. A retry of the same
//! transaction hits the ledger's recovery path and the persisted artifact is
//! read back and digest-checked instead of re-signing.
//!
//! Error tuples returned by [`ServerInviteCoordinator::handle_enroll_request`]
//! use fixed, short, secret-free codes only; internal error text and secret
//! material never reach the wire-facing `error_code`.

#[allow(unused_imports)]
use std::io::Read;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::atomic_store::PrivateStateDir;
use super::enroll_client_core::{sha256, EnrollRequestWire, InflightEnrollment};
use super::enroll_state_machine::{
    EnrollReplyData, EnrollRequestData, InviteMode, InviteSpec, PersistentInviteService,
};
use super::invite_link::InviteLinkParams;

/// File name of the secret library inside the coordinator state directory.
const SECRETS_FILE: &str = "invite-secrets.bin";
/// Subdirectory of the coordinator state directory holding ledger files.
const LEDGER_DIR: &str = "ledger";
/// Subdirectory holding issued artifact bytes, one file per ordinal.
const ARTIFACTS_DIR: &str = "artifacts";

/// Magic header of `invite-secrets.bin` (format `BISS1`).
const SECRETS_MAGIC: &[u8; 5] = b"BISS1";
/// Trailing SHA-256 checksum length of the secrets file body.
const CHECKSUM_LEN: usize = 32;
/// Upper bound accepted for a single endpoint string in the secrets file.
const MAX_ENDPOINT_LEN: usize = 512;
/// Upper bound on secrets-file size accepted on open (generous sanity cap;
/// each record is at most ~600 bytes and the ledger caps invitations at 1024).
const MAX_SECRETS_BYTES: usize = 4 * 1024 * 1024;

/// Fixed ledger windows used for every invitation created through the
/// coordinator: a 24h recovery window (the protocol maximum) and a 10-minute
/// prepare window (the ledger maximum). Callers of `create_invitation` pick
/// only the endpoint, mode, success budget and TTL.
const RECOVERY_WINDOW_US: u64 = 24 * 60 * 60 * 1_000_000;
const PREPARE_WINDOW_US: u64 = 10 * 60 * 1_000_000;
/// `max_inflight` used for every invitation created through the coordinator.
const MAX_INFLIGHT: u16 = 4;
/// Policy epoch stamped on every invitation created through the coordinator.
const POLICY_EPOCH: u64 = 1;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Unpadded base64url encoding (the alphabet `invite_link` accepts for the
/// link secret). Written out here because `invite_link` exposes only the
/// decoder.
fn b64url_encode(data: &[u8]) -> String {
    const ALPHA: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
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

/// Fill `buf` from the OS RNG (OpenSSL when linked, `/dev/urandom` otherwise).
fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(feature = "openssl-inner-tls")]
    {
        openssl::rand::rand_bytes(buf).map_err(|e| format!("OS RNG failed: {e}"))
    }
    #[cfg(not(feature = "openssl-inner-tls"))]
    {
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
        f.read_exact(buf)
            .map_err(|e| format!("failed to read /dev/urandom: {e}"))
    }
}

/// Constant-time equality for fixed-size byte arrays (secret-proof compare).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc: u8 = 0;
    for i in 0..a.len() {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

// ---------------------------------------------------------------------------
// InviteSecretStore
// ---------------------------------------------------------------------------

/// Local private secret library: one entry per invitation id holding the
/// 32-byte channel secret, the endpoint string, the expiry (unix seconds)
/// and a revoked flag.
///
/// The store lives in `invite-secrets.bin` inside a `0700` private directory
/// with the file itself at `0600`. Every mutation persists immediately via
/// an atomic write (temp file + fsync + rename + directory fsync), so the
/// library survives restarts without loss. On-disk format:
///
/// ```text
/// "BISS1" || u32 BE record_count ||
///   per record: invite_id(16) || secret32(32) || u16 BE endpoint_len ||
///               endpoint || u64 BE expires_unix || revoked(1: 0|1)
/// || SHA-256(all preceding bytes)
/// ```
///
/// The trailing checksum makes a torn or tampered file fail closed on open
/// instead of silently yielding wrong secrets.
pub struct InviteSecretStore {
    path: PathBuf,
    dir: PrivateStateDir,
    secrets: BTreeMap<[u8; 16], ([u8; 32], String, u64, bool)>,
}

impl InviteSecretStore {
    /// Open (or initialize) the secret library stored in `dir`.
    ///
    /// `dir` is created `0700` when missing and tightened/verified when
    /// present. A missing `invite-secrets.bin` starts an empty library and is
    /// created `0600` immediately so the permission contract holds from the
    /// first open, even before the first invitation.
    pub fn open(dir: &Path) -> Result<Self, String> {
        let private_dir = PrivateStateDir::open(dir)?;
        let path = private_dir.path().join(SECRETS_FILE);
        let body = private_dir.read(SECRETS_FILE, MAX_SECRETS_BYTES)?;
        let secrets = match body {
            Some(bytes) => decode_secrets_file(&bytes)?,
            None => {
                let store = Self {
                    path,
                    dir: private_dir,
                    secrets: BTreeMap::new(),
                };
                store.save_to_disk()?;
                return Ok(store);
            }
        };
        Ok(Self {
            path,
            dir: private_dir,
            secrets,
        })
    }

    /// Insert (or replace) the secret record for `invite_id` and persist the
    /// library atomically before returning.
    ///
    /// Re-inserting an existing id overwrites its secret, endpoint and expiry
    /// and clears the revoked flag on the new record (a fresh invitation
    /// record). The caller is responsible for never reusing an invitation id
    /// with a different secret in practice.
    pub fn insert(
        &mut self,
        invite_id: [u8; 16],
        secret32: [u8; 32],
        endpoint: String,
        expires_unix: u64,
    ) -> Result<(), String> {
        if endpoint.len() > MAX_ENDPOINT_LEN {
            return Err("endpoint exceeds maximum length for secret store".to_string());
        }
        self.secrets
            .insert(invite_id, (secret32, endpoint, expires_unix, false));
        self.save_to_disk()
    }

    /// Return the 32-byte channel secret for `invite_id`, if known.
    ///
    /// Revoked entries still return their secret here: revocation is enforced
    /// by the ledger (and surfaced via [`InviteSecretStore::list_entries`]),
    /// while the stored bytes may still be needed for auditing. Callers that
    /// establish channels must check the revoked flag / ledger state.
    pub fn get_secret(&self, invite_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.secrets.get(invite_id).map(|(secret, _, _, _)| *secret)
    }

    /// List every entry as `(invite_id, endpoint, expires_unix, revoked)`,
    /// ordered by invitation id (the map's iteration order).
    pub fn list_entries(&self) -> Vec<([u8; 16], String, u64, bool)> {
        self.secrets
            .iter()
            .map(|(id, (_, endpoint, expires, revoked))| {
                (*id, endpoint.clone(), *expires, *revoked)
            })
            .collect()
    }

    /// Mark `invite_id` revoked and persist immediately. Returns `true` when
    /// an entry existed (and is now revoked), `false` for an unknown id.
    pub fn mark_revoked(&mut self, invite_id: &[u8; 16]) -> Result<bool, String> {
        match self.secrets.get_mut(invite_id) {
            Some(entry) => {
                entry.3 = true;
                self.save_to_disk()?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Atomically persist the whole library to `invite-secrets.bin`
    /// (`0600`, temp file + fsync + rename + directory fsync).
    pub fn save_to_disk(&self) -> Result<(), String> {
        self.dir.write_atomic(SECRETS_FILE, &encode_secrets_file(&self.secrets))
    }

    /// Path of the secrets file (diagnostics / permission audits).
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn encode_secrets_file(
    secrets: &BTreeMap<[u8; 16], ([u8; 32], String, u64, bool)>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(SECRETS_MAGIC);
    out.extend_from_slice(&(secrets.len() as u32).to_be_bytes());
    for (invite_id, (secret, endpoint, expires_unix, revoked)) in secrets {
        out.extend_from_slice(invite_id);
        out.extend_from_slice(secret);
        out.extend_from_slice(&(endpoint.len() as u16).to_be_bytes());
        out.extend_from_slice(endpoint.as_bytes());
        out.extend_from_slice(&expires_unix.to_be_bytes());
        out.push(u8::from(*revoked));
    }
    let checksum = sha256(&out);
    out.extend_from_slice(&checksum);
    out
}

fn decode_secrets_file(bytes: &[u8]) -> Result<BTreeMap<[u8; 16], ([u8; 32], String, u64, bool)>, String> {
    let corrupt = |msg: &str| format!("invite-secrets.bin corrupt: {msg}");
    if bytes.len() < SECRETS_MAGIC.len() + 4 + CHECKSUM_LEN {
        return Err(corrupt("file too short"));
    }
    let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
    if sha256(body) != checksum {
        return Err(corrupt("checksum mismatch"));
    }
    if &body[..5] != SECRETS_MAGIC {
        return Err(corrupt("bad magic"));
    }
    let count = u32::from_be_bytes([body[5], body[6], body[7], body[8]]) as usize;
    let mut pos = 9usize;
    let mut out: BTreeMap<[u8; 16], ([u8; 32], String, u64, bool)> = BTreeMap::new();
    for _ in 0..count {
        let need = |pos: usize, n: usize| -> Result<(), String> {
            if pos + n > body.len() {
                Err(corrupt("truncated record"))
            } else {
                Ok(())
            }
        };
        need(pos, 16 + 32 + 2)?;
        let mut invite_id = [0u8; 16];
        invite_id.copy_from_slice(&body[pos..pos + 16]);
        pos += 16;
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&body[pos..pos + 32]);
        pos += 32;
        let endpoint_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if endpoint_len > MAX_ENDPOINT_LEN {
            return Err(corrupt("endpoint length out of range"));
        }
        need(pos, endpoint_len + 8 + 1)?;
        let endpoint = String::from_utf8(body[pos..pos + endpoint_len].to_vec())
            .map_err(|_| corrupt("endpoint is not valid UTF-8"))?;
        pos += endpoint_len;
        let expires_unix = u64::from_be_bytes([
            body[pos],
            body[pos + 1],
            body[pos + 2],
            body[pos + 3],
            body[pos + 4],
            body[pos + 5],
            body[pos + 6],
            body[pos + 7],
        ]);
        pos += 8;
        let revoked = match body[pos] {
            0 => false,
            1 => true,
            other => return Err(corrupt(&format!("invalid revoked flag {other}"))),
        };
        pos += 1;
        if out.insert(invite_id, (secret, endpoint, expires_unix, revoked)).is_some() {
            return Err(corrupt("duplicate invitation id"));
        }
    }
    if pos != body.len() {
        return Err(corrupt("trailing bytes after records"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// ServerInviteCoordinator
// ---------------------------------------------------------------------------

/// Server-side online invitation coordinator: holds the persistent ledger
/// ([`PersistentInviteService`], the WAL-backed invitation book-keeping) and
/// the private secret library ([`InviteSecretStore`]) side by side, plus the
/// directory where issued artifact bytes are persisted per ordinal.
///
/// Directory layout under `state_dir` (itself `0700`):
///
/// * `ledger/` — `PersistentInviteService` files.
/// * `invite-secrets.bin` — [`InviteSecretStore`] file (`0600`).
/// * `artifacts/<ordinal>.bin` — exact artifact bytes per issuance ordinal.
pub struct ServerInviteCoordinator {
    pub ledger: PersistentInviteService,
    pub secrets: InviteSecretStore,
    pub artifacts_dir: PathBuf,
}

impl ServerInviteCoordinator {
    /// Open (or initialize) the coordinator rooted at `state_dir`.
    ///
    /// Creates `state_dir` and `artifacts/` as private (`0700`) directories,
    /// opens the ledger under `state_dir/ledger` and the secret library at
    /// `state_dir/invite-secrets.bin`. `now_us` is forwarded to the ledger
    /// open (clock-regression guard / replay sweep).
    pub fn open(state_dir: &Path, now_us: u64) -> Result<Self, String> {
        // artifacts/ gets its own PrivateStateDir handle for atomic writes;
        // the directory created here is also coordinator state, so simply
        // opening it (creating 0700 when missing) suffices — artifact writes
        // open a fresh handle per call in `persist_artifact`.
        let artifacts_dir = state_dir.join(ARTIFACTS_DIR);
        PrivateStateDir::open(&artifacts_dir)
            .map_err(|e| format!("open artifacts dir: {e}"))?;
        let ledger = PersistentInviteService::open(&state_dir.join(LEDGER_DIR), now_us)?;
        let secrets = InviteSecretStore::open(state_dir)?;
        Ok(Self {
            ledger,
            secrets,
            artifacts_dir,
        })
    }

    /// Create a fresh invitation: mint a random invitation id and 32-byte
    /// secret, register the policy in the ledger, persist the secret in the
    /// secret library, and return the ready-to-send `boreas-enroll://` link.
    ///
    /// Ordering: the secret record is persisted *first*, then the ledger
    /// policy. A crash between the two leaves an orphan secret record with no
    /// ledger policy — harmless, because no client can enroll against an
    /// invitation the ledger does not know, and the link was never handed
    /// out. The reverse order could hand out a link whose channel secret was
    /// lost in a crash, which would strand the client.
    ///
    /// `ttl_secs` is measured from `now_us`: the link expiry and the ledger
    /// `expires_us` are both `now_us + ttl_secs` (the link shows unix
    /// seconds). The invitation is active from `now_us` itself.
    pub fn create_invitation(
        &mut self,
        endpoint: &str,
        network_hex: &str,
        root_pin_hex: &str,
        mode: InviteMode,
        max_successes: u32,
        ttl_secs: u64,
        now_us: u64,
    ) -> Result<String, String> {
        if ttl_secs == 0 {
            return Err("ttl_secs must be non-zero".to_string());
        }
        let expires_us = now_us
            .checked_add(ttl_secs.checked_mul(1_000_000).ok_or("ttl_secs overflow")?)
            .ok_or("expiry overflow")?;
        let expires_unix = expires_us / 1_000_000;
        if expires_unix == 0 {
            return Err("expiry must be a non-zero unix timestamp".to_string());
        }

        // Fresh random invitation id and channel secret (retry on the
        // vanishingly unlikely id collision with an existing entry).
        let (invite_id, secret32) = loop {
            let mut invite_id = [0u8; 16];
            let mut secret32 = [0u8; 32];
            fill_random(&mut invite_id)?;
            fill_random(&mut secret32)?;
            if invite_id == [0u8; 16] || secret32 == [0u8; 32] {
                continue;
            }
            if self.secrets.get_secret(&invite_id).is_none() {
                break (invite_id, secret32);
            }
        };

        // 1. Persist the secret record first (see ordering note above).
        self.secrets.insert(
            invite_id,
            secret32,
            endpoint.to_string(),
            expires_unix,
        )?;

        // 2. Register the ledger policy.
        let spec = InviteSpec {
            invite_id,
            mode,
            not_before_us: now_us,
            expires_us,
            max_successes,
            max_inflight: MAX_INFLIGHT,
            recovery_window_us: RECOVERY_WINDOW_US,
            prepare_window_us: PREPARE_WINDOW_US,
            policy_epoch: POLICY_EPOCH,
        };
        if let Err(e) = self.ledger.create_invitation(spec, now_us) {
            // Best effort: drop the orphan secret record so the library does
            // not accumulate entries the ledger rejected (e.g. duplicate id
            // or an out-of-range budget). The in-memory map is re-saved by
            // construction of the next mutation; remove + persist now.
            self.secrets.secrets.remove(&invite_id);
            let _ = self.secrets.save_to_disk();
            return Err(e);
        }

        // 3. Render the user-facing link (secret only in the fragment).
        let params = InviteLinkParams {
            endpoint: endpoint.to_string(),
            network_hex: network_hex.to_string(),
            root_pin_hex: root_pin_hex.to_string(),
            invite_id_hex: hex_lower(&invite_id),
            secret_b64url: b64url_encode(&secret32),
            expires_unix,
        };
        params.to_link()
    }

    /// Handle one enrollment request whose encrypted channel has already been
    /// established by the caller. The fields are the members of the client's
    /// `EnrollRequestWire`, passed flat so this module does not need to
    /// depend on the wire codec.
    ///
    /// Returns `(status_code, reference_ordinal, result_digest,
    /// artifact_bytes, error_code)`:
    ///
    /// * `status_code == 0` — success; `artifact_bytes` are the exact signed
    ///   artifact bytes to hand back to the client (freshly issued, or read
    ///   back from `artifacts/<ordinal>.bin` on a recovery retry).
    /// * `status_code == 4`, `error_code == "POP_INVALID"` — PoP / digest
    ///   verification failed; the ledger was not touched at all.
    /// * `status_code != 0` otherwise, with a short fixed `error_code`
    ///   (`"INVITE_REJECTED"`, `"SECRET_PROOF_INVALID"`, `"ISSUER_FAILED"`,
    ///   `"ARTIFACT_UNAVAILABLE"`, `"ARTIFACT_CORRUPT"`); internal error
    ///   text and secret material never appear in the tuple.
    ///
    /// Steps, in strict order:
    ///
    /// 1. Assemble the [`EnrollRequestWire`] and verify it with
    ///    [`InflightEnrollment::verify_request`] — the request digest must
    ///    bind both public keys and both PoP signatures must verify. Any
    ///    failure returns before the ledger is touched.
    /// 2. Check the secret proof: the HMAC in `secret_proof` must match the
    ///    proof computed from the stored channel secret for this invitation
    ///    (constant-time compare). An unknown invitation has no stored
    ///    secret and is rejected here; a known-but-revoked invitation is
    ///    rejected by the ledger in step 3. (A client that built its request
    ///    with `secret32 = None` sends an all-zero proof, which also fails
    ///    here unless the stored secret happens to prove it.)
    /// 3. Submit to the ledger. Inside the issuance closure the injected
    ///    `signer` produces the artifact bytes for the issuance ordinal;
    ///    they are persisted to `artifacts/<ordinal>.bin` (`0600`, atomic)
    ///    and their SHA-256 returned as the proposal digest.
    /// 4. On `Issued`, return the fresh bytes. On `Recovered`, read the
    ///    persisted artifact back, verify its digest against the ledger's
    ///    result digest, and return the full bytes — the ledger stores
    ///    digests only, so this read-back is what makes a lost first
    ///    response recoverable after a restart.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_enroll_request(
        &mut self,
        now_us: u64,
        invite_id: [u8; 16],
        transaction_id: [u8; 16],
        request_digest: [u8; 32],
        ed_pub_der: Vec<u8>,
        mldsa_pub_der: Vec<u8>,
        pop_ed: Vec<u8>,
        pop_mldsa: Vec<u8>,
        secret_proof: [u8; 32],
        signer: &dyn Fn(u64) -> Result<Vec<u8>, String>,
    ) -> (u16, u64, [u8; 32], Vec<u8>, String) {
        // -- Step 1: PoP + digest-binding verification (ledger untouched). --
        let wire = EnrollRequestWire {
            invite_id,
            transaction_id,
            request_digest,
            ed_pub_der,
            mldsa_pub_der,
            pop_ed,
            pop_mldsa,
            secret_proof,
        };
        if InflightEnrollment::verify_request(&wire).is_err() {
            return (4, 0, [0u8; 32], Vec::new(), "POP_INVALID".to_string());
        }

        // -- Step 2: secret proof against the stored channel secret. --
        let secret32 = match self.secrets.get_secret(&invite_id) {
            Some(secret) => secret,
            None => {
                return (1, 0, [0u8; 32], Vec::new(), "INVITE_REJECTED".to_string());
            }
        };
        let expected_proof = {
            // Mirrors the proof `InflightEnrollment::build_request` computes
            // with `secret32 = Some(..)`: HMAC-SHA256(secret, domain ||
            // transaction_id || invite_id || request_digest) using the
            // client's domain-separated message. Rebuilt here from the
            // stored secret (enroll_client_core keeps its HMAC private, but
            // the message construction is the documented wire contract).
            let mut msg = Vec::with_capacity(
                b"boreas-enroll-secret-proof-v1".len() + 16 + 16 + 32,
            );
            msg.extend_from_slice(b"boreas-enroll-secret-proof-v1");
            msg.extend_from_slice(&transaction_id);
            msg.extend_from_slice(&invite_id);
            msg.extend_from_slice(&request_digest);
            hmac_sha256(&secret32, &msg)
        };
        if !constant_time_eq(&expected_proof, &secret_proof) {
            return (
                3,
                0,
                [0u8; 32],
                Vec::new(),
                "SECRET_PROOF_INVALID".to_string(),
            );
        }

        // -- Step 3: ledger claim / propose / commit with injected signer. --
        // The public-key binding presented to the ledger is SHA-256 over the
        // Ed25519 public key DER — a stable fingerprint of the subject key
        // that the recovery path re-checks for transaction identity.
        let public_key_binding = sha256(&wire.ed_pub_der);
        let req = EnrollRequestData {
            invite_id,
            transaction_id,
            request_digest,
            public_key_binding,
        };
        let artifacts_dir = self.artifacts_dir.clone();
        let reply = self.ledger.submit_request(req, now_us, |ordinal| {
            let result_bytes = signer(ordinal)?;
            if result_bytes.is_empty() {
                return Err("signer produced an empty artifact".to_string());
            }
            let digest = sha256(&result_bytes);
            persist_artifact(&artifacts_dir, ordinal, &result_bytes)?;
            Ok((result_bytes, digest))
        });

        match reply {
            Ok(EnrollReplyData::Issued {
                reference_ordinal,
                result_digest,
                result_bytes,
                ..
            }) => (0, reference_ordinal, result_digest, result_bytes, String::new()),
            Ok(EnrollReplyData::Recovered {
                reference_ordinal,
                result_digest,
                ..
            }) => {
                // The ledger keeps digests only: read the persisted artifact
                // back and return the full bytes, digest-verified.
                match read_artifact(&self.artifacts_dir, reference_ordinal) {
                    Ok(bytes) => {
                        if sha256(&bytes) != result_digest {
                            return (
                                6,
                                reference_ordinal,
                                result_digest,
                                Vec::new(),
                                "ARTIFACT_CORRUPT".to_string(),
                            );
                        }
                        (0, reference_ordinal, result_digest, bytes, String::new())
                    }
                    Err(_) => (
                        5,
                        reference_ordinal,
                        result_digest,
                        Vec::new(),
                        "ARTIFACT_UNAVAILABLE".to_string(),
                    ),
                }
            }
            Err(e) => {
                // A signer failure surfaces from inside the closure with our
                // own "signer produced…" / persistence markers; everything
                // else is a ledger rejection. Either way the wire code is a
                // short fixed string — the detailed error never leaves this
                // function.
                let code = if e.starts_with("signer produced")
                    || e.contains("persist artifact")
                    || e.contains("signer")
                {
                    "ISSUER_FAILED"
                } else {
                    "INVITE_REJECTED"
                };
                (1, 0, [0u8; 32], Vec::new(), code.to_string())
            }
        }
    }

    /// Revoke one invitation: close it in the ledger (no new claims, no
    /// further issuance; already-issued results stay recoverable inside
    /// their window, as the ledger defines) and mark its secret record
    /// revoked in the library. Both stores persist before returning.
    ///
    /// Idempotent in effect: revoking an already-closed invitation succeeds
    /// again at the ledger level only if the ledger accepts it; the secret
    /// flag is simply set (again). An invitation unknown to the secret
    /// library still propagates the ledger result.
    pub fn revoke_invitation(&mut self, invite_id: &[u8; 16], now_us: u64) -> Result<(), String> {
        self.ledger.revoke_invitation(*invite_id, now_us)?;
        self.secrets.mark_revoked(invite_id)?;
        Ok(())
    }
}

/// HMAC-SHA256 (RFC 2104) over the client core's pure-Rust SHA-256 — the same
/// construction `enroll_client_core::build_request` uses for `secret_proof`.
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    key_block[..32].copy_from_slice(key);
    let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// Persist one issued artifact under `artifacts_dir/<ordinal>.bin` with mode
/// `0600`, atomically (temp file + fsync + rename + directory fsync) via the
/// shared private-directory writer.
fn persist_artifact(artifacts_dir: &Path, ordinal: u64, bytes: &[u8]) -> Result<(), String> {
    let dir = PrivateStateDir::open(artifacts_dir)
        .map_err(|e| format!("persist artifact: open artifacts dir: {e}"))?;
    dir.write_atomic(&format!("{ordinal}.bin"), bytes)
        .map_err(|e| format!("persist artifact {ordinal}: {e}"))
}

/// Read back a previously persisted artifact. Missing or unreadable files
/// are errors; digest verification is the caller's job.
fn read_artifact(artifacts_dir: &Path, ordinal: u64) -> Result<Vec<u8>, String> {
    let dir = PrivateStateDir::open(artifacts_dir)
        .map_err(|e| format!("open artifacts dir: {e}"))?;
    dir.read(&format!("{ordinal}.bin"), MAX_ARTIFACT_BYTES)
        .and_then(|opt| opt.ok_or_else(|| "artifact file missing".to_string()))
}

/// Sanity cap for a single artifact read (issued documents are small; the
/// cap only guards against a corrupted directory entry).
const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    use super::*;
    use crate::next_p2::enroll_client_core::load_or_create_inflight;
    use crate::next_p2::invite_link::decode_secret_32;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Fixed, non-regressing clock for every test (microseconds since epoch;
    /// 2026-09-22-ish). All `now_us` values derive from it.
    const NOW_US: u64 = 1_800_000_000_000_000;
    const NETWORK_HEX: &str = "22222222222222222222222222222222";
    const PIN_HEX: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const ENDPOINT: &str = "wss://core.example.com/rnd-path";

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn fresh_state_dir(tag: &str) -> PathBuf {
        let home = std::env::var_os("HOME").expect("HOME must be set for tests");
        let base = PathBuf::from(home).join(format!(".boreas-isvc-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let _ = std::fs::set_permissions(&base, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let nonce = sha256(
            &std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                .to_be_bytes(),
        );
        let dir = base.join(format!("{tag}-{}", hex_lower(&nonce[..6])));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Build a real client request (real Ed25519 + ML-DSA-65 PoP signatures)
    /// against the invitation parsed back out of `link`.
    fn client_request(
        root: &Path,
        link: &str,
        now_us: u64,
    ) -> (InflightEnrollment, EnrollRequestWire, [u8; 32]) {
        let parsed = InviteLinkParams::from_link(link).expect("parse own link");
        let secret32 = decode_secret_32(&parsed.secret_b64url).expect("decode secret");
        let invite_id: Vec<u8> = hex_bytes(&parsed.invite_id_hex);
        let mut invite_id_arr = [0u8; 16];
        invite_id_arr.copy_from_slice(&invite_id);
        let client_dir = root.join("client-state");
        let inflight = load_or_create_inflight(
            &client_dir,
            invite_id_arr,
            &parsed.invite_id_hex,
            &secret32,
            now_us,
        )
        .expect("create inflight");
        let wire = inflight.build_request(Some(&secret32)).expect("build request");
        (inflight, wire, secret32)
    }

    fn signer_fn() -> impl Fn(u64) -> Result<Vec<u8>, String> {
        |ordinal| Ok(format!("signed-artifact-{ordinal}").into_bytes())
    }

    /// Feed a wire request through the coordinator with real fields.
    fn handle(
        coord: &mut ServerInviteCoordinator,
        now_us: u64,
        wire: &EnrollRequestWire,
        signer: &dyn Fn(u64) -> Result<Vec<u8>, String>,
    ) -> (u16, u64, [u8; 32], Vec<u8>, String) {
        coord.handle_enroll_request(
            now_us,
            wire.invite_id,
            wire.transaction_id,
            wire.request_digest,
            wire.ed_pub_der.clone(),
            wire.mldsa_pub_der.clone(),
            wire.pop_ed.clone(),
            wire.pop_mldsa.clone(),
            wire.secret_proof,
            signer,
        )
    }

    fn make_coordinator(
        root: &Path,
        now_us: u64,
        max_successes: u32,
    ) -> (ServerInviteCoordinator, String, [u8; 16], [u8; 32]) {
        let mut coord = ServerInviteCoordinator::open(&root.join("server"), now_us)
            .expect("open coordinator");
        let link = coord
            .create_invitation(
                ENDPOINT,
                NETWORK_HEX,
                PIN_HEX,
                InviteMode::Device,
                max_successes,
                3600,
                now_us,
            )
            .expect("create invitation");
        let parsed = InviteLinkParams::from_link(&link).expect("parse link");
        let mut invite_id = [0u8; 16];
        invite_id.copy_from_slice(&hex_bytes(&parsed.invite_id_hex));
        let secret32 = decode_secret_32(&parsed.secret_b64url).expect("decode secret");
        assert_eq!(coord.secrets.get_secret(&invite_id), Some(secret32));
        (coord, link, invite_id, secret32)
    }

    #[test]
    fn create_invitation_link_roundtrips_and_secret_stored() {
        let root = fresh_state_dir("link");
        let (coord, link, invite_id, secret32) =
            make_coordinator(&root, NOW_US, 1);
        let parsed = InviteLinkParams::from_link(&link).expect("parse link");
        // invite_id in the link is the invitation that was registered.
        let mut parsed_id = [0u8; 16];
        parsed_id.copy_from_slice(&hex_bytes(&parsed.invite_id_hex));
        assert_eq!(parsed_id, invite_id);
        assert_eq!(parsed.endpoint, ENDPOINT);
        assert_eq!(parsed.network_hex, NETWORK_HEX);
        assert_eq!(parsed.root_pin_hex, PIN_HEX);
        assert_eq!(parsed.expires_unix, (NOW_US / 1_000_000) + 3600);
        // The secret appears only in the fragment, never before '#'.
        let (before_frag, frag) = link.split_once('#').expect("fragment");
        assert!(!before_frag.contains(&parsed.secret_b64url));
        assert!(frag.contains(&format!("s={}", parsed.secret_b64url)));
        // The library returns exactly the secret the link carries.
        assert_eq!(coord.secrets.get_secret(&invite_id), Some(secret32));
        assert_eq!(
            coord.secrets.list_entries(),
            vec![(invite_id, ENDPOINT.to_string(), parsed.expires_unix, false)]
        );
        cleanup(&root);
    }

    #[test]
    fn handle_enroll_request_pop_passes_and_issues_artifact() {
        let root = fresh_state_dir("issue");
        let (mut coord, link, _invite_id, _secret) = make_coordinator(&root, NOW_US, 1);
        let (_inflight, wire, _s) = client_request(&root, &link, NOW_US);
        let signer = signer_fn();
        let (status, ordinal, digest, bytes, err) = handle(&mut coord, NOW_US, &wire, &signer);
        assert_eq!(status, 0, "error_code={err}");
        assert!(err.is_empty());
        assert_eq!(ordinal, 1);
        assert!(!bytes.is_empty());
        assert_eq!(bytes, b"signed-artifact-1");
        assert_eq!(sha256(&bytes), digest);
        // Artifact was persisted under its ordinal, 0600.
        let artifact_path = coord.artifacts_dir.join(format!("{ordinal}.bin"));
        assert_eq!(std::fs::read(&artifact_path).unwrap(), bytes);
        let mode = std::fs::metadata(&artifact_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(coord.ledger.counters(wire.invite_id).unwrap(), (1, 1));
        cleanup(&root);
    }

    #[test]
    fn restart_recovery_replays_persisted_artifact_without_reissuing() {
        let root = fresh_state_dir("recover");
        let (mut coord, link, invite_id, _secret) = make_coordinator(&root, NOW_US, 1);
        let (_inflight, wire, _s) = client_request(&root, &link, NOW_US);
        let calls = AtomicUsize::new(0);
        let counting_signer = |ordinal: u64| -> Result<Vec<u8>, String> {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(format!("signed-artifact-{ordinal}").into_bytes())
        };
        let first = handle(&mut coord, NOW_US, &wire, &counting_signer);
        assert_eq!(first.0, 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Server restart: drop and reopen both stores from the same dirs.
        let server_dir = root.join("server");
        drop(coord);
        let mut coord = ServerInviteCoordinator::open(&server_dir, NOW_US + 10_000_000)
            .expect("reopen coordinator");
        // Secret library survived the restart.
        assert!(coord.secrets.get_secret(&invite_id).is_some());

        // Client retries the identical request (first response was lost).
        let retry = handle(&mut coord, NOW_US + 10_000_000, &wire, &counting_signer);
        assert_eq!(retry.0, 0, "error_code={}", retry.4);
        assert_eq!(retry.1, first.1, "same ordinal");
        assert_eq!(retry.2, first.2, "same digest");
        // Full bytes read back from artifacts/<ordinal>.bin, byte-identical.
        assert_eq!(retry.3, first.3);
        assert_eq!(sha256(&retry.3), retry.2);
        // The signer was NOT called again and no second success was consumed.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(coord.ledger.counters(invite_id).unwrap(), (1, 1));
        cleanup(&root);
    }

    #[test]
    fn forged_pop_rejected_before_ledger_counters_untouched() {
        let root = fresh_state_dir("popforge");
        let (mut coord, link, invite_id, _secret) = make_coordinator(&root, NOW_US, 1);
        let (_inflight, wire, _s) = client_request(&root, &link, NOW_US);
        let signer = signer_fn();

        let mut bad = wire.clone();
        // Corrupt the Ed25519 PoP signature.
        bad.pop_ed[0] ^= 0xff;
        let (status, ordinal, digest, bytes, err) = handle(&mut coord, NOW_US, &bad, &signer);
        assert_eq!(status, 4);
        assert_eq!(err, "POP_INVALID");
        assert_eq!(ordinal, 0);
        assert_eq!(digest, [0u8; 32]);
        assert!(bytes.is_empty());

        // Also corrupt the ML-DSA PoP on a fresh copy: same refusal.
        let mut bad2 = wire.clone();
        let n = bad2.pop_mldsa.len();
        bad2.pop_mldsa[n - 1] ^= 0x01;
        let (status2, _, _, _, err2) = handle(&mut coord, NOW_US, &bad2, &signer);
        assert_eq!(status2, 4);
        assert_eq!(err2, "POP_INVALID");

        // The ledger was never touched: no claims, no issuances.
        assert_eq!(coord.ledger.counters(invite_id).unwrap(), (0, 1));
        cleanup(&root);
    }

    #[test]
    fn secrets_file_mode_0600_and_secret_survives_reopen() {
        let root = fresh_state_dir("secretmode");
        let (_coord, _link, invite_id, secret32) = make_coordinator(&root, NOW_US, 1);
        let secrets_path = root.join("server").join("invite-secrets.bin");
        let mode = std::fs::metadata(&secrets_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secrets file must be 0600");
        let dir_mode = std::fs::metadata(root.join("server"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "state dir must be 0700");

        drop(_coord);
        // Reopen the library directly and via a fresh coordinator.
        let reopened = InviteSecretStore::open(&root.join("server")).expect("reopen store");
        assert_eq!(reopened.get_secret(&invite_id), Some(secret32));
        assert_eq!(reopened.list_entries().len(), 1);
        cleanup(&root);
    }

    #[test]
    fn revoke_invitation_blocks_new_requests_and_marks_secret() {
        let root = fresh_state_dir("revoke");
        let (mut coord, link, invite_id, _secret) = make_coordinator(&root, NOW_US, 2);
        let (_inflight, wire, _s) = client_request(&root, &link, NOW_US);
        let signer = signer_fn();

        coord.revoke_invitation(&invite_id, NOW_US + 1_000_000)
            .expect("revoke");
        let entries = coord.secrets.list_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, invite_id);
        assert!(entries[0].3, "revoked flag must be set");

        let (status, _ord, _dig, bytes, err) =
            handle(&mut coord, NOW_US + 2_000_000, &wire, &signer);
        assert_ne!(status, 0, "revoked invitation must refuse enrollment");
        assert!(bytes.is_empty());
        assert_eq!(err, "INVITE_REJECTED");
        assert_eq!(coord.ledger.counters(invite_id).unwrap(), (0, 2));
        cleanup(&root);
    }

    #[test]
    fn exhausted_single_use_invite_refuses_second_client() {
        let root = fresh_state_dir("exhaust");
        let (mut coord, link, invite_id, secret32) = make_coordinator(&root, NOW_US, 1);
        let signer = signer_fn();

        // First client consumes the single success.
        let (_inf1, wire1, _s1) = client_request(&root, &link, NOW_US);
        let first = handle(&mut coord, NOW_US, &wire1, &signer);
        assert_eq!(first.0, 0, "error_code={}", first.4);

        // Second, independent client (different transaction + keys) on the
        // same invitation and secret tries to grab the spent invite. Its
        // PoP and secret proof are perfectly valid — only the budget is gone.
        let parsed = InviteLinkParams::from_link(&link).expect("parse link");
        let other_dir = root.join("client2-state");
        let second = load_or_create_inflight(
            &other_dir,
            invite_id,
            &parsed.invite_id_hex,
            &secret32,
            NOW_US + 1_000_000,
        )
        .expect("second inflight");
        let wire2 = second.build_request(Some(&secret32)).expect("build");
        assert_ne!(wire2.transaction_id, wire1.transaction_id);
        assert_ne!(wire2.ed_pub_der, wire1.ed_pub_der);

        let (status, _ord, _dig, bytes, err) =
            handle(&mut coord, NOW_US + 1_000_000, &wire2, &signer);
        assert_ne!(status, 0, "exhausted invite must refuse a second client");
        assert!(bytes.is_empty());
        assert_eq!(err, "INVITE_REJECTED");
        // Still exactly one issuance recorded, and no second artifact file.
        assert_eq!(coord.ledger.counters(invite_id).unwrap(), (1, 1));
        assert!(!coord.artifacts_dir.join("2.bin").exists());
        cleanup(&root);
    }

    #[test]
    fn wrong_secret_proof_rejected_without_touching_ledger() {
        let root = fresh_state_dir("badproof");
        let (mut coord, link, invite_id, _secret) = make_coordinator(&root, NOW_US, 1);
        let (_inflight, mut wire, _s) = client_request(&root, &link, NOW_US);
        // PoP stays valid; only the secret proof is wrong (e.g. a client
        // that does not hold the channel secret).
        wire.secret_proof = [0xAA; 32];
        let signer = signer_fn();
        let (status, _ord, _dig, bytes, err) = handle(&mut coord, NOW_US, &wire, &signer);
        assert_eq!(status, 3);
        assert_eq!(err, "SECRET_PROOF_INVALID");
        assert!(bytes.is_empty());
        assert_eq!(coord.ledger.counters(invite_id).unwrap(), (0, 1));
        cleanup(&root);
    }

    #[test]
    fn secret_store_insert_list_and_revoked_flag_persist() {
        let root = fresh_state_dir("store");
        let store_dir = root.join("lib");
        let mut store = InviteSecretStore::open(&store_dir).expect("open store");
        // A fresh library is created on disk immediately, 0600.
        let path = store_dir.join("invite-secrets.bin");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let id_a = [0xA1; 16];
        let id_b = [0xB2; 16];
        store
            .insert(id_a, [0x11; 32], ENDPOINT.to_string(), 1_900_000_000)
            .unwrap();
        store
            .insert(id_b, [0x22; 32], "direct://10.0.0.5:51820".to_string(), 1_950_000_000)
            .unwrap();
        assert_eq!(store.get_secret(&id_a), Some([0x11; 32]));
        assert_eq!(store.get_secret(&id_b), Some([0x22; 32]));
        assert!(store.mark_revoked(&id_b).unwrap());
        assert!(!store.mark_revoked(&[0xFF; 16]).unwrap());
        drop(store);

        let reopened = InviteSecretStore::open(&store_dir).expect("reopen store");
        assert_eq!(reopened.get_secret(&id_a), Some([0x11; 32]));
        assert_eq!(reopened.get_secret(&id_b), Some([0x22; 32]));
        let entries = reopened.list_entries();
        assert_eq!(entries.len(), 2);
        // BTreeMap order: 0xA1.. before 0xB2...
        assert_eq!(entries[0], (id_a, ENDPOINT.to_string(), 1_900_000_000, false));
        assert_eq!(
            entries[1],
            (id_b, "direct://10.0.0.5:51820".to_string(), 1_950_000_000, true)
        );
        cleanup(&root);
    }
}
