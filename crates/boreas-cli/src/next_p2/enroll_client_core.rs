#![allow(dead_code, unreachable_code, unused_variables, unused_imports, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::needless_borrow)]

//! Client-side core for one-shot enrollment (proposal §10.3), offline-testable:
//! device key generation (Ed25519 + ML-DSA-65), proof-of-possession (PoP)
//! request encoding, and crash-safe persistence of the inflight transaction.
//!
//! Invariants:
//! * A persisted inflight transaction is NEVER regenerated: after a crash the
//!   same `transaction_id` and the same device private keys are reused, so an
//!   invite can never be silently consumed twice with fresh keys.
//! * Only `SHA-256(secret32)` is stored, never the invite secret itself.
//! * Once a successful result is recorded it is persisted atomically before
//!   returning; a later, different result for the same transaction is an
//!   idempotency violation and is rejected without overwriting the original.
//!
//! Real signing requires the `openssl-inner-tls` feature. Without it the
//! cryptographic entry points return `Err` (hashing/HMAC/persistence of an
//! already-constructed state remain available).

use std::path::{Path, PathBuf};

const POP_DOMAIN: &[u8] = b"boreas-enroll-pop-v1";
const REQUEST_DIGEST_DOMAIN: &[u8] = b"boreas-enroll-request-digest-v1";
const SECRET_PROOF_DOMAIN: &[u8] = b"boreas-enroll-secret-proof-v1";
const STATE_MAGIC: &[u8; 8] = b"BORENC01";
/// Fixed part: magic(8) invite(16) tx(16) digest(32) secret_hash(32)
/// ed_seed(32) mldsa_seed(32) started_at_us(8) delivered_flag(1) = 177.
const STATE_FIXED_LEN: usize = 8 + 16 + 16 + 32 + 32 + 32 + 32 + 8 + 1;
const CHECKSUM_LEN: usize = 32;

// ---------------------------------------------------------------------------
// SHA-256 (pure Rust) + HMAC-SHA256
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust SHA-256 (FIPS 180-4). Self-contained so hashing never depends on
/// which OpenSSL feature set happens to be linked.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

// ---------------------------------------------------------------------------
// base64 (standard alphabet, padded) — hand-written, no feature dependency
// ---------------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let b = [
            chunk[0],
            if n > 1 { chunk[1] } else { 0 },
            if n > 2 { chunk[2] } else { 0 },
        ];
        let v = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64_ALPHABET[(v >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(v >> 12) as usize & 63] as char);
        out.push(if n > 1 {
            B64_ALPHABET[(v >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if n > 2 {
            B64_ALPHABET[v as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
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
            _ => Err("invalid base64 character".to_string()),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && chunk[4 - pad - 1] == b'=') {
            return Err("invalid base64 padding".to_string());
        }
        let mut v: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            v = (v << 6) | if c == b'=' { 0 } else { val(c)? };
            let _ = i;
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

// ---------------------------------------------------------------------------
// Device keys
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ClientDeviceKeys {
    pub ed_seed: [u8; 32],
    pub ml_dsa_seed: [u8; 32],
    pub ed_pub_der: Vec<u8>,
    pub mldsa_pub_der: Vec<u8>,
}

#[cfg(feature = "openssl-inner-tls")]
fn keys_from_seeds(
    ed_seed: &[u8; 32],
    ml_dsa_seed: &[u8; 32],
) -> Result<ClientDeviceKeys, String> {
    use openssl::pkey::{Id, KeyType, PKey};
    let ed = PKey::private_key_from_raw_bytes(ed_seed, Id::ED25519)
        .map_err(|e| format!("Ed25519 key construction failed: {e}"))?;
    let mldsa = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, ml_dsa_seed)
        .map_err(|e| format!("ML-DSA-65 key construction failed: {e}"))?;
    if !ed.is_a(KeyType::ED25519) || !mldsa.is_a(KeyType::ML_DSA_65) {
        return Err("constructed key has unexpected algorithm".to_string());
    }
    Ok(ClientDeviceKeys {
        ed_seed: *ed_seed,
        ml_dsa_seed: *ml_dsa_seed,
        ed_pub_der: ed
            .public_key_to_der()
            .map_err(|e| format!("Ed25519 public export failed: {e}"))?,
        mldsa_pub_der: mldsa
            .public_key_to_der()
            .map_err(|e| format!("ML-DSA-65 public export failed: {e}"))?,
    })
}

#[cfg(not(feature = "openssl-inner-tls"))]
fn keys_from_seeds(
    _ed_seed: &[u8; 32],
    _ml_dsa_seed: &[u8; 32],
) -> Result<ClientDeviceKeys, String> {
    Err("openssl-inner-tls feature required for Ed25519/ML-DSA-65 keys".to_string())
}

impl ClientDeviceKeys {
    /// Generate fresh random device keys: 32-byte seeds from the OS RNG via
    /// OpenSSL, expanded into an Ed25519 key and an ML-DSA-65 key.
    pub fn generate() -> Result<Self, String> {
        #[cfg(feature = "openssl-inner-tls")]
        {
            let mut ed_seed = [0u8; 32];
            let mut ml_dsa_seed = [0u8; 32];
            openssl::rand::rand_bytes(&mut ed_seed)
                .map_err(|e| format!("OS RNG failed (Ed25519 seed): {e}"))?;
            openssl::rand::rand_bytes(&mut ml_dsa_seed)
                .map_err(|e| format!("OS RNG failed (ML-DSA seed): {e}"))?;
            keys_from_seeds(&ed_seed, &ml_dsa_seed)
        }
        #[cfg(not(feature = "openssl-inner-tls"))]
        {
            Err("openssl-inner-tls feature required for key generation".to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// Inflight enrollment state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InflightEnrollment {
    pub invite_id: [u8; 16],
    pub transaction_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub secret_hash: [u8; 32],
    pub ed_seed: [u8; 32],
    pub mldsa_seed: [u8; 32],
    pub started_at_us: u64,
    pub delivered_result_b64: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollRequestWire {
    pub invite_id: [u8; 16],
    pub transaction_id: [u8; 16],
    pub request_digest: [u8; 32],
    pub ed_pub_der: Vec<u8>,
    pub mldsa_pub_der: Vec<u8>,
    pub pop_ed: Vec<u8>,
    pub pop_mldsa: Vec<u8>,
    pub secret_proof: [u8; 32],
}

/// `SHA-256(domain || invite_id || len(ed)||ed || len(ml)||ml)` with
/// domain separation and length prefixes so keys cannot be spliced.
pub fn compute_request_digest(
    invite_id: &[u8; 16],
    ed_pub_der: &[u8],
    mldsa_pub_der: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        REQUEST_DIGEST_DOMAIN.len() + 16 + 8 + ed_pub_der.len() + 8 + mldsa_pub_der.len(),
    );
    buf.extend_from_slice(REQUEST_DIGEST_DOMAIN);
    buf.extend_from_slice(invite_id);
    buf.extend_from_slice(&(ed_pub_der.len() as u64).to_le_bytes());
    buf.extend_from_slice(ed_pub_der);
    buf.extend_from_slice(&(mldsa_pub_der.len() as u64).to_le_bytes());
    buf.extend_from_slice(mldsa_pub_der);
    sha256(&buf)
}

fn pop_message(
    request_digest: &[u8; 32],
    transaction_id: &[u8; 16],
    invite_id: &[u8; 16],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(POP_DOMAIN.len() + 32 + 16 + 16);
    msg.extend_from_slice(POP_DOMAIN);
    msg.extend_from_slice(request_digest);
    msg.extend_from_slice(transaction_id);
    msg.extend_from_slice(invite_id);
    msg
}

#[cfg(feature = "openssl-inner-tls")]
fn sign_with(pkey: &openssl::pkey::PKeyRef<openssl::pkey::Private>, message: &[u8]) -> Result<Vec<u8>, String> {
    openssl::sign::Signer::new_without_digest(pkey)
        .and_then(|mut s| s.sign_oneshot_to_vec(message))
        .map_err(|e| format!("signing failed: {e}"))
}

#[cfg(feature = "openssl-inner-tls")]
fn verify_with(
    pub_der: &[u8],
    expected_type: openssl::pkey::KeyType,
    signature: &[u8],
    message: &[u8],
) -> Result<(), String> {
    use openssl::pkey::PKey;
    if signature.is_empty() {
        return Err("empty signature".to_string());
    }
    let key = PKey::public_key_from_der(pub_der)
        .map_err(|e| format!("public key import failed: {e}"))?;
    if !key.is_a(expected_type) {
        return Err("public key has unexpected algorithm".to_string());
    }
    let valid = openssl::sign::Verifier::new_without_digest(&key)
        .and_then(|mut v| v.verify_oneshot(signature, message))
        .map_err(|e| format!("signature verification failed: {e}"))?;
    if !valid {
        return Err("signature does not verify".to_string());
    }
    Ok(())
}

impl InflightEnrollment {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(STATE_FIXED_LEN + CHECKSUM_LEN);
        buf.extend_from_slice(STATE_MAGIC);
        buf.extend_from_slice(&self.invite_id);
        buf.extend_from_slice(&self.transaction_id);
        buf.extend_from_slice(&self.request_digest);
        buf.extend_from_slice(&self.secret_hash);
        buf.extend_from_slice(&self.ed_seed);
        buf.extend_from_slice(&self.mldsa_seed);
        buf.extend_from_slice(&self.started_at_us.to_le_bytes());
        match &self.delivered_result_b64 {
            None => buf.push(0),
            Some(b64) => {
                buf.push(1);
                buf.extend_from_slice(&(b64.len() as u32).to_le_bytes());
                buf.extend_from_slice(b64.as_bytes());
            }
        }
        let checksum = sha256(&buf);
        buf.extend_from_slice(&checksum);
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < STATE_FIXED_LEN + CHECKSUM_LEN {
            return Err("inflight state too short".to_string());
        }
        let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
        if sha256(body) != checksum {
            return Err("inflight state checksum mismatch (corrupt/tampered)".to_string());
        }
        if &body[0..8] != STATE_MAGIC {
            return Err("inflight state has bad magic".to_string());
        }
        let mut off = 8usize;
        let take16 = |body: &[u8], off: &mut usize| -> [u8; 16] {
            let mut v = [0u8; 16];
            v.copy_from_slice(&body[*off..*off + 16]);
            *off += 16;
            v
        };
        let take32 = |body: &[u8], off: &mut usize| -> [u8; 32] {
            let mut v = [0u8; 32];
            v.copy_from_slice(&body[*off..*off + 32]);
            *off += 32;
            v
        };
        let invite_id = take16(body, &mut off);
        let transaction_id = take16(body, &mut off);
        let request_digest = take32(body, &mut off);
        let secret_hash = take32(body, &mut off);
        let ed_seed = take32(body, &mut off);
        let mldsa_seed = take32(body, &mut off);
        let started_at_us = u64::from_le_bytes(body[off..off + 8].try_into().unwrap());
        off += 8;
        let delivered_result_b64 = match body[off] {
            0 => {
                off += 1;
                if off != body.len() {
                    return Err("trailing bytes in inflight state".to_string());
                }
                None
            }
            1 => {
                off += 1;
                if off + 4 > body.len() {
                    return Err("truncated delivered result length".to_string());
                }
                let len = u32::from_le_bytes(body[off..off + 4].try_into().unwrap()) as usize;
                off += 4;
                if off + len != body.len() {
                    return Err("delivered result length mismatch".to_string());
                }
                let s = std::str::from_utf8(&body[off..off + len])
                    .map_err(|_| "delivered result is not UTF-8".to_string())?
                    .to_string();
                // Validate it is well-formed base64 now, not at delivery time.
                b64_decode(&s)?;
                Some(s)
            }
            other => return Err(format!("invalid delivered flag {other}")),
        };
        Ok(InflightEnrollment {
            invite_id,
            transaction_id,
            request_digest,
            secret_hash,
            ed_seed,
            mldsa_seed,
            started_at_us,
            delivered_result_b64,
        })
    }

    pub fn device_keys(&self) -> Result<ClientDeviceKeys, String> {
        keys_from_seeds(&self.ed_seed, &self.mldsa_seed)
    }

    /// Build the wire request and dual-sign the PoP message
    /// `b"boreas-enroll-pop-v1" || request_digest || transaction_id || invite_id`:
    /// Ed25519 proves the classical key, ML-DSA-65 the post-quantum key.
    /// With `secret32`, `secret_proof` is its HMAC over a domain-separated
    /// binding of (transaction, invite, request digest); otherwise zero.
    pub fn build_request(
        &self,
        secret32: Option<&[u8; 32]>,
    ) -> Result<EnrollRequestWire, String> {
        let keys = self.device_keys()?;
        let digest = compute_request_digest(&self.invite_id, &keys.ed_pub_der, &keys.mldsa_pub_der);
        if digest != self.request_digest {
            return Err("stored request_digest does not match stored device keys".to_string());
        }
        #[cfg(feature = "openssl-inner-tls")]
        let (pop_ed, pop_mldsa) = {
            use openssl::pkey::{Id, KeyType, PKey};
            let message = pop_message(&self.request_digest, &self.transaction_id, &self.invite_id);
            let ed = PKey::private_key_from_raw_bytes(&self.ed_seed, Id::ED25519)
                .map_err(|e| format!("Ed25519 key reconstruction failed: {e}"))?;
            let mldsa = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &self.mldsa_seed)
                .map_err(|e| format!("ML-DSA-65 key reconstruction failed: {e}"))?;
            (sign_with(&ed, &message)?, sign_with(&mldsa, &message)?)
        };
        #[cfg(not(feature = "openssl-inner-tls"))]
        let (pop_ed, pop_mldsa): (Vec<u8>, Vec<u8>) = {
            let _ = &keys;
            return Err("openssl-inner-tls feature required for PoP signing".to_string());
        };
        let secret_proof = match secret32 {
            Some(secret) => {
                let mut msg = Vec::with_capacity(SECRET_PROOF_DOMAIN.len() + 16 + 16 + 32);
                msg.extend_from_slice(SECRET_PROOF_DOMAIN);
                msg.extend_from_slice(&self.transaction_id);
                msg.extend_from_slice(&self.invite_id);
                msg.extend_from_slice(&self.request_digest);
                hmac_sha256(secret, &msg)
            }
            None => [0u8; 32],
        };
        Ok(EnrollRequestWire {
            invite_id: self.invite_id,
            transaction_id: self.transaction_id,
            request_digest: self.request_digest,
            ed_pub_der: keys.ed_pub_der,
            mldsa_pub_der: keys.mldsa_pub_der,
            pop_ed,
            pop_mldsa,
            secret_proof,
        })
    }

    /// Server-side (and test) verification of a wire request: digest binds
    /// both public keys to the invite, and both PoP signatures must verify
    /// over the canonical PoP message under those very keys.
    pub fn verify_request(req: &EnrollRequestWire) -> Result<(), String> {
        #[cfg(feature = "openssl-inner-tls")]
        {
            use openssl::pkey::KeyType;
            if req.pop_ed.is_empty() || req.pop_mldsa.is_empty() {
                return Err("empty PoP signature".to_string());
            }
            let digest =
                compute_request_digest(&req.invite_id, &req.ed_pub_der, &req.mldsa_pub_der);
            if digest != req.request_digest {
                return Err("request_digest does not match public keys".to_string());
            }
            let message = pop_message(&req.request_digest, &req.transaction_id, &req.invite_id);
            verify_with(&req.ed_pub_der, KeyType::ED25519, &req.pop_ed, &message)
                .map_err(|e| format!("Ed25519 PoP: {e}"))?;
            verify_with(&req.mldsa_pub_der, KeyType::ML_DSA_65, &req.pop_mldsa, &message)
                .map_err(|e| format!("ML-DSA-65 PoP: {e}"))?;
            Ok(())
        }
        #[cfg(not(feature = "openssl-inner-tls"))]
        {
            let _ = req;
            Err("openssl-inner-tls feature required for PoP verification".to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

/// Validate `link_id_hex`: exactly 32 hex chars. Returns lowercase-normalized
/// form. Anything else (`../evil`, slashes, bad length) is rejected so the
/// filename can never escape `dir`.
fn validate_link_id(link_id_hex: &str) -> Result<String, String> {
    if link_id_hex.len() != 32 || !link_id_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("link_id must be exactly 32 hex characters".to_string());
    }
    Ok(link_id_hex.to_ascii_lowercase())
}

fn inflight_path(dir: &Path, link_id_hex: &str) -> Result<PathBuf, String> {
    let id = validate_link_id(link_id_hex)?;
    Ok(dir.join(format!("inflight-{id}.bin")))
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if dir.exists() {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to tighten dir permissions: {e}"))?;
    } else {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("failed to create private dir: {e}"))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(_dir: &Path) -> Result<(), String> {
    Err("unix permissions required".to_string())
}

#[cfg(unix)]
fn fsync_dir(dir: &Path) -> Result<(), String> {
    std::fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("failed to fsync dir: {e}"))
}

#[cfg(not(unix))]
fn fsync_dir(_dir: &Path) -> Result<(), String> {
    Ok(())
}

/// Atomically write `bytes` to `path` with mode 0600: unique temp file in the
/// same directory, fsync file, rename, fsync directory.
fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path
        .parent()
        .ok_or_else(|| "path has no parent directory".to_string())?;
    let mut suffix = [0u8; 8];
    fill_random(&mut suffix)?;
    let tmp_name = format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("inflight"),
        std::process::id(),
        suffix.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let tmp = dir.join(tmp_name);
    let write_result = (|| -> Result<(), String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("failed to create temp state file: {e}"))?;
        use std::io::Write;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write inflight state: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("failed to fsync inflight state: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed to commit inflight state: {e}")
    })?;
    fsync_dir(dir)
}

fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(feature = "openssl-inner-tls")]
    {
        return openssl::rand::rand_bytes(buf)
            .map_err(|e| format!("OS RNG failed: {e}"));
    }
    #[cfg(not(feature = "openssl-inner-tls"))]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
        f.read_exact(buf)
            .map_err(|e| format!("failed to read /dev/urandom: {e}"))
    }
}

fn read_inflight(path: &Path) -> Result<InflightEnrollment, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("failed to read inflight state: {e}"))?;
    InflightEnrollment::from_bytes(&bytes)
}

/// Load the persisted inflight state for `link_id_hex` if present (validating
/// invite binding and secret hash — never regenerating), otherwise create,
/// persist atomically (dir 0700, file 0600), and return a fresh transaction
/// with a fresh device key pair and random `transaction_id`.
pub fn load_or_create_inflight(
    dir: &Path,
    invite_id: [u8; 16],
    link_id_hex: &str,
    secret32: &[u8; 32],
    now_us: u64,
) -> Result<InflightEnrollment, String> {
    let path = inflight_path(dir, link_id_hex)?;
    ensure_private_dir(dir)?;
    if path.exists() {
        let existing = read_inflight(&path)?;
        if existing.invite_id != invite_id {
            return Err("persisted inflight state is bound to a different invite".to_string());
        }
        if existing.secret_hash != sha256(secret32) {
            return Err("persisted inflight state secret hash mismatch".to_string());
        }
        // The stored keys must still derive the stored request digest.
        let keys = existing.device_keys()?;
        if compute_request_digest(&invite_id, &keys.ed_pub_der, &keys.mldsa_pub_der)
            != existing.request_digest
        {
            return Err("persisted inflight state keys/digest inconsistent".to_string());
        }
        return Ok(existing);
    }
    let keys = ClientDeviceKeys::generate()?;
    let mut transaction_id = [0u8; 16];
    fill_random(&mut transaction_id)?;
    let state = InflightEnrollment {
        invite_id,
        transaction_id,
        request_digest: compute_request_digest(&invite_id, &keys.ed_pub_der, &keys.mldsa_pub_der),
        secret_hash: sha256(secret32),
        ed_seed: keys.ed_seed,
        mldsa_seed: keys.ml_dsa_seed,
        started_at_us: now_us,
        delivered_result_b64: None,
    };
    atomic_write_private(&path, &state.to_bytes())?;
    Ok(state)
}

/// Verify `result_bytes` against `expected_result_digest`, then persist it in
/// the inflight state (atomically) before returning the bytes. Idempotent:
/// re-recording the identical bytes returns them; different bytes — even with
/// a matching digest of their own — are rejected and the original is kept.
pub fn record_delivered_result(
    dir: &Path,
    invite_id: [u8; 16],
    link_id_hex: &str,
    result_bytes: &[u8],
    expected_result_digest: &[u8; 32],
) -> Result<Vec<u8>, String> {
    if result_bytes.is_empty() {
        return Err("empty enrollment result".to_string());
    }
    if sha256(result_bytes) != *expected_result_digest {
        return Err("result digest mismatch".to_string());
    }
    let path = inflight_path(dir, link_id_hex)?;
    let mut state = read_inflight(&path)?;
    if state.invite_id != invite_id {
        return Err("persisted inflight state is bound to a different invite".to_string());
    }
    if let Some(existing_b64) = &state.delivered_result_b64 {
        let existing = b64_decode(existing_b64)?;
        if existing == result_bytes {
            return Ok(existing);
        }
        return Err(
            "idempotency violation: server returned a different result for the same transaction"
                .to_string(),
        );
    }
    state.delivered_result_b64 = Some(b64_encode(result_bytes));
    atomic_write_private(&path, &state.to_bytes())?;
    Ok(result_bytes.to_vec())
}

/// Delete exactly `inflight-<link_id>.bin` (idempotent) and fsync the dir.
pub fn clear_inflight(dir: &Path, link_id_hex: &str) -> Result<(), String> {
    let path = inflight_path(dir, link_id_hex)?;
    match std::fs::remove_file(&path) {
        Ok(()) => fsync_dir(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to remove inflight state: {e}")),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const SECRET: [u8; 32] = [0xAB; 32];
    const INVITE: [u8; 16] = [0x11; 16];
    const LINK_ID: &str = "00112233445566778899aabbccddeeff";

    fn hex32(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn fresh_state() -> InflightEnrollment {
        let keys = ClientDeviceKeys::generate().expect("key generation must work");
        let mut tx = [0u8; 16];
        tx.copy_from_slice(&sha256(b"test-transaction-seed")[..16]);
        InflightEnrollment {
            invite_id: INVITE,
            transaction_id: tx,
            request_digest: compute_request_digest(&INVITE, &keys.ed_pub_der, &keys.mldsa_pub_der),
            secret_hash: sha256(&SECRET),
            ed_seed: keys.ed_seed,
            mldsa_seed: keys.ml_dsa_seed,
            started_at_us: 1_700_000_000_000_000,
            delivered_result_b64: None,
        }
    }

    /// Unique 0700 temp dir under $HOME (per task rules), removed on drop.
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
            let mut suffix = [0u8; 6];
            fill_random(&mut suffix).unwrap();
            let path = PathBuf::from(home).join(format!(
                ".boreas-enroll-test-{}-{}-{}",
                tag,
                std::process::id(),
                suffix.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ));
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&path)
                .expect("create temp dir");
            TempDir(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            hex32(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex32(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 HMAC-SHA256 test case 1 (key = 20 x 0x0b).
        assert_eq!(
            hex32(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn base64_roundtrip_and_vectors() {
        assert_eq!(b64_encode(b""), "");
        assert_eq!(b64_encode(b"f"), "Zg==");
        assert_eq!(b64_encode(b"fo"), "Zm8=");
        assert_eq!(b64_encode(b"foo"), "Zm9v");
        assert_eq!(b64_encode(b"hello world"), "aGVsbG8gd29ybGQ=");
        assert_eq!(b64_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(b64_decode("Zg==").unwrap(), b"f");
        let blob: Vec<u8> = (0u8..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&blob)).unwrap(), blob);
        assert!(b64_decode("!!!").is_err());
        assert!(b64_decode("Zg=").is_err());
    }

    #[test]
    fn generate_build_verify_roundtrip() {
        let state = fresh_state();
        let keys = state.device_keys().unwrap();
        assert_eq!(keys.ed_pub_der.len(), 44, "Ed25519 SPKI DER is 44 bytes");
        assert!(keys.mldsa_pub_der.len() > 1952, "ML-DSA-65 SPKI DER length");
        let req = state.build_request(Some(&SECRET)).unwrap();
        assert_eq!(req.pop_ed.len(), 64, "Ed25519 signature length");
        assert_eq!(req.pop_mldsa.len(), 3309, "ML-DSA-65 signature length");
        assert_ne!(req.secret_proof, [0u8; 32]);
        // Ed25519 is deterministic; ML-DSA-65 signatures are randomized, so
        // only the Ed25519 PoP (and the HMAC proof) must repeat exactly.
        let req2 = state.build_request(Some(&SECRET)).unwrap();
        assert_eq!(req.pop_ed, req2.pop_ed);
        assert_eq!(req.secret_proof, req2.secret_proof);
        assert_eq!(req.request_digest, req2.request_digest);
        InflightEnrollment::verify_request(&req).expect("valid request must verify");
    }

    #[test]
    fn secret_proof_zero_without_secret() {
        let state = fresh_state();
        let req = state.build_request(None).unwrap();
        assert_eq!(req.secret_proof, [0u8; 32]);
        InflightEnrollment::verify_request(&req).unwrap();
        // A wrong secret yields a different (still well-formed) proof.
        let other = state.build_request(Some(&[0xCD; 32])).unwrap();
        assert_ne!(other.secret_proof, req.secret_proof);
    }

    #[test]
    fn tampered_pop_ed_rejected() {
        let state = fresh_state();
        let mut req = state.build_request(Some(&SECRET)).unwrap();
        req.pop_ed[0] ^= 0x01;
        assert!(InflightEnrollment::verify_request(&req).is_err());
    }

    #[test]
    fn tampered_pop_mldsa_rejected() {
        let state = fresh_state();
        let mut req = state.build_request(Some(&SECRET)).unwrap();
        let last = req.pop_mldsa.len() - 1;
        req.pop_mldsa[last] ^= 0x80;
        assert!(InflightEnrollment::verify_request(&req).is_err());
    }

    #[test]
    fn replaced_ed_pubkey_rejected() {
        let state = fresh_state();
        let mut req = state.build_request(Some(&SECRET)).unwrap();
        let other = ClientDeviceKeys::generate().unwrap();
        req.ed_pub_der = other.ed_pub_der;
        assert!(InflightEnrollment::verify_request(&req).is_err());
    }

    #[test]
    fn tampered_request_digest_rejected() {
        let state = fresh_state();
        let mut req = state.build_request(Some(&SECRET)).unwrap();
        req.request_digest[0] ^= 0x01;
        assert!(InflightEnrollment::verify_request(&req).is_err());
    }

    #[test]
    fn tampered_transaction_or_invite_rejected() {
        let state = fresh_state();
        let mut req = state.build_request(Some(&SECRET)).unwrap();
        req.transaction_id[0] ^= 0x01;
        assert!(InflightEnrollment::verify_request(&req).is_err());
        let mut req2 = state.build_request(Some(&SECRET)).unwrap();
        req2.invite_id[0] ^= 0x01;
        assert!(InflightEnrollment::verify_request(&req2).is_err());
        let mut req3 = state.build_request(Some(&SECRET)).unwrap();
        req3.pop_ed.clear();
        assert!(InflightEnrollment::verify_request(&req3).is_err());
    }

    #[test]
    fn state_bytes_roundtrip_and_corruption() {
        let mut state = fresh_state();
        state.delivered_result_b64 = Some(b64_encode(b"result-bytes"));
        let bytes = state.to_bytes();
        let back = InflightEnrollment::from_bytes(&bytes).unwrap();
        assert_eq!(back, state);
        let mut corrupt = bytes.clone();
        corrupt[20] ^= 0x01;
        assert!(InflightEnrollment::from_bytes(&corrupt).is_err());
        assert!(InflightEnrollment::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(InflightEnrollment::from_bytes(b"short").is_err());
    }

    #[test]
    fn load_or_create_is_stable_across_restarts() {
        let tmp = TempDir::new("stable");
        let dir = tmp.path().join("state");
        let first = load_or_create_inflight(&dir, INVITE, LINK_ID, &SECRET, 111).unwrap();
        // Second "boot" with a later clock must NOT rotate anything.
        let second = load_or_create_inflight(&dir, INVITE, LINK_ID, &SECRET, 999_999).unwrap();
        assert_eq!(first.transaction_id, second.transaction_id);
        assert_eq!(first.ed_seed, second.ed_seed);
        assert_eq!(first.mldsa_seed, second.mldsa_seed);
        assert_eq!(first.started_at_us, 111);

        let file = dir.join(format!("inflight-{LINK_ID}.bin"));
        let file_mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(file_mode & 0o777, 0o600, "state file must be 0600");
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(dir_mode & 0o777, 0o700, "state dir must be 0700");

        let raw = std::fs::read(&file).unwrap();
        // Secret itself must never appear; only its SHA-256 hash is stored.
        assert!(
            !raw.windows(SECRET.len()).any(|w| w == SECRET.as_slice()),
            "secret32 plaintext must not be persisted"
        );
        assert!(raw.windows(32).any(|w| w == sha256(&SECRET).as_slice()));

        // The recovered state still builds a verifiable request.
        let req = second.build_request(Some(&SECRET)).unwrap();
        InflightEnrollment::verify_request(&req).unwrap();
    }

    #[test]
    fn load_or_create_rejects_wrong_secret_and_invite() {
        let tmp = TempDir::new("bind");
        let dir = tmp.path();
        let _ = load_or_create_inflight(dir, INVITE, LINK_ID, &SECRET, 1).unwrap();
        assert!(load_or_create_inflight(dir, INVITE, LINK_ID, &[0xCD; 32], 2).is_err());
        assert!(load_or_create_inflight(dir, [0x22; 16], LINK_ID, &SECRET, 2).is_err());
    }

    #[test]
    fn bad_link_id_rejected() {
        let tmp = TempDir::new("linkid");
        let dir = tmp.path();
        for bad in ["../evil", "zz112233445566778899aabbccddeeff", "abcd", "", "0011223344556677 899aabbccddeeff"] {
            assert!(
                load_or_create_inflight(dir, INVITE, bad, &SECRET, 1).is_err(),
                "must reject link id {bad:?}"
            );
            assert!(clear_inflight(dir, bad).is_err(), "clear must reject {bad:?}");
            let digest = sha256(b"x");
            assert!(
                record_delivered_result(dir, INVITE, bad, b"x", &digest).is_err(),
                "record must reject {bad:?}"
            );
        }
        // Nothing may have been created by the rejected calls.
        assert!(!dir.join("evil").exists());
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
    }

    #[test]
    fn record_delivered_result_persists_and_is_idempotent() {
        let tmp = TempDir::new("deliver");
        let dir = tmp.path();
        let _ = load_or_create_inflight(dir, INVITE, LINK_ID, &SECRET, 1).unwrap();
        let result = b"enrollment-result-bytes".to_vec();
        let digest = sha256(&result);

        // Wrong digest: rejected, nothing persisted.
        let bad_digest = sha256(b"not the result");
        assert!(
            record_delivered_result(dir, INVITE, LINK_ID, &result, &bad_digest).is_err()
        );
        let state = load_or_create_inflight(dir, INVITE, LINK_ID, &SECRET, 2).unwrap();
        assert_eq!(state.delivered_result_b64, None);

        // Happy path persists.
        let got = record_delivered_result(dir, INVITE, LINK_ID, &result, &digest).unwrap();
        assert_eq!(got, result);
        let state = load_or_create_inflight(dir, INVITE, LINK_ID, &SECRET, 3).unwrap();
        assert_eq!(
            b64_decode(state.delivered_result_b64.as_deref().unwrap()).unwrap(),
            result
        );

        // Same bytes again: idempotent success, same return.
        let again = record_delivered_result(dir, INVITE, LINK_ID, &result, &digest).unwrap();
        assert_eq!(again, result);

        // Different bytes claimed under the ORIGINAL digest: digest check rejects.
        assert!(
            record_delivered_result(dir, INVITE, LINK_ID, b"different", &digest).is_err()
        );
        // Different bytes under their OWN correct digest: idempotency check rejects
        // and the original result is preserved untouched.
        let other = b"different-result".to_vec();
        let other_digest = sha256(&other);
        assert!(record_delivered_result(dir, INVITE, LINK_ID, &other, &other_digest).is_err());
        let state = load_or_create_inflight(dir, INVITE, LINK_ID, &SECRET, 4).unwrap();
        assert_eq!(
            b64_decode(state.delivered_result_b64.as_deref().unwrap()).unwrap(),
            result
        );
    }

    #[test]
    fn record_without_inflight_fails() {
        let tmp = TempDir::new("noinflight");
        let result = b"r".to_vec();
        let digest = sha256(&result);
        assert!(record_delivered_result(tmp.path(), INVITE, LINK_ID, &result, &digest).is_err());
    }

    #[test]
    fn clear_inflight_removes_and_next_load_is_fresh() {
        let tmp = TempDir::new("clear");
        let dir = tmp.path();
        let first = load_or_create_inflight(dir, INVITE, LINK_ID, &SECRET, 1).unwrap();
        let file = dir.join(format!("inflight-{LINK_ID}.bin"));
        assert!(file.exists());
        clear_inflight(dir, LINK_ID).unwrap();
        assert!(!file.exists());
        // Clearing again is a no-op success.
        clear_inflight(dir, LINK_ID).unwrap();
        // A new load must mint a brand-new transaction (and keys).
        let second = load_or_create_inflight(dir, INVITE, LINK_ID, &SECRET, 2).unwrap();
        assert_ne!(first.transaction_id, second.transaction_id);
        assert_ne!(first.ed_seed, second.ed_seed);
    }
}
