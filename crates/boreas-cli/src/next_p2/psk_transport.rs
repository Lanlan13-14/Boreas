#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! `psk_transport` — secret-based authenticated encrypted transport channel
//! for `boreas-enroll` online joining (zero new ports).
//!
//! Both peers hold the same high-entropy 256-bit invitation secret
//! (`secret32`, from the invite link fragment). Any blocking
//! `Read + Write` stream (TCP socket, `UnixStream`, ...) is upgraded into
//! a confidential, integrity-protected channel with server-side proof of
//! secret possession and replay protection.
//!
//! # Wire protocol (`boreas-enroll-psk-v1`)
//!
//! Client → server, first flight (33 bytes):
//!
//! ```text
//! 'B' (0x42) || invite_id (16B) || client_nonce (16B, random)
//! ```
//!
//! `0x42` is the PSK magic byte. A TLS ClientHello always starts with
//! `0x16`, so a socket demultiplexer can route invite connections by
//! peeking at the first byte (see [`tcp_first_byte_peek`], which does not
//! consume it). `invite_id` is public: it lets the server locate which
//! invitation's `secret32` to use. The server must therefore hold the
//! `secret32` of active invitations (persisted only under a `0700`
//! directory / `0600` file, or in memory) — a bare secret hash can index
//! an invitation but cannot derive session keys.
//!
//! Key derivation (HKDF-SHA256, IKM = `secret32`,
//! salt = `client_nonce || server_nonce`, info = `b"boreas-enroll-psk-v1"`):
//!
//! ```text
//! OKM(64B) = enc_key (32B, AES-256-GCM) || auth_key (32B, HMAC-SHA256)
//! ```
//!
//! Key-confirmation handshake — both sides prove possession of the secret
//! before any business data flows, so a peer without `secret32` learns
//! nothing and can impersonate neither side:
//!
//! ```text
//! server → client: server_nonce (16B) || HMAC-SHA256(auth_key, "server-confirm") (32B)
//! client → server: HMAC-SHA256(auth_key, "client-confirm") (32B)
//! ```
//!
//! Encrypted frames (per message):
//!
//! ```text
//! ciphertext_len: u32 BE        (length of ciphertext||tag; plaintext ≤ 512 KiB)
//! nonce (12B)     = seq_be (8B) || direction_tag (4B)
//! ciphertext||tag (16B)
//! ```
//!
//! AES-256-GCM with `aad = nonce`, `seq` starting at 0 and strictly
//! increasing per direction (`c2s\0` client→server, `s2c\0`
//! server→client, so nonces never repeat across directions). The receiver
//! requires `seq == recv_seq` and the expected direction tag exactly, so
//! replays, reordering and reflection all fail.

use std::io::{Read, Write};

/// First byte of a PSK invite connection (`'B'`, 0x42).
///
/// Distinct from the TLS handshake record type `0x16`, so a plain socket
/// demultiplexer can route by peeking at a single byte.
pub const PSK_MAGIC_BYTE: u8 = 0x42;

/// HKDF info string (protocol name + version).
const HKDF_INFO: &[u8] = b"boreas-enroll-psk-v1";
/// HMAC label for the server's key-confirmation proof.
const SERVER_CONFIRM_LABEL: &[u8] = b"server-confirm";
/// HMAC label for the client's key-confirmation proof.
const CLIENT_CONFIRM_LABEL: &[u8] = b"client-confirm";
/// Direction tag bound into client→server frame nonces/AAD.
const DIR_C2S: &[u8; 4] = b"c2s\0";
/// Direction tag bound into server→client frame nonces/AAD.
const DIR_S2C: &[u8; 4] = b"s2c\0";

const INVITE_ID_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const FRAME_NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Maximum plaintext bytes per frame (512 KiB).
pub const MAX_PLAINTEXT_LEN: usize = 512 * 1024;
/// Maximum `ciphertext_len` on the wire (plaintext cap + tag).
const MAX_CIPHERTEXT_LEN: u32 = (MAX_PLAINTEXT_LEN + TAG_LEN) as u32;
/// First flight: magic(1) || invite_id(16) || client_nonce(16).
const CLIENT_HELLO_LEN: usize = 1 + INVITE_ID_LEN + NONCE_LEN;
/// Server flight: server_nonce(16) || confirm_server(32).
const SERVER_HELLO_LEN: usize = NONCE_LEN + 32;
/// Client key confirmation length.
const CLIENT_CONFIRM_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Fill `buf` from the OS RNG (OpenSSL under `openssl-inner-tls`, else
/// `/dev/urandom`). Never returns partial or predictable bytes.
fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(feature = "openssl-inner-tls")]
    {
        return openssl::rand::rand_bytes(buf).map_err(|e| format!("OS RNG failed: {e}"));
    }
    #[cfg(not(feature = "openssl-inner-tls"))]
    {
        use std::io::Read as _;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("open /dev/urandom: {e}"))?;
        f.read_exact(buf).map_err(|e| format!("read /dev/urandom: {e}"))
    }
}

/// Constant-time equality for fixed-size MAC comparisons. Lengths are
/// checked first (both sides are always 32-byte HMACs here); the byte
/// loop never short-circuits.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Best-effort overwrite; key material must not linger in freed buffers.
fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    std::hint::black_box(&*buf);
}

/// Build the 12-byte frame nonce / AAD: `seq_be(8B) || direction_tag(4B)`.
fn frame_nonce(seq: u64, direction_tag: &[u8; 4]) -> [u8; FRAME_NONCE_LEN] {
    let mut nonce = [0u8; FRAME_NONCE_LEN];
    nonce[..8].copy_from_slice(&seq.to_be_bytes());
    nonce[8..].copy_from_slice(direction_tag);
    nonce
}

fn read_exact_or_err<S: Read>(stream: &mut S, buf: &mut [u8]) -> Result<(), String> {
    stream.read_exact(buf).map_err(|e| format!("stream read failed: {e}"))
}

fn write_all_or_err<S: Write>(stream: &mut S, buf: &[u8]) -> Result<(), String> {
    stream.write_all(buf).map_err(|e| format!("stream write failed: {e}"))?;
    stream.flush().map_err(|e| format!("stream flush failed: {e}"))
}

// ---------------------------------------------------------------------------
// Crypto primitives (OpenSSL), with feature-off stubs
// ---------------------------------------------------------------------------

/// Derive `(enc_key, auth_key)` via HKDF-SHA256 from the invitation secret.
#[cfg(feature = "openssl-inner-tls")]
fn derive_keys(
    secret32: &[u8; 32],
    client_nonce: &[u8; NONCE_LEN],
    server_nonce: &[u8; NONCE_LEN],
) -> Result<([u8; 32], [u8; 32]), String> {
    let mut salt = [0u8; NONCE_LEN * 2];
    salt[..NONCE_LEN].copy_from_slice(client_nonce);
    salt[NONCE_LEN..].copy_from_slice(server_nonce);
    let mut okm = [0u8; 64];
    let res = openssl::kdf::hkdf(
        openssl::md::Md::sha256(),
        secret32,
        Some(&salt),
        Some(HKDF_INFO),
        openssl::kdf::HkdfMode::ExtractAndExpand,
        None,
        &mut okm,
    );
    zeroize(&mut salt);
    if let Err(e) = res {
        zeroize(&mut okm);
        return Err(format!("HKDF-SHA256 failed: {e}"));
    }
    let mut enc_key = [0u8; 32];
    let mut auth_key = [0u8; 32];
    enc_key.copy_from_slice(&okm[..32]);
    auth_key.copy_from_slice(&okm[32..]);
    zeroize(&mut okm);
    Ok((enc_key, auth_key))
}

/// HMAC-SHA256(`key`, `message`).
#[cfg(feature = "openssl-inner-tls")]
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> Result<[u8; 32], String> {
    let pkey = openssl::pkey::PKey::hmac(key).map_err(|e| format!("HMAC key setup failed: {e}"))?;
    let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &pkey)
        .map_err(|e| format!("HMAC signer setup failed: {e}"))?;
    signer.update(message).map_err(|e| format!("HMAC update failed: {e}"))?;
    let mac = signer.sign_to_vec().map_err(|e| format!("HMAC finish failed: {e}"))?;
    if mac.len() != 32 {
        return Err("HMAC-SHA256 produced unexpected length".to_string());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac);
    Ok(out)
}

/// AES-256-GCM seal: returns `ciphertext || tag(16B)`.
#[cfg(feature = "openssl-inner-tls")]
fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; FRAME_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let mut tag = [0u8; TAG_LEN];
    let mut ct = openssl::symm::encrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        key,
        Some(nonce),
        aad,
        plaintext,
        &mut tag,
    )
    .map_err(|e| format!("AES-256-GCM encrypt failed: {e}"))?;
    ct.extend_from_slice(&tag);
    Ok(ct)
}

/// AES-256-GCM open of `ciphertext || tag(16B)`; on any failure no
/// unauthenticated plaintext escapes.
#[cfg(feature = "openssl-inner-tls")]
fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; FRAME_NONCE_LEN],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>, String> {
    if ct_and_tag.len() < TAG_LEN {
        return Err("ciphertext shorter than AEAD tag".to_string());
    }
    let (ct, tag) = ct_and_tag.split_at(ct_and_tag.len() - TAG_LEN);
    openssl::symm::decrypt_aead(
        openssl::symm::Cipher::aes_256_gcm(),
        key,
        Some(nonce),
        aad,
        ct,
        tag,
    )
    .map_err(|_| "AES-256-GCM decrypt/authentication failed".to_string())
}

#[cfg(not(feature = "openssl-inner-tls"))]
fn derive_keys(
    _secret32: &[u8; 32],
    _client_nonce: &[u8; NONCE_LEN],
    _server_nonce: &[u8; NONCE_LEN],
) -> Result<([u8; 32], [u8; 32]), String> {
    Err("openssl-inner-tls feature required for PSK transport".to_string())
}

#[cfg(not(feature = "openssl-inner-tls"))]
fn hmac_sha256(_key: &[u8; 32], _message: &[u8]) -> Result<[u8; 32], String> {
    Err("openssl-inner-tls feature required for PSK transport".to_string())
}

#[cfg(not(feature = "openssl-inner-tls"))]
fn aead_seal(
    _key: &[u8; 32],
    _nonce: &[u8; FRAME_NONCE_LEN],
    _aad: &[u8],
    _plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    Err("openssl-inner-tls feature required for PSK transport".to_string())
}

#[cfg(not(feature = "openssl-inner-tls"))]
fn aead_open(
    _key: &[u8; 32],
    _nonce: &[u8; FRAME_NONCE_LEN],
    _aad: &[u8],
    _ct_and_tag: &[u8],
) -> Result<Vec<u8>, String> {
    Err("openssl-inner-tls feature required for PSK transport".to_string())
}

// ---------------------------------------------------------------------------
// Public channel type
// ---------------------------------------------------------------------------

/// An established PSK-encrypted channel over a blocking stream `S`.
///
/// Construct via [`PskStream::connect_client`] (client side) or
/// [`PskStream::accept_server`] (server side); both run the full
/// key-confirmation handshake before returning. Frames are strictly
/// sequenced per direction: [`write_msg`](Self::write_msg) increments
/// the send sequence, [`read_msg`](Self::read_msg) requires the exact
/// expected receive sequence.
pub struct PskStream<S> {
    stream: S,
    enc_key: [u8; 32],
    auth_key: [u8; 32],
    send_seq: u64,
    recv_seq: u64,
    is_client: bool,
}

impl<S> Drop for PskStream<S> {
    fn drop(&mut self) {
        zeroize(&mut self.enc_key);
        zeroize(&mut self.auth_key);
    }
}

impl<S: Read + Write> PskStream<S> {
    fn new(stream: S, enc_key: [u8; 32], auth_key: [u8; 32], is_client: bool) -> Self {
        PskStream { stream, enc_key, auth_key, send_seq: 0, recv_seq: 0, is_client }
    }

    fn send_tag(&self) -> &'static [u8; 4] {
        if self.is_client { DIR_C2S } else { DIR_S2C }
    }

    fn recv_tag(&self) -> &'static [u8; 4] {
        if self.is_client { DIR_S2C } else { DIR_C2S }
    }

    /// Client side: run the full client handshake over `stream` and
    /// return the encrypted channel.
    ///
    /// Sends `'B' || invite_id || client_nonce`, derives the session
    /// keys, verifies the server's key confirmation (constant-time; on
    /// mismatch aborts immediately, sending nothing further), then
    /// sends the client key confirmation.
    pub fn connect_client(mut stream: S, invite_id: [u8; 16], secret32: &[u8; 32]) -> Result<Self, String> {
        let mut client_nonce = [0u8; NONCE_LEN];
        fill_random(&mut client_nonce)?;

        let mut hello = [0u8; CLIENT_HELLO_LEN];
        hello[0] = PSK_MAGIC_BYTE;
        hello[1..1 + INVITE_ID_LEN].copy_from_slice(&invite_id);
        hello[1 + INVITE_ID_LEN..].copy_from_slice(&client_nonce);
        write_all_or_err(&mut stream, &hello)?;

        let mut server_hello = [0u8; SERVER_HELLO_LEN];
        read_exact_or_err(&mut stream, &mut server_hello)?;
        let mut server_nonce = [0u8; NONCE_LEN];
        server_nonce.copy_from_slice(&server_hello[..NONCE_LEN]);
        let received_confirm: [u8; 32] = server_hello[NONCE_LEN..].try_into().expect("32B tail");

        let (enc_key, auth_key) = derive_keys(secret32, &client_nonce, &server_nonce)?;
        let expected = hmac_sha256(&auth_key, SERVER_CONFIRM_LABEL)?;
        if !ct_eq(&expected, &received_confirm) {
            // Wrong secret or impostor server: abort before sending
            // anything derived from (our guess of) the secret.
            return Err("server key confirmation failed (wrong secret or impostor)".to_string());
        }
        let client_confirm = hmac_sha256(&auth_key, CLIENT_CONFIRM_LABEL)?;
        write_all_or_err(&mut stream, &client_confirm)?;
        Ok(PskStream::new(stream, enc_key, auth_key, true))
    }

    /// Server side: run the full server handshake over `stream`.
    ///
    /// The caller has already established that the stream's first byte
    /// is [`PSK_MAGIC_BYTE`] (e.g. via [`tcp_first_byte_peek`] +
    /// [`peek_and_connect_server`] for a `TcpStream`) *without*
    /// consuming it — this function reads the magic byte itself and
    /// rejects anything else. `lookup_secret` maps the client's
    /// (public) `invite_id` to that invitation's `secret32`; returning
    /// `None` rejects the connection immediately.
    ///
    /// Returns the established channel together with the `invite_id`
    /// the client presented.
    pub fn accept_server(
        mut stream: S,
        lookup_secret: impl Fn(&[u8; 16]) -> Option<[u8; 32]>,
    ) -> Result<(Self, [u8; 16]), String> {
        let mut magic = [0u8; 1];
        read_exact_or_err(&mut stream, &mut magic)?;
        if magic[0] != PSK_MAGIC_BYTE {
            return Err(format!("expected PSK magic byte 0x42, got 0x{:02x}", magic[0]));
        }
        let mut rest = [0u8; INVITE_ID_LEN + NONCE_LEN];
        read_exact_or_err(&mut stream, &mut rest)?;
        let mut invite_id = [0u8; INVITE_ID_LEN];
        invite_id.copy_from_slice(&rest[..INVITE_ID_LEN]);
        let mut client_nonce = [0u8; NONCE_LEN];
        client_nonce.copy_from_slice(&rest[INVITE_ID_LEN..]);

        let secret32 = match lookup_secret(&invite_id) {
            Some(s) => s,
            None => return Err("unknown invite_id".to_string()),
        };

        let mut server_nonce = [0u8; NONCE_LEN];
        fill_random(&mut server_nonce)?;
        let (enc_key, auth_key) = derive_keys(&secret32, &client_nonce, &server_nonce)?;

        let server_confirm = hmac_sha256(&auth_key, SERVER_CONFIRM_LABEL)?;
        let mut flight = [0u8; SERVER_HELLO_LEN];
        flight[..NONCE_LEN].copy_from_slice(&server_nonce);
        flight[NONCE_LEN..].copy_from_slice(&server_confirm);
        write_all_or_err(&mut stream, &flight)?;

        let mut client_confirm = [0u8; CLIENT_CONFIRM_LEN];
        read_exact_or_err(&mut stream, &mut client_confirm)?;
        let expected = hmac_sha256(&auth_key, CLIENT_CONFIRM_LABEL)?;
        if !ct_eq(&expected, &client_confirm) {
            return Err("client key confirmation failed (wrong secret)".to_string());
        }
        Ok((PskStream::new(stream, enc_key, auth_key, false), invite_id))
    }

    /// Encrypt and send one frame. `plaintext` may be empty and at most
    /// [`MAX_PLAINTEXT_LEN`] bytes.
    pub fn write_msg(&mut self, plaintext: &[u8]) -> Result<(), String> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(format!("plaintext too large: {} > {}", plaintext.len(), MAX_PLAINTEXT_LEN));
        }
        let nonce = frame_nonce(self.send_seq, self.send_tag());
        let ct_and_tag = aead_seal(&self.enc_key, &nonce, &nonce, plaintext)?;
        let mut header = [0u8; 4];
        header.copy_from_slice(&(ct_and_tag.len() as u32).to_be_bytes());
        write_all_or_err(&mut self.stream, &header)?;
        write_all_or_err(&mut self.stream, &nonce)?;
        write_all_or_err(&mut self.stream, &ct_and_tag)?;
        self.send_seq = self.send_seq.checked_add(1).ok_or_else(|| "send sequence exhausted".to_string())?;
        Ok(())
    }

    /// Receive, authenticate and decrypt one frame.
    ///
    /// The frame nonce's sequence must equal the expected receive
    /// sequence and carry the expected direction tag; replays,
    /// reordering and cross-direction reflections are all rejected.
    /// On any error the caller should drop the channel.
    pub fn read_msg(&mut self) -> Result<Vec<u8>, String> {
        let mut header = [0u8; 4];
        read_exact_or_err(&mut self.stream, &mut header)?;
        let len = u32::from_be_bytes(header);
        if len < TAG_LEN as u32 || len > MAX_CIPHERTEXT_LEN {
            return Err(format!("invalid ciphertext length {len}"));
        }
        let mut nonce = [0u8; FRAME_NONCE_LEN];
        read_exact_or_err(&mut self.stream, &mut nonce)?;
        let seq = u64::from_be_bytes(nonce[..8].try_into().expect("8B seq"));
        if seq != self.recv_seq {
            return Err(format!("sequence mismatch: got {seq}, expected {}", self.recv_seq));
        }
        if &nonce[8..] != self.recv_tag().as_slice() {
            return Err("direction tag mismatch (reflected or wrong-direction frame)".to_string());
        }
        let mut ct_and_tag = vec![0u8; len as usize];
        read_exact_or_err(&mut self.stream, &mut ct_and_tag)?;
        let plaintext = aead_open(&self.enc_key, &nonce, &nonce, &ct_and_tag)?;
        self.recv_seq = self.recv_seq.checked_add(1).ok_or_else(|| "receive sequence exhausted".to_string())?;
        Ok(plaintext)
    }

    /// Recover the underlying stream (keys are zeroized first).
    pub fn into_inner(self) -> S {
        let mut this = std::mem::ManuallyDrop::new(self);
        zeroize(&mut this.enc_key);
        zeroize(&mut this.auth_key);
        // SAFETY: `this` is ManuallyDrop, so `Drop` will not run; we have
        // already zeroized the keys above, and moving the stream out by
        // ptr::read is the only remaining field access.
        unsafe { std::ptr::read(&this.stream) }
    }
}

/// Peek at the first byte of a TCP stream without consuming it.
///
/// Used by socket demultiplexers: `PSK_MAGIC_BYTE` (0x42) routes to the
/// invite/PSK handler, `0x16` to ordinary TLS. Returns `UnexpectedEof`
/// if the peer closed before sending anything.
pub fn tcp_first_byte_peek(tcp: &std::net::TcpStream) -> std::io::Result<u8> {
    let mut buf = [0u8; 1];
    let n = tcp.peek(&mut buf)?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed before sending first byte",
        ));
    }
    Ok(buf[0])
}

/// Server-side convenience for `TcpStream`: peek at the first byte, and
/// if it is [`PSK_MAGIC_BYTE`] run [`PskStream::accept_server`] on the
/// (still unconsumed) stream. Any other first byte is rejected.
pub fn peek_and_connect_server(
    tcp: std::net::TcpStream,
    lookup_secret: impl Fn(&[u8; 16]) -> Option<[u8; 32]>,
) -> Result<(PskStream<std::net::TcpStream>, [u8; 16]), String> {
    let first = tcp_first_byte_peek(&tcp).map_err(|e| format!("peek first byte failed: {e}"))?;
    if first != PSK_MAGIC_BYTE {
        return Err(format!("not a PSK connection: first byte 0x{first:02x}"));
    }
    PskStream::accept_server(tcp, lookup_secret)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(all(test, feature = "openssl-inner-tls"))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    fn test_secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(0x2a);
        }
        s
    }

    fn test_invite() -> [u8; 16] {
        let mut s = [0u8; 16];
        for (i, b) in s.iter_mut().enumerate() {
            *b = 0x10 + i as u8;
        }
        s
    }

    fn with_timeout(stream: &UnixStream) {
        stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    }

    /// Spawn a server thread on one end of a UnixStream pair; returns the
    /// channel end for the client plus a receiver for the server result.
    fn spawn_server(
        server_secret: [u8; 32],
        expected_invite: [u8; 16],
    ) -> (UnixStream, mpsc::Receiver<Result<PskStream<UnixStream>, String>>) {
        let (client_end, server_end) = UnixStream::pair().unwrap();
        with_timeout(&client_end);
        with_timeout(&server_end);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = PskStream::accept_server(server_end, |id| {
                if *id == expected_invite { Some(server_secret) } else { None }
            })
            .map(|(stream, _invite)| stream);
            let _ = tx.send(res);
        });
        (client_end, rx)
    }

    fn establish_pair(
        client_secret: [u8; 32],
        server_secret: [u8; 32],
    ) -> (PskStream<UnixStream>, PskStream<UnixStream>) {
        let invite = test_invite();
        let (client_end, rx) = spawn_server(server_secret, invite);
        let client = PskStream::connect_client(client_end, invite, &client_secret)
            .expect("client handshake must succeed");
        let server = rx.recv().expect("server thread must report").expect("server handshake must succeed");
        (client, server)
    }

    /// Craft a raw wire frame exactly as `write_msg` would emit it.
    fn craft_frame(
        channel: &PskStream<UnixStream>,
        seq: u64,
        direction_tag: &[u8; 4],
        plaintext: &[u8],
        tamper: bool,
    ) -> Vec<u8> {
        let nonce = frame_nonce(seq, direction_tag);
        let mut ct = aead_seal(&channel.enc_key, &nonce, &nonce, plaintext).unwrap();
        if tamper {
            let last = ct.len() - 1;
            ct[last] ^= 0xff;
        }
        let mut wire = Vec::with_capacity(4 + FRAME_NONCE_LEN + ct.len());
        wire.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&ct);
        wire
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| ((i as u32).wrapping_mul(31).wrapping_add(seed as u32) % 251) as u8).collect()
    }

    #[test]
    fn bidirectional_three_messages_each_direction() {
        let secret = test_secret();
        let (mut client, mut server) = establish_pair(secret, secret);
        let to_server = vec![Vec::new(), pattern(100, 1), pattern(100 * 1024, 2)];
        for msg in &to_server {
            client.write_msg(msg).unwrap();
        }
        for msg in &to_server {
            assert_eq!(&server.read_msg().unwrap(), msg);
        }
        let to_client = vec![Vec::new(), pattern(100, 3), pattern(100 * 1024, 4)];
        for msg in &to_client {
            server.write_msg(msg).unwrap();
        }
        for msg in &to_client {
            assert_eq!(&client.read_msg().unwrap(), msg);
        }
    }

    #[test]
    fn wrong_secret_fails_both_sides() {
        let invite = test_invite();
        let mut wrong = test_secret();
        wrong[0] ^= 0xff;
        let (client_end, rx) = spawn_server(test_secret(), invite);
        let client_res = PskStream::connect_client(client_end, invite, &wrong);
        assert!(client_res.is_err(), "wrong secret must fail server-confirm verification");
        // Server must also fail: the client aborts and closes, so the
        // server either sees EOF or a bad confirmation.
        let server_res = rx.recv().unwrap();
        assert!(server_res.is_err(), "server must reject wrong-secret client");
    }

    #[test]
    fn unknown_invite_id_rejected() {
        let invite = test_invite();
        let unknown = [0xeeu8; 16];
        let (client_end, rx) = spawn_server(test_secret(), invite);
        let client_res = PskStream::connect_client(client_end, unknown, &test_secret());
        assert!(client_res.is_err());
        let server_res = rx.recv().unwrap();
        assert!(server_res.is_err(), "server lookup returning None must reject");
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let secret = test_secret();
        let (mut client, mut server) = establish_pair(secret, secret);
        let wire = craft_frame(&client, 0, DIR_C2S, b"tamper target", true);
        client.stream.write_all(&wire).unwrap();
        client.stream.flush().unwrap();
        let err = server.read_msg().expect_err("AEAD must reject tampered ciphertext");
        assert!(err.contains("authentication"), "unexpected error: {err}");
    }

    #[test]
    fn replayed_frame_rejected() {
        let secret = test_secret();
        let (mut client, mut server) = establish_pair(secret, secret);
        let wire = craft_frame(&client, 0, DIR_C2S, b"replay-me", false);
        client.stream.write_all(&wire).unwrap();
        client.stream.flush().unwrap();
        assert_eq!(server.read_msg().unwrap(), b"replay-me");
        // Same bytes again: seq 0 != expected recv_seq 1.
        client.stream.write_all(&wire).unwrap();
        client.stream.flush().unwrap();
        let err = server.read_msg().expect_err("replayed frame must be rejected");
        assert!(err.contains("sequence mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn reflected_frame_direction_rejected() {
        let secret = test_secret();
        let (mut client, mut server) = establish_pair(secret, secret);
        // A genuine client→server frame (c2s tag, seq 0) reflected back
        // at the client, whose next expected frame is s2c seq 0.
        let wire = craft_frame(&client, 0, DIR_C2S, b"reflect me", false);
        server.stream.write_all(&wire).unwrap();
        server.stream.flush().unwrap();
        let err = client.read_msg().expect_err("reflected frame must be rejected");
        assert!(err.contains("direction tag mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn tcp_first_byte_peek_does_not_consume() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let first = tcp_first_byte_peek(&stream).unwrap();
            let again = tcp_first_byte_peek(&stream).unwrap();
            assert_eq!(first, PSK_MAGIC_BYTE);
            assert_eq!(again, first, "second peek must see the same byte");
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            assert_eq!(buf, [PSK_MAGIC_BYTE, 1, 2, 3], "peeked byte must still be readable");
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(&[PSK_MAGIC_BYTE, 1, 2, 3]).unwrap();
        client.flush().unwrap();
        handle.join().expect("peek thread must succeed");
    }

    #[test]
    fn oversized_plaintext_rejected_without_consuming_seq() {
        let secret = test_secret();
        let (mut client, mut server) = establish_pair(secret, secret);
        let too_big = vec![0xabu8; MAX_PLAINTEXT_LEN + 1];
        assert!(client.write_msg(&too_big).is_err());
        client.write_msg(b"after-oversize").unwrap();
        assert_eq!(server.read_msg().unwrap(), b"after-oversize");
    }

    #[test]
    fn wrong_magic_byte_rejected_by_server() {
        let (mut raw, server_end) = UnixStream::pair().unwrap();
        with_timeout(&raw);
        with_timeout(&server_end);
        raw.write_all(&[0x16]).unwrap(); // TLS handshake record type, not 'B'
        raw.flush().unwrap();
        let err = PskStream::accept_server(server_end, |_| Some(test_secret()))
            .err()
            .expect("non-PSK first byte must be rejected");
        assert!(err.contains("magic byte"), "unexpected error: {err}");
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn wire_carries_no_secret_or_plaintext() {
        let secret = test_secret();
        let invite = test_invite();
        let (client_end, proxy_a) = UnixStream::pair().unwrap();
        let (proxy_b, server_end) = UnixStream::pair().unwrap();
        for s in [&client_end, &proxy_a, &proxy_b, &server_end] {
            with_timeout(s);
        }
        let captured = Arc::new(Mutex::new(Vec::new()));
        let mut pumps = Vec::new();
        // Two explicit pump threads (client→server and server→client).
        let cap1 = Arc::clone(&captured);
        let (pa1, pb1) = (proxy_a.try_clone().unwrap(), proxy_b.try_clone().unwrap());
        pumps.push(std::thread::spawn(move || pump(pa1, pb1, cap1)));
        let cap2 = Arc::clone(&captured);
        let (pa2, pb2) = (proxy_b.try_clone().unwrap(), proxy_a.try_clone().unwrap());
        pumps.push(std::thread::spawn(move || pump(pa2, pb2, cap2)));
        drop(proxy_a);
        drop(proxy_b);

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = PskStream::accept_server(server_end, |id| {
                if *id == invite { Some(secret) } else { None }
            })
            .map(|(s, _)| s);
            let _ = tx.send(res);
        });
        let mut client = PskStream::connect_client(client_end, invite, &secret).unwrap();
        let mut server = rx.recv().unwrap().unwrap();
        const MARKER: &[u8] = b"PLAINTEXT-MARKER-DO-NOT-LEAK";
        client.write_msg(MARKER).unwrap();
        assert_eq!(server.read_msg().unwrap(), MARKER);
        server.write_msg(b"reply-marker").unwrap();
        assert_eq!(client.read_msg().unwrap(), b"reply-marker");
        drop(client);
        drop(server);
        for h in pumps {
            let _ = h.join();
        }
        let wire = captured.lock().unwrap();
        assert!(!wire.is_empty());
        assert_eq!(wire[0], PSK_MAGIC_BYTE, "first wire byte must be the PSK magic");
        assert!(!contains(&wire, &secret), "secret32 must never appear on the wire");
        assert!(!contains(&wire, MARKER), "plaintext must never appear on the wire");
        assert!(!contains(&wire, b"reply-marker"));
    }

    fn pump(mut reader: UnixStream, mut writer: UnixStream, sink: Arc<Mutex<Vec<u8>>>) {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    sink.lock().unwrap().extend_from_slice(&buf[..n]);
                    if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            }
        }
        let _ = writer.shutdown(std::net::Shutdown::Write);
    }

    #[test]
    fn tcp_loopback_peek_and_connect_roundtrip() {
        let secret = test_secret();
        let invite = test_invite();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let res = peek_and_connect_server(stream, |id| {
                if *id == invite { Some(secret) } else { None }
            })
            .map(|(s, _)| s);
            let _ = tx.send(res);
        });
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        let mut client = PskStream::connect_client(tcp, invite, &secret).unwrap();
        let mut server = rx.recv().unwrap().unwrap();
        client.write_msg(b"via-tcp").unwrap();
        assert_eq!(server.read_msg().unwrap(), b"via-tcp");
        server.write_msg(b"tcp-reply").unwrap();
        assert_eq!(client.read_msg().unwrap(), b"tcp-reply");
    }
}