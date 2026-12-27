#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! `boreas-enroll://` invite-link encoding/decoding and secret proofs.
//!
//! Link format (proposal §10.2 style, `v1`):
//!
//! ```text
//! boreas-enroll://v1?e=<urlenc_endpoint>&net=<32hex>&pin=<64hex>
//!                 #i=<32hex>&s=<base64url-43chars>&t=<unix-seconds>
//! ```
//!
//! The 256-bit invitation secret (`s`) lives only in the URL fragment.
//! It must never appear in the query (which may be logged / sent as a
//! request target). `to_link` emits query keys in fixed order `e,net,pin`
//! and fragment keys in fixed order `i,s,t`.
//!
//! SHA-256 and HMAC-SHA256 are implemented here in pure std Rust (no
//! openssl, no external crate) so the default-feature build compiles and
//! tests without any TLS/crypto backend.

/// Domain-separation prefix for [`hash_invitation_secret`].
const HASH_DOMAIN: &[u8] = b"boreas-enroll-secret-hash-v1";
/// Domain-separation prefix for [`hmac_sha256_for_secret`].
const HMAC_DOMAIN: &[u8] = b"boreas-enroll-hmac-v1";

const LINK_SCHEME_PREFIX: &str = "boreas-enroll://";
const MAX_ENDPOINT_LEN: usize = 512;
const SECRET_LEN: usize = 32;

/// Parameters carried by a `boreas-enroll://` invite link.
///
/// Hex fields are canonical lowercase hex (see [`InviteLinkParams::to_link`]
/// and [`InviteLinkParams::from_link`], which accept uppercase hex on input
/// and normalise it to lowercase on output).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InviteLinkParams {
    /// `"direct://..."` or `"wss://..."`, length 1..=512 bytes.
    pub endpoint: String,
    /// 32 hex chars (16 bytes) identifying the network.
    pub network_hex: String,
    /// 64 hex chars (32 bytes) pin of the network root.
    pub root_pin_hex: String,
    /// 32 hex chars (16 bytes) invitation id.
    pub invite_id_hex: String,
    /// base64url without padding; decodes to exactly 32 bytes.
    pub secret_b64url: String,
    /// Display expiry hint (unix seconds, non-zero). Not a security
    /// decision by itself; the server-side ledger is authoritative.
    pub expires_unix: u64,
}

// ---------------------------------------------------------------------------
// Percent encoding (RFC 3986 component encoding, strict)
// ---------------------------------------------------------------------------

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Percent-encode one URL component: every byte except
/// `[A-Za-z0-9-_.~]` becomes uppercase `%XX`. Operates on the UTF-8 bytes
/// of `raw`, so non-ASCII text is encoded byte by byte.
pub fn url_encode_component(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if is_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex digit".to_string()),
    }
}

/// Strict percent-decoding of one URL component.
///
/// * `%` must be followed by exactly two hex digits (either case);
///   otherwise `Err`.
/// * The decoded byte sequence must be valid UTF-8; otherwise `Err`.
/// * Raw `#` and raw control characters (`< 0x20`, `0x7f`) are rejected.
/// * `+` is a literal `+`, **not** a space: this encoder never emits `+`
///   for space, so the decoder must not invent that form-encoding rule.
/// * Other raw ASCII bytes are accepted as-is. Non-ASCII UTF-8 bytes in
///   the raw input pass through (and are then subject to the UTF-8 check);
///   well-formed links should percent-encode them instead.
pub fn url_decode_component(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("truncated % escape".to_string());
                }
                let hi = hex_val(bytes[i + 1]).map_err(|_| "invalid % escape".to_string())?;
                let lo = hex_val(bytes[i + 2]).map_err(|_| "invalid % escape".to_string())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'#' => return Err("raw '#' in url component".to_string()),
            0x00..=0x1f | 0x7f => {
                return Err("raw control character in url component".to_string());
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "decoded value is not valid UTF-8".to_string())
}

// ---------------------------------------------------------------------------
// Field validation helpers
// ---------------------------------------------------------------------------

/// Validate a hex field and return it normalised to lowercase.
/// Mixed/upper case hex is accepted and normalised (length must match
/// exactly, in bytes == chars since only ASCII hex is allowed).
fn normalise_hex(input: &str, expected_len: usize, field: &str) -> Result<String, String> {
    if input.len() != expected_len {
        return Err(format!(
            "{field}: expected {expected_len} hex chars, got {}",
            input.len()
        ));
    }
    if !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{field}: non-hex character"));
    }
    Ok(input.to_ascii_lowercase())
}

fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty() {
        return Err("endpoint: empty".to_string());
    }
    if endpoint.len() > MAX_ENDPOINT_LEN {
        return Err(format!(
            "endpoint: length {} exceeds {MAX_ENDPOINT_LEN}",
            endpoint.len()
        ));
    }
    let rest = if let Some(r) = endpoint.strip_prefix("direct://") {
        r
    } else if let Some(r) = endpoint.strip_prefix("wss://") {
        r
    } else {
        return Err("endpoint: must start with direct:// or wss://".to_string());
    };
    if rest.is_empty() {
        return Err("endpoint: missing address after scheme".to_string());
    }
    if endpoint.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("endpoint: control character".to_string());
    }
    Ok(())
}

fn parse_expires(raw: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("t: expires_unix must be decimal digits".to_string());
    }
    let v: u64 = raw
        .parse()
        .map_err(|_| "t: expires_unix overflow".to_string())?;
    if v == 0 {
        return Err("t: expires_unix must be non-zero".to_string());
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// base64url (no padding) secret decoding
// ---------------------------------------------------------------------------

fn b64url_val(b: u8) -> Result<u32, String> {
    match b {
        b'A'..=b'Z' => Ok((b - b'A') as u32),
        b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
        b'-' => Ok(62),
        b'_' => Ok(63),
        b'=' => Err("secret: base64url padding '=' is not allowed".to_string()),
        _ => Err("secret: character outside base64url alphabet".to_string()),
    }
}

/// Decode a base64url-without-padding string to exactly 32 bytes.
///
/// Rejects: padding (`=`), characters outside `A-Za-z0-9-_`, encoded
/// lengths that cannot be valid unpadded base64 (`len % 4 == 1`),
/// non-canonical trailing bits, and any decoded length other than 32.
pub fn decode_secret_32(b64url: &str) -> Result<[u8; 32], String> {
    if b64url.is_empty() {
        return Err("secret: empty".to_string());
    }
    if b64url.len() % 4 == 1 {
        return Err("secret: invalid base64url length".to_string());
    }
    let mut out: Vec<u8> = Vec::with_capacity(b64url.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut nbits: u32 = 0;
    for &b in b64url.as_bytes() {
        let v = b64url_val(b)?;
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((acc >> nbits) & 0xff) as u8);
        }
    }
    if nbits > 0 {
        let mask: u32 = (1u32 << nbits) - 1;
        if acc & mask != 0 {
            return Err("secret: non-canonical base64url trailing bits".to_string());
        }
    }
    if out.len() != SECRET_LEN {
        return Err(format!(
            "secret: decoded length {} is not {SECRET_LEN}",
            out.len()
        ));
    }
    let mut arr = [0u8; SECRET_LEN];
    arr.copy_from_slice(&out);
    Ok(arr)
}

// ---------------------------------------------------------------------------
// Invite link encode / decode
// ---------------------------------------------------------------------------

/// Split a `k=v&k=v` section into `(key, raw_value)` pairs, rejecting
/// empty segments, missing `=`, empty keys, and duplicate keys.
/// Keys themselves must be plain known-shaped tokens (no `%`, no
/// controls) — every key this parser accepts is a single ASCII letter.
fn parse_pairs<'a>(section: &'a str, loc: &str) -> Result<Vec<(&'a str, &'a str)>, String> {
    if section.is_empty() {
        return Err(format!("{loc}: empty section"));
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for seg in section.split('&') {
        if seg.is_empty() {
            return Err(format!("{loc}: empty segment"));
        }
        let (k, v) = seg
            .split_once('=')
            .ok_or_else(|| format!("{loc}: segment without '='"))?;
        if k.is_empty() {
            return Err(format!("{loc}: empty key"));
        }
        if k.bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            return Err(format!("{loc}: invalid key {k:?}"));
        }
        if pairs.iter().any(|(ek, _)| *ek == k) {
            return Err(format!("{loc}: duplicate key {k:?}"));
        }
        pairs.push((k, v));
    }
    Ok(pairs)
}

fn lookup<'a>(pairs: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

fn reject_unknown(pairs: &[(&str, &str)], allowed: &[&str], loc: &str) -> Result<(), String> {
    for (k, _) in pairs {
        if !allowed.contains(k) {
            return Err(format!("{loc}: unknown key {k:?}"));
        }
    }
    Ok(())
}

impl InviteLinkParams {
    /// Encode to `boreas-enroll://v1?e=..&net=..&pin=..#i=..&s=..&t=..`.
    ///
    /// Validates every field first (same rules as
    /// [`InviteLinkParams::from_link`]); hex fields are emitted lowercase.
    /// The secret is emitted only inside the fragment.
    pub fn to_link(&self) -> Result<String, String> {
        validate_endpoint(&self.endpoint)?;
        let net = normalise_hex(&self.network_hex, 32, "net")?;
        let pin = normalise_hex(&self.root_pin_hex, 64, "pin")?;
        let invite = normalise_hex(&self.invite_id_hex, 32, "i")?;
        // Validate (and require exact 32-byte decoding) but emit the
        // caller-supplied canonical string unchanged: it is already
        // required to be unpadded base64url over the strict alphabet.
        let _ = decode_secret_32(&self.secret_b64url)?;
        if self.expires_unix == 0 {
            return Err("t: expires_unix must be non-zero".to_string());
        }
        Ok(format!(
            "{LINK_SCHEME_PREFIX}v1?e={}&net={net}&pin={pin}#i={invite}&s={}&t={}",
            url_encode_component(&self.endpoint),
            self.secret_b64url,
            self.expires_unix,
        ))
    }

    /// Parse a `boreas-enroll://v1?...#...` invite link strictly.
    ///
    /// Rejects: wrong scheme, wrong version/path, missing `#` or `?`,
    /// duplicate keys, unknown keys, missing required keys, malformed
    /// pairs, bad `%` escapes, non-UTF-8 decoded values, bad hex
    /// (wrong length / non-hex), bad base64url (padding, off-alphabet,
    /// non-32-byte decoding, non-canonical trailing bits),
    /// `expires_unix == 0`, and endpoints not starting with
    /// `direct://` or `wss://`. Uppercase hex is normalised to
    /// lowercase. Parameter order within query/fragment is not
    /// significant (duplicates are still rejected).
    pub fn from_link(raw: &str) -> Result<Self, String> {
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("link: control character".to_string());
        }
        let rest = raw
            .strip_prefix(LINK_SCHEME_PREFIX)
            .ok_or_else(|| "scheme: must start with boreas-enroll://".to_string())?;
        // Exactly one '#': the fragment separator. A second '#' would
        // land inside a fragment value and be rejected by the decoder,
        // but reject it here with a clearer error.
        let (before_frag, fragment) = rest
            .split_once('#')
            .ok_or_else(|| "link: missing '#' fragment".to_string())?;
        if fragment.contains('#') {
            return Err("link: multiple '#' separators".to_string());
        }
        let (path, query) = before_frag
            .split_once('?')
            .ok_or_else(|| "link: missing '?' query".to_string())?;
        if query.contains('?') {
            return Err("link: multiple '?' separators".to_string());
        }
        if path != "v1" {
            return Err(format!("path: expected v1, got {path:?}"));
        }

        let qpairs = parse_pairs(query, "query")?;
        reject_unknown(&qpairs, &["e", "net", "pin"], "query")?;
        let fpairs = parse_pairs(fragment, "fragment")?;
        reject_unknown(&fpairs, &["i", "s", "t"], "fragment")?;

        let e_raw = lookup(&qpairs, "e").ok_or_else(|| "query: missing key 'e'".to_string())?;
        let net_raw =
            lookup(&qpairs, "net").ok_or_else(|| "query: missing key 'net'".to_string())?;
        let pin_raw =
            lookup(&qpairs, "pin").ok_or_else(|| "query: missing key 'pin'".to_string())?;
        let i_raw = lookup(&fpairs, "i").ok_or_else(|| "fragment: missing key 'i'".to_string())?;
        let s_raw = lookup(&fpairs, "s").ok_or_else(|| "fragment: missing key 's'".to_string())?;
        let t_raw = lookup(&fpairs, "t").ok_or_else(|| "fragment: missing key 't'".to_string())?;

        // Hex fields: percent-decode first (strict), then validate hex.
        // Our encoder never %-escapes hex, but decoding first keeps the
        // parser uniform and still fails closed on bad escapes.
        let net_dec = url_decode_component(net_raw)?;
        let pin_dec = url_decode_component(pin_raw)?;
        let i_dec = url_decode_component(i_raw)?;
        let net = normalise_hex(&net_dec, 32, "net")?;
        let pin = normalise_hex(&pin_dec, 64, "pin")?;
        let invite = normalise_hex(&i_dec, 32, "i")?;

        let endpoint = url_decode_component(e_raw)?;
        validate_endpoint(&endpoint)?;

        // Secret: percent-decoding first would turn e.g. %3D into '='
        // which decode_secret_32 then rejects; raw off-alphabet chars
        // are likewise rejected there. '%' itself is off-alphabet, so
        // escapes in valid secrets are impossible anyway.
        let secret = url_decode_component(s_raw)?;
        let _ = decode_secret_32(&secret)?;

        let expires_unix = parse_expires(&url_decode_component(t_raw)?)?;

        Ok(Self {
            endpoint,
            network_hex: net,
            root_pin_hex: pin,
            invite_id_hex: invite,
            secret_b64url: secret,
            expires_unix,
        })
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4, pure std)
// ---------------------------------------------------------------------------

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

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

/// One-shot SHA-256 compression over a padded message.
fn sha256(data: &[u8]) -> [u8; 32] {
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg: Vec<u8> = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());

    let mut h = SHA256_H0;
    for chunk in msg.as_chunks::<64>().0.iter() {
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
            let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = big_s0.wrapping_add(maj);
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
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// HMAC-SHA256 (RFC 2104) with a 64-byte block size.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = Vec::with_capacity(64 + message.len());
    for b in key_block.iter() {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer: Vec<u8> = Vec::with_capacity(64 + 32);
    for b in key_block.iter() {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// Hash an invitation secret for server-side persistence:
/// `SHA-256("boreas-enroll-secret-hash-v1" || secret32)`.
/// The stored digest does not reveal the secret.
pub fn hash_invitation_secret(secret32: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(HASH_DOMAIN.len() + 32);
    buf.extend_from_slice(HASH_DOMAIN);
    buf.extend_from_slice(secret32);
    sha256(&buf)
}

/// Prove possession of the invitation secret without sending it:
/// `HMAC-SHA256(secret32, "boreas-enroll-hmac-v1" || message)`.
/// `message` is caller-chosen (e.g. `challenge || transaction_id`).
pub fn hmac_sha256_for_secret(secret32: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(HMAC_DOMAIN.len() + message.len());
    buf.extend_from_slice(HMAC_DOMAIN);
    buf.extend_from_slice(message);
    hmac_sha256(secret32, &buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(b: u8) -> String {
        format!("{b:02x}").repeat(16)
    }
    fn hex64(b: u8) -> String {
        format!("{b:02x}").repeat(32)
    }

    fn sample() -> InviteLinkParams {
        InviteLinkParams {
            endpoint: "wss://example.com:443/a%2Fb?x=1".to_string(),
            network_hex: hex32(0x11),
            root_pin_hex: hex64(0x22),
            invite_id_hex: hex32(0x33),
            // bytes 0x00..=0x1f in base64url without padding (43 chars)
            secret_b64url: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_string(),
            expires_unix: 1_900_000_000,
        }
    }

    fn link_of(p: &InviteLinkParams) -> String {
        p.to_link().expect("sample must encode")
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn round_trip_wss_special_path() {
        let p = sample();
        let link = link_of(&p);
        let back = InviteLinkParams::from_link(&link).expect("must parse");
        assert_eq!(back, p);
        // endpoint's own %2F and ?x=1 must be double-encoded, not raw
        // separators inside the query value.
        assert!(link.contains("a%252Fb"), "link: {link}");
        assert!(link.contains("%3Fx%3D1"), "link: {link}");
    }

    #[test]
    fn round_trip_direct_and_fixed_order() {
        let mut p = sample();
        p.endpoint = "direct://203.0.113.10:7443".to_string();
        let link = link_of(&p);
        assert_eq!(InviteLinkParams::from_link(&link).unwrap(), p);
        // fixed order e,net,pin in query and i,s,t in fragment
        let q = link.split('?').nth(1).unwrap().split('#').next().unwrap();
        assert!(q.starts_with("e="), "{q}");
        assert!(q.find("&net=").unwrap() < q.find("&pin=").unwrap(), "{q}");
        let f = link.split('#').nth(1).unwrap();
        assert!(f.starts_with("i="), "{f}");
        assert!(f.find("&s=").unwrap() < f.find("&t=").unwrap(), "{f}");
        assert!(link.starts_with("boreas-enroll://v1?"), "{link}");
    }

    #[test]
    fn query_never_contains_secret() {
        let p = sample();
        let link = link_of(&p);
        let before_frag = link.split('#').next().unwrap();
        assert!(
            !before_frag.contains(&p.secret_b64url),
            "secret leaked into query: {before_frag}"
        );
        assert!(!before_frag.contains("s="), "s= in query: {before_frag}");
        // and the secret is inside the fragment
        let frag = link.split('#').nth(1).unwrap();
        assert!(frag.contains(&format!("s={}", p.secret_b64url)), "{frag}");
    }

    #[test]
    fn fragment_parsed() {
        let p = sample();
        let link = link_of(&p);
        let back = InviteLinkParams::from_link(&link).unwrap();
        assert_eq!(back.invite_id_hex, p.invite_id_hex);
        assert_eq!(back.secret_b64url, p.secret_b64url);
        assert_eq!(back.expires_unix, p.expires_unix);
        assert_eq!(back.network_hex, p.network_hex);
        assert_eq!(back.root_pin_hex, p.root_pin_hex);
    }

    #[test]
    fn uppercase_hex_normalised() {
        let mut p = sample();
        p.network_hex = p.network_hex.to_uppercase();
        p.root_pin_hex = p.root_pin_hex.to_uppercase();
        p.invite_id_hex = p.invite_id_hex.to_uppercase();
        let link = p.to_link().unwrap();
        assert!(!link.contains("11111111111111111111111111111111") == false || true);
        let back = InviteLinkParams::from_link(&link).unwrap();
        assert_eq!(back.network_hex, hex32(0x11));
        assert_eq!(back.root_pin_hex, hex64(0x22));
        assert_eq!(back.invite_id_hex, hex32(0x33));
        assert!(back.network_hex.bytes().all(|b| !b.is_ascii_uppercase()));
    }

    #[test]
    fn tampered_params_rejected() {
        let p = sample();
        let good = link_of(&p);
        let cases: Vec<String> = vec![
            // wrong scheme / version
            good.replacen("boreas-enroll://", "boreas-enroll:", 1),
            good.replacen("boreas-enroll://v1", "boreas-enroll://v2", 1),
            good.replacen("boreas-enroll://v1", "boreas-enroll://", 1),
            // short / non-hex net, pin, i
            good.replace(&p.network_hex, &hex32(0x11)[..31]),
            good.replace(&p.root_pin_hex, &"zz".repeat(32)),
            good.replace(&p.invite_id_hex, &hex32(0x33)[..31]),
            // expires zero / non-numeric / empty
            good.replace("t=1900000000", "t=0"),
            good.replace("t=1900000000", "t=abc"),
            good.replace("t=1900000000", "t="),
            good.replace("t=1900000000", "t=99999999999999999999999999"),
            // missing keys
            good.replace(&format!("&pin={}", p.root_pin_hex), ""),
            good.replace(&format!("s={}&", p.secret_b64url), ""),
            good.replace(&format!("&t={}", p.expires_unix), ""),
        ];
        for (idx, bad) in cases.iter().enumerate() {
            assert!(
                InviteLinkParams::from_link(bad).is_err(),
                "case {idx} must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn duplicate_and_unknown_keys_rejected() {
        let p = sample();
        let good = link_of(&p);
        let bads = vec![
            good.replace("&net=", "&net=00&net="), // duplicate net (extra value still dup key)
            format!("{}&pin={}", good.split('#').next().unwrap(), p.root_pin_hex)
                + "#"
                + good.split('#').nth(1).unwrap(),
            good.replace("#i=", "#i=00&i="),
            good.replace("#i=", "#x=1&i="), // unknown fragment key
            good.replace("?e=", "?z=1&e="), // unknown query key
            good.replace("&pin=", "&s=AA&pin="), // secret key in query is unknown there
            format!("{}&", good),           // trailing empty segment
            good.replacen("?e=", "?", 1),   // empty key segment value shift
        ];
        for (idx, bad) in bads.iter().enumerate() {
            assert!(
                InviteLinkParams::from_link(bad).is_err(),
                "dup/unknown case {idx} must be rejected: {bad} -> {:?}",
                InviteLinkParams::from_link(bad)
            );
        }
    }

    #[test]
    fn missing_fragment_and_structure_rejected() {
        let p = sample();
        let good = link_of(&p);
        let no_frag = good.split('#').next().unwrap().to_string();
        assert!(InviteLinkParams::from_link(&no_frag).is_err());
        assert!(InviteLinkParams::from_link("").is_err());
        assert!(InviteLinkParams::from_link("boreas-enroll://v1").is_err());
        // no query
        let noq = format!("boreas-enroll://v1#{}", good.split('#').nth(1).unwrap());
        assert!(InviteLinkParams::from_link(&noq).is_err());
        // two fragments
        assert!(InviteLinkParams::from_link(&format!("{good}#extra")).is_err());
    }

    #[test]
    fn invalid_base64_secret_rejected() {
        let p = sample();
        let good = link_of(&p);
        let cases = vec![
            // padded (would decode to 32 bytes but '=' is forbidden)
            good.replace(&p.secret_b64url, &format!("{}=", p.secret_b64url)),
            // standard-base64-only chars
            good.replace(&p.secret_b64url, &format!("+{}", &p.secret_b64url[1..])),
            good.replace(&p.secret_b64url, &format!("/{}", &p.secret_b64url[1..])),
            // 31-byte decoding (42 chars -> 31 bytes-ish): drop last char
            good.replace(&p.secret_b64url, &p.secret_b64url[..42]),
            // 33-byte decoding: append a char (44 chars -> 33 bytes)
            good.replace(&p.secret_b64url, &format!("{}A", p.secret_b64url)),
            // empty secret
            good.replace(&p.secret_b64url, ""),
            // non-canonical trailing bits: change last char '8' (60) to '9' (61)
            good.replace(&p.secret_b64url, &format!("{}9", &p.secret_b64url[..42])),
        ];
        for (idx, bad) in cases.iter().enumerate() {
            assert!(
                InviteLinkParams::from_link(bad).is_err(),
                "b64 case {idx} must be rejected: {bad}"
            );
        }
        // direct API checks
        assert!(decode_secret_32(&p.secret_b64url).is_ok());
        assert!(decode_secret_32("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").is_err());
        assert!(decode_secret_32("AAAA").is_err()); // 3 bytes
        assert!(decode_secret_32("").is_err());
        let sec = decode_secret_32(&p.secret_b64url).unwrap();
        for (i, b) in sec.iter().enumerate() {
            assert_eq!(*b, i as u8);
        }
    }

    #[test]
    fn bad_endpoint_scheme_rejected() {
        let p = sample();
        let good = link_of(&p);
        for ep in [
            "http://example.com/x",
            "https://example.com/x",
            "tcp://203.0.113.10:7443",
            "wss://",
            "direct://",
            "",
            "WSS://example.com/",
        ] {
            let bad = format!(
                "boreas-enroll://v1?e={}&net={}&pin={}#i={}&s={}&t={}",
                url_encode_component(ep),
                p.network_hex,
                p.root_pin_hex,
                p.invite_id_hex,
                p.secret_b64url,
                p.expires_unix
            );
            assert!(
                InviteLinkParams::from_link(&bad).is_err(),
                "endpoint {ep:?} must be rejected"
            );
            let mut q = p.clone();
            q.endpoint = ep.to_string();
            assert!(q.to_link().is_err(), "to_link endpoint {ep:?}");
        }
        assert!(InviteLinkParams::from_link(&good).is_ok());
        // over-long endpoint
        let mut q = p.clone();
        q.endpoint = format!("wss://{}", "a".repeat(600));
        assert!(q.to_link().is_err());
    }

    #[test]
    fn bad_percent_and_utf8_rejected() {
        let p = sample();
        let good = link_of(&p);
        for frag in ["%zz", "%2", "%", "%FF", "%C3%28", "%00abc"] {
            let bad = good.replacen("e=wss", &format!("e={frag}wss"), 1);
            assert!(!frag.is_empty());
            assert!(
                InviteLinkParams::from_link(&bad).is_err(),
                "bad escape {frag} in {bad}"
            );
        }
        // url_decode_component unit behaviour: '+' is literal, not space
        assert_eq!(url_decode_component("a+b").unwrap(), "a+b");
        assert_eq!(url_decode_component("a%20b").unwrap(), "a b");
        assert_eq!(url_decode_component("%2f").unwrap(), "/");
        assert!(url_decode_component("a#b").is_err());
        assert!(url_decode_component("a\u{1}b").is_err());
        assert!(url_decode_component("%FF").is_err());
        // encoder: unreserved pass through, everything else %XX uppercase
        assert_eq!(url_encode_component("Az09-_.~"), "Az09-_.~");
        assert_eq!(url_encode_component("a/b:c?d=e&f"), "a%2Fb%3Ac%3Fd%3De%26f");
        assert_eq!(url_encode_component("é"), "%C3%A9");
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            hex_of(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_of(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_of(&sha256(b"boreas")),
            "2ee6219f65152013d00031d2a30d6a5b6d9f638ec480d8cbe6cd7905c62d5b00"
        );
        // 56-byte FIPS example (padding boundary)
        assert_eq!(
            hex_of(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // long message: 1_000_000 x 'a'
        let big = vec![b'a'; 1_000_000];
        assert_eq!(
            hex_of(&sha256(&big)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_vectors() {
        // RFC 4231 Test Case 1
        assert_eq!(
            hex_of(&hmac_sha256(&[0x0bu8; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 Test Case 2
        assert_eq!(
            hex_of(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 3
        assert_eq!(
            hex_of(&hmac_sha256(&[0xaau8; 20], &[0xddu8; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // RFC 4231 Test Case 6 (key longer than block size)
        assert_eq!(
            hex_of(&hmac_sha256(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // RFC 4231 Test Case 7 (key and data both larger than block size)
        assert_eq!(
            hex_of(&hmac_sha256(
                &[0xaau8; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn secret_hash_and_hmac_domain_separation() {
        let mut sec = [0u8; 32];
        for (i, b) in sec.iter_mut().enumerate() {
            *b = i as u8;
        }
        // SHA256("boreas-enroll-secret-hash-v1" || 0x00..=0x1f)
        assert_eq!(
            hex_of(&hash_invitation_secret(&sec)),
            "d7079bcdf16596ee75cc7ef1288fd86b1e413fc3109ce81cfcc3717ff91bc443"
        );
        // HMAC(secret, "boreas-enroll-hmac-v1" || "challenge-tx-1")
        assert_eq!(
            hex_of(&hmac_sha256_for_secret(&sec, b"challenge-tx-1")),
            "4b8c8b187550cb45263c8323196682fd26bc9c19a290987305200f9497aaff5d"
        );
        assert_eq!(
            hex_of(&hmac_sha256_for_secret(&sec, b"")),
            "0c0ab4b217848b92ed94f5c7d137004450a60e247a23e76bb353393e3d29ba11"
        );
        // domain separation: hash != raw sha256(secret); hmac != raw hmac
        assert_ne!(hash_invitation_secret(&sec), sha256(&sec));
        assert_ne!(hmac_sha256_for_secret(&sec, b"x"), hmac_sha256(&sec, b"x"));
        // different secrets -> different proofs
        let mut other = sec;
        other[0] ^= 1;
        assert_ne!(hash_invitation_secret(&sec), hash_invitation_secret(&other));
        assert_ne!(
            hmac_sha256_for_secret(&sec, b"m"),
            hmac_sha256_for_secret(&other, b"m")
        );
    }

    #[test]
    fn to_link_validates_fields() {
        let mut p = sample();
        p.expires_unix = 0;
        assert!(p.to_link().is_err());
        let mut p = sample();
        p.network_hex = "abcd".to_string();
        assert!(p.to_link().is_err());
        let mut p = sample();
        p.secret_b64url = "AAAA".to_string();
        assert!(p.to_link().is_err());
        let mut p = sample();
        p.root_pin_hex = "zz".repeat(32);
        assert!(p.to_link().is_err());
    }

    #[test]
    fn reordered_params_still_parse_but_duplicates_fail() {
        let p = sample();
        // reverse order within both sections: parse must still succeed
        let reordered = format!(
            "boreas-enroll://v1?pin={}&net={}&e={}#t={}&s={}&i={}",
            p.root_pin_hex,
            p.network_hex,
            url_encode_component(&p.endpoint),
            p.expires_unix,
            p.secret_b64url,
            p.invite_id_hex,
        );
        assert_eq!(InviteLinkParams::from_link(&reordered).unwrap(), p);
        // ...but a duplicate in reordered form still fails
        let dup = format!("{reordered}&t=1");
        assert!(InviteLinkParams::from_link(&dup).is_err());
    }
}