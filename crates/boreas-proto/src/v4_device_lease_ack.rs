//! Candidate deterministic device lease-ACK schema (not a frozen wire registry).
//!
//! v2 (ML-DSA-65-only): `VERSION` is 2, the signature domain is
//! `BOREAS-V4-DEVICE-LEASE-ACK-V2\0`, and the envelope is a 2-entry map
//! `{0: tbs, 1: mldsa65}` with no Ed25519 signature segment. The TBS body
//! fields are unchanged; the version bump is carried by the signature
//! domain, so a v1 signature can never verify under v2. Any v1 envelope
//! (3-entry map) is rejected.
//!
//! The signed body is self-describing so a receiver can compare it byte-for-byte
//! with a body reconstructed from an independently verified signed lease. A
//! well-formed body or valid signature is not current access authorization.

use crate::validate_deterministic_cbor;

pub const DOMAIN: &[u8] = b"BOREAS-V4-DEVICE-LEASE-ACK-V2\0";
pub const VERSION: u16 = 2;
pub const OBJECT_TYPE: u8 = 1;
/// Encoded body length when every integer field is below 24 (one CBOR byte).
pub const TBS_LEN: usize = 210;
/// Shortest canonical body: `TBS_LEN`.
pub const TBS_MIN_LEN: usize = TBS_LEN;
/// Longest canonical body: the three u64 fields at full 9-byte width
/// (`core` is bounded to 1..=16 and always one byte).
pub const TBS_MAX_LEN: usize = TBS_LEN + 3 * 8;
pub const MAX_ENVELOPE: usize = 4096;
pub const PQ_SIGNATURE_LEN: usize = 3309;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { Invalid, NonCanonical, TooLarge }

/// Thirteen required fields. Unknown extensions and alternate encodings fail.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AckBody {
    pub network: [u8; 16],
    pub policy: [u8; 32],
    pub subject: [u8; 32],
    pub attachment: [u8; 16],
    pub core: u8,
    pub core_generation: u64,
    pub allocator_epoch: u64,
    pub lease: [u8; 16],
    pub lease_epoch: u64,
    pub session: [u8; 16],
    pub address: [u8; 4],
    pub nonce: [u8; 16],
    pub certificate_hash: [u8; 32],
}

impl AckBody {
    /// Integer keys 1..=13 in ascending order. No optional fields.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.network == [0; 16] || self.policy == [0; 32]
            || self.subject == [0; 32] || self.attachment == [0; 16]
            || self.core == 0 || self.core > 16 || self.core_generation == 0
            || self.allocator_epoch == 0 || self.lease == [0; 16]
            || self.lease_epoch == 0 || self.session == [0; 16]
            || self.address == [0; 4] || self.nonce == [0; 16]
            || self.certificate_hash == [0; 32]
        { return Err(Error::Invalid); }
        let mut out = vec![0xad];
        for (key, value) in [(1, &self.network[..]), (2, &self.policy[..]),
            (3, &self.subject[..]), (4, &self.attachment[..])]
        { uint(&mut out, key); bytes(&mut out, value); }
        for (key, value) in [(5, u64::from(self.core)), (6, self.core_generation),
            (7, self.allocator_epoch)]
        { uint(&mut out, key); uint(&mut out, value); }
        uint(&mut out, 8); bytes(&mut out, &self.lease);
        uint(&mut out, 9); uint(&mut out, self.lease_epoch);
        for (key, value) in [(10, &self.session[..]), (11, &self.address[..]),
            (12, &self.nonce[..]), (13, &self.certificate_hash[..])]
        { uint(&mut out, key); bytes(&mut out, value); }
        debug_assert!((TBS_MIN_LEN..=TBS_MAX_LEN).contains(&out.len()));
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if !(TBS_MIN_LEN..=TBS_MAX_LEN).contains(&raw.len()) { return Err(Error::Invalid); }
        validate_deterministic_cbor(raw, 2, TBS_MAX_LEN).map_err(|_| Error::NonCanonical)?;
        let mut r = Reader(raw);
        if r.map()? != 13 { return Err(Error::Invalid); }
        r.key(1)?; let network = r.array()?;
        r.key(2)?; let policy = r.array()?;
        r.key(3)?; let subject = r.array()?;
        r.key(4)?; let attachment = r.array()?;
        r.key(5)?; let core = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
        r.key(6)?; let core_generation = r.uint()?;
        r.key(7)?; let allocator_epoch = r.uint()?;
        r.key(8)?; let lease = r.array()?;
        r.key(9)?; let lease_epoch = r.uint()?;
        r.key(10)?; let session = r.array()?;
        r.key(11)?; let address = r.array()?;
        r.key(12)?; let nonce = r.array()?;
        r.key(13)?; let certificate_hash = r.array()?;
        let body = Self { network, policy, subject, attachment, core,
            core_generation, allocator_epoch, lease, lease_epoch, session,
            address, nonce, certificate_hash };
        if !r.0.is_empty() || body.encode()?.as_slice() != raw {
            return Err(Error::NonCanonical);
        }
        Ok(body)
    }

    pub fn signature_input(&self) -> Result<Vec<u8>, Error> {
        let tbs = self.encode()?;
        let mut out = DOMAIN.to_vec();
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.push(OBJECT_TYPE);
        out.extend_from_slice(&(tbs.len() as u64).to_be_bytes());
        out.extend_from_slice(&tbs);
        Ok(out)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Envelope {
    pub tbs: Vec<u8>,
    pub mldsa65: Vec<u8>,
}
impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        AckBody::decode(&self.tbs)?;
        if self.mldsa65.len() != PQ_SIGNATURE_LEN {
            return Err(Error::Invalid);
        }
        let mut out = vec![0xa2];
        pair_bytes(&mut out, 0, &self.tbs);
        pair_bytes(&mut out, 1, &self.mldsa65);
        if out.len() > MAX_ENVELOPE { return Err(Error::TooLarge); }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_ENVELOPE { return Err(Error::TooLarge); }
        validate_deterministic_cbor(raw, 2, MAX_ENVELOPE).map_err(|_| Error::NonCanonical)?;
        let mut r = Reader(raw);
        if r.map()? != 2 { return Err(Error::Invalid); }
        r.key(0)?; let tbs = r.bytes(TBS_MAX_LEN)?.to_vec();
        r.key(1)?; let mldsa65 = r.bytes(PQ_SIGNATURE_LEN)?.to_vec();
        let envelope = Self { tbs, mldsa65 };
        if !r.0.is_empty() || envelope.encode()?.as_slice() != raw {
            return Err(Error::NonCanonical);
        }
        Ok(envelope)
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let tag = major << 5;
    match n {
        0..=23 => out.push(tag | n as u8),
        24..=255 => out.extend_from_slice(&[tag | 24, n as u8]),
        256..=65535 => { out.push(tag | 25); out.extend_from_slice(&(n as u16).to_be_bytes()); }
        65536..=4294967295 => { out.push(tag | 26); out.extend_from_slice(&(n as u32).to_be_bytes()); }
        _ => { out.push(tag | 27); out.extend_from_slice(&n.to_be_bytes()); }
    }
}
fn uint(out: &mut Vec<u8>, n: u64) { head(out, 0, n); }
fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    head(out, 2, value.len() as u64); out.extend_from_slice(value);
}
fn pair_bytes(out: &mut Vec<u8>, key: u64, value: &[u8]) {
    uint(out, key); bytes(out, value);
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() { return Err(Error::Invalid); }
        let (head, tail) = self.0.split_at(n); self.0 = tail; Ok(head)
    }
    fn head(&mut self, major: u8) -> Result<u64, Error> {
        let value = self.take(1)?[0];
        if value >> 5 != major { return Err(Error::Invalid); }
        match value & 31 {
            n @ 0..=23 => Ok(u64::from(n)),
            24 => Ok(u64::from(self.take(1)?[0])),
            25 => Ok(u64::from(u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| Error::Invalid)?))),
            26 => Ok(u64::from(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?))),
            27 => Ok(u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Error::Invalid)?)),
            _ => Err(Error::Invalid),
        }
    }
    fn uint(&mut self) -> Result<u64, Error> { self.head(0) }
    fn map(&mut self) -> Result<u64, Error> { self.head(5) }
    fn key(&mut self, expected: u64) -> Result<(), Error> {
        if self.uint()? == expected { Ok(()) } else { Err(Error::Invalid) }
    }
    fn bytes(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = usize::try_from(self.head(2)?).map_err(|_| Error::TooLarge)?;
        if len > max { return Err(Error::TooLarge); }
        self.take(len)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.bytes(N)?.try_into().map_err(|_| Error::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn body() -> AckBody {
        AckBody { network: [1; 16], policy: [2; 32], subject: [3; 32],
            attachment: [4; 16], core: 2, core_generation: 7,
            allocator_epoch: 8, lease: [5; 16], lease_epoch: 9,
            session: [6; 16], address: [10, 1, 2, 3], nonce: [7; 16],
            certificate_hash: [8; 32] }
    }
    #[test]
    fn stable_ack_tbs_golden_vector() {
        let body = body();
        let raw = body.encode().unwrap();
        // Independent whole-value assertion; never regenerate the expectation
        // from the implementation under test.
        let expected = include_bytes!("vectors/device_lease_ack_tbs.cbor");
        assert_eq!(raw, expected);
        assert_eq!(AckBody::decode(expected).unwrap(), body);
        assert_eq!(raw[0], 0xad);
        assert_eq!(raw[1..3], [1, 0x50]);
        assert_eq!(raw[3..19], [1; 16]);
        assert_eq!(&raw[208..], &[8; 2]);
        assert_eq!(raw.len(), 210);
        let input = body.signature_input().unwrap();
        assert!(input.starts_with(b"BOREAS-V4-DEVICE-LEASE-ACK-V2\0\x00\x02\x01\x00\x00\x00\x00\x00\x00\x00\xd2"));
        assert!(input.ends_with(&raw));
    }
    #[test]
    fn wide_integers_round_trip_and_padded_forms_are_rejected() {
        let mut wide = body();
        wide.allocator_epoch = 24;
        wide.lease_epoch = u64::MAX;
        let raw = wide.encode().unwrap();
        assert_eq!(raw.len(), TBS_LEN + 1 + 8);
        assert_eq!(AckBody::decode(&raw).unwrap(), wide);
        let envelope = Envelope { tbs: raw, mldsa65: vec![10; 3309] };
        assert_eq!(Envelope::decode(&envelope.encode().unwrap()).unwrap(), envelope);
        // A small value in a wider-than-needed head is never canonical.
        let mut padded = body().encode().unwrap();
        // core_generation (key 6) = 7, re-encoded as `0x18 0x07`.
        let at = padded.windows(2).position(|w| w == [6, 7]).unwrap();
        padded.splice(at + 1..at + 2, [0x18, 7]);
        assert!(AckBody::decode(&padded).is_err());
    }
    #[test]
    fn exact_envelope_rejects_alternate_and_truncated_forms() {
        let envelope = Envelope { tbs: body().encode().unwrap(),
            mldsa65: vec![10; 3309] };
        let raw = envelope.encode().unwrap();
        assert_eq!(Envelope::decode(&raw).unwrap(), envelope);
        for n in 0..raw.len() { assert!(Envelope::decode(&raw[..n]).is_err()); }
        let mut trailing = raw.clone(); trailing.push(0);
        assert!(Envelope::decode(&trailing).is_err());
        let mut wrong_order = vec![0xa2];
        pair_bytes(&mut wrong_order, 1, &[10; 3309]);
        pair_bytes(&mut wrong_order, 0, &body().encode().unwrap());
        assert!(Envelope::decode(&wrong_order).is_err());
        // v1 envelope (3-entry map with an Ed25519 segment at key 1) is rejected.
        let mut v1 = vec![0xa3];
        pair_bytes(&mut v1, 0, &body().encode().unwrap());
        pair_bytes(&mut v1, 1, &[9; 64]);
        pair_bytes(&mut v1, 2, &[10; 3309]);
        assert!(Envelope::decode(&v1).is_err());
        let mut indefinite = body().encode().unwrap(); indefinite[0] = 0xbf;
        assert!(AckBody::decode(&indefinite).is_err());
        let mut nonminimal = body().encode().unwrap();
        nonminimal[2] = 0x58; nonminimal.insert(3, 16);
        assert!(AckBody::decode(&nonminimal).is_err());
    }
    #[test]
    fn every_signed_field_changes_canonical_bytes() {
        let original = body().encode().unwrap();
        let mut variants = Vec::new();
        macro_rules! changed { ($field:ident, $value:expr) => {{
            let mut changed = body(); changed.$field = $value;
            variants.push(changed);
        }}; }
        changed!(network, [9; 16]); changed!(policy, [9; 32]);
        changed!(subject, [9; 32]); changed!(attachment, [9; 16]);
        changed!(core, 3); changed!(core_generation, 8);
        changed!(allocator_epoch, 9); changed!(lease, [9; 16]);
        changed!(lease_epoch, 10); changed!(session, [9; 16]);
        changed!(address, [10, 1, 2, 4]); changed!(nonce, [9; 16]);
        changed!(certificate_hash, [9; 32]);
        for changed in variants { assert_ne!(changed.encode().unwrap(), original); }
    }
}
