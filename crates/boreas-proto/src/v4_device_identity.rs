//! Candidate deterministic CBOR profile for lifecycle DeviceIdentity (§§3.2–3.4, 4.1).
//! Numeric CBOR keys and envelope representation are not assigned by the lifecycle
//! document; this module proposes the same common keys as v4_revocation. It is
//! NOT an independently standardized wire profile. No alternate form is accepted.
//! Public keys are raw ML-DSA-65 (1952 bytes) only.
//!
//! v2 (ML-DSA-65-only): the device Ed25519 public key is removed, the issuer
//! Ed25519 signature segment is removed, and the envelope is a 2-entry map.
//! The TBS schema version (envelope key 1) and object version (key 2) are 2;
//! any v1 TBS/envelope (dual-key, dual-signature) is rejected. The signature
//! domain is likewise bumped (`BOREAS-NEXT-IDENTITY-V2\0`, version byte 2), so
//! a v1 signature can never verify under v2 and vice versa.
use crate::validate_deterministic_cbor;

pub const DOMAIN: &[u8] = b"BOREAS-NEXT-IDENTITY-V2\0";
/// Wire/schema version carried by envelope keys 1 and 2 and by the signature
/// domain. v1 (value 1) is rejected everywhere.
pub const SCHEMA_VERSION: u64 = 2;
pub const MLDSA_SIGNATURE_LEN: usize = 3309;
pub const MAX_TBS: usize = 4096;
pub const MAX_ENVELOPE: usize = 8192;
pub const MLDSA_PUBLIC_LEN: usize = 1952;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    TooLarge,
    NonCanonical,
}

/// Untrusted fields; the signatures and root-delegated authority require verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    pub net_id: [u8; 16],
    pub issuer_key_id: Vec<u8>,
    pub issuer_generation: u64,
    pub issuer_authorization_epoch: u64,
    pub device_id: u16,
    pub identity_generation: u64,
    pub seq: u64,
    pub not_before: u64,
    pub expires: u64,
    pub previous_object_hash: Option<[u8; 32]>,
    pub home_core_id: u8,
    pub mldsa_pub: Vec<u8>,
    pub policy_epoch: u64,
    pub scope: Vec<u8>,
}
impl DeviceIdentity {
    /// Keys 0..12 follow v4_revocation; body keys 0..7 follow §4.1 order.
    /// This candidate accepts only empty extensions, to reject all unknown criticals.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.net_id == [0; 16]
            || self.issuer_key_id.is_empty()
            || self.issuer_key_id.len() > 64
            || self.issuer_key_id.iter().all(|v| *v == 0)
            || self.issuer_generation == 0
            || self.issuer_authorization_epoch == 0
            || self.device_id == 0
            || self.identity_generation == 0
            || self.seq == 0
            || !(1..=16).contains(&self.home_core_id)
            || self.not_before >= self.expires
            || self.previous_object_hash == Some([0; 32])
            || self.mldsa_pub.len() != MLDSA_PUBLIC_LEN
            || self.mldsa_pub.iter().all(|v| *v == 0)
            || self.scope.len() > 1024
        {
            return Err(Error::Invalid);
        }
        let mut b = Vec::new();
        map(
            &mut b,
            if self.previous_object_hash.is_some() {
                13
            } else {
                12
            },
        );
        pair_b(&mut b, 0, &self.net_id);
        pair_u(&mut b, 1, SCHEMA_VERSION);
        pair_u(&mut b, 2, SCHEMA_VERSION);
        pair_b(&mut b, 3, &self.issuer_key_id);
        pair_u(&mut b, 4, self.issuer_generation);
        pair_u(&mut b, 5, self.issuer_authorization_epoch);
        uint(&mut b, 6);
        map(&mut b, 3);
        pair_u(&mut b, 0, 1);
        pair_u(&mut b, 1, self.device_id.into());
        pair_u(&mut b, 2, self.identity_generation);
        pair_u(&mut b, 7, self.seq);
        pair_u(&mut b, 8, self.not_before);
        pair_u(&mut b, 9, self.expires);
        if let Some(p) = self.previous_object_hash {
            pair_b(&mut b, 10, &p);
        }
        uint(&mut b, 11);
        map(&mut b, 7);
        pair_u(&mut b, 0, self.device_id.into());
        pair_u(&mut b, 1, self.home_core_id.into());
        pair_u(&mut b, 2, SCHEMA_VERSION);
        pair_b(&mut b, 3, &self.mldsa_pub);
        pair_u(&mut b, 4, self.identity_generation);
        pair_u(&mut b, 5, self.policy_epoch);
        pair_b(&mut b, 6, &self.scope);
        uint(&mut b, 12);
        head(&mut b, 4, 0);
        if b.len() > MAX_TBS {
            return Err(Error::TooLarge);
        }
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_TBS {
            return Err(Error::TooLarge);
        }
        validate_deterministic_cbor(raw, 8, MAX_TBS).map_err(|_| Error::NonCanonical)?;
        let mut r = Reader(raw);
        let n = r.map()?;
        if n != 12 && n != 13 {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        let net_id = r.array()?;
        r.key(1)?;
        if r.uint()? != SCHEMA_VERSION {
            return Err(Error::Invalid);
        }
        r.key(2)?;
        if r.uint()? != SCHEMA_VERSION {
            return Err(Error::Invalid);
        }
        r.key(3)?;
        let issuer_key_id = r.bytes(64)?.to_vec();
        r.key(4)?;
        let issuer_generation = r.uint()?;
        r.key(5)?;
        let issuer_authorization_epoch = r.uint()?;
        r.key(6)?;
        if r.map()? != 3 {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        if r.uint()? != 1 {
            return Err(Error::Invalid);
        }
        r.key(1)?;
        let device_id = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
        r.key(2)?;
        let identity_generation = r.uint()?;
        r.key(7)?;
        let seq = r.uint()?;
        r.key(8)?;
        let not_before = r.uint()?;
        r.key(9)?;
        let expires = r.uint()?;
        let previous_object_hash = if r.0.first() == Some(&10) {
            r.key(10)?;
            Some(r.array()?)
        } else {
            None
        };
        r.key(11)?;
        if r.map()? != 7 {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        if r.uint()? != u64::from(device_id) {
            return Err(Error::Invalid);
        }
        r.key(1)?;
        let home_core_id = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
        r.key(2)?;
        if r.uint()? != SCHEMA_VERSION {
            return Err(Error::Invalid);
        }
        r.key(3)?;
        let mldsa_pub = r.bytes(MLDSA_PUBLIC_LEN)?.to_vec();
        r.key(4)?;
        if r.uint()? != identity_generation {
            return Err(Error::Invalid);
        }
        r.key(5)?;
        let policy_epoch = r.uint()?;
        r.key(6)?;
        let scope = r.bytes(1024)?.to_vec();
        r.key(12)?;
        if r.head(4)? != 0 {
            return Err(Error::Invalid);
        }
        let s = Self {
            net_id,
            issuer_key_id,
            issuer_generation,
            issuer_authorization_epoch,
            device_id,
            identity_generation,
            seq,
            not_before,
            expires,
            previous_object_hash,
            home_core_id,
            mldsa_pub,
            policy_epoch,
            scope,
        };
        if !r.0.is_empty() || s.encode()?.as_slice() != raw {
            return Err(Error::NonCanonical);
        }
        Ok(s)
    }
}
pub fn signature_input(tbs: &[u8]) -> Result<Vec<u8>, Error> {
    DeviceIdentity::decode(tbs)?;
    let mut b = DOMAIN.to_vec();
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
    b.extend_from_slice(&(tbs.len() as u64).to_be_bytes());
    b.extend_from_slice(tbs);
    Ok(b)
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Envelope {
    pub tbs: Vec<u8>,
    pub mldsa65: Vec<u8>,
}
impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        DeviceIdentity::decode(&self.tbs)?;
        if self.mldsa65.len() != MLDSA_SIGNATURE_LEN {
            return Err(Error::Invalid);
        }
        let mut b = Vec::new();
        map(&mut b, 2);
        pair_b(&mut b, 0, &self.tbs);
        pair_b(&mut b, 1, &self.mldsa65);
        if b.len() > MAX_ENVELOPE {
            return Err(Error::TooLarge);
        }
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_ENVELOPE {
            return Err(Error::TooLarge);
        }
        validate_deterministic_cbor(raw, 8, MAX_ENVELOPE).map_err(|_| Error::NonCanonical)?;
        let mut r = Reader(raw);
        if r.map()? != 2 {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        let tbs = r.bytes(MAX_TBS)?.to_vec();
        r.key(1)?;
        let mldsa65 = r.bytes(MLDSA_SIGNATURE_LEN)?.to_vec();
        let e = Self { tbs, mldsa65 };
        if !r.0.is_empty() || e.encode()?.as_slice() != raw {
            return Err(Error::NonCanonical);
        }
        Ok(e)
    }
}
fn head(b: &mut Vec<u8>, major: u8, n: u64) {
    let t = major << 5;
    if n < 24 {
        b.push(t | n as u8)
    } else if n <= u8::MAX as u64 {
        b.extend_from_slice(&[t | 24, n as u8])
    } else if n <= u16::MAX as u64 {
        b.push(t | 25);
        b.extend_from_slice(&(n as u16).to_be_bytes())
    } else if n <= u32::MAX as u64 {
        b.push(t | 26);
        b.extend_from_slice(&(n as u32).to_be_bytes())
    } else {
        b.push(t | 27);
        b.extend_from_slice(&n.to_be_bytes())
    }
}
fn uint(b: &mut Vec<u8>, n: u64) {
    head(b, 0, n);
}
fn map(b: &mut Vec<u8>, n: u64) {
    head(b, 5, n);
}
fn pair_u(b: &mut Vec<u8>, k: u64, v: u64) {
    uint(b, k);
    uint(b, v);
}
fn pair_b(b: &mut Vec<u8>, k: u64, v: &[u8]) {
    uint(b, k);
    head(b, 2, v.len() as u64);
    b.extend_from_slice(v);
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::Invalid);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn head(&mut self, major: u8) -> Result<u64, Error> {
        let v = self.take(1)?[0];
        if v >> 5 != major {
            return Err(Error::Invalid);
        }
        match v & 31 {
            n @ 0..=23 => Ok(n.into()),
            24 => Ok(self.take(1)?[0].into()),
            25 => Ok(
                u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| Error::Invalid)?).into(),
            ),
            26 => Ok(
                u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?).into(),
            ),
            27 => Ok(u64::from_be_bytes(
                self.take(8)?.try_into().map_err(|_| Error::Invalid)?,
            )),
            _ => Err(Error::Invalid),
        }
    }
    fn uint(&mut self) -> Result<u64, Error> {
        self.head(0)
    }
    fn map(&mut self) -> Result<u64, Error> {
        self.head(5)
    }
    fn key(&mut self, n: u64) -> Result<(), Error> {
        if self.uint()? == n {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    fn bytes(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let n = usize::try_from(self.head(2)?).map_err(|_| Error::TooLarge)?;
        if n > max {
            return Err(Error::TooLarge);
        }
        self.take(n)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.bytes(N)?.try_into().map_err(|_| Error::Invalid)
    }
}
