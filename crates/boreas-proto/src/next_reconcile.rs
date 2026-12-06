//! Proposed bounded reconciliation profile, not a negotiated protocol number.
//! Parsing does not authenticate the sender. Both signatures cover DOMAIN || TBS.
use crate::next_revocation::{ED_SIGNATURE_LEN, PQ_SIGNATURE_LEN};

pub const DOMAIN: &[u8] = b"BOREAS-NEXT-RECONCILE-RESPONSE\0";
pub const MAX_NAMESPACES: usize = 1024;
pub const MAX_BYTES: usize = 160_000;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Namespace {
    pub net: [u8; 16],
    pub core: u8,
    pub key: [u8; 16],
    pub generation: u64,
    pub epoch: u64,
}
impl Namespace {
    fn valid(&self) -> bool {
        self.net != [0; 16]
            && (1..=16).contains(&self.core)
            && self.key != [0; 16]
            && self.generation != 0
            && self.epoch != 0
    }
    fn write(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(&self.net);
        b.push(self.core);
        b.extend_from_slice(&self.key);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let v = Self {
            net: r.array()?,
            core: r.byte()?,
            key: r.array()?,
            generation: r.u64()?,
            epoch: r.u64()?,
        };
        if !v.valid() {
            return Err(Error);
        }
        Ok(v)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestEntry {
    pub namespace: Namespace,
    pub high: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub net: [u8; 16],
    pub membership: [u8; 32],
    pub peer: u8,
    pub generation: u64,
    pub nonce: [u8; 32],
    pub entries: Vec<RequestEntry>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    pub namespace: Namespace,
    pub high: u64,
    pub checkpoint: [u8; 32],
    pub overlap: u64,
    pub overlap_checkpoint: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub request_hash: [u8; 32],
    pub peer: u8,
    pub generation: u64,
    pub entries: Vec<Entry>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedResponse {
    pub tbs: Vec<u8>,
    pub ed: Vec<u8>,
    pub pq: Vec<u8>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error;

fn ordered<'a>(
    it: impl Iterator<Item = &'a Namespace>,
    net: Option<[u8; 16]>,
) -> Result<(), Error> {
    let mut prev = None;
    for n in it {
        if !n.valid() || net.is_some_and(|v| v != n.net) || prev.is_some_and(|p| p >= *n) {
            return Err(Error);
        }
        prev = Some(*n);
    }
    Ok(())
}
impl Request {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.net == [0; 16]
            || self.membership == [0; 32]
            || !(1..=16).contains(&self.peer)
            || self.generation == 0
            || self.nonce == [0; 32]
            || self.entries.len() > MAX_NAMESPACES
        {
            return Err(Error);
        }
        ordered(self.entries.iter().map(|e| &e.namespace), Some(self.net))?;
        let mut b = vec![1];
        b.extend_from_slice(&self.net);
        b.extend_from_slice(&self.membership);
        b.push(self.peer);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&self.nonce);
        b.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for e in &self.entries {
            e.namespace.write(&mut b);
            b.extend_from_slice(&e.high.to_be_bytes());
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b)?;
        if r.byte()? != 1 {
            return Err(Error);
        }
        let net = r.array()?;
        let membership = r.array()?;
        let peer = r.byte()?;
        let generation = r.u64()?;
        let nonce = r.array()?;
        let count = r.u16()? as usize;
        if count > MAX_NAMESPACES {
            return Err(Error);
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(RequestEntry {
                namespace: Namespace::read(&mut r)?,
                high: r.u64()?,
            });
        }
        r.done()?;
        let v = Self {
            net,
            membership,
            peer,
            generation,
            nonce,
            entries,
        };
        if v.encode()?.as_slice() != b {
            return Err(Error);
        }
        Ok(v)
    }
}
impl Response {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.request_hash == [0; 32]
            || !(1..=16).contains(&self.peer)
            || self.generation == 0
            || self.entries.len() > MAX_NAMESPACES
        {
            return Err(Error);
        }
        ordered(self.entries.iter().map(|e| &e.namespace), None)?;
        let mut b = vec![1];
        b.extend_from_slice(&self.request_hash);
        b.push(self.peer);
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&(self.entries.len() as u16).to_be_bytes());
        for e in &self.entries {
            if e.high == 0
                || e.overlap > e.high
                || e.checkpoint == [0; 32]
                || e.overlap_checkpoint == [0; 32]
            {
                return Err(Error);
            }
            e.namespace.write(&mut b);
            b.extend_from_slice(&e.high.to_be_bytes());
            b.extend_from_slice(&e.checkpoint);
            b.extend_from_slice(&e.overlap.to_be_bytes());
            b.extend_from_slice(&e.overlap_checkpoint);
        }
        if b.len() > MAX_BYTES {
            return Err(Error);
        }
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b)?;
        if r.byte()? != 1 {
            return Err(Error);
        }
        let request_hash = r.array()?;
        let peer = r.byte()?;
        let generation = r.u64()?;
        let count = r.u16()? as usize;
        if count > MAX_NAMESPACES {
            return Err(Error);
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(Entry {
                namespace: Namespace::read(&mut r)?,
                high: r.u64()?,
                checkpoint: r.array()?,
                overlap: r.u64()?,
                overlap_checkpoint: r.array()?,
            });
        }
        r.done()?;
        let v = Self {
            request_hash,
            peer,
            generation,
            entries,
        };
        if v.encode()?.as_slice() != b {
            return Err(Error);
        }
        Ok(v)
    }
    pub fn signing_input(&self) -> Result<Vec<u8>, Error> {
        let tbs = self.encode()?;
        let mut b = Vec::with_capacity(DOMAIN.len() + tbs.len());
        b.extend_from_slice(DOMAIN);
        b.extend_from_slice(&tbs);
        Ok(b)
    }
}
impl SignedResponse {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Response::decode(&self.tbs)?;
        if self.ed.len() != ED_SIGNATURE_LEN || self.pq.len() != PQ_SIGNATURE_LEN {
            return Err(Error);
        }
        let mut b = Vec::with_capacity(4 + self.tbs.len() + self.ed.len() + self.pq.len());
        b.extend_from_slice(&(self.tbs.len() as u32).to_be_bytes());
        b.extend_from_slice(&self.tbs);
        b.extend_from_slice(&self.ed);
        b.extend_from_slice(&self.pq);
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() > MAX_BYTES + 4 + ED_SIGNATURE_LEN + PQ_SIGNATURE_LEN {
            return Err(Error);
        }
        let mut r = Reader::new(b)?;
        let n = u32::from_be_bytes(r.array()?) as usize;
        if n > MAX_BYTES {
            return Err(Error);
        }
        let tbs = r.take(n)?.to_vec();
        let ed = r.take(ED_SIGNATURE_LEN)?.to_vec();
        let pq = r.take(PQ_SIGNATURE_LEN)?.to_vec();
        r.done()?;
        let v = Self { tbs, ed, pq };
        if v.encode()?.as_slice() != b {
            return Err(Error);
        }
        Ok(v)
    }
}
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Result<Self, Error> {
        if b.len() > MAX_BYTES + 4 + ED_SIGNATURE_LEN + PQ_SIGNATURE_LEN {
            return Err(Error);
        }
        Ok(Self { b, p: 0 })
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.p.checked_add(n).ok_or(Error)?;
        let v = self.b.get(self.p..end).ok_or(Error)?;
        self.p = end;
        Ok(v)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn done(&self) -> Result<(), Error> {
        if self.p == self.b.len() {
            Ok(())
        } else {
            Err(Error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ns() -> Namespace {
        Namespace {
            net: [1; 16],
            core: 1,
            key: [2; 16],
            generation: 1,
            epoch: 1,
        }
    }
    #[test]
    fn request_roundtrip_and_invalid() {
        let r = Request {
            net: [1; 16],
            membership: [3; 32],
            peer: 2,
            generation: 4,
            nonce: [5; 32],
            entries: vec![RequestEntry {
                namespace: ns(),
                high: 3,
            }],
        };
        let raw = r.encode().unwrap();
        assert_eq!(Request::decode(&raw).unwrap(), r);
        for n in 0..raw.len() {
            assert!(Request::decode(&raw[..n]).is_err());
        }
        let mut x = r.clone();
        x.entries.push(x.entries[0].clone());
        assert!(x.encode().is_err());
        let mut trailing = raw;
        trailing.push(0);
        assert!(Request::decode(&trailing).is_err());
    }
    #[test]
    fn response_roundtrip_and_bounded() {
        let r = Response {
            request_hash: [1; 32],
            peer: 2,
            generation: 3,
            entries: vec![Entry {
                namespace: ns(),
                high: 2,
                checkpoint: [2; 32],
                overlap: 1,
                overlap_checkpoint: [3; 32],
            }],
        };
        let raw = r.encode().unwrap();
        assert_eq!(Response::decode(&raw).unwrap(), r);
        for n in 0..raw.len() {
            assert!(Response::decode(&raw[..n]).is_err());
        }
        let mut x = r;
        x.entries[0].overlap = 3;
        assert!(x.encode().is_err());
        assert!(Response::decode(&vec![0; MAX_BYTES + 4000]).is_err());
    }
}
