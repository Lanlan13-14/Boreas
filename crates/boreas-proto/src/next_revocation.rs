//! Canonical CBOR primitives for lifecycle revocation events and ACKs.
//!
//! This module only handles bytes and structural rules. It does not verify either
//! signature, a delegation, signer status, a historical commitment, membership,
//! or persist/apply a fence. Parsing is never an authorization decision.
//!
//! The lifecycle document does not assign numeric CBOR map keys or define a
//! signed-envelope representation. The numeric profile below is an explicit
//! proposed assignment, not an asserted interoperability standard. Both peers
//! must agree on it before deployment. Legacy fixed-layout candidates are not
//! accepted here. Unknown extensions are rejected (only an empty list is valid).
//!
//! TBS keys: 0 net, 1 type, 2 profile version, 3 issuer key id,
//! 4 issuer generation, 5 issuer authorization epoch, 6 subject, 7 seq,
//! 8 not_before, 9 expires, 10 previous object hash (optional), 11 body,
//! 12 extensions, 13 issuer core. Subjects and body use ascending integer keys
//! documented in `Subject::encode`, `EventBody::encode`, and `AckBody::encode`.
//! Wire envelope: {0: bstr(TBS), 1: bstr(Ed25519), 2: bstr(ML-DSA-65)}.

use crate::validate_deterministic_cbor;

pub const DOMAIN: &[u8] = b"BOREAS-NEXT-REVOKE\0";
pub const PROFILE_VERSION: u64 = 1;
pub const EVENT_TYPE: u8 = 11;
pub const ACK_TYPE: u8 = 12;
pub const ED_SIGNATURE_LEN: usize = 64;
pub const PQ_SIGNATURE_LEN: usize = 3309;
pub const MAX_TBS: usize = 4096;
pub const MAX_ENVELOPE: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    NonCanonical,
    TooLarge,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Subject {
    Device {
        device_id: u16,
        identity_generation: u64,
    },
    Group {
        group_id: [u8; 16],
        group_generation: u64,
    },
    GroupSession {
        group_id: [u8; 16],
        group_generation: u64,
        session_id: [u8; 16],
        instance_id: [u8; 16],
    },
    Session {
        session_id: [u8; 16],
    },
    Core {
        core_id: u8,
        core_generation: u64,
    },
}
impl Subject {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Device {
                device_id,
                identity_generation,
            } if *device_id != 0 && *identity_generation != 0 => {
                map(out, 3);
                pair_u(out, 0, 1);
                pair_u(out, 1, u64::from(*device_id));
                pair_u(out, 2, *identity_generation);
            }
            Self::Group {
                group_id,
                group_generation,
            } if *group_id != [0; 16] && *group_generation != 0 => {
                map(out, 3);
                pair_u(out, 0, 2);
                pair_b(out, 1, group_id);
                pair_u(out, 2, *group_generation);
            }
            Self::GroupSession {
                group_id,
                group_generation,
                session_id,
                instance_id,
            } if *group_id != [0; 16]
                && *group_generation != 0
                && *session_id != [0; 16]
                && *instance_id != [0; 16] =>
            {
                map(out, 5);
                pair_u(out, 0, 3);
                pair_b(out, 1, group_id);
                pair_u(out, 2, *group_generation);
                pair_b(out, 3, session_id);
                pair_b(out, 4, instance_id);
            }
            Self::Session { session_id } if *session_id != [0; 16] => {
                map(out, 2);
                pair_u(out, 0, 4);
                pair_b(out, 1, session_id);
            }
            Self::Core {
                core_id,
                core_generation,
            } if (1..=16).contains(core_id) && *core_generation != 0 => {
                map(out, 3);
                pair_u(out, 0, 5);
                pair_u(out, 1, u64::from(*core_id));
                pair_u(out, 2, *core_generation);
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let n = r.map()?;
        r.key(0)?;
        let tag = r.uint()?;
        r.key(1)?;
        match (tag, n) {
            (1, 3) => {
                let device_id = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
                r.key(2)?;
                Ok(Self::Device {
                    device_id,
                    identity_generation: r.uint()?,
                })
            }
            (2, 3) => {
                let group_id = r.array()?;
                r.key(2)?;
                Ok(Self::Group {
                    group_id,
                    group_generation: r.uint()?,
                })
            }
            (3, 5) => {
                let group_id = r.array()?;
                r.key(2)?;
                let group_generation = r.uint()?;
                r.key(3)?;
                let session_id = r.array()?;
                r.key(4)?;
                Ok(Self::GroupSession {
                    group_id,
                    group_generation,
                    session_id,
                    instance_id: r.array()?,
                })
            }
            (4, 2) => Ok(Self::Session {
                session_id: r.array()?,
            }),
            (5, 3) => {
                let core_id = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
                r.key(2)?;
                Ok(Self::Core {
                    core_id,
                    core_generation: r.uint()?,
                })
            }
            _ => Err(Error::Invalid),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Operation {
    RevokeAccess = 1,
    RevokeIdentity = 2,
    RevokeSession = 3,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventBody {
    pub event_id: [u8; 16],
    pub operation: Operation,
    pub identity_generation: u64,
    pub revoked_access_epoch: Option<u64>,
    pub previous_authorization_hash: Option<[u8; 32]>,
    pub reason: u16,
    pub session_subject_hash: Option<[u8; 32]>,
}
impl EventBody {
    fn encode(&self, subject: &Subject, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.event_id == [0; 16]
            || self.identity_generation == 0
            || self.previous_authorization_hash == Some([0; 32])
        {
            return Err(Error::Invalid);
        }
        match (
            self.operation,
            subject,
            self.revoked_access_epoch,
            self.session_subject_hash,
        ) {
            (
                Operation::RevokeAccess,
                Subject::Device {
                    identity_generation,
                    ..
                },
                Some(e),
                None,
            ) if e > 0 && *identity_generation == self.identity_generation => (),
            (
                Operation::RevokeAccess,
                Subject::Group {
                    group_generation, ..
                },
                Some(e),
                None,
            ) if e > 0 && *group_generation == self.identity_generation => (),
            (
                Operation::RevokeIdentity,
                Subject::Device {
                    identity_generation,
                    ..
                },
                None,
                None,
            ) if *identity_generation == self.identity_generation => (),
            (
                Operation::RevokeIdentity,
                Subject::Group {
                    group_generation, ..
                },
                None,
                None,
            ) if *group_generation == self.identity_generation => (),
            (
                Operation::RevokeSession,
                Subject::GroupSession {
                    group_generation, ..
                },
                None,
                None,
            ) if *group_generation == self.identity_generation => (),
            (Operation::RevokeSession, Subject::Session { .. }, None, Some(hash))
                if hash != [0; 32] =>
            {
                ()
            }
            _ => return Err(Error::Invalid),
        }
        map(
            out,
            4 + self.revoked_access_epoch.is_some() as u64
                + self.previous_authorization_hash.is_some() as u64
                + self.session_subject_hash.is_some() as u64,
        );
        pair_b(out, 0, &self.event_id);
        pair_u(out, 1, self.operation as u64);
        pair_u(out, 2, self.identity_generation);
        if let Some(v) = self.revoked_access_epoch {
            pair_u(out, 3, v);
        }
        if let Some(v) = self.previous_authorization_hash {
            pair_b(out, 4, &v);
        }
        pair_u(out, 5, u64::from(self.reason));
        if let Some(v) = self.session_subject_hash {
            pair_b(out, 6, &v);
        }
        Ok(())
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let n = r.map()?;
        if !(4..=7).contains(&n) {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        let event_id = r.array()?;
        r.key(1)?;
        let operation = match r.uint()? {
            1 => Operation::RevokeAccess,
            2 => Operation::RevokeIdentity,
            3 => Operation::RevokeSession,
            _ => return Err(Error::Invalid),
        };
        r.key(2)?;
        let identity_generation = r.uint()?;
        let revoked_access_epoch = if r.peek_key(3) {
            r.key(3)?;
            Some(r.uint()?)
        } else {
            None
        };
        let previous_authorization_hash = if r.peek_key(4) {
            r.key(4)?;
            Some(r.array()?)
        } else {
            None
        };
        r.key(5)?;
        let reason = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
        let session_subject_hash = if r.peek_key(6) {
            r.key(6)?;
            Some(r.array()?)
        } else {
            None
        };
        if n != 4
            + revoked_access_epoch.is_some() as u64
            + previous_authorization_hash.is_some() as u64
            + session_subject_hash.is_some() as u64
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            event_id,
            operation,
            identity_generation,
            revoked_access_epoch,
            previous_authorization_hash,
            reason,
            session_subject_hash,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FenceState {
    Fenced = 1,
    Residual = 2,
    Failed = 3,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AckBody {
    pub event_digest: [u8; 32],
    pub receiver_core: u8,
    pub receiver_generation: u64,
    pub ledger_epoch: u64,
    pub fence_state: FenceState,
    pub executed_at: u64,
    pub residual_digest: [u8; 32],
    pub ack_id: [u8; 16],
}
impl AckBody {
    fn encode(&self, subject: &Subject, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.event_digest == [0; 32]
            || self.ledger_epoch == 0
            || self.executed_at == 0
            || self.ack_id == [0; 16]
            || !matches!(subject,Subject::Core{core_id,core_generation} if *core_id==self.receiver_core && *core_generation==self.receiver_generation)
        {
            return Err(Error::Invalid);
        }
        map(out, 8);
        pair_b(out, 0, &self.event_digest);
        pair_u(out, 1, u64::from(self.receiver_core));
        pair_u(out, 2, self.receiver_generation);
        pair_u(out, 3, self.ledger_epoch);
        pair_u(out, 4, self.fence_state as u64);
        pair_u(out, 5, self.executed_at);
        pair_b(out, 6, &self.residual_digest);
        pair_b(out, 7, &self.ack_id);
        Ok(())
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        if r.map()? != 8 {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        let event_digest = r.array()?;
        r.key(1)?;
        let receiver_core = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
        r.key(2)?;
        let receiver_generation = r.uint()?;
        r.key(3)?;
        let ledger_epoch = r.uint()?;
        r.key(4)?;
        let fence_state = match r.uint()? {
            1 => FenceState::Fenced,
            2 => FenceState::Residual,
            3 => FenceState::Failed,
            _ => return Err(Error::Invalid),
        };
        r.key(5)?;
        let executed_at = r.uint()?;
        r.key(6)?;
        let residual_digest = r.array()?;
        r.key(7)?;
        let ack_id = r.array()?;
        Ok(Self {
            event_digest,
            receiver_core,
            receiver_generation,
            ledger_epoch,
            fence_state,
            executed_at,
            residual_digest,
            ack_id,
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Body {
    Event(EventBody),
    Ack(AckBody),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Statement {
    pub net_id: [u8; 16],
    pub issuer_core: u8,
    pub issuer_key_id: Vec<u8>,
    pub issuer_generation: u64,
    pub issuer_authorization_epoch: u64,
    pub subject: Subject,
    pub seq: u64,
    pub not_before: u64,
    pub expires: u64,
    pub previous_object_hash: Option<[u8; 32]>,
    pub body: Body,
}
impl Statement {
    pub fn object_type(&self) -> u8 {
        match self.body {
            Body::Event(_) => EVENT_TYPE,
            Body::Ack(_) => ACK_TYPE,
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.net_id == [0; 16]
            || !(1..=16).contains(&self.issuer_core)
            || self.issuer_key_id.is_empty()
            || self.issuer_key_id.len() > 64
            || self.issuer_key_id.iter().all(|x| *x == 0)
            || self.issuer_generation == 0
            || self.issuer_authorization_epoch == 0
            || self.seq == 0
            || self.not_before == 0
            || self.expires <= self.not_before
            || self.previous_object_hash == Some([0; 32])
        {
            return Err(Error::Invalid);
        }
        if let Body::Ack(a) = &self.body {
            if self.issuer_core != a.receiver_core {
                return Err(Error::Invalid);
            }
        }
        let mut out = Vec::new();
        map(&mut out, 13 + self.previous_object_hash.is_some() as u64);
        pair_b(&mut out, 0, &self.net_id);
        pair_u(&mut out, 1, u64::from(self.object_type()));
        pair_u(&mut out, 2, PROFILE_VERSION);
        pair_b(&mut out, 3, &self.issuer_key_id);
        pair_u(&mut out, 4, self.issuer_generation);
        pair_u(&mut out, 5, self.issuer_authorization_epoch);
        uint(&mut out, 6);
        self.subject.encode(&mut out)?;
        pair_u(&mut out, 7, self.seq);
        pair_u(&mut out, 8, self.not_before);
        pair_u(&mut out, 9, self.expires);
        if let Some(v) = self.previous_object_hash {
            pair_b(&mut out, 10, &v)
        }
        uint(&mut out, 11);
        match &self.body {
            Body::Event(v) => v.encode(&self.subject, &mut out)?,
            Body::Ack(v) => v.encode(&self.subject, &mut out)?,
        };
        uint(&mut out, 12);
        head(&mut out, 4, 0);
        pair_u(&mut out, 13, u64::from(self.issuer_core));
        if out.len() > MAX_TBS {
            return Err(Error::TooLarge);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_TBS {
            return Err(Error::TooLarge);
        }
        validate_deterministic_cbor(raw, 8, MAX_TBS).map_err(|_| Error::NonCanonical)?;
        let mut r = Reader(raw);
        let count = r.map()?;
        if count != 13 && count != 14 {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        let net_id = r.array()?;
        r.key(1)?;
        let kind = r.uint()?;
        r.key(2)?;
        if r.uint()? != PROFILE_VERSION {
            return Err(Error::Invalid);
        }
        r.key(3)?;
        let issuer_key_id = r.bytes(64)?.to_vec();
        r.key(4)?;
        let issuer_generation = r.uint()?;
        r.key(5)?;
        let issuer_authorization_epoch = r.uint()?;
        r.key(6)?;
        let subject = Subject::decode(&mut r)?;
        r.key(7)?;
        let seq = r.uint()?;
        r.key(8)?;
        let not_before = r.uint()?;
        r.key(9)?;
        let expires = r.uint()?;
        let previous_object_hash = if r.peek_key(10) {
            r.key(10)?;
            Some(r.array()?)
        } else {
            None
        };
        r.key(11)?;
        let body = match kind {
            11 => Body::Event(EventBody::decode(&mut r)?),
            12 => Body::Ack(AckBody::decode(&mut r)?),
            _ => return Err(Error::Invalid),
        };
        r.key(12)?;
        if r.head(4)? != 0 {
            return Err(Error::Invalid);
        }
        r.key(13)?;
        let issuer_core = r.uint()?.try_into().map_err(|_| Error::Invalid)?;
        let s = Self {
            net_id,
            issuer_core,
            issuer_key_id,
            issuer_generation,
            issuer_authorization_epoch,
            subject,
            seq,
            not_before,
            expires,
            previous_object_hash,
            body,
        };
        if !r.0.is_empty() || s.encode()?.as_slice() != raw {
            return Err(Error::NonCanonical);
        }
        Ok(s)
    }
}
/// Exact signature input; validates the object before adding domain framing.
pub fn signature_input(tbs: &[u8]) -> Result<Vec<u8>, Error> {
    let s = Statement::decode(tbs)?;
    let mut out = DOMAIN.to_vec();
    out.extend_from_slice(&(PROFILE_VERSION as u16).to_be_bytes());
    out.push(s.object_type());
    out.extend_from_slice(&(tbs.len() as u64).to_be_bytes());
    out.extend_from_slice(tbs);
    Ok(out)
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Envelope {
    pub tbs: Vec<u8>,
    pub ed25519: Vec<u8>,
    pub mldsa65: Vec<u8>,
}
impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Statement::decode(&self.tbs)?;
        if self.ed25519.len() != ED_SIGNATURE_LEN || self.mldsa65.len() != PQ_SIGNATURE_LEN {
            return Err(Error::Invalid);
        }
        let mut out = Vec::new();
        map(&mut out, 3);
        pair_b(&mut out, 0, &self.tbs);
        pair_b(&mut out, 1, &self.ed25519);
        pair_b(&mut out, 2, &self.mldsa65);
        if out.len() > MAX_ENVELOPE {
            return Err(Error::TooLarge);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_ENVELOPE {
            return Err(Error::TooLarge);
        }
        validate_deterministic_cbor(raw, 8, MAX_ENVELOPE).map_err(|_| Error::NonCanonical)?;
        let mut r = Reader(raw);
        if r.map()? != 3 {
            return Err(Error::Invalid);
        }
        r.key(0)?;
        let tbs = r.bytes(MAX_TBS)?.to_vec();
        r.key(1)?;
        let ed25519 = r.bytes(ED_SIGNATURE_LEN)?.to_vec();
        r.key(2)?;
        let mldsa65 = r.bytes(PQ_SIGNATURE_LEN)?.to_vec();
        let e = Self {
            tbs,
            ed25519,
            mldsa65,
        };
        if !r.0.is_empty() || e.encode()?.as_slice() != raw {
            return Err(Error::NonCanonical);
        }
        Ok(e)
    }
}
fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let tag = major << 5;
    if n < 24 {
        out.push(tag | n as u8)
    } else if n <= u8::MAX as u64 {
        out.extend_from_slice(&[tag | 24, n as u8])
    } else if n <= u16::MAX as u64 {
        out.push(tag | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes())
    } else if n <= u32::MAX as u64 {
        out.push(tag | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes())
    } else {
        out.push(tag | 27);
        out.extend_from_slice(&n.to_be_bytes())
    }
}
fn uint(out: &mut Vec<u8>, n: u64) {
    head(out, 0, n)
}
fn map(out: &mut Vec<u8>, n: u64) {
    head(out, 5, n)
}
fn pair_u(out: &mut Vec<u8>, k: u64, v: u64) {
    uint(out, k);
    uint(out, v)
}
fn pair_b(out: &mut Vec<u8>, k: u64, v: &[u8]) {
    uint(out, k);
    head(out, 2, v.len() as u64);
    out.extend_from_slice(v)
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Invalid);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn head(&mut self, major: u8) -> Result<u64, Error> {
        let b = self.take(1)?[0];
        if b >> 5 != major {
            return Err(Error::Invalid);
        }
        let n = match b & 31 {
            v @ 0..=23 => u64::from(v),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(
                self.take(2)?.try_into().map_err(|_| Error::Invalid)?,
            )),
            26 => u64::from(u32::from_be_bytes(
                self.take(4)?.try_into().map_err(|_| Error::Invalid)?,
            )),
            27 => u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Error::Invalid)?),
            _ => return Err(Error::Invalid),
        };
        Ok(n)
    }
    fn uint(&mut self) -> Result<u64, Error> {
        self.head(0)
    }
    fn map(&mut self) -> Result<u64, Error> {
        self.head(5)
    }
    fn key(&mut self, k: u64) -> Result<(), Error> {
        if self.uint()? == k {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    fn peek_key(&self, k: u8) -> bool {
        self.0.first() == Some(&k)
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

#[cfg(test)]
mod tests;
