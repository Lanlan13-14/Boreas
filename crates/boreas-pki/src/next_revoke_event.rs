//! Provisional, domain-separated v4 revocation events. This is not a frozen wire
//! standard. Only the ML-DSA-65 Core hop key bound by the root-verified revoker
//! grant is accepted; a hop key must additionally be permitted for revocation by
//! deployment policy. Historical/retired keys are deliberately NOT accepted.
//! Callers must independently check current signer status and current generation
//! and epoch against authenticated policy/status, and must not reuse stale tokens.

use crate::next_revoke_grant::{RevokeCapabilities, VerifiedEdgeAccessRevokeScope};
use crate::next_revoke_index::{
    Candidate, EventDigest, IssuerCore, IssuerKeyId, NamespaceKey, NetworkId, Seq,
};
use openssl::{
    pkey::{KeyType, PKey},
    sha::sha256,
    sign::Verifier,
};

pub const SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-REVOCATION-EVENT\0";
pub const MAX_TBS: usize = 256;
pub const SIGNATURE_LEN: usize = 3309;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Device {
        device_id: u16,
    },
    Group {
        group_id: [u8; 16],
    },
    GroupSession {
        group_id: [u8; 16],
        session_id: [u8; 16],
        instance_id: [u8; 16],
    },
    Session {
        session_id: [u8; 16],
        subject_hash: [u8; 32],
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Access,
    Identity,
    Session,
}

/// Untrusted statement; encoding it does not authorize or execute it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub net_id: [u8; 16],
    pub issuer_core: u8,
    pub issuer_key_id: [u8; 16],
    pub issuer_generation: u64,
    pub authorization_epoch: u64,
    pub seq: u64,
    pub issued_at: u64,
    pub event_id: [u8; 16],
    pub operation: Operation,
    pub target: Target,
    pub identity_generation: u64,
    pub revoked_access_epoch: Option<u64>,
    pub previous_authorization_hash: Option<[u8; 32]>,
    pub reason: u16,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventError {
    Malformed,
    Unauthorized,
    Signature,
    Backend,
}

impl Event {
    pub fn encode(&self) -> Result<Vec<u8>, EventError> {
        if self.net_id == [0; 16]
            || !(1..=16).contains(&self.issuer_core)
            || self.issuer_key_id == [0; 16]
            || self.issuer_generation == 0
            || self.authorization_epoch == 0
            || self.seq == 0
            || self.issued_at == 0
            || self.event_id == [0; 16]
            || self.identity_generation == 0
            || self.previous_authorization_hash == Some([0; 32])
        {
            return Err(EventError::Malformed);
        }
        match (&self.operation, &self.target, self.revoked_access_epoch) {
            (Operation::Access, Target::Device { .. } | Target::Group { .. }, Some(n)) if n > 0 => {
            }
            (Operation::Identity, Target::Device { .. } | Target::Group { .. }, None) => {}
            (Operation::Session, Target::GroupSession { .. } | Target::Session { .. }, None) => {}
            _ => return Err(EventError::Malformed),
        }
        let mut b = vec![1, 1]; // schema version, event type
        b.extend_from_slice(&self.net_id);
        b.push(self.issuer_core);
        b.extend_from_slice(&self.issuer_key_id);
        for n in [
            self.issuer_generation,
            self.authorization_epoch,
            self.seq,
            self.issued_at,
        ] {
            b.extend_from_slice(&n.to_be_bytes());
        }
        b.extend_from_slice(&self.event_id);
        b.push(match self.operation {
            Operation::Access => 1,
            Operation::Identity => 2,
            Operation::Session => 3,
        });
        match self.target {
            Target::Device { device_id } if device_id != 0 => {
                b.push(1);
                b.extend_from_slice(&device_id.to_be_bytes());
            }
            Target::Group { group_id } if group_id != [0; 16] => {
                b.push(2);
                b.extend_from_slice(&group_id);
            }
            Target::GroupSession {
                group_id,
                session_id,
                instance_id,
            } if group_id != [0; 16] && session_id != [0; 16] && instance_id != [0; 16] => {
                b.push(3);
                b.extend_from_slice(&group_id);
                b.extend_from_slice(&session_id);
                b.extend_from_slice(&instance_id);
            }
            Target::Session {
                session_id,
                subject_hash,
            } if session_id != [0; 16] && subject_hash != [0; 32] => {
                b.push(4);
                b.extend_from_slice(&session_id);
                b.extend_from_slice(&subject_hash);
            }
            _ => return Err(EventError::Malformed),
        }
        b.extend_from_slice(&self.identity_generation.to_be_bytes());
        match self.revoked_access_epoch {
            Some(n) => {
                b.push(1);
                b.extend_from_slice(&n.to_be_bytes());
            }
            None => b.push(0),
        }
        match self.previous_authorization_hash {
            Some(h) => {
                b.push(1);
                b.extend_from_slice(&h);
            }
            None => b.push(0),
        }
        b.extend_from_slice(&self.reason.to_be_bytes());
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, EventError> {
        if raw.len() > MAX_TBS {
            return Err(EventError::Malformed);
        }
        let mut r = Reader(raw);
        if r.arr::<2>()? != [1, 1] {
            return Err(EventError::Malformed);
        }
        let net_id = r.arr()?;
        let issuer_core = r.u8()?;
        let issuer_key_id = r.arr()?;
        let issuer_generation = r.u64()?;
        let authorization_epoch = r.u64()?;
        let seq = r.u64()?;
        let issued_at = r.u64()?;
        let event_id = r.arr()?;
        let operation = match r.u8()? {
            1 => Operation::Access,
            2 => Operation::Identity,
            3 => Operation::Session,
            _ => return Err(EventError::Malformed),
        };
        let target = match r.u8()? {
            1 => Target::Device {
                device_id: u16::from_be_bytes(r.arr()?),
            },
            2 => Target::Group { group_id: r.arr()? },
            3 => Target::GroupSession {
                group_id: r.arr()?,
                session_id: r.arr()?,
                instance_id: r.arr()?,
            },
            4 => Target::Session {
                session_id: r.arr()?,
                subject_hash: r.arr()?,
            },
            _ => return Err(EventError::Malformed),
        };
        let identity_generation = r.u64()?;
        let revoked_access_epoch = match r.u8()? {
            0 => None,
            1 => Some(r.u64()?),
            _ => return Err(EventError::Malformed),
        };
        let previous_authorization_hash = match r.u8()? {
            0 => None,
            1 => Some(r.arr()?),
            _ => return Err(EventError::Malformed),
        };
        let reason = u16::from_be_bytes(r.arr()?);
        let event = Self {
            net_id,
            issuer_core,
            issuer_key_id,
            issuer_generation,
            authorization_epoch,
            seq,
            issued_at,
            event_id,
            operation,
            target,
            identity_generation,
            revoked_access_epoch,
            previous_authorization_hash,
            reason,
        };
        if !r.0.is_empty() || event.encode()?.as_slice() != raw {
            return Err(EventError::Malformed);
        }
        Ok(event)
    }
}
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], EventError> {
        let (a, b) = self.0.split_at_checked(N).ok_or(EventError::Malformed)?;
        self.0 = b;
        a.try_into().map_err(|_| EventError::Malformed)
    }
    fn u8(&mut self) -> Result<u8, EventError> {
        Ok(self.arr::<1>()?[0])
    }
    fn u64(&mut self) -> Result<u64, EventError> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
}

/// Authenticated event. Its fields cannot be manufactured outside this module.
#[derive(Clone, Debug)]
pub struct VerifiedEvent {
    event: Event,
    tbs: Vec<u8>,
    signature: Vec<u8>,
    candidate: Candidate,
}
impl VerifiedEvent {
    pub fn event(&self) -> &Event {
        &self.event
    }
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    pub fn candidate(&self) -> Candidate {
        self.candidate
    }
}

/// `current_generation` and `current_epoch` MUST come from independently
/// authenticated current status, NOT the event, grant, peer, or local clock.
/// Caller must also establish the signer is not currently revoked. For recovery
/// with old grants there is no historical checkpoint verifier yet: fail closed.
pub fn verify_current(
    raw: &[u8],
    signature: &[u8],
    hop_spki_der: &[u8],
    scope: &VerifiedEdgeAccessRevokeScope,
    current_generation: u64,
    current_epoch: u64,
    now: u64,
) -> Result<VerifiedEvent, EventError> {
    let event = Event::decode(raw)?;
    if hop_spki_der.is_empty() || hop_spki_der.len() > 8192 || signature.len() != SIGNATURE_LEN {
        return Err(EventError::Unauthorized);
    }
    let key_hash = sha256(hop_spki_der);
    let capability = match event.operation {
        Operation::Access => RevokeCapabilities::REVOKE_ACCESS,
        Operation::Identity => RevokeCapabilities::REVOKE_IDENTITY,
        Operation::Session => RevokeCapabilities::REVOKE_SESSION,
    };
    let (start, end) = scope.validity();
    if event.net_id != scope.net_id()
        || event.issuer_core != scope.core_id()
        || event.issuer_generation != scope.core_generation()
        || event.issuer_generation != current_generation
        || event.authorization_epoch != scope.authorization_epoch()
        || event.authorization_epoch != current_epoch
        || !scope.capabilities().contains(capability)
        || key_hash != scope.core_hop_spki_sha256()
        || event.issuer_key_id != key_hash[..16]
        || now < start
        || now >= end
        || event.issued_at < start
        || event.issued_at >= end
        || event.issued_at > now
    {
        return Err(EventError::Unauthorized);
    }
    let key = PKey::public_key_from_der(hop_spki_der).map_err(|_| EventError::Unauthorized)?;
    if !key.is_a(KeyType::ML_DSA_65) {
        return Err(EventError::Unauthorized);
    }
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + raw.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(raw);
    let mut verifier = Verifier::new_without_digest(&key).map_err(|_| EventError::Backend)?;
    if !verifier
        .verify_oneshot(signature, &message)
        .map_err(|_| EventError::Backend)?
    {
        return Err(EventError::Signature);
    }
    let namespace = NamespaceKey::new(
        NetworkId(event.net_id),
        IssuerCore(event.issuer_core),
        IssuerKeyId(event.issuer_key_id),
        event.issuer_generation,
        event.authorization_epoch,
    );
    let candidate = Candidate::new(
        namespace,
        Seq::from_raw(event.seq).map_err(|_| EventError::Malformed)?,
        EventDigest::from_bytes(sha256(raw)).map_err(|_| EventError::Malformed)?,
    );
    Ok(VerifiedEvent {
        event,
        tbs: raw.to_vec(),
        signature: signature.to_vec(),
        candidate,
    })
}
