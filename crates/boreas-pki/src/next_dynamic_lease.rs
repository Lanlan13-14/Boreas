//! Candidate Core-signed dynamic lease certificate (not a route or ACK proof).
//! The unsigned binding must come from the committed allocator transaction.
//! Receivers additionally need current attachment, exact ACK, revocation,
//! directory anti-rollback and a live data-plane fence; a signature alone does
//! not prove any of these. This format is experimental, not a frozen wire spec.
use crate::{
    next_address_directory::VerifiedDirectory,
    next_attach::{VerifiedAttachmentGrant, VerifiedCoreOperational},
    next_lease::{
        AllocatorEpoch, CoreId, LeaseAddress, LeaseBinding, LeaseEpoch, LeaseId, SessionId,
    },
};
use openssl::{
    pkey::{KeyType, PKey, Private},
    sign::{Signer, Verifier},
};

pub const DOMAIN: &[u8] = b"BOREAS-V4-DYNAMIC-LEASE\0";
pub const TBS_LEN: usize = 214;
pub const ENVELOPE_LEN: usize = TBS_LEN + 64 + 3309;
pub const ISSUED_OFFSET: usize = 198;
pub const EXPIRES_OFFSET: usize = 206;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error;
#[derive(Clone, Debug)]
pub struct SignedLease {
    pub tbs: Vec<u8>,
    pub ed25519: Vec<u8>,
    pub mldsa65: Vec<u8>,
}
impl SignedLease {
    /// Canonical bounded envelope, without implying authenticity.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.tbs.len() != TBS_LEN || self.ed25519.len() != 64 || self.mldsa65.len() != 3309 {
            return Err(Error);
        }
        let mut b = self.tbs.clone();
        b.extend_from_slice(&self.ed25519);
        b.extend_from_slice(&self.mldsa65);
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != ENVELOPE_LEN {
            return Err(Error);
        }
        Ok(Self {
            tbs: raw[..TBS_LEN].to_vec(),
            ed25519: raw[TBS_LEN..TBS_LEN + 64].to_vec(),
            mldsa65: raw[TBS_LEN + 64..].to_vec(),
        })
    }
}

fn body(
    core: &VerifiedCoreOperational,
    directory: &VerifiedDirectory,
    attachment: &VerifiedAttachmentGrant,
    binding: LeaseBinding,
    issued: u64,
    expires: u64,
    now: u64,
) -> Result<Vec<u8>, Error> {
    let (an, ae) = attachment.validity();
    let (dn, de) = directory.validity();
    let (cn, ce) = core.authorization_validity();
    let (hn, he) = core.hop_validity();
    if core.net_id() != directory.net_id()
        || core.net_id() != attachment.net_id()
        || core.policy_digest() != directory.policy_digest()
        || core.policy_digest() != attachment.policy_digest()
        || core.root_fingerprint() != attachment.root_fingerprint()
        || core.root_fingerprint() != directory.root_fingerprint()
        || core.core_id() != attachment.target_core_id()
        || core.identity_generation() != attachment.target_core_generation()
        || binding.session_id().as_bytes() != &attachment.session_id().as_bytes()
        || binding.allocator().id() != core.core_id()
        || binding.lease_id().as_bytes() == &[0; 16]
        || binding.session_id().as_bytes() == &[0; 16]
        || !directory.owns(
            core.core_id(),
            binding.allocator_epoch().value(),
            binding.address(),
        )
        || issued < an
        || issued < dn
        || issued < cn
        || issued < hn
        || expires > ae
        || expires > de
        || expires > ce
        || expires > he
        || issued > now
        || now >= expires
    {
        return Err(Error);
    }
    let mut b = vec![1];
    b.extend_from_slice(&core.net_id());
    b.extend_from_slice(&core.policy_digest());
    b.extend_from_slice(&directory.hash());
    b.extend_from_slice(&directory.sequence().to_be_bytes());
    b.push(core.core_id());
    b.extend_from_slice(&core.identity_generation().to_be_bytes());
    b.extend_from_slice(&binding.allocator_epoch().value().to_be_bytes());
    b.extend_from_slice(binding.lease_id().as_bytes());
    b.extend_from_slice(&binding.lease_epoch().value().to_be_bytes());
    b.extend_from_slice(binding.session_id().as_bytes());
    b.extend_from_slice(&binding.address().address().octets());
    b.extend_from_slice(&attachment.subject_hash());
    b.extend_from_slice(&attachment.attachment_id());
    b.extend_from_slice(&issued.to_be_bytes());
    b.extend_from_slice(&expires.to_be_bytes());
    if b.len() != TBS_LEN {
        return Err(Error);
    }
    Ok(b)
}
/// Signing material. The test-only variant is not a key: public DER is checked
/// and dropped, and `sign` refuses it before `Signer` is constructed.
enum OperationalKey {
    Private(PKey<Private>),
    #[cfg(test)]
    Refused,
}

fn private_key(key: &OperationalKey) -> Result<&PKey<Private>, Error> {
    match key {
        OperationalKey::Private(key) => Ok(key),
        #[cfg(test)]
        OperationalKey::Refused => Err(Error),
    }
}

/// Restricted operational key signer. It does not itself persist or authorize
/// the allocator transaction. Never expose to untrusted peers as a raw signing oracle.
pub struct LeaseSigner {
    core: VerifiedCoreOperational,
    ed: OperationalKey,
    pq: OperationalKey,
}
#[cfg(test)]
impl LeaseSigner {
    /// Not a signing key. Tests use it only to reach a refusal that returns
    /// before `sign`; production construction stays on `LeaseSigner::new`.
    pub(crate) fn unbound_for_test(core: VerifiedCoreOperational) -> Result<Self, Error> {
        let (ed, pq) = core.core_public_keys();
        let ed = PKey::public_key_from_der(ed).map_err(|_| Error)?;
        let pq = PKey::public_key_from_der(pq).map_err(|_| Error)?;
        if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) {
            return Err(Error);
        }
        Ok(Self {
            core,
            ed: OperationalKey::Refused,
            pq: OperationalKey::Refused,
        })
    }
}
impl LeaseSigner {
    pub fn new(core: VerifiedCoreOperational, ed_der: &[u8], pq_der: &[u8]) -> Result<Self, Error> {
        let ed = PKey::private_key_from_der(ed_der).map_err(|_| Error)?;
        let pq = PKey::private_key_from_der(pq_der).map_err(|_| Error)?;
        let (expected_ed, expected_pq) = core.core_public_keys();
        if !ed.is_a(KeyType::ED25519)
            || !pq.is_a(KeyType::ML_DSA_65)
            || ed.public_key_to_der().map_err(|_| Error)? != expected_ed
            || pq.public_key_to_der().map_err(|_| Error)? != expected_pq
        {
            return Err(Error);
        }
        Ok(Self {
            core,
            ed: OperationalKey::Private(ed),
            pq: OperationalKey::Private(pq),
        })
    }
    /// Independently root-verified allocator, not a peer-supplied signing key.
    pub(crate) fn verified_core(&self) -> &VerifiedCoreOperational {
        &self.core
    }
    pub(crate) fn deadline(&self) -> u64 {
        self.core
            .authorization_validity()
            .1
            .min(self.core.hop_validity().1)
    }
    /// Validate stored bytes against the current independently verified authority.
    #[allow(
        clippy::too_many_arguments,
        reason = "verified identity, binding and time are independent"
    )]
    pub(crate) fn verify_stored(
        &self,
        signed: &SignedLease,
        directory: &VerifiedDirectory,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        now: u64,
        maximum_expiry: u64,
    ) -> Result<(), Error> {
        if signed.tbs.len() != TBS_LEN {
            return Err(Error);
        }
        let issued = u64::from_be_bytes(
            signed.tbs[ISSUED_OFFSET..EXPIRES_OFFSET]
                .try_into()
                .map_err(|_| Error)?,
        );
        let expires = u64::from_be_bytes(
            signed.tbs[EXPIRES_OFFSET..TBS_LEN]
                .try_into()
                .map_err(|_| Error)?,
        );
        if expires > maximum_expiry {
            return Err(Error);
        }
        verify(
            signed, &self.core, directory, attachment, binding, issued, expires, now,
        )
    }
    pub(crate) fn sign(
        &self,
        directory: &VerifiedDirectory,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        issued: u64,
        expires: u64,
        now: u64,
    ) -> Result<SignedLease, Error> {
        let tbs = body(
            &self.core, directory, attachment, binding, issued, expires, now,
        )?;
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(&tbs);
        let ed25519 = Signer::new_without_digest(private_key(&self.ed)?)
            .and_then(|mut s| s.sign_oneshot_to_vec(&msg))
            .map_err(|_| Error)?;
        let mldsa65 = Signer::new_without_digest(private_key(&self.pq)?)
            .and_then(|mut s| s.sign_oneshot_to_vec(&msg))
            .map_err(|_| Error)?;
        Ok(SignedLease {
            tbs,
            ed25519,
            mldsa65,
        })
    }
}
/// Exact certificate validation against independently verified live inputs. The
/// caller must get `issued`/`expires` from the bounded ADDRESS frame and check
/// the ledger's committed deadline/expiry; they are compared to signed bytes.
#[allow(
    clippy::too_many_arguments,
    reason = "verified authority, exact lease binding and time are independent"
)]
pub fn verify(
    signed: &SignedLease,
    core: &VerifiedCoreOperational,
    directory: &VerifiedDirectory,
    attachment: &VerifiedAttachmentGrant,
    binding: LeaseBinding,
    issued: u64,
    expires: u64,
    now: u64,
) -> Result<(), Error> {
    let expected = body(core, directory, attachment, binding, issued, expires, now)?;
    if signed.tbs != expected || signed.ed25519.len() != 64 || signed.mldsa65.len() != 3309 {
        return Err(Error);
    }
    let (ed, pq) = core.core_public_keys();
    let ed = PKey::public_key_from_der(ed).map_err(|_| Error)?;
    let pq = PKey::public_key_from_der(pq).map_err(|_| Error)?;
    if !ed.is_a(KeyType::ED25519) || !pq.is_a(KeyType::ML_DSA_65) {
        return Err(Error);
    }
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(&expected);
    if !Verifier::new_without_digest(&ed)
        .and_then(|mut v| v.verify_oneshot(&signed.ed25519, &msg))
        .map_err(|_| Error)?
        || !Verifier::new_without_digest(&pq)
            .and_then(|mut v| v.verify_oneshot(&signed.mldsa65, &msg))
            .map_err(|_| Error)?
    {
        return Err(Error);
    }
    Ok(())
}
/// Signature-checked certificate fields. This token is not an ACK result,
/// proof of durable ownership, or permission to install a route. The caller
/// must separately serialize current authority, allocator state and publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedLease {
    binding: LeaseBinding,
    issued: u64,
    expires: u64,
}
impl VerifiedLease {
    pub fn binding(&self) -> LeaseBinding {
        self.binding
    }
    pub fn issued(&self) -> u64 {
        self.issued
    }
    pub fn expires(&self) -> u64 {
        self.expires
    }
}

/// Decode an ASSIGN envelope and authenticate its exact binding with both
/// operational signatures and independently verified directory/attachment.
/// Never use unverified TBS fields to publish, and do not treat successful
/// validation as an ACK or as evidence of current revocation/fence state.
pub fn verify_envelope(
    raw: &[u8],
    core: &VerifiedCoreOperational,
    directory: &VerifiedDirectory,
    attachment: &VerifiedAttachmentGrant,
    now: u64,
) -> Result<VerifiedLease, Error> {
    let signed = SignedLease::decode(raw)?;
    let t = &signed.tbs;
    // TBS_LEN is fixed by SignedLease::decode; offsets follow body() above.
    let core_id = CoreId::new(t[89]).ok_or(Error)?;
    let allocator_epoch = AllocatorEpoch::new(u64::from_be_bytes(
        t[98..106].try_into().map_err(|_| Error)?,
    ))
    .ok_or(Error)?;
    let lease_id = LeaseId::from_bytes(t[106..122].try_into().map_err(|_| Error)?);
    let lease_epoch = LeaseEpoch::new(u64::from_be_bytes(
        t[122..130].try_into().map_err(|_| Error)?,
    ))
    .ok_or(Error)?;
    let session = SessionId::from_bytes(t[130..146].try_into().map_err(|_| Error)?);
    let address = address(t[146..150].try_into().map_err(|_| Error)?)?;
    let binding = LeaseBinding::new(
        lease_id,
        session,
        address,
        core_id,
        allocator_epoch,
        lease_epoch,
    );
    let issued = u64::from_be_bytes(
        t[ISSUED_OFFSET..EXPIRES_OFFSET]
            .try_into()
            .map_err(|_| Error)?,
    );
    let expires = u64::from_be_bytes(t[EXPIRES_OFFSET..TBS_LEN].try_into().map_err(|_| Error)?);
    verify(
        &signed, core, directory, attachment, binding, issued, expires, now,
    )?;
    Ok(VerifiedLease {
        binding,
        issued,
        expires,
    })
}

/// Convenience for rejecting malformed addresses before constructing bindings.
pub fn address(octets: [u8; 4]) -> Result<LeaseAddress, Error> {
    LeaseAddress::new(std::net::Ipv4Addr::from(octets)).map_err(|_| Error)
}
