//! Candidate Core-signed dynamic lease certificate (not a route or ACK proof).
//! The unsigned binding must come from the committed allocator transaction.
//! Receivers additionally need current attachment, exact ACK, revocation,
//! directory anti-rollback and a live data-plane fence; a signature alone does
//! not prove any of these. This format is experimental, not a frozen wire spec.
use crate::{
    v4_address_directory::VerifiedDirectory,
    v4_attach::{VerifiedAttachmentGrant, VerifiedCoreOperational},
    v4_lease::{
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
    /// Raw signing is crate-internal in production. The single external
    /// caller is the boreas-tunnel attach test, compiled with
    /// `openssl-inner-tls`, which enables `openssl-backend` here; without
    /// that feature (the production default) this stays `pub(crate)`.
    #[cfg(feature = "openssl-backend")]
    pub fn sign(
        &self,
        directory: &VerifiedDirectory,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        issued: u64,
        expires: u64,
        now: u64,
    ) -> Result<SignedLease, Error> {
        self.sign_inner(directory, attachment, binding, issued, expires, now)
    }
    #[cfg(not(feature = "openssl-backend"))]
    pub(crate) fn sign(
        &self,
        directory: &VerifiedDirectory,
        attachment: &VerifiedAttachmentGrant,
        binding: LeaseBinding,
        issued: u64,
        expires: u64,
        now: u64,
    ) -> Result<SignedLease, Error> {
        self.sign_inner(directory, attachment, binding, issued, expires, now)
    }
    fn sign_inner(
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

/// Use-permit token: what one verified dynamic lease may do on the Linux
/// data plane, for exactly one verified attachment.
///
/// Only [`verify_dynamic_use_permit`] constructs this. The inside lease
/// already passed [`verify_envelope`] and its fields are private, so in
/// production this value can come from nowhere else; the constructor also
/// re-checks every binding between the lease and the attachment the caller
/// hands in (net, subject, session, target core and generation,
/// identity/access/attach epochs, and that the allocator really is the
/// attachment's target core), and intersects the lease's validity with the
/// attachment's. This token is necessary for TUN/route install but never
/// sufficient: current ACK/revocation state and the live data-plane fence
/// are still the caller's separate checks, and this type is deliberately
/// NOT a `VerifiedStaticUsePermit` and must never be used as one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDynamicUsePermit {
    lease_id: [u8; 16],
    session_id: [u8; 16],
    address: [u8; 4],
    net_id: [u8; 16],
    subject_hash: [u8; 32],
    target_core_id: u8,
    target_core_generation: u64,
    identity_generation: u64,
    access_epoch: u64,
    attach_epoch: u64,
    allocator_epoch: u64,
    lease_epoch: u64,
    validity: (u64, u64),
}

impl VerifiedDynamicUsePermit {
    pub const fn lease_id(&self) -> [u8; 16] {
        self.lease_id
    }
    pub const fn session_id(&self) -> [u8; 16] {
        self.session_id
    }
    pub const fn address(&self) -> [u8; 4] {
        self.address
    }
    pub const fn net_id(&self) -> [u8; 16] {
        self.net_id
    }
    pub const fn subject_hash(&self) -> [u8; 32] {
        self.subject_hash
    }
    pub const fn target_core_id(&self) -> u8 {
        self.target_core_id
    }
    pub const fn target_core_generation(&self) -> u64 {
        self.target_core_generation
    }
    pub const fn identity_generation(&self) -> u64 {
        self.identity_generation
    }
    pub const fn access_epoch(&self) -> u64 {
        self.access_epoch
    }
    pub const fn attach_epoch(&self) -> u64 {
        self.attach_epoch
    }
    pub const fn allocator_epoch(&self) -> u64 {
        self.allocator_epoch
    }
    pub const fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }
    /// The usable window: the intersection of the lease and attachment
    /// validity.
    pub const fn validity(&self) -> (u64, u64) {
        self.validity
    }
}

/// Build the use permit from an already verified lease and attachment.
///
/// `lease` must be the value [`verify_envelope`] returned for this exact
/// `attachment`; `VerifiedLease` cannot be fabricated in production, and the
/// binding checks below are re-run here so a mismatched attachment cannot
/// borrow the lease. The permit's validity is the intersection of the
/// lease's `issued`/`expires` and the attachment's validity: either one
/// lapsing, or an empty intersection, refuses the permit instead of
/// issuing one for the wrong window.
pub fn verify_dynamic_use_permit(
    lease: &VerifiedLease,
    attachment: &VerifiedAttachmentGrant,
    now: u64,
) -> Result<VerifiedDynamicUsePermit, Error> {
    let binding = lease.binding();
    let address = binding.address().address();
    let (an, ae) = attachment.validity();
    // The session of the verified lease must be this attachment's session;
    // otherwise the lease would install its address in somebody else's
    // attachment. The allocator must be the core this attachment was
    // negotiated with, not any core that shares the substrate. Non-zero
    // epochs everywhere: the epoch types already exclude zero at
    // construction; the install gate keeps its own refusal so the invariant
    // does not depend on decode-side checks. All of these share one pure
    // refusal matrix with the tests.
    check_dynamic_binding(
        &DynamicBindingFacts {
            lease_id: *binding.lease_id().as_bytes(),
            lease_session_id: *binding.session_id().as_bytes(),
            address: binding.address().address().octets(),
            allocator: binding.allocator().id(),
            allocator_epoch: binding.allocator_epoch().value(),
            lease_epoch: binding.lease_epoch().value(),
            lease_issued: lease.issued(),
            lease_expires: lease.expires(),
            attachment_session_id: attachment.session_id().as_bytes(),
            attachment_validity: (an, ae),
            target_core_id: attachment.target_core_id(),
            target_core_generation: attachment.target_core_generation(),
            identity_generation: attachment.identity_generation(),
            access_epoch: attachment.access_epoch(),
            attach_epoch: attachment.attach_epoch(),
        },
        now,
    )?;
    let not_before = lease.issued().max(an);
    let expires = lease.expires().min(ae);
    Ok(VerifiedDynamicUsePermit {
        lease_id: *binding.lease_id().as_bytes(),
        session_id: *binding.session_id().as_bytes(),
        address: address.octets(),
        net_id: attachment.net_id(),
        subject_hash: attachment.subject_hash(),
        target_core_id: attachment.target_core_id(),
        target_core_generation: attachment.target_core_generation(),
        identity_generation: attachment.identity_generation(),
        access_epoch: attachment.access_epoch(),
        attach_epoch: attachment.attach_epoch(),
        allocator_epoch: binding.allocator_epoch().value(),
        lease_epoch: binding.lease_epoch().value(),
        validity: (not_before, expires),
    })
}

/// Pure binding facts of a lease and an attachment, enough for the use
/// permit's binding checks without either verified token. This is the
/// exact projection [`verify_dynamic_use_permit`] validates; tests use it
/// to exercise the refusal matrix without needing ML-DSA key material,
/// which is unavailable on hosts whose OpenSSL lacks ML-DSA-65.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicBindingFacts {
    pub lease_id: [u8; 16],
    pub lease_session_id: [u8; 16],
    pub address: [u8; 4],
    pub allocator: u8,
    pub allocator_epoch: u64,
    pub lease_epoch: u64,
    pub lease_issued: u64,
    pub lease_expires: u64,
    pub attachment_session_id: [u8; 16],
    pub attachment_validity: (u64, u64),
    pub target_core_id: u8,
    pub target_core_generation: u64,
    pub identity_generation: u64,
    pub access_epoch: u64,
    pub attach_epoch: u64,
}

/// The refusal matrix of [`verify_dynamic_use_permit`] over pure facts.
pub fn check_dynamic_binding(facts: &DynamicBindingFacts, now: u64) -> Result<(), Error> {
    let (an, ae) = facts.attachment_validity;
    if now < an || now >= ae {
        return Err(Error);
    }
    if facts.lease_id == [0; 16] || facts.lease_session_id == [0; 16] {
        return Err(Error);
    }
    let address = std::net::Ipv4Addr::from(facts.address);
    if address.is_unspecified() || address.is_multicast() || address.is_broadcast() {
        return Err(Error);
    }
    if facts.lease_session_id != facts.attachment_session_id {
        return Err(Error);
    }
    if facts.allocator != facts.target_core_id {
        return Err(Error);
    }
    if facts.identity_generation == 0
        || facts.access_epoch == 0
        || facts.attach_epoch == 0
        || facts.target_core_generation == 0
        || facts.allocator_epoch == 0
        || facts.lease_epoch == 0
    {
        return Err(Error);
    }
    let not_before = facts.lease_issued.max(an);
    let expires = facts.lease_expires.min(ae);
    if not_before >= expires || now < not_before || now >= expires {
        return Err(Error);
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> DynamicBindingFacts {
        DynamicBindingFacts {
            lease_id: [0x71; 16],
            lease_session_id: [0x55; 16],
            address: [10, 20, 1, 1],
            allocator: 2,
            allocator_epoch: 1,
            lease_epoch: 1,
            lease_issued: 1_500,
            lease_expires: 10_000,
            attachment_session_id: [0x55; 16],
            attachment_validity: (1_000, 20_000),
            target_core_id: 2,
            target_core_generation: 11,
            identity_generation: 13,
            access_epoch: 4,
            attach_epoch: 9,
        }
    }

    #[test]
    fn matching_binding_is_accepted() {
        assert_eq!(check_dynamic_binding(&facts(), 1_500), Ok(()));
        // The whole intersection is usable, not just its first instant.
        assert_eq!(check_dynamic_binding(&facts(), 9_999), Ok(()));
    }

    #[test]
    fn zero_lease_id_is_refused() {
        let mut facts = facts();
        facts.lease_id = [0; 16];
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn zero_session_id_is_refused() {
        let mut facts = facts();
        facts.lease_session_id = [0; 16];
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn wrong_session_is_refused() {
        let mut facts = facts();
        facts.lease_session_id = [9; 16];
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn wrong_allocator_is_refused() {
        let mut facts = facts();
        facts.allocator = 1;
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn unspecified_address_is_refused() {
        let mut facts = facts();
        facts.address = [0, 0, 0, 0];
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn zero_attach_epoch_is_refused() {
        let mut facts = facts();
        facts.attach_epoch = 0;
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn zero_access_epoch_is_refused() {
        let mut facts = facts();
        facts.access_epoch = 0;
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn zero_allocator_epoch_is_refused() {
        let mut facts = facts();
        facts.allocator_epoch = 0;
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn zero_lease_epoch_is_refused() {
        let mut facts = facts();
        facts.lease_epoch = 0;
        assert_eq!(check_dynamic_binding(&facts, 1_500), Err(Error));
    }

    #[test]
    fn expired_lease_is_refused() {
        assert_eq!(check_dynamic_binding(&facts(), 10_000), Err(Error));
    }

    #[test]
    fn expired_attachment_is_refused() {
        assert_eq!(check_dynamic_binding(&facts(), 20_000), Err(Error));
    }

    #[test]
    fn empty_intersection_is_refused() {
        let mut facts = facts();
        facts.lease_issued = 21_000;
        facts.lease_expires = 22_000;
        assert_eq!(check_dynamic_binding(&facts, 21_000), Err(Error));
    }

    #[test]
    fn not_yet_issued_is_refused() {
        assert_eq!(check_dynamic_binding(&facts(), 1_499), Err(Error));
    }
}
