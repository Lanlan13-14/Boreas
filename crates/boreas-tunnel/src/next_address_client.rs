//! Client-side v4 ADDRESS lifecycle primitives.
//!
//! These methods are not runtime wiring or durable storage. The owner must
//! persist each returned state transition before sending it or installing routes,
//! and must call them only on the live authenticated ADDRESS stream under the
//! current revocation/attachment serialization gate. ACK_RESULT and RELEASE_RESULT
//! are channel-authenticated, not independently signed; callers must read them
//! from that exact stream after rechecking its live ADDRESS authorization.
use boreas_pki::{
    next_access::{AccessCapabilities, VerifiedInitialAccess},
    next_address_directory::VerifiedDirectory,
    next_attach::{VerifiedAttachmentGrant, VerifiedCoreOperational},
    next_dynamic_lease::{self, verify_envelope},
};
use boreas_proto::next::address::Message;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase { Idle, Allocating, Committed, Active, Releasing }

/// Exact client-side binding. `certificate_hash` is SHA-256 over the complete
/// dual-signed ASSIGN envelope, not its TBS alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub lease: [u8;16], pub epoch: u64, pub session: [u8;16], pub address: [u8;4],
    pub correlation: [u8;16], pub certificate_hash: [u8;32], pub expires: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { InvalidTransition, BindingMismatch, Expired, InvalidResult, Unauthorized }

/// Persist before sending device-signed ACK. Recovery always resumes pending;
/// it never treats a previous transport's result as current authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Durable { pub binding: Binding, pub phase: Phase }

pub struct AddressClient { phase: Phase, binding: Option<Binding>, nonce: Option<[u8;16]> }
impl AddressClient {
    pub fn new() -> Self { Self { phase: Phase::Idle, binding: None, nonce: None } }
    pub fn recover(image: Durable) -> Result<Self, Error> {
        if image.phase == Phase::Idle || image.binding.lease == [0;16]
            || image.binding.epoch == 0 || image.binding.session == [0;16]
            || image.binding.address == [0;4] || image.binding.correlation == [0;16]
            || image.binding.certificate_hash == [0;32] || image.binding.expires == 0 {
            return Err(Error::InvalidResult);
        }
        Ok(Self { phase: Phase::Committed, binding: Some(image.binding), nonce: None })
    }
    pub fn phase(&self) -> Phase { self.phase }
    pub fn binding(&self) -> Option<Binding> { self.binding }

    pub fn allocate(&mut self, nonce: [u8;16]) -> Result<Message, Error> {
        if self.phase != Phase::Idle || nonce == [0;16] { return Err(Error::InvalidTransition); }
        self.binding = None;
        self.nonce = Some(nonce);
        self.phase = Phase::Allocating;
        Ok(Message::Allocate { nonce })
    }

    /// Authenticate the Core's complete signed lease against current independent
    /// trust and this exact Device/Attachment session before accepting ASSIGN.
    /// ADDRESS capability and all identity/epoch bindings are checked here.
    pub fn assign(&mut self, certificate: &[u8], correlation: [u8;16], core: &VerifiedCoreOperational,
        directory: &VerifiedDirectory, access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant, now: u64) -> Result<Message, Error> {
        if self.phase != Phase::Allocating { return Err(Error::InvalidTransition); }
        check_client_authority(access, attachment, now)?;
        if certificate.len() > boreas_proto::next::address::MAX_MESSAGE - 8 {
            return Err(Error::InvalidResult);
        }
        let lease = verify_envelope(certificate, core, directory, attachment, now)
            .map_err(|_| Error::InvalidResult)?;
        let lease_binding = lease.binding();
        let request_nonce = self.nonce.ok_or(Error::InvalidTransition)?;
        if correlation == [0;16] || lease_binding.session_id().as_bytes() != attachment.session_id().as_bytes()
            || lease.expires() <= now {
            return Err(Error::BindingMismatch);
        }
        let binding = Binding {
            lease: *lease_binding.lease_id().as_bytes(),
            epoch: lease_binding.lease_epoch().value(),
            session: *lease_binding.session_id().as_bytes(),
            address: lease_binding.address().address().octets(),
            correlation,
            certificate_hash: openssl::sha::sha256(certificate),
            expires: lease.expires(),
        };
        self.binding = Some(binding);
        self.phase = Phase::Committed;
        self.nonce = None;
        Ok(Message::Assign { certificate: certificate.to_vec() })
    }

    /// A bare/incorrect result cannot activate. This checks the complete
    /// certificate hash plus exact lease/session/address/correlation/expiry and
    /// current ADDRESS authorization. The owner must persist ACTIVE before route
    /// installation and must ensure this result came from the matching live stream.
    pub fn ack_result(&mut self, result: &Message, access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant, now: u64) -> Result<(), Error> {
        check_client_authority(access, attachment, now)?;
        let Message::AckResult { lease, epoch, session, address, correlation,
            certificate_hash, expires } = result else { return Err(Error::InvalidResult) };
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if *expires <= now { return Err(Error::Expired); }
        if self.phase != Phase::Committed || *lease != b.lease || *epoch != b.epoch
            || *session != b.session || *address != b.address || *correlation != b.correlation
            || *certificate_hash != b.certificate_hash || *expires != b.expires
            || attachment.session_id().as_bytes() != &b.session {
            return Err(Error::BindingMismatch);
        }
        self.phase = Phase::Active;
        Ok(())
    }

    pub fn renew(&self, access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
        now: u64) -> Result<Message, Error> {
        check_client_authority(access, attachment, now)?;
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Active || b.expires <= now
            || attachment.session_id().as_bytes() != &b.session { return Err(Error::Expired); }
        Ok(Message::Renew { lease:b.lease, epoch:b.epoch, session:b.session, address:b.address })
    }

    /// Begin release only for a currently active, unexpired binding. It is not
    /// complete until a matching RELEASE_RESULT confirms durable quarantine.
    pub fn release(&mut self, access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant, now: u64) -> Result<Message, Error> {
        check_client_authority(access, attachment, now)?;
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Active || b.expires <= now
            || attachment.session_id().as_bytes() != &b.session { return Err(Error::InvalidTransition); }
        self.phase = Phase::Releasing;
        Ok(Message::Release { lease:b.lease, epoch:b.epoch, session:b.session, address:b.address })
    }

    /// Clear local ownership only after the server's exact authenticated release
    /// confirmation. The state owner must durably record Idle before routes/TUN
    /// cleanup completes; the server continues quarantine until its cleanup gate.
    pub fn release_result(&mut self, result: &Message, access: &VerifiedInitialAccess,
        attachment: &VerifiedAttachmentGrant, now: u64) -> Result<(), Error> {
        check_client_authority(access, attachment, now)?;
        let Message::ReleaseResult { lease, epoch, session, address } = result
            else { return Err(Error::InvalidResult) };
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Releasing || *lease != b.lease || *epoch != b.epoch
            || *session != b.session || *address != b.address
            || attachment.session_id().as_bytes() != &b.session {
            return Err(Error::BindingMismatch);
        }
        self.phase = Phase::Idle;
        self.binding = None;
        Ok(())
    }

    pub fn durable(&self) -> Result<Durable, Error> {
        Ok(Durable { binding:self.binding.ok_or(Error::InvalidTransition)?, phase:self.phase })
    }
}

fn check_client_authority(access: &VerifiedInitialAccess,
    attachment: &VerifiedAttachmentGrant, now: u64) -> Result<(), Error> {
    if !access.grants(AccessCapabilities::ADDRESS)
        || !access.authorizes_attachment(now, attachment.net_id(), attachment.device_id(),
            attachment.identity_generation(), attachment.access_epoch(), attachment.target_core_id(),
            attachment.target_core_generation())
        || access.subject_hash() != attachment.subject_hash()
        || access.root_fingerprint() != attachment.root_fingerprint()
        || access.policy_digest() != attachment.policy_digest()
        || now < attachment.validity().0 || now >= attachment.validity().1 {
        return Err(Error::Unauthorized);
    }
    Ok(())
}
impl Default for AddressClient { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::next_inner_named::real_tls_tests::{material, NOW_US};
    use boreas_pki::{
        next_access::AccessCapabilities,
        next_address_directory::{self, Directory, Range},
        next_attach::{AttachmentExpectation, AttachmentGrant, AttachmentGrantVerification, ChannelBinding, verify_attachment_grant},
        next_dynamic_lease::LeaseSigner,
        next_lease,
    };
    use openssl::sha::sha256;
    use boreas_proto::next::netcfg::ChannelBinding;

    struct Fixture {
        core: VerifiedCoreOperational,
        directory: VerifiedDirectory,
        access: VerifiedInitialAccess,
        attachment: VerifiedAttachmentGrant,
        certificate: Vec<u8>,
        correlation: [u8; 16],
    }

    fn fixture() -> Fixture {
        let m = material();
        let access = m.verified_initial_access();
        assert!(access.grants(AccessCapabilities::ADDRESS));
        let core = m.verified_core_operational();
        let edge_cfg = m.edge_client();
        let core_cfg = m.core_acceptor();
        let (edge, core_side) = crate::next_inner_named::real_tls_tests::pair(&edge_cfg, &core_cfg);
        let binding = ChannelBinding::from_exporter(edge.unwrap().channel_binding());
        assert_eq!(binding, ChannelBinding::from_exporter(core_side.unwrap().channel_binding()));
        let client_nonce = [0x61; 32]; let server_nonce = [0x62; 32];
        let grant = AttachmentGrant::new(binding, access.net_id(), [0x63;16], access.device_id(),
            access.identity_generation(), access.auth_epoch(), 1, access.target_core_id(),
            access.target_core_generation(), client_nonce, server_nonce, NOW_US-1, NOW_US+10_000).unwrap();
        let signed = m.attachment_signer(binding).sign(&grant, NOW_US).unwrap();
        let attachment = verify_attachment_grant(&AttachmentGrantVerification { signed, core:&core,
            binding, expected:&AttachmentExpectation { net_id:access.net_id(), device_id:access.device_id(),
                identity_generation:access.identity_generation(), access_epoch:access.auth_epoch(),
                target_core_id:access.target_core_id(), target_core_generation:access.target_core_generation(),
                client_nonce, server_nonce }, previous_attach_epoch:None, now_us:NOW_US }).unwrap();
        let candidate = Directory { net:access.net_id(), policy_digest:access.policy_digest(), sequence:1,
            not_before:NOW_US-10, expires:NOW_US+20_000,
            ranges:vec![Range { core:access.target_core_id(), allocator_epoch:1, first:0x0a140101, last:0x0a1401ff }],
            static_reservations:vec![] };
        let raw = candidate.encode().unwrap(); let mut input=next_address_directory::DOMAIN.to_vec(); input.extend_from_slice(&raw);
        let (pin, policy, ed, pq, core_ed, core_pq) = m.address_test_evidence(&input);
        let directory = next_address_directory::verify(&raw, &ed, &pq, &pin, &policy, 1, sha256(&raw), NOW_US).unwrap();
        let lease_binding = next_lease::LeaseBinding::new(next_lease::LeaseId::from_bytes([0x71;16]),
            next_lease::SessionId::from_bytes(attachment.session_id().as_bytes()),
            next_lease::LeaseAddress::new(std::net::Ipv4Addr::new(10,20,1,1)).unwrap(),
            next_lease::CoreId::new(access.target_core_id()).unwrap(), next_lease::AllocatorEpoch::new(1).unwrap(),
            next_lease::LeaseEpoch::new(1).unwrap());
        let signer=LeaseSigner::new(core.clone(), &core_ed, &core_pq).unwrap();
        let certificate=signer.sign(&directory,&attachment,lease_binding,NOW_US,NOW_US+1000,NOW_US).unwrap().encode().unwrap();
        Fixture { core,directory,access,attachment,certificate,correlation:[0x64;16] }
    }

    fn committed(f:&Fixture)->(AddressClient,Binding) {
        let mut c=AddressClient::new(); c.allocate([0x65;16]).unwrap();
        c.assign(&f.certificate,f.correlation,&f.core,&f.directory,&f.access,&f.attachment,NOW_US).unwrap();
        (c,c.binding().unwrap())
    }

    #[test]
    fn assignment_only_accepts_currently_verified_dual_signed_lease() {
        let f=fixture(); let mut c=AddressClient::new();
        assert_eq!(c.assign(&f.certificate,f.correlation,&f.core,&f.directory,&f.access,&f.attachment,NOW_US),Err(Error::InvalidTransition));
        c.allocate([0x65;16]).unwrap(); let mut corrupt=f.certificate.clone(); corrupt[0]^=1;
        assert_eq!(c.assign(&corrupt,f.correlation,&f.core,&f.directory,&f.access,&f.attachment,NOW_US),Err(Error::InvalidResult));
        assert_eq!(c.phase(),Phase::Allocating);
        c.assign(&f.certificate,f.correlation,&f.core,&f.directory,&f.access,&f.attachment,NOW_US).unwrap();
        assert_eq!(c.phase(),Phase::Committed);
    }

    #[test]
    fn activation_rejects_wrong_certificate_hash_and_expiry_without_transition() {
        let f=fixture(); let (mut c,b)=committed(&f);
        let result=Message::AckResult { lease:b.lease,epoch:b.epoch,session:b.session,address:b.address,
            correlation:b.correlation,certificate_hash:b.certificate_hash,expires:b.expires };
        let mut bad=result.clone(); if let Message::AckResult{certificate_hash,..}=&mut bad {certificate_hash[0]^=1;}
        assert_eq!(c.ack_result(&bad,&f.access,&f.attachment,NOW_US),Err(Error::BindingMismatch));
        assert_eq!(c.phase(),Phase::Committed);
        assert_eq!(c.ack_result(&result,&f.access,&f.attachment,b.expires),Err(Error::Expired));
        assert_eq!(c.phase(),Phase::Committed);
        c.ack_result(&result,&f.access,&f.attachment,NOW_US).unwrap();
        assert_eq!(c.phase(),Phase::Active);
    }

    #[test]
    fn release_requires_exact_server_quarantine_result_and_recovers_pending() {
        let f=fixture(); let (mut c,b)=committed(&f);
        let ack=Message::AckResult { lease:b.lease,epoch:b.epoch,session:b.session,address:b.address,
            correlation:b.correlation,certificate_hash:b.certificate_hash,expires:b.expires };
        c.ack_result(&ack,&f.access,&f.attachment,NOW_US).unwrap(); c.release(&f.access,&f.attachment,NOW_US).unwrap();
        assert_eq!(AddressClient::recover(c.durable().unwrap()).unwrap().phase(),Phase::Committed);
        let bad=Message::ReleaseResult { lease:b.lease,epoch:b.epoch,session:b.session,address:[10,20,1,2] };
        assert_eq!(c.release_result(&bad,&f.access,&f.attachment,NOW_US),Err(Error::BindingMismatch));
        assert_eq!(c.binding(),Some(b)); assert_eq!(c.phase(),Phase::Releasing);
        let good=Message::ReleaseResult { lease:b.lease,epoch:b.epoch,session:b.session,address:b.address };
        c.release_result(&good,&f.access,&f.attachment,NOW_US).unwrap();
        assert_eq!(c.binding(),None); assert_eq!(c.phase(),Phase::Idle);
    }
}
