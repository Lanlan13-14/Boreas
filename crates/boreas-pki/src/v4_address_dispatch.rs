//! Bounded ADDRESS message framing and command dispatch. This is an integration
//! component, not a listener or a complete routing implementation. The caller
//! owns the verified stream and serializes the whole transaction and publication
//! against revocation, attachment changes, directory/fence changes and dequeue.
//! RENEW callers must fence/drain old forwarding BEFORE invoking dispatch; an
//! ASSIGN result is not a route permit. Error after commit means close/recover,
//! never retry in place unless the allocator still permits the exact retry.
use boreas_proto::v4::address::{Message, MAX_MESSAGE};
use crate::{
    v4_access::VerifiedInitialAccess,
    v4_address::{Allocator, Error},
    v4_address_store::{Checkpoint, FileStore},
    v4_address_directory::VerifiedDirectory,
    v4_address_live::{AddressAuthority, CurrentState},
    v4_attach::VerifiedAttachmentGrant,
    v4_dynamic_lease::LeaseSigner,
    v4_lease::{LeaseAddress, LeaseBinding, LeaseDuration,
        LeaseEpoch, LeaseId, LeaseTime, SessionId},
};

/// A single length-prefixed message, with no unbounded accumulation. The caller
/// supplies at most the bytes it has actually consumed from one stream, and can
/// process multiple messages in a read using the returned consumed count.
#[derive(Default)]
pub struct Framer { prefix: [u8; 2], prefix_len: usize, len: usize, body: Vec<u8>, failed: bool }
impl Framer {
    /// Maximum bytes that can be consumed without crossing a message boundary.
    /// Returns zero only after a terminal parse failure.
    pub fn needed(&self) -> usize {
        if self.failed { 0 } else if self.prefix_len < 2 {
            2 - self.prefix_len
        } else if self.len == 0 {
            usize::from(u16::from_be_bytes(self.prefix))
        } else {
            self.len.saturating_sub(self.body.len())
        }
    }

    pub fn push(&mut self, input: &[u8]) -> Result<(usize, Option<Message>), Error> {
        if self.failed { return Err(Error::InvalidRequest); }
        let mut used = 0;
        while self.prefix_len < 2 && used < input.len() {
            self.prefix[self.prefix_len] = input[used];
            self.prefix_len += 1;
            used += 1;
        }
        if self.prefix_len < 2 { return Ok((used, None)); }
        if self.len == 0 {
            self.len = u16::from_be_bytes(self.prefix) as usize;
            if self.len == 0 || self.len > MAX_MESSAGE {
                self.failed = true;
                return Err(Error::InvalidRequest);
            }
            self.body = Vec::with_capacity(self.len);
        }
        let n = (self.len - self.body.len()).min(input.len() - used);
        self.body.extend_from_slice(&input[used..used + n]);
        used += n;
        if self.body.len() != self.len { return Ok((used, None)); }
        let message = match Message::decode(&self.body) {
            Ok(value) => value,
            Err(_) => { self.failed = true; return Err(Error::InvalidRequest); }
        };
        self.prefix_len = 0;
        self.len = 0;
        self.body.clear();
        Ok((used, Some(message)))
    }
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.failed || self.prefix_len != 0 || self.len != 0 {
            self.failed = true;
            return Err(Error::InvalidRequest);
        }
        Ok(())
    }
}
pub fn frame(message: &Message) -> Result<Vec<u8>, Error> {
    let body = message.encode().map_err(|_| Error::InvalidRequest)?;
    let len = u16::try_from(body.len()).map_err(|_| Error::InvalidRequest)?;
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// A device-signed ACK receives a channel-authenticated result only after durable commit.
/// RELEASE returns a channel-authenticated result after quarantine is durable.
/// RENEW returns the next signed ASSIGN. This legacy entry point rejects every
/// unsigned ACK; use `dispatch_verified` for device-signed ACK. Error/partial write
/// means close/reset the stream; don't invent success.
#[allow(clippy::too_many_arguments)]
pub fn dispatch<P: Checkpoint, C: CurrentState>(
    allocator: &mut Allocator<FileStore<P>, AddressAuthority<'_, C>>,
    access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory, signer: &LeaseSigner, message: Message,
    release_hold: LeaseDuration, now: LeaseTime,
) -> Result<Option<Message>, Error> {
    dispatch_inner(allocator, access, attachment, directory, signer, None,
        message, release_hold, now)
}

/// Requires independently root-verified identity AND the request-bound live
/// authority. The caller holds one serialized revocation/current-state gate
/// through verification, durable commit and publication of the result.
#[allow(clippy::too_many_arguments)]
pub fn dispatch_verified<P: Checkpoint, C: CurrentState>(
    allocator: &mut Allocator<FileStore<P>, AddressAuthority<'_, C>>,
    access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory, signer: &LeaseSigner,
    identity: &crate::v4_device_identity::VerifiedDeviceIdentity, message: Message,
    release_hold: LeaseDuration, now: LeaseTime,
) -> Result<Option<Message>, Error> {
    dispatch_inner(allocator, access, attachment, directory, signer, Some(identity),
        message, release_hold, now)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inner<P: Checkpoint, C: CurrentState>(
    allocator: &mut Allocator<FileStore<P>, AddressAuthority<'_, C>>,
    access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory, signer: &LeaseSigner,
    identity: Option<&crate::v4_device_identity::VerifiedDeviceIdentity>, message: Message,
    release_hold: LeaseDuration, now: LeaseTime,
) -> Result<Option<Message>, Error> {
    // Decode/encode exact canonical messages even for direct callers. Every
    // mutation path observes the clock before identity mismatch rejection.
    // RENEW checks fence/rollback here but folds its clock into the successor
    // snapshot to keep the entire transaction atomic.
    if matches!(&message, Message::Renew { .. }) {
        allocator.stage_for_dispatch(now)?;
    } else {
        allocator.observe_for_dispatch(now)?;
    }
    message.encode().map_err(|_| Error::InvalidRequest)?;
    {
        let pool = allocator.pool().clone();
        let authority = allocator.authority_mut();
        if authority.access != access || authority.attachment != attachment
            || authority.directory.hash() != directory.hash()
            || authority.directory.sequence() != directory.sequence()
            || authority.pool != &pool {
            return Err(Error::Unauthorized);
        }
    }
    allocator.authority_mut().bind_request(message.clone());
    let result = (|| {
        let context = allocator.pool().context();
        let binding = |lease: [u8; 16], epoch: u64, session: [u8; 16], address: [u8; 4]|
            -> Result<LeaseBinding, Error> {
            Ok(LeaseBinding::new(LeaseId::from_bytes(lease), SessionId::from_bytes(session),
                LeaseAddress::new(std::net::Ipv4Addr::from(address)).map_err(|_| Error::InvalidRequest)?,
                context.core(), context.epoch(), LeaseEpoch::new(epoch).ok_or(Error::InvalidRequest)?))
        };
        match &message {
            Message::Allocate { .. } => {
                let mut random = [0; 16];
                openssl::rand::rand_bytes(&mut random).map_err(|_| Error::Storage)?;
                if random == [0; 16] { return Err(Error::Storage); }
                let (_, response) = allocator.assign_request(access, attachment, directory, signer,
                    &message, LeaseId::from_bytes(random), now)?;
                Ok(Some(response))
            }
            Message::Ack { .. } => Err(Error::Unauthorized),
            Message::SignedAck { lease, epoch, session, address, correlation,
                tbs, ed25519, mldsa65 } => {
                let identity = identity.ok_or(Error::Unauthorized)?;
                let b = binding(*lease, *epoch, *session, *address)?;
                // This is the exact durable certificate, not an ACK-provided
                // cert. Issue=false prevents an unsigned row being created.
                let certificate = allocator.existing_certificate(access, attachment,
                    directory, signer, b, now)?.encode().map_err(|_| Error::InvalidRequest)?;
                let expected = crate::v4_device_lease_ack::AckBody::from_certificate(
                    &certificate, signer.verified_core(), directory, attachment,
                    *correlation, now.micros()).map_err(|_| Error::Unauthorized)?;
                let envelope = boreas_proto::v4_device_lease_ack::Envelope {
                    tbs: tbs.clone(), ed25519: ed25519.clone(), mldsa65: mldsa65.clone(),
                };
                let verified = crate::v4_device_lease_ack::verify_identity(&envelope, &expected,
                    identity, attachment, now.micros()).map_err(|_| Error::Unauthorized)?;
                allocator.acknowledge(access, attachment, b, &verified, now)?;
                let expires = u64::from_be_bytes(certificate[crate::v4_dynamic_lease::EXPIRES_OFFSET
                    ..crate::v4_dynamic_lease::TBS_LEN].try_into().map_err(|_| Error::InvalidRequest)?);
                Ok(Some(Message::AckResult { lease: *lease, epoch: *epoch, session: *session,
                    address: *address, correlation: *correlation,
                    certificate_hash: openssl::sha::sha256(&certificate), expires }))
            }
            Message::Renew { lease, epoch, session, address } => {
                let old = binding(*lease, *epoch, *session, *address)?;
                let (_, response) = allocator.renew_request(
                    access, attachment, directory, signer, old, now,
                )?;
                Ok(Some(response))
            }
            Message::Release { lease, epoch, session, address } => {
                let b = binding(*lease, *epoch, *session, *address)?;
                allocator.release(access, attachment, b, release_hold, now)?;
                Ok(Some(Message::ReleaseResult { lease: *lease, epoch: *epoch,
                    session: *session, address: *address }))
            }
            Message::ReleaseResult { .. } => Err(Error::InvalidRequest),
            Message::Assign { .. } | Message::AckResult { .. } => Err(Error::InvalidRequest),
        }
    })();
    allocator.authority_mut().clear_request();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framing_is_bounded_and_incremental() {
        let message = Message::Allocate { nonce: [1; 16] };
        let raw = frame(&message).unwrap();
        let mut bounded = Framer::default();
        assert_eq!(bounded.needed(), 2);
        assert_eq!(bounded.push(&raw[..1]).unwrap(), (1, None));
        assert_eq!(bounded.needed(), 1);
        assert_eq!(bounded.push(&raw[1..2]).unwrap(), (1, None));
        assert_eq!(bounded.needed(), raw.len() - 2);
        assert_eq!(bounded.push(&raw[2..]).unwrap(), (raw.len() - 2, Some(message.clone())));
        assert_eq!(bounded.needed(), 2);
        for split in 0..raw.len() {
            let mut f = Framer::default();
            assert_eq!(f.push(&raw[..split]).unwrap(), (split, None));
            let (n, got) = f.push(&raw[split..]).unwrap();
            assert_eq!(n, raw.len()-split);
            assert_eq!(got, Some(message.clone()));
            f.finish().unwrap();
        }
        let mut f = Framer::default();
        assert!(f.push(&[0xff, 0xff]).is_err());
        assert!(f.push(&raw).is_err());
        let mut f = Framer::default();
        f.push(&raw[..1]).unwrap();
        assert!(f.finish().is_err());
        assert!(f.push(&raw).is_err());
        let mut f = Framer::default();
        let mut two = raw.clone(); two.extend_from_slice(&raw);
        let (n, got) = f.push(&two).unwrap();
        assert_eq!(n, raw.len()); assert_eq!(got, Some(message.clone()));
        assert_eq!(f.push(&two[n..]).unwrap().1, Some(message));
    }
}
