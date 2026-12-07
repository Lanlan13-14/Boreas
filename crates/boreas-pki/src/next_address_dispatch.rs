//! Bounded ADDRESS message framing and command dispatch. This is an integration
//! component, not a listener or a complete routing implementation. The caller
//! owns the verified stream and serializes the whole transaction and publication
//! against revocation, attachment changes, directory/fence changes and dequeue.
//! RENEW callers must fence/drain old forwarding BEFORE invoking dispatch; an
//! ASSIGN result is not a route permit. Error after commit means close/recover,
//! never retry in place unless the allocator still permits the exact retry.
use boreas_proto::next::address::{Message, MAX_MESSAGE};
use crate::{
    next_access::VerifiedInitialAccess,
    next_address::{Allocator, Error},
    next_address_store::{Checkpoint, FileStore},
    next_address_directory::VerifiedDirectory,
    next_address_live::{AddressAuthority, CurrentState},
    next_attach::VerifiedAttachmentGrant,
    next_dynamic_lease::LeaseSigner,
    next_lease::{AckCorrelation, LeaseAck, LeaseAddress, LeaseBinding, LeaseDuration,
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

/// Responses for ACK and RELEASE are intentionally absent: the experimental
/// codec has no ACK-result message. RENEW returns the next signed ASSIGN.
/// Error/partial write means close/reset the stream; don't invent success.
#[allow(clippy::too_many_arguments)]
pub fn dispatch<P: Checkpoint, C: CurrentState>(
    allocator: &mut Allocator<FileStore<P>, AddressAuthority<'_, C>>,
    access: &VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant,
    directory: &VerifiedDirectory, signer: &LeaseSigner, message: Message,
    release_hold: LeaseDuration, now: LeaseTime,
) -> Result<Option<Message>, Error> {
    // Decode/encode exact canonical messages even for direct callers. The clock
    // watermark is observed before identity mismatch rejection as well.
    allocator.observe_for_dispatch(now)?;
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
            Message::Ack { lease, epoch, session, address, correlation } => {
                let b = binding(*lease, *epoch, *session, *address)?;
                let ack = LeaseAck::new(b.lease_id(), b.lease_epoch(), b.session_id(), b.address(),
                    AckCorrelation::from_bytes(*correlation));
                allocator.acknowledge(access, attachment, b, ack, now)?;
                Ok(None)
            }
            Message::Renew { lease, epoch, session, address } => {
                let old = binding(*lease, *epoch, *session, *address)?;
                let (next, _) = allocator.renew(access, attachment, old, now)?;
                let certificate = allocator.issue_certificate(access, attachment, directory, signer, next, now)?
                    .encode().map_err(|_| Error::InvalidRequest)?;
                Ok(Some(Message::Assign { certificate }))
            }
            Message::Release { lease, epoch, session, address } => {
                let b = binding(*lease, *epoch, *session, *address)?;
                allocator.release(access, attachment, b, release_hold, now)?;
                Ok(None)
            }
            Message::Assign { .. } => Err(Error::InvalidRequest),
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
