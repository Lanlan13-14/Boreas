//! Client-side v4 ADDRESS lifecycle.  The owner drives I/O and durable storage.
//! No state here implies ACTIVE: only a verified AckResult after durable ACK commit
//! may transition to ACTIVE, and recovery deliberately returns Pending.
use boreas_proto::next::address::Message;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase { Idle, Allocating, Committed, Active, Releasing }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding { pub lease: [u8;16], pub epoch: u64, pub session: [u8;16], pub address: [u8;4], pub correlation: [u8;16], pub expires: u64 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { InvalidTransition, BindingMismatch, Expired, InvalidResult }

/// Minimal durable image. Persist this image before sending ACK and restore it
/// as `Committed`, never as `Active`; the transport must be re-established and
/// the server must issue a fresh authenticated result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Durable { pub binding: Binding, pub phase: Phase }

pub struct AddressClient { phase: Phase, binding: Option<Binding> }
impl AddressClient {
    pub fn new() -> Self { Self { phase: Phase::Idle, binding: None } }
    pub fn recover(image: Durable) -> Result<Self, Error> {
        if image.phase == Phase::Idle || image.binding.lease == [0;16] { return Err(Error::InvalidResult); }
        Ok(Self { phase: Phase::Committed, binding: Some(image.binding) })
    }
    pub fn phase(&self) -> Phase { self.phase }
    pub fn binding(&self) -> Option<Binding> { self.binding }
    pub fn allocate(&mut self, nonce: [u8;16]) -> Result<Message, Error> {
        if self.phase != Phase::Idle || nonce == [0;16] { return Err(Error::InvalidTransition); }
        self.phase = Phase::Allocating;
        Ok(Message::Allocate { nonce })
    }
    pub fn assign(&mut self, certificate: &[u8], binding: Binding, now: u64) -> Result<Message, Error> {
        if self.phase != Phase::Allocating || certificate.is_empty() || binding.lease == [0;16]
            || binding.epoch == 0 || binding.session == [0;16] || binding.address == [0;4]
            || binding.correlation == [0;16] || binding.expires <= now { return Err(Error::InvalidResult); }
        self.binding = Some(binding); self.phase = Phase::Committed;
        Ok(Message::Assign { certificate: certificate.to_vec() })
    }
    /// ACK may only be emitted for the exact persisted lease tuple. The caller
    /// supplies the real dual-signed message; no bare ACK constructor exists.
    pub fn signed_ack(&self, tbs: Vec<u8>, ed25519: Vec<u8>, mldsa65: Vec<u8>) -> Result<Message, Error> {
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Committed { return Err(Error::InvalidTransition); }
        Ok(Message::SignedAck { lease:b.lease, epoch:b.epoch, session:b.session,
            address:b.address, correlation:b.correlation, tbs, ed25519, mldsa65 })
    }
    pub fn ack_result(&mut self, result: &Message, now: u64) -> Result<(), Error> {
        let Message::AckResult { lease, epoch, session, address, correlation, expires, .. } = result else { return Err(Error::InvalidResult) };
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Committed || *lease != b.lease || *epoch != b.epoch || *session != b.session
            || *address != b.address || *correlation != b.correlation || *expires != b.expires || *expires <= now { return Err(Error::BindingMismatch); }
        self.phase = Phase::Active; Ok(())
    }
    pub fn renew(&self, now: u64) -> Result<Message, Error> {
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if self.phase != Phase::Active || b.expires <= now { return Err(Error::Expired); }
        Ok(Message::Renew { lease:b.lease, epoch:b.epoch, session:b.session, address:b.address })
    }
    pub fn release(&mut self) -> Result<Message, Error> {
        let b = self.binding.ok_or(Error::InvalidTransition)?;
        if !matches!(self.phase, Phase::Committed | Phase::Active) { return Err(Error::InvalidTransition); }
        self.phase = Phase::Releasing;
        Ok(Message::Release { lease:b.lease, epoch:b.epoch, session:b.session, address:b.address })
    }
    pub fn released(&mut self) { self.phase = Phase::Idle; self.binding = None; }
    pub fn durable(&self) -> Result<Durable, Error> { Ok(Durable { binding:self.binding.ok_or(Error::InvalidTransition)?, phase:self.phase }) }
}
impl Default for AddressClient { fn default() -> Self { Self::new() } }
#[cfg(test)]
mod tests {
 use super::*;
 fn b() -> Binding { Binding { lease:[1;16], epoch:1, session:[2;16], address:[10,0,0,2], correlation:[3;16], expires:20 } }
 #[test] fn recovery_never_active() { let c=AddressClient::recover(Durable{binding:b(),phase:Phase::Active}).unwrap(); assert_eq!(c.phase(),Phase::Committed); }
 #[test] fn exact_result_only_activates() { let mut c=AddressClient::new(); c.allocate([9;16]).unwrap(); c.assign(b"cert",b(),1).unwrap(); let r=Message::AckResult{lease:[1;16],epoch:1,session:[2;16],address:[10,0,0,2],correlation:[3;16],certificate_hash:[4;32],expires:20}; c.ack_result(&r,2).unwrap(); assert_eq!(c.phase(),Phase::Active); }
 #[test] fn mismatched_result_does_not_activate() { let mut c=AddressClient::new(); c.allocate([9;16]).unwrap(); c.assign(b"cert",b(),1).unwrap(); let r=Message::AckResult{lease:[8;16],epoch:1,session:[2;16],address:[10,0,0,2],correlation:[3;16],certificate_hash:[4;32],expires:20}; assert!(c.ack_result(&r,2).is_err()); assert_eq!(c.phase(),Phase::Committed); }
}
