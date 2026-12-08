//! Nonblocking bounded ADDRESS framing over the existing authenticated bridge.
//! The owner must process every session event and hold its revocation/attachment
//! serialization gate while dispatching and publishing. This byte adapter alone
//! does not authenticate an ADDRESS transaction or implement a runtime listener.
use std::time::Instant;
use boreas_proto::next::address::Message;
use boreas_pki::next_address_dispatch::{frame, Framer};
use crate::{next_admission::MonoTime, next_credit::Lane,
    next_session_bridge::BridgeError, next_stream::StreamId};

pub struct AddressStream {
    id: StreamId,
    epoch: Instant,
    framer: Framer,
    // Bounded to one maximum-sized frame. No unbounded output queue.
    output: Option<(Vec<u8>, usize)>,
    // Once bytes enter SessionBridge they still require actual transport flush.
    flushing: bool,
}
impl AddressStream {
    /// `epoch` must be the same monotonic origin used for every `MonoTime`
    /// supplied to this session. A later origin is rejected as time rollback.
    pub fn new(session: &mut crate::next_business_session::BusinessSession, id: StreamId, epoch: Instant)
        -> Result<Self, BridgeError> {
        let now = MonoTime::from_millis(u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX));
        let bridge = session.bridge_for_address(now)?;
        bridge.live()?;
        if bridge.lane(id) != Some(Lane::Address) { return Err(BridgeError::Authorization); }
        Ok(Self { id, epoch, framer: Framer::default(), output: None, flushing: false })
    }
    fn now(&self) -> MonoTime {
        MonoTime::from_millis(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
    /// Consume only the current bounded frame, never bytes from the next one.
    /// SessionBridge enforces the authenticated lane and consumption credit.
    pub fn read(&mut self, session: &mut crate::next_business_session::BusinessSession) -> Result<Option<Message>, BridgeError> {
        let now = self.now();
        let session = session.bridge_for_address(now)?;
        if session.lane(self.id) != Some(Lane::Address) { return Err(BridgeError::Authorization); }
        let needed = self.framer.needed();
        if needed == 0 || needed > boreas_proto::next::address::MAX_MESSAGE {
            return Err(BridgeError::Protocol);
        }
        let mut bytes = [0u8; 1024];
        let n = session.read(self.id, &mut bytes[..needed.min(1024)], now)?;
        if n == 0 {
            self.framer.finish().map_err(|_| BridgeError::Protocol)?;
            return Err(BridgeError::Closed);
        }
        let (consumed, message) = self.framer.push(&bytes[..n]).map_err(|_| BridgeError::Protocol)?;
        if consumed != n { return Err(BridgeError::Protocol); }
        Ok(message)
    }
    pub fn enqueue(&mut self, message: &Message) -> Result<(), BridgeError> {
        if self.output.is_some() || self.flushing { return Err(BridgeError::Busy); }
        self.output = Some((frame(message).map_err(|_| BridgeError::Protocol)?, 0));
        Ok(())
    }
    /// Returns true only after the complete message reached the lower transport.
    /// Before every call the owner must hold and recheck the same serialized
    /// current authority; Bridge does not itself know current lease state.
    pub fn write(&mut self, session: &mut crate::next_business_session::BusinessSession) -> Result<bool, BridgeError> {
        let now = self.now();
        let session = session.bridge_for_address(now)?;
        session.live()?;
        if session.lane(self.id) != Some(Lane::Address) { return Err(BridgeError::Authorization); }
        if self.flushing {
            if session.pending_output(self.id) { return Ok(false); }
            self.flushing = false;
            return Ok(true);
        }
        let Some((bytes, offset)) = self.output.as_mut() else { return Ok(true); };
        let n = session.write(self.id, &bytes[*offset..], now)?;
        if n == 0 { return Err(BridgeError::Busy); }
        *offset += n;
        if *offset == bytes.len() {
            self.output = None;
            self.flushing = true;
        }
        Ok(false)
    }
}
