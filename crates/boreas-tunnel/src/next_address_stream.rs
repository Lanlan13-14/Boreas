//! Nonblocking bounded ADDRESS framing over the existing authenticated bridge.
//! The owner must process every session event and hold its revocation/attachment
//! serialization gate while dispatching and publishing. This byte adapter alone
//! does not authenticate an ADDRESS transaction or implement a runtime listener.
use std::time::Instant;
use boreas_proto::next::address::Message;
use boreas_pki::next_address_dispatch::{frame, Framer};
use crate::{next_admission::MonoTime, next_credit::Lane,
    next_session_bridge::{BridgeError, SessionBridge}, next_stream::StreamId};

pub(crate) struct AddressStream {
    id: StreamId,
    epoch: Instant,
    framer: Framer,
    // Bounded to one maximum-sized frame. No unbounded output queue.
    output: Option<(Vec<u8>, usize)>,
}
impl AddressStream {
    pub(crate) fn new(session: &SessionBridge, id: StreamId, epoch: Instant)
        -> Result<Self, BridgeError> {
        if session.lane(id) != Some(Lane::Address) { return Err(BridgeError::Authorization); }
        Ok(Self { id, epoch, framer: Framer::default(), output: None })
    }
    fn now(&self) -> MonoTime {
        MonoTime::from_millis(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
    /// At most one byte is consumed per call so a completed message never hides
    /// following messages; SessionBridge enforces the authenticated lane and credit.
    pub(crate) fn read(&mut self, session: &mut SessionBridge) -> Result<Option<Message>, BridgeError> {
        if session.lane(self.id) != Some(Lane::Address) { return Err(BridgeError::Authorization); }
        let mut byte = [0u8; 1];
        let n = session.read(self.id, &mut byte, self.now())?;
        if n == 0 {
            self.framer.finish().map_err(|_| BridgeError::Protocol)?;
            return Err(BridgeError::Closed);
        }
        self.framer.push(&byte).map(|(_, m)| m).map_err(|_| BridgeError::Protocol)
    }
    pub(crate) fn enqueue(&mut self, message: &Message) -> Result<(), BridgeError> {
        if self.output.is_some() { return Err(BridgeError::Busy); }
        self.output = Some((frame(message).map_err(|_| BridgeError::Protocol)?, 0));
        Ok(())
    }
    /// Before every call the owner must recheck the same serialized current
    /// authority; Bridge rechecks lane admission but does not know lease state.
    pub(crate) fn write(&mut self, session: &mut SessionBridge) -> Result<bool, BridgeError> {
        if session.lane(self.id) != Some(Lane::Address) { return Err(BridgeError::Authorization); }
        let now = self.now();
        let Some((bytes, offset)) = self.output.as_mut() else { return Ok(true); };
        let n = session.write(self.id, &bytes[*offset..], now)?;
        if n == 0 { return Err(BridgeError::Busy); }
        *offset += n;
        if *offset == bytes.len() { self.output = None; Ok(true) } else { Ok(false) }
    }
}
