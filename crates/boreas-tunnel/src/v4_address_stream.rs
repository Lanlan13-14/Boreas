//! Nonblocking bounded ADDRESS framing over the existing authenticated bridge.
//!
//! The owner must process every session event and hold its revocation/attachment
//! serialization gate while dispatching and publishing. This byte adapter alone
//! does not authenticate an ADDRESS transaction or implement a runtime listener.
//!
//! Boundary guarantees (proposal §4.4/§8.3/§11.1):
//! - The stream is bound to one already-authenticated [`StreamId`] on the
//!   `Lane::Address` lane. [`AddressStream::new`] fails closed unless the
//!   session exposes that lane, and every operation re-checks the lane before
//!   touching bytes.
//! - Exactly one bounded frame (at most `MAX_MESSAGE` payload bytes) is held
//!   in flight at a time. [`AddressStream::read`] consumes only bytes of the
//!   current frame and never consumes bytes of the next frame; a completed
//!   [`Message`] is returned to the owner before more bytes are read.
//! - `write` returning `Ok(true)` is the only point at which a message may be
//!   considered handed to the lower transport. Bytes queued for
//!   [`SessionBridge`] still need the actual transport flush, so the owner
//!   must drive `poll`/`write` until `Ok(true)` before claiming delivery.
//!
//! # Caller-owned responsibilities
//! - Deliver every [`SessionEvent`][crate::v4_business_session::SessionEvent]
//!   first; stream resets and closed states for `self.id` must terminate the
//!   stream instead of being read past.
//! - Hold the revocation/attachment serialization gate across a whole
//!   transaction: verify current authority, mutate durable state, and only
//!   then publish bytes. This adapter never caches authorization.
//! - Persist every accepted transaction on the client before sending it, and
//!   after a crash never treat a previous transport's result as authorization
//!   for the new transport.
//!
//! # What is missing in the owner (fail-closed only, no stubs)
//! No production owner drives this adapter yet: there is no wired
//! [`AddressClient`] + durable store behind this stream (see
//! `v4_address_client`), so no construction here implies a live allocator or
//! a live ADDRESS listener. Constructing the adapter over a session without
//! that real owner is a programming error, never a fallback mode.
use crate::{
    v4_admission::MonoTime,
    v4_credit::Lane,
    v4_session_bridge::BridgeError,
    v4_stream::StreamId,
};
use boreas_pki::v4_address_dispatch::{Framer, frame};
use boreas_proto::v4::address::Message;
use std::time::Instant;

/// A single bounded ADDRESS frame adapter bound to one authenticated stream.
///
/// The adapter is not a connection and not an allocator. It owns only the
/// current frame's bytes and its flush bookkeeping; authorization, durable
/// state, and route installation stay entirely with the caller.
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
    /// Construct the bounded ADDRESS adapter while the attached session still
    /// owns its pre-handoff transport. The attach owner validates that the
    /// exact stream is live and belongs to the ADDRESS lane.
    pub fn from_attach_edge(
        session: &mut crate::v4_attach_session::EdgeAttachSession,
        id: StreamId,
        epoch: Instant,
    ) -> Result<Self, BridgeError> {
        let now = MonoTime::from_millis(
            u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        session.validate_address_stream(id, now)?;
        Ok(Self {
            id,
            epoch,
            framer: Framer::default(),
            output: None,
            flushing: false,
        })
    }

    /// Construct the bounded ADDRESS adapter on a Core attach owner.
    pub fn from_attach_core(
        session: &mut crate::v4_attach_session::CoreAttachSession,
        id: StreamId,
        epoch: Instant,
    ) -> Result<Self, BridgeError> {
        let now = MonoTime::from_millis(
            u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        session.validate_address_stream(id, now)?;
        Ok(Self {
            id,
            epoch,
            framer: Framer::default(),
            output: None,
            flushing: false,
        })
    }

    /// Create the adapter for `id` on the caller's sealed business session.
    ///
    /// `epoch` must be the same monotonic origin used for every `MonoTime`
    /// supplied to this session. Fails closed unless `id` is a live Address lane.
    pub fn new(
        session: &mut crate::v4_business_session::BusinessSession,
        id: StreamId,
        epoch: Instant,
    ) -> Result<Self, BridgeError> {
        let now =
            MonoTime::from_millis(u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX));
        let bridge = session.bridge_for_address(now)?;
        bridge.live()?;
        if bridge.lane(id) != Some(Lane::Address) {
            return Err(BridgeError::Authorization);
        }
        Ok(Self {
            id,
            epoch,
            framer: Framer::default(),
            output: None,
            flushing: false,
        })
    }
    /// Stream identifier of this ADDRESS stream.
    pub const fn stream_id(&self) -> crate::v4_stream::StreamId {
        self.id
    }

    /// Whether no outbound message is queued or flushing.
    pub const fn is_idle(&self) -> bool {
        self.output.is_none() && !self.flushing
    }

    fn now(&self) -> MonoTime {
        MonoTime::from_millis(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
    /// Read at most the current bounded frame, never bytes from the next one.
    /// SessionBridge enforces the authenticated lane and consumption credit.
    ///
    /// Returns `Ok(Some(message))` only when a complete canonical `Message`
    /// has been assembled. `Ok(None)` means no complete frame is available
    /// yet; callers must react to session events rather than busy-read.
    /// Any framing violation surfaces as [`BridgeError::Protocol`]; an end of
    /// stream in the middle of a frame is an error, never a silent truncation.
    pub fn read(
        &mut self,
        session: &mut crate::v4_business_session::BusinessSession,
    ) -> Result<Option<Message>, BridgeError> {
        let now = self.now();
        let session = session.bridge_for_address(now)?;
        if session.lane(self.id) != Some(Lane::Address) {
            return Err(BridgeError::Authorization);
        }
        let needed = self.framer.needed();
        if needed == 0 || needed > boreas_proto::v4::address::MAX_MESSAGE {
            return Err(BridgeError::Protocol);
        }
        let mut bytes = [0u8; 1024];
        let n = match session.read(self.id, &mut bytes[..needed.min(1024)], now) {
            Ok(n) => n,
            // `SessionBridge::read` returns `Busy` when no complete inbound DATA
            // chunk is buffered and the stream has not half-closed. That is
            // an idle poll, not a transport failure: polling again after
            // `session.poll_authorized` is how the owner receives later DATA.
            Err(BridgeError::Busy) => return Ok(None),
            Err(error) => return Err(error),
        };
        if n == 0 {
            self.framer.finish().map_err(|_| BridgeError::Protocol)?;
            return Err(BridgeError::Closed);
        }
        let (consumed, message) = self
            .framer
            .push(&bytes[..n])
            .map_err(|_| BridgeError::Protocol)?;
        if consumed != n {
            return Err(BridgeError::Protocol);
        }
        Ok(message)
    }
    /// Queue one complete message. Only one message may be in flight; a second
    /// enqueue before the first one reports delivery is [`BridgeError::Busy`].
    /// The message must already be the exact canonical encoding the caller
    /// intends to publish; this adapter never invents a field.
    pub fn enqueue(&mut self, message: &Message) -> Result<(), BridgeError> {
        if self.output.is_some() || self.flushing {
            return Err(BridgeError::Busy);
        }
        self.output = Some((frame(message).map_err(|_| BridgeError::Protocol)?, 0));
        Ok(())
    }
    /// Drive delivery of the queued message toward the lower transport.
    ///
    /// Returns true only after the complete message reached the lower
    /// transport. `Ok(false)` means the message is still in flight; the
    /// caller must keep polling the session and must NOT claim the message
    /// was sent. Before every call the owner must hold and recheck the same
    /// serialized current authority; Bridge does not itself know lease state.
    pub fn write(
        &mut self,
        session: &mut crate::v4_business_session::BusinessSession,
    ) -> Result<bool, BridgeError> {
        let now = self.now();
        let session = session.bridge_for_address(now)?;
        session.live()?;
        if session.lane(self.id) != Some(Lane::Address) {
            return Err(BridgeError::Authorization);
        }
        if self.flushing {
            if session.pending_output(self.id) {
                return Ok(false);
            }
            self.flushing = false;
            return Ok(true);
        }
        let Some((bytes, offset)) = self.output.as_mut() else {
            return Ok(true);
        };
        let n = match session.write(self.id, &bytes[*offset..], now) {
            Ok(n) => n,
            // Backpressure while a previous DATA frame is still flushing:
            // keep the remaining slice and retry after `session.poll`.
            Err(BridgeError::Busy) => return Ok(false),
            Err(error) => return Err(error),
        };
        *offset += n;
        if *offset == bytes.len() {
            self.output = None;
            self.flushing = true;
        }
        // The final bytes have entered `SessionBridge`'s queue, not yet the
        // peer: fall through on the next call (`flushing` branch) to verify
        // `pending_output` is empty after transport polling.
        Ok(false)
    }
}
