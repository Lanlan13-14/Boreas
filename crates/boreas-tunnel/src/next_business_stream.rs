//! Nonblocking byte-stream view over a verified session's BUSINESS stream.
//!
//! This adapter transports opaque E2E records only. `Read`/`Write` do not grant
//! packet access: the consumer MUST establish and verify its own E2E peer,
//! check both endpoint identities and current address ownership, and authorize
//! every decrypted packet before sending to or receiving from the TUN owner.
//! Existing `e2e::E2eTlsBackend` is tied to v3 `CircuitStream`; it cannot be
//! used here without a separate reviewed E2E handshake/identity adapter. The
//! present PQ backend performs a blocking handshake; this nonblocking view is
//! not by itself a usable transport for that handshake (it returns WouldBlock).

use std::io::{self, Read, Write};
use std::time::Instant;
use crate::{next_admission::MonoTime, next_credit::Lane,
    next_session_bridge::{BridgeError, SessionBridge}, next_stream::StreamId};

/// A borrowed stream for a dedicated E2E worker. The shared session owner must
/// call `poll` for *all* streams between WouldBlock retries; this adapter never
/// reads and discards other streams' events. `Instant` is the same monotonic
/// epoch used when constructing the guard's `MonoTime` expirations.
pub(crate) struct BusinessStream<'a> {
    session: &'a mut SessionBridge,
    id: StreamId,
    epoch: Instant,
}
impl<'a> BusinessStream<'a> {
    pub(crate) fn new(session: &'a mut SessionBridge, id: StreamId, epoch: Instant)
        -> Result<Self, BridgeError> {
        if session.lane(id) != Some(Lane::Business) { return Err(BridgeError::Authorization); }
        Ok(Self { session, id, epoch })
    }
    fn now(&self) -> MonoTime {
        MonoTime::from_millis(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        let now = self.now();
        self.session.finish(self.id, now).map_err(map_error)
    }
    pub(crate) fn reset(&mut self, code: u16) -> io::Result<()> {
        self.session.reset(self.id, code).map_err(map_error)
    }
}
fn map_error(error: BridgeError) -> io::Error {
    let kind = match error {
        BridgeError::Busy => io::ErrorKind::WouldBlock,
        BridgeError::Authorization => io::ErrorKind::PermissionDenied,
        BridgeError::Closed => io::ErrorKind::ConnectionAborted,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, "Next business stream unavailable")
}
impl Read for BusinessStream<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let now = self.now();
        self.session.read(self.id, out, now).map_err(map_error)
    }
}
impl Write for BusinessStream<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let now = self.now();
        self.session.write(self.id, data, now).map_err(map_error)
    }
    fn flush(&mut self) -> io::Result<()> {
        // Success means the stream's accepted bytes reached the lower
        // transport; another stream's queued work may remain.
        if self.session.lane(self.id).is_none() { return Err(map_error(BridgeError::Closed)); }
        if self.session.pending_output(self.id) { Err(map_error(BridgeError::Busy)) } else { Ok(()) }
    }
}
