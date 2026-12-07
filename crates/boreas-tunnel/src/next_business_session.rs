//! Sole-owner scheduling seam for authenticated Next sessions. BUSINESS pipe
//! bytes are ciphertext, not a packet authorization. The lifecycle owner must
//! install fresh attachment/address evidence and deliver revocations to guard().

use crate::{
    next_admission::{AdmissionGuard, MonoTime},
    next_business_pipe::{BusinessPipe, BusinessPipeOwner},
    next_credit::Lane,
    next_hello_exchange::VerifiedHelloExchange,
    next_session_bridge::{BridgeError, Event, SessionBridge},
    next_session_policy::LocalCoreTarget,
    next_stream::StreamId,
    ws::WsKeepaliveInterval,
};
use boreas_proto::next::open::StreamOpen;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub use crate::next_session_bridge::{BridgeError as SessionError, Event as SessionEvent};

/// Serializes all session frames and pipe pumping. Never construct a second
/// owner for the same exchange. On failure/drop every worker is fenced.
pub struct BusinessSession {
    bridge: SessionBridge,
    workers: BTreeMap<StreamId, BusinessPipeOwner>,
    reset_code: u16,
    failed: bool,
}
impl BusinessSession {
    /// Address transactions use this same serialized owner; this does not
    /// confer address authority or bypass admission/credit rechecks.
    #[cfg(target_os = "linux")]
    pub(crate) fn bridge_for_address(&mut self) -> &mut SessionBridge {
        &mut self.bridge
    }

    pub fn new(
        exchange: VerifiedHelloExchange,
        guard: AdmissionGuard,
        target: LocalCoreTarget,
        keepalive: WsKeepaliveInterval,
        refusal_code: u16,
        reset_code: u16,
    ) -> Result<Self, SessionError> {
        Ok(Self {
            bridge: SessionBridge::new(exchange, guard, target, keepalive, refusal_code)?,
            workers: BTreeMap::new(),
            reset_code,
            failed: false,
        })
    }
    pub fn guard(&mut self) -> &mut AdmissionGuard {
        self.bridge.guard_mut()
    }
    pub fn open(&mut self, request: StreamOpen, now: MonoTime) -> Result<StreamId, SessionError> {
        if self.failed {
            return Err(BridgeError::Closed);
        }
        self.bridge.open(request, now)
    }
    /// Adopt an already admitted BUSINESS stream exactly once. The caller
    /// must limit worker threads independently and start the handshake promptly.
    /// The returned raw pipe is ciphertext transport only; never grant it to
    /// untrusted callers or bypass BusinessCrypto and PacketAuthority.
    pub fn adopt(&mut self, id: StreamId, deadline: Instant) -> Result<BusinessPipe, SessionError> {
        if self.failed {
            return Err(BridgeError::Closed);
        }
        if self.workers.contains_key(&id) || self.workers.len() >= 64 {
            return Err(BridgeError::Busy);
        }
        let (owner, pipe) = BusinessPipeOwner::new(&self.bridge, id, deadline)?;
        self.workers.insert(id, owner);
        Ok(pipe)
    }
    /// One fair turn over all workers and at most one session event. Non-business
    /// events are returned to the caller; they are never discarded. On FIN/RST
    /// the associated worker is fenced, even if encrypted bytes remain queued.
    pub fn poll(&mut self, now: MonoTime) -> Result<Option<SessionEvent>, SessionError> {
        if self.failed {
            return Err(BridgeError::Closed);
        }
        if !matches!(
            self.bridge.guard_mut().status(),
            crate::next_admission::AdmissionStatus::Live
        ) {
            self.failed = true;
            self.workers.clear();
            return Err(BridgeError::Authorization);
        }
        if !self.workers.is_empty() {
            use crate::next_admission::{Class, State};
            let guard = self.bridge.guard_mut();
            let authorized = match guard.class() {
                Class::Device { .. } | Class::Group { .. } => {
                    matches!(guard.attachment_state(now), State::Current(_))
                        && matches!(guard.address_state(now), State::Current(_))
                }
                Class::Core { .. } => guard.has_current_relay(now),
                _ => false,
            };
            if !authorized {
                self.failed = true;
                self.workers.clear();
                return Err(BridgeError::Authorization);
            }
        }
        let result = self.poll_inner(now);
        if result.is_err() {
            self.failed = true;
            self.workers.clear();
        }
        result
    }
    fn poll_inner(&mut self, now: MonoTime) -> Result<Option<Event>, BridgeError> {
        let event = self.bridge.poll(now)?;
        if let Some(Event::Fin { id } | Event::Reset { id, .. }) = event.as_ref()
            && let Some(owner) = self.workers.remove(id)
        {
            drop(owner);
            if matches!(&event, Some(Event::Fin { .. })) {
                self.bridge.reset(*id, self.reset_code)?;
            }
        }
        let ids: Vec<_> = self.workers.keys().copied().collect();
        for id in ids {
            let closed = self
                .workers
                .get(&id)
                .is_some_and(BusinessPipeOwner::is_closed);
            if closed {
                self.workers.remove(&id);
                self.bridge.reset(id, self.reset_code)?;
                continue;
            }
            let owner = self.workers.get_mut(&id).ok_or(BridgeError::Closed)?;
            match owner.pump(&mut self.bridge, now) {
                Ok(_) => (),
                Err(BridgeError::Closed) if owner.is_closed() => {
                    self.workers.remove(&id);
                    self.bridge.reset(id, self.reset_code)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(event)
    }
    pub fn read(
        &mut self,
        id: StreamId,
        out: &mut [u8],
        now: MonoTime,
    ) -> Result<usize, SessionError> {
        if self.failed
            || self.workers.contains_key(&id)
            || self.bridge.lane(id) == Some(Lane::Business)
        {
            return Err(BridgeError::Authorization);
        }
        self.bridge.read(id, out, now)
    }
    pub fn write(
        &mut self,
        id: StreamId,
        data: &[u8],
        now: MonoTime,
    ) -> Result<usize, SessionError> {
        if self.failed
            || self.workers.contains_key(&id)
            || self.bridge.lane(id) == Some(Lane::Business)
        {
            return Err(BridgeError::Authorization);
        }
        self.bridge.write(id, data, now)
    }
    pub fn reset(&mut self, id: StreamId, code: u16) -> Result<(), SessionError> {
        self.workers.remove(&id);
        self.bridge.reset(id, code)
    }
    pub fn finish(&mut self, id: StreamId, now: MonoTime) -> Result<(), SessionError> {
        if self.workers.contains_key(&id) {
            return Err(BridgeError::Busy);
        }
        self.bridge.finish(id, now)
    }
    pub fn reap(&mut self, id: StreamId) -> bool {
        self.bridge.reap(id)
    }
    pub fn wait(&mut self, duration: Duration) -> Result<(), SessionError> {
        self.bridge.wait(duration)
    }
    pub fn shutdown(&mut self) {
        self.failed = true;
        self.workers.clear();
    }
}
impl Drop for BusinessSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
#[path = "next_business_session_tests.rs"]
mod tests;
