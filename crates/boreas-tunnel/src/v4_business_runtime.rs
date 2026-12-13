//! Single-peer BUSINESS lifecycle driver for an already attached session.
//!
//! This is an integration component, not a production authority owner. The
//! caller must provide the real session fence and signed peer/address evidence.
//! It never opens another connection and never treats OPEN as authorization.

use crate::{
    v4_admission::MonoTime,
    v4_business_crypto::{BusinessCrypto, HandshakeError, VerifiedBusinessCrypto},
    v4_business_packet::{BusinessPackets, PacketAuthority},
    v4_business_session::{BusinessSession, SessionError, SessionEvent},
    v4_business_tun::{BusinessTun, TunOwnerError},
    v4_credit::Lane,
    v4_stream::StreamId,
};
use boreas_proto::v4::open::StreamOpen;
use boreas_tun::PacketIo;
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        mpsc::{self, Receiver, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Implemented by the owner of the same synchronization gate used to apply
/// revocations, replace ACL/policy, change ownership and expire credentials.
/// The callback runs at most once, only while the captured session generation
/// is valid. Denial never invokes it. Returning None is terminal for the entire
/// session and every queued byte; no later generation may resume it.
pub trait TransportFence {
    fn with_live<R>(&self, action: impl FnOnce() -> R) -> Option<R>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeError {
    Authorization,
    Session(SessionError),
    Handshake(HandshakeError),
    Worker,
    Protocol,
    Tun(TunOwnerError),
    Packet,
    Deadline,
}

struct Pending {
    id: StreamId,
    deadline: Instant,
    rx: Receiver<Result<VerifiedBusinessCrypto, HandshakeError>>,
    worker: JoinHandle<()>,
}

/// One exact verified peer route per runtime. The local authority owner must
/// verify that `destination` belongs to this E2E peer. Multi-node discovery and
/// Core relay are deliberately outside this component.
pub struct BusinessRuntime<P, A, F> {
    session: Option<BusinessSession>,
    tun: BusinessTun<P, A>,
    authority: Option<A>,
    fence: F,
    crypto: Arc<BusinessCrypto>,
    destination: Ipv4Addr,
    mtu: usize,
    stream: Option<StreamId>,
    pending: Option<Pending>,
    control_outstanding: bool,
    failed: bool,
}
impl<P: PacketIo, A: PacketAuthority, F: TransportFence> BusinessRuntime<P, A, F> {
    pub fn new(
        session: BusinessSession,
        tun: P,
        authority: A,
        fence: F,
        crypto: Arc<BusinessCrypto>,
        destination: Ipv4Addr,
        mtu: usize,
    ) -> Result<Self, RuntimeError> {
        // Signed identity/access/attachment/permit state is mandatory even
        // before OPEN. This is not a test-authority fallback.
        if !crypto.authority_current(&authority) {
            return Err(RuntimeError::Authorization);
        }
        let tun = BusinessTun::new(tun, mtu).map_err(RuntimeError::Tun)?;
        Ok(Self {
            session: Some(session),
            tun,
            authority: Some(authority),
            fence,
            crypto,
            destination,
            mtu,
            stream: None,
            pending: None,
            control_outstanding: false,
            failed: false,
        })
    }

    /// Initiate exactly one stream over the original ATTACH connection.
    pub fn initiate(
        &mut self,
        request: StreamOpen,
        now: MonoTime,
        deadline: Instant,
    ) -> Result<(), RuntimeError> {
        if self.failed
            || self.control_outstanding
            || self.stream.is_some()
            || request.class() != Lane::Business.code()
        {
            return Err(RuntimeError::Protocol);
        }
        if !self
            .authority
            .as_ref()
            .is_some_and(|a| self.crypto.authority_current(a))
        {
            return self.fail(RuntimeError::Authorization);
        }
        let instant = Instant::now();
        if deadline <= instant
            || deadline.saturating_duration_since(instant) > Duration::from_secs(30)
        {
            return Err(RuntimeError::Deadline);
        }
        let id = match self.fence.with_live(|| {
            self.session
                .as_mut()
                .expect("live session")
                .open(request, now)
        }) {
            Some(Ok(id)) => id,
            Some(Err(e)) => return self.fail(RuntimeError::Session(e)),
            None => return self.fail(RuntimeError::Authorization),
        };
        if let Err(e) = self.begin(id, deadline, true) {
            return self.fail(e);
        }
        Ok(())
    }

    fn begin(
        &mut self,
        id: StreamId,
        deadline: Instant,
        initiator: bool,
    ) -> Result<(), RuntimeError> {
        if self.stream.is_some() {
            return Err(RuntimeError::Protocol);
        }
        if !self
            .authority
            .as_ref()
            .is_some_and(|a| self.crypto.authority_current(a))
        {
            return Err(RuntimeError::Authorization);
        }
        let instant = Instant::now();
        if deadline <= instant
            || deadline.saturating_duration_since(instant) > Duration::from_secs(30)
        {
            return Err(RuntimeError::Deadline);
        }
        let pipe = match self.fence.with_live(|| {
            self.session
                .as_mut()
                .expect("live session")
                .adopt(id, deadline)
        }) {
            Some(Ok(pipe)) => pipe,
            Some(Err(e)) => return Err(RuntimeError::Session(e)),
            None => return Err(RuntimeError::Authorization),
        };
        let crypto = self.crypto.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("boreas-business-pq".into())
            .spawn(move || {
                let result = if initiator {
                    crypto.connect(pipe)
                } else {
                    crypto.accept(pipe)
                };
                let _ = tx.send(result);
            })
            .map_err(|_| RuntimeError::Worker)?;
        self.stream = Some(id);
        self.pending = Some(Pending {
            id,
            deadline,
            rx,
            worker,
        });
        Ok(())
    }

    /// Compatibility driver for owners without a control dispatcher. Any
    /// non-BUSINESS event is terminal instead of being silently discarded.
    pub fn tick(
        &mut self,
        now: MonoTime,
        handshake_deadline: Instant,
    ) -> Result<bool, RuntimeError> {
        let (progress, event) = self.tick_authorized(now, 0, handshake_deadline)?;
        if event.is_some() {
            return self.fail(RuntimeError::Protocol);
        }
        Ok(progress)
    }

    /// One bounded turn. The caller must completely dispatch each returned
    /// non-BUSINESS event, including committing revocations, before polling.
    /// SessionBridge can advance one transport frame before a wire control event
    /// is decoded; strict wire-order preemption still requires a control-first
    /// transport scheduler. Committed revocation always excludes further ticks.
    pub fn tick_with_events(
        &mut self,
        now: MonoTime,
        handshake_deadline: Instant,
    ) -> Result<(bool, Option<SessionEvent>), RuntimeError> {
        self.tick_authorized(now, 0, handshake_deadline)
    }

    /// One bounded turn at a trusted UTC instant.
    ///
    /// `now_us` is trusted UTC microseconds in the signed-object domain. It is
    /// not derived from `now`. A runtime whose session carries an attachment
    /// seal must use this entry: [`Self::tick`] and [`Self::tick_with_events`]
    /// pass zero and therefore cannot prove a sealed window current.
    pub fn tick_authorized(
        &mut self,
        now: MonoTime,
        now_us: u64,
        handshake_deadline: Instant,
    ) -> Result<(bool, Option<SessionEvent>), RuntimeError> {
        if self.failed || self.control_outstanding {
            return Err(RuntimeError::Protocol);
        }
        match self.tick_inner(now, now_us, handshake_deadline) {
            Ok(result) => Ok(result),
            Err(e) => self.fail(e),
        }
    }

    fn tick_inner(
        &mut self,
        now: MonoTime,
        now_us: u64,
        deadline: Instant,
    ) -> Result<(bool, Option<SessionEvent>), RuntimeError> {
        let event = self
            .fence
            .with_live(|| {
                self.session
                    .as_mut()
                    .expect("live session")
                    .poll_authorized(now, now_us)
            })
            .ok_or(RuntimeError::Authorization)?
            .map_err(RuntimeError::Session)?;
        let mut progress = event.is_some();
        let mut other = None;
        match event {
            Some(SessionEvent::Open {
                id,
                lane: Lane::Business,
            }) => self.begin(id, deadline, false)?,
            Some(SessionEvent::DataReady { id }) if self.stream == Some(id) => (),
            Some(SessionEvent::Fin { id } | SessionEvent::Reset { id, .. })
                if self.stream == Some(id) =>
            {
                return Err(RuntimeError::Protocol);
            }
            // Never hand an unowned BUSINESS stream to the control dispatcher.
            Some(SessionEvent::DataReady { id })
                if self.session.as_ref().expect("live session").is_business(id) =>
            {
                return Err(RuntimeError::Protocol);
            }
            Some(event) => other = Some(event),
            None => (),
        }
        if other.is_some() {
            self.control_outstanding = true;
            return Ok((progress, other));
        }
        if let Some(pending) = &self.pending {
            if Instant::now() >= pending.deadline {
                return Err(RuntimeError::Deadline);
            }
            match pending.rx.try_recv() {
                Ok(result) => {
                    let pending = self.pending.take().ok_or(RuntimeError::Worker)?;
                    if pending.id != self.stream.ok_or(RuntimeError::Protocol)? {
                        return Err(RuntimeError::Protocol);
                    }
                    // The result channel is synchronous and the worker already
                    // completed, so this join does not wait for an untrusted peer.
                    pending.worker.join().map_err(|_| RuntimeError::Worker)?;
                    let crypto = result.map_err(RuntimeError::Handshake)?;
                    let authority = self.authority.take().ok_or(RuntimeError::Protocol)?;
                    let packets = BusinessPackets::new(crypto, authority, self.mtu)
                        .map_err(|_| RuntimeError::Authorization)?;
                    self.tun
                        .install(self.destination, packets)
                        .map_err(RuntimeError::Tun)?;
                    progress = true;
                }
                Err(TryRecvError::Empty) => (),
                Err(TryRecvError::Disconnected) => return Err(RuntimeError::Worker),
            }
        }
        let fence = &self.fence;
        progress |= self
            .tun
            .tick_with_read(|tun| fence.with_live(|| tun.read_packet()))
            .map_err(RuntimeError::Tun)?;
        if self.pending.is_none() && self.stream.is_some() && self.tun.route_count() == 0 {
            return Err(RuntimeError::Packet);
        }
        Ok((progress, other))
    }

    /// Open a non-BUSINESS stream on this exact connection. BUSINESS streams
    /// must use initiate so they cannot bypass the E2E handshake.
    pub fn open_control(
        &mut self,
        request: StreamOpen,
        now: MonoTime,
    ) -> Result<StreamId, RuntimeError> {
        if self.failed || request.class() == Lane::Business.code() {
            return Err(RuntimeError::Protocol);
        }
        match self.fence.with_live(|| {
            self.session
                .as_mut()
                .expect("live session")
                .open(request, now)
        }) {
            Some(Ok(id)) => Ok(id),
            Some(Err(SessionError::Busy)) => Err(RuntimeError::Session(SessionError::Busy)),
            Some(Err(e)) => self.fail(RuntimeError::Session(e)),
            None => self.fail(RuntimeError::Authorization),
        }
    }

    /// Acknowledge only after complete handling. If handling fails, shut down
    /// this runtime instead of acknowledging a partially processed control event.
    pub fn control_dispatched(&mut self) -> Result<(), RuntimeError> {
        if self.failed || !self.control_outstanding {
            return Err(RuntimeError::Protocol);
        }
        self.control_outstanding = false;
        Ok(())
    }

    pub fn read_control(
        &mut self,
        id: StreamId,
        out: &mut [u8],
        now: MonoTime,
    ) -> Result<usize, RuntimeError> {
        if self.failed {
            return Err(RuntimeError::Protocol);
        }
        match self.fence.with_live(|| {
            self.session
                .as_mut()
                .expect("live session")
                .read(id, out, now)
        }) {
            Some(Ok(n)) => Ok(n),
            Some(Err(SessionError::Busy)) => Err(RuntimeError::Session(SessionError::Busy)),
            Some(Err(e)) => self.fail(RuntimeError::Session(e)),
            None => self.fail(RuntimeError::Authorization),
        }
    }

    pub fn write_control(
        &mut self,
        id: StreamId,
        data: &[u8],
        now: MonoTime,
    ) -> Result<usize, RuntimeError> {
        if self.failed {
            return Err(RuntimeError::Protocol);
        }
        match self.fence.with_live(|| {
            self.session
                .as_mut()
                .expect("live session")
                .write(id, data, now)
        }) {
            Some(Ok(n)) => Ok(n),
            Some(Err(SessionError::Busy)) => Err(RuntimeError::Session(SessionError::Busy)),
            Some(Err(e)) => self.fail(RuntimeError::Session(e)),
            None => self.fail(RuntimeError::Authorization),
        }
    }

    pub fn finish_control(&mut self, id: StreamId, now: MonoTime) -> Result<(), RuntimeError> {
        if self.failed || self.stream == Some(id) {
            return Err(RuntimeError::Protocol);
        }
        match self
            .fence
            .with_live(|| self.session.as_mut().expect("live session").finish(id, now))
        {
            Some(Ok(())) => Ok(()),
            Some(Err(SessionError::Busy)) => Err(RuntimeError::Session(SessionError::Busy)),
            Some(Err(e)) => self.fail(RuntimeError::Session(e)),
            None => self.fail(RuntimeError::Authorization),
        }
    }

    pub fn reset_control(&mut self, id: StreamId, code: u16) -> Result<(), RuntimeError> {
        if self.failed || self.stream == Some(id) {
            return Err(RuntimeError::Protocol);
        }
        match self
            .fence
            .with_live(|| self.session.as_mut().expect("live session").reset(id, code))
        {
            Some(Ok(())) => Ok(()),
            Some(Err(SessionError::Busy)) => Err(RuntimeError::Session(SessionError::Busy)),
            Some(Err(e)) => self.fail(RuntimeError::Session(e)),
            None => self.fail(RuntimeError::Authorization),
        }
    }

    pub fn reap_control(&mut self, id: StreamId) -> Result<bool, RuntimeError> {
        if self.failed || self.stream == Some(id) {
            return Err(RuntimeError::Protocol);
        }
        match self
            .fence
            .with_live(|| self.session.as_mut().expect("live session").reap(id))
        {
            Some(result) => Ok(result),
            None => self.fail(RuntimeError::Authorization),
        }
    }

    pub fn wait(&mut self, duration: Duration) -> Result<(), RuntimeError> {
        if self.failed || self.control_outstanding {
            return Err(RuntimeError::Protocol);
        }
        // Readiness-only; never hold the revocation lock while sleeping.
        match self.session.as_mut().expect("live session").wait(duration) {
            Ok(()) => Ok(()),
            Err(e) => self.fail(RuntimeError::Session(e)),
        }
    }

    /// Idempotently fence all workers and discard queued plaintext/ciphertext.
    /// No authenticated-close delivery guarantee is implied by this abort.
    pub fn shutdown(&mut self) {
        self.failed = true;
        if let Some(mut session) = self.session.take() {
            session.shutdown();
        }
        self.tun.shutdown();
        // Dropping the pipe owner wakes the handshake worker. Do not wait for
        // an untrusted peer here; its own absolute deadline remains a backstop.
        self.pending.take();
    }

    fn fail<T>(&mut self, error: RuntimeError) -> Result<T, RuntimeError> {
        self.shutdown();
        Err(error)
    }
}
impl<P, A, F> Drop for BusinessRuntime<P, A, F> {
    fn drop(&mut self) {
        if let Some(mut session) = self.session.take() {
            session.shutdown();
        }
        self.pending.take();
    }
}

#[cfg(test)]
#[path = "v4_business_runtime_tests.rs"]
mod tests;
