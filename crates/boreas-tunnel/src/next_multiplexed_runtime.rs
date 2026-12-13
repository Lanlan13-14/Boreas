//! Production-facing multiplexed owner for an already authenticated, attached
//! Boreas Next connection. It never dials or synthesizes an identity: the exact
//! `BusinessSession` (and thus its HELLO/ATTACH transport and AdmissionGuard)
//! transfers in, while BUSINESS payloads use the existing PQ E2E + per-packet
//! `PacketAuthority` runtime. Control/revoke traffic is surfaced to the live
//! serialized owner before the next turn; it cannot be silently dropped.
//!
//! This is a *single BUSINESS E2E peer/route* per owner, matching the configured
//! `BusinessCrypto` and signed address evidence. Other admitted control streams
//! are multiplexed up to the caller's verified HELLO limits and the hard mux
//! ceiling. A second simultaneous BUSINESS stream is deliberately refused until
//! a multi-peer address/E2E authority owner is supplied; it is never faked.

use crate::{
    next_admission::MonoTime,
    next_business_crypto::BusinessCrypto,
    next_business_packet::PacketAuthority,
    next_business_runtime::{BusinessRuntime, RuntimeError, TransportFence},
    next_business_session::{BusinessSession, SessionEvent},
    next_credit::Lane,
    next_session_policy::MAX_TRACKED_STREAMS,
    next_stream::StreamId,
};
use boreas_proto::next::open::StreamOpen;
use boreas_tun::PacketIo;
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

/// Local bounds are intersected with HELLO/HELLO_ACK negotiated limits and the
/// admission policy inside `BusinessSession`; they can never expand either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MuxLimits {
    pub max_control_streams: u8,
    /// Class bits use wire order: bit `(class - 1)` names exactly that lane.
    /// BUSINESS is always governed by the supplied signed packet authority;
    /// callers may not grant BUSINESS using this bitmap.
    pub control_lanes: u16,
}
impl MuxLimits {
    pub fn new(max_control_streams: u8, control_lanes: u16) -> Option<Self> {
        if max_control_streams as usize > MAX_TRACKED_STREAMS
            || control_lanes & (1u16 << (Lane::Business.code() - 1)) != 0
            || control_lanes & !((1u16 << 8) - 1) != 0
        {
            return None;
        }
        Some(Self {
            max_control_streams,
            control_lanes,
        })
    }
    fn permits(self, lane: Lane) -> bool {
        lane != Lane::Business && self.control_lanes & (1u16 << (lane.code() - 1)) != 0
    }

    fn can_track(self, tracked: usize, lane: Lane) -> bool {
        self.permits(lane) && tracked < usize::from(self.max_control_streams)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MuxError {
    Runtime(RuntimeError),
    LaneDenied,
    StreamLimit,
    WrongStream,
    Handler,
    Closed,
}
impl From<RuntimeError> for MuxError {
    fn from(value: RuntimeError) -> Self {
        Self::Runtime(value)
    }
}

fn record_control_open<K: Ord>(
    controls: &mut BTreeMap<K, Lane>,
    limits: MuxLimits,
    id: K,
    lane: Lane,
) -> Result<(), MuxError> {
    if !limits.permits(lane) {
        return Err(MuxError::LaneDenied);
    }
    if controls.len() >= usize::from(limits.max_control_streams) {
        return Err(MuxError::StreamLimit);
    }
    if controls.contains_key(&id) {
        return Err(MuxError::WrongStream);
    }
    controls.insert(id, lane);
    Ok(())
}

fn forget_control<K: Ord>(controls: &mut BTreeMap<K, Lane>, id: &K) {
    controls.remove(id);
}

/// Callback is the real protocol dispatcher owned by the attached authority
/// runtime (PUBLIC/CONTROL/ATTACH/ADDRESS/REVOKE handlers). It must fully
/// consume/dispatch a notification and commit revocation before returning `Ok(())`.
/// The callback receives the same connection owner, not a cloned transport.
pub trait ControlDispatcher<P: PacketIo, A: PacketAuthority, F: TransportFence> {
    fn dispatch(
        &mut self,
        runtime: &mut MultiplexedRuntime<P, A, F>,
        event: &SessionEvent,
        now: MonoTime,
    ) -> Result<(), MuxError>;
}

/// One authenticated connection, with exactly one session-frame scheduler.
/// The dispatcher is caller-owned but every API it uses is checked against the
/// live per-stream lane table populated only by authenticated SessionEvent::Open.
pub struct MultiplexedRuntime<P, A, F> {
    business: BusinessRuntime<P, A, F>,
    limits: MuxLimits,
    controls: BTreeMap<StreamId, Lane>,
    failed: bool,
    epoch: Instant,
}
impl<P: PacketIo, A: PacketAuthority, F: TransportFence> MultiplexedRuntime<P, A, F> {
    /// Consume the existing post-ATTACH session; do not construct another
    /// HELLO/transport or replace its identity/authority. `limits` must be
    /// intersected by the caller with verified HELLO grants and config.
    pub fn from_attached(
        session: BusinessSession,
        tun: P,
        authority: A,
        fence: F,
        crypto: Arc<BusinessCrypto>,
        destination: Ipv4Addr,
        mtu: usize,
        limits: MuxLimits,
        monotonic_epoch: Instant,
    ) -> Result<Self, MuxError> {
        let business =
            BusinessRuntime::new(session, tun, authority, fence, crypto, destination, mtu)?;
        Ok(Self {
            business,
            limits,
            controls: BTreeMap::new(),
            failed: false,
            epoch: monotonic_epoch,
        })
    }

    fn now(&self) -> MonoTime {
        MonoTime::from_millis(u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// Start a BUSINESS stream on the original ATTACH connection. This enters
    /// real `BusinessSession::open/adopt`, a bounded PQ handshake worker, and
    /// the existing per-packet authority/ACL path. A second live business
    /// stream is refused, never reported as completed.
    pub fn open_business(
        &mut self,
        request: StreamOpen,
        deadline: Instant,
    ) -> Result<(), MuxError> {
        if self.failed || request.class() != Lane::Business.code() {
            return Err(MuxError::LaneDenied);
        }
        self.business
            .initiate(request, self.now(), deadline)
            .map_err(Into::into)
    }

    /// Open a control stream only where explicitly configured; the underlying
    /// session also rechecks negotiated grants, epoch, attachment and address.
    pub fn open_control(&mut self, lane: Lane, request: StreamOpen) -> Result<StreamId, MuxError> {
        if self.failed || !self.limits.permits(lane) || request.class() != lane.code() {
            return Err(MuxError::LaneDenied);
        }
        if !self.limits.can_track(self.controls.len(), lane) {
            return Err(MuxError::StreamLimit);
        }
        let id = self.business.open_control(request, self.now())?;
        // Do not let a duplicate live ID silently replace its authenticated lane.
        if let Err(error) = record_control_open(&mut self.controls, self.limits, id, lane) {
            self.fail();
            return Err(error);
        }
        Ok(id)
    }

    /// One non-busy bounded scheduler turn.
    ///
    /// BUSINESS `DataReady` is not handled here and is not a second peer.
    /// `BusinessRuntime::tick_with_events` is the existing driver: it polls the
    /// attached session and drives the single signed E2E route. This loop only
    /// sees events that runtime did not consume. A BUSINESS `OPEN` that escapes
    /// it is refused. Control `OPEN` is recorded only when `MuxLimits::permits`
    /// is true. `FIN`/`RESET` always `forget_control` after the dispatcher
    /// returns. Any failure sets `failed`, shuts the owner down, and returns
    /// without another pump.
    pub fn tick<D: ControlDispatcher<P, A, F>>(
        &mut self,
        dispatcher: &mut D,
        handshake_deadline: Instant,
    ) -> Result<bool, MuxError> {
        if self.failed {
            return Err(MuxError::Closed);
        }
        let now = self.now();
        let (mut progress, event) = match self.business.tick_with_events(now, handshake_deadline) {
            Ok(value) => value,
            Err(error) => {
                self.fail();
                return Err(MuxError::Runtime(error));
            }
        };
        if let Some(event) = event {
            if matches!(&event, SessionEvent::Open {
                lane: Lane::Business,
                ..
            }) {
                self.fail();
                return Err(MuxError::WrongStream);
            }
            let tracked = match self.prepare_control(&event) {
                Ok(tracked) => tracked,
                Err(error) => {
                    self.fail();
                    return Err(error);
                }
            };
            if tracked {
                let permitted = self
                    .control_lane(&event)
                    .is_some_and(|lane| self.limits.permits(lane));
                if !permitted {
                    self.fail();
                    return Err(MuxError::LaneDenied);
                }
                if let Err(error) = dispatcher.dispatch(self, &event, now) {
                    self.fail();
                    return Err(error);
                }
            }
            if let Err(error) = self.business.control_dispatched() {
                self.fail();
                return Err(error.into());
            }
            if let SessionEvent::Fin { id } | SessionEvent::Reset { id, .. } = event {
                if tracked {
                    forget_control(&mut self.controls, &id);
                    if let Err(error) = self.business.reap_control(id) {
                        self.fail();
                        return Err(error.into());
                    }
                }
            }
            progress = true;
        }
        self.reap_finished_controls()?;
        Ok(progress)
    }

    /// `Ok(true)` means the event belongs to a recorded control lane and must
    /// be dispatched. `Ok(false)` is only an untracked `RESET` (a peer OPEN the
    /// session already refused). Registration itself requires `permits`.
    fn prepare_control(&mut self, event: &SessionEvent) -> Result<bool, MuxError> {
        match event {
            SessionEvent::Open { id, lane } => {
                record_control_open(&mut self.controls, self.limits, *id, *lane)?;
                Ok(true)
            }
            SessionEvent::DataReady { id } | SessionEvent::Fin { id } => {
                if self.controls.contains_key(id) {
                    Ok(true)
                } else {
                    Err(MuxError::WrongStream)
                }
            }
            SessionEvent::Reset { id, .. } => Ok(self.controls.contains_key(id)),
        }
    }

    fn control_lane(&self, event: &SessionEvent) -> Option<Lane> {
        let id = match event {
            SessionEvent::Open { id, .. }
            | SessionEvent::DataReady { id }
            | SessionEvent::Fin { id }
            | SessionEvent::Reset { id, .. } => id,
        };
        self.controls.get(id).copied()
    }

    pub fn read_control(
        &mut self,
        id: StreamId,
        lane: Lane,
        out: &mut [u8],
    ) -> Result<usize, MuxError> {
        self.check_lane(id, lane)?;
        self.business
            .read_control(id, out, self.now())
            .map_err(Into::into)
    }
    pub fn write_control(
        &mut self,
        id: StreamId,
        lane: Lane,
        bytes: &[u8],
    ) -> Result<usize, MuxError> {
        self.check_lane(id, lane)?;
        self.business
            .write_control(id, bytes, self.now())
            .map_err(Into::into)
    }
    pub fn finish_control(&mut self, id: StreamId, lane: Lane) -> Result<(), MuxError> {
        self.check_lane(id, lane)?;
        self.business
            .finish_control(id, self.now())
            .map_err(Into::into)
    }
    pub fn reset_control(&mut self, id: StreamId, lane: Lane, code: u16) -> Result<(), MuxError> {
        self.check_lane(id, lane)?;
        self.business.reset_control(id, code).map_err(Into::into)?;
        forget_control(&mut self.controls, &id);
        self.business.reap_control(id)?;
        Ok(())
    }
    fn reap_finished_controls(&mut self) -> Result<(), MuxError> {
        let ids: Vec<_> = self.controls.keys().copied().collect();
        for id in ids {
            match self.business.reap_control(id) {
                Ok(true) => {
                    self.controls.remove(&id);
                }
                Ok(false) => (),
                Err(error) => {
                    self.fail();
                    return Err(error.into());
                }
            }
        }
        Ok(())
    }
    fn check_lane(&self, id: StreamId, lane: Lane) -> Result<(), MuxError> {
        if self.failed {
            return Err(MuxError::Closed);
        }
        match self.controls.get(&id) {
            Some(actual) if *actual == lane && self.limits.permits(lane) => Ok(()),
            _ => Err(MuxError::WrongStream),
        }
    }
    pub fn wait(&mut self, duration: Duration) -> Result<(), MuxError> {
        if self.failed {
            return Err(MuxError::Closed);
        }
        self.business.wait(duration).map_err(Into::into)
    }
    /// Fence every stream, route, pipe and handshake worker before the caller
    /// retires OS resources or starts a fresh authenticated generation.
    pub fn shutdown(&mut self) {
        if !self.failed {
            self.failed = true;
        }
        self.controls.clear();
        self.business.shutdown();
    }
    fn fail(&mut self) {
        self.shutdown();
    }
}
impl<P: PacketIo, A: PacketAuthority, F: TransportFence> Drop for MultiplexedRuntime<P, A, F> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits_reject_business_escalation_and_unknown_bits() {
        assert!(MuxLimits::new(64, 1).is_some());
        assert!(MuxLimits::new(65, 1).is_none());
        assert!(MuxLimits::new(1, 1 << (Lane::Business.code() - 1)).is_none());
        assert!(MuxLimits::new(1, 1 << 8).is_none());
        let lanes = MuxLimits::new(2, 1 << (Lane::Revoke.code() - 1)).unwrap();
        assert!(lanes.permits(Lane::Revoke));
        assert!(!lanes.permits(Lane::Business));
    }
}
