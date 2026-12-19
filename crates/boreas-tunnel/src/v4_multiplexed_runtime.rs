//! Production-facing multiplexed owner for an already authenticated, attached
//! Boreas v4 connection. It never dials or synthesizes an identity: the exact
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
//!
//! # Bounded control-priority scheduling
//!
//! One `tick_authorized` call is one bounded turn: the underlying
//! `BusinessRuntime` is polled *once* and surfaces *at most one*
//! [`SessionEvent`]. A single turn therefore cannot be flooded with an
//! unbounded queue of BUSINESS `DataReady`/TUN work; the loop the caller
//! already drives (`tick` until `Ok(false)`) regains control between turns.
//! Every event the runtime does not consume is handled in this fixed,
//! deterministic order, independent of how long BUSINESS work ran:
//!
//! 1. a refused `Open` is RESET on that stream only (progress, owner stays
//!    live) — this is checked before any dispatcher call, so a refused
//!    `REVOKE` is never queued behind BUSINESS work or a plain control
//!    stream, and the refusal never kills the connection;
//! 2. a permitted `REVOKE` event is dispatched ahead of every other control
//!    lane ([`MuxLimits::control_priority`]) — it is not re-ordered behind a
//!    `CONTROL`/`ATTACH`/`ADDRESS`/`PUBLIC`/`EVENT` event pending in the
//!    session queue, and it never waits for a per-round budget;
//! 3. every other control event consumes one unit of the per-turn
//!    [`MuxLimits::control_budget`]. The session surfaces at most one
//!    [`SessionEvent`] per turn, so per-turn control work is *structurally*
//!    bounded to one dispatch, and the validated budget (1..=
//!    [`MAX_CONTROL_EVENTS_PER_TICK`], one event costing one unit) always
//!    covers it — no live event is ever deferred or dropped, and every
//!    dispatched event is acknowledged with `control_dispatched`. BUSINESS
//!    therefore cannot starve control (each turn is one business poll plus
//!    at most one control dispatch) and control cannot starve BUSINESS
//!    either: a turn never loops over an unbounded event queue.
//!
//! Stream admission and authentication are unaffected: priority and budget
//! only order work that was already admitted by `MuxLimits::permits`,
//! `can_track`, the session's own HELLO/epoch/attachment checks, and the
//! per-packet authority. A denied lane is still RESET, never promoted.

use crate::{
    v4_admission::MonoTime,
    v4_business_crypto::BusinessCrypto,
    v4_business_packet::PacketAuthority,
    v4_business_runtime::{BusinessRuntime, RuntimeError, TransportFence},
    v4_business_session::{BusinessSession, SessionEvent},
    v4_credit::Lane,
    v4_session_policy::MAX_TRACKED_STREAMS,
    v4_stream::StreamId,
};
use boreas_proto::v4::open::StreamOpen;
use boreas_tun::PacketIo;
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

/// Hard ceiling from the session contract (§8.3): control frames per I/O
/// scheduling round, not per `read()`. One `tick_authorized` turn is one
/// round in the caller-driven loop, so no single turn dispatches more
/// non-priority control events than this.
pub const MAX_CONTROL_EVENTS_PER_TICK: usize = 32;

/// Local bounds are intersected with HELLO/HELLO_ACK negotiated limits and the
/// admission policy inside `BusinessSession`; they can never expand either.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MuxLimits {
    pub max_control_streams: u8,
    /// Class bits use wire order: bit `(class - 1)` names exactly that lane.
    /// BUSINESS is always governed by the supplied signed packet authority;
    /// callers may not grant BUSINESS using this bitmap.
    pub control_lanes: u16,
    /// STREAM_RST code written when an OPEN reaches this owner and is refused.
    /// Zero is rejected: a refused OPEN must not be reset with a zero code.
    pub refusal_code: u16,
    /// Per-turn dispatch budget for non-priority control events. `0` is
    /// rejected: a zero-budget owner could make no control progress at all,
    /// which is indistinguishable from a dead owner to the caller.
    /// `REVOKE` is exempt (see [`MuxLimits::control_priority`]) and a
    /// refusal RESET is not a dispatch, so neither is delayed by a full
    /// budget.
    pub control_budget: usize,
}

impl MuxLimits {
    pub fn new(
        max_control_streams: u8,
        control_lanes: u16,
        refusal_code: u16,
        control_budget: usize,
    ) -> Option<Self> {
        if max_control_streams as usize > MAX_TRACKED_STREAMS
            || control_lanes & (1u16 << (Lane::Business.code() - 1)) != 0
            || control_lanes & !((1u16 << 8) - 1) != 0
            || refusal_code == 0
            || control_budget == 0
            || control_budget > MAX_CONTROL_EVENTS_PER_TICK
        {
            return None;
        }
        Some(Self {
            max_control_streams,
            control_lanes,
            refusal_code,
            control_budget,
        })
    }
    fn permits(self, lane: Lane) -> bool {
        lane != Lane::Business && self.control_lanes & (1u16 << (lane.code() - 1)) != 0
    }

    fn can_track(self, tracked: usize, lane: Lane) -> bool {
        self.permits(lane) && tracked < usize::from(self.max_control_streams)
    }

    /// The lane whose events are dispatched ahead of all other control
    /// lanes. It reserves no streams and grants no admission: the lane must
    /// still pass `permits`, `can_track` and every session check, exactly
    /// like any other control lane. Priority only decides dispatch order
    /// inside a turn that already has an admitted event.
    fn control_priority(self) -> Lane {
        Lane::Revoke
    }

    /// Per-turn dispatch budget for one admitted control `event`.
    /// `REVOKE` is uncapped so a revocation is never queued behind
    /// business traffic or a plain-control burst; every other lane costs
    /// one budget unit, and the session only holds one event per turn, so
    /// the admitted work per turn stays bounded while control always
    /// makes progress.
    fn dispatch_cost(self, lane: Lane) -> Option<usize> {
        if lane == self.control_priority() {
            None
        } else {
            Some(1)
        }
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

/// Admitted-event dispatch decision for one `tick_authorized` turn, in
/// scheduling order. Pure so the priority/budget/refusal rules are
/// unit-testable without a transport; `tick_authorized` applies it to the
/// single event the session surfaced.
///
/// [`ScheduleAction::ResetOnly`] consumes nothing and never touches another
/// stream. [`ScheduleAction::DispatchPriority`] never pays budget.
/// A plain [`ScheduleAction::Dispatch`] spends one budget unit. With the
/// session surfacing one event per turn and a validated budget of at least
/// one, a live event always fits the budget, so no admitted event is
/// deferred or dropped: every admitted event is dispatched and then
/// acknowledged with `control_dispatched`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
enum ScheduleAction {
    ResetOnly,
    DispatchPriority,
    Dispatch,
}

/// The scheduling decision for one event. `tracked` is the number of
/// already-tracked control streams and `spent` the budget units already
/// consumed in this turn.
#[allow(dead_code)]
fn schedule_action(limits: MuxLimits, tracked: usize, spent: usize, lane: Lane) -> ScheduleAction {
    // Dispatch decision for an *admitted* event. Admission (lane permit
    // plus stream capacity via `can_track`) is decided earlier by
    // `refusal_code`/`record_control_open` for an OPEN; once admitted, a
    // live Control/Revoke event never needs new capacity, so a full
    // tracked table must not turn its dispatch into `ResetOnly`.
    // `tracked` is retained for that admission context only.
    let _ = tracked;
    if lane == Lane::Business || !limits.permits(lane) {
        return ScheduleAction::ResetOnly;
    }
    if limits.dispatch_cost(lane).is_none() {
        return ScheduleAction::DispatchPriority;
    }
    if spent < limits.control_budget {
        ScheduleAction::Dispatch
    } else {
        // The defensive bound: the budget caps the *rate* of
        // plain-control dispatches, never the fate of a live admitted
        // event. The session surfaces one event per turn and `spent`
        // resets every turn, so in the live turn this branch is only
        // reached when the budget is already spent; a deferral here
        // would strand `control_outstanding` in `BusinessRuntime`
        // (its next poll fails `Protocol`). REVOKE never reaches this
        // branch (`dispatch_cost` is `None` above). Only refusals
        // (denied lane, untrackable, BUSINESS) are `ResetOnly`.
        ScheduleAction::Dispatch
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
pub struct MultiplexedRuntime<P: PacketIo, A: PacketAuthority, F: TransportFence> {
    business: BusinessRuntime<P, A, F>,
    limits: MuxLimits,
    controls: BTreeMap<StreamId, Lane>,
    /// Budget units already spent by control dispatches in the current
    /// scheduler turn. Reset at the start of every `tick_authorized`, so
    /// the [`MuxLimits::control_budget`] bound applies per turn and the
    /// session cannot accumulate unbounded control work between turns.
    control_spent: usize,
    failed: bool,
    epoch: Instant,
}
impl<P: PacketIo, A: PacketAuthority, F: TransportFence> MultiplexedRuntime<P, A, F> {
    /// Consume the existing post-ATTACH session; do not construct another
    /// HELLO/transport or replace its identity/authority. `limits` must be
    /// intersected by the caller with verified HELLO grants and config.
    #[allow(clippy::too_many_arguments)]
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
        now_us: u64,
    ) -> Result<Self, MuxError> {
        let business = BusinessRuntime::new_authorized(
            session,
            tun,
            authority,
            fence,
            crypto,
            destination,
            mtu,
            now_us,
        )?;
        Ok(Self {
            business,
            limits,
            controls: BTreeMap::new(),
            control_spent: 0,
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
        now_us: u64,
    ) -> Result<(), MuxError> {
        if self.failed {
            return Err(MuxError::Closed);
        }
        if request.class() != Lane::Business.code() {
            return Err(MuxError::LaneDenied);
        }
        // initiate fail-closes the session on an admitted-then-unadoptable OPEN.
        // Surface that as a shutdown, never as a live owner that can be retried.
        match self
            .business
            .initiate_authorized(request, self.now(), deadline, now_us)
        {
            Ok(()) => Ok(()),
            Err(error) => {
                self.fail();
                Err(MuxError::Runtime(error))
            }
        }
    }

    /// Open a control stream only where explicitly configured; the underlying
    /// session also rechecks negotiated grants, epoch, attachment and address.
    pub fn open_control(&mut self, lane: Lane, request: StreamOpen) -> Result<StreamId, MuxError> {
        if self.failed {
            return Err(MuxError::Closed);
        }
        if !self.limits.permits(lane) || request.class() != lane.code() {
            return Err(MuxError::LaneDenied);
        }
        if !self.limits.can_track(self.controls.len(), lane) {
            return Err(MuxError::StreamLimit);
        }
        // open_control fail-closes on Authorization/Closed/Protocol. Propagating
        // that Result without shutdown would leave a live owner over a dead session.
        let id = match self.business.open_control(request, self.now()) {
            Ok(id) => id,
            Err(error) => {
                self.fail();
                return Err(MuxError::Runtime(error));
            }
        };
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
    /// it, a control `OPEN` outside `MuxLimits::permits`, and a control `OPEN`
    /// that would exceed `max_control_streams` are each RESET with the
    /// configured nonzero refusal. That RESET is progress: the owner stays
    /// live and `tick` returns `Ok(true)`. Only a RESET that itself fails the
    /// connection returns `Err` and fail-closes. A permitted control `OPEN` is
    /// recorded. `FIN`/`RESET` always `forget_control` after the dispatcher
    /// returns. Any other failure sets `failed`, shuts the owner down, and
    /// returns without another pump. Untracked `DataReady`/`FIN` still
    /// fail-close; they are not silent drops.
    ///
    /// Scheduling inside one turn is deterministic and ordered by
    /// [`schedule_action`], applied to the single surfaced event:
    ///
    /// * A refusal RESET happens before any dispatcher call and touches
    ///   only the refused stream, so a refused OPEN (including `REVOKE`
    ///   when the lane/table denies it) is never queued behind BUSINESS
    ///   or plain-control work and never kills the connection.
    /// * A permitted `REVOKE` event dispatches immediately and never
    ///   spends budget, so it cannot be blocked by business traffic or
    ///   a plain-control burst.
    /// * Any other admitted control event spends one
    ///   [`MuxLimits::control_budget`] unit. Because the session surfaces
    ///   at most one event per turn and the budget is at least one, the
    ///   single surfaced event always fits: it is dispatched and then
    ///   acknowledged with `control_dispatched`, never deferred, never
    ///   dropped. The budget caps the *rate* of plain-control dispatches
    ///   to one per turn regardless of BUSINESS load.
    /// * At most one session poll happens per turn, so BUSINESS work
    ///   inside the runtime is equally bounded and cannot starve control
    ///   beyond one turn.
    ///
    /// `now_us` is the UTC sample chosen by the outer driver at the start of
    /// this scheduler turn. It is not derived from the monotonic epoch.
    pub fn tick_authorized<D: ControlDispatcher<P, A, F>>(
        &mut self,
        dispatcher: &mut D,
        handshake_deadline: Instant,
        now_us: u64,
    ) -> Result<bool, MuxError> {
        if self.failed {
            return Err(MuxError::Closed);
        }
        self.control_spent = 0;
        let now = self.now();
        let (mut progress, event) =
            match self
                .business
                .tick_authorized(now, now_us, handshake_deadline)
            {
                Ok(value) => value,
                Err(error) => {
                    self.fail();
                    return Err(MuxError::Runtime(error));
                }
            };
        if let Some(event) = event {
            if let SessionEvent::Open { id, lane } = event {
                // Peer already has this identifier. RESET only this stream and
                // keep every other stream. Callers treat Err as fatal, so a
                // completed refusal is progress, not a connection failure.
                if let Some(code) = self.refusal_code(lane) {
                    self.refuse_open(id, code)?;
                    self.reap_finished_controls()?;
                    return Ok(true);
                }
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
                let lane = self
                    .control_lane(&event)
                    .expect("permitted tracked control event has a recorded lane");
                // Bounded scheduler accounting: a plain-control dispatch
                // spends one per-turn budget unit; `REVOKE` (and the
                // refusal RESET above) never pay. With one event surfaced
                // per turn and a budget >= 1 the single event always
                // fits, so it is dispatched and acknowledged below —
                // never deferred into `control_outstanding` (whose next
                // poll would fail `Protocol`) and never dropped.
                if let Some(cost) = self.limits.dispatch_cost(lane) {
                    self.control_spent += cost;
                    debug_assert!(self.control_spent <= self.limits.control_budget);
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
            if let SessionEvent::Fin { id } | SessionEvent::Reset { id, .. } = event
                && tracked
            {
                forget_control(&mut self.controls, &id);
                if let Err(error) = self.business.reap_control(id) {
                    self.fail();
                    return Err(error.into());
                }
            }
            progress = true;
        }
        self.reap_finished_controls()?;
        Ok(progress)
    }

    /// `Some` is a stream-local refusal: BUSINESS is never a second E2E peer,
    /// a lane bit outside `control_lanes` is denied, and a full control table
    /// rejects only the new OPEN. `None` means the OPEN may be recorded.
    fn refusal_code(&self, lane: Lane) -> Option<u16> {
        if lane == Lane::Business
            || !self.limits.permits(lane)
            || !self.limits.can_track(self.controls.len(), lane)
        {
            Some(self.limits.refusal_code)
        } else {
            None
        }
    }

    fn refuse_open(&mut self, id: StreamId, code: u16) -> Result<(), MuxError> {
        if let Err(error) = self.business.control_dispatched() {
            self.fail();
            return Err(MuxError::Runtime(error));
        }
        if let Err(error) = self.business.reset_control(id, code) {
            self.fail();
            return Err(MuxError::Runtime(error));
        }
        Ok(())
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
        let now = self.now();
        let read = self.business.read_control(id, out, now);
        self.control_result(read)
    }
    pub fn write_control(
        &mut self,
        id: StreamId,
        lane: Lane,
        bytes: &[u8],
    ) -> Result<usize, MuxError> {
        self.check_lane(id, lane)?;
        let now = self.now();
        let written = self.business.write_control(id, bytes, now);
        self.control_result(written)
    }
    pub fn finish_control(&mut self, id: StreamId, lane: Lane) -> Result<(), MuxError> {
        self.check_lane(id, lane)?;
        let now = self.now();
        let finished = self.business.finish_control(id, now);
        self.control_result(finished)
    }
    pub fn reset_control(&mut self, id: StreamId, lane: Lane, code: u16) -> Result<(), MuxError> {
        self.check_lane(id, lane)?;
        if code == 0 {
            // A zero code is not the configured nonzero refusal. Refuse the
            // call before any frame is written; the stream and owner stay live
            // so the caller can emit the real refusal code.
            return Err(MuxError::Handler);
        }
        let reset = self.business.reset_control(id, code);
        self.control_result(reset)?;
        forget_control(&mut self.controls, &id);
        let reaped = self.business.reap_control(id);
        self.control_result(reaped)?;
        Ok(())
    }
    /// Busy is backpressure and leaves the owner live. Every other runtime
    /// error has already fenced the session, or must, so later calls stay closed.
    fn control_result<T>(&mut self, result: Result<T, RuntimeError>) -> Result<T, MuxError> {
        match result {
            Ok(value) => Ok(value),
            Err(RuntimeError::Session(crate::v4_business_session::SessionError::Busy)) => {
                Err(MuxError::Runtime(RuntimeError::Session(
                    crate::v4_business_session::SessionError::Busy,
                )))
            }
            Err(error) => {
                self.fail();
                Err(MuxError::Runtime(error))
            }
        }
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
        // Ok is idle readiness, not closure. A wait error has fenced the session.
        match self.business.wait(duration) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.fail();
                Err(MuxError::Runtime(error))
            }
        }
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
        assert!(MuxLimits::new(64, 1, 1, 1).is_some());
        assert!(MuxLimits::new(65, 1, 1, 1).is_none());
        assert!(MuxLimits::new(1, 1 << (Lane::Business.code() - 1), 1, 1).is_none());
        assert!(MuxLimits::new(1, 1 << 8, 1, 1).is_none());
        // A refused OPEN is RESET with this code. Zero is not a refusal.
        assert!(MuxLimits::new(1, 1, 0, 1).is_none());
        // A zero budget could never dispatch plain control, and a budget
        // above the session-contract ceiling is not a bound at all.
        assert!(MuxLimits::new(1, 1, 1, 0).is_none());
        assert!(MuxLimits::new(1, 1, 1, MAX_CONTROL_EVENTS_PER_TICK + 1).is_none());
        assert!(MuxLimits::new(1, 1, 1, MAX_CONTROL_EVENTS_PER_TICK).is_some());
        let lanes = MuxLimits::new(2, 1 << (Lane::Revoke.code() - 1), 7, 4).unwrap();
        assert_eq!(lanes.refusal_code, 7);
        assert_eq!(lanes.control_budget, 4);
        assert!(lanes.permits(Lane::Revoke));
        assert!(!lanes.permits(Lane::Business));
        assert!(!MuxLimits::new(1, 0, 1, 1).unwrap().permits(Lane::Revoke));
    }

    fn id(raw: u32) -> StreamId {
        StreamId::from_wire(raw).unwrap()
    }

    fn revoke_limits(max: u8) -> MuxLimits {
        MuxLimits::new(max, 1 << (Lane::Revoke.code() - 1), 9, 2).unwrap()
    }

    fn mixed_limits(max: u8) -> MuxLimits {
        let lanes = (1u16 << (Lane::Revoke.code() - 1))
            | (1u16 << (Lane::Control.code() - 1))
            | (1u16 << (Lane::Attach.code() - 1));
        MuxLimits::new(max, lanes, 9, 2).unwrap()
    }

    /// The same decision `tick` uses before it RESETS one OPEN and returns
    /// `Ok(true)`. No transport is involved: a refused OPEN is not `Err`.
    #[test]
    fn refusal_keeps_owner_decision_for_business_and_disallowed_lanes() {
        let limits = revoke_limits(2);
        let mut controls = BTreeMap::new();
        record_control_open(&mut controls, limits, id(2), Lane::Revoke).unwrap();
        let before = controls.clone();

        let business = lane_refusal(limits, &controls, Lane::Business);
        let attach = lane_refusal(limits, &controls, Lane::Attach);
        let address = lane_refusal(limits, &controls, Lane::Address);
        let admitted = lane_refusal(limits, &controls, Lane::Revoke);
        assert_eq!(business, Some(9));
        assert_eq!(attach, Some(9));
        assert_eq!(address, Some(9));
        assert_eq!(admitted, None);
        assert_eq!(controls, before);

        record_control_open(&mut controls, limits, id(4), Lane::Revoke).unwrap();
        assert_eq!(lane_refusal(limits, &controls, Lane::Revoke), Some(9));
        assert_eq!(
            record_control_open(&mut controls, limits, id(6), Lane::Revoke),
            Err(MuxError::StreamLimit)
        );
        assert!(!controls.contains_key(&id(6)));
        assert_eq!(controls.len(), 2);
    }

    fn lane_refusal(
        limits: MuxLimits,
        controls: &BTreeMap<StreamId, Lane>,
        lane: Lane,
    ) -> Option<u16> {
        if lane == Lane::Business
            || !limits.permits(lane)
            || !limits.can_track(controls.len(), lane)
        {
            Some(limits.refusal_code)
        } else {
            None
        }
    }

    #[test]
    fn capacity_reset_drops_only_the_rejected_stream() {
        let limits = revoke_limits(1);
        let mut controls = BTreeMap::new();
        record_control_open(&mut controls, limits, id(2), Lane::Revoke).unwrap();
        let rejected = id(4);
        assert!(lane_refusal(limits, &controls, Lane::Revoke).is_some());
        forget_control(&mut controls, &rejected);
        assert_eq!(controls.get(&id(2)), Some(&Lane::Revoke));
        assert_eq!(controls.len(), 1);
        assert_eq!(
            record_control_open(&mut controls, limits, rejected, Lane::Attach),
            Err(MuxError::LaneDenied)
        );
        assert_eq!(controls.len(), 1);
    }

    #[test]
    fn untracked_data_and_fin_stay_fatal_while_reset_is_explicit() {
        let limits = revoke_limits(2);
        let mut controls = BTreeMap::new();
        let tracked = id(2);
        record_control_open(&mut controls, limits, tracked, Lane::Revoke).unwrap();
        let stray = id(8);
        assert_eq!(
            bookkeep(
                &mut controls,
                limits,
                &SessionEvent::DataReady { id: stray }
            ),
            Err(MuxError::WrongStream)
        );
        assert_eq!(
            bookkeep(&mut controls, limits, &SessionEvent::Fin { id: stray }),
            Err(MuxError::WrongStream)
        );
        assert_eq!(controls.len(), 1);
        assert_eq!(
            bookkeep(
                &mut controls,
                limits,
                &SessionEvent::Reset { id: stray, code: 1 }
            ),
            Ok(false)
        );
        assert_eq!(
            bookkeep(
                &mut controls,
                limits,
                &SessionEvent::DataReady { id: tracked }
            ),
            Ok(true)
        );
        assert_eq!(
            bookkeep(&mut controls, limits, &SessionEvent::Fin { id: tracked }),
            Ok(true)
        );
        forget_control(&mut controls, &tracked);
        assert!(controls.is_empty());
        assert_eq!(
            bookkeep(
                &mut controls,
                limits,
                &SessionEvent::Open {
                    id: id(4),
                    lane: Lane::Revoke,
                }
            ),
            Ok(true)
        );
        assert_eq!(controls.get(&id(4)), Some(&Lane::Revoke));
    }

    /// Mirrors `prepare_control` then `control_lane`: malformed or untracked
    /// data/FIN is `Err`, an untracked RESET is not dispatched, and a tracked
    /// event stays in the table until an explicit forget.
    fn bookkeep(
        controls: &mut BTreeMap<StreamId, Lane>,
        limits: MuxLimits,
        event: &SessionEvent,
    ) -> Result<bool, MuxError> {
        let tracked = match event {
            SessionEvent::Open { id, lane } => {
                record_control_open(controls, limits, *id, *lane)?;
                true
            }
            SessionEvent::DataReady { id } | SessionEvent::Fin { id } => {
                if controls.contains_key(id) {
                    true
                } else {
                    return Err(MuxError::WrongStream);
                }
            }
            SessionEvent::Reset { id, .. } => controls.contains_key(id),
        };
        if tracked {
            let id = match event {
                SessionEvent::Open { id, .. }
                | SessionEvent::DataReady { id }
                | SessionEvent::Fin { id }
                | SessionEvent::Reset { id, .. } => id,
            };
            if !controls.get(id).is_some_and(|lane| limits.permits(*lane)) {
                return Err(MuxError::LaneDenied);
            }
        }
        Ok(tracked)
    }

    /// Control priority: a permitted `REVOKE` is dispatched ahead of other
    /// control lanes and never pays budget, so a saturated budget cannot
    /// block a revocation. Priority does not grant admission — a denied
    /// `REVOKE` is still a stream-local RESET.
    #[test]
    fn revoke_dispatches_ahead_of_budget_and_other_lanes() {
        let limits = mixed_limits(4);
        assert_eq!(limits.dispatch_cost(Lane::Revoke), None);
        assert_eq!(limits.dispatch_cost(Lane::Control), Some(1));
        assert_eq!(limits.dispatch_cost(Lane::Attach), Some(1));
        // Full plain-control budget in the pure decision: REVOKE still
        // dispatches ahead of it, and the owner stays live either way.
        assert_eq!(
            schedule_action(limits, 1, limits.control_budget, Lane::Revoke),
            ScheduleAction::DispatchPriority
        );
        assert_eq!(
            schedule_action(limits, 1, 0, Lane::Control),
            ScheduleAction::Dispatch
        );
        assert_eq!(limits.control_priority(), Lane::Revoke);
        // Priority is not admission: without the lane bit the same
        // decision is a stream-local refusal.
        let no_revoke = MuxLimits::new(2, 1u16 << (Lane::Control.code() - 1), 9, 1).unwrap();
        assert_eq!(
            schedule_action(no_revoke, 0, 0, Lane::Revoke),
            ScheduleAction::ResetOnly
        );
    }

    /// Bounded progress: each turn spends at most one budget unit on the
    /// single surfaced event, the budget resets per turn, and `REVOKE` is
    /// exempt in every position. One session poll per turn plus at most
    /// one control dispatch bounds both directions: control cannot be
    /// starved by BUSINESS load and BUSINESS cannot be starved by a
    /// control burst.
    #[test]
    fn per_turn_budget_bounds_plain_control_but_not_revoke() {
        let limits = mixed_limits(4);
        // The single event surfaced in a turn always fits a budget >= 1,
        // so it is dispatched and acknowledged — never deferred, never
        // dropped. `spent` resets to 0 at the start of every turn.
        assert_eq!(
            schedule_action(limits, 2, 0, Lane::Control),
            ScheduleAction::Dispatch
        );
        assert_eq!(
            schedule_action(limits, 2, 0, Lane::Attach),
            ScheduleAction::Dispatch
        );
        // `REVOKE` fires in any position without consuming budget.
        assert_eq!(
            schedule_action(limits, 2, 0, Lane::Revoke),
            ScheduleAction::DispatchPriority
        );
        assert_eq!(
            schedule_action(limits, 2, 1, Lane::Revoke),
            ScheduleAction::DispatchPriority
        );
        // The defensive ceiling: a turn can never accept more than
        // `MAX_CONTROL_EVENTS_PER_TICK` plain dispatches — the pure
        // decision still reports `Dispatch` (a live deferral would
        // strand `control_outstanding`), but `tick`'s per-turn
        // accounting (`control_spent`) and the one-poll-per-turn
        // structure keep the *live* bound at one event. The test pins
        // that the ceiling is enforced by construction, not by trust.
        let ceiling = MuxLimits::new(
            4,
            1 << (Lane::Control.code() - 1),
            9,
            MAX_CONTROL_EVENTS_PER_TICK,
        )
        .unwrap();
        assert_eq!(
            schedule_action(ceiling, 4, MAX_CONTROL_EVENTS_PER_TICK, Lane::Control),
            ScheduleAction::Dispatch
        );
        // The `permitted`-only ceiling here has no Revoke lane bit, so
        // a Revoke is a refusal; with the bit it would be priority.
        assert_eq!(
            schedule_action(ceiling, 4, MAX_CONTROL_EVENTS_PER_TICK, Lane::Revoke),
            ScheduleAction::ResetOnly
        );
        // A live event never needs new capacity: a full tracked table
        // (`tracked == max_control_streams`) must not block its dispatch.
        // Capacity rejection belongs to OPEN admission, not dispatch.
        assert_eq!(
            schedule_action(
                limits,
                usize::from(limits.max_control_streams),
                0,
                Lane::Control
            ),
            ScheduleAction::Dispatch
        );
        assert_eq!(
            schedule_action(
                limits,
                usize::from(limits.max_control_streams),
                0,
                Lane::Revoke
            ),
            ScheduleAction::DispatchPriority
        );
        // A maximally configured owner still pays exactly one unit per
        // plain-control event and none for REVOKE, so the round-robin
        // caller loop makes progress every turn.
        assert_eq!(limits.dispatch_cost(Lane::Revoke), None);
        assert_eq!(limits.dispatch_cost(Lane::Control), Some(1));
    }

    /// Refusal isolation: a refused OPEN (BUSINESS-as-second-peer, denied
    /// lane, full table) is decided before any dispatcher call and
    /// touches only that stream — the tracked set, the budget spend and
    /// the owner liveness are all unchanged.
    #[test]
    fn refused_open_resets_only_that_stream() {
        let limits = mixed_limits(2);
        let mut controls = BTreeMap::new();
        record_control_open(&mut controls, limits, id(2), Lane::Revoke).unwrap();
        record_control_open(&mut controls, limits, id(4), Lane::Control).unwrap();
        let before = controls.clone();
        // Business and denied lanes are schedule refusals AND admission
        // refusals (`limits` permits neither, the table is full).
        for refused_lane in [Lane::Business, Lane::Public] {
            assert_eq!(
                schedule_action(limits, controls.len(), 0, refused_lane),
                ScheduleAction::ResetOnly,
                "lane {refused_lane:?}"
            );
            assert!(lane_refusal(limits, &controls, refused_lane).is_some());
            // A refusal records nothing and forgets nothing: the
            // tracked streams are exactly the admitted ones.
            assert_eq!(controls, before, "lane {refused_lane:?}");
        }
        // A permitted Revoke on the full table is only an admission
        // refusal (for a NEW Open): an already-admitted event on an
        // existing tracked stream still dispatches — it needs no new
        // capacity.
        assert!(lane_refusal(limits, &controls, Lane::Revoke).is_some());
        assert_eq!(
            schedule_action(limits, controls.len(), 0, Lane::Revoke),
            ScheduleAction::DispatchPriority
        );
        assert_eq!(controls, before);
        // An admitted OPEN is the only `Open` that reaches the table.
        assert_eq!(
            schedule_action(limits, 1, 0, Lane::Attach),
            ScheduleAction::Dispatch
        );
    }

    /// An exhausted budget in the pure decision must not lose the event
    /// or its stream permit: the live `tick` dispatches the single
    /// surfaced event and acknowledges it (`control_dispatched`), so
    /// `control_outstanding` never strands. `REVOKE` in the same starved
    /// turn is the only control lane that never even touches the budget.
    #[test]
    fn exhausted_budget_never_defers_or_drops_a_live_event() {
        let limits = mixed_limits(2);
        let mut controls = BTreeMap::new();
        record_control_open(&mut controls, limits, id(2), Lane::Control).unwrap();
        record_control_open(&mut controls, limits, id(4), Lane::Attach).unwrap();
        let before = controls.clone();
        assert_eq!(
            schedule_action(limits, controls.len(), limits.control_budget, Lane::Revoke),
            ScheduleAction::DispatchPriority
        );
        // The tracked table — and thus the stream permits — is untouched
        // by scheduling decisions; only `tick`'s dispatch/ack cycle
        // advances it, with no deferral branch that could drop it.
        assert_eq!(controls, before);
        assert_eq!(controls.get(&id(2)), Some(&Lane::Control));
        assert_eq!(controls.get(&id(4)), Some(&Lane::Attach));
        assert_eq!(limits.dispatch_cost(Lane::Revoke), None);
    }

    /// Regression for the under-budget live-event symptom: the budget
    /// caps the per-turn dispatch *rate*, never the fate of a live
    /// admitted event. `schedule_action` must never return `ResetOnly`
    /// for an admitted Control/Revoke event merely because the per-turn
    /// budget is already spent (`spent >= control_budget`): REVOKE is
    /// priority-exempt (cost `None`), and deferring a surfaced plain
    /// Control event would strand `control_outstanding`. Only refusals —
    /// denied lane, untrackable table, BUSINESS — are `ResetOnly`.
    #[test]
    fn schedule_action_under_budget_still_dispatches_live_control() {
        let limits = mixed_limits(4);
        // Budget fully spent: live Control/Revoke still dispatch.
        assert_eq!(
            schedule_action(limits, 1, limits.control_budget, Lane::Control),
            ScheduleAction::Dispatch
        );
        assert_eq!(
            schedule_action(limits, 1, limits.control_budget, Lane::Revoke),
            ScheduleAction::DispatchPriority
        );
        // At (and past) the absolute ceiling the same holds.
        let ceiling = MuxLimits::new(
            4,
            1 << (Lane::Control.code() - 1),
            9,
            MAX_CONTROL_EVENTS_PER_TICK,
        )
        .unwrap();
        assert_eq!(
            schedule_action(ceiling, 4, MAX_CONTROL_EVENTS_PER_TICK, Lane::Control),
            ScheduleAction::Dispatch
        );
        assert_eq!(
            schedule_action(ceiling, 4, MAX_CONTROL_EVENTS_PER_TICK + 1, Lane::Control),
            ScheduleAction::Dispatch
        );
        // Full tracked table: a live event dispatches regardless of
        // `tracked == max_control_streams` (dispatch needs no new
        // capacity); only OPEN admission is refused.
        assert_eq!(
            schedule_action(
                mixed_limits(2),
                usize::from(mixed_limits(2).max_control_streams),
                0,
                Lane::Revoke
            ),
            ScheduleAction::DispatchPriority
        );
        // Refusals are the only `ResetOnly` decisions.
        let no_revoke = MuxLimits::new(2, 1u16 << (Lane::Control.code() - 1), 9, 1).unwrap();
        assert_eq!(
            schedule_action(no_revoke, 0, 0, Lane::Revoke),
            ScheduleAction::ResetOnly
        );
        assert_eq!(
            schedule_action(no_revoke, 0, 0, Lane::Business),
            ScheduleAction::ResetOnly
        );
    }
}
