//! Single-owner bridge for an already authenticated named Next session.
//!
//! This is deliberately crate-private: the caller must bind the admission guard
//! to the same verified identity and continuously deliver revocations. BUSINESS
//! bytes here are *ciphertext transport*, not permission to inject IP packets.
//! The packet owner must use a separately verified E2E identity and check current
//! address ownership and the packet ACL on every packet in both directions.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use crate::{
    v4_admission::{AdmissionGuard, MonoTime},
    v4_credit::{LANE_COUNT, Lane, LaneLimits},
    v4_hello_exchange::VerifiedHelloExchange,
    v4_inner_progress::InnerProgressError,
    v4_io_credit::{InboundLease, IoCredit, OutboundReservation, OutboundWriteState},
    v4_mux_queue::{Budget, Class, MuxQueue, QueueConfig},
    v4_session_dispatch::{DispatchEvent, SessionDispatch},
    v4_session_io::{SessionIo, SessionIoError},
    v4_session_policy::LocalCoreTarget,
    v4_stream::{FinOutcome, Refusal, ResetOutcome, Role, StreamId},
    ws::WsKeepaliveInterval,
};
use boreas_proto::v4::{
    Frame, FrameHeader, FrameKind,
    lane_credit::{ConnCredit, LaneId},
    open::StreamOpen,
};

/// Covers a full negotiated direction window of minimum-size E2E records, so
/// a burst of tiny packets is bounded by credit and never closes the session.
const MAX_INBOUND_FRAMES: usize = 256 * 1024;
/// Per-direction negotiated credit budget for `limits`: the advertised
/// connection window. The pre-knob baseline was a fixed 32 MiB ceiling; a
/// session negotiated with a larger `[limits].buffer-bytes` budget may
/// advertise a lane total above it, so the guard is the negotiated
/// `conn_window` itself (`lane_total <= conn_window`, already enforced by
/// `Limits::new`) together with the schema/protocol maxima. The checks in
/// `new` / `handoff_ready` compare the lane total against this negotiated
/// budget — not against a bound re-derived from the lane total itself.
fn direction_credit_budget(limits: boreas_proto::v4::hello::Limits) -> u64 {
    u64::from(limits.conn_window())
}
const MAX_STREAMS: usize = 64;
const MAX_QUEUED_PER_STREAM: usize = 512;
const LANE_QUEUE_FRAMES: u64 = 1024;
// Queue byte accounting includes a 16-byte header for every frame.
// Eight maximal frames, the per-stream queue bound, may wait for the writer.
const LANE_QUEUE_BYTES: u64 = 16 * 1024 * 1024;
const CONTROL_BYTES: u64 = 16 * 1024;
const CONTROL_FRAMES: u64 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeError {
    Configuration,
    Io,
    Protocol,
    Authorization,
    Credit,
    Closed,
    Busy,
    /// Verified transport ended; the lifecycle owner must still fence and
    /// retire all old resources before considering a fresh connection.
    TransportLost,
    /// A matched connection heartbeat expired, not a protocol failure.
    HeartbeatTimeout,
}

pub(crate) fn classify_session_io(error: SessionIoError) -> BridgeError {
    match error {
        SessionIoError::HeartbeatTimeout => BridgeError::HeartbeatTimeout,
        SessionIoError::Closed | SessionIoError::ReadDeadline | SessionIoError::WriteDeadline => {
            BridgeError::TransportLost
        }
        SessionIoError::Transport(
            InnerProgressError::Closed
            | InnerProgressError::Deadline
            | InnerProgressError::Timeout
            | InnerProgressError::WriteZero,
        ) => BridgeError::TransportLost,
        SessionIoError::Transport(InnerProgressError::Transport(
            std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::NetworkDown
            | std::io::ErrorKind::TimedOut,
        )) => BridgeError::TransportLost,
        SessionIoError::Frame(_)
        | SessionIoError::UnexpectedFrame
        | SessionIoError::DirectControl(_)
        | SessionIoError::Transport(
            InnerProgressError::RecordLayer | InnerProgressError::OuterProtocol,
        ) => BridgeError::Protocol,
        _ => BridgeError::Io,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Open { id: StreamId, lane: Lane },
    DataReady { id: StreamId },
    Fin { id: StreamId },
    Reset { id: StreamId, code: u16 },
}

struct Received {
    bytes: Vec<u8>,
    offset: usize,
    lease: InboundLease,
}
struct Stream {
    lane: Lane,
    open_written: bool,
    local_fin: bool,
    fin_written: bool,
    fin_deferred: bool,
    remote_fin: bool,
    /// Live DATA reservations for this stream: exactly the number of entries
    /// in `SessionBridge::reservations` with `id == this stream`, including
    /// the one possibly referenced by `in_flight`. Maintained at every
    /// insert/remove so per-stream checks are O(1) instead of a global scan.
    reserved: usize,
    inbound: VecDeque<Received>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind {
    Open,
    Data,
    Fin,
    Reset,
    Credit,
}
struct Out {
    header: FrameHeader,
    body: Vec<u8>,
    kind: Kind,
    id: Option<StreamId>,
    serial: u64,
}
struct Reservation {
    id: StreamId,
    value: OutboundReservation,
}

/// An indivisible handoff from a trusted, serialized attachment owner.
///
/// The owner MUST supply these exact objects from the same verified exchange,
/// and retain any external buffers until preflight succeeds. In particular it
/// must not have an untransferred returned Frame, queued FIN/RST/OPEN, write
/// completion, worker, lease, reservation, or pending credit outside this
/// bundle. `pending_credit` contains the latest unsent cumulative release per
/// lane. This is an ownership contract, not proof of authentication or a way
/// to manufacture authority. Partial state cannot be reconstructed here.
///
/// Keep the original owner on a failed preflight; this type intentionally has
/// no Clone. Buffered undecoded bytes and heartbeats stay inside the same IO.
pub(crate) struct BridgeHandoff {
    pub(crate) io: SessionIo,
    pub(crate) dispatch: SessionDispatch,
    pub(crate) credit: IoCredit,
    pub(crate) pending_credit: [Option<u64>; LANE_COUNT],
}

/// All operations are serialized by the owner. No handle can bypass rechecks.
pub(crate) struct SessionBridge {
    io: SessionIo,
    dispatch: SessionDispatch,
    credit: IoCredit,
    queue: MuxQueue<Out>,
    streams: BTreeMap<StreamId, Stream>,
    reservations: BTreeMap<u64, Reservation>,
    in_flight: Option<Out>,
    pending_input: Option<Frame>,
    credit_pending: [Option<u64>; LANE_COUNT],
    next_serial: u64,
    inbound_frames: usize,
    max_out_frame: usize,
    /// Per-session negotiated direction budget (see `direction_credit_budget`):
    /// the advertised `conn_window` of the larger negotiated direction. At
    /// the 32 MiB baseline this is the historical fixed direction ceiling;
    /// below/above the baseline it follows the negotiated
    /// `[limits].buffer-bytes` budget.
    direction_credit_budget: u64,
    granted: u16,
    refusal_code: u16,
    failed: bool,
    /// A frame entered or left the transport since `take_progress`.
    progressed: bool,
}

impl SessionBridge {
    /// Consume the actual authenticated HELLO exchange. The caller's guard and
    /// target MUST be derived from and bound to that very exchange; this seam is
    /// not a verifier. `refusal_code` is supplied by the protocol registry owner.
    pub(crate) fn new(
        exchange: VerifiedHelloExchange,
        guard: AdmissionGuard,
        target: LocalCoreTarget,
        keepalive: WsKeepaliveInterval,
        refusal_code: u16,
    ) -> Result<Self, BridgeError> {
        let (role, inbound, outbound) = if exchange.is_initiator() {
            (
                Role::Initiator,
                exchange.hello_limits(),
                exchange.ack_limits(),
            )
        } else {
            (
                Role::Responder,
                exchange.ack_limits(),
                exchange.hello_limits(),
            )
        };
        let core_node = boreas_pki::node_id(
            exchange.target_core().core_id(),
            1,
            boreas_pki::NodeRole::Core,
        )
        .map_err(|_| BridgeError::Configuration)?;
        if target.node_id() != core_node {
            return Err(BridgeError::Authorization);
        }
        // The acceptor can directly bind the admission subject to the verified
        // channel peer. The edge-side local subject must be bound by its caller.
        if role == Role::Responder {
            match guard.class() {
                crate::v4_admission::Class::Device {
                    node_id,
                    generation,
                } if exchange.peer().role() == boreas_crypto::NodeRole::Edge
                    && node_id.get() == exchange.peer().node_id()
                    && generation.get() == exchange.peer().identity_generation() => {}
                crate::v4_admission::Class::Core {
                    core_id,
                    generation,
                } if exchange.peer().role() == boreas_crypto::NodeRole::Core
                    && exchange.peer().core_id() == Some(core_id.get())
                    && generation.get() == exchange.peer().identity_generation() => {}
                _ => return Err(BridgeError::Authorization),
            }
        }
        let cap = inbound.max_streams().min(outbound.max_streams()).min(64) as u8;
        let out_limits = LaneLimits::new(outbound.lanes().as_array());
        let in_limits = LaneLimits::new(inbound.lanes().as_array());
        if out_limits.total() > direction_credit_budget(outbound)
            || in_limits.total() > direction_credit_budget(inbound)
        {
            return Err(BridgeError::Configuration);
        }
        let mut io = SessionIo::new(exchange, keepalive).map_err(|_| BridgeError::Io)?;
        io.enable_credit().map_err(|_| BridgeError::Configuration)?;
        let dispatch = SessionDispatch::new(role, cap, guard, target)
            .map_err(|_| BridgeError::Configuration)?;
        let credit = io.take_credit().map_err(|_| BridgeError::Configuration)?;
        Self::from_handoff(
            BridgeHandoff {
                io,
                dispatch,
                credit,
                pending_credit: [None; LANE_COUNT],
            },
            refusal_code,
        )
        .map_err(|(error, _)| error)
    }

    /// Validate by reference BEFORE an attachment owner extracts its fields.
    /// A trusted owner must additionally verify the ownership contract documented
    /// on `BridgeHandoff`; it must keep servicing the peer while waiting.
    pub(crate) fn handoff_ready(
        io: &SessionIo,
        dispatch: &SessionDispatch,
        credit: &IoCredit,
        pending_credit: &[Option<u64>; LANE_COUNT],
    ) -> Result<(), BridgeError> {
        if io.is_failed()
            || !io.credit_was_taken()
            || dispatch.is_failed()
            || dispatch.mux_failed()
            || credit.is_poisoned()
        {
            return Err(BridgeError::Closed);
        }
        if io.has_untracked_output()
            || dispatch.active_streams() != 0
            || dispatch.policy().active_len() != 0
            || dispatch.pending_id().is_some()
            || dispatch.buffered_len() != 0
            || credit.has_outstanding_inbound()
            || Lane::ALL
                .into_iter()
                .any(|lane| credit.outbound_reserved(lane) != 0)
        {
            return Err(BridgeError::Busy);
        }
        let inbound = io.inbound_limits();
        let outbound = io.outbound_limits();
        let cap = inbound.max_streams().min(outbound.max_streams()).min(64) as u8;
        if dispatch.role() != io.local_role()
            || dispatch.max_concurrent() > cap
            || dispatch.policy().local_target().node_id() != io.target_core_node()
            || LaneLimits::new(outbound.lanes().as_array()).total() > direction_credit_budget(outbound)
            || LaneLimits::new(inbound.lanes().as_array()).total() > direction_credit_budget(inbound)
        {
            return Err(BridgeError::Configuration);
        }
        if !matches!(
            dispatch.policy().guard().status(),
            crate::v4_admission::AdmissionStatus::Live
        ) {
            return Err(BridgeError::Authorization);
        }
        if io.local_role() == Role::Responder {
            let (peer_id, peer_generation) = io.peer_identity();
            match dispatch.policy().guard().class() {
                crate::v4_admission::Class::Device {
                    node_id,
                    generation,
                } if io.peer_role() == boreas_crypto::NodeRole::Edge
                    && node_id.get() == peer_id
                    && generation.get() == peer_generation => {}
                crate::v4_admission::Class::Core {
                    core_id,
                    generation,
                } if io.peer_role() == boreas_crypto::NodeRole::Core
                    && io.peer_core() == Some(core_id.get())
                    && generation.get() == peer_generation => {}
                _ => return Err(BridgeError::Authorization),
            }
        }
        for lane in Lane::ALL {
            let index = usize::from(lane.code() - 1);
            if pending_credit[index].is_some_and(|watermark| {
                watermark != credit.inbound_released(lane)
                    || inbound.lanes().ceiling(lane.code()).unwrap_or(0) == 0
            }) {
                return Err(BridgeError::Credit);
            }
        }
        Ok(())
    }

    /// Non-discarding transfer. An error returns every supplied object intact.
    /// No wait for peer CONN_CREDIT: sent-but-unacknowledged credit remains in
    /// the very same ledger and will be applied by `poll` after the transfer.
    pub(crate) fn from_handoff(
        handoff: BridgeHandoff,
        refusal_code: u16,
    ) -> Result<Self, (BridgeError, Box<BridgeHandoff>)> {
        if let Err(error) = Self::handoff_ready(
            &handoff.io,
            &handoff.dispatch,
            &handoff.credit,
            &handoff.pending_credit,
        ) {
            return Err((error, Box::new(handoff)));
        }
        // Local queue budgets follow the negotiated per-session window.
        // Each enabled lane's queue budget is the larger of its negotiated
        // OUTBOUND ceiling (what this side may charge) and the historical
        // per-lane floor `LANE_QUEUE_BYTES`, so at the 32 MiB baseline every
        // enabled lane keeps exactly the historical queue budget (control
        // lanes negotiated at 4 KiB were always queued at 16 MiB), while a
        // session negotiated UP above the baseline may queue its larger
        // window. Scaling DOWN is enforced by the credit ledger itself
        // (`IoCredit` rejects charges above the negotiated ceilings), which
        // is the binding gate; the queue floor only avoids queue-starving
        // control frames. Disabled lanes keep a zero byte budget. Frame
        // caps are unchanged, and the session total is the sum of lane
        // budgets plus the transport reserve.
        let outbound_lane_ceilings = handoff.io.outbound_limits().lanes().as_array();
        let lanes: [Budget; LANE_COUNT] = std::array::from_fn(|index| {
            let negotiated = u64::from(outbound_lane_ceilings[index]);
            let bytes = if negotiated == 0 {
                0
            } else {
                negotiated.max(LANE_QUEUE_BYTES)
            };
            Budget::new(bytes, LANE_QUEUE_FRAMES)
        });
        let round = [Budget::new(64 * 1024, 8); LANE_COUNT];
        let control = Budget::new(CONTROL_BYTES, CONTROL_FRAMES);
        let lane_bytes_total: u64 = lanes.iter().map(|budget| budget.bytes()).sum();
        let lane_frames_total: u64 = lanes.iter().map(|budget| budget.frames()).sum();
        let config = match QueueConfig::new(
            Budget::new(CONTROL_BYTES + lane_bytes_total, CONTROL_FRAMES + lane_frames_total),
            control,
            lanes,
            round,
            Budget::new(CONTROL_BYTES, 16),
        ) {
            Ok(config) => config,
            Err(_) => return Err((BridgeError::Configuration, Box::new(handoff))),
        };
        let BridgeHandoff {
            io,
            dispatch,
            credit,
            pending_credit,
        } = handoff;
        let granted = io.granted_classes();
        let max_out_frame = io.outbound_limits().max_frame() as usize;
        let direction_credit_budget = direction_credit_budget(io.inbound_limits())
            .max(direction_credit_budget(io.outbound_limits()));
        Ok(Self {
            io,
            dispatch,
            credit,
            queue: MuxQueue::new(config),
            streams: BTreeMap::new(),
            reservations: BTreeMap::new(),
            in_flight: None,
            pending_input: None,
            credit_pending: pending_credit,
            next_serial: 1,
            inbound_frames: 0,
            max_out_frame,
            direction_credit_budget,
            granted,
            refusal_code,
            failed: false,
            progressed: false,
        })
    }

    pub(crate) fn guard_mut(&mut self) -> &mut AdmissionGuard {
        self.dispatch.guard_mut()
    }
    pub(crate) fn lane(&self, id: StreamId) -> Option<Lane> {
        self.streams.get(&id).map(|s| s.lane)
    }
    pub(crate) fn pending_output(&self, id: StreamId) -> bool {
        self.streams
            .get(&id)
            .is_some_and(|s| s.reserved != 0 || !s.open_written || (s.local_fin && !s.fin_written))
            || self
                .in_flight
                .as_ref()
                .is_some_and(|item| item.id == Some(id))
    }
    pub(crate) fn live(&self) -> Result<(), BridgeError> {
        if self.failed {
            Err(BridgeError::Closed)
        } else {
            Ok(())
        }
    }
    fn allowed(&self, lane: Lane) -> bool {
        self.granted & (1u16 << (lane.code() - 1)) != 0
    }
    fn out(
        kind: FrameKind,
        id: u32,
        body: Vec<u8>,
        tag: Kind,
        stream: Option<StreamId>,
    ) -> Result<Out, BridgeError> {
        let header =
            FrameHeader::new(kind, id, body.len() as u32).map_err(|_| BridgeError::Protocol)?;
        Ok(Out {
            header,
            body,
            kind: tag,
            id: stream,
            serial: 0,
        })
    }
    fn enqueue(&mut self, class: Class, item: Out) -> Result<(), BridgeError> {
        let size = 16 + item.body.len() as u64;
        self.queue
            .enqueue(class, size, item)
            .map_err(|_| BridgeError::Busy)
    }

    /// OPEN is authenticated in both directions; a queue failure after local
    /// allocation closes the connection rather than skipping a wire identifier.
    pub(crate) fn open(
        &mut self,
        body: StreamOpen,
        now: MonoTime,
    ) -> Result<StreamId, BridgeError> {
        self.live()?;
        let lane = Lane::from_code(body.class()).ok_or(BridgeError::Authorization)?;
        if !self.allowed(lane) {
            return Err(BridgeError::Authorization);
        }
        if self.streams.len() >= MAX_STREAMS {
            return Err(BridgeError::Busy);
        }
        let id = self
            .dispatch
            .open_local(body, now)
            .map_err(|_| BridgeError::Authorization)?;
        let item = Self::out(
            FrameKind::StreamOpen,
            id.raw(),
            body.encode().to_vec(),
            Kind::Open,
            Some(id),
        )?;
        if self.enqueue(Class::Transport, item).is_err() {
            self.failed = true;
            return Err(BridgeError::Closed);
        }
        self.streams.insert(id, Stream {
            lane,
            open_written: false,
            local_fin: false,
            fin_written: false,
            fin_deferred: false,
            remote_fin: false,
            reserved: 0,
            inbound: VecDeque::new(),
        });
        Ok(id)
    }

    /// Accept at most one frame of bytes. A short write is normal backpressure.
    pub(crate) fn write(
        &mut self,
        id: StreamId,
        bytes: &[u8],
        now: MonoTime,
    ) -> Result<usize, BridgeError> {
        self.live()?;
        if bytes.is_empty() {
            return Ok(0);
        }
        let s = self.streams.get(&id).ok_or(BridgeError::Closed)?;
        if !s.open_written || s.local_fin {
            return Err(BridgeError::Busy);
        }
        let lane = s.lane;
        if s.reserved >= MAX_QUEUED_PER_STREAM {
            return Err(BridgeError::Busy);
        }
        let next_reserved = s.reserved.checked_add(1).ok_or(BridgeError::Credit)?;
        if self.dispatch.recheck_outbound(id, now) != Ok(lane) {
            self.failed = true;
            return Err(BridgeError::Authorization);
        }
        if self.credit.outbound_reserved(lane) > self.direction_credit_budget || self.credit.is_poisoned() {
            self.failed = true;
            return Err(BridgeError::Credit);
        }
        let available = match self.credit.outbound_available(lane) {
            Ok(available) => available as usize,
            Err(_) => {
                self.failed = true;
                return Err(BridgeError::Credit);
            }
        };
        let n = bytes.len().min(self.max_out_frame).min(available);
        if n == 0 {
            return Err(BridgeError::Busy);
        }
        let serial = self.next_serial;
        let Some(next_serial) = self.next_serial.checked_add(1) else {
            self.failed = true;
            return Err(BridgeError::Closed);
        };
        self.next_serial = next_serial;
        let mut item = Self::out(
            FrameKind::StreamData,
            id.raw(),
            bytes[..n].to_vec(),
            Kind::Data,
            Some(id),
        )?;
        item.serial = serial;
        let reservation = match self
            .credit
            .enqueue_data(&mut self.queue, lane, n as u32, item)
        {
            Ok(reservation) => reservation,
            Err(error) => {
                let fatal = error.is_connection_error();
                // The queue did not take ownership; discard the returned frame
                // only after extracting the intact item from the error.
                drop(error.into_item());
                if fatal {
                    self.failed = true;
                    return Err(BridgeError::Credit);
                }
                return Err(BridgeError::Busy);
            }
        };
        let previous = self.reservations.insert(serial, Reservation {
            id,
            value: reservation,
        });
        debug_assert!(previous.is_none());
        // `serial` is monotonic and never reused; the checked increment above
        // is committed only after the reservation map accepts this entry.
        self.streams
            .get_mut(&id)
            .ok_or(BridgeError::Closed)?
            .reserved = next_reserved;
        Ok(n)
    }

    /// Copy only bytes already admitted and debit their lease exactly once.
    /// The latest cumulative watermark is retained in a bounded per-lane slot
    /// and queued on the next I/O turn; repeated small reads coalesce safely.
    pub(crate) fn read(
        &mut self,
        id: StreamId,
        out: &mut [u8],
        now: MonoTime,
    ) -> Result<usize, BridgeError> {
        self.live()?;
        if out.is_empty() {
            return Ok(0);
        }
        let s = self.streams.get_mut(&id).ok_or(BridgeError::Closed)?;
        let Some(front) = s.inbound.front_mut() else {
            return if s.remote_fin {
                Ok(0)
            } else {
                Err(BridgeError::Busy)
            };
        };
        if self.dispatch.policy().recheck_data(id, now).is_err() {
            self.failed = true;
            return Err(BridgeError::Authorization);
        }
        if front.offset > front.bytes.len()
            || front.lease.lane() != s.lane
            || usize::try_from(front.lease.accepted()).ok() != Some(front.bytes.len())
            || usize::try_from(front.lease.remaining()).ok()
                != Some(front.bytes.len() - front.offset)
            || front.lease.is_empty()
        {
            self.failed = true;
            return Err(BridgeError::Credit);
        }
        let n = out.len().min(front.bytes.len() - front.offset);
        let expected = self
            .credit
            .inbound_released(s.lane)
            .checked_add(n as u64)
            .ok_or(BridgeError::Credit)?;
        let watermark = match self.credit.consume_inbound(&mut front.lease, n as u32) {
            Ok(watermark) => watermark,
            Err(_) => {
                self.failed = true;
                return Err(BridgeError::Credit);
            }
        };
        if watermark != expected
            || self.credit.is_poisoned()
            || (front.offset + n == front.bytes.len()) != front.lease.is_empty()
        {
            self.failed = true;
            return Err(BridgeError::Credit);
        }
        let lane = s.lane;
        out[..n].copy_from_slice(&front.bytes[front.offset..front.offset + n]);
        front.offset += n;
        if front.offset == front.bytes.len() {
            s.inbound.pop_front();
            self.inbound_frames -= 1;
        }
        let finish_ledger = s.inbound.is_empty() && s.fin_deferred;
        if finish_ledger {
            s.fin_deferred = false;
        }
        if finish_ledger && self.dispatch.fin_local(id).is_none() {
            self.failed = true;
            return Err(BridgeError::Protocol);
        }
        self.credit_pending[usize::from(lane.code() - 1)] = Some(watermark);
        Ok(n)
    }

    /// FIN is ordered after earlier DATA and refuses new writes immediately.
    pub(crate) fn finish(&mut self, id: StreamId, now: MonoTime) -> Result<(), BridgeError> {
        self.live()?;
        let s = self.streams.get(&id).ok_or(BridgeError::Closed)?;
        if !s.open_written || s.local_fin || !s.inbound.is_empty() {
            return Err(BridgeError::Busy);
        }
        let lane = s.lane;
        if self.dispatch.recheck_outbound(id, now).is_err() {
            self.failed = true;
            return Err(BridgeError::Authorization);
        }
        let item = Self::out(
            FrameKind::StreamFin,
            id.raw(),
            Vec::new(),
            Kind::Fin,
            Some(id),
        )?;
        self.enqueue(Class::Lane(lane), item)?;
        self.streams
            .get_mut(&id)
            .ok_or(BridgeError::Closed)?
            .local_fin = true;
        Ok(())
    }

    /// Remove a fully finished stream only after its accepted input is read.
    /// Returns false while either direction or an in-flight frame is pending.
    pub(crate) fn reap(&mut self, id: StreamId) -> bool {
        let ready = self.streams.get(&id).is_some_and(|s| {
            s.local_fin
                && s.remote_fin
                && s.fin_written
                && !s.fin_deferred
                && s.inbound.is_empty()
                && s.reserved == 0
        }) && !self.in_flight.as_ref().is_some_and(|x| x.id == Some(id));
        if ready {
            self.streams.remove(&id);
        }
        ready
    }

    /// Cancel a stream; unsent reservations are returned. If this stream has
    /// a possibly partial frame, terminate the generation rather than sending
    /// a reset while the writer's authorization has been withdrawn.
    pub(crate) fn reset(&mut self, id: StreamId, code: u16) -> Result<(), BridgeError> {
        self.live()?;
        if !self.streams.get(&id).is_some_and(|s| s.open_written) {
            // Removing an unsent OPEN would skip an identifier; terminate rather
            // than send an RST for an identifier the peer has never observed.
            self.failed = true;
            return Err(BridgeError::Closed);
        }
        self.drop_stream(id)?;
        let item = Self::out(
            FrameKind::StreamRst,
            id.raw(),
            code.to_be_bytes().to_vec(),
            Kind::Reset,
            Some(id),
        )?;
        if self.enqueue(Class::Transport, item).is_err() {
            self.failed = true;
            return Err(BridgeError::Closed);
        }
        Ok(())
    }

    fn drop_stream(&mut self, id: StreamId) -> Result<(), BridgeError> {
        if self
            .in_flight
            .as_ref()
            .is_some_and(|out| out.id == Some(id))
        {
            // Once queued to SessionIo a frame may have been partially written.
            // Conservatively charge it and poison its credit ledger; never
            // return those bytes as if they had not reached the peer.
            if let Some(out) = self.in_flight.take()
                && out.kind == Kind::Data
                && let Some(reservation) = self.reservations.remove(&out.serial)
            {
                if let Some(stream) = self.streams.get_mut(&reservation.id) {
                    stream.reserved -= 1;
                }
                let _ = self
                    .credit
                    .abort_outbound(reservation.value, OutboundWriteState::Started);
            }
            self.failed = true;
            return Err(BridgeError::Closed);
        }
        if let Some(mut stream) = self.streams.remove(&id) {
            let _ = self.dispatch.reset_local(id);
            let _ = self
                .queue
                .discard_where(Class::Lane(stream.lane), |item| item.id == Some(id));
            let inflight = self.in_flight.as_ref().map(|x| x.serial).unwrap_or(0);
            let serials: Vec<_> = self
                .reservations
                .iter()
                .filter_map(|(&k, r)| (r.id == id && k != inflight).then_some(k))
                .collect();
            // Every collected serial names a reservation removed just below;
            // the in-flight arm above already accounted for its own removal.
            debug_assert!(stream.reserved >= serials.len());
            stream.reserved -= serials.len();
            for serial in serials {
                let r = self
                    .reservations
                    .remove(&serial)
                    .ok_or(BridgeError::Credit)?;
                self.credit
                    .abort_outbound(r.value, OutboundWriteState::NotStarted)
                    .map_err(|_| BridgeError::Credit)?;
            }
            while let Some(mut received) = stream.inbound.pop_front() {
                let watermark = self
                    .credit
                    .discard_inbound(&mut received.lease)
                    .map_err(|_| BridgeError::Credit)?;
                self.inbound_frames -= 1;
                self.credit_pending[usize::from(stream.lane.code() - 1)] = Some(watermark);
            }
        }
        Ok(())
    }

    /// Advance one bounded turn. An event is an availability notification, not
    /// plaintext or an E2E/packet authorization. The owner must call `read`.
    pub(crate) fn poll(&mut self, now: MonoTime) -> Result<Option<Event>, BridgeError> {
        self.live()?;
        let result = self.poll_inner(now);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn poll_inner(&mut self, now: MonoTime) -> Result<Option<Event>, BridgeError> {
        for lane in Lane::ALL {
            let index = usize::from(lane.code() - 1);
            if let Some(watermark) = self.credit_pending[index] {
                let credit = ConnCredit::new(
                    LaneId::new(lane.code()).ok_or(BridgeError::Protocol)?,
                    watermark,
                );
                let item = Self::out(
                    FrameKind::ConnCredit,
                    0,
                    credit.encode().to_vec(),
                    Kind::Credit,
                    None,
                )?;
                if self.enqueue(Class::Transport, item).is_ok() {
                    self.credit_pending[index] = None;
                }
            }
        }
        if let Some(item) = self.in_flight.as_ref()
            && matches!(item.kind, Kind::Data | Kind::Open | Kind::Fin)
        {
            let id = item.id.ok_or(BridgeError::Protocol)?;
            self.dispatch
                .recheck_outbound(id, now)
                .map_err(|_| BridgeError::Authorization)?;
        }
        self.settle_output()?;
        if self.in_flight.is_none() {
            self.start_output(now)?;
        }
        // poll_frame also advances an outstanding writer; retain at most one
        // decoded frame until that write has settled. A fast peer may send
        // credit before our lower transport reports its final flush.
        if self.pending_input.is_none() {
            self.pending_input = self.io.poll_frame().map_err(classify_session_io)?;
        } else {
            let _ = self.io.flush_queued().map_err(classify_session_io)?;
        }
        self.settle_output()?;
        if self.in_flight.is_some() {
            return Ok(None);
        }
        if self.pending_input.as_ref().is_some_and(|f| {
            f.header().kind() == FrameKind::StreamData && self.inbound_frames >= MAX_INBOUND_FRAMES
        }) {
            // TCP cannot skip the DATA to receive later CREDIT. Closing is
            // preferable to a permanent bidirectional head-of-line deadlock.
            return Err(BridgeError::Credit);
        }
        // A remote FIN would remove the policy entry when our FIN has already
        // reached the wire. Keep the decoded FIN in the bounded input slot until
        // previously admitted bytes have been consumed, rather than dropping
        // their authorization context or rejecting a legal crossing FIN.
        if self.pending_input.as_ref().is_some_and(|frame| {
            if frame.header().kind() != FrameKind::StreamFin {
                return false;
            }
            let Ok(id) = StreamId::from_wire(frame.header().stream_id()) else {
                return false;
            };
            self.streams.get(&id).is_some_and(|stream| {
                stream.fin_written && !stream.fin_deferred && !stream.inbound.is_empty()
            })
        }) {
            return Ok(None);
        }
        let Some(frame) = self.pending_input.take() else {
            return Ok(None);
        };
        self.progressed = true;
        let mut wire = Vec::with_capacity(16 + frame.payload().len());
        wire.extend_from_slice(&frame.header().encode());
        wire.extend_from_slice(frame.payload());
        let step = self
            .dispatch
            .push(&wire, now)
            .map_err(|_| BridgeError::Protocol)?;
        if step.consumed() != wire.len() {
            return Err(BridgeError::Protocol);
        }
        let event = step.into_event().ok_or(BridgeError::Protocol)?;
        match event {
            DispatchEvent::OpenAccepted { id, lane } => {
                if !self.allowed(lane) || self.streams.len() >= MAX_STREAMS {
                    self.drop_stream(id)?;
                    let _ = self.dispatch.reset_local(id);
                    let item = Self::out(
                        FrameKind::StreamRst,
                        id.raw(),
                        self.refusal_code.to_be_bytes().to_vec(),
                        Kind::Reset,
                        Some(id),
                    )?;
                    self.enqueue(Class::Transport, item)
                        .map_err(|_| BridgeError::Closed)?;
                    return Ok(Some(Event::Reset {
                        id,
                        code: self.refusal_code,
                    }));
                }
                self.streams.insert(id, Stream {
                    lane,
                    open_written: true,
                    local_fin: false,
                    fin_written: false,
                    fin_deferred: false,
                    remote_fin: false,
                    reserved: 0,
                    inbound: VecDeque::new(),
                });
                Ok(Some(Event::Open { id, lane }))
            }
            DispatchEvent::OpenRejected { id, .. }
            | DispatchEvent::OpenRefused {
                id,
                refusal: Refusal::ConcurrencyLimit,
            } => {
                let item = Self::out(
                    FrameKind::StreamRst,
                    id.raw(),
                    self.refusal_code.to_be_bytes().to_vec(),
                    Kind::Reset,
                    Some(id),
                )?;
                self.enqueue(Class::Transport, item)
                    .map_err(|_| BridgeError::Closed)?;
                Ok(Some(Event::Reset {
                    id,
                    code: self.refusal_code,
                }))
            }
            DispatchEvent::OpenRefused { .. } => Ok(None),
            DispatchEvent::Data(notice) => {
                let id = notice.id();
                let lane = notice.class();
                let s = self.streams.get_mut(&id).ok_or(BridgeError::Protocol)?;
                if s.lane != lane {
                    return Err(BridgeError::Protocol);
                }
                let lease = match self.credit.accept_inbound(lane, &notice) {
                    Ok(lease) => lease,
                    Err(error) => {
                        // Peer violations and local invariant failures both
                        // terminate the generation, but retain the distinction.
                        return Err(if error.is_connection_error() {
                            BridgeError::Credit
                        } else {
                            BridgeError::Protocol
                        });
                    }
                };
                if u64::from(
                    self.credit
                        .inbound_remaining(lane)
                        .map_err(|_| BridgeError::Credit)?,
                ) > self.direction_credit_budget
                {
                    return Err(BridgeError::Credit);
                }
                s.inbound.push_back(Received {
                    bytes: notice.into_payload(),
                    offset: 0,
                    lease,
                });
                self.inbound_frames += 1;
                Ok(Some(Event::DataReady { id }))
            }
            // Refused DATA has already lost its payload. We cannot safely
            // refund an unaccounted lease: terminate the entire generation.
            DispatchEvent::DataRejected { .. } => Err(BridgeError::Authorization),
            DispatchEvent::Fin { id, outcome } => {
                if matches!(outcome, FinOutcome::Ignored) {
                    return Ok(None);
                }
                let s = self.streams.get_mut(&id).ok_or(BridgeError::Protocol)?;
                s.remote_fin = true;
                // If both directions closed, dispatch has removed the policy.
                // A peer FIN with undelivered bytes is therefore fail-closed.
                if matches!(outcome, FinOutcome::Closed) && !s.inbound.is_empty() {
                    return Err(BridgeError::Closed);
                }
                Ok(Some(Event::Fin { id }))
            }
            DispatchEvent::Reset { id, code, outcome } => {
                if matches!(outcome, ResetOutcome::Ignored) {
                    return Ok(None);
                }
                self.drop_stream(id)?;
                Ok(Some(Event::Reset { id, code }))
            }
            DispatchEvent::ConnCredit(credit) => {
                let outcome = self
                    .credit
                    .apply_conn_credit(credit)
                    .map_err(|_| BridgeError::Credit)?;
                if outcome.watermark() > self.credit.outbound_sent(outcome.lane())
                    || (!outcome.is_stale() && outcome.watermark() != credit.released_total())
                    || self.credit.is_poisoned()
                {
                    return Err(BridgeError::Credit);
                }
                Ok(None)
            }
            DispatchEvent::GoAway { .. } => Err(BridgeError::Closed),
            DispatchEvent::Ping(_) | DispatchEvent::Pong(_) => Err(BridgeError::Protocol),
        }
    }

    fn start_output(&mut self, now: MonoTime) -> Result<(), BridgeError> {
        let Some(mut selected) = self.queue.select_next() else {
            return Ok(());
        };
        let item = selected.item();
        if matches!(item.kind, Kind::Open | Kind::Data | Kind::Fin) {
            let id = item.id.ok_or(BridgeError::Protocol)?;
            self.dispatch
                .recheck_outbound(id, now)
                .map_err(|_| BridgeError::Authorization)?;
        }
        if !self
            .io
            .queue_frame(item.header, &item.body)
            .map_err(classify_session_io)?
        {
            return Ok(());
        }
        // SessionIo owns a bounded, retained copy, and permits only one write.
        // The item leaves MuxQueue but remains in this owner's in-flight slot;
        // credit is *not* charged until the lower transport is fully flushed.
        selected.begin_write();
        self.in_flight = Some(selected.commit());
        self.progressed = true;
        Ok(())
    }

    fn settle_output(&mut self) -> Result<(), BridgeError> {
        if self.in_flight.is_none() || !self.io.flush_queued().map_err(classify_session_io)? {
            return Ok(());
        }
        let item = self.in_flight.take().ok_or(BridgeError::Protocol)?;
        self.progressed = true;
        match item.kind {
            Kind::Data => {
                let r = self
                    .reservations
                    .remove(&item.serial)
                    .ok_or(BridgeError::Credit)?;
                // `settle_output` is guaranteed to run while the stream entry
                // still exists (removal goes through `drop_stream`), so the
                // counter decrement below can never underflow or miss.
                self.streams
                    .get_mut(&r.id)
                    .ok_or(BridgeError::Credit)?
                    .reserved -= 1;
                if Some(r.id) != item.id
                    || self.streams.get(&r.id).map(|s| s.lane) != Some(r.value.lane())
                    || usize::try_from(r.value.payload_bytes()).ok() != Some(item.body.len())
                {
                    return Err(BridgeError::Credit);
                }
                let previous = self.credit.outbound_sent(r.value.lane());
                let expected = previous
                    .checked_add(u64::from(r.value.payload_bytes()))
                    .ok_or(BridgeError::Credit)?;
                let actual = self
                    .credit
                    .mark_sent(r.value)
                    .map_err(|_| BridgeError::Credit)?;
                if actual != expected || self.credit.is_poisoned() {
                    return Err(BridgeError::Credit);
                }
            }
            Kind::Open => {
                if let Some(s) = item.id.and_then(|id| self.streams.get_mut(&id)) {
                    s.open_written = true;
                }
            }
            Kind::Fin => {
                let id = item.id.ok_or(BridgeError::Protocol)?;
                let s = self.streams.get(&id).ok_or(BridgeError::Closed)?;
                // Preserve the dispatch policy while admitted inbound data is
                // still buffered; finish the ledger after its last byte is read.
                let deferred = !s.inbound.is_empty();
                let s = self.streams.get_mut(&id).ok_or(BridgeError::Closed)?;
                s.fin_written = true;
                s.fin_deferred = deferred;
                if !deferred {
                    self.dispatch.fin_local(id).ok_or(BridgeError::Protocol)?;
                }
            }
            Kind::Reset | Kind::Credit => {}
        }
        Ok(())
    }

    /// Whether any frame moved since the last call.
    pub(crate) fn take_progress(&mut self) -> bool {
        std::mem::take(&mut self.progressed)
    }

    pub(crate) fn readiness(&self, now: std::time::Instant) -> crate::v4_session_io::Readiness {
        let mut readiness = self.io.readiness(now);
        // If MuxQueue still holds frames to start, keep driving without sleeping:
        // previously readiness only watched socket input when `output` was None,
        // causing the loop to sleep a full IDLE_WAIT (50 ms) while data sat queued.
        let mut queued_items = self.queue.class_len(crate::v4_mux_queue::Class::Transport);
        for lane in Lane::ALL {
            queued_items += self.queue.class_len(crate::v4_mux_queue::Class::Lane(lane));
        }
        if self.in_flight.is_none() && queued_items > 0 {
            readiness.ready = true;
            readiness.write = true;
        }
        readiness.ready |= self.failed || self.pending_input.is_some();
        readiness
    }

    pub(crate) fn wait(&mut self, duration: Duration) -> Result<(), BridgeError> {
        self.live()?;
        self.io.wait(duration).map_err(classify_session_io)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        v4_admission::{AuthEpoch, CapabilitySet, Class as Subject, VerifiedChannel},
        v4_inner_named::{real_tls_tests, session_tls_tests},
    };
    use boreas_proto::v4::open::StreamOpenFields;
    use std::{
        num::{NonZeroU16, NonZeroU64},
        time::Instant,
    };

    #[test]
    fn reconnect_errors_do_not_promote_protocol_failures() {
        use std::io::ErrorKind;
        assert_eq!(
            classify_session_io(SessionIoError::Closed),
            BridgeError::TransportLost
        );
        assert_eq!(
            classify_session_io(SessionIoError::HeartbeatTimeout),
            BridgeError::HeartbeatTimeout
        );
        assert_eq!(
            classify_session_io(SessionIoError::Transport(InnerProgressError::Transport(
                ErrorKind::ConnectionReset
            ))),
            BridgeError::TransportLost
        );
        for kind in [
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::NetworkDown,
        ] {
            assert_eq!(
                classify_session_io(SessionIoError::Transport(InnerProgressError::Transport(kind))),
                BridgeError::TransportLost
            );
        }
        assert_eq!(
            classify_session_io(SessionIoError::Transport(InnerProgressError::Transport(
                ErrorKind::PermissionDenied
            ))),
            BridgeError::Io
        );
        assert_eq!(
            classify_session_io(SessionIoError::Transport(InnerProgressError::RecordLayer)),
            BridgeError::Protocol
        );
        assert_eq!(
            classify_session_io(SessionIoError::Transport(InnerProgressError::OuterProtocol)),
            BridgeError::Protocol
        );
        assert_eq!(
            classify_session_io(SessionIoError::UnexpectedFrame),
            BridgeError::Protocol
        );
        assert_eq!(
            classify_session_io(SessionIoError::Poisoned),
            BridgeError::Io
        );
    }

    fn guard(id: u16, generation: u64) -> AdmissionGuard {
        let channel = VerifiedChannel::from_verified_access(
            Subject::Device {
                node_id: NonZeroU16::new(id).unwrap(),
                generation: NonZeroU64::new(generation).unwrap(),
            },
            AuthEpoch::from_raw(1).unwrap(),
            CapabilitySet::NONE,
            MonoTime::from_millis(100_000),
        )
        .unwrap();
        AdmissionGuard::new(channel)
    }
    fn handoff_fixture() -> (BridgeHandoff, u16) {
        let material = real_tls_tests::material();
        let (edge, core) = real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
        let (edge, core) = session_tls_tests::exchange_pair(edge.unwrap(), core.unwrap());
        let peer = core.peer();
        let target_node = edge.peer().node_id();
        let target = LocalCoreTarget::from_verified(target_node).unwrap();
        let cap = edge
            .hello_limits()
            .max_streams()
            .min(edge.ack_limits().max_streams())
            .min(64) as u8;
        let dispatch = SessionDispatch::new(
            Role::Initiator,
            cap,
            guard(peer.node_id(), peer.identity_generation()),
            target,
        )
        .unwrap();
        let mut io = SessionIo::new(edge, WsKeepaliveInterval::new(1).unwrap()).unwrap();
        io.enable_credit().unwrap();
        let credit = io.take_credit().unwrap();
        (
            BridgeHandoff {
                io,
                dispatch,
                credit,
                pending_credit: [None; LANE_COUNT],
            },
            target_node,
        )
    }

    #[test]
    fn handoff_refusal_keeps_stream_and_watermark_until_it_is_closed() {
        let (mut handoff, target) = handoff_fixture();
        let now = MonoTime::from_millis(10);
        let id = handoff.dispatch.open_local(open(target), now).unwrap();
        assert_eq!(id.raw(), 1);
        let (error, mut handoff) = match SessionBridge::from_handoff(handoff, 1) {
            Ok(_) => panic!("live stream must prevent handoff"),
            Err(result) => result,
        };
        assert_eq!(error, BridgeError::Busy);
        assert_eq!(handoff.dispatch.active_streams(), 1);
        // This test deliberately closes the old stream; production must first
        // settle actual FIN/RST on the wire, never silently reset it.
        assert_eq!(handoff.dispatch.reset_local(id), Some(Lane::Public));
        assert_eq!(handoff.dispatch.next_local_id().unwrap().raw(), 3);
        let bridge = SessionBridge::from_handoff(*handoff, 1).ok().unwrap();
        assert_eq!(bridge.dispatch.next_local_id().unwrap().raw(), 3);
        assert_eq!(bridge.dispatch.active_streams(), 0);
    }

    #[test]
    fn ordinary_output_blocks_handoff_without_losing_io() {
        let (mut handoff, _) = handoff_fixture();
        let header = FrameHeader::new(FrameKind::StreamFin, 1, 0).unwrap();
        assert!(handoff.io.queue_frame(header, &[]).unwrap());
        let (error, handoff) = match SessionBridge::from_handoff(handoff, 1) {
            Ok(_) => panic!("ordinary output must settle first"),
            Err(result) => result,
        };
        assert_eq!(error, BridgeError::Busy);
        assert!(handoff.io.has_untracked_output());
    }

    #[test]
    fn handoff_refuses_partial_dispatch_without_losing_it() {
        let (mut handoff, _) = handoff_fixture();
        let credit = ConnCredit::new(LaneId::new(Lane::Public.code()).unwrap(), 0);
        let mut wire = credit.header().unwrap().encode().to_vec();
        wire.extend_from_slice(&credit.encode());
        assert!(
            handoff
                .dispatch
                .push(&wire[..1], MonoTime::from_millis(10))
                .unwrap()
                .event()
                .is_none()
        );
        let (error, mut handoff) = match SessionBridge::from_handoff(handoff, 1) {
            Ok(_) => panic!("partial decoder must prevent handoff"),
            Err(result) => result,
        };
        assert_eq!(error, BridgeError::Busy);
        let step = handoff
            .dispatch
            .push(&wire[1..], MonoTime::from_millis(10))
            .unwrap();
        match step.into_event().unwrap() {
            DispatchEvent::ConnCredit(update) => {
                handoff.credit.apply_conn_credit(update).unwrap();
            }
            _ => panic!("expected credit"),
        }
        assert!(SessionBridge::from_handoff(*handoff, 1).is_ok());
    }

    #[test]
    fn handoff_keeps_sent_credit_and_accepts_later_ack() {
        let (mut handoff, _) = handoff_fixture();
        let available = handoff.credit.outbound_available(Lane::Public).unwrap();
        let lanes = [Budget::new(LANE_QUEUE_BYTES, LANE_QUEUE_FRAMES); LANE_COUNT];
        let config = QueueConfig::new(
            Budget::new(
                CONTROL_BYTES + LANE_QUEUE_BYTES * LANE_COUNT as u64,
                CONTROL_FRAMES + LANE_QUEUE_FRAMES * LANE_COUNT as u64,
            ),
            Budget::new(CONTROL_BYTES, CONTROL_FRAMES),
            lanes,
            [Budget::new(64 * 1024, 8); LANE_COUNT],
            Budget::new(CONTROL_BYTES, 16),
        )
        .unwrap();
        let mut queue = MuxQueue::new(config);
        let token = handoff
            .credit
            .enqueue_data(&mut queue, Lane::Public, 5, ())
            .unwrap();
        let (error, mut handoff) = match SessionBridge::from_handoff(handoff, 1) {
            Ok(_) => panic!("reservation must prevent handoff"),
            Err(result) => result,
        };
        assert_eq!(error, BridgeError::Busy);
        assert_eq!(handoff.credit.outbound_reserved(Lane::Public), 5);
        let mut selected = queue.select_next().unwrap();
        selected.begin_write();
        selected.commit();
        handoff.credit.mark_sent(token).unwrap();
        let mut bridge = SessionBridge::from_handoff(*handoff, 1).ok().unwrap();
        assert_eq!(bridge.credit.outbound_sent(Lane::Public), 5);
        assert_eq!(
            bridge.credit.outbound_available(Lane::Public).unwrap(),
            available - 5
        );
        let ack = ConnCredit::new(LaneId::new(Lane::Public.code()).unwrap(), 5);
        bridge.credit.apply_conn_credit(ack).unwrap();
        assert_eq!(
            bridge.credit.outbound_available(Lane::Public).unwrap(),
            available
        );
    }

    #[test]
    fn pending_release_and_lease_survive_failed_handoff() {
        use crate::v4_mux_driver::{DriverEvent, MuxDriver};
        let (mut handoff, _) = handoff_fixture();
        let mut mux = MuxDriver::new(Role::Initiator, 4).unwrap();
        let open_body = open(1).encode();
        let mut open_wire = FrameHeader::new(FrameKind::StreamOpen, 2, open_body.len() as u32)
            .unwrap()
            .encode()
            .to_vec();
        open_wire.extend_from_slice(&open_body);
        assert!(matches!(
            mux.push(&open_wire).unwrap().into_event(),
            Some(DriverEvent::Open(_))
        ));
        mux.admit_pending(StreamId::from_wire(2).unwrap(), Lane::Public)
            .unwrap();
        let mut wire = FrameHeader::new(FrameKind::StreamData, 2, 5)
            .unwrap()
            .encode()
            .to_vec();
        wire.extend_from_slice(b"hello");
        let notice = match mux.push(&wire).unwrap().into_event().unwrap() {
            DriverEvent::Data(notice) => notice,
            _ => panic!("expected data"),
        };
        let mut lease = handoff
            .credit
            .accept_inbound(Lane::Public, &notice)
            .unwrap();
        let (error, mut handoff) = match SessionBridge::from_handoff(handoff, 1) {
            Ok(_) => panic!("unreleased lease must prevent handoff"),
            Err(result) => result,
        };
        assert_eq!(error, BridgeError::Busy);
        assert_eq!(lease.remaining(), 5);
        let released = handoff.credit.consume_inbound(&mut lease, 5).unwrap();
        handoff.pending_credit[usize::from(Lane::Public.code() - 1)] = Some(released);
        let bridge = SessionBridge::from_handoff(*handoff, 1).ok().unwrap();
        assert_eq!(bridge.credit.inbound_released(Lane::Public), 5);
        assert_eq!(
            bridge.credit_pending[usize::from(Lane::Public.code() - 1)],
            Some(5)
        );
    }

    #[test]
    fn handoff_rejects_unearned_pending_credit_without_discarding_bundle() {
        let (mut handoff, _) = handoff_fixture();
        handoff.pending_credit[0] = Some(1);
        let (error, mut handoff) = match SessionBridge::from_handoff(handoff, 1) {
            Ok(_) => panic!("unearned release"),
            Err(result) => result,
        };
        assert_eq!(error, BridgeError::Credit);
        assert_eq!(handoff.pending_credit[0], Some(1));
        handoff.pending_credit[0] = None;
        assert!(SessionBridge::from_handoff(*handoff, 1).is_ok());
    }

    #[test]
    fn transferred_ledger_keeps_real_sent_watermark() {
        let limits = LaneLimits::new([4096, 0, 0, 0, 0, 0, 0, 0]);
        let mut credit = IoCredit::new(limits, limits).unwrap();
        let lanes = [Budget::new(LANE_QUEUE_BYTES, LANE_QUEUE_FRAMES); LANE_COUNT];
        let config = QueueConfig::new(
            Budget::new(
                CONTROL_BYTES + LANE_QUEUE_BYTES * LANE_COUNT as u64,
                CONTROL_FRAMES + LANE_QUEUE_FRAMES * LANE_COUNT as u64,
            ),
            Budget::new(CONTROL_BYTES, CONTROL_FRAMES),
            lanes,
            [Budget::new(64 * 1024, 8); LANE_COUNT],
            Budget::new(CONTROL_BYTES, 16),
        )
        .unwrap();
        let mut queue = MuxQueue::new(config);
        let reservation = credit
            .enqueue_data(&mut queue, Lane::Public, 5, ())
            .unwrap();
        assert_eq!(credit.outbound_reserved(Lane::Public), 5);
        let mut selected = queue.select_next().unwrap();
        selected.begin_write();
        let () = selected.commit();
        assert_eq!(credit.mark_sent(reservation).unwrap(), 5);
        let mut moved = credit;
        assert_eq!(moved.outbound_sent(Lane::Public), 5);
        assert_eq!(moved.outbound_available(Lane::Public).unwrap(), 4091);
        let update = ConnCredit::new(LaneId::new(Lane::Public.code()).unwrap(), 5);
        assert!(moved.apply_conn_credit(update).is_ok());
        assert_eq!(moved.outbound_available(Lane::Public).unwrap(), 4096);
        let beyond = ConnCredit::new(LaneId::new(Lane::Public.code()).unwrap(), 6);
        assert!(moved.apply_conn_credit(beyond).is_err());
    }

    #[test]
    fn uninitialized_credit_cannot_follow_a_sent_frame() {
        let material = real_tls_tests::material();
        let (edge, core) = real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
        let (edge, _core) = session_tls_tests::exchange_pair(edge.unwrap(), core.unwrap());
        let mut io = SessionIo::new(edge, WsKeepaliveInterval::new(1).unwrap()).unwrap();
        let header = FrameHeader::new(FrameKind::StreamData, 1, 1).unwrap();
        assert!(io.queue_frame(header, b"x").unwrap());
        assert!(io.enable_credit().is_err());
        assert!(io.take_credit().is_err());
    }

    #[test]
    fn credit_initialization_and_transfer_are_one_shot() {
        let material = real_tls_tests::material();
        let (edge, core) = real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
        let (edge, _core) = session_tls_tests::exchange_pair(edge.unwrap(), core.unwrap());
        let mut io = SessionIo::new(edge, WsKeepaliveInterval::new(1).unwrap()).unwrap();
        let inbound = io.inbound_limits();
        let outbound = io.outbound_limits();
        io.enable_credit().unwrap();
        let credit = io.take_credit().unwrap();
        assert_eq!(
            credit.inbound_remaining(Lane::Public).unwrap(),
            inbound.lanes().ceiling(1).unwrap()
        );
        assert_eq!(
            credit.outbound_available(Lane::Public).unwrap(),
            outbound.lanes().ceiling(1).unwrap()
        );
        assert!(io.take_credit().is_err());
        assert!(io.enable_credit().is_err());
    }

    fn open(target: u16) -> StreamOpen {
        StreamOpen::new(StreamOpenFields {
            class: Lane::Public.code(),
            request_id: 0,
            auth_epoch: 1,
            target_core: target,
            capability: 0,
            address_ref: [0; 16],
            idempotency_key: [0; 16],
        })
    }
    fn exercise(wss: bool) {
        let material = real_tls_tests::material();
        let client = material.edge_client();
        let acceptor = material.core_acceptor();
        let (edge, core) = if wss {
            real_tls_tests::wss_pair(&client, &acceptor)
        } else {
            real_tls_tests::pair(&client, &acceptor)
        };
        let (edge, core) = session_tls_tests::exchange_pair(edge.unwrap(), core.unwrap());
        let peer = core.peer();
        let subject = (peer.node_id(), peer.identity_generation());
        let core_node = edge.peer().node_id();
        let target = LocalCoreTarget::from_verified(core_node).unwrap();
        let interval = WsKeepaliveInterval::new(1).unwrap();
        let mut a =
            SessionBridge::new(edge, guard(subject.0, subject.1), target, interval, 1).unwrap();
        let mut b =
            SessionBridge::new(core, guard(subject.0, subject.1), target, interval, 1).unwrap();
        let now = MonoTime::from_millis(10);
        // Reject before allocation; subsequent OPEN must still be stream 1.
        assert!(a.open(open(core_node.wrapping_add(1)), now).is_err());
        let s1 = a.open(open(core_node), now).unwrap();
        let s2 = a.open(open(core_node), now).unwrap();
        assert_eq!((s1.raw(), s2.raw()), (1, 3));
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut opened = 0;
        while opened < 2 && Instant::now() < deadline {
            a.poll(now).unwrap();
            if matches!(b.poll(now).unwrap(), Some(Event::Open { .. })) {
                opened += 1;
            }
        }
        assert_eq!(opened, 2);
        let mut sent = [false; 4];
        let mut received = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        while received.iter().any(|v| v.len() < 5) && Instant::now() < deadline {
            for (idx, id, payload) in [(0, s1, &b"alpha"[..]), (1, s2, &b"bravo"[..])] {
                if !sent[idx]
                    && let Ok(n) = a.write(id, payload, now)
                {
                    assert_eq!(n, 5);
                    sent[idx] = true;
                }
            }
            for (idx, id, payload) in [(2, s1, &b"gamma"[..]), (3, s2, &b"delta"[..])] {
                if !sent[idx]
                    && let Ok(n) = b.write(id, payload, now)
                {
                    assert_eq!(n, 5);
                    sent[idx] = true;
                }
            }
            a.poll(now).unwrap();
            b.poll(now).unwrap();
            for (idx, id) in [(0, s1), (1, s2)] {
                let mut buf = [0; 2];
                if let Ok(n) = b.read(id, &mut buf, now) {
                    received[idx].extend_from_slice(&buf[..n]);
                }
            }
            for (idx, id) in [(2, s1), (3, s2)] {
                let mut buf = [0; 2];
                if let Ok(n) = a.read(id, &mut buf, now) {
                    received[idx].extend_from_slice(&buf[..n]);
                }
            }
        }
        assert_eq!(received, [
            b"alpha".to_vec(),
            b"bravo".to_vec(),
            b"gamma".to_vec(),
            b"delta".to_vec()
        ]);
        a.finish(s1, now).unwrap();
        b.finish(s1, now).unwrap();
        let mut fin_a = false;
        let mut fin_b = false;
        while !(fin_a && fin_b) && Instant::now() < deadline {
            if matches!(a.poll(now).unwrap(), Some(Event::Fin { id }) if id == s1) {
                fin_a = true;
            }
            if matches!(b.poll(now).unwrap(), Some(Event::Fin { id }) if id == s1) {
                fin_b = true;
            }
        }
        assert!(fin_a && fin_b);
        // Allow both queued FINs to complete before reclaiming their slots.
        let mut reaped_a = false;
        let mut reaped_b = false;
        while !(reaped_a && reaped_b) && Instant::now() < deadline {
            reaped_a |= a.reap(s1);
            reaped_b |= b.reap(s1);
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        assert!(reaped_a && reaped_b);
        b.reset(s2, 42).unwrap();
        let mut reset_seen = false;
        while !reset_seen && Instant::now() < deadline {
            b.poll(now).unwrap();
            reset_seen =
                matches!(a.poll(now).unwrap(), Some(Event::Reset { id, code: 42 }) if id == s2);
        }
        assert!(reset_seen);

        // Local FIN can reach the wire before the opposite DATA/FIN arrives.
        // Retain that FIN until the already admitted DATA has been consumed;
        // otherwise the dispatcher closes its policy while bytes are pending.
        let crossing = a.open(open(core_node), now).unwrap();
        let mut crossing_open = false;
        while !crossing_open && Instant::now() < deadline {
            a.poll(now).unwrap();
            crossing_open =
                matches!(b.poll(now).unwrap(), Some(Event::Open { id, .. }) if id == crossing);
        }
        assert!(crossing_open);
        while !a.streams.get(&crossing).unwrap().open_written && Instant::now() < deadline {
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        a.finish(crossing, now).unwrap();
        let mut peer_saw_fin = false;
        while !peer_saw_fin && Instant::now() < deadline {
            a.poll(now).unwrap();
            peer_saw_fin =
                matches!(b.poll(now).unwrap(), Some(Event::Fin { id }) if id == crossing);
        }
        assert!(peer_saw_fin);
        assert!(a.streams.get(&crossing).unwrap().fin_written);
        assert_eq!(b.write(crossing, b"crossing", now).unwrap(), 8);
        b.finish(crossing, now).unwrap();
        let mut data_ready = false;
        while Instant::now() < deadline {
            if matches!(a.poll(now).unwrap(), Some(Event::DataReady { id }) if id == crossing) {
                data_ready = true;
            }
            b.poll(now).unwrap();
            if data_ready
                && a.streams.get(&crossing).unwrap().fin_written
                && a.pending_input.as_ref().is_some_and(|frame| {
                    frame.header().kind() == FrameKind::StreamFin
                        && frame.header().stream_id() == crossing.raw()
                })
            {
                break;
            }
        }
        assert!(data_ready);
        assert!(
            a.pending_input
                .as_ref()
                .is_some_and(|frame| frame.header().kind() == FrameKind::StreamFin
                    && frame.header().stream_id() == crossing.raw())
        );
        let mut buf = [0; 8];
        assert_eq!(a.read(crossing, &mut buf, now).unwrap(), 8);
        assert_eq!(&buf, b"crossing");
        let mut crossing_fin = false;
        while !crossing_fin && Instant::now() < deadline {
            crossing_fin =
                matches!(a.poll(now).unwrap(), Some(Event::Fin { id }) if id == crossing);
            b.poll(now).unwrap();
        }
        assert!(crossing_fin);

        let s3 = a.open(open(core_node), now).unwrap();
        let mut opened3 = false;
        while Instant::now() < deadline {
            a.poll(now).unwrap();
            if matches!(b.poll(now).unwrap(), Some(Event::Open { id, .. }) if id == s3) {
                opened3 = true;
                break;
            }
        }
        assert!(opened3);
        while !a.streams.get(&s3).unwrap().open_written && Instant::now() < deadline {
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        // Queue data while authorized, then revoke before any write turn.
        // It must not reach the peer or be treated as recoverable backpressure.
        assert_eq!(a.write(s3, b"pending", now).unwrap(), 7);
        a.guard_mut().revoke(MonoTime::from_millis(11));
        assert_eq!(
            a.poll(MonoTime::from_millis(11)).unwrap_err(),
            BridgeError::Authorization
        );
        assert_eq!(
            a.write(s3, b"denied", MonoTime::from_millis(11)),
            Err(BridgeError::Closed)
        );
    }
    #[test]
    fn direct_authenticated_multistream() {
        exercise(false);
    }
    #[test]
    fn wss_authenticated_multistream() {
        exercise(true);
    }

    /// The `reserved` counter must track the actual `reservations` map at
    /// every mutation site: insert in `write`, settle in `settle_output`,
    /// and reset through `drop_stream` (both the in-flight arm and the
    /// not-yet-sent sweep). This is the same map the old global scans read,
    /// so agreement proves the O(1) replacements are exact.
    fn assert_counters_match(bridge: &SessionBridge) {
        for (id, stream) in &bridge.streams {
            let actual = bridge.reservations.values().filter(|r| r.id == *id).count();
            assert_eq!(
                stream.reserved,
                actual,
                "reserved counter drifted for stream {}",
                id.raw()
            );
        }
        for reservation in bridge.reservations.values() {
            assert!(
                bridge.streams.contains_key(&reservation.id),
                "reservation for stream {} outlived its stream entry",
                reservation.id.raw()
            );
        }
    }

    #[test]
    fn reserved_counter_matches_map_across_insert_settle_and_reset() {
        let material = real_tls_tests::material();
        let client = material.edge_client();
        let acceptor = material.core_acceptor();
        let (edge, core) = real_tls_tests::pair(&client, &acceptor);
        let (edge, core) = session_tls_tests::exchange_pair(edge.unwrap(), core.unwrap());
        let peer = core.peer();
        let subject = (peer.node_id(), peer.identity_generation());
        let core_node = edge.peer().node_id();
        let target = LocalCoreTarget::from_verified(core_node).unwrap();
        let interval = WsKeepaliveInterval::new(1).unwrap();
        let mut a =
            SessionBridge::new(edge, guard(subject.0, subject.1), target, interval, 1).unwrap();
        let mut b =
            SessionBridge::new(core, guard(subject.0, subject.1), target, interval, 1).unwrap();
        let now = MonoTime::from_millis(10);
        let s1 = a.open(open(core_node), now).unwrap();
        let s2 = a.open(open(core_node), now).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut opened = 0;
        while opened < 2 && Instant::now() < deadline {
            a.poll(now).unwrap();
            if matches!(b.poll(now).unwrap(), Some(Event::Open { .. })) {
                opened += 1;
            }
        }
        assert_eq!(opened, 2);
        while (!a.streams.get(&s1).unwrap().open_written
            || !a.streams.get(&s2).unwrap().open_written)
            && Instant::now() < deadline
        {
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        assert_counters_match(&a);

        // Insert two reservations on s1, one on s2. Without polling, nothing
        // settles, so the counters must show 2 and 1 exactly.
        assert_eq!(a.write(s1, b"aa", now).unwrap(), 2);
        assert_eq!(a.write(s1, b"bb", now).unwrap(), 2);
        assert_eq!(a.write(s2, b"cc", now).unwrap(), 2);
        assert_eq!(a.streams.get(&s1).unwrap().reserved, 2);
        assert_eq!(a.streams.get(&s2).unwrap().reserved, 1);
        assert_eq!(a.reservations.len(), 3);
        assert!(a.pending_output(s1));
        assert!(a.pending_output(s2));
        assert_counters_match(&a);

        // One poll turn settles at most one DATA frame (the bounded
        // in-flight slot), so the total can drop by at most one here and
        // the per-stream counters must still agree with the map.
        a.poll(now).unwrap();
        assert!(a.reservations.len() >= 2);
        assert_counters_match(&a);
        // Drain the rest; the wire side receiving does not change `a`.
        let mut guard = 0;
        while !a.reservations.is_empty() && guard < MAX_QUEUED_PER_STREAM * 8 {
            a.poll(now).unwrap();
            b.poll(now).unwrap();
            guard += 1;
        }
        assert!(a.reservations.is_empty());
        assert_eq!(a.streams.get(&s1).unwrap().reserved, 0);
        assert_eq!(a.streams.get(&s2).unwrap().reserved, 0);
        // Both OPENs are written and no FIN is pending: settled streams must
        // report no pending output even though a counter field exists.
        assert!(!a.pending_output(s1));
        assert!(!a.pending_output(s2));
        assert_counters_match(&a);

        // Queue one more reservation on s2 and reset before any poll turn:
        // `drop_stream` must sweep the not-yet-sent reservation and return
        // the counter entry to zero (the stream entry itself is removed).
        assert_eq!(a.write(s2, b"dd", now).unwrap(), 2);
        assert_eq!(a.streams.get(&s2).unwrap().reserved, 1);
        assert!(a.pending_output(s2));
        a.reset(s2, 42).unwrap();
        assert!(!a.streams.contains_key(&s2));
        assert_eq!(a.reservations.values().filter(|r| r.id == s2).count(), 0);
        assert!(!a.pending_output(s2));
        assert_counters_match(&a);
    }

    #[test]
    fn reserved_counter_enforces_queued_per_stream_bound() {
        let material = real_tls_tests::material();
        let client = material.edge_client();
        let acceptor = material.core_acceptor();
        let (edge, core) = real_tls_tests::pair(&client, &acceptor);
        let (edge, core) = session_tls_tests::exchange_pair(edge.unwrap(), core.unwrap());
        let peer = core.peer();
        let subject = (peer.node_id(), peer.identity_generation());
        let core_node = edge.peer().node_id();
        let target = LocalCoreTarget::from_verified(core_node).unwrap();
        let interval = WsKeepaliveInterval::new(1).unwrap();
        let mut a =
            SessionBridge::new(edge, guard(subject.0, subject.1), target, interval, 1).unwrap();
        let mut b =
            SessionBridge::new(core, guard(subject.0, subject.1), target, interval, 1).unwrap();
        let now = MonoTime::from_millis(10);
        let s1 = a.open(open(core_node), now).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut opened = false;
        while !opened && Instant::now() < deadline {
            a.poll(now).unwrap();
            opened = matches!(b.poll(now).unwrap(), Some(Event::Open { .. }));
        }
        assert!(opened);
        while !a.streams.get(&s1).unwrap().open_written && Instant::now() < deadline {
            a.poll(now).unwrap();
            b.poll(now).unwrap();
        }
        assert_counters_match(&a);

        // Fill exactly MAX_QUEUED_PER_STREAM reservations without polling.
        for _ in 0..MAX_QUEUED_PER_STREAM {
            assert_eq!(a.write(s1, b"x", now).unwrap(), 1);
        }
        assert_eq!(a.streams.get(&s1).unwrap().reserved, MAX_QUEUED_PER_STREAM);
        assert_eq!(a.reservations.len(), MAX_QUEUED_PER_STREAM);
        // The next reservation must be refused as Busy without touching
        // credits, the queue, or the counter.
        assert_eq!(a.write(s1, b"overflow", now), Err(BridgeError::Busy));
        assert_eq!(a.streams.get(&s1).unwrap().reserved, MAX_QUEUED_PER_STREAM);
        assert_eq!(a.reservations.len(), MAX_QUEUED_PER_STREAM);
        assert!(a.pending_output(s1));
        assert_counters_match(&a);

        // Once no reservation remains, every slot is usable again. One poll
        // turn may settle at most one DATA frame, so the counter can drop by
        // anywhere from one to the full bound across the drain loop; the
        // exact-invariant check is the per-stream count after the drain.
        let mut guard = 0;
        while !a.reservations.is_empty() && guard < MAX_QUEUED_PER_STREAM * 8 {
            a.poll(now).unwrap();
            b.poll(now).unwrap();
            guard += 1;
        }
        assert!(a.reservations.is_empty());
        assert_eq!(a.streams.get(&s1).unwrap().reserved, 0);
        assert_eq!(a.write(s1, b"y", now).unwrap(), 1);
        assert_eq!(a.streams.get(&s1).unwrap().reserved, 1);
        assert_counters_match(&a);
    }

    #[test]
    fn pending_output_reflects_unwritten_open() {
        let (handoff, target_node) = handoff_fixture();
        let mut bridge = SessionBridge::from_handoff(handoff, 1).ok().unwrap();
        let now = MonoTime::from_millis(10);
        let id = bridge.open(open(target_node), now).unwrap();
        // No DATA reservation exists yet; the unwritten OPEN alone must keep
        // pending_output true (this is the `!open_written` arm, independent
        // of the reserved counter).
        assert_eq!(bridge.streams.get(&id).unwrap().reserved, 0);
        assert!(bridge.reservations.is_empty());
        assert!(bridge.pending_output(id));
        // Removing the stream also removes the pending-output signal.
        assert!(!bridge.reap(id));
        bridge.streams.remove(&id);
        assert!(!bridge.pending_output(id));
    }
}
