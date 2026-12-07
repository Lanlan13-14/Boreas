//! Single-owner bridge for an already authenticated named Next session.
//!
//! This is deliberately crate-private: the caller must bind the admission guard
//! to the same verified identity and continuously deliver revocations. BUSINESS
//! bytes here are *ciphertext transport*, not permission to inject IP packets.
//! The packet owner must use a separately verified E2E identity and check current
//! address ownership and the packet ACL on every packet in both directions.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use boreas_proto::next::{Frame, FrameHeader, FrameKind, lane_credit::{ConnCredit, LaneId}, open::StreamOpen};
use crate::{
    next_admission::{AdmissionGuard, MonoTime},
    next_credit::{Lane, LaneLimits, LANE_COUNT},
    next_hello_exchange::VerifiedHelloExchange,
    next_hello_policy::EndpointRole,
    next_io_credit::{InboundLease, IoCredit, OutboundReservation, OutboundWriteState},
    next_mux_queue::{Budget, Class, MuxQueue, QueueConfig},
    next_session_dispatch::{DispatchEvent, SessionDispatch},
    next_session_io::SessionIo,
    next_session_policy::LocalCoreTarget,
    next_stream::{FinOutcome, Refusal, ResetOutcome, Role, StreamId},
    ws::WsKeepaliveInterval,
};

const MAX_INBOUND_FRAMES: usize = 256;
const MAX_DIRECTION_CREDIT: u64 = 128 * 1024;
const MAX_STREAMS: usize = 64;
const MAX_QUEUED_PER_STREAM: usize = 8;
const LANE_QUEUE_FRAMES: u64 = 64;
// Queue byte accounting includes a 16-byte header for every frame.
const LANE_QUEUE_BYTES: u64 = 16 * 1024 + 16 * LANE_QUEUE_FRAMES;
const CONTROL_BYTES: u64 = 16 * 1024;
const CONTROL_FRAMES: u64 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeError {
    Configuration, Io, Protocol, Authorization, Credit, Closed, Busy,
}

#[derive(Debug)]
pub enum Event {
    Open { id: StreamId, lane: Lane },
    DataReady { id: StreamId },
    Fin { id: StreamId },
    Reset { id: StreamId, code: u16 },
}

struct Received { bytes: Vec<u8>, offset: usize, lease: InboundLease }
struct Stream {
    lane: Lane,
    open_written: bool,
    local_fin: bool,
    fin_written: bool,
    fin_deferred: bool,
    remote_fin: bool,
    inbound: VecDeque<Received>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Kind { Open, Data, Fin, Reset, Credit }
struct Out { header: FrameHeader, body: Vec<u8>, kind: Kind, id: Option<StreamId>, serial: u64 }
struct Reservation { id: StreamId, value: OutboundReservation }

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
    granted: u16,
    refusal_code: u16,
    failed: bool,
}

impl SessionBridge {
    /// Consume the actual authenticated HELLO exchange. The caller's guard and
    /// target MUST be derived from and bound to that very exchange; this seam is
    /// not a verifier. `refusal_code` is supplied by the protocol registry owner.
    pub(crate) fn new(exchange: VerifiedHelloExchange, guard: AdmissionGuard,
        target: LocalCoreTarget, keepalive: WsKeepaliveInterval, refusal_code: u16)
        -> Result<Self, BridgeError> {
        let (role, inbound, outbound) = match exchange.local_role() {
            EndpointRole::Edge => (Role::Initiator, exchange.hello_limits(), exchange.ack_limits()),
            EndpointRole::Core => (Role::Responder, exchange.ack_limits(), exchange.hello_limits()),
        };
        let core_node = boreas_pki::node_id(exchange.target_core().core_id(), 1,
            boreas_pki::NodeRole::Core).map_err(|_| BridgeError::Configuration)?;
        if target.node_id() != core_node { return Err(BridgeError::Authorization); }
        // The acceptor can directly bind the admission subject to the verified
        // channel peer. The edge-side local subject must be bound by its caller.
        if role == Role::Responder {
            match guard.class() {
                crate::next_admission::Class::Device { node_id, generation }
                    if node_id.get() == exchange.peer().node_id()
                        && generation.get() == exchange.peer().identity_generation() => {},
                _ => return Err(BridgeError::Authorization),
            }
        }
        let granted = exchange.ack().granted_classes();
        let cap = inbound.max_streams().min(outbound.max_streams()).min(64) as u8;
        let max_out_frame = outbound.max_frame() as usize;
        let out_limits = LaneLimits::new(outbound.lanes().as_array());
        let in_limits = LaneLimits::new(inbound.lanes().as_array());
        if out_limits.total() > MAX_DIRECTION_CREDIT || in_limits.total() > MAX_DIRECTION_CREDIT {
            return Err(BridgeError::Configuration);
        }
        let credit = IoCredit::new(out_limits, in_limits).map_err(|_| BridgeError::Configuration)?;
        let dispatch = SessionDispatch::new(role, cap, guard, target).map_err(|_| BridgeError::Configuration)?;
        let lanes = [Budget::new(LANE_QUEUE_BYTES, LANE_QUEUE_FRAMES); LANE_COUNT];
        let round = [Budget::new(64 * 1024, 8); LANE_COUNT];
        let control = Budget::new(CONTROL_BYTES, CONTROL_FRAMES);
        let config = QueueConfig::new(
            Budget::new(CONTROL_BYTES + LANE_QUEUE_BYTES * LANE_COUNT as u64,
                CONTROL_FRAMES + LANE_QUEUE_FRAMES * LANE_COUNT as u64),
            control, lanes, round, Budget::new(CONTROL_BYTES, 16),
        ).map_err(|_| BridgeError::Configuration)?;
        let io = SessionIo::new(exchange, keepalive).map_err(|_| BridgeError::Io)?;
        Ok(Self { io, dispatch, credit, queue: MuxQueue::new(config), streams: BTreeMap::new(),
            reservations: BTreeMap::new(), in_flight: None, pending_input: None,
            credit_pending: [None; LANE_COUNT], next_serial: 1, inbound_frames: 0, max_out_frame, granted, refusal_code, failed: false })
    }

    pub(crate) fn guard_mut(&mut self) -> &mut AdmissionGuard { self.dispatch.guard_mut() }
    pub(crate) fn lane(&self, id: StreamId) -> Option<Lane> { self.streams.get(&id).map(|s| s.lane) }
    pub(crate) fn pending_output(&self, id: StreamId) -> bool {
        self.reservations.values().any(|r| r.id == id)
            || self.in_flight.as_ref().is_some_and(|item| item.id == Some(id))
            || self.streams.get(&id).is_some_and(|s| !s.open_written || (s.local_fin && !s.fin_written))
    }
    pub(crate) fn live(&self) -> Result<(), BridgeError> { if self.failed { Err(BridgeError::Closed) } else { Ok(()) } }
    fn allowed(&self, lane: Lane) -> bool { self.granted & (1u16 << (lane.code() - 1)) != 0 }
    fn out(kind: FrameKind, id: u32, body: Vec<u8>, tag: Kind, stream: Option<StreamId>) -> Result<Out, BridgeError> {
        let header = FrameHeader::new(kind, id, body.len() as u32).map_err(|_| BridgeError::Protocol)?;
        Ok(Out { header, body, kind: tag, id: stream, serial: 0 })
    }
    fn enqueue(&mut self, class: Class, item: Out) -> Result<(), BridgeError> {
        let size = 16 + item.body.len() as u64;
        self.queue.enqueue(class, size, item).map_err(|_| BridgeError::Busy)
    }

    /// OPEN is authenticated in both directions; a queue failure after local
    /// allocation closes the connection rather than skipping a wire identifier.
    pub(crate) fn open(&mut self, body: StreamOpen, now: MonoTime) -> Result<StreamId, BridgeError> {
        self.live()?;
        let lane = Lane::from_code(body.class()).ok_or(BridgeError::Authorization)?;
        if !self.allowed(lane) { return Err(BridgeError::Authorization); }
        if self.streams.len() >= MAX_STREAMS { return Err(BridgeError::Busy); }
        let id = self.dispatch.open_local(body, now).map_err(|_| BridgeError::Authorization)?;
        let item = Self::out(FrameKind::StreamOpen, id.raw(), body.encode().to_vec(), Kind::Open, Some(id))?;
        if self.enqueue(Class::Transport, item).is_err() { self.failed = true; return Err(BridgeError::Closed); }
        self.streams.insert(id, Stream { lane, open_written: false, local_fin: false, fin_written: false, fin_deferred: false, remote_fin: false, inbound: VecDeque::new() });
        Ok(id)
    }

    /// Accept at most one frame of bytes. A short write is normal backpressure.
    pub(crate) fn write(&mut self, id: StreamId, bytes: &[u8], now: MonoTime) -> Result<usize, BridgeError> {
        self.live()?;
        if bytes.is_empty() { return Ok(0); }
        let s = self.streams.get(&id).ok_or(BridgeError::Closed)?;
        if !s.open_written || s.local_fin { return Err(BridgeError::Busy); }
        let lane = s.lane;
        if self.reservations.values().filter(|r| r.id == id).count() >= MAX_QUEUED_PER_STREAM {
            return Err(BridgeError::Busy);
        }
        if self.dispatch.recheck_outbound(id, now) != Ok(lane) {
            self.failed = true; return Err(BridgeError::Authorization);
        }
        if self.credit.outbound_reserved(lane) > MAX_DIRECTION_CREDIT || self.credit.is_poisoned() {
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
        if n == 0 { return Err(BridgeError::Busy); }
        let serial = self.next_serial;
        let Some(next_serial) = self.next_serial.checked_add(1) else {
            self.failed = true;
            return Err(BridgeError::Closed);
        };
        self.next_serial = next_serial;
        let mut item = Self::out(FrameKind::StreamData, id.raw(), bytes[..n].to_vec(), Kind::Data, Some(id))?;
        item.serial = serial;
        let reservation = match self.credit.enqueue_data(&mut self.queue, lane, n as u32, item) {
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
        self.reservations.insert(serial, Reservation { id, value: reservation });
        Ok(n)
    }

    /// Copy only bytes already admitted and debit their lease exactly once.
    /// The latest cumulative watermark is retained in a bounded per-lane slot
    /// and queued on the next I/O turn; repeated small reads coalesce safely.
    pub(crate) fn read(&mut self, id: StreamId, out: &mut [u8], now: MonoTime) -> Result<usize, BridgeError> {
        self.live()?;
        if out.is_empty() { return Ok(0); }
        let s = self.streams.get_mut(&id).ok_or(BridgeError::Closed)?;
        let Some(front) = s.inbound.front_mut() else { return if s.remote_fin { Ok(0) } else { Err(BridgeError::Busy) }; };
        if self.dispatch.policy().recheck_data(id, now).is_err() { self.failed = true; return Err(BridgeError::Authorization); }
        if front.offset > front.bytes.len() || front.lease.lane() != s.lane
            || usize::try_from(front.lease.accepted()).ok() != Some(front.bytes.len())
            || usize::try_from(front.lease.remaining()).ok() != Some(front.bytes.len() - front.offset)
            || front.lease.is_empty()
        {
            self.failed = true;
            return Err(BridgeError::Credit);
        }
        let n = out.len().min(front.bytes.len() - front.offset);
        let expected = self.credit.inbound_released(s.lane).checked_add(n as u64).ok_or(BridgeError::Credit)?;
        let watermark = match self.credit.consume_inbound(&mut front.lease, n as u32) {
            Ok(watermark) => watermark,
            Err(_) => {
                self.failed = true;
                return Err(BridgeError::Credit);
            }
        };
        if watermark != expected || self.credit.is_poisoned() || (front.offset + n == front.bytes.len()) != front.lease.is_empty() {
            self.failed = true;
            return Err(BridgeError::Credit);
        }
        let lane = s.lane;
        out[..n].copy_from_slice(&front.bytes[front.offset..front.offset + n]);
        front.offset += n;
        if front.offset == front.bytes.len() { s.inbound.pop_front(); self.inbound_frames -= 1; }
        let finish_ledger = s.inbound.is_empty() && s.fin_deferred;
        if finish_ledger { s.fin_deferred = false; }
        if finish_ledger && self.dispatch.fin_local(id).is_none() {
            self.failed = true; return Err(BridgeError::Protocol);
        }
        self.credit_pending[usize::from(lane.code() - 1)] = Some(watermark);
        Ok(n)
    }

    /// FIN is ordered after earlier DATA and refuses new writes immediately.
    pub(crate) fn finish(&mut self, id: StreamId, now: MonoTime) -> Result<(), BridgeError> {
        self.live()?;
        let s = self.streams.get(&id).ok_or(BridgeError::Closed)?;
        if !s.open_written || s.local_fin || !s.inbound.is_empty() { return Err(BridgeError::Busy); }
        let lane = s.lane;
        if self.dispatch.recheck_outbound(id, now).is_err() {
            self.failed = true;
            return Err(BridgeError::Authorization);
        }
        let item = Self::out(FrameKind::StreamFin, id.raw(), Vec::new(), Kind::Fin, Some(id))?;
        self.enqueue(Class::Lane(lane), item)?;
        self.streams.get_mut(&id).ok_or(BridgeError::Closed)?.local_fin = true;
        Ok(())
    }

    /// Remove a fully finished stream only after its accepted input is read.
    /// Returns false while either direction or an in-flight frame is pending.
    pub(crate) fn reap(&mut self, id: StreamId) -> bool {
        let ready = self.streams.get(&id).is_some_and(|s|
            s.local_fin && s.remote_fin && s.fin_written && !s.fin_deferred && s.inbound.is_empty())
            && !self.reservations.values().any(|r| r.id == id)
            && !self.in_flight.as_ref().is_some_and(|x| x.id == Some(id));
        if ready { self.streams.remove(&id); }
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
        let item = Self::out(FrameKind::StreamRst, id.raw(), code.to_be_bytes().to_vec(), Kind::Reset, Some(id))?;
        if self.enqueue(Class::Transport, item).is_err() { self.failed = true; return Err(BridgeError::Closed); }
        Ok(())
    }

    fn drop_stream(&mut self, id: StreamId) -> Result<(), BridgeError> {
        if self.in_flight.as_ref().is_some_and(|out| out.id == Some(id)) {
            // Once queued to SessionIo a frame may have been partially written.
            // Conservatively charge it and poison its credit ledger; never
            // return those bytes as if they had not reached the peer.
            if let Some(out) = self.in_flight.take()
                && out.kind == Kind::Data
                && let Some(reservation) = self.reservations.remove(&out.serial)
            {
                let _ = self.credit.abort_outbound(reservation.value, OutboundWriteState::Started);
            }
            self.failed = true;
            return Err(BridgeError::Closed);
        }
        if let Some(mut stream) = self.streams.remove(&id) {
            let _ = self.dispatch.reset_local(id);
            let _ = self.queue.discard_where(Class::Lane(stream.lane), |item| item.id == Some(id));
            let inflight = self.in_flight.as_ref().map(|x| x.serial).unwrap_or(0);
            let serials: Vec<_> = self.reservations.iter().filter_map(|(&k, r)| (r.id == id && k != inflight).then_some(k)).collect();
            for serial in serials {
                let r = self.reservations.remove(&serial).ok_or(BridgeError::Credit)?;
                self.credit.abort_outbound(r.value, OutboundWriteState::NotStarted).map_err(|_| BridgeError::Credit)?;
            }
            while let Some(mut received) = stream.inbound.pop_front() {
                let watermark = self.credit.discard_inbound(&mut received.lease).map_err(|_| BridgeError::Credit)?;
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
        if result.is_err() { self.failed = true; }
        result
    }

    fn poll_inner(&mut self, now: MonoTime) -> Result<Option<Event>, BridgeError> {
        for lane in Lane::ALL {
            let index = usize::from(lane.code() - 1);
            if let Some(watermark) = self.credit_pending[index] {
                let credit = ConnCredit::new(LaneId::new(lane.code()).ok_or(BridgeError::Protocol)?, watermark);
                let item = Self::out(FrameKind::ConnCredit, 0, credit.encode().to_vec(), Kind::Credit, None)?;
                if self.enqueue(Class::Transport, item).is_ok() { self.credit_pending[index] = None; }
            }
        }
        if let Some(item) = self.in_flight.as_ref()
            && matches!(item.kind, Kind::Data | Kind::Open | Kind::Fin)
        {
            let id = item.id.ok_or(BridgeError::Protocol)?;
            self.dispatch.recheck_outbound(id, now).map_err(|_| BridgeError::Authorization)?;
        }
        self.settle_output()?;
        if self.in_flight.is_none() {
            self.start_output(now)?;
        }
        // poll_frame also advances an outstanding writer; retain at most one
        // decoded frame until that write has settled. A fast peer may send
        // credit before our lower transport reports its final flush.
        if self.pending_input.is_none() {
            self.pending_input = self.io.poll_frame().map_err(|_| BridgeError::Io)?;
        } else {
            let _ = self.io.flush_queued().map_err(|_| BridgeError::Io)?;
        }
        self.settle_output()?;
        if self.in_flight.is_some() { return Ok(None); }
        if self.pending_input.as_ref().is_some_and(|f|
            f.header().kind() == FrameKind::StreamData && self.inbound_frames >= MAX_INBOUND_FRAMES) {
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
        let Some(frame) = self.pending_input.take() else { return Ok(None); };
        let mut wire = Vec::with_capacity(16 + frame.payload().len());
        wire.extend_from_slice(&frame.header().encode());
        wire.extend_from_slice(frame.payload());
        let step = self.dispatch.push(&wire, now).map_err(|_| BridgeError::Protocol)?;
        if step.consumed() != wire.len() { return Err(BridgeError::Protocol); }
        let event = step.into_event().ok_or(BridgeError::Protocol)?;
        match event {
            DispatchEvent::OpenAccepted { id, lane } => {
                if !self.allowed(lane) || self.streams.len() >= MAX_STREAMS {
                    self.drop_stream(id)?;
                    let _ = self.dispatch.reset_local(id);
                    let item = Self::out(FrameKind::StreamRst, id.raw(), self.refusal_code.to_be_bytes().to_vec(), Kind::Reset, Some(id))?;
                    self.enqueue(Class::Transport, item).map_err(|_| BridgeError::Closed)?;
                    return Ok(Some(Event::Reset { id, code: self.refusal_code }));
                }
                self.streams.insert(id, Stream { lane, open_written: true, local_fin: false, fin_written: false, fin_deferred: false, remote_fin: false, inbound: VecDeque::new() });
                Ok(Some(Event::Open { id, lane }))
            }
            DispatchEvent::OpenRejected { id, .. } | DispatchEvent::OpenRefused { id, refusal: Refusal::ConcurrencyLimit } => {
                let item = Self::out(FrameKind::StreamRst, id.raw(), self.refusal_code.to_be_bytes().to_vec(), Kind::Reset, Some(id))?;
                self.enqueue(Class::Transport, item).map_err(|_| BridgeError::Closed)?;
                Ok(Some(Event::Reset { id, code: self.refusal_code }))
            }
            DispatchEvent::OpenRefused { .. } => Ok(None),
            DispatchEvent::Data(notice) => {
                let id = notice.id();
                let lane = notice.class();
                let s = self.streams.get_mut(&id).ok_or(BridgeError::Protocol)?;
                if s.lane != lane { return Err(BridgeError::Protocol); }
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
                if u64::from(self.credit.inbound_remaining(lane).map_err(|_| BridgeError::Credit)?) > MAX_DIRECTION_CREDIT {
                    return Err(BridgeError::Credit);
                }
                s.inbound.push_back(Received { bytes: notice.into_payload(), offset: 0, lease });
                self.inbound_frames += 1;
                Ok(Some(Event::DataReady { id }))
            }
            // Refused DATA has already lost its payload. We cannot safely
            // refund an unaccounted lease: terminate the entire generation.
            DispatchEvent::DataRejected { .. } => Err(BridgeError::Authorization),
            DispatchEvent::Fin { id, outcome } => {
                if matches!(outcome, FinOutcome::Ignored) { return Ok(None); }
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
                if matches!(outcome, ResetOutcome::Ignored) { return Ok(None); }
                self.drop_stream(id)?;
                Ok(Some(Event::Reset { id, code }))
            }
            DispatchEvent::ConnCredit(credit) => {
                let outcome = self.credit.apply_conn_credit(credit).map_err(|_| BridgeError::Credit)?;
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
        let Some(mut selected) = self.queue.select_next() else { return Ok(()); };
        let item = selected.item();
        if matches!(item.kind, Kind::Open | Kind::Data | Kind::Fin) {
            let id = item.id.ok_or(BridgeError::Protocol)?;
            self.dispatch.recheck_outbound(id, now).map_err(|_| BridgeError::Authorization)?;
        }
        if !self.io.queue_frame(item.header, &item.body).map_err(|_| BridgeError::Io)? { return Ok(()); }
        // SessionIo owns a bounded, retained copy, and permits only one write.
        // The item leaves MuxQueue but remains in this owner's in-flight slot;
        // credit is *not* charged until the lower transport is fully flushed.
        selected.begin_write();
        self.in_flight = Some(selected.commit());
        Ok(())
    }

    fn settle_output(&mut self) -> Result<(), BridgeError> {
        if self.in_flight.is_none() || !self.io.flush_queued().map_err(|_| BridgeError::Io)? { return Ok(()); }
        let item = self.in_flight.take().ok_or(BridgeError::Protocol)?;
        match item.kind {
            Kind::Data => {
                let r = self.reservations.remove(&item.serial).ok_or(BridgeError::Credit)?;
                if Some(r.id) != item.id || self.streams.get(&r.id).map(|s| s.lane) != Some(r.value.lane())
                    || usize::try_from(r.value.payload_bytes()).ok() != Some(item.body.len())
                {
                    return Err(BridgeError::Credit);
                }
                let previous = self.credit.outbound_sent(r.value.lane());
                let expected = previous.checked_add(u64::from(r.value.payload_bytes())).ok_or(BridgeError::Credit)?;
                let actual = self.credit.mark_sent(r.value).map_err(|_| BridgeError::Credit)?;
                if actual != expected || self.credit.is_poisoned() { return Err(BridgeError::Credit); }
            }
            Kind::Open => {
                if let Some(s) = item.id.and_then(|id| self.streams.get_mut(&id)) { s.open_written = true; }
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
                if !deferred { self.dispatch.fin_local(id).ok_or(BridgeError::Protocol)?; }
            }
            Kind::Reset | Kind::Credit => {}
        }
        Ok(())
    }

    pub(crate) fn wait(&mut self, duration: Duration) -> Result<(), BridgeError> {
        self.live()?;
        self.io.wait(duration).map_err(|_| BridgeError::Io)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boreas_proto::next::open::StreamOpenFields;
    use crate::{next_admission::{AuthEpoch, CapabilitySet, Class as Subject, VerifiedChannel},
        next_inner_named::{real_tls_tests, session_tls_tests}};
    use std::{num::{NonZeroU16, NonZeroU64}, time::Instant};

    fn guard(id: u16, generation: u64) -> AdmissionGuard {
        let channel = VerifiedChannel::from_verified_access(
            Subject::Device { node_id: NonZeroU16::new(id).unwrap(), generation: NonZeroU64::new(generation).unwrap() },
            AuthEpoch::from_raw(1).unwrap(), CapabilitySet::NONE, MonoTime::from_millis(100_000)).unwrap();
        AdmissionGuard::new(channel)
    }
    fn open(target: u16) -> StreamOpen {
        StreamOpen::new(StreamOpenFields { class: Lane::Public.code(), request_id: 0, auth_epoch: 1,
            target_core: target, capability: 0, address_ref: [0; 16], idempotency_key: [0; 16] })
    }
    fn exercise(wss: bool) {
        let material = real_tls_tests::material();
        let client = material.edge_client();
        let acceptor = material.core_acceptor();
        let (edge, core) = if wss { real_tls_tests::wss_pair(&client, &acceptor) }
            else { real_tls_tests::pair(&client, &acceptor) };
        let (edge, core) = session_tls_tests::exchange_pair(edge.unwrap(), core.unwrap());
        let peer = core.peer();
        let subject = (peer.node_id(), peer.identity_generation());
        let core_node = edge.peer().node_id();
        let target = LocalCoreTarget::from_verified(core_node).unwrap();
        let interval = WsKeepaliveInterval::new(1).unwrap();
        let mut a = SessionBridge::new(edge, guard(subject.0, subject.1), target, interval, 1).unwrap();
        let mut b = SessionBridge::new(core, guard(subject.0, subject.1), target, interval, 1).unwrap();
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
            if matches!(b.poll(now).unwrap(), Some(Event::Open { .. })) { opened += 1; }
        }
        assert_eq!(opened, 2);
        let mut sent = [false; 4];
        let mut received = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        while received.iter().any(|v| v.len() < 5) && Instant::now() < deadline {
            for (idx, id, payload) in [(0, s1, &b"alpha"[..]), (1, s2, &b"bravo"[..])] {
                if !sent[idx] && let Ok(n) = a.write(id, payload, now) { assert_eq!(n, 5); sent[idx] = true; }
            }
            for (idx, id, payload) in [(2, s1, &b"gamma"[..]), (3, s2, &b"delta"[..])] {
                if !sent[idx] && let Ok(n) = b.write(id, payload, now) { assert_eq!(n, 5); sent[idx] = true; }
            }
            a.poll(now).unwrap(); b.poll(now).unwrap();
            for (idx, id) in [(0, s1), (1, s2)] {
                let mut buf = [0; 2];
                if let Ok(n) = b.read(id, &mut buf, now) { received[idx].extend_from_slice(&buf[..n]); }
            }
            for (idx, id) in [(2, s1), (3, s2)] {
                let mut buf = [0; 2];
                if let Ok(n) = a.read(id, &mut buf, now) { received[idx].extend_from_slice(&buf[..n]); }
            }
        }
        assert_eq!(received, [b"alpha".to_vec(), b"bravo".to_vec(), b"gamma".to_vec(), b"delta".to_vec()]);
        a.finish(s1, now).unwrap();
        b.finish(s1, now).unwrap();
        let mut fin_a = false;
        let mut fin_b = false;
        while !(fin_a && fin_b) && Instant::now() < deadline {
            if matches!(a.poll(now).unwrap(), Some(Event::Fin { id }) if id == s1) { fin_a = true; }
            if matches!(b.poll(now).unwrap(), Some(Event::Fin { id }) if id == s1) { fin_b = true; }
        }
        assert!(fin_a && fin_b);
        // Allow both queued FINs to complete before reclaiming their slots.
        let mut reaped_a = false;
        let mut reaped_b = false;
        while !(reaped_a && reaped_b) && Instant::now() < deadline {
            reaped_a |= a.reap(s1);
            reaped_b |= b.reap(s1);
            a.poll(now).unwrap(); b.poll(now).unwrap();
        }
        assert!(reaped_a && reaped_b);
        b.reset(s2, 42).unwrap();
        let mut reset_seen = false;
        while !reset_seen && Instant::now() < deadline {
            b.poll(now).unwrap();
            reset_seen = matches!(a.poll(now).unwrap(), Some(Event::Reset { id, code: 42 }) if id == s2);
        }
        assert!(reset_seen);

        // Local FIN can reach the wire before the opposite DATA/FIN arrives.
        // Retain that FIN until the already admitted DATA has been consumed;
        // otherwise the dispatcher closes its policy while bytes are pending.
        let crossing = a.open(open(core_node), now).unwrap();
        let mut crossing_open = false;
        while !crossing_open && Instant::now() < deadline {
            a.poll(now).unwrap();
            crossing_open = matches!(b.poll(now).unwrap(), Some(Event::Open { id, .. }) if id == crossing);
        }
        assert!(crossing_open);
        while !a.streams.get(&crossing).unwrap().open_written && Instant::now() < deadline {
            a.poll(now).unwrap(); b.poll(now).unwrap();
        }
        a.finish(crossing, now).unwrap();
        let mut peer_saw_fin = false;
        while !peer_saw_fin && Instant::now() < deadline {
            a.poll(now).unwrap();
            peer_saw_fin = matches!(b.poll(now).unwrap(), Some(Event::Fin { id }) if id == crossing);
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
            if data_ready && a.streams.get(&crossing).unwrap().fin_written
                && a.pending_input.as_ref().is_some_and(|frame|
                    frame.header().kind() == FrameKind::StreamFin && frame.header().stream_id() == crossing.raw())
            {
                break;
            }
        }
        assert!(data_ready);
        assert!(a.pending_input.as_ref().is_some_and(|frame|
            frame.header().kind() == FrameKind::StreamFin && frame.header().stream_id() == crossing.raw()));
        let mut buf = [0; 8];
        assert_eq!(a.read(crossing, &mut buf, now).unwrap(), 8);
        assert_eq!(&buf, b"crossing");
        let mut crossing_fin = false;
        while !crossing_fin && Instant::now() < deadline {
            crossing_fin = matches!(a.poll(now).unwrap(), Some(Event::Fin { id }) if id == crossing);
            b.poll(now).unwrap();
        }
        assert!(crossing_fin);

        let s3 = a.open(open(core_node), now).unwrap();
        let mut opened3 = false;
        while Instant::now() < deadline {
            a.poll(now).unwrap();
            if matches!(b.poll(now).unwrap(), Some(Event::Open { id, .. }) if id == s3) { opened3 = true; break; }
        }
        assert!(opened3);
        while !a.streams.get(&s3).unwrap().open_written && Instant::now() < deadline { a.poll(now).unwrap(); b.poll(now).unwrap(); }
        // Queue data while authorized, then revoke before any write turn.
        // It must not reach the peer or be treated as recoverable backpressure.
        assert_eq!(a.write(s3, b"pending", now).unwrap(), 7);
        a.guard_mut().revoke(MonoTime::from_millis(11));
        assert_eq!(a.poll(MonoTime::from_millis(11)).unwrap_err(), BridgeError::Authorization);
        assert_eq!(a.write(s3, b"denied", MonoTime::from_millis(11)), Err(BridgeError::Closed));
    }
    #[test] fn direct_authenticated_multistream() { exercise(false); }
    #[test] fn wss_authenticated_multistream() { exercise(true); }
}
