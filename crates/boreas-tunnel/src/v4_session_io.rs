//! Bounded frame I/O after named inner authentication and HELLO/ACK. The link
//! owner handles reconnect and current authorization; this layer never treats
//! an authenticated frame, Ping, or matching Pong as a stream permission.

#![allow(
    dead_code,
    reason = "native node startup does not call the session owner yet"
)]

use std::time::{Duration, Instant};

use boreas_crypto::NodeRole;
use boreas_proto::v4::{
    Decoder, Frame, FrameError, FrameHeader, FrameKind,
    fixed::{Ping, Pong},
    frame::HEADER_LEN,
    hello::Limits,
};

use crate::{
    v4_direct_heartbeat::{Control, DirectHeartbeat, DirectHeartbeatError},
    v4_endpoint::V4Transport,
    v4_hello_exchange::VerifiedHelloExchange,
    v4_hello_policy::EndpointRole,
    v4_credit::LaneLimits,
    v4_io_credit::IoCredit,
    v4_inner_progress::{InnerProgress, InnerProgressError, ReadOutcome, WaitOutcome},
    v4_stream::Role,
    v4_transport::{SessionRole, WssHeartbeatActivation},
    ws::{WsKeepaliveInterval, heartbeat::HeartbeatError},
};

/// One full TLS record, so a maximal frame takes two reads instead of five.
const READ_CHUNK: usize = 16 * 1024;
const FRAME_IO_BUDGET: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionIoError {
    UnsupportedPeer,
    UnexpectedFrame,
    Frame(FrameError),
    DirectControl(DirectHeartbeatError),
    Transport(InnerProgressError),
    HeartbeatTimeout,
    ReadDeadline,
    WriteDeadline,
    Closed,
    Poisoned,
}

impl From<DirectHeartbeatError> for SessionIoError {
    fn from(error: DirectHeartbeatError) -> Self {
        match error {
            DirectHeartbeatError::Timer(HeartbeatError::Timeout) => Self::HeartbeatTimeout,
            other => Self::DirectControl(other),
        }
    }
}

impl From<InnerProgressError> for SessionIoError {
    fn from(error: InnerProgressError) -> Self {
        match error {
            InnerProgressError::WssHeartbeatTimeout => Self::HeartbeatTimeout,
            InnerProgressError::Closed => Self::Closed,
            other => Self::Transport(other),
        }
    }
}

/// Wait description of one session, for an owner that polls several together.
#[derive(Clone, Copy, Debug)]
pub struct Readiness {
    /// Descriptor to poll; `None` means only a timed wait is possible.
    pub fd: Option<i32>,
    /// Output is queued: also wait for writability.
    pub write: bool,
    /// Input is already buffered above the socket: do not wait at all.
    pub ready: bool,
    /// Earliest protocol timer (heartbeat or I/O deadline).
    pub wake: Option<Instant>,
}

struct Outbound {
    control: Option<Control>,
    deadline: Instant,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DirectControlStats {
    pub(crate) probes_sent: u64,
    pub(crate) echoes_sent: u64,
    pub(crate) echoes_matched: u64,
}

/// Uses one writer for both ordinary frames and Direct connection controls.
/// A queued write is not a transmission; only a completed plaintext write and
/// drained lower transport may start the Direct Pong deadline.
pub(crate) struct SessionIo {
    io: InnerProgress,
    direct: Option<DirectHeartbeat>,
    decoder: Decoder,
    input: Vec<u8>,
    start: usize,
    end: usize,
    read_deadline: Option<Instant>,
    output: Option<Outbound>,
    inbound_max_data: u32,
    outbound_max_data: u32,
    // These are taken from the actual exchange, never synthesized at handoff.
    inbound_limits: Limits,
    outbound_limits: Limits,
    granted_classes: u16,
    local_role: Role,
    target_core_node: u16,
    peer_node: u16,
    peer_generation: u64,
    peer_role: NodeRole,
    peer_core: Option<u8>,
    credit: Option<IoCredit>,
    credit_initialized: bool,
    unaccounted_frame: bool,
    direct_stats: DirectControlStats,
    failed: bool,
}

impl SessionIo {
    pub(crate) fn new(
        exchange: VerifiedHelloExchange,
        local_interval: WsKeepaliveInterval,
    ) -> Result<Self, SessionIoError> {
        let local_role = match exchange.local_role() {
            EndpointRole::Edge => SessionRole::Edge,
            EndpointRole::Core => SessionRole::Core,
        };
        let (inbound_limits, outbound_limits) = if exchange.is_initiator() {
            (exchange.hello_limits(), exchange.ack_limits())
        } else {
            (exchange.ack_limits(), exchange.hello_limits())
        };
        let inbound_max_data = inbound_limits.max_frame();
        let outbound_max_data = outbound_limits.max_frame();
        let granted_classes = exchange.ack().granted_classes();
        let mux_role = if exchange.is_initiator() { Role::Initiator } else { Role::Responder };
        let target_core_node = boreas_pki::node_id(exchange.target_core().core_id(), 1,
            boreas_pki::NodeRole::Core).map_err(|_| SessionIoError::UnsupportedPeer)?;
        let peer_node = exchange.peer().node_id();
        let peer_generation = exchange.peer().identity_generation();
        let authenticated_peer_role = exchange.peer().role();
        let peer_core = exchange.peer().core_id();
        let peer_role = match authenticated_peer_role {
            NodeRole::Edge => SessionRole::Edge,
            NodeRole::Core => SessionRole::Core,
            NodeRole::EnrollmentService => return Err(SessionIoError::UnsupportedPeer),
        };
        let class = exchange.transport_class();
        let activation = match class {
            V4Transport::Direct => None,
            V4Transport::Wss => Some(
                WssHeartbeatActivation::from_verified_roles(local_role, peer_role, local_interval)
                    .map_err(|_| SessionIoError::UnsupportedPeer)?,
            ),
        };
        let mut io = InnerProgress::from_verified_named(exchange.into_named_inner(), activation)?;
        io.enable()?;
        let direct = match class {
            V4Transport::Wss => None,
            V4Transport::Direct => Some(
                DirectHeartbeat::for_roles(local_role, peer_role, local_interval, Instant::now())
                    .map_err(|_| SessionIoError::UnsupportedPeer)?,
            ),
        };
        Ok(Self {
            io,
            direct,
            decoder: Decoder::new(),
            input: vec![0; READ_CHUNK],
            start: 0,
            end: 0,
            read_deadline: None,
            output: None,
            inbound_max_data,
            outbound_max_data,
            inbound_limits,
            outbound_limits,
            granted_classes,
            local_role: mux_role,
            target_core_node,
            peer_node,
            peer_generation,
            peer_role: authenticated_peer_role,
            peer_core,
            credit: None,
            credit_initialized: false,
            unaccounted_frame: false,
            direct_stats: DirectControlStats::default(),
            failed: false,
        })
    }

    /// Install the sole credit ledger from the actual HELLO/ACK ceilings.
    /// Initialization is one-shot, including after a bridge has taken it.
    pub(crate) fn enable_credit(&mut self) -> Result<(), SessionIoError> {
        self.ensure_live()?;
        if self.credit_initialized || self.unaccounted_frame {
            return Err(SessionIoError::Poisoned);
        }
        let outbound = LaneLimits::new(self.outbound_limits.lanes().as_array());
        let inbound = LaneLimits::new(self.inbound_limits.lanes().as_array());
        self.credit = Some(IoCredit::new(outbound, inbound).map_err(|_| SessionIoError::Poisoned)?);
        self.credit_initialized = true;
        Ok(())
    }

    pub(crate) fn take_credit(&mut self) -> Result<IoCredit, SessionIoError> {
        self.ensure_live()?;
        self.credit.take().ok_or(SessionIoError::Poisoned)
    }

    /// A bridge cannot account for an ordinary queued frame whose completion
    /// token is not transferred. Direct heartbeats remain owned by SessionIo.
    pub(crate) fn has_untracked_output(&self) -> bool {
        self.output.as_ref().is_some_and(|out| out.control.is_none())
    }

    /// Sticky evidence that ordinary traffic has crossed this IO. This forbids
    /// late ledger initialization; it does not certify that an external owner
    /// has or has not accounted for an individual frame.
    pub(crate) fn has_unaccounted_frame(&self) -> bool { self.unaccounted_frame }

    pub(crate) fn inbound_limits(&self) -> Limits { self.inbound_limits }
    pub(crate) fn outbound_limits(&self) -> Limits { self.outbound_limits }
    pub(crate) fn granted_classes(&self) -> u16 { self.granted_classes }
    pub(crate) fn local_role(&self) -> Role { self.local_role }
    pub(crate) fn target_core_node(&self) -> u16 { self.target_core_node }
    /// Exporter binding retained from the verified exchange. Must not be logged.
    pub(crate) fn channel_binding(
        &self,
    ) -> Option<&boreas_crypto::backend::v4_channel::ExporterSecret> {
        self.io.channel_binding()
    }
    pub(crate) fn peer_identity(&self) -> (u16, u64) { (self.peer_node, self.peer_generation) }
    pub(crate) fn peer_role(&self) -> NodeRole { self.peer_role }
    pub(crate) fn peer_core(&self) -> Option<u8> { self.peer_core }
    pub(crate) fn is_failed(&self) -> bool { self.failed }
    pub(crate) fn credit_was_taken(&self) -> bool { self.credit_initialized && self.credit.is_none() }

    /// Queue one ordinary frame from the policy owner. A busy writer returns
    /// `false`; control frames have their own bounded slot and priority.
    pub(crate) fn queue_frame(
        &mut self,
        header: FrameHeader,
        body: &[u8],
    ) -> Result<bool, SessionIoError> {
        let result = self.queue_frame_inner(header, body);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn queue_frame_inner(
        &mut self,
        header: FrameHeader,
        body: &[u8],
    ) -> Result<bool, SessionIoError> {
        self.ensure_live()?;
        if !is_post_hello(header.kind())
            || matches!(header.kind(), FrameKind::Ping | FrameKind::Pong)
            || usize::try_from(header.payload_len()) != Ok(body.len())
            || (header.kind() == FrameKind::StreamData
                && header.payload_len() > self.outbound_max_data)
        {
            return Err(SessionIoError::UnexpectedFrame);
        }
        let now = Instant::now();
        self.schedule_control(now)?;
        if self.output.is_some() {
            return Ok(false);
        }
        let mut encoded = Vec::with_capacity(HEADER_LEN + body.len());
        encoded.extend_from_slice(&header.encode());
        encoded.extend_from_slice(body);
        self.queue_encoded(&encoded, None, now)?;
        self.unaccounted_frame = true;
        Ok(true)
    }

    /// Run one I/O turn; returns at most one complete *unadmitted* frame. A
    /// Direct heartbeat never enters the caller's stream dispatcher.
    pub(crate) fn poll_frame(&mut self) -> Result<Option<Frame>, SessionIoError> {
        self.ensure_live()?;
        let result = self.poll_one();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn poll_one(&mut self) -> Result<Option<Frame>, SessionIoError> {
        let now = Instant::now();
        if self.read_deadline.is_some_and(|deadline| now >= deadline) {
            return Err(SessionIoError::ReadDeadline);
        }
        self.schedule_control(now)?;
        self.drive_output(now)?;

        // Decode one whole frame when its bytes are already here; the decoder
        // bounds a frame, so this loop is bounded too.
        let frame = loop {
            if self.start == self.end {
                self.start = 0;
                // An idle read must not reuse the previous chunk on the next turn.
                self.end = 0;
                self.end = match self.io.read_plaintext(&mut self.input, None)? {
                    ReadOutcome::Data(count) => count,
                    ReadOutcome::Idle { .. } => return Ok(None),
                    ReadOutcome::Closed => return Err(SessionIoError::Closed),
                };
            }
            self.read_deadline
                .get_or_insert_with(|| now + FRAME_IO_BUDGET);
            let (frame, consumed) = self
                .decoder
                .push(&self.input[self.start..self.end])
                .map_err(SessionIoError::Frame)?
                .into_parts();
            self.start += consumed;
            if let Some(frame) = frame {
                break frame;
            }
            if consumed == 0 {
                return Ok(None);
            }
        };
        self.read_deadline = None;
        if !matches!(frame.header().kind(), FrameKind::Ping | FrameKind::Pong) {
            self.unaccounted_frame = true;
        }
        match frame.header().kind() {
            FrameKind::Ping => {
                let direct = self
                    .direct
                    .as_mut()
                    .ok_or(SessionIoError::UnexpectedFrame)?;
                direct.receive_ping(
                    Ping::parse_frame(&frame).map_err(|_| SessionIoError::UnexpectedFrame)?,
                )?;
                self.schedule_control(Instant::now())?;
                Ok(None)
            }
            FrameKind::Pong => {
                let direct = self
                    .direct
                    .as_mut()
                    .ok_or(SessionIoError::UnexpectedFrame)?;
                let pong =
                    Pong::parse_frame(&frame).map_err(|_| SessionIoError::UnexpectedFrame)?;
                if direct.receive_pong(pong, Instant::now())? {
                    self.direct_stats.echoes_matched =
                        self.direct_stats.echoes_matched.saturating_add(1);
                }
                Ok(None)
            }
            kind if !is_post_hello(kind) => Err(SessionIoError::UnexpectedFrame),
            FrameKind::StreamData if frame.header().payload_len() > self.inbound_max_data => {
                Err(SessionIoError::UnexpectedFrame)
            }
            _ => Ok(Some(frame)),
        }
    }

    fn schedule_control(&mut self, now: Instant) -> Result<(), SessionIoError> {
        if let Some(direct) = &mut self.direct {
            direct.check_timeout(now)?;
            if self.output.is_none()
                && let Some(frame) = direct.poll_write(now)?
            {
                self.queue_encoded(
                    &frame.encode().map_err(SessionIoError::Frame)?,
                    Some(frame),
                    now,
                )?;
            }
        }
        Ok(())
    }

    fn queue_encoded(
        &mut self,
        bytes: &[u8],
        control: Option<Control>,
        now: Instant,
    ) -> Result<(), SessionIoError> {
        if self.io.queue_plaintext(bytes)? != bytes.len() {
            self.failed = true;
            return Err(SessionIoError::Poisoned);
        }
        self.output = Some(Outbound {
            control,
            deadline: now + FRAME_IO_BUDGET,
        });
        Ok(())
    }

    /// Advance queued output without consuming an inbound application frame.
    pub(crate) fn flush_queued(&mut self) -> Result<bool, SessionIoError> {
        self.ensure_live()?;
        let result = self.drive_output(Instant::now());
        if result.is_err() {
            self.failed = true;
        }
        result?;
        Ok(self.output.is_none())
    }

    fn drive_output(&mut self, now: Instant) -> Result<(), SessionIoError> {
        let Some(outbound) = &self.output else {
            return Ok(());
        };
        if now >= outbound.deadline {
            return Err(SessionIoError::WriteDeadline);
        }
        let result = self.io.flush_plaintext(Some(outbound.deadline))?;
        if let Some(error) = result.failure {
            return Err(error.into());
        }
        if result.ended {
            return Err(SessionIoError::Closed);
        }
        if result.deadline_reached {
            return Err(SessionIoError::WriteDeadline);
        }
        // Drive the lower transport at least once after the final SSL_write.
        // Plaintext acceptance alone is not completion on a queued transport.
        if self.io.retained_len() == 0 {
            let transport = self.io.drive_outer(Some(outbound.deadline))?;
            if transport.flushed && !self.io.needs_write() {
                if let Some(control) = outbound.control {
                    self.direct
                        .as_mut()
                        .ok_or(SessionIoError::Poisoned)?
                        .flushed(control, Instant::now())?;
                    match control {
                        Control::Ping(_) => {
                            self.direct_stats.probes_sent =
                                self.direct_stats.probes_sent.saturating_add(1)
                        }
                        Control::Pong(_) => {
                            self.direct_stats.echoes_sent =
                                self.direct_stats.echoes_sent.saturating_add(1)
                        }
                    }
                }
                self.output = None;
            }
        }
        Ok(())
    }

    pub(crate) fn next_wake(&self, now: Instant) -> Option<Instant> {
        if self.failed {
            return None;
        }
        [
            self.io.next_wake(now),
            self.direct
                .as_ref()
                .and_then(|direct| direct.next_wake(now, self.output.is_none())),
            self.output.as_ref().map(|output| output.deadline),
            self.read_deadline,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(crate) const fn direct_control_stats(&self) -> DirectControlStats {
        self.direct_stats
    }

    pub(crate) fn wss_matched_pongs(&self) -> Option<u64> {
        self.io.wss_matched_pongs()
    }

    pub(crate) fn wait(&mut self, max_wait: Duration) -> Result<WaitOutcome, SessionIoError> {
        self.ensure_live()?;
        if self.start < self.end || self.io.has_buffered_input() || max_wait.is_zero() {
            return Ok(WaitOutcome::Ready);
        }
        let now = Instant::now();
        let wait = self.next_wake(now).map_or(max_wait, |wake| {
            max_wait.min(wake.saturating_duration_since(now))
        });
        if wait.is_zero() {
            return Ok(WaitOutcome::TimedOut);
        }
        Ok(self.io.wait_progress(wait, self.output.is_some())?)
    }

    /// What to poll for before the next turn can do anything new.
    pub(crate) fn readiness(&self, now: Instant) -> Readiness {
        Readiness {
            fd: self.io.readiness_fd(),
            write: self.output.is_some() || self.io.needs_write(),
            ready: self.failed || self.start < self.end || self.io.has_buffered_input(),
            wake: self.next_wake(now),
        }
    }

    fn ensure_live(&self) -> Result<(), SessionIoError> {
        if self.failed {
            Err(SessionIoError::Poisoned)
        } else {
            Ok(())
        }
    }
}

fn is_post_hello(kind: FrameKind) -> bool {
    !matches!(
        kind,
        FrameKind::Hello | FrameKind::HelloAck | FrameKind::Auth | FrameKind::AuthResult
    )
}
