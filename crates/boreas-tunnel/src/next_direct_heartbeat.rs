//! Connection-level heartbeats for authenticated v4 Direct links. This module
//! owns no socket: the link writer flushes a whole control frame before calling
//! `flushed`. A partially written frame is never displaced by a pending reply.

use std::time::Instant;

use boreas_proto::next::{
    FrameError,
    fixed::{Ping, Pong},
};

use crate::{
    next_transport::{HeartbeatDirection, HeartbeatRoleError, SessionRole},
    ws::{
        WsKeepaliveInterval,
        heartbeat::{Heartbeat, HeartbeatError},
    },
};

/// An already classified control frame to route through the existing bounded
/// transport reserve, never through a data lane or a second stream writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Control {
    Ping(Ping),
    Pong(Pong),
}

impl Control {
    pub(crate) fn encode(self) -> Result<[u8; 24], FrameError> {
        let (header, body) = match self {
            Self::Ping(frame) => (frame.header(0)?, frame.encode()),
            Self::Pong(frame) => (frame.header(0)?, frame.encode()),
        };
        let mut bytes = [0; 24];
        bytes[..16].copy_from_slice(&header.encode());
        bytes[16..].copy_from_slice(&body);
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectHeartbeatError {
    Timer(HeartbeatError),
    // Closing rather than allocating another answer is fail-closed. A
    // conforming peer waits for the first reply before sending another Ping.
    ReplyBackpressure,
    InvalidWriteCompletion,
}

impl From<HeartbeatError> for DirectHeartbeatError {
    fn from(error: HeartbeatError) -> Self {
        Self::Timer(error)
    }
}

/// A per-link state created after authentication and discarded on disconnect.
/// `None` is an authorized response-only role, not a configurable zero value.
pub(crate) struct DirectHeartbeat {
    timer: Heartbeat,
    writing: Option<Control>,
    reply: Option<Pong>,
}

impl DirectHeartbeat {
    /// Use the same role rule as WSS, but select the local Direct interval.
    /// The session owner must supply roles already authenticated by the inner
    /// channel; an application frame never decides which side is active.
    pub(crate) fn for_roles(
        local: SessionRole,
        peer: SessionRole,
        interval: WsKeepaliveInterval,
        now: Instant,
    ) -> Result<Self, HeartbeatRoleError> {
        let interval = match local.heartbeat_direction(peer)? {
            HeartbeatDirection::Active => Some(interval),
            HeartbeatDirection::ResponseOnly => None,
        };
        Ok(Self::new(interval, now))
    }

    fn new(interval: Option<WsKeepaliveInterval>, now: Instant) -> Self {
        let mut timer = Heartbeat::new(now);
        let _ = timer.configure(interval, now);
        Self {
            timer,
            writing: None,
            reply: None,
        }
    }

    pub(crate) fn receive_ping(&mut self, ping: Ping) -> Result<(), DirectHeartbeatError> {
        if self.reply.is_some() || matches!(self.writing, Some(Control::Pong(_))) {
            return Err(DirectHeartbeatError::ReplyBackpressure);
        }
        self.reply = Some(Pong::new(ping.value()));
        Ok(())
    }

    pub(crate) fn receive_pong(
        &mut self,
        pong: Pong,
        now: Instant,
    ) -> Result<bool, DirectHeartbeatError> {
        Ok(self.timer.on_pong(now, u64::from_be_bytes(pong.value()))?)
    }

    pub(crate) fn check_timeout(&self, now: Instant) -> Result<(), DirectHeartbeatError> {
        Ok(self.timer.check_timeout(now)?)
    }

    /// Ask when the writer can accept a whole reserved control frame (or resume
    /// the same frame). Never interleave these bytes with another frame.
    pub(crate) fn poll_write(
        &mut self,
        now: Instant,
    ) -> Result<Option<Control>, DirectHeartbeatError> {
        self.check_timeout(now)?;
        if self.writing.is_none() {
            self.writing = match self.reply.take() {
                Some(reply) => Some(Control::Pong(reply)),
                None => self
                    .timer
                    .poll_ping(now)?
                    .map(|sequence| Control::Ping(Ping::new(sequence.to_be_bytes()))),
            };
        }
        Ok(self.writing)
    }

    pub(crate) fn flushed(
        &mut self,
        frame: Control,
        now: Instant,
    ) -> Result<(), DirectHeartbeatError> {
        if self.writing != Some(frame) {
            return Err(DirectHeartbeatError::InvalidWriteCompletion);
        }
        self.writing = None;
        if let Control::Ping(ping) = frame {
            self.timer
                .on_ping_flushed(now, u64::from_be_bytes(ping.value()));
        }
        Ok(())
    }

    /// Timer wakeup is separate from the writer's normal readiness. The owner
    /// must check timeout on wakeups even while an output frame is blocked.
    pub(crate) fn next_wake(&self, now: Instant, writer_available: bool) -> Option<Instant> {
        if !writer_available {
            // An outstanding echo deadline still matters during a blocked Pong.
            return self.timer.awaiting_deadline();
        }
        if self.writing.is_some() || self.reply.is_some() {
            return Some(now);
        }
        self.timer.next_wake(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn local_probe_is_timed_only_after_flush_and_wrong_echo_does_not_count() {
        let start = Instant::now();
        let mut owner = DirectHeartbeat::new(Some(WsKeepaliveInterval::default()), start);
        assert_eq!(owner.next_wake(start, true), Some(start + secs(120)));
        assert_eq!(owner.poll_write(start + secs(119)), Ok(None));
        let flush = start + secs(170);
        let Some(Control::Ping(probe)) = owner.poll_write(start + secs(120)).unwrap() else {
            panic!("expected local Ping");
        };
        let frame = Control::Ping(probe);
        assert_eq!(owner.poll_write(flush), Ok(Some(frame)));
        assert_eq!(owner.next_wake(flush, false), None);
        assert_eq!(
            owner.receive_pong(Pong::new(probe.value()), flush),
            Ok(false)
        );
        owner.flushed(frame, flush).unwrap();
        assert_eq!(owner.next_wake(flush, false), Some(flush + secs(30)));
        assert_eq!(owner.receive_pong(Pong::new([0xAA; 8]), flush), Ok(false));
        assert_eq!(owner.check_timeout(flush + secs(29)), Ok(()));
        assert_eq!(
            owner.check_timeout(flush + secs(30)),
            Err(DirectHeartbeatError::Timer(HeartbeatError::Timeout))
        );
        assert_eq!(
            owner.receive_pong(Pong::new(probe.value()), flush + secs(30)),
            Err(DirectHeartbeatError::Timer(HeartbeatError::Timeout))
        );
    }

    #[test]
    fn response_only_does_not_start_a_timer_and_replies_in_kind() {
        let start = Instant::now();
        let mut owner = DirectHeartbeat::for_roles(
            SessionRole::Core,
            SessionRole::Edge,
            WsKeepaliveInterval::new(1).unwrap(),
            start,
        )
        .unwrap();
        let later = start + secs(86_400);
        assert_eq!(owner.poll_write(later), Ok(None));
        let ping = Ping::new(*b"echo me!");
        owner.receive_ping(ping).unwrap();
        assert_eq!(owner.next_wake(later, true), Some(later));
        assert_eq!(owner.next_wake(later, false), None);
        let reply = Control::Pong(Pong::new(ping.value()));
        assert_eq!(owner.poll_write(later), Ok(Some(reply)));
        let bytes = reply.encode().unwrap();
        assert_eq!(bytes[5], 0x0D);
        assert_eq!(&bytes[16..], b"echo me!");
        assert_eq!(
            owner.receive_ping(ping),
            Err(DirectHeartbeatError::ReplyBackpressure)
        );
        owner.flushed(reply, later).unwrap();
        assert_eq!(owner.poll_write(later), Ok(None));
        assert_eq!(owner.next_wake(later, true), None);
    }

    #[test]
    fn two_core_schedules_are_independent_and_a_new_session_restarts_the_timer() {
        let start = Instant::now();
        let core = |seconds| {
            DirectHeartbeat::for_roles(
                SessionRole::Core,
                SessionRole::Core,
                WsKeepaliveInterval::new(seconds).unwrap(),
                start,
            )
            .unwrap()
        };
        let mut fast = core(30);
        let mut slow = core(300);
        let time = start + secs(30);
        let Some(Control::Ping(ping)) = fast.poll_write(time).unwrap() else {
            panic!("expected probe from fast side");
        };
        fast.flushed(Control::Ping(ping), time).unwrap();
        slow.receive_ping(ping).unwrap();
        let Some(Control::Pong(pong)) = slow.poll_write(time).unwrap() else {
            panic!("expected echo from slow side");
        };
        slow.flushed(Control::Pong(pong), time).unwrap();
        assert_eq!(fast.receive_pong(pong, time), Ok(true));
        assert_eq!(fast.next_wake(time, true), Some(start + secs(60)));
        assert_eq!(slow.next_wake(time, true), Some(start + secs(300)));
        let restart = start + secs(400);
        let mut fresh = DirectHeartbeat::new(Some(WsKeepaliveInterval::new(30).unwrap()), restart);
        assert_eq!(fresh.receive_pong(pong, restart), Ok(false));
        assert_eq!(fresh.next_wake(restart, true), Some(restart + secs(30)));
    }
}
