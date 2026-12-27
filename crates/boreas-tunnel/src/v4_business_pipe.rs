//! Bounded worker transport for a BUSINESS stream. The session owner remains
//! the only caller of SessionBridge and must pump every active stream fairly.
//! This transports ciphertext only: it does not authorize a packet or a peer.

use crate::{
    v4_admission::MonoTime,
    v4_credit::Lane,
    v4_session_bridge::{BridgeError, SessionBridge},
    v4_stream::StreamId,
};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::{Arc, Condvar, Mutex},
    time::Instant,
};

const CAP: usize = 128 * 1024;
/// One maximal STREAM_DATA payload per direction and turn.
const QUANTUM: usize = 16 * 1024;

struct State {
    to_owner: VecDeque<u8>,
    to_worker: VecDeque<u8>,
    accepted: u64,
    drained: u64,
    flushed: u64,
    closed: bool,
    blocking: bool,
    deadline: Instant,
}
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

/// Owned by a single E2E worker. Its blocking mode exists solely for the
/// existing blocking PQ handshake and has an absolute deadline. After the
/// handshake switch to nonblocking mode before driving packet I/O.
pub struct BusinessPipe {
    shared: Arc<Shared>,
}
/// Read-only liveness fence tied to exactly one BUSINESS stream generation.
#[derive(Clone)]
pub struct SessionFence {
    shared: Arc<Shared>,
}
impl SessionFence {
    pub fn is_closed(&self) -> bool {
        self.shared.state.lock().map_or(true, |s| s.closed)
    }
}
/// Owned by the authenticated session's sole scheduler; never give this or the
/// session to an E2E worker. Dropping either half fences and wakes both halves.
pub struct BusinessPipeOwner {
    shared: Arc<Shared>,
    id: StreamId,
    /// Reused copy buffer of `QUANTUM` ciphertext bytes.
    scratch: Box<[u8]>,
}

impl BusinessPipeOwner {
    pub(crate) fn new(
        session: &SessionBridge,
        id: StreamId,
        deadline: Instant,
    ) -> Result<(Self, BusinessPipe), BridgeError> {
        let now = Instant::now();
        if session.lane(id) != Some(Lane::Business)
            || deadline <= now
            || deadline.saturating_duration_since(now) > std::time::Duration::from_secs(30)
        {
            return Err(BridgeError::Authorization);
        }
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                to_owner: VecDeque::new(),
                to_worker: VecDeque::new(),
                accepted: 0,
                drained: 0,
                flushed: 0,
                closed: false,
                blocking: true,
                deadline,
            }),
            changed: Condvar::new(),
        });
        Ok((
            Self {
                shared: shared.clone(),
                id,
                scratch: vec![0; QUANTUM].into_boxed_slice(),
            },
            BusinessPipe { shared },
        ))
    }
    /// One bounded turn per direction. `poll` the session separately on every
    /// turn, including when one worker is handshaking or blocked. FIN/RST or a
    /// session failure must cause immediate drop of the corresponding owner.
    pub(crate) fn pump(
        &mut self,
        session: &mut SessionBridge,
        now: MonoTime,
    ) -> Result<bool, BridgeError> {
        if session.lane(self.id) != Some(Lane::Business) {
            self.close();
            return Err(BridgeError::Closed);
        }
        let mut state = self.shared.state.lock().map_err(|_| BridgeError::Closed)?;
        if state.closed {
            return Err(BridgeError::Closed);
        }
        if state.blocking && Instant::now() >= state.deadline {
            state.closed = true;
            self.shared.changed.notify_all();
            return Err(BridgeError::Closed);
        }
        let mut progressed = false;
        if !session.pending_output(self.id) && state.flushed != state.drained {
            state.flushed = state.drained;
            progressed = true;
        }
        if !state.to_owner.is_empty() {
            // Copy the bounded window into the same reused quantum used by
            // `session.read` below instead of allocating a Vec per turn.
            // The bytes, the single `session.write` call and the exact drain
            // of the committed `n` are unchanged.
            let bytes = &mut self.scratch;
            let len = state.to_owner.len().min(QUANTUM);
            let (front, back) = state.to_owner.as_slices();
            let first = front.len().min(len);
            bytes[..first].copy_from_slice(&front[..first]);
            if first < len {
                bytes[first..len].copy_from_slice(&back[..len - first]);
            }
            match session.write(self.id, &bytes[..len], now) {
                Ok(n) => {
                    // `n` is bounded by `bytes.len()` and the bridge validated
                    // the exact-window window above; drain precisely it.
                    state.to_owner.drain(..n);
                    state.drained = state
                        .drained
                        .checked_add(n as u64)
                        .ok_or(BridgeError::Closed)?;
                    progressed |= n != 0;
                }
                Err(BridgeError::Busy) => (),
                Err(e) => {
                    state.closed = true;
                    self.shared.changed.notify_all();
                    return Err(e);
                }
            }
        }
        let room = CAP - state.to_worker.len();
        if room != 0 {
            let bytes = &mut self.scratch;
            match session.read(self.id, &mut bytes[..room.min(QUANTUM)], now) {
                Ok(0) => {
                    state.closed = true;
                    self.shared.changed.notify_all();
                    return Err(BridgeError::Closed);
                }
                Ok(n) => {
                    state.to_worker.extend(&bytes[..n]);
                    progressed = true;
                }
                Err(BridgeError::Busy) => (),
                Err(e) => {
                    state.closed = true;
                    self.shared.changed.notify_all();
                    return Err(e);
                }
            }
        }
        if progressed {
            self.shared.changed.notify_all();
        }
        Ok(progressed)
    }
    pub fn close(&self) {
        // Recover poisoned state only to fence and erase queued bytes.
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.to_owner.clear();
        state.to_worker.clear();
        drop(state);
        self.shared.changed.notify_all();
    }
    pub fn is_closed(&self) -> bool {
        self.shared.state.lock().map_or(true, |s| {
            s.closed || (s.blocking && Instant::now() >= s.deadline)
        })
    }
}
impl Drop for BusinessPipeOwner {
    fn drop(&mut self) {
        self.close();
    }
}
impl BusinessPipe {
    pub fn fence(&self) -> SessionFence {
        SessionFence {
            shared: self.shared.clone(),
        }
    }
    pub fn is_closed(&self) -> bool {
        self.shared.state.lock().map_or(true, |s| s.closed)
    }
    /// Only call after a successful, fully authenticated E2E handshake.
    pub fn set_nonblocking(&mut self) -> io::Result<()> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        if state.closed || Instant::now() >= state.deadline {
            state.closed = true;
            self.shared.changed.notify_all();
            return Err(io::ErrorKind::TimedOut.into());
        }
        state.blocking = false;
        self.shared.changed.notify_all();
        Ok(())
    }
    fn close(&self) {
        // Recover poisoned state only to fence and erase queued bytes.
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.to_owner.clear();
        state.to_worker.clear();
        drop(state);
        self.shared.changed.notify_all();
    }
}
impl Drop for BusinessPipe {
    fn drop(&mut self) {
        self.close();
    }
}

impl Read for BusinessPipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut s = self
            .shared
            .state
            .lock()
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        loop {
            if s.closed {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            if s.blocking && Instant::now() >= s.deadline {
                s.closed = true;
                self.shared.changed.notify_all();
                return Err(io::ErrorKind::TimedOut.into());
            }
            if !s.to_worker.is_empty() {
                let n = out.len().min(s.to_worker.len());
                // Bulk-copy the two contiguous VecDeque segments instead of
                // one `pop_front` round-trip per byte; `drain` is O(1) here.
                let (front, back) = s.to_worker.as_slices();
                let first = front.len().min(n);
                out[..first].copy_from_slice(&front[..first]);
                if first < n {
                    out[first..n].copy_from_slice(&back[..n - first]);
                }
                s.to_worker.drain(..n);
                self.shared.changed.notify_all();
                return Ok(n);
            }
            if !s.blocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let timeout = s.deadline.saturating_duration_since(Instant::now());
            s = self
                .shared
                .changed
                .wait_timeout(s, timeout)
                .map_err(|_| io::ErrorKind::BrokenPipe)?
                .0;
        }
    }
}
impl Write for BusinessPipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let mut s = self
            .shared
            .state
            .lock()
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        loop {
            if s.closed {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            if s.blocking && Instant::now() >= s.deadline {
                s.closed = true;
                self.shared.changed.notify_all();
                return Err(io::ErrorKind::TimedOut.into());
            }
            let n = bytes.len().min(CAP - s.to_owner.len());
            if n > 0 {
                s.accepted = s
                    .accepted
                    .checked_add(n as u64)
                    .ok_or(io::ErrorKind::BrokenPipe)?;
                s.to_owner.extend(&bytes[..n]);
                self.shared.changed.notify_all();
                return Ok(n);
            }
            if !s.blocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let timeout = s.deadline.saturating_duration_since(Instant::now());
            s = self
                .shared
                .changed
                .wait_timeout(s, timeout)
                .map_err(|_| io::ErrorKind::BrokenPipe)?
                .0;
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        let mut s = self
            .shared
            .state
            .lock()
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        let target = s.accepted;
        loop {
            if s.closed {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            if s.blocking && Instant::now() >= s.deadline {
                s.closed = true;
                self.shared.changed.notify_all();
                return Err(io::ErrorKind::TimedOut.into());
            }
            if s.flushed >= target {
                return Ok(());
            }
            if !s.blocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let timeout = s.deadline.saturating_duration_since(Instant::now());
            s = self
                .shared
                .changed
                .wait_timeout(s, timeout)
                .map_err(|_| io::ErrorKind::BrokenPipe)?
                .0;
        }
    }
}

#[cfg(test)]
mod close_tests {
    use super::*;

    #[test]
    fn poisoned_owner_lock_is_still_fenced_and_cleared() {
        let shared = Arc::new(Shared {
            state: Mutex::new(State { to_owner: VecDeque::new(), to_worker: VecDeque::new(),
                accepted: 0, drained: 0, flushed: 0, closed: false, blocking: false,
                deadline: Instant::now() + std::time::Duration::from_secs(5) }),
            changed: Condvar::new(),
        });
        let owner = BusinessPipeOwner { shared, id: StreamId::from_wire(1).unwrap(), scratch: vec![0; QUANTUM].into_boxed_slice() };
        {
            let mut state = owner.shared.state.lock().unwrap();
            state.to_owner.extend([1, 2]);
            state.to_worker.extend([3, 4]);
        }
        let shared = Arc::clone(&owner.shared);
        let _ = std::thread::spawn(move || {
            let _guard = shared.state.lock().unwrap();
            panic!("poison lock");
        }).join();
        owner.close();
        let state = match owner.shared.state.lock() { Err(poison) => poison.into_inner(), Ok(_) => panic!("lock should be poisoned") };
        assert!(state.closed);
        assert!(state.to_owner.is_empty());
        assert!(state.to_worker.is_empty());
    }
}
