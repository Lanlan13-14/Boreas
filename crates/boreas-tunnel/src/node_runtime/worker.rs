//! Dedicated, nonblocking E2E packet worker. No worker receives a TUN handle.

use super::dispatch::{DISPATCH_QUANTUM, WorkerPackets};
use crate::{
    e2e::E2eCircuit,
    packet_path::{InboundProgress, PacketPath, PacketPathError, PacketStats},
    resource::Admission,
    socket_cancellation::SocketCancellation,
};
use std::{
    net::TcpStream,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

const IO_BUDGET: Duration = Duration::from_secs(5);
const IDLE_WAIT: Duration = Duration::from_millis(10);
const RECORD_LIMIT: usize = 16_288;

#[derive(Debug)]
pub enum WorkerError {
    Authorization,
    EpochClosed,
    ProgressUnavailable,
    Packet(PacketPathError),
    Io(std::io::ErrorKind),
}
impl From<PacketPathError> for WorkerError {
    fn from(value: PacketPathError) -> Self {
        Self::Packet(value)
    }
}

/// Drive one completed E2E circuit until current authorization is lost, its
/// attachment epoch is fenced, its transport fails, or an authenticated close
/// arrives. The validator must consult current durable authority, not just the
/// handshake's captured expiry. It is called at every bounded packet quantum.
/// The final transport socket (after redirects) stays owned for the full run.
/// Failure cancels the actual transport before PacketPath/circuit drop.
pub fn run_circuit(
    circuit: E2eCircuit<'_>,
    packets: &WorkerPackets,
    socket: &TcpStream,
    cancellation: &SocketCancellation,
    admission: &Admission,
    mtu: usize,
    mut current: impl FnMut() -> bool,
) -> Result<PacketStats, WorkerError> {
    if !current() || !packets.matches_circuit(&circuit) {
        cancellation.cancel();
        return Err(WorkerError::Authorization);
    }
    let mut path = match PacketPath::try_new_over_e2e(packets, circuit, mtu) {
        Ok(path) => path,
        Err(error) => {
            cancellation.cancel();
            return Err(error.into());
        }
    };
    let result = (|| {
        if !path.configure_queued_progress(admission)? {
            return Err(WorkerError::ProgressUnavailable);
        }
        // The production batch appends at most one full MTU beyond its trigger.
        // Saturating subtraction cannot silently enable an oversized MTU.
        let overhead = mtu
            .checked_add(crate::packet_path::FRAME_PREFIX_LEN - 1)
            .ok_or(WorkerError::ProgressUnavailable)?;
        let threshold = RECORD_LIMIT
            .checked_sub(overhead)
            .filter(|n| *n > 0)
            .ok_or(WorkerError::ProgressUnavailable)?;
        let mut output_deadline = None;
        loop {
            packets.drain_wake();
            if packets.is_closed() {
                return Err(WorkerError::EpochClosed);
            }
            if !current() {
                return Err(WorkerError::Authorization);
            }
            path.check_inbound_progress_deadline()?;
            if output_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(WorkerError::Io(std::io::ErrorKind::TimedOut));
            }
            let delivered = packets
                .flush_inbound()
                .map_err(|_| WorkerError::EpochClosed)?;
            let progress = path.progress_transport()?;
            let sent = path.step_outbound_batch(DISPATCH_QUANTUM, threshold)?;
            if path.has_pending_output() {
                output_deadline.get_or_insert_with(|| Instant::now() + IO_BUDGET);
            } else {
                output_deadline = None;
            }
            let mut incoming = 0;
            while incoming < DISPATCH_QUANTUM && !packets.inbound_blocked() {
                if packets.is_closed() {
                    return Err(WorkerError::EpochClosed);
                }
                if !current() {
                    return Err(WorkerError::Authorization);
                }
                match path.step_inbound_progress(IO_BUDGET)? {
                    InboundProgress::Packet(_) => incoming += 1,
                    InboundProgress::Pending => break,
                    InboundProgress::Closed => return Ok(path.stats()),
                }
            }
            let blocked = packets.inbound_blocked();
            if sent == 0
                && incoming == 0
                && !delivered
                && !progress.advanced
                && (blocked || !path.has_progress_input())
            {
                let mut fds = [
                    libc::pollfd {
                        fd: socket.as_raw_fd(),
                        events: (if blocked { 0 } else { libc::POLLIN })
                            | if progress.write { libc::POLLOUT } else { 0 },
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: packets.wake_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                // SAFETY: initialized descriptors borrow the live socket and
                // packet channel wake for this entire poll.
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, IDLE_WAIT.as_millis() as i32) };
                if rc < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::Interrupted {
                        return Err(WorkerError::Io(error.kind()));
                    }
                }
                if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
                    return Err(WorkerError::Io(std::io::ErrorKind::InvalidInput));
                }
            }
        }
    })();
    cancellation.cancel();
    result
}
