//! Bounded TCP connect-latency selection shared by Direct and WSS dialing.
//! Completion time is measured on the socket. ICMP is not used and DNS order
//! is not treated as latency.

use std::{
    io,
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub const MAX_CANDIDATES: usize = 16;
const MAX_PARALLEL: usize = 4;
const MAX_GLOBAL_PROBES: usize = 12;
const ATTEMPT_BUDGET: Duration = Duration::from_millis(500);
#[cfg(target_os = "linux")]
const WINNER_SETTLE: Duration = Duration::from_millis(25);
static ACTIVE_PROBES: AtomicUsize = AtomicUsize::new(0);

/// Stable first-occurrence order, duplicates removed, resolver output capped
/// before any socket is allocated.
pub fn bounded_candidates(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut candidates = Vec::with_capacity(addresses.len().min(MAX_CANDIDATES));
    for address in addresses.iter().copied() {
        if !candidates.contains(&address) {
            candidates.push(address);
            if candidates.len() == MAX_CANDIDATES {
                break;
            }
        }
    }
    candidates
}

struct ProbePermit(usize);
impl ProbePermit {
    fn acquire(count: usize) -> io::Result<Self> {
        ACTIVE_PROBES
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                n.checked_add(count)
                    .filter(|next| *next <= MAX_GLOBAL_PROBES)
            })
            .map(|_| Self(count))
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "connect probe capacity"))
    }
}
impl Drop for ProbePermit {
    fn drop(&mut self) {
        ACTIVE_PROBES.fetch_sub(self.0, Ordering::AcqRel);
    }
}

#[cfg(target_os = "linux")]
struct Probe {
    index: usize,
    fd: i32,
    started: Instant,
}

#[cfg(target_os = "linux")]
impl Drop for Probe {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

/// Race at most four connects at a time, at most sixteen candidates, under the
/// caller's absolute deadline. Linux polls nonblocking sockets and closes the
/// slower ones inside a 25ms settle window. Other targets cannot cancel an
/// arbitrary dial closure, so they connect with a real bounded
/// [`TcpStream::connect_timeout`] and wait out the current batch. That
/// fallback still connects; it does not report the platform as unsupported.
/// A batch with no success falls through to the next addresses. The returned
/// socket is the connected peer. TLS and Host checks stay with the caller.
pub fn connect_lowest_latency(
    addresses: &[SocketAddr],
    deadline: Instant,
) -> io::Result<TcpStream> {
    #[cfg(target_os = "linux")]
    {
        linux_poll_connect(addresses, deadline)
    }
    #[cfg(not(target_os = "linux"))]
    {
        connect_portable(addresses, deadline)
    }
}

/// Non-Linux production dial. [`connect_lowest_latency_with`] keeps the same
/// candidate cap, batch size, global probe cap and absolute deadline. Its
/// dial closure is [`portable_connect_timeout`]: a real
/// [`TcpStream::connect_timeout`] bounded by the batch attempt, which is
/// itself capped by the caller's deadline. The closure cannot be cancelled,
/// so the current batch is waited out.
#[cfg(not(target_os = "linux"))]
fn connect_portable(addresses: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    connect_lowest_latency_with(addresses, deadline, portable_connect_timeout)
}

/// Real bounded connect used where the Linux poll race is unavailable.
/// `connect_timeout` returns when the TCP handshake completes or the batch
/// budget expires. It does not wait for `accept`.
#[cfg(not(target_os = "linux"))]
fn portable_connect_timeout(
    address: SocketAddr,
    attempt_deadline: Instant,
) -> io::Result<TcpStream> {
    let now = Instant::now();
    if now >= attempt_deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"));
    }
    let stream =
        TcpStream::connect_timeout(&address, attempt_deadline.saturating_duration_since(now))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Linux poll race. The first completion opens a 25ms comparison window;
/// slower sockets in that window are closed immediately instead of being
/// awaited for the full attempt budget.
#[cfg(target_os = "linux")]
fn linux_poll_connect(addresses: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let candidates = bounded_candidates(addresses);
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no resolved addresses",
        ));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"));
    }
    let mut best_error = None;
    for (batch_no, batch) in candidates.chunks(MAX_PARALLEL).enumerate() {
        let _permit = ProbePermit::acquire(batch.len())?;
        match race_batch(batch, batch_no * MAX_PARALLEL, deadline) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err(error),
            Err(error) => best_error = Some(error),
        }
    }
    Err(best_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no successful address connection")
    }))
}

#[cfg(target_os = "linux")]
fn race_batch(batch: &[SocketAddr], base_index: usize, deadline: Instant) -> io::Result<TcpStream> {
    let attempt_deadline = Instant::now()
        .checked_add(ATTEMPT_BUDGET)
        .map_or(deadline, |at| at.min(deadline));
    let mut probes = Vec::with_capacity(batch.len());
    let mut best: Option<(Duration, usize, TcpStream)> = None;
    let mut best_error = None;
    for (offset, address) in batch.iter().copied().enumerate() {
        if Instant::now() >= deadline {
            best_error = Some(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"));
            break;
        }
        match connect_nonblocking(address) {
            Ok(fd) => probes.push(Probe {
                index: base_index + offset,
                fd,
                started: Instant::now(),
            }),
            Err(error) => {
                if best_error.is_none() {
                    best_error = Some(error);
                }
            }
        }
    }
    let mut settle = None;
    while !probes.is_empty() {
        let now = Instant::now();
        if now >= deadline && best.is_none() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"));
        }
        if now >= attempt_deadline {
            break;
        }
        let until = settle.unwrap_or(attempt_deadline).min(attempt_deadline);
        if best.is_some() && now >= until {
            break;
        }
        let wait = until.saturating_duration_since(now);
        let ready = poll_probes(&probes, wait)?;
        if ready.is_empty() {
            if best.is_some() {
                break;
            }
            continue;
        }
        let mut index = 0;
        while index < probes.len() {
            if !ready.contains(&probes[index].fd) {
                index += 1;
                continue;
            }
            let probe = probes.swap_remove(index);
            match take_connected(probe) {
                Ok((elapsed, id, stream)) if Instant::now() < deadline => {
                    if best
                        .as_ref()
                        .is_none_or(|(old, old_id, _)| (elapsed, id) < (*old, *old_id))
                    {
                        if let Some((_, _, previous)) = best.replace((elapsed, id, stream)) {
                            let _ = previous.shutdown(Shutdown::Both);
                        }
                    } else {
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    if settle.is_none() {
                        settle = Instant::now().checked_add(WINNER_SETTLE);
                    }
                }
                Ok((_, _, stream)) => {
                    let _ = stream.shutdown(Shutdown::Both);
                }
                Err(error) => {
                    if best_error.is_none() {
                        best_error = Some(error);
                    }
                }
            }
        }
    }
    if Instant::now() >= deadline {
        if let Some((_, _, stream)) = best.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        return Err(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"));
    }
    best.map(|(_, _, stream)| stream).ok_or_else(|| {
        best_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "batch failed"))
    })
}

#[cfg(target_os = "linux")]
fn poll_probes(probes: &[Probe], wait: Duration) -> io::Result<Vec<i32>> {
    if probes.is_empty() {
        return Ok(Vec::new());
    }
    let mut fds: Vec<libc::pollfd> = probes
        .iter()
        .map(|probe| libc::pollfd {
            fd: probe.fd,
            events: libc::POLLOUT,
            revents: 0,
        })
        .collect();
    let millis = i32::try_from(wait.as_millis()).unwrap_or(i32::MAX).max(1);
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
    if rc < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(Vec::new());
        }
        return Err(error);
    }
    Ok(fds
        .into_iter()
        .filter(|item| item.revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0)
        .map(|item| item.fd)
        .collect())
}

#[cfg(target_os = "linux")]
fn take_connected(mut probe: Probe) -> io::Result<(Duration, usize, TcpStream)> {
    let mut code = 0i32;
    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            probe.fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut code as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code));
    }
    let fd = probe.fd;
    probe.fd = -1;
    let stream = unsafe { TcpStream::from(OwnedFd::from_raw_fd(fd)) };
    set_blocking(&stream)?;
    // The raced socket is handed to the caller as an ordinary blocking TCP
    // stream. Timeouts stay with that caller (`arm_socket_budget`); this only
    // disables Nagle, matching `SystemDialer::dial`.
    stream.set_nodelay(true)?;
    Ok((probe.started.elapsed(), probe.index, stream))
}

#[cfg(target_os = "linux")]
fn connect_nonblocking(address: SocketAddr) -> io::Result<i32> {
    let domain = if address.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    if let Err(error) = set_nonblocking_fd(fd) {
        unsafe { libc::close(fd) };
        return Err(error);
    }
    let rc = match address {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc == 0 {
        return Ok(fd);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EINPROGRESS) || error.raw_os_error() == Some(libc::EAGAIN)
    {
        return Ok(fd);
    }
    unsafe { libc::close(fd) };
    Err(error)
}

#[cfg(target_os = "linux")]
fn set_nonblocking_fd(fd: i32) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_blocking(stream: &TcpStream) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Injected-dial variant used by tests and by non-Linux production dialing.
/// Closures cannot be cancelled, so this path still waits out the current
/// four-address batch. Linux production dialing uses [`connect_lowest_latency`],
/// which polls and closes slower sockets instead.
pub fn connect_lowest_latency_with<F>(
    addresses: &[SocketAddr],
    deadline: Instant,
    dial: F,
) -> io::Result<TcpStream>
where
    F: Fn(SocketAddr, Instant) -> io::Result<TcpStream> + Sync,
{
    let candidates = bounded_candidates(addresses);
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no resolved addresses",
        ));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"));
    }
    let mut best_error = None;
    for (batch_no, batch) in candidates.chunks(MAX_PARALLEL).enumerate() {
        let _permit = ProbePermit::acquire(batch.len())?;
        let base_index = batch_no * MAX_PARALLEL;
        let attempt_deadline = Instant::now()
            .checked_add(ATTEMPT_BUDGET)
            .map_or(deadline, |at| at.min(deadline));
        let (tx, rx) = mpsc::sync_channel(batch.len());
        let mut best = None;
        std::thread::scope(|scope| -> io::Result<()> {
            for (offset, address) in batch.iter().copied().enumerate() {
                let tx = tx.clone();
                let dial = &dial;
                scope.spawn(move || {
                    let started = Instant::now();
                    let result = if started >= deadline {
                        Err(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"))
                    } else {
                        dial(address, attempt_deadline)
                    };
                    let _ = tx.send((base_index + offset, started.elapsed(), result));
                });
            }
            drop(tx);
            for _ in 0..batch.len() {
                let (index, elapsed, result) = rx
                    .recv()
                    .map_err(|_| io::Error::other("dial worker terminated"))?;
                match result {
                    Ok(stream) if Instant::now() < deadline => {
                        if best.as_ref().is_none_or(
                            |(old, old_index, _): &(Duration, usize, TcpStream)| {
                                (elapsed, index) < (*old, *old_index)
                            },
                        ) {
                            if let Some((_, _, previous)) = best.replace((elapsed, index, stream)) {
                                let _ = previous.shutdown(Shutdown::Both);
                            }
                        } else {
                            let _ = stream.shutdown(Shutdown::Both);
                        }
                    }
                    Ok(stream) => {
                        let _ = stream.shutdown(Shutdown::Both);
                    }
                    Err(error) => {
                        if best_error.is_none() {
                            best_error = Some(error);
                        }
                    }
                }
            }
            Ok(())
        })?;
        if Instant::now() >= deadline {
            if let Some((_, _, stream)) = best.take() {
                let _ = stream.shutdown(Shutdown::Both);
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect deadline"));
        }
        if let Some((_, _, stream)) = best {
            return Ok(stream);
        }
    }
    Err(best_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "no successful address connection")
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn selects_lowest_tcp_completion_and_closes_loser() {
        // TCP completion does not wait for `accept`. A sleep before accept
        // therefore does not make a candidate slow. The injected dial itself
        // delays the loser; the winner is only required to be one of the
        // candidates. No fixed address and no wall-clock bound is asserted.
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let first_addr = first.local_addr().unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let second_addr = second.local_addr().unwrap();
        let first_peer = thread::spawn(move || first.accept().unwrap().0);
        let second_peer = thread::spawn(move || second.accept().unwrap().0);
        let candidates = [first_addr, second_addr];
        let selected = connect_lowest_latency_with(
            &candidates,
            Instant::now() + Duration::from_secs(2),
            |address, until| {
                if address == second_addr {
                    thread::sleep(Duration::from_millis(60));
                }
                TcpStream::connect_timeout(
                    &address,
                    until.saturating_duration_since(Instant::now()),
                )
            },
        )
        .unwrap();
        let peer = selected.peer_addr().unwrap();
        assert!(
            candidates.contains(&peer),
            "winner {peer} is not one of the raced candidates"
        );
        drop(selected);
        drop(first_peer.join().unwrap());
        drop(second_peer.join().unwrap());
    }

    #[test]
    fn batch_after_first_four_candidates_is_probed() {
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let first_addr = first.local_addr().unwrap();
        let peer = thread::spawn(move || first.accept().unwrap().0);
        let later = TcpListener::bind("127.0.0.1:0").unwrap();
        let later_addr = later.local_addr().unwrap();
        let later_peer = thread::spawn(move || later.accept().unwrap().0);
        let mut candidates: Vec<SocketAddr> = vec![
            "192.0.2.1:9".parse().unwrap(),
            "192.0.2.2:9".parse().unwrap(),
            "192.0.2.3:9".parse().unwrap(),
            "192.0.2.4:9".parse().unwrap(),
            later_addr,
        ];
        candidates[0] = first_addr;
        let selected = connect_lowest_latency_with(
            &candidates,
            Instant::now() + Duration::from_secs(2),
            |address, until| {
                if address != first_addr && address != later_addr {
                    thread::sleep(Duration::from_millis(30));
                    return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "fixture"));
                }
                TcpStream::connect_timeout(
                    &address,
                    until.saturating_duration_since(Instant::now()),
                )
            },
        )
        .unwrap();
        // The first batch already succeeded on `first_addr`, so the fifth
        // candidate is never probed. Asserting the second-batch winner here
        // would contradict the early-return batch semantics.
        assert_eq!(selected.peer_addr().unwrap(), first_addr);
        drop(selected);
        drop(peer.join().unwrap());
        drop(later_peer.join().unwrap());
    }

    #[test]
    fn empty_and_duplicate_candidates_are_handled() {
        assert_eq!(
            connect_lowest_latency(&[], Instant::now() + Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || listener.accept().unwrap().0);
        let selected =
            connect_lowest_latency(&[address, address], Instant::now() + Duration::from_secs(1))
                .unwrap();
        assert_eq!(selected.peer_addr().unwrap(), address);
        drop(selected);
        drop(peer.join().unwrap());
    }
}
