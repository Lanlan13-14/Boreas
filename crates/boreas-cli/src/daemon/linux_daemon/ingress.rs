//! Bounded unauthenticated ingress. Peer handshake failures close only that
//! socket; policy/status failures still stop the verified service.
use super::*;
use boreas_tunnel::{AcceptedSession, OuterTlsAcceptor};

const MAX_PENDING: usize = 4;

struct Pending {
    cancel: Option<TcpStream>,
    fd: i32,
    worker: Option<thread::JoinHandle<Result<AcceptedSession, TunnelError>>>,
}
impl Drop for Pending {
    fn drop(&mut self) {
        // Interrupt blocked TLS/WS/PQ I/O before joining, including a successful
        // but unselected peer whose value would otherwise be dropped in join.
        if let Some(cancel) = &self.cancel {
            let _ = cancel.shutdown(std::net::Shutdown::Both);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn peer_rejection(error: &TunnelError) -> bool {
    match error {
        TunnelError::Entropy
        | TunnelError::Unsupported(_)
        | TunnelError::Admission(
            boreas_tunnel::resource::AdmissionError::Poisoned
            | boreas_tunnel::resource::AdmissionError::Overflow,
        ) => false,
        TunnelError::Io(kind) => matches!(
            kind,
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::InvalidData
                | std::io::ErrorKind::NotConnected
        ),
        TunnelError::Ws(
            boreas_tunnel::ws::WsError::Entropy | boreas_tunnel::ws::WsError::Poisoned,
        ) => false,
        TunnelError::InnerTls(reason) => matches!(
            *reason,
            "outer accept" | "outer accept reset" | "outer tls timeout" | "pq-wg handshake"
        ),
        TunnelError::Policy(_) => false,
        _ => true,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn accept_peer(
    listener: &TcpListener,
    server: Arc<LinkServer>,
    outer: Option<Arc<dyn OuterTlsAcceptor>>,
    policy: SessionPolicy,
    admission: Arc<Admission>,
    until: Option<Instant>,
    mut gate: impl FnMut() -> Result<Instant, String>,
) -> Result<(AcceptedSession, i32), String> {
    policy
        .validate()
        .map_err(|e| format!("daemon serve: invalid local session policy: {e}"))?;
    let mut pending: Vec<Pending> = Vec::new();
    let mut last_log = Instant::now();
    let mut next_gate = Instant::now();
    let mut policy_deadline = Instant::now();
    let mut rejected = 0u64;
    loop {
        // Keep the existing bounded status cadence under a continuous flood;
        // never re-read/verify signed authority 100 times per idle second.
        if Instant::now() >= next_gate {
            policy_deadline = gate()?;
            next_gate = Instant::now() + STATUS_RECHECK_INTERVAL;
        }
        if until.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err("daemon serve: timed out waiting for peer connection".into());
        }
        let mut index = 0;
        while index < pending.len() {
            if !pending[index]
                .worker
                .as_ref()
                .expect("worker owned")
                .is_finished()
            {
                index += 1;
                continue;
            }
            let mut done = pending.swap_remove(index);
            let result = done
                .worker
                .take()
                .expect("worker owned")
                .join()
                .map_err(|_| "daemon serve: ingress worker panicked")?;
            match result {
                Ok(accepted) => {
                    // cancel is a duplicate of the session's live socket. Do
                    // not shutdown the winner; all other attempts are cancelled
                    // and joined before entering the business data path.
                    let fd = done.fd;
                    done.cancel.take();
                    drop(done);
                    return Ok((accepted, fd));
                }
                Err(TunnelError::NonTunnelRequest) => {
                    // Static HTTP has already completed. No error log, retry,
                    // authenticated credit or listener failure is appropriate.
                }
                Err(error) if peer_rejection(&error) => {
                    rejected = rejected.saturating_add(1);
                }
                Err(error) => return Err(format!("daemon serve: local ingress failure: {error}")),
            }
        }
        if rejected > 0 && last_log.elapsed() >= Duration::from_secs(5) {
            eprintln!(
                "daemon serve: rejected {rejected} unauthenticated connection(s); listener remains available"
            );
            rejected = 0;
            last_log = Instant::now();
        }
        if pending.len() < MAX_PENDING {
            match listener.accept() {
                Ok((tcp, _)) => {
                    tcp.set_nonblocking(false)
                        .map_err(|_| "daemon serve: tcp blocking mode failed")?;
                    let fd = tcp.as_raw_fd();
                    let cancel = tcp
                        .try_clone()
                        .map_err(|_| "daemon serve: cannot clone ingress socket")?;
                    let server = Arc::clone(&server);
                    let outer = outer.clone();
                    let policy = policy.clone();
                    let admission = Arc::clone(&admission);
                    let deadline = (Instant::now() + HANDSHAKE_TIMEOUT).min(policy_deadline);
                    let worker = thread::Builder::new()
                        .name("boreas-ingress".into())
                        .spawn(move || {
                            server.accept_stream_until(
                                tcp,
                                outer.as_deref(),
                                policy,
                                deadline,
                                &admission,
                            )
                        })
                        .map_err(|_| "daemon serve: cannot start bounded ingress worker")?;
                    pending.push(Pending {
                        cancel: Some(cancel),
                        fd,
                        worker: Some(worker),
                    });
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(_) => return Err("daemon serve: listener accept failed".into()),
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}
