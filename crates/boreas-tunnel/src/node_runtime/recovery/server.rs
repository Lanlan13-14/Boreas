//! Public recovery listener with owned, resource-accounted worker lifetimes.
//! No private identity material, directory, attachment or business API exists
//! here. Locally pinned verification and durable ingestion remain mandatory.
use super::super::control_wire::{self, MAX_EXCHANGE_BYTES, Operation, RawObject};
use crate::{resource::Admission, socket_cancellation::SocketCancellation};
use std::{
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, RwLock},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_WORKERS: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(3);
struct Task {
    cancel: Arc<SocketCancellation>,
    join: JoinHandle<()>,
}
pub struct RecoveryOwner {
    listener: TcpListener,
    originals: Arc<RwLock<Arc<Vec<RawObject>>>>,
    tasks: Vec<Task>,
    admission: Admission,
    maximum: usize,
}
impl RecoveryOwner {
    /// Binds no socket itself: transport/listen provisioning is explicit. This
    /// public Direct service has no TLS, credential or authority fallback.
    pub fn new(listener: TcpListener, admission: Admission, maximum: usize) -> io::Result<Self> {
        if !(1..=MAX_WORKERS).contains(&maximum) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "recovery worker limit",
            ));
        }
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            admission,
            maximum,
            tasks: Vec::new(),
            originals: Arc::new(RwLock::new(Arc::new(Vec::new()))),
        })
    }
    /// Takes exact PUBLIC originals. This validates transport classes/lengths,
    /// NOT signatures. Receiver must still pin and verify trust independently.
    pub fn publish(&self, originals: Vec<RawObject>) -> io::Result<()> {
        control_wire::write_objects(&mut io::sink(), Operation::Recovery, &originals)?;
        *self
            .originals
            .write()
            .map_err(|_| io::Error::other("recovery snapshot poisoned"))? = Arc::new(originals);
        Ok(())
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub fn active(&self) -> usize {
        self.tasks.len()
    }
    pub fn tick(&mut self) -> io::Result<bool> {
        let mut i = 0;
        while i < self.tasks.len() {
            if self.tasks[i].join.is_finished() {
                let task = self.tasks.swap_remove(i);
                task.cancel.cancel();
                task.join
                    .join()
                    .map_err(|_| io::Error::other("recovery worker panic"))?;
            } else {
                i += 1;
            }
        }
        let mut progress = false;
        for _ in 0..8 {
            let tcp = match self.listener.accept() {
                Ok((tcp, _)) => tcp,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            progress = true;
            if self.tasks.len() >= self.maximum {
                close(&tcp);
                continue;
            }
            // Charge BEFORE thread creation, request parsing or public output.
            let Ok(handshake) = self.admission.reserve_handshake() else {
                close(&tcp);
                continue;
            };
            let Ok(bytes) = self.admission.reserve_bytes(MAX_EXCHANGE_BYTES * 2) else {
                close(&tcp);
                continue;
            };
            tcp.set_nonblocking(false)?;
            let cancel = Arc::new(SocketCancellation::default());
            cancel.observe(&tcp)?;
            let registry = cancel.clone();
            let originals = self
                .originals
                .read()
                .map_err(|_| io::Error::other("recovery snapshot poisoned"))?
                .clone();
            let join = thread::Builder::new()
                .name("boreas-recovery".into())
                .spawn(move || {
                    let (_handshake, _bytes) = (handshake, bytes);
                    let _ = super::serve(&tcp, Instant::now() + TIMEOUT, &originals);
                    registry.cancel();
                });
            match join {
                Ok(join) => self.tasks.push(Task { cancel, join }),
                Err(e) => {
                    cancel.cancel();
                    return Err(e);
                }
            }
        }
        Ok(progress)
    }
    pub fn cancel_all(&self) {
        for task in &self.tasks {
            task.cancel.cancel();
        }
    }
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.cancel_all();
        let mut panic = false;
        for task in self.tasks.drain(..) {
            if task.join.join().is_err() {
                panic = true;
            }
        }
        if panic {
            Err(io::Error::other("recovery worker panic"))
        } else {
            Ok(())
        }
    }
}
impl Drop for RecoveryOwner {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
fn close(tcp: &TcpStream) {
    let _ = tcp.shutdown(std::net::Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::super::super::control_wire::ObjectKind;
    use super::*;
    use crate::resource::Limits;
    fn owner() -> RecoveryOwner {
        RecoveryOwner::new(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            Admission::new(Limits {
                handshakes_global: 2,
                authenticated_global: 0,
                authenticated_per_peer: 0,
                bytes_global: 2 * MAX_EXCHANGE_BYTES * 2,
            }),
            2,
        )
        .unwrap()
    }
    #[test]
    fn public_recovery_stays_available_without_authenticated_authority() {
        let mut owner = owner();
        let address = owner.local_addr().unwrap();
        let expected = vec![RawObject {
            kind: ObjectKind::Status,
            bytes: vec![9; 8192],
        }];
        owner.publish(expected.clone()).unwrap();
        assert!(
            owner
                .publish(vec![RawObject {
                    kind: ObjectKind::Identity,
                    bytes: vec![1]
                }])
                .is_err()
        );
        let client = thread::spawn(move || {
            super::super::fetch(
                &TcpStream::connect(address).unwrap(),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap()
        });
        let until = Instant::now() + Duration::from_secs(2);
        while !client.is_finished() {
            owner.tick().unwrap();
            assert!(Instant::now() < until);
            thread::yield_now();
        }
        assert_eq!(client.join().unwrap(), expected);
        owner.shutdown().unwrap();
        let counts = owner.admission.snapshot().unwrap();
        assert_eq!(counts.handshakes, 0);
        assert_eq!(counts.bytes, 0);
        assert_eq!(counts.authenticated, 0);
    }
    #[test]
    fn slow_recovery_clients_are_bounded_charged_and_cancelled_before_join() {
        let mut owner = owner();
        let address = owner.local_addr().unwrap();
        let clients: Vec<_> = (0..3)
            .map(|_| TcpStream::connect(address).unwrap())
            .collect();
        let start = Instant::now();
        owner.tick().unwrap();
        assert_eq!(owner.active(), 2);
        assert!(start.elapsed() < Duration::from_secs(1));
        owner.shutdown().unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(owner.active(), 0);
        let counts = owner.admission.snapshot().unwrap();
        assert_eq!(counts.handshakes, 0);
        assert_eq!(counts.bytes, 0);
        drop(clients);
    }
}
