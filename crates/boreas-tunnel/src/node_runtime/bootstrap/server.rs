//! Bounded dedicated public bootstrap listener. It cannot issue identities,
//! enumerate Edge records, admit a session or grant business permission.
use super::{BootstrapBundle, BUFFER_BUDGET};
use crate::{resource::{Admission, ByteCredit}, socket_cancellation::SocketCancellation,
    tls::OuterTlsAcceptor, runtime::public_server_operation};
use std::{io, net::{TcpListener, SocketAddr}, sync::{Arc,RwLock}, thread::{self,JoinHandle},time::{Instant,Duration}};
const MAX_WORKERS: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(3);
#[derive(Clone)]
pub enum BootstrapTransport {
    Direct,
    /// Dedicated bootstrap path; public origins normally terminate HTTPS in a
    /// CDN/reverse proxy. Supplying WSS requires an actual TLS acceptor.
    Wss { outer: Arc<dyn OuterTlsAcceptor>, path: String },
}
struct Snapshot { bundle: BootstrapBundle, _credit: ByteCredit }
struct Task { cancel: Arc<SocketCancellation>, join: JoinHandle<()> }
pub struct BootstrapOwner {
    listener: TcpListener, transport: BootstrapTransport, admission: Admission,
    snapshot: Arc<RwLock<Option<Arc<Snapshot>>>>, tasks: Vec<Task>, maximum: usize,
    stopped: bool,
}
impl BootstrapOwner {
    pub fn new(listener: TcpListener, transport: BootstrapTransport, admission: Admission, maximum: usize) -> io::Result<Self> {
        if !(1..=MAX_WORKERS).contains(&maximum) { return Err(io::Error::new(io::ErrorKind::InvalidInput,"bootstrap workers")); }
        if let BootstrapTransport::Wss { path, .. } = &transport {
            crate::ws::validate_path(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput,"bootstrap path"))?;
        }
        listener.set_nonblocking(true)?;
        Ok(Self { listener, transport, admission, snapshot: Arc::new(RwLock::new(None)), tasks: Vec::new(), maximum, stopped: false })
    }
    /// Publish only bounded structurally self-consistent originals. This is NOT
    /// signature verification: recipient's pin and durable verifier decide trust.
    /// Old snapshots remain byte-charged until all their in-flight readers end.
    pub fn publish(&self, bundle: BootstrapBundle) -> io::Result<()> {
        if self.stopped { return Err(io::Error::other("bootstrap stopped")); }
        let credit = self.admission.reserve_bytes(bundle.encoded_len())
            .map_err(|_| io::Error::other("bootstrap snapshot admission"))?;
        *self.snapshot.write().map_err(|_| io::Error::other("bootstrap poisoned"))? =
            Some(Arc::new(Snapshot { bundle, _credit: credit }));
        Ok(())
    }
    pub fn withdraw(&self) -> io::Result<()> {
        *self.snapshot.write().map_err(|_| io::Error::other("bootstrap poisoned"))? = None; Ok(())
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> { self.listener.local_addr() }
    pub fn active(&self) -> usize { self.tasks.len() }
    pub fn tick(&mut self) -> io::Result<bool> {
        if self.stopped { return Err(io::Error::other("bootstrap stopped")); }
        let mut i = 0;
        while i < self.tasks.len() {
            if self.tasks[i].join.is_finished() {
                let task = self.tasks.swap_remove(i); task.cancel.cancel();
                task.join.join().map_err(|_| io::Error::other("bootstrap worker panic"))?;
            } else { i += 1; }
        }
        let mut progress = false;
        for _ in 0..8 {
            let tcp = match self.listener.accept() {
                Ok((tcp,_)) => tcp,
                Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted) => continue,
                Err(e) => return Err(e),
            };
            progress = true;
            if self.tasks.len() >= self.maximum { drop(tcp); continue; }
            let Some(snapshot) = self.snapshot.read().map_err(|_| io::Error::other("bootstrap poisoned"))?.clone() else { drop(tcp); continue; };
            let Ok(handshake) = self.admission.reserve_handshake() else { drop(tcp); continue; };
            let Ok(bytes) = self.admission.reserve_bytes(BUFFER_BUDGET) else { drop(tcp); continue; };
            tcp.set_nonblocking(false)?;
            let cancel = Arc::new(SocketCancellation::default()); cancel.observe(&tcp)?;
            let registry = cancel.clone(); let transport = self.transport.clone();
            let deadline = Instant::now() + TIMEOUT;
            match thread::Builder::new().name("boreas-bootstrap".into()).spawn(move || {
                let (_handshake, _bytes) = (handshake, bytes);
                let (outer,path) = match &transport {
                    BootstrapTransport::Direct => (None,""),
                    BootstrapTransport::Wss { outer,path } => (Some(outer.as_ref()),path.as_str()),
                };
                let _ = public_server_operation(tcp,outer,path,deadline,|io| super::serve(io,&snapshot.bundle));
                registry.cancel();
            }) {
                Ok(join) => self.tasks.push(Task { cancel,join }),
                Err(error) => { cancel.cancel(); return Err(error); },
            }
        }
        Ok(progress)
    }
    pub fn cancel_all(&self) { for task in &self.tasks { task.cancel.cancel(); } }
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.stopped = true; self.cancel_all();
        let mut panic = false;
        for task in self.tasks.drain(..) { panic |= task.join.join().is_err(); }
        self.withdraw()?;
        if panic { Err(io::Error::other("bootstrap worker panic")) } else { Ok(()) }
    }
}
impl Drop for BootstrapOwner { fn drop(&mut self) { let _ = self.shutdown(); } }
