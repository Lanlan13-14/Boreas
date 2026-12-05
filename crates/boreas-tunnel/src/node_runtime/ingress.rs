//! Bounded authenticated ingress independent of TUN/circuit ownership.
//! Listener and all worker handles have one owner. Slow or malicious pre-auth
//! clients cannot block the TUN owner; shutdown cancels ALL before joining ANY.
use super::identity::{IdentityEpoch, LiveIdentities};
use crate::{
    AcceptedSession, Ingress, LinkServer, OuterTlsAcceptor, PeerIdentity, SessionPolicy,
    TunnelError, resource::Admission, socket_cancellation::SocketCancellation,
};
use boreas_proto::{
    SecurityMode,
    messages::{PathRole, Suite},
};
use std::{
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub const MAX_INGRESS_TASKS: usize = 64;
const ACCEPT_QUANTUM: usize = 8;
const HANDSHAKE: Duration = Duration::from_secs(10);

/// A session's exact local and peer identity epochs remain live only while
/// current status/issuer/policy are published. It is not a circuit route permit.
pub struct ConnectionGuard {
    local: IdentityEpoch,
    peer: IdentityEpoch,
    cancelled: Arc<AtomicBool>,
    cancellation: Arc<SocketCancellation>,
}
impl ConnectionGuard {
    pub fn is_current(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && self.local.is_current() && self.peer.is_current()
    }
    pub fn peer(&self) -> &IdentityEpoch {
        &self.peer
    }
    pub fn cancellation(&self) -> &Arc<SocketCancellation> {
        &self.cancellation
    }
}

pub type IngressHandler = dyn Fn(&mut AcceptedSession, &TcpStream, &ConnectionGuard) -> Result<(), TunnelError>
    + Send
    + Sync;
pub struct ListenerConfig {
    pub server: Arc<LinkServer>,
    pub outer: Option<Arc<dyn OuterTlsAcceptor>>,
    pub local: PeerIdentity,
    pub path_role: PathRole,
    pub mtu: u16,
    pub handle: Arc<IngressHandler>,
}
struct Listener {
    listener: TcpListener,
    server: Arc<LinkServer>,
    outer: Option<Arc<dyn OuterTlsAcceptor>>,
    local: PeerIdentity,
    path_role: PathRole,
    mtu: u16,
    handle: Arc<IngressHandler>,
}
struct Task {
    cancel: Arc<SocketCancellation>,
    stopped: Arc<AtomicBool>,
    local: IdentityEpoch,
    peer: Arc<Mutex<Option<IdentityEpoch>>>,
    join: JoinHandle<bool>,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct IngressCounters {
    pub accepted: u64,
    pub saturated: u64,
    pub completed: u64,
    pub failed: u64,
}
pub struct IngressOwner {
    listeners: Vec<Listener>,
    tasks: Vec<Task>,
    identities: LiveIdentities,
    admission: Admission,
    maximum: usize,
    cursor: usize,
    counters: IngressCounters,
}
impl IngressOwner {
    pub fn new(
        identities: LiveIdentities,
        admission: Admission,
        maximum: usize,
    ) -> io::Result<Self> {
        if !(1..=MAX_INGRESS_TASKS).contains(&maximum) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ingress task bound",
            ));
        }
        Ok(Self {
            listeners: Vec::new(),
            tasks: Vec::new(),
            identities,
            admission,
            maximum,
            cursor: 0,
            counters: IngressCounters::default(),
        })
    }
    /// Caller binds explicitly Direct or CDN-origin; no key files, port or peer
    /// name can promote a listener to TLS. Recovery-only has a separate owner.
    pub fn add(&mut self, listener: TcpListener, config: ListenerConfig) -> io::Result<SocketAddr> {
        let ListenerConfig {
            server,
            outer,
            local,
            path_role,
            mtu,
            handle,
        } = config;
        if self.listeners.len() >= 8
            || !(crate::packet_path::MIN_MTU..=crate::packet_path::MAX_MTU)
                .contains(&usize::from(mtu))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ingress listener bound",
            ));
        }
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        self.listeners.push(Listener {
            listener,
            server,
            outer,
            local,
            path_role,
            mtu,
            handle,
        });
        Ok(address)
    }
    fn reap(&mut self) -> io::Result<()> {
        for task in &self.tasks {
            let invalid = !task.local.is_current()
                || task.peer.lock().map_or(true, |peer| {
                    peer.as_ref().is_some_and(|epoch| !epoch.is_current())
                });
            if invalid {
                task.stopped.store(true, Ordering::Release);
                task.cancel.cancel();
            }
        }
        let mut i = 0;
        while i < self.tasks.len() {
            if self.tasks[i].join.is_finished() {
                let task = self.tasks.swap_remove(i);
                task.cancel.cancel();
                match task.join.join() {
                    Ok(true) => self.counters.completed = self.counters.completed.saturating_add(1),
                    Ok(false) => self.counters.failed = self.counters.failed.saturating_add(1),
                    Err(_) => return Err(io::Error::other("ingress worker panic")),
                }
            } else {
                i += 1;
            }
        }
        Ok(())
    }
    pub fn tick(&mut self) -> io::Result<bool> {
        self.reap()?;
        if self.listeners.is_empty() {
            return Ok(false);
        }
        let mut advanced = false;
        for _ in 0..ACCEPT_QUANTUM {
            let slot = self.cursor;
            self.cursor = (self.cursor + 1) % self.listeners.len();
            let listener = &self.listeners[slot];
            let tcp = match listener.listener.accept() {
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
                Err(error) => return Err(error),
            };
            advanced = true;
            if self.tasks.len() >= self.maximum {
                self.counters.saturated = self.counters.saturated.saturating_add(1);
                let _ = tcp.shutdown(std::net::Shutdown::Both);
                continue;
            }
            let Some(local_epoch) = self.identities.capture(listener.local) else {
                let _ = tcp.shutdown(std::net::Shutdown::Both);
                continue;
            };
            let task_local = local_epoch.clone();
            let peer_epoch = Arc::new(Mutex::new(None));
            let task_peer = peer_epoch.clone();
            tcp.set_nonblocking(false)?;
            let socket = tcp.try_clone()?;
            let cancel = Arc::new(SocketCancellation::default());
            cancel.observe(&socket)?;
            let stopped = Arc::new(AtomicBool::new(false));
            let (task_cancel, task_stop) = (cancel.clone(), stopped.clone());
            let (server, outer, identities, admission, handle) = (
                listener.server.clone(),
                listener.outer.clone(),
                self.identities.clone(),
                self.admission.clone(),
                listener.handle.clone(),
            );
            let (local, path_role, mtu) = (listener.local, listener.path_role, listener.mtu);
            let join = match thread::Builder::new()
                .name("boreas-v3-ingress".into())
                .spawn(move || {
                    let outcome = (|| {
                        let ingress = outer
                            .as_ref()
                            .map_or(Ingress::Direct, |o| Ingress::CdnOrigin(o.as_ref()));
                        let mut accepted = ingress.accept_with_policy(
                            &server,
                            tcp,
                            Instant::now() + HANDSHAKE,
                            &admission,
                            |peer| {
                                if !local_epoch.is_current()
                                    || identities.capture(peer).is_none()
                                    || task_stop.load(Ordering::Acquire)
                                {
                                    return Err(TunnelError::Poisoned);
                                }
                                let epoch =
                                    identities.capture(peer).ok_or(TunnelError::Poisoned)?;
                                *task_peer.lock().map_err(|_| TunnelError::Poisoned)? = Some(epoch);
                                Ok(SessionPolicy {
                                    local,
                                    expected_peer: peer,
                                    path_role: if path_role==PathRole::Dir&&peer.role==boreas_crypto::NodeRole::Edge{PathRole::Cdn}else{path_role},
                                    security_mode: SecurityMode::E2eRequired,
                                    suite: Suite::Pq768,
                                    mtu_cap: mtu,
                                    identity_registered: true,
                                    allow_pq1024: false,
                                    allow_hop_only: false,
                                    allowed_peer_roles: vec![peer.role],
                                })
                            },
                        )?;
                        let peer_epoch = identities
                            .capture(accepted.session.peer())
                            .ok_or(TunnelError::Poisoned)?;
                        let guard = ConnectionGuard {
                            local: local_epoch,
                            peer: peer_epoch,
                            cancelled: task_stop,
                            cancellation: task_cancel.clone(),
                        };
                        if !guard.is_current() {
                            return Err(TunnelError::Poisoned);
                        }
                        handle(&mut accepted, &socket, &guard)
                    })();
                    if let Err(error)=&outcome && *error!=TunnelError::NonTunnelRequest && std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some(){eprintln!("ingress local={} role={path_role:?} failed={error:?}",local.node_id);}
                    task_cancel.cancel();
                    outcome.is_ok()||matches!(outcome,Err(TunnelError::NonTunnelRequest))
                }) {
                Ok(join) => join,
                Err(error) => {
                    cancel.cancel();
                    return Err(error);
                }
            };
            self.tasks.push(Task {
                cancel,
                stopped,
                local: task_local,
                peer: peer_epoch,
                join,
            });
            self.counters.accepted = self.counters.accepted.saturating_add(1);
        }
        Ok(advanced)
    }
    pub fn active(&self) -> usize {
        self.tasks.len()
    }
    pub fn counters(&self) -> IngressCounters {
        self.counters
    }
    pub fn cancel_all(&self) {
        for task in &self.tasks {
            task.stopped.store(true, Ordering::Release);
            task.cancel.cancel();
        }
    }
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.listeners.clear();
        self.cancel_all();
        let mut panic = false;
        for task in self.tasks.drain(..) {
            if task.join.join().is_err() {
                panic = true;
            }
        }
        if panic {
            Err(io::Error::other("ingress worker panic"))
        } else {
            Ok(())
        }
    }
}
impl Drop for IngressOwner {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
