//! Production Boreas B-v3 business circuit orchestration.
//!
//! This owner is deliberately separate from the authority/config/publisher
//! queues. It owns authenticated business listeners and bounded circuit task
//! lifetimes, while [`RuntimeHandle`] remains the only path to the real TUN.
//! Dynamic permits are signed-authority snapshots; locators are only dial
//! addresses. Direct listeners are raw authenticated TCP and CDN WSS is
//! selected only by an explicit outer acceptor.
use super::{
    authority::AuthorityService,
    directory_sync::{InnerFactory, OuterFactory},
    identity::LiveIdentities,
    owner::RuntimeHandle,
    relay::RelayBinding,
    routing::RoutePermit,
};
use crate::{
    AcceptedSession, LinkServer, OuterTlsAcceptor, PeerIdentity,
    TunnelError, e2e::E2eTlsBackend, resource::Admission, socket_cancellation::SocketCancellation,
};
use boreas_crypto::NodeRole;
use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[path = "business_wire.rs"]
mod business_wire;
#[path = "business_workers.rs"]
mod business_workers;

pub type E2eFactory = dyn Fn() -> Result<Box<dyn E2eTlsBackend>, TunnelError> + Send + Sync;
pub const MAX_BUSINESS_TASKS: usize = 64;
const HANDSHAKE: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(1);
const REFRESH: Duration = Duration::from_millis(50);

pub struct BusinessConfig {
    pub authority: Arc<Mutex<AuthorityService>>,
    pub runtime: RuntimeHandle,
    pub local: PeerIdentity,
    pub admission: Admission,
    pub inner: Arc<InnerFactory>,
    pub outer: Arc<OuterFactory>,
    pub e2e: Arc<E2eFactory>,
    pub mtu: u16,
    pub maximum: usize,
}
#[derive(Clone)]
struct Shared {
    authority: Arc<Mutex<AuthorityService>>,
    runtime: RuntimeHandle,
    identities: LiveIdentities,
    local: PeerIdentity,
    admission: Admission,
    inner: Arc<InnerFactory>,
    outer: Arc<OuterFactory>,
    e2e: Arc<E2eFactory>,
    mtu: u16,
    active:Arc<Mutex<BTreeMap<u16,Arc<Guard>>>>,
    revision: Arc<std::sync::atomic::AtomicU64>,
    receive_lanes: Arc<Mutex<super::receive_lanes::ReceiveLanes>>,
}
struct Listener {
    tcp: TcpListener,
    server: Arc<LinkServer>,
    outer: Option<Arc<dyn OuterTlsAcceptor>>,
    receive_lane: bool,
}
struct Task {
    cancel: Arc<SocketCancellation>,
    guard: Arc<Guard>,
    destination: Option<u16>,
    join: JoinHandle<Result<(), TunnelError>>,
}
struct Guard {
    alive: AtomicBool,
    route_valid: AtomicBool,
    identities: Mutex<Vec<super::identity::IdentityEpoch>>,
    sockets: Mutex<Vec<Arc<SocketCancellation>>>,
    route: Mutex<Option<RoutePermit>>,
    cached: Mutex<Option<(u64,Instant)>>,
}
impl Guard {
    fn new(cancel: Arc<SocketCancellation>) -> Arc<Self> {
        Arc::new(Self {
            alive: AtomicBool::new(true),
            route_valid: AtomicBool::new(true),
            identities: Mutex::new(Vec::new()),
            sockets: Mutex::new(vec![cancel]),
            route: Mutex::new(None),
            cached:Mutex::new(None),
        })
    }
    fn bind_route(&self, permit: RoutePermit) -> Result<(), TunnelError> {
        *self.route.lock().map_err(|_| TunnelError::Poisoned)? = Some(permit);
        *self.cached.lock().map_err(|_|TunnelError::Poisoned)?=None;
        Ok(())
    }
    fn revalidate_route(&self,shared:&Shared,_now:u64){
        let revision=shared.revision.load(Ordering::Acquire);
        if self.cached.lock().ok().is_some_and(|cached|cached.is_some_and(|(v,end)|v==revision&&Instant::now()<end)){return;}
        let result=(||{
            let route=self.route.lock().map_err(|_|())?.clone();
            let Some(permit)=route else{return Ok(None);};
            let mut authority=shared.authority.lock().map_err(|_|())?;
            let now=utc().map_err(|_|())?;let mono=Instant::now();
            authority.business_revalidate(&permit,now,mono).map_err(|_|())?;
            let end=authority.business_deadline(&permit,now,mono).map_err(|_|())?;
            Ok::<_,()>(Some((shared.revision.load(Ordering::Acquire),end)))
        })();
        match result{Ok(cached)=>{if let Ok(mut slot)=self.cached.lock(){*slot=cached;}else{self.cancel();}},Err(())=>{self.route_valid.store(false,Ordering::Release);self.cancel();}}
    }
    fn bind(&self, peers: &[PeerIdentity], shared: &Shared) -> Result<(), TunnelError> {
        let epochs = peers.iter().map(|peer| shared.identities.capture(*peer).ok_or(TunnelError::Poisoned)).collect::<Result<Vec<_>, _>>()?;
        *self.identities.lock().map_err(|_| TunnelError::Poisoned)? = epochs;
        if !self.current() { return Err(TunnelError::Poisoned); }
        Ok(())
    }
    fn observe(&self, cancel: Arc<SocketCancellation>) -> Result<(), TunnelError> {
        let mut sockets = self.sockets.lock().map_err(|_| TunnelError::Poisoned)?;
        if !self.alive.load(Ordering::Acquire) || sockets.len() >= 4 {
            cancel.cancel();
            return Err(TunnelError::Poisoned);
        }
        sockets.push(cancel);
        Ok(())
    }
    fn current(&self) -> bool {
        let current = self.alive.load(Ordering::Acquire)
            && self.route_valid.load(Ordering::Acquire)
            && self.identities.lock().is_ok_and(|ids| ids.iter().all(|epoch| epoch.is_current()));
        if !current { self.cancel(); }
        current
    }
    fn cancel(&self) {
        self.alive.store(false, Ordering::Release);
        if let Ok(sockets) = self.sockets.lock() {
            for socket in sockets.iter() { socket.cancel(); }
        }
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct BusinessCounters {
    pub accepted: u64,
    pub saturated: u64,
    pub completed: u64,
    pub failed: u64,
    pub deferred: u64,
}
impl BusinessCounters {
    /// HTTP has already finished before any peer identity or route is bound.
    /// Classify it as completion, never as an authenticated business failure.
    fn record_outcome(&mut self, result: &Result<(), TunnelError>) -> bool {
        if result.is_ok() || matches!(result, Err(TunnelError::NonTunnelRequest)) {
            self.completed = self.completed.saturating_add(1);
            false
        } else {
            self.failed = self.failed.saturating_add(1);
            true
        }
    }
}
#[derive(Clone)]
pub struct BusinessTarget {
    /// The identity is obtained from the verified live directory. The public
    /// constructor does not turn a numeric/configured peer into authority.
    pub peer: PeerIdentity,
    // Locators are resolved from current signed service endpoints at dial;
    // no cached caller-provided address can bypass that check.
}

pub struct BusinessOwner {
    shared: Shared,
    listeners: Vec<Listener>,
    targets: BTreeMap<u16, BusinessTarget>,
    receive_targets: BTreeMap<u16, BusinessTarget>,
    retry: BTreeMap<u16, Instant>,
    tasks: Vec<Task>,
    maximum: usize,
    refresh: Instant,
    closed: bool,
    counters: BusinessCounters,
}
impl BusinessOwner {
    pub fn new(config: BusinessConfig) -> io::Result<Self> {
        if !(1..=MAX_BUSINESS_TASKS).contains(&config.maximum)
            || !(crate::packet_path::MIN_MTU..=crate::packet_path::MAX_MTU).contains(&usize::from(config.mtu))
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "business limits"));
        }
        let identities = config.authority.lock().map_err(|_| io::Error::other("authority poisoned"))?.identities();
        let revision=config.authority.lock().map_err(|_|io::Error::other("authority poisoned"))?.revision();
        Ok(Self {
            shared: Shared {
                active:Arc::new(Mutex::new(BTreeMap::new())),revision,
                authority: config.authority, runtime: config.runtime, identities,
                local: config.local, admission: config.admission, inner: config.inner,
                outer: config.outer, e2e: config.e2e, mtu: config.mtu,
                receive_lanes: Arc::new(Mutex::new(super::receive_lanes::ReceiveLanes::default())),            },
            listeners: Vec::new(), targets: BTreeMap::new(), receive_targets: BTreeMap::new(),
            retry: BTreeMap::new(), tasks: Vec::new(), maximum: config.maximum,
            refresh: Instant::now(), closed: false, counters: BusinessCounters::default(),
        })
    }
    /// Bind an authenticated business listener. `outer == None` is Direct;
    /// no port, endpoint name, key file or peer claim can select outer TLS.
    pub fn add_listener(&mut self, tcp: TcpListener, server: Arc<LinkServer>, outer: Option<Arc<dyn OuterTlsAcceptor>>) -> io::Result<SocketAddr> {
        self.add_listener_inner(tcp, server, outer, false)
    }
    /// Bind a listener for Edge-proactive NAT receive lanes. The accepted hop
    /// is authenticated first and then carries one E2E circuit per bounded
    /// worker; Core remains blind to E2E keys and never dials the Edge.
    pub fn add_receive_listener(&mut self, tcp: TcpListener, server: Arc<LinkServer>, outer: Option<Arc<dyn OuterTlsAcceptor>>) -> io::Result<SocketAddr> {
        self.add_listener_inner(tcp, server, outer, true)
    }
    fn add_listener_inner(&mut self, tcp: TcpListener, server: Arc<LinkServer>, outer: Option<Arc<dyn OuterTlsAcceptor>>, receive_lane: bool) -> io::Result<SocketAddr> {
        if self.closed || self.listeners.len() >= 8 { return Err(io::Error::other("business listener limit")); }
        tcp.set_nonblocking(true)?;
        let address = tcp.local_addr()?;
        self.listeners.push(Listener { tcp, server, outer, receive_lane });
        Ok(address)
    }
    pub fn add_target(&mut self, target: BusinessTarget) -> io::Result<()> {
        self.validate_target(&target)?;
        if self.targets.len() >= MAX_BUSINESS_TASKS || self.targets.contains_key(&target.peer.node_id) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "business target bound"));
        }
        self.retry.insert(target.peer.node_id, Instant::now());
        self.targets.insert(target.peer.node_id, target);
        Ok(())
    }
    /// Register a Core locator used by an Edge to maintain proactive lanes.
    /// It is still validated by signed route/attachment authority before dial.
    pub fn add_receive_target(&mut self, target: BusinessTarget) -> io::Result<()> {
        self.validate_target(&target)?;
        if self.shared.local.role != NodeRole::Edge || target.peer.role != NodeRole::Core {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "receive lane roles"));
        }
        if self.receive_targets.len() >= MAX_BUSINESS_TASKS || self.receive_targets.contains_key(&target.peer.node_id) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "receive lane bound"));
        }
        self.retry.insert(target.peer.node_id, Instant::now());
        self.receive_targets.insert(target.peer.node_id, target);
        Ok(())
    }
    fn validate_target(&self, target: &BusinessTarget) -> io::Result<()> {
        if target.peer.net_id != self.shared.local.net_id || target.peer.node_id == self.shared.local.node_id {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "business target identity"));
        }
        if !matches!(target.peer.role, NodeRole::Core | NodeRole::Edge) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "business target role"));
        }
        Ok(())
    }
    pub fn counters(&self) -> BusinessCounters { self.counters }
    pub fn active(&self) -> usize { self.tasks.len() }
    pub fn target_count(&self) -> usize { self.targets.len() + self.receive_targets.len() }
    fn launch(&mut self, destination: Option<u16>, run: impl FnOnce(Shared, Arc<Guard>, Arc<SocketCancellation>) -> Result<(), TunnelError> + Send + 'static) -> io::Result<()> {
        let cancel = Arc::new(SocketCancellation::default());
        let guard = Guard::new(cancel.clone());
        let (shared, task_guard, task_cancel) = (self.shared.clone(), guard.clone(), cancel.clone());
        let join = thread::Builder::new().name("boreas-business".into()).spawn(move || run(shared, task_guard, task_cancel))?;
        self.tasks.push(Task { cancel, guard, destination, join });
        Ok(())
    }
    pub fn tick(&mut self) -> io::Result<bool> {
        if self.closed { return Err(io::Error::other("business closed")); }
        let now = utc().map_err(|_| io::Error::other("clock unavailable"))?;
        let mut progress = false;
        if Instant::now() >= self.refresh {
            self.discover(now)?;
            {
                let authority=self.shared.authority.lock().map_err(|_|io::Error::other("authority poisoned"))?;
                self.shared.receive_lanes.lock().map_err(|_|io::Error::other("receive lanes poisoned"))?.refresh(authority.directory(),authority.status(),now,Instant::now());
            }
            // A status/route withdrawal cancels first; old packet queues are
            // then retired by RuntimeOwner on the next sole-owner turn.
            let mut i = 0;
            while i < self.tasks.len() {
                if self.tasks[i].guard.current() {
                    let now = utc().unwrap_or_default();
                    self.tasks[i].guard.revalidate_route(&self.shared, now);
                    if self.tasks[i].guard.current() { i += 1; } else {
                        self.tasks[i].cancel.cancel();
                        let task = self.tasks.swap_remove(i);
                        if task.join.join().is_err() { return Err(io::Error::other("business worker panic")); }
                        self.counters.failed = self.counters.failed.saturating_add(1);
                        progress = true;
                    }
                } else {
                    self.tasks[i].cancel.cancel();
                    let task = self.tasks.swap_remove(i);
                    if task.join.join().is_err() { return Err(io::Error::other("business worker panic")); }
                    self.counters.failed = self.counters.failed.saturating_add(1);
                    progress = true;
                }
            }
            self.refresh = Instant::now() + REFRESH;
        }
        let mut i = 0;
        while i < self.tasks.len() {
            if self.tasks[i].join.is_finished() {
                let task = self.tasks.swap_remove(i);
                let outcome = task.join.join().map_err(|_| io::Error::other("business worker panic"))?;
                if self.counters.record_outcome(&outcome) && let Err(error) = &outcome {
                    if std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some() {
                        eprintln!("business local={} destination={:?} failed={error:?}", self.shared.local.node_id, task.destination);
                    }
                    task.guard.cancel();
                }
                progress = true;
            } else { i += 1; }
        }
        for index in 0..self.listeners.len() {
            for _ in 0..2 {
                let tcp = match self.listeners[index].tcp.accept() {
                    Ok((tcp, _)) => tcp,
                    Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted) => break,
                    Err(error) => return Err(error),
                };
                progress = true;
                if self.tasks.len() >= self.maximum {
                    self.counters.saturated = self.counters.saturated.saturating_add(1);
                    let _ = tcp.shutdown(std::net::Shutdown::Both);
                    continue;
                }
                let listener = &self.listeners[index];
                let (server, outer, receive_lane) = (listener.server.clone(), listener.outer.clone(), listener.receive_lane);
                let local = self.shared.local;
                self.launch(None, move |shared, guard, cancel| {
                    business_workers::ingress(shared, guard, cancel, tcp, server, outer, local, receive_lane)
                })?;
                self.counters.accepted = self.counters.accepted.saturating_add(1);
            }
        }
        self.shared.active.lock().map_err(|_|io::Error::other("active routes poisoned"))?.retain(|_,g|g.current());
        if self.tasks.len() < self.maximum { progress |= self.schedule(now)?; }
        Ok(progress)
    }
    fn discover(&mut self,_now:u64)->io::Result<()> {
        let mut authority=self.shared.authority.lock().map_err(|_|io::Error::other("authority poisoned"))?;
        let now=utc().map_err(io::Error::other)?;
        let peers=authority.business_peers(now,Instant::now());
        self.targets.retain(|node,_|peers.iter().any(|p|p.node_id()==*node));
        self.receive_targets.clear();
        for id in peers {
            let peer=id.peer_identity();if peer.node_id==self.shared.local.node_id{continue;}
            // Endpoints are never consulted for an Edge; Core must consume
            // an Edge-initiated authenticated lane instead of dialing NAT.
            let target=BusinessTarget{peer};
            self.targets.insert(peer.node_id,target.clone());
            if self.shared.local.role==NodeRole::Edge&&peer.role==NodeRole::Core&&authority.business_route(self.shared.local.node_id,peer.node_id,now,Instant::now()).is_ok_and(|p|p.path_nodes()==vec![self.shared.local.node_id,peer.node_id]) {self.receive_targets.insert(peer.node_id,target);}
        }
        Ok(())
    }
    fn schedule(&mut self, _now: u64) -> io::Result<bool> {
        let mut progress = false;
        let mut candidates = Vec::new();
        candidates.extend(self.targets.values().cloned().map(|target| (false, target)));
        candidates.extend(self.receive_targets.values().cloned().map(|target| (true, target)));
        for (receive_lane, target) in candidates {
            if self.tasks.len() >= self.maximum || self.tasks.iter().any(|task| task.destination == Some(target.peer.node_id ^ if receive_lane {0x8000}else{0})) { continue; }
            if !receive_lane&&self.shared.active.lock().map_err(|_|io::Error::other("active routes poisoned"))?.get(&target.peer.node_id).is_some_and(|g|g.current()){continue;}
            if !receive_lane&&self.shared.local.node_id>target.peer.node_id{continue;}
            if self.retry.get(&(target.peer.node_id ^ if receive_lane{0x8000}else{0})).is_some_and(|until| Instant::now() < *until) { continue; }
            let permit = match self.shared.authority.lock().map_err(|_| io::Error::other("authority poisoned"))?.business_route(self.shared.local.node_id, target.peer.node_id, utc().map_err(io::Error::other)?, Instant::now()) {
                Ok(permit) => permit,
                Err(_) => {
                    self.retry.insert(target.peer.node_id, Instant::now() + RETRY);
                    self.counters.deferred = self.counters.deferred.saturating_add(1);
                    continue;
                }
            };
            let peer = target.peer;
            let key=peer.node_id ^ if receive_lane{0x8000}else{0};
            self.retry.insert(key,Instant::now()+RETRY);
            self.launch(Some(key), move |shared, guard, cancel| {
                guard.bind(&[shared.local, peer], &shared)?;
                guard.bind_route(permit.clone())?;
                business_workers::outgoing(shared, guard, cancel, peer, permit, receive_lane)
            })?;
            progress = true;
        }
        Ok(progress)
    }
    /// Forward only authenticated hop frames. This function never creates or
    /// accepts an E2E backend and therefore cannot learn Core plaintext keys.
    pub fn spawn_blind_relay(&mut self, left: AcceptedSession, left_socket: TcpStream, right: AcceptedSession, right_socket: TcpStream, binding: RelayBinding, current: Arc<dyn Fn() -> bool + Send + Sync>) -> io::Result<()> {
        if self.tasks.len() >= self.maximum || binding.destination.net_id != self.shared.local.net_id { return Err(io::Error::other("relay capacity")); }
        self.launch(None, move |shared, guard, cancel| business_workers::relay(shared, guard, cancel, left, left_socket, right, right_socket, binding, current))
    }
    pub fn cancel_all(&self) { for task in &self.tasks { task.guard.cancel(); task.cancel.cancel(); } }
    pub fn shutdown(&mut self) -> io::Result<()> {
        if self.closed { return Ok(()); }
        self.closed = true;
        self.cancel_all();
        self.shared.active.lock().map_err(|_|io::Error::other("active routes poisoned"))?.values().for_each(|g|g.cancel());
        self.shared.receive_lanes.lock().map_err(|_|io::Error::other("receive lanes poisoned"))?.clear();
        let mut failed = false;
        for task in self.tasks.drain(..) { if task.join.join().is_err() { failed = true; } }
        if failed { Err(io::Error::other("business worker teardown failed")) } else { Ok(()) }
    }
    pub fn spawn(self) -> io::Result<BusinessThread> {
        let stop = Arc::new(AtomicBool::new(false));
        let healthy = Arc::new(AtomicBool::new(true));
        let (stop_thread, healthy_thread) = (stop.clone(), healthy.clone());
        let join = thread::Builder::new().name("boreas-business-owner".into()).spawn(move || {
            let mut owner = self;
            let result = (|| { while !stop_thread.load(Ordering::Acquire) { if !owner.tick()? { thread::park_timeout(Duration::from_millis(2)); } } Ok::<(), io::Error>(()) })();
            healthy_thread.store(false, Ordering::Release);
            result.and(owner.shutdown())
        })?;
        Ok(BusinessThread { stop, healthy, join: Some(join) })
    }
}
impl Drop for BusinessOwner { fn drop(&mut self) { let _ = self.shutdown(); } }
pub struct BusinessThread { stop: Arc<AtomicBool>, healthy: Arc<AtomicBool>, join: Option<JoinHandle<io::Result<()>>> }
impl BusinessThread {
    pub fn is_running(&self) -> bool { self.healthy.load(Ordering::Acquire) && self.join.as_ref().is_some_and(|join| !join.is_finished()) }
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() { join.thread().unpark(); join.join().map_err(|_| io::Error::other("business owner panic"))? } else { Ok(()) }
    }
}
impl Drop for BusinessThread { fn drop(&mut self) { let _ = self.shutdown(); } }
fn utc() -> Result<u64, TunnelError> { SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| TunnelError::Poisoned).and_then(|duration| duration.as_micros().try_into().map_err(|_| TunnelError::Poisoned)) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completed_http_is_not_a_failed_authenticated_business() {
        let mut counters = BusinessCounters::default();
        assert!(!counters.record_outcome(&Err(TunnelError::NonTunnelRequest)));
        assert!(!counters.record_outcome(&Ok(())));
        assert_eq!((counters.completed, counters.failed), (2, 0));
        assert!(counters.record_outcome(&Err(TunnelError::Timeout)));
        assert_eq!((counters.completed, counters.failed), (2, 1));
    }
    #[test] fn direct_listener_does_not_select_outer_tls() { let endpoint = crate::Endpoint::direct("127.0.0.1:9".parse().unwrap()); assert_eq!(endpoint.transport(), crate::EndpointTransport::Direct); }
    #[test] fn guard_cancellation_is_latched_before_join() { let cancel = Arc::new(SocketCancellation::default()); let guard = Guard::new(cancel.clone()); guard.cancel(); assert!(!guard.current()); assert!(cancel.latest().is_err()); }
}
