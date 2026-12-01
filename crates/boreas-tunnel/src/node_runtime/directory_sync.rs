//! Bounded periodic one-shot anti-entropy workers. The main/TUN owner only
//! ticks/reaps; network handshakes and durable authority writes stay elsewhere.
use super::{
    authority::AuthorityService,
    control,
    control_wire::{MAX_EXCHANGE_BYTES, Operation},
    identity::{IdentityEpoch, LiveIdentities},
};
use crate::{
    Endpoint, InnerTlsConnector, OuterTlsConnector, PeerIdentity, SessionPolicy, TunnelError,
    resource::{Admission, ByteCredit, HandshakeCredit},
    socket_cancellation::SocketCancellation,
};
use boreas_proto::{
    SecurityMode,
    messages::{PathRole, Suite},
};
use std::{
    io,
    net::TcpStream,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
const MAX_TARGETS: usize = 16;
const MAX_ACTIVE: usize = 4;
const PERIOD: Duration = Duration::from_secs(5);
const DEADLINE: Duration = Duration::from_secs(5);
pub type InnerFactory = dyn Fn() -> Result<Box<dyn InnerTlsConnector>, TunnelError> + Send + Sync;
pub type OuterFactory = dyn Fn() -> Result<Box<dyn OuterTlsConnector>, TunnelError> + Send + Sync;
pub struct SyncTarget {
    pub peer: PeerIdentity,
    pub endpoint: Endpoint,
}
struct Target {
    spec: SyncTarget,
    next: Instant,
    active: bool,
    samples: std::collections::VecDeque<u16>,
    healthy: Option<Instant>,
    outcomes: std::collections::VecDeque<bool>,
    signed: bool,
    version: Option<(u64,u64)>,
}
struct Task {
    slot: usize,
    cancel: Arc<SocketCancellation>,
    local: IdentityEpoch,
    peer: IdentityEpoch,
    join: JoinHandle<Option<u16>>,
    version: Option<(u64,u64)>,
}
#[derive(Default, Clone, Copy, Debug)]
pub struct SyncCounters {
    pub succeeded: u64,
    pub failed: u64,
    pub deferred: u64,
}
pub struct DirectorySync {
    targets: Vec<Target>,
    tasks: Vec<Task>,
    authority: Arc<Mutex<AuthorityService>>,
    identities: LiveIdentities,
    local: PeerIdentity,
    admission: Admission,
    inner: Arc<InnerFactory>,
    outer: Arc<OuterFactory>,
    counters: SyncCounters,
}
impl DirectorySync {
    pub fn new(
        authority: Arc<Mutex<AuthorityService>>,
        local: PeerIdentity,
        admission: Admission,
        inner: Arc<InnerFactory>,
        outer: Arc<OuterFactory>,
    ) -> io::Result<Self> {
        let identities = authority
            .lock()
            .map_err(|_| io::Error::other("authority poisoned"))?
            .identities();
        Ok(Self {
            targets: Vec::new(),
            tasks: Vec::new(),
            authority,
            identities,
            local,
            admission,
            inner,
            outer,
            counters: SyncCounters::default(),
        })
    }
    /// Locator is not membership or route authority. Its exact expected peer
    /// must also be in the currently verified live identity view before dial.
    pub fn add(&mut self, spec: SyncTarget) -> io::Result<()> {
        // Explicit diagnostic/preprovisioned compatibility. Node v3 uses
        // add_signed, whose locator is continuously root+endpoint joined.
        self.add_target(spec,false)
    }
    pub fn add_signed(&mut self,spec:SyncTarget)->io::Result<()> {
  let now=utc().map_err(|_|io::Error::other("clock unavailable"))?;
  let authority=self.authority.lock().map_err(|_|io::Error::other("authority poisoned"))?;
  let Some(epoch)=authority.identities().capture(spec.peer) else{return Err(io::Error::other("directory peer is not current"));};
  let verified=authority.current_endpoints(&epoch,now,Instant::now()).map_err(|_|io::Error::other("directory peer lacks current signed endpoints"))?;
  let version=(verified.body().identity_generation,verified.body().seq);
  if !authority.sync_target_current(spec.peer,&spec.endpoint,now,Instant::now()){return Err(io::Error::other("directory locator is not signed"));}
  drop(authority);
  if let Some(slot)=self.targets.iter().position(|t|t.spec.peer.node_id==spec.peer.node_id){
   if self.targets[slot].version.is_some_and(|old|version<=old){return Ok(());}
   for task in self.tasks.iter().filter(|task|task.slot==slot){task.cancel.cancel();}
   let target=&mut self.targets[slot];target.spec=spec;target.signed=true;target.version=Some(version);target.next=Instant::now();target.healthy=None;target.samples.clear();target.outcomes.clear();return Ok(());
  }
  self.add_target(spec,true)?;self.targets.last_mut().expect("added target").version=Some(version);Ok(())
    }
    fn add_target(&mut self, spec:SyncTarget,signed:bool)->io::Result<()> {
        if self.targets.len() >= MAX_TARGETS
            || spec.peer.net_id != self.local.net_id
            || spec.peer.node_id == self.local.node_id
            || self
                .targets
                .iter()
                .any(|t| t.spec.peer.node_id == spec.peer.node_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory target rejected",
            ));
        }
        self.targets.push(Target {
            spec,
            next: Instant::now(),
            active: false,
            samples: std::collections::VecDeque::new(),
            healthy: None,
            outcomes: std::collections::VecDeque::new(),
            signed,
            version: None,
        });
        Ok(())
    }
    /// Real authenticated directory round-trip median, not transport ping.
    /// A failed exchange or expired health window withdraws the adjacency.
    pub fn healthy_neighbors(&self, now:Instant) -> Vec<boreas_proto::objects::Neighbor> {
        let mut out=Vec::new();
        for target in &self.targets {
            if target.healthy.is_none_or(|until|now>=until) || target.samples.is_empty()
                || target.spec.peer.role!=boreas_crypto::NodeRole::Core
                || self.identities.capture(target.spec.peer).is_none() { continue; }
            if target.signed&&!self.authority.lock().ok().is_some_and(|a|utc().is_ok_and(|utc|a.sync_target_current(target.spec.peer,&target.spec.endpoint,utc,now))){continue;}
            let mut samples:Vec<_>=target.samples.iter().copied().collect();samples.sort_unstable();
            let Ok(core)=u8::try_from((target.spec.peer.node_id>>8)+1) else { continue; };
            // Legacy path_type stays wire-compatible, but is NOT a v3
            // transport/admission category; Endpoint carries that metadata.
            out.push(boreas_proto::objects::Neighbor{peer_core_id:core,rtt_p50_ms:samples[samples.len()/2],loss_ppm:(target.outcomes.iter().filter(|success|!**success).count()*1_000_000/target.outcomes.len().max(1)) as u32,
                path_type:1});
        }
        out.sort_by_key(|n|n.peer_core_id);out
    }
    pub fn active(&self) -> usize {
        self.tasks.len()
    }
    pub fn counters(&self) -> SyncCounters {
        self.counters
    }
    pub fn tick(&mut self) -> io::Result<bool> {
        for task in &self.tasks {
            let spec=&self.targets[task.slot];
            let signed_current=!spec.signed||self.authority.lock().ok().is_some_and(|a|utc().is_ok_and(|now|a.sync_target_current(spec.spec.peer,&spec.spec.endpoint,now,Instant::now())));
            if !task.local.is_current() || !task.peer.is_current() || !signed_current {
                task.cancel.cancel();
            }
        }
        let mut i = 0;
        while i < self.tasks.len() {
            if self.tasks[i].join.is_finished() {
                let task = self.tasks.swap_remove(i);
                task.cancel.cancel();
                self.targets[task.slot].active = false;
                match task.join.join() {
                    Ok(Some(_)) if task.version!=self.targets[task.slot].version => {},
                    Ok(Some(elapsed)) => {
                        let target=&mut self.targets[task.slot];
                        if target.outcomes.len()==20 { target.outcomes.pop_front(); }
                        target.outcomes.push_back(true);
                        if target.samples.len()==9 { target.samples.pop_front(); }
                        target.samples.push_back(elapsed);
                        target.healthy=Some(Instant::now()+Duration::from_secs(15));
                        self.counters.succeeded=self.counters.succeeded.saturating_add(1);
                    }
                    Ok(None) => {
                        let target=&mut self.targets[task.slot];
                        target.healthy=None;
                        if target.outcomes.len()==20 { target.outcomes.pop_front(); }
                        target.outcomes.push_back(false);
                        self.counters.failed=self.counters.failed.saturating_add(1);
                    }
                    Err(_) => return Err(io::Error::other("directory worker panic")),
                }
            } else {
                i += 1;
            }
        }
        let mut progress = false;
        for slot in 0..self.targets.len() {
            if self.tasks.len() >= MAX_ACTIVE {
                break;
            }
            let target = &mut self.targets[slot];
            if target.active || Instant::now() < target.next {
                continue;
            }
            target.next = Instant::now() + PERIOD;
            if target.signed&&!self.authority.lock().ok().is_some_and(|a|utc().is_ok_and(|now|a.sync_target_current(target.spec.peer,&target.spec.endpoint,now,Instant::now()))){
                target.healthy=None;self.counters.deferred=self.counters.deferred.saturating_add(1);continue;
            }
            let (Some(local), Some(peer)) = (
                self.identities.capture(self.local),
                self.identities.capture(target.spec.peer),
            ) else {
                self.counters.deferred = self.counters.deferred.saturating_add(1);
                continue;
            };
            let (Ok(handshake), Ok(bytes)) = (
                self.admission.reserve_handshake(),
                self.admission.reserve_bytes(MAX_EXCHANGE_BYTES * 4),
            ) else {
                self.counters.deferred = self.counters.deferred.saturating_add(1);
                continue;
            };
            let signed=target.signed;
            let endpoint = target.spec.endpoint.clone();
            let cancel = Arc::new(SocketCancellation::default());
            let task_cancel = cancel.clone();
            let authority = self.authority.clone();
            let inner = self.inner.clone();
            let outer = self.outer.clone();
            let (owned_local, owned_peer) = (local.clone(), peer.clone());
            let join = thread::Builder::new()
                .name("boreas-directory-sync".into())
                .spawn(move || {
                    let _credits: (HandshakeCredit, ByteCredit) = (handshake, bytes);
                    let current = || owned_local.is_current() && owned_peer.is_current() && (!signed||authority.lock().ok().is_some_and(|a|utc().is_ok_and(|now|a.sync_target_current(owned_peer.identity().peer_identity(),&endpoint,now,Instant::now()))));
                    let started=Instant::now();
                    let result = (|| {
                        if !current() {
                            return Err(TunnelError::Poisoned);
                        }
                        let until = Instant::now() + DEADLINE;
                        let mut client = match endpoint.transport() {
                            crate::EndpointTransport::Direct => {
                                crate::LinkClient::new_direct(inner()?)
                            }
                            crate::EndpointTransport::CdnWss => {
                                crate::LinkClient::new(outer()?, inner()?)
                            }
                        };
                        let observer = task_cancel.clone();
                        client = client.with_socket_observer(move |tcp| observer.observe(tcp));
                        let policy = SessionPolicy {
                            local: owned_local.identity().peer_identity(),
                            expected_peer: owned_peer.identity().peer_identity(),
                            path_role: if owned_local.identity().role()==boreas_crypto::NodeRole::Edge {PathRole::Cdn}else{PathRole::Dir},
                            security_mode: SecurityMode::E2eRequired,
                            suite: Suite::Pq768,
                            mtu_cap: 1360,
                            identity_registered: true,
                            allow_pq1024: false,
                            allow_hop_only: false,
                            allowed_peer_roles: vec![owned_peer.identity().role()],
                        };
                        let mut session = client.connect_until(endpoint.target(), policy, until)?;
                        let socket: TcpStream = task_cancel
                            .latest()
                            .map_err(TunnelError::from)?
                            .ok_or(TunnelError::Poisoned)?;
                        if !current() {
                            return Err(TunnelError::Poisoned);
                        }
                        let offered = {
                            let mut service =
                                authority.lock().map_err(|_| TunnelError::Poisoned)?;
                            service.next_page(utc()?)?
                        };
                        let originals = control::exchange(
                            &mut session,
                            &socket,
                            until,
                            Operation::Directory,
                            &offered,
                            current,
                        )?;
                        let mut service = authority.lock().map_err(|_| TunnelError::Poisoned)?;
                        service.ingest(&originals, utc()?, Instant::now())?;
                        Ok::<(), TunnelError>(())
                    })();
                    if let Err(error)=&result && std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some(){eprintln!("directory local={} peer={} failed={error:?}",owned_local.identity().node_id(),owned_peer.identity().node_id());}
                    task_cancel.cancel();
                    result.ok().map(|_|started.elapsed().as_millis().min(u128::from(u16::MAX)) as u16)
                });
            match join {
                Ok(join) => {
                    target.active = true;
                    self.tasks.push(Task {
                        slot,
                        cancel,
                        local,
                        peer,
                        join,
                        version:target.version,
                    });
                    progress = true;
                }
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
            self.targets[task.slot].active = false;
            if task.join.join().is_err() {
                panic = true;
            }
        }
        if panic {
            Err(io::Error::other("directory worker panic"))
        } else {
            Ok(())
        }
    }
}
impl Drop for DirectorySync {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
fn utc() -> Result<u64, TunnelError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_micros().try_into().ok())
        .ok_or(TunnelError::Poisoned)
}
