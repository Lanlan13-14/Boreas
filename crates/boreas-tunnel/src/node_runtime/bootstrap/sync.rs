//! Periodic public bootstrap fetch workers. No expected Core/SPKI is taken from
//! config. Returned directory targets exist only after pinned durable ingestion
//! and an exact current CorePeer join. Parent control owner drains `take_ready`.
use super::{BootstrapClient, BootstrapBundle};
use crate::{TunnelError, Endpoint, ClientTarget, VerifiedNodeIdentity, resource::{Admission,ByteCredit},
    socket_cancellation::SocketCancellation, ws_endpoint::{WsEndpoint,SystemWsEndpointResolver,WsEndpointResolver}};
use super::super::{authority::AuthorityService, directory_sync::{OuterFactory, SyncTarget},identity::IdentityEpoch,control_wire::ObjectKind};
use std::{io,sync::{Arc,Mutex},thread::{self,JoinHandle},time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const MAX_TARGETS:usize=16;
const MAX_ACTIVE:usize=2;
const TIMEOUT:Duration=Duration::from_secs(5);
const PERIOD:Duration=Duration::from_secs(5);
struct Target { url:String, next:Instant, active:bool }
struct Ready { target:SyncTarget, epoch:IdentityEpoch, identity:Vec<u8>, endpoint_hash:[u8;32], _credit:ByteCredit }
struct Task { slot:usize,cancel:Arc<SocketCancellation>,join:JoinHandle<Result<Ready,TunnelError>> }
#[derive(Default,Clone,Copy,Debug)]
pub struct BootstrapCounters { pub succeeded:u64,pub failed:u64,pub deferred:u64 }
pub struct BootstrapSync {
    authority:Arc<Mutex<AuthorityService>>, admission:Admission, outer:Arc<OuterFactory>,
    targets:Vec<Target>,tasks:Vec<Task>,ready:Vec<Ready>,counters:BootstrapCounters,stopped:bool,
}
fn utc()->Result<u64,TunnelError>{SystemTime::now().duration_since(UNIX_EPOCH).ok()
    .and_then(|d|d.as_micros().try_into().ok()).ok_or(TunnelError::Poisoned)}
impl BootstrapSync {
    pub fn new(authority:Arc<Mutex<AuthorityService>>, admission:Admission, outer:Arc<OuterFactory>)->Self {
        Self{authority,admission,outer,targets:Vec::new(),tasks:Vec::new(),ready:Vec::new(),counters:BootstrapCounters::default(),stopped:false}
    }
    pub fn add(&mut self,url:&str)->io::Result<()> {
        boreas_proto::node_directory::validate_url(url).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"bootstrap URL"))?;
        if self.stopped||self.targets.len()>=MAX_TARGETS||self.targets.iter().any(|t|t.url==url){return Err(io::Error::new(io::ErrorKind::InvalidInput,"bootstrap target"));}
        self.targets.push(Target{url:url.into(),next:Instant::now(),active:false});Ok(())
    }
    pub fn active(&self)->usize{self.tasks.len()}
    pub fn counters(&self)->BootstrapCounters{self.counters}
    /// Targets remain ordinary locators, not retained permissions. DirectorySync
    /// must check the exact live peer at handshake, as its existing API does.
    pub fn take_ready(&mut self)->Vec<SyncTarget>{
        let Ok(now)=utc() else { self.ready.clear(); return Vec::new(); };
        let mono=Instant::now();
        let Ok(owner)=self.authority.lock() else { self.ready.clear(); return Vec::new(); };
        self.ready.drain(..).filter(|r|{
            if !r.epoch.is_current(){return false;}
            let Ok(endpoints)=owner.current_endpoints(&r.epoch,now,mono) else{return false;};
            let Ok(membership)=owner.membership(now) else{return false;};
            endpoints.hash()==r.endpoint_hash && boreas_pki::node_directory::verify_core_peer(
                &r.identity,owner.directory().verifier().trust(),membership,endpoints,&owner.policy(),owner.status(),now,mono).is_ok()
        }).map(|r|r.target).collect()
    }
    pub fn tick(&mut self)->io::Result<bool>{
        if self.stopped{return Err(io::Error::other("bootstrap sync stopped"));}
        let mut progress=false;let mut i=0;
        while i<self.tasks.len(){if self.tasks[i].join.is_finished(){let task=self.tasks.swap_remove(i);task.cancel.cancel();self.targets[task.slot].active=false;
            match task.join.join(){Ok(Ok(ready))=>{self.counters.succeeded=self.counters.succeeded.saturating_add(1);if self.ready.len()<MAX_TARGETS{self.ready.push(ready);}},Ok(Err(_))=>self.counters.failed=self.counters.failed.saturating_add(1),Err(_)=>return Err(io::Error::other("bootstrap sync panic")),}progress=true;
        }else{i+=1;}}
        for slot in 0..self.targets.len(){if self.tasks.len()>=MAX_ACTIVE||self.ready.len()>=MAX_TARGETS{break;}let target=&mut self.targets[slot];if target.active||Instant::now()<target.next{continue;}target.next=Instant::now()+PERIOD;
            // Charge before creating a thread, DNS lookup or outer TLS factory.
            let(Ok(handshake),Ok(bytes))=(self.admission.reserve_handshake(),self.admission.reserve_bytes(super::BUFFER_BUDGET))else{self.counters.deferred=self.counters.deferred.saturating_add(1);continue;};
            let url=target.url.clone();let cancel=Arc::new(SocketCancellation::default());let registry=cancel.clone();let authority=self.authority.clone();let outer=self.outer.clone();let deadline=Instant::now()+TIMEOUT;
            match thread::Builder::new().name("boreas-bootstrap-sync".into()).spawn(move||{
                let _handshake=handshake;
                let result=(||{
                    let client=if url.starts_with("direct://"){BootstrapClient::direct()}else{BootstrapClient::wss(outer()?)};
                    let observer=registry.clone();let client=client.with_socket_observer(move|tcp|observer.observe(tcp));
                    // Already owns global admission; avoid a second nested slot.
                    let bundle=client.transport.transaction(&url,deadline,|io|{
                        io.write_all(super::MAGIC)?;io.flush()?;Ok(BootstrapBundle::read(io)?)
                    })?;
                    let mut owner=authority.lock().map_err(|_|TunnelError::Poisoned)?;
                    let utc=utc()?;let mono=Instant::now();
                    owner.ingest(bundle.objects(),utc,mono)?;
                    let epoch=owner.identities().snapshot().into_iter().find(|epoch|epoch.identity().node_id()==bundle.node_id()).ok_or(TunnelError::Poisoned)?;
                    let endpoint=owner.current_endpoints(&epoch,utc,mono)?;
                    let membership=owner.membership(utc)?;
                    let identity=bundle.objects().iter().find(|o|o.kind==ObjectKind::Identity).ok_or(TunnelError::Poisoned)?;
                    let proof=boreas_pki::node_directory::verify_core_peer(&identity.bytes,owner.directory().verifier().trust(),membership,endpoint,&owner.policy(),owner.status(),utc,mono).map_err(|_|TunnelError::Poisoned)?;
                    proof.check_current(utc,mono).map_err(|_|TunnelError::Poisoned)?;
                    let verified=VerifiedNodeIdentity::from_verified_object(proof.identity(),&owner.policy())?;
                    let locators=proof.endpoints().body().locators.iter().filter(|locator|locator.service==boreas_proto::node_directory::Service::Directory).cloned().collect::<Vec<_>>();let endpoint_hash=proof.endpoints().hash();let peer=verified.peer_identity();let original_identity=identity.bytes.clone();drop(owner);
                    let mut selected=None;
                    for locator in locators {
                        if let Some(address)=locator.url.strip_prefix("direct://") {
                            let address=address.parse().map_err(|_|TunnelError::Poisoned)?;selected=Some(Endpoint::direct(address));break;
                        }
                        let endpoint=WsEndpoint::parse(&locator.url)?;
                        let addresses=SystemWsEndpointResolver.resolve(endpoint.url().host(),endpoint.url().port(),deadline)?;
                        if let Some(address)=addresses.first().copied(){selected=Some(Endpoint::cdn_wss(ClientTarget{address,ws_host:endpoint.ws_host(),tls_server_name:endpoint.tls_name().into(),path:endpoint.url().request_target()})?.with_addresses(addresses)?);break;}
                    }
                    if !epoch.is_current()||Instant::now()>=deadline{return Err(TunnelError::Timeout);}
                    let endpoint=selected.ok_or(TunnelError::Poisoned)?;
                    Ok(Ready{target:SyncTarget{peer,endpoint},epoch,identity:original_identity,endpoint_hash,_credit:bytes})
                })();if let Err(error)=&result && std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some(){eprintln!("bootstrap url={url} failed={error:?}");}registry.cancel();result
            }){Ok(join)=>{target.active=true;self.tasks.push(Task{slot,cancel,join});progress=true;},Err(error)=>{cancel.cancel();return Err(error);}}
        }Ok(progress)
    }
    pub fn cancel_all(&self){for task in &self.tasks{task.cancel.cancel();}}
    pub fn shutdown(&mut self)->io::Result<()>{self.stopped=true;self.cancel_all();let mut panic=false;for task in self.tasks.drain(..){self.targets[task.slot].active=false;panic|=task.join.join().is_err();}self.ready.clear();if panic{Err(io::Error::other("bootstrap sync panic"))}else{Ok(())}}
}
impl Drop for BootstrapSync{fn drop(&mut self){let _=self.shutdown();}}
