//! Public status recovery for a node whose authenticated hop is unavailable.
//! Locator/response confers no trust. Only Status is durably ingested through
//! the existing root-pinned status verifier; received roots/policy NEVER replace
//! the independently provisioned pin/context. No identity/business is fetched.
use std::{io,net::{SocketAddr,TcpStream},sync::{Arc,Mutex},thread::{self,JoinHandle},time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use crate::{TunnelError,resource::Admission,socket_cancellation::SocketCancellation};
use super::super::{authority::AuthorityService,control_wire::{ObjectKind,MAX_EXCHANGE_BYTES}};
const MAX_TARGETS:usize=16;const MAX_ACTIVE:usize=2;
const PERIOD:Duration=Duration::from_secs(5);const TIMEOUT:Duration=Duration::from_secs(3);
struct Target{address:SocketAddr,next:Instant,active:bool}
struct Task{slot:usize,cancel:Arc<SocketCancellation>,join:JoinHandle<bool>}
#[derive(Default,Clone,Copy,Debug)]pub struct RecoveryCounters{pub succeeded:u64,pub failed:u64,pub deferred:u64}
pub struct RecoverySync{authority:Arc<Mutex<AuthorityService>>,admission:Admission,targets:Vec<Target>,tasks:Vec<Task>,counters:RecoveryCounters}
impl RecoverySync{
    pub fn new(authority:Arc<Mutex<AuthorityService>>,admission:Admission)->Self{Self{authority,admission,targets:Vec::new(),tasks:Vec::new(),counters:RecoveryCounters::default()}}
    pub fn add(&mut self,address:SocketAddr)->io::Result<()>{
        if self.targets.len()>=MAX_TARGETS||address.port()==0||address.ip().is_unspecified()||address.ip().is_multicast()||self.targets.iter().any(|t|t.address==address){return Err(io::Error::new(io::ErrorKind::InvalidInput,"recovery locator rejected"));}
        self.targets.push(Target{address,next:Instant::now(),active:false});Ok(())
    }
    pub fn counters(&self)->RecoveryCounters{self.counters}
    pub fn active(&self)->usize{self.tasks.len()}
    pub fn tick(&mut self)->io::Result<bool>{
        let mut i=0;while i<self.tasks.len(){if self.tasks[i].join.is_finished(){let task=self.tasks.swap_remove(i);task.cancel.cancel();self.targets[task.slot].active=false;
            match task.join.join(){Ok(true)=>self.counters.succeeded=self.counters.succeeded.saturating_add(1),Ok(false)=>self.counters.failed=self.counters.failed.saturating_add(1),Err(_)=>return Err(io::Error::other("recovery sync panic")),}
        }else{i+=1;}}
        let mut progress=false;
        for slot in 0..self.targets.len(){if self.tasks.len()>=MAX_ACTIVE{break;}let target=&mut self.targets[slot];if target.active||Instant::now()<target.next{continue;}target.next=Instant::now()+PERIOD;
            let(Ok(handshake),Ok(bytes))=(self.admission.reserve_handshake(),self.admission.reserve_bytes(MAX_EXCHANGE_BYTES*2))else{self.counters.deferred=self.counters.deferred.saturating_add(1);continue;};
            let address=target.address;let cancel=Arc::new(SocketCancellation::default());let registry=cancel.clone();let authority=self.authority.clone();
            let join=thread::Builder::new().name("boreas-recovery-sync".into()).spawn(move||{
                let(_handshake,_bytes)=(handshake,bytes);
                let result=(||{let until=Instant::now()+TIMEOUT;let socket=TcpStream::connect_timeout(&address,TIMEOUT)?;registry.observe(&socket)?;
                    let public=super::fetch(&socket,until)?;
                    let status:Vec<_>=public.into_iter().filter(|object|object.kind==ObjectKind::Status).collect();
                    if status.is_empty(){return Err(TunnelError::Poisoned);}
                    let utc=SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d|d.as_micros().try_into().ok()).ok_or(TunnelError::Poisoned)?;
                    authority.lock().map_err(|_|TunnelError::Poisoned)?.ingest(&status,utc,Instant::now())?;Ok::<(),TunnelError>(())
                })();registry.cancel();result.is_ok()
            });
            match join{Ok(join)=>{target.active=true;self.tasks.push(Task{slot,cancel,join});progress=true;},Err(e)=>{cancel.cancel();return Err(e);}}
        }Ok(progress)
    }
    pub fn cancel_all(&self){for task in &self.tasks{task.cancel.cancel();}}
    pub fn shutdown(&mut self)->io::Result<()>{self.cancel_all();let mut panic=false;for task in self.tasks.drain(..){self.targets[task.slot].active=false;panic|=task.join.join().is_err();}if panic{Err(io::Error::other("recovery sync panic"))}else{Ok(())}}
}
impl Drop for RecoverySync{fn drop(&mut self){let _=self.shutdown();}}
