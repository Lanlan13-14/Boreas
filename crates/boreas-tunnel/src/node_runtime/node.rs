//! Unified node lifecycle: one real TUN owner plus an independently owned
//! control thread. It does not require a business route at startup. No control
//! locks, disk reads or handshakes are performed in a packet turn.
use std::{io,sync::atomic::{AtomicBool,Ordering},time::Duration};
use super::{control_owner::ControlThread,owner::{RuntimeOwner,RuntimeHandle,OwnerCounters}};
pub struct NodeOwner{packets:RuntimeOwner,control:ControlThread,business:Option<super::business::BusinessThread>,closed:bool}
impl NodeOwner{
    pub fn new(packets:RuntimeOwner,control:ControlThread)->io::Result<Self>{
        if !control.is_running(){return Err(io::Error::other("node control owner unavailable"));}
        Ok(Self{packets,control,business:None,closed:false})
    }
    pub fn with_business(mut self,business:super::business::BusinessThread)->io::Result<Self>{if !business.is_running(){return Err(io::Error::other("node business owner unavailable"));}self.business=Some(business);Ok(self)}
    /// Independent services can request bounded worker installation, never
    /// access the TUN descriptor or use this queue as route authorization.
    pub fn verify_tun(&self)->io::Result<()>{self.packets.verify_tun().map_err(|_|io::Error::other("real TUN verification failed"))}
    pub fn handle(&self)->RuntimeHandle{self.packets.handle()}
    pub fn counters(&self)->OwnerCounters{self.packets.counters()}
    pub fn worker_count(&self)->usize{self.packets.worker_count()}
    pub fn route_count(&self)->usize{self.packets.route_count()}
    pub fn tick(&mut self)->io::Result<bool>{
        if self.closed{return Err(io::Error::other("node owner closed"));}
        if self.business.as_ref().is_some_and(|b|!b.is_running()){let _=self.shutdown();return Err(io::Error::other("node business owner stopped"));}
        if !self.control.is_running(){let _=self.shutdown();return Err(io::Error::other("node control owner stopped"));}
        match self.packets.tick(){Ok(progress)=>Ok(progress),Err(_)=>{let _=self.shutdown();Err(io::Error::other("node packet owner failed"))}}
    }
    /// Call only after a no-progress tick. Real TUN and channel readiness wake
    /// immediately; the existing 10 ms cap bounds control/stop rechecks.
    pub fn wait(&self, maximum: Duration) -> io::Result<()> {
        self.packets.wait(maximum).map_err(|_| io::Error::other("node packet wait failed"))
    }
    pub fn run_until(&mut self,stop:&AtomicBool)->io::Result<OwnerCounters>{
        let outcome=(||{while !stop.load(Ordering::Acquire){if !self.tick()?{self.wait(Duration::from_millis(10))?;}}Ok(self.counters())})();
        let teardown=self.shutdown();match(outcome,teardown){(Ok(counters),Ok(()))=>Ok(counters),(Err(e),_)|(_,Err(e))=>Err(e)}
    }
    /// Retire all business before control teardown. Packet threads do not hold
    /// the control authority mutex; this order cannot wait on network work.
    pub fn shutdown(&mut self)->io::Result<()>{
        self.closed=true;
        let packets=self.packets.shutdown().is_err();let business=self.business.as_mut().is_some_and(|b|b.shutdown().is_err());let control=self.control.shutdown().is_err();
        if packets||business||control{Err(io::Error::other("node worker teardown failed"))}else{Ok(())}
    }
}
impl Drop for NodeOwner{fn drop(&mut self){let _=self.shutdown();}}
