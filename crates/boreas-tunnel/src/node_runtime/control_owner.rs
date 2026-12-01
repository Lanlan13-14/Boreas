//! Long-lived control owner, separate from the sole TUN packet owner. No route
//! is an ordinary recovery-only state. Failure withdraws all identity guards;
//! stopping cancels all ingress/sync/recovery work before joining any of it.
use super::{
    authority::AuthorityService,
    control_wire::{ObjectKind, RawObject},
    directory_sync::DirectorySync,
    ingress::IngressOwner,
    recovery::server::RecoveryOwner,
};
use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub struct ControlOwner {
    authority: Arc<Mutex<AuthorityService>>,
    pub ingress: IngressOwner,
    pub sync: DirectorySync,
    recovery: Option<RecoveryOwner>,
    recovery_sync: Option<super::recovery::sync::RecoverySync>,
    public: Vec<RawObject>,
    refresh: Instant,
    publication: Option<super::publication::PublicationOwner>,
    bootstrap: Vec<super::bootstrap::server::BootstrapOwner>,
    bootstrap_sync: Option<super::bootstrap::sync::BootstrapSync>,
    local_node: Option<u16>,
    attachment: Option<super::attachment::AttachmentRuntime>,
    preludes: Vec<super::attachment::prelude::IdentityPreludeOwner>,
}
impl ControlOwner {
    pub fn new(
        authority: Arc<Mutex<AuthorityService>>,
        ingress: IngressOwner,
        sync: DirectorySync,
        recovery: Option<RecoveryOwner>,
        public: Vec<RawObject>,
    ) -> io::Result<Self> {
        // These are pinned, PUBLIC roots/policy inputs; status always comes
        // from the durable store, never from an unrelated publisher cache.
        if public
            .iter()
            .any(|o| !matches!(o.kind, ObjectKind::Roots | ObjectKind::Policy))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid public recovery source",
            ));
        }
        super::control_wire::write_objects(
            &mut io::sink(),
            super::control_wire::Operation::Recovery,
            &public,
        )?;
        Ok(Self {
            authority,
            ingress,
            sync,
            recovery,
            recovery_sync: None,
            public,
            refresh: Instant::now(),
            publication: None,
            bootstrap:Vec::new(),bootstrap_sync:None,local_node:None,attachment:None,preludes:Vec::new(),
        })
    }
    pub fn with_bootstrap(mut self,local:u16,servers:Vec<super::bootstrap::server::BootstrapOwner>,sync:super::bootstrap::sync::BootstrapSync)->io::Result<Self>{
        if servers.len()>8{return Err(io::Error::new(io::ErrorKind::InvalidInput,"too many bootstrap listeners"));}
        self.local_node=Some(local);self.bootstrap=servers;self.bootstrap_sync=Some(sync);Ok(self)
    }
    pub fn with_attachment(mut self,runtime:Option<super::attachment::AttachmentRuntime>,preludes:Vec<super::attachment::prelude::IdentityPreludeOwner>)->io::Result<Self>{if preludes.len()>8{return Err(io::Error::other("too many identity prelude listeners"));}self.attachment=runtime;self.preludes=preludes;Ok(self)}
    pub fn with_publication(mut self,owner:super::publication::PublicationOwner)->Self{self.publication=Some(owner);self}
    pub fn with_recovery_sync(mut self, sync: super::recovery::sync::RecoverySync) -> Self { self.recovery_sync = Some(sync); self }
    pub fn tick(&mut self) -> io::Result<bool> {
        let mut progress = false;
        if let Some(publication)=&mut self.publication {
            let utc=SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d|d.as_micros().try_into().ok()).ok_or_else(||io::Error::other("clock unavailable"))?;
            progress|=publication.tick(utc,Instant::now(),self.sync.healthy_neighbors(Instant::now()))?;
        }
        if Instant::now() >= self.refresh {
            let utc = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| io::Error::other("clock unavailable"))?
                .as_micros()
                .try_into()
                .map_err(|_| io::Error::other("clock overflow"))?;
            // Disk work stays on THIS owner thread; a data worker only sees
            // the already-published immutable time-bounded identity epochs.
            let mut authority = self
                .authority
                .lock()
                .map_err(|_| io::Error::other("authority poisoned"))?;
            let _ = authority.current_count(SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_micros().try_into().map_err(io::Error::other)?, Instant::now());
            if let Some(recovery) = &self.recovery {
                let mut public = self.public.clone();
                if let Some(raw) = authority.status().relayable_snapshot_original() {
                    public.push(RawObject {
                        kind: ObjectKind::Status,
                        bytes: raw.to_vec(),
                    });
                }
                recovery.publish(public)?;
            }
            if let Some(local)=self.local_node {
                for server in &self.bootstrap {
                    match super::bootstrap::BootstrapBundle::from_authority(&authority,local,utc,Instant::now()){
                        Ok(bundle)=>server.publish(bundle)?,Err(_)=>server.withdraw()?,
                    }
                }
            }
            self.refresh = Instant::now() + Duration::from_millis(50);
            progress = true;
        }
        if let Some(sync)=&mut self.bootstrap_sync {
            progress|=sync.tick()?;
            for target in sync.take_ready(){
                // Bootstrap evidence may race an endpoint update. Dropping the
                // locator is safe; the periodic fetch retries current proof.
                let _=self.sync.add_signed(target);
            }
        }
        for server in &mut self.bootstrap {progress|=server.tick()?;}
        for prelude in &mut self.preludes {progress|=prelude.tick()?;}
        if let Some(attachment)=&mut self.attachment {attachment.set_neighbors(self.sync.healthy_neighbors(Instant::now()));progress|=attachment.tick()?;}
        progress |= self.ingress.tick()?;
        progress |= self.sync.tick()?;
        if let Some(sync) = &mut self.recovery_sync { progress |= sync.tick()?; }
        if let Some(recovery) = &mut self.recovery {
            progress |= recovery.tick()?;
        }
        Ok(progress)
    }
    pub fn shutdown(&mut self) -> io::Result<()> {
        if let Ok(authority) = self.authority.lock() {
            authority.identities().clear();
        }
        self.ingress.cancel_all();
        for prelude in &self.preludes{prelude.cancel_all();}
        if let Some(attachment)=&self.attachment{attachment.cancel_all();}
        for server in &self.bootstrap {server.cancel_all();}
        if let Some(sync)=&self.bootstrap_sync {sync.cancel_all();}
        self.sync.cancel_all();
        if let Some(sync) = &self.recovery_sync { sync.cancel_all(); }
        if let Some(recovery) = &self.recovery {
            recovery.cancel_all();
        }
        let mut failed = self.ingress.shutdown().is_err();
        for prelude in &mut self.preludes{failed|=prelude.shutdown().is_err();}
        if let Some(attachment)=&mut self.attachment{failed|=attachment.shutdown().is_err();}
        for server in &mut self.bootstrap{failed|=server.shutdown().is_err();}
        if let Some(sync)=&mut self.bootstrap_sync{failed|=sync.shutdown().is_err();}
        failed |= self.sync.shutdown().is_err();
        if let Some(sync) = &mut self.recovery_sync { failed |= sync.shutdown().is_err(); }
        if let Some(recovery) = &mut self.recovery {
            failed |= recovery.shutdown().is_err();
        }
        if failed {
            Err(io::Error::other("control worker teardown failed"))
        } else {
            Ok(())
        }
    }
    pub fn spawn(self) -> io::Result<ControlThread> {
        let stopped = Arc::new(AtomicBool::new(false));
        let healthy = Arc::new(AtomicBool::new(true));
        let stop = stopped.clone();
        let health = healthy.clone();
        let join = thread::Builder::new()
            .name("boreas-control-owner".into())
            .spawn(move || {
                let mut owner = self;
                let outcome = (|| {
                    while !stop.load(Ordering::Acquire) {
                        if !owner.tick()? {
                            thread::park_timeout(Duration::from_millis(2));
                        }
                    }
                    Ok::<(), io::Error>(())
                })();
                if let Err(error)=&outcome && std::env::var_os("BOREAS_RUNTIME_DIAGNOSTICS").is_some(){eprintln!("control owner stopped: {error:?}");}
                health.store(false, Ordering::Release);
                let teardown = owner.shutdown();
                outcome.and(teardown)
            })?;
        Ok(ControlThread {
            stopped,
            healthy,
            join: Some(join),
        })
    }
}
impl Drop for ControlOwner {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
pub struct ControlThread {
    stopped: Arc<AtomicBool>,
    healthy: Arc<AtomicBool>,
    join: Option<JoinHandle<io::Result<()>>>,
}
impl ControlThread {
    pub fn is_running(&self) -> bool {
        self.healthy.load(Ordering::Acquire) && self.join.as_ref().is_some_and(|j| !j.is_finished())
    }
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.stopped.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            join.thread().unpark();
            join.join()
                .map_err(|_| io::Error::other("control owner panic"))?
        } else {
            Ok(())
        }
    }
}
impl Drop for ControlThread {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
