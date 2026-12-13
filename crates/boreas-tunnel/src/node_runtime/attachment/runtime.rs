//! Single bounded background attachment/renewal worker. The control owner
//! ticks/reaps it; no socket waits or signer locks run on the TUN thread.
use super::{AttachmentOwner,CompletedAttachment,prelude::IdentityPreludeClient,utc};
use crate::{Endpoint,EndpointTransport,PeerIdentity,SessionPolicy,TunnelError,resource::Admission,socket_cancellation::SocketCancellation};
use crate::node_runtime::{authority::AuthorityService,directory_sync::{InnerFactory,OuterFactory}};
use boreas_pki::{attachment_signer::EdgeAttachmentSigner,root_authorization::VerifiedIssuerAuthorization};
use boreas_proto::{SecurityMode,messages::{PathRole,Suite}};
use std::{io,sync::{Arc,Mutex},thread::{self,JoinHandle},time::{Duration,Instant}};
/// Endpoint is checked against exact current signed Core locators before each
/// dial. Prelude is public, self-only and confers no trust; TLS still proves
/// the exact peer after receipt. No expected Core is learned from its ACK.
#[derive(Clone)]
pub struct AttachmentTarget{pub peer:PeerIdentity,pub endpoint:Endpoint,pub grant:VerifiedIssuerAuthorization,pub prelude_url:Option<String>}
struct Worker{cancel:Arc<SocketCancellation>,join:JoinHandle<bool>,slot:usize}
pub struct AttachmentRuntime{owner:Arc<Mutex<AttachmentOwner>>,authority:Arc<Mutex<AuthorityService>>,admission:Admission,inner:Arc<InnerFactory>,outer:Arc<OuterFactory>,targets:Vec<AttachmentTarget>,discovery:Option<Vec<VerifiedIssuerAuthorization>>,neighbors:Vec<boreas_proto::objects::Neighbor>,failed_target:Option<u16>,cursor:usize,worker:Option<Worker>,next:Instant,stopped:bool}
impl AttachmentRuntime{
 pub fn new(authority:Arc<Mutex<AuthorityService>>,signer:EdgeAttachmentSigner,local:PeerIdentity,admission:Admission,inner:Arc<InnerFactory>,outer:Arc<OuterFactory>)->Self{
  Self{owner:Arc::new(Mutex::new(AttachmentOwner::new(authority.clone(),signer,local).with_system_clock())),authority,admission,inner,outer,targets:Vec::new(),discovery:None,neighbors:Vec::new(),failed_target:None,cursor:0,worker:None,next:Instant::now(),stopped:false}
 }
 pub fn with_discovery(mut self,grants:Vec<VerifiedIssuerAuthorization>)->Self{self.discovery=Some(grants);self}
 pub fn set_neighbors(&mut self,neighbors:Vec<boreas_proto::objects::Neighbor>){self.neighbors=neighbors;}
 fn discover(&mut self)->io::Result<()>{
  let Some(grants)=&self.discovery else{return Ok(());};
  let now=utc().map_err(|_|io::Error::other("attachment clock"))?;
  let a=self.authority.lock().map_err(|_|io::Error::other("attachment authority"))?;
  let mut candidates=Vec::new();
  for epoch in a.identities().snapshot(){
   let peer=epoch.identity().peer_identity();if peer.role!=boreas_crypto::NodeRole::Core{continue;}
   let Ok(endpoints)=a.current_endpoints(&epoch,now,Instant::now())else{continue;};
   let Some(grant)=grants.iter().find(|g|g.issuer_record().authority==(boreas_pki::Authority::CoreOperationalKey{core_id:((peer.node_id>>8)+1)as u8})&&g.issuer_record().issuer_key_id==endpoints.body().issuer&&g.issuer_record().issuer_generation==endpoints.body().issuer_generation)else{continue;};
   let locators=&endpoints.body().locators;
   let Some(url)=locators.iter().find(|l|l.service==boreas_proto::node_directory::Service::Attachment).map(|l|l.url.clone())else{continue;};
   let Some(prelude)=locators.iter().find(|l|l.service==boreas_proto::node_directory::Service::IdentityPrelude).map(|l|l.url.clone())else{continue;};
   candidates.push((peer,url,prelude,grant.clone()));
  }
  drop(a);
  candidates.sort_by_key(|(peer,..)|{let core=((peer.node_id>>8)+1)as u8;let metric=self.neighbors.iter().find(|n|n.peer_core_id==core);(metric.map_or(u16::MAX,|n|n.rtt_p50_ms),peer.node_id)});
  for(peer,url,prelude,grant)in candidates{
   let endpoint=if let Some(addr)=url.strip_prefix("direct://"){Endpoint::direct(addr.parse().map_err(|_|io::Error::other("attachment address"))?)}else{
    use crate::ws_endpoint::{WsEndpoint,WsEndpointResolver,SystemWsEndpointResolver};
    let ws=WsEndpoint::parse(&url).map_err(|_|io::Error::other("attachment URL"))?;
    let addresses=SystemWsEndpointResolver.resolve(ws.url().host(),ws.url().port(),Instant::now()+Duration::from_secs(1)).map_err(|_|io::Error::other("attachment DNS"))?;
    let Some(address)=addresses.first().copied()else{continue;};
    Endpoint::cdn_wss(crate::ClientTarget{address,ws_host:ws.ws_host(),tls_server_name:ws.tls_name().into(),path:ws.url().request_target()}).map_err(|_|io::Error::other("attachment endpoint"))?.with_addresses(addresses).map_err(|_|io::Error::other("attachment endpoint"))?
   };
   let unchanged=self.targets.iter().any(|t|t.peer==peer&&super::endpoint_matches(&t.endpoint,&url)&&t.prelude_url.as_ref()==Some(&prelude)&&t.grant.issuer_record()==grant.issuer_record());
   if !unchanged{let _=self.add(AttachmentTarget{peer,endpoint,grant,prelude_url:Some(prelude)});}
  }
  let active=self.owner.lock().map_err(|_|io::Error::other("attachment owner"))?.active().map(|a|u16::from(a.target_core_id.saturating_sub(1))*256+1);
  self.targets.sort_by_key(|t|{let core=((t.peer.node_id>>8)+1)as u8;let metric=self.neighbors.iter().find(|n|n.peer_core_id==core);(self.failed_target==Some(t.peer.node_id),active!=Some(t.peer.node_id),metric.map_or(u16::MAX,|n|n.rtt_p50_ms),t.peer.node_id)});self.cursor=0;
  Ok(())
 }
 pub fn with_ttl(self,ttl_us:u64)->io::Result<Self>{
  if ttl_us==0||ttl_us>60_000_000{return Err(io::Error::other("attachment TTL bound"));}
  self.owner.lock().map_err(|_|io::Error::other("attachment owner poisoned"))?.ttl=ttl_us;Ok(self)
 }
 pub fn add(&mut self,target:AttachmentTarget)->io::Result<()>{
  let now=utc().map_err(|_|io::Error::other("attachment clock"))?;let a=self.authority.lock().map_err(|_|io::Error::other("attachment authority"))?;
  if !super::target_current(&a,&target,now,Instant::now())||target.peer.role!=boreas_crypto::NodeRole::Core{return Err(io::Error::other("attachment target not currently root-authorized"));}
  if let Some(url)=&target.prelude_url{boreas_proto::node_directory::validate_url(url).map_err(|_|io::Error::other("invalid identity prelude URL"))?;}
  if let Some(slot)=self.targets.iter().position(|t|t.peer.node_id==target.peer.node_id){if let Some(worker)=&self.worker && worker.slot==slot{worker.cancel.cancel();}self.targets[slot]=target;self.next=Instant::now();return Ok(());}
  if self.targets.len()>=16{return Err(io::Error::other("attachment target bound"));}self.targets.push(target);Ok(())
 }
 pub fn active(&self)->Option<CompletedAttachment>{let mut owner=self.owner.lock().ok()?;owner.tick(utc().ok()?,Instant::now());owner.active().cloned()}
 pub fn tick(&mut self)->io::Result<bool>{
  if self.stopped{return Err(io::Error::other("attachment runtime stopped"));}
  let observed=utc().map_err(|_|io::Error::other("attachment clock"))?;
  self.owner.lock().map_err(|_|io::Error::other("attachment owner poisoned"))?.tick(observed,Instant::now());
  if let Some(worker)=&self.worker{
   let target=&self.targets[worker.slot];let current=self.authority.lock().ok().is_some_and(|a|utc().is_ok_and(|now|super::target_current(&a,target,now,Instant::now())));if !current{worker.cancel.cancel();}
   if !worker.join.is_finished(){return Ok(false);}
  }
  let mut progress=false;
  if let Some(worker)=self.worker.take(){worker.cancel.cancel();let success=worker.join.join().map_err(|_|io::Error::other("attachment worker panic"))?;if !success{self.failed_target=Some(self.targets[worker.slot].peer.node_id);self.cursor=(worker.slot+1)%self.targets.len().max(1);self.next=Instant::now()+Duration::from_secs(1);}else{self.failed_target=None;self.next=self.owner.lock().map_err(|_|io::Error::other("attachment owner poisoned"))?.next_due().unwrap_or_else(Instant::now);}progress=true;}
  let mono=Instant::now();if mono>=self.next{self.discover()?;}
  if self.targets.is_empty()||mono<self.next{return Ok(progress);}
  let target=self.targets[self.cursor].clone();let owner=self.owner.clone();let authority=self.authority.clone();let inner=self.inner.clone();let outer=self.outer.clone();let admission=self.admission.clone();
  let Ok(handshake)=admission.reserve_handshake()else{self.next=mono+Duration::from_millis(100);return Ok(progress);};let Ok(bytes)=admission.reserve_bytes(128*1024)else{self.next=mono+Duration::from_millis(100);return Ok(progress);};
  let cancel=Arc::new(SocketCancellation::default());let registry=cancel.clone();let slot=self.cursor;
  let join=thread::Builder::new().name("boreas-attachment-renew".into()).spawn(move||{
   let(_handshake,_bytes)=(handshake,bytes);let result=(||{
    let now=utc()?;let deadline=Instant::now()+Duration::from_secs(5);
    let pending=owner.lock().map_err(|_|TunnelError::Poisoned)?.begin(target.peer,target.grant.clone(),now,Instant::now())?;
    if let Some(url)=&target.prelude_url{
     let raw={let a=authority.lock().map_err(|_|TunnelError::Poisoned)?;super::identity(&a,pending.local.identity().node_id())?};
     let client=if url.starts_with("direct://"){IdentityPreludeClient::direct()}else{IdentityPreludeClient::wss(outer()?)};let observed=registry.clone();client.with_socket_observer(move|tcp|observed.observe(tcp)).submit(url,&raw,deadline,&admission)?;
    }
    let current=||pending.local.is_current()&&pending.target.is_current()&&authority.lock().ok().is_some_and(|a|utc().is_ok_and(|now|super::target_current(&a,&target,now,Instant::now())));
    if !current(){return Err(TunnelError::Poisoned);}
    let mut client=match target.endpoint.transport(){EndpointTransport::Direct=>crate::LinkClient::new_direct(inner()?),EndpointTransport::CdnWss=>crate::LinkClient::new(outer()?,inner()?)};let observed=registry.clone();client=client.with_socket_observer(move|tcp|observed.observe(tcp));
    let policy=SessionPolicy{local:pending.local.identity().peer_identity(),expected_peer:target.peer,path_role:PathRole::Cdn,security_mode:SecurityMode::E2eRequired,suite:Suite::Pq768,mtu_cap:1360,identity_registered:true,allow_pq1024:false,allow_hop_only:false,allowed_peer_roles:vec![boreas_crypto::NodeRole::Core]};
    let mut session=client.connect_target_until(&target.endpoint,policy,deadline)?;let socket=registry.latest()?.ok_or(TunnelError::Poisoned)?;if !current(){return Err(TunnelError::Poisoned);}let raw=pending.exchange(&mut session,&socket)?;
    owner.lock().map_err(|_|TunnelError::Poisoned)?.complete(pending,&raw,utc()?,Instant::now())?;Ok::<(),TunnelError>(())
   })();registry.cancel();result.is_ok()
  });
  match join{Ok(join)=>{self.worker=Some(Worker{cancel,join,slot});Ok(true)},Err(e)=>{cancel.cancel();Err(e)}}
 }
 pub fn cancel_all(&self){if let Some(worker)=&self.worker{worker.cancel.cancel();}}
 pub fn shutdown(&mut self)->io::Result<()>{self.stopped=true;if let Some(worker)=self.worker.take(){worker.cancel.cancel();worker.join.join().map_err(|_|io::Error::other("attachment worker panic"))?;}Ok(())}
}
impl Drop for AttachmentRuntime{fn drop(&mut self){let _=self.shutdown();}}
