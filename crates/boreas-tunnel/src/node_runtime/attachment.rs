//! Authenticated, bounded Edge -> Core attachment transaction and renewal.
//! No TOML role or numeric slot is an attachment. A new lease becomes visible
//! only after BOTH exact signatures pass durable AuthorityService ingestion.
pub mod prelude;
mod runtime;
pub use runtime::{AttachmentRuntime,AttachmentTarget};
use super::{authority::AuthorityService,control,control_wire::{ObjectKind,Operation,RawObject},identity::IdentityEpoch,ingress::IngressHandler};
use crate::{PeerIdentity,TunnelError,session::EstablishedSession,directory::{DirectoryKey,DirectoryObjectKind}};
use boreas_pki::{attachment_signer::{AttachmentAuthorization,AttachmentProposal,CoreAttachmentSigner,EdgeAttachmentSigner},root_authorization::VerifiedIssuerAuthorization};
use boreas_proto::objects::ObjectBody;
use std::{net::TcpStream,sync::{Arc,Mutex},time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const EXCHANGE:Duration=Duration::from_secs(5);
const TTL:u64=60_000_000;
fn endpoint_matches(endpoint:&crate::Endpoint,url:&str)->bool{
 match endpoint.transport(){crate::EndpointTransport::Direct=>url==format!("direct://{}",endpoint.target().address),crate::EndpointTransport::CdnWss=>crate::ws_endpoint::WsUrl::parse(url).is_ok_and(|url|url.scheme()==crate::ws_endpoint::WsScheme::Wss&&url.host()==endpoint.target().tls_server_name&&url.authority()==endpoint.target().ws_host&&url.request_target()==endpoint.target().path)}
}
fn target_current(authority:&AuthorityService,target:&AttachmentTarget,now:u64,mono:Instant)->bool{
 let Some(epoch)=authority.identities().capture(target.peer)else{return false;};let Ok(signed)=authority.current_endpoints(&epoch,now,mono)else{return false;};
 let locators=&signed.body().locators;
 locators.iter().any(|l|l.service==boreas_proto::node_directory::Service::Attachment&&endpoint_matches(&target.endpoint,&l.url))&&target.prelude_url.as_ref().is_none_or(|url|locators.iter().any(|l|l.service==boreas_proto::node_directory::Service::IdentityPrelude&&l.url==*url))
}
fn invalid()->TunnelError{TunnelError::Poisoned}
fn utc()->Result<u64,TunnelError>{SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d|d.as_micros().try_into().ok()).ok_or_else(invalid)}
fn identity(authority:&AuthorityService,node:u16)->Result<Vec<u8>,TunnelError>{
 authority.directory().directory().get(DirectoryKey{kind:DirectoryObjectKind::NodeIdentity,subject:node}).map(|r|r.payload.clone()).ok_or_else(invalid)
}
fn authorize<'a>(authority:&'a AuthorityService,edge:&[u8],core:&[u8],grant:&'a VerifiedIssuerAuthorization,now:u64,mono:Instant)->Result<AttachmentAuthorization<'a>,TunnelError>{
 AttachmentAuthorization::new(authority.directory().verifier().trust(),authority.status(),authority.membership(now).map_err(|_|invalid())?,authority.policy(),edge,core,grant,now,mono).map_err(|_|invalid())
}
/// A committed original and the exact active attachment epoch. Business code
/// should use AuthorityService route permits, not treat this as route authority.
#[derive(Clone,Debug)]
pub struct CompletedAttachment{pub node_id:u16,pub identity_generation:u64,pub attach_generation:u64,pub target_core_id:u8,pub valid_until:u64,raw:Vec<u8>}
impl CompletedAttachment{pub fn raw_signed_object(&self)->&[u8]{&self.raw}}
/// One outstanding Edge transaction. Not Clone: consuming completion prevents
/// application-level reuse; a failed exchange consumes its durable node epoch.
pub struct PendingAttachment{proposal:AttachmentProposal,local:IdentityEpoch,target:IdentityEpoch,grant:VerifiedIssuerAuthorization,deadline:Instant}
impl PendingAttachment{
 pub fn proposal(&self)->&AttachmentProposal{&self.proposal}
 pub fn target(&self)->PeerIdentity{self.target.identity().peer_identity()}
 /// Dedicated authenticated connection only. The actual authenticated peer,
 /// both live identity epochs, deadline and exact response are all checked.
 pub fn exchange(&self,session:&mut EstablishedSession,socket:&TcpStream)->Result<Vec<u8>,TunnelError>{
  if session.peer()!=self.target()||!self.local.is_current()||!self.target.is_current(){return Err(invalid());}
  let request=RawObject{kind:ObjectKind::Attachment,bytes:self.proposal.encode().map_err(|_|invalid())?};
  let response=control::exchange(session,socket,self.deadline,Operation::Attachment,&[request],||self.local.is_current()&&self.target.is_current())?;
  if response.len()!=1||response[0].kind!=ObjectKind::Attachment{return Err(invalid());}Ok(response[0].bytes.clone())
 }
}
/// Caller owns dial scheduling, socket cancellation and bounded worker count.
/// This owner never blocks a TUN tick or silently signs a remote neighbor claim.
pub struct AttachmentOwner{authority:Arc<Mutex<AuthorityService>>,clock_current:bool,signer:EdgeAttachmentSigner,local:PeerIdentity,ttl:u64,next:Option<Instant>,active:Option<CompletedAttachment>,active_epochs:Option<(IdentityEpoch,IdentityEpoch,Instant)>}
impl AttachmentOwner{
 pub fn new(authority:Arc<Mutex<AuthorityService>>,signer:EdgeAttachmentSigner,local:PeerIdentity)->Self{Self{authority,clock_current:false,signer,local,ttl:TTL,next:None,active:None,active_epochs:None}}
 pub(super) fn with_system_clock(mut self)->Self{self.clock_current=true;self}
 pub fn with_ttl(mut self,ttl_us:u64)->Result<Self,TunnelError>{if ttl_us==0||ttl_us>TTL{return Err(invalid());}self.ttl=ttl_us;Ok(self)}
 pub fn next_due(&self)->Option<Instant>{self.next}
 pub fn active(&self)->Option<&CompletedAttachment>{let (local,core,until)=self.active_epochs.as_ref()?;if Instant::now()>=*until||!local.is_current()||!core.is_current(){return None;}self.active.as_ref()}
 pub fn due(&self,mono:Instant)->bool{self.next.is_none_or(|due|mono>=due)}
 /// Begin against an exact currently admitted Core identity and root grant.
 /// The caller must dial only its currently signed endpoints. Re-check their
 /// locator binding at actual dial, as DirectorySync::add_signed does.
 pub fn begin(&mut self,target:PeerIdentity,grant:VerifiedIssuerAuthorization,now:u64,mono:Instant)->Result<PendingAttachment,TunnelError>{
  let mut authority=self.authority.lock().map_err(|_|invalid())?;let (now,mono)=if self.clock_current{(utc()?,Instant::now())}else{(now,mono)};authority.current_count(now,mono).map_err(|_|invalid())?;
  let views=authority.identities();let local=views.capture(self.local).ok_or_else(invalid)?;let target=views.capture(target).ok_or_else(invalid)?;
  if local.identity().role()!=boreas_crypto::NodeRole::Edge||target.identity().role()!=boreas_crypto::NodeRole::Core{return Err(invalid());}
  authority.current_endpoints(&target,now,mono).map_err(|_|invalid())?;
  let edge_raw=identity(&authority,self.local.node_id)?;let core_raw=identity(&authority,target.identity().node_id())?;
  let auth=authorize(&authority,&edge_raw,&core_raw,&grant,now,mono)?;
  let renewing=self.active.as_ref().is_some_and(|a|a.target_core_id==((target.identity().node_id()>>8)+1)as u8&&a.valid_until>now)&&self.active_epochs.as_ref().is_some_and(|(a,b,end)|a.is_current()&&b.is_current()&&mono<*end);
  let proposal=self.signer.propose_renewing(&auth,now,self.ttl,renewing).map_err(|_|invalid())?;
  Ok(PendingAttachment{proposal,local,target,grant,deadline:mono+EXCHANGE})
 }
 /// Atomic permission transition at the Edge: recheck exact current bindings,
 /// verify both signatures, commit original, THEN expose completion/new epoch.
 pub fn complete(&mut self,pending:PendingAttachment,raw:&[u8],now:u64,mono:Instant)->Result<CompletedAttachment,TunnelError>{
  if mono>=pending.deadline||!pending.local.is_current()||!pending.target.is_current(){return Err(invalid());}
  let mut authority=self.authority.lock().map_err(|_|invalid())?;let (now,mono)=if self.clock_current{(utc()?,Instant::now())}else{(now,mono)};authority.current_count(now,mono).map_err(|_|invalid())?;
  let edge_raw=identity(&authority,self.local.node_id)?;let core_raw=identity(&authority,pending.target.identity().node_id())?;
  let auth=authorize(&authority,&edge_raw,&core_raw,&pending.grant,now,mono)?;
  let verified=self.signer.verify_response(&pending.proposal,raw,&auth,now).map_err(|_|invalid())?;
  let ObjectBody::AttachmentLease(lease)=&verified.object().body else{return Err(invalid());};
  let completed=CompletedAttachment{node_id:lease.node_id,identity_generation:lease.identity_generation,attach_generation:lease.attach_generation,target_core_id:lease.target_core_id,valid_until:verified.valid_until().min(auth.check(now,mono).map_err(|_|invalid())?),raw:raw.to_vec()};
  authority.ingest(&[RawObject{kind:ObjectKind::Attachment,bytes:raw.to_vec()}],now,mono).map_err(|_|invalid())?;
  let remaining=completed.valid_until.checked_sub(now).ok_or_else(invalid)?;
  self.next=Some(mono+Duration::from_micros((remaining/3).max(1)));self.active_epochs=Some((pending.local,pending.target,mono+Duration::from_micros(remaining)));self.active=Some(completed.clone());Ok(completed)
 }
 /// Withdraw local completion at exact TTL/current authorization loss. Existing
 /// circuits/receive lanes are fenced by ordinary route revalidation; never
 /// continue on this cached completion after tick reports false.
 pub fn tick(&mut self,now:u64,mono:Instant)->bool{
  let Some(active)=self.active.as_ref()else{return false;};
  let epochs=self.active_epochs.as_ref().is_some_and(|(local,core,until)|mono<*until&&local.is_current()&&core.is_current());
  let valid=now<active.valid_until&&epochs&&self.authority.lock().is_ok_and(|mut a|{
   let(now,mono)=if self.clock_current{let Ok(now)=utc()else{return false;};(now,Instant::now())}else{(now,mono)};
   if a.current_count(now,mono).is_err()||a.membership(now).is_err(){return false;}
   let Some(record)=a.directory().directory().get(DirectoryKey{kind:DirectoryObjectKind::AttachmentLease,subject:active.node_id})else{return false;};
   record.payload==active.raw
  });
  if !valid{self.active=None;self.active_epochs=None;self.next=None;}valid
 }
}
/// Dedicated Core attachment service, fed only established authenticated ingress.
/// Only one bounded proposal is accepted. Original Edge identity must already
/// be in the durable authority catalogue and match the actual authenticated hop.
pub fn core_handler(authority:Arc<Mutex<AuthorityService>>,signer:Arc<Mutex<CoreAttachmentSigner>>,local:PeerIdentity)->Arc<IngressHandler>{
 Arc::new(move|accepted,socket,guard|{
  let peer=accepted.session.peer();
  if peer!=guard.peer().identity().peer_identity()||guard.peer().identity().role()!=boreas_crypto::NodeRole::Edge{return Err(invalid());}
  control::serve_once(&mut accepted.session,socket,Instant::now()+EXCHANGE,||guard.is_current(),|operation,objects|{
   if operation!=Operation::Attachment||objects.len()!=1||objects[0].kind!=ObjectKind::Attachment{return Err(invalid());}
   let proposal=AttachmentProposal::decode(&objects[0].bytes).map_err(|_|invalid())?;
   let object=proposal.object().map_err(|_|invalid())?;let ObjectBody::AttachmentLease(lease)=&object.body else{return Err(invalid());};
   if lease.node_id!=peer.node_id||u16::from(lease.target_core_id.saturating_sub(1))*256+1!=local.node_id{return Err(invalid());}
   let mut authority=authority.lock().map_err(|_|invalid())?;let now=utc()?;let mono=Instant::now();authority.current_count(now,mono).map_err(|_|invalid())?;
   let local_epoch=authority.identities().capture(local).ok_or_else(invalid)?;authority.current_endpoints(&local_epoch,now,mono).map_err(|_|invalid())?;
   let edge=identity(&authority,peer.node_id)?;let core=identity(&authority,local.node_id)?;
   let mut signer=signer.lock().map_err(|_|invalid())?;let grant=signer.grant().clone();let auth=authorize(&authority,&edge,&core,&grant,now,mono)?;
   let bytes=signer.cosign(&proposal,&auth,now).map_err(|_|invalid())?;
   authority.ingest(&[RawObject{kind:ObjectKind::Attachment,bytes:bytes.clone()}],now,mono).map_err(|_|invalid())?;
   // Durable acceptance happened before returning the full exact envelope.
   Ok(vec![RawObject{kind:ObjectKind::Attachment,bytes}])
  })?;Ok(())
 })
}
