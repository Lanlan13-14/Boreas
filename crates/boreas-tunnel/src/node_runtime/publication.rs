//! Periodic restricted online renewal on the independent control owner.
//! Generated originals use the same durable verifier as remote objects. No
//! NetworkRoot or IdentityAuthority signer can be supplied through this API.
use super::{authority::AuthorityService,control_wire::{ObjectKind,RawObject}};
use boreas_pki::runtime_publisher::{OnlineCore,OnlineStatus};
use boreas_proto::{node_directory::Locator,objects::Neighbor};
use std::{io,sync::{Arc,Mutex},time::{Duration,Instant}};
const PERIOD:Duration=Duration::from_secs(20);
const TTL:u64=60_000_000;
struct CorePublication { signer:OnlineCore,locators:Vec<Locator>,next:Instant }
struct StatusPublication { signer:OnlineStatus,next:Instant }
pub struct PublicationOwner {
 authority:Arc<Mutex<AuthorityService>>,core:Option<CorePublication>,status:Option<StatusPublication>,failed:bool,
}
impl PublicationOwner {
 pub fn new(authority:Arc<Mutex<AuthorityService>>)->Self{Self{authority,core:None,status:None,failed:false}}
 pub fn with_core(mut self,signer:OnlineCore,mut locators:Vec<Locator>)->io::Result<Self>{
  locators.sort_by(|a,b|a.url.cmp(&b.url));
  if locators.is_empty()||locators.len()>8||locators.windows(2).any(|w|w[0].url==w[1].url){return Err(io::Error::other("invalid online endpoint publication"));}
  for locator in &locators{if locator.service!=boreas_proto::node_directory::Service::Directory{continue;}boreas_proto::node_directory::validate_url(&locator.url).map_err(|_|io::Error::other("invalid endpoint locator"))?;}
  self.core=Some(CorePublication{signer,locators,next:Instant::now()});Ok(self)
 }
 pub fn with_status(mut self,signer:OnlineStatus)->Self{self.status=Some(StatusPublication{signer,next:Instant::now()});self}
 pub fn tick(&mut self,utc:u64,mono:Instant,neighbors:Vec<Neighbor>)->io::Result<bool>{
  if self.failed{return Err(io::Error::other("publisher previously failed"));}
  let result=self.publish(utc,mono,neighbors);
  if result.is_err(){self.failed=true;if let Ok(authority)=self.authority.lock(){authority.identities().clear();}}
  result
 }
 fn publish(&mut self,utc:u64,mono:Instant,neighbors:Vec<Neighbor>)->io::Result<bool>{
  let mut authority=self.authority.lock().map_err(|_|io::Error::other("authority poisoned"))?;
  let error=|_|io::Error::other("online renewal rejected");let mut progress=false;
  // Status first: renewing authorization must be durable before publishing a
  // new live graph. Revocations come from the exclusive signer's persistent
  // monotonic set, not a TOML-provided or unverified remote replacement.
  if let Some(status)=&mut self.status && mono>=status.next {
   let revocations=status.signer.current_revocations().to_vec();
   let bytes=status.signer.renew(revocations,utc,TTL).map_err(error)?;
   authority.ingest(&[RawObject{kind:ObjectKind::Status,bytes}],utc,mono).map_err(|_|io::Error::other("renewed status durable admission failed"))?;
   status.next=mono+PERIOD;progress=true;
  }
  if let Some(core)=&mut self.core && mono>=core.next {
   // No membership/status is a recovery-only phase, never permission to sign
   // a guessed identity or a graph derived only from locator configuration.
   let Ok(membership)=authority.membership(utc).cloned() else{return Ok(progress);};
   if authority.status().check_active_snapshot(utc,mono).is_err(){return Ok(progress);}
   let allowed=authority.business_peers(utc,mono);
   let mut neighbors:Vec<_>=neighbors.into_iter().filter(|n|allowed.iter().any(|id|id.role()==boreas_crypto::NodeRole::Core&&((id.node_id()>>8)+1)==u16::from(n.peer_core_id))).collect();
   neighbors.sort_by_key(|n|n.peer_core_id);neighbors.dedup_by_key(|n|n.peer_core_id);
   let lsa=core.signer.renew_lsa(neighbors,utc,TTL).map_err(error)?;
   let endpoints=core.signer.renew_endpoints(&membership,core.locators.clone(),utc,TTL).map_err(error)?;
   authority.ingest(&[RawObject{kind:ObjectKind::Lsa,bytes:lsa},RawObject{kind:ObjectKind::Endpoint,bytes:endpoints}],utc,mono).map_err(|_|io::Error::other("renewed Core durable admission failed"))?;
   core.next=mono+PERIOD;progress=true;
  }Ok(progress)
 }
}
