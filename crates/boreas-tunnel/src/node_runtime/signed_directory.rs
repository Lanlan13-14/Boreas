//! Root membership and scoped endpoint high-watermarks. Persistent original
//! replay is separate from *current* use: expiry never erases anti-replay state.
use std::{collections::BTreeMap,path::Path,time::Instant};
use boreas_pki::{NetworkRootPin,VerifiedNetworkContext,node_directory::{self,VerifiedMembership,VerifiedEndpoints},root_authorization::VerifiedIssuerAuthorization,status_store::{StatusStore,AuthenticatedPeer}};
use super::{catalog::Catalog,control_wire::{ObjectKind,RawObject},authority::AuthorityError};
pub struct DirectoryTrust{pub pin:NetworkRootPin,pub grants:Vec<VerifiedIssuerAuthorization>}
pub struct SignedDirectory{
 policy:VerifiedNetworkContext,trust:DirectoryTrust,catalog:Catalog,membership:Option<VerifiedMembership>,endpoints:BTreeMap<u8,VerifiedEndpoints>,failed:bool,
}
impl SignedDirectory{
 pub fn open(policy:VerifiedNetworkContext,trust:DirectoryTrust,path:&Path,owner:u32,utc:u64)->Result<Self,AuthorityError>{
  if trust.pin.net_id()!=policy.net_id()||trust.pin.fingerprint().map_err(|_|AuthorityError::State)?!=policy.root_key_fingerprint()||trust.grants.len()>64{return Err(AuthorityError::State);}
  let(catalog,history)=Catalog::open(path,owner,policy.net_id(),policy.root_key_fingerprint())?;
  let mut value=Self{policy,trust,catalog,membership:None,endpoints:BTreeMap::new(),failed:false};
  for record in history{if record.accepted_utc>utc{return Err(AuthorityError::State);}value.accept(&record.object,record.accepted_utc,false)?;}
  Ok(value)
 }
 pub fn ingest(&mut self,object:&RawObject,utc:u64)->Result<(),AuthorityError>{self.accept(object,utc,true)}
 fn accept(&mut self,object:&RawObject,utc:u64,persist:bool)->Result<(),AuthorityError>{
  if self.failed{return Err(AuthorityError::State);}
  match object.kind{
   ObjectKind::Membership=>{
    let candidate=node_directory::verify_membership(&object.bytes,&self.trust.pin,&self.policy,utc).map_err(|_|AuthorityError::Object)?;
    if let Some(old)=&self.membership{
     if candidate.body().seq<old.body().seq{return Err(AuthorityError::Object);}
     if candidate.body().seq==old.body().seq{if candidate.hash()!=old.hash(){return self.conflict();}return Ok(());}
    }
    if persist{self.commit(object,utc)?;}self.membership=Some(candidate);
   }
   ObjectKind::Endpoint=>{
    let membership=self.membership.as_ref().ok_or(AuthorityError::Object)?;
    let candidate=self.trust.grants.iter().find_map(|grant|node_directory::verify_endpoints(&object.bytes,grant,membership,&self.policy,utc).ok()).ok_or(AuthorityError::Object)?;
    let core=candidate.body().core;
    if let Some(old)=self.endpoints.get(&core){
     let a=(candidate.body().identity_generation,candidate.body().seq);let b=(old.body().identity_generation,old.body().seq);
     if a<b{return Err(AuthorityError::Object);}if a==b{if candidate.hash()!=old.hash(){return self.conflict();}return Ok(());}
    }
    if persist{self.commit(object,utc)?;}self.endpoints.insert(core,candidate);
   }
   _=>return Err(AuthorityError::Object),
  }Ok(())
 }
 fn commit(&mut self,object:&RawObject,utc:u64)->Result<(),AuthorityError>{if let Err(e)=self.catalog.record_verified(object,utc){self.failed=true;let _=self.catalog.block();return Err(e.into());}Ok(())}
 fn conflict(&mut self)->Result<(),AuthorityError>{self.failed=true;self.catalog.block()?;Err(AuthorityError::Conflict)}
 pub fn originals(&self)->Vec<RawObject>{
  let mut out=self.membership.as_ref().map(|m|vec![RawObject{kind:ObjectKind::Membership,bytes:m.raw().to_vec()}]).unwrap_or_default();
  out.extend(self.endpoints.values().map(|e|RawObject{kind:ObjectKind::Endpoint,bytes:e.raw().to_vec()}));out
 }
 pub fn membership(&self,utc:u64)->Result<&VerifiedMembership,AuthorityError>{
  if self.failed{return Err(AuthorityError::State);}
  let membership=self.membership.as_ref().ok_or(AuthorityError::Object)?;
  membership.check_current(&self.policy,utc).map_err(|_|AuthorityError::Object)?;Ok(membership)
 }
 pub fn current(&self,epoch:&super::identity::IdentityEpoch,status:&StatusStore,utc:u64,mono:Instant)->Result<&VerifiedEndpoints,AuthorityError>{
  let identity=epoch.identity();
  if self.failed||!epoch.is_current()||identity.role()!=boreas_crypto::NodeRole::Core{return Err(AuthorityError::State);}
  status.check_active_snapshot(utc,mono).map_err(|_|AuthorityError::Status)?;
  let peer=AuthenticatedPeer::new(identity.net_id(),identity.node_id(),identity.identity_generation()).ok_or(AuthorityError::Object)?;
  if status.core_revoked(&peer).map_err(|_|AuthorityError::Status)?||status.identity_revoked(&peer).map_err(|_|AuthorityError::Status)?{return Err(AuthorityError::Status);}
  if utc<identity.not_before()||utc>=identity.expires(){return Err(AuthorityError::Object);}
  let membership=self.membership.as_ref().ok_or(AuthorityError::Object)?;
  let core=u8::try_from((identity.node_id()>>8)+1).map_err(|_|AuthorityError::Object)?;
  if !membership.permits(core,identity.identity_generation(),identity.object_hash()){return Err(AuthorityError::Object);}
  let endpoint=self.endpoints.get(&core).ok_or(AuthorityError::Object)?;endpoint.check_current(membership,&self.policy,utc).map_err(|_|AuthorityError::Object)?;
  if endpoint.body().identity_generation!=identity.identity_generation()||endpoint.body().identity_hash!=identity.object_hash(){return Err(AuthorityError::Object);}Ok(endpoint)
 }
}
