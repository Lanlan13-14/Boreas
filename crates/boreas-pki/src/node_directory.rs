//! Signed Core directory authority. Root membership never comes from a peer
//! list or Core operational key. Endpoint publication is limited to the exact
//! root-authorized Core key, identity generation/hash and policy grant window.
use boreas_proto::node_directory::{self as wire,Envelope,Membership,Endpoints,MEMBERSHIP_TYPE,ENDPOINT_TYPE};
use crate::{NetworkRootPin,VerifiedNetworkContext,root_authorization::VerifiedIssuerAuthorization,Authority};
use openssl::{pkey::{PKey,Public,KeyType},sign::Verifier};
pub mod signing;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum Error{Encoding,Pin,Policy,Time,Signature,Scope,Identity,Replay,Conflict}
#[derive(Clone,Debug)]pub struct VerifiedMembership{body:Membership,raw:Vec<u8>,hash:[u8;32]}
impl VerifiedMembership{
 pub fn body(&self)->&Membership{&self.body}pub fn raw(&self)->&[u8]{&self.raw}pub fn hash(&self)->[u8;32]{self.hash}
 pub fn check_current(&self,policy:&VerifiedNetworkContext,now:u64)->Result<(),Error>{check_policy(self.body.net,self.body.policy,policy,now)?;if self.body.root!=policy.root_key_fingerprint(){return Err(Error::Pin);}check_time(self.body.issued,self.body.expires,now)}
 pub fn permits(&self,core:u8,generation:u64,identity_hash:[u8;32])->bool{self.body.members.iter().any(|m|m.core==core&&m.identity_generation==generation&&m.identity_hash==identity_hash)}
}
#[derive(Clone,Debug)]pub struct VerifiedEndpoints{body:Endpoints,raw:Vec<u8>,hash:[u8;32],grant_expires:u64}
impl VerifiedEndpoints{pub fn body(&self)->&Endpoints{&self.body}pub fn raw(&self)->&[u8]{&self.raw}pub fn hash(&self)->[u8;32]{self.hash}
 pub fn check_current(&self,membership:&VerifiedMembership,policy:&VerifiedNetworkContext,now:u64)->Result<(),Error>{membership.check_current(policy,now)?;check_policy(self.body.net,self.body.policy,policy,now)?;check_time(self.body.issued,self.body.expires.min(self.grant_expires),now)?;if !membership.permits(self.body.core,self.body.identity_generation,self.body.identity_hash){return Err(Error::Identity);}Ok(())}}
fn check_time(issued:u64,expires:u64,now:u64)->Result<(),Error>{if now<issued||now>=expires{Err(Error::Time)}else{Ok(())}}
fn check_policy(net:[u8;16],hash:[u8;32],policy:&VerifiedNetworkContext,now:u64)->Result<(),Error>{if net!=policy.net_id()||hash!=policy.policy_digest(){return Err(Error::Policy);}let(start,end)=policy.validity();check_time(start,end,now)}
fn verify_pair(message:&[u8],ed:&[u8],pq:&[u8],ed_der:&[u8],pq_der:&[u8])->Result<(),Error>{
 let ed_key:PKey<Public>=PKey::public_key_from_der(ed_der).map_err(|_|Error::Signature)?;let pq_key=PKey::public_key_from_der(pq_der).map_err(|_|Error::Signature)?;
 if !ed_key.is_a(KeyType::ED25519)||!pq_key.is_a(KeyType::ML_DSA_65)||ed.len()!=64||pq.len()!=3309{return Err(Error::Signature);}
 for(key,signature)in[(&ed_key,ed),(&pq_key,pq)]{let mut verifier=Verifier::new_without_digest(key).map_err(|_|Error::Signature)?;if !verifier.verify_oneshot(signature,message).map_err(|_|Error::Signature)?{return Err(Error::Signature);}}Ok(())
}
pub fn verify_membership(raw:&[u8],pin:&NetworkRootPin,policy:&VerifiedNetworkContext,now:u64)->Result<VerifiedMembership,Error>{
 let envelope=Envelope::decode(raw).map_err(|_|Error::Encoding)?;if envelope.kind!=MEMBERSHIP_TYPE{return Err(Error::Encoding);}let body=Membership::decode(&envelope.tbs).map_err(|_|Error::Encoding)?;
 if pin.net_id()!=body.net||pin.fingerprint().map_err(|_|Error::Pin)?!=body.root||body.root!=policy.root_key_fingerprint(){return Err(Error::Pin);}
 check_policy(body.net,body.policy,policy,now)?;check_time(body.issued,body.expires,now)?;if body.expires>policy.validity().1{return Err(Error::Time);}
 let message=wire::signature_input(MEMBERSHIP_TYPE,&envelope.tbs).map_err(|_|Error::Encoding)?;verify_pair(&message,&envelope.ed,&envelope.pq,pin.ed25519_public_key_der(),pin.mldsa_public_key_der())?;
 Ok(VerifiedMembership{body,hash:openssl::sha::sha256(&envelope.tbs),raw:raw.to_vec()})
}
pub fn verify_endpoints(raw:&[u8],grant:&VerifiedIssuerAuthorization,membership:&VerifiedMembership,policy:&VerifiedNetworkContext,now:u64)->Result<VerifiedEndpoints,Error>{
 membership.check_current(policy,now)?;let envelope=Envelope::decode(raw).map_err(|_|Error::Encoding)?;if envelope.kind!=ENDPOINT_TYPE{return Err(Error::Encoding);}let body=Endpoints::decode(&envelope.tbs).map_err(|_|Error::Encoding)?;
 check_policy(body.net,body.policy,policy,now)?;check_time(body.issued,body.expires,now)?;let issuer=grant.issuer_record();let(start,end)=grant.validity();
 if grant.net_id()!=body.net||grant.root_fingerprint()!=policy.root_key_fingerprint()||issuer.issuer_key_id!=body.issuer||issuer.issuer_generation!=body.issuer_generation||issuer.authority!=(Authority::CoreOperationalKey{core_id:body.core})||issuer.scope!=crate::management::IssuerScope::default(){return Err(Error::Scope);}
 if body.issued<start||body.expires>end||body.expires>policy.validity().1{return Err(Error::Time);}
 if !membership.permits(body.core,body.identity_generation,body.identity_hash){return Err(Error::Identity);}
 let message=wire::signature_input(ENDPOINT_TYPE,&envelope.tbs).map_err(|_|Error::Encoding)?;verify_pair(&message,&envelope.ed,&envelope.pq,&issuer.ed25519_public_key_der,&issuer.mldsa_public_key_der)?;
 Ok(VerifiedEndpoints{body,hash:openssl::sha::sha256(&envelope.tbs),raw:raw.to_vec(),grant_expires:end})
}
