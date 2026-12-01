//! Narrow online renewal. No NetworkRoot or IdentityAuthority keys are accepted.
//! Every emitted sequence is reserved durably under an exclusive journal first.
use std::path::Path;
use openssl::{pkey::{PKey,Private,KeyType},sign::Signer};
use boreas_proto::{objects::{self,ManagementObject,ObjectBody,ObjectType,SubjectIdentity,CoreLsa,Neighbor,StatusSnapshot,MldsaParameterSet},messages::{SignedObject,SignerSignatures,SignerRole},node_directory::{Endpoints,Locator}};
use boreas_proto::revocation::{RevocationEntry,RevocationPayload};
use crate::{Authority,management::{MANAGEMENT_SCHEMA_VERSION,ManagementTrust},root_authorization::VerifiedIssuerAuthorization,network_policy::VerifiedNetworkContext,node_directory::{Error,VerifiedMembership,signing::EndpointSigner}};
pub(crate) mod journal;
use journal::Journal;
fn err()->Error{Error::Scope}
fn io(_:std::io::Error)->Error{Error::Time}
struct SigningKey{grant:VerifiedIssuerAuthorization,ed:PKey<Private>,pq:PKey<Private>,journal:Journal}
impl SigningKey{
 fn open(grant:VerifiedIssuerAuthorization,ed:PKey<Private>,pq:PKey<Private>,path:&Path,owner:u32,policy:&VerifiedNetworkContext)->Result<Self,Error>{
  let record=grant.issuer_record();if grant.net_id()!=policy.net_id()||grant.root_fingerprint()!=policy.root_key_fingerprint()||!ed.is_a(KeyType::ED25519)||!pq.is_a(KeyType::ML_DSA_65)||ed.public_key_to_der().map_err(|_|err())?!=record.ed25519_public_key_der||pq.public_key_to_der().map_err(|_|err())?!=record.mldsa_public_key_der{return Err(err());}
  let mut binding=policy.net_id().to_vec();binding.extend_from_slice(&policy.root_key_fingerprint());binding.extend_from_slice(&policy.policy_digest());binding.extend_from_slice(&record.issuer_generation.to_be_bytes());binding.extend_from_slice(&record.issuer_key_id);binding.extend_from_slice(&record.ed25519_public_key_der);binding.extend_from_slice(&record.mldsa_public_key_der);
  let journal=Journal::open(path,owner,&binding).map_err(io)?;Ok(Self{grant,ed,pq,journal})
 }
 fn verified_seed(&self,raw:&[u8],policy:&VerifiedNetworkContext,now:u64)->Result<crate::management::VerifiedObject,Error>{
  let signed=SignedObject::decode(raw).map_err(|_|err())?;let object=objects::decode_tbs(&signed.raw_tbs).map_err(|_|err())?;
  if object.issued_at>now||object.issued_at<policy.validity().0||object.expires>policy.validity().1{return Err(Error::Time);}
  let mut trust=ManagementTrust::new(policy.net_id());trust.add_verified_issuer(&self.grant).map_err(|_|err())?;
  trust.verify_with_issuer_time(raw,object.issued_at,object.issued_at).map_err(|_|Error::Signature)
 }
 fn window(&mut self,utc:u64,ttl:u64,max:u64)->Result<(u64,u64),Error>{
  let(not_before,grant_expires)=self.grant.validity();let expires=utc.checked_add(ttl).ok_or(Error::Time)?;
  if utc<self.journal.utc{self.journal.block().map_err(io)?;return Err(Error::Time);}
  if ttl==0||ttl>max||utc<not_before||utc>=grant_expires||expires>grant_expires{return Err(Error::Time);}
  let seq=self.journal.reserve(utc).map_err(io)?;Ok((seq,expires))
 }
 fn management(&mut self,object:ManagementObject)->Result<Vec<u8>,Error>{
  let raw=objects::encode_tbs(&object).map_err(|_|err())?;let msg=objects::signature_input(&raw,object.body.object_type(),MANAGEMENT_SCHEMA_VERSION).map_err(|_|err())?;
  let mut ed=Signer::new_without_digest(&self.ed).map_err(|_|Error::Signature)?;let mut pq=Signer::new_without_digest(&self.pq).map_err(|_|Error::Signature)?;
  let raw=SignedObject{object_type:object.body.object_type(),raw_tbs:raw,signers:vec![SignerSignatures{role:SignerRole::Primary,ed25519:ed.sign_oneshot_to_vec(&msg).map_err(|_|Error::Signature)?.try_into().map_err(|_|Error::Signature)?,mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa:pq.sign_oneshot_to_vec(&msg).map_err(|_|Error::Signature)?}]}.encode().map_err(|_|err())?;
  self.journal.publish(&raw).map_err(io)?;Ok(raw)
 }
}
pub struct OnlineCore{key:SigningKey,core:u8,generation:u64,policy:VerifiedNetworkContext}
impl OnlineCore{
 pub fn open(grant:VerifiedIssuerAuthorization,ed:PKey<Private>,pq:PKey<Private>,path:&Path,owner:u32,policy:VerifiedNetworkContext,generation:u64)->Result<Self,Error>{
  let Authority::CoreOperationalKey{core_id:core}=grant.authority()else{return Err(err());};if generation==0{return Err(err());}
  Ok(Self{key:SigningKey::open(grant,ed,pq,path,owner,&policy)?,core,generation,policy})
 }
 pub fn import_lsa(&mut self,raw:&[u8],now:u64)->Result<(),Error>{
  let verified=self.key.verified_seed(raw,&self.policy,now)?;let object=verified.object();
  let ObjectBody::CoreLsa(body)=&object.body else{return Err(err());};
  if body.core_id!=self.core||body.core_generation!=self.generation{return Err(Error::Identity);}
  self.key.journal.import(object.seq,object.issued_at,raw).map_err(io)
 }
 pub fn import_endpoints(&mut self,raw:&[u8],membership:&VerifiedMembership,now:u64)->Result<(),Error>{
  let envelope=boreas_proto::node_directory::Envelope::decode(raw).map_err(|_|err())?;
  let body=Endpoints::decode(&envelope.tbs).map_err(|_|err())?;
  if body.issued>now{return Err(Error::Time);}
  let verified=crate::node_directory::verify_endpoints(raw,&self.key.grant,membership,&self.policy,body.issued)?;
  if verified.body().core!=self.core||verified.body().identity_generation!=self.generation{return Err(Error::Identity);}
  self.key.journal.import(body.seq,body.issued,raw).map_err(io)
 }
 pub fn renew_lsa(&mut self,neighbors:Vec<Neighbor>,utc:u64,ttl:u64)->Result<Vec<u8>,Error>{
  if neighbors.len()>15||neighbors.iter().any(|n|n.peer_core_id==self.core)||neighbors.windows(2).any(|w|w[0].peer_core_id>=w[1].peer_core_id){return Err(err());}
  let(seq,expires)=self.key.window(utc,ttl,300_000_000)?;let issuer=self.key.grant.issuer_record();
  self.key.management(ManagementObject{net_id:self.policy.net_id(),issuer_key_id:issuer.issuer_key_id,issuer_generation:issuer.issuer_generation,subject_identity:SubjectIdentity::Core(self.core),seq,issued_at:utc,expires,extensions:Vec::new(),body:ObjectBody::CoreLsa(CoreLsa{core_id:self.core,core_generation:self.generation,seq,neighbors})})
 }
 pub fn renew_endpoints(&mut self,membership:&VerifiedMembership,locators:Vec<Locator>,utc:u64,ttl:u64)->Result<Vec<u8>,Error>{
  membership.check_current(&self.policy,utc)?;
  let member=membership.body().members.iter().find(|m|m.core==self.core&&m.identity_generation==self.generation).ok_or(Error::Identity)?;
  let(seq,expires)=self.key.window(utc,ttl,300_000_000)?;let issuer=self.key.grant.issuer_record();
  let body=Endpoints{net:self.policy.net_id(),policy:self.policy.policy_digest(),issuer:issuer.issuer_key_id,core:self.core,identity_generation:member.identity_generation,identity_hash:member.identity_hash,issuer_generation:issuer.issuer_generation,seq,issued:utc,expires,locators};
  let ed=self.key.ed.private_key_to_pkcs8().map_err(|_|Error::Signature)?;let pq=self.key.pq.private_key_to_pkcs8().map_err(|_|Error::Signature)?;
  let signer=EndpointSigner::new(self.key.grant.clone(),&ed,&pq)?;let raw=signer.issue(&body,membership,&self.policy,utc)?;self.key.journal.publish(&raw).map_err(io)?;Ok(raw)
 }
}
pub struct OnlineStatus{key:SigningKey,policy:VerifiedNetworkContext,revocations:Vec<RevocationEntry>}
impl OnlineStatus{
 pub fn open(grant:VerifiedIssuerAuthorization,ed:PKey<Private>,pq:PKey<Private>,path:&Path,owner:u32,policy:VerifiedNetworkContext)->Result<Self,Error>{
  if grant.authority()!=Authority::StatusSigner{return Err(err());}let key=SigningKey::open(grant,ed,pq,path,owner,&policy)?;
  let revocations=if let Some(raw)=&key.journal.last{
   let signed=SignedObject::decode(raw).map_err(|_|err())?;if signed.object_type!=ObjectType::StatusSnapshot{return Err(err());}
   let object=objects::decode_tbs(&signed.raw_tbs).map_err(|_|err())?;
   let mut trust=ManagementTrust::new(policy.net_id());trust.add_verified_issuer(&key.grant).map_err(|_|err())?;
   trust.verify_with_issuer_time(raw,object.issued_at,object.issued_at).map_err(|_|Error::Signature)?;
   if object.seq>key.journal.seq||object.issued_at>key.journal.utc{return Err(Error::Time);}
   let ObjectBody::StatusSnapshot(body)=object.body else{return Err(err());};RevocationPayload::decode(&body.revocations).map_err(|_|err())?.entries().to_vec()
  }else{Vec::new()};
  Ok(Self{key,policy,revocations})
 }
 pub fn renew(&mut self,revocations:Vec<RevocationEntry>,utc:u64,ttl:u64)->Result<Vec<u8>,Error>{
  if self.revocations.iter().any(|old|!revocations.contains(old)){return Err(err());}
  let payload=RevocationPayload::new(revocations.clone()).map_err(|_|err())?.encode().map_err(|_|err())?;
  let(seq,expires)=self.key.window(utc,ttl,86_400_000_000)?;let issuer=self.key.grant.issuer_record();
  let raw=self.key.management(ManagementObject{net_id:self.policy.net_id(),issuer_key_id:issuer.issuer_key_id,issuer_generation:issuer.issuer_generation,subject_identity:SubjectIdentity::Network,seq,issued_at:utc,expires,extensions:Vec::new(),body:ObjectBody::StatusSnapshot(StatusSnapshot{issued_at:utc,next_update:expires,sequence:seq,revocations:payload})})?;
  self.revocations=revocations;Ok(raw)
 }
 pub fn import_snapshot(&mut self,raw:&[u8],now:u64)->Result<(),Error>{
  let verified=self.key.verified_seed(raw,&self.policy,now)?;let object=verified.object();
  let ObjectBody::StatusSnapshot(body)=&object.body else{return Err(err());};
  let revoked=RevocationPayload::decode(&body.revocations).map_err(|_|err())?.entries().to_vec();
  if object.seq<self.key.journal.seq{return Ok(());}
  if self.revocations.iter().any(|old|!revoked.contains(old)){return Err(err());}
  self.key.journal.import(object.seq,object.issued_at,raw).map_err(io)?;self.revocations=revoked;Ok(())
 }
 pub fn current_revocations(&self)->&[RevocationEntry]{&self.revocations}
}
