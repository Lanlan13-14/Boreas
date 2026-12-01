//! Node-global durable Edge attachment epochs and exact two-party signing.
//! This is not identity issuance: only the Edge identity keys and a scoped
//! target CoreOperational key are accepted. No root/IA secrets are loaded.
use std::{path::Path, time::Instant};
use openssl::{pkey::{KeyType,PKey,Private},sign::{Signer,Verifier}};
use boreas_proto::{messages::{SignedObject,SignerRole,SignerSignatures},objects::{self,AttachmentLease,ManagementObject,MldsaParameterSet,ObjectBody,ObjectType,SubjectIdentity}};
use crate::{Authority,VerifiedNetworkContext,management::{ManagementTrust,VerifiedObject,MANAGEMENT_SCHEMA_VERSION},node_directory::VerifiedMembership,root_authorization::VerifiedIssuerAuthorization,status_store::{AuthenticatedPeer,PeerRevocation,StatusStore}};
use crate::runtime_publisher::journal::Journal;
#[derive(Debug)]
pub enum Error { State, Authorization, Signature, Encoding, Expired, Io(std::io::Error) }
impl From<std::io::Error> for Error { fn from(e:std::io::Error)->Self{Self::Io(e)} }
impl std::fmt::Display for Error { fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"attachment transaction rejected: {self:?}")} }
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T,Error>;
const MAX_TTL:u64=60_000_000;
const MAX_PROPOSAL:usize=12*1024;
const PROPOSAL_MAGIC:&[u8;8]=b"BRATT\0\0\x01";

/// Borrowed current authority; no remote-provided booleans can mint this view.
/// Caller keeps the authority-owner lock while constructing and consuming it.
pub struct AttachmentAuthorization<'a>{
 trust:&'a ManagementTrust,status:&'a StatusStore,membership:&'a VerifiedMembership,
 policy:VerifiedNetworkContext,edge:VerifiedObject,core:VerifiedObject,grant:&'a VerifiedIssuerAuthorization,
}
impl<'a> AttachmentAuthorization<'a>{
 #[allow(clippy::too_many_arguments)]
 pub fn new(trust:&'a ManagementTrust,status:&'a StatusStore,membership:&'a VerifiedMembership,policy:VerifiedNetworkContext,edge_raw:&[u8],core_raw:&[u8],grant:&'a VerifiedIssuerAuthorization,utc:u64,mono:Instant)->Result<Self>{
  // Reauthenticate original identities with CURRENT IA grants without mutating
  // the replay map. No out-of-band issuer map is manufactured here.
  let edge=trust.revalidate_node_identity(edge_raw,&policy,utc).map_err(|_|Error::Authorization)?;
  let core=trust.revalidate_node_identity(core_raw,&policy,utc).map_err(|_|Error::Authorization)?;
  let auth=Self{trust,status,membership,policy,edge,core,grant};auth.check(utc,mono)?;Ok(auth)
 }
 fn nodes(&self)->Result<(&boreas_proto::objects::NodeIdentity,&boreas_proto::objects::NodeIdentity)>{
  let(ObjectBody::NodeIdentity(edge),ObjectBody::NodeIdentity(core))=(&self.edge.object().body,&self.core.object().body)else{return Err(Error::Authorization);};Ok((edge,core))
 }
 pub fn check(&self,utc:u64,mono:Instant)->Result<u64>{
  let(edge,core)=self.nodes()?;
  if edge.role!=boreas_proto::objects::NodeRole::Edge||core.role!=boreas_proto::objects::NodeRole::Core||self.trust.net_id()!=self.policy.net_id()||self.status.net_id()!=self.policy.net_id()||utc<self.status.last_trusted_utc()||!self.status.has_same_authorities(self.trust)||!self.status.is_bound_to_network_root(self.policy.root_key_fingerprint())||self.edge.object().net_id!=self.policy.net_id()||self.core.object().net_id!=self.policy.net_id()||utc<self.policy.validity().0||utc>=self.policy.validity().1||!self.trust.is_current_identity(edge.node_id,self.edge.object_id())||!self.trust.is_current_identity(core.node_id,self.core.object_id())||self.grant.net_id()!=self.policy.net_id()||self.grant.root_fingerprint()!=self.policy.root_key_fingerprint()||self.grant.authority()!=(Authority::CoreOperationalKey{core_id:core.home_core_id}) {return Err(Error::Authorization);}
  self.membership.check_current(&self.policy,utc).map_err(|_|Error::Authorization)?;
  if !self.membership.permits(core.home_core_id,core.identity_generation,self.core.object_id()){return Err(Error::Authorization);}
  self.status.check_active_snapshot(utc,mono).map_err(|_|Error::Expired)?;
  let mut until=self.policy.validity().1.min(self.membership.body().expires).min(self.edge.valid_until()).min(self.core.valid_until()).min(self.grant.validity().1);
  let(start,end)=self.grant.validity();if utc<start||utc>=end{return Err(Error::Expired);}
  for identity in [&self.edge,&self.core]{
   let ObjectBody::NodeIdentity(node)=&identity.object().body else{return Err(Error::Authorization);};
   if utc<node.not_before||utc>=node.expires||utc>=identity.valid_until(){return Err(Error::Expired);}
   let peer=AuthenticatedPeer::new(node.net_id,node.node_id,node.identity_generation).ok_or(Error::Authorization)?;
   if self.status.identity_revoked(&peer).map_err(|_|Error::Authorization)?||self.status.core_revoked(&peer).map_err(|_|Error::Authorization)?||!matches!(self.status.peer_revocation(&peer),PeerRevocation::Verified(s) if !s.sessions_revoked()){return Err(Error::Authorization);}
   until=until.min(node.expires);
  }
  // Read the authenticated snapshot cutoff, including its root grant window.
  until=until.min(self.status.active_valid_until().ok_or(Error::Expired)?);
  if utc>=until{return Err(Error::Expired);}Ok(until)
 }
 pub fn edge_node_id(&self)->u16{self.nodes().map(|(e,_)|e.node_id).unwrap_or(0)}
 pub fn target_core_id(&self)->u8{self.nodes().map(|(_,c)|c.home_core_id).unwrap_or(0)}
}
fn sign(ed:&PKey<Private>,pq:&PKey<Private>,msg:&[u8],role:SignerRole)->Result<SignerSignatures>{
 let ed25519=Signer::new_without_digest(ed).map_err(|_|Error::Signature)?.sign_oneshot_to_vec(msg).map_err(|_|Error::Signature)?.try_into().map_err(|_|Error::Signature)?;
 let mldsa=Signer::new_without_digest(pq).map_err(|_|Error::Signature)?.sign_oneshot_to_vec(msg).map_err(|_|Error::Signature)?;
 Ok(SignerSignatures{role,ed25519,mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa})
}
fn message(tbs:&[u8])->Result<Vec<u8>>{objects::signature_input(tbs,ObjectType::AttachmentLease,MANAGEMENT_SCHEMA_VERSION).map_err(|_|Error::Encoding)}
fn key_types(ed:&PKey<Private>,pq:&PKey<Private>)->Result<()>{if !ed.is_a(KeyType::ED25519)||!pq.is_a(KeyType::ML_DSA_65){return Err(Error::Signature);}Ok(())}
/// Not a management envelope: it deliberately lacks Core permission until
/// countersigned. Exact raw TBS is retained; the Core never reconstructs it.
#[derive(Clone,Debug)]
pub struct AttachmentProposal{raw_tbs:Vec<u8>,primary:SignerSignatures}
impl AttachmentProposal{
 pub fn raw_tbs(&self)->&[u8]{&self.raw_tbs}
 pub fn object(&self)->Result<ManagementObject>{objects::decode_tbs(&self.raw_tbs).map_err(|_|Error::Encoding)}
 pub fn encode(&self)->Result<Vec<u8>>{
  if self.raw_tbs.len()>MAX_PROPOSAL-3400||self.primary.mldsa.len()!=3309||self.primary.role!=SignerRole::Primary||self.primary.mldsa_parameter_set!=MldsaParameterSet::Mldsa65{return Err(Error::Encoding);}
  let mut out=PROPOSAL_MAGIC.to_vec();out.extend_from_slice(&(self.raw_tbs.len() as u32).to_be_bytes());out.extend_from_slice(&self.raw_tbs);out.extend_from_slice(&self.primary.ed25519);out.extend_from_slice(&self.primary.mldsa);Ok(out)
 }
 pub fn decode(raw:&[u8])->Result<Self>{
  if raw.len()<12+64+3309||raw.len()>MAX_PROPOSAL||!raw.starts_with(PROPOSAL_MAGIC){return Err(Error::Encoding);}
  let n=u32::from_be_bytes(raw[8..12].try_into().map_err(|_|Error::Encoding)?) as usize;
  if n==0||raw.len()!=12+n+64+3309{return Err(Error::Encoding);}
  let value=Self{raw_tbs:raw[12..12+n].to_vec(),primary:SignerSignatures{role:SignerRole::Primary,ed25519:raw[12+n..12+n+64].try_into().map_err(|_|Error::Encoding)?,mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa:raw[12+n+64..].to_vec()}};
  let object=value.object()?;if !matches!(object.body,ObjectBody::AttachmentLease(_))||objects::encode_tbs(&object).map_err(|_|Error::Encoding)?!=value.raw_tbs{return Err(Error::Encoding);}Ok(value)
 }
 fn validate(&self,auth:&AttachmentAuthorization<'_>,utc:u64,mono:Instant)->Result<ManagementObject>{
  let until=auth.check(utc,mono)?;let object=self.object()?;let(edge,core)=auth.nodes()?;let record=auth.grant.issuer_record();
  let ObjectBody::AttachmentLease(lease)=&object.body else{return Err(Error::Encoding);};
  let supported_extensions=object.extensions.is_empty()||matches!(object.extensions.as_slice(),[e] if e.id==objects::ATTACHMENT_CIRCUIT_EPOCH_EXTENSION&&e.critical&&e.value.len()==16);
  objects::attachment_circuit_epoch(&object).map_err(|_|Error::Authorization)?;
  if object.net_id!=auth.policy.net_id()||object.issuer_key_id!=record.issuer_key_id||object.issuer_generation!=record.issuer_generation||object.subject_identity!=SubjectIdentity::Node(edge.node_id)||lease.node_id!=edge.node_id||lease.identity_generation!=edge.identity_generation||lease.target_core_id!=core.home_core_id||object.seq!=lease.attach_generation||object.seq==0||object.issued_at!=lease.not_before||object.expires!=lease.expires||utc<object.issued_at||utc>=object.expires||object.expires>until||object.expires.saturating_sub(object.issued_at)>MAX_TTL||!supported_extensions{return Err(Error::Authorization);}
  let ed=PKey::public_key_from_raw_bytes(&edge.identity_pub_ed25519,openssl::pkey::Id::ED25519).map_err(|_|Error::Signature)?;
  let pq=PKey::public_key_from_raw_bytes_ex(None,KeyType::ML_DSA_65,None,&edge.identity_pub_mldsa).map_err(|_|Error::Signature)?;let msg=message(&self.raw_tbs)?;
  if !Verifier::new_without_digest(&ed).map_err(|_|Error::Signature)?.verify_oneshot(&self.primary.ed25519,&msg).map_err(|_|Error::Signature)?||!Verifier::new_without_digest(&pq).map_err(|_|Error::Signature)?.verify_oneshot(&self.primary.mldsa,&msg).map_err(|_|Error::Signature)?{return Err(Error::Signature);}Ok(object)
 }
}

/// One lifetime sequence domain per Edge node, not per target or generation.
/// Keep the same protected journal across identity/policy/key rotations.
pub struct EdgeAttachmentSigner{ed:PKey<Private>,pq:PKey<Private>,node:u16,policy:VerifiedNetworkContext,journal:Journal}
impl EdgeAttachmentSigner{
 pub fn open(identity:&VerifiedObject,ed:PKey<Private>,pq:PKey<Private>,path:&Path,owner:u32,policy:VerifiedNetworkContext)->Result<Self>{
  key_types(&ed,&pq)?;let ObjectBody::NodeIdentity(node)=&identity.object().body else{return Err(Error::Authorization);};
  if identity.issuer_authority()!=Authority::IdentityAuthority||node.role!=boreas_proto::objects::NodeRole::Edge||node.net_id!=policy.net_id()||ed.raw_public_key().map_err(|_|Error::Signature)?.as_slice()!=node.identity_pub_ed25519||pq.raw_public_key().map_err(|_|Error::Signature)?!=node.identity_pub_mldsa{return Err(Error::Authorization);}
  let mut binding=b"BOREAS-ATTACHMENT-NODE-EPOCH\0".to_vec();binding.extend_from_slice(&policy.net_id());binding.extend_from_slice(&policy.root_key_fingerprint());binding.extend_from_slice(&node.node_id.to_be_bytes());
  let journal=Journal::open(path,owner,&binding)?;Ok(Self{ed,pq,node:node.node_id,policy,journal})
 }
 pub fn last_epoch(&self)->u64{self.journal.seq}
 pub fn last_proposal(&self)->Result<Option<AttachmentProposal>>{self.journal.last.as_deref().map(AttachmentProposal::decode).transpose()}
 pub fn propose(&mut self,auth:&AttachmentAuthorization<'_>,utc:u64,ttl_us:u64)->Result<AttachmentProposal>{self.propose_renewing(auth,utc,ttl_us,false)}
 pub fn propose_renewing(&mut self,auth:&AttachmentAuthorization<'_>,utc:u64,ttl_us:u64,renewing:bool)->Result<AttachmentProposal>{
  if utc<self.journal.utc{self.journal.block()?;return Err(Error::Expired);}
  let until=auth.check(utc,Instant::now())?;let(edge,core)=auth.nodes()?;
  if edge.node_id!=self.node||auth.policy!=self.policy||self.ed.raw_public_key().map_err(|_|Error::Signature)?.as_slice()!=edge.identity_pub_ed25519||self.pq.raw_public_key().map_err(|_|Error::Signature)?!=edge.identity_pub_mldsa{return Err(Error::Authorization);}
  if ttl_us==0||ttl_us>MAX_TTL{return Err(Error::Expired);}
  let expires=utc.checked_add(ttl_us).ok_or(Error::Expired)?.min(until);if expires<=utc{return Err(Error::Expired);}
  let previous=self.last_proposal()?.and_then(|p|p.object().ok()).filter(|old|renewing&&old.expires>utc&&matches!(&old.body,ObjectBody::AttachmentLease(l) if l.identity_generation==edge.identity_generation&&l.target_core_id==core.home_core_id)&&old.issuer_key_id==auth.grant.issuer_record().issuer_key_id&&old.issuer_generation==auth.grant.issuer_record().issuer_generation);
  let seq=self.journal.reserve(utc)?; // fsync BEFORE constructing or signing TBS
  let(epoch,started)=previous.as_ref().map(objects::attachment_circuit_epoch).transpose().map_err(|_|Error::State)?.unwrap_or((seq,utc));
  let mut value=epoch.to_be_bytes().to_vec();value.extend_from_slice(&started.to_be_bytes());
  let extensions=vec![objects::Extension{id:objects::ATTACHMENT_CIRCUIT_EPOCH_EXTENSION,critical:true,value}];
  let issuer=auth.grant.issuer_record();
  let object=ManagementObject{net_id:self.policy.net_id(),issuer_key_id:issuer.issuer_key_id,issuer_generation:issuer.issuer_generation,subject_identity:SubjectIdentity::Node(self.node),seq,issued_at:utc,expires,extensions,body:ObjectBody::AttachmentLease(AttachmentLease{node_id:self.node,identity_generation:edge.identity_generation,attach_generation:seq,target_core_id:core.home_core_id,not_before:utc,expires})};
  let raw_tbs=objects::encode_tbs(&object).map_err(|_|Error::Encoding)?;let primary=sign(&self.ed,&self.pq,&message(&raw_tbs)?,SignerRole::Primary)?;
  let proposal=AttachmentProposal{raw_tbs,primary};self.journal.publish(&proposal.encode()?)?;Ok(proposal)
 }
 /// Validate the exact returned two-party envelope before durable authority
 /// ingestion. Never accept a Core's replacement TBS or signature swap.
 pub fn verify_response(&self,proposal:&AttachmentProposal,raw:&[u8],auth:&AttachmentAuthorization<'_>,utc:u64)->Result<VerifiedObject>{
  proposal.validate(auth,utc,Instant::now())?;let signed=SignedObject::decode(raw).map_err(|_|Error::Encoding)?;
  if signed.raw_tbs!=proposal.raw_tbs||signed.signers.first()!=Some(&proposal.primary){return Err(Error::Signature);}
  auth.trust.authenticate_at(raw,utc,utc,None).map_err(|_|Error::Authorization)
 }
}
/// Scoped single target Core signer with a durable per-Edge anti-fork ledger.
/// Files are bounded and opened only for legal permanent Edge slots. Admission
/// must bound concurrent authenticated requests before calling this helper.
pub struct CoreAttachmentSigner{grant:VerifiedIssuerAuthorization,ed:PKey<Private>,pq:PKey<Private>,state:std::path::PathBuf,owner:u32,policy:VerifiedNetworkContext,_writer:Journal}
impl CoreAttachmentSigner{
 pub fn open(grant:VerifiedIssuerAuthorization,ed:PKey<Private>,pq:PKey<Private>,state:&Path,owner:u32,policy:VerifiedNetworkContext)->Result<Self>{
  key_types(&ed,&pq)?;let record=grant.issuer_record();
  if !matches!(grant.authority(),Authority::CoreOperationalKey{..})||grant.net_id()!=policy.net_id()||grant.root_fingerprint()!=policy.root_key_fingerprint()||ed.public_key_to_der().map_err(|_|Error::Signature)?!=record.ed25519_public_key_der||pq.public_key_to_der().map_err(|_|Error::Signature)?!=record.mldsa_public_key_der{return Err(Error::Authorization);}
  // Open a role-bound owner journal to exclude another live countersigner.
  // The handle is retained for the complete signer lifetime.
  let mut binding=b"BOREAS-ATTACHMENT-CORE-OWNER\0".to_vec();binding.extend_from_slice(&policy.net_id());binding.extend_from_slice(&policy.root_key_fingerprint());binding.extend_from_slice(&record.issuer_key_id);binding.extend_from_slice(&record.issuer_generation.to_be_bytes());
  let writer=Journal::open(&state.join("attachment-owner"),owner,&binding)?;
  Ok(Self{grant,ed,pq,state:state.to_path_buf(),owner,policy,_writer:writer})
 }
 pub fn grant(&self)->&VerifiedIssuerAuthorization{&self.grant}
 pub fn cosign(&mut self,proposal:&AttachmentProposal,auth:&AttachmentAuthorization<'_>,utc:u64)->Result<Vec<u8>>{
  if utc<self._writer.utc{self._writer.block()?;return Err(Error::Expired);}
  let object=proposal.validate(auth,utc,Instant::now())?;
  if auth.policy!=self.policy||auth.grant.issuer_record()!=self.grant.issuer_record()||auth.grant.validity()!=self.grant.validity(){return Err(Error::Authorization);}
  self._writer.reserve(utc)?;self._writer.publish(b"attachment-clock-floor")?;
  let mut binding=b"BOREAS-ATTACHMENT-CORE-EVIDENCE\0".to_vec();binding.extend_from_slice(&self.policy.net_id());binding.extend_from_slice(&self.policy.root_key_fingerprint());binding.extend_from_slice(&auth.edge_node_id().to_be_bytes());
  let generation=match &object.body{ObjectBody::AttachmentLease(lease)=>lease.identity_generation,_=>return Err(Error::Encoding)};
  binding.extend_from_slice(&generation.to_be_bytes());
  let mut journal=Journal::open(&self.state.join(format!("attachment-edge-{:04x}-{generation:016x}",auth.edge_node_id())),self.owner,&binding)?;
  if utc<journal.utc{journal.block()?;return Err(Error::Expired);}
  if object.seq<journal.seq{return Err(Error::State);}
  if object.seq==journal.seq{
   let raw=journal.last.as_ref().ok_or(Error::State)?;let old=SignedObject::decode(raw).map_err(|_|Error::State)?;
   if old.raw_tbs!=proposal.raw_tbs||old.signers.first()!=Some(&proposal.primary){journal.block()?;return Err(Error::State);}
   auth.trust.authenticate_at(raw,utc,utc,None).map_err(|_|Error::Authorization)?;return Ok(raw.clone());
  }
  if let Some(raw)=journal.last.as_ref(){let old=SignedObject::decode(raw).map_err(|_|Error::State)?;let old=objects::decode_tbs(&old.raw_tbs).map_err(|_|Error::State)?;let(epoch,started)=objects::attachment_circuit_epoch(&object).map_err(|_|Error::State)?;let(old_epoch,old_started)=objects::attachment_circuit_epoch(&old).map_err(|_|Error::State)?;if epoch<old_epoch||(epoch==old_epoch&&(started!=old_started||object.issued_at>=old.expires)){return Err(Error::State);}}
  // Reserve the remote node epoch (possibly with gaps) BEFORE signing; the
  // journal records an empty reservation, then exact signed output. If a crash
  // interrupts signing, that epoch is never signed again with different TBS.
  journal.reserve_exact(object.seq,utc)?;
  let co=sign(&self.ed,&self.pq,&message(&proposal.raw_tbs)?,SignerRole::CoSign)?;
  let raw=SignedObject{object_type:ObjectType::AttachmentLease,raw_tbs:proposal.raw_tbs.clone(),signers:vec![proposal.primary.clone(),co]}.encode().map_err(|_|Error::Encoding)?;
  auth.trust.authenticate_at(&raw,utc,utc,None).map_err(|_|Error::Authorization)?;
  journal.publish(&raw)?;Ok(raw)
 }
}

#[cfg(test)]
mod tests;
