use super::*;
use boreas_proto::{node_directory::Member, network_policy::NetworkPolicyCandidate,
    objects::{self, MldsaParameterSet, NodeIdentity, NodeRole, ManagementObject, ObjectBody, SubjectIdentity, StatusSnapshot},
    messages::{SignedObject, SignerSignatures, SignerRole}};
use openssl::{pkey::{PKey,Private,KeyType},sign::Signer};
use crate::{root_authorization::{self,RootAuthorizationCandidate,Purpose,Scope},management::{ManagementTrust,MANAGEMENT_SCHEMA_VERSION}};
const NET:[u8;16]=[0x71;16];
fn pair(seed:u8)->(PKey<Private>,PKey<Private>){(PKey::generate_ed25519().unwrap(),PKey::private_key_from_seed(None,KeyType::ML_DSA_65,None,&[seed;32]).unwrap())}
fn sign(key:&PKey<Private>,msg:&[u8])->Vec<u8>{Signer::new_without_digest(key).unwrap().sign_oneshot_to_vec(msg).unwrap()}
struct Fixture{root:(PKey<Private>,PKey<Private>),ia:(PKey<Private>,PKey<Private>),node:(PKey<Private>,PKey<Private>),core:(PKey<Private>,PKey<Private>),status:(PKey<Private>,PKey<Private>),pin:NetworkRootPin,policy:VerifiedNetworkContext,ia_grant:VerifiedIssuerAuthorization,core_grant:VerifiedIssuerAuthorization,status_grant:VerifiedIssuerAuthorization}
impl Fixture{
 fn new()->Self{
  let root=pair(1);let ia=pair(2);let core=pair(3);let status=pair(4);let node=pair(5);
  let pin=NetworkRootPin::provisioned(NET,root.0.public_key_to_der().unwrap(),MldsaParameterSet::Mldsa65,root.1.public_key_to_der().unwrap()).unwrap();
  let policy=NetworkPolicyCandidate{net_id:NET,root_key_fingerprint:pin.fingerprint().unwrap(),overlay_base:[10,20,0,0],version:1,seq:1,issued_at:100,expires:10_000};
  let raw=policy.encode_tbs().unwrap();let msg=NetworkPolicyCandidate::signature_input(&raw).unwrap();
  let policy=crate::verify_network_policy(&raw,&sign(&root.0,&msg),&sign(&root.1,&msg),&pin,NET,100).unwrap().require_default_runtime().unwrap();
  let grant=|keys:&(PKey<Private>,PKey<Private>),id:u8,purpose,scope,expires|{
   let c=RootAuthorizationCandidate{net_id:NET,issuer_key_id:vec![id],issuer_generation:1,purpose,ed25519_public_key_der:keys.0.public_key_to_der().unwrap(),mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa_public_key_der:keys.1.public_key_to_der().unwrap(),scope,not_before:100,expires,chain_depth:1,may_delegate:false};
   let raw=c.encode_candidate().unwrap();let mut msg=b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();msg.extend_from_slice(&raw);
   root_authorization::verify_raw(&raw,&sign(&root.0,&msg),&sign(&root.1,&msg),&pin,NET,100).unwrap()
  };
  let ia_grant=grant(&ia,2,Purpose::Identity,Scope::Identity{roles:vec![crate::NodeRole::Edge,crate::NodeRole::Core],home_cores:vec![1]},500);
  let core_grant=grant(&core,3,Purpose::CoreOperational,Scope::CoreOperational{core_id:1},900);
  let status_grant=grant(&status,4,Purpose::Status,Scope::Status,900);
  Self{root,ia,node,core,status,pin,policy,ia_grant,core_grant,status_grant}
 }
 fn trust(&self)->ManagementTrust{let mut trust=ManagementTrust::new(NET);for grant in [&self.ia_grant,&self.core_grant,&self.status_grant]{trust.add_verified_issuer(grant).unwrap();}trust}
 fn management(&self,body:ObjectBody,issuer:u8,keys:&(PKey<Private>,PKey<Private>),generation:u64,issued:u64,expires:u64)->Vec<u8>{
  let subject=match &body{ObjectBody::NodeIdentity(n)=>SubjectIdentity::Node(n.node_id),ObjectBody::StatusSnapshot(_)=>SubjectIdentity::Network,_=>panic!("fixture")};
  let object=ManagementObject{net_id:NET,issuer_key_id:vec![issuer],issuer_generation:1,subject_identity:subject,seq:generation,issued_at:issued,expires,extensions:Vec::new(),body};
  let raw=objects::encode_tbs(&object).unwrap();let msg=objects::signature_input(&raw,object.body.object_type(),MANAGEMENT_SCHEMA_VERSION).unwrap();
  SignedObject{object_type:object.body.object_type(),raw_tbs:raw,signers:vec![SignerSignatures{role:SignerRole::Primary,ed25519:sign(&keys.0,&msg).try_into().unwrap(),mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa:sign(&keys.1,&msg)}]}.encode().unwrap()
 }
 fn identity(&self,generation:u64,expires:u64,role:NodeRole)->Vec<u8>{let octet=if role==NodeRole::Core{1}else{2};self.management(ObjectBody::NodeIdentity(NodeIdentity{net_id:NET,node_id:octet as u16,home_core_id:1,vip:[10,20,1,octet],vip6:[0;16],role,mldsa_parameter_set:MldsaParameterSet::Mldsa65,identity_pub_mldsa:self.node.1.raw_public_key().unwrap(),identity_pub_ed25519:self.node.0.raw_public_key().unwrap().try_into().unwrap(),identity_generation:generation,not_before:100,expires,scope:Vec::new()}),2,&self.ia,generation,100,expires)}
 fn directory(&self,raw_identity:&[u8])->(VerifiedMembership,VerifiedEndpoints){let signed=SignedObject::decode(raw_identity).unwrap();let body=objects::decode_tbs(&signed.raw_tbs).unwrap();let ObjectBody::NodeIdentity(node)=body.body else{panic!()};
  let membership=Membership{net:NET,root:self.policy.root_key_fingerprint(),policy:self.policy.policy_digest(),seq:1,issued:100,expires:800,members:vec![Member{core:1,identity_generation:node.identity_generation,identity_hash:openssl::sha::sha256(&signed.raw_tbs)}]};
  let raw=signing::sign_membership_offline(&membership,&self.pin,&self.policy,&self.root.0.private_key_to_der().unwrap(),&self.root.1.private_key_to_der().unwrap(),100).unwrap();let membership=verify_membership(&raw,&self.pin,&self.policy,100).unwrap();
  let body=Endpoints{net:NET,policy:self.policy.policy_digest(),issuer:vec![3],issuer_generation:1,core:1,identity_generation:node.identity_generation,identity_hash:membership.body.members[0].identity_hash,seq:1,issued:100,expires:700,locators:vec![wire::Locator{service:wire::Service::Directory,url:"direct://127.0.0.1:7".into(),region:"ap".into(),weight:1,capacity:1}]};
  let signer=signing::EndpointSigner::new(self.core_grant.clone(),&self.core.0.private_key_to_der().unwrap(),&self.core.1.private_key_to_der().unwrap()).unwrap();
  let raw=signer.issue(&body,&membership,&self.policy,100).unwrap();let endpoint=verify_endpoints(&raw,&self.core_grant,&membership,&self.policy,100).unwrap();(membership,endpoint)
 }
}
#[test]
fn identity_revalidation_retains_root_window_and_rejects_oob_and_backdating(){
 let f=Fixture::new();let raw=f.identity(1,1000,NodeRole::Core);let mut trust=f.trust();trust.verify_and_authorize(&raw,100).unwrap();let token=trust.revalidate_node_identity(&raw,&f.policy,100).unwrap();assert_eq!(token.valid_until(),500);assert!(trust.revalidate_node_identity(&raw,&f.policy,500).is_err());
 let mut oob=ManagementTrust::new(NET);oob.add_issuer(f.ia_grant.issuer_record()).unwrap();oob.verify_and_authorize(&raw,100).unwrap();assert!(oob.revalidate_node_identity(&raw,&f.policy,100).is_err());
 let signed=SignedObject::decode(&raw).unwrap();let mut body=objects::decode_tbs(&signed.raw_tbs).unwrap();body.issued_at=99;if let ObjectBody::NodeIdentity(node)=&mut body.body{node.not_before=99;}
 let backdated=f.management(body.body,2,&f.ia,1,99,1000);assert!(f.trust().verify_and_authorize(&backdated,100).is_err());
 let changed=f.identity(2,1000,NodeRole::Core);trust.verify_and_authorize(&changed,100).unwrap();assert!(trust.revalidate_node_identity(&raw,&f.policy,100).is_err());
}
#[test]
fn endpoint_chain_checks_complete_tuple_time_and_both_signatures(){
 let f=Fixture::new();let raw=f.identity(1,1000,NodeRole::Core);let(membership,endpoint)=f.directory(&raw);
 assert_eq!(endpoint.valid_until(&membership,&f.policy),700);assert!(endpoint.check_current(&membership,&f.policy,99).is_err());assert!(endpoint.check_current(&membership,&f.policy,700).is_err());
 for pq in [false,true]{let mut envelope=Envelope::decode(endpoint.raw()).unwrap();if pq{envelope.pq[0]^=1;}else{envelope.ed[0]^=1;}assert!(verify_endpoints(&envelope.encode().unwrap(),&f.core_grant,&membership,&f.policy,100).is_err());}
 let mut body=endpoint.body.clone();body.core=2;let signer=signing::EndpointSigner::new(f.core_grant.clone(),&f.core.0.private_key_to_der().unwrap(),&f.core.1.private_key_to_der().unwrap()).unwrap();assert!(signer.issue(&body,&membership,&f.policy,100).is_err());
}

#[cfg(target_os="linux")]
#[test]
fn current_core_proof_joins_persisted_status_root_ia_cutoff_and_monotonic_deadline(){
 use crate::{authority_revocation::AuthorityRevocationTrust,status_store::StatusStore};
 use std::{fs,os::unix::fs::{PermissionsExt,MetadataExt},time::{Instant,Duration}};
 let f=Fixture::new();let raw=f.identity(1,1000,NodeRole::Core);let(membership,endpoint)=f.directory(&raw);let mut trust=f.trust();trust.verify_and_authorize(&raw,100).unwrap();
 let dir=std::env::temp_dir().join(format!("boreas-core-proof-{}-{}",std::process::id(),openssl::sha::sha256(&raw)[0]));fs::create_dir(&dir).unwrap();fs::set_permissions(&dir,fs::Permissions::from_mode(0o700)).unwrap();let owner=fs::metadata(&dir).unwrap().uid();
 let mut revocations=AuthorityRevocationTrust::new(NET);revocations.add_network_root(&f.pin,f.policy.root_key_fingerprint()).unwrap();revocations.add_verified_issuer(f.ia_grant.clone()).unwrap();
 let mut status=StatusStore::open_with_identity_revocations(dir.join("status"),NET,owner,f.trust(),f.policy.root_key_fingerprint(),revocations).unwrap();
 let snapshot=f.management(ObjectBody::StatusSnapshot(StatusSnapshot{issued_at:100,next_update:800,sequence:1,revocations:Vec::new()}),4,&f.status,1,100,800);
 let mono=Instant::now();status.accept_signed_snapshot(&snapshot,100,mono).unwrap();
 let proof=verify_core_peer(&raw,&trust,&membership,&endpoint,&f.policy,&status,100,mono).unwrap();assert_eq!(proof.valid_until(),500);assert_eq!(proof.node_id(),1);assert_eq!(proof.core_id(),1);proof.check_current(100,mono).unwrap();assert!(proof.check_current(500,mono).is_err());assert!(proof.check_current(100,mono+Duration::from_micros(400)).is_err());drop(proof);
 // Small UTC rollback is clamped to the durable floor; it cannot extend the
 // retained proof's monotonic cutoff or renew the status-store deadline.
 assert!(verify_core_peer(&raw,&trust,&membership,&endpoint,&f.policy,&status,99,mono).is_ok());
 assert!(verify_core_peer(&raw,&trust,&membership,&endpoint,&f.policy,&status,100,mono+Duration::from_micros(400)).is_err(), "reacquisition cannot renew earlier IA expiry under frozen UTC");
 let edge=f.identity(1,1000,NodeRole::Edge);trust.verify_and_authorize(&edge,100).unwrap();let(edge_members,edge_endpoint)=f.directory(&edge);assert!(verify_core_peer(&edge,&trust,&edge_members,&edge_endpoint,&f.policy,&status,100,mono).is_err());
 let replacement=f.identity(2,1000,NodeRole::Core);trust.verify_and_authorize(&replacement,100).unwrap();assert!(verify_core_peer(&raw,&trust,&membership,&endpoint,&f.policy,&status,100,mono).is_err());
 drop(status);fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn attachment_cached_cutoff_includes_subject_identity_and_its_root_delegation(){
 use boreas_proto::objects::AttachmentLease;
 let f=Fixture::new();
 for (identity_expiry,cutoff) in [(300,300),(1000,500)] {
  let raw=f.identity(1,identity_expiry,NodeRole::Edge);let mut trust=f.trust();trust.verify_and_authorize(&raw,100).unwrap();
  let object=ManagementObject{net_id:NET,issuer_key_id:vec![3],issuer_generation:1,subject_identity:SubjectIdentity::Node(2),seq:1,issued_at:100,expires:800,extensions:Vec::new(),body:ObjectBody::AttachmentLease(AttachmentLease{node_id:2,identity_generation:1,attach_generation:1,target_core_id:1,not_before:100,expires:800})};
  let tbs=objects::encode_tbs(&object).unwrap();let msg=objects::signature_input(&tbs,object.body.object_type(),MANAGEMENT_SCHEMA_VERSION).unwrap();
  let raw=SignedObject{object_type:object.body.object_type(),raw_tbs:tbs,signers:vec![SignerSignatures{role:SignerRole::Primary,ed25519:sign(&f.node.0,&msg).try_into().unwrap(),mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa:sign(&f.node.1,&msg)},SignerSignatures{role:SignerRole::CoSign,ed25519:sign(&f.core.0,&msg).try_into().unwrap(),mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa:sign(&f.core.1,&msg)}]}.encode().unwrap();
  let lease=trust.verify_and_authorize(&raw,100).unwrap();assert_eq!(lease.valid_until(),cutoff);assert!(trust.verify_and_authorize(&raw,cutoff).is_err());
 }
}
