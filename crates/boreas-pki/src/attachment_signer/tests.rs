use super::*;
use std::{fs,os::unix::fs::{DirBuilderExt,MetadataExt},path::PathBuf,sync::atomic::{AtomicUsize,Ordering}};
use crate::{NodeRole,provisioning::{self,CaInitParams,NodeIssueParams,RootsBundle,SignedRootAuthorization},root_authorization::{RootAuthorizationCandidate,Scope,Purpose,MAX_CHAIN_DEPTH},node_directory::{verify_membership,signing::sign_membership_offline}};
use boreas_proto::node_directory::{Membership,Member};
const NET:[u8;16]=[81;16];
const NOW:u64=1_800_000_000_000_000;
struct Fixture{path:PathBuf,uid:u32,policy:VerifiedNetworkContext,trust:ManagementTrust,status:StatusStore,membership:crate::node_directory::VerifiedMembership,edge:VerifiedObject,cores:Vec<VerifiedObject>,grants:Vec<VerifiedIssuerAuthorization>,ed:PKey<Private>,pq:PKey<Private>,core_keys:Vec<(PKey<Private>,PKey<Private>)>}
impl Drop for Fixture{fn drop(&mut self){let _=fs::remove_dir_all(&self.path);}}
fn bytes(path:&Path,name:&str)->Vec<u8>{fs::read(path.join(name)).unwrap()}
fn dual(ed:&PKey<Private>,pq:&PKey<Private>,msg:&[u8])->(Vec<u8>,Vec<u8>){(Signer::new_without_digest(ed).unwrap().sign_oneshot_to_vec(msg).unwrap(),Signer::new_without_digest(pq).unwrap().sign_oneshot_to_vec(msg).unwrap())}
impl Fixture{
 fn new()->Self{
  static NEXT:AtomicUsize=AtomicUsize::new(0);let path=std::env::temp_dir().join(format!("boreas-attachment-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));fs::DirBuilder::new().mode(0o700).create(&path).unwrap();let uid=fs::metadata(&path).unwrap().uid();let ca=path.join("offline-ca");
  provisioning::init_ca_dir(&ca,&CaInitParams{net_id:NET,issuer_generation:1,now_us:NOW,validity_days:1}).unwrap();let policy_dir=path.join("policy");provisioning::sign_network_policy_dir(&ca,&policy_dir,1,NOW,600).unwrap();
  let mut roots=RootsBundle::decode(&bytes(&ca,"roots.cbor")).unwrap();let pin=roots.network_root_pin().unwrap();
  let policy=crate::verify_network_policy(&bytes(&policy_dir,"tbs.cbor"),&bytes(&policy_dir,"ed25519.sig"),&bytes(&policy_dir,"mldsa65.sig"),&pin,NET,NOW).unwrap().require_default_runtime().unwrap();
  let root_ed=PKey::private_key_from_der(&bytes(&ca,"root.ed25519.key")).unwrap();let root_pq=PKey::private_key_from_der(&bytes(&ca,"root.mldsa65.key")).unwrap();let mut core_keys=Vec::new();let mut core_raw=Vec::new();
  for core in 1..=2u8{
   let dir=path.join(format!("core-{core}"));provisioning::issue_node_dir(&ca,&dir,&NodeIssueParams{role:NodeRole::Core,home_core_id:core,vip_octet:1,identity_generation:1,now_us:NOW,validity_hours:1,outer_san_dns:None,outer_ca_issued:true}).unwrap();core_raw.push(bytes(&dir,"local.signed"));
   let ed=PKey::generate_ed25519().unwrap();let pq=PKey::private_key_from_seed(None,KeyType::ML_DSA_65,None,&[core;32]).unwrap();
   let candidate=RootAuthorizationCandidate{net_id:NET,issuer_key_id:format!("attachment-core-{core}").into_bytes(),issuer_generation:1,purpose:Purpose::CoreOperational,ed25519_public_key_der:ed.public_key_to_der().unwrap(),mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa_public_key_der:pq.public_key_to_der().unwrap(),scope:Scope::CoreOperational{core_id:core},not_before:NOW,expires:NOW+300_000_000,chain_depth:MAX_CHAIN_DEPTH,may_delegate:false};
   let raw=candidate.encode_candidate().unwrap();let mut msg=b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec();msg.extend_from_slice(&raw);let(a,b)=dual(&root_ed,&root_pq,&msg);roots.authorizations.push(SignedRootAuthorization{raw_candidate:raw,ed25519_signature:a,mldsa_signature:b});core_keys.push((ed,pq));
  }
  let dir=path.join("edge");provisioning::issue_node_dir(&ca,&dir,&NodeIssueParams{role:NodeRole::Edge,home_core_id:1,vip_octet:2,identity_generation:1,now_us:NOW,validity_hours:1,outer_san_dns:None,outer_ca_issued:true}).unwrap();
  let ed=PKey::private_key_from_pem(&bytes(&dir,"identity.ed25519.key")).unwrap();let pq=PKey::private_key_from_pem(&bytes(&dir,"identity.key")).unwrap();
  let(_,all)=roots.verify_all(NET,NOW).unwrap();let grants:Vec<_>=all.iter().filter(|g|matches!(g.issuer_record().authority,Authority::CoreOperationalKey{..})).cloned().collect();
  let mut trust=ManagementTrust::new(NET);for grant in &all{trust.add_verified_issuer(grant).unwrap();}
  let edge=trust.verify_and_authorize(&bytes(&dir,"local.signed"),NOW).unwrap();let cores:Vec<_>=core_raw.iter().map(|raw|trust.verify_and_authorize(raw,NOW).unwrap()).collect();
  let body=Membership{net:NET,root:policy.root_key_fingerprint(),policy:policy.policy_digest(),seq:1,issued:NOW,expires:NOW+300_000_000,members:cores.iter().enumerate().map(|(i,c)|Member{core:i as u8+1,identity_generation:1,identity_hash:c.object_id()}).collect()};
  let raw=sign_membership_offline(&body,&pin,&policy,&root_ed.private_key_to_pkcs8().unwrap(),&root_pq.private_key_to_pkcs8().unwrap(),NOW).unwrap();let membership=verify_membership(&raw,&pin,&policy,NOW).unwrap();
  let mut status_trust=ManagementTrust::new(NET);for g in &all{status_trust.add_verified_issuer(g).unwrap();}let mut revocations=crate::authority_revocation::AuthorityRevocationTrust::new(NET);revocations.add_network_root(&pin,policy.root_key_fingerprint()).unwrap();for g in &all{if g.issuer_record().authority!=Authority::StatusSigner{revocations.add_verified_issuer(g.clone()).unwrap();}}let mut status=StatusStore::open_with_identity_revocations(path.join("status"),NET,uid,status_trust,policy.root_key_fingerprint(),revocations).unwrap();let status_raw=path.join("status.signed");provisioning::sign_status_file(&ca,&status_raw,1,NOW,120).unwrap();status.accept_signed_snapshot(&fs::read(status_raw).unwrap(),NOW,Instant::now()).unwrap();
  Self{path,uid,policy,trust,status,membership,edge,cores,grants,ed,pq,core_keys}
 }
 fn auth(&self,core:usize,now:u64)->Result<AttachmentAuthorization<'_>>{AttachmentAuthorization::new(&self.trust,&self.status,&self.membership,self.policy,self.edge.raw_signed_object(),self.cores[core].raw_signed_object(),&self.grants[core],now,Instant::now())}
 fn edge(&self)->EdgeAttachmentSigner{EdgeAttachmentSigner::open(&self.edge,self.ed.clone(),self.pq.clone(),&self.path.join("edge-epoch"),self.uid,self.policy).unwrap()}
 fn core(&self,core:usize)->CoreAttachmentSigner{let dir=self.path.join(format!("core-state-{core}"));if !dir.exists(){fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();}CoreAttachmentSigner::open(self.grants[core].clone(),self.core_keys[core].0.clone(),self.core_keys[core].1.clone(),&dir,self.uid,self.policy).unwrap()}
}
#[test]
fn real_dual_signature_exact_tbs_and_node_global_failover_restart(){
 let f=Fixture::new();let mut edge=f.edge();let mut core_a=f.core(0);let mut core_b=f.core(1);let a=f.auth(0,NOW).unwrap();
 let proposal=edge.propose(&a,NOW,30_000_000).unwrap();let encoded=proposal.encode().unwrap();assert!(SignedObject::decode(&encoded).is_err());let proposal=AttachmentProposal::decode(&encoded).unwrap();
 let raw=core_a.cosign(&proposal,&a,NOW).unwrap();assert_eq!(core_a.cosign(&proposal,&a,NOW).unwrap(),raw);let verified=edge.verify_response(&proposal,&raw,&a,NOW).unwrap();assert_eq!(verified.raw_tbs(),proposal.raw_tbs());assert_eq!(verified.object().seq,1);
 let mut receiver=ManagementTrust::new(NET);let roots=RootsBundle::decode(&bytes(&f.path.join("offline-ca"),"roots.cbor")).unwrap();let(_,grants)=roots.verify_all(NET,NOW).unwrap();for g in grants{receiver.add_verified_issuer(&g).unwrap();}for g in &f.grants{receiver.add_verified_issuer(g).unwrap();}receiver.verify_and_authorize(f.edge.raw_signed_object(),NOW).unwrap();receiver.verify_and_authorize(&raw,NOW).unwrap();
 drop(edge);let mut edge=f.edge();assert_eq!(edge.last_epoch(),1);let b=f.auth(1,NOW+1).unwrap();let proposal=edge.propose(&b,NOW+1,30_000_000).unwrap();let raw_b=core_b.cosign(&proposal,&b,NOW+1).unwrap();assert_eq!(edge.verify_response(&proposal,&raw_b,&b,NOW+1).unwrap().object().seq,2);receiver.verify_and_authorize(&raw_b,NOW+1).unwrap();assert!(receiver.verify_and_authorize(&raw,NOW+1).is_err());
 assert!(core_a.cosign(&proposal,&a,NOW+1).is_err());
}
#[test]
fn ttl_expiration_renewal_clipping_and_missing_fresh_status(){
 let f=Fixture::new();let mut edge=f.edge();let mut core=f.core(0);let auth=f.auth(0,NOW).unwrap();let p=edge.propose(&auth,NOW,1_000_000).unwrap();let raw=core.cosign(&p,&auth,NOW).unwrap();assert!(edge.verify_response(&p,&raw,&auth,NOW+1_000_000).is_err());
 let later=NOW+1_000_001;let auth=f.auth(0,later).unwrap();let next=edge.propose(&auth,later,60_000_000).unwrap();assert!(core.cosign(&next,&auth,later).is_ok());
 let late=NOW+119_000_000;let auth=f.auth(0,late).unwrap();let p=edge.propose(&auth,late,60_000_000).unwrap();assert_eq!(p.object().unwrap().expires,NOW+120_000_000);assert!(f.auth(0,NOW+120_000_000).is_err());
}
#[test]
fn concurrent_open_rollback_crash_reservation_and_corrupt_state_fail_closed(){
 let f=Fixture::new();let mut edge=f.edge();assert!(EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&f.path.join("edge-epoch"),f.uid,f.policy).is_err());let auth=f.auth(0,NOW).unwrap();
 assert_eq!(edge.journal.reserve(NOW).unwrap(),1);drop(edge);let mut edge=f.edge();assert_eq!(edge.propose(&auth,NOW,1_000_000).unwrap().object().unwrap().seq,2);assert!(edge.propose(&auth,NOW-1,1_000_000).is_err());drop(edge);
 assert!(EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&f.path.join("edge-epoch"),f.uid,f.policy).is_err());
 let path=f.path.join("other-epoch");let mut key=EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&path,f.uid,f.policy).unwrap();key.propose(&auth,NOW,1_000_000).unwrap();drop(key);let mut raw=fs::read(&path).unwrap();raw[45]^=1;fs::write(&path,raw).unwrap();assert!(EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&path,f.uid,f.policy).is_err());
}
#[test]
fn forged_primary_wrong_core_key_wrong_role_and_core_fork_denied(){
 let f=Fixture::new();let mut edge=f.edge();let auth=f.auth(0,NOW).unwrap();let mut core=f.core(0);let p=edge.propose(&auth,NOW,1_000_000).unwrap();let raw=core.cosign(&p,&auth,NOW).unwrap();
 let mut forged=p.clone();forged.primary.ed25519[0]^=1;assert!(core.cosign(&forged,&auth,NOW).is_err());assert!(AttachmentProposal::decode(&[0;20]).is_err());
 assert!(EdgeAttachmentSigner::open(&f.cores[0],f.ed.clone(),f.pq.clone(),&f.path.join("bad-edge"),f.uid,f.policy).is_err());
 assert!(CoreAttachmentSigner::open(f.grants[0].clone(),f.core_keys[1].0.clone(),f.core_keys[1].1.clone(),&f.path,f.uid,f.policy).is_err());
 let mut fork=p.object().unwrap();fork.expires-=1;if let ObjectBody::AttachmentLease(l)=&mut fork.body{l.expires-=1;}let raw_tbs=objects::encode_tbs(&fork).unwrap();let primary=sign(&f.ed,&f.pq,&message(&raw_tbs).unwrap(),SignerRole::Primary).unwrap();let fork=AttachmentProposal{raw_tbs,primary};assert!(core.cosign(&fork,&auth,NOW).is_err());assert!(edge.verify_response(&fork,&raw,&auth,NOW).is_err());
}

#[test]
fn unsafe_paths_and_modes_never_create_or_overwrite_signing_state(){
 use std::os::unix::fs::PermissionsExt;
 let f=Fixture::new();let target=f.path.join("protected");fs::write(&target,b"unchanged").unwrap();let path=f.path.join("symlink-epoch");std::os::unix::fs::symlink(&target,&path).unwrap();
 assert!(EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&path,f.uid,f.policy).is_err());assert_eq!(fs::read(&target).unwrap(),b"unchanged");
 let path=f.path.join("mode-epoch");let edge=EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&path,f.uid,f.policy).unwrap();drop(edge);fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();assert!(EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&path,f.uid,f.policy).is_err());
 let path=f.path.join("linked-epoch");let edge=EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&path,f.uid,f.policy).unwrap();drop(edge);fs::hard_link(&path,f.path.join("second-link")).unwrap();assert!(EdgeAttachmentSigner::open(&f.edge,f.ed.clone(),f.pq.clone(),&path,f.uid,f.policy).is_err());
}

#[test]
fn core_owner_clock_rollback_latches_even_across_other_edge_slots(){
 let f=Fixture::new();let mut edge=f.edge();let mut core=f.core(0);let auth=f.auth(0,NOW).unwrap();let proposal=edge.propose(&auth,NOW,10_000_000).unwrap();core.cosign(&proposal,&auth,NOW+5).unwrap();assert!(core.cosign(&proposal,&auth,NOW+4).is_err());drop(core);
 let state=f.path.join("core-state-0");assert!(CoreAttachmentSigner::open(f.grants[0].clone(),f.core_keys[0].0.clone(),f.core_keys[0].1.clone(),&state,f.uid,f.policy).is_err());
}

#[test]
fn healthy_renewal_preserves_circuit_epoch_but_recovery_gap_and_migration_do_not(){
 let f=Fixture::new();let mut edge=f.edge();let mut a=f.core(0);let auth=f.auth(0,NOW).unwrap();let p=edge.propose(&auth,NOW,30_000_000).unwrap();a.cosign(&p,&auth,NOW).unwrap();assert_eq!(objects::attachment_circuit_epoch(&p.object().unwrap()).unwrap(),(1,NOW));
 let later=NOW+10_000_000;let auth=f.auth(0,later).unwrap();let p=edge.propose_renewing(&auth,later,30_000_000,true).unwrap();a.cosign(&p,&auth,later).unwrap();assert_eq!(p.object().unwrap().seq,2);assert_eq!(objects::attachment_circuit_epoch(&p.object().unwrap()).unwrap(),(1,NOW));
 let gap=NOW+41_000_000;let auth=f.auth(0,gap).unwrap();let p=edge.propose_renewing(&auth,gap,30_000_000,true).unwrap();a.cosign(&p,&auth,gap).unwrap();assert_eq!(objects::attachment_circuit_epoch(&p.object().unwrap()).unwrap(),(3,gap));
 let auth=f.auth(1,gap+1).unwrap();let p=edge.propose_renewing(&auth,gap+1,30_000_000,true).unwrap();f.core(1).cosign(&p,&auth,gap+1).unwrap();assert_eq!(objects::attachment_circuit_epoch(&p.object().unwrap()).unwrap(),(4,gap+1));
 drop(edge);let mut edge=f.edge();let auth=f.auth(1,gap+2).unwrap();let p=edge.propose(&auth,gap+2,30_000_000).unwrap();assert_eq!(objects::attachment_circuit_epoch(&p.object().unwrap()).unwrap(),(5,gap+2));
}
