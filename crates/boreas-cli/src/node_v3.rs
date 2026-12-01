//! V3 long-lived node. No diagnostic mesh loop, synthetic Uplink, or online
//! root/IA key is used. Signed originals and durable owners are shared by the
//! independent control thread and exactly one TUN owner.
use std::{fs,path::Path,sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}},time::{Instant,SystemTime,UNIX_EPOCH},net::TcpListener};
use crate::config::{self,v3::{NodeConfig,NodeDocument,ListenerKind,Transport}};
use boreas_crypto::pq_wg::PqWgIdentity;
use boreas_pki::{verify_network_policy,VerifiedNetworkContext,network_policy_store::NetworkPolicyStore,management::ManagementTrust,provisioning::RootsBundle,status_store::StatusStore};
use boreas_proto::{objects::{self,ObjectBody},messages::{SignedObject,PathRole}};
use boreas_tunnel::{node_runtime::{authority::AuthorityService,control_wire::{RawObject,ObjectKind},control_owner::ControlOwner,control_service,directory_sync::{DirectorySync,InnerFactory,OuterFactory},ingress::{IngressOwner,ListenerConfig},owner::RuntimeOwner,node::NodeOwner,recovery::sync::RecoverySync},resource::{Admission,Limits},LinkServer,PqWgInnerAcceptor,PqWgInnerConnector};
pub const SYNTAX:&str="node run --config <node-v3.toml>";
static STOP:AtomicBool=AtomicBool::new(false);
extern "C" fn stop(_:libc::c_int){STOP.store(true,Ordering::Release);}
fn utc()->Result<u64,String>{SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d|d.as_micros().try_into().ok()).ok_or("trusted UTC unavailable".into())}
fn read(dir:&Path,name:&str,max:usize)->Result<Vec<u8>,String>{super::read_bounded(dir,name,max)}
fn fail<T:std::fmt::Debug>(e:T)->String{format!("node v3 rejected: {e:?}")}
pub fn run(args:&[String])->(u8,String,String){
 if args.len()!=2||args[0]!="--config"{return(2,String::new(),SYNTAX.into());}
 let result=(||{
  let doc=config::v3::load_runtime_config(Path::new(&args[1]),crate::runtime_capabilities())?;
  let NodeDocument::V3(config)=doc else{return Err("node run requires a v3 document".into());};
  start(config)
 })();match result{Ok(())=>(0,String::new(),String::new()),Err(e)=>(1,String::new(),format!("{e}\n"))}
}
fn policy(config:&NodeConfig,roots:&RootsBundle,net:[u8;16],owner:u32,now:u64)->Result<VerifiedNetworkContext,String>{
 let root_ed=read(&config.materials,"root-ed25519.der",4096)?;let root_pq=read(&config.materials,"root-mldsa65.der",4096)?;
 if roots.root_ed25519_pub_der!=root_ed||roots.root_mldsa65_pub_der!=root_pq{return Err("roots.cbor differs from independently installed root pin".into());}
 let pin=boreas_pki::NetworkRootPin::provisioned(net,root_ed,boreas_proto::objects::MldsaParameterSet::Mldsa65,root_pq).map_err(fail)?;
 let raw=read(&config.materials,"network-policy.tbs",16384)?;let ed=read(&config.materials,"network-policy.ed25519.sig",128)?;let pq=read(&config.materials,"network-policy.mldsa65.sig",8192)?;
 let token=verify_network_policy(&raw,&ed,&pq,&pin,net,now).map_err(fail)?;
 let mut store=NetworkPolicyStore::open(config.state_dir.join("policy.state"),net,pin.fingerprint().map_err(fail)?,owner).map_err(fail)?;
 store.commit(&token,&raw).map_err(fail)?;token.require_default_runtime().map_err(fail)
}
fn trust(roots:&RootsBundle,config:&NodeConfig,policy:&VerifiedNetworkContext,owner:u32,local:u8,now:u64)->Result<ManagementTrust,String>{
 let(mut trust,_) = boreas_tunnel::mesh_probe::mesh_trust(roots,policy,now).map_err(fail)?;
 trust.open_core_lsa_ledger(&config.state_dir.join("lsa.state"),owner,policy.root_key_fingerprint(),local,now).map_err(fail)?;
 Ok(trust)
}
fn start(config:NodeConfig)->Result<(),String>{
 use std::os::unix::fs::MetadataExt;
 let state=fs::symlink_metadata(&config.state_dir).map_err(fail)?;
 if state.file_type().is_symlink()||!state.is_dir()||state.mode()&0o077!=0{return Err("state directory must be private and not symlinked".into());}
 let owner=state.uid();let now=utc()?;
 let local_raw=read(&config.materials,"local.signed",16384)?;let envelope=SignedObject::decode(&local_raw).map_err(fail)?;let candidate=objects::decode_tbs(&envelope.raw_tbs).map_err(fail)?;
 let ObjectBody::NodeIdentity(node)=candidate.body else{return Err("local.signed must be a NodeIdentity".into());};
 let roots=RootsBundle::decode(&read(&config.materials,"roots.cbor",1024*1024)?).map_err(fail)?;
 let context=policy(&config,&roots,candidate.net_id,owner,now)?;
 let(status_trust,revocations)=boreas_tunnel::mesh_probe::mesh_trust(&roots,&context,now).map_err(fail)?;
 // The independent status verifier never opens or modifies the LSA ledger.
 let mut status=StatusStore::open_with_identity_revocations(config.state_dir.join("status.state"),context.net_id(),owner,status_trust,context.root_key_fingerprint(),revocations).map_err(fail)?;
 status.observe_trusted_utc(now).map_err(fail)?;
 let mut management=trust(&roots,&config,&context,owner,node.home_core_id,now)?;
 let verified=management.verify_and_authorize(&local_raw,now).map_err(fail)?;
 let local=boreas_tunnel::VerifiedNodeIdentity::from_verified_object(&verified,&context).map_err(fail)?;
 let mut authority=AuthorityService::open(context,management,status,&config.state_dir.join("catalog.state"),owner,now,Instant::now()).map_err(fail)?;
 let pin=boreas_pki::NetworkRootPin::provisioned(context.net_id(),roots.root_ed25519_pub_der.clone(),boreas_proto::objects::MldsaParameterSet::Mldsa65,roots.root_mldsa65_pub_der.clone()).map_err(fail)?;
 let(_,grants)=roots.verify_all(context.net_id(),now).map_err(fail)?;
 authority=authority.with_signed_directory(boreas_tunnel::node_runtime::signed_directory::DirectoryTrust{pin,grants},&config.state_dir.join("signed-directory.state"),owner,now).map_err(fail)?;
 if super::material_present(&config.materials.join("status.signed"))?{authority.ingest(&[RawObject{kind:ObjectKind::Status,bytes:read(&config.materials,"status.signed",16384)?}],now,Instant::now()).map_err(fail)?;}
 authority.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:local_raw}],now,Instant::now()).map_err(fail)?;
 for peer in &config.neighbors{let parent=peer.identity.parent().ok_or("invalid peer path")?;let name=peer.identity.file_name().and_then(|s|s.to_str()).ok_or("invalid peer path")?;authority.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:read(parent,name,16384)?}],now,Instant::now()).map_err(fail)?;}
 // Local key/role binding is independently verified above. Missing fresh
 // status leaves ingress recovery-only; it must not prevent public recovery.
 config.validate_role(match local.role(){boreas_crypto::NodeRole::Core=>config::NodeRole::Core,boreas_crypto::NodeRole::Edge=>config::NodeRole::Edge,_=>return Err("unsupported signed node role".into())})?;
 let key=read(&config.materials,"identity.key",32768)?;let identity=PqWgIdentity::from_private_key_pem(&key).map_err(fail)?;
 let key_spki=identity.public_spki();
 let public=openssl::pkey::PKey::public_key_from_der(key_spki).map_err(fail)?.raw_public_key().map_err(fail)?;
 if public!=node.identity_pub_mldsa{return Err("identity.key differs from the verified NodeIdentity".into());}
 let identities=authority.identities();let authority=Arc::new(Mutex::new(authority));
 let limits=Limits{handshakes_global:config.limits.connections,authenticated_global:config.limits.connections,authenticated_per_peer:8,bytes_global:config.limits.buffer_bytes};
 let admission=Admission::new(limits);
 let inner_id=identity.clone();let inner_live=identities.clone();let inner:Arc<InnerFactory>=Arc::new(move||Ok(Box::new(PqWgInnerConnector::new(inner_id.clone(),boreas_crypto::Policy::production_default(),Arc::new(inner_live.clone()))?)));
 let outer_dir=config.materials.clone();let outer:Arc<OuterFactory>=Arc::new(move||super::outer_connector(&outer_dir).map(|c|Box::new(c)as Box<dyn boreas_tunnel::OuterTlsConnector>).map_err(|_|boreas_tunnel::TunnelError::Poisoned));
 let sync=DirectorySync::new(authority.clone(),local.peer_identity(),admission.clone(),inner,outer).map_err(fail)?;
 let mut ingress=IngressOwner::new(identities,admission.clone(),config.limits.connections).map_err(fail)?;
 let server=Arc::new(LinkServer::new(Box::new(PqWgInnerAcceptor::new(identity,boreas_crypto::Policy::production_default(),Arc::new(authority.lock().map_err(fail)?.identities())).map_err(fail)?)));
 for listener in &config.listen{
  if listener.kind!=ListenerKind::Control{return Err("business ingress requires the owned circuit service".into());}
  let mode=if listener.transport==Transport::Direct{super::OuterTransport::Direct}else{super::OuterTransport::Wss};
  let tls=super::outer_acceptor(&config.materials,mode)?.map(|a|Arc::new(a)as Arc<dyn boreas_tunnel::OuterTlsAcceptor>);
  ingress.add(TcpListener::bind(listener.address).map_err(fail)?,ListenerConfig{server:server.clone(),outer:tls,local:local.peer_identity(),path_role:PathRole::Dir,mtu:config.tun.mtu,handle:control_service::directory_handler(authority.clone())}).map_err(fail)?;
 }
 let mut recovery=RecoverySync::new(authority.clone(),admission.clone());
 for locator in &config.recovery{let address=locator.strip_prefix("direct://").ok_or("invalid recovery locator")?.parse().map_err(fail)?;recovery.add(address).map_err(fail)?;}
 let public=vec![];
 let control=ControlOwner::new(authority.clone(),ingress,sync,None,public).map_err(fail)?.with_recovery_sync(recovery);
 let (_device,tun)=boreas_tun::linux::LinuxTunDevice::open_provisioned(&config.tun.name,config.tun.mtu as usize).map_err(fail)?;
 let data=RuntimeOwner::new(tun,local.vip().into(),admission).map_err(fail)?;
 let mut node=NodeOwner::new(data,control.spawn().map_err(fail)?).map_err(fail)?;
 STOP.store(false,Ordering::Release);
 let previous_int=unsafe{libc::signal(libc::SIGINT,stop as *const () as libc::sighandler_t)};let previous_term=unsafe{libc::signal(libc::SIGTERM,stop as *const () as libc::sighandler_t)};
 let result=node.run_until(&STOP);
 unsafe{libc::signal(libc::SIGINT,previous_int);libc::signal(libc::SIGTERM,previous_term);}
 result.map(|_|()).map_err(fail)
}
