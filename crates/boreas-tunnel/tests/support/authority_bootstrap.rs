use super::*;
use boreas_tunnel::{node_runtime::{bootstrap::{BootstrapBundle,BootstrapClient,BootstrapOwner,BootstrapTransport,BootstrapSync},control_wire::{ObjectKind,RawObject},authority::AuthorityService,signed_directory::DirectoryTrust},ws_endpoint::WsEndpointResolver};
use boreas_pki::node_directory::{signing::{sign_membership_offline,EndpointSigner},verify_membership};
use boreas_proto::node_directory::{Membership,Member,Endpoints,Locator,Service};
use std::{io::{self,Read,Write},net::{TcpStream,SocketAddr},sync::{Arc,Mutex}};
fn self_bundle(f:&Fixture,url:&str)->(BootstrapBundle,DirectoryTrust){
 let now=utc_now().unwrap();let pin=f.roots.network_root_pin().unwrap();
 let grants=f.roots.verify_all(NET,now).unwrap().1;
 let grant=grants.iter().find(|g|g.issuer_record().issuer_key_id==b"test-core-1").unwrap().clone();
 let mut trust=mesh_trust(&f.roots,&f.policy,now).unwrap().0;let id=trust.verify_and_authorize(&f.node(1).identity,now).unwrap();
 let membership=Membership{net:NET,root:f.policy.root_key_fingerprint(),policy:f.policy.policy_digest(),seq:1,issued:now,expires:now+60_000_000,members:vec![Member{core:1,identity_generation:1,identity_hash:id.object_id()}]};
 let ca=f._temp.0.join("ca");let raw=sign_membership_offline(&membership,&pin,&f.policy,&read(&ca,"root.ed25519.key"),&read(&ca,"root.mldsa65.key"),now).unwrap();let membership=verify_membership(&raw,&pin,&f.policy,now).unwrap();
 let core=f.node(1);let signer=EndpointSigner::new(grant,&core.lsa_ed.private_key_to_der().unwrap(),&core.lsa_ml.private_key_to_der().unwrap()).unwrap();
 let endpoint=signer.issue(&Endpoints{net:NET,policy:f.policy.policy_digest(),issuer:b"test-core-1".to_vec(),issuer_generation:1,core:1,identity_generation:1,identity_hash:id.object_id(),seq:1,issued:now,expires:now+30_000_000,locators:vec![Locator{service:Service::Directory,url:url.into(),region:"ap".into(),weight:1,capacity:1000}]},&membership,&f.policy,now).unwrap();
 let bundle=BootstrapBundle::new(vec![RawObject{kind:ObjectKind::Identity,bytes:f.node(1).identity.clone()},RawObject{kind:ObjectKind::Membership,bytes:raw},RawObject{kind:ObjectKind::Endpoint,bytes:endpoint},RawObject{kind:ObjectKind::Status,bytes:f.status.clone()}]).unwrap();
 (bundle,DirectoryTrust{pin,grants})
}
fn admission()->Admission{Admission::new(Limits{handshakes_global:8,authenticated_global:0,authenticated_per_peer:0,bytes_global:8*1024*1024})}
fn drive<T>(owner:&mut BootstrapOwner,join:&thread::JoinHandle<T>){let until=Instant::now()+Duration::from_secs(8);while !join.is_finished(){owner.tick().unwrap();assert!(Instant::now()<until);thread::yield_now();}}
#[test]
fn direct_bootstrap_fetch_needs_no_core_spki_is_self_only_and_releases_all_credits(){
 let f=Fixture::new();let(bundle,_)=self_bundle(&f,"direct://127.0.0.1:7443");
 let originals=bundle.objects().to_vec();let admission=admission();
 let mut owner=BootstrapOwner::new(TcpListener::bind("127.0.0.1:0").unwrap(),BootstrapTransport::Direct,admission.clone(),2).unwrap();owner.publish(bundle).unwrap();let address=owner.local_addr().unwrap();let client_admission=admission.clone();
 let client=thread::spawn(move||BootstrapClient::direct().fetch(&format!("direct://{address}"),Instant::now()+Duration::from_secs(3),&client_admission).unwrap());drive(&mut owner,&client);let bundle=client.join().unwrap();assert_eq!(bundle.objects(),originals);assert_eq!(bundle.node_id(),1);assert_eq!(bundle.core_id(),1);assert!(admission.snapshot().unwrap().bytes>0);drop(bundle);
 let mut bad=originals.clone();bad.push(RawObject{kind:ObjectKind::Attachment,bytes:vec![1]});assert!(BootstrapBundle::new(bad).is_err());let mut bad=originals;bad[0].bytes=f.node(2).identity.clone();assert!(BootstrapBundle::new(bad).is_err());
 owner.shutdown().unwrap();assert!(owner.tick().is_err());let counts=admission.snapshot().unwrap();assert_eq!(counts.handshakes,0);assert_eq!(counts.authenticated,0);assert_eq!(counts.bytes,0);
}
#[test]
fn real_wss_bootstrap_redirect_observes_final_socket_preserves_origin_and_pinned_originals(){
 let f=Fixture::new();let(bundle,_)=self_bundle(&f,"wss://adhoc.boreas.test/tunnel");let originals=bundle.objects().to_vec();let budget=admission();
 let outer=Arc::new(outer_for(&f,1));let listener=TcpListener::bind("127.0.0.1:0").unwrap();let final_addr=listener.local_addr().unwrap();
 let mut owner=BootstrapOwner::new(listener,BootstrapTransport::Wss{outer:outer.clone(),path:"/bootstrap".into()},budget.clone(),2).unwrap();owner.publish(bundle).unwrap();
 let redirect=TcpListener::bind("127.0.0.1:0").unwrap();let first=redirect.local_addr().unwrap();
 let server=thread::spawn(move||{use boreas_tunnel::OuterTlsAcceptor;let(tcp,_)=redirect.accept().unwrap();tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();let mut tls=outer.accept(tcp).unwrap();let mut request=Vec::new();let mut byte=[0;1];while !request.ends_with(b"\r\n\r\n"){tls.read_exact(&mut byte).unwrap();request.push(byte[0]);assert!(request.len()<16384);}write!(tls,"HTTP/1.1 307 Temporary Redirect\r\nLocation: wss://{NAME}:{}/bootstrap\r\nContent-Length: 0\r\n\r\n",final_addr.port()).unwrap();tls.flush().unwrap();});
 let observed=Arc::new(Mutex::new(Vec::new()));let records=observed.clone();let outer_ca=f.outer_ca.clone();let credits=budget.clone();
 let client=thread::spawn(move||{let client=BootstrapClient::wss(Box::new(OpenSslOuterTlsConnector::with_root_certificates(&outer_ca).unwrap())).with_endpoint_resolver(Box::new(ResolverByPort{first,final_addr})).with_socket_observer(move|tcp|{records.lock().unwrap().push(tcp.peer_addr()?);Ok(())});client.fetch(&format!("wss://{NAME}:{}/bootstrap",first.port()),Instant::now()+Duration::from_secs(5),&credits).unwrap()});
 drive(&mut owner,&client);let result=client.join().unwrap();assert_eq!(result.objects(),originals);assert_eq!(*observed.lock().unwrap(),vec![first,final_addr]);drop(result);server.join().unwrap();owner.shutdown().unwrap();assert_eq!(budget.snapshot().unwrap().bytes,0);
}
struct ResolverByPort{first:SocketAddr,final_addr:SocketAddr}
impl WsEndpointResolver for ResolverByPort{fn resolve(&self,_:&str,port:u16,_:Instant)->io::Result<Vec<SocketAddr>>{Ok(vec![if port==self.first.port(){self.first}else{self.final_addr}])}}

#[test]
fn bootstrap_sync_durably_learns_unknown_core_and_returns_only_root_joined_directory_target(){
 let f=Fixture::new();let now=utc_now().unwrap();let(bundle,trust)=self_bundle(&f,"direct://127.0.0.1:7443");let admission=admission();
 let uid=fs::metadata(&f._temp.0).unwrap().uid();let authority=AuthorityService::open(f.policy,mesh_trust(&f.roots,&f.policy,now).unwrap().0,f.named_status(4,"thin-edge-status"),&f._temp.0.join("thin-objects"),uid,now,Instant::now()).unwrap().with_signed_directory(trust,&f._temp.0.join("thin-signed"),uid,now).unwrap();
 assert!(authority.identities().snapshot().is_empty());let authority=Arc::new(Mutex::new(authority));
 let mut owner=BootstrapOwner::new(TcpListener::bind("127.0.0.1:0").unwrap(),BootstrapTransport::Direct,admission.clone(),2).unwrap();owner.publish(bundle).unwrap();
 let outer=Arc::new(||->Result<Box<dyn boreas_tunnel::OuterTlsConnector>,TunnelError>{panic!("Direct must not load outer TLS")});
 let mut sync=BootstrapSync::new(authority.clone(),admission.clone(),outer);sync.add(&format!("direct://{}",owner.local_addr().unwrap())).unwrap();
 let until=Instant::now()+Duration::from_secs(8);let ready=loop{sync.tick().unwrap();owner.tick().unwrap();let ready=sync.take_ready();if !ready.is_empty(){break ready;}assert!(Instant::now()<until,"bootstrap failed: {:?}",sync.counters());thread::yield_now();};
 assert_eq!(ready.len(),1);assert_eq!(ready[0].peer.node_id,1);assert_eq!(ready[0].endpoint.transport(),boreas_tunnel::EndpointTransport::Direct);assert_eq!(ready[0].endpoint.target().address,"127.0.0.1:7443".parse::<SocketAddr>().unwrap());
 let authority=authority.lock().unwrap();assert_eq!(authority.identities().snapshot().len(),1);let epoch=authority.identities().capture(ready[0].peer).unwrap();assert!(epoch.is_current());let now=utc_now().unwrap();let reproduced=BootstrapBundle::from_authority(&authority,1,now,Instant::now()).unwrap();assert_eq!(reproduced.core_id(),1);assert!(BootstrapBundle::from_authority(&authority,4,now,Instant::now()).is_err());assert!(authority.current_endpoints(&epoch,now,Instant::now()).is_ok());drop(authority);
 sync.shutdown().unwrap();owner.shutdown().unwrap();assert_eq!(admission.snapshot().unwrap().bytes,0);assert_eq!(admission.snapshot().unwrap().authenticated,0);
}
#[test]
fn public_bootstrap_slow_client_worker_limit_deadline_and_shutdown_are_hard_bounded(){
 let f=Fixture::new();let(bundle,_)=self_bundle(&f,"direct://127.0.0.1:7443");let admission=admission();let mut owner=BootstrapOwner::new(TcpListener::bind("127.0.0.1:0").unwrap(),BootstrapTransport::Direct,admission.clone(),2).unwrap();owner.publish(bundle).unwrap();let address=owner.local_addr().unwrap();let clients:Vec<_>=(0..3).map(|_|TcpStream::connect(address).unwrap()).collect();owner.tick().unwrap();assert_eq!(owner.active(),2);assert_eq!(admission.snapshot().unwrap().handshakes,2);let start=Instant::now();owner.shutdown().unwrap();assert!(start.elapsed()<Duration::from_secs(1));assert_eq!(admission.snapshot().unwrap().bytes,0);drop(clients);
 let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();let cancel=Arc::new(boreas_tunnel::socket_cancellation::SocketCancellation::default());let registry=cancel.clone();let server=thread::spawn(move||{let(mut tcp,_)=listener.accept().unwrap();registry.observe(&tcp).unwrap();let mut header=[0;16];tcp.read_exact(&mut header).unwrap();let mut byte=[0;1];let _=tcp.read(&mut byte);});
 let start=Instant::now();let result=BootstrapClient::direct().fetch(&format!("direct://{address}"),start+Duration::from_millis(100),&admission);assert!(result.is_err());assert!(start.elapsed()<Duration::from_secs(1));cancel.cancel();server.join().unwrap();assert_eq!(admission.snapshot().unwrap().bytes,0);
}

#[test]
fn structurally_self_consistent_public_bundle_cannot_mint_trust_from_a_forged_endpoint(){
 use boreas_proto::node_directory::Envelope;
 let f=Fixture::new();let now=utc_now().unwrap();let(bundle,trust)=self_bundle(&f,"direct://127.0.0.1:7443");let mut originals=bundle.objects().to_vec();
 let endpoint=originals.iter_mut().find(|o|o.kind==ObjectKind::Endpoint).unwrap();let mut envelope=Envelope::decode(&endpoint.bytes).unwrap();envelope.pq[0]^=1;endpoint.bytes=envelope.encode().unwrap();
 // Public transport/structural checks intentionally do not pretend to be PKI.
 let bundle=BootstrapBundle::new(originals).unwrap();let admission=admission();let uid=fs::metadata(&f._temp.0).unwrap().uid();
 let authority=AuthorityService::open(f.policy,mesh_trust(&f.roots,&f.policy,now).unwrap().0,f.named_status(4,"forged-status"),&f._temp.0.join("forged-objects"),uid,now,Instant::now()).unwrap().with_signed_directory(trust,&f._temp.0.join("forged-signed"),uid,now).unwrap();let authority=Arc::new(Mutex::new(authority));
 let mut owner=BootstrapOwner::new(TcpListener::bind("127.0.0.1:0").unwrap(),BootstrapTransport::Direct,admission.clone(),2).unwrap();owner.publish(bundle).unwrap();
 let outer=Arc::new(||->Result<Box<dyn boreas_tunnel::OuterTlsConnector>,TunnelError>{panic!("Direct outer")});let mut sync=BootstrapSync::new(authority.clone(),admission.clone(),outer);sync.add(&format!("direct://{}",owner.local_addr().unwrap())).unwrap();
 let until=Instant::now()+Duration::from_secs(8);while sync.counters().failed==0{sync.tick().unwrap();owner.tick().unwrap();assert!(sync.take_ready().is_empty());assert!(Instant::now()<until);thread::yield_now();}
 assert!(sync.take_ready().is_empty());let authority=authority.lock().unwrap();assert!(BootstrapBundle::from_authority(&authority,1,utc_now().unwrap(),Instant::now()).is_err());drop(authority);sync.shutdown().unwrap();owner.shutdown().unwrap();assert_eq!(admission.snapshot().unwrap().bytes,0);
}

#[test]
fn real_control_owner_consumes_thin_bootstrap_into_signed_authenticated_directory_target(){
 use boreas_tunnel::{node_runtime::{control_owner::ControlOwner,ingress::{IngressOwner,ListenerConfig},directory_sync::{DirectorySync,InnerFactory,OuterFactory},control_service},resource::Limits};
 use boreas_crypto::{NodeRole,Policy,pq_wg::PqWgIdentity};
 use boreas_tunnel::{LinkServer,PqWgInnerAcceptor,PqWgInnerConnector};
 use boreas_proto::messages::PathRole;
 let f=Fixture::new();let now=utc_now().unwrap();let uid=fs::metadata(&f._temp.0).unwrap().uid();let mono=Instant::now();
 let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();let(bundle,trust)=self_bundle(&f,&format!("direct://{address}"));let originals=bundle.objects().to_vec();
 let(_,client_trust)=self_bundle(&f,&format!("direct://{address}"));
 let mut server_auth=AuthorityService::open(f.policy,mesh_trust(&f.roots,&f.policy,now).unwrap().0,f.named_status(1,"owner-server-status"),&f._temp.0.join("owner-server-catalog"),uid,now,mono).unwrap().with_signed_directory(trust,&f._temp.0.join("owner-server-members"),uid,now).unwrap();
 server_auth.ingest(&originals,now,mono).unwrap();
 server_auth.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:f.node(4).identity.clone()}],now,mono).unwrap();let server_live=server_auth.identities();let server_auth=Arc::new(Mutex::new(server_auth));
 let mut client_auth=AuthorityService::open(f.policy,mesh_trust(&f.roots,&f.policy,now).unwrap().0,f.named_status(4,"owner-client-status"),&f._temp.0.join("owner-client-catalog"),uid,now,mono).unwrap().with_signed_directory(client_trust,&f._temp.0.join("owner-client-members"),uid,now).unwrap();
 client_auth.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:f.node(4).identity.clone()}],now,mono).unwrap();let local=client_auth.identities().snapshot()[0].identity().peer_identity();assert_eq!(local.role,NodeRole::Core);let client_live=client_auth.identities();let client_auth=Arc::new(Mutex::new(client_auth));
 let limits=Admission::new(Limits{handshakes_global:16,authenticated_global:16,authenticated_per_peer:8,bytes_global:16*1024*1024});
 let server_identity=server_live.snapshot().into_iter().find(|e|e.identity().node_id()==1).unwrap().identity().peer_identity();
 let node=f.node(1);let hop=PqWgIdentity::from_private_key_pem(&node.pem.private_key_pem).unwrap();let server=Arc::new(LinkServer::new(Box::new(PqWgInnerAcceptor::new(hop,Policy::production_default(),Arc::new(server_live.clone())).unwrap())));
 let mut ingress=IngressOwner::new(server_live,limits.clone(),4).unwrap();ingress.add(listener,ListenerConfig{server,outer:None,local:server_identity,path_role:PathRole::Dir,mtu:1360,handle:control_service::directory_handler(server_auth.clone())}).unwrap();
 let node=f.node(4);let hop=PqWgIdentity::from_private_key_pem(&node.pem.private_key_pem).unwrap();let captured=client_live.clone();let inner:Arc<InnerFactory>=Arc::new(move||Ok(Box::new(PqWgInnerConnector::new(hop.clone(),Policy::production_default(),Arc::new(captured.clone()))?)));let outer:Arc<OuterFactory>=Arc::new(||panic!("Direct must not construct TLS"));
 let sync=DirectorySync::new(client_auth.clone(),local,limits.clone(),inner,outer.clone()).unwrap();let mut fetch=BootstrapSync::new(client_auth.clone(),limits.clone(),outer);let mut public=BootstrapOwner::new(TcpListener::bind("127.0.0.1:0").unwrap(),BootstrapTransport::Direct,limits.clone(),2).unwrap();public.publish(bundle).unwrap();fetch.add(&format!("direct://{}",public.local_addr().unwrap())).unwrap();
 let ingress_client=IngressOwner::new(client_live,limits.clone(),2).unwrap();let mut owner=ControlOwner::new(client_auth,ingress_client,sync,None,vec![]).unwrap().with_bootstrap(local.node_id,vec![],fetch).unwrap();let until=Instant::now()+Duration::from_secs(8);
 while owner.sync.counters().succeeded==0{owner.tick().unwrap();public.tick().unwrap();ingress.tick().unwrap();assert!(Instant::now()<until,"actual control bootstrap did not reach authenticated directory: {:?}",owner.sync.counters());thread::yield_now();}
 assert_eq!(owner.sync.healthy_neighbors(Instant::now()).len(),1);owner.shutdown().unwrap();public.shutdown().unwrap();ingress.shutdown().unwrap();let counts=limits.snapshot().unwrap();assert_eq!((counts.handshakes,counts.authenticated,counts.bytes),(0,0,0));
}
