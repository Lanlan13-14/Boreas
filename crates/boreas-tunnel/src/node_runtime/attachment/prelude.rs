//! Self-only public Edge identity submission BEFORE the ordinary PQ handshake.
//! Receipt is not authentication or attachment. The subsequent real handshake
//! must prove the exact admitted key; submitting a public identity proves none.
use super::{invalid,utc};
use crate::{Duplex,OuterTlsAcceptor,OuterTlsConnector,TunnelError,resource::Admission,runtime::{PublicTransportClient,public_server_operation},socket_cancellation::SocketCancellation};
use crate::node_runtime::{authority::AuthorityService,control_wire::{RawObject,ObjectKind,MAX_OBJECT_BYTES}};
use boreas_proto::{messages::SignedObject,objects::{self,ObjectBody,NodeRole}};
use std::{io,net::{TcpListener,SocketAddr,TcpStream},sync::{Arc,Mutex},thread::{self,JoinHandle},time::{Duration,Instant}};
const MAGIC:&[u8;13]=b"BR-EDGE-ID\0\x01\0";
const BUDGET:usize=2*MAX_OBJECT_BYTES;
fn structural(raw:&[u8])->Result<u16,TunnelError>{
 if raw.is_empty()||raw.len()>MAX_OBJECT_BYTES{return Err(invalid());}let signed=SignedObject::decode(raw).map_err(|_|invalid())?;let object=objects::decode_tbs(&signed.raw_tbs).map_err(|_|invalid())?;
 let ObjectBody::NodeIdentity(node)=object.body else{return Err(invalid());};if node.role!=NodeRole::Edge{return Err(invalid());}Ok(node.node_id)
}
pub struct IdentityPreludeClient{transport:PublicTransportClient}
impl IdentityPreludeClient{
 pub fn direct()->Self{Self{transport:PublicTransportClient::new(None)}}
 pub fn wss(outer:Box<dyn OuterTlsConnector>)->Self{Self{transport:PublicTransportClient::new(Some(outer))}}
 pub fn with_socket_observer(mut self,observer:impl Fn(&TcpStream)->io::Result<()>+Send+Sync+'static)->Self{self.transport.observer(observer);self}
 /// Must send ONLY the local Edge's IA-issued public identity. The server does
 /// not send directory data. The caller still performs real PQ authentication
 /// on a fresh dedicated attachment connection after this receipt.
 pub fn submit(&self,url:&str,identity:&[u8],deadline:Instant,admission:&Admission)->Result<(),TunnelError>{
  structural(identity)?;let _handshake=admission.reserve_handshake()?;let _bytes=admission.reserve_bytes(BUDGET)?;
  self.transport.transaction(url,deadline,|io|{io.write_all(MAGIC)?;io.write_all(&(identity.len()as u32).to_be_bytes())?;io.write_all(identity)?;io.flush()?;let mut ack=[0u8;1];io.read_exact(&mut ack)?;if ack!=[1]{return Err(invalid());}Ok(())})
 }
}
#[derive(Clone)]
pub enum PreludeTransport{Direct,Wss{outer:Arc<dyn OuterTlsAcceptor>,path:String}}
struct Task{cancel:Arc<SocketCancellation>,join:JoinHandle<()>}
pub struct IdentityPreludeOwner{listener:TcpListener,transport:PreludeTransport,authority:Arc<Mutex<AuthorityService>>,admission:Admission,tasks:Vec<Task>,maximum:usize,stopped:bool}
fn serve(io:&mut dyn Duplex,authority:&Arc<Mutex<AuthorityService>>)->Result<(),TunnelError>{
 let mut magic=[0;MAGIC.len()];io.read_exact(&mut magic)?;if &magic!=MAGIC{return Err(invalid());}let mut length=[0;4];io.read_exact(&mut length)?;let length=u32::from_be_bytes(length)as usize;if length==0||length>MAX_OBJECT_BYTES{return Err(invalid());}let mut raw=vec![0;length];io.read_exact(&mut raw)?;let node=structural(&raw)?;
 let now=utc()?;let mono=Instant::now();let mut owner=authority.lock().map_err(|_|invalid())?;
 // Status, policy and offline membership MUST be current before even this
 // self-only public admission. Signature checks use existing pinned IA trust.
 owner.current_count(now,mono).map_err(|_|invalid())?;owner.membership(now).map_err(|_|invalid())?;owner.status().check_active_snapshot(now,mono).map_err(|_|invalid())?;
 owner.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:raw}],now,mono).map_err(|_|invalid())?;
 if !owner.business_peers(now,mono).iter().any(|id|id.node_id()==node&&id.role()==boreas_crypto::NodeRole::Edge){return Err(invalid());}
 drop(owner);io.write_all(&[1])?;io.flush()?;Ok(())
}
impl IdentityPreludeOwner{
 pub fn new(listener:TcpListener,transport:PreludeTransport,authority:Arc<Mutex<AuthorityService>>,admission:Admission,maximum:usize)->io::Result<Self>{
  if !(1..=16).contains(&maximum){return Err(io::Error::other("identity prelude worker limit"));}
  if let PreludeTransport::Wss{path,..}=&transport{crate::ws::validate_path(path).map_err(|_|io::Error::other("identity prelude path"))?;}listener.set_nonblocking(true)?;Ok(Self{listener,transport,authority,admission,tasks:Vec::new(),maximum,stopped:false})
 }
 pub fn local_addr(&self)->io::Result<SocketAddr>{self.listener.local_addr()}
 pub fn active(&self)->usize{self.tasks.len()}
 pub fn tick(&mut self)->io::Result<bool>{
  if self.stopped{return Err(io::Error::other("identity prelude stopped"));}let mut i=0;while i<self.tasks.len(){if self.tasks[i].join.is_finished(){let t=self.tasks.swap_remove(i);t.cancel.cancel();t.join.join().map_err(|_|io::Error::other("identity prelude panic"))?;}else{i+=1;}}
  let mut progress=false;for _ in 0..8{let tcp=match self.listener.accept(){Ok((s,_))=>s,Err(e)if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted|io::ErrorKind::ConnectionAborted)=>continue,Err(e)=>return Err(e)};progress=true;if self.tasks.len()>=self.maximum{continue;}let Ok(handshake)=self.admission.reserve_handshake()else{continue;};let Ok(bytes)=self.admission.reserve_bytes(BUDGET)else{continue;};tcp.set_nonblocking(false)?;let cancel=Arc::new(SocketCancellation::default());cancel.observe(&tcp)?;let registry=cancel.clone();let authority=self.authority.clone();let transport=self.transport.clone();
   match thread::Builder::new().name("boreas-edge-prelude".into()).spawn(move||{let(_handshake,_bytes)=(handshake,bytes);let(outer,path)=match &transport{PreludeTransport::Direct=>(None,""),PreludeTransport::Wss{outer,path}=>(Some(outer.as_ref()),path.as_str())};let _=public_server_operation(tcp,outer,path,Instant::now()+Duration::from_secs(3),|io|serve(io,&authority));registry.cancel();}){Ok(join)=>self.tasks.push(Task{cancel,join}),Err(e)=>{cancel.cancel();return Err(e);}}
  }Ok(progress)
 }
 pub fn cancel_all(&self){for t in &self.tasks{t.cancel.cancel();}}
 pub fn shutdown(&mut self)->io::Result<()>{self.stopped=true;self.cancel_all();let mut panic=false;for t in self.tasks.drain(..){panic|=t.join.join().is_err();}if panic{Err(io::Error::other("identity prelude panic"))}else{Ok(())}}
}
impl Drop for IdentityPreludeOwner{fn drop(&mut self){let _=self.shutdown();}}
