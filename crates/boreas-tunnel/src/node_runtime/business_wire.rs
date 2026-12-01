//! Private bounded messages inside authenticated NodeControl frames. These
//! claims never authorize a route: receivers reconstruct its signed permit.
use crate::{EstablishedSession,TunnelError,runtime::bounded_link_operation};
use boreas_proto::{ControlType,Kind,node_control::{Fragment,Phase}};
use std::{net::TcpStream,time::Instant};
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct Open { pub source:u16,pub source_generation:u64,pub destination:u16,pub destination_generation:u64,pub digest:[u8;32] }
impl Open {
 pub fn from_permit(p:&super::RoutePermit)->Self{Self{source:p.source().node_id(),source_generation:p.source().identity_generation(),destination:p.destination().node_id(),destination_generation:p.destination().identity_generation(),digest:p.business_digest()}}
 fn encode(&self)->Vec<u8>{let mut b=vec![1];b.extend_from_slice(&self.source.to_be_bytes());b.extend_from_slice(&self.source_generation.to_be_bytes());b.extend_from_slice(&self.destination.to_be_bytes());b.extend_from_slice(&self.destination_generation.to_be_bytes());b.extend_from_slice(&self.digest);b}
 fn decode(b:&[u8])->Result<Self,TunnelError>{if b.len()!=53||b[0]!=1{return Err(TunnelError::Poisoned);}let v=Self{source:u16::from_be_bytes(b[1..3].try_into().unwrap()),source_generation:u64::from_be_bytes(b[3..11].try_into().unwrap()),destination:u16::from_be_bytes(b[11..13].try_into().unwrap()),destination_generation:u64::from_be_bytes(b[13..21].try_into().unwrap()),digest:b[21..53].try_into().unwrap()};if v.source==v.destination||v.source_generation==0||v.destination_generation==0{return Err(TunnelError::Poisoned);}Ok(v)}
}
#[derive(Clone,Debug,Eq,PartialEq)]
pub enum Request{Open(Open),ReceiveReady{edge:u16,generation:u64,core:u16,digest:[u8;32]}}
impl Request{
 fn operation(&self)->u8{match self{Self::Open(_)=>5,Self::ReceiveReady{..}=>4}}
 fn encode(&self)->Vec<u8>{match self{Self::Open(o)=>o.encode(),Self::ReceiveReady{edge,generation,core,digest}=>{let mut b=vec![1];b.extend_from_slice(&edge.to_be_bytes());b.extend_from_slice(&generation.to_be_bytes());b.extend_from_slice(&core.to_be_bytes());b.extend_from_slice(digest);b}}}
 fn decode(op:u8,b:&[u8])->Result<Self,TunnelError>{match op{5=>Open::decode(b).map(Self::Open),4 if b.len()==45&&b[0]==1=>Ok(Self::ReceiveReady{edge:u16::from_be_bytes(b[1..3].try_into().unwrap()),generation:u64::from_be_bytes(b[3..11].try_into().unwrap()),core:u16::from_be_bytes(b[11..13].try_into().unwrap()),digest:b[13..45].try_into().unwrap()}),_=>Err(TunnelError::Poisoned)}}
}
pub fn receive(session:&mut EstablishedSession,socket:&TcpStream,deadline:Instant)->Result<Request,TunnelError>{bounded_link_operation(socket,deadline,||{let f=session.recv_frame()?;if f.header.kind!=Kind::Control{return Err(TunnelError::Poisoned);}let f=Fragment::decode(&f.body)?;if f.phase!=Phase::Request||f.index!=0||!f.last{return Err(TunnelError::Poisoned);}Request::decode(f.operation,&f.payload)})}
pub fn acknowledge(session:&mut EstablishedSession,socket:&TcpStream,deadline:Instant,request:&Request)->Result<(),TunnelError>{bounded_link_operation(socket,deadline,||session.send_control(ControlType::NodeControl,&Fragment{operation:request.operation(),phase:Phase::Response,index:0,last:true,payload:request.encode()}.encode()?))}
pub fn exchange(session:&mut EstablishedSession,socket:&TcpStream,deadline:Instant,request:&Request)->Result<(),TunnelError>{bounded_link_operation(socket,deadline,||{session.send_control(ControlType::NodeControl,&Fragment{operation:request.operation(),phase:Phase::Request,index:0,last:true,payload:request.encode()}.encode()?)?;let f=session.recv_frame()?;if f.header.kind!=Kind::Control{return Err(TunnelError::Poisoned);}let f=Fragment::decode(&f.body)?;if f.phase!=Phase::Response||f.index!=0||!f.last||Request::decode(f.operation,&f.payload)?!=*request{return Err(TunnelError::Poisoned);}Ok(())})}
#[cfg(test)]mod tests{use super::*;#[test]fn exact_bounded_roundtrip(){let o=Open{source:1,source_generation:2,destination:3,destination_generation:4,digest:[7;32]};let b=o.encode();assert_eq!(Open::decode(&b).unwrap(),o);for n in 0..b.len(){assert!(Open::decode(&b[..n]).is_err());}let mut bad=b;bad.push(0);assert!(Open::decode(&bad).is_err());let r=Request::ReceiveReady{edge:2,generation:1,core:1,digest:[3;32]};assert_eq!(Request::decode(r.operation(),&r.encode()).unwrap(),r);assert!(Request::decode(2,&r.encode()).is_err());}}
