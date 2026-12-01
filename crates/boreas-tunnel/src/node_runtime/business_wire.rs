//! Private business circuit wire operations.
//!
//! These operations are carried only inside an already authenticated hop. They
//! are bounded and destination-bound; they never create authority or replace
//! the signed RoutePermit. The existing CircuitOpen/CircuitAccept frames remain
//! the transport circuit handshake; this codec carries the business attachment
//! epoch and route digest before a relay is claimed.
use std::io;

pub const VERSION: u8 = 1;
pub const MAX_CORES: usize = 4;
pub const MAX_FRAME: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Open {
    pub circuit_id: [u8; 16],
    pub source: u16,
    pub source_generation: u64,
    pub destination: u16,
    pub destination_generation: u64,
    pub source_attachment: u64,
    pub destination_attachment: u64,
    pub route_digest: [u8; 32],
    pub hops: u8,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveReady {
    pub circuit_id: [u8; 16],
    pub edge: u16,
    pub edge_generation: u64,
    pub attachment: u64,
    pub core: u16,
    pub core_generation: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claim {
    pub circuit_id: [u8; 16],
    pub attachment: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayForward {
    pub circuit_id: [u8; 16],
    pub direction: u8,
    pub hops_remaining: u8,
    pub byte_offset: u64,
    pub payload: Vec<u8>,
}

fn header(kind: u8, len: usize) -> Result<Vec<u8>, io::Error> {
    if len > MAX_FRAME { return Err(io::Error::new(io::ErrorKind::InvalidInput, "business frame limit")); }
    Ok(vec![b'B', b'R', VERSION, kind, u8::try_from(len).map_err(|_| io::ErrorKind::InvalidInput)?])
}
fn read_header(bytes: &[u8], kind: u8, len: usize) -> Result<usize, io::Error> {
    if bytes.len() < 5 || bytes[..4] != [b'B', b'R', VERSION, kind] || usize::from(bytes[4]) != len || bytes.len() != 5 + len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "business frame"));
    }
    Ok(5)
}
fn put_u16(out: &mut Vec<u8>, value: u16) { out.extend_from_slice(&value.to_be_bytes()); }
fn put_u64(out: &mut Vec<u8>, value: u64) { out.extend_from_slice(&value.to_be_bytes()); }
fn take_u16(bytes: &[u8], at: &mut usize) -> Result<u16, io::Error> { let end = at.checked_add(2).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?; let value = u16::from_be_bytes(bytes.get(*at..end).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?.try_into().unwrap()); *at = end; Ok(value) }
fn take_u64(bytes: &[u8], at: &mut usize) -> Result<u64, io::Error> { let end = at.checked_add(8).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?; let value = u64::from_be_bytes(bytes.get(*at..end).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?.try_into().unwrap()); *at = end; Ok(value) }
fn take_id(bytes: &[u8], at: &mut usize) -> Result<[u8; 16], io::Error> { let end = at.checked_add(16).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?; let mut value=[0;16]; value.copy_from_slice(bytes.get(*at..end).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?); *at=end; Ok(value) }
fn take_digest(bytes: &[u8], at: &mut usize) -> Result<[u8; 32], io::Error> { let end = at.checked_add(32).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?; let mut value=[0;32]; value.copy_from_slice(bytes.get(*at..end).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData,"business frame"))?); *at=end; Ok(value) }

impl Open {
    pub const LEN: usize = 16 + 2 + 8 + 2 + 8 + 8 + 8 + 32 + 1;
    pub fn encode(self) -> Result<Vec<u8>, io::Error> { let mut out=header(b'O',Self::LEN)?; out.extend_from_slice(&self.circuit_id); put_u16(&mut out,self.source); put_u64(&mut out,self.source_generation); put_u16(&mut out,self.destination); put_u64(&mut out,self.destination_generation); put_u64(&mut out,self.source_attachment); put_u64(&mut out,self.destination_attachment); out.extend_from_slice(&self.route_digest); out.push(self.hops); Ok(out) }
    pub fn decode(bytes: &[u8]) -> Result<Self, io::Error> { let mut at=read_header(bytes,b'O',Self::LEN)?; let value=Self{circuit_id:take_id(bytes,&mut at)?,source:take_u16(bytes,&mut at)?,source_generation:take_u64(bytes,&mut at)?,destination:take_u16(bytes,&mut at)?,destination_generation:take_u64(bytes,&mut at)?,source_attachment:take_u64(bytes,&mut at)?,destination_attachment:take_u64(bytes,&mut at)?,route_digest:take_digest(bytes,&mut at)?,hops:*bytes.get(at).ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,"business frame"))?}; if value.source==value.destination||value.hops==0{return Err(io::Error::new(io::ErrorKind::InvalidData,"business frame"));} Ok(value) }
}
impl ReceiveReady {
    pub const LEN: usize = 16 + 2 + 8 + 8 + 2 + 8;
    pub fn encode(self)->Result<Vec<u8>,io::Error>{let mut out=header(b'R',Self::LEN)?;out.extend_from_slice(&self.circuit_id);put_u16(&mut out,self.edge);put_u64(&mut out,self.edge_generation);put_u64(&mut out,self.attachment);put_u16(&mut out,self.core);put_u64(&mut out,self.core_generation);Ok(out)}
    pub fn decode(bytes:&[u8])->Result<Self,io::Error>{let mut at=read_header(bytes,b'R',Self::LEN)?;Ok(Self{circuit_id:take_id(bytes,&mut at)?,edge:take_u16(bytes,&mut at)?,edge_generation:take_u64(bytes,&mut at)?,attachment:take_u64(bytes,&mut at)?,core:take_u16(bytes,&mut at)?,core_generation:take_u64(bytes,&mut at)?})}
}
impl Claim {
    pub const LEN: usize = 16 + 8;
    pub fn encode(self)->Result<Vec<u8>,io::Error>{let mut out=header(b'C',Self::LEN)?;out.extend_from_slice(&self.circuit_id);put_u64(&mut out,self.attachment);Ok(out)}
    pub fn decode(bytes:&[u8])->Result<Self,io::Error>{let mut at=read_header(bytes,b'C',Self::LEN)?;Ok(Self{circuit_id:take_id(bytes,&mut at)?,attachment:take_u64(bytes,&mut at)?})}
}
impl RelayForward {
    pub fn encode(&self)->Result<Vec<u8>,io::Error>{
        if self.payload.is_empty() || self.payload.len() > 1360 || self.direction > 1 || self.hops_remaining == 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput,"business relay")); }
        let len=16+1+1+8+2+self.payload.len(); let mut out=header(b'F',len)?; out.extend_from_slice(&self.circuit_id); out.push(self.direction); out.push(self.hops_remaining); put_u64(&mut out,self.byte_offset); let n=u16::try_from(self.payload.len()).map_err(|_|io::ErrorKind::InvalidInput)?; put_u16(&mut out,n); out.extend_from_slice(&self.payload); Ok(out)
    }
    pub fn decode(bytes:&[u8])->Result<Self,io::Error>{
        if bytes.len()<5+28 { return Err(io::Error::new(io::ErrorKind::InvalidData,"business relay")); }
        if bytes[..4] != [b'B',b'R',VERSION,b'F'] { return Err(io::Error::new(io::ErrorKind::InvalidData,"business relay")); }
        let len=usize::from(bytes[4]); if len>MAX_FRAME || bytes.len()!=5+len { return Err(io::Error::new(io::ErrorKind::InvalidData,"business relay")); }
        let mut at=5; let circuit_id=take_id(bytes,&mut at)?; let direction=*bytes.get(at).ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,"business relay"))?; at+=1; let hops_remaining=*bytes.get(at).ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,"business relay"))?;at+=1; let byte_offset=take_u64(bytes,&mut at)?; let n=usize::from(take_u16(bytes,&mut at)?); let payload=bytes.get(at..).ok_or_else(||io::Error::new(io::ErrorKind::InvalidData,"business relay"))?; if payload.len()!=n || payload.is_empty() || payload.len()>1360 || direction>1 || hops_remaining==0 { return Err(io::Error::new(io::ErrorKind::InvalidData,"business relay")); } Ok(Self{circuit_id,direction,hops_remaining,byte_offset,payload:payload.to_vec()})
    }
}
#[cfg(test)]
mod tests { use super::*; #[test] fn bounded_business_wire_roundtrip_and_rejects_mutation(){let x=Open{circuit_id:[7;16],source:1,source_generation:2,destination:3,destination_generation:4,source_attachment:5,destination_attachment:6,route_digest:[8;32],hops:2};let mut raw=x.encode().unwrap();assert_eq!(Open::decode(&raw).unwrap(),x);raw[4]=0;assert!(Open::decode(&raw).is_err());raw[raw.len()-1]=0;assert!(Open::decode(&raw).is_err());}}
