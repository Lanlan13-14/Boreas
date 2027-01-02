//! Canonical bounded node-directory candidates, distinct from management
//! objects and DNS/policy candidates. Encoding is fixed-width big-endian with
//! explicit bounded length fields, sorted unique members/locators, no extensions.
use std::net::SocketAddr;
pub const MEMBERSHIP_TYPE:u8=11;
pub const ENDPOINT_TYPE:u8=12;
pub const MAX_TBS:usize=12*1024;
// The signature commits to the envelope generation, so changing only the
// unsigned magic and stripping the legacy slot cannot import a v2 signature.
pub const DOMAIN:&[u8]=b"BOREAS-NODE-DIRECTORY-V3\0";
/// Envelope format v3: ML-DSA-65 only. v2 (dual-signed, 64-byte Ed25519 slot) bytes are rejected.
pub const ENVELOPE_MAGIC_V3:&[u8;8]=b"BRND\0\0\0\x03";
const MAGIC:&[u8;8]=ENVELOPE_MAGIC_V3;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum Error{Invalid,Length,Type,Canonical}
#[derive(Clone,Debug,Eq,PartialEq)]pub struct Member{pub core:u8,pub identity_generation:u64,pub identity_hash:[u8;32]}
#[derive(Clone,Debug,Eq,PartialEq)]pub struct Membership{pub net:[u8;16],pub root:[u8;32],pub policy:[u8;32],pub seq:u64,pub issued:u64,pub expires:u64,pub members:Vec<Member>}
#[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd)]
#[repr(u8)]
pub enum Service{Directory=1,Attachment=2,Business=3,IdentityPrelude=4}
impl Service{fn decode(value:u8)->Result<Self,Error>{match value{1=>Ok(Self::Directory),2=>Ok(Self::Attachment),3=>Ok(Self::Business),4=>Ok(Self::IdentityPrelude),_=>Err(Error::Invalid)}}}
#[derive(Clone,Debug,Eq,PartialEq,Ord,PartialOrd)]pub struct Locator{pub service:Service,pub url:String,pub region:String,pub weight:u16,pub capacity:u32}
#[derive(Clone,Debug,Eq,PartialEq)]pub struct Endpoints{pub net:[u8;16],pub policy:[u8;32],pub issuer:Vec<u8>,pub issuer_generation:u64,pub core:u8,pub identity_generation:u64,pub identity_hash:[u8;32],pub seq:u64,pub issued:u64,pub expires:u64,pub locators:Vec<Locator>}
#[derive(Clone,Debug,Eq,PartialEq)]pub struct Envelope{pub kind:u8,pub tbs:Vec<u8>,pub pq:Vec<u8>}
fn valid_time(seq:u64,issued:u64,expires:u64)->bool{seq>0&&issued>0&&expires>issued}
fn put64(v:u64,out:&mut Vec<u8>){out.extend_from_slice(&v.to_be_bytes());}
fn put_bytes(v:&[u8],out:&mut Vec<u8>)->Result<(),Error>{let n:u16=v.len().try_into().map_err(|_|Error::Length)?;out.extend_from_slice(&n.to_be_bytes());out.extend_from_slice(v);Ok(())}
struct Reader<'a>{raw:&'a[u8],pos:usize}
impl<'a> Reader<'a>{fn new(raw:&'a[u8])->Result<Self,Error>{if raw.is_empty()||raw.len()>MAX_TBS{return Err(Error::Length);}Ok(Self{raw,pos:0})}fn take(&mut self,n:usize)->Result<&'a[u8],Error>{let end=self.pos.checked_add(n).ok_or(Error::Length)?;let value=self.raw.get(self.pos..end).ok_or(Error::Length)?;self.pos=end;Ok(value)}fn array<const N:usize>(&mut self)->Result<[u8;N],Error>{self.take(N)?.try_into().map_err(|_|Error::Length)}fn byte(&mut self)->Result<u8,Error>{Ok(self.take(1)?[0])}fn u64(&mut self)->Result<u64,Error>{Ok(u64::from_be_bytes(self.array()?))}fn u16(&mut self)->Result<u16,Error>{Ok(u16::from_be_bytes(self.array()?))}fn bytes(&mut self,max:usize)->Result<Vec<u8>,Error>{let n=usize::from(self.u16()?);if n==0||n>max{return Err(Error::Length);}Ok(self.take(n)?.to_vec())}fn done(&self)->Result<(),Error>{if self.pos==self.raw.len(){Ok(())}else{Err(Error::Canonical)}}}
impl Membership{
 pub fn encode(&self)->Result<Vec<u8>,Error>{
  if self.net==[0;16]||!valid_time(self.seq,self.issued,self.expires)||self.members.is_empty()||self.members.len()>16{return Err(Error::Invalid);}
  let mut out=Vec::new();out.extend_from_slice(&self.net);out.extend_from_slice(&self.root);out.extend_from_slice(&self.policy);for v in[self.seq,self.issued,self.expires]{put64(v,&mut out);}out.push(self.members.len()as u8);
  let mut prev=0;for member in &self.members{if !(1..=16).contains(&member.core)||member.core<=prev||member.identity_generation==0||member.identity_hash==[0;32]{return Err(Error::Canonical);}prev=member.core;out.push(member.core);put64(member.identity_generation,&mut out);out.extend_from_slice(&member.identity_hash);}Ok(out)
 }
 pub fn decode(raw:&[u8])->Result<Self,Error>{let mut r=Reader::new(raw)?;let(net,root,policy)=(r.array()?,r.array()?,r.array()?);let(seq,issued,expires)=(r.u64()?,r.u64()?,r.u64()?);let count=r.byte()?;if count>16{return Err(Error::Length);}let mut members=Vec::new();for _ in 0..count{members.push(Member{core:r.byte()?,identity_generation:r.u64()?,identity_hash:r.array()?});}r.done()?;let value=Self{net,root,policy,seq,issued,expires,members};if value.encode()?!=raw{return Err(Error::Canonical);}Ok(value)}
}
/// Strict transport-class syntax; DNS is never resolved by parsing or signing.
fn is_usable_direct_ip(ip: std::net::IpAddr) -> bool {
 let ip = ip.to_canonical();
 if ip.is_unspecified() || ip.is_multicast() { return false; }
 match ip {
  std::net::IpAddr::V4(v4) => !v4.is_broadcast(),
  std::net::IpAddr::V6(v6) => !v6.is_unicast_link_local(),
 }
}
pub fn validate_url(value:&str)->Result<(),Error>{
 if value.len()>1024||!value.is_ascii()||value.bytes().any(|b|b<=32||b>=127)||value.contains(['@','#','\\']){return Err(Error::Invalid);}
 if let Some(authority) = value.strip_prefix("direct://") {
  if authority.is_empty() || value.len() > 1024 || authority.contains('%') || authority.bytes().any(|b| matches!(b, b'?' | b'/' | b'\\' | b'[' | b']') && !authority.starts_with('[')) { return Err(Error::Invalid); }
  if authority.starts_with('[') {
   if !authority.contains(']') { return Err(Error::Invalid); }
   let address: SocketAddr = authority.parse().map_err(|_| Error::Invalid)?;
   if address.port() == 0 || !is_usable_direct_ip(address.ip()) { return Err(Error::Invalid); }
   return Ok(());
  }
  let (host, port) = authority.rsplit_once(':').ok_or(Error::Invalid)?;
  if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) { return Err(Error::Invalid); }
  let port: u16 = port.parse().map_err(|_| Error::Invalid)?;
  if port == 0 { return Err(Error::Invalid); }
  if let Ok(ip) = host.parse::<std::net::IpAddr>() {
   if !is_usable_direct_ip(ip) { return Err(Error::Invalid); }
   return Ok(());
  }
  if host.len() > 253 || host.ends_with('.') { return Err(Error::Invalid); }
  let labels: Vec<&str> = host.split('.').collect();
  if labels.iter().all(|label| label.bytes().all(|b| b.is_ascii_digit())) { return Err(Error::Invalid); }
  for label in labels {
   if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') || !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
    return Err(Error::Invalid);
   }
  }
  return Ok(());
 }
 let rest=value.strip_prefix("wss://").ok_or(Error::Invalid)?;let authority=rest.split(['/', '?']).next().ok_or(Error::Invalid)?;
 if authority.is_empty(){return Err(Error::Invalid);}let(host,port)=if authority.starts_with('['){let end=authority.find(']').ok_or(Error::Invalid)?;let host=&authority[1..end];host.parse::<std::net::Ipv6Addr>().map_err(|_|Error::Invalid)?;let suffix=&authority[end+1..];(host,if suffix.is_empty(){None}else{Some(suffix.strip_prefix(':').ok_or(Error::Invalid)?)})}else{let mut parts=authority.split(':');let host=parts.next().ok_or(Error::Invalid)?;let port=parts.next();if parts.next().is_some(){return Err(Error::Invalid);}(host,port)};
 if host.is_empty()||(!host.contains(':')&&host.split('.').any(|s|s.is_empty()||s.len()>63||s.starts_with('-')||s.ends_with('-')||!s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'))){return Err(Error::Invalid);}
 if port.is_some_and(|port|port.parse::<u16>().map_or(true,|n|n==0)){return Err(Error::Invalid);}
 let bytes=value.as_bytes();for i in 0..bytes.len(){if bytes[i]==b'%'&&(i+2>=bytes.len()||!bytes[i+1].is_ascii_hexdigit()||!bytes[i+2].is_ascii_hexdigit()){return Err(Error::Invalid);}}Ok(())
}
impl Endpoints{
 pub fn services(&self)->impl Iterator<Item=&Locator>{self.locators.iter()}
 pub fn encode(&self)->Result<Vec<u8>,Error>{
  if self.net==[0;16]||self.issuer.is_empty()||self.issuer.len()>64||self.issuer_generation==0||!(1..=16).contains(&self.core)||self.identity_generation==0||self.identity_hash==[0;32]||!valid_time(self.seq,self.issued,self.expires)||self.locators.is_empty()||self.locators.len()>8{return Err(Error::Invalid);}
  let mut out=Vec::new();out.extend_from_slice(&self.net);out.extend_from_slice(&self.policy);put_bytes(&self.issuer,&mut out)?;put64(self.issuer_generation,&mut out);out.push(self.core);put64(self.identity_generation,&mut out);out.extend_from_slice(&self.identity_hash);for v in[self.seq,self.issued,self.expires]{put64(v,&mut out);}out.push(self.locators.len()as u8);
  let mut prev=None;for locator in &self.locators{validate_url(&locator.url)?;if locator.region.len()>32||!locator.region.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))||locator.weight==0||locator.capacity==0||prev.is_some_and(|p:(Service,&str)|p>=(locator.service,locator.url.as_str())){return Err(Error::Canonical);}prev=Some((locator.service,locator.url.as_str()));out.push(locator.service as u8);put_bytes(locator.url.as_bytes(),&mut out)?;out.push(locator.region.len()as u8);out.extend_from_slice(locator.region.as_bytes());out.extend_from_slice(&locator.weight.to_be_bytes());out.extend_from_slice(&locator.capacity.to_be_bytes());}if out.len()>MAX_TBS{return Err(Error::Length);}Ok(out)
 }
 pub fn decode(raw:&[u8])->Result<Self,Error>{let mut r=Reader::new(raw)?;let(net,policy)=(r.array()?,r.array()?);let issuer=r.bytes(64)?;let issuer_generation=r.u64()?;let core=r.byte()?;let identity_generation=r.u64()?;let identity_hash=r.array()?;let(seq,issued,expires)=(r.u64()?,r.u64()?,r.u64()?);let count=r.byte()?;if count>8{return Err(Error::Length);}let mut locators=Vec::new();for _ in 0..count{let service=Service::decode(r.byte()?)?;let url=String::from_utf8(r.bytes(1024)?).map_err(|_|Error::Invalid)?;let n=usize::from(r.byte()?);if n>32{return Err(Error::Length);}let region=String::from_utf8(r.take(n)?.to_vec()).map_err(|_|Error::Invalid)?;let weight=r.u16()?;let capacity=u32::from_be_bytes(r.array()?);locators.push(Locator{service,url,region,weight,capacity});}r.done()?;let value=Self{net,policy,issuer,issuer_generation,core,identity_generation,identity_hash,seq,issued,expires,locators};if value.encode()?!=raw{return Err(Error::Canonical);}Ok(value)}
}

pub fn signature_input(kind:u8,tbs:&[u8])->Result<Vec<u8>,Error>{match kind{MEMBERSHIP_TYPE=>{Membership::decode(tbs)?;},ENDPOINT_TYPE=>{Endpoints::decode(tbs)?;},_=>return Err(Error::Type)}let mut out=DOMAIN.to_vec();out.push(kind);out.extend_from_slice(&(tbs.len()as u32).to_be_bytes());out.extend_from_slice(tbs);Ok(out)}
impl Envelope{
 pub fn encode(&self)->Result<Vec<u8>,Error>{signature_input(self.kind,&self.tbs)?;if self.pq.len()!=3309{return Err(Error::Length);}let mut out=MAGIC.to_vec();out.push(self.kind);out.extend_from_slice(&self.pq);out.extend_from_slice(&self.tbs);if out.len()>16*1024{return Err(Error::Length);}Ok(out)}
 pub fn decode(raw:&[u8])->Result<Self,Error>{if raw.len()<8+1+3309||raw.len()>16*1024||&raw[..8]!=MAGIC{return Err(Error::Length);}let value=Self{kind:raw[8],pq:raw[9..3318].to_vec(),tbs:raw[3318..].to_vec()};if value.encode()?!=raw{return Err(Error::Canonical);}Ok(value)}
}
#[cfg(test)]mod tests{
 use super::*;
use super::Service;
 fn members()->Membership{Membership{net:[1;16],root:[2;32],policy:[3;32],seq:1,issued:10,expires:20,members:vec![Member{core:1,identity_generation:1,identity_hash:[4;32]}]}}
 fn endpoints()->Endpoints{Endpoints{net:[1;16],policy:[3;32],issuer:b"core1".to_vec(),issuer_generation:1,core:1,identity_generation:1,identity_hash:[4;32],seq:1,issued:10,expires:20,locators:vec![Locator{service:Service::Directory,url:"direct://127.0.0.1:7".into(),region:"ap".into(),weight:1,capacity:1000}]}}
 #[test]fn exact_canonical_membership_and_endpoints_roundtrip(){let membership=members();let raw=membership.encode().unwrap();assert_eq!(Membership::decode(&raw).unwrap(),membership);for n in 0..raw.len(){assert!(Membership::decode(&raw[..n]).is_err());}let endpoints=endpoints();let raw=endpoints.encode().unwrap();assert_eq!(Endpoints::decode(&raw).unwrap(),endpoints);for n in 0..raw.len(){assert!(Endpoints::decode(&raw[..n]).is_err());}let envelope=Envelope{kind:ENDPOINT_TYPE,tbs:raw,pq:vec![0;3309]};assert_eq!(Envelope::decode(&envelope.encode().unwrap()).unwrap(),envelope);}
 #[test]fn rejects_v2_dual_signed_envelope_and_wrong_magic(){let raw=endpoints().encode().unwrap();let v2=Envelope{kind:ENDPOINT_TYPE,tbs:raw.clone(),pq:vec![0;3309]};let mut v2_bytes=vec![0u8;0];v2_bytes.extend_from_slice(b"BRND\0\0\0\x02");v2_bytes.push(ENDPOINT_TYPE);v2_bytes.extend_from_slice(&[0u8;64]);v2_bytes.extend_from_slice(&v2.pq);v2_bytes.extend_from_slice(&v2.tbs);assert!(Envelope::decode(&v2_bytes).is_err(),"v2 magic must be rejected");let mut mutated=v2.encode().unwrap();mutated[7]=2;assert!(Envelope::decode(&mutated).is_err());let mut wrong=v2.encode().unwrap();wrong[0]=b'X';assert!(Envelope::decode(&wrong).is_err());for n in 0..v2_bytes.len(){assert!(Envelope::decode(&v2_bytes[..n]).is_err());}}
 #[test]
 fn signature_input_binds_the_envelope_generation() {
     let tbs = endpoints().encode().unwrap();
     let input = signature_input(ENDPOINT_TYPE, &tbs).unwrap();
     let mut suffix = vec![ENDPOINT_TYPE];
     suffix.extend_from_slice(&(tbs.len() as u32).to_be_bytes());
     suffix.extend_from_slice(&tbs);
     let mut legacy = b"BOREAS-NODE-DIRECTORY\0".to_vec();
     legacy.extend_from_slice(&suffix);
     let mut current = b"BOREAS-NODE-DIRECTORY-V3\0".to_vec();
     current.extend_from_slice(&suffix);
     assert_eq!(input, current);
     assert_ne!(input, legacy);
 }
 #[test]fn rejects_order_duplicates_trailing_bytes_and_type_confusion(){let mut candidate=members();candidate.members.push(candidate.members[0].clone());assert!(candidate.encode().is_err());let mut raw=members().encode().unwrap();raw.push(0);assert!(Membership::decode(&raw).is_err());let mut candidate_endpoints=endpoints();candidate_endpoints.locators.push(candidate_endpoints.locators[0].clone());assert!(candidate_endpoints.encode().is_err());assert!(signature_input(MEMBERSHIP_TYPE,&endpoints().encode().unwrap()).is_err());assert!(signature_input(7,&members().encode().unwrap()).is_err());}
 #[test]fn locators_reject_non_cdn_tls_and_ambiguous_url(){for url in["direct://[::1]:8","direct://core1.example.test:7443","direct://127.0.0.1:7443","wss://cdn.example.test/tunnel?x=1"]{validate_url(url).unwrap();}for url in["tls://host:443","ws://host/","https://host/","wss://user@host/","wss://host/#x","wss://host/%xx","wss://host:0/","direct://0.0.0.0:8","direct://[::]:4","direct://host","direct://bad-host-:7","direct://:7","direct://host:0","direct://-bad:443","direct://a..b:443","direct://user@host:443","direct://host:443/path","direct://CORE1.example.test:7443","direct://core1.example.test.:7443"]{assert!(validate_url(url).is_err(),"{url}");}}
}
