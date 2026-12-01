//! Explicit signing boundaries. `sign_membership_offline` is provisioning only;
//! `EndpointSigner` cannot sign a membership, identity, status or arbitrary TBS.
use super::*;
use openssl::{pkey::{PKey,Private},sign::Signer};
pub fn sign_membership_offline(body:&Membership,pin:&NetworkRootPin,policy:&VerifiedNetworkContext,ed_pkcs8:&[u8],pq_pkcs8:&[u8],now:u64)->Result<Vec<u8>,Error>{
 let raw=body.encode().map_err(|_|Error::Encoding)?;let signed=sign(MEMBERSHIP_TYPE,raw,ed_pkcs8,pq_pkcs8)?;
 verify_membership(&signed,pin,policy,now)?;Ok(signed)
}
pub struct EndpointSigner{grant:VerifiedIssuerAuthorization,ed:Vec<u8>,pq:Vec<u8>}
impl EndpointSigner{
 pub fn new(grant:VerifiedIssuerAuthorization,ed_pkcs8:&[u8],pq_pkcs8:&[u8])->Result<Self,Error>{
  let issuer=grant.issuer_record();if !matches!(issuer.authority,Authority::CoreOperationalKey{..}){return Err(Error::Scope);}
  for(raw,expected,kind)in[(ed_pkcs8,&issuer.ed25519_public_key_der,KeyType::ED25519),(pq_pkcs8,&issuer.mldsa_public_key_der,KeyType::ML_DSA_65)]{let key=PKey::private_key_from_der(raw).map_err(|_|Error::Signature)?;if !key.is_a(kind)||key.public_key_to_der().map_err(|_|Error::Signature)?!=*expected{return Err(Error::Signature);}}
  Ok(Self{grant,ed:ed_pkcs8.to_vec(),pq:pq_pkcs8.to_vec()})
 }
 pub fn issue(&self,body:&Endpoints,membership:&VerifiedMembership,policy:&VerifiedNetworkContext,now:u64)->Result<Vec<u8>,Error>{
  let raw=body.encode().map_err(|_|Error::Encoding)?;let signed=sign(ENDPOINT_TYPE,raw,&self.ed,&self.pq)?;
  verify_endpoints(&signed,&self.grant,membership,policy,now)?;Ok(signed)
 }
}
fn sign(kind:u8,tbs:Vec<u8>,ed_pkcs8:&[u8],pq_pkcs8:&[u8])->Result<Vec<u8>,Error>{
 let msg=wire::signature_input(kind,&tbs).map_err(|_|Error::Encoding)?;let keys=[ed_pkcs8,pq_pkcs8];let mut signatures=Vec::new();
 for key in keys{let key:PKey<Private>=PKey::private_key_from_der(key).map_err(|_|Error::Signature)?;let mut signer=Signer::new_without_digest(&key).map_err(|_|Error::Signature)?;signatures.push(signer.sign_oneshot_to_vec(&msg).map_err(|_|Error::Signature)?);}
 Envelope{kind,tbs,ed:signatures.remove(0),pq:signatures.remove(0)}.encode().map_err(|_|Error::Encoding)
}
