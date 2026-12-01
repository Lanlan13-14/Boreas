//! Crash-safe bounded compaction of already-verified catalogue history.
//! Retain each logical slot's highest generation/version. Node-global lease
//! keys deliberately exclude the target Core; changing Core never resets it.
use super::{Catalog,HistoricalObject,HEADER,FLAGS,MAX_BYTES,MAX_RECORDS,invalid,digest,checked};
use super::super::control_wire::{ObjectKind,RawObject};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{self,Read,Write,Seek,SeekFrom},os::unix::fs::OpenOptionsExt};
type SlotVersion=((u8,u16),(u64,u64));
fn slot(object:&RawObject)->io::Result<SlotVersion>{
 use boreas_proto::{messages::SignedObject,objects::{self,ObjectBody},node_directory::{Envelope,Membership,Endpoints}};
 let kind=object.kind as u8;
 match object.kind{
  ObjectKind::Membership=>{let envelope=Envelope::decode(&object.bytes).map_err(|_|invalid())?;let value=Membership::decode(&envelope.tbs).map_err(|_|invalid())?;Ok(((kind,0),(0,value.seq)))},
  ObjectKind::Endpoint=>{let envelope=Envelope::decode(&object.bytes).map_err(|_|invalid())?;let value=Endpoints::decode(&envelope.tbs).map_err(|_|invalid())?;Ok(((kind,u16::from(value.core)),(value.identity_generation,value.seq)))},
  ObjectKind::Identity|ObjectKind::Lsa|ObjectKind::Attachment=>{
   let envelope=SignedObject::decode(&object.bytes).map_err(|_|invalid())?;let value=objects::decode_tbs(&envelope.raw_tbs).map_err(|_|invalid())?;
   match value.body{
    ObjectBody::NodeIdentity(node) if object.kind==ObjectKind::Identity=>Ok(((kind,node.node_id),(node.identity_generation,0))),
    ObjectBody::CoreLsa(lsa) if object.kind==ObjectKind::Lsa=>Ok(((kind,u16::from(lsa.core_id)),(lsa.core_generation,lsa.seq))),
    ObjectBody::AttachmentLease(lease) if object.kind==ObjectKind::Attachment=>Ok(((kind,lease.node_id),(lease.identity_generation,lease.attach_generation))),
    _=>Err(invalid()),
   }
  },_=>Err(invalid()),
 }
}
impl Catalog{
 /// Retained order is the original acceptance order, so restored signatures
 /// encounter the same latest identity before leases that refer to it.
 pub(super) fn compact(&mut self)->io::Result<()>{
  if self.poisoned{return Err(invalid());}
  self.file.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&self.file).take((MAX_BYTES+1)as u64).read_to_end(&mut raw)?;
  if raw.len()!=self.bytes||raw.len()<HEADER{return Err(invalid());}
  let mut values:Vec<HistoricalObject>=Vec::new();let mut tops=BTreeMap::new();let mut cursor=&raw[HEADER..];
  while !cursor.is_empty(){
   if cursor.len()<45{return Err(invalid());}let kind=ObjectKind::try_from(cursor[0])?;let utc=u64::from_be_bytes(cursor[1..9].try_into().map_err(|_|invalid())?);let n=u32::from_be_bytes(cursor[9..13].try_into().map_err(|_|invalid())?)as usize;
   if n==0||n>super::super::control_wire::MAX_OBJECT_BYTES||cursor.len()<45+n||openssl::sha::sha256(&cursor[..13+n]).as_slice()!=&cursor[13+n..45+n]{return Err(invalid());}
   let object=RawObject{kind,bytes:cursor[13..13+n].to_vec()};let(key,version)=slot(&object)?;
   if tops.get(&key).is_none_or(|(old,_)|version>*old){tops.insert(key,(version,values.len()));}
   values.push(HistoricalObject{object,accepted_utc:utc});cursor=&cursor[45+n..];
  }
  let mut keep:BTreeSet<usize>=tops.values().map(|(_,index)|*index).collect();
  // Historical LSA/lease/endpoint verification is anchored at its acceptance
  // point. Keep every offline identity/membership transition in original
  // order, not merely the current identity, or an older retained attachment
  // could lose its exact primary key while restoring. These are bounded by
  // deliberate offline lifecycle transitions, not periodic online renewals.
  for(index,record)in values.iter().enumerate(){if matches!(record.object.kind,ObjectKind::Identity|ObjectKind::Membership){keep.insert(index);}}
  let mut checkpoint=raw[..HEADER].to_vec();let mut known=BTreeSet::new();
  for(index,record)in values.into_iter().enumerate(){if !keep.contains(&index){continue;}
   let mut bytes=vec![record.object.kind as u8];bytes.extend_from_slice(&record.accepted_utc.to_be_bytes());bytes.extend_from_slice(&(record.object.bytes.len()as u32).to_be_bytes());bytes.extend_from_slice(&record.object.bytes);let sum=openssl::sha::sha256(&bytes);bytes.extend_from_slice(&sum);checkpoint.extend_from_slice(&bytes);known.insert(digest(&record.object));
  }
  if checkpoint.len()>=MAX_BYTES||known.len()>=MAX_RECORDS{return Err(io::Error::other("live directory set exceeds bounded catalogue"));}
  let mut temporary=self.path.as_os_str().to_os_string();temporary.push(format!(".compact-{}-{}",std::process::id(),self.serial));self.serial=self.serial.checked_add(1).ok_or_else(invalid)?;let temporary=std::path::PathBuf::from(temporary);
  let mut file=OpenOptions::new().read(true).append(true).create_new(true).mode(0o600).custom_flags(FLAGS).open(&temporary)?;checked(&file,&temporary,self.owner)?;
  self.poisoned=true;self._lock.write_all_at(b"2",0)?;self._lock.sync_all()?;
  file.write_all(&checkpoint)?;file.sync_all()?;fs::rename(&temporary,&self.path)?;File::open(self.path.parent().ok_or_else(invalid)?)?.sync_all()?;checked(&file,&self.path,self.owner)?;
  self._lock.write_all_at(b"1",0)?;self._lock.sync_all()?;
  self.file=file;self.bytes=checkpoint.len();self.records=known.len();self.known=known;self.poisoned=false;Ok(())
 }
}
use std::os::unix::fs::FileExt;

#[cfg(test)]mod tests{
 use super::*;use std::os::unix::fs::{PermissionsExt,MetadataExt};
 fn record(seq:u64)->RawObject{
  use boreas_proto::{objects::{self,CoreLsa,ManagementObject,ObjectBody,ObjectType,SubjectIdentity,MldsaParameterSet},messages::{SignedObject,SignerSignatures,SignerRole}};
  let object=ManagementObject{net_id:[1;16],issuer_key_id:b"scoped-core".to_vec(),issuer_generation:1,subject_identity:SubjectIdentity::Core(1),seq,issued_at:100,expires:200,extensions:Vec::new(),body:ObjectBody::CoreLsa(CoreLsa{core_id:1,core_generation:1,seq,neighbors:Vec::new()})};
  RawObject{kind:ObjectKind::Lsa,bytes:SignedObject{object_type:ObjectType::CoreLsa,raw_tbs:objects::encode_tbs(&object).unwrap(),signers:vec![SignerSignatures{role:SignerRole::Primary,ed25519:[1;64],mldsa_parameter_set:MldsaParameterSet::Mldsa65,mldsa:vec![1;3309]}]}.encode().unwrap()}
 }
 #[test]fn compact_keeps_highest_slot_version_original_and_writer_lock_across_restarts(){
  let path=std::env::temp_dir().join(format!("boreas-catalog-compact-{}",std::process::id()));fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();let owner=fs::metadata(&path).unwrap().uid();let file=path.join("catalog");let(mut journal,_)=Catalog::open(&file,owner,[1;16],[2;32]).unwrap();
  for seq in 1..=32{journal.record_verified(&record(seq),100).unwrap();}let previous=journal.bytes;journal.compact().unwrap();assert!(journal.bytes<previous);assert_eq!(journal.records,1);assert!(Catalog::open(&file,owner,[1;16],[2;32]).is_err());
  // Copying an old original back cannot remove the newer retained watermark.
  journal.record_verified(&record(1),100).unwrap();journal.compact().unwrap();drop(journal);let(mut journal,records)=Catalog::open(&file,owner,[1;16],[2;32]).unwrap();assert_eq!(records.len(),1);assert_eq!(records[0].object,record(32));
  journal.record_verified(&record(33),100).unwrap();journal.compact().unwrap();drop(journal);let(_,records)=Catalog::open(&file,owner,[1;16],[2;32]).unwrap();assert_eq!(records.len(),1);assert_eq!(records[0].object,record(33));fs::remove_dir_all(path).unwrap();
 }
}
