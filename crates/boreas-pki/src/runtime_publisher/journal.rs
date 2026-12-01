//! Exclusive append-only reservation journal. A sequence is fsynced before
//! signing; a crash may skip it, never reuse it with different signed content.
use std::{fs::{self,File,OpenOptions},io::{self,Read,Write,Seek,SeekFrom},os::unix::fs::{MetadataExt,OpenOptionsExt,FileExt},path::{Path,Component}};
const MAGIC:&[u8;8]=b"BRPUB\0\0\x01";const MAX:usize=16*1024*1024;
fn invalid()->io::Error{io::Error::other("publisher journal unsafe, corrupt, blocked or exhausted")}
fn open(path:&Path,owner:u32)->io::Result<File>{let f=OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(0o400000|0o4000|0o2000000).open(path)?;let m=f.metadata()?;if !m.is_file()||m.uid()!=owner||m.mode()&0o077!=0||m.nlink()!=1{return Err(invalid());}Ok(f)}
fn parent(path:&Path,owner:u32)->io::Result<()>{if !path.is_absolute(){return Err(invalid());}let mut p=std::path::PathBuf::new();for c in path.parent().ok_or_else(invalid)?.components(){if !matches!(c,Component::RootDir|Component::Normal(_)){return Err(invalid());}p.push(c.as_os_str());let m=fs::symlink_metadata(&p)?;if m.file_type().is_symlink()||!m.is_dir(){return Err(invalid());}if p!=Path::new("/tmp")&&p!=Path::new("/var/tmp")&&(m.uid()!=0&&m.uid()!=owner||m.mode()&0o022!=0){return Err(invalid());}}let m=fs::metadata(path.parent().ok_or_else(invalid)?)?;if m.uid()!=owner||m.mode()&0o077!=0{return Err(invalid());}Ok(())}
pub struct Journal{file:File,lock:File,pub seq:u64,pub utc:u64,pub last:Option<Vec<u8>>,bytes:usize,blocked:bool,pending:bool}
impl Journal{
 pub fn open(path:&Path,owner:u32,binding:&[u8])->io::Result<Self>{
  parent(path,owner)?;
  let mut name=path.as_os_str().to_os_string();name.push(".lock");let lock=open(Path::new(&name),owner)?;lock.try_lock().map_err(|_|invalid())?;
  let marker=lock.metadata()?.len();if marker>1{return Err(invalid());}if marker==1{let mut b=[0];lock.read_exact_at(&mut b,0)?;if b!=*b"1"{return Err(invalid());}}
  let exists=fs::symlink_metadata(path).is_ok();if marker==1&&!exists{return Err(invalid());}let mut file=open(path,owner)?;let mut header=MAGIC.to_vec();header.extend_from_slice(&openssl::sha::sha256(binding));
  if !exists{file.write_all(&header)?;file.sync_all()?;let mut l=&lock;l.write_all(b"1")?;lock.sync_all()?;File::open(path.parent().ok_or_else(invalid)?)?.sync_all()?;}
  file.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&file).take((MAX+1)as u64).read_to_end(&mut raw)?;if raw.len()>MAX||!raw.starts_with(&header){return Err(invalid());}
  let mut value=Self{file,lock,seq:0,utc:0,last:None,bytes:raw.len(),blocked:false,pending:false};let mut rest=&raw[header.len()..];let mut pending=false;
  while !rest.is_empty(){if rest.len()<21+32{return Err(invalid());}let tag=rest[0];let seq=u64::from_be_bytes(rest[1..9].try_into().map_err(|_|invalid())?);let utc=u64::from_be_bytes(rest[9..17].try_into().map_err(|_|invalid())?);let n=u32::from_be_bytes(rest[17..21].try_into().map_err(|_|invalid())?)as usize;if n>16*1024||rest.len()<21+n+32||openssl::sha::sha256(&rest[..21+n]).as_slice()!=&rest[21+n..21+n+32]||utc<value.utc{return Err(invalid());}
   match tag{1 if n==0&&seq>value.seq=>{value.seq=seq;value.utc=utc;pending=true;},2 if pending&&seq==value.seq&&utc==value.utc&&n>0=>{value.last=Some(rest[21..21+n].to_vec());pending=false;},_=>return Err(invalid())}rest=&rest[21+n+32..];
  }
  value.pending=pending;value.file.seek(SeekFrom::End(0))?;Ok(value)
 }
 pub fn block(&mut self)->io::Result<()>{self.blocked=true;self.lock.write_all_at(b"2",0)?;self.lock.sync_all()}
 fn append(&mut self,tag:u8,seq:u64,utc:u64,payload:&[u8])->io::Result<()>{
  if self.blocked||payload.len()>16*1024||self.bytes+53+payload.len()>MAX{return Err(invalid());}let mut raw=vec![tag];raw.extend_from_slice(&seq.to_be_bytes());raw.extend_from_slice(&utc.to_be_bytes());raw.extend_from_slice(&(payload.len()as u32).to_be_bytes());raw.extend_from_slice(payload);let hash=openssl::sha::sha256(&raw);raw.extend_from_slice(&hash);
  self.blocked=true;self.lock.write_all_at(b"2",0)?;self.lock.sync_all()?;self.file.write_all(&raw)?;self.file.sync_all()?;self.lock.write_all_at(b"1",0)?;self.lock.sync_all()?;self.bytes+=raw.len();self.blocked=false;Ok(())
 }
 pub fn import(&mut self,seq:u64,utc:u64,raw:&[u8])->io::Result<()>{
  if seq<self.seq{return Ok(());}
  if seq==self.seq{
   if !self.pending&&self.last.as_deref()==Some(raw){return Ok(());}
   self.block()?;return Err(invalid());
  }
  if utc<self.utc{self.block()?;return Err(invalid());}
  self.append(1,seq,utc,&[])?;self.seq=seq;self.utc=utc;self.pending=true;self.publish(raw)
 }
 pub fn reserve(&mut self,utc:u64)->io::Result<u64>{if utc<self.utc{self.block()?;return Err(invalid());}let seq=self.seq.checked_add(1).ok_or_else(invalid)?;self.append(1,seq,utc,&[])?;self.seq=seq;self.utc=utc;self.pending=true;Ok(seq)}
 pub fn reserve_exact(&mut self,seq:u64,utc:u64)->io::Result<()>{
  if seq<=self.seq||utc<self.utc{self.block()?;return Err(invalid());}
  self.append(1,seq,utc,&[])?;self.seq=seq;self.utc=utc;self.pending=true;Ok(())
 }
 pub fn publish(&mut self,raw:&[u8])->io::Result<()>{if !self.pending{return Err(invalid());}self.append(2,self.seq,self.utc,raw)?;self.pending=false;self.last=Some(raw.to_vec());Ok(())}
}

#[cfg(test)]mod tests{
 use super::*;use std::os::unix::fs::{PermissionsExt,MetadataExt};
 pub(super) fn setup(tag:&str)->(std::path::PathBuf,u32){let p=std::env::temp_dir().join(format!("boreas-publisher-{tag}-{}",std::process::id()));fs::create_dir(&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();let uid=fs::metadata(&p).unwrap().uid();(p,uid)}
 #[test]fn reservation_survives_crash_and_only_one_writer(){let(p,uid)=setup("reserve");let path=p.join("seq");let mut j=Journal::open(&path,uid,b"bound").unwrap();assert_eq!(j.reserve(100).unwrap(),1);assert!(Journal::open(&path,uid,b"bound").is_err());drop(j);let mut j=Journal::open(&path,uid,b"bound").unwrap();assert_eq!(j.reserve(100).unwrap(),2);j.publish(b"signed-original").unwrap();assert!(j.publish(b"different-same-sequence").is_err());drop(j);let j=Journal::open(&path,uid,b"bound").unwrap();assert_eq!(j.seq,2);assert_eq!(j.last.unwrap(),b"signed-original");assert!(Journal::open(&path,uid,b"other-network").is_err());fs::remove_dir_all(p).unwrap();}
 #[test]fn rollback_and_partial_append_block_reopen(){let(p,uid)=setup("rollback");let path=p.join("seq");let mut j=Journal::open(&path,uid,b"bound").unwrap();j.reserve(100).unwrap();assert!(j.reserve(99).is_err());drop(j);assert!(Journal::open(&path,uid,b"bound").is_err());fs::remove_dir_all(p).unwrap();}
}

#[cfg(test)]mod seed_tests{
 use super::*;
 #[test]fn import_reserves_verified_seed_and_rejects_forks_after_restart(){
  let(p,uid)=tests::setup("seed");let path=p.join("journal");let mut j=Journal::open(&path,uid,b"seed-bound").unwrap();
  j.import(50,100,b"verified-seed").unwrap();assert_eq!(j.reserve(101).unwrap(),51);j.publish(b"new-original").unwrap();drop(j);
  let mut j=Journal::open(&path,uid,b"seed-bound").unwrap();j.import(50,100,b"verified-seed").unwrap();assert_eq!(j.reserve(102).unwrap(),52);j.publish(b"next-original").unwrap();
  assert!(j.import(52,102,b"different-same-sequence").is_err());drop(j);assert!(Journal::open(&path,uid,b"seed-bound").is_err());fs::remove_dir_all(p).unwrap();
 }
}
