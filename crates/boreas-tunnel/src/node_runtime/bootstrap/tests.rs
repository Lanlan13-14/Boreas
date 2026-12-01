use super::*;
use std::io::{Cursor, Read, Write};
struct Memory(Cursor<Vec<u8>>);
impl Read for Memory { fn read(&mut self, b:&mut[u8])->io::Result<usize>{self.0.read(b)} }
impl Write for Memory { fn write(&mut self,b:&[u8])->io::Result<usize>{self.0.write(b)} fn flush(&mut self)->io::Result<()>{Ok(())} }
impl crate::stream::Duplex for Memory { fn has_buffered_input(&self)->bool{true} }
#[test]
fn codec_rejects_truncation_oversize_foreign_operation_and_arbitrary_directory_records(){
 for n in 0..16 { assert!(BootstrapBundle::read(&mut Memory(Cursor::new(MAGIC[..n].to_vec()))).is_err()); }
 let mut bytes=MAGIC.to_vec();bytes.push(ObjectKind::Identity as u8);bytes.extend_from_slice(&((MAX_OBJECT_BYTES+1)as u32).to_be_bytes());assert!(BootstrapBundle::read(&mut Memory(Cursor::new(bytes))).is_err());
 for kind in [ObjectKind::Attachment,ObjectKind::Lsa,ObjectKind::Roots,ObjectKind::Policy]{let mut bytes=MAGIC.to_vec();bytes.push(kind as u8);bytes.extend_from_slice(&1u32.to_be_bytes());bytes.push(0);assert!(BootstrapBundle::read(&mut Memory(Cursor::new(bytes))).is_err());}
 assert!(BootstrapBundle::new(Vec::new()).is_err());
 assert!(BootstrapBundle::new(vec![RawObject{kind:ObjectKind::Identity,bytes:vec![0]};4]).is_err());
}
