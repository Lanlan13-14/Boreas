//! Linux event counter. One read drains all outstanding notifications;
//! notifications carry neither packet bytes nor authority.
use std::{io,os::fd::{AsRawFd,FromRawFd,OwnedFd,RawFd},sync::{Arc,atomic::{AtomicBool,Ordering}}};
#[derive(Clone)]
pub(crate) struct Wake{fd:Arc<OwnedFd>,pending:Arc<AtomicBool>}
impl Wake{
 pub(crate) fn new()->io::Result<Self>{
  // SAFETY: eventfd returns a fresh owned descriptor or -1.
  let fd=unsafe{libc::eventfd(0,libc::EFD_NONBLOCK|libc::EFD_CLOEXEC)};
  if fd<0{return Err(io::Error::last_os_error());}
  // SAFETY: ownership of this newly created descriptor is transferred once.
  Ok(Self{fd:Arc::new(unsafe{OwnedFd::from_raw_fd(fd)}),pending:Arc::new(AtomicBool::new(false))})
 }
 pub(crate) fn fd(&self)->RawFd{self.fd.as_raw_fd()}
 pub(crate) fn notify(&self){if self.pending.swap(true,Ordering::AcqRel){return;}let value=1u64;loop{
  // SAFETY: the live descriptor borrows an initialized eight-byte counter.
  let rc=unsafe{libc::write(self.fd(),(&value as *const u64).cast(),8)};
  if rc>=0||io::Error::last_os_error().kind()!=io::ErrorKind::Interrupted{break;}
 }}
 pub(crate) fn drain(&self){let mut value=0u64;loop{
  // SAFETY: writable initialized eight-byte counter and live descriptor.
  let rc=unsafe{libc::read(self.fd(),(&mut value as *mut u64).cast(),8)};
  if rc>=0||io::Error::last_os_error().kind()!=io::ErrorKind::Interrupted{break;}
 }self.pending.store(false,Ordering::Release);
 // Single consumer clears before observing queues. A racing producer either
 // leaves a readable counter or publishes work before that queue observation.
 }
}
#[cfg(test)]mod tests{use super::*;#[test]fn counter_wake_drains_and_rearms(){let wake=Wake::new().unwrap();for _ in 0..4096{wake.notify();}let mut fd=libc::pollfd{fd:wake.fd(),events:libc::POLLIN,revents:0};
 // SAFETY: descriptor is owned by wake throughout both polls.
 assert_eq!(unsafe{libc::poll(&mut fd,1,0)},1);wake.drain();
 // SAFETY: descriptor remains live.
 assert_eq!(unsafe{libc::poll(&mut fd,1,0)},0);wake.notify();
 // SAFETY: descriptor remains live.
 assert_eq!(unsafe{libc::poll(&mut fd,1,0)},1);
}}
