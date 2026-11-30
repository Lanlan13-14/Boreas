//! Coalescing nonblocking wake descriptor. Notifications never carry data or
//! authority: the bounded packet channels remain the sole source of bytes.
use std::{
    io,
    os::{
        fd::{AsRawFd, RawFd},
        unix::net::UnixDatagram,
    },
    sync::Arc,
};

#[derive(Clone)]
pub(crate) struct Wake {
    reader: Arc<UnixDatagram>,
    writer: Arc<UnixDatagram>,
}
impl Wake {
    pub(crate) fn new() -> io::Result<Self> {
        let (reader, writer) = UnixDatagram::pair()?;
        reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        Ok(Self {
            reader: Arc::new(reader),
            writer: Arc::new(writer),
        })
    }
    pub(crate) fn fd(&self) -> RawFd {
        self.reader.as_raw_fd()
    }
    pub(crate) fn notify(&self) {
        // A full socket already contains a wake; the channel is checked before
        // every idle poll. No packet can be discarded by notification failure.
        let _ = self.writer.send(&[1]);
    }
    pub(crate) fn drain(&self) {
        let mut bytes = [0u8; 64];
        for _ in 0..64 {
            match self.reader.recv(&mut bytes) {
                Ok(_) => (),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coalesced_wake_remains_readable_until_drained_and_can_be_rearmed() {
        let wake = Wake::new().unwrap();
        for _ in 0..4096 {
            wake.notify();
        }
        let mut fd = libc::pollfd {
            fd: wake.fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: initialized descriptor of live owned UnixDatagram.
        assert_eq!(unsafe { libc::poll(&mut fd, 1, 0) }, 1);
        for _ in 0..64 {
            wake.drain();
        }
        fd.revents = 0;
        assert_eq!(unsafe { libc::poll(&mut fd, 1, 0) }, 0);
        wake.notify();
        assert_eq!(unsafe { libc::poll(&mut fd, 1, 0) }, 1);
    }
}
