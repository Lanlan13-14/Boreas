//! Redirect-aware owned cancellation for one connection attempt.
//!
//! Cancellation and replacement share one lock: once cancelled, a later redirect
//! cannot install a new live socket. No raw descriptor is ever retained here.
use std::{
    io,
    net::{Shutdown, TcpStream},
    sync::Mutex,
};

#[derive(Default)]
pub struct SocketCancellation {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    cancelled: bool,
    socket: Option<TcpStream>,
}

impl SocketCancellation {
    /// Install before each TLS/WS/hop handshake via `with_socket_observer`.
    pub fn observe(&self, socket: &TcpStream) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("socket cancellation poisoned"))?;
        if state.cancelled {
            let _ = socket.shutdown(Shutdown::Both);
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection attempt cancelled",
            ));
        }
        state.socket = Some(socket.try_clone()?);
        Ok(())
    }

    /// Borrow an owned clone of the actual latest transport after all redirects.
    /// A latched cancellation cannot hand a new caller a usable socket.
    pub fn latest(&self) -> io::Result<Option<TcpStream>> {
        let state = self.state.lock().map_err(|_| io::Error::other("socket cancellation poisoned"))?;
        if state.cancelled { return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "connection attempt cancelled")); }
        state.socket.as_ref().map(TcpStream::try_clone).transpose()
    }

    /// Retire the handle after the joined handshake watcher has stopped.
    /// This does not reset a latched cancellation.
    pub fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        drop(state.socket.take());
    }

    /// Latch cancellation, including between redirect sockets or during a dial.
    pub fn cancel(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.cancelled = true;
        if let Some(socket) = state.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (remote, _) = listener.accept().unwrap();
        remote
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        (local, remote)
    }

    #[test]
    fn replacement_shutdown_targets_only_latest_owned_socket() {
        let registry = SocketCancellation::default();
        let (old, mut old_peer) = pair();
        registry.observe(&old).unwrap();
        let (new, mut new_peer) = pair();
        registry.observe(&new).unwrap();
        registry.cancel();
        assert!(!matches!(new_peer.read(&mut [0]), Ok(n) if n > 0));
        old_peer.set_nonblocking(true).unwrap();
        assert_eq!(
            old_peer.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            registry.observe(&old).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[test]
    fn cancellation_before_socket_install_is_latched() {
        let registry = SocketCancellation::default();
        registry.cancel();
        let (socket, mut peer) = pair();
        assert_eq!(
            registry.observe(&socket).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(!matches!(peer.read(&mut [0]), Ok(n) if n > 0));
    }
}

#[cfg(test)]
mod latest_tests {
    use super::*;
    #[test]
    fn latest_clone_tracks_redirect_and_is_denied_after_cancellation(){
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let registry=SocketCancellation::default();assert!(registry.latest().unwrap().is_none());
        let first=TcpStream::connect(listener.local_addr().unwrap()).unwrap();let(_a,_)=listener.accept().unwrap();
        registry.observe(&first).unwrap();assert_eq!(registry.latest().unwrap().unwrap().local_addr().unwrap(),first.local_addr().unwrap());
        let last=TcpStream::connect(listener.local_addr().unwrap()).unwrap();let(_b,_)=listener.accept().unwrap();
        registry.observe(&last).unwrap();assert_eq!(registry.latest().unwrap().unwrap().local_addr().unwrap(),last.local_addr().unwrap());
        registry.cancel();assert!(registry.latest().is_err());
    }
}
