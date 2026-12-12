//! Persistent, bounded TCP ingress for authenticated Next session owners.
//!
//! Acceptance is not authentication or admission. The caller must retain the
//! permit for the entire connection lifetime, enforce handshake deadlines and
//! fence subsequent operations with the live authority owner. No node startup
//! or reconciliation state is inferred from an accepted socket.

use std::{
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Global count includes handshaking and established connections. The permit
/// cannot be cloned and releases capacity exactly once on drop.
pub struct ConnectionPermit {
    count: Arc<AtomicUsize>,
}
impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct Accepted {
    pub listener_index: usize,
    pub peer: SocketAddr,
    stream: TcpStream,
    permit: ConnectionPermit,
}
impl Accepted {
    /// The caller must keep both parts together with the session; dropping the
    /// socket alone must not release admission capacity.
    pub fn into_parts(self) -> (TcpStream, ConnectionPermit) {
        (self.stream, self.permit)
    }
}

pub struct BoundedIngress {
    listeners: Vec<TcpListener>,
    count: Arc<AtomicUsize>,
    limit: usize,
    next: usize,
}
impl BoundedIngress {
    pub const MAX_LISTENERS: usize = 64;
    pub const MAX_CONNECTIONS: usize = 4096;

    /// Bind all addresses before returning; a partial bind failure drops all
    /// previously bound listeners. No capacity is admitted above `limit`.
    pub fn bind(addresses: &[SocketAddr], limit: usize) -> io::Result<Self> {
        if addresses.is_empty()
            || addresses.len() > Self::MAX_LISTENERS
            || limit == 0
            || limit > Self::MAX_CONNECTIONS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ingress bounds",
            ));
        }
        let mut listeners = Vec::with_capacity(addresses.len());
        for address in addresses {
            let listener = TcpListener::bind(address)?;
            listener.set_nonblocking(true)?;
            listeners.push(listener);
        }
        Ok(Self {
            listeners,
            count: Arc::new(AtomicUsize::new(0)),
            limit,
            next: 0,
        })
    }
    pub fn local_addr(&self, index: usize) -> io::Result<SocketAddr> {
        self.listeners
            .get(index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid listener"))?
            .local_addr()
    }
    pub fn active(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
    /// Accept at most one connection per turn, rotating across listeners. At
    /// capacity no socket is accepted. The caller owns all subsequent deadlines.
    pub fn poll_accept(&mut self) -> io::Result<Option<Accepted>> {
        if self.active() >= self.limit {
            return Ok(None);
        }
        for offset in 0..self.listeners.len() {
            let index = (self.next + offset) % self.listeners.len();
            match self.listeners[index].accept() {
                Ok((stream, peer)) => {
                    self.next = (index + 1) % self.listeners.len();
                    if let Err(error) = stream.set_nonblocking(false) {
                        // Do not consume a permit unless the complete accepted
                        // session can be configured successfully.
                        return Err(error);
                    }
                    self.count.fetch_add(1, Ordering::AcqRel);
                    return Ok(Some(Accepted {
                        listener_index: index,
                        peer,
                        stream,
                        permit: ConnectionPermit {
                            count: self.count.clone(),
                        },
                    }));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn accept(ingress: &mut BoundedIngress) -> Accepted {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(value) = ingress.poll_accept().unwrap() {
                return value;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }

    #[test]
    fn capacity_is_retained_until_the_permit_is_dropped() {
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut ingress = BoundedIngress::bind(&[addr], 2).unwrap();
        let addr = ingress.local_addr(0).unwrap();
        let _a = TcpStream::connect(addr).unwrap();
        let a = accept(&mut ingress);
        let _b = TcpStream::connect(addr).unwrap();
        let b = accept(&mut ingress);
        assert_eq!(ingress.active(), 2);
        let _c = TcpStream::connect(addr).unwrap();
        assert!(ingress.poll_accept().unwrap().is_none());
        let (socket, permit) = a.into_parts();
        drop(socket);
        assert_eq!(ingress.active(), 2);
        drop(permit);
        let c = accept(&mut ingress);
        assert_eq!(ingress.active(), 2);
        drop(b);
        drop(c);
        assert_eq!(ingress.active(), 0);
    }

    #[test]
    fn rotates_listeners_and_rejects_invalid_bounds() {
        let addr = "127.0.0.1:0".parse().unwrap();
        assert!(BoundedIngress::bind(&[], 1).is_err());
        assert!(BoundedIngress::bind(&[addr], 0).is_err());
        assert!(BoundedIngress::bind(&[addr], 4097).is_err());
        assert!(ingress_bound_error(&vec![addr; 65]));
        let mut ingress = BoundedIngress::bind(&[addr, addr], 3).unwrap();
        let _a = TcpStream::connect(ingress.local_addr(0).unwrap()).unwrap();
        let _b = TcpStream::connect(ingress.local_addr(1).unwrap()).unwrap();
        let a = accept(&mut ingress);
        let b = accept(&mut ingress);
        assert_eq!((a.listener_index, b.listener_index), (0, 1));
        assert!(ingress.local_addr(2).is_err());
    }

    fn ingress_bound_error(addresses: &[SocketAddr]) -> bool {
        BoundedIngress::bind(addresses, 1).is_err()
    }
}
