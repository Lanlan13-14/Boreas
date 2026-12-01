//! Public signed-object recovery, deliberately separate from authenticated
//! directory and business listeners. It never changes trust or grants a hop.
//! A stale node can retrieve public roots/policy/status without first needing
//! a fresh status snapshot; all original signatures and durable anti-replay
//! gates are still required before reopening authenticated operations.
use super::control_wire::{self, Operation, RawObject};
use crate::{TunnelError, runtime::bounded_link_operation};
use std::{net::TcpStream, time::Instant};
pub mod server;
pub mod sync;

pub fn fetch(socket: &TcpStream, deadline: Instant) -> Result<Vec<RawObject>, TunnelError> {
    bounded_link_operation(socket, deadline, || {
        let mut io = socket;
        control_wire::write_open(&mut io, Operation::Recovery)?;
        control_wire::write_objects(&mut io, Operation::Recovery, &[])?;
        if control_wire::read_open(&mut io)? != Operation::Recovery {
            return Err(TunnelError::Poisoned);
        }
        Ok(control_wire::read_objects(&mut io, Operation::Recovery)?)
    })
}

/// Only public original objects may be offered. The handler cannot see a
/// member list, lease request, route proposal, identity key or user payload.
pub fn serve(
    socket: &TcpStream,
    deadline: Instant,
    public_originals: &[RawObject],
) -> Result<(), TunnelError> {
    bounded_link_operation(socket, deadline, || {
        let mut io = socket;
        if control_wire::read_open(&mut io)? != Operation::Recovery {
            return Err(TunnelError::Poisoned);
        }
        if !control_wire::read_objects(&mut io, Operation::Recovery)?.is_empty() {
            return Err(TunnelError::Poisoned);
        }
        control_wire::write_open(&mut io, Operation::Recovery)?;
        control_wire::write_objects(&mut io, Operation::Recovery, public_originals)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::super::control_wire::ObjectKind;
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };
    #[test]
    fn recovery_public_originals_round_trip_without_status_or_business_authority() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let originals = vec![RawObject {
            kind: ObjectKind::Status,
            bytes: vec![1; 8192],
        }];
        let expected = originals.clone();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            serve(&tcp, Instant::now() + Duration::from_secs(2), &originals).unwrap();
        });
        let tcp = TcpStream::connect(address).unwrap();
        assert_eq!(
            fetch(&tcp, Instant::now() + Duration::from_secs(2)).unwrap(),
            expected
        );
        server.join().unwrap();
    }
    #[test]
    fn recovery_rejects_member_enumeration_before_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            assert_eq!(
                serve(&tcp, Instant::now() + Duration::from_secs(2), &[]),
                Err(TunnelError::Poisoned)
            );
        });
        let mut tcp = TcpStream::connect(address).unwrap();
        control_wire::write_open(&mut tcp, Operation::Directory).unwrap();
        server.join().unwrap();
    }
    #[test]
    fn recovery_slow_request_has_hard_absolute_cutoff() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let start = Instant::now();
            assert_eq!(
                serve(&tcp, start + Duration::from_millis(40), &[]),
                Err(TunnelError::Timeout)
            );
            assert!(start.elapsed() < Duration::from_secs(1));
        });
        let mut tcp = TcpStream::connect(address).unwrap();
        tcp.write_all(b"B").unwrap();
        server.join().unwrap();
        let mut byte = [0];
        assert_eq!(tcp.read(&mut byte).unwrap(), 0);
    }
}
