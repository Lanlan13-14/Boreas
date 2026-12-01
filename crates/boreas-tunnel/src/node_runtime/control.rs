//! Dedicated authenticated control transaction over a real established hop.
//! Every transaction owns its connection. Failed, truncated, cancelled and
//! late exchanges are discarded; there is no partial-request retry or replay.
use super::control_wire::{self, Operation, RawObject};
use crate::{
    CircuitReject, TunnelError, runtime::bounded_link_operation, session::EstablishedSession,
};
use boreas_proto::{
    ControlType, Kind,
    node_control::{Fragment, MAX_FRAGMENT, MAX_TRANSACTION, Phase},
};
use std::{io::Cursor, net::TcpStream, time::Instant};

fn invalid() -> TunnelError {
    TunnelError::Circuit(CircuitReject::BadBody)
}

fn encode(operation: Operation, objects: &[RawObject]) -> Result<Vec<u8>, TunnelError> {
    let mut payload = Vec::new();
    control_wire::write_open(&mut payload, operation)?;
    control_wire::write_objects(&mut payload, operation, objects)?;
    if payload.len() > MAX_TRANSACTION {
        return Err(invalid());
    }
    Ok(payload)
}
fn decode(operation: Operation, payload: Vec<u8>) -> Result<Vec<RawObject>, TunnelError> {
    let mut reader = Cursor::new(payload);
    if control_wire::read_open(&mut reader)? != operation {
        return Err(invalid());
    }
    let objects = control_wire::read_objects(&mut reader, operation)?;
    if reader.position() as usize != reader.get_ref().len() {
        return Err(invalid());
    }
    Ok(objects)
}
fn send(
    session: &mut EstablishedSession,
    operation: Operation,
    phase: Phase,
    objects: &[RawObject],
) -> Result<(), TunnelError> {
    let payload = encode(operation, objects)?;
    let chunks = payload.chunks(MAX_FRAGMENT);
    let count = chunks.len();
    for (index, bytes) in chunks.enumerate() {
        let fragment = Fragment {
            operation: operation as u8,
            phase,
            index: u16::try_from(index).map_err(|_| invalid())?,
            last: index + 1 == count,
            payload: bytes.to_vec(),
        };
        session.send_control(ControlType::NodeControl, &fragment.encode()?)?;
    }
    Ok(())
}
fn receive(
    session: &mut EstablishedSession,
    expected: Option<Operation>,
    phase: Phase,
) -> Result<(Operation, Vec<RawObject>), TunnelError> {
    let mut bytes = Vec::new();
    let mut operation = expected;
    let mut index = 0u16;
    loop {
        let frame = session.recv_frame()?;
        if frame.header.kind != Kind::Control {
            return Err(invalid());
        }
        let fragment = Fragment::decode(&frame.body)?;
        let actual = Operation::try_from(fragment.operation)?;
        if fragment.phase != phase
            || fragment.index != index
            || operation.is_some_and(|value| value != actual)
        {
            return Err(invalid());
        }
        operation = Some(actual);
        let length = bytes
            .len()
            .checked_add(fragment.payload.len())
            .ok_or_else(invalid)?;
        if length > MAX_TRANSACTION {
            return Err(invalid());
        }
        bytes.extend_from_slice(&fragment.payload);
        if fragment.last {
            return decode(actual, bytes).map(|objects| (actual, objects));
        }
        index = index.checked_add(1).ok_or_else(invalid)?;
    }
}

/// The caller supplies an already-current authenticated session and its actual
/// final socket after redirect. This API does not synthesize peer identities.
pub fn exchange(
    session: &mut EstablishedSession,
    socket: &TcpStream,
    deadline: Instant,
    operation: Operation,
    objects: &[RawObject],
    current: impl Fn() -> bool,
) -> Result<Vec<RawObject>, TunnelError> {
    bounded_link_operation(socket, deadline, || {
        if !current() {
            return Err(TunnelError::Poisoned);
        }
        send(session, operation, Phase::Request, objects)?;
        let (_, response) = receive(session, Some(operation), Phase::Response)?;
        if !current() {
            return Err(TunnelError::Poisoned);
        }
        Ok(response)
    })
}

/// Handler must verify and durably commit each original before responding or
/// publishing a current authorization view. A handler cannot bypass codec caps.
pub fn serve_once(
    session: &mut EstablishedSession,
    socket: &TcpStream,
    deadline: Instant,
    current: impl Fn() -> bool,
    handle: impl FnOnce(Operation, Vec<RawObject>) -> Result<Vec<RawObject>, TunnelError>,
) -> Result<Operation, TunnelError> {
    bounded_link_operation(socket, deadline, || {
        if !current() {
            return Err(TunnelError::Poisoned);
        }
        let (operation, objects) = receive(session, None, Phase::Request)?;
        if !current() {
            return Err(TunnelError::Poisoned);
        }
        let response = handle(operation, objects)?;
        if !current() {
            return Err(TunnelError::Poisoned);
        }
        send(session, operation, Phase::Response, &response)?;
        Ok(operation)
    })
}
