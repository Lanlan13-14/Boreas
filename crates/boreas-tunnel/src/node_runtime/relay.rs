//! Dedicated node-v3 blind relay. No E2E credential is accepted by this API.
//! The authority owner must authorize the complete route and supply a current
//! validator; wire destination/path claims alone never authorize forwarding.
use crate::{
    CircuitReject, EstablishedSession, TunnelError, resource::Admission,
    runtime::bounded_link_operation,
};
use boreas_proto::{
    ControlType, Frame, Kind,
    messages::{CircuitAccept, CircuitClose, CircuitOpen, CircuitReset, RelayFragment},
};
use std::{
    net::TcpStream,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayBinding {
    pub destination: crate::PeerIdentity,
    pub hops: u8,
    /// One-based relay position in the complete source-to-destination path.
    pub position: u8,
}
#[derive(Clone, Copy, Debug)]
pub struct RelayCounters {
    pub circuit_id: [u8; 16],
    pub bytes: [u64; 2],
}

pub fn forward(
    sessions: [&mut EstablishedSession; 2],
    sockets: [&TcpStream; 2],
    binding: RelayBinding,
    admission: &Admission,
    deadline: Instant,
    mut current: impl FnMut() -> bool,
) -> Result<RelayCounters, TunnelError> {
    if binding.hops < 2
        || binding.hops > crate::relay::MAX_RELAY_HOPS
        || binding.position == 0
        || binding.position >= binding.hops
        || sessions
            .iter()
            .any(|s| s.security_mode() != boreas_proto::SecurityMode::E2eRequired)
        || sessions[0].local() != sessions[1].local()
        || binding.destination.net_id != sessions[0].local().net_id
        || binding.destination.node_id == sessions[0].local().node_id
    {
        return Err(CircuitReject::WrongDestination.into());
    }
    let _credit = admission.reserve_bytes(2 * boreas_proto::MAX_BODY_LEN as usize)?;
    let check = |current: &mut dyn FnMut() -> bool| {
        if Instant::now() >= deadline {
            return Err(TunnelError::Timeout);
        }
        if !current() {
            return Err(TunnelError::Poisoned);
        }
        Ok(())
    };
    let result = (|| {
        check(&mut current)?;
        let open = bounded_link_operation(sockets[0], deadline, || {
            let frame = sessions[0].recv_frame()?;
            if frame.header.kind != Kind::Control {
                return Err(CircuitReject::UnexpectedFrame.into());
            }
            let open = CircuitOpen::decode(&frame.body)?;
            if open.destination_node_id != binding.destination.node_id
                || open.destination_identity_generation != binding.destination.identity_generation
                || open.path_hops != binding.hops
            {
                return Err(CircuitReject::WrongDestination.into());
            }
            Ok(open)
        })?;
        check(&mut current)?;
        let accepted = bounded_link_operation(sockets[1], deadline, || {
            sessions[1].send_control(ControlType::CircuitOpen, &open.encode()?)?;
            let frame = sessions[1].recv_frame()?;
            if frame.header.kind != Kind::Control {
                return Err(CircuitReject::UnexpectedFrame.into());
            }
            let accept = CircuitAccept::decode(&frame.body)?;
            if accept.circuit_id != open.circuit_id || accept.path_hops != binding.hops {
                return Err(CircuitReject::BadBody.into());
            }
            Ok(accept)
        })?;
        check(&mut current)?;
        bounded_link_operation(sockets[0], deadline, || {
            sessions[0].send_control(ControlType::CircuitAccept, &accepted.encode()?)
        })?;
        let mut offsets = [0u64; 2];
        let mut preferred = 0;
        loop {
            check(&mut current)?;
            let mut fds = sockets.map(|socket| libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            let buffered = sessions.each_ref().map(|s| s.has_buffered_input());
            let wait = if buffered.iter().any(|b| *b) { 0 } else { 10 };
            // SAFETY: two initialized entries borrow the live owned sockets.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, wait) };
            if rc < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.into());
            }
            let Some(side) = [preferred, 1 - preferred]
                .into_iter()
                .find(|i| buffered[*i] || fds[*i].revents != 0)
            else {
                continue;
            };
            preferred = 1 - side;
            let frame = bounded_link_operation(
                sockets[side],
                deadline.min(Instant::now() + Duration::from_secs(5)),
                || sessions[side].recv_frame(),
            )?;
            check(&mut current)?;
            let outgoing = forward_frame(frame, open.circuit_id, binding, side, &mut offsets)?;
            let closed = outgoing.header.kind == Kind::Control;
            bounded_link_operation(
                sockets[1 - side],
                deadline.min(Instant::now() + Duration::from_secs(5)),
                || sessions[1 - side].send_frame(outgoing.header.kind, &outgoing.body),
            )?;
            if closed {
                return Ok(RelayCounters {
                    circuit_id: open.circuit_id,
                    bytes: offsets,
                });
            }
        }
    })();
    for socket in sockets {
        let _ = socket.shutdown(std::net::Shutdown::Both);
    }
    result
}

fn forward_frame(
    mut frame: Frame,
    id: [u8; 16],
    route: RelayBinding,
    side: usize,
    offsets: &mut [u64; 2],
) -> Result<Frame, TunnelError> {
    match frame.header.kind {
        Kind::RelayCircuit => {
            let fragment = RelayFragment::decode_ref(&frame.body)?;
            if fragment.circuit_id != id {
                return Err(CircuitReject::UnknownCircuit.into());
            }
            if usize::from(fragment.direction) != side {
                return Err(CircuitReject::DirectionMismatch.into());
            }
            let traversed = if side == 0 {
                route.position - 1
            } else {
                route.hops - route.position - 1
            };
            let remaining = route.hops - traversed;
            if remaining <= 1 || fragment.hops_remaining != remaining {
                return Err(CircuitReject::HopsMismatch.into());
            }
            if fragment.payload.is_empty() || fragment.byte_offset != offsets[side] {
                return Err(CircuitReject::OffsetMismatch.into());
            }
            offsets[side] = offsets[side]
                .checked_add(fragment.payload.len() as u64)
                .ok_or(CircuitReject::OffsetMismatch)?;
            frame.body[boreas_proto::messages::RELAY_FRAGMENT_FIXED_LEN - 1] = remaining - 1;
        }
        Kind::Control => {
            let closing = match frame.body.first().copied() {
                Some(v) if v == ControlType::CircuitClose as u8 && side == 0 => {
                    CircuitClose::decode(&frame.body)?.circuit_id
                }
                Some(v) if v == ControlType::CircuitReset as u8 => {
                    CircuitReset::decode(&frame.body)?.circuit_id
                }
                _ => return Err(CircuitReject::UnexpectedFrame.into()),
            };
            if closing != id {
                return Err(CircuitReject::UnknownCircuit.into());
            }
        }
        Kind::HopIpBatch => return Err(CircuitReject::UnexpectedFrame.into()),
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn route() -> RelayBinding {
        RelayBinding {
            destination: crate::PeerIdentity::legacy_default(
                [1; 16],
                0x0202,
                1,
                boreas_crypto::NodeRole::Edge,
            ),
            hops: 3,
            position: 1,
        }
    }
    fn fragment(side: u8, remaining: u8, offset: u64) -> Frame {
        let body = RelayFragment {
            circuit_id: [7; 16],
            direction: side,
            hops_remaining: remaining,
            byte_offset: offset,
            payload: vec![9; 32],
        }
        .encode()
        .unwrap();
        Frame {
            header: boreas_proto::AppHeader {
                proto_major: boreas_proto::PROTO_MAJOR,
                kind: Kind::RelayCircuit,
                flags: 0,
                body_len: body.len() as u32,
            },
            body,
        }
    }
    #[test]
    fn blind_relay_preserves_ciphertext_and_checks_every_fragment_boundary() {
        let mut offsets = [0; 2];
        let output = forward_frame(fragment(0, 3, 0), [7; 16], route(), 0, &mut offsets).unwrap();
        let decoded = RelayFragment::decode_ref(&output.body).unwrap();
        assert_eq!(decoded.payload, &[9; 32]);
        assert_eq!(decoded.hops_remaining, 2);
        assert_eq!(offsets, [32, 0]);
        for (frame, side) in [
            (fragment(0, 3, 0), 0),
            (fragment(1, 3, 32), 0),
            (fragment(0, 2, 32), 0),
            (fragment(1, 1, 0), 1),
        ] {
            assert!(forward_frame(frame, [7; 16], route(), side, &mut offsets).is_err());
        }
        assert!(forward_frame(fragment(0, 3, 32), [8; 16], route(), 0, &mut offsets).is_err());
        let before = offsets;
        let mut overflow = fragment(0, 3, 32);
        overflow.body[17..25].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(forward_frame(overflow, [7; 16], route(), 0, &mut offsets).is_err());
        assert_eq!(offsets, before);
    }
    #[test]
    fn unrecognized_control_or_hop_plaintext_never_crosses_blind_relay() {
        for kind in [Kind::Control, Kind::HopIpBatch] {
            let frame = Frame {
                header: boreas_proto::AppHeader {
                    proto_major: boreas_proto::PROTO_MAJOR,
                    kind,
                    flags: 0,
                    body_len: 1,
                },
                body: vec![ControlType::NodeControl as u8],
            };
            assert!(forward_frame(frame, [7; 16], route(), 0, &mut [0; 2]).is_err());
        }
    }
}
