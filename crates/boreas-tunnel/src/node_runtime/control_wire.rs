//! Length-bounded v3 control records. This codec authenticates nothing: only
//! verifiers accepting the original signed bytes may publish authority.

use std::io::{self, Read, Write};

pub const MAGIC: &[u8; 8] = b"BOREAS3\0";
pub const MAX_OBJECT_BYTES: usize = 16 * 1024;
pub const MAX_OBJECTS_PER_EXCHANGE: usize = 64;
pub const MAX_EXCHANGE_BYTES: usize = 256 * 1024;
const HEADER: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Operation {
    /// Public signed roots/policy/status only. No lease, member enumeration,
    /// handshake authorization or business capability is conveyed by recovery.
    Recovery = 1,
    Directory = 2,
    Attachment = 3,
    ReceiveLane = 4,
    Circuit = 5,
}
impl TryFrom<u8> for Operation {
    type Error = io::Error;
    fn try_from(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Recovery),
            2 => Ok(Self::Directory),
            3 => Ok(Self::Attachment),
            4 => Ok(Self::ReceiveLane),
            5 => Ok(Self::Circuit),
            _ => Err(invalid("unknown v3 operation")),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ObjectKind {
    Roots = 1,
    Policy = 2,
    Status = 3,
    Identity = 4,
    Membership = 5,
    Endpoint = 6,
    Lsa = 7,
    Attachment = 8,
    IdentityRevocation = 9,
    CoreRevocation = 10,
}
impl TryFrom<u8> for ObjectKind {
    type Error = io::Error;
    fn try_from(value: u8) -> io::Result<Self> {
        match value {
            1 => Ok(Self::Roots),
            2 => Ok(Self::Policy),
            3 => Ok(Self::Status),
            4 => Ok(Self::Identity),
            5 => Ok(Self::Membership),
            6 => Ok(Self::Endpoint),
            7 => Ok(Self::Lsa),
            8 => Ok(Self::Attachment),
            9 => Ok(Self::IdentityRevocation),
            10 => Ok(Self::CoreRevocation),
            _ => Err(invalid("unknown v3 object kind")),
        }
    }
}
fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub fn write_open(writer: &mut impl Write, operation: Operation) -> io::Result<()> {
    let mut header = [0u8; HEADER];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    header[8] = operation as u8;
    writer.write_all(&header)?;
    writer.flush()
}
pub fn read_open(reader: &mut impl Read) -> io::Result<Operation> {
    let mut header = [0u8; HEADER];
    reader.read_exact(&mut header)?;
    if &header[..MAGIC.len()] != MAGIC || header[9..] != [0, 0, 0] {
        return Err(invalid("invalid v3 control header"));
    }
    Operation::try_from(header[8])
}

/// Recovery deliberately excludes identity/directory/attachment material. Its
/// recipient already pins the network root independently. Even these allowed
/// originals must be checked for grant/time/replay/durable commit before use.
pub fn permitted(operation: Operation, kind: ObjectKind) -> bool {
    operation != Operation::Recovery
        || matches!(
            kind,
            ObjectKind::Roots | ObjectKind::Policy | ObjectKind::Status
        )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawObject {
    pub kind: ObjectKind,
    pub bytes: Vec<u8>,
}

/// The sender is bounded before its first write; no partial over-limit offer is
/// emitted. EOF/truncation is never interpreted as end-of-directory.
pub fn write_objects(
    writer: &mut impl Write,
    operation: Operation,
    objects: &[RawObject],
) -> io::Result<()> {
    if objects.len() > MAX_OBJECTS_PER_EXCHANGE {
        return Err(invalid("too many v3 control objects"));
    }
    let mut total = 0usize;
    for object in objects {
        if object.bytes.is_empty()
            || object.bytes.len() > MAX_OBJECT_BYTES
            || !permitted(operation, object.kind)
        {
            return Err(invalid("v3 control object denied"));
        }
        total = total
            .checked_add(object.bytes.len())
            .ok_or_else(|| invalid("v3 exchange overflow"))?;
        if total > MAX_EXCHANGE_BYTES {
            return Err(invalid("v3 exchange too large"));
        }
    }
    writer.write_all(&(objects.len() as u16).to_be_bytes())?;
    for object in objects {
        writer.write_all(&[object.kind as u8])?;
        writer.write_all(&(object.bytes.len() as u32).to_be_bytes())?;
        writer.write_all(&object.bytes)?;
    }
    writer.flush()
}

pub fn read_objects(reader: &mut impl Read, operation: Operation) -> io::Result<Vec<RawObject>> {
    let mut count = [0u8; 2];
    reader.read_exact(&mut count)?;
    let count = usize::from(u16::from_be_bytes(count));
    if count > MAX_OBJECTS_PER_EXCHANGE {
        return Err(invalid("too many v3 control objects"));
    }
    let mut total = 0usize;
    let mut objects = Vec::with_capacity(count);
    for _ in 0..count {
        let mut header = [0u8; 5];
        reader.read_exact(&mut header)?;
        let kind = ObjectKind::try_from(header[0])?;
        let length = usize::try_from(u32::from_be_bytes(
            header[1..]
                .try_into()
                .map_err(|_| invalid("invalid object header"))?,
        ))
        .map_err(|_| invalid("v3 object size overflow"))?;
        if length == 0 || length > MAX_OBJECT_BYTES || !permitted(operation, kind) {
            return Err(invalid("v3 control object denied"));
        }
        total = total
            .checked_add(length)
            .ok_or_else(|| invalid("v3 exchange overflow"))?;
        if total > MAX_EXCHANGE_BYTES {
            return Err(invalid("v3 exchange too large"));
        }
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes)?;
        objects.push(RawObject { kind, bytes });
    }
    Ok(objects)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn exact_originals_round_trip_and_every_truncation_fails() {
        let objects = vec![
            RawObject {
                kind: ObjectKind::Endpoint,
                bytes: vec![3, 4, 5],
            },
            RawObject {
                kind: ObjectKind::Identity,
                bytes: vec![9; 4096],
            },
        ];
        let mut wire = Vec::new();
        write_open(&mut wire, Operation::Directory).unwrap();
        write_objects(&mut wire, Operation::Directory, &objects).unwrap();
        let mut reader = Cursor::new(&wire);
        assert_eq!(read_open(&mut reader).unwrap(), Operation::Directory);
        assert_eq!(
            read_objects(&mut reader, Operation::Directory).unwrap(),
            objects
        );
        for n in 0..wire.len() {
            let mut reader = Cursor::new(&wire[..n]);
            let result =
                read_open(&mut reader).and_then(|operation| read_objects(&mut reader, operation));
            assert!(result.is_err(), "truncation at {n}");
        }
    }
    #[test]
    fn recovery_cannot_enumerate_members_or_issue_leases() {
        for kind in [
            ObjectKind::Identity,
            ObjectKind::Membership,
            ObjectKind::Endpoint,
            ObjectKind::Lsa,
            ObjectKind::Attachment,
            ObjectKind::IdentityRevocation,
            ObjectKind::CoreRevocation,
        ] {
            let mut wire = Vec::new();
            assert!(
                write_objects(
                    &mut wire,
                    Operation::Recovery,
                    &[RawObject {
                        kind,
                        bytes: vec![1]
                    }]
                )
                .is_err()
            );
            assert!(wire.is_empty());
            let mut malicious = vec![0, 1, kind as u8, 0, 0, 0, 1, 1];
            assert!(read_objects(&mut Cursor::new(&mut malicious), Operation::Recovery).is_err());
        }
    }
    #[test]
    fn huge_lengths_counts_and_invalid_headers_are_rejected_before_allocation() {
        assert!(read_objects(&mut Cursor::new([255, 255]), Operation::Directory).is_err());
        assert!(
            read_objects(
                &mut Cursor::new([0, 1, 4, 255, 255, 255, 255]),
                Operation::Directory
            )
            .is_err()
        );
        let mut header = Vec::new();
        write_open(&mut header, Operation::Directory).unwrap();
        header[11] = 1;
        assert!(read_open(&mut Cursor::new(header)).is_err());
        assert!(
            write_objects(
                &mut Vec::new(),
                Operation::Directory,
                &[RawObject {
                    kind: ObjectKind::Identity,
                    bytes: vec![]
                }]
            )
            .is_err()
        );
    }
    #[test]
    fn whole_exchange_budget_is_checked_on_both_sides() {
        let objects = vec![
            RawObject {
                kind: ObjectKind::Status,
                bytes: vec![1; MAX_OBJECT_BYTES]
            };
            17
        ];
        let mut writer = Vec::new();
        assert!(write_objects(&mut writer, Operation::Directory, &objects).is_err());
        assert!(writer.is_empty());
        let mut wire = Vec::new();
        wire.extend_from_slice(&17u16.to_be_bytes());
        for object in objects {
            wire.push(object.kind as u8);
            wire.extend_from_slice(&(object.bytes.len() as u32).to_be_bytes());
            wire.extend_from_slice(&object.bytes);
        }
        assert!(read_objects(&mut Cursor::new(wire), Operation::Directory).is_err());
    }
}
