//! Experimental bounded ADDRESS messages, carried inside an authenticated
//! ADDRESS stream, not a replacement for stream framing or authorization.
//! The framing carries no signatures or authority; the caller authenticates
//! every operation against the current channel and exact attachment. Message
//! boundaries/length-prefix assembly and transaction dispatch belong to the
//! runtime. This candidate format is not a frozen interoperable wire registry.

const MAGIC: &[u8; 4] = b"BADD";
pub const MAX_MESSAGE: usize = 4096;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Allocate {
        nonce: [u8; 16],
    },
    Assign {
        certificate: Vec<u8>,
    },
    Ack {
        lease: [u8; 16],
        epoch: u64,
        session: [u8; 16],
        address: [u8; 4],
        correlation: [u8; 16],
    },
    Renew {
        lease: [u8; 16],
        epoch: u64,
        session: [u8; 16],
        address: [u8; 4],
    },
    Release {
        lease: [u8; 16],
        epoch: u64,
        session: [u8; 16],
        address: [u8; 4],
    },
}
impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut b = MAGIC.to_vec();
        b.push(1);
        match self {
            Self::Allocate { nonce } => {
                if *nonce == [0; 16] {
                    return Err(Error);
                }
                b.push(1);
                b.extend_from_slice(nonce);
            }
            Self::Assign { certificate } => {
                if certificate.is_empty() || certificate.len() > MAX_MESSAGE - 8 {
                    return Err(Error);
                }
                b.push(2);
                b.extend_from_slice(&(certificate.len() as u16).to_be_bytes());
                b.extend_from_slice(certificate);
            }
            Self::Ack {
                lease,
                epoch,
                session,
                address,
                correlation,
            } => {
                if *correlation == [0; 16] {
                    return Err(Error);
                }
                b.push(3);
                binding(&mut b, lease, *epoch, session, address)?;
                b.extend_from_slice(correlation);
            }
            Self::Renew {
                lease,
                epoch,
                session,
                address,
            } => {
                b.push(4);
                binding(&mut b, lease, *epoch, session, address)?;
            }
            Self::Release {
                lease,
                epoch,
                session,
                address,
            } => {
                b.push(5);
                binding(&mut b, lease, *epoch, session, address)?;
            }
        }
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() < 6 || raw.len() > MAX_MESSAGE || &raw[..4] != MAGIC || raw[4] != 1 {
            return Err(Error);
        }
        let fixed = |offset: usize| -> Result<[u8; 16], Error> {
            raw.get(offset..offset + 16)
                .ok_or(Error)?
                .try_into()
                .map_err(|_| Error)
        };
        let value = match raw[5] {
            1 if raw.len() == 22 => Self::Allocate { nonce: fixed(6)? },
            2 if raw.len() >= 9 => {
                let len = u16::from_be_bytes(raw[6..8].try_into().map_err(|_| Error)?) as usize;
                if len != raw.len() - 8 {
                    return Err(Error);
                }
                Self::Assign {
                    certificate: raw[8..].to_vec(),
                }
            }
            tag @ (3..=5) if raw.len() == if tag == 3 { 66 } else { 50 } => {
                let lease = fixed(6)?;
                let epoch = u64::from_be_bytes(raw[22..30].try_into().map_err(|_| Error)?);
                let session = fixed(30)?;
                let address = raw[46..50].try_into().map_err(|_| Error)?;
                match tag {
                    3 => Self::Ack {
                        lease,
                        epoch,
                        session,
                        address,
                        correlation: fixed(50)?,
                    },
                    4 => Self::Renew {
                        lease,
                        epoch,
                        session,
                        address,
                    },
                    _ => Self::Release {
                        lease,
                        epoch,
                        session,
                        address,
                    },
                }
            }
            _ => return Err(Error),
        };
        if value.encode()? != raw {
            return Err(Error);
        }
        Ok(value)
    }
}
fn binding(
    b: &mut Vec<u8>,
    lease: &[u8; 16],
    epoch: u64,
    session: &[u8; 16],
    address: &[u8; 4],
) -> Result<(), Error> {
    if *lease == [0; 16] || *session == [0; 16] || epoch == 0 || *address == [0; 4] {
        return Err(Error);
    }
    b.extend_from_slice(lease);
    b.extend_from_slice(&epoch.to_be_bytes());
    b.extend_from_slice(session);
    b.extend_from_slice(address);
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_exact_roundtrip_and_reject_noncanonical() {
        let cases = [
            Message::Allocate { nonce: [1; 16] },
            Message::Assign {
                certificate: vec![2; 3400],
            },
            Message::Ack {
                lease: [1; 16],
                epoch: 1,
                session: [2; 16],
                address: [10, 1, 1, 1],
                correlation: [3; 16],
            },
            Message::Renew {
                lease: [1; 16],
                epoch: 2,
                session: [2; 16],
                address: [10, 1, 1, 1],
            },
            Message::Release {
                lease: [1; 16],
                epoch: 2,
                session: [2; 16],
                address: [10, 1, 1, 1],
            },
        ];
        for case in cases {
            let b = case.encode().unwrap();
            assert_eq!(Message::decode(&b).unwrap(), case);
            for n in 0..b.len() {
                assert!(Message::decode(&b[..n]).is_err());
            }
            let mut extra = b;
            extra.push(0);
            assert!(Message::decode(&extra).is_err());
        }
        assert!(Message::Allocate { nonce: [0; 16] }.encode().is_err());
        assert!(
            Message::Ack {
                lease: [1; 16],
                epoch: 1,
                session: [2; 16],
                address: [10, 1, 1, 1],
                correlation: [0; 16],
            }
            .encode()
            .is_err()
        );
        assert!(
            Message::Assign {
                certificate: vec![1; MAX_MESSAGE]
            }
            .encode()
            .is_err()
        );
    }
}
