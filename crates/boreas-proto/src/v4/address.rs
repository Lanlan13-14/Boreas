//! Experimental bounded ADDRESS messages, carried inside an authenticated
//! ADDRESS stream, not a replacement for stream framing or authorization.
//! The framing carries no signatures or authority; the caller authenticates
//! every operation against the current channel and exact attachment. Message
//! boundaries/length-prefix assembly and transaction dispatch belong to the
//! runtime. This candidate format is not a frozen interoperable wire registry.

const MAGIC: &[u8; 4] = b"BADD";
/// Address frame version byte (offset 4). v1 frames are rejected.
pub const FRAME_VERSION: u8 = 2;
/// Message tag for the v2 ML-DSA-65-only SignedAck. The v1 SignedAck tag (7,
/// dual-signed with a 64-byte Ed25519 segment) is rejected, never parsed.
pub const SIGNED_ACK_TAG_V2: u8 = 9;
/// SignedAck bytes outside the variable-length body: header and binding
/// (66) plus the ML-DSA-65 signature (v2; the v1 64-byte Ed25519 segment
/// is rejected, never fallen back to).
const SIGNED_ACK_SIGNATURES: usize = crate::v4_device_lease_ack::PQ_SIGNATURE_LEN;
const SIGNED_ACK_FIXED: usize = 66 + SIGNED_ACK_SIGNATURES;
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
    /// Legacy unsigned ACK is retained for codec compatibility. The secure
    /// dispatch entry points reject it; it can never activate a lease.
    Ack {
        lease: [u8; 16],
        epoch: u64,
        session: [u8; 16],
        address: [u8; 4],
        correlation: [u8; 16],
    },
    /// Channel-authenticated result, emitted only after durable ACTIVE commit.
    AckResult {
        lease: [u8; 16], epoch: u64, session: [u8; 16], address: [u8; 4],
        correlation: [u8; 16], certificate_hash: [u8; 32], expires: u64,
    },
    /// Candidate ML-DSA-65-signed device ACK (v2) with independently decodable TBS.
    SignedAck {
        lease: [u8; 16], epoch: u64, session: [u8; 16], address: [u8; 4],
        correlation: [u8; 16], tbs: Vec<u8>, mldsa65: Vec<u8>,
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
    /// Authenticated success response, emitted only after the Core has durably
    /// quarantined the exact released lease. It is not proof that cleanup is done.
    ReleaseResult {
        lease: [u8; 16],
        epoch: u64,
        session: [u8; 16],
        address: [u8; 4],
    },
}
impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut b = MAGIC.to_vec();
        b.push(FRAME_VERSION);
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
            Self::AckResult { lease, epoch, session, address, correlation,
                certificate_hash, expires } => {
                if *correlation == [0; 16] || *certificate_hash == [0; 32] || *expires == 0 {
                    return Err(Error);
                }
                b.push(6);
                binding(&mut b, lease, *epoch, session, address)?;
                b.extend_from_slice(correlation);
                b.extend_from_slice(certificate_hash);
                b.extend_from_slice(&expires.to_be_bytes());
            }
            Self::SignedAck { lease, epoch, session, address, correlation,
                tbs, mldsa65 } => {
                if *correlation == [0; 16]
                    || !(crate::v4_device_lease_ack::TBS_MIN_LEN
                        ..=crate::v4_device_lease_ack::TBS_MAX_LEN)
                        .contains(&tbs.len())
                    || mldsa65.len() != crate::v4_device_lease_ack::PQ_SIGNATURE_LEN
                { return Err(Error); }
                // Decode now, rather than deferring an alternate body encoding
                // until after a live-authority or persistence operation.
                crate::v4_device_lease_ack::AckBody::decode(tbs).map_err(|_| Error)?;
                b.push(SIGNED_ACK_TAG_V2);
                binding(&mut b, lease, *epoch, session, address)?;
                b.extend_from_slice(correlation);
                b.extend_from_slice(tbs);
                b.extend_from_slice(mldsa65);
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
            Self::Release { lease, epoch, session, address }
            | Self::ReleaseResult { lease, epoch, session, address } => {
                b.push(if matches!(self, Self::Release { .. }) { 5 } else { 8 });
                binding(&mut b, lease, *epoch, session, address)?;
            }
        }
        Ok(b)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() < 6 || raw.len() > MAX_MESSAGE || &raw[..4] != MAGIC || raw[4] != FRAME_VERSION {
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
            6 if raw.len() == 106 => Self::AckResult {
                lease: fixed(6)?,
                epoch: u64::from_be_bytes(raw[22..30].try_into().map_err(|_| Error)?),
                session: fixed(30)?, address: raw[46..50].try_into().map_err(|_| Error)?,
                correlation: fixed(50)?, certificate_hash: raw[66..98].try_into().map_err(|_| Error)?,
                expires: u64::from_be_bytes(raw[98..106].try_into().map_err(|_| Error)?),
            },
            // Fixed fields, then the canonical body, then the fixed-size
            // ML-DSA-65 signature: the body length follows from the total length.
            SIGNED_ACK_TAG_V2 if (SIGNED_ACK_FIXED + crate::v4_device_lease_ack::TBS_MIN_LEN
                ..=SIGNED_ACK_FIXED + crate::v4_device_lease_ack::TBS_MAX_LEN)
                .contains(&raw.len()) =>
            {
                let tbs_end = raw.len() - SIGNED_ACK_SIGNATURES;
                let body = crate::v4_device_lease_ack::AckBody::decode(&raw[66..tbs_end])
                    .map_err(|_| Error)?;
                let lease = fixed(6)?;
                let epoch = u64::from_be_bytes(raw[22..30].try_into().map_err(|_| Error)?);
                let session = fixed(30)?;
                let address = raw[46..50].try_into().map_err(|_| Error)?;
                let correlation = fixed(50)?;
                // The outer routing/correlation fields are signed as well as
                // parsed; disagreeing copies are never normalized or accepted.
                if body.lease != lease || body.lease_epoch != epoch || body.session != session
                    || body.address != address || body.nonce != correlation
                { return Err(Error); }
                Self::SignedAck { lease, epoch, session, address, correlation,
                    tbs: raw[66..tbs_end].to_vec(),
                    mldsa65: raw[tbs_end..].to_vec() }
            }
    tag @ (3..=5 | 8) if raw.len() == if tag == 3 { 66 } else { 50 } => {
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
                    5 => Self::Release { lease, epoch, session, address },
                    _ => Self::ReleaseResult { lease, epoch, session, address },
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
    fn signed_tbs() -> Vec<u8> {
        crate::v4_device_lease_ack::AckBody {
            network: [1; 16], policy: [2; 32], subject: [3; 32], attachment: [4; 16],
            core: 2, core_generation: 7, allocator_epoch: 8, lease: [1; 16],
            lease_epoch: 1, session: [2; 16], address: [10, 1, 1, 1],
            nonce: [3; 16], certificate_hash: [8; 32],
        }.encode().unwrap()
    }
    #[test]
    fn signed_ack_outer_fields_must_match_signed_body() {
        let message = Message::SignedAck { lease: [1; 16], epoch: 1, session: [2; 16],
            address: [10, 1, 1, 1], correlation: [3; 16], tbs: signed_tbs(),
            mldsa65: vec![5; 3309] };
        let raw = message.encode().unwrap();
        for offset in [6, 22, 30, 46, 50] {
            let mut bad = raw.clone(); bad[offset] ^= 1;
            assert!(Message::decode(&bad).is_err());
        }
        assert_eq!(Message::decode(&raw).unwrap(), message);
    }
    #[test]
    fn signed_ack_carries_bodies_with_wide_epochs() {
        // Long-lived pools pass epoch 23: the canonical body grows by one byte
        // per wide integer and must still round-trip exactly.
        for (allocator_epoch, lease_epoch) in [(24u64, 1u64), (300, 70_000), (u64::MAX, u64::MAX)] {
            let tbs = crate::v4_device_lease_ack::AckBody {
                network: [1; 16], policy: [2; 32], subject: [3; 32], attachment: [4; 16],
                core: 2, core_generation: 7, allocator_epoch, lease: [1; 16],
                lease_epoch, session: [2; 16], address: [10, 1, 1, 1],
                nonce: [3; 16], certificate_hash: [8; 32],
            }.encode().unwrap();
            assert!(tbs.len() > crate::v4_device_lease_ack::TBS_LEN);
            let message = Message::SignedAck { lease: [1; 16], epoch: lease_epoch, session: [2; 16],
                address: [10, 1, 1, 1], correlation: [3; 16], tbs,
                mldsa65: vec![5; 3309] };
            let raw = message.encode().unwrap();
            assert_eq!(Message::decode(&raw).unwrap(), message);
            for n in [raw.len() - 1, raw.len() + 1] {
                let mut bad = raw.clone();
                bad.resize(n, 0);
                assert!(Message::decode(&bad).is_err());
            }
        }
    }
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
            Message::AckResult { lease: [1; 16], epoch: 1, session: [2; 16],
                address: [10, 1, 1, 1], correlation: [3; 16],
                certificate_hash: [4; 32], expires: 100 },
            Message::SignedAck {
                lease: [1; 16], epoch: 1, session: [2; 16], address: [10, 1, 1, 1],
                correlation: [3; 16], tbs: signed_tbs(),
                mldsa65: vec![5; 3309],
            },
            Message::Renew {
                lease: [1; 16],
                epoch: 2,
                session: [2; 16],
                address: [10, 1, 1, 1],
            },
            Message::Release {
                lease: [1; 16], epoch: 2, session: [2; 16], address: [10, 1, 1, 1],
            },
            Message::ReleaseResult {
                lease: [1; 16], epoch: 2, session: [2; 16], address: [10, 1, 1, 1],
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
    #[test]
    fn v1_signed_ack_frame_is_rejected_and_v2_tag_is_used() {
        let message = Message::SignedAck { lease: [1; 16], epoch: 1, session: [2; 16],
            address: [10, 1, 1, 1], correlation: [3; 16], tbs: signed_tbs(),
            mldsa65: vec![5; 3309] };
        let raw = message.encode().unwrap();
        assert_eq!(raw[4], FRAME_VERSION);
        assert_eq!(raw[5], SIGNED_ACK_TAG_V2);
        assert_eq!(Message::decode(&raw).unwrap(), message);
        // v1 frame version byte.
        let mut v1_version = raw.clone();
        v1_version[4] = 1;
        assert!(Message::decode(&v1_version).is_err());
        // v1 SignedAck tag (7) carrying the v2 layout.
        let mut v1_tag = raw.clone();
        v1_tag[5] = 7;
        assert!(Message::decode(&v1_tag).is_err());
        // v1 dual-signed layout: tag 7 with a 64-byte Ed25519 segment inserted
        // before the ML-DSA-65 signature.
        let mut v1_dual = raw[..66].to_vec();
        v1_dual[4] = 1;
        v1_dual[5] = 7;
        v1_dual.extend_from_slice(&raw[66..]);
        v1_dual.splice(66 + signed_tbs().len()..66 + signed_tbs().len(), vec![4u8; 64]);
        assert!(Message::decode(&v1_dual).is_err());
        // Truncated / extended v2 SignedAck still rejected.
        let mut short = raw.clone();
        short.pop();
        assert!(Message::decode(&short).is_err());
    }

}
