//! Fragments of one bounded v3 authenticated control transaction.
//! A fragment is not an authorization; only the original signed payload's
//! verifier can grant directory, attachment, or circuit capabilities.
use crate::{ControlType, messages::MessageError};

pub const MAX_FRAGMENT: usize = 16_384 - 9;
pub const MAX_TRANSACTION: usize = 256 * 1024 + 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Phase { Request = 1, Response = 2 }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fragment {
    pub operation: u8,
    pub phase: Phase,
    pub index: u16,
    pub last: bool,
    pub payload: Vec<u8>,
}
impl Fragment {
    pub fn encode(&self) -> Result<Vec<u8>, MessageError> {
        if !(1..=5).contains(&self.operation) || self.payload.len() > MAX_FRAGMENT
            || (!self.last && self.payload.len() != MAX_FRAGMENT) {
            return Err(MessageError::WrongLength);
        }
        let mut bytes = vec![ControlType::NodeControl as u8, self.operation, self.phase as u8, u8::from(self.last)];
        bytes.extend_from_slice(&self.index.to_be_bytes());
        bytes.extend_from_slice(&[0,0,0]);
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        if bytes.len() < 9 || bytes.len() > 16_384 || bytes[0] != ControlType::NodeControl as u8
            || !(1..=5).contains(&bytes[1]) || bytes[3] > 1 || bytes[6..9] != [0,0,0] {
            return Err(MessageError::WrongLength);
        }
        let phase = match bytes[2] { 1 => Phase::Request, 2 => Phase::Response, _ => return Err(MessageError::WrongLength) };
        let fragment = Self { operation: bytes[1], phase, last: bytes[3] == 1,
            index: u16::from_be_bytes([bytes[4], bytes[5]]), payload: bytes[9..].to_vec() };
        fragment.encode()?;
        Ok(fragment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn node_control_fragment_has_strict_shape_and_cap() {
        let fragment = Fragment { operation: 2, phase: Phase::Response, index: 3, last: true, payload: vec![9; 100] };
        let bytes = fragment.encode().unwrap();
        assert_eq!(Fragment::decode(&bytes).unwrap(), fragment);
        for n in 0..9 { assert!(Fragment::decode(&bytes[..n]).is_err()); }
        for index in [1,2,3,6,7,8] {
            let mut bad = bytes.clone(); bad[index] = 255;
            assert!(Fragment::decode(&bad).is_err());
        }
        let mut bad = fragment.clone(); bad.last = false;
        assert!(bad.encode().is_err());
        bad.payload = vec![0; MAX_FRAGMENT];
        assert!(bad.encode().is_ok());
        bad.payload.push(0);
        assert!(bad.encode().is_err());
    }
}
