//! Small, tested helpers for the post-ATTACH Tunnel ADDRESS lane.
//!
//! This module intentionally does **not** claim to own or borrow an
//! `EdgeAttachSession`, `SessionBridge`, or `BusinessSession`. In the current
//! code:
//!
//! * `EdgeAttachSession` owns `SessionIo`, `AttachCredit`, and
//!   `SessionDispatch`, but those fields are private to
//!   `v4_attach_session`; `AttachCredit` is not even nameable from this
//!   module.
//! * `SessionBridge` is created from a `BridgeHandoff`, principally when a
//!   post-ATTACH owner is transferred to `BusinessSession`.
//! * `BusinessSession::bridge_for_address` therefore cannot be used on the
//!   pre-handoff attached owner to obtain a grant-bound dynamic lease.
//!
//! The production integration owner therefore needs either crate-local
//! accessors in `v4_attach_session` or a new shared transport owner that can
//! be constructed before the handoff. Until that seam exists, this file only
//! provides compile-valid wire/time validation helpers; it is not a closure
//! of the Tunnel dynamic-ADDRESS path.

#![forbid(unsafe_code)]

/// Wire value for the strict ADDRESS lane.
pub const LANE_ADDRESS: u8 = 5;
/// Exact capability bitmap required for the ADDRESS transaction.
pub const CAPABILITY_ADDRESS: u32 = 1 << 1;
/// Exact length of the 56-byte `STREAM_OPEN` body.
pub const STREAM_OPEN_LEN: usize = 56;
/// Maximum ADDRESS message payload, in bytes.
pub const MAX_MESSAGE: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelperError {
    ZeroAuthEpoch,
    ZeroTargetCore,
    ZeroRequestId,
    ZeroIdempotencyKey,
    NonAddressClass,
    NonAddressCapability,
    NonZeroAddressRef,
    OversizedMessage,
    EmptyMessage,
    MalformedFrame,
    WrongStream,
    WrongLane,
    UtcRollback,
    MonoRollback,
    Terminal,
}

/// The exact fields validated by the ADDRESS `STREAM_OPEN` body.
///
/// `target_core` and `auth_epoch` are always supplied as explicitly verified
/// values by the caller. They are never derived from one another or from an
/// arbitrary wire claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamOpenBody {
    pub class: u8,
    pub request_id: u64,
    pub auth_epoch: u64,
    pub target_core: u16,
    pub capability: u32,
    pub address_ref: [u8; 16],
    pub idempotency_key: [u8; 16],
}

impl StreamOpenBody {
    fn validate(self) -> Result<Self, HelperError> {
        if self.class != LANE_ADDRESS {
            return Err(HelperError::NonAddressClass);
        }
        if self.capability != CAPABILITY_ADDRESS {
            return Err(HelperError::NonAddressCapability);
        }
        if self.address_ref != [0; 16] {
            return Err(HelperError::NonZeroAddressRef);
        }
        if self.auth_epoch == 0 {
            return Err(HelperError::ZeroAuthEpoch);
        }
        if self.target_core == 0 {
            return Err(HelperError::ZeroTargetCore);
        }
        if self.request_id == 0 {
            return Err(HelperError::ZeroRequestId);
        }
        if self.idempotency_key == [0; 16] {
            return Err(HelperError::ZeroIdempotencyKey);
        }
        Ok(self)
    }

    pub fn encode(self) -> Result<[u8; STREAM_OPEN_LEN], HelperError> {
        let checked = self.validate()?;
        let mut bytes = [0u8; STREAM_OPEN_LEN];
        bytes[0] = checked.class;
        bytes[2..10].copy_from_slice(&checked.request_id.to_be_bytes());
        bytes[10..18].copy_from_slice(&checked.auth_epoch.to_be_bytes());
        bytes[18..20].copy_from_slice(&checked.target_core.to_be_bytes());
        bytes[20..24].copy_from_slice(&checked.capability.to_be_bytes());
        bytes[24..40].copy_from_slice(&checked.address_ref);
        bytes[40..56].copy_from_slice(&checked.idempotency_key);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, HelperError> {
        if bytes.len() != STREAM_OPEN_LEN || bytes[1] != 0 {
            return Err(HelperError::MalformedFrame);
        }
        let mut request_id = [0u8; 8];
        let mut auth_epoch = [0u8; 8];
        let mut target_core = [0u8; 2];
        let mut capability = [0u8; 4];
        let mut address_ref = [0u8; 16];
        let mut idempotency_key = [0u8; 16];
        request_id.copy_from_slice(&bytes[2..10]);
        auth_epoch.copy_from_slice(&bytes[10..18]);
        target_core.copy_from_slice(&bytes[18..20]);
        capability.copy_from_slice(&bytes[20..24]);
        address_ref.copy_from_slice(&bytes[24..40]);
        idempotency_key.copy_from_slice(&bytes[40..56]);
        Self {
            class: bytes[0],
            request_id: u64::from_be_bytes(request_id),
            auth_epoch: u64::from_be_bytes(auth_epoch),
            target_core: u16::from_be_bytes(target_core),
            capability: u32::from_be_bytes(capability),
            address_ref,
            idempotency_key,
        }
        .validate()
    }
}

/// Build the exact ADDRESS open body from explicitly verified target/epoch
/// values and fresh, non-zero transactional identifiers.
pub fn address_open_body(
    target_core: u16,
    auth_epoch: u64,
    request_id: u64,
    idempotency_key: [u8; 16],
) -> Result<StreamOpenBody, HelperError> {
    StreamOpenBody {
        class: LANE_ADDRESS,
        request_id,
        auth_epoch,
        target_core,
        capability: CAPABILITY_ADDRESS,
        address_ref: [0; 16],
        idempotency_key,
    }
    .validate()
}

/// Encode one canonical two-byte big-endian length-prefixed message frame.
pub fn encode_message_frame(payload: &[u8]) -> Result<Vec<u8>, HelperError> {
    if payload.is_empty() {
        return Err(HelperError::EmptyMessage);
    }
    if payload.len() > MAX_MESSAGE {
        return Err(HelperError::OversizedMessage);
    }
    let len = u16::try_from(payload.len()).map_err(|_| HelperError::OversizedMessage)?;
    let mut out = Vec::with_capacity(payload.len() + 2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Incremental decoder for exact, correlated message bytes. It serves one
/// stream only; the caller must reject DATA addressed to any other stream
/// before feeding bytes here.
#[derive(Clone, Debug, Default)]
pub struct IncrementalFramer {
    buffered: Vec<u8>,
    terminal: bool,
}

impl IncrementalFramer {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, HelperError> {
        if self.terminal {
            return Err(HelperError::Terminal);
        }
        self.buffered.extend_from_slice(bytes);
        let mut messages = Vec::new();
        loop {
            if self.buffered.len() < 2 {
                break;
            }
            let len = u16::from_be_bytes([self.buffered[0], self.buffered[1]]) as usize;
            if len == 0 || len > MAX_MESSAGE {
                self.terminal = true;
                return Err(HelperError::MalformedFrame);
            }
            let total = len + 2;
            if self.buffered.len() < total {
                break;
            }
            messages.push(self.buffered[2..total].to_vec());
            self.buffered.drain(..total);
        }
        if self.buffered.len() > MAX_MESSAGE + 2 {
            self.terminal = true;
            return Err(HelperError::MalformedFrame);
        }
        Ok(messages)
    }

    pub fn finish(&mut self) -> Result<(), HelperError> {
        if self.terminal || !self.buffered.is_empty() {
            return Err(HelperError::MalformedFrame);
        }
        Ok(())
    }
}

/// Correlation check applied to every stream event before it is serviced.
pub fn check_stream_event(
    expected_stream: u32,
    actual_stream: u32,
    actual_lane: u8,
) -> Result<(), HelperError> {
    if actual_stream != expected_stream {
        return Err(HelperError::WrongStream);
    }
    if actual_lane != LANE_ADDRESS {
        return Err(HelperError::WrongLane);
    }
    Ok(())
}

/// Non-decreasing caller-supplied time fences for one transport owner.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimeFences {
    pub utc_floor: u64,
    pub mono_floor: u64,
}

impl TimeFences {
    pub fn check_and_advance(&mut self, now_us: u64, now_mono: u64) -> Result<(), HelperError> {
        if now_us < self.utc_floor {
            return Err(HelperError::UtcRollback);
        }
        if now_mono < self.mono_floor {
            return Err(HelperError::MonoRollback);
        }
        self.utc_floor = now_us;
        self.mono_floor = now_mono;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_body_round_trips_exact_fields() {
        let body = address_open_body(7, 9, 11, [13; 16]).unwrap();
        let encoded = body.encode().unwrap();
        assert_eq!(StreamOpenBody::decode(&encoded).unwrap(), body);
        assert_eq!(encoded[1], 0);
    }

    #[test]
    fn open_body_rejects_zero_or_wrong_fields() {
        assert_eq!(
            address_open_body(0, 9, 11, [13; 16]).unwrap_err(),
            HelperError::ZeroTargetCore
        );
        assert_eq!(
            address_open_body(7, 0, 11, [13; 16]).unwrap_err(),
            HelperError::ZeroAuthEpoch
        );
        assert_eq!(
            StreamOpenBody {
                capability: 0,
                ..address_open_body(7, 9, 11, [13; 16]).unwrap()
            }
            .encode()
            .unwrap_err(),
            HelperError::NonAddressCapability
        );
    }

    #[test]
    fn framer_reassembles_fragmented_and_multiple_messages() {
        let first = encode_message_frame(b"allocate").unwrap();
        let second = encode_message_frame(b"assign").unwrap();
        let mut framer = IncrementalFramer::default();
        assert!(framer.push(&first[..3]).unwrap().is_empty());
        let mut chunk = first[3..].to_vec();
        chunk.extend_from_slice(&second);
        assert_eq!(
            framer.push(&chunk).unwrap(),
            vec![b"allocate".to_vec(), b"assign".to_vec()]
        );
        framer.finish().unwrap();
    }

    #[test]
    fn framer_rejects_terminal_and_bad_lengths() {
        let mut framer = IncrementalFramer::default();
        assert_eq!(
            framer.push(&[0, 0]).unwrap_err(),
            HelperError::MalformedFrame
        );
        assert_eq!(framer.push(b"x").unwrap_err(), HelperError::Terminal);
    }

    #[test]
    fn correlation_and_time_fences_fail_closed() {
        assert_eq!(
            check_stream_event(42, 43, LANE_ADDRESS).unwrap_err(),
            HelperError::WrongStream
        );
        assert_eq!(
            check_stream_event(42, 42, 4).unwrap_err(),
            HelperError::WrongLane
        );
        let mut fences = TimeFences::default();
        fences.check_and_advance(100, 50).unwrap();
        assert_eq!(
            fences.check_and_advance(99, 50).unwrap_err(),
            HelperError::UtcRollback
        );
        assert_eq!(
            fences.check_and_advance(100, 49).unwrap_err(),
            HelperError::MonoRollback
        );
    }
}
