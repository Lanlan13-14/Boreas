//! Typed body codec for the v4 `CONN_CREDIT` (`0x0E`) frame.
//!
//! `CONN_CREDIT` is a connection-level frame: `stream_id` must be 0 and the
//! body is exactly 12 bytes:
//!
//! ```text
//! offset  size  field
//! 0       1     lane             1..=8 (a granted stream class)
//! 1       3     reserved         all zero
//! 4       8     released_total   big-endian u64 cumulative watermark
//! ```
//!
//! This module is serialization only. It validates structure: frame kind,
//! payload length, lane range, and zero reserved bytes. It does not know
//! whether a lane is enabled or granted for a role, and it does not compare
//! `released_total` with anything. Monotonicity, equality (an idempotent
//! no-op), deduplication, and `released_total <= sent` belong to the caller's
//! per-direction credit ledger (see `crates/boreas-tunnel/src/next_credit.rs`).
//! A zero total and `u64::MAX` are structurally legal here.
//!
//! `CONN_WINDOW` (`0x0A`) remains a separate, structurally parseable frame in
//! [`super::frame`]; this codec never treats it as a lane update.
//!
//! Encoding is heap-free: [`ConnCredit::header`] returns the validated 16-byte
//! header and [`ConnCredit::encode`] returns a fixed 12-byte body.
//!
//! ```text
//! decode: ConnCredit::parse_frame(&frame)   or  ConnCredit::parse(frame.payload())
//! encode: let header = credit.header()?;    let body = credit.encode();
//! ```
//!
//! Errors are fieldless and static; they never echo input bytes, lanes, or
//! watermark values.

use std::fmt;

use super::frame::{Frame, FrameError, FrameHeader, FrameKind};

/// Exact encoded length of a `CONN_CREDIT` payload.
pub const CONN_CREDIT_LEN: usize = 12;

/// Highest legal lane code (`1..=8`).
pub const MAX_LANE: u8 = 8;

/// A lane identifier in `1..=8`, equal to a v4 stream class byte.
///
/// Construction is fallible, so an [`ConnCredit`] value cannot carry lane 0 or
/// an unknown lane. Whether that lane is enabled or granted for the current
/// role is a session decision, not a codec decision.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LaneId(u8);

impl LaneId {
    /// Lowest legal lane code.
    pub const MIN: Self = Self(1);
    /// Highest legal lane code.
    pub const MAX: Self = Self(MAX_LANE);

    /// Validate a lane code. `0` and `9..=255` are unknown.
    #[must_use]
    pub const fn new(code: u8) -> Option<Self> {
        match code {
            1..=MAX_LANE => Some(Self(code)),
            _ => None,
        }
    }

    /// Wire value of this lane.
    #[must_use]
    pub const fn code(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for LaneId {
    type Error = ConnCreditError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        Self::new(code).ok_or(ConnCreditError::UnknownLane)
    }
}

/// Failures of the `CONN_CREDIT` body layer.
///
/// Variants are fieldless: an error never echoes payload bytes, a lane code, or
/// a watermark value. Callers map these static categories to their own close
/// codes; this module does not encode the GOAWAY/RST registry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ConnCreditError {
    /// The frame type is not `CONN_CREDIT`.
    WrongFrameKind,
    /// The body is not exactly [`CONN_CREDIT_LEN`] bytes.
    WrongPayloadLength,
    /// The lane is 0 or greater than [`MAX_LANE`].
    UnknownLane,
    /// One of the three reserved body bytes is not zero.
    NonZeroReserved,
}

impl ConnCreditError {
    /// Static diagnostic text. Contains no input bytes or numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::WrongFrameKind => "frame type is not CONN_CREDIT",
            Self::WrongPayloadLength => "payload length does not match the CONN_CREDIT body",
            Self::UnknownLane => "lane is outside the registered class range",
            Self::NonZeroReserved => "reserved CONN_CREDIT bytes are not zero",
        }
    }
}

impl fmt::Display for ConnCreditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ConnCreditError {}

/// Copy an exactly-sized body without heap use.
fn body_bytes<const N: usize>(payload: &[u8]) -> Result<[u8; N], ConnCreditError> {
    if payload.len() != N {
        return Err(ConnCreditError::WrongPayloadLength);
    }
    let mut bytes = [0u8; N];
    bytes.copy_from_slice(payload);
    Ok(bytes)
}

/// `CONN_CREDIT` (`0x0E`): one lane's cumulative released watermark.
///
/// The value is structurally valid for every `u64`, including zero. Interpreting
/// zero as a no-op, ignoring older watermarks, deduplicating repeats,
/// and bounding the value by bytes actually sent are ledger responsibilities.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ConnCredit {
    lane: LaneId,
    released_total: u64,
}

impl ConnCredit {
    /// Frame type of this body.
    pub const KIND: FrameKind = FrameKind::ConnCredit;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 12;

    /// Construct a structural `CONN_CREDIT` body.
    ///
    /// No watermark bound is applied; the caller's credit ledger owns that
    /// check.
    #[must_use]
    pub const fn new(lane: LaneId, released_total: u64) -> Self {
        Self {
            lane,
            released_total,
        }
    }

    /// The validated lane.
    #[must_use]
    pub const fn lane(self) -> LaneId {
        self.lane
    }

    /// The cumulative released watermark, uninterpreted.
    #[must_use]
    pub const fn released_total(self) -> u64 {
        self.released_total
    }

    /// Parse exactly one 12-byte body.
    ///
    /// Lane range and the reserved bytes are checked before the watermark is
    /// decoded. The watermark itself is accepted for every `u64` value.
    pub fn parse(payload: &[u8]) -> Result<Self, ConnCreditError> {
        let bytes = body_bytes::<CONN_CREDIT_LEN>(payload)?;
        let lane = LaneId::try_from(bytes[0])?;
        if bytes[1] != 0 || bytes[2] != 0 || bytes[3] != 0 {
            return Err(ConnCreditError::NonZeroReserved);
        }
        let released_total = u64::from_be_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        Ok(Self {
            lane,
            released_total,
        })
    }

    /// Parse a decoded [`Frame`], requiring the `CONN_CREDIT` frame type.
    ///
    /// The envelope decoder already enforces stream ID 0 and a 12-byte
    /// payload; this method adds the kind check and parses the body.
    pub fn parse_frame(frame: &Frame) -> Result<Self, ConnCreditError> {
        if frame.header().kind() != Self::KIND {
            return Err(ConnCreditError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }

    /// Encode the fixed 12-byte body. Reserved bytes are always written as zero.
    #[must_use]
    pub fn encode(self) -> [u8; CONN_CREDIT_LEN] {
        let mut bytes = [0u8; CONN_CREDIT_LEN];
        bytes[0] = self.lane.code();
        bytes[4..CONN_CREDIT_LEN].copy_from_slice(&self.released_total.to_be_bytes());
        bytes
    }

    /// Pair this body with the validated connection-level header.
    pub fn header(self) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, 0, Self::PAYLOAD_LEN)
    }
}

#[cfg(test)]
mod tests;
