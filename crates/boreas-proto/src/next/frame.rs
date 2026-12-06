//! Boreas Next (v4) fixed framing: the 16-byte header and a bounded per-frame
//! decoder.
//!
//! The wire format follows the frame-layout chapter of
//! `docs/protocol/boreas-next-session.md`: a 16-byte big-endian header with
//! magic `BNX\x01`, `version = 1`, one of the registered `0x01..=0x0E` frame
//! types, zero flags, a 32-bit stream ID, and a 32-bit payload length.
//!
//! This module stops at framing:
//!
//! * Payload bodies are opaque bytes. No CBOR, window increment, lane-credit
//!   body, reset code, GOAWAY body, or PING value is interpreted here; those
//!   schemas belong to later layers (`lane_credit` owns the `0x0E` body).
//! * The codec only enforces the per-type "connection frame has stream ID 0 /
//!   stream frame has a non-zero stream ID" rule. It does not infer stream
//!   parity, ownership, open/closed state, or dispatch legality. Those require
//!   runtime state that a codec must not guess.
//! * A decoder owns at most one incomplete frame: 16 header bytes plus at most
//!   [`MAX_FRAME_PAYLOAD`] payload bytes. The header is fully validated before
//!   any payload allocation. An invalid length allocates nothing; a legal
//!   declaration alone does not allocate until body bytes actually arrive.
//! * The first framing failure poisons the decoder; all later calls return
//!   [`FrameError::Poisoned`]. EOF is explicit: [`Decoder::finish`] returns
//!   `Ok(())` only on a clean frame boundary and [`FrameError::Truncated`] for
//!   a partial header or payload.
//! * [`Decoder::push`] consumes at most one frame. It returns the exact number
//!   of input bytes consumed; bytes after the frame remain the caller's
//!   responsibility. An empty input or a zero-length `STREAM_FIN` makes
//!   progress exactly once and never spins internally.
//!
//! The module is pure and dependency-free: it performs no I/O, allocates at
//! most one bounded payload buffer for the single in-flight frame (only after
//! the header validates), and keeps no shared state.

use std::fmt;

/// Length of every v4 fixed header.
pub const HEADER_LEN: usize = 16;

/// Application-layer magic for the multiplexed session (`BNX\x01`).
///
/// This codec accepts only this single magic. Other magics (including a v3
/// first byte) fail with [`FrameError::BadMagic`] before any payload handling.
pub const MAGIC: [u8; 4] = *b"BNX\x01";

/// The only accepted header version.
pub const VERSION: u8 = 1;

/// All header flag bits are reserved and must be zero.
pub const ALLOWED_FLAGS: u16 = 0;

/// Hard cap on one frame payload.
pub const MAX_FRAME_PAYLOAD: u32 = 16_384;

/// Upper bound on bytes retained for one incomplete frame (16 + 16384).
///
/// Kept as a separate constant so tests and callers can state the memory
/// bound without re-deriving it.
pub const MAX_PARTIAL_BUFFER: usize = HEADER_LEN + 16_384;

/// Largest legal stream ID (`2^31 - 1`). The high bit is reserved.
pub const MAX_STREAM_ID: u32 = 0x7FFF_FFFF;

/// Registered v4 frame types.
///
/// The numeric values are the wire registry; unknown values are a connection
/// error, not an ignorable frame.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum FrameKind {
    /// `0x01`, stream 0, 1..=1024 payload bytes.
    Hello,
    /// `0x02`, stream 0, 1..=1024 payload bytes.
    HelloAck,
    /// `0x03`, stream 0, 1..=4096 payload bytes.
    Auth,
    /// `0x04`, stream 0, 1..=256 payload bytes.
    AuthResult,
    /// `0x05`, non-zero stream, 1..=8192 payload bytes.
    StreamOpen,
    /// `0x06`, non-zero stream, 1..=16384 payload bytes.
    StreamData,
    /// `0x07`, non-zero stream, exactly 4 payload bytes.
    StreamWindow,
    /// `0x08`, non-zero stream, exactly 0 payload bytes.
    StreamFin,
    /// `0x09`, non-zero stream, exactly 2 payload bytes.
    StreamRst,
    /// `0x0A`, stream 0, exactly 4 payload bytes.
    ConnWindow,
    /// `0x0B`, stream 0, exactly 14 payload bytes.
    GoAway,
    /// `0x0C`, stream 0, exactly 8 payload bytes.
    Ping,
    /// `0x0D`, stream 0, exactly 8 payload bytes.
    Pong,
    /// `0x0E`, stream 0, exactly 12 payload bytes.
    ///
    /// The body is `lane` (1 byte, `1..=8`), three zero reserved bytes, and a
    /// cumulative `u64` release watermark; see the `lane_credit` module. This
    /// framing layer treats the body as opaque and only enforces the length
    /// and stream-ID rules.
    ConnCredit,
}

impl FrameKind {
    /// All registered kinds in wire order.
    pub const ALL: [Self; 14] = [
        Self::Hello,
        Self::HelloAck,
        Self::Auth,
        Self::AuthResult,
        Self::StreamOpen,
        Self::StreamData,
        Self::StreamWindow,
        Self::StreamFin,
        Self::StreamRst,
        Self::ConnWindow,
        Self::GoAway,
        Self::Ping,
        Self::Pong,
        Self::ConnCredit,
    ];

    /// Wire value of this frame type.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Hello => 0x01,
            Self::HelloAck => 0x02,
            Self::Auth => 0x03,
            Self::AuthResult => 0x04,
            Self::StreamOpen => 0x05,
            Self::StreamData => 0x06,
            Self::StreamWindow => 0x07,
            Self::StreamFin => 0x08,
            Self::StreamRst => 0x09,
            Self::ConnWindow => 0x0A,
            Self::GoAway => 0x0B,
            Self::Ping => 0x0C,
            Self::Pong => 0x0D,
            Self::ConnCredit => 0x0E,
        }
    }

    /// Smallest legal payload length for this type.
    #[must_use]
    pub const fn min_payload_len(self) -> u32 {
        match self {
            Self::Hello
            | Self::HelloAck
            | Self::Auth
            | Self::AuthResult
            | Self::StreamOpen
            | Self::StreamData => 1,
            Self::StreamWindow | Self::ConnWindow => 4,
            Self::StreamFin => 0,
            Self::StreamRst => 2,
            Self::GoAway => 14,
            Self::Ping | Self::Pong => 8,
            Self::ConnCredit => 12,
        }
    }

    /// Largest legal payload length for this type.
    #[must_use]
    pub const fn max_payload_len(self) -> u32 {
        match self {
            Self::Hello | Self::HelloAck => 1_024,
            Self::Auth => 4_096,
            Self::AuthResult => 256,
            Self::StreamOpen => 8_192,
            Self::StreamData => MAX_FRAME_PAYLOAD,
            Self::StreamWindow | Self::ConnWindow => 4,
            Self::StreamFin => 0,
            Self::StreamRst => 2,
            Self::GoAway => 14,
            Self::Ping | Self::Pong => 8,
            Self::ConnCredit => 12,
        }
    }

    /// Whether this type belongs to a stream and therefore requires a non-zero
    /// stream ID. Connection-level frames require stream ID 0 instead.
    #[must_use]
    pub const fn requires_stream_id(self) -> bool {
        matches!(
            self,
            Self::StreamOpen
                | Self::StreamData
                | Self::StreamWindow
                | Self::StreamFin
                | Self::StreamRst
        )
    }
}

impl TryFrom<u8> for FrameKind {
    type Error = FrameError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Hello),
            0x02 => Ok(Self::HelloAck),
            0x03 => Ok(Self::Auth),
            0x04 => Ok(Self::AuthResult),
            0x05 => Ok(Self::StreamOpen),
            0x06 => Ok(Self::StreamData),
            0x07 => Ok(Self::StreamWindow),
            0x08 => Ok(Self::StreamFin),
            0x09 => Ok(Self::StreamRst),
            0x0A => Ok(Self::ConnWindow),
            0x0B => Ok(Self::GoAway),
            0x0C => Ok(Self::Ping),
            0x0D => Ok(Self::Pong),
            0x0E => Ok(Self::ConnCredit),
            _ => Err(FrameError::UnknownFrameType),
        }
    }
}

/// Framing failures.
///
/// Variants are deliberately fieldless: an error never echoes attacker-supplied
/// bytes, lengths, or stream IDs. Callers map static categories to their own
/// close codes; this layer does not encode the GOAWAY/RST registry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum FrameError {
    /// Magic is not `42 4E 58 01`.
    BadMagic,
    /// The version byte is not 1.
    UnsupportedVersion,
    /// The frame type is not registered.
    UnknownFrameType,
    /// A reserved flag bit is set.
    NonZeroFlags,
    /// The stream ID has the reserved high bit set or exceeds 31 bits.
    StreamIdOutOfRange,
    /// Stream ID 0 was used for a stream frame, or a non-zero ID for a
    /// connection-level frame.
    StreamIdNotAllowed,
    /// The declared length is outside the registered bounds for this type
    /// (including zero-length `STREAM_DATA`).
    PayloadLengthOutOfRange,
    /// EOF arrived in the middle of a header or payload.
    Truncated,
    /// The decoder observed an earlier framing failure.
    Poisoned,
    /// The bounded payload allocation could not be reserved.
    AllocationFailed,
}

impl FrameError {
    /// Static diagnostic text. Contains no input bytes.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::BadMagic => "frame magic is not BNX\\x01",
            Self::UnsupportedVersion => "unsupported frame version",
            Self::UnknownFrameType => "unknown frame type",
            Self::NonZeroFlags => "reserved frame flags are not zero",
            Self::StreamIdOutOfRange => "stream id exceeds 31 bits",
            Self::StreamIdNotAllowed => "stream id is not allowed for this frame type",
            Self::PayloadLengthOutOfRange => {
                "payload length is outside the bounds for this frame type"
            }
            Self::Truncated => "truncated frame at end of input",
            Self::Poisoned => "decoder is poisoned after a framing failure",
            Self::AllocationFailed => "bounded payload allocation failed",
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for FrameError {}

/// Validated fixed header of one v4 frame.
///
/// Fields are private so no caller can construct a header that disagrees with
/// the registry. Use [`FrameHeader::new`] to build one for encoding, or
/// [`FrameHeader::parse`] to validate 16 wire bytes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FrameHeader {
    kind: FrameKind,
    stream_id: u32,
    payload_len: u32,
}

impl FrameHeader {
    /// Validate and construct a header for encoding.
    ///
    /// Validation order is stream range, stream/type agreement, then payload
    /// length, matching [`FrameHeader::parse`].
    pub fn new(kind: FrameKind, stream_id: u32, payload_len: u32) -> Result<Self, FrameError> {
        if stream_id > MAX_STREAM_ID {
            return Err(FrameError::StreamIdOutOfRange);
        }
        if kind.requires_stream_id() && stream_id == 0 {
            return Err(FrameError::StreamIdNotAllowed);
        }
        if !kind.requires_stream_id() && stream_id != 0 {
            return Err(FrameError::StreamIdNotAllowed);
        }
        if payload_len < kind.min_payload_len() || payload_len > kind.max_payload_len() {
            return Err(FrameError::PayloadLengthOutOfRange);
        }
        Ok(Self {
            kind,
            stream_id,
            payload_len,
        })
    }

    /// Validate exactly 16 wire header bytes.
    ///
    /// The input is a fixed-size array, so this function cannot panic on a
    /// short or attacker-controlled slice.
    pub fn parse(bytes: &[u8; HEADER_LEN]) -> Result<Self, FrameError> {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != MAGIC {
            return Err(FrameError::BadMagic);
        }
        if bytes[4] != VERSION {
            return Err(FrameError::UnsupportedVersion);
        }
        let kind = FrameKind::try_from(bytes[5])?;
        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        if flags != ALLOWED_FLAGS {
            return Err(FrameError::NonZeroFlags);
        }
        let stream_id = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let payload_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Self::new(kind, stream_id, payload_len)
    }

    /// Encode this validated header. Reserved flags are always written as zero.
    #[must_use]
    pub fn encode(self) -> [u8; HEADER_LEN] {
        let mut bytes = [0u8; HEADER_LEN];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = VERSION;
        bytes[5] = self.kind.code();
        bytes[6..8].copy_from_slice(&ALLOWED_FLAGS.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.stream_id.to_be_bytes());
        bytes[12..16].copy_from_slice(&self.payload_len.to_be_bytes());
        bytes
    }

    /// Frame type.
    #[must_use]
    pub const fn kind(self) -> FrameKind {
        self.kind
    }

    /// Stream ID exactly as encoded (0 or `1..=2^31-1`).
    #[must_use]
    pub const fn stream_id(self) -> u32 {
        self.stream_id
    }

    /// Declared payload length.
    #[must_use]
    pub const fn payload_len(self) -> u32 {
        self.payload_len
    }
}

/// One complete frame: validated header plus exactly `payload_len` bytes.
///
/// Constructed only by [`Decoder`], so `header.payload_len() == payload().len()`
/// holds by construction.
#[derive(Eq, PartialEq)]
pub struct Frame {
    header: FrameHeader,
    payload: Vec<u8>,
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

impl Frame {
    /// Validated header.
    #[must_use]
    pub fn header(&self) -> FrameHeader {
        self.header
    }

    /// Opaque payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Total wire length of this frame, including its 16-byte header.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    /// Split into header and owned payload.
    #[must_use]
    pub fn into_parts(self) -> (FrameHeader, Vec<u8>) {
        (self.header, self.payload)
    }

    /// Take the owned payload, dropping the header.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

/// Result of one [`Decoder::push`] call.
///
/// `consumed()` is the exact number of bytes taken from the input slice. When
/// `frame()` is `Some`, those bytes plus any previously buffered bytes
/// form exactly one frame; the caller keeps the rest of its slice.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "the push result carries the decoded frame and exact consumed bytes"]
pub struct Push {
    frame: Option<Frame>,
    consumed: usize,
}

impl Push {
    fn pending(consumed: usize) -> Self {
        Self {
            frame: None,
            consumed,
        }
    }

    fn complete(frame: Frame, consumed: usize) -> Self {
        Self {
            frame: Some(frame),
            consumed,
        }
    }

    /// Bytes taken from this input slice.
    ///
    /// A completed frame's total wire length is
    /// [`HEADER_LEN`] plus `frame.header().payload_len()`, including any
    /// bytes buffered by earlier pushes. Bytes after the frame are not counted.
    #[must_use]
    pub fn consumed(&self) -> usize {
        self.consumed
    }

    /// The decoded frame, if this push completed one.
    #[must_use]
    pub fn frame(&self) -> Option<&Frame> {
        self.frame.as_ref()
    }

    /// Take the decoded frame, if any.
    #[must_use]
    pub fn into_frame(self) -> Option<Frame> {
        self.frame
    }

    /// Whether this push only buffered bytes and produced no frame.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.frame.is_none()
    }

    /// Split into the optional frame and exact consumed byte count.
    #[must_use]
    pub fn into_parts(self) -> (Option<Frame>, usize) {
        (self.frame, self.consumed)
    }
}

/// Bounded, fail-closed decoder for one connection direction.
///
/// The decoder does not know stream state or parity. Its sole state is one
/// partial 16-byte header and the payload bytes of the single in-flight frame.
pub struct Decoder {
    header_bytes: [u8; HEADER_LEN],
    header_len: usize,
    // Some only after the complete header has been validated and before the
    // frame is emitted; `header_len` is zero in that state.
    header: Option<FrameHeader>,
    body: Vec<u8>,
    poisoned: bool,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("buffered_len", &self.buffered_len())
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// Create an empty decoder at a clean frame boundary.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            header_bytes: [0u8; HEADER_LEN],
            header_len: 0,
            header: None,
            body: Vec::new(),
            poisoned: false,
        }
    }

    /// Feed bytes and decode at most one frame.
    ///
    /// * `Ok(push)` with `push.frame() == Some` means one frame is complete and
    ///   exactly `push.consumed()` bytes were taken from `input`.
    /// * `Ok(push)` with no frame means the decoder buffered the whole input as
    ///   a partial header or payload; `push.consumed() == input.len()`.
    /// * `Err(error)` poisons the decoder. There is no partial success: any
    ///   frame completed earlier must have been returned by an earlier push.
    ///
    /// Empty input is allowed and consumes zero bytes. It never advances an
    /// incomplete frame by itself; the next non-empty push does.
    pub fn push(&mut self, input: &[u8]) -> Result<Push, FrameError> {
        if self.poisoned {
            return Err(FrameError::Poisoned);
        }

        let mut consumed = 0usize;

        let header = match self.header {
            Some(header) => header,
            None => {
                let missing = HEADER_LEN - self.header_len;
                let take = missing.min(input.len());
                let end = self.header_len + take;
                self.header_bytes[self.header_len..end].copy_from_slice(&input[..take]);
                self.header_len = end;
                consumed = take;

                if self.header_len < HEADER_LEN {
                    // `take == input.len()` here, so the entire chunk was
                    // buffered. Never loop on empty input.
                    return Ok(Push::pending(consumed));
                }

                // Validate the complete header before reserving any payload
                // capacity. A bad or inflated length allocates nothing.
                let header = match FrameHeader::parse(&self.header_bytes) {
                    Ok(header) => header,
                    Err(error) => return Err(self.fail(error)),
                };
                self.header = Some(header);
                self.header_len = 0;
                header
            }
        };

        let payload_len = match usize::try_from(header.payload_len()) {
            Ok(payload_len) => payload_len,
            Err(_) => return Err(self.fail(FrameError::PayloadLengthOutOfRange)),
        };
        let buffered = self.body.len();
        let missing = payload_len - buffered;
        let take = missing.min(input.len() - consumed);

        // Reserve exactly once, bounded by the validated 16 KiB maximum.
        if take > 0
            && self.body.capacity() < payload_len
            && self.body.try_reserve_exact(missing).is_err()
        {
            return Err(self.fail(FrameError::AllocationFailed));
        }

        let end = consumed + take;
        self.body.extend_from_slice(&input[consumed..end]);
        consumed = end;

        if self.body.len() < payload_len {
            return Ok(Push::pending(consumed));
        }

        let frame = Frame {
            header,
            payload: std::mem::take(&mut self.body),
        };
        self.header = None;
        Ok(Push::complete(frame, consumed))
    }

    /// Signal end of input.
    ///
    /// Returns `Ok(())` only at a clean frame boundary. A partial header or
    /// payload returns [`FrameError::Truncated`] and poisons the decoder. A
    /// decoder already poisoned by an earlier failure returns
    /// [`FrameError::Poisoned`].
    pub fn finish(&mut self) -> Result<(), FrameError> {
        if self.poisoned {
            return Err(FrameError::Poisoned);
        }
        if self.header.is_none() && self.header_len == 0 && self.body.is_empty() {
            Ok(())
        } else {
            Err(self.fail(FrameError::Truncated))
        }
    }

    /// Whether an earlier call failed and permanently disabled this decoder.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Bytes currently retained for the one in-flight frame.
    ///
    /// At most [`MAX_PARTIAL_BUFFER`]. Bytes held in returned [`Frame`] values
    /// are owned by the caller and are not counted here.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        if self.header.is_some() {
            HEADER_LEN + self.body.len()
        } else {
            self.header_len
        }
    }

    /// Enter the terminal poisoned state and discard all buffered bytes.
    fn fail(&mut self, error: FrameError) -> FrameError {
        self.poisoned = true;
        self.header_bytes = [0u8; HEADER_LEN];
        self.header_len = 0;
        self.header = None;
        self.body = Vec::new();
        error
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
