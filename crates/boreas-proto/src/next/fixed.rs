//! Boreas Next (v4) fixed control payloads (B1c).
//!
//! This module implements the state-independent fixed payload schemas from the
//! session contract §5.3:
//!
//! * `STREAM_WINDOW` / `CONN_WINDOW`: big-endian `u32` increment, exactly
//!   4 bytes. The increment must be `1..=0x7FFF_FFFF`; zero is not a no-op.
//! * `STREAM_FIN`: exactly 0 bytes.
//! * `STREAM_RST`: big-endian `u16` code, exactly 2 bytes.
//! * `GOAWAY`: exactly 14 bytes, `last_stream_id` (`u32`, 31-bit, 0 allowed),
//!   `code` (`u16`), `retry_after_ms` (`u32`), `drain_deadline_ms` (`u32`).
//! * `PING` / `PONG`: exactly 8 opaque bytes, preserved verbatim.
//!
//! Not implemented here: `STREAM_OPEN`, `HELLO`/`HELLO_ACK`,
//! `AUTH`/`AUTH_RESULT`, `STREAM_DATA`, CBOR, or any handshake/stream-state
//! selection. Those belong to other B1 steps and later layers.
//!
//! Deliberately left to callers:
//!
//! * Cumulative window balance, initial/max window limits, outstanding bytes
//!   and allocation budgets: the credit layer.
//! * Whether a particular `STREAM_RST` / `GOAWAY` code is legal for the current
//!   state: this module keeps codes as raw `u16` and does not duplicate the
//!   §6.4 registry.
//! * `PONG` echo equality, `GOAWAY` retry/drain timing, stream parity and
//!   open/closed state: session/stream state machines.
//!
//! Pairing is explicit and heap-free:
//!
//! ```text
//! decode: Type::parse(frame.payload())  or  Type::parse_frame(&frame)
//! encode: let header = payload.header(stream_id)?;   // FrameHeader
//!         let body = payload.encode();                // [u8; N]
//!         payload.encode_into(&mut caller_buffer)     // exact-length check
//! ```
//!
//! The module performs no I/O, allocates nothing, and does not panic on
//! untrusted payload bytes.

use std::fmt;

use super::frame::{Frame, FrameError, FrameHeader, FrameKind, MAX_STREAM_ID};

/// Maximum value of a `STREAM_WINDOW` / `CONN_WINDOW` increment (31-bit field).
///
/// This is a per-field encoding bound, not a cumulative window limit. The
/// credit layer owns initial/max balances, outstanding bytes and allocation.
pub const MAX_WINDOW_INCREMENT: u32 = 0x7FFF_FFFF;

/// Failures of the fixed payload layer.
///
/// Variants are fieldless: errors never echo payload bytes or input lengths.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum FixedError {
    /// The payload length does not match the fixed schema.
    WrongPayloadLength,
    /// The caller-provided output buffer is not exactly the payload length.
    WrongBufferLength,
    /// The frame type does not match this typed payload.
    WrongFrameKind,
    /// A window increment was zero.
    ZeroWindowIncrement,
    /// A window increment exceeds the 31-bit field bound.
    WindowIncrementOutOfRange,
    /// `GOAWAY.last_stream_id` exceeds the 31-bit field bound.
    LastStreamIdOutOfRange,
}

impl FixedError {
    /// Static diagnostic text. Contains no input bytes.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::WrongPayloadLength => "payload length does not match the fixed schema",
            Self::WrongBufferLength => "output buffer length does not match the fixed payload",
            Self::WrongFrameKind => "frame type does not match the fixed payload",
            Self::ZeroWindowIncrement => "window increment is zero",
            Self::WindowIncrementOutOfRange => "window increment exceeds 31 bits",
            Self::LastStreamIdOutOfRange => "GOAWAY last_stream_id exceeds 31 bits",
        }
    }
}

impl fmt::Display for FixedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for FixedError {}

/// Convert an exactly-sized payload into a fixed array without heap use.
fn fixed_bytes<const N: usize>(payload: &[u8]) -> Result<[u8; N], FixedError> {
    if payload.len() != N {
        return Err(FixedError::WrongPayloadLength);
    }
    let mut bytes = [0u8; N];
    bytes.copy_from_slice(payload);
    Ok(bytes)
}

fn copy_fixed(out: &mut [u8], bytes: &[u8]) -> Result<(), FixedError> {
    if out.len() != bytes.len() {
        return Err(FixedError::WrongBufferLength);
    }
    out.copy_from_slice(bytes);
    Ok(())
}

fn validate_window_increment(increment: u32) -> Result<(), FixedError> {
    if increment == 0 {
        return Err(FixedError::ZeroWindowIncrement);
    }
    if increment > MAX_WINDOW_INCREMENT {
        return Err(FixedError::WindowIncrementOutOfRange);
    }
    Ok(())
}

/// `STREAM_WINDOW` (`0x07`): a non-zero 31-bit window increment.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StreamWindow {
    increment: u32,
}

impl StreamWindow {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::StreamWindow;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 4;

    /// Validate a stream window increment (`1..=0x7FFF_FFFF`).
    pub fn new(increment: u32) -> Result<Self, FixedError> {
        validate_window_increment(increment)?;
        Ok(Self { increment })
    }

    /// The validated increment.
    #[must_use]
    pub const fn increment(self) -> u32 {
        self.increment
    }

    /// Parse exactly four big-endian payload bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, FixedError> {
        let bytes = fixed_bytes::<4>(payload)?;
        Self::new(u32::from_be_bytes(bytes))
    }

    /// Encode into a fixed four-byte buffer.
    #[must_use]
    pub fn encode(&self) -> [u8; 4] {
        self.increment.to_be_bytes()
    }

    /// Encode into a caller buffer, requiring exactly four bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), FixedError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte header for a stream ID.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, FixedError> {
        if frame.header().kind() != Self::KIND {
            return Err(FixedError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// `CONN_WINDOW` (`0x0A`): a non-zero 31-bit connection window increment.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ConnWindow {
    increment: u32,
}

impl ConnWindow {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::ConnWindow;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 4;

    /// Validate a connection window increment (`1..=0x7FFF_FFFF`).
    pub fn new(increment: u32) -> Result<Self, FixedError> {
        validate_window_increment(increment)?;
        Ok(Self { increment })
    }

    /// The validated increment.
    #[must_use]
    pub const fn increment(self) -> u32 {
        self.increment
    }

    /// Parse exactly four big-endian payload bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, FixedError> {
        let bytes = fixed_bytes::<4>(payload)?;
        Self::new(u32::from_be_bytes(bytes))
    }

    /// Encode into a fixed four-byte buffer.
    #[must_use]
    pub fn encode(&self) -> [u8; 4] {
        self.increment.to_be_bytes()
    }

    /// Encode into a caller buffer, requiring exactly four bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), FixedError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte header for a stream ID.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, FixedError> {
        if frame.header().kind() != Self::KIND {
            return Err(FixedError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// `STREAM_FIN` (`0x08`): an empty payload marking half-close.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct StreamFin;

impl StreamFin {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::StreamFin;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 0;

    /// Construct the empty FIN payload.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Require an empty payload.
    pub fn parse(payload: &[u8]) -> Result<Self, FixedError> {
        fixed_bytes::<0>(payload).map(|_| Self)
    }

    /// Encode into a fixed zero-byte buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; 0] {
        []
    }

    /// Encode into a caller buffer, requiring exactly zero bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), FixedError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte header for a stream ID.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, FixedError> {
        if frame.header().kind() != Self::KIND {
            return Err(FixedError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// `STREAM_RST` (`0x09`): a raw `u16` error code.
///
/// The code registry and per-state legality are deliberately not duplicated
/// here; callers interpret the raw value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StreamRst {
    code: u16,
}

impl StreamRst {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::StreamRst;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 2;

    /// Construct a reset payload with an uninterpreted code.
    #[must_use]
    pub const fn new(code: u16) -> Self {
        Self { code }
    }

    /// The raw error code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.code
    }

    /// Parse exactly two big-endian payload bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, FixedError> {
        let bytes = fixed_bytes::<2>(payload)?;
        Ok(Self::new(u16::from_be_bytes(bytes)))
    }

    /// Encode into a fixed two-byte buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; 2] {
        self.code.to_be_bytes()
    }

    /// Encode into a caller buffer, requiring exactly two bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), FixedError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte header for a stream ID.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, FixedError> {
        if frame.header().kind() != Self::KIND {
            return Err(FixedError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// `GOAWAY` (`0x0B`): 14 bytes of drain metadata.
///
/// `last_stream_id` is a 31-bit value including 0; the high bit is rejected.
/// `code` is an uninterpreted `u16`. `retry_after_ms` and `drain_deadline_ms`
/// are uninterpreted `u32` values; timing and error-code legality belong to
/// the session layer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct GoAway {
    last_stream_id: u32,
    code: u16,
    retry_after_ms: u32,
    drain_deadline_ms: u32,
}

impl GoAway {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::GoAway;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 14;

    /// Construct a GOAWAY payload.
    ///
    /// `last_stream_id` must be `0..=0x7FFF_FFFF`. The other fields are kept
    /// raw and are not validated against the error-code or timing registries.
    pub fn new(
        last_stream_id: u32,
        code: u16,
        retry_after_ms: u32,
        drain_deadline_ms: u32,
    ) -> Result<Self, FixedError> {
        if last_stream_id > MAX_STREAM_ID {
            return Err(FixedError::LastStreamIdOutOfRange);
        }
        Ok(Self {
            last_stream_id,
            code,
            retry_after_ms,
            drain_deadline_ms,
        })
    }

    /// Highest stream the peer should consider processed (31-bit, 0 allowed).
    #[must_use]
    pub const fn last_stream_id(self) -> u32 {
        self.last_stream_id
    }

    /// Raw error code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.code
    }

    /// Raw retry hint in milliseconds.
    #[must_use]
    pub const fn retry_after_ms(self) -> u32 {
        self.retry_after_ms
    }

    /// Raw drain deadline in milliseconds.
    #[must_use]
    pub const fn drain_deadline_ms(self) -> u32 {
        self.drain_deadline_ms
    }

    /// Parse exactly fourteen big-endian payload bytes.
    ///
    /// Layout: `last_stream_id u32 | code u16 | retry_after_ms u32 |
    /// drain_deadline_ms u32`.
    pub fn parse(payload: &[u8]) -> Result<Self, FixedError> {
        let bytes = fixed_bytes::<14>(payload)?;
        Self::new(
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            u16::from_be_bytes([bytes[4], bytes[5]]),
            u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
            u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]),
        )
    }

    /// Encode into a fixed fourteen-byte buffer.
    #[must_use]
    pub fn encode(&self) -> [u8; 14] {
        let mut bytes = [0u8; 14];
        bytes[0..4].copy_from_slice(&self.last_stream_id.to_be_bytes());
        bytes[4..6].copy_from_slice(&self.code.to_be_bytes());
        bytes[6..10].copy_from_slice(&self.retry_after_ms.to_be_bytes());
        bytes[10..14].copy_from_slice(&self.drain_deadline_ms.to_be_bytes());
        bytes
    }

    /// Encode into a caller buffer, requiring exactly fourteen bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), FixedError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte connection-level header.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, FixedError> {
        if frame.header().kind() != Self::KIND {
            return Err(FixedError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// `PING` (`0x0C`): eight opaque bytes.
///
/// The value is intentionally hidden from `Debug`; it is not local state and
/// may be used as a correlation token.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Ping {
    value: [u8; 8],
}

impl fmt::Debug for Ping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ping").finish_non_exhaustive()
    }
}

impl Ping {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::Ping;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 8;

    /// Construct a ping with an opaque eight-byte value.
    #[must_use]
    pub const fn new(value: [u8; 8]) -> Self {
        Self { value }
    }

    /// The opaque value, preserved verbatim.
    #[must_use]
    pub const fn value(self) -> [u8; 8] {
        self.value
    }

    /// Parse exactly eight opaque payload bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, FixedError> {
        Ok(Self::new(fixed_bytes::<8>(payload)?))
    }

    /// Encode into a fixed eight-byte buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; 8] {
        self.value
    }

    /// Encode into a caller buffer, requiring exactly eight bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), FixedError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte connection-level header.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, FixedError> {
        if frame.header().kind() != Self::KIND {
            return Err(FixedError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// `PONG` (`0x0D`): eight opaque bytes that must echo a `PING`.
///
/// Echo equality is a session-layer check; this type only preserves the bytes.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Pong {
    value: [u8; 8],
}

impl fmt::Debug for Pong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pong").finish_non_exhaustive()
    }
}

impl Pong {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::Pong;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 8;

    /// Construct a pong with an opaque eight-byte value.
    #[must_use]
    pub const fn new(value: [u8; 8]) -> Self {
        Self { value }
    }

    /// The opaque value, preserved verbatim.
    #[must_use]
    pub const fn value(self) -> [u8; 8] {
        self.value
    }

    /// Parse exactly eight opaque payload bytes.
    pub fn parse(payload: &[u8]) -> Result<Self, FixedError> {
        Ok(Self::new(fixed_bytes::<8>(payload)?))
    }

    /// Encode into a fixed eight-byte buffer.
    #[must_use]
    pub const fn encode(&self) -> [u8; 8] {
        self.value
    }

    /// Encode into a caller buffer, requiring exactly eight bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), FixedError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte connection-level header.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, FixedError> {
        if frame.header().kind() != Self::KIND {
            return Err(FixedError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

#[cfg(test)]
mod tests;
