//! Boreas Next (v4) `STREAM_OPEN` body schema (B1d).
//!
//! This module implements the fixed 56-byte `STREAM_OPEN` payload from the
//! session contract §5.3. Offsets are relative to the first payload byte (the
//! byte after the 16-byte B1a header) and every integer is big-endian:
//!
//! | offset | len | field |
//! |---:|---:|---|
//! | 0 | 1 | `class` |
//! | 1 | 1 | `reserved` (must be zero) |
//! | 2 | 8 | `request_id` |
//! | 10 | 8 | `auth_epoch` |
//! | 18 | 2 | `target_core` |
//! | 20 | 4 | `capability` |
//! | 24 | 16 | `address_ref` |
//! | 40 | 16 | `idempotency_key` |
//!
//! # Structural checks only
//!
//! Exactly two decisions are made here, both from the §5.3 split table: the
//! payload is exactly [`STREAM_OPEN_LEN`] bytes, and the `reserved` byte is
//! zero. Both are structural; the caller maps them to the session-layer
//! `GOAWAY(FRAME_SIZE_ERROR)` / `PROTOCOL_ERROR`. Everything else is carried
//! verbatim.
//!
//! `parse` returns [`OpenError::WrongPayloadLength`] for a short or long body
//! and [`OpenError::NonZeroReserved`] when the reserved byte is set. There is
//! no "best effort" reading of a malformed body.
//!
//! # Deliberately opaque fields
//!
//! * `class` is an opaque `u8`. Its values are *not* a registry here: the §6.1
//!   class table, the role/state legality of a class, and the mapping of an
//!   unknown class to `RST(UNSUPPORTED_CLASS)` all belong to the session
//!   layer. An unknown class is still a structurally valid body, and the
//!   stream ID it arrived on is still burned (§6.2). Rejecting it here would
//!   turn a recoverable per-stream outcome into a connection error.
//! * `request_id`, `auth_epoch`, `target_core`, `capability`, `address_ref`,
//!   and `idempotency_key` are carried verbatim. This layer does not know
//!   whether `request_id` / `idempotency_key` must be non-zero (that depends
//!   on whether the class is transactional), whether `auth_epoch` is current,
//!   whether `target_core` is this machine, whether `capability` is inside
//!   `granted_classes`, or whether `address_ref` belongs to the session. Those
//!   are the per-`STREAM_OPEN` re-checks in §6.2, and an all-zero
//!   `address_ref` is legal ("not applicable").
//!
//! This module therefore makes no assumption about allowed routes, grants, or
//! trust/epoch state, and exposes no policy decision.
//!
//! # Not implemented here
//!
//! `HELLO`/`HELLO_ACK`, `AUTH`/`AUTH_RESULT`, `STREAM_DATA`, the §6.4 code
//! registry, stream state machines, and the envelope itself. There is no
//! `transport_id` / `session_id` field: the connection already fixes both, and
//! the first request body is sent as the stream's first `STREAM_DATA`, not
//! inside `STREAM_OPEN`.
//!
//! Pairing is explicit and heap-free:
//!
//! ```text
//! decode: StreamOpen::parse(frame.payload())  or  StreamOpen::parse_frame(&frame)
//! encode: let header = payload.header(stream_id)?;   // FrameHeader, non-zero 31-bit ID
//!         let body = payload.encode();                // [u8; 56]
//!         payload.encode_into(&mut caller_buffer)     // exact-length check
//! ```
//!
//! The module performs no I/O, allocates nothing, and does not panic on
//! untrusted payload bytes or stream IDs.

use std::fmt;

use super::frame::{Frame, FrameError, FrameHeader, FrameKind};

/// Exact encoded length of a `STREAM_OPEN` payload
/// (`1 + 1 + 8 + 8 + 2 + 4 + 16 + 16`).
pub const STREAM_OPEN_LEN: usize = 56;

/// The only legal value of the `reserved` byte.
const RESERVED_ZERO: u8 = 0;

/// Failures of the `STREAM_OPEN` schema layer.
///
/// Variants are fieldless: an error never echoes payload bytes, field values,
/// stream IDs, or input lengths.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum OpenError {
    /// The payload is not exactly [`STREAM_OPEN_LEN`] bytes.
    WrongPayloadLength,
    /// The `reserved` byte is not zero.
    NonZeroReserved,
    /// The caller-provided output buffer is not exactly [`STREAM_OPEN_LEN`].
    WrongBufferLength,
    /// The frame is not a `STREAM_OPEN`.
    WrongFrameKind,
}

impl OpenError {
    /// Static diagnostic text. Contains no input bytes.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::WrongPayloadLength => "STREAM_OPEN payload is not exactly 56 bytes",
            Self::NonZeroReserved => "STREAM_OPEN reserved byte is not zero",
            Self::WrongBufferLength => "output buffer length does not match the payload",
            Self::WrongFrameKind => "frame type is not STREAM_OPEN",
        }
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for OpenError {}

/// Require an exactly sized payload without heap use.
fn exact_payload(payload: &[u8]) -> Result<[u8; STREAM_OPEN_LEN], OpenError> {
    if payload.len() != STREAM_OPEN_LEN {
        return Err(OpenError::WrongPayloadLength);
    }
    let mut bytes = [0u8; STREAM_OPEN_LEN];
    bytes.copy_from_slice(payload);
    Ok(bytes)
}

/// Copy one `N`-byte field out of a fixed body at an internal constant
/// offset. Every call site uses a compile-time offset inside the body, so the
/// slice cannot be out of range.
fn field<const N: usize>(payload: &[u8; STREAM_OPEN_LEN], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&payload[offset..offset + N]);
    out
}

/// Copy an encoded body into a caller buffer, requiring an exact length.
fn copy_fixed(out: &mut [u8], bytes: &[u8]) -> Result<(), OpenError> {
    if out.len() != bytes.len() {
        return Err(OpenError::WrongBufferLength);
    }
    out.copy_from_slice(bytes);
    Ok(())
}

/// Inputs for [`StreamOpen::new`].
///
/// Every field is encoded verbatim and no cross-field rule exists at this
/// layer, so plain fields are structurally safe here. In particular a zero
/// `request_id` or an all-zero `idempotency_key` is accepted: §5.3 requires
/// non-zero only for transactional classes, and whether a class is
/// transactional is a session-layer fact this module does not hold.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct StreamOpenFields {
    /// Opaque stream class byte; unknown values are not rejected here.
    pub class: u8,
    /// Transaction identifier, preserved as a raw `u64`.
    pub request_id: u64,
    /// Claimed authorization epoch, preserved as a raw `u64`.
    pub auth_epoch: u64,
    /// Claimed target core, preserved as a raw `u16`.
    pub target_core: u16,
    /// Capability bitmap, preserved as a raw `u32`.
    pub capability: u32,
    /// Sixteen-byte address reference; all zero means "not applicable".
    pub address_ref: [u8; 16],
    /// Sixteen-byte idempotency key, preserved verbatim.
    pub idempotency_key: [u8; 16],
}

impl fmt::Debug for StreamOpenFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Field values are opaque payload data and are never echoed.
        f.debug_struct("StreamOpenFields").finish_non_exhaustive()
    }
}

/// `STREAM_OPEN` (`0x05`): a validated 56-byte stream-open body.
///
/// The `reserved` byte is not a field: it is always written as zero and must
/// be zero on parse, so the typed API cannot carry a non-zero reserved byte.
/// Fields stay private so a value always satisfies the two structural checks.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct StreamOpen {
    class: u8,
    request_id: u64,
    auth_epoch: u64,
    target_core: u16,
    capability: u32,
    address_ref: [u8; 16],
    idempotency_key: [u8; 16],
}

impl fmt::Debug for StreamOpen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `class` is opaque and the remaining fields may carry identifiers or
        // correlation secrets; none are echoed.
        f.debug_struct("StreamOpen").finish_non_exhaustive()
    }
}

impl StreamOpen {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::StreamOpen;
    /// Exact payload length on the wire.
    pub const PAYLOAD_LEN: u32 = 56;

    /// Construct a body from structurally safe fields.
    ///
    /// No field is validated or interpreted; only `parse` adds the
    /// `reserved` check because this constructor always encodes it as zero.
    #[must_use]
    pub const fn new(fields: StreamOpenFields) -> Self {
        Self {
            class: fields.class,
            request_id: fields.request_id,
            auth_epoch: fields.auth_epoch,
            target_core: fields.target_core,
            capability: fields.capability,
            address_ref: fields.address_ref,
            idempotency_key: fields.idempotency_key,
        }
    }

    /// Opaque stream class byte, exactly as received.
    #[must_use]
    pub const fn class(self) -> u8 {
        self.class
    }

    /// Raw transaction identifier.
    #[must_use]
    pub const fn request_id(self) -> u64 {
        self.request_id
    }

    /// Raw claimed authorization epoch.
    #[must_use]
    pub const fn auth_epoch(self) -> u64 {
        self.auth_epoch
    }

    /// Raw claimed target core.
    #[must_use]
    pub const fn target_core(self) -> u16 {
        self.target_core
    }

    /// Raw capability bitmap.
    #[must_use]
    pub const fn capability(self) -> u32 {
        self.capability
    }

    /// Raw sixteen-byte address reference; all zero means "not applicable".
    #[must_use]
    pub const fn address_ref(self) -> [u8; 16] {
        self.address_ref
    }

    /// Raw sixteen-byte idempotency key.
    #[must_use]
    pub const fn idempotency_key(self) -> [u8; 16] {
        self.idempotency_key
    }

    /// The same fields this body was built from, for callers that prefer a
    /// single struct over seven getter calls.
    #[must_use]
    pub const fn fields(self) -> StreamOpenFields {
        StreamOpenFields {
            class: self.class,
            request_id: self.request_id,
            auth_epoch: self.auth_epoch,
            target_core: self.target_core,
            capability: self.capability,
            address_ref: self.address_ref,
            idempotency_key: self.idempotency_key,
        }
    }

    /// Parse exactly 56 big-endian payload bytes.
    ///
    /// Only the length and the `reserved` byte are checked. Field values,
    /// including `class`, are preserved without interpretation.
    pub fn parse(payload: &[u8]) -> Result<Self, OpenError> {
        let bytes = exact_payload(payload)?;
        if bytes[1] != RESERVED_ZERO {
            return Err(OpenError::NonZeroReserved);
        }
        Ok(Self {
            class: bytes[0],
            request_id: u64::from_be_bytes(field(&bytes, 2)),
            auth_epoch: u64::from_be_bytes(field(&bytes, 10)),
            target_core: u16::from_be_bytes(field(&bytes, 18)),
            capability: u32::from_be_bytes(field(&bytes, 20)),
            address_ref: field(&bytes, 24),
            idempotency_key: field(&bytes, 40),
        })
    }

    /// Encode into a fixed 56-byte body. `reserved` is always written as zero.
    #[must_use]
    pub fn encode(&self) -> [u8; STREAM_OPEN_LEN] {
        let mut bytes = [0u8; STREAM_OPEN_LEN];
        bytes[0] = self.class;
        bytes[1] = RESERVED_ZERO;
        bytes[2..10].copy_from_slice(&self.request_id.to_be_bytes());
        bytes[10..18].copy_from_slice(&self.auth_epoch.to_be_bytes());
        bytes[18..20].copy_from_slice(&self.target_core.to_be_bytes());
        bytes[20..24].copy_from_slice(&self.capability.to_be_bytes());
        bytes[24..40].copy_from_slice(&self.address_ref);
        bytes[40..56].copy_from_slice(&self.idempotency_key);
        bytes
    }

    /// Encode into a caller buffer, requiring exactly 56 bytes.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), OpenError> {
        copy_fixed(out, &self.encode())
    }

    /// Pair with a validated 16-byte header for a stream ID.
    ///
    /// The header layer owns the ID rule: `STREAM_OPEN` is a stream frame, so
    /// stream ID 0 and any ID above `0x7FFF_FFFF` are rejected here. Both
    /// parities are accepted because this layer does not infer initiator or
    /// responder roles.
    pub fn header(&self, stream_id: u32) -> Result<FrameHeader, FrameError> {
        FrameHeader::new(Self::KIND, stream_id, Self::PAYLOAD_LEN)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    ///
    /// A `STREAM_OPEN` frame whose declared body is not 56 bytes is
    /// structurally legal at the envelope layer (`1..=8192`) and is rejected
    /// here instead, which is why the payload length is re-checked.
    pub fn parse_frame(frame: &Frame) -> Result<Self, OpenError> {
        if frame.header().kind() != Self::KIND {
            return Err(OpenError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

#[cfg(test)]
mod tests;
