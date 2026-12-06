//! Boreas Next (v4) structural `HELLO` / `HELLO_ACK` codec (B1b candidate).
//!
//! This module implements the field semantics of the session contract §4.2 and
//! the structural half of §4.4. It is **not** a handshake state machine and it
//! does not decide whether a peer may enter the multiplexed session.
//!
//! # Encoding choice: integer-keyed definite maps
//!
//! Both payloads are definite-length CBOR maps with unsigned integer keys in
//! schema field order, `1..=N`. Nested records (`target_core`, `limits`) are
//! definite maps with keys `1..=M`; lane ceilings are a definite array of
//! exactly eight `u32` entries (`class 1..=8` at index `0..=7`). There are no
//! text keys, no optional fields, no indefinite lengths, and no extension
//! fields.
//!
//! This shape was chosen over a positional top-level array because the crate
//! already exposes a deterministic-CBOR validator
//! ([`crate::validate_deterministic_cbor`]) that checks map key order,
//! duplicate keys, shortest integers and trailing bytes. The small local
//! cursor below only re-reads bytes that the validator has already accepted;
//! it is not a second general-purpose CBOR parser. Field names in a positional
//! array would be just as positional but harder to review, so maps with keys
//! `1..=N` are the candidate.
//!
//! # Exact payload cap
//!
//! Both payloads are `1..=1024` bytes on the wire. This codec rejects an empty
//! payload and anything above [`MAX_HELLO_BYTES`] before validation. The
//! schema is fixed-width and never changes shape with input values, so every
//! valid encoding is far below the cap. Header pairing always uses stream ID 0.
//!
//! # What this codec verifies
//!
//! Structural only:
//!
//! * deterministic CBOR, no trailing bytes, no duplicate or unknown keys;
//! * `net_id` is exactly 16 bytes and not all zero;
//! * `target_core.node_id` and `target_core.identity_generation` are non-zero;
//! * `version_min..=version_max` covers protocol version 1;
//! * `mode` is one of the five §3 values (`0=device`, `1=group`, `2=core`,
//!   `3=anonymous`, `4=enrollment`);
//! * limits: `conn_window > 0`, `stream_window` is non-zero and no larger than
//!   `conn_window`, `max_streams` is `1..=64`, `max_frame` is `1..=16384`;
//! * each lane ceiling is a `u32` and the sum of all eight ceilings does not
//!   exceed `conn_window` (zero disables that lane, and the entry is still
//!   encoded so the array has stable positions);
//! * re-encoding the decoded value reproduces the input bytes exactly.
//!
//! # What this codec deliberately does **not** verify
//!
//! The following are claims for the session/authority layers, not codec facts:
//!
//! * `net_id` equality with the local `NetworkID` (§4.4 #1);
//! * `target_core` equality with this machine and its current generation
//!   (§4.4 #2);
//! * role allow-list membership, `mode` agreement with the authenticated role,
//!   and channel-type/mode compatibility (§3.2, §4.4 #3–4);
//! * whether the authenticated identity is still current, unrevoked and
//!   directory-fresh (§4.4 #5);
//! * whether `conn_epoch` is non-zero (§4.4 #10). It is preserved verbatim;
//!   zero is structurally legal here so the session can map it to
//!   `GOAWAY(PROTOCOL_ERROR)` rather than losing the distinction at the codec
//!   boundary;
//! * `capabilities` known-bit membership and any separate capability grant
//!   (§4.4 #8). There is no v4 capability registry in this crate yet, and the
//!   proposed grant verification is a separate pending decision;
//! * `classes` / `granted_classes` being a subset of the role's allowed set
//!   (§3.5, §4.4 #9);
//! * `HELLO_ACK.version` matching the negotiated version, `conn_epoch` echo
//!   equality, and `server_time` freshness/skew;
//! * anything about `transport_id` beyond its exact 16-byte width. It is a
//!   correlation value chosen by the server, never a credential, nonce, MAC
//!   input, key, route permission or revocation right. It is also not the
//!   lifecycle contract's derived `session_id`.
//!
//! In particular, this module does not infer route, revocation, ATTACH,
//! ADDRESS, BUSINESS or CONTROL authority from `capabilities`, `classes`,
//! `mode`, `limits` or `transport_id`. Those remain per-operation decisions.
//! `conn_epoch` and `transport_id` are correlation values only: never a nonce,
//! a MAC input, or key material (§4.3).
//!
//! # Lane ceilings (fixed direction, candidate)
//!
//! `limits.lanes` is the candidate fixed split: each stream class has one
//! independent ceiling per direction, established at handshake time and never
//! increased by a later frame. There is no dynamic grant field. A zero entry
//! means "this class has no lane in this session". The session layer still
//! checks that the enabled set matches the role's `granted_classes`, that the
//! sum relationship is acceptable for its own advertised `conn_window` policy,
//! and that per-lane accounting never exceeds the ceiling. Candidate I1
//! (`sum == conn_budget`) is intentionally not frozen here: this codec accepts
//! `sum <= conn_window` because `conn_window` is the advertised receive total,
//! not a separate `conn_budget` field.
//!
//! # Wire schema
//!
//! `HELLO` (frame `0x01`, stream `0`, `1..=1024` bytes):
//!
//! ```text
//! 1  version_min             u8
//! 2  version_max             u8
//! 3  net_id                  bstr(16), non-zero
//! 4  target_core             map {
//!      1 node_id              u16, non-zero
//!      2 identity_generation  u64, non-zero
//!    }
//! 5  mode                    u8, 0..=4
//! 6  capabilities            u64
//! 7  limits                  map {
//!      1 conn_window          u32, > 0
//!      2 stream_window        u32, > 0 and <= conn_window
//!      3 max_streams          u16, 1..=64
//!      4 max_frame            u32, 1..=16384
//!      5 lanes                array(8) of u32; index 0 = class 1, 0 disables
//!    }
//! 8  classes                 u16 bitmap
//! 9  conn_epoch              u64
//! ```
//!
//! `HELLO_ACK` (frame `0x02`, stream `0`, `1..=1024` bytes):
//!
//! ```text
//! 1  version                 u8
//! 2  net_id                  bstr(16), non-zero
//! 3  transport_id            bstr(16)
//! 4  limits                  same map as HELLO.limits
//! 5  granted_classes         u16 bitmap
//! 6  conn_epoch              u64, echoed claim
//! 7  server_time             u64, microseconds
//! ```
//!
//! # Integration
//!
//! Pairing is explicit:
//!
//! ```text
//! decode: Hello::parse(frame.payload())  or  Hello::parse_frame(&frame)
//! encode: let header = hello.header()?;   // FrameHeader, stream 0
//!         let body = hello.encode();      // Vec<u8>, <= 1024
//! ```
//!
//! The module performs no I/O, keeps no state, allocates only the encoded
//! `Vec` (at most 1024 bytes for a valid payload), and does not panic on
//! untrusted bytes.

use std::fmt;

use super::frame::{Frame, FrameError, FrameHeader, FrameKind};

/// Maximum accepted `HELLO` / `HELLO_ACK` payload length.
pub const MAX_HELLO_BYTES: usize = 1_024;

/// Number of v4 stream classes with a lane position.
pub const LANE_COUNT: usize = 8;

/// Highest number of concurrent streams a `limits` record may advertise.
pub const MAX_STREAMS_LIMIT: u16 = 64;

/// Highest `max_frame` a `limits` record may advertise.
pub const MAX_FRAME_LIMIT: u32 = super::frame::MAX_FRAME_PAYLOAD;

/// Protocol version that a `HELLO` version range must cover.
pub const HELLO_VERSION: u8 = 1;

/// Length of every network / transport identifier field.
pub const ID_LEN: usize = 16;

/// Schema depth bound handed to the deterministic-CBOR validator.
///
/// Root map (depth 0) -> nested map or limits value (1) -> nested field or
/// lane array (2) -> lane element (3). Four leaves one spare level.
const MAX_HELLO_DEPTH: usize = 4;

/// Structural `HELLO` / `HELLO_ACK` failures.
///
/// Variants are fieldless: an error never echoes peer bytes, identifiers,
/// epochs or limits.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum HelloError {
    /// The payload is empty; `HELLO` is at least one encoded item.
    EmptyPayload,
    /// The payload exceeds [`MAX_HELLO_BYTES`].
    TooLarge,
    /// The deterministic-CBOR validator rejected the bytes (non-shortest
    /// integer, indefinite length, duplicate/out-of-order key, trailing bytes,
    /// unsupported major type, or depth/length limit).
    NotCanonical,
    /// The bytes are canonical CBOR but not this exact schema (wrong map
    /// cardinality, wrong field key, wrong major type, or fixed-width field
    /// overflow).
    WrongSchema,
    /// `mode` is outside the five-value §3 registry.
    UnknownMode,
    /// `version_min..=version_max` does not cover [`HELLO_VERSION`].
    InvalidVersionRange,
    /// `net_id` is all zero.
    ZeroNetId,
    /// `target_core.node_id` or `target_core.identity_generation` is zero.
    InvalidTargetCore,
    /// A limits field is outside its structural bound.
    InvalidLimits,
    /// Lane ceilings sum to more than `limits.conn_window`.
    InvalidLaneTotal,
    /// The frame type is not the type this payload decodes from.
    WrongFrameKind,
    /// A caller output buffer is not exactly the encoded payload length.
    WrongBufferLength,
}

impl HelloError {
    /// Static diagnostic text. Contains no input bytes or numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::EmptyPayload => "HELLO payload is empty",
            Self::TooLarge => "HELLO payload exceeds 1024 bytes",
            Self::NotCanonical => "payload is not canonical deterministic CBOR",
            Self::WrongSchema => "payload is not the HELLO/HELLO_ACK schema",
            Self::UnknownMode => "HELLO mode is outside the registered values",
            Self::InvalidVersionRange => "HELLO version range does not cover version 1",
            Self::ZeroNetId => "HELLO net_id is all zero",
            Self::InvalidTargetCore => "HELLO target_core node or generation is zero",
            Self::InvalidLimits => "HELLO limits field is outside its structural bound",
            Self::InvalidLaneTotal => "HELLO lane ceilings sum to more than the connection window",
            Self::WrongFrameKind => "frame type does not match the handshake payload",
            Self::WrongBufferLength => "output buffer length does not match the payload",
        }
    }
}

impl fmt::Display for HelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for HelloError {}

/// §3.2 `HELLO.mode` registry.
///
/// The codec accepts all five values. Channel-type/role compatibility is a
/// session decision: BWG3 admits `0/1/2`, the BID-1 channel admits `3/4`, and
/// `mode` must agree with the authenticated role.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Mode {
    /// `0=device`.
    Device = 0,
    /// `1=group`.
    Group = 1,
    /// `2=core`.
    Core = 2,
    /// `3=anonymous`.
    Anonymous = 3,
    /// `4=enrollment`.
    Enrollment = 4,
}

impl Mode {
    /// Every registered mode, in wire order.
    pub const ALL: [Self; 5] = [
        Self::Device,
        Self::Group,
        Self::Core,
        Self::Anonymous,
        Self::Enrollment,
    ];

    /// Decode a mode byte; anything outside `0..=4` is unknown.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Device),
            1 => Some(Self::Group),
            2 => Some(Self::Core),
            3 => Some(Self::Anonymous),
            4 => Some(Self::Enrollment),
            _ => None,
        }
    }

    /// Wire value of this mode.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for Mode {
    type Error = HelloError;

    fn try_from(code: u8) -> Result<Self, Self::Error> {
        Self::from_code(code).ok_or(HelloError::UnknownMode)
    }
}

/// Eight per-class ceilings, indexed by `class - 1`.
///
/// `0` disables a class for this session direction. The full eight-element
/// array is always encoded, so a lane's position never depends on which other
/// lanes are enabled.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LaneCeilings {
    ceilings: [u32; LANE_COUNT],
}

impl LaneCeilings {
    /// All lanes disabled.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            ceilings: [0u32; LANE_COUNT],
        }
    }

    /// Copy an array where index `0` is class `1` and index `7` is class `8`.
    #[must_use]
    pub const fn from_array(ceilings: [u32; LANE_COUNT]) -> Self {
        Self { ceilings }
    }

    /// The raw array, index `0` = class `1`.
    #[must_use]
    pub const fn as_array(&self) -> [u32; LANE_COUNT] {
        self.ceilings
    }

    /// Ceiling for class `1..=8`; `Some(0)` means disabled, `None` means not a
    /// registered class.
    #[must_use]
    pub const fn ceiling(self, class: u8) -> Option<u32> {
        if class == 0 || class > LANE_COUNT as u8 {
            return None;
        }
        Some(self.ceilings[(class - 1) as usize])
    }

    /// Whether class `1..=8` has a non-zero lane.
    #[must_use]
    pub const fn is_enabled(self, class: u8) -> bool {
        matches!(self.ceiling(class), Some(value) if value != 0)
    }

    /// Sum of all eight ceilings. Cannot overflow `u64`.
    #[must_use]
    pub fn total(self) -> u64 {
        self.ceilings.iter().map(|value| u64::from(*value)).sum()
    }
}

/// Structural `limits` record shared by both handshake frames.
///
/// These are the receiver's advertised maxima; "only smaller than local" and
/// role/policy fitness belong to the session layer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Limits {
    conn_window: u32,
    stream_window: u32,
    max_streams: u16,
    max_frame: u32,
    lanes: LaneCeilings,
}

impl Limits {
    /// Build a structurally valid limits record.
    ///
    /// * `conn_window > 0`
    /// * `0 < stream_window <= conn_window`
    /// * `1 <= max_streams <= 64`
    /// * `1 <= max_frame <= 16384`
    /// * `sum(lanes) <= conn_window`; individual zero entries disable a lane
    ///
    /// No dynamic-grant, per-role lane-set or "not larger than local" check is
    /// made here.
    pub fn new(
        conn_window: u32,
        stream_window: u32,
        max_streams: u16,
        max_frame: u32,
        lanes: LaneCeilings,
    ) -> Result<Self, HelloError> {
        if conn_window == 0
            || stream_window == 0
            || stream_window > conn_window
            || max_streams == 0
            || max_streams > MAX_STREAMS_LIMIT
            || max_frame == 0
            || max_frame > MAX_FRAME_LIMIT
        {
            return Err(HelloError::InvalidLimits);
        }
        if lanes.total() > u64::from(conn_window) {
            return Err(HelloError::InvalidLaneTotal);
        }
        Ok(Self {
            conn_window,
            stream_window,
            max_streams,
            max_frame,
            lanes,
        })
    }

    /// Advertised per-direction connection window.
    #[must_use]
    pub const fn conn_window(self) -> u32 {
        self.conn_window
    }

    /// Advertised per-stream window.
    #[must_use]
    pub const fn stream_window(self) -> u32 {
        self.stream_window
    }

    /// Advertised concurrent stream limit.
    #[must_use]
    pub const fn max_streams(self) -> u16 {
        self.max_streams
    }

    /// Advertised maximum frame payload.
    #[must_use]
    pub const fn max_frame(self) -> u32 {
        self.max_frame
    }

    /// Per-class lane ceilings.
    #[must_use]
    pub const fn lanes(self) -> LaneCeilings {
        self.lanes
    }
}

/// `HELLO.target_core`: a claim about the machine the initiator expects.
///
/// The codec checks only non-zero structure. It never compares these values
/// with local identity; that is §4.4 #2.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TargetCore {
    node_id: u16,
    identity_generation: u64,
}

impl TargetCore {
    /// Build a non-zero target claim.
    pub fn new(node_id: u16, identity_generation: u64) -> Result<Self, HelloError> {
        if node_id == 0 || identity_generation == 0 {
            return Err(HelloError::InvalidTargetCore);
        }
        Ok(Self {
            node_id,
            identity_generation,
        })
    }

    /// Claimed target node.
    #[must_use]
    pub const fn node_id(self) -> u16 {
        self.node_id
    }

    /// Claimed target identity generation.
    #[must_use]
    pub const fn identity_generation(self) -> u64 {
        self.identity_generation
    }
}

/// Inputs for [`Hello::new`].
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct HelloFields {
    /// Lowest protocol version the initiator supports.
    pub version_min: u8,
    /// Highest protocol version the initiator supports.
    pub version_max: u8,
    /// Claimed network identifier; exactly 16 bytes and non-zero.
    pub net_id: [u8; ID_LEN],
    /// Claimed target Core and generation.
    pub target_core: TargetCore,
    /// §3 mode, structurally validated against the five-value registry.
    pub mode: Mode,
    /// Raw capability bitmap claim. Bits and grants are caller verified.
    pub capabilities: u64,
    /// Receiver limits, including lane ceilings.
    pub limits: Limits,
    /// Raw stream-class bitmap claim. Role-subset checks, including any high
    /// bit that names no registered class, are caller verified.
    pub classes: u16,
    /// Correlation epoch claim. Zero is preserved for the caller to reject.
    pub conn_epoch: u64,
}

impl fmt::Debug for HelloFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelloFields").finish_non_exhaustive()
    }
}

/// `HELLO` (`0x01`): initiator declaration.
///
/// Every field is a claim. Possession of a valid `HELLO` proves nothing; the
/// session layer must compare it with the authenticated channel facts. See the
/// module documentation for the exact split.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Hello {
    version_min: u8,
    version_max: u8,
    net_id: [u8; ID_LEN],
    target_core: TargetCore,
    mode: Mode,
    capabilities: u64,
    limits: Limits,
    classes: u16,
    conn_epoch: u64,
}

impl fmt::Debug for Hello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hello").finish_non_exhaustive()
    }
}

impl Hello {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::Hello;
    /// Maximum encoded payload length.
    pub const MAX_PAYLOAD_LEN: usize = MAX_HELLO_BYTES;

    /// Build a `HELLO` from structurally valid fields.
    ///
    /// `net_id` and the version range are checked here. `target_core` and
    /// `limits` are already validated by their constructors. `capabilities`,
    /// `classes`, `conn_epoch` and all authority comparisons stay caller-side.
    pub fn new(fields: HelloFields) -> Result<Self, HelloError> {
        if fields.version_min > fields.version_max
            || !(fields.version_min..=fields.version_max).contains(&HELLO_VERSION)
        {
            return Err(HelloError::InvalidVersionRange);
        }
        if is_zero_id(&fields.net_id) {
            return Err(HelloError::ZeroNetId);
        }
        Ok(Self {
            version_min: fields.version_min,
            version_max: fields.version_max,
            net_id: fields.net_id,
            target_core: fields.target_core,
            mode: fields.mode,
            capabilities: fields.capabilities,
            limits: fields.limits,
            classes: fields.classes,
            conn_epoch: fields.conn_epoch,
        })
    }

    /// Lowest supported version.
    #[must_use]
    pub const fn version_min(self) -> u8 {
        self.version_min
    }

    /// Highest supported version.
    #[must_use]
    pub const fn version_max(self) -> u8 {
        self.version_max
    }

    /// Whether this range covers a specific version.
    #[must_use]
    pub fn covers_version(self, version: u8) -> bool {
        (self.version_min..=self.version_max).contains(&version)
    }

    /// Claimed network identifier.
    #[must_use]
    pub const fn net_id(self) -> [u8; ID_LEN] {
        self.net_id
    }

    /// Claimed target Core.
    #[must_use]
    pub const fn target_core(self) -> TargetCore {
        self.target_core
    }

    /// Declared §3 mode.
    #[must_use]
    pub const fn mode(self) -> Mode {
        self.mode
    }

    /// Raw capability bitmap (uninterpreted).
    #[must_use]
    pub const fn capabilities(self) -> u64 {
        self.capabilities
    }

    /// Advertised limits.
    #[must_use]
    pub const fn limits(self) -> Limits {
        self.limits
    }

    /// Raw class bitmap (uninterpreted).
    #[must_use]
    pub const fn classes(self) -> u16 {
        self.classes
    }

    /// Raw correlation epoch (uninterpreted; zero may arrive here).
    #[must_use]
    pub const fn conn_epoch(self) -> u64 {
        self.conn_epoch
    }

    /// The same fields this value was built from.
    #[must_use]
    pub const fn fields(self) -> HelloFields {
        HelloFields {
            version_min: self.version_min,
            version_max: self.version_max,
            net_id: self.net_id,
            target_core: self.target_core,
            mode: self.mode,
            capabilities: self.capabilities,
            limits: self.limits,
            classes: self.classes,
            conn_epoch: self.conn_epoch,
        }
    }

    /// Parse a complete `HELLO` payload.
    ///
    /// Canonicality, exact schema, field bounds and a re-encode comparison are
    /// all required. No local identity or policy value is consulted.
    pub fn parse(bytes: &[u8]) -> Result<Self, HelloError> {
        decode_common(bytes)?;
        let mut reader = Reader { bytes, position: 0 };
        reader.map_fields(9)?;

        reader.field_key(1)?;
        let version_min = reader.u8_value()?;
        reader.field_key(2)?;
        let version_max = reader.u8_value()?;
        reader.field_key(3)?;
        let net_id = reader.id()?;
        reader.field_key(4)?;
        let target_core = decode_target_core(&mut reader)?;
        reader.field_key(5)?;
        let mode = Mode::try_from(reader.u8_value()?)?;
        reader.field_key(6)?;
        let capabilities = reader.uint()?;
        reader.field_key(7)?;
        let limits = decode_limits(&mut reader)?;
        reader.field_key(8)?;
        let classes = reader.u16_value()?;
        reader.field_key(9)?;
        let conn_epoch = reader.uint()?;
        finish_reader(&reader, bytes)?;

        let hello = Self::new(HelloFields {
            version_min,
            version_max,
            net_id,
            target_core,
            mode,
            capabilities,
            limits,
            classes,
            conn_epoch,
        })?;
        if hello.encode().as_slice() != bytes {
            return Err(HelloError::NotCanonical);
        }
        Ok(hello)
    }

    /// Encode the canonical payload. The result is always `<= 1024` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        enc_head(5, 9, &mut out);
        enc_key(1, &mut out);
        enc_uint(u64::from(self.version_min), &mut out);
        enc_key(2, &mut out);
        enc_uint(u64::from(self.version_max), &mut out);
        enc_key(3, &mut out);
        enc_bstr(&self.net_id, &mut out);
        enc_key(4, &mut out);
        encode_target_core(self.target_core, &mut out);
        enc_key(5, &mut out);
        enc_uint(u64::from(self.mode.code()), &mut out);
        enc_key(6, &mut out);
        enc_uint(self.capabilities, &mut out);
        enc_key(7, &mut out);
        encode_limits(self.limits, &mut out);
        enc_key(8, &mut out);
        enc_uint(u64::from(self.classes), &mut out);
        enc_key(9, &mut out);
        enc_uint(self.conn_epoch, &mut out);
        out
    }

    /// Copy the canonical payload into a caller buffer of exactly its length.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), HelloError> {
        let bytes = self.encode();
        if out.len() != bytes.len() {
            return Err(HelloError::WrongBufferLength);
        }
        out.copy_from_slice(&bytes);
        Ok(())
    }

    /// Pair this payload with its 16-byte connection-level header.
    pub fn header(&self) -> Result<FrameHeader, FrameError> {
        let len =
            u32::try_from(self.encode().len()).map_err(|_| FrameError::PayloadLengthOutOfRange)?;
        FrameHeader::new(Self::KIND, 0, len)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, HelloError> {
        if frame.header().kind() != Self::KIND {
            return Err(HelloError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// Inputs for [`HelloAck::new`].
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct HelloAckFields {
    /// Version selected by the server.
    pub version: u8,
    /// Server's network identifier claim; 16 bytes and non-zero.
    pub net_id: [u8; ID_LEN],
    /// Server-chosen correlation identifier; never authentication.
    pub transport_id: [u8; ID_LEN],
    /// Server-trimmed limits, including lane ceilings.
    pub limits: Limits,
    /// Raw granted-class bitmap claim.
    pub granted_classes: u16,
    /// Echoed `HELLO.conn_epoch` claim.
    pub conn_epoch: u64,
    /// Server wall clock in microseconds, uninterpreted by this codec.
    pub server_time: u64,
}

impl fmt::Debug for HelloAckFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelloAckFields").finish_non_exhaustive()
    }
}

/// `HELLO_ACK` (`0x02`): server declaration.
///
/// Like `HELLO`, every field is a claim until the session binds it to an
/// authenticated channel.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct HelloAck {
    version: u8,
    net_id: [u8; ID_LEN],
    transport_id: [u8; ID_LEN],
    limits: Limits,
    granted_classes: u16,
    conn_epoch: u64,
    server_time: u64,
}

impl fmt::Debug for HelloAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelloAck").finish_non_exhaustive()
    }
}

impl HelloAck {
    /// Frame type of this payload.
    pub const KIND: FrameKind = FrameKind::HelloAck;
    /// Maximum encoded payload length.
    pub const MAX_PAYLOAD_LEN: usize = MAX_HELLO_BYTES;

    /// Build a `HELLO_ACK` from fields that are structurally valid.
    ///
    /// `net_id` is checked non-zero. `limits` is already validated. Version
    /// agreement, epoch echo, class subset and time freshness are caller-side.
    pub fn new(fields: HelloAckFields) -> Result<Self, HelloError> {
        if is_zero_id(&fields.net_id) {
            return Err(HelloError::ZeroNetId);
        }
        Ok(Self {
            version: fields.version,
            net_id: fields.net_id,
            transport_id: fields.transport_id,
            limits: fields.limits,
            granted_classes: fields.granted_classes,
            conn_epoch: fields.conn_epoch,
            server_time: fields.server_time,
        })
    }

    /// Version selected by the server (uninterpreted).
    #[must_use]
    pub const fn version(self) -> u8 {
        self.version
    }

    /// Server's network identifier claim.
    #[must_use]
    pub const fn net_id(self) -> [u8; ID_LEN] {
        self.net_id
    }

    /// Server-chosen correlation identifier (never a credential).
    #[must_use]
    pub const fn transport_id(self) -> [u8; ID_LEN] {
        self.transport_id
    }

    /// Server-trimmed limits.
    #[must_use]
    pub const fn limits(self) -> Limits {
        self.limits
    }

    /// Raw granted-class bitmap (uninterpreted).
    #[must_use]
    pub const fn granted_classes(self) -> u16 {
        self.granted_classes
    }

    /// Echoed correlation epoch (uninterpreted).
    #[must_use]
    pub const fn conn_epoch(self) -> u64 {
        self.conn_epoch
    }

    /// Server wall clock claim in microseconds (uninterpreted).
    #[must_use]
    pub const fn server_time(self) -> u64 {
        self.server_time
    }

    /// The same fields this value was built from.
    #[must_use]
    pub const fn fields(self) -> HelloAckFields {
        HelloAckFields {
            version: self.version,
            net_id: self.net_id,
            transport_id: self.transport_id,
            limits: self.limits,
            granted_classes: self.granted_classes,
            conn_epoch: self.conn_epoch,
            server_time: self.server_time,
        }
    }

    /// Parse a complete `HELLO_ACK` payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, HelloError> {
        decode_common(bytes)?;
        let mut reader = Reader { bytes, position: 0 };
        reader.map_fields(7)?;

        reader.field_key(1)?;
        let version = reader.u8_value()?;
        reader.field_key(2)?;
        let net_id = reader.id()?;
        reader.field_key(3)?;
        let transport_id = reader.id()?;
        reader.field_key(4)?;
        let limits = decode_limits(&mut reader)?;
        reader.field_key(5)?;
        let granted_classes = reader.u16_value()?;
        reader.field_key(6)?;
        let conn_epoch = reader.uint()?;
        reader.field_key(7)?;
        let server_time = reader.uint()?;
        finish_reader(&reader, bytes)?;

        let ack = Self::new(HelloAckFields {
            version,
            net_id,
            transport_id,
            limits,
            granted_classes,
            conn_epoch,
            server_time,
        })?;
        if ack.encode().as_slice() != bytes {
            return Err(HelloError::NotCanonical);
        }
        Ok(ack)
    }

    /// Encode the canonical payload. The result is always `<= 1024` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        enc_head(5, 7, &mut out);
        enc_key(1, &mut out);
        enc_uint(u64::from(self.version), &mut out);
        enc_key(2, &mut out);
        enc_bstr(&self.net_id, &mut out);
        enc_key(3, &mut out);
        enc_bstr(&self.transport_id, &mut out);
        enc_key(4, &mut out);
        encode_limits(self.limits, &mut out);
        enc_key(5, &mut out);
        enc_uint(u64::from(self.granted_classes), &mut out);
        enc_key(6, &mut out);
        enc_uint(self.conn_epoch, &mut out);
        enc_key(7, &mut out);
        enc_uint(self.server_time, &mut out);
        out
    }

    /// Copy the canonical payload into a caller buffer of exactly its length.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), HelloError> {
        let bytes = self.encode();
        if out.len() != bytes.len() {
            return Err(HelloError::WrongBufferLength);
        }
        out.copy_from_slice(&bytes);
        Ok(())
    }

    /// Pair this payload with its 16-byte connection-level header.
    pub fn header(&self) -> Result<FrameHeader, FrameError> {
        let len =
            u32::try_from(self.encode().len()).map_err(|_| FrameError::PayloadLengthOutOfRange)?;
        FrameHeader::new(Self::KIND, 0, len)
    }

    /// Parse from a decoded [`Frame`] of exactly this kind.
    pub fn parse_frame(frame: &Frame) -> Result<Self, HelloError> {
        if frame.header().kind() != Self::KIND {
            return Err(HelloError::WrongFrameKind);
        }
        Self::parse(frame.payload())
    }
}

/// Common length and canonicality gate for both payloads.
fn decode_common(bytes: &[u8]) -> Result<(), HelloError> {
    if bytes.is_empty() {
        return Err(HelloError::EmptyPayload);
    }
    if bytes.len() > MAX_HELLO_BYTES {
        return Err(HelloError::TooLarge);
    }
    crate::validate_deterministic_cbor(bytes, MAX_HELLO_DEPTH, MAX_HELLO_BYTES)
        .map_err(|_| HelloError::NotCanonical)
}

/// Require the cursor to have consumed exactly the input.
fn finish_reader(reader: &Reader<'_>, bytes: &[u8]) -> Result<(), HelloError> {
    if reader.position == bytes.len() {
        Ok(())
    } else {
        Err(HelloError::NotCanonical)
    }
}

/// Read the nested `target_core` map.
fn decode_target_core(reader: &mut Reader<'_>) -> Result<TargetCore, HelloError> {
    reader.map_fields(2)?;
    reader.field_key(1)?;
    let node_id = reader.u16_value()?;
    reader.field_key(2)?;
    let identity_generation = reader.uint()?;
    TargetCore::new(node_id, identity_generation)
}

/// Read the shared `limits` map.
fn decode_limits(reader: &mut Reader<'_>) -> Result<Limits, HelloError> {
    reader.map_fields(5)?;
    reader.field_key(1)?;
    let conn_window = reader.u32_value()?;
    reader.field_key(2)?;
    let stream_window = reader.u32_value()?;
    reader.field_key(3)?;
    let max_streams = reader.u16_value()?;
    reader.field_key(4)?;
    let max_frame = reader.u32_value()?;
    reader.field_key(5)?;
    reader.array_fields(LANE_COUNT as u64)?;
    let mut lanes = [0u32; LANE_COUNT];
    for lane in &mut lanes {
        *lane = reader.u32_value()?;
    }
    Limits::new(
        conn_window,
        stream_window,
        max_streams,
        max_frame,
        LaneCeilings::from_array(lanes),
    )
}

/// Whether a 16-byte identifier is all zero.
fn is_zero_id(id: &[u8; ID_LEN]) -> bool {
    id.iter().all(|byte| *byte == 0)
}

/// Write one canonical CBOR head with the shortest argument width.
fn enc_head(major: u8, value: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if value < 24 {
        out.push(prefix | value as u8);
    } else if value <= 0xff {
        out.push(prefix | 24);
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(prefix | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xffff_ffff {
        out.push(prefix | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn enc_key(key: u64, out: &mut Vec<u8>) {
    enc_head(0, key, out);
}

fn enc_uint(value: u64, out: &mut Vec<u8>) {
    enc_head(0, value, out);
}

fn enc_bstr(bytes: &[u8], out: &mut Vec<u8>) {
    enc_head(2, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn encode_target_core(target: TargetCore, out: &mut Vec<u8>) {
    enc_head(5, 2, out);
    enc_key(1, out);
    enc_uint(u64::from(target.node_id), out);
    enc_key(2, out);
    enc_uint(target.identity_generation, out);
}

fn encode_limits(limits: Limits, out: &mut Vec<u8>) {
    enc_head(5, 5, out);
    enc_key(1, out);
    enc_uint(u64::from(limits.conn_window), out);
    enc_key(2, out);
    enc_uint(u64::from(limits.stream_window), out);
    enc_key(3, out);
    enc_uint(u64::from(limits.max_streams), out);
    enc_key(4, out);
    enc_uint(u64::from(limits.max_frame), out);
    enc_key(5, out);
    enc_head(4, LANE_COUNT as u64, out);
    for ceiling in limits.lanes.ceilings {
        enc_uint(u64::from(ceiling), out);
    }
}

/// Minimal cursor over bytes already accepted by the deterministic-CBOR
/// validator.
///
/// It still performs checked reads and rejects malformed arguments so a future
/// caller cannot accidentally use it as an unvalidated parser.
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, HelloError> {
        let byte = *self
            .bytes
            .get(self.position)
            .ok_or(HelloError::NotCanonical)?;
        self.position += 1;
        Ok(byte)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], HelloError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(HelloError::NotCanonical)?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(HelloError::NotCanonical)?;
        self.position = end;
        Ok(slice)
    }

    fn head(&mut self) -> Result<(u8, u64), HelloError> {
        let byte = self.byte()?;
        let major = byte >> 5;
        let info = byte & 31;
        let value = match info {
            0..=23 => u64::from(info),
            24 => {
                let value = u64::from(self.byte()?);
                if value < 24 {
                    return Err(HelloError::NotCanonical);
                }
                value
            }
            25 => {
                let raw = self.take(2)?;
                let value = u64::from(u16::from_be_bytes([raw[0], raw[1]]));
                if value <= 0xff {
                    return Err(HelloError::NotCanonical);
                }
                value
            }
            26 => {
                let raw = self.take(4)?;
                let value = u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]));
                if value <= 0xffff {
                    return Err(HelloError::NotCanonical);
                }
                value
            }
            27 => {
                let raw = self.take(8)?;
                let value = u64::from_be_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                if value <= u64::from(u32::MAX) {
                    return Err(HelloError::NotCanonical);
                }
                value
            }
            _ => return Err(HelloError::NotCanonical),
        };
        Ok((major, value))
    }

    fn uint(&mut self) -> Result<u64, HelloError> {
        let (major, value) = self.head()?;
        if major != 0 {
            return Err(HelloError::WrongSchema);
        }
        Ok(value)
    }

    fn u8_value(&mut self) -> Result<u8, HelloError> {
        u8::try_from(self.uint()?).map_err(|_| HelloError::WrongSchema)
    }

    fn u16_value(&mut self) -> Result<u16, HelloError> {
        u16::try_from(self.uint()?).map_err(|_| HelloError::WrongSchema)
    }

    fn u32_value(&mut self) -> Result<u32, HelloError> {
        u32::try_from(self.uint()?).map_err(|_| HelloError::WrongSchema)
    }

    fn id(&mut self) -> Result<[u8; ID_LEN], HelloError> {
        let (major, length) = self.head()?;
        if major != 2 || length != ID_LEN as u64 {
            return Err(HelloError::WrongSchema);
        }
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(self.take(ID_LEN)?);
        Ok(id)
    }

    fn map_fields(&mut self, expected: u64) -> Result<(), HelloError> {
        let (major, fields) = self.head()?;
        if major != 5 || fields != expected {
            return Err(HelloError::WrongSchema);
        }
        Ok(())
    }

    fn array_fields(&mut self, expected: u64) -> Result<(), HelloError> {
        let (major, fields) = self.head()?;
        if major != 4 || fields != expected {
            return Err(HelloError::WrongSchema);
        }
        Ok(())
    }

    fn field_key(&mut self, expected: u64) -> Result<(), HelloError> {
        let (major, key) = self.head()?;
        if major != 0 || key != expected {
            return Err(HelloError::WrongSchema);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
