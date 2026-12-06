//! Unit vectors for the v4 structural `HELLO` / `HELLO_ACK` codec (B1b).
//!
//! These tests are written but not executed in this workspace (the project
//! forbids local cargo build/test runs); CI is the execution evidence.

use super::*;
use crate::next::frame::{Decoder, Frame, FrameHeader, FrameKind};

/// A canonical `HELLO` covering all nine fields, a zero-disabled class 2 lane,
/// and integers that exercise 1-, 2-, 4- and 8-byte CBOR argument widths.
const HELLO_HEX: &str = concat!(
    "a9010102010350aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "04a201190102021b0102030405060708",
    "0500",
    "0605",
    "07a5011a0002000002194000031840041940000588",
    "19400000",
    "194000",
    "192000",
    "191000",
    "194000",
    "191000",
    "192000",
    "0805",
    "091b1122334455667788",
);

/// A canonical `HELLO_ACK` sharing the same limits block.
const ACK_HEX: &str = concat!(
    "a701010250aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "035033333333333333333333333333333333",
    "04a5011a0002000002194000031840041940000588",
    "19400000",
    "194000",
    "192000",
    "191000",
    "194000",
    "191000",
    "192000",
    "0505",
    "061b1122334455667788",
    "071b00060a24181e4000",
);

fn hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty(), "hex test vector has whole bytes");
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("hex vector is ASCII");
            u8::from_str_radix(digits, 16).expect("hex vector contains only hex digits")
        })
        .collect()
}

fn sample_lanes() -> [u32; LANE_COUNT] {
    // class: 1 PUBLIC, 2 ENROLL (disabled), 3 CONTROL, 4 ATTACH,
    //        5 ADDRESS, 6 BUSINESS, 7 EVENT, 8 REVOKE
    [16_384, 0, 16_384, 8_192, 4_096, 16_384, 4_096, 8_192]
}

fn sample_limits() -> Limits {
    Limits::new(
        131_072,
        16_384,
        64,
        16_384,
        LaneCeilings::from_array(sample_lanes()),
    )
    .expect("sample limits are structurally valid")
}

fn sample_target() -> TargetCore {
    TargetCore::new(0x0102, 0x0102_0304_0506_0708).expect("sample target is non-zero")
}

fn sample_hello_fields() -> HelloFields {
    HelloFields {
        version_min: 1,
        version_max: 1,
        net_id: [0xAA; 16],
        target_core: sample_target(),
        mode: Mode::Device,
        capabilities: 0x05,
        limits: sample_limits(),
        classes: 0x0005,
        conn_epoch: 0x1122_3344_5566_7788,
    }
}

fn sample_hello() -> Hello {
    Hello::new(sample_hello_fields()).expect("sample HELLO is structurally valid")
}

fn sample_ack_fields() -> HelloAckFields {
    HelloAckFields {
        version: 1,
        net_id: [0xAA; 16],
        transport_id: [0x33; 16],
        limits: sample_limits(),
        granted_classes: 0x0005,
        conn_epoch: 0x1122_3344_5566_7788,
        server_time: 1_700_000_000_000_000,
    }
}

fn sample_ack() -> HelloAck {
    HelloAck::new(sample_ack_fields()).expect("sample HELLO_ACK is structurally valid")
}

/// Build a real [`Frame`] through the B1a decoder.
fn frame_of(kind: FrameKind, stream_id: u32, payload: &[u8]) -> Frame {
    let payload_len = u32::try_from(payload.len()).expect("test payload fits u32");
    let header = FrameHeader::new(kind, stream_id, payload_len).expect("test header is valid");
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(payload);
    let mut decoder = Decoder::new();
    let pushed = decoder.push(&wire).expect("test frame decodes");
    assert_eq!(pushed.consumed(), wire.len());
    let frame = pushed.into_frame().expect("test frame completes");
    decoder.finish().expect("clean boundary");
    frame
}

/// Raw, hand-built schema used to produce canonical payloads with values that
/// the checked constructors would refuse. Only `enc_head`/`enc_key`/`enc_uint`
/// are reused; the field layout remains explicit in this test module.
#[derive(Clone)]
struct RawTarget {
    node_id: u64,
    identity_generation: u64,
}

impl RawTarget {
    fn valid() -> Self {
        Self {
            node_id: 0x0102,
            identity_generation: 0x0102_0304_0506_0708,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        enc_head(5, 2, out);
        enc_key(1, out);
        enc_uint(self.node_id, out);
        enc_key(2, out);
        enc_uint(self.identity_generation, out);
    }
}

#[derive(Clone)]
struct RawLimits {
    conn_window: u64,
    stream_window: u64,
    max_streams: u64,
    max_frame: u64,
    lanes: Vec<u64>,
}

impl RawLimits {
    fn valid() -> Self {
        Self {
            conn_window: 131_072,
            stream_window: 16_384,
            max_streams: 64,
            max_frame: 16_384,
            lanes: sample_lanes().iter().map(|lane| u64::from(*lane)).collect(),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        enc_head(5, 5, out);
        enc_key(1, out);
        enc_uint(self.conn_window, out);
        enc_key(2, out);
        enc_uint(self.stream_window, out);
        enc_key(3, out);
        enc_uint(self.max_streams, out);
        enc_key(4, out);
        enc_uint(self.max_frame, out);
        enc_key(5, out);
        enc_head(4, self.lanes.len() as u64, out);
        for lane in &self.lanes {
            enc_uint(*lane, out);
        }
    }
}

#[derive(Clone)]
struct RawHello {
    version_min: u64,
    version_max: u64,
    net_id: Vec<u8>,
    target: RawTarget,
    mode: u64,
    capabilities: u64,
    limits: RawLimits,
    classes: u64,
    conn_epoch: u64,
}

impl RawHello {
    fn valid() -> Self {
        Self {
            version_min: 1,
            version_max: 1,
            net_id: vec![0xAA; 16],
            target: RawTarget::valid(),
            mode: 0,
            capabilities: 0x05,
            limits: RawLimits::valid(),
            classes: 0x0005,
            conn_epoch: 0x1122_3344_5566_7788,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        enc_head(5, 9, &mut out);
        enc_key(1, &mut out);
        enc_uint(self.version_min, &mut out);
        enc_key(2, &mut out);
        enc_uint(self.version_max, &mut out);
        enc_key(3, &mut out);
        enc_bstr(&self.net_id, &mut out);
        enc_key(4, &mut out);
        self.target.encode(&mut out);
        enc_key(5, &mut out);
        enc_uint(self.mode, &mut out);
        enc_key(6, &mut out);
        enc_uint(self.capabilities, &mut out);
        enc_key(7, &mut out);
        self.limits.encode(&mut out);
        enc_key(8, &mut out);
        enc_uint(self.classes, &mut out);
        enc_key(9, &mut out);
        enc_uint(self.conn_epoch, &mut out);
        out
    }
}

#[test]
fn known_hello_vector_is_canonical_and_roundtrips() {
    let expected = hex(HELLO_HEX);
    assert_eq!(expected.len(), 98);
    assert_eq!(RawHello::valid().encode(), expected);
    assert_eq!(sample_hello().encode(), expected);

    let decoded = Hello::parse(&expected).expect("known HELLO decodes");
    assert_eq!(decoded, sample_hello());
    assert_eq!(decoded.version_min(), 1);
    assert_eq!(decoded.version_max(), 1);
    assert!(decoded.covers_version(1));
    assert_eq!(decoded.net_id(), [0xAA; 16]);
    assert_eq!(decoded.target_core(), sample_target());
    assert_eq!(decoded.mode(), Mode::Device);
    assert_eq!(decoded.capabilities(), 0x05);
    assert_eq!(decoded.limits(), sample_limits());
    assert_eq!(decoded.classes(), 0x0005);
    assert_eq!(decoded.conn_epoch(), 0x1122_3344_5566_7788);
    assert_eq!(decoded.fields(), sample_hello_fields());
    assert_eq!(decoded.encode(), expected);

    let header = decoded.header().expect("known HELLO header");
    assert_eq!(header.kind(), FrameKind::Hello);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 98);
    assert_eq!(FrameHeader::parse(&header.encode()), Ok(header));
}

#[test]
fn known_hello_ack_vector_is_canonical_and_roundtrips() {
    let expected = hex(ACK_HEX);
    assert_eq!(expected.len(), 104);
    assert_eq!(sample_ack().encode(), expected);

    let decoded = HelloAck::parse(&expected).expect("known HELLO_ACK decodes");
    assert_eq!(decoded, sample_ack());
    assert_eq!(decoded.version(), 1);
    assert_eq!(decoded.net_id(), [0xAA; 16]);
    assert_eq!(decoded.transport_id(), [0x33; 16]);
    assert_eq!(decoded.limits(), sample_limits());
    assert_eq!(decoded.granted_classes(), 0x0005);
    assert_eq!(decoded.conn_epoch(), 0x1122_3344_5566_7788);
    assert_eq!(decoded.server_time(), 1_700_000_000_000_000);
    assert_eq!(decoded.fields(), sample_ack_fields());
    assert_eq!(decoded.encode(), expected);

    let header = decoded.header().expect("known HELLO_ACK header");
    assert_eq!(header.kind(), FrameKind::HelloAck);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 104);
}

#[test]
fn mode_registry_contains_all_five_section_three_values() {
    let expected = [
        (Mode::Device, 0_u8),
        (Mode::Group, 1),
        (Mode::Core, 2),
        (Mode::Anonymous, 3),
        (Mode::Enrollment, 4),
    ];
    assert_eq!(expected.len(), Mode::ALL.len());
    for (index, (mode, code)) in expected.into_iter().enumerate() {
        assert_eq!(mode.code(), code);
        assert_eq!(Mode::from_code(code), Some(mode));
        assert_eq!(Mode::try_from(code), Ok(mode));
        assert_eq!(Mode::ALL[index], mode);
    }
    for unknown in [5_u8, 6, 0x7F, 0xFF] {
        assert_eq!(Mode::from_code(unknown), None);
        assert_eq!(Mode::try_from(unknown), Err(HelloError::UnknownMode));
    }
}

#[test]
fn all_five_modes_roundtrip_through_hello() {
    for mode in Mode::ALL {
        let mut fields = sample_hello_fields();
        fields.mode = mode;
        let hello = Hello::new(fields).expect("every registered mode is structural");
        let bytes = hello.encode();
        assert_eq!(Hello::parse(&bytes), Ok(hello));
        assert_eq!(hello.mode(), mode);
    }
}

#[test]
fn lane_ceilings_are_stable_indexed_entries() {
    let lanes = LaneCeilings::from_array(sample_lanes());
    assert_eq!(lanes.as_array(), sample_lanes());
    assert_eq!(lanes.ceiling(1), Some(16_384));
    assert_eq!(lanes.ceiling(2), Some(0));
    assert!(!lanes.is_enabled(2));
    assert!(lanes.is_enabled(6));
    assert_eq!(lanes.ceiling(0), None);
    assert_eq!(lanes.ceiling(9), None);
    assert_eq!(lanes.total(), 73_728);
    assert_eq!(LaneCeilings::disabled().total(), 0);
}

#[test]
fn limits_enforce_structural_bounds_and_lane_sum() {
    let lanes = LaneCeilings::from_array(sample_lanes());
    assert_eq!(
        Limits::new(0, 16_384, 64, 16_384, lanes),
        Err(HelloError::InvalidLimits)
    );
    assert_eq!(
        Limits::new(131_072, 0, 64, 16_384, lanes),
        Err(HelloError::InvalidLimits)
    );
    assert_eq!(
        Limits::new(100, 101, 64, 1_024, LaneCeilings::disabled()),
        Err(HelloError::InvalidLimits)
    );
    assert_eq!(
        Limits::new(131_072, 16_384, 0, 16_384, lanes),
        Err(HelloError::InvalidLimits)
    );
    assert_eq!(
        Limits::new(131_072, 16_384, MAX_STREAMS_LIMIT + 1, 16_384, lanes),
        Err(HelloError::InvalidLimits)
    );
    assert_eq!(
        Limits::new(131_072, 16_384, 64, 0, lanes),
        Err(HelloError::InvalidLimits)
    );
    assert_eq!(
        Limits::new(131_072, 16_384, 64, MAX_FRAME_LIMIT + 1, lanes),
        Err(HelloError::InvalidLimits)
    );
    assert_eq!(
        Limits::new(
            100,
            50,
            64,
            1_024,
            LaneCeilings::from_array([101, 0, 0, 0, 0, 0, 0, 0])
        ),
        Err(HelloError::InvalidLaneTotal)
    );
    assert!(
        Limits::new(
            101,
            50,
            64,
            1_024,
            LaneCeilings::from_array([101, 0, 0, 0, 0, 0, 0, 0])
        )
        .is_ok()
    );
    assert!(Limits::new(1, 1, 1, 1, LaneCeilings::disabled()).is_ok());
}

#[test]
fn version_range_must_cover_version_one() {
    let mut fields = sample_hello_fields();
    fields.version_min = 2;
    fields.version_max = 2;
    assert_eq!(Hello::new(fields), Err(HelloError::InvalidVersionRange));

    fields.version_min = 1;
    fields.version_max = 0;
    assert_eq!(Hello::new(fields), Err(HelloError::InvalidVersionRange));

    fields.version_min = 0;
    fields.version_max = 0;
    assert_eq!(Hello::new(fields), Err(HelloError::InvalidVersionRange));

    fields.version_min = 0;
    fields.version_max = 1;
    assert!(Hello::new(fields).is_ok());
}

#[test]
fn zero_identifiers_and_target_are_rejected() {
    assert_eq!(TargetCore::new(0, 1), Err(HelloError::InvalidTargetCore));
    assert_eq!(TargetCore::new(1, 0), Err(HelloError::InvalidTargetCore));

    let mut raw = RawHello::valid();
    raw.net_id = vec![0u8; 16];
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::ZeroNetId));

    let mut raw = RawHello::valid();
    raw.target.node_id = 0;
    assert_eq!(
        Hello::parse(&raw.encode()),
        Err(HelloError::InvalidTargetCore)
    );

    let mut raw = RawHello::valid();
    raw.target.identity_generation = 0;
    assert_eq!(
        Hello::parse(&raw.encode()),
        Err(HelloError::InvalidTargetCore)
    );
}

#[test]
fn unknown_mode_is_rejected_and_width_overflow_is_schema_error() {
    let mut raw = RawHello::valid();
    raw.mode = 5;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::UnknownMode));

    let mut raw = RawHello::valid();
    raw.mode = 255;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::UnknownMode));

    let mut raw = RawHello::valid();
    raw.mode = 256;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::WrongSchema));
}

#[test]
fn decoded_limits_apply_the_same_bounds() {
    let mut raw = RawHello::valid();
    raw.limits.conn_window = 0;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::InvalidLimits));

    let mut raw = RawHello::valid();
    raw.limits.stream_window = 0;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::InvalidLimits));

    let mut raw = RawHello::valid();
    raw.limits.stream_window = raw.limits.conn_window + 1;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::InvalidLimits));

    let mut raw = RawHello::valid();
    raw.limits.max_streams = u64::from(MAX_STREAMS_LIMIT) + 1;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::InvalidLimits));

    let mut raw = RawHello::valid();
    raw.limits.max_frame = u64::from(MAX_FRAME_LIMIT) + 1;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::InvalidLimits));

    let mut raw = RawHello::valid();
    raw.limits.conn_window = 100;
    raw.limits.stream_window = 50;
    raw.limits.lanes = vec![101, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        Hello::parse(&raw.encode()),
        Err(HelloError::InvalidLaneTotal)
    );

    let mut raw = RawHello::valid();
    raw.limits.lanes.truncate(LANE_COUNT - 1);
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::WrongSchema));

    let mut raw = RawHello::valid();
    raw.limits.lanes[0] = u64::from(u32::MAX) + 1;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::WrongSchema));
}

#[test]
fn unknown_field_and_wrong_arity_are_rejected() {
    // Root key 9 becomes unknown key 10; the map remains canonical.
    let mut bytes = hex(HELLO_HEX);
    bytes[88] = 10;
    assert_eq!(Hello::parse(&bytes), Err(HelloError::WrongSchema));

    // A canonical eight-field map: one field short of the schema.
    let mut bytes = hex(HELLO_HEX);
    bytes[0] = 0xA8;
    bytes.truncate(88);
    assert_eq!(Hello::parse(&bytes), Err(HelloError::WrongSchema));

    let mut raw = RawHello::valid();
    raw.net_id = vec![0xAA; 15];
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::WrongSchema));

    let mut raw = RawHello::valid();
    raw.target.node_id = 0x1_0000;
    assert_eq!(Hello::parse(&raw.encode()), Err(HelloError::WrongSchema));
}

#[test]
fn noncanonical_inputs_are_rejected_before_schema_checks() {
    // Non-shortest encoding of version_min (1 -> 0x18 0x01).
    let mut bytes = hex(HELLO_HEX);
    bytes[2] = 0x18;
    bytes.insert(3, 0x01);
    assert_eq!(Hello::parse(&bytes), Err(HelloError::NotCanonical));

    // Root key 2 changed to 1: duplicate key.
    let mut bytes = hex(HELLO_HEX);
    bytes[3] = 1;
    assert_eq!(Hello::parse(&bytes), Err(HelloError::NotCanonical));

    // Root key 2 changed to 0: descending key order.
    let mut bytes = hex(HELLO_HEX);
    bytes[3] = 0;
    assert_eq!(Hello::parse(&bytes), Err(HelloError::NotCanonical));

    // Indefinite root map.
    let mut bytes = hex(HELLO_HEX);
    bytes[0] = 0xBF;
    bytes.push(0xFF);
    assert_eq!(Hello::parse(&bytes), Err(HelloError::NotCanonical));

    // Trailing bytes after one complete item.
    let mut bytes = hex(HELLO_HEX);
    bytes.push(0x00);
    assert_eq!(Hello::parse(&bytes), Err(HelloError::NotCanonical));
}

#[test]
fn epoch_and_time_are_preserved_for_caller_validation() {
    let mut raw = RawHello::valid();
    raw.conn_epoch = 0;
    let decoded = Hello::parse(&raw.encode()).expect("zero epoch is structurally legal");
    assert_eq!(decoded.conn_epoch(), 0);
    assert_eq!(decoded.encode(), raw.encode());

    let ack = HelloAck::new(HelloAckFields {
        version: 0,
        net_id: [0xAA; 16],
        transport_id: [0u8; 16],
        limits: sample_limits(),
        granted_classes: 0xFFFF,
        conn_epoch: 0,
        server_time: 0,
    })
    .expect("uninterpreted ACK claims are structurally legal");
    let bytes = ack.encode();
    assert_eq!(HelloAck::parse(&bytes), Ok(ack));
    assert_eq!(ack.version(), 0);
    assert_eq!(ack.transport_id(), [0u8; 16]);
    assert_eq!(ack.granted_classes(), 0xFFFF);
    assert_eq!(ack.conn_epoch(), 0);
    assert_eq!(ack.server_time(), 0);
}

#[test]
fn capabilities_and_classes_are_preserved_for_caller_policy() {
    let mut raw = RawHello::valid();
    raw.capabilities = u64::MAX;
    raw.classes = 0xFFFF;
    let decoded = Hello::parse(&raw.encode()).expect("raw claims decode structurally");
    assert_eq!(decoded.capabilities(), u64::MAX);
    assert_eq!(decoded.classes(), 0xFFFF);
    assert_eq!(decoded.encode(), raw.encode());
}

#[test]
fn hello_ack_zero_identifiers_and_zero_transport_are_structural() {
    // Zero net_id is rejected.
    let mut bytes = hex(ACK_HEX);
    bytes[5..21].fill(0);
    assert_eq!(HelloAck::parse(&bytes), Err(HelloError::ZeroNetId));

    // Zero transport_id is preserved: it is correlation data, not authority.
    let mut bytes = hex(ACK_HEX);
    bytes[23..39].fill(0);
    let decoded = HelloAck::parse(&bytes).expect("zero transport id is structural");
    assert_eq!(decoded.transport_id(), [0u8; 16]);
    assert_eq!(decoded.encode(), bytes);
}

#[test]
fn frame_pairing_and_kind_checks() {
    let hello = sample_hello();
    let hello_frame = frame_of(FrameKind::Hello, 0, &hello.encode());
    assert_eq!(Hello::parse_frame(&hello_frame), Ok(hello));

    let ack = sample_ack();
    let ack_frame = frame_of(FrameKind::HelloAck, 0, &ack.encode());
    assert_eq!(HelloAck::parse_frame(&ack_frame), Ok(ack));

    let ping_frame = frame_of(FrameKind::Ping, 0, &[0u8; 8]);
    assert_eq!(
        Hello::parse_frame(&ping_frame),
        Err(HelloError::WrongFrameKind)
    );
    assert_eq!(
        HelloAck::parse_frame(&ping_frame),
        Err(HelloError::WrongFrameKind)
    );
}

#[test]
fn empty_oversized_and_buffer_lengths_are_bounded() {
    assert_eq!(Hello::parse(&[]), Err(HelloError::EmptyPayload));
    assert_eq!(HelloAck::parse(&[]), Err(HelloError::EmptyPayload));

    let mut oversized = hex(HELLO_HEX);
    oversized.resize(MAX_HELLO_BYTES + 1, 0);
    assert_eq!(Hello::parse(&oversized), Err(HelloError::TooLarge));
    assert_eq!(HelloAck::parse(&oversized), Err(HelloError::TooLarge));

    let hello = sample_hello();
    let bytes = hello.encode();
    let mut out = vec![0u8; bytes.len()];
    assert_eq!(hello.encode_into(&mut out), Ok(()));
    assert_eq!(out, bytes);

    let mut short = vec![0u8; bytes.len() - 1];
    assert_eq!(
        hello.encode_into(&mut short),
        Err(HelloError::WrongBufferLength)
    );

    let ack = sample_ack();
    let ack_bytes = ack.encode();
    let mut ack_out = vec![0u8; ack_bytes.len()];
    assert_eq!(ack.encode_into(&mut ack_out), Ok(()));
    assert_eq!(ack_out, ack_bytes);
}
