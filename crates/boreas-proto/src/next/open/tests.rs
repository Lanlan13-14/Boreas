//! Unit vectors for the v4 `STREAM_OPEN` body schema (B1d).
//!
//! These tests are written but not executed in this workspace (the project
//! forbids local cargo build/test runs); CI is the execution evidence.

use super::{OpenError, STREAM_OPEN_LEN, StreamOpen, StreamOpenFields};
use crate::next::frame::{Decoder, Frame, FrameError, FrameHeader, FrameKind, MAX_STREAM_ID};

/// One exact 56-byte `STREAM_OPEN`, laid out field by field from §5.3.
/// `class` is 0x2A on purpose: no §6.1 class registry is assumed here.
const VECTOR: [u8; STREAM_OPEN_LEN] = [
    0x2A, 0x00, // class, reserved
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // request_id
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, // auth_epoch
    0x21, 0x22, // target_core
    0x31, 0x32, 0x33, 0x34, // capability
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, // address_ref
    0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, //
    0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, // idempotency_key
    0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, //
];

/// Build a real [`Frame`] through the B1a decoder, so this module never needs
/// private frame fields.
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

fn prng_step(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value >> 12;
    value ^= value << 25;
    value ^= value >> 27;
    *state = value;
    value.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn vector_fields() -> StreamOpenFields {
    StreamOpenFields {
        class: 0x2A,
        request_id: 0x0102_0304_0506_0708,
        auth_epoch: 0x1112_1314_1516_1718,
        target_core: 0x2122,
        capability: 0x3132_3334,
        address_ref: [
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E,
            0x4F, 0x50,
        ],
        idempotency_key: [
            0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E,
            0x5F, 0x60,
        ],
    }
}

fn zero_fields() -> StreamOpenFields {
    StreamOpenFields {
        class: 0,
        request_id: 0,
        auth_epoch: 0,
        target_core: 0,
        capability: 0,
        address_ref: [0u8; 16],
        idempotency_key: [0u8; 16],
    }
}

#[test]
fn known_vector_is_exact_and_roundtrips() {
    let payload = StreamOpen::parse(&VECTOR).expect("known STREAM_OPEN");

    assert_eq!(payload.class(), 0x2A);
    assert_eq!(payload.request_id(), 0x0102_0304_0506_0708);
    assert_eq!(payload.auth_epoch(), 0x1112_1314_1516_1718);
    assert_eq!(payload.target_core(), 0x2122);
    assert_eq!(payload.capability(), 0x3132_3334);
    assert_eq!(payload.address_ref(), vector_fields().address_ref);
    assert_eq!(payload.idempotency_key(), vector_fields().idempotency_key);

    assert_eq!(payload.fields(), vector_fields());
    assert_eq!(payload.encode(), VECTOR);
    assert_eq!(payload.encode()[1], 0, "reserved is always written as zero");
    assert_eq!(StreamOpen::new(vector_fields()), payload);

    let header = payload.header(3).expect("valid header");
    assert_eq!(header.kind(), FrameKind::StreamOpen);
    assert_eq!(header.stream_id(), 3);
    assert_eq!(header.payload_len(), 56);
    assert_eq!(FrameHeader::parse(&header.encode()), Ok(header));
}

#[test]
fn layout_length_matches_the_envelope_registry() {
    assert_eq!(STREAM_OPEN_LEN, VECTOR.len());
    assert_eq!(
        StreamOpen::PAYLOAD_LEN,
        u32::try_from(STREAM_OPEN_LEN).expect("56 fits u32")
    );
    assert_eq!(StreamOpen::KIND.min_payload_len(), 1);
    assert_eq!(StreamOpen::KIND.max_payload_len(), 8_192);
    assert!(StreamOpen::KIND.requires_stream_id());
}

#[test]
fn frame_roundtrip_pairs_kind_stream_and_length() {
    let payload = StreamOpen::parse(&VECTOR).expect("known STREAM_OPEN");
    // Both parities are accepted: initiator/responder roles are not inferred.
    for stream_id in [1_u32, 2, 7, 0x0100, MAX_STREAM_ID] {
        let header = payload.header(stream_id).expect("valid header");
        let frame = frame_of(header.kind(), header.stream_id(), &payload.encode());

        assert_eq!(frame.header(), header);
        assert_eq!(frame.payload(), &VECTOR[..]);
        assert_eq!(frame.wire_len(), 16 + STREAM_OPEN_LEN);
        assert_eq!(StreamOpen::parse_frame(&frame), Ok(payload));
    }
}

#[test]
fn header_requires_a_nonzero_31_bit_stream_id() {
    let payload = StreamOpen::parse(&VECTOR).expect("known STREAM_OPEN");

    assert_eq!(
        payload.header(0).expect_err("stream frame on id 0"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        payload
            .header(MAX_STREAM_ID + 1)
            .expect_err("reserved high bit"),
        FrameError::StreamIdOutOfRange
    );
    assert_eq!(
        payload.header(u32::MAX).expect_err("u32::MAX"),
        FrameError::StreamIdOutOfRange
    );
    assert!(payload.header(MAX_STREAM_ID).is_ok());
}

#[test]
fn truncation_and_trailing_bytes_are_rejected() {
    for len in [0_usize, 1, 2, 8, 55] {
        let payload = vec![0u8; len];
        assert_eq!(
            StreamOpen::parse(&payload).expect_err("short body"),
            OpenError::WrongPayloadLength
        );
    }
    for len in [57_usize, 64, 1_024, STREAM_OPEN_LEN + 1] {
        let payload = vec![0u8; len];
        assert_eq!(
            StreamOpen::parse(&payload).expect_err("long body"),
            OpenError::WrongPayloadLength
        );
    }

    let mut trailing = VECTOR.to_vec();
    trailing.push(0xEE);
    assert_eq!(
        StreamOpen::parse(&trailing).expect_err("trailing byte"),
        OpenError::WrongPayloadLength
    );

    // The envelope accepts 1..=8192 for STREAM_OPEN, so the payload layer must
    // re-check the exact length instead of trusting the frame header.
    let short = frame_of(FrameKind::StreamOpen, 1, &VECTOR[..55]);
    assert_eq!(
        StreamOpen::parse_frame(&short).expect_err("55-byte body"),
        OpenError::WrongPayloadLength
    );

    let long = frame_of(FrameKind::StreamOpen, 1, &trailing);
    assert_eq!(
        StreamOpen::parse_frame(&long).expect_err("57-byte body"),
        OpenError::WrongPayloadLength
    );

    let envelope_max = vec![0u8; 8_192];
    let oversized = frame_of(FrameKind::StreamOpen, 1, &envelope_max);
    assert_eq!(
        StreamOpen::parse_frame(&oversized).expect_err("8192-byte body"),
        OpenError::WrongPayloadLength
    );
}

#[test]
fn reserved_byte_must_be_zero() {
    for bad in [0x01_u8, 0x80, 0xFF] {
        let mut bytes = VECTOR;
        bytes[1] = bad;
        assert_eq!(
            StreamOpen::parse(&bytes).expect_err("reserved set"),
            OpenError::NonZeroReserved
        );

        let frame = frame_of(FrameKind::StreamOpen, 1, &bytes);
        assert_eq!(
            StreamOpen::parse_frame(&frame).expect_err("reserved set"),
            OpenError::NonZeroReserved
        );
    }

    assert_eq!(
        StreamOpen::parse(&VECTOR).expect("reserved zero").encode(),
        VECTOR
    );
}

#[test]
fn class_is_opaque_including_unknown_values() {
    // Zero, values from the §6.1 table, and values outside it all parse: an
    // unknown class is a session-layer RST, not a schema error.
    for class in [0_u8, 1, 4, 5, 8, 9, 0x2A, 0xFE, 0xFF] {
        let fields = StreamOpenFields {
            class,
            ..zero_fields()
        };
        let payload = StreamOpen::new(fields);
        let encoded = payload.encode();

        assert_eq!(encoded[0], class);
        assert_eq!(StreamOpen::parse(&encoded).expect("opaque class"), payload);
        assert_eq!(
            StreamOpen::parse(&encoded).expect("opaque class").class(),
            class
        );
    }
}

#[test]
fn raw_field_values_are_preserved_without_validation() {
    let extremes = [
        zero_fields(),
        StreamOpenFields {
            class: 0xFF,
            request_id: u64::MAX,
            auth_epoch: u64::MAX,
            target_core: u16::MAX,
            capability: u32::MAX,
            address_ref: [0xFF; 16],
            idempotency_key: [0xFF; 16],
        },
        StreamOpenFields {
            class: 4,
            request_id: 0,
            auth_epoch: 0,
            target_core: 0,
            capability: 0,
            address_ref: [0x00; 16],
            idempotency_key: [0x00; 16],
        },
    ];

    for fields in extremes {
        let payload = StreamOpen::new(fields);
        let encoded = payload.encode();

        assert_eq!(&encoded[2..10], &fields.request_id.to_be_bytes()[..]);
        assert_eq!(&encoded[10..18], &fields.auth_epoch.to_be_bytes()[..]);
        assert_eq!(&encoded[18..20], &fields.target_core.to_be_bytes()[..]);
        assert_eq!(&encoded[20..24], &fields.capability.to_be_bytes()[..]);
        assert_eq!(&encoded[24..40], &fields.address_ref[..]);
        assert_eq!(&encoded[40..56], &fields.idempotency_key[..]);
        assert_eq!(encoded[1], 0);

        assert_eq!(payload.fields(), fields);
        assert_eq!(StreamOpen::parse(&encoded), Ok(payload));
    }
}

#[test]
fn parse_frame_accepts_only_the_stream_open_kind() {
    let data = frame_of(FrameKind::StreamData, 1, &VECTOR);
    assert_eq!(
        StreamOpen::parse_frame(&data).expect_err("STREAM_DATA body"),
        OpenError::WrongFrameKind
    );

    let fin = frame_of(FrameKind::StreamFin, 1, &[]);
    assert_eq!(
        StreamOpen::parse_frame(&fin).expect_err("STREAM_FIN frame"),
        OpenError::WrongFrameKind
    );

    let ping = frame_of(FrameKind::Ping, 0, &[0u8; 8]);
    assert_eq!(
        StreamOpen::parse_frame(&ping).expect_err("PING frame"),
        OpenError::WrongFrameKind
    );
}

#[test]
fn encode_into_requires_exact_buffers_and_never_partially_writes() {
    let payload = StreamOpen::parse(&VECTOR).expect("known STREAM_OPEN");
    let encoded = payload.encode();

    let mut exact = vec![0u8; STREAM_OPEN_LEN];
    assert_eq!(payload.encode_into(&mut exact), Ok(()));
    assert_eq!(exact.as_slice(), &encoded[..]);

    let mut long = vec![0xEE_u8; STREAM_OPEN_LEN + 1];
    assert_eq!(
        payload.encode_into(&mut long),
        Err(OpenError::WrongBufferLength)
    );
    assert_eq!(long, vec![0xEE_u8; STREAM_OPEN_LEN + 1]);

    let mut short = vec![0xEE_u8; STREAM_OPEN_LEN - 1];
    assert_eq!(
        payload.encode_into(&mut short),
        Err(OpenError::WrongBufferLength)
    );
    assert_eq!(short, vec![0xEE_u8; STREAM_OPEN_LEN - 1]);
}

#[test]
fn debug_never_echoes_opaque_fields() {
    let fields = StreamOpenFields {
        class: 0xAB,
        request_id: 0xDEAD_BEEF_1234_5678,
        auth_epoch: 0x0102_0304_0506_0708,
        target_core: 0xCAFE,
        capability: 0xFEED_FACE,
        address_ref: [0xAB; 16],
        idempotency_key: [0xCD; 16],
    };
    let payload = StreamOpen::new(fields);

    let payload_debug = format!("{payload:?}");
    assert!(payload_debug.contains("StreamOpen"));
    for needle in [
        "171",
        "0xab",
        "AB",
        "dead",
        "DEAD",
        "3735928559",
        "16045690981402826360",
        "72623859790382856",
        "51966",
    ] {
        assert!(!payload_debug.contains(needle), "debug echoed {needle}");
    }

    let fields_debug = format!("{:?}", payload.fields());
    assert!(fields_debug.contains("StreamOpenFields"));
    for needle in ["171", "0xab", "AB", "dead", "DEAD", "0xcafe"] {
        assert!(!fields_debug.contains(needle), "debug echoed {needle}");
    }
}

#[test]
fn arbitrary_payloads_never_panic() {
    let mut state = 0xB1D0_5EED_0123_4567_u64;
    for length in 0..=(STREAM_OPEN_LEN + 8) {
        for _ in 0..32 {
            let mut payload = vec![0u8; length];
            for byte in &mut payload {
                *byte = u8::try_from(prng_step(&mut state) & 0xFF).expect("masked to u8");
            }
            let _ = StreamOpen::parse(&payload);
        }
    }

    for _ in 0..16 {
        let mut payload = [0u8; STREAM_OPEN_LEN];
        for byte in &mut payload {
            *byte = u8::try_from(prng_step(&mut state) & 0xFF).expect("masked to u8");
        }
        let frame = frame_of(FrameKind::StreamOpen, 1, &payload);
        let _ = StreamOpen::parse_frame(&frame);
    }
}
