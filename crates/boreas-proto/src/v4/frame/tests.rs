//! Unit vectors for the v4 fixed framing layer.
//!
//! These tests are written but not executed in this workspace (the project
//! forbids local cargo build/test runs); CI is the execution evidence.

use super::*;

const ALL_KINDS: [FrameKind; 14] = FrameKind::ALL;

/// Raw header builder for malformed-input tests. Production code cannot build
/// an unvalidated header.
fn raw_header(kind: u8, flags: u16, stream_id: u32, payload_len: u32) -> [u8; HEADER_LEN] {
    let mut bytes = [0u8; HEADER_LEN];
    bytes[0..4].copy_from_slice(&MAGIC);
    bytes[4] = VERSION;
    bytes[5] = kind;
    bytes[6..8].copy_from_slice(&flags.to_be_bytes());
    bytes[8..12].copy_from_slice(&stream_id.to_be_bytes());
    bytes[12..16].copy_from_slice(&payload_len.to_be_bytes());
    bytes
}

fn stream_for(kind: FrameKind) -> u32 {
    if kind.requires_stream_id() { 1 } else { 0 }
}

fn payload_for(kind: FrameKind, len: u32) -> Vec<u8> {
    let len = usize::try_from(len).expect("test payload length fits usize");
    (0..len)
        .map(|index| {
            let value = u8::try_from(index % 251).expect("mod 251 fits u8");
            value ^ kind.code()
        })
        .collect()
}

fn frame_wire(kind: FrameKind, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let payload_len = u32::try_from(payload.len()).expect("test payload length fits u32");
    let mut wire = FrameHeader::new(kind, stream_id, payload_len)
        .expect("test frame header must be valid")
        .encode()
        .to_vec();
    wire.extend_from_slice(payload);
    wire
}

fn prng_step(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value >> 12;
    value ^= value << 25;
    value ^= value >> 27;
    *state = value;
    value.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

#[test]
fn frame_kind_registry_is_complete_and_ordered() {
    let expected = [
        (FrameKind::Hello, 0x01_u8),
        (FrameKind::HelloAck, 0x02),
        (FrameKind::Auth, 0x03),
        (FrameKind::AuthResult, 0x04),
        (FrameKind::StreamOpen, 0x05),
        (FrameKind::StreamData, 0x06),
        (FrameKind::StreamWindow, 0x07),
        (FrameKind::StreamFin, 0x08),
        (FrameKind::StreamRst, 0x09),
        (FrameKind::ConnWindow, 0x0A),
        (FrameKind::GoAway, 0x0B),
        (FrameKind::Ping, 0x0C),
        (FrameKind::Pong, 0x0D),
        (FrameKind::ConnCredit, 0x0E),
    ];
    assert_eq!(expected.len(), ALL_KINDS.len());
    for (index, (kind, code)) in expected.into_iter().enumerate() {
        assert_eq!(kind.code(), code);
        assert_eq!(FrameKind::try_from(code), Ok::<FrameKind, FrameError>(kind));
        assert_eq!(ALL_KINDS[index], kind);
        assert!(kind.min_payload_len() <= kind.max_payload_len());
        assert!(kind.max_payload_len() <= MAX_FRAME_PAYLOAD);
    }
    for unknown in [0x00_u8, 0x0F, 0x10, 0x80, 0xFF] {
        assert_eq!(
            FrameKind::try_from(unknown),
            Err(FrameError::UnknownFrameType)
        );
    }
    for kind in ALL_KINDS {
        assert_eq!(kind.min_payload_len() == 0, kind == FrameKind::StreamFin);
    }
}

#[test]
fn known_header_vectors_roundtrip() {
    let ping: [u8; HEADER_LEN] = [
        0x42, 0x4E, 0x58, 0x01, 0x01, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08,
    ];
    let header = FrameHeader::parse(&ping).expect("known PING header");
    assert_eq!(header.kind(), FrameKind::Ping);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 8);
    assert_eq!(header.encode(), ping);

    let data: [u8; HEADER_LEN] = [
        0x42, 0x4E, 0x58, 0x01, 0x01, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x05,
    ];
    let header = FrameHeader::parse(&data).expect("known STREAM_DATA header");
    assert_eq!(header.kind(), FrameKind::StreamData);
    assert_eq!(header.stream_id(), 1);
    assert_eq!(header.payload_len(), 5);
    assert_eq!(header.encode(), data);

    let mut data_wire = data.to_vec();
    data_wire.extend_from_slice(b"hello");
    let mut decoder = Decoder::new();
    let pushed = decoder.push(&data_wire).expect("known frame decodes");
    assert_eq!(pushed.consumed(), data_wire.len());
    let frame = pushed.into_frame().expect("complete frame");
    assert_eq!(frame.header(), header);
    assert_eq!(frame.wire_len(), data_wire.len());
    assert_eq!(frame.payload(), &b"hello"[..]);
    decoder.finish().expect("clean boundary");

    let goaway: [u8; HEADER_LEN] = [
        0x42, 0x4E, 0x58, 0x01, 0x01, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0E,
    ];
    let header = FrameHeader::parse(&goaway).expect("known GOAWAY header");
    assert_eq!(header.kind(), FrameKind::GoAway);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 14);
    let body = [0u8; 14];
    let mut goaway_wire = goaway.to_vec();
    goaway_wire.extend_from_slice(&body);
    let mut decoder = Decoder::new();
    let pushed = decoder.push(&goaway_wire).expect("known GOAWAY frame");
    assert_eq!(pushed.consumed(), goaway_wire.len());
    let frame = pushed.into_frame().expect("complete frame");
    assert_eq!(frame.wire_len(), goaway_wire.len());
    assert_eq!(frame.payload(), &body[..]);
    decoder.finish().expect("clean boundary");

    let conn_credit: [u8; HEADER_LEN] = [
        0x42, 0x4E, 0x58, 0x01, 0x01, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0C,
    ];
    let header = FrameHeader::parse(&conn_credit).expect("known CONN_CREDIT header");
    assert_eq!(header.kind(), FrameKind::ConnCredit);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 12);
    assert_eq!(header.encode(), conn_credit);
    let credit_body = [
        0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
    ];
    let mut conn_credit_wire = conn_credit.to_vec();
    conn_credit_wire.extend_from_slice(&credit_body);
    let mut decoder = Decoder::new();
    let pushed = decoder
        .push(&conn_credit_wire)
        .expect("known CONN_CREDIT frame");
    assert_eq!(pushed.consumed(), conn_credit_wire.len());
    let frame = pushed.into_frame().expect("complete frame");
    assert_eq!(frame.payload(), &credit_body[..]);
    decoder.finish().expect("clean boundary");

    let mut v3 = [0u8; HEADER_LEN];
    v3[0] = 3;
    v3[1] = 1;
    assert_eq!(
        FrameHeader::parse(&v3).expect_err("v3 header must not parse"),
        FrameError::BadMagic
    );
}

#[test]
fn conn_credit_and_conn_window_envelopes_are_distinct() {
    let credit = FrameHeader::parse(&raw_header(0x0E, 0, 0, 12)).expect("CONN_CREDIT envelope");
    assert_eq!(credit.kind(), FrameKind::ConnCredit);
    assert_eq!(credit.stream_id(), 0);
    assert_eq!(credit.payload_len(), 12);
    assert!(!FrameKind::ConnCredit.requires_stream_id());
    assert_eq!(
        credit,
        FrameHeader::new(FrameKind::ConnCredit, 0, 12).expect("valid")
    );

    let conn_window =
        FrameHeader::parse(&raw_header(0x0A, 0, 0, 4)).expect("legacy CONN_WINDOW envelope");
    assert_eq!(conn_window.kind(), FrameKind::ConnWindow);
    assert_eq!(conn_window.stream_id(), 0);
    assert_eq!(conn_window.payload_len(), 4);
    assert!(!FrameKind::ConnWindow.requires_stream_id());
    assert_eq!(FrameKind::ConnWindow.min_payload_len(), 4);
    assert_eq!(FrameKind::ConnWindow.max_payload_len(), 4);
}

#[test]
fn every_kind_accepts_both_payload_bounds_and_roundtrips() {
    for kind in ALL_KINDS {
        let stream_id = stream_for(kind);
        for payload_len in [kind.min_payload_len(), kind.max_payload_len()] {
            let payload = payload_for(kind, payload_len);
            let wire = frame_wire(kind, stream_id, &payload);
            let header_bytes: &[u8; HEADER_LEN] = wire[..HEADER_LEN]
                .try_into()
                .expect("constructed wire starts with a full header");
            let header = FrameHeader::parse(header_bytes).expect("valid header");
            assert_eq!(
                header,
                FrameHeader::new(kind, stream_id, payload_len).expect("valid header")
            );
            assert_eq!(header.encode(), *header_bytes);
            assert_eq!(header.payload_len(), payload_len);

            let mut decoder = Decoder::new();
            let pushed = decoder.push(&wire).expect("valid frame must decode");
            assert_eq!(pushed.consumed(), wire.len());
            let frame = pushed.into_frame().expect("one complete frame");
            assert_eq!(frame.header(), header);
            assert_eq!(frame.payload(), payload.as_slice());
            decoder.finish().expect("clean boundary");
        }
    }
}

#[test]
fn empty_variable_payloads_are_rejected() {
    for kind in [
        FrameKind::Hello,
        FrameKind::HelloAck,
        FrameKind::Auth,
        FrameKind::AuthResult,
        FrameKind::StreamOpen,
        FrameKind::StreamData,
    ] {
        let bytes = raw_header(kind.code(), 0, stream_for(kind), 0);
        assert_eq!(
            FrameHeader::parse(&bytes).expect_err("empty variable payload"),
            FrameError::PayloadLengthOutOfRange,
            "kind {kind:?}"
        );
    }
}

#[test]
fn payload_length_limits_are_enforced_per_kind() {
    for kind in ALL_KINDS {
        let stream_id = stream_for(kind);
        let min = kind.min_payload_len();
        let max = kind.max_payload_len();
        if min > 0 {
            let bytes = raw_header(kind.code(), 0, stream_id, min - 1);
            assert_eq!(
                FrameHeader::parse(&bytes).expect_err("below minimum"),
                FrameError::PayloadLengthOutOfRange,
                "kind {kind:?} minimum"
            );
        }
        if max < MAX_FRAME_PAYLOAD {
            let bytes = raw_header(kind.code(), 0, stream_id, max + 1);
            assert_eq!(
                FrameHeader::parse(&bytes).expect_err("above maximum"),
                FrameError::PayloadLengthOutOfRange,
                "kind {kind:?} maximum"
            );
        }
    }
    let oversized = raw_header(FrameKind::StreamData.code(), 0, 1, MAX_FRAME_PAYLOAD + 1);
    assert_eq!(
        FrameHeader::parse(&oversized).expect_err("global payload cap"),
        FrameError::PayloadLengthOutOfRange
    );
}

#[test]
fn stream_id_rules_cover_zero_nonzero_and_31_bit_limit() {
    for kind in ALL_KINDS {
        let wrong_stream = if kind.requires_stream_id() { 0 } else { 1 };
        assert_eq!(
            FrameHeader::new(kind, wrong_stream, kind.min_payload_len())
                .expect_err("stream/type mismatch"),
            FrameError::StreamIdNotAllowed,
            "kind {kind:?}"
        );
        assert_eq!(
            FrameHeader::new(kind, MAX_STREAM_ID + 1, kind.min_payload_len())
                .expect_err("high bit set"),
            FrameError::StreamIdOutOfRange,
            "kind {kind:?}"
        );
        assert_eq!(
            FrameHeader::new(kind, u32::MAX, kind.min_payload_len()).expect_err("all bits set"),
            FrameError::StreamIdOutOfRange,
            "kind {kind:?}"
        );
    }
    assert!(FrameHeader::new(FrameKind::Ping, 0, 8).is_ok());
    assert!(FrameHeader::new(FrameKind::StreamData, 1, 1).is_ok());
    assert!(FrameHeader::new(FrameKind::StreamOpen, MAX_STREAM_ID, 1).is_ok());

    let zero_data = raw_header(FrameKind::StreamData.code(), 0, 0, 1);
    assert_eq!(
        FrameHeader::parse(&zero_data).expect_err("DATA on stream 0"),
        FrameError::StreamIdNotAllowed
    );
    let high_ping = raw_header(FrameKind::Ping.code(), 0, MAX_STREAM_ID + 1, 8);
    assert_eq!(
        FrameHeader::parse(&high_ping).expect_err("reserved high bit"),
        FrameError::StreamIdOutOfRange
    );
}

#[test]
fn every_header_field_is_validated() {
    for index in 0..MAGIC.len() {
        let mut bytes = raw_header(FrameKind::Ping.code(), 0, 0, 8);
        bytes[index] ^= 0xFF;
        assert_eq!(
            FrameHeader::parse(&bytes).expect_err("bad magic"),
            FrameError::BadMagic
        );
    }
    for version in [0_u8, 2, 0xFF] {
        let mut bytes = raw_header(FrameKind::Ping.code(), 0, 0, 8);
        bytes[4] = version;
        assert_eq!(
            FrameHeader::parse(&bytes).expect_err("bad version"),
            FrameError::UnsupportedVersion
        );
    }
    for frame_type in [0_u8, 0x0F, 0x10, 0xFF] {
        let bytes = raw_header(frame_type, 0, 0, 1);
        assert_eq!(
            FrameHeader::parse(&bytes).expect_err("unknown type"),
            FrameError::UnknownFrameType
        );
    }
    for flags in [1_u16, 2, 0x8000, 0xFFFF] {
        let bytes = raw_header(FrameKind::Ping.code(), flags, 0, 8);
        assert_eq!(
            FrameHeader::parse(&bytes).expect_err("reserved flags"),
            FrameError::NonZeroFlags
        );
    }
    for stream_id in [MAX_STREAM_ID + 1, u32::MAX] {
        let bytes = raw_header(FrameKind::Ping.code(), 0, stream_id, 8);
        assert_eq!(
            FrameHeader::parse(&bytes).expect_err("stream out of range"),
            FrameError::StreamIdOutOfRange
        );
    }
    assert_eq!(
        FrameHeader::parse(&raw_header(FrameKind::Ping.code(), 0, 1, 8))
            .expect_err("PING is connection-level"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        FrameHeader::parse(&raw_header(FrameKind::StreamData.code(), 0, 0, 1))
            .expect_err("DATA is stream-level"),
        FrameError::StreamIdNotAllowed
    );
}

#[test]
fn validation_order_is_magic_version_type_flags_stream_length() {
    let mut bytes = raw_header(0x0F, 0x0001, MAX_STREAM_ID + 1, MAX_FRAME_PAYLOAD + 1);
    bytes[0] = 0x03;
    assert_eq!(
        FrameHeader::parse(&bytes).expect_err("magic first"),
        FrameError::BadMagic
    );

    bytes[0] = MAGIC[0];
    bytes[4] = 0x02;
    assert_eq!(
        FrameHeader::parse(&bytes).expect_err("version second"),
        FrameError::UnsupportedVersion
    );

    bytes[4] = VERSION;
    assert_eq!(
        FrameHeader::parse(&bytes).expect_err("type third"),
        FrameError::UnknownFrameType
    );

    bytes[5] = FrameKind::Ping.code();
    assert_eq!(
        FrameHeader::parse(&bytes).expect_err("flags fourth"),
        FrameError::NonZeroFlags
    );

    bytes[6..8].copy_from_slice(&0_u16.to_be_bytes());
    assert_eq!(
        FrameHeader::parse(&bytes).expect_err("stream fifth"),
        FrameError::StreamIdOutOfRange
    );

    bytes[8..12].copy_from_slice(&0_u32.to_be_bytes());
    assert_eq!(
        FrameHeader::parse(&bytes).expect_err("length last"),
        FrameError::PayloadLengthOutOfRange
    );
}

#[test]
fn all_registered_kinds_decode_at_every_split_boundary() {
    for kind in ALL_KINDS {
        let payload = payload_for(kind, kind.min_payload_len());
        let wire = frame_wire(kind, stream_for(kind), &payload);
        for split in 0..=wire.len() {
            let mut decoder = Decoder::new();
            let first = decoder
                .push(&wire[..split])
                .expect("first fragment is valid");
            assert_eq!(first.consumed(), split, "kind {kind:?} split {split}");

            let mut frame = first.into_frame();
            if frame.is_none() {
                let second = decoder
                    .push(&wire[split..])
                    .expect("second fragment is valid");
                assert_eq!(
                    second.consumed(),
                    wire.len() - split,
                    "kind {kind:?} split {split}"
                );
                frame = second.into_frame();
            } else {
                assert_eq!(split, wire.len(), "kind {kind:?} completed early");
            }

            let frame = frame.expect("one complete frame");
            assert_eq!(frame.header().kind(), kind);
            assert_eq!(frame.payload(), payload.as_slice());
            decoder.finish().expect("clean boundary");
        }
    }
}

#[test]
fn maximum_payload_decodes_at_material_split_boundaries() {
    let payload = payload_for(FrameKind::StreamData, MAX_FRAME_PAYLOAD);
    let wire = frame_wire(FrameKind::StreamData, 1, &payload);
    let splits = [
        0,
        1,
        HEADER_LEN - 1,
        HEADER_LEN,
        HEADER_LEN + 1,
        HEADER_LEN + 1_024,
        HEADER_LEN + 8_192,
        HEADER_LEN + 16_383,
        wire.len() - 1,
        wire.len(),
    ];
    for split in splits {
        let mut decoder = Decoder::new();
        let first = decoder.push(&wire[..split]).expect("first fragment");
        assert_eq!(first.consumed(), split);
        if split < wire.len() {
            assert!(first.frame().is_none());
            assert_eq!(decoder.buffered_len(), split);
            let second = decoder.push(&wire[split..]).expect("second fragment");
            assert_eq!(second.consumed(), wire.len() - split);
            let frame = second.into_frame().expect("complete frame");
            assert_eq!(frame.payload(), payload.as_slice());
        } else {
            let frame = first.into_frame().expect("complete frame");
            assert_eq!(frame.payload(), payload.as_slice());
        }
        decoder.finish().expect("clean boundary");
    }
}

#[test]
fn bytewise_max_frame_does_not_limit_by_chunk_count() {
    let payload = payload_for(FrameKind::StreamData, MAX_FRAME_PAYLOAD);
    let wire = frame_wire(FrameKind::StreamData, 7, &payload);
    let mut decoder = Decoder::new();
    let mut decoded = None;
    for (index, byte) in wire.iter().enumerate() {
        let pushed = decoder.push(std::slice::from_ref(byte)).expect("byte push");
        assert_eq!(pushed.consumed(), 1, "byte {index}");
        if let Some(frame) = pushed.into_frame() {
            assert!(decoded.is_none(), "only one frame completes");
            decoded = Some(frame);
        }
    }
    let frame = decoded.expect("frame completes on the last byte");
    assert_eq!(frame.header().stream_id(), 7);
    assert_eq!(frame.payload(), payload.as_slice());
    decoder.finish().expect("clean boundary");
}

#[test]
fn bytewise_concatenated_frames_and_zero_length_fin() {
    let fin = frame_wire(FrameKind::StreamFin, 1, &[]);
    let ping_payload = [0x11_u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let ping = frame_wire(FrameKind::Ping, 0, &ping_payload);
    let hello_payload = b"hello-vector";
    let hello = frame_wire(FrameKind::Hello, 0, hello_payload);

    let mut wire = Vec::new();
    wire.extend_from_slice(&fin);
    wire.extend_from_slice(&ping);
    wire.extend_from_slice(&hello);

    let mut decoder = Decoder::new();
    let mut frames = Vec::new();
    for (index, byte) in wire.iter().enumerate() {
        let pushed = decoder.push(std::slice::from_ref(byte)).expect("byte push");
        assert_eq!(pushed.consumed(), 1, "byte {index}");
        if let Some(frame) = pushed.into_frame() {
            frames.push(frame);
        }
    }

    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].header().kind(), FrameKind::StreamFin);
    assert!(frames[0].payload().is_empty());
    assert_eq!(frames[1].header().kind(), FrameKind::Ping);
    assert_eq!(frames[1].payload(), &ping_payload[..]);
    assert_eq!(frames[2].header().kind(), FrameKind::Hello);
    assert_eq!(frames[2].payload(), &hello_payload[..]);
    decoder.finish().expect("clean boundary");
}

#[test]
fn concatenated_frames_are_returned_one_at_a_time() {
    let first_wire = frame_wire(FrameKind::StreamFin, 1, &[]);
    let second_payload = b"pingdata";
    let second_wire = frame_wire(FrameKind::Ping, 0, second_payload);
    let third_payload = b"data";
    let third_wire = frame_wire(FrameKind::StreamData, 3, third_payload);

    let mut wire = Vec::new();
    wire.extend_from_slice(&first_wire);
    wire.extend_from_slice(&second_wire);
    wire.extend_from_slice(&third_wire);

    let mut decoder = Decoder::new();
    let first = decoder.push(&wire).expect("first frame");
    assert_eq!(first.consumed(), first_wire.len());
    assert_eq!(
        first.into_frame().expect("first frame").header().kind(),
        FrameKind::StreamFin
    );

    let second = decoder
        .push(&wire[first_wire.len()..])
        .expect("second frame");
    assert_eq!(second.consumed(), second_wire.len());
    let second_frame = second.into_frame().expect("second frame");
    assert_eq!(second_frame.header().kind(), FrameKind::Ping);
    assert_eq!(second_frame.payload(), &second_payload[..]);

    let third = decoder
        .push(&wire[first_wire.len() + second_wire.len()..])
        .expect("third frame");
    assert_eq!(third.consumed(), third_wire.len());
    let third_frame = third.into_frame().expect("third frame");
    assert_eq!(third_frame.header().kind(), FrameKind::StreamData);
    assert_eq!(third_frame.payload(), &third_payload[..]);

    let tail = decoder
        .push(&wire[wire.len()..])
        .expect("empty tail is valid");
    assert_eq!(tail.consumed(), 0);
    assert!(tail.is_pending());
    decoder.finish().expect("clean boundary");
}

#[test]
fn trailing_partial_frame_is_left_to_the_caller() {
    let first_wire = frame_wire(FrameKind::Ping, 0, &[0x5A; 8]);
    let next_wire = frame_wire(FrameKind::StreamData, 1, b"later-frame");
    let mut wire = first_wire.clone();
    wire.extend_from_slice(&next_wire[..5]);

    let mut decoder = Decoder::new();
    let first = decoder.push(&wire).expect("first frame");
    assert_eq!(first.consumed(), first_wire.len());
    assert!(first.into_frame().is_some());

    let tail = decoder.push(&wire[first_wire.len()..]).expect("partial");
    assert_eq!(tail.consumed(), 5);
    assert!(tail.is_pending());
    assert_eq!(decoder.buffered_len(), 5);
    assert_eq!(
        decoder.finish().expect_err("partial frame at EOF"),
        FrameError::Truncated
    );
}

#[test]
fn empty_input_makes_no_progress_and_does_not_spin() {
    let mut decoder = Decoder::new();
    for _ in 0..4 {
        let pushed = decoder.push(&[]).expect("empty input is valid");
        assert_eq!(pushed.consumed(), 0);
        assert!(pushed.frame().is_none());
        assert!(!decoder.is_poisoned());
        assert_eq!(decoder.buffered_len(), 0);
    }
    decoder.finish().expect("clean boundary");

    let wire = frame_wire(FrameKind::StreamData, 1, b"abc");
    let mut decoder = Decoder::new();
    let first = decoder.push(&wire[..8]).expect("partial header");
    assert_eq!(first.consumed(), 8);
    assert_eq!(decoder.buffered_len(), 8);
    for _ in 0..3 {
        let pushed = decoder.push(&[]).expect("empty input is valid");
        assert_eq!(pushed.consumed(), 0);
        assert!(pushed.frame().is_none());
        assert_eq!(decoder.buffered_len(), 8);
    }
    let second = decoder.push(&wire[8..]).expect("rest of frame");
    assert_eq!(second.consumed(), wire.len() - 8);
    assert!(second.into_frame().is_some());
    decoder.finish().expect("clean boundary");
}

#[test]
fn zero_length_fin_makes_progress_on_the_header_byte() {
    let wire = frame_wire(FrameKind::StreamFin, 9, &[]);
    assert_eq!(wire.len(), HEADER_LEN);

    let mut decoder = Decoder::new();
    let first = decoder.push(&wire[..HEADER_LEN - 1]).expect("short header");
    assert_eq!(first.consumed(), HEADER_LEN - 1);
    assert!(first.frame().is_none());

    let second = decoder
        .push(&wire[HEADER_LEN - 1..])
        .expect("last header byte completes FIN");
    assert_eq!(second.consumed(), 1);
    let frame = second.into_frame().expect("zero-length FIN frame");
    assert_eq!(frame.header().kind(), FrameKind::StreamFin);
    assert_eq!(frame.header().stream_id(), 9);
    assert!(frame.payload().is_empty());
    assert_eq!(decoder.buffered_len(), 0);
    decoder.finish().expect("clean boundary");
}

#[test]
fn eof_distinguishes_clean_boundary_from_truncation_and_poisons() {
    let wire = frame_wire(FrameKind::StreamData, 1, b"truncate-me");
    for prefix in 1..wire.len() {
        let mut decoder = Decoder::new();
        let pushed = decoder.push(&wire[..prefix]).expect("partial frame");
        assert_eq!(pushed.consumed(), prefix);
        assert!(pushed.frame().is_none());
        assert_eq!(
            decoder.finish().expect_err("truncated at EOF"),
            FrameError::Truncated
        );
        assert!(decoder.is_poisoned());
        assert_eq!(decoder.buffered_len(), 0);
        assert_eq!(
            decoder.push(&wire).expect_err("poisoned decoder"),
            FrameError::Poisoned
        );
        assert_eq!(
            decoder.finish().expect_err("poisoned decoder"),
            FrameError::Poisoned
        );
    }

    let mut decoder = Decoder::new();
    let pushed = decoder.push(&wire).expect("complete frame");
    assert_eq!(pushed.consumed(), wire.len());
    assert!(pushed.into_frame().is_some());
    decoder.finish().expect("clean boundary");
    decoder.finish().expect("clean EOF is idempotent");
}

#[test]
fn framing_failures_poison_and_discard_buffers() {
    let bad_headers = [
        raw_header(0x0F, 0, 0, 1),
        raw_header(FrameKind::ConnCredit.code(), 0, 0, 11),
        {
            let mut bytes = raw_header(FrameKind::Ping.code(), 0, 0, 8);
            bytes[4] = 2;
            bytes
        },
        {
            let mut bytes = raw_header(FrameKind::Ping.code(), 0, 0, 8);
            bytes[6] = 1;
            bytes
        },
        raw_header(FrameKind::StreamData.code(), 0, 0, 1),
        raw_header(FrameKind::StreamData.code(), 0, 1, MAX_FRAME_PAYLOAD + 1),
        raw_header(FrameKind::Hello.code(), 0, 0, 0),
        {
            let mut bytes = [0u8; HEADER_LEN];
            bytes[0] = 3;
            bytes[1] = 1;
            bytes
        },
    ];

    for bytes in bad_headers {
        let mut decoder = Decoder::new();
        assert!(decoder.push(&bytes).is_err());
        assert!(decoder.is_poisoned());
        assert_eq!(decoder.buffered_len(), 0);
        assert_eq!(decoder.body.capacity(), 0);

        let valid = frame_wire(FrameKind::Ping, 0, &[0u8; 8]);
        assert_eq!(
            decoder.push(&valid).expect_err("poisoned decoder"),
            FrameError::Poisoned
        );
        assert_eq!(
            decoder.finish().expect_err("poisoned decoder"),
            FrameError::Poisoned
        );
    }
}

#[test]
fn payload_allocation_is_deferred_until_valid_header_and_bounded() {
    let header = raw_header(FrameKind::StreamData.code(), 0, 1, MAX_FRAME_PAYLOAD);
    let mut decoder = Decoder::new();
    let pushed = decoder.push(&header).expect("header only");
    assert_eq!(pushed.consumed(), HEADER_LEN);
    assert!(pushed.is_pending());
    assert_eq!(decoder.buffered_len(), HEADER_LEN);
    assert_eq!(decoder.body.capacity(), 0);

    let chunk = vec![0xAA_u8; 1_024];
    let pushed = decoder.push(&chunk).expect("payload chunk");
    assert_eq!(pushed.consumed(), chunk.len());
    assert!(pushed.is_pending());
    assert_eq!(decoder.buffered_len(), HEADER_LEN + chunk.len());
    let max_payload = usize::try_from(MAX_FRAME_PAYLOAD).expect("16 KiB fits usize");
    assert!(decoder.body.capacity() >= max_payload);
    assert!(decoder.buffered_len() <= MAX_PARTIAL_BUFFER);

    let remaining = 16_384 - chunk.len();
    let rest = vec![0xAA_u8; remaining];
    let pushed = decoder.push(&rest).expect("rest of payload");
    assert_eq!(pushed.consumed(), remaining);
    let frame = pushed.into_frame().expect("complete frame");
    assert_eq!(frame.payload().len(), max_payload);
    assert!(frame.payload().iter().all(|byte| *byte == 0xAA));
    decoder.finish().expect("clean boundary");

    let oversized = raw_header(FrameKind::StreamData.code(), 0, 1, MAX_FRAME_PAYLOAD + 1);
    let mut decoder = Decoder::new();
    assert_eq!(
        decoder.push(&oversized).expect_err("oversized header"),
        FrameError::PayloadLengthOutOfRange
    );
    assert_eq!(decoder.body.capacity(), 0);
}

#[test]
fn debug_does_not_render_opaque_payload_bytes() {
    let body = b"credential-canary";
    let wire = frame_wire(FrameKind::Auth, 0, body);
    let mut decoder = Decoder::new();
    assert!(decoder.push(&wire[..wire.len() - 1]).unwrap().is_pending());
    let prefix_dump = format!("{:?}", &body[..body.len() - 1]);
    assert!(!format!("{decoder:?}").contains(&prefix_dump));
    let pushed = decoder.push(&wire[wire.len() - 1..]).unwrap();
    let body_dump = format!("{:?}", body);
    assert!(!format!("{pushed:?}").contains(&body_dump));
    assert_eq!(pushed.into_frame().unwrap().payload(), body);
}

#[test]
fn arbitrary_framing_bytes_never_panic() {
    let mut state = 0xD1B5_4A32_D192_ED03_u64;
    for case in 0..512_u32 {
        let header = raw_header(
            u8::try_from(prng_step(&mut state) & 0xFF).expect("masked to u8"),
            u16::try_from(prng_step(&mut state) & 0x0003).expect("masked to u16"),
            u32::try_from(prng_step(&mut state) & 0x7FFF_FFFF).expect("masked to u32"),
            u32::try_from(prng_step(&mut state) & 0x3FFF).expect("masked to u32"),
        );
        let mut bytes = header.to_vec();
        if case % 7 == 0 {
            bytes[0] = u8::try_from(prng_step(&mut state) & 0xFF).expect("masked to u8");
        }
        let extra = usize::try_from(prng_step(&mut state) % 65).expect("bounded extra");
        for _ in 0..extra {
            bytes.push(u8::try_from(prng_step(&mut state) & 0xFF).expect("masked to u8"));
        }

        let slice = bytes.as_slice();
        let mut local_state = state;
        let outcome = std::panic::catch_unwind(move || {
            let mut decoder = Decoder::new();
            let mut offset = 0usize;
            let mut calls = 0usize;
            while offset < slice.len() && calls <= slice.len() {
                calls += 1;
                let step =
                    1 + usize::try_from(prng_step(&mut local_state) % 17).expect("bounded step");
                let end = (offset + step).min(slice.len());
                match decoder.push(&slice[offset..end]) {
                    Ok(pushed) => {
                        let consumed = pushed.consumed();
                        if consumed == 0 {
                            break;
                        }
                        offset += consumed;
                    }
                    Err(_) => break,
                }
            }
            let _ = decoder.finish();
        });
        assert!(outcome.is_ok(), "decoder panicked on case {case}");
    }
}

#[test]
fn single_byte_mutations_of_a_valid_frame_do_not_panic() {
    let wire = frame_wire(FrameKind::StreamOpen, 5, b"open-body");
    for (index, _) in wire.iter().enumerate() {
        for mask in [0x01_u8, 0x80, 0xFF] {
            let mut mutated = wire.clone();
            mutated[index] ^= mask;
            let mut decoder = Decoder::new();
            let _ = decoder.push(&mutated);
            let _ = decoder.finish();
        }
    }
}
