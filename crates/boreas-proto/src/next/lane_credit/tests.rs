//! Unit vectors for the `CONN_CREDIT` (`0x0E`) body codec.
//!
//! These tests are written but not executed in this workspace (the project
//! forbids local cargo build/test runs); CI is the execution evidence.

use super::{CONN_CREDIT_LEN, ConnCredit, ConnCreditError, LaneId, MAX_LANE};
use crate::next::frame::{Decoder, Frame, FrameError, FrameHeader, FrameKind, MAX_STREAM_ID};

/// Build a real [`Frame`] through the frame decoder, so this module never needs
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

#[test]
fn conn_credit_literal_vector_roundtrips() {
    // lane 6 (BUSINESS), released_total = 8192.
    let bytes = [
        0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00,
    ];
    let credit = ConnCredit::parse(&bytes).expect("known CONN_CREDIT body");
    assert_eq!(credit.lane(), LaneId::new(6).expect("lane 6 is valid"));
    assert_eq!(credit.lane().code(), 6);
    assert_eq!(credit.released_total(), 8_192);
    assert_eq!(credit.encode(), bytes);

    // Big-endian literal u64 occupying body bytes 4..12.
    let ordered = [
        0x03, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];
    let ordered_credit = ConnCredit::parse(&ordered).expect("literal released_total");
    assert_eq!(ordered_credit.released_total(), 0x0102_0304_0506_0708);
    assert_eq!(ordered_credit.encode(), ordered);

    let header = credit.header().expect("valid CONN_CREDIT header");
    assert_eq!(header.kind(), FrameKind::ConnCredit);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 12);
    assert_eq!(
        header,
        FrameHeader::new(FrameKind::ConnCredit, 0, 12).expect("valid header")
    );
    assert_eq!(FrameHeader::parse(&header.encode()), Ok(header));

    let frame = frame_of(FrameKind::ConnCredit, 0, &bytes);
    assert_eq!(ConnCredit::parse_frame(&frame), Ok(credit));
    // Framing stays opaque: the payload is exactly the typed body.
    assert_eq!(frame.payload(), &bytes[..]);
}

#[test]
fn zero_and_maximum_watermarks_are_structurally_legal() {
    let zero = ConnCredit::new(LaneId::MIN, 0);
    assert_eq!(
        zero.encode(),
        [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]
    );
    assert_eq!(ConnCredit::parse(&zero.encode()), Ok(zero));
    assert_eq!(zero.released_total(), 0);

    let max = ConnCredit::new(LaneId::MAX, u64::MAX);
    let max_bytes = [
        0x08, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    assert_eq!(max.encode(), max_bytes);
    assert_eq!(ConnCredit::parse(&max_bytes), Ok(max));
    assert_eq!(max.released_total(), u64::MAX);
}

#[test]
fn lane_ids_are_exactly_one_through_eight() {
    assert_eq!(MAX_LANE, 8);
    assert_eq!(LaneId::MIN.code(), 1);
    assert_eq!(LaneId::MAX.code(), MAX_LANE);
    for code in 1..=MAX_LANE {
        let lane = LaneId::new(code).expect("registered lane");
        assert_eq!(lane.code(), code);
        assert_eq!(LaneId::try_from(code), Ok(lane));
        let credit = ConnCredit::new(lane, u64::from(code));
        assert_eq!(ConnCredit::parse(&credit.encode()), Ok(credit));
    }
    for code in [0_u8, 9, 10, 255] {
        assert_eq!(LaneId::new(code), None, "lane {code}");
        assert_eq!(
            LaneId::try_from(code),
            Err(ConnCreditError::UnknownLane),
            "lane {code}"
        );
        let mut bytes = [0u8; CONN_CREDIT_LEN];
        bytes[0] = code;
        assert_eq!(
            ConnCredit::parse(&bytes),
            Err(ConnCreditError::UnknownLane),
            "lane {code}"
        );
    }
}

#[test]
fn non_credit_frames_are_not_lane_updates() {
    let conn_window = frame_of(FrameKind::ConnWindow, 0, &[0x00, 0x00, 0x20, 0x00]);
    assert_eq!(
        ConnCredit::parse_frame(&conn_window),
        Err(ConnCreditError::WrongFrameKind)
    );
    assert_eq!(conn_window.header().kind(), FrameKind::ConnWindow);
    assert_eq!(conn_window.header().payload_len(), 4);

    let stream_window = frame_of(FrameKind::StreamWindow, 3, &[0x00, 0x00, 0x00, 0x01]);
    assert_eq!(
        ConnCredit::parse_frame(&stream_window),
        Err(ConnCreditError::WrongFrameKind)
    );

    // 0x0A stays a structurally parseable 4-byte connection frame.
    let legacy = FrameHeader::new(FrameKind::ConnWindow, 0, 4).expect("legacy header");
    assert_eq!(FrameHeader::parse(&legacy.encode()), Ok(legacy));
    assert_eq!(FrameKind::ConnWindow.code(), 0x0A);
    assert_eq!(FrameKind::ConnWindow.min_payload_len(), 4);
    assert_eq!(FrameKind::ConnWindow.max_payload_len(), 4);
    assert!(!FrameKind::ConnWindow.requires_stream_id());
}

#[test]
fn reserved_bytes_must_be_zero() {
    let mut clean = [0u8; CONN_CREDIT_LEN];
    clean[0] = 6;
    clean[11] = 0x20;
    assert!(ConnCredit::parse(&clean).is_ok());

    for index in 1..=3 {
        let mut bytes = clean;
        bytes[index] = 1;
        assert_eq!(
            ConnCredit::parse(&bytes),
            Err(ConnCreditError::NonZeroReserved),
            "reserved byte {index}"
        );
    }

    let mut all_set = clean;
    all_set[1] = 0xFF;
    all_set[2] = 0xFF;
    all_set[3] = 0xFF;
    assert_eq!(
        ConnCredit::parse(&all_set),
        Err(ConnCreditError::NonZeroReserved)
    );
}

#[test]
fn body_length_must_be_exactly_twelve() {
    assert_eq!(CONN_CREDIT_LEN, 12);
    assert_eq!(ConnCredit::PAYLOAD_LEN, 12);
    let mut body = [0u8; 16];
    body[0] = 6;
    for len in [0_usize, 1, 4, 11, 13, 16] {
        assert_eq!(
            ConnCredit::parse(&body[..len]),
            Err(ConnCreditError::WrongPayloadLength),
            "length {len}"
        );
    }
    assert!(ConnCredit::parse(&body[..12]).is_ok());

    // The envelope bounds match the body length; 0x0A keeps its 4 bytes.
    for len in [11_u32, 13] {
        assert_eq!(
            FrameHeader::new(FrameKind::ConnCredit, 0, len),
            Err(FrameError::PayloadLengthOutOfRange),
            "length {len}"
        );
    }
    assert!(FrameHeader::new(FrameKind::ConnCredit, 0, 12).is_ok());
    assert_eq!(FrameKind::ConnWindow.min_payload_len(), 4);
    assert_eq!(FrameKind::ConnWindow.max_payload_len(), 4);
}

#[test]
fn header_is_stream_zero_and_twelve_bytes() {
    let credit = ConnCredit::new(LaneId::new(6).expect("lane 6"), 0);
    let header = credit.header().expect("valid header");
    assert_eq!(header.kind(), FrameKind::ConnCredit);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 12);
    assert_eq!(
        header.encode(),
        [
            0x42, 0x4E, 0x58, 0x01, 0x01, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x0C,
        ]
    );
    assert_eq!(FrameKind::ConnCredit.code(), 0x0E);
    assert!(!FrameKind::ConnCredit.requires_stream_id());
    for stream_id in [1_u32, 2, MAX_STREAM_ID] {
        assert_eq!(
            FrameHeader::new(FrameKind::ConnCredit, stream_id, 12),
            Err(FrameError::StreamIdNotAllowed),
            "stream {stream_id}"
        );
    }
}

#[test]
fn errors_are_static_and_do_not_echo_input() {
    let error = ConnCredit::parse(&[42_u8; 12]).expect_err("lane 42 is unknown");
    assert_eq!(error, ConnCreditError::UnknownLane);
    assert_eq!(
        error.message(),
        "lane is outside the registered class range"
    );
    assert!(!error.to_string().contains("42"));
    for error in [
        ConnCreditError::WrongFrameKind,
        ConnCreditError::WrongPayloadLength,
        ConnCreditError::UnknownLane,
        ConnCreditError::NonZeroReserved,
    ] {
        let text = error.to_string();
        assert!(!text.is_empty());
        assert!(!text.chars().any(|ch| ch.is_ascii_digit()), "{text}");
    }
}

#[test]
fn arbitrary_bodies_never_panic_and_parse_roundtrips_canonically() {
    let mut state = 0xD1B5_4A32_D192_ED03_u64;
    for _ in 0..512 {
        let mut bytes = [0u8; CONN_CREDIT_LEN];
        for byte in &mut bytes {
            *byte = u8::try_from(prng_step(&mut state) & 0xFF).expect("masked to u8");
        }
        if let Ok(credit) = ConnCredit::parse(&bytes) {
            // A structurally accepted body is canonical: decode then encode
            // reproduces it byte for byte.
            assert_eq!(credit.encode(), bytes);
        }
    }
}
