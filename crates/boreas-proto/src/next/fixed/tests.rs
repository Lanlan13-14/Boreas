//! Unit vectors for the v4 fixed control payload layer (B1c).
//!
//! These tests are written but not executed in this workspace (the project
//! forbids local cargo build/test runs); CI is the execution evidence.

use super::{
    ConnWindow, FixedError, GoAway, MAX_WINDOW_INCREMENT, Ping, Pong, StreamFin, StreamRst,
    StreamWindow,
};
use crate::next::frame::{Decoder, Frame, FrameError, FrameHeader, FrameKind, MAX_STREAM_ID};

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

#[test]
fn stream_window_mirror_vector() {
    let bytes = [0x01, 0x02, 0x03, 0x04];
    let payload = StreamWindow::parse(&bytes).expect("known STREAM_WINDOW");
    assert_eq!(payload.increment(), 0x0102_0304);
    assert_eq!(payload.encode(), bytes);

    let header = payload.header(3).expect("valid header");
    assert_eq!(header.kind(), FrameKind::StreamWindow);
    assert_eq!(header.stream_id(), 3);
    assert_eq!(header.payload_len(), 4);
    assert_eq!(FrameHeader::parse(&header.encode()), Ok(header));
}

#[test]
fn conn_window_mirror_vector() {
    let bytes = [0x7F, 0xFF, 0xFF, 0xFF];
    let payload = ConnWindow::parse(&bytes).expect("known CONN_WINDOW");
    assert_eq!(payload.increment(), MAX_WINDOW_INCREMENT);
    assert_eq!(payload.encode(), bytes);

    let header = payload.header(0).expect("valid header");
    assert_eq!(header.kind(), FrameKind::ConnWindow);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 4);
}

#[test]
fn stream_fin_mirror_vector() {
    let payload = StreamFin::parse(&[]).expect("empty STREAM_FIN");
    assert_eq!(payload, StreamFin::new());
    assert_eq!(payload.encode().len(), 0);

    let header = payload.header(9).expect("valid header");
    assert_eq!(header.kind(), FrameKind::StreamFin);
    assert_eq!(header.stream_id(), 9);
    assert_eq!(header.payload_len(), 0);
}

#[test]
fn stream_rst_mirror_vector() {
    let bytes = [0x12, 0x34];
    let payload = StreamRst::parse(&bytes).expect("known STREAM_RST");
    assert_eq!(payload.code(), 0x1234);
    assert_eq!(payload.encode(), bytes);

    let header = payload.header(2).expect("valid header");
    assert_eq!(header.kind(), FrameKind::StreamRst);
    assert_eq!(header.stream_id(), 2);
    assert_eq!(header.payload_len(), 2);
}

#[test]
fn goaway_mirror_vector() {
    let bytes: [u8; 14] = [
        0x11, 0x22, 0x33, 0x44, 0x05, 0x06, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
    ];
    let payload = GoAway::parse(&bytes).expect("known GOAWAY");
    assert_eq!(payload.last_stream_id(), 0x1122_3344);
    assert_eq!(payload.code(), 0x0506);
    assert_eq!(payload.retry_after_ms(), 0x7788_99AA);
    assert_eq!(payload.drain_deadline_ms(), 0xBBCC_DDEE);
    assert_eq!(payload.encode(), bytes);

    let header = payload.header(0).expect("valid header");
    assert_eq!(header.kind(), FrameKind::GoAway);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 14);
}

#[test]
fn ping_mirror_vector() {
    let bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67];
    let payload = Ping::parse(&bytes).expect("known PING");
    assert_eq!(payload.value(), bytes);
    assert_eq!(payload.encode(), bytes);

    let header = payload.header(0).expect("valid header");
    assert_eq!(header.kind(), FrameKind::Ping);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 8);
}

#[test]
fn pong_mirror_vector() {
    let bytes = [0xCA, 0xFE, 0xBA, 0xBE, 0x89, 0xAB, 0xCD, 0xEF];
    let payload = Pong::parse(&bytes).expect("known PONG");
    assert_eq!(payload.value(), bytes);
    assert_eq!(payload.encode(), bytes);

    let header = payload.header(0).expect("valid header");
    assert_eq!(header.kind(), FrameKind::Pong);
    assert_eq!(header.stream_id(), 0);
    assert_eq!(header.payload_len(), 8);
}

#[test]
fn payload_lengths_match_the_envelope_registry() {
    let cases = [
        (StreamWindow::KIND, StreamWindow::PAYLOAD_LEN),
        (ConnWindow::KIND, ConnWindow::PAYLOAD_LEN),
        (StreamFin::KIND, StreamFin::PAYLOAD_LEN),
        (StreamRst::KIND, StreamRst::PAYLOAD_LEN),
        (GoAway::KIND, GoAway::PAYLOAD_LEN),
        (Ping::KIND, Ping::PAYLOAD_LEN),
        (Pong::KIND, Pong::PAYLOAD_LEN),
    ];
    for (kind, payload_len) in cases {
        assert_eq!(kind.min_payload_len(), payload_len);
        assert_eq!(kind.max_payload_len(), payload_len);
        assert!(payload_len <= 14);
    }
}

#[test]
fn headers_pair_kind_stream_and_length_for_every_type() {
    let cases = [
        (
            StreamWindow::new(1).expect("valid").header(1),
            FrameKind::StreamWindow,
            4_u32,
        ),
        (
            ConnWindow::new(1).expect("valid").header(0),
            FrameKind::ConnWindow,
            4_u32,
        ),
        (StreamFin::new().header(1), FrameKind::StreamFin, 0_u32),
        (StreamRst::new(8).header(2), FrameKind::StreamRst, 2_u32),
        (
            GoAway::new(0, 0, 0, 0).expect("valid").header(0),
            FrameKind::GoAway,
            14_u32,
        ),
        (Ping::new([0u8; 8]).header(0), FrameKind::Ping, 8_u32),
        (Pong::new([0u8; 8]).header(0), FrameKind::Pong, 8_u32),
    ];
    for (header, kind, payload_len) in cases {
        let header = header.expect("valid header");
        assert_eq!(header.kind(), kind);
        assert_eq!(header.payload_len(), payload_len);
        assert_eq!(FrameHeader::parse(&header.encode()), Ok(header));
    }
}

#[test]
fn headers_reject_stream_scope_mismatch_and_high_bit() {
    let high = MAX_STREAM_ID + 1;

    assert_eq!(
        StreamWindow::new(1)
            .expect("valid")
            .header(0)
            .expect_err("stream frame on 0"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        StreamFin::new().header(0).expect_err("stream frame on 0"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        StreamRst::new(1).header(0).expect_err("stream frame on 0"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        ConnWindow::new(1)
            .expect("valid")
            .header(1)
            .expect_err("connection frame on non-zero"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        GoAway::new(0, 0, 0, 0)
            .expect("valid")
            .header(1)
            .expect_err("connection frame on non-zero"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        Ping::new([0u8; 8])
            .header(1)
            .expect_err("connection frame on non-zero"),
        FrameError::StreamIdNotAllowed
    );
    assert_eq!(
        Pong::new([0u8; 8])
            .header(1)
            .expect_err("connection frame on non-zero"),
        FrameError::StreamIdNotAllowed
    );

    assert_eq!(
        StreamWindow::new(1)
            .expect("valid")
            .header(high)
            .expect_err("reserved high bit"),
        FrameError::StreamIdOutOfRange
    );
    assert_eq!(
        Ping::new([0u8; 8])
            .header(high)
            .expect_err("reserved high bit"),
        FrameError::StreamIdOutOfRange
    );

    assert!(
        StreamWindow::new(1)
            .expect("valid")
            .header(MAX_STREAM_ID)
            .is_ok()
    );
    assert!(StreamFin::new().header(1).is_ok());
    assert!(StreamRst::new(1).header(1).is_ok());
    assert!(ConnWindow::new(1).expect("valid").header(0).is_ok());
    assert!(GoAway::new(0, 0, 0, 0).expect("valid").header(0).is_ok());
    assert!(Ping::new([0u8; 8]).header(0).is_ok());
    assert!(Pong::new([0u8; 8]).header(0).is_ok());
}

macro_rules! check_window_bounds {
    ($ty:ty) => {{
        assert!(<$ty>::new(1).is_ok());
        assert!(<$ty>::new(MAX_WINDOW_INCREMENT).is_ok());
        assert_eq!(
            <$ty>::new(0).expect_err("zero increment"),
            FixedError::ZeroWindowIncrement
        );
        assert_eq!(
            <$ty>::new(1_u32 << 31).expect_err("high bit"),
            FixedError::WindowIncrementOutOfRange
        );
        assert_eq!(
            <$ty>::new(u32::MAX).expect_err("u32::MAX"),
            FixedError::WindowIncrementOutOfRange
        );

        assert_eq!(
            <$ty>::parse(&0_u32.to_be_bytes()).expect_err("zero increment"),
            FixedError::ZeroWindowIncrement
        );
        assert_eq!(
            <$ty>::parse(&(1_u32 << 31).to_be_bytes()).expect_err("high bit"),
            FixedError::WindowIncrementOutOfRange
        );
        assert_eq!(
            <$ty>::parse(&u32::MAX.to_be_bytes()).expect_err("u32::MAX"),
            FixedError::WindowIncrementOutOfRange
        );
        assert_eq!(
            <$ty>::parse(&MAX_WINDOW_INCREMENT.to_be_bytes())
                .expect("31-bit maximum")
                .encode(),
            [0x7F, 0xFF, 0xFF, 0xFF]
        );
    }};
}

#[test]
fn windows_reject_zero_and_high_bit_for_both_kinds() {
    check_window_bounds!(StreamWindow);
    check_window_bounds!(ConnWindow);
}

#[test]
fn goaway_enforces_the_31_bit_last_stream_id_bound() {
    assert!(GoAway::new(0, 0, 0, 0).is_ok());
    assert!(GoAway::new(MAX_STREAM_ID, u16::MAX, u32::MAX, u32::MAX).is_ok());
    assert_eq!(
        GoAway::new(MAX_STREAM_ID + 1, 0, 0, 0).expect_err("high bit"),
        FixedError::LastStreamIdOutOfRange
    );
    assert_eq!(
        GoAway::new(u32::MAX, 0, 0, 0).expect_err("u32::MAX"),
        FixedError::LastStreamIdOutOfRange
    );

    let mut high = [0u8; 14];
    high[0..4].copy_from_slice(&(1_u32 << 31).to_be_bytes());
    assert_eq!(
        GoAway::parse(&high).expect_err("high bit"),
        FixedError::LastStreamIdOutOfRange
    );

    let max = GoAway::new(MAX_STREAM_ID, 0, 0, 0).expect("31-bit maximum");
    let encoded = max.encode();
    assert_eq!(&encoded[0..4], &MAX_STREAM_ID.to_be_bytes()[..]);
    assert_eq!(GoAway::parse(&encoded), Ok(max));
}

#[test]
fn every_type_rejects_short_and_long_payloads() {
    assert_eq!(
        StreamWindow::parse(&[]).expect_err("empty"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        StreamWindow::parse(&[0u8; 3]).expect_err("short"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        StreamWindow::parse(&[0u8; 5]).expect_err("long"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        ConnWindow::parse(&[0u8; 3]).expect_err("short"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        ConnWindow::parse(&[0u8; 5]).expect_err("long"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        StreamFin::parse(&[0u8]).expect_err("non-empty FIN"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        StreamFin::parse(&[0u8; 2]).expect_err("non-empty FIN"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        StreamRst::parse(&[0u8]).expect_err("short"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        StreamRst::parse(&[0u8; 3]).expect_err("long"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        GoAway::parse(&[0u8; 13]).expect_err("short"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        GoAway::parse(&[0u8; 15]).expect_err("long"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        Ping::parse(&[0u8; 7]).expect_err("short"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        Ping::parse(&[0u8; 9]).expect_err("long"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        Pong::parse(&[0u8; 7]).expect_err("short"),
        FixedError::WrongPayloadLength
    );
    assert_eq!(
        Pong::parse(&[0u8; 9]).expect_err("long"),
        FixedError::WrongPayloadLength
    );
}

#[test]
fn parse_frame_rejects_the_wrong_frame_kind() {
    let window_bytes = 1_u32.to_be_bytes();

    let stream_window = frame_of(FrameKind::StreamWindow, 1, &window_bytes);
    assert_eq!(
        ConnWindow::parse_frame(&stream_window).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );

    let conn_window = frame_of(FrameKind::ConnWindow, 0, &window_bytes);
    assert_eq!(
        StreamWindow::parse_frame(&conn_window).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );

    let fin = frame_of(FrameKind::StreamFin, 1, &[]);
    assert_eq!(
        StreamRst::parse_frame(&fin).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );

    let rst = frame_of(FrameKind::StreamRst, 1, &[0, 8]);
    assert_eq!(
        StreamFin::parse_frame(&rst).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );

    let goaway = frame_of(FrameKind::GoAway, 0, &[0u8; 14]);
    assert_eq!(
        Ping::parse_frame(&goaway).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );

    let ping = frame_of(FrameKind::Ping, 0, &[0u8; 8]);
    assert_eq!(
        GoAway::parse_frame(&ping).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );
    assert_eq!(
        Pong::parse_frame(&ping).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );

    let pong = frame_of(FrameKind::Pong, 0, &[0u8; 8]);
    assert_eq!(
        Ping::parse_frame(&pong).expect_err("wrong kind"),
        FixedError::WrongFrameKind
    );
}

macro_rules! check_encode_into {
    ($payload:expr) => {{
        let payload = $payload;
        let encoded = payload.encode();
        let mut exact = vec![0u8; encoded.len()];
        assert_eq!(payload.encode_into(&mut exact), Ok(()));
        assert_eq!(exact.as_slice(), &encoded[..]);

        let mut long = vec![0xEE_u8; encoded.len() + 1];
        assert_eq!(
            payload.encode_into(&mut long),
            Err(FixedError::WrongBufferLength)
        );
        assert_eq!(long, vec![0xEE_u8; encoded.len() + 1]);

        if !encoded.is_empty() {
            let mut short = vec![0xEE_u8; encoded.len() - 1];
            assert_eq!(
                payload.encode_into(&mut short),
                Err(FixedError::WrongBufferLength)
            );
            assert_eq!(short, vec![0xEE_u8; encoded.len() - 1]);
        }
    }};
}

#[test]
fn encode_into_requires_exact_buffers_and_never_partially_writes() {
    check_encode_into!(StreamWindow::new(1).expect("valid"));
    check_encode_into!(ConnWindow::new(1).expect("valid"));
    check_encode_into!(StreamFin::new());
    check_encode_into!(StreamRst::new(8));
    check_encode_into!(GoAway::new(0, 0, 0, 0).expect("valid"));
    check_encode_into!(Ping::new([0xAB; 8]));
    check_encode_into!(Pong::new([0xCD; 8]));
}

macro_rules! check_roundtrip {
    ($ty:ty, $payload:expr, $stream_id:expr) => {{
        let payload: $ty = $payload;
        let header = payload.header($stream_id).expect("valid header");
        let encoded = payload.encode();
        let frame = frame_of(header.kind(), header.stream_id(), &encoded);

        assert_eq!(frame.header(), header);
        assert_eq!(<$ty>::parse(&encoded), Ok(payload));
        assert_eq!(<$ty>::parse_frame(&frame), Ok(payload));
        assert_eq!(
            usize::try_from(<$ty>::PAYLOAD_LEN).expect("fixed length fits usize"),
            encoded.len()
        );
    }};
}

#[test]
fn every_type_roundtrips_and_pairs_with_frame_and_header() {
    check_roundtrip!(StreamWindow, StreamWindow::new(7).expect("valid"), 5);
    check_roundtrip!(
        ConnWindow,
        ConnWindow::new(MAX_WINDOW_INCREMENT).expect("valid"),
        0
    );
    check_roundtrip!(StreamFin, StreamFin::new(), 9);
    check_roundtrip!(StreamRst, StreamRst::new(0xBEEF), 3);
    check_roundtrip!(
        GoAway,
        GoAway::new(0x7FFF_FFFE, 8, 1_000, 5_000).expect("valid"),
        0
    );
    check_roundtrip!(Ping, Ping::new([0xA5; 8]), 0);
    check_roundtrip!(Pong, Pong::new([0x5A; 8]), 0);
}

#[test]
fn ping_and_pong_preserve_bytes_and_hide_them_in_debug() {
    for value in [
        [0u8; 8],
        [0xFF; 8],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
    ] {
        assert_eq!(Ping::parse(&value).expect("ping").value(), value);
        assert_eq!(Pong::parse(&value).expect("pong").value(), value);
    }

    let ping_debug = format!("{:?}", Ping::new([0xAB; 8]));
    assert!(ping_debug.contains("Ping"));
    assert!(!ping_debug.contains("171"));
    assert!(!ping_debug.contains("AB"));

    let pong_debug = format!("{:?}", Pong::new([0xCD; 8]));
    assert!(pong_debug.contains("Pong"));
    assert!(!pong_debug.contains("205"));
    assert!(!pong_debug.contains("CD"));
}

#[test]
fn error_codes_remain_raw_u16_without_registry_validation() {
    for code in [0_u16, 1, 8, 18, 19, u16::MAX] {
        let rst = StreamRst::new(code);
        assert_eq!(rst.code(), code);
        assert_eq!(StreamRst::parse(&code.to_be_bytes()), Ok(rst));

        let goaway = GoAway::new(0, code, u32::MAX, 0).expect("valid");
        assert_eq!(goaway.code(), code);
        assert_eq!(GoAway::parse(&goaway.encode()), Ok(goaway));
    }
}

#[test]
fn arbitrary_payloads_never_panic() {
    type ParsePayload = fn(&[u8]) -> Result<(), FixedError>;
    let parsers: [ParsePayload; 7] = [
        |payload| StreamWindow::parse(payload).map(|_| ()),
        |payload| ConnWindow::parse(payload).map(|_| ()),
        |payload| StreamFin::parse(payload).map(|_| ()),
        |payload| StreamRst::parse(payload).map(|_| ()),
        |payload| GoAway::parse(payload).map(|_| ()),
        |payload| Ping::parse(payload).map(|_| ()),
        |payload| Pong::parse(payload).map(|_| ()),
    ];

    let mut state = 0xA5A5_5A5A_0123_4567_u64;
    for parser in parsers {
        for length in 0..=20_usize {
            for _ in 0..32 {
                let mut payload = vec![0u8; length];
                for byte in &mut payload {
                    *byte = u8::try_from(prng_step(&mut state) & 0xFF).expect("masked to u8");
                }
                let _ = parser(&payload);
            }
        }
    }
}
