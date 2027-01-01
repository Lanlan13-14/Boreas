#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Module `wire_codec` — canonical length-prefixed binary framing for the
//! future online `Lane::Enroll` request/reply and revocation notices.
//!
//! Wire format (all integers big-endian / network byte order):
//!
//! ```text
//! frame   := msg_type:u16 || payload_len:u32 || payload[payload_len]
//! payload := per-message fields in declaration order; every variable-length
//!            field is `len:u32 || bytes[len]`.
//! ```
//!
//! The codec is deliberately strict: unknown message types, length
//! mismatches, unconsumed trailing bytes inside a payload, oversized fields,
//! invalid enum discriminants and invalid error codes are all rejected.
//! Decoding never panics on malformed input and never allocates based on an
//! unvalidated length: a declared `payload_len` above the hard frame cap is
//! rejected from the 6-byte header alone.

/// Maximum total frame size in bytes (header + payload): 512 KiB.
pub const MAX_FRAME_BYTES: usize = 512 * 1024;
/// Maximum payload size (`MAX_FRAME_BYTES` minus the 6-byte outer header).
pub const MAX_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - 6;
/// Outer header size: `msg_type:u16 || payload_len:u32`.
pub const HEADER_BYTES: usize = 6;

pub const MAX_DER_BYTES: usize = 8 * 1024;
const MLDSA_POP_BYTES: usize = boreas_proto::messages::ML_DSA_65_SIGNATURE_LEN;
pub const MAX_ARTIFACT_BYTES: usize = 256 * 1024;
pub const MAX_ENVELOPE_BYTES: usize = 128 * 1024;
pub const MAX_ERROR_CODE_BYTES: usize = 64;

// Type 1 was the v1 dual-signature request and must not decode.
const MSG_ENROLL_REQUEST: u16 = 4;
const MSG_ENROLL_REPLY: u16 = 2;
const MSG_REVOKE_NOTICE: u16 = 3;

const KIND_REVOKE_ACCESS: u8 = 1;
const KIND_REVOKE_IDENTITY: u8 = 2;

/// One enrollment / revocation message, encoded as a single frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireMessage {
    EnrollRequest {
        invite_id: [u8; 16],
        transaction_id: [u8; 16],
        request_digest: [u8; 32],
        mldsa_pub_der: Vec<u8>,
        pop_mldsa: Vec<u8>,
        secret_proof: [u8; 32],
    },
    EnrollReply {
        status: u16,
        reference_ordinal: u64,
        result_digest: [u8; 32],
        artifact_bytes: Vec<u8>,
        error_message_code: String,
    },
    RevokeNotice {
        target_device_id: u16,
        target_identity_generation: u64,
        target_session_id: [u8; 16],
        kind: u8,
        revoked_access_epoch: u64,
        signed_revocation_envelope: Vec<u8>,
    },
}

fn err(msg: &str) -> String {
    msg.to_owned()
}

fn validate_len_prefixed(
    field: &str,
    bytes: &[u8],
    max: usize,
    require_non_empty: bool,
) -> Result<(), String> {
    if require_non_empty && bytes.is_empty() {
        return Err(err(&format!("{field} must not be empty")));
    }
    if bytes.len() > max {
        return Err(err(&format!(
            "{field} is {} bytes, exceeds limit of {max}",
            bytes.len()
        )));
    }
    Ok(())
}

fn validate_error_code(code: &str) -> Result<(), String> {
    if code.len() > MAX_ERROR_CODE_BYTES {
        return Err(err("error_message_code exceeds 64 bytes"));
    }
    if !code
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(err(
            "error_message_code contains a character outside [A-Za-z0-9_.-]",
        ));
    }
    Ok(())
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl WireMessage {
    /// Encode as `msg_type:u16 || payload_len:u32 || payload`.
    ///
    /// Fails (without allocating an oversized frame) if any field violates
    /// its hard limit, a required field is empty, `kind` is not 1/2,
    /// `status != 0` carries a non-empty artifact, or the resulting frame
    /// would exceed [`MAX_FRAME_BYTES`].
    pub fn to_frame(&self) -> Result<Vec<u8>, String> {
        let (msg_type, payload): (u16, Vec<u8>) = match self {
            WireMessage::EnrollRequest {
                invite_id,
                transaction_id,
                request_digest,
                mldsa_pub_der,
                pop_mldsa,
                secret_proof,
            } => {
                validate_len_prefixed("mldsa_pub_der", mldsa_pub_der, MAX_DER_BYTES, true)?;
                if pop_mldsa.len() != MLDSA_POP_BYTES {
                    return Err(err("invalid ML-DSA-65 PoP length"));
                }
                let mut p = Vec::new();
                p.extend_from_slice(invite_id);
                p.extend_from_slice(transaction_id);
                p.extend_from_slice(request_digest);
                push_len_prefixed(&mut p, mldsa_pub_der);
                push_len_prefixed(&mut p, pop_mldsa);
                p.extend_from_slice(secret_proof);
                (MSG_ENROLL_REQUEST, p)
            }
            WireMessage::EnrollReply {
                status,
                reference_ordinal,
                result_digest,
                artifact_bytes,
                error_message_code,
            } => {
                if *status != 0 && !artifact_bytes.is_empty() {
                    return Err(err(
                        "EnrollReply with status != 0 must have empty artifact_bytes",
                    ));
                }
                validate_len_prefixed("artifact_bytes", artifact_bytes, MAX_ARTIFACT_BYTES, false)?;
                validate_error_code(error_message_code)?;
                let mut p = Vec::new();
                p.extend_from_slice(&status.to_be_bytes());
                p.extend_from_slice(&reference_ordinal.to_be_bytes());
                p.extend_from_slice(result_digest);
                push_len_prefixed(&mut p, artifact_bytes);
                push_len_prefixed(&mut p, error_message_code.as_bytes());
                (MSG_ENROLL_REPLY, p)
            }
            WireMessage::RevokeNotice {
                target_device_id,
                target_identity_generation,
                target_session_id,
                kind,
                revoked_access_epoch,
                signed_revocation_envelope,
            } => {
                if !matches!(*kind, KIND_REVOKE_ACCESS | KIND_REVOKE_IDENTITY) {
                    return Err(err("RevokeNotice kind must be 1 or 2"));
                }
                validate_len_prefixed(
                    "signed_revocation_envelope",
                    signed_revocation_envelope,
                    MAX_ENVELOPE_BYTES,
                    false,
                )?;
                let mut p = Vec::new();
                p.extend_from_slice(&target_device_id.to_be_bytes());
                p.extend_from_slice(&target_identity_generation.to_be_bytes());
                p.extend_from_slice(target_session_id);
                p.push(*kind);
                p.extend_from_slice(&revoked_access_epoch.to_be_bytes());
                push_len_prefixed(&mut p, signed_revocation_envelope);
                (MSG_REVOKE_NOTICE, p)
            }
        };

        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(err("payload exceeds maximum frame size"));
        }
        let mut frame = Vec::with_capacity(HEADER_BYTES + payload.len());
        frame.extend_from_slice(&msg_type.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        Ok(frame)
    }

    /// Decode exactly one frame. The input must be consumed completely:
    /// `payload_len` must equal `frame.len() - HEADER_BYTES` and the payload
    /// parser must consume every payload byte (zero trailing bytes).
    pub fn from_frame(frame: &[u8]) -> Result<Self, String> {
        if frame.len() < HEADER_BYTES {
            return Err(err("frame shorter than 6-byte header"));
        }
        if frame.len() > MAX_FRAME_BYTES {
            return Err(err("frame exceeds maximum frame size"));
        }
        let msg_type = u16::from_be_bytes([frame[0], frame[1]]);
        let payload_len = u32::from_be_bytes([frame[2], frame[3], frame[4], frame[5]]) as usize;
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(err("payload_len exceeds maximum frame size"));
        }
        if payload_len != frame.len() - HEADER_BYTES {
            return Err(err("payload_len does not match actual frame length"));
        }
        let payload = &frame[HEADER_BYTES..];
        let mut r = Reader {
            buf: payload,
            pos: 0,
        };

        let msg = match msg_type {
            MSG_ENROLL_REQUEST => {
                let invite_id = r.read_array::<16>()?;
                let transaction_id = r.read_array::<16>()?;
                let request_digest = r.read_array::<32>()?;
                let mldsa_pub_der = r.read_len_prefixed("mldsa_pub_der", MAX_DER_BYTES, true)?;
                let pop_mldsa = r.read_len_prefixed("pop_mldsa", MLDSA_POP_BYTES, true)?;
                if pop_mldsa.len() != MLDSA_POP_BYTES {
                    return Err(err("invalid ML-DSA-65 PoP length"));
                }
                let secret_proof = r.read_array::<32>()?;
                WireMessage::EnrollRequest {
                    invite_id,
                    transaction_id,
                    request_digest,
                    mldsa_pub_der,
                    pop_mldsa,
                    secret_proof,
                }
            }
            MSG_ENROLL_REPLY => {
                let status = r.read_u16()?;
                let reference_ordinal = r.read_u64()?;
                let result_digest = r.read_array::<32>()?;
                let artifact_bytes =
                    r.read_len_prefixed("artifact_bytes", MAX_ARTIFACT_BYTES, false)?;
                let raw_code =
                    r.read_len_prefixed("error_message_code", MAX_ERROR_CODE_BYTES, false)?;
                let error_message_code = String::from_utf8(raw_code)
                    .map_err(|_| err("error_message_code is not valid UTF-8"))?;
                validate_error_code(&error_message_code)?;
                if status != 0 && !artifact_bytes.is_empty() {
                    return Err(err(
                        "EnrollReply with status != 0 must have empty artifact_bytes",
                    ));
                }
                WireMessage::EnrollReply {
                    status,
                    reference_ordinal,
                    result_digest,
                    artifact_bytes,
                    error_message_code,
                }
            }
            MSG_REVOKE_NOTICE => {
                let target_device_id = r.read_u16()?;
                let target_identity_generation = r.read_u64()?;
                let target_session_id = r.read_array::<16>()?;
                let kind = r.read_u8()?;
                if !matches!(kind, KIND_REVOKE_ACCESS | KIND_REVOKE_IDENTITY) {
                    return Err(err("RevokeNotice kind must be 1 or 2"));
                }
                let revoked_access_epoch = r.read_u64()?;
                let signed_revocation_envelope =
                    r.read_len_prefixed("signed_revocation_envelope", MAX_ENVELOPE_BYTES, false)?;
                WireMessage::RevokeNotice {
                    target_device_id,
                    target_identity_generation,
                    target_session_id,
                    kind,
                    revoked_access_epoch,
                    signed_revocation_envelope,
                }
            }
            _ => return Err(err("unknown msg_type")),
        };

        if r.pos != payload.len() {
            return Err(err("trailing unconsumed bytes in payload"));
        }
        Ok(msg)
    }

    fn msg_type_of(frame: &[u8]) -> u16 {
        u16::from_be_bytes([frame[0], frame[1]])
    }
}

/// Bounds-checked cursor over one payload; every read fails cleanly instead
/// of panicking or allocating past the bytes actually present.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.remaining() < n {
            return Err(err("payload truncated"));
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.buf[start..self.pos])
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_len_prefixed(
        &mut self,
        field: &str,
        max: usize,
        require_non_empty: bool,
    ) -> Result<Vec<u8>, String> {
        let len = self.read_u32()? as usize;
        // Validate against the hard cap *and* the bytes actually present
        // before copying anything; never allocate `len` unchecked.
        if len > max {
            return Err(err(&format!("{field} length exceeds limit of {max}")));
        }
        if require_non_empty && len == 0 {
            return Err(err(&format!("{field} must not be empty")));
        }
        if len > self.remaining() {
            return Err(err(&format!("{field} length exceeds remaining payload")));
        }
        Ok(self.take(len)?.to_vec())
    }
}

/// Incremental decoder for a non-blocking byte stream (e.g. a TCP socket
/// that delivers arbitrary chunkings, including coalesced "sticky" frames).
///
/// Once any protocol error is observed (oversized/forged length header,
/// unknown message type, malformed payload, ...) the decoder is poisoned:
/// every subsequent [`FrameDecoder::push_bytes`] call keeps returning `Err`
/// instead of buffering without bound. The caller must drop the connection.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    poisoned: bool,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub fn new() -> Self {
        FrameDecoder {
            buf: Vec::new(),
            poisoned: false,
        }
    }

    /// Append `chunk` and return every complete message it completes, in
    /// wire order. A declared `payload_len` above the hard cap is rejected
    /// as soon as the 6-byte header is available, without waiting for (or
    /// allocating) the claimed payload.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<WireMessage>, String> {
        if self.poisoned {
            return Err(err("decoder is in error state; connection must be closed"));
        }
        match self.push_bytes_inner(chunk) {
            Ok(msgs) => Ok(msgs),
            Err(e) => {
                self.poisoned = true;
                self.buf.clear();
                Err(e)
            }
        }
    }

    fn push_bytes_inner(&mut self, chunk: &[u8]) -> Result<Vec<WireMessage>, String> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < HEADER_BYTES {
                break;
            }
            let msg_type = WireMessage::msg_type_of(&self.buf);
            let payload_len =
                u32::from_be_bytes([self.buf[2], self.buf[3], self.buf[4], self.buf[5]]) as usize;
            // Reject forged/oversized lengths immediately from the header,
            // before the (possibly never arriving) payload is buffered.
            if payload_len > MAX_PAYLOAD_BYTES {
                return Err(err("payload_len exceeds maximum frame size"));
            }
            if !matches!(
                msg_type,
                MSG_ENROLL_REQUEST | MSG_ENROLL_REPLY | MSG_REVOKE_NOTICE
            ) {
                return Err(err("unknown msg_type"));
            }
            let total = HEADER_BYTES + payload_len;
            if self.buf.len() < total {
                break;
            }
            let frame: Vec<u8> = self.buf.drain(..total).collect();
            out.push(WireMessage::from_frame(&frame)?);
        }
        // Defensive bound: an incomplete frame can hold at most one maximum
        // frame, and an incomplete header at most 5 bytes. Anything beyond
        // that means the loop above should already have consumed or rejected
        // the data; never retain more than one maximum frame.
        if self.buf.len() > MAX_FRAME_BYTES {
            return Err(err("decoder buffer exceeds maximum frame size"));
        }
        Ok(out)
    }

    /// Bytes currently buffered that do not yet form a complete frame.
    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enroll_request() -> WireMessage {
        WireMessage::EnrollRequest {
            invite_id: [0x11; 16],
            transaction_id: [0x22; 16],
            request_digest: [0x33; 32],
            mldsa_pub_der: vec![0xB0; 1952],
            pop_mldsa: vec![0xD0; 3309],
            secret_proof: [0x44; 32],
        }
    }

    fn enroll_reply_ok() -> WireMessage {
        WireMessage::EnrollReply {
            status: 0,
            reference_ordinal: 42,
            result_digest: [0x55; 32],
            artifact_bytes: b"delivered-artifact-bytes".to_vec(),
            error_message_code: String::new(),
        }
    }

    fn enroll_reply_err() -> WireMessage {
        WireMessage::EnrollReply {
            status: 1,
            reference_ordinal: 0,
            result_digest: [0x66; 32],
            artifact_bytes: Vec::new(),
            error_message_code: "invite-exhausted".to_owned(),
        }
    }

    fn revoke_notice() -> WireMessage {
        WireMessage::RevokeNotice {
            target_device_id: 7,
            target_identity_generation: 3,
            target_session_id: [0x77; 16],
            kind: KIND_REVOKE_IDENTITY,
            revoked_access_epoch: 9,
            signed_revocation_envelope: vec![0xE0; 300],
        }
    }

    fn reply_with(status: u16, artifact: Vec<u8>, code: &str) -> WireMessage {
        WireMessage::EnrollReply {
            status,
            reference_ordinal: 42,
            result_digest: [0x55; 32],
            artifact_bytes: artifact,
            error_message_code: code.to_owned(),
        }
    }

    fn revoke_with_kind(kind: u8) -> WireMessage {
        WireMessage::RevokeNotice {
            target_device_id: 7,
            target_identity_generation: 3,
            target_session_id: [0x77; 16],
            kind,
            revoked_access_epoch: 9,
            signed_revocation_envelope: vec![0xE0; 300],
        }
    }

    fn err_reply_with(artifact: Vec<u8>, code: String) -> WireMessage {
        WireMessage::EnrollReply {
            status: 1,
            reference_ordinal: 0,
            result_digest: [0x66; 32],
            artifact_bytes: artifact,
            error_message_code: code,
        }
    }

    fn roundtrip(msg: &WireMessage) {
        let frame = msg.to_frame().expect("encode must succeed");
        assert!(frame.len() <= MAX_FRAME_BYTES);
        let back = WireMessage::from_frame(&frame).expect("decode must succeed");
        assert_eq!(&back, msg);
        // Canonical re-encoding is byte-identical.
        assert_eq!(back.to_frame().expect("re-encode"), frame);
    }

    #[test]
    fn enroll_request_roundtrip() {
        roundtrip(&enroll_request());
    }

    #[test]
    fn enroll_reply_ok_roundtrip() {
        roundtrip(&enroll_reply_ok());
    }

    #[test]
    fn enroll_reply_error_roundtrip() {
        roundtrip(&enroll_reply_err());
    }

    #[test]
    fn revoke_notice_roundtrip_both_kinds_and_zero_session() {
        roundtrip(&revoke_notice());
        let mut a = revoke_notice();
        if let WireMessage::RevokeNotice {
            kind,
            target_session_id,
            ..
        } = &mut a
        {
            *kind = KIND_REVOKE_ACCESS;
            *target_session_id = [0u8; 16]; // zero = not session-specific
        }
        roundtrip(&a);
    }

    #[test]
    fn decoder_byte_by_byte() {
        let msg = enroll_request();
        let frame = msg.to_frame().unwrap();
        let mut dec = FrameDecoder::new();
        let mut decoded = Vec::new();
        for (i, b) in frame.iter().enumerate() {
            let out = dec.push_bytes(std::slice::from_ref(b)).unwrap();
            if i + 1 < frame.len() {
                assert!(out.is_empty(), "completed early at byte {i}");
                assert_eq!(dec.pending_bytes(), i + 1);
            } else {
                decoded = out;
            }
        }
        assert_eq!(decoded, vec![msg]);
        assert_eq!(dec.pending_bytes(), 0);
    }

    #[test]
    fn decoder_coalesced_five_frames_in_order() {
        let msgs = vec![
            enroll_request(),
            enroll_reply_ok(),
            revoke_notice(),
            enroll_reply_err(),
            enroll_request(),
        ];
        let mut wire = Vec::new();
        for m in &msgs {
            wire.extend_from_slice(&m.to_frame().unwrap());
        }
        let mut dec = FrameDecoder::new();
        let out = dec.push_bytes(&wire).unwrap();
        assert_eq!(out, msgs);
        assert_eq!(dec.pending_bytes(), 0);
    }

    #[test]
    fn decoder_split_half_frame_then_rest() {
        let msg = revoke_notice();
        let frame = msg.to_frame().unwrap();
        let (a, b) = frame.split_at(frame.len() / 2);
        let mut dec = FrameDecoder::new();
        assert!(dec.push_bytes(a).unwrap().is_empty());
        assert_eq!(dec.pending_bytes(), a.len());
        assert_eq!(dec.push_bytes(b).unwrap(), vec![msg]);
    }

    #[test]
    fn forged_huge_length_header_rejected_immediately_and_poisons() {
        let mut dec = FrameDecoder::new();
        let mut header = Vec::new();
        header.extend_from_slice(&MSG_ENROLL_REQUEST.to_be_bytes());
        header.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        // Only the 6 header bytes: must fail now, allocating nothing based
        // on the claimed 4 GiB payload.
        assert!(dec.push_bytes(&header).is_err());
        // Poisoned: later valid input keeps failing rather than buffering.
        assert!(dec
            .push_bytes(&enroll_reply_ok().to_frame().unwrap())
            .is_err());
        assert_eq!(dec.pending_bytes(), 0);
    }

    #[test]
    fn forged_10mb_and_zero_lengths_rejected_by_decoder() {
        for claimed in [10_000_000u32, 0] {
            let mut dec = FrameDecoder::new();
            let mut header = Vec::new();
            header.extend_from_slice(&MSG_ENROLL_REPLY.to_be_bytes());
            header.extend_from_slice(&claimed.to_be_bytes());
            // 10 MB: rejected from header alone. 0: full (empty) payload is
            // present immediately and fails payload parsing.
            assert!(dec.push_bytes(&header).is_err(), "claimed={claimed}");
            assert!(dec.push_bytes(b"x").is_err(), "poisoned claimed={claimed}");
        }
    }

    #[test]
    fn truncated_frame_rejected() {
        let frame = enroll_request().to_frame().unwrap();
        for cut in [0usize, 1, 5, 6, frame.len() / 2, frame.len() - 1] {
            assert!(WireMessage::from_frame(&frame[..cut]).is_err(), "cut={cut}");
        }
        // Payload-internal truncation with a *matching* outer length:
        // drop the last payload byte and fix payload_len accordingly.
        let mut shorter = frame[..frame.len() - 1].to_vec();
        let len = (shorter.len() - HEADER_BYTES) as u32;
        shorter[2..6].copy_from_slice(&len.to_be_bytes());
        assert!(WireMessage::from_frame(&shorter).is_err());
    }

    #[test]
    fn trailing_byte_and_length_mismatch_rejected() {
        let mut frame = enroll_reply_ok().to_frame().unwrap();
        frame.push(0x00);
        assert!(WireMessage::from_frame(&frame).is_err());

        // payload_len off by one in either direction.
        let good = revoke_notice().to_frame().unwrap();
        for delta in [1u32, u32::MAX] {
            let mut bad = good.clone();
            let declared = u32::from_be_bytes([bad[2], bad[3], bad[4], bad[5]]).wrapping_add(delta);
            bad[2..6].copy_from_slice(&declared.to_be_bytes());
            assert!(WireMessage::from_frame(&bad).is_err(), "delta={delta}");
        }

        // Trailing byte *inside* the payload (outer length consistent):
        let mut inner = enroll_reply_ok().to_frame().unwrap();
        inner.push(0xAB);
        let len = (inner.len() - HEADER_BYTES) as u32;
        inner[2..6].copy_from_slice(&len.to_be_bytes());
        assert!(WireMessage::from_frame(&inner).is_err());
    }

    #[test]
    fn v1_dual_signature_request_is_rejected() {
        let mut payload = vec![0; 16 + 16 + 32];
        push_len_prefixed(&mut payload, &[1; 44]);
        push_len_prefixed(&mut payload, &[2; 1952]);
        push_len_prefixed(&mut payload, &[3; 64]);
        push_len_prefixed(&mut payload, &[4; MLDSA_POP_BYTES]);
        payload.extend_from_slice(&[0; 32]);
        let mut frame = 1u16.to_be_bytes().to_vec();
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        assert_eq!(WireMessage::from_frame(&frame).unwrap_err(), "unknown msg_type");
        assert!(FrameDecoder::new().push_bytes(&frame).is_err());
        frame[..2].copy_from_slice(&MSG_ENROLL_REQUEST.to_be_bytes());
        assert!(WireMessage::from_frame(&frame).is_err());
    }

    #[test]
    fn unknown_msg_type_rejected_encode_and_stream() {
        let mut frame = enroll_request().to_frame().unwrap();
        frame[0..2].copy_from_slice(&0xFFFFu16.to_be_bytes());
        assert!(WireMessage::from_frame(&frame).is_err());
        let mut dec = FrameDecoder::new();
        assert!(dec.push_bytes(&frame).is_err());
    }

    #[test]
    fn unknown_revoke_kind_rejected() {
        // kind offset in frame: header(6) + device(2) + generation(8) + session(16)
        let mut frame = revoke_notice().to_frame().unwrap();
        frame[32] = 9;
        assert!(WireMessage::from_frame(&frame).is_err());

        assert!(revoke_with_kind(9).to_frame().is_err());
    }

    #[test]
    fn nonzero_status_with_artifact_rejected_both_directions() {
        let bad = reply_with(1, b"must-not-be-delivered".to_vec(), "");
        assert!(bad.to_frame().is_err());

        // Decode direction: patch a valid success frame's status to 1.
        let mut frame = enroll_reply_ok().to_frame().unwrap();
        frame[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(WireMessage::from_frame(&frame).is_err());
    }

    #[test]
    fn encode_side_field_limits_and_required_non_empty() {
        // Empty DER rejected; oversized DER rejected.
        let mut m = enroll_request();
        if let WireMessage::EnrollRequest { mldsa_pub_der, .. } = &mut m {
            mldsa_pub_der.clear();
        }
        assert!(m.to_frame().is_err());
        let mut m = enroll_request();
        if let WireMessage::EnrollRequest { mldsa_pub_der, .. } = &mut m {
            *mldsa_pub_der = vec![0u8; MAX_DER_BYTES + 1];
        }
        assert!(m.to_frame().is_err());
        // Reject both truncated and oversized ML-DSA-65 signatures.
        let mut m = enroll_request();
        for len in [MLDSA_POP_BYTES - 1, MLDSA_POP_BYTES + 1] {
            let WireMessage::EnrollRequest { pop_mldsa, .. } = &mut m else { unreachable!() };
            *pop_mldsa = vec![0; len];
            assert!(m.to_frame().is_err());
        }
        // Artifact over its cap, envelope over its cap.
        let big = reply_with(0, vec![0u8; MAX_ARTIFACT_BYTES + 1], "");
        assert!(big.to_frame().is_err());
        let mut m = revoke_notice();
        if let WireMessage::RevokeNotice {
            signed_revocation_envelope,
            ..
        } = &mut m
        {
            *signed_revocation_envelope = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        }
        assert!(m.to_frame().is_err());
    }

    #[test]
    fn error_message_code_charset_and_length_validated() {
        for code in [
            "has space",
            "slash/code",
            "colon:code",
            "semi;colon",
            "ünïcode",
            "emoji-🔥",
        ] {
            let m = reply_with(4, Vec::new(), code);
            assert!(m.to_frame().is_err(), "code={code:?}");
        }
        let too_long = err_reply_with(Vec::new(), "a".repeat(MAX_ERROR_CODE_BYTES + 1));
        assert!(too_long.to_frame().is_err());
        // Boundary-valid codes round-trip.
        for code in ["", "A", "pop-failed_2.x", &"a".repeat(64)] {
            roundtrip(&err_reply_with(Vec::new(), code.to_owned()));
        }
        // Decode direction: invalid UTF-8 / charset inside a frame.
        let mut frame = enroll_reply_err().to_frame().unwrap();
        let last = frame.len() - 1;
        frame[last] = 0xFF; // breaks both UTF-8 and the charset
        assert!(WireMessage::from_frame(&frame).is_err());
    }

    #[test]
    fn oversized_frames_rejected_on_encode() {
        // Each field is within its own cap but together they would exceed
        // the 512 KiB hard frame cap (256 KiB artifact + long error code is
        // fine alone, so use the revoke envelope + a maximal request):
        // artifact at cap plus the other reply fields stays under the cap,
        // so instead push an envelope-bearing notice combined with fields
        // at cap is impossible; verify the single-field cap boundary does
        // round-trip and that a >512 KiB frame decode is rejected.
        let at_cap = reply_with(0, vec![7u8; MAX_ARTIFACT_BYTES], "");
        roundtrip(&at_cap);

        let mut huge = enroll_reply_ok().to_frame().unwrap();
        huge.resize(MAX_FRAME_BYTES + 1, 0);
        assert!(WireMessage::from_frame(&huge).is_err());
        // A header claiming MAX_FRAME payload is rejected by length too.
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&MSG_ENROLL_REPLY.to_be_bytes());
        hdr.extend_from_slice(&(MAX_FRAME_BYTES as u32).to_be_bytes());
        assert!(WireMessage::from_frame(&hdr).is_err());
    }

    #[test]
    fn decoder_empty_push_and_partial_header() {
        let mut dec = FrameDecoder::new();
        assert!(dec.push_bytes(&[]).unwrap().is_empty());
        assert_eq!(dec.pending_bytes(), 0);
        let frame = enroll_reply_ok().to_frame().unwrap();
        assert!(dec.push_bytes(&frame[..3]).unwrap().is_empty());
        assert_eq!(dec.pending_bytes(), 3);
        assert_eq!(
            dec.push_bytes(&frame[3..]).unwrap(),
            vec![enroll_reply_ok()]
        );
    }

    #[test]
    fn decoder_garbage_after_valid_frame_poisons() {
        let mut dec = FrameDecoder::new();
        let mut wire = enroll_reply_ok().to_frame().unwrap();
        wire.extend_from_slice(&[0xFF, 0xFF, 0x00, 0x00]); // partial bad header: buffered
                                                           // The valid frame is delivered; the partial header alone is not yet
                                                           // an error (fewer than 6 bytes).
        assert_eq!(dec.push_bytes(&wire).unwrap(), vec![enroll_reply_ok()]);
        assert_eq!(dec.pending_bytes(), 4);
        // Completing the forged header errors and poisons the decoder.
        assert!(dec.push_bytes(&[0x00, 0x01]).is_err());
        assert!(dec
            .push_bytes(&enroll_reply_ok().to_frame().unwrap())
            .is_err());
    }

    #[test]
    fn deterministic_xor_fuzz_never_panics() {
        // For every message kind, XOR each byte with 0xFF in turn and run
        // the decoder. A panic fails the test outright. Any accepted variant
        // must be a canonical encoding (re-encodes cleanly, byte-identical
        // after a decode/encode round-trip).
        for base in [
            enroll_request(),
            enroll_reply_ok(),
            enroll_reply_err(),
            revoke_notice(),
        ] {
            let frame = base.to_frame().unwrap();
            for i in 0..frame.len() {
                let mut mutated = frame.clone();
                mutated[i] ^= 0xFF;
                if let Ok(msg) = WireMessage::from_frame(&mutated) {
                    let reencoded = msg
                        .to_frame()
                        .expect("accepted variant must satisfy encode-side invariants");
                    assert_eq!(
                        WireMessage::from_frame(&reencoded).expect("re-decode"),
                        msg,
                        "byte {i}"
                    );
                }
                // The streaming decoder must also never panic on the variant.
                let mut dec = FrameDecoder::new();
                let _ = dec.push_bytes(&mutated);
                let _ = dec.push_bytes(&frame);
            }
        }
    }

    #[test]
    fn decoder_fuzz_chunkings_never_panic() {
        // Deterministic pseudo-random chunk splits over a valid stream:
        // every completed message must arrive exactly once, in order.
        let msgs = vec![enroll_request(), enroll_reply_ok(), revoke_notice()];
        let mut wire = Vec::new();
        for m in &msgs {
            wire.extend_from_slice(&m.to_frame().unwrap());
        }
        let mut state: u64 = 0x853c_49e6_748f_ea9b;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut dec = FrameDecoder::new();
        let mut got = Vec::new();
        let mut pos = 0usize;
        while pos < wire.len() {
            let step = 1 + (next() % 97) as usize;
            let end = (pos + step).min(wire.len());
            got.extend(dec.push_bytes(&wire[pos..end]).unwrap());
            pos = end;
        }
        assert_eq!(got, msgs);
        assert_eq!(dec.pending_bytes(), 0);
    }
}