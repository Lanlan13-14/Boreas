use super::*;
use crate::v4_attach::tests::ack_fixture;
use openssl::pkey::Private;

fn fixture() -> (crate::v4_attach::tests::AckFixture, AckBody, wire::Envelope) {
    let f = ack_fixture();
    let body = AckBody::from_certificate(&f.certificate, &f.core, &f.directory,
        &f.attachment, [0x91; 16], 1501).unwrap();
    let envelope = sign_for_identity(&body, &f.identity, &f.attachment,
        &f.device_pq.private_key_to_der().unwrap(), 1501).unwrap();
    (f, body, envelope)
}
fn verify(f: &crate::v4_attach::tests::AckFixture, body: &AckBody,
    envelope: &wire::Envelope) -> Result<VerifiedDeviceAck, Error> {
    verify_identity(envelope, body, &f.identity, &f.attachment, 1501)
}
fn sign(key: &PKey<Private>, input: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(key).unwrap().sign_oneshot_to_vec(input).unwrap()
}

#[test]
fn real_device_mldsa_signature_and_envelope_round_trip() {
    let (f, body, envelope) = fixture();
    verify(&f, &body, &envelope).unwrap();
    assert_eq!(envelope.tbs, body.wire().encode().unwrap());
    assert_eq!(body.wire().certificate_hash, sha256(&f.certificate));
    let encoded = envelope.encode().unwrap();
    assert_eq!(wire::Envelope::decode(&encoded).unwrap(), envelope);
    assert_eq!(encoded[0], 0xa2);
    assert_eq!(envelope.mldsa65.len(), 3309);
    // Self-describing address message round-trips under the v2 framing.
    let message = body.into_message(envelope.clone());
    let bytes = message.encode().unwrap();
    assert_eq!(boreas_proto::v4::address::Message::decode(&bytes).unwrap(), message);
    assert_eq!(bytes[5], boreas_proto::v4::address::SIGNED_ACK_TAG_V2);
    // v1 envelope (0xa3 with a 64-byte Ed25519 segment at key 1) is rejected.
    let mut v1 = vec![0xa3u8];
    let put = |b: &mut Vec<u8>, k: u8, v: &[u8]| {
        b.push(k);
        let n = v.len();
        if n < 24 { b.push(0x40 | n as u8); }
        else if n <= 255 { b.extend_from_slice(&[0x58, n as u8]); }
        else { b.push(0x59); b.extend_from_slice(&(n as u16).to_be_bytes()); }
        b.extend_from_slice(v);
    };
    put(&mut v1, 0, &envelope.tbs);
    put(&mut v1, 1, &[9u8; 64]);
    put(&mut v1, 2, &envelope.mldsa65);
    assert!(wire::Envelope::decode(&v1).is_err());
}

#[test]
fn rejects_signature_substitution_and_wrong_signed_input() {
    let (f, body, envelope) = fixture();
    let mut bad = envelope.clone(); bad.mldsa65[0] ^= 1;
    assert!(verify(&f, &body, &bad).is_err());
    let wrong_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[99; 32]).unwrap();
    let input = body.signature_input().unwrap();
    let mut bad = envelope.clone(); bad.mldsa65 = sign(&wrong_pq, &input);
    assert!(verify(&f, &body, &bad).is_err());
    let mut wrong_domain = input.clone();
    wrong_domain[..wire::DOMAIN.len()].copy_from_slice(&vec![b'X'; wire::DOMAIN.len()]);
    let bad = wire::Envelope { tbs: body.wire().encode().unwrap(),
        mldsa65: sign(&f.device_pq, &wrong_domain) };
    assert!(verify(&f, &body, &bad).is_err());
    // A v1-domain signature (BOREAS-V4-DEVICE-LEASE-ACK + version 1) must
    // not verify under v2.
    let mut v1_input = b"BOREAS-V4-DEVICE-LEASE-ACK\0".to_vec();
    v1_input.extend_from_slice(&wire::VERSION.to_be_bytes());
    v1_input[26] = 1;
    v1_input.extend_from_slice(&[wire::OBJECT_TYPE]);
    v1_input.extend_from_slice(&(envelope.tbs.len() as u64).to_be_bytes());
    v1_input.extend_from_slice(&envelope.tbs);
    let bad = wire::Envelope { tbs: envelope.tbs.clone(),
        mldsa65: sign(&f.device_pq, &v1_input) };
    assert!(verify(&f, &body, &bad).is_err());
    let mut changed = envelope.clone(); changed.tbs[0] = 0xac;
    assert!(verify(&f, &body, &changed).is_err());
    let mut short = envelope; short.mldsa65.pop();
    assert!(verify(&f, &body, &short).is_err());
}

#[test]
fn rejects_every_changed_tbs_field_even_when_the_signature_is_valid() {
    let (f, body, envelope) = fixture();
    let mut variants = Vec::new();
    macro_rules! changed { ($field:ident, $value:expr) => {{
        let mut b = body.wire().clone(); b.$field = $value; variants.push(AckBody::from(b));
    }}; }
    changed!(network, [9; 16]); changed!(policy, [9; 32]);
    changed!(subject, [9; 32]); changed!(attachment, [9; 16]);
    changed!(core, 3); changed!(core_generation, 12);
    changed!(allocator_epoch, 2); changed!(lease, [9; 16]);
    changed!(lease_epoch, 2); changed!(session, [9; 16]);
    changed!(address, [10, 20, 1, 2]); changed!(nonce, [9; 16]);
    changed!(certificate_hash, [9; 32]);
    for expected in variants {
        assert!(verify(&f, &expected, &envelope).is_err());
        let input = expected.signature_input().unwrap();
        // The signature is valid for a different expected body, but the
        // envelope still authenticates only its own original TBS.
        let resigned = wire::Envelope { tbs: body.wire().encode().unwrap(),
            mldsa65: sign(&f.device_pq, &input) };
        assert!(verify(&f, &expected, &resigned).is_err());
    }
}

#[test]
fn valid_signature_is_not_current_identity_attachment_or_time_authority() {
    let (f, body, envelope) = fixture();
    assert!(verify_identity(&envelope, &body, &f.other, &f.attachment, 1501).is_err());
    assert!(verify_identity(&envelope, &body, &f.identity, &f.attachment, 999).is_err());
    assert!(verify_identity(&envelope, &body, &f.identity, &f.attachment, 20000).is_err());
    let wrong_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[98; 32]).unwrap();
    assert!(sign_for_identity(&body, &f.identity, &f.attachment,
        &wrong_pq.private_key_to_der().unwrap(), 1501).is_err());
    assert!(AckBody::from_certificate(&f.certificate, &f.core, &f.directory,
        &f.attachment, [0; 16], 1501).is_err());
    assert!(AckBody::from_certificate(&f.certificate, &f.core, &f.directory,
        &f.attachment, [0x91; 16], 1600).is_err());
}

#[test]
fn replayed_ack_cannot_bind_a_different_certificate_or_lease_epoch() {
    let (f, body, envelope) = fixture();
    let mut other_certificate = f.certificate.clone();
    other_certificate[crate::v4_dynamic_lease::TBS_LEN] ^= 1;
    assert!(AckBody::from_certificate(&other_certificate, &f.core, &f.directory,
        &f.attachment, [0x91; 16], 1501).is_err());
    let mut other_wire = body.wire().clone();
    other_wire.certificate_hash = sha256(&other_certificate);
    let other_body = AckBody::from(other_wire);
    assert!(verify(&f, &other_body, &envelope).is_err());
}
