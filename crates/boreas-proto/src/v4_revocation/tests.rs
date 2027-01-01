use super::*;
fn event() -> Statement {
    Statement {
        net_id: [1; 16],
        issuer_core: 1,
        issuer_key_id: vec![2; 16],
        issuer_generation: 3,
        issuer_authorization_epoch: 4,
        subject: Subject::Device {
            device_id: 5,
            identity_generation: 6,
        },
        seq: 7,
        not_before: 10,
        expires: 20,
        previous_object_hash: None,
        body: Body::Event(EventBody {
            event_id: [8; 16],
            operation: Operation::RevokeAccess,
            identity_generation: 6,
            revoked_access_epoch: Some(9),
            previous_authorization_hash: None,
            reason: 0,
            session_subject_hash: None,
        }),
    }
}
#[test]
fn event_and_ack_roundtrip_and_signing_domains() {
    let event = event();
    let tbs = event.encode().unwrap();
    assert_eq!(Statement::decode(&tbs).unwrap(), event);
    let input = signature_input(&tbs).unwrap();
    assert_eq!(&input[..DOMAIN.len()], DOMAIN);
    assert_eq!(&input[DOMAIN.len()..DOMAIN.len() + 3], &[0, 2, EVENT_TYPE]);
    assert_eq!(
        &input[DOMAIN.len() + 3..DOMAIN.len() + 11],
        &(tbs.len() as u64).to_be_bytes()
    );
    let e = Envelope {
        tbs,
        mldsa65: vec![10; 3309],
    };
    let raw = e.encode().unwrap();
    assert_eq!(Envelope::decode(&raw).unwrap(), e);
    let mut ack = event.clone();
    ack.subject = Subject::Core {
        core_id: 1,
        core_generation: 3,
    };
    ack.body = Body::Ack(AckBody {
        event_digest: [1; 32],
        receiver_core: 1,
        receiver_generation: 3,
        ledger_epoch: 1,
        fence_state: FenceState::Residual,
        executed_at: 11,
        residual_digest: [2; 32],
        ack_id: [3; 16],
    });
    let tbs = ack.encode().unwrap();
    assert_eq!(Statement::decode(&tbs).unwrap(), ack);
    assert_eq!(signature_input(&tbs).unwrap()[DOMAIN.len() + 2], ACK_TYPE);
}
#[test]
fn rejects_legacy_dual_signature_envelope() {
    let tbs = event().encode().unwrap();
    let mut v1 = Vec::new();
    map(&mut v1, 3);
    pair_b(&mut v1, 0, &tbs);
    pair_b(&mut v1, 1, &[0x22; 64]);
    pair_b(&mut v1, 2, &[0x33; PQ_SIGNATURE_LEN]);
    assert!(Envelope::decode(&v1).is_err());
}

#[test]
fn rejects_truncation_wrong_type_and_noncanonical_input() {
    let raw = event().encode().unwrap();
    for i in 0..raw.len() {
        assert!(Statement::decode(&raw[..i]).is_err());
    }
    let mut trail = raw.clone();
    trail.push(0);
    assert!(Statement::decode(&trail).is_err());
    let mut legacy = vec![1, 1];
    legacy.extend_from_slice(&raw);
    assert!(Statement::decode(&legacy).is_err());
    let mut nonminimal = raw.clone();
    nonminimal.splice(0..1, [0xb8, 13]);
    assert!(Statement::decode(&nonminimal).is_err());
    let mut bad = event();
    bad.subject = Subject::Device {
        device_id: 5,
        identity_generation: 7,
    };
    assert!(bad.encode().is_err());
    let mut bad = event();
    if let Body::Event(ref mut body) = bad.body {
        body.operation = Operation::RevokeSession;
    }
    assert!(bad.encode().is_err());
    let mut e = Envelope {
        tbs: raw,
        mldsa65: vec![0; 3309],
    };
    e.mldsa65.pop();
    assert!(e.encode().is_err());
}
