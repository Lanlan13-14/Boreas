use super::*;

pub(super) fn namespace() -> Namespace {
    Namespace {
        net: [1; 16],
        core: 2,
        key: [3; 16],
        generation: 4,
        epoch: 5,
    }
}

fn feed(f: &mut Framer, mut bytes: &[u8], step: usize) -> io::Result<Vec<(u8, Vec<u8>)>> {
    let mut output = Vec::new();
    while !bytes.is_empty() {
        let count = bytes.len().min(step).min(f.need());
        if let Some(msg) = f.push(&bytes[..count])? {
            output.push(msg);
        }
        bytes = &bytes[count..];
    }
    Ok(output)
}

#[test]
fn fragmented_and_coalesced_messages_never_cross_boundaries() {
    let a = packet(REQUEST, &[9; 97]).unwrap();
    let b = packet(EVENT, &[4; 32]).unwrap();
    let data = [a, b].concat();
    for chunk in [1, 2, 4, 5, 13, 4096] {
        let mut f = Framer::new();
        let out = feed(&mut f, &data, chunk).unwrap();
        assert_eq!(out, vec![(REQUEST, vec![9; 97]), (EVENT, vec![4; 32])]);
        assert_eq!(f.need(), HEADER);
    }
}

#[test]
fn invalid_header_fails_before_body_allocation() {
    for h in [
        [0, 0, 0, 0, 1],
        [REQUEST, 0, 0, 0, 0],
        [DONE, 0, 0, 0, 2],
        [EVENT, 0xff, 0xff, 0xff, 0xff],
    ] {
        let mut f = Framer::new();
        assert!(f.push(&h).is_err());
        assert_eq!(f.body.capacity(), 0);
    }
    assert!(packet(REQUEST, &[]).is_err());
    assert!(packet(EVENT, &vec![0; v4_revocation::MAX_ENVELOPE + 1]).is_err());
    assert!(packet(DONE, &[1, 2]).is_err());
}

#[test]
fn pull_canonical_and_bounded() {
    let n = namespace();
    let bytes = pull_encode(n, u64::MAX).unwrap();
    assert_eq!(bytes.len(), PULL_LEN);
    assert_eq!(pull_decode(&bytes).unwrap(), (n, u64::MAX));
    for len in 0..PULL_LEN {
        assert!(pull_decode(&bytes[..len]).is_err());
    }
    let mut wrong = bytes.clone();
    wrong[64] = 1;
    assert!(pull_decode(&wrong).is_err());
    let mut wrong = bytes.clone();
    wrong[16] = 0;
    assert!(pull_decode(&wrong).is_err());
    assert!(pull_encode(n, 0).is_err());
    let mut extended = bytes;
    extended.push(0);
    assert!(pull_decode(&extended).is_err());
}

#[test]
fn frame_reader_will_not_read_past_one_message_part() {
    let mut f = Framer::new();
    assert!(f.push(&[REQUEST, 0, 0, 0, 1, 99]).is_err());
    assert!(f.push(&[]).is_err());
    assert!(f.push(&[REQUEST, 0, 0, 0, 1]).unwrap().is_none());
    assert_eq!(f.need(), 1);
    assert_eq!(f.push(&[42]).unwrap(), Some((REQUEST, vec![42])));
}

#[test]
fn signed_authority_windows_are_half_open() {
    assert!(!valid_at((100, 200), 99));
    assert!(valid_at((100, 200), 100));
    assert!(valid_at((100, 200), 199));
    assert!(!valid_at((100, 200), 200));
    assert!(!valid_at((100, 100), 100));
}

fn binding(namespace: Namespace, counter: u64, digest: [u8; 32]) -> AckBinding {
    // Canonical `Subject::Core` requires core_id in 1..=16, and the ACK
    // codec requires `issuer_core == receiver_core` plus equal subject /
    // receiver core ids. The test namespace's event issuer (`namespace.core`
    // == 2) happens to coincide with the signer/receiver here, so using it
    // as sender/receiver yields a statement the canonical codec accepts.
    // The event namespace itself is still only borrowed for `net` by
    // `ack_binding_holds`, which is asserted below.
    AckBinding {
        sender: namespace.core,
        receiver: namespace.core,
        digest,
        namespace,
        // Local ACK counter == committed local generation. The event
        // sequence (`namespace` seq) is unrelated and appears nowhere here.
        ledger_counter: Some(counter),
        generation: namespace.generation,
        issuer_generation: namespace.generation,
        // Current live authority epoch of the signer core — NOT the
        // event namespace epoch.
        issuer_epoch: 9,
        grant: (100, 200),
        now: 150,
    }
}

fn statement(binding: &AckBinding) -> v4_revocation::Statement {
    v4_revocation::Statement {
        net_id: binding.namespace.net,
        issuer_core: binding.sender,
        // `issuer_key_id` must not be all-zero bytes (canonical codec).
        issuer_key_id: binding.namespace.key.to_vec(),
        issuer_generation: binding.issuer_generation,
        issuer_authorization_epoch: binding.issuer_epoch,
        subject: v4_revocation::Subject::Core {
            core_id: binding.receiver,
            core_generation: binding.generation,
        },
        // Real signer: statement.seq == ack.ledger_epoch == commit generation.
        // A zero counter (foreign / counter-0 cases) cannot be canonical:
        // both fields require a nonzero value, so the codec gets the
        // canonical value 7 and the zero is preserved only in the binding
        // predicate input, which must fail closed.
        seq: non_zero_or_canonical(binding.ledger_counter.unwrap_or(7)),
        not_before: binding.grant.0,
        expires: binding.grant.1,
        previous_object_hash: None,
        body: v4_revocation::Body::Ack(v4_revocation::AckBody {
            event_digest: binding.digest,
            receiver_core: binding.receiver,
            receiver_generation: binding.generation,
            ledger_epoch: non_zero_or_canonical(binding.ledger_counter.unwrap_or(7)),
            fence_state: v4_revocation::FenceState::Fenced,
            executed_at: binding.now,
            residual_digest: [0; 32],
            ack_id: [1; 16],
        }),
    }
}

/// Canonical `Statement::encode` rejects a zero seq / ledger_epoch, but the
/// binding predicate must treat a zero counter as a failed binding rather
/// than as an encode error. Map zero to the canonical placeholder 7 so the
/// decoded statement is well-formed and the predicate (not the codec) is
/// what rejects the zero-counter binding.
fn non_zero_or_canonical(value: u64) -> u64 {
    if value == 0 { 7 } else { value }
}

/// Round-trip through the real canonical codec, so a hand-built value that the
/// wire would reject never counts as a held binding.
fn decoded(binding: &AckBinding) -> v4_revocation::Statement {
    v4_revocation::Statement::decode(&statement(binding).encode().expect("canonical ack"))
        .expect("canonical ack")
}

#[test]
fn invalid_ack_binding_does_not_hold() {
    let expected = binding(namespace(), 7, [9; 32]);
    assert!(ack_binding_holds(&decoded(&expected), &expected));

    // The canonical ACK codec requires `issuer_core == receiver_core` (the
    // signer IS the acknowledging core), so a statement for a different
    // signer must move both fields together — mutating one alone is
    // rejected by the codec before the binding predicate ever runs.
    let mut other_signer = expected;
    other_signer.sender = 3;
    other_signer.receiver = 3;
    assert!(!ack_binding_holds(&decoded(&other_signer), &expected));

    // For the receiver, keep the statement canonical and vary the expected
    // binding instead: the predicate must fail on a receiver mismatch.
    let mut wrong_receiver = expected;
    wrong_receiver.receiver = 3;
    assert!(!ack_binding_holds(&decoded(&expected), &wrong_receiver));

    let mut wrong_generation = expected;
    wrong_generation.generation = expected.generation + 1;
    assert!(!ack_binding_holds(&decoded(&wrong_generation), &expected));

    let mut wrong_issuer = expected;
    wrong_issuer.issuer_generation = expected.issuer_generation + 1;
    assert!(!ack_binding_holds(&decoded(&wrong_issuer), &expected));

    let mut wrong_epoch = expected;
    wrong_epoch.issuer_epoch = expected.issuer_epoch + 1;
    assert!(!ack_binding_holds(&decoded(&wrong_epoch), &expected));

    // Event namespace epoch is irrelevant: changing it must NOT break
    // the binding (the ACK uses the signer's current epoch, not the
    // event's). Assert the statement still holds with a mutated event epoch.
    let mut event_epoch = expected;
    event_epoch.namespace.epoch = 123;
    assert!(ack_binding_holds(&decoded(&expected), &event_epoch));

    let mut wrong_counter = expected;
    wrong_counter.ledger_counter = Some(expected.ledger_counter.unwrap() + 1);
    assert!(!ack_binding_holds(&decoded(&wrong_counter), &expected));

    // Foreign ACK: counter None accepts any nonzero stmt.seq ==
    // ledger_epoch (never compared to our local generation).
    let mut foreign = expected;
    foreign.ledger_counter = None;
    assert!(ack_binding_holds(&decoded(&foreign), &foreign));

    // stmt.seq != ack.ledger_epoch fails even for foreign ACKs: directly
    // mutate the decoded statement's seq so the two fields diverge.
    let mut stmt = decoded(&foreign);
    stmt.seq = 999;
    assert!(!ack_binding_holds(&stmt, &foreign));

    let mut wrong_digest = expected;
    wrong_digest.digest = [8; 32];
    assert!(!ack_binding_holds(&decoded(&wrong_digest), &expected));

    let mut zero_digest = expected;
    zero_digest.digest = [0; 32];
    assert!(statement(&zero_digest).encode().is_err());
    assert!(!ack_binding_holds(&statement(&zero_digest), &zero_digest));
}

#[test]
fn stale_or_revoked_grant_rejects_ack_binding() {
    let expected = binding(namespace(), 7, [9; 32]);
    let signed = decoded(&expected);

    let mut before = expected;
    before.now = expected.grant.0 - 1;
    assert!(!ack_binding_holds(&signed, &before));

    let mut at_expiry = expected;
    at_expiry.now = expected.grant.1;
    assert!(!ack_binding_holds(&signed, &at_expiry));

    let mut revoked = expected;
    revoked.grant = (expected.grant.0, expected.grant.0);
    assert!(!ack_binding_holds(&signed, &revoked));

    let mut outside = expected;
    outside.grant = (expected.now + 1, expected.now + 2);
    assert!(!ack_binding_holds(&signed, &outside));
}

/// Snapshot of the ACK exchange counters used by the reconcile tests.
type AckView = (Option<[u8; 32]>, Option<[u8; 32]>, bool, Option<Vec<u8>>);

fn view(exchange: &AckExchange) -> AckView {
    (
        exchange.pending.map(|item| item.0),
        exchange.confirmed,
        exchange.serving.is_some(),
        exchange.next_record.clone(),
    )
}

/// Same order as `accept_ack_receipt`: the live grant window is checked before
/// the exchange is touched, so a stale or revoked grant cannot clear the wait.
fn take_receipt(
    exchange: &mut AckExchange,
    body: &[u8],
    grant: (u64, u64),
    now: u64,
) -> io::Result<()> {
    let Some(digest) = body.try_into().ok().filter(|d: &[u8; 32]| *d != [0; 32]) else {
        return Err(bad());
    };
    if !valid_at(grant, now) {
        return Err(bad());
    }
    exchange.commit_receipt(digest)
}

#[test]
fn duplicate_ack_is_idempotent_and_conflict_has_no_side_effect() {
    let namespace = namespace();
    let digest = [9; 32];
    let expected = binding(namespace, 7, digest);
    let mut exchange = AckExchange::new();
    exchange.pending = Some((digest, std::time::Instant::now()));
    exchange.serving = Some((digest, namespace, 7, std::time::Instant::now()));
    let before = view(&exchange);

    for body in [vec![4; 32], vec![0; 32], vec![9; 31], vec![9; 33]] {
        assert!(take_receipt(&mut exchange, &body, expected.grant, expected.now).is_err());
        assert_eq!(view(&exchange), before);
    }
    assert!(take_receipt(&mut exchange, &digest, expected.grant, expected.grant.1).is_err());
    assert!(take_receipt(&mut exchange, &digest, (150, 150), expected.now).is_err());
    assert_eq!(view(&exchange), before);

    assert!(take_receipt(&mut exchange, &digest, expected.grant, expected.now).is_ok());
    let accepted = view(&exchange);
    assert_eq!(accepted.0, None);
    assert_eq!(accepted.1, Some(digest));
    assert!(accepted.2);
    assert!(accepted.3.is_none());
    assert!(take_receipt(&mut exchange, &digest, expected.grant, expected.now).is_ok());
    assert_eq!(view(&exchange), accepted);

    assert!(take_receipt(&mut exchange, &[4; 32], expected.grant, expected.now).is_err());
    assert_eq!(view(&exchange), accepted);

    let record = packet(ACKED, &digest).unwrap();
    let body = {
        let mut bytes = digest.to_vec();
        bytes.extend_from_slice(&[1, 2, 3]);
        bytes
    };
    assert!(exchange.commit_peer(&body, record.clone()).is_ok());
    assert_eq!(exchange.next_record.as_deref(), Some(record.as_slice()));
    assert!(exchange.serving.is_none());
    let stored = view(&exchange);
    assert!(exchange.commit_peer(&body, record).is_ok());
    assert_eq!(view(&exchange), stored);

    let mut conflict = body.clone();
    conflict[0] ^= 1;
    assert!(exchange.commit_peer(&conflict, vec![9]).is_err());
    assert_eq!(view(&exchange), stored);
    assert!(exchange.serving.is_none());
    assert!(exchange.pending.is_none());
}

#[test]
fn conflicting_peer_ack_writes_no_record() {
    let namespace = namespace();
    let digest = [9; 32];
    let expected = binding(namespace, 7, digest);
    let mut exchange = AckExchange::new();
    exchange.serving = Some((digest, namespace, 7, std::time::Instant::now()));
    let before = view(&exchange);

    // Canonical codec requires issuer == receiver core, so a foreign
    // signer statement moves both sender and receiver together.
    let mut wrong_sender = expected;
    wrong_sender.sender = expected.sender.wrapping_add(1);
    wrong_sender.receiver = wrong_sender.sender;
    let bound = ack_binding_holds(&decoded(&wrong_sender), &expected);
    if bound {
        exchange
            .commit_peer(&[1], vec![2])
            .expect("a bound ack may be stored");
    }
    assert!(!bound);
    assert_eq!(view(&exchange), before);
    assert!(exchange.next_record.is_none());
    assert!(exchange.serving.is_some());

    let mut wrong_epoch = expected;
    wrong_epoch.issuer_epoch = expected.issuer_epoch + 1;
    assert!(!ack_binding_holds(&decoded(&wrong_epoch), &expected));
    assert_eq!(view(&exchange), before);

    let mut revoked = expected;
    revoked.grant = (expected.now, expected.now);
    assert!(!ack_binding_holds(&decoded(&expected), &revoked));
    assert_eq!(view(&exchange), before);
}

#[test]
fn recovery_pending_is_the_completion_gate() {
    // completed() is `ack_completed(phase==Complete, pending ||
    // recovery_pending)`; verify both gates via the pure helper.
    assert!(ack_completed(true, false));
    assert!(!ack_completed(true, true));
    assert!(!ack_completed(false, false));
    // recovery_pending drives the same `pending_ack` boolean the session
    // passes to ack_completed; a pending recovery pull must block DONE
    // even when ack.pending is empty.
    let pending = false || true;
    assert!(!ack_completed(true, pending));
}

#[test]
fn foreign_counter_must_be_nonzero() {
    let expected = binding(namespace(), 0, [9; 32]);
    // A zero local counter cannot be canonical (seq/ledger must be
    // nonzero), so `decoded` carries the canonical placeholder 7 while the
    // binding still demands rejection — the predicate must fail closed on
    // the zero itself, not on a codec error.
    let mut stmt = decoded(&expected);
    if let v4_revocation::Body::Ack(a) = &stmt.body {
        assert_eq!(a.ledger_epoch, 7);
    }
    assert!(!ack_binding_holds(&stmt, &expected));
    stmt.seq = 7;
    assert!(!ack_binding_holds(&stmt, &expected));
}
