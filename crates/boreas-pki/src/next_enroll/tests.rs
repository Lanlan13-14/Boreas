//! Tests for the in-memory invitation ledger.
//!
//! These are state-machine tests only. They build no session, verify no PoP,
//! read no file, and touch no clock: every timestamp is a literal. Compilation
//! and execution are intentionally left to the review gate; this tree was only
//! formatted statically.
//!
//! The negative cases are explicit: the recovery window is checked on every
//! result-export path without a sweep, a stale proposal token cannot replay an
//! applied result, an expired invitation cannot complete a live preparation, and
//! a sweep or revoke between propose and commit invalidates the token.

use super::*;

const SECOND: u64 = 1_000_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const NOW: u64 = 1_800_000_000_000_000;

fn invitation_id(seed: u8) -> InvitationId {
    InvitationId::from_bytes([seed; 16])
}

fn transaction_id(seed: u8) -> TransactionId {
    TransactionId::from_bytes([seed; 16])
}

fn request_digest(seed: u8) -> RequestDigest {
    RequestDigest::from_bytes([seed; 32])
}

fn subject_key(seed: u8) -> PublicKeyBinding {
    PublicKeyBinding::from_bytes([seed; 32])
}

fn result_digest(seed: u8) -> SignedResultDigest {
    SignedResultDigest::from_bytes([seed; 32])
}

fn policy_for(invite: u8, max_successes: u32, max_inflight: u16) -> InvitationPolicy {
    InvitationPolicy {
        invite_id: invitation_id(invite),
        mode: EnrollmentMode::Device,
        not_before_us: NOW,
        expires_us: NOW + 30 * MINUTE,
        max_successes,
        max_inflight,
        recovery_window_us: 2 * HOUR,
        prepare_window_us: 5 * MINUTE,
        policy_epoch: 1,
    }
}

fn policy(max_successes: u32, max_inflight: u16) -> InvitationPolicy {
    policy_for(1, max_successes, max_inflight)
}

fn new_ledger(max_successes: u32, max_inflight: u16) -> InvitationLedger {
    InvitationLedger::new(
        vec![policy(max_successes, max_inflight)],
        LedgerLimits::default(),
    )
    .unwrap()
}

fn ledger_with(policy: InvitationPolicy) -> InvitationLedger {
    InvitationLedger::new(vec![policy], LedgerLimits::default()).unwrap()
}

fn enrollment(transaction: u8, digest: u8, key: u8) -> EnrollmentClaim {
    EnrollmentClaim::new(
        invitation_id(1),
        transaction_id(transaction),
        request_digest(digest),
        subject_key(key),
    )
}

fn prepared(
    ledger: &mut InvitationLedger,
    claim: &EnrollmentClaim,
    now_us: u64,
) -> PreparedTransaction {
    match ledger.claim(claim, now_us).unwrap() {
        ClaimOutcome::Prepared(prepared) => prepared,
        ClaimOutcome::AlreadyIssued(result) => {
            panic!("expected a fresh preparation, got issued {result:?}")
        }
    }
}

fn proposal(
    ledger: &mut InvitationLedger,
    claim: &EnrollmentClaim,
    digest: u8,
    now_us: u64,
) -> PendingIssuance {
    match ledger
        .propose_issuance(claim, result_digest(digest), now_us)
        .unwrap()
    {
        IssueOutcome::Pending(pending) => pending,
        IssueOutcome::Applied(result) => panic!("expected a pending proposal, got {result:?}"),
    }
}

fn commit(ledger: &mut InvitationLedger, pending: &PendingIssuance, now_us: u64) -> IssuedResult {
    ledger.commit_issuance(pending, now_us).unwrap()
}

#[test]
fn proposal_is_not_issued_state_and_commit_is_the_only_apply() {
    let mut ledger = new_ledger(2, 2);
    let claim = enrollment(1, 1, 1);
    let preparation = prepared(&mut ledger, &claim, NOW);
    assert_eq!(preparation.ordinal(), 1);
    assert_eq!(preparation.prepare_deadline_us(), NOW + 5 * MINUTE);
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.claims, 1);
    assert_eq!(counters.inflight, 1);
    assert_eq!(counters.issued, 0);
    assert_eq!(counters.reserved, 0);
    assert_eq!(counters.remaining_successes, 2);

    // An identical retry is idempotent: same ordinal, no extra reservation.
    assert_eq!(
        prepared(&mut ledger, &claim, NOW + SECOND).ordinal(),
        preparation.ordinal()
    );
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().claims, 1);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().inflight, 1);

    let pending = proposal(&mut ledger, &claim, 7, NOW + 2 * SECOND);
    assert_eq!(pending.reference().ordinal(), 1);
    assert_eq!(pending.reference().invitation(), invitation_id(1));
    assert_eq!(pending.issued_at_us(), NOW + 2 * SECOND);
    assert_eq!(pending.recovery_until_us(), NOW + 2 * SECOND + 2 * HOUR);

    // A proposal reserves a success unit but is not an issuance.
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 0);
    assert_eq!(counters.reserved, 1);
    assert_eq!(counters.remaining_successes, 1);
    assert_eq!(
        ledger.recover(&claim, NOW + 2 * SECOND).unwrap_err(),
        EnrollmentError::WrongPhase
    );

    let result = commit(&mut ledger, &pending, NOW + 3 * SECOND);
    assert_eq!(result.reference(), pending.reference());
    assert_eq!(result.result_digest(), result_digest(7));
    assert_eq!(result.phase(), IssuancePhase::Issued);
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 1);
    assert_eq!(counters.reserved, 0);
    assert_eq!(counters.inflight, 0);
    assert_eq!(counters.remaining_successes, 1);

    // Repeating the commit of the applied proposal returns the exact result.
    assert_eq!(commit(&mut ledger, &pending, NOW + 4 * SECOND), result);

    // The same claim now recovers the applied result instead of preparing again.
    match ledger.claim(&claim, NOW + 4 * SECOND).unwrap() {
        ClaimOutcome::AlreadyIssued(recovered) => assert_eq!(recovered, result),
        ClaimOutcome::Prepared(_) => panic!("expected the applied result"),
    }
    assert_eq!(ledger.recover(&claim, NOW + 4 * SECOND).unwrap(), result);

    let delivery = ledger
        .mark_delivered(
            invitation_id(1),
            transaction_id(1),
            result.reference(),
            NOW + 5 * SECOND,
        )
        .unwrap();
    assert_eq!(delivery.delivered_at_us(), NOW + 5 * SECOND);
    assert!(delivery.result_available());
    let repeated = ledger
        .mark_delivered(
            invitation_id(1),
            transaction_id(1),
            result.reference(),
            NOW + 6 * SECOND,
        )
        .unwrap();
    assert_eq!(repeated.delivered_at_us(), delivery.delivered_at_us());
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().delivered, 1);
    assert_eq!(
        ledger.recover(&claim, NOW + 6 * SECOND).unwrap().phase(),
        IssuancePhase::Delivered
    );
}

#[test]
fn mismatched_retry_is_rejected_without_any_state_change() {
    let mut ledger = new_ledger(2, 2);
    let first = enrollment(1, 1, 1);
    prepared(&mut ledger, &first, NOW);
    let baseline = ledger.counters(invitation_id(1)).unwrap();

    let different_digest = EnrollmentClaim::new(
        invitation_id(1),
        transaction_id(1),
        request_digest(2),
        subject_key(1),
    );
    assert_eq!(
        ledger.claim(&different_digest, NOW + SECOND).unwrap_err(),
        EnrollmentError::InviteBoundToDifferentRequest
    );
    let different_key = EnrollmentClaim::new(
        invitation_id(1),
        transaction_id(1),
        request_digest(1),
        subject_key(2),
    );
    assert_eq!(
        ledger.claim(&different_key, NOW + SECOND).unwrap_err(),
        EnrollmentError::InviteBoundToDifferentRequest
    );
    // A fresh transaction that reuses the subject key must not create a second
    // identity from the same verified key material.
    let reused_key = EnrollmentClaim::new(
        invitation_id(1),
        transaction_id(2),
        request_digest(3),
        subject_key(1),
    );
    assert_eq!(
        ledger.claim(&reused_key, NOW + SECOND).unwrap_err(),
        EnrollmentError::InviteBoundToDifferentRequest
    );

    assert_eq!(ledger.counters(invitation_id(1)).unwrap(), baseline);
    assert_eq!(ledger.record_count(), 1);
    // The original binding is untouched and still the only one.
    assert_eq!(
        prepared(&mut ledger, &first, NOW + SECOND).ordinal(),
        baseline.next_ordinal
    );
}

#[test]
fn success_quota_is_consumed_only_by_the_applied_issuance() {
    let mut ledger = new_ledger(1, 4);
    let first = enrollment(1, 1, 1);
    let second = enrollment(2, 2, 2);
    prepared(&mut ledger, &first, NOW);
    prepared(&mut ledger, &second, NOW + SECOND);

    let pending = proposal(&mut ledger, &first, 10, NOW + 2 * SECOND);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 1);
    // The only success unit is reserved, so the competitor cannot propose.
    assert_eq!(
        ledger
            .propose_issuance(&second, result_digest(11), NOW + 3 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExhausted
    );

    let result = commit(&mut ledger, &pending, NOW + 3 * SECOND);
    assert_eq!(result.reference().ordinal(), 1);
    assert_eq!(
        ledger
            .invitation_state(invitation_id(1), NOW + 3 * SECOND)
            .unwrap(),
        InvitationState::Exhausted {
            at_us: NOW + 3 * SECOND
        }
    );
    assert_eq!(
        ledger
            .propose_issuance(&second, result_digest(11), NOW + 4 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExhausted
    );
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 1);
    assert_eq!(counters.reserved, 0);
    assert_eq!(counters.remaining_successes, 0);
    // The competitor stays prepared until it is reclaimed, but it can never
    // become a second issued subject.
    assert_eq!(counters.inflight, 1);
    // The competitor was claimed one second later, so its own deadline governs.
    let report = ledger.sweep(NOW + 6 * MINUTE).unwrap();
    assert_eq!(report.expired_preparations, 1);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().inflight, 0);
    assert_eq!(
        ledger
            .propose_issuance(&second, result_digest(11), NOW + 6 * MINUTE + 1)
            .unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    assert_eq!(
        ledger
            .close_invitation(invitation_id(1), NOW + 6 * MINUTE + 2)
            .unwrap_err(),
        EnrollmentError::InviteExhausted
    );
}

#[test]
fn inflight_limit_refuses_new_preparations_and_sweep_returns_the_slot() {
    let mut ledger = new_ledger(4, 2);
    let first = enrollment(1, 1, 1);
    let second = enrollment(2, 2, 2);
    let third = enrollment(3, 3, 3);
    prepared(&mut ledger, &first, NOW);
    prepared(&mut ledger, &second, NOW);
    assert_eq!(
        ledger.claim(&third, NOW).unwrap_err(),
        EnrollmentError::InflightLimitReached
    );
    assert_eq!(ledger.record_count(), 2);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().inflight, 2);

    let report = ledger.sweep(NOW + 5 * MINUTE).unwrap();
    assert_eq!(report.expired_preparations, 2);
    assert_eq!(report.expired_invitations, 0);
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.inflight, 0);
    assert_eq!(counters.claims, 2);
    assert_eq!(counters.issued, 0);

    // Ordinals 1 and 2 are burned with their preparations and never reused.
    assert_eq!(
        prepared(&mut ledger, &third, NOW + 5 * MINUTE + 1).ordinal(),
        3
    );
    assert_eq!(
        ledger.claim(&first, NOW + 5 * MINUTE + 2).unwrap_err(),
        EnrollmentError::PreparationExpired
    );
}

#[test]
fn many_prepared_transactions_cannot_oversell_one_success() {
    let mut ledger = new_ledger(1, 8);
    let claims: Vec<_> = (1..=8).map(|seed| enrollment(seed, seed, seed)).collect();
    for (index, claim) in claims.iter().enumerate() {
        prepared(&mut ledger, claim, NOW + index as u64 * SECOND);
    }
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().inflight, 8);

    // Only one of the eight competitors can hold the single success unit.
    let mut pending = None;
    let mut exhausted = 0;
    for (index, claim) in claims.iter().enumerate() {
        match ledger.propose_issuance(claim, result_digest(index as u8 + 1), NOW + 10 * SECOND) {
            Ok(IssueOutcome::Pending(proposal)) => {
                assert!(pending.is_none(), "a second proposal must not reserve");
                pending = Some(proposal);
            }
            Ok(IssueOutcome::Applied(_)) => panic!("no transaction is applied yet"),
            Err(EnrollmentError::InviteExhausted) => exhausted += 1,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!(exhausted, 7);
    let pending = pending.expect("one proposal must win the single success unit");
    let result = commit(&mut ledger, &pending, NOW + 11 * SECOND);
    assert_eq!(result.reference().ordinal(), 1);
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 1);
    assert_eq!(counters.reserved, 0);
    assert_eq!(counters.inflight, 7);
}

#[test]
fn claims_before_not_before_are_refused() {
    let mut ledger = ledger_with(InvitationPolicy {
        not_before_us: NOW + MINUTE,
        ..policy(1, 1)
    });
    assert_eq!(
        ledger.claim(&enrollment(1, 1, 1), NOW).unwrap_err(),
        EnrollmentError::InvitationNotYetValid
    );
    assert_eq!(
        prepared(&mut ledger, &enrollment(1, 1, 1), NOW + MINUTE).ordinal(),
        1
    );
}

#[test]
fn expiry_caps_prepare_deadline_and_refuses_new_identity() {
    let mut ledger = ledger_with(InvitationPolicy {
        expires_us: NOW + 10 * SECOND,
        ..policy(2, 2)
    });
    let claim = enrollment(1, 1, 1);
    let preparation = prepared(&mut ledger, &claim, NOW);
    // The prepare window is five minutes, but the invitation expires in ten
    // seconds: the effective deadline is the earlier of the two.
    assert_eq!(preparation.prepare_deadline_us(), NOW + 10 * SECOND);

    let pending = proposal(&mut ledger, &claim, 5, NOW + 9 * SECOND);
    assert_eq!(pending.deadline_us(), NOW + 10 * SECOND);
    // A proposal made before `expires` cannot be applied at or after it: an
    // expired invitation may recover an already-issued result, not mint a new
    // identity.
    assert_eq!(
        ledger
            .commit_issuance(&pending, NOW + 10 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExpired
    );
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 0);
    assert_eq!(counters.reserved, 1);
    assert_eq!(counters.inflight, 1);
    assert_eq!(
        ledger.recover(&claim, NOW + 10 * SECOND).unwrap_err(),
        EnrollmentError::WrongPhase
    );

    // The caller must abandon the unapplied proposal; the reservation is
    // released without ever reporting a success.
    ledger.abandon_issuance(&pending).unwrap();
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 0);
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(5), NOW + 10 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExpired
    );
    assert_eq!(
        ledger
            .invitation_state(invitation_id(1), NOW + 10 * SECOND)
            .unwrap(),
        InvitationState::Expired {
            at_us: NOW + 10 * SECOND
        }
    );

    let report = ledger.sweep(NOW + 10 * SECOND).unwrap();
    assert_eq!(report.expired_preparations, 1);
    assert_eq!(report.expired_invitations, 1);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().inflight, 0);
    assert_eq!(
        ledger.claim(&claim, NOW + 10 * SECOND).unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    assert_eq!(
        ledger
            .claim(&enrollment(2, 2, 2), NOW + 10 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExpired
    );
    assert_eq!(
        ledger
            .close_invitation(invitation_id(1), NOW + 10 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExpired
    );
}

#[test]
fn issued_results_stay_recoverable_after_expiry_but_no_new_identity() {
    let mut ledger = ledger_with(InvitationPolicy {
        expires_us: NOW + 10 * SECOND,
        ..policy(2, 3)
    });
    let issued_claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &issued_claim, NOW);
    let pending = proposal(&mut ledger, &issued_claim, 5, NOW + SECOND);
    let result = commit(&mut ledger, &pending, NOW + 2 * SECOND);
    // The issue instant is the proposal time, not the commit time.
    assert_eq!(result.issued_at_us(), NOW + SECOND);
    assert_eq!(result.recovery_until_us(), NOW + SECOND + 2 * HOUR);

    // A second preparation is live when the invitation expires.
    let prepared_claim = enrollment(2, 2, 2);
    prepared(&mut ledger, &prepared_claim, NOW + 3 * SECOND);

    // After `expires`, the already-issued result is still recoverable through
    // every export path and through delivery acknowledgement.
    match ledger.claim(&issued_claim, NOW + 11 * SECOND).unwrap() {
        ClaimOutcome::AlreadyIssued(recovered) => assert_eq!(recovered, result),
        ClaimOutcome::Prepared(_) => panic!("expected the applied result"),
    }
    assert_eq!(
        ledger.recover(&issued_claim, NOW + 11 * SECOND).unwrap(),
        result
    );
    match ledger
        .propose_issuance(&issued_claim, result_digest(5), NOW + 11 * SECOND)
        .unwrap()
    {
        IssueOutcome::Applied(applied) => assert_eq!(applied, result),
        IssueOutcome::Pending(_) => panic!("expected the applied result"),
    }
    assert_eq!(
        ledger.commit_issuance(&pending, NOW + 11 * SECOND).unwrap(),
        result
    );
    let delivery = ledger
        .mark_delivered(
            invitation_id(1),
            transaction_id(1),
            result.reference(),
            NOW + 12 * SECOND,
        )
        .unwrap();
    assert!(delivery.result_available());

    // The live preparation cannot become a new identity after expiry.
    assert_eq!(
        ledger
            .propose_issuance(&prepared_claim, result_digest(6), NOW + 12 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExpired
    );
    assert_eq!(
        ledger
            .claim(&prepared_claim, NOW + 12 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExpired
    );
    assert_eq!(
        ledger
            .claim(&enrollment(3, 3, 3), NOW + 12 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExpired
    );

    let report = ledger.sweep(NOW + 12 * SECOND).unwrap();
    assert_eq!(report.expired_preparations, 1);
    assert_eq!(report.expired_results, 0);
    assert_eq!(report.expired_invitations, 1);
    let recovered = ledger.recover(&issued_claim, NOW + 12 * SECOND).unwrap();
    assert_eq!(recovered.reference(), result.reference());
    assert_eq!(recovered.result_digest(), result.result_digest());
    assert_eq!(recovered.phase(), IssuancePhase::Delivered);
}

#[test]
fn recovery_window_is_bounded_and_retirement_keeps_the_success_counted() {
    let mut ledger = new_ledger(1, 1);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 4, NOW);
    let result = commit(&mut ledger, &pending, NOW + SECOND);
    assert_eq!(result.recovery_until_us(), result.issued_at_us() + 2 * HOUR);
    assert!(result.recovery_until_us() <= NOW + 2 * HOUR + 2 * HOUR);

    // `now == recovery_until` is still inside the window.
    let report = ledger.sweep(result.recovery_until_us()).unwrap();
    assert_eq!(report.expired_results, 0);
    // The single success already latched `EXHAUSTED`, which is terminal; a later
    // expiry does not relatch it as `EXPIRED`.
    assert_eq!(report.expired_invitations, 0);
    assert_eq!(
        ledger.recover(&claim, result.recovery_until_us()).unwrap(),
        result
    );

    let report = ledger
        .sweep(result.recovery_until_us().checked_add(1).unwrap())
        .unwrap();
    assert_eq!(report.expired_results, 1);
    assert_eq!(report.expired_invitations, 0);
    assert_eq!(
        ledger
            .recover(&claim, result.recovery_until_us() + 1)
            .unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    assert_eq!(
        ledger
            .claim(&claim, result.recovery_until_us() + 2)
            .unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    // The success stays counted and the invitation stays exhausted.
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().issued, 1);
    assert_eq!(
        ledger
            .invitation_state(invitation_id(1), result.recovery_until_us() + 2)
            .unwrap(),
        InvitationState::Exhausted {
            at_us: NOW + SECOND
        }
    );
}

#[test]
fn expired_preparation_is_reclaimed_and_never_rebinds_another_key() {
    let mut ledger = new_ledger(2, 2);
    let original = enrollment(1, 1, 1);
    prepared(&mut ledger, &original, NOW);

    let report = ledger.sweep(NOW + 5 * MINUTE).unwrap();
    assert_eq!(report.expired_preparations, 1);
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.claims, 1);
    assert_eq!(counters.inflight, 0);
    assert_eq!(counters.issued, 0);
    assert_eq!(counters.remaining_successes, 2);

    // The reclaimed transaction is a permanent tombstone.
    assert_eq!(
        ledger.claim(&original, NOW + 5 * MINUTE).unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    let rebind = EnrollmentClaim::new(
        invitation_id(1),
        transaction_id(1),
        request_digest(2),
        subject_key(2),
    );
    assert_eq!(
        ledger.claim(&rebind, NOW + 5 * MINUTE).unwrap_err(),
        EnrollmentError::InviteBoundToDifferentRequest
    );

    // A new transaction with a new key is a new subject, not a resurrection.
    let fresh = enrollment(2, 3, 3);
    assert_eq!(
        prepared(&mut ledger, &fresh, NOW + 5 * MINUTE + 1).ordinal(),
        2
    );
}

#[test]
fn revocation_abandons_preparations_and_keeps_issued_results_recoverable() {
    let mut ledger = new_ledger(3, 3);
    let prepared_claim = enrollment(1, 1, 1);
    let issued_claim = enrollment(2, 2, 2);
    prepared(&mut ledger, &prepared_claim, NOW);
    prepared(&mut ledger, &issued_claim, NOW);
    let pending = proposal(&mut ledger, &issued_claim, 9, NOW);
    let result = commit(&mut ledger, &pending, NOW + SECOND);

    let report = ledger
        .close_invitation(invitation_id(1), NOW + 2 * SECOND)
        .unwrap();
    assert_eq!(report.abandoned_preparations, 1);
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.inflight, 0);
    assert_eq!(counters.reserved, 0);
    assert_eq!(counters.issued, 1);
    assert_eq!(
        ledger
            .invitation_state(invitation_id(1), NOW + 2 * SECOND)
            .unwrap(),
        InvitationState::Revoked {
            at_us: NOW + 2 * SECOND
        }
    );

    // New and previously prepared claims are both closed out.
    assert_eq!(
        ledger
            .claim(&enrollment(3, 3, 3), NOW + 3 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteClosed
    );
    assert_eq!(
        ledger.claim(&prepared_claim, NOW + 3 * SECOND).unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    // The issued decision survives for the client that already holds it.
    assert_eq!(
        ledger.recover(&issued_claim, NOW + 3 * SECOND).unwrap(),
        result
    );
    assert_eq!(
        ledger
            .mark_delivered(
                invitation_id(1),
                transaction_id(2),
                result.reference(),
                NOW + 4 * SECOND
            )
            .unwrap()
            .reference(),
        result.reference()
    );
    match ledger
        .propose_issuance(&issued_claim, result_digest(9), NOW + 5 * SECOND)
        .unwrap()
    {
        IssueOutcome::Applied(applied) => {
            assert_eq!(applied.reference(), result.reference());
            assert_eq!(applied.result_digest(), result.result_digest());
            assert_eq!(applied.issued_at_us(), result.issued_at_us());
            assert_eq!(applied.recovery_until_us(), result.recovery_until_us());
            assert_eq!(applied.delivered_at_us(), Some(NOW + 4 * SECOND));
        }
        IssueOutcome::Pending(_) => panic!("expected the applied result"),
    }
    // Closing twice is harmless and changes nothing.
    assert_eq!(
        ledger
            .close_invitation(invitation_id(1), NOW + 6 * SECOND)
            .unwrap()
            .abandoned_preparations,
        0
    );
}

#[test]
fn failed_persistence_abandons_the_proposal_and_reports_no_success() {
    let mut ledger = new_ledger(1, 1);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let first = proposal(&mut ledger, &claim, 4, NOW + SECOND);

    // The caller's durable write failed, so it abandons instead of announcing.
    ledger.abandon_issuance(&first).unwrap();
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 0);
    assert_eq!(counters.reserved, 0);
    assert_eq!(counters.inflight, 1);
    assert_eq!(
        ledger.recover(&claim, NOW + SECOND).unwrap_err(),
        EnrollmentError::WrongPhase
    );
    assert_eq!(
        ledger
            .commit_issuance(&first, NOW + 3 * SECOND)
            .unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );

    // The retry re-derives the identical issuance reference and can commit.
    let second = proposal(&mut ledger, &claim, 4, NOW + 3 * SECOND);
    assert_eq!(second.reference(), first.reference());
    let result = commit(&mut ledger, &second, NOW + 4 * SECOND);
    assert_eq!(result.reference(), first.reference());

    // A caller must not talk itself out of an applied issuance.
    assert_eq!(
        ledger.abandon_issuance(&second).unwrap_err(),
        EnrollmentError::ProposalAlreadyApplied
    );
    // The abandoned token shares the reference and digest with the applied one,
    // but not the proposal generation, so it is stale rather than applied.
    assert_eq!(
        ledger.abandon_issuance(&first).unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );
    assert_eq!(first.reference(), second.reference());
    assert_ne!(first, second);
}

#[test]
fn out_of_order_and_foreign_transitions_are_refused() {
    let mut ledger = new_ledger(4, 4);
    let first = enrollment(1, 1, 1);
    assert_eq!(
        ledger.recover(&first, NOW).unwrap_err(),
        EnrollmentError::TransactionNotFound
    );
    assert_eq!(
        ledger
            .propose_issuance(&first, result_digest(1), NOW)
            .unwrap_err(),
        EnrollmentError::TransactionNotFound
    );

    prepared(&mut ledger, &first, NOW);
    assert_eq!(
        ledger.recover(&first, NOW + SECOND).unwrap_err(),
        EnrollmentError::WrongPhase
    );
    let pending = proposal(&mut ledger, &first, 1, NOW + SECOND);
    let applied = commit(&mut ledger, &pending, NOW + 2 * SECOND);

    let second = enrollment(2, 2, 2);
    prepared(&mut ledger, &second, NOW + 3 * SECOND);
    // Delivery before issuance has no reference to acknowledge.
    assert_eq!(
        ledger
            .mark_delivered(
                invitation_id(1),
                transaction_id(2),
                applied.reference(),
                NOW + 4 * SECOND
            )
            .unwrap_err(),
        EnrollmentError::WrongPhase
    );
    let pending_second = proposal(&mut ledger, &second, 2, NOW + 4 * SECOND);
    let applied_second = commit(&mut ledger, &pending_second, NOW + 5 * SECOND);
    assert_eq!(
        ledger
            .mark_delivered(
                invitation_id(1),
                transaction_id(1),
                applied_second.reference(),
                NOW + 6 * SECOND
            )
            .unwrap_err(),
        EnrollmentError::DeliveryReferenceMismatch
    );

    // A token superseded by a later proposal of the same transaction is stale.
    let third = enrollment(3, 3, 3);
    prepared(&mut ledger, &third, NOW + 7 * SECOND);
    let abandoned = proposal(&mut ledger, &third, 3, NOW + 8 * SECOND);
    ledger.abandon_issuance(&abandoned).unwrap();
    let current = proposal(&mut ledger, &third, 3, NOW + 9 * SECOND);
    assert_eq!(
        ledger
            .commit_issuance(&abandoned, NOW + 10 * SECOND)
            .unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );
    commit(&mut ledger, &current, NOW + 10 * SECOND);

    // A token from another ledger never applies, even with matching ids.
    let mut other = new_ledger(4, 4);
    let foreign_claim = enrollment(4, 4, 4);
    prepared(&mut other, &foreign_claim, NOW);
    let foreign = proposal(&mut other, &foreign_claim, 4, NOW + SECOND);
    assert_eq!(
        ledger
            .commit_issuance(&foreign, NOW + 11 * SECOND)
            .unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );

    // A proposal whose preparation was reclaimed is refused, not applied stale.
    let fourth = enrollment(5, 5, 5);
    prepared(&mut ledger, &fourth, NOW + 11 * SECOND);
    let expired = proposal(&mut ledger, &fourth, 5, NOW + 12 * SECOND);
    let report = ledger.sweep(NOW + 5 * MINUTE + 20 * SECOND).unwrap();
    assert_eq!(report.expired_preparations, 1);
    assert_eq!(
        ledger
            .commit_issuance(&expired, NOW + 5 * MINUTE + 21 * SECOND)
            .unwrap_err(),
        EnrollmentError::PreparationExpired
    );
}

#[test]
fn timestamps_are_bounded_and_must_not_move_backwards() {
    let mut ledger = new_ledger(2, 2);
    let claim = enrollment(1, 1, 1);
    assert_eq!(
        ledger.claim(&claim, 0).unwrap_err(),
        EnrollmentError::TimestampOutOfRange
    );
    assert_eq!(
        ledger.claim(&claim, MAX_TRUSTED_TIME_US + 1).unwrap_err(),
        EnrollmentError::TimestampOutOfRange
    );
    assert_eq!(ledger.record_count(), 0);

    prepared(&mut ledger, &claim, NOW + MINUTE);
    assert_eq!(
        ledger.claim(&claim, NOW).unwrap_err(),
        EnrollmentError::ClockRegression
    );
    // The rejected call changed nothing, including the clock watermark.
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().claims, 1);
    assert_eq!(prepared(&mut ledger, &claim, NOW + 2 * MINUTE).ordinal(), 1);
}

#[test]
fn a_full_record_table_rejects_new_claims_and_keeps_existing_results() {
    let mut ledger = InvitationLedger::new(
        vec![policy(4, 4)],
        LedgerLimits {
            max_invitations: 1,
            max_records: 2,
        },
    )
    .unwrap();
    let first = enrollment(1, 1, 1);
    let second = enrollment(2, 2, 2);
    let third = enrollment(3, 3, 3);
    prepared(&mut ledger, &first, NOW);
    prepared(&mut ledger, &second, NOW);
    assert_eq!(
        ledger.claim(&third, NOW).unwrap_err(),
        EnrollmentError::RecordTableFull
    );

    // Existing records are untouched and still usable.
    let pending = proposal(&mut ledger, &first, 1, NOW + SECOND);
    let result = commit(&mut ledger, &pending, NOW + 2 * SECOND);
    assert_eq!(ledger.recover(&first, NOW + 3 * SECOND).unwrap(), result);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().claims, 2);
    assert_eq!(ledger.record_count(), 2);

    // Reclaiming a preparation shrinks its record but does not free the slot:
    // the tombstone still holds a binding that must never be forgotten.
    let report = ledger.sweep(NOW + 5 * MINUTE).unwrap();
    assert_eq!(report.expired_preparations, 1);
    assert_eq!(ledger.record_count(), 2);
    assert_eq!(
        ledger.claim(&third, NOW + 5 * MINUTE + 1).unwrap_err(),
        EnrollmentError::RecordTableFull
    );
}

#[test]
fn fencing_freezes_transitions_and_blocks_recovery() {
    let mut ledger = new_ledger(2, 2);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);

    ledger.fence(3).unwrap();
    assert_eq!(ledger.fence_epoch(), Some(3));
    assert_eq!(
        ledger.claim(&claim, NOW + SECOND).unwrap_err(),
        EnrollmentError::AuthorityFenced
    );
    assert_eq!(
        ledger.recover(&claim, NOW + SECOND).unwrap_err(),
        EnrollmentError::AuthorityFenced
    );
    assert_eq!(
        ledger.sweep(NOW + SECOND).unwrap_err(),
        EnrollmentError::AuthorityFenced
    );
    assert_eq!(ledger.fence(3).unwrap_err(), EnrollmentError::StaleFence);
    assert_eq!(ledger.fence(2).unwrap_err(), EnrollmentError::StaleFence);
    assert_eq!(ledger.fence(0).unwrap_err(), EnrollmentError::StaleFence);
    // A higher epoch is accepted but does not unfreeze a superseded writer.
    ledger.fence(4).unwrap();
    assert_eq!(
        ledger.claim(&claim, NOW + SECOND).unwrap_err(),
        EnrollmentError::AuthorityFenced
    );
    // Diagnostics stay readable so an operator can see what was frozen.
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().inflight, 1);
}

#[test]
fn invalid_policies_and_limits_fail_before_any_state_exists() {
    let mut recovery_too_wide = policy(1, 1);
    recovery_too_wide.recovery_window_us = MAX_RECOVERY_WINDOW_US + 1;
    let mut prepare_too_wide = policy(1, 1);
    prepare_too_wide.prepare_window_us = MAX_PREPARE_WINDOW_US + 1;
    let mut no_success = policy(1, 1);
    no_success.max_successes = 0;
    let mut too_much_inflight = policy(1, 1);
    too_much_inflight.max_inflight = MAX_INFLIGHT_LIMIT + 1;
    let mut inverted = policy(1, 1);
    inverted.expires_us = inverted.not_before_us;
    let mut no_epoch = policy(1, 1);
    no_epoch.policy_epoch = 0;
    let mut zero_id = policy(1, 1);
    zero_id.invite_id = InvitationId::from_bytes([0; 16]);
    let mut unbounded_time = policy(1, 1);
    unbounded_time.expires_us = MAX_TRUSTED_TIME_US + 1;

    for invalid in [
        recovery_too_wide,
        prepare_too_wide,
        no_success,
        too_much_inflight,
        inverted,
        no_epoch,
        zero_id,
        unbounded_time,
    ] {
        assert_eq!(
            InvitationLedger::new(vec![invalid], LedgerLimits::default()).unwrap_err(),
            EnrollmentError::InvalidPolicy
        );
    }

    assert_eq!(
        InvitationLedger::new(vec![policy(1, 1), policy(2, 2)], LedgerLimits::default())
            .unwrap_err(),
        EnrollmentError::DuplicateInvitation
    );
    assert_eq!(
        InvitationLedger::new(
            vec![],
            LedgerLimits {
                max_invitations: 0,
                max_records: 1,
            }
        )
        .unwrap_err(),
        EnrollmentError::InvalidPolicy
    );
    assert_eq!(
        InvitationLedger::new(
            vec![],
            LedgerLimits {
                max_invitations: 1,
                max_records: MAX_RECORDS + 1,
            }
        )
        .unwrap_err(),
        EnrollmentError::InvalidPolicy
    );
    assert_eq!(
        InvitationLedger::new(
            vec![policy_for(1, 1, 1), policy_for(2, 1, 1)],
            LedgerLimits {
                max_invitations: 1,
                max_records: 8,
            },
        )
        .unwrap_err(),
        EnrollmentError::InvitationTableFull
    );

    // An empty ledger is a valid value: nothing is registered, nothing is served.
    let empty = InvitationLedger::new(Vec::new(), LedgerLimits::default()).unwrap();
    assert_eq!(empty.record_count(), 0);
    assert_eq!(empty.invitation_count(), 0);
}

#[test]
fn delivery_after_retirement_is_recorded_without_reviving_the_result() {
    let mut ledger = new_ledger(1, 1);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 4, NOW);
    let result = commit(&mut ledger, &pending, NOW + SECOND);
    let retired = result.recovery_until_us() + 1;
    let report = ledger.sweep(retired).unwrap();
    assert_eq!(report.expired_results, 1);

    let delivery = ledger
        .mark_delivered(
            invitation_id(1),
            transaction_id(1),
            result.reference(),
            retired + 1,
        )
        .unwrap();
    assert!(!delivery.result_available());
    assert_eq!(delivery.delivered_at_us(), retired + 1);
    let repeated = ledger
        .mark_delivered(
            invitation_id(1),
            transaction_id(1),
            result.reference(),
            retired + 2,
        )
        .unwrap();
    assert_eq!(repeated.delivered_at_us(), delivery.delivered_at_us());
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().delivered, 1);
    assert_eq!(
        ledger.recover(&claim, retired + 3).unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
}

#[test]
fn one_subject_is_signed_exactly_once() {
    let mut ledger = new_ledger(2, 2);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);

    let first = proposal(&mut ledger, &claim, 6, NOW + SECOND);
    let again = proposal(&mut ledger, &claim, 6, NOW + 2 * SECOND);
    // The same proposal is returned: same reference, same instants, and no
    // second reservation.
    assert_eq!(again.reference(), first.reference());
    assert_eq!(again.issued_at_us(), first.issued_at_us());
    assert_eq!(again.recovery_until_us(), first.recovery_until_us());
    assert_eq!(again.deadline_us(), first.deadline_us());
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 1);

    // A second signed artifact for one subject is never accepted.
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(7), NOW + 2 * SECOND)
            .unwrap_err(),
        EnrollmentError::IssuanceConflict
    );
    let result = commit(&mut ledger, &first, NOW + 3 * SECOND);
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(7), NOW + 3 * SECOND)
            .unwrap_err(),
        EnrollmentError::IssuanceConflict
    );
    match ledger
        .propose_issuance(&claim, result_digest(6), NOW + 3 * SECOND)
        .unwrap()
    {
        IssueOutcome::Applied(applied) => assert_eq!(applied, result),
        IssueOutcome::Pending(_) => panic!("expected the applied result"),
    }
}

#[test]
fn issuance_stops_at_the_prepare_deadline() {
    let mut ledger = new_ledger(2, 2);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(1), NOW + 5 * MINUTE)
            .unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    ledger.sweep(NOW + 5 * MINUTE).unwrap();
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(1), NOW + 5 * MINUTE)
            .unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    assert_eq!(
        ledger.claim(&claim, NOW + 5 * MINUTE + 1).unwrap_err(),
        EnrollmentError::PreparationExpired
    );
}

#[test]
fn zero_transaction_digest_or_key_is_rejected() {
    let mut ledger = new_ledger(1, 1);
    let zero_transaction = EnrollmentClaim::new(
        invitation_id(1),
        TransactionId::from_bytes([0; 16]),
        request_digest(1),
        subject_key(1),
    );
    let zero_digest = EnrollmentClaim::new(
        invitation_id(1),
        transaction_id(1),
        RequestDigest::from_bytes([0; 32]),
        subject_key(1),
    );
    let zero_key = EnrollmentClaim::new(
        invitation_id(1),
        transaction_id(1),
        request_digest(1),
        PublicKeyBinding::from_bytes([0; 32]),
    );
    for invalid in [zero_transaction, zero_digest, zero_key] {
        assert_eq!(
            ledger.claim(&invalid, NOW).unwrap_err(),
            EnrollmentError::MalformedClaim
        );
    }
    assert_eq!(
        ledger
            .propose_issuance(
                &enrollment(1, 1, 1),
                SignedResultDigest::from_bytes([0; 32]),
                NOW
            )
            .unwrap_err(),
        EnrollmentError::MalformedClaim
    );
    assert_eq!(ledger.record_count(), 0);
}

#[test]
fn unknown_ids_are_reported_without_state_change() {
    let mut ledger = new_ledger(2, 2);
    let unknown_invitation = EnrollmentClaim::new(
        invitation_id(9),
        transaction_id(1),
        request_digest(1),
        subject_key(1),
    );
    assert_eq!(
        ledger.claim(&unknown_invitation, NOW).unwrap_err(),
        EnrollmentError::UnknownInvitation
    );
    assert_eq!(
        ledger.counters(invitation_id(9)).unwrap_err(),
        EnrollmentError::UnknownInvitation
    );
    assert_eq!(
        ledger.invitation_state(invitation_id(9), NOW).unwrap_err(),
        EnrollmentError::UnknownInvitation
    );
    assert_eq!(ledger.record_count(), 0);
    assert_eq!(
        ledger.close_invitation(invitation_id(9), NOW).unwrap_err(),
        EnrollmentError::UnknownInvitation
    );
    assert_eq!(
        ledger
            .mark_delivered(
                invitation_id(1),
                transaction_id(1),
                IssuanceReference {
                    invitation: invitation_id(1),
                    ordinal: 1
                },
                NOW
            )
            .unwrap_err(),
        EnrollmentError::TransactionNotFound
    );
}

#[test]
fn group_mode_counts_deliveries_and_makes_no_copy_protection_claim() {
    let mut group = policy(2, 2);
    group.mode = EnrollmentMode::Group;
    let mut ledger = ledger_with(group);
    assert_eq!(
        ledger.invitation_policy(invitation_id(1)).unwrap().mode,
        EnrollmentMode::Group
    );

    let first = enrollment(1, 1, 1);
    let second = enrollment(2, 2, 2);
    prepared(&mut ledger, &first, NOW);
    prepared(&mut ledger, &second, NOW + SECOND);
    let first_pending = proposal(&mut ledger, &first, 1, NOW + 2 * SECOND);
    let first_result = commit(&mut ledger, &first_pending, NOW + 3 * SECOND);
    let second_pending = proposal(&mut ledger, &second, 2, NOW + 4 * SECOND);
    let second_result = commit(&mut ledger, &second_pending, NOW + 5 * SECOND);
    ledger
        .mark_delivered(
            invitation_id(1),
            transaction_id(1),
            first_result.reference(),
            NOW + 6 * SECOND,
        )
        .unwrap();
    ledger
        .mark_delivered(
            invitation_id(1),
            transaction_id(2),
            second_result.reference(),
            NOW + 7 * SECOND,
        )
        .unwrap();
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 2);
    assert_eq!(counters.delivered, 2);
    // The ledger counts delivered copies; it cannot detect a copied group
    // credential and does not claim per-device attribution.
    assert_eq!(ledger.record_count(), 2);
}

#[test]
fn recovery_window_is_enforced_on_every_result_export_without_a_sweep() {
    let mut ledger = new_ledger(1, 1);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 7, NOW + SECOND);
    let result = commit(&mut ledger, &pending, NOW + 2 * SECOND);
    let last = result.recovery_until_us();

    // `now == recovery_until` is the last instant at which the result is
    // available, through every path, with no sweep in between.
    assert_eq!(ledger.recover(&claim, last).unwrap(), result);
    match ledger.claim(&claim, last).unwrap() {
        ClaimOutcome::AlreadyIssued(recovered) => assert_eq!(recovered, result),
        ClaimOutcome::Prepared(_) => panic!("expected the applied result"),
    }
    match ledger
        .propose_issuance(&claim, result_digest(7), last)
        .unwrap()
    {
        IssueOutcome::Applied(applied) => assert_eq!(applied, result),
        IssueOutcome::Pending(_) => panic!("expected the applied result"),
    }
    assert_eq!(ledger.commit_issuance(&pending, last).unwrap(), result);

    // One microsecond later the same paths must refuse, even though no sweep has
    // retired the record yet.
    let expired = last + 1;
    assert_eq!(
        ledger.recover(&claim, expired).unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    assert_eq!(
        ledger.claim(&claim, expired).unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(7), expired)
            .unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    assert_eq!(
        ledger.commit_issuance(&pending, expired).unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    // A different signed result is a conflict, not a recovery, at any instant.
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(8), expired)
            .unwrap_err(),
        EnrollmentError::IssuanceConflict
    );
    // The record is still `ISSUED`; the window, not the sweep, is what refused.
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().issued, 1);
}

#[test]
fn stale_proposal_cannot_replay_after_abandon_and_repropose() {
    let mut ledger = new_ledger(1, 1);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);

    let first = proposal(&mut ledger, &claim, 4, NOW + SECOND);
    ledger.abandon_issuance(&first).unwrap();
    let second = proposal(&mut ledger, &claim, 4, NOW + 2 * SECOND);
    // The reference and digest are identical; only the proposal generation
    // differs.
    assert_eq!(first.reference(), second.reference());
    assert_eq!(first.result_digest(), second.result_digest());
    assert_ne!(first, second);

    let result = commit(&mut ledger, &second, NOW + 3 * SECOND);
    assert_eq!(
        ledger
            .commit_issuance(&first, NOW + 4 * SECOND)
            .unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );
    assert_eq!(
        ledger.abandon_issuance(&first).unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );
    // The exact applied token is idempotent, not stale.
    assert_eq!(
        ledger.commit_issuance(&second, NOW + 4 * SECOND).unwrap(),
        result
    );
    assert_eq!(
        ledger.abandon_issuance(&second).unwrap_err(),
        EnrollmentError::ProposalAlreadyApplied
    );
}

#[test]
fn sweep_between_proposal_and_commit_invalidates_the_token() {
    let mut ledger = new_ledger(2, 2);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 6, NOW + SECOND);

    // The upper layer let a sweep interleave with its durable write.
    let report = ledger.sweep(NOW + 5 * MINUTE).unwrap();
    assert_eq!(report.expired_preparations, 1);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 0);
    assert_eq!(
        ledger
            .commit_issuance(&pending, NOW + 5 * MINUTE)
            .unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    assert_eq!(
        ledger.abandon_issuance(&pending).unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    // The sweep did not report a success and did not consume the quota.
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().issued, 0);
    assert_eq!(
        ledger
            .counters(invitation_id(1))
            .unwrap()
            .remaining_successes,
        2
    );
}

#[test]
fn revoke_between_proposal_and_commit_invalidates_the_token() {
    let mut ledger = new_ledger(2, 2);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 6, NOW + SECOND);

    let report = ledger
        .close_invitation(invitation_id(1), NOW + 2 * SECOND)
        .unwrap();
    assert_eq!(report.abandoned_preparations, 1);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 0);
    assert_eq!(
        ledger
            .commit_issuance(&pending, NOW + 3 * SECOND)
            .unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    assert_eq!(
        ledger.abandon_issuance(&pending).unwrap_err(),
        EnrollmentError::PreparationExpired
    );
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().issued, 0);
}

#[test]
fn commit_after_the_proposed_recovery_instant_is_refused() {
    let mut ledger = ledger_with(InvitationPolicy {
        recovery_window_us: 1,
        ..policy(1, 1)
    });
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 4, NOW + SECOND);
    let last = pending.recovery_until_us();
    assert_eq!(last, NOW + SECOND + 1);

    // A first commit is also an export path: it must not announce a result that
    // is already outside the promised window.
    assert_eq!(
        ledger.commit_issuance(&pending, last + 1).unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(4), last + 1)
            .unwrap_err(),
        EnrollmentError::InviteRecoveryExpired
    );
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().issued, 0);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 1);

    // The caller can still release the reservation; no success was reported. A
    // fresh proposal gets a fresh window and can commit at its last instant.
    ledger.abandon_issuance(&pending).unwrap();
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 0);
    let fresh = proposal(&mut ledger, &claim, 4, last + 2);
    assert_eq!(fresh.recovery_until_us(), last + 3);
    let result = commit(&mut ledger, &fresh, fresh.recovery_until_us());
    assert_eq!(result.result_digest(), result_digest(4));
}

#[test]
fn reservation_release_cannot_oversell_the_quota() {
    let mut ledger = new_ledger(1, 2);
    let first = enrollment(1, 1, 1);
    let second = enrollment(2, 2, 2);
    prepared(&mut ledger, &first, NOW);
    prepared(&mut ledger, &second, NOW + SECOND);

    let first_pending = proposal(&mut ledger, &first, 10, NOW + 2 * SECOND);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().reserved, 1);
    assert_eq!(
        ledger
            .propose_issuance(&second, result_digest(11), NOW + 3 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExhausted
    );

    // Releasing the reservation must not create a second unit: the competitor
    // can take the freed unit, and the first transaction then cannot.
    ledger.abandon_issuance(&first_pending).unwrap();
    let second_pending = proposal(&mut ledger, &second, 11, NOW + 4 * SECOND);
    let result = commit(&mut ledger, &second_pending, NOW + 5 * SECOND);
    assert_eq!(result.reference().ordinal(), 2);
    assert_eq!(
        ledger
            .propose_issuance(&first, result_digest(10), NOW + 6 * SECOND)
            .unwrap_err(),
        EnrollmentError::InviteExhausted
    );
    let counters = ledger.counters(invitation_id(1)).unwrap();
    assert_eq!(counters.issued, 1);
    assert_eq!(counters.reserved, 0);
    assert_eq!(counters.remaining_successes, 0);

    // The first preparation is still live but can never become a second issued
    // subject; sweep releases the slot without restoring the success.
    let report = ledger.sweep(NOW + 5 * MINUTE + 2 * SECOND).unwrap();
    assert_eq!(report.expired_preparations, 1);
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().issued, 1);
    assert_eq!(
        ledger
            .propose_issuance(&first, result_digest(10), NOW + 5 * MINUTE + 3 * SECOND)
            .unwrap_err(),
        EnrollmentError::PreparationExpired
    );
}

#[test]
fn malformed_and_adversarial_inputs_fail_closed_without_panicking() {
    let mut ledger = new_ledger(1, 1);
    let claim = enrollment(1, 1, 1);

    // Zero ids, zero digests, and out-of-range clocks are values, not panics.
    assert_eq!(
        ledger
            .claim(
                &EnrollmentClaim::new(
                    invitation_id(1),
                    TransactionId::from_bytes([0; 16]),
                    request_digest(1),
                    subject_key(1),
                ),
                NOW,
            )
            .unwrap_err(),
        EnrollmentError::MalformedClaim
    );
    assert_eq!(
        ledger.claim(&claim, 0).unwrap_err(),
        EnrollmentError::TimestampOutOfRange
    );
    assert_eq!(
        ledger.claim(&claim, MAX_TRUSTED_TIME_US + 1).unwrap_err(),
        EnrollmentError::TimestampOutOfRange
    );

    // Unknown tables and foreign tokens are refusals, not unwraps.
    assert_eq!(
        ledger
            .claim(
                &EnrollmentClaim::new(
                    invitation_id(9),
                    transaction_id(1),
                    request_digest(1),
                    subject_key(1),
                ),
                NOW,
            )
            .unwrap_err(),
        EnrollmentError::UnknownInvitation
    );
    assert_eq!(
        ledger
            .propose_issuance(&claim, result_digest(1), NOW)
            .unwrap_err(),
        EnrollmentError::TransactionNotFound
    );
    assert_eq!(
        ledger.recover(&claim, NOW).unwrap_err(),
        EnrollmentError::TransactionNotFound
    );
    assert_eq!(
        ledger
            .mark_delivered(
                invitation_id(1),
                transaction_id(1),
                IssuanceReference {
                    invitation: invitation_id(1),
                    ordinal: 1,
                },
                NOW,
            )
            .unwrap_err(),
        EnrollmentError::TransactionNotFound
    );

    // A full sweep on an empty ledger and a zero fence are ordinary results.
    assert_eq!(ledger.sweep(NOW).unwrap().expired_preparations, 0);
    assert_eq!(ledger.fence(0).unwrap_err(), EnrollmentError::StaleFence);

    // A token from another ledger never applies to this one.
    let mut other = new_ledger(1, 1);
    prepared(&mut other, &claim, NOW);
    let foreign = proposal(&mut other, &claim, 2, NOW + SECOND);
    assert_eq!(
        ledger.commit_issuance(&foreign, NOW + SECOND).unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );
    assert_eq!(
        ledger.abandon_issuance(&foreign).unwrap_err(),
        EnrollmentError::ProposalNotCurrent
    );
}

#[test]
fn debug_output_never_prints_identifier_bytes() {
    let claim = enrollment(0xab, 0xcd, 0xef);
    let mut ledger = new_ledger(1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 0x11, NOW + SECOND);

    let claim_debug = format!("{claim:?}");
    let pending_debug = format!("{pending:?}");
    let ledger_debug = format!("{ledger:?}");
    for rendered in [&claim_debug, &pending_debug, &ledger_debug] {
        assert!(rendered.contains("<opaque>") || rendered.contains("InvitationLedger"));
        // The fixed identifiers are never rendered as raw bytes or hex.
        assert!(!rendered.contains("abab"));
        assert!(!rendered.contains("cdcd"));
        assert!(!rendered.contains("efef"));
        assert!(!rendered.contains("1111"));
    }
    // A proposal is explicitly not applied, even in diagnostics.
    assert!(pending_debug.contains("applied: false"));
    assert!(!pending_debug.contains("applied: true"));
    // The ledger summary prints counts, not record keys.
    assert!(ledger_debug.contains("records: 1"));

    // An applied result is also opaque: the digest is never rendered as bytes.
    let result = commit(&mut ledger, &pending, NOW + 2 * SECOND);
    let result_debug = format!("{result:?}");
    assert!(result_debug.contains("<opaque>"));
    assert!(!result_debug.contains("1111"));
}

#[test]
fn pure_state_commit_takes_the_durable_write_on_the_callers_word() {
    // There is no file, journal, or fsync in this module: commit applies the
    // transition and returns a result even though the test never wrote an
    // artifact. That is the documented contract, not a durability claim. The
    // upper layer must make the artifact durable before calling commit and must
    // serialize the pair; see the module docs.
    let mut ledger = new_ledger(1, 1);
    let claim = enrollment(1, 1, 1);
    prepared(&mut ledger, &claim, NOW);
    let pending = proposal(&mut ledger, &claim, 3, NOW + SECOND);
    let result = commit(&mut ledger, &pending, NOW + 2 * SECOND);
    assert_eq!(result.result_digest(), result_digest(3));
    assert_eq!(ledger.counters(invitation_id(1)).unwrap().issued, 1);
}

#[test]
fn ledger_stays_send_so_a_mutex_can_own_it() {
    // `!Sync` is enforced by the marker field; `Send` must survive so the
    // upper layer can put the value in a `Mutex` instead of sharing `&` across
    // threads. The module docs explain why `Arc<InvitationLedger>` is not the
    // supported shape.
    fn assert_send<T: Send>() {}
    assert_send::<InvitationLedger>();
}
