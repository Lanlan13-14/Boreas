//! CI scope: `cargo test -p boreas-pki next_static::` (default features, no platform gate).
//!
//! Every test is a negative or fencing case first: a permit is only acceptable when no
//! decidable binding is violated, and an address only becomes reusable after an explicit
//! fence plus a clearance that names the exact terminated permit.

use super::*;

const NET: NetId = [0x11; 16];
const OTHER_NET: NetId = [0x99; 16];
const SUBJECT: SubjectId = [0x22; 32];
const ADDRESS: V4Address = V4Address::new([10, 0, 0, 5]);
const ANCHOR: u8 = 2;
const ANCHOR_GENERATION: u64 = 7;
const IDENTITY_GENERATION: u64 = 3;

fn address(first: u8, second: u8, third: u8, fourth: u8) -> V4Address {
    V4Address::new([first, second, third, fourth])
}

fn make_assignment(id: u8, epoch: u64, address: V4Address) -> StaticAssignment {
    StaticAssignment {
        net_id: NET,
        assignment_id: [id; 16],
        assignment_epoch: epoch,
        address,
        prefix_len: 24,
        subject: SUBJECT,
        identity_generation: IDENTITY_GENERATION,
        anchor_core: ANCHOR,
        anchor_generation: ANCHOR_GENERATION,
        max_instances: 1,
    }
}

fn make_session(tag: u8, attach_epoch: u64) -> AttachmentFacts {
    AttachmentFacts {
        net_id: NET,
        session_id: [tag; 16],
        subject: SUBJECT,
        identity_generation: IDENTITY_GENERATION,
        access_epoch: 5,
        attach_epoch,
        target_core_id: ANCHOR,
        target_core_generation: ANCHOR_GENERATION,
        instance_id: None,
    }
}

fn make_request(
    assignment: &StaticAssignment,
    session: &AttachmentFacts,
    permit: u8,
    seq: u64,
) -> PermitRequest {
    PermitRequest {
        address: assignment.address,
        assignment_id: assignment.assignment_id,
        assignment_epoch: assignment.assignment_epoch,
        permit_id: [permit; 16],
        permit_seq: seq,
        identity_generation: session.identity_generation,
        access_epoch: session.access_epoch,
        attach_epoch: session.attach_epoch,
        session_id: session.session_id,
        instance_id: session.instance_id,
        anchor_generation: assignment.anchor_generation,
        predecessor_permit_seq: None,
    }
}

fn expectation(
    assignment: &StaticAssignment,
    session: &AttachmentFacts,
    seq: u64,
) -> PermitExpectation {
    PermitExpectation {
        address: assignment.address,
        assignment_id: assignment.assignment_id,
        assignment_epoch: assignment.assignment_epoch,
        anchor_generation: assignment.anchor_generation,
        permit_seq: seq,
        session_id: session.session_id,
    }
}

fn assignment_expectation(assignment: &StaticAssignment) -> AssignmentExpectation {
    AssignmentExpectation {
        address: assignment.address,
        assignment_id: assignment.assignment_id,
        assignment_epoch: assignment.assignment_epoch,
        anchor_generation: assignment.anchor_generation,
    }
}

fn clearance(
    assignment: &StaticAssignment,
    ended_permit_seq: Option<u64>,
    ended_session_id: Option<SessionId>,
    evidence: u8,
) -> ReuseClearance {
    ReuseClearance {
        address: assignment.address,
        assignment_id: assignment.assignment_id,
        assignment_epoch: assignment.assignment_epoch,
        anchor_generation: assignment.anchor_generation,
        ended_permit_seq,
        ended_session_id,
        evidence: [evidence; 32],
    }
}

fn new_ledger() -> StaticPermitLedger {
    StaticPermitLedger::new(NET).unwrap()
}

#[test]
fn one_permit_per_address_across_sessions_and_group_instances() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    assert_eq!(
        ledger.register_assignment(&assignment),
        Ok(ApplyOutcome::Applied)
    );
    let first_session = make_session(0x31, 4);
    let first = ledger
        .acquire(
            &first_session,
            &make_request(&assignment, &first_session, 0x91, 1),
        )
        .unwrap();
    assert_eq!(first.outcome(), GrantOutcome::Issued);
    assert_eq!(first.address(), ADDRESS);
    assert_eq!(first.permit_seq(), 1);
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Active));
    assert_eq!(
        ledger.counts(),
        LedgerCounts {
            addresses: 1,
            reserved: 0,
            active: 1,
            fenced: 0,
            retired: 0,
        }
    );

    // A second instance of the same group subject, on the same address, is still held:
    // instance_id cannot be used to bypass address uniqueness (§6.3 S-5).
    let mut other_instance = make_session(0x32, 4);
    other_instance.instance_id = Some([0x44; 16]);
    assert_eq!(
        ledger.acquire(
            &other_instance,
            &make_request(&assignment, &other_instance, 0x92, 2)
        ),
        Err(Error::AddressHeld)
    );

    // A renewal must be by the same session, must advance the sequence and must cite it.
    assert_eq!(
        ledger.acquire(
            &first_session,
            &make_request(&assignment, &first_session, 0x93, 2)
        ),
        Err(Error::PermitPredecessorMismatch)
    );
    let mut renewal = make_request(&assignment, &first_session, 0x93, 2);
    renewal.predecessor_permit_seq = Some(1);
    let renewed = ledger.acquire(&first_session, &renewal).unwrap();
    assert_eq!(renewed.outcome(), GrantOutcome::Renewed);
    assert_eq!(ledger.active_ownership(ADDRESS).unwrap().permit_seq(), 2);
    assert_eq!(
        ledger.active_ownership(ADDRESS).unwrap().session_id(),
        first_session.session_id
    );
}

#[test]
fn same_address_under_a_different_assignment_is_never_concurrent() {
    let mut ledger = new_ledger();
    let first_assignment = make_assignment(0xa1, 1, ADDRESS);
    let second_assignment = make_assignment(0xa2, 2, ADDRESS);
    ledger.register_assignment(&first_assignment).unwrap();
    let first_session = make_session(0x31, 4);
    ledger
        .acquire(
            &first_session,
            &make_request(&first_assignment, &first_session, 0x91, 1),
        )
        .unwrap();

    // The address belongs to the live assignment: another one cannot bind over it.
    assert_eq!(
        ledger.register_assignment(&second_assignment),
        Err(Error::AddressNotReusable)
    );
    // A request that smuggles another assignment id/epoch is not a takeover path.
    let mut foreign = make_request(&first_assignment, &first_session, 0x92, 2);
    foreign.assignment_id = second_assignment.assignment_id;
    foreign.assignment_epoch = second_assignment.assignment_epoch;
    assert_eq!(
        ledger.acquire(&first_session, &foreign),
        Err(Error::AssignmentConflict)
    );

    // End, retire, clear, then the new epoch may bind.
    assert_eq!(
        ledger.release(
            &expectation(&first_assignment, &first_session, 1),
            [0xe1; 32]
        ),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(
        ledger.register_assignment(&second_assignment),
        Err(Error::AddressNotReusable)
    );
    assert_eq!(
        ledger.withdraw_assignment(&assignment_expectation(&first_assignment), [0xe2; 32]),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Retired));
    let reuse = clearance(
        &first_assignment,
        Some(1),
        Some(first_session.session_id),
        0xe3,
    );
    assert_eq!(ledger.clear_for_reuse(&reuse), Ok(ApplyOutcome::Applied));
    assert_eq!(
        ledger.register_assignment(&second_assignment),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(ledger.assignment(ADDRESS).unwrap().assignment_epoch, 2);

    let third_session = make_session(0x33, 9);
    let third = ledger
        .acquire(
            &third_session,
            &make_request(&second_assignment, &third_session, 0x94, 1),
        )
        .unwrap();
    assert_eq!(third.outcome(), GrantOutcome::Issued);
    assert_eq!(
        third.permit().assignment_id(),
        second_assignment.assignment_id
    );
    assert_eq!(third.permit().assignment_epoch(), 2);

    // The old epoch cannot come back, in either direction.
    assert_eq!(
        ledger.acquire(
            &third_session,
            &make_request(&first_assignment, &third_session, 0x95, 2)
        ),
        Err(Error::AssignmentConflict)
    );
    assert_eq!(
        ledger.register_assignment(&first_assignment),
        Err(Error::AssignmentEpochStale)
    );
}

#[test]
fn anchor_identity_and_generation_are_mandatory() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let session = make_session(0x31, 4);

    let mut foreign_core = session;
    foreign_core.target_core_id = ANCHOR + 1;
    assert_eq!(
        ledger.acquire(
            &foreign_core,
            &make_request(&assignment, &foreign_core, 0x91, 1)
        ),
        Err(Error::PermitWrongAnchor)
    );

    let mut newer_generation = make_request(&assignment, &session, 0x91, 1);
    newer_generation.anchor_generation = ANCHOR_GENERATION + 1;
    assert_eq!(
        ledger.acquire(&session, &newer_generation),
        Err(Error::AnchorGenerationStale)
    );
    let mut older_generation = make_request(&assignment, &session, 0x91, 1);
    older_generation.anchor_generation = ANCHOR_GENERATION - 1;
    assert_eq!(
        ledger.acquire(&session, &older_generation),
        Err(Error::AnchorGenerationStale)
    );
    for generation in [ANCHOR_GENERATION - 1, ANCHOR_GENERATION + 1] {
        let mut wrong_attachment = session;
        wrong_attachment.target_core_generation = generation;
        assert_eq!(
            ledger.acquire(
                &wrong_attachment,
                &make_request(&assignment, &wrong_attachment, 0x91, 1),
            ),
            Err(Error::AnchorGenerationStale)
        );
    }

    let mut foreign_subject = session;
    foreign_subject.subject = [0x23; 32];
    assert_eq!(
        ledger.acquire(
            &foreign_subject,
            &make_request(&assignment, &foreign_subject, 0x91, 1)
        ),
        Err(Error::SessionSubjectMismatch)
    );
    let mut other_identity = session;
    other_identity.identity_generation = IDENTITY_GENERATION + 1;
    assert_eq!(
        ledger.acquire(
            &other_identity,
            &make_request(&assignment, &other_identity, 0x91, 1)
        ),
        Err(Error::IdentityGenerationMismatch)
    );

    // The permit TBS must match the attachment it claims, not a stale attachment.
    let mut stale_attachment = make_request(&assignment, &session, 0x91, 1);
    stale_attachment.attach_epoch = session.attach_epoch - 1;
    assert_eq!(
        ledger.acquire(&session, &stale_attachment),
        Err(Error::SessionBindingMismatch)
    );

    let mut foreign_net = session;
    foreign_net.net_id = OTHER_NET;
    assert_eq!(
        ledger.acquire(
            &foreign_net,
            &make_request(&assignment, &foreign_net, 0x91, 1)
        ),
        Err(Error::WrongNetwork)
    );

    let unregistered = make_assignment(0xa9, 1, address(10, 0, 0, 9));
    let unknown_session = make_session(0x39, 4);
    assert_eq!(
        ledger.acquire(
            &unknown_session,
            &make_request(&unregistered, &unknown_session, 0x96, 1)
        ),
        Err(Error::AssignmentNotRegistered)
    );
    assert_eq!(
        ledger.counts(),
        LedgerCounts {
            addresses: 1,
            reserved: 1,
            active: 0,
            fenced: 0,
            retired: 0,
        }
    );
}

#[test]
fn identical_session_request_is_idempotent() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let session = make_session(0x31, 4);
    let request = make_request(&assignment, &session, 0x91, 1);

    let first = ledger.acquire(&session, &request).unwrap();
    assert_eq!(first.outcome(), GrantOutcome::Issued);
    let before = ledger.active_ownership(ADDRESS).unwrap();
    let again = ledger.acquire(&session, &request).unwrap();
    assert_eq!(again.outcome(), GrantOutcome::AlreadyActive);
    assert_eq!(again.permit(), first.permit());
    assert_eq!(ledger.active_ownership(ADDRESS).unwrap(), before);
    assert_eq!(ledger.counts().active, 1);

    // The duplicate must not consume the next sequence value.
    let mut renewal = make_request(&assignment, &session, 0x92, 2);
    renewal.predecessor_permit_seq = Some(1);
    assert_eq!(
        ledger.acquire(&session, &renewal).unwrap().outcome(),
        GrantOutcome::Renewed
    );
}

#[test]
fn sequence_and_predecessor_guards_hold() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let session = make_session(0x31, 4);
    assert_eq!(
        ledger
            .acquire(&session, &make_request(&assignment, &session, 0x91, 1))
            .unwrap()
            .permit_seq(),
        1
    );

    // Same sequence with a different permit id is a replay, not a new permit.
    assert_eq!(
        ledger.acquire(&session, &make_request(&assignment, &session, 0x92, 1)),
        Err(Error::PermitSeqReplay)
    );
    // A renewal must cite the live sequence, not a future one.
    let mut premature = make_request(&assignment, &session, 0x93, 3);
    premature.predecessor_permit_seq = Some(2);
    assert_eq!(
        ledger.acquire(&session, &premature),
        Err(Error::PermitPredecessorMismatch)
    );
    // A renewal must also use a new permit id.
    let mut same_id = make_request(&assignment, &session, 0x91, 2);
    same_id.predecessor_permit_seq = Some(1);
    assert_eq!(
        ledger.acquire(&session, &same_id),
        Err(Error::PermitIdReused)
    );
    assert_eq!(ledger.active_ownership(ADDRESS).unwrap().permit_seq(), 1);
}

#[test]
fn old_end_messages_cannot_drop_a_newer_holder() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let session = make_session(0x31, 4);
    let first = make_request(&assignment, &session, 0x91, 1);
    ledger.acquire(&session, &first).unwrap();
    let mut renewal = make_request(&assignment, &session, 0x92, 2);
    renewal.predecessor_permit_seq = Some(1);
    ledger.acquire(&session, &renewal).unwrap();

    // Releasing the superseded permit is a no-op, never a release of the live one.
    assert_eq!(
        ledger.release(&expectation(&assignment, &session, 1), [0xe1; 32]),
        Ok(ApplyOutcome::Idempotent)
    );
    assert_eq!(ledger.active_ownership(ADDRESS).unwrap().permit_seq(), 2);

    // A release naming another session cannot drop the holder.
    let mut foreign = expectation(&assignment, &session, 2);
    foreign.session_id = [0x99; 16];
    assert_eq!(
        ledger.release(&foreign, [0xe2; 32]),
        Err(Error::StaleExpectation)
    );
    // The expected assignment epoch and anchor generation are part of the comparison too.
    let mut wrong_epoch = expectation(&assignment, &session, 2);
    wrong_epoch.assignment_epoch = 2;
    assert_eq!(
        ledger.release(&wrong_epoch, [0xe2; 32]),
        Err(Error::StaleExpectation)
    );
    let mut wrong_generation = expectation(&assignment, &session, 2);
    wrong_generation.anchor_generation = ANCHOR_GENERATION + 1;
    assert_eq!(
        ledger.release(&wrong_generation, [0xe2; 32]),
        Err(Error::StaleExpectation)
    );
    assert_eq!(
        ledger.active_ownership(ADDRESS).unwrap().session_id(),
        session.session_id
    );

    // Replaying the first acquisition cannot resurrect the old permit.
    assert_eq!(
        ledger.acquire(&session, &first),
        Err(Error::PermitSeqReplay)
    );
    assert_eq!(ledger.active_ownership(ADDRESS).unwrap().permit_seq(), 2);

    assert_eq!(
        ledger.release(&expectation(&assignment, &session, 2), [0xe3; 32]),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Fenced));
    assert_eq!(
        ledger.retained_end_reason(ADDRESS),
        Some(EndReason::Released)
    );
}

#[test]
fn reuse_requires_a_fence_and_an_explicit_clearance() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let first_session = make_session(0x31, 4);
    ledger
        .acquire(
            &first_session,
            &make_request(&assignment, &first_session, 0x91, 1),
        )
        .unwrap();
    assert_eq!(
        ledger.release(&expectation(&assignment, &first_session, 1), [0xe1; 32]),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Fenced));

    // Fenced means nobody, not even the same session, may reacquire.
    let mut retry = make_request(&assignment, &first_session, 0x92, 2);
    retry.predecessor_permit_seq = Some(1);
    assert_eq!(
        ledger.acquire(&first_session, &retry),
        Err(Error::AddressFenced)
    );
    let second_session = make_session(0x32, 5);
    assert_eq!(
        ledger.acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x93, 2)
        ),
        Err(Error::AddressFenced)
    );

    // A clearance must name the exact terminated permit and carry evidence.
    let wrong_sequence = clearance(&assignment, Some(9), Some(first_session.session_id), 0xe2);
    assert_eq!(
        ledger.clear_for_reuse(&wrong_sequence),
        Err(Error::StaleClearance)
    );
    let wrong_session = clearance(&assignment, Some(1), Some([0x98; 16]), 0xe2);
    assert_eq!(
        ledger.clear_for_reuse(&wrong_session),
        Err(Error::StaleClearance)
    );
    let no_evidence = clearance(&assignment, Some(1), Some(first_session.session_id), 0);
    assert_eq!(
        ledger.clear_for_reuse(&no_evidence),
        Err(Error::InvalidEvidence)
    );

    let reuse = clearance(&assignment, Some(1), Some(first_session.session_id), 0xe3);
    assert_eq!(ledger.clear_for_reuse(&reuse), Ok(ApplyOutcome::Applied));
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Reserved));
    assert_eq!(ledger.clear_for_reuse(&reuse), Ok(ApplyOutcome::Idempotent));

    let acquired = ledger
        .acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x93, 2),
        )
        .unwrap();
    assert_eq!(acquired.outcome(), GrantOutcome::Issued);
    assert_eq!(acquired.session_id(), second_session.session_id);

    // Once a new holder exists, the old clearance opens nothing.
    assert_eq!(ledger.clear_for_reuse(&reuse), Err(Error::StaleClearance));
}

#[test]
fn a_stale_clearance_cannot_open_a_newer_fence() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let first_session = make_session(0x31, 4);
    ledger
        .acquire(
            &first_session,
            &make_request(&assignment, &first_session, 0x91, 1),
        )
        .unwrap();
    ledger
        .release(&expectation(&assignment, &first_session, 1), [0xe1; 32])
        .unwrap();
    ledger
        .clear_for_reuse(&clearance(
            &assignment,
            Some(1),
            Some(first_session.session_id),
            0xe2,
        ))
        .unwrap();

    let second_session = make_session(0x32, 5);
    ledger
        .acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x92, 2),
        )
        .unwrap();
    assert_eq!(
        ledger.release(&expectation(&assignment, &second_session, 2), [0xe3; 32]),
        Ok(ApplyOutcome::Applied)
    );

    // The retained fence now names the second permit; the first clearance is stale.
    let first_clearance = clearance(&assignment, Some(1), Some(first_session.session_id), 0xe4);
    assert_eq!(
        ledger.clear_for_reuse(&first_clearance),
        Err(Error::StaleClearance)
    );
    let current = clearance(&assignment, Some(2), Some(second_session.session_id), 0xe5);
    assert_eq!(ledger.clear_for_reuse(&current), Ok(ApplyOutcome::Applied));
}

#[test]
fn withdrawal_retires_the_address_until_cleared() {
    let mut ledger = new_ledger();
    let first_assignment = make_assignment(0xa1, 1, ADDRESS);
    let second_assignment = make_assignment(0xa2, 2, ADDRESS);
    ledger.register_assignment(&first_assignment).unwrap();
    let first_session = make_session(0x31, 4);
    ledger
        .acquire(
            &first_session,
            &make_request(&first_assignment, &first_session, 0x91, 1),
        )
        .unwrap();

    // Withdrawal does not preempt a live permit.
    assert_eq!(
        ledger.withdraw_assignment(&assignment_expectation(&first_assignment), [0xe1; 32]),
        Err(Error::AddressHeld)
    );
    ledger
        .release(
            &expectation(&first_assignment, &first_session, 1),
            [0xe2; 32],
        )
        .unwrap();
    assert_eq!(
        ledger.withdraw_assignment(&assignment_expectation(&first_assignment), [0xe3; 32]),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Retired));
    assert_eq!(
        ledger.withdraw_assignment(&assignment_expectation(&first_assignment), [0xe3; 32]),
        Ok(ApplyOutcome::Idempotent)
    );

    let second_session = make_session(0x32, 5);
    assert_eq!(
        ledger.acquire(
            &second_session,
            &make_request(&first_assignment, &second_session, 0x92, 2)
        ),
        Err(Error::AddressRetired)
    );
    assert_eq!(
        ledger.register_assignment(&second_assignment),
        Err(Error::AddressNotReusable)
    );

    let reuse = clearance(
        &first_assignment,
        Some(1),
        Some(first_session.session_id),
        0xe4,
    );
    assert_eq!(ledger.clear_for_reuse(&reuse), Ok(ApplyOutcome::Applied));
    assert_eq!(
        ledger.register_assignment(&second_assignment),
        Ok(ApplyOutcome::Applied)
    );
    assert_eq!(
        ledger.withdraw_assignment(&assignment_expectation(&first_assignment), [0xe5; 32]),
        Err(Error::StaleExpectation)
    );
    assert_eq!(
        ledger.register_assignment(&first_assignment),
        Err(Error::AssignmentEpochStale)
    );

    // An assignment that never issued a permit still needs a clearance to be replaced.
    let mut fresh_ledger = new_ledger();
    let only_assignment = make_assignment(0xb1, 1, address(10, 0, 0, 7));
    fresh_ledger.register_assignment(&only_assignment).unwrap();
    assert_eq!(
        fresh_ledger.withdraw_assignment(&assignment_expectation(&only_assignment), [0xe6; 32]),
        Ok(ApplyOutcome::Applied)
    );
    let no_ended_permit = clearance(&only_assignment, None, None, 0xe7);
    assert_eq!(
        fresh_ledger.clear_for_reuse(&no_ended_permit),
        Ok(ApplyOutcome::Applied)
    );
    let mut replacement = only_assignment;
    replacement.assignment_id = [0xb2; 16];
    replacement.assignment_epoch = 2;
    assert_eq!(
        fresh_ledger.register_assignment(&replacement),
        Ok(ApplyOutcome::Applied)
    );
}

#[test]
fn an_assignment_epoch_cannot_change_anchor_in_place() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();

    let mut generation_bump = assignment;
    generation_bump.anchor_generation += 1;
    assert_eq!(
        ledger.register_assignment(&generation_bump),
        Err(Error::AssignmentEquivocation)
    );
    let mut anchor_move = assignment;
    anchor_move.anchor_core = ANCHOR + 1;
    assert_eq!(
        ledger.register_assignment(&anchor_move),
        Err(Error::AssignmentEquivocation)
    );
    let mut subject_change = assignment;
    subject_change.subject = [0x24; 32];
    assert_eq!(
        ledger.register_assignment(&subject_change),
        Err(Error::AssignmentEquivocation)
    );

    // A higher epoch is not a re-anchor shortcut either.
    let mut reanchor = assignment;
    reanchor.assignment_epoch = 2;
    reanchor.anchor_core = ANCHOR + 1;
    assert_eq!(
        ledger.register_assignment(&reanchor),
        Err(Error::AddressNotReusable)
    );

    // One assignment id may not be live for two addresses.
    let elsewhere = make_assignment(0xa1, 2, address(10, 0, 0, 6));
    assert_eq!(
        ledger.register_assignment(&elsewhere),
        Err(Error::AssignmentConflict)
    );
    // A different id at the same epoch is not a revision of this assignment.
    let other_id = make_assignment(0xa2, 1, ADDRESS);
    assert_eq!(
        ledger.register_assignment(&other_id),
        Err(Error::AssignmentEquivocation)
    );
}

#[test]
fn expiry_is_an_explicit_evidence_bound_decision() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let first_session = make_session(0x31, 4);
    ledger
        .acquire(
            &first_session,
            &make_request(&assignment, &first_session, 0x91, 1),
        )
        .unwrap();

    assert_eq!(
        ledger.expire(&expectation(&assignment, &first_session, 1), [0; 32]),
        Err(Error::InvalidEvidence)
    );
    let mut foreign = expectation(&assignment, &first_session, 1);
    foreign.session_id = [0x99; 16];
    assert_eq!(
        ledger.expire(&foreign, [0xe1; 32]),
        Err(Error::StaleExpectation)
    );
    assert_eq!(
        ledger.expire(&expectation(&assignment, &first_session, 1), [0xe2; 32]),
        Ok(ApplyOutcome::Applied)
    );

    // Expiry is an ending, not a release: the address stays fenced.
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Fenced));
    assert_eq!(
        ledger.retained_end_reason(ADDRESS),
        Some(EndReason::Expired)
    );
    let second_session = make_session(0x32, 5);
    assert_eq!(
        ledger.acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x92, 2)
        ),
        Err(Error::AddressFenced)
    );

    ledger
        .clear_for_reuse(&clearance(
            &assignment,
            Some(1),
            Some(first_session.session_id),
            0xe3,
        ))
        .unwrap();
    ledger
        .acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x92, 2),
        )
        .unwrap();
    // A replayed expiry for the old permit must not touch the new holder.
    assert_eq!(
        ledger.expire(&expectation(&assignment, &first_session, 1), [0xe4; 32]),
        Ok(ApplyOutcome::Idempotent)
    );
    assert_eq!(
        ledger.active_ownership(ADDRESS).unwrap().session_id(),
        second_session.session_id
    );
}

#[test]
fn revocation_escalates_a_weaker_ending() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let session = make_session(0x31, 4);
    ledger
        .acquire(&session, &make_request(&assignment, &session, 0x91, 1))
        .unwrap();
    ledger
        .release(&expectation(&assignment, &session, 1), [0xe1; 32])
        .unwrap();
    assert_eq!(
        ledger.revoke(&expectation(&assignment, &session, 1), [0xe2; 32]),
        Ok(ApplyOutcome::Idempotent)
    );
    assert_eq!(
        ledger.retained_end_reason(ADDRESS),
        Some(EndReason::Revoked)
    );
    assert_eq!(ledger.phase(ADDRESS), Some(AddressPhase::Fenced));
}

#[test]
fn identifiers_are_never_reused_after_recycling() {
    let mut ledger = new_ledger();
    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let first_session = make_session(0x31, 4);
    ledger
        .acquire(
            &first_session,
            &make_request(&assignment, &first_session, 0x91, 1),
        )
        .unwrap();
    ledger
        .release(&expectation(&assignment, &first_session, 1), [0xe1; 32])
        .unwrap();
    ledger
        .clear_for_reuse(&clearance(
            &assignment,
            Some(1),
            Some(first_session.session_id),
            0xe2,
        ))
        .unwrap();

    // The retained fence refuses both the ended session id and the ended permit id.
    assert_eq!(
        ledger.acquire(
            &first_session,
            &make_request(&assignment, &first_session, 0x92, 2)
        ),
        Err(Error::SessionIdReused)
    );
    let second_session = make_session(0x32, 5);
    assert_eq!(
        ledger.acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x91, 2)
        ),
        Err(Error::PermitIdReused)
    );
    // Nor may a new session restart the sequence from the ended permit's value.
    assert_eq!(
        ledger.acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x93, 1)
        ),
        Err(Error::PermitSeqReplay)
    );

    let acquired = ledger
        .acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x94, 2),
        )
        .unwrap();
    assert_eq!(acquired.outcome(), GrantOutcome::Issued);
    // The sequence stays monotone for the epoch.
    assert_eq!(
        ledger.acquire(
            &second_session,
            &make_request(&assignment, &second_session, 0x95, 2)
        ),
        Err(Error::PermitSeqReplay)
    );
}

#[test]
fn the_ledger_fails_closed_at_its_bound() {
    let mut ledger = new_ledger();
    let template = make_assignment(0xc0, 1, address(10, 0, 0, 0));
    for index in 0..MAX_TRACKED_ADDRESSES {
        let high = (index / 256) as u8;
        let low = (index % 256) as u8;
        let mut item = template;
        item.address = address(10, 0, high, low);
        item.assignment_id = [high, low, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            ledger.register_assignment(&item),
            Ok(ApplyOutcome::Applied),
            "address index {index} must register"
        );
    }
    assert_eq!(ledger.counts().addresses, MAX_TRACKED_ADDRESSES);
    assert_eq!(ledger.counts().reserved, MAX_TRACKED_ADDRESSES);

    let mut overflow = template;
    overflow.address = address(10, 4, 0, 0);
    overflow.assignment_id = [0x77; 16];
    assert_eq!(
        ledger.register_assignment(&overflow),
        Err(Error::LedgerFull)
    );
}

#[test]
fn invalid_inputs_are_rejected_before_any_state_change() {
    assert_eq!(
        StaticPermitLedger::new([0u8; 16]).unwrap_err(),
        Error::InvalidNetId
    );

    let mut ledger = new_ledger();
    let valid = make_assignment(0xa1, 1, ADDRESS);
    let mut bad_prefix = valid;
    bad_prefix.prefix_len = 33;
    assert_eq!(
        ledger.register_assignment(&bad_prefix),
        Err(Error::InvalidPrefix)
    );
    let mut unspecified = valid;
    unspecified.address = address(0, 0, 0, 0);
    assert_eq!(
        ledger.register_assignment(&unspecified),
        Err(Error::InvalidAssignment)
    );
    let mut loopback = valid;
    loopback.address = address(127, 0, 0, 5);
    assert_eq!(
        ledger.register_assignment(&loopback),
        Err(Error::InvalidAssignment)
    );
    let mut multicast = valid;
    multicast.address = address(224, 0, 0, 5);
    assert_eq!(
        ledger.register_assignment(&multicast),
        Err(Error::InvalidAssignment)
    );
    let mut zero_id = valid;
    zero_id.assignment_id = [0u8; 16];
    assert_eq!(
        ledger.register_assignment(&zero_id),
        Err(Error::InvalidAssignment)
    );
    let mut zero_subject = valid;
    zero_subject.subject = [0u8; 32];
    assert_eq!(
        ledger.register_assignment(&zero_subject),
        Err(Error::InvalidAssignment)
    );
    let mut zero_epoch = valid;
    zero_epoch.assignment_epoch = 0;
    assert_eq!(
        ledger.register_assignment(&zero_epoch),
        Err(Error::InvalidAssignment)
    );
    let mut shared_group = valid;
    shared_group.max_instances = 2;
    assert_eq!(
        ledger.register_assignment(&shared_group),
        Err(Error::UnsupportedMaxInstances)
    );
    let mut foreign_net = valid;
    foreign_net.net_id = OTHER_NET;
    assert_eq!(
        ledger.register_assignment(&foreign_net),
        Err(Error::WrongNetwork)
    );
    assert_eq!(ledger.counts().addresses, 0);

    ledger.register_assignment(&valid).unwrap();
    let session = make_session(0x31, 4);
    let mut zero_sequence = make_request(&valid, &session, 0x91, 0);
    assert_eq!(
        ledger.acquire(&session, &zero_sequence),
        Err(Error::InvalidPermitRequest)
    );
    zero_sequence.permit_seq = 1;
    zero_sequence.permit_id = [0u8; 16];
    assert_eq!(
        ledger.acquire(&session, &zero_sequence),
        Err(Error::InvalidPermitRequest)
    );
    let mut zero_instance = session;
    zero_instance.instance_id = Some([0u8; 16]);
    assert_eq!(
        ledger.acquire(
            &zero_instance,
            &make_request(&valid, &zero_instance, 0x91, 1)
        ),
        Err(Error::InvalidPermitRequest)
    );
    let mut zero_session = session;
    zero_session.session_id = [0u8; 16];
    assert_eq!(
        ledger.acquire(&zero_session, &make_request(&valid, &zero_session, 0x91, 1)),
        Err(Error::InvalidSession)
    );
    assert_eq!(ledger.counts().active, 0);
    assert_eq!(ledger.counts().reserved, 1);
}

#[test]
fn the_recorded_ownership_surface_is_complete() {
    let mut ledger = new_ledger();
    assert_eq!(ledger.net_id(), NET);
    assert_eq!(ADDRESS.octets(), [10, 0, 0, 5]);

    let assignment = make_assignment(0xa1, 1, ADDRESS);
    ledger.register_assignment(&assignment).unwrap();
    let mut session = make_session(0x31, 4);
    session.instance_id = Some([0x44; 16]);
    let acquisition = ledger
        .acquire(&session, &make_request(&assignment, &session, 0x91, 1))
        .unwrap();
    assert_eq!(acquisition.outcome(), GrantOutcome::Issued);
    assert_eq!(acquisition.address(), ADDRESS);
    assert_eq!(acquisition.permit_seq(), 1);
    assert_eq!(acquisition.session_id(), session.session_id);

    let grant = acquisition.permit();
    assert_eq!(grant.net_id(), NET);
    assert_eq!(grant.address(), ADDRESS);
    assert_eq!(grant.assignment_id(), assignment.assignment_id);
    assert_eq!(grant.assignment_epoch(), 1);
    assert_eq!(grant.anchor_core(), ANCHOR);
    assert_eq!(grant.anchor_generation(), ANCHOR_GENERATION);
    assert_eq!(grant.permit_id(), [0x91; 16]);
    assert_eq!(grant.permit_seq(), 1);
    assert_eq!(grant.session_id(), session.session_id);
    assert_eq!(grant.instance_id(), Some([0x44; 16]));
    assert_eq!(grant.identity_generation(), IDENTITY_GENERATION);
    assert_eq!(grant.access_epoch(), session.access_epoch);
    assert_eq!(grant.attach_epoch(), session.attach_epoch);

    let ownership = ledger.active_ownership(ADDRESS).unwrap();
    assert_eq!(ownership.address(), ADDRESS);
    assert_eq!(ownership.assignment_id(), assignment.assignment_id);
    assert_eq!(ownership.assignment_epoch(), 1);
    assert_eq!(ownership.anchor_core(), ANCHOR);
    assert_eq!(ownership.anchor_generation(), ANCHOR_GENERATION);
    assert_eq!(ownership.permit_id(), [0x91; 16]);
    assert_eq!(ownership.permit_seq(), 1);
    assert_eq!(ownership.session_id(), session.session_id);
    assert_eq!(ownership.instance_id(), Some([0x44; 16]));
}
