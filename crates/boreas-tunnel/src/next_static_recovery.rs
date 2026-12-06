//! Rebuild a single static-address ledger only after independently verified,
//! durable close AND reuse-clearance evidence. This module does not verify the
//! evidence or persist it: the address authority must do both before calling.
//! A disconnected socket, process restart, or local expiry is not evidence.

use boreas_pki::{
    next_attach::VerifiedAttachmentGrant,
    next_static::{
        AttachmentFacts, Error, PermitExpectation, ReuseClearance, StaticPermitLedger, V4Address,
    },
    next_static_permit::VerifiedStaticUsePermit,
    next_static_trust::VerifiedStaticAssignment,
};

/// Restore the old active ownership, end it, and apply a clearance that names
/// that exact permit. `end_evidence` and `clearance.evidence` MUST refer to
/// independently authenticated, durably committed authority records proving
/// all old use isolated; nonzero bytes alone are NOT such proof. The caller must
/// synchronize this operation with new issuance and with revocation processing.
///
/// The verified objects must come from durable signed records and be checked
/// against the authority's current network, identity, assignment and anchor;
/// verification against an obsolete trust snapshot is insufficient. The
/// function enforces their mutual equality, not freshness or revocation.
/// On any error no partially constructed ledger escapes.
pub fn restore_reusable_static_ledger(
    assignment: &VerifiedStaticAssignment,
    grant: &VerifiedAttachmentGrant,
    permit: &VerifiedStaticUsePermit,
    end_evidence: [u8; 32],
    clearance: &ReuseClearance,
) -> Result<StaticPermitLedger, Error> {
    if permit.net_id() != assignment.net_id()
        || permit.net_id() != grant.net_id()
        || permit.subject_hash() != assignment.subject_hash()
        || permit.subject_hash() != grant.subject_hash()
        || permit.address() != assignment.address().octets()
        || permit.assignment_id() != assignment.assignment_id()
        || permit.assignment_epoch() != assignment.assignment_epoch()
        || permit.anchor_core() != assignment.anchor().core_id
        || permit.anchor_generation() != assignment.anchor().generation
        || permit.anchor_core() != grant.target_core_id()
        || permit.anchor_generation() != grant.target_core_generation()
        || permit.identity_generation() != grant.identity_generation()
        || permit.access_epoch() != grant.access_epoch()
        || permit.attach_epoch() != grant.attach_epoch()
        || permit.session_id() != grant.session_id().as_bytes()
    {
        return Err(Error::SessionBindingMismatch);
    }
    let address = V4Address::new(permit.address());
    if clearance.address != address
        || clearance.assignment_id != permit.assignment_id()
        || clearance.assignment_epoch != permit.assignment_epoch()
        || clearance.anchor_generation != permit.anchor_generation()
        || clearance.ended_permit_seq != Some(permit.permit_seq())
        || clearance.ended_session_id != Some(permit.session_id())
    {
        return Err(Error::StaleClearance);
    }
    let expectation = PermitExpectation {
        address,
        assignment_id: permit.assignment_id(),
        assignment_epoch: permit.assignment_epoch(),
        anchor_generation: permit.anchor_generation(),
        permit_seq: permit.permit_seq(),
        session_id: permit.session_id(),
    };
    let facts = AttachmentFacts {
        net_id: permit.net_id(),
        session_id: permit.session_id(),
        subject: permit.subject_hash(),
        identity_generation: permit.identity_generation(),
        access_epoch: permit.access_epoch(),
        attach_epoch: permit.attach_epoch(),
        target_core_id: permit.anchor_core(),
        target_core_generation: permit.anchor_generation(),
        instance_id: None,
    };
    let mut ledger = StaticPermitLedger::new(permit.net_id())?;
    ledger.register_assignment(&assignment.to_ledger_assignment())?;
    ledger.acquire(&facts, &permit.to_ledger_request(None))?;
    ledger.release(&expectation, end_evidence)?;
    ledger.clear_for_reuse(clearance)?;
    Ok(ledger)
}
