use std::num::{NonZeroU8, NonZeroU16, NonZeroU64};

use boreas_proto::v4::open::{StreamOpen, StreamOpenFields};

use super::*;
use crate::{
    v4_admission::{
        AddressEpoch, AddressMode, AddressProof, AddressRef, AdmissionError, AdmissionGuard,
        AttachEpoch, AttachmentReceipt, AuthEpoch, CapabilitySet, Class, MonoTime, RelayGrant,
        VerifiedChannel,
    },
    v4_credit::Lane,
    v4_stream::StreamId,
};

const TARGET: u16 = 0x0102;

fn t(millis: u64) -> MonoTime {
    MonoTime::from_millis(millis)
}

fn sid(raw: u32) -> StreamId {
    StreamId::from_wire(raw).unwrap()
}

fn auth(raw: u64) -> AuthEpoch {
    AuthEpoch::from_raw(raw).unwrap()
}

fn attach_epoch(raw: u64) -> AttachEpoch {
    AttachEpoch::from_raw(raw).unwrap()
}

fn address_epoch(raw: u64) -> AddressEpoch {
    AddressEpoch::from_raw(raw).unwrap()
}

fn nz(raw: u64) -> NonZeroU64 {
    NonZeroU64::new(raw).unwrap()
}

fn caps(bits: u32) -> CapabilitySet {
    CapabilitySet::from_bits(bits).unwrap()
}

fn edge_caps() -> CapabilitySet {
    caps(
        CapabilitySet::ATTACH.bits()
            | CapabilitySet::ADDRESS.bits()
            | CapabilitySet::BUSINESS.bits(),
    )
}

fn core_caps() -> CapabilitySet {
    caps(CapabilitySet::CONTROL.bits() | CapabilitySet::REVOKE.bits() | CapabilitySet::RELAY.bits())
}

fn device_class() -> Class {
    Class::Device {
        node_id: NonZeroU16::new(7).unwrap(),
        generation: nz(3),
    }
}

fn core_class() -> Class {
    Class::Core {
        core_id: NonZeroU8::new(2).unwrap(),
        generation: nz(5),
    }
}

fn address_bytes(tag: u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[15] = tag;
    bytes
}

fn reference(tag: u8) -> AddressRef {
    AddressRef::from_bytes(address_bytes(tag)).unwrap()
}

/// The IPv4 every helper proof covers. `address_ref` is an opaque handle, so
/// the exact address is deliberately unrelated to the reference tag.
const EDGE_ADDRESS: [u8; 4] = [10, 1, 0, 2];

fn key(tag: u8) -> [u8; 16] {
    [tag; 16]
}

fn target() -> LocalCoreTarget {
    LocalCoreTarget::from_verified(TARGET).unwrap()
}

// Test-only reduction of the real verifier seam. `from_verified_access` is the
// crate-internal adapter constructor that production callers use after
// authentication; there is no peer-visible or alternate constructor.
fn verified_channel(class: Class, granted: CapabilitySet, expires: u64) -> VerifiedChannel {
    VerifiedChannel::from_verified_access(class, auth(1), granted, t(expires)).unwrap()
}

fn policy(class: Class, granted: CapabilitySet, expires: u64) -> SessionPolicy {
    SessionPolicy::new(
        AdmissionGuard::new(verified_channel(class, granted, expires)),
        target(),
    )
}

fn device_policy() -> SessionPolicy {
    policy(device_class(), edge_caps(), 10_000)
}

fn core_policy() -> SessionPolicy {
    policy(core_class(), core_caps(), 10_000)
}

fn enrollment_policy() -> SessionPolicy {
    policy(Class::EnrollmentOnly, CapabilitySet::ENROLL, 10_000)
}

fn receipt(epoch: u64, until: u64) -> AttachmentReceipt {
    AttachmentReceipt {
        auth_epoch: auth(1),
        attach_epoch: attach_epoch(epoch),
        valid_until: t(until),
    }
}

fn static_proof(attach_raw: u64, address_ref: AddressRef, until: u64) -> AddressProof {
    AddressProof {
        mode: AddressMode::Static,
        auth_epoch: auth(1),
        attach_epoch: attach_epoch(attach_raw),
        epoch: address_epoch(1),
        address_ref,
        valid_until: t(until),
        address: EDGE_ADDRESS,
    }
}

fn relay(until: u64) -> RelayGrant {
    RelayGrant {
        auth_epoch: auth(1),
        policy_epoch: nz(9),
        valid_until: t(until),
    }
}

fn attached_edge_policy() -> SessionPolicy {
    let mut policy = device_policy();
    policy
        .guard_mut()
        .install_attachment(receipt(1, 5_000), t(10))
        .unwrap();
    policy
        .guard_mut()
        .install_address(static_proof(1, reference(7), 5_000), t(11))
        .unwrap();
    policy
}

fn open_full(
    class: u8,
    target_core: u16,
    epoch: u64,
    capability: u32,
    address_ref: [u8; 16],
    request_id: u64,
    idempotency_key: [u8; 16],
) -> StreamOpen {
    StreamOpen::new(StreamOpenFields {
        class,
        request_id,
        auth_epoch: epoch,
        target_core,
        capability,
        address_ref,
        idempotency_key,
    })
}

fn open_lane(lane: Lane, capability: CapabilitySet) -> StreamOpen {
    open_full(
        lane.code(),
        TARGET,
        1,
        capability.bits(),
        [0; 16],
        1,
        key(1),
    )
}

fn public_open() -> StreamOpen {
    open_lane(Lane::Public, CapabilitySet::NONE)
}

fn event_open() -> StreamOpen {
    open_lane(Lane::Event, CapabilitySet::NONE)
}

#[test]
fn target_core_must_be_this_machine_and_the_epoch_must_be_nonzero_and_exact() {
    let mut policy = device_policy();
    let id = sid(2);

    // The same low byte in another network numbering, another core in the same
    // network, and the reserved zero value.
    for target_core in [0x0202, 0x0103, 0] {
        let wrong = open_full(Lane::Public.code(), target_core, 1, 0, [0; 16], 0, [0; 16]);
        assert_eq!(
            policy.admit_open(id, wrong, t(10)),
            Err(PolicyError::TargetMismatch),
            "target {target_core:#06x}"
        );
    }

    let zero_epoch = open_full(Lane::Public.code(), TARGET, 0, 0, [0; 16], 0, [0; 16]);
    assert_eq!(
        policy.admit_open(id, zero_epoch, t(10)),
        Err(PolicyError::ZeroEpoch)
    );

    let stale_epoch = open_full(Lane::Public.code(), TARGET, 2, 0, [0; 16], 0, [0; 16]);
    assert_eq!(
        policy.admit_open(id, stale_epoch, t(10)),
        Err(PolicyError::EpochChanged)
    );

    let permit = policy.admit_open(id, public_open(), t(10)).unwrap();
    policy.observe_commit(permit, t(10)).unwrap();
    assert!(policy.contains(id));
    assert_eq!(
        LocalCoreTarget::from_verified(0),
        None,
        "zero is not a core target"
    );
}

#[test]
fn class_lane_capability_and_address_rules_come_from_the_admission_guard() {
    let device = device_policy();
    let id = sid(2);

    let unknown_class = open_full(9, TARGET, 1, 0, [0; 16], 0, [0; 16]);
    assert_eq!(
        device.admit_open(id, unknown_class, t(10)),
        Err(PolicyError::UnsupportedClass)
    );

    let unknown_capability = open_full(
        Lane::Public.code(),
        TARGET,
        1,
        0b1000_0000,
        [0; 16],
        0,
        [0; 16],
    );
    assert_eq!(
        device.admit_open(id, unknown_capability, t(10)),
        Err(PolicyError::Admission(AdmissionError::UnknownCapability))
    );

    // PUBLIC needs exactly no capability; a granted bit is still a mismatch.
    let mismatched = open_full(
        Lane::Public.code(),
        TARGET,
        1,
        CapabilitySet::ATTACH.bits(),
        [0; 16],
        0,
        [0; 16],
    );
    assert_eq!(
        device.admit_open(id, mismatched, t(10)),
        Err(PolicyError::Admission(AdmissionError::CapabilityMismatch))
    );
    let limited = policy(device_class(), CapabilitySet::ATTACH, 10_000);
    assert_eq!(
        limited.admit_open(id, open_lane(Lane::Address, CapabilitySet::ADDRESS), t(10)),
        Err(PolicyError::Admission(AdmissionError::CapabilityDenied))
    );

    // A core is never eligible for ATTACH; an edge is never eligible for
    // CONTROL. Both are role facts enforced by admission, not by the mux.
    let core = core_policy();
    let core_attach = open_full(
        Lane::Attach.code(),
        TARGET,
        1,
        CapabilitySet::ATTACH.bits(),
        [0; 16],
        1,
        key(1),
    );
    assert_eq!(
        core.admit_open(id, core_attach, t(10)),
        Err(PolicyError::Admission(AdmissionError::LaneNotAllowed))
    );
    let device_control = open_full(
        Lane::Control.code(),
        TARGET,
        1,
        CapabilitySet::CONTROL.bits(),
        [0; 16],
        0,
        [0; 16],
    );
    assert_eq!(
        device.admit_open(id, device_control, t(10)),
        Err(PolicyError::Admission(AdmissionError::LaneNotAllowed))
    );

    // A non-zero reference on a lane where it cannot apply is refused, never
    // silently ignored.
    let public_ref = open_full(
        Lane::Public.code(),
        TARGET,
        1,
        0,
        address_bytes(7),
        0,
        [0; 16],
    );
    assert_eq!(
        device.admit_open(id, public_ref, t(10)),
        Err(PolicyError::Admission(AdmissionError::AddressNotApplicable))
    );

    // Edge BUSINESS requires a current attachment and address proof.
    let business = open_full(
        Lane::Business.code(),
        TARGET,
        1,
        CapabilitySet::BUSINESS.bits(),
        address_bytes(7),
        0,
        [0; 16],
    );
    assert_eq!(
        device.admit_open(id, business, t(10)),
        Err(PolicyError::Admission(AdmissionError::AttachmentRequired))
    );

    // Core BUSINESS is relay-only and has no address reference.
    let relayed = open_full(
        Lane::Business.code(),
        TARGET,
        1,
        CapabilitySet::RELAY.bits(),
        [0; 16],
        0,
        [0; 16],
    );
    assert_eq!(
        core.admit_open(id, relayed, t(10)),
        Err(PolicyError::Admission(AdmissionError::RelayRequired))
    );
    let mut core = core_policy();
    core.guard_mut().install_relay(relay(5_000), t(10)).unwrap();
    assert!(core.admit_open(id, relayed, t(10)).is_ok());
}

#[test]
fn attachment_and_address_evidence_are_rechecked_not_frozen() {
    let mut policy = device_policy();
    let id = sid(2);
    let address_open = open_lane(Lane::Address, CapabilitySet::ADDRESS);
    assert_eq!(
        policy.admit_open(id, address_open, t(10)),
        Err(PolicyError::Admission(AdmissionError::AttachmentRequired))
    );

    policy
        .guard_mut()
        .install_attachment(receipt(1, 2_000), t(10))
        .unwrap();
    let permit = policy.admit_open(id, address_open, t(11)).unwrap();
    policy.observe_commit(permit, t(11)).unwrap();
    assert_eq!(policy.recheck_data(id, t(1_999)), Ok(Lane::Address));
    assert_eq!(
        policy.recheck_data(id, t(2_000)),
        Err(PolicyError::Admission(AdmissionError::AttachmentRequired))
    );

    let mut attached = attached_edge_policy();
    let business = open_full(
        Lane::Business.code(),
        TARGET,
        1,
        CapabilitySet::BUSINESS.bits(),
        address_bytes(7),
        0,
        [0; 16],
    );
    let permit = attached.admit_open(sid(4), business, t(12)).unwrap();
    attached.observe_commit(permit, t(12)).unwrap();
    assert_eq!(attached.recheck_data(sid(4), t(12)), Ok(Lane::Business));

    let wrong_address = open_full(
        Lane::Business.code(),
        TARGET,
        1,
        CapabilitySet::BUSINESS.bits(),
        address_bytes(8),
        0,
        [0; 16],
    );
    assert_eq!(
        attached.admit_open(sid(6), wrong_address, t(12)),
        Err(PolicyError::Admission(AdmissionError::AddressMismatch))
    );

    // A new attachment retires the old address proof; the stored request is not
    // silently re-bound to the new attachment.
    attached
        .guard_mut()
        .install_attachment(receipt(2, 6_000), t(13))
        .unwrap();
    assert_eq!(
        attached.recheck_data(sid(4), t(13)),
        Err(PolicyError::Admission(AdmissionError::AddressRequired))
    );
}

#[test]
fn transaction_ids_are_required_only_for_transaction_lanes() {
    let mut device = device_policy();
    // PUBLIC and EVENT may carry zero ids.
    let public_zero = open_full(Lane::Public.code(), TARGET, 1, 0, [0; 16], 0, [0; 16]);
    let permit = device.admit_open(sid(2), public_zero, t(10)).unwrap();
    device.observe_commit(permit, t(10)).unwrap();
    let event_zero = open_full(Lane::Event.code(), TARGET, 1, 0, [0; 16], 0, [0; 16]);
    assert!(device.admit_open(sid(4), event_zero, t(10)).is_ok());

    let attach = open_full(
        Lane::Attach.code(),
        TARGET,
        1,
        CapabilitySet::ATTACH.bits(),
        [0; 16],
        0,
        key(1),
    );
    assert_eq!(
        device.admit_open(sid(6), attach, t(10)),
        Err(PolicyError::RequestIdRequired)
    );
    let attach_without_key = open_full(
        Lane::Attach.code(),
        TARGET,
        1,
        CapabilitySet::ATTACH.bits(),
        [0; 16],
        1,
        [0; 16],
    );
    assert_eq!(
        device.admit_open(sid(6), attach_without_key, t(10)),
        Err(PolicyError::IdempotencyKeyRequired)
    );

    // The id check runs before admission, so a missing attachment is not
    // reported when the request id is also missing.
    let address_without_id = open_full(
        Lane::Address.code(),
        TARGET,
        1,
        CapabilitySet::ADDRESS.bits(),
        [0; 16],
        0,
        key(1),
    );
    assert_eq!(
        device.admit_open(sid(8), address_without_id, t(10)),
        Err(PolicyError::RequestIdRequired)
    );

    let core = core_policy();
    let revoke_without_key = open_full(
        Lane::Revoke.code(),
        TARGET,
        1,
        CapabilitySet::REVOKE.bits(),
        [0; 16],
        1,
        [0; 16],
    );
    assert_eq!(
        core.admit_open(sid(2), revoke_without_key, t(10)),
        Err(PolicyError::IdempotencyKeyRequired)
    );
    // CONTROL with zero ids stays legal: only the contract-named transaction
    // lanes are constrained.
    let control_zero = open_full(
        Lane::Control.code(),
        TARGET,
        1,
        CapabilitySet::CONTROL.bits(),
        [0; 16],
        0,
        [0; 16],
    );
    assert!(core.admit_open(sid(4), control_zero, t(10)).is_ok());

    let enrollment = enrollment_policy();
    let enroll_without_id = open_full(
        Lane::Enroll.code(),
        TARGET,
        1,
        CapabilitySet::ENROLL.bits(),
        [0; 16],
        0,
        key(1),
    );
    assert_eq!(
        enrollment.admit_open(sid(2), enroll_without_id, t(10)),
        Err(PolicyError::RequestIdRequired)
    );
}

#[test]
fn accessors_report_the_verified_target_guard_and_active_ids() {
    let mut policy = device_policy();
    assert_eq!(policy.local_target().node_id(), TARGET);
    assert_eq!(policy.local_target(), target());
    assert_eq!(policy.guard().auth_epoch(), auth(1));
    assert!(policy.is_empty());
    assert_eq!(policy.active_ids().count(), 0);

    // Commit in the opposite order to prove `active_ids` is identifier order,
    // not insertion order.
    for raw in [4u32, 2] {
        let id = sid(raw);
        let permit = policy.admit_open(id, public_open(), t(10)).unwrap();
        policy.observe_commit(permit, t(10)).unwrap();
    }
    assert!(!policy.is_empty());
    assert_eq!(policy.active_len(), 2);
    assert_eq!(policy.active_ids().collect::<Vec<_>>(), vec![
        sid(2),
        sid(4)
    ]);
}

#[test]
fn permits_are_tentative_and_commit_never_replaces_an_active_request() {
    let mut policy = device_policy();
    let id = sid(2);
    let permit = policy.admit_open(id, public_open(), t(10)).unwrap();
    assert_eq!(permit.id(), id);
    assert_eq!(permit.lane(), Lane::Public);
    assert_eq!(policy.active_len(), 0);
    assert!(!policy.contains(id));
    assert_eq!(
        policy.recheck_data(id, t(10)),
        Err(PolicyError::UnknownStream)
    );

    policy.observe_commit(permit, t(10)).unwrap();
    assert_eq!(policy.active_len(), 1);
    assert_eq!(policy.requested(id).unwrap().lane, Lane::Public);

    // A second permission for the same id carries another lane; it cannot
    // replace the stored request or its requested capability.
    let replacement = policy.admit_open(id, event_open(), t(10)).unwrap();
    assert_eq!(replacement.lane(), Lane::Event);
    assert_eq!(
        policy.observe_commit(replacement, t(10)),
        Err(PolicyError::AlreadyTracked)
    );
    assert_eq!(policy.requested(id).unwrap().lane, Lane::Public);
    assert_eq!(policy.recheck_data(id, t(10)), Ok(Lane::Public));

    // A mux refusal is just a dropped permit: the policy ledger never saw it.
    {
        let _refused = policy.admit_open(sid(4), event_open(), t(10)).unwrap();
    }
    assert!(!policy.contains(sid(4)));
    assert_eq!(policy.active_len(), 1);

    // A permit bound to another policy's local target cannot be committed here.
    let elsewhere = SessionPolicy::new(
        AdmissionGuard::new(verified_channel(device_class(), edge_caps(), 10_000)),
        LocalCoreTarget::from_verified(0x0304).unwrap(),
    );
    let foreign = elsewhere
        .admit_open(
            sid(8),
            open_full(Lane::Public.code(), 0x0304, 1, 0, [0; 16], 0, [0; 16]),
            t(10),
        )
        .unwrap();
    assert_eq!(
        policy.observe_commit(foreign, t(10)),
        Err(PolicyError::TargetMismatch)
    );
    assert!(!policy.contains(sid(8)));
}

#[test]
fn double_admission_is_ordered_by_commit_and_reports_duplicates_first() {
    let mut policy = device_policy();
    let id = sid(2);
    let first = policy.admit_open(id, public_open(), t(10)).unwrap();
    let second = policy.admit_open(id, event_open(), t(10)).unwrap();
    let other = policy.admit_open(sid(4), event_open(), t(10)).unwrap();

    // Permits reserve nothing, so independent identifiers may commit in any
    // order. Only one request can ever be installed for one identifier.
    policy.observe_commit(other, t(10)).unwrap();
    policy.observe_commit(first, t(10)).unwrap();
    assert_eq!(policy.active_len(), 2);
    assert_eq!(policy.requested(id).unwrap().lane, Lane::Public);

    // The duplicate check precedes the commit-time policy recheck: an already
    // tracked id is `AlreadyTracked`, not a second admission verdict.
    policy.guard_mut().revoke(t(11));
    assert_eq!(
        policy.observe_commit(second, t(11)),
        Err(PolicyError::AlreadyTracked)
    );
    // Dispatch still fails closed on the revocation.
    assert_eq!(
        policy.recheck_data(id, t(11)),
        Err(PolicyError::Admission(AdmissionError::Revoked))
    );
}

#[test]
fn authorization_queued_before_revoke_fence_or_expiry_cannot_commit() {
    let mut revoked = device_policy();
    let permit = revoked.admit_open(sid(2), public_open(), t(999)).unwrap();
    revoked.guard_mut().revoke(t(1_000));
    assert_eq!(
        revoked.observe_commit(permit, t(1_000)),
        Err(PolicyError::Admission(AdmissionError::Revoked))
    );
    assert!(!revoked.contains(sid(2)));

    let mut fenced = device_policy();
    let permit = fenced.admit_open(sid(4), event_open(), t(10)).unwrap();
    fenced.guard_mut().fence(t(11));
    assert_eq!(
        fenced.observe_commit(permit, t(11)),
        Err(PolicyError::Admission(AdmissionError::Fenced))
    );
    assert!(!fenced.contains(sid(4)));

    let mut expiring = SessionPolicy::new(
        AdmissionGuard::new(verified_channel(device_class(), edge_caps(), 1_000)),
        target(),
    );
    let permit = expiring.admit_open(sid(6), public_open(), t(999)).unwrap();
    assert_eq!(
        expiring.observe_commit(permit, t(1_000)),
        Err(PolicyError::Admission(AdmissionError::Expired))
    );
    assert!(!expiring.contains(sid(6)));
}

#[test]
fn every_data_dispatch_sees_revocation_expiry_and_stale_evidence() {
    let mut revoked = device_policy();
    let id = sid(2);
    let permit = revoked.admit_open(id, public_open(), t(10)).unwrap();
    revoked.observe_commit(permit, t(10)).unwrap();
    assert_eq!(revoked.recheck_data(id, t(10)), Ok(Lane::Public));
    revoked.guard_mut().revoke(t(11));
    assert_eq!(
        revoked.recheck_data(id, t(11)),
        Err(PolicyError::Admission(AdmissionError::Revoked))
    );

    let mut expired = SessionPolicy::new(
        AdmissionGuard::new(verified_channel(device_class(), edge_caps(), 1_000)),
        target(),
    );
    let permit = expired.admit_open(sid(4), event_open(), t(999)).unwrap();
    expired.observe_commit(permit, t(999)).unwrap();
    assert_eq!(expired.recheck_data(sid(4), t(999)), Ok(Lane::Event));
    assert_eq!(
        expired.recheck_data(sid(4), t(1_000)),
        Err(PolicyError::Admission(AdmissionError::Expired))
    );

    // A stale attachment/address binding is visible at data dispatch even
    // though the stored request itself never changed.
    let mut attached = attached_edge_policy();
    let business = open_full(
        Lane::Business.code(),
        TARGET,
        1,
        CapabilitySet::BUSINESS.bits(),
        address_bytes(7),
        0,
        [0; 16],
    );
    let permit = attached.admit_open(sid(6), business, t(12)).unwrap();
    attached.observe_commit(permit, t(12)).unwrap();
    assert_eq!(attached.recheck_data(sid(6), t(12)), Ok(Lane::Business));
    attached
        .guard_mut()
        .install_attachment(receipt(2, 6_000), t(13))
        .unwrap();
    assert_eq!(
        attached.recheck_data(sid(6), t(13)),
        Err(PolicyError::Admission(AdmissionError::AddressRequired))
    );
}

#[test]
fn close_and_reset_drop_state_idempotently() {
    let mut policy = device_policy();
    let id = sid(2);
    let permit = policy.admit_open(id, public_open(), t(10)).unwrap();
    policy.observe_commit(permit, t(10)).unwrap();
    assert!(policy.contains(id));
    assert!(policy.on_close(id));
    assert!(!policy.on_close(id));
    assert_eq!(policy.active_len(), 0);
    assert_eq!(
        policy.recheck_data(id, t(10)),
        Err(PolicyError::UnknownStream)
    );

    let other = sid(4);
    let permit = policy.admit_open(other, event_open(), t(10)).unwrap();
    policy.observe_commit(permit, t(10)).unwrap();
    assert!(policy.on_reset(other));
    assert!(!policy.on_reset(other));
    assert!(!policy.contains(other));
    assert_eq!(
        policy.recheck_data(other, t(10)),
        Err(PolicyError::UnknownStream)
    );
}

#[test]
fn the_request_ledger_is_bounded_to_sixty_four_entries() {
    assert_eq!(MAX_TRACKED_STREAMS, 64);
    let mut policy = device_policy();
    for index in 0..MAX_TRACKED_STREAMS {
        let raw = u32::try_from(index).unwrap();
        let id = sid(2 * (raw + 1));
        let permit = policy.admit_open(id, public_open(), t(10)).unwrap();
        policy.observe_commit(permit, t(10)).unwrap();
    }
    assert_eq!(policy.active_len(), MAX_TRACKED_STREAMS);

    let extra = sid(2 * (u32::try_from(MAX_TRACKED_STREAMS).unwrap() + 1));
    let permit = policy.admit_open(extra, public_open(), t(10)).unwrap();
    assert_eq!(
        policy.observe_commit(permit, t(10)),
        Err(PolicyError::LedgerFull)
    );
    assert!(!policy.contains(extra));

    // Closing one stream frees exactly one slot; no active entry was evicted.
    assert!(policy.on_close(sid(2)));
    let permit = policy.admit_open(extra, public_open(), t(10)).unwrap();
    assert_eq!(policy.observe_commit(permit, t(10)), Ok(()));
    assert_eq!(policy.active_len(), MAX_TRACKED_STREAMS);
}
