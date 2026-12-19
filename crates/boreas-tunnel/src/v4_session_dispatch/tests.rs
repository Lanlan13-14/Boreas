use std::num::{NonZeroU16, NonZeroU64};

use boreas_proto::v4::{
    FrameHeader, FrameKind,
    fixed::GoAway,
    lane_credit::ConnCredit,
    open::{StreamOpen, StreamOpenFields},
};

use super::*;
use crate::{
    v4_admission::{
        AddressEpoch, AddressMode, AddressProof, AddressRef, AdmissionError, AdmissionGuard,
        AttachEpoch, AttachmentReceipt, AuthEpoch, CapabilitySet, Class, MonoTime, VerifiedChannel,
    },
    v4_credit::Lane,
    v4_mux_driver::{DataNotice, DriverEvent, MuxDriver},
    v4_session_policy::{LocalCoreTarget, PolicyError, SessionPolicy},
    v4_stream::{
        FinOutcome, GoawayEffect, LocalClose, PeerOpen, Refusal, ResetOutcome, Role, StreamId,
    },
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

fn device_class() -> Class {
    Class::Device {
        node_id: NonZeroU16::new(7).unwrap(),
        generation: nz(3),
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

// Test-only reduction of the real verifier seam: `from_verified_access` is the
// crate-internal adapter constructor used after authentication.
fn verified_channel(class: Class, granted: CapabilitySet, expires: u64) -> VerifiedChannel {
    VerifiedChannel::from_verified_access(class, auth(1), granted, t(expires)).unwrap()
}

fn guard(class: Class, granted: CapabilitySet, expires: u64) -> AdmissionGuard {
    AdmissionGuard::new(verified_channel(class, granted, expires))
}

fn device_dispatch(max_concurrent: u8) -> SessionDispatch {
    SessionDispatch::new(
        Role::Initiator,
        max_concurrent,
        guard(device_class(), edge_caps(), 10_000),
        target(),
    )
    .unwrap()
}

fn attached_edge_dispatch() -> SessionDispatch {
    let mut guard = guard(device_class(), edge_caps(), 10_000);
    guard.install_attachment(receipt(1, 5_000), t(10)).unwrap();
    guard
        .install_address(static_proof(1, reference(7), 5_000), t(11))
        .unwrap();
    SessionDispatch::new(Role::Initiator, 4, guard, target()).unwrap()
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

fn open_body(
    lane: Lane,
    target_core: u16,
    epoch: u64,
    capability: u32,
    address_ref: [u8; 16],
    request_id: u64,
    idempotency_key: [u8; 16],
) -> StreamOpen {
    StreamOpen::new(StreamOpenFields {
        class: lane.code(),
        request_id,
        auth_epoch: epoch,
        target_core,
        capability,
        address_ref,
        idempotency_key,
    })
}

fn device_open(lane: Lane, capability: CapabilitySet) -> StreamOpen {
    open_body(lane, TARGET, 1, capability.bits(), [0; 16], 1, key(1))
}

fn public_open() -> StreamOpen {
    device_open(Lane::Public, CapabilitySet::NONE)
}

fn event_open() -> StreamOpen {
    device_open(Lane::Event, CapabilitySet::NONE)
}

fn business_open() -> StreamOpen {
    open_body(
        Lane::Business,
        TARGET,
        1,
        CapabilitySet::BUSINESS.bits(),
        address_bytes(7),
        0,
        [0; 16],
    )
}

fn frame_bytes(kind: FrameKind, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap();
    let header = FrameHeader::new(kind, stream_id, length).unwrap();
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn open_bytes(id: u32, body: StreamOpen) -> Vec<u8> {
    let payload = body.encode();
    frame_bytes(FrameKind::StreamOpen, id, &payload)
}

fn data_bytes(id: u32, payload: &[u8]) -> Vec<u8> {
    frame_bytes(FrameKind::StreamData, id, payload)
}

fn fin_bytes(id: u32) -> Vec<u8> {
    frame_bytes(FrameKind::StreamFin, id, &[])
}

fn rst_bytes(id: u32, code: u16) -> Vec<u8> {
    frame_bytes(FrameKind::StreamRst, id, &code.to_be_bytes())
}

fn goaway_bytes(last: u32, code: u16) -> Vec<u8> {
    let payload = GoAway::new(last, code, 0, 0).unwrap().encode();
    frame_bytes(FrameKind::GoAway, 0, &payload)
}

fn conn_credit_bytes(lane: u8, released_total: u64) -> Vec<u8> {
    let mut payload = [0u8; 12];
    payload[0] = lane;
    payload[4..].copy_from_slice(&released_total.to_be_bytes());
    frame_bytes(FrameKind::ConnCredit, 0, &payload)
}

fn push_ok(dispatch: &mut SessionDispatch, bytes: &[u8], now: MonoTime) -> DispatchStep {
    dispatch.push(bytes, now).expect("push should succeed")
}

fn expect_accepted(step: DispatchStep) -> (StreamId, Lane) {
    match step.into_event() {
        Some(DispatchEvent::OpenAccepted { id, lane }) => (id, lane),
        other => panic!("expected accepted open, got {other:?}"),
    }
}

fn expect_rejected(step: DispatchStep) -> (StreamId, PolicyError) {
    match step.into_event() {
        Some(DispatchEvent::OpenRejected { id, error }) => (id, error),
        other => panic!("expected rejected open, got {other:?}"),
    }
}

fn expect_refused(step: DispatchStep) -> (StreamId, Refusal) {
    match step.into_event() {
        Some(DispatchEvent::OpenRefused { id, refusal }) => (id, refusal),
        other => panic!("expected refused open, got {other:?}"),
    }
}

fn expect_data(step: DispatchStep) -> DataNotice {
    match step.into_event() {
        Some(DispatchEvent::Data(data)) => data,
        other => panic!("expected released data, got {other:?}"),
    }
}

fn expect_data_rejected(step: DispatchStep) -> (StreamId, Lane, u32, PolicyError) {
    match step.into_event() {
        Some(DispatchEvent::DataRejected {
            id,
            lane,
            bytes,
            error,
        }) => (id, lane, bytes, error),
        other => panic!("expected rejected data, got {other:?}"),
    }
}

fn expect_fin(step: DispatchStep) -> (StreamId, FinOutcome) {
    match step.into_event() {
        Some(DispatchEvent::Fin { id, outcome }) => (id, outcome),
        other => panic!("expected fin, got {other:?}"),
    }
}

fn expect_reset(step: DispatchStep) -> (StreamId, u16, ResetOutcome) {
    match step.into_event() {
        Some(DispatchEvent::Reset { id, code, outcome }) => (id, code, outcome),
        other => panic!("expected reset, got {other:?}"),
    }
}

fn expect_goaway(step: DispatchStep) -> (GoAway, GoawayEffect) {
    match step.into_event() {
        Some(DispatchEvent::GoAway { notice, effect }) => (notice, effect),
        other => panic!("expected goaway, got {other:?}"),
    }
}

fn expect_credit(step: DispatchStep) -> ConnCredit {
    match step.into_event() {
        Some(DispatchEvent::ConnCredit(credit)) => credit,
        other => panic!("expected conn credit, got {other:?}"),
    }
}

#[test]
fn accepted_open_commits_only_after_mux_acceptance_and_releases_data() {
    let mut dispatch = device_dispatch(4);
    let id = sid(2);

    let step = push_ok(&mut dispatch, &open_bytes(2, public_open()), t(10));
    let (accepted, lane) = expect_accepted(step);
    assert_eq!(accepted, id);
    assert_eq!(lane, Lane::Public);
    assert_eq!(dispatch.active_streams(), 1);
    assert_eq!(dispatch.pending_id(), None);
    assert_eq!(dispatch.last_accepted_peer_id(), 2);
    assert!(dispatch.policy().contains(id));
    assert_eq!(dispatch.policy().active_len(), 1);
    assert_eq!(dispatch.policy().requested(id).unwrap().lane, Lane::Public);
    let request = dispatch.policy().requested(id).unwrap();
    assert_eq!(request.auth_epoch, auth(1));
    assert_eq!(request.capability, CapabilitySet::NONE);
    assert_eq!(request.address_ref, None);

    let data = expect_data(push_ok(&mut dispatch, &data_bytes(2, b"abc"), t(10)));
    assert_eq!(data.id(), id);
    assert_eq!(data.class(), Lane::Public);
    assert_eq!(data.bytes(), 3);
    assert_eq!(data.payload(), &b"abc"[..]);

    let (fin_id, outcome) = expect_fin(push_ok(&mut dispatch, &fin_bytes(2), t(10)));
    assert_eq!(fin_id, id);
    assert_eq!(outcome, FinOutcome::HalfClosedRemote);
    // A half-close still allows inbound data, so the request is kept.
    assert!(dispatch.policy().contains(id));
    assert_eq!(dispatch.fin_local(id), Some(LocalClose::Closed));
    assert!(!dispatch.policy().contains(id));
    assert_eq!(dispatch.active_streams(), 0);

    // A repeated terminal FIN is ignored and cannot resurrect state.
    let (fin_id, outcome) = expect_fin(push_ok(&mut dispatch, &fin_bytes(2), t(10)));
    assert_eq!(fin_id, id);
    assert_eq!(outcome, FinOutcome::Ignored);
    assert!(!dispatch.policy().contains(id));
}

#[test]
fn policy_rejection_spends_the_identifier_without_creating_a_stream() {
    let mut dispatch = device_dispatch(4);
    let bad = open_body(Lane::Public, 0x0202, 1, 0, [0; 16], 0, [0; 16]);

    let (id, error) = expect_rejected(push_ok(&mut dispatch, &open_bytes(2, bad), t(10)));
    assert_eq!(id, sid(2));
    assert_eq!(error, PolicyError::TargetMismatch);
    assert_eq!(dispatch.active_streams(), 0);
    assert_eq!(dispatch.policy().active_len(), 0);
    assert_eq!(dispatch.pending_id(), None);
    assert_eq!(dispatch.next_peer_id(), Some(sid(4)));
    assert_eq!(dispatch.last_accepted_peer_id(), 0);

    // The refusal spent ID 2, so the next sequential ID is still accepted.
    let (id, lane) = expect_accepted(push_ok(&mut dispatch, &open_bytes(4, public_open()), t(10)));
    assert_eq!(id, sid(4));
    assert_eq!(lane, Lane::Public);
    assert!(dispatch.policy().contains(sid(4)));
}

#[test]
fn concurrency_refusal_spends_the_identifier_without_committing_the_permit() {
    let mut dispatch = device_dispatch(1);
    expect_accepted(push_ok(&mut dispatch, &open_bytes(2, public_open()), t(10)));
    assert_eq!(dispatch.active_streams(), 1);
    assert_eq!(dispatch.policy().active_len(), 1);

    let (id, refusal) = expect_refused(push_ok(&mut dispatch, &open_bytes(4, event_open()), t(10)));
    assert_eq!(id, sid(4));
    assert_eq!(refusal, Refusal::ConcurrencyLimit);
    assert_eq!(dispatch.active_streams(), 1);
    assert_eq!(dispatch.policy().active_len(), 1);
    assert!(!dispatch.policy().contains(sid(4)));
    assert_eq!(dispatch.next_peer_id(), Some(sid(6)));

    // Freeing the slot does not make the spent identifier reusable.
    assert_eq!(dispatch.reset_local(sid(2)), Some(Lane::Public));
    assert_eq!(dispatch.active_streams(), 0);
    assert!(!dispatch.policy().contains(sid(2)));
    expect_accepted(push_ok(&mut dispatch, &open_bytes(6, event_open()), t(10)));
}

#[test]
fn peer_draining_refuses_in_flight_opens_without_commit() {
    let mut dispatch = device_dispatch(4);
    expect_accepted(push_ok(&mut dispatch, &open_bytes(2, public_open()), t(10)));

    let (notice, effect) = expect_goaway(push_ok(&mut dispatch, &goaway_bytes(0, 0), t(10)));
    assert_eq!(notice.last_stream_id(), 0);
    assert!(effect.is_empty());
    // GOAWAY does not purge a stream that is already accepted.
    assert_eq!(dispatch.active_streams(), 1);
    assert_eq!(dispatch.policy().active_len(), 1);
    assert!(dispatch.policy().contains(sid(2)));

    let (id, refusal) = expect_refused(push_ok(&mut dispatch, &open_bytes(4, event_open()), t(10)));
    assert_eq!(id, sid(4));
    assert_eq!(refusal, Refusal::Draining);
    assert_eq!(dispatch.policy().active_len(), 1);
    assert!(!dispatch.policy().contains(sid(4)));
    assert_eq!(dispatch.next_peer_id(), Some(sid(6)));
    // The accepted watermark was not advanced by the draining refusal.
    assert_eq!(dispatch.last_accepted_peer_id(), 2);
}

#[test]
fn conn_credit_is_passed_through_without_touching_policy() {
    let mut dispatch = device_dispatch(4);
    let credit = expect_credit(push_ok(
        &mut dispatch,
        &conn_credit_bytes(Lane::Public.code(), 5),
        t(10),
    ));
    assert_eq!(credit.lane().code(), Lane::Public.code());
    assert_eq!(credit.released_total(), 5);
    assert_eq!(dispatch.active_streams(), 0);
    assert_eq!(dispatch.policy().active_len(), 0);
}

#[test]
fn data_is_released_only_while_the_stored_authorization_is_current() {
    let mut dispatch = device_dispatch(4);
    let id = sid(2);
    expect_accepted(push_ok(&mut dispatch, &open_bytes(2, public_open()), t(10)));
    let data = expect_data(push_ok(&mut dispatch, &data_bytes(2, b"ok"), t(10)));
    assert_eq!(data.payload(), &b"ok"[..]);

    dispatch.guard_mut().revoke(t(11));
    let (rejected_id, lane, bytes, error) =
        expect_data_rejected(push_ok(&mut dispatch, &data_bytes(2, b"denied"), t(11)));
    assert_eq!(rejected_id, id);
    assert_eq!(lane, Lane::Public);
    assert_eq!(bytes, 6);
    assert_eq!(error, PolicyError::Admission(AdmissionError::Revoked));
    // The payload was not released; the mux stream remains until the caller
    // resets or the connection closes.
    assert_eq!(dispatch.active_streams(), 1);
    assert_eq!(dispatch.policy().active_len(), 1);
}

#[test]
fn data_recheck_sees_channel_expiry_and_stale_address_evidence() {
    let mut expired = SessionDispatch::new(
        Role::Initiator,
        4,
        guard(device_class(), edge_caps(), 1_000),
        target(),
    )
    .unwrap();
    expect_accepted(push_ok(&mut expired, &open_bytes(2, public_open()), t(999)));
    let (_, _, _, error) =
        expect_data_rejected(push_ok(&mut expired, &data_bytes(2, b"late"), t(1_000)));
    assert_eq!(error, PolicyError::Admission(AdmissionError::Expired));

    let mut attached = attached_edge_dispatch();
    let business = business_open();
    expect_accepted(push_ok(&mut attached, &open_bytes(2, business), t(12)));
    expect_data(push_ok(&mut attached, &data_bytes(2, b"ok"), t(12)));

    // A new attachment retires the old address proof without touching the
    // stored request. Data must stop being released.
    attached
        .guard_mut()
        .install_attachment(receipt(2, 6_000), t(13))
        .unwrap();
    let (_, lane, bytes, error) =
        expect_data_rejected(push_ok(&mut attached, &data_bytes(2, b"stale"), t(13)));
    assert_eq!(lane, Lane::Business);
    assert_eq!(bytes, 5);
    assert_eq!(
        error,
        PolicyError::Admission(AdmissionError::AddressRequired)
    );
}

#[test]
fn post_mux_commit_refusal_purges_and_poisons_instead_of_leaking_a_stream() {
    let mut policy = SessionPolicy::new(guard(device_class(), edge_caps(), 10_000), target());
    let id = sid(2);
    let permit = policy.admit_open(id, public_open(), t(10)).unwrap();
    policy.observe_commit(permit, t(10)).unwrap();
    assert!(policy.contains(id));

    let mux = MuxDriver::new(Role::Initiator, 4).unwrap();
    let mut dispatch = SessionDispatch::from_parts(mux, policy);

    let error = dispatch
        .push(&open_bytes(2, public_open()), t(10))
        .unwrap_err();
    assert_eq!(
        error,
        DispatchError::CommitRefused(PolicyError::AlreadyTracked)
    );
    assert!(error.is_connection_error());
    assert!(dispatch.is_failed());
    assert_eq!(dispatch.active_streams(), 0);
    assert!(!dispatch.policy().contains(id));
    assert_eq!(dispatch.pending_id(), None);

    assert_eq!(
        dispatch
            .push(&open_bytes(4, event_open()), t(10))
            .unwrap_err(),
        DispatchError::Poisoned
    );
}

#[test]
fn data_without_a_committed_policy_request_is_terminal() {
    let mut mux = MuxDriver::new(Role::Initiator, 4).unwrap();
    let step = mux.push(&open_bytes(2, public_open())).unwrap();
    let open = match step.into_event() {
        Some(DriverEvent::Open(open)) => open,
        other => panic!("expected open, got {other:?}"),
    };
    assert_eq!(
        mux.admit_pending(open.id(), Lane::Public),
        Ok(PeerOpen::Accepted {
            id: sid(2),
            class: Lane::Public
        })
    );

    let policy = SessionPolicy::new(guard(device_class(), edge_caps(), 10_000), target());
    let mut dispatch = SessionDispatch::from_parts(mux, policy);
    assert_eq!(
        dispatch.push(&data_bytes(2, b"orphan"), t(10)).unwrap_err(),
        DispatchError::UntrackedStream
    );
    assert!(dispatch.is_failed());
    assert_eq!(dispatch.active_streams(), 0);
}

#[test]
fn data_lane_mismatch_is_terminal_and_purges_both_halves() {
    let mut mux = MuxDriver::new(Role::Initiator, 4).unwrap();
    let step = mux.push(&open_bytes(2, event_open())).unwrap();
    let open = match step.into_event() {
        Some(DriverEvent::Open(open)) => open,
        other => panic!("expected open, got {other:?}"),
    };
    mux.admit_pending(open.id(), Lane::Event).unwrap();

    let mut policy = SessionPolicy::new(guard(device_class(), edge_caps(), 10_000), target());
    let permit = policy.admit_open(sid(2), public_open(), t(10)).unwrap();
    policy.observe_commit(permit, t(10)).unwrap();
    let mut dispatch = SessionDispatch::from_parts(mux, policy);

    assert_eq!(
        dispatch.push(&data_bytes(2, b"wrong"), t(10)).unwrap_err(),
        DispatchError::LaneMismatch
    );
    assert!(dispatch.is_failed());
    assert_eq!(dispatch.active_streams(), 0);
    assert!(!dispatch.policy().contains(sid(2)));
}

#[test]
fn full_close_and_reset_purge_policy_state_idempotently() {
    let mut dispatch = device_dispatch(4);

    expect_accepted(push_ok(&mut dispatch, &open_bytes(2, public_open()), t(10)));
    let (fin_id, outcome) = expect_fin(push_ok(&mut dispatch, &fin_bytes(2), t(10)));
    assert_eq!(fin_id, sid(2));
    assert_eq!(outcome, FinOutcome::HalfClosedRemote);
    assert!(dispatch.policy().contains(sid(2)));
    assert_eq!(dispatch.fin_local(sid(2)), Some(LocalClose::Closed));
    assert!(!dispatch.policy().contains(sid(2)));
    let (fin_id, outcome) = expect_fin(push_ok(&mut dispatch, &fin_bytes(2), t(10)));
    assert_eq!(fin_id, sid(2));
    assert_eq!(outcome, FinOutcome::Ignored);
    assert!(!dispatch.policy().contains(sid(2)));

    expect_accepted(push_ok(&mut dispatch, &open_bytes(4, event_open()), t(10)));
    let (reset_id, code, outcome) = expect_reset(push_ok(&mut dispatch, &rst_bytes(4, 7), t(10)));
    assert_eq!(reset_id, sid(4));
    assert_eq!(code, 7);
    assert_eq!(outcome, ResetOutcome::Applied { class: Lane::Event });
    assert!(!dispatch.policy().contains(sid(4)));
    let (reset_id, _, outcome) = expect_reset(push_ok(&mut dispatch, &rst_bytes(4, 7), t(10)));
    assert_eq!(reset_id, sid(4));
    assert_eq!(outcome, ResetOutcome::Ignored);
    assert!(!dispatch.policy().contains(sid(4)));
}

#[test]
fn partial_input_buffers_without_resolving_or_touching_policy() {
    let mut dispatch = device_dispatch(4);
    let bytes = open_bytes(2, public_open());
    let step = push_ok(&mut dispatch, &bytes[..10], t(10));
    assert_eq!(step.consumed(), 10);
    assert!(step.event().is_none());
    assert_eq!(dispatch.active_streams(), 0);
    assert_eq!(dispatch.policy().active_len(), 0);

    let step = push_ok(&mut dispatch, &bytes[10..], t(10));
    let (id, lane) = expect_accepted(step);
    assert_eq!(id, sid(2));
    assert_eq!(lane, Lane::Public);
    assert_eq!(dispatch.policy().active_len(), 1);
}

#[test]
fn local_refusal_does_not_skip_wire_identifier_and_outbound_is_rechecked() {
    let mut sender = attached_edge_dispatch();
    // Wrong target is refused before local stream allocation.
    let invalid = open_body(
        Lane::Business,
        TARGET + 1,
        1,
        CapabilitySet::BUSINESS.bits(),
        address_bytes(7),
        0,
        [0; 16],
    );
    assert!(sender.open_local(invalid, t(12)).is_err());
    let id = sender.open_local(business_open(), t(12)).unwrap();
    assert_eq!(id, sid(1));
    // Receiver is the responder to the sender's initiator.
    let mut receiver = SessionDispatch::new(
        Role::Responder,
        4,
        guard(device_class(), edge_caps(), 10_000),
        target(),
    )
    .unwrap();
    receiver
        .guard_mut()
        .install_attachment(receipt(1, 5_000), t(10))
        .unwrap();
    receiver
        .guard_mut()
        .install_address(static_proof(1, reference(7), 5_000), t(11))
        .unwrap();
    expect_accepted(push_ok(
        &mut receiver,
        &open_bytes(id.raw(), business_open()),
        t(12),
    ));
    assert_eq!(sender.recheck_outbound(id, t(12)), Ok(Lane::Business));
    sender.guard_mut().revoke(t(13));
    assert_eq!(
        sender.recheck_outbound(id, t(13)),
        Err(PolicyError::Admission(AdmissionError::Revoked))
    );
}

#[test]
fn read_only_mux_views_describe_the_existing_connection_state() {
    let mut dispatch = device_dispatch(4);
    assert_eq!(dispatch.role(), Role::Initiator);
    assert_eq!(dispatch.max_concurrent(), 4);
    assert_eq!(dispatch.buffered_len(), 0);
    assert_eq!(dispatch.next_local_id(), Some(sid(1)));
    assert!(!dispatch.mux_failed());

    let partial = open_bytes(2, public_open());
    let step = push_ok(&mut dispatch, &partial[..10], t(10));
    assert_eq!(step.consumed(), 10);
    assert_eq!(dispatch.buffered_len(), 10);

    // Start from a valid encoded OPEN, then corrupt only its wire stream id.
    // FrameHeader::new intentionally refuses to construct this invalid frame.
    let mut malformed = open_bytes(2, public_open());
    malformed[8..12].copy_from_slice(&0u32.to_be_bytes());
    let error = dispatch.push(&malformed, t(11)).unwrap_err();
    assert!(matches!(error, DispatchError::Driver(_)));
    assert!(dispatch.mux_failed());
    assert!(dispatch.is_failed());
}
