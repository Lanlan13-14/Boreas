//! Bounded ATTACH wire/request vectors plus the real named-inner sign/verify
//! vertical. The vertical uses the existing in-process root, policy, leaf and
//! named-TLS fixture; there is no fake trust token or in-memory durability
//! substitute.

use boreas_proto::next::frame::MAX_FRAME_PAYLOAD;
use std::{
    num::{NonZeroU16, NonZeroU64},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use boreas_proto::next::hello::{
    Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode, TargetCore,
};

use crate::{
    next_admission::{Class, State, VerifiedChannel},
    next_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange},
    next_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
    next_inner_named::VerifiedNamedInner,
    ws::WsKeepaliveInterval,
};

use crate::next_inner_named::real_tls_tests as real_tls;

use super::*;

fn request() -> AttachRequest {
    AttachRequest::new(7, 0x0204, 13, 1, 9, 3, [0x21; 32], 2_000_000).unwrap()
}

fn dummy_response() -> AttachResponse {
    let grant = SignedAttachmentGrant::from_parts(
        vec![0x11; ATTACHMENT_TBS_LEN],
        vec![0x12; ED25519_SIGNATURE_LEN],
        vec![0x13; MLDSA65_SIGNATURE_LEN],
    );
    let permit = SignedStaticUsePermit::from_parts(
        vec![0x21; PERMIT_TBS_LEN],
        vec![0x22; ED25519_SIGNATURE_LEN],
        vec![0x23; MLDSA65_SIGNATURE_LEN],
    );
    AttachResponse::new([0x31; 32], grant, permit)
}

#[test]
fn negotiated_frame_sizes_must_fit_both_attach_directions() {
    let response = u32::try_from(ATTACH_RESPONSE_LEN).unwrap();
    let request = u32::try_from(ATTACH_REQUEST_LEN).unwrap();
    assert_eq!(validate_attach_frame_sizes(response, request, response, request), Ok(()));
    assert_eq!(validate_attach_frame_sizes(response - 1, request, response, request), Err(AttachError::FrameLimit));
    assert_eq!(validate_attach_frame_sizes(response, request - 1, response, request), Err(AttachError::FrameLimit));
    assert_eq!(validate_attach_frame_sizes(response, request, response - 1, request), Err(AttachError::FrameLimit));
    assert_eq!(validate_attach_frame_sizes(response, request, response, request - 1), Err(AttachError::FrameLimit));
    assert_eq!(validate_attach_frame_sizes(4096, 4096, 4096, 4096), Err(AttachError::FrameLimit));
}

#[test]
fn request_round_trips_and_stays_bounded() {
    let request = request();
    let encoded = request.encode();
    assert_eq!(encoded.len(), ATTACH_REQUEST_LEN);
    assert!(ATTACH_REQUEST_LEN <= MAX_FRAME_PAYLOAD as usize);
    assert_eq!(AttachRequest::parse(&encoded).unwrap(), request);
    assert_eq!(request.device_id(), 7);
    assert_eq!(request.target_core(), 0x0204);
    assert_eq!(request.identity_generation(), 13);
    assert_eq!(request.access_epoch(), 1);
    assert_eq!(request.requested_attach_epoch(), 9);
    assert_eq!(request.target_core_generation(), 3);
    assert_eq!(request.client_nonce(), [0x21; 32]);
    assert_eq!(request.requested_expires(), 2_000_000);
}

#[test]
fn request_rejects_shape_and_version_tampering() {
    assert_eq!(AttachRequest::parse(&[]), Err(AttachError::InvalidRequest));
    assert_eq!(
        AttachRequest::parse(&[0; ATTACH_REQUEST_LEN - 1]),
        Err(AttachError::InvalidRequest)
    );
    assert_eq!(
        AttachRequest::parse(&[0; ATTACH_REQUEST_LEN + 1]),
        Err(AttachError::InvalidRequest)
    );

    let mut encoded = request().encode();
    encoded[0] = 2;
    assert_eq!(
        AttachRequest::parse(&encoded),
        Err(AttachError::InvalidRequest)
    );
    let mut encoded = request().encode();
    encoded[1] = 1;
    assert_eq!(
        AttachRequest::parse(&encoded),
        Err(AttachError::InvalidRequest)
    );
    let mut encoded = request().encode();
    encoded[38..70].fill(0);
    assert_eq!(
        AttachRequest::parse(&encoded),
        Err(AttachError::InvalidRequest)
    );
}

#[test]
fn request_cross_checks_peer_access_and_target() {
    let request = request();
    let expected = AttachRequestExpectation {
        device_id: 7,
        identity_generation: 13,
        access_epoch: 1,
        target_core: 0x0204,
        target_core_generation: 3,
    };
    assert_eq!(request.validate_against(expected), Ok(()));

    assert_eq!(
        request.validate_against(AttachRequestExpectation {
            device_id: 8,
            ..expected
        }),
        Err(AttachError::PeerMismatch)
    );
    assert_eq!(
        request.validate_against(AttachRequestExpectation {
            access_epoch: 2,
            ..expected
        }),
        Err(AttachError::AccessMismatch)
    );
    assert_eq!(
        request.validate_against(AttachRequestExpectation {
            target_core: 0x0205,
            ..expected
        }),
        Err(AttachError::TargetMismatch)
    );
    assert_eq!(
        request.validate_against(AttachRequestExpectation {
            target_core_generation: 4,
            ..expected
        }),
        Err(AttachError::TargetMismatch)
    );
}

#[test]
fn request_rejects_expiry_and_replayed_attach_epoch() {
    let request = request();
    assert_eq!(request.validate_freshness(1_999_999, None), Ok(()));
    assert_eq!(
        request.validate_freshness(2_000_000, None),
        Err(AttachError::Expired)
    );
    assert_eq!(
        request.validate_freshness(1_999_999, Some(9)),
        Err(AttachError::EpochReplay)
    );
    assert_eq!(request.validate_freshness(1_999_999, Some(8)), Ok(()));
}

#[test]
fn response_round_trips_exact_signed_bytes_and_stays_under_frame_cap() {
    let response = dummy_response();
    let encoded = response.encode();
    assert_eq!(encoded.len(), ATTACH_RESPONSE_LEN);
    assert!(ATTACH_RESPONSE_LEN <= MAX_FRAME_PAYLOAD as usize);
    let parsed = AttachResponse::parse(&encoded).unwrap();
    assert_eq!(parsed, response);
    assert_eq!(parsed.server_nonce(), [0x31; 32]);
    assert_eq!(parsed.grant().tbs().len(), ATTACHMENT_TBS_LEN);
    assert_eq!(parsed.permit().tbs().len(), PERMIT_TBS_LEN);
}

#[test]
fn response_rejects_tampering_and_short_or_long_bodies() {
    let response = dummy_response();
    let encoded = response.encode();
    assert_eq!(
        AttachResponse::parse(&encoded[..encoded.len() - 1]),
        Err(AttachError::InvalidResponse)
    );
    let mut extended = encoded.clone();
    extended.push(0);
    assert_eq!(
        AttachResponse::parse(&extended),
        Err(AttachError::InvalidResponse)
    );

    let mut wrong_version = encoded.clone();
    wrong_version[0] = 2;
    assert_eq!(
        AttachResponse::parse(&wrong_version),
        Err(AttachError::InvalidResponse)
    );
    let mut wrong_flags = encoded.clone();
    wrong_flags[1] = 1;
    assert_eq!(
        AttachResponse::parse(&wrong_flags),
        Err(AttachError::InvalidResponse)
    );
    let mut zero_nonce = encoded;
    zero_nonce[2..34].fill(0);
    assert_eq!(
        AttachResponse::parse(&zero_nonce),
        Err(AttachError::InvalidResponse)
    );
}

#[test]
fn monotonic_deadline_is_conservative_and_never_extends_past_the_signed_expiry() {
    let now = MonoTime::from_millis(1_000);
    assert_eq!(
        mono_deadline(now, 1_000_000, 1_000_999),
        Err(AttachError::ExpiryTooSoon)
    );
    assert_eq!(
        mono_deadline(now, 1_000_000, 1_001_000).unwrap().millis(),
        1_001
    );
    assert_eq!(
        mono_deadline(now, 1_000_000, 1_000_000),
        Err(AttachError::Expired)
    );
}

#[test]
fn permit_sequence_is_per_assignment_epoch_and_never_wraps() {
    let previous = PermitPosition {
        assignment_id: [1; 16],
        assignment_epoch: 4,
        permit_id: [2; 16],
        permit_seq: 8,
    };
    assert_eq!(next_permit_seq([1; 16], 4, Some(previous)), Ok(9));
    assert_eq!(next_permit_seq([1; 16], 5, Some(previous)), Ok(1));
    assert_eq!(next_permit_seq([2; 16], 4, Some(previous)), Ok(1));
    assert_eq!(next_permit_seq([1; 16], 4, None), Ok(1));
    let final_position = PermitPosition {
        permit_seq: u64::MAX,
        ..previous
    };
    assert_eq!(
        next_permit_seq([1; 16], 4, Some(final_position)),
        Err(AttachError::EpochReplay)
    );
}

#[test]
fn own_error_messages_are_static_and_secret_free() {
    let errors = [
        AttachError::Io,
        AttachError::Busy,
        AttachError::NotSent,
        AttachError::AlreadyAttached,
        AttachError::WrongStream,
        AttachError::WrongState,
        AttachError::UnexpectedFrame,
        AttachError::InvalidRequest,
        AttachError::InvalidResponse,
        AttachError::PeerMismatch,
        AttachError::AccessMismatch,
        AttachError::TargetMismatch,
        AttachError::EpochMismatch,
        AttachError::EpochReplay,
        AttachError::Expired,
        AttachError::ExpiryTooSoon,
        AttachError::Overflow,
        AttachError::Entropy,
        AttachError::DataWithoutContext,
        AttachError::OpenRejected {
            id: StreamId::from_wire(1).unwrap(),
        },
        AttachError::OpenRefused {
            id: StreamId::from_wire(1).unwrap(),
            refusal: Refusal::Draining,
        },
        AttachError::Commit(AttachCommitError::Rejected),
        AttachError::Commit(AttachCommitError::Unavailable),
    ];
    for error in errors {
        let text = error.message();
        assert!(!text.is_empty());
        assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
        assert_eq!(format!("{error}"), text);
    }
    assert!(!AttachError::Busy.is_connection_error());
    assert!(
        !AttachError::OpenRejected {
            id: StreamId::from_wire(1).unwrap()
        }
        .is_connection_error()
    );
    assert!(AttachError::WrongState.is_connection_error());
    assert!(AttachError::Commit(AttachCommitError::Unavailable).is_connection_error());
}

// ---------------------------------------------------------------------------
// Real named-inner sign/verify vertical.
// ---------------------------------------------------------------------------

// Core 4's canonical node ID is ((4 - 1) << 8) | 1.
const LOCAL_TARGET: u16 = 0x0301;
const REQUEST_ID: u64 = 0x1234_5678;
const REQUEST_KEY: [u8; 16] = [0x66; 16];
const CLIENT_NONCE: [u8; 32] = [0x91; 32];

#[derive(Default)]
struct CoreRecord {
    calls: usize,
    key: Option<[u8; 16]>,
    grant: Option<SignedAttachmentGrant>,
    permit: Option<SignedStaticUsePermit>,
}

struct CoreRecorder(Arc<Mutex<CoreRecord>>);

impl CoreAttachCommit for CoreRecorder {
    fn commit(&mut self, request: CoreAttachCommitRequest<'_>) -> Result<(), AttachCommitError> {
        let mut record = self.0.lock().expect("core record lock");
        if let (Some(grant), Some(permit), Some(key)) = (&record.grant, &record.permit, record.key)
        {
            if key != request.idempotency_key {
                return Err(AttachCommitError::Rejected);
            }
            if grant == request.signed_grant && permit == request.signed_permit {
                return Ok(());
            }
            return Err(AttachCommitError::Rejected);
        }
        record.key = Some(request.idempotency_key);
        record.grant = Some(request.signed_grant.clone());
        record.permit = Some(request.signed_permit.clone());
        record.calls += 1;
        Ok(())
    }
}

#[derive(Default)]
struct EdgeRecord {
    calls: usize,
    grant: Option<SignedAttachmentGrant>,
    permit: Option<SignedStaticUsePermit>,
}

struct EdgeRecorder(Arc<Mutex<EdgeRecord>>);

impl EdgeAttachIngest for EdgeRecorder {
    fn ingest(&mut self, request: EdgeAttachIngestRequest<'_>) -> Result<(), AttachCommitError> {
        let mut record = self.0.lock().expect("edge record lock");
        if let (Some(grant), Some(permit)) = (&record.grant, &record.permit) {
            if grant == request.signed_grant && permit == request.signed_permit {
                return Ok(());
            }
            return Err(AttachCommitError::Rejected);
        }
        record.grant = Some(request.signed_grant.clone());
        record.permit = Some(request.signed_permit.clone());
        record.calls += 1;
        Ok(())
    }
}

fn hello_pair(
    edge: VerifiedNamedInner,
    core: VerifiedNamedInner,
) -> (VerifiedHelloExchange, VerifiedHelloExchange) {
    hello_pair_for_class(edge, core, Lane::Attach)
}

fn hello_pair_for_class(
    edge: VerifiedNamedInner,
    core: VerifiedNamedInner,
    class: Lane,
) -> (VerifiedHelloExchange, VerifiedHelloExchange) {
    let peer = edge.peer();
    let net = peer.net_id();
    let mut lanes = [0; 8];
    lanes[usize::from(class.code() - 1)] = 16_384;
    let limits = Limits::new(
        16_384,
        16_384,
        4,
        16_384,
        LaneCeilings::from_array(lanes),
    )
    .expect("HELLO limits");
    let hello = Hello::new(HelloFields {
        version_min: 1,
        version_max: 1,
        net_id: net,
        target_core: TargetCore::new(peer.node_id(), peer.identity_generation())
            .expect("target Core"),
        mode: Mode::Device,
        capabilities: 0,
        limits,
        classes: 1 << (class.code() - 1),
        conn_epoch: 7,
    })
    .expect("HELLO");
    let policy = |role| {
        HelloPolicy::new(
            role,
            NetworkId::from_local(net).expect("network"),
            CoreTarget::from_local(peer.node_id(), peer.identity_generation())
                .expect("Core target"),
            0,
            limits,
        )
    };
    let bounds = HelloExchangeBounds::from_budget(Duration::from_secs(10), Duration::from_secs(3))
        .expect("exchange bounds");
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            VerifiedHelloExchange::core_accept(
                core,
                policy(EndpointRole::Core),
                limits,
                bounds,
                |received, edge_peer| {
                    assert_eq!(edge_peer.role(), boreas_crypto::NodeRole::Edge);
                    Ok(HelloAck::new(HelloAckFields {
                        version: 1,
                        net_id: net,
                        transport_id: [0x55; 16],
                        limits,
                        granted_classes: 1 << (class.code() - 1),
                        conn_epoch: received.conn_epoch(),
                        server_time: real_tls::NOW_US,
                    })
                    .expect("HELLO_ACK"))
                },
            )
            .expect("Core verified HELLO")
        });
        let client = VerifiedHelloExchange::edge_initiate(
            edge,
            hello,
            policy(EndpointRole::Edge),
            limits,
            bounds,
        )
        .expect("Edge verified HELLO_ACK");
        (client, server.join().expect("HELLO server thread"))
    })
}

#[test]
fn attach_authority_is_bound_to_the_verified_exchange_and_guard() {
    let material = real_tls::material();
    let foreign_material = real_tls::material();
    let (edge, core) = real_tls::pair(&material.edge_client(), &material.core_acceptor());
    let (edge, core) = hello_pair(edge.unwrap(), core.unwrap());
    let initial = material.verified_initial_access();
    let operational = material.verified_core_operational();
    let target = LocalCoreTarget::from_verified(LOCAL_TARGET).unwrap();
    assert_eq!(validate_exchange_authority(&edge, EndpointRole::Edge, &initial, &operational,
        target, real_tls::NOW_US), Ok(()));
    assert_eq!(validate_exchange_authority(&core, EndpointRole::Core, &initial, &operational,
        target, real_tls::NOW_US), Ok(()));
    assert_eq!(validate_exchange_authority(&edge, EndpointRole::Core, &initial, &operational,
        target, real_tls::NOW_US), Err(AttachError::PeerMismatch));
    let foreign_initial = foreign_material.verified_initial_access();
    let foreign_core = foreign_material.verified_core_operational();
    assert_eq!(validate_exchange_authority(&edge, EndpointRole::Edge, &foreign_initial,
        &foreign_core, target, real_tls::NOW_US), Err(AttachError::TargetMismatch));
    let class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).unwrap(),
        generation: NonZeroU64::new(initial.identity_generation()).unwrap(),
    };
    let epoch = AuthEpoch::from_raw(initial.auth_epoch()).unwrap();
    let caps = CapabilitySet::from_bits(u32::from(initial.capabilities().bits())).unwrap();
    let guard = |class, epoch, caps| AdmissionGuard::new(
        VerifiedChannel::from_verified_access(class, epoch, caps, MonoTime::from_millis(10)).unwrap());
    assert_eq!(validate_edge_guard(&initial, &guard(class, epoch, caps)), Ok(()));
    let wrong_class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).unwrap(),
        generation: NonZeroU64::new(initial.identity_generation() + 1).unwrap(),
    };
    assert_eq!(validate_edge_guard(&initial, &guard(wrong_class, epoch, caps)), Err(AttachError::PeerMismatch));
    let wrong_epoch = AuthEpoch::from_raw(initial.auth_epoch() + 1).unwrap();
    assert_eq!(validate_edge_guard(&initial, &guard(class, wrong_epoch, caps)), Err(AttachError::AccessMismatch));
    assert_eq!(validate_edge_guard(&initial, &guard(class, epoch, CapabilitySet::NONE)), Err(AttachError::AccessMismatch));
}

#[test]
fn authenticated_public_only_hello_never_enables_attach() {
    let material = real_tls::material();
    let (edge, core) = real_tls::pair(&material.edge_client(), &material.core_acceptor());
    let (edge, core) = hello_pair_for_class(edge.unwrap(), core.unwrap(), Lane::Public);
    assert_eq!(validate_attach_frame_limits(&edge), Err(AttachError::FrameLimit));
    assert_eq!(validate_attach_frame_limits(&core), Err(AttachError::FrameLimit));
}

fn drive_attach(use_wss: bool, rollback: bool) {
    let material = real_tls::material();
    let edge_client = material.edge_client();
    let core_acceptor = material.core_acceptor();
    let (edge, core) = if use_wss {
        real_tls::wss_pair(&edge_client, &core_acceptor)
    } else {
        real_tls::pair(&edge_client, &core_acceptor)
    };
    let (edge_exchange, core_exchange) = hello_pair(
        edge.expect("real Edge named inner"),
        core.expect("real Core named inner"),
    );
    let binding = ChannelBinding::from_exporter(edge_exchange.channel_binding());
    let now = MonoTime::from_millis(0);
    let initial = material.verified_initial_access();
    let assignment = material.verified_static_assignment();
    let core_operational = material.verified_core_operational();
    let class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).expect("device id"),
        generation: NonZeroU64::new(initial.identity_generation()).expect("generation"),
    };
    let granted = CapabilitySet::from_bits(u32::from(initial.capabilities().bits()))
        .expect("edge capabilities");
    let auth = AuthEpoch::from_raw(initial.auth_epoch()).expect("auth epoch");
    let expires_ms = (initial.expires() - real_tls::NOW_US) / 1_000;
    assert!(expires_ms > 0);
    let guard = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            class,
            auth,
            granted,
            MonoTime::from_millis(expires_ms),
        )
        .expect("verified channel"),
    );
    let local_target = LocalCoreTarget::from_verified(LOCAL_TARGET).expect("local target");
    let request = AttachRequest::from_initial_access(
        &initial,
        LOCAL_TARGET,
        1,
        CLIENT_NONCE,
        real_tls::NOW_US + 40_000,
    )
    .expect("attach request");
    let edge_record = Arc::new(Mutex::new(EdgeRecord::default()));
    let core_record = Arc::new(Mutex::new(CoreRecord::default()));
    let keepalive = WsKeepaliveInterval::new(1).expect("keepalive");
    let mut edge_session = attach_edge(
        edge_exchange,
        keepalive,
        EdgeAttachInput {
            initial_access: initial.clone(),
            core: core_operational.clone(),
            assignment: assignment.clone(),
            admission: guard,
            local_target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        request,
        REQUEST_ID,
        REQUEST_KEY,
        real_tls::NOW_US,
        now,
        Box::new(EdgeRecorder(edge_record.clone())),
    )
    .expect("Edge attach session");
    let mut core_session = attach_core(
        core_exchange,
        keepalive,
        CoreAttachInput {
            initial_access: initial.clone(),
            assignment: assignment.clone(),
            core: core_operational,
            attachment_signer: material.attachment_signer(binding),
            permit_signer: material.static_permit_signer(),
            ledger: StaticPermitLedger::new(initial.net_id()).expect("permit ledger"),
            local_target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        Box::new(CoreRecorder(core_record.clone())),
        real_tls::NOW_US,
    )
    .expect("Core attach session");

    let mut edge_attached = None;
    let mut core_attached = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while edge_attached.is_none() || core_attached.is_none() {
        if core_attached.is_none() {
            match core_session.poll(real_tls::NOW_US).expect("Core attach") {
                CoreAttachEvent::Idle
                | CoreAttachEvent::OpenAccepted { .. }
                | CoreAttachEvent::Frame(_) => {}
                CoreAttachEvent::Committed(attached) => core_attached = Some(attached),
                CoreAttachEvent::Fin { .. } | CoreAttachEvent::Reset { .. } => {
                    panic!("ATTACH stream ended before Core commit")
                }
            }
        }
        if edge_attached.is_none() {
            match edge_session
                .poll(real_tls::NOW_US, now)
                .expect("Edge attach")
            {
                EdgeAttachEvent::Idle | EdgeAttachEvent::Frame(_) => {}
                EdgeAttachEvent::Attached(attached) => edge_attached = Some(attached),
            }
        }
        if edge_attached.is_some() && core_attached.is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "real ATTACH vertical did not finish"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let edge_attached = edge_attached.expect("Edge attached");
    let core_attached = core_attached.expect("Core committed");
    assert_eq!(edge_attached.stream, core_attached.stream);
    assert_eq!(edge_attached.grant, core_attached.grant);
    assert_eq!(edge_attached.permit, core_attached.permit);
    assert_eq!(edge_attached.permit.position(), core_attached.position);
    assert_eq!(edge_attached.assignment, assignment);
    assert_eq!(edge_record.lock().expect("edge record").calls, 1);
    assert_eq!(core_record.lock().expect("core record").calls, 1);
    assert!(matches!(
        edge_session.guard().attachment_state(now),
        State::Current(_)
    ));
    assert!(matches!(
        edge_session.guard().address_state(now),
        State::Current(_)
    ));

    // Exercise ledger replay with the genuinely verified ATTACH results. The
    // sample evidence is deliberately only a test fixture: production must
    // authenticate and persist both authority decisions before calling this.
    let old = &core_attached.permit;
    let clearance = boreas_pki::next_static::ReuseClearance {
        address: boreas_pki::next_static::V4Address::new(old.address()),
        assignment_id: old.assignment_id(),
        assignment_epoch: old.assignment_epoch(),
        anchor_generation: old.anchor_generation(),
        ended_permit_seq: Some(old.permit_seq()),
        ended_session_id: Some(old.session_id()),
        evidence: [0x72; 32],
    };
    let mut stale = clearance;
    stale.ended_permit_seq = Some(old.permit_seq() + 1);
    assert!(crate::next_static_recovery::restore_reusable_static_ledger(
        &assignment, &core_attached.grant, old, [0x71; 32], &stale,
    ).is_err());
    assert!(crate::next_static_recovery::restore_reusable_static_ledger(
        &assignment, &core_attached.grant, old, [0; 32], &clearance,
    ).is_err());
    let mut ledger = crate::next_static_recovery::restore_reusable_static_ledger(
        &assignment, &core_attached.grant, old, [0x71; 32], &clearance,
    ).expect("verified old holder can be restored and cleared with authority evidence");
    let mut request = old.to_ledger_request(None);
    let mut facts = boreas_pki::next_static::AttachmentFacts {
        net_id: old.net_id(), session_id: old.session_id(), subject: old.subject_hash(),
        identity_generation: old.identity_generation(), access_epoch: old.access_epoch(),
        attach_epoch: old.attach_epoch(), target_core_id: old.anchor_core(),
        target_core_generation: old.anchor_generation(), instance_id: None,
    };
    assert!(ledger.acquire(&facts, &request).is_err(), "old permit must not replay");
    request.permit_seq += 1;
    request.permit_id = [0xa4; 16];
    request.session_id = [0xa5; 16];
    request.attach_epoch += 1;
    facts.session_id = request.session_id;
    facts.attach_epoch = request.attach_epoch;
    ledger.acquire(&facts, &request).expect("new session after exact clearance");
    assert!(ledger.clear_for_reuse(&clearance).is_err(), "old clearance cannot clear new holder");

    // A real attached session must continue pumping its negotiated keepalive;
    // successful ATTACH alone does not prove either Ping or Pong was flushed.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(matches!(edge_session.poll(real_tls::NOW_US, now).unwrap(), EdgeAttachEvent::Idle));
        assert!(matches!(core_session.poll(real_tls::NOW_US).unwrap(), CoreAttachEvent::Idle));
        let matched = if use_wss {
            edge_session.io.wss_matched_pongs().unwrap_or(0) > 0
        } else {
            let edge_stats = edge_session.io.direct_control_stats();
            let core_stats = core_session.io.direct_control_stats();
            edge_stats.probes_sent > 0 && edge_stats.echoes_matched > 0
                && core_stats.echoes_sent > 0 && core_stats.probes_sent == 0
        };
        if matched { break; }
        assert!(Instant::now() < deadline, "attached session did not match heartbeat echo");
        std::thread::sleep(Duration::from_millis(5));
    }

    // Even a responsive transport cannot extend signed attachment/permit
    // lifetimes. The boundary is exclusive on both peers.
    let invalid_time = if rollback {
        real_tls::NOW_US - 1
    } else {
        edge_attached.grant.validity().1.min(edge_attached.permit.validity().1)
    };
    assert!(matches!(edge_session.poll(invalid_time, now), Err(AttachError::Expired)));
    assert!(matches!(core_session.poll(invalid_time), Err(AttachError::Expired)));
    assert!(matches!(edge_session.poll(real_tls::NOW_US, now), Err(AttachError::Expired)));
    assert!(matches!(core_session.poll(real_tls::NOW_US), Err(AttachError::Expired)));
    assert!(edge_session.attached().is_none());
    assert!(core_session.committed().is_none());

    // The recorders accept idempotent exact re-delivery and reject the same key
    // with different signed bytes.
    let mut core_probe = CoreRecorder(Arc::new(Mutex::new(CoreRecord::default())));
    core_probe
        .commit(CoreAttachCommitRequest {
            request_id: REQUEST_ID,
            idempotency_key: REQUEST_KEY,
            signed_grant: &core_attached.signed_grant,
            signed_permit: &core_attached.signed_permit,
            verified_grant: &core_attached.grant,
            verified_permit: &core_attached.permit,
            assignment: &assignment,
            attachment_expires_us: core_attached.grant.validity().1,
            permit_expires_us: core_attached.permit.validity().1,
            now_us: real_tls::NOW_US,
        })
        .expect("exact core commit");
    core_probe
        .commit(CoreAttachCommitRequest {
            request_id: REQUEST_ID,
            idempotency_key: REQUEST_KEY,
            signed_grant: &core_attached.signed_grant,
            signed_permit: &core_attached.signed_permit,
            verified_grant: &core_attached.grant,
            verified_permit: &core_attached.permit,
            assignment: &assignment,
            attachment_expires_us: core_attached.grant.validity().1,
            permit_expires_us: core_attached.permit.validity().1,
            now_us: real_tls::NOW_US,
        })
        .expect("idempotent core commit");
    let conflicting_grant = SignedAttachmentGrant::from_parts(
        vec![0xAA; ATTACHMENT_TBS_LEN],
        vec![0xBB; ED25519_SIGNATURE_LEN],
        vec![0xCC; MLDSA65_SIGNATURE_LEN],
    );
    assert_eq!(
        core_probe.commit(CoreAttachCommitRequest {
            request_id: REQUEST_ID,
            idempotency_key: REQUEST_KEY,
            signed_grant: &conflicting_grant,
            signed_permit: &core_attached.signed_permit,
            verified_grant: &core_attached.grant,
            verified_permit: &core_attached.permit,
            assignment: &assignment,
            attachment_expires_us: core_attached.grant.validity().1,
            permit_expires_us: core_attached.permit.validity().1,
            now_us: real_tls::NOW_US,
        }),
        Err(AttachCommitError::Rejected)
    );

    let mut edge_probe = EdgeRecorder(Arc::new(Mutex::new(EdgeRecord::default())));
    edge_probe
        .ingest(EdgeAttachIngestRequest {
            signed_grant: &core_attached.signed_grant,
            signed_permit: &core_attached.signed_permit,
            verified_grant: &core_attached.grant,
            verified_permit: &core_attached.permit,
            assignment: &assignment,
            now_us: real_tls::NOW_US,
        })
        .expect("exact edge ingest");
    assert_eq!(
        edge_probe.ingest(EdgeAttachIngestRequest {
            signed_grant: &conflicting_grant,
            signed_permit: &core_attached.signed_permit,
            verified_grant: &core_attached.grant,
            verified_permit: &core_attached.permit,
            assignment: &assignment,
            now_us: real_tls::NOW_US,
        }),
        Err(AttachCommitError::Rejected)
    );
    edge_session.terminate_authorization(now);
    core_session.terminate_authorization();
    assert!(edge_session.attached().is_none());
    assert!(core_session.committed().is_none());
    assert!(matches!(edge_session.poll(real_tls::NOW_US, now), Err(AttachError::Expired)));
    assert!(matches!(core_session.poll(real_tls::NOW_US), Err(AttachError::Expired)));

    // Tear down the old transport and create a genuinely new TLS/HELLO/ATTACH
    // generation. The clearance fixture is *not* production proof of isolation.
    drop(edge_session);
    drop(core_session);
    let (edge, core) = if use_wss {
        real_tls::wss_pair(&edge_client, &core_acceptor)
    } else {
        real_tls::pair(&edge_client, &core_acceptor)
    };
    let (edge_exchange, core_exchange) = hello_pair(edge.unwrap(), core.unwrap());
    let new_binding = ChannelBinding::from_exporter(edge_exchange.channel_binding());
    let ledger = crate::next_static_recovery::restore_reusable_static_ledger(
        &assignment, &core_attached.grant, old, [0x71; 32], &clearance,
    ).unwrap();
    let guard = AdmissionGuard::new(VerifiedChannel::from_verified_access(
        class, auth, granted, MonoTime::from_millis(expires_ms),
    ).unwrap());
    let previous = Some(old.position());
    let previous_epoch = Some(core_attached.grant.attach_epoch());
    let request = AttachRequest::from_initial_access(
        &initial, LOCAL_TARGET, core_attached.grant.attach_epoch() + 1, [0x92; 32],
        real_tls::NOW_US + 40_000,
    ).unwrap();
    let mut edge_session = attach_edge(
        edge_exchange, keepalive,
        EdgeAttachInput { initial_access: initial.clone(), core: material.verified_core_operational(),
            assignment: assignment.clone(), admission: guard, local_target,
            previous_attach_epoch: previous_epoch, previous_permit: previous },
        request, REQUEST_ID + 1, [0x67; 16], real_tls::NOW_US, now,
        Box::new(EdgeRecorder(Arc::new(Mutex::new(EdgeRecord::default())))),
    ).unwrap();
    let mut core_session = attach_core(
        core_exchange, keepalive,
        CoreAttachInput { initial_access: initial.clone(), assignment: assignment.clone(),
            core: material.verified_core_operational(),
            attachment_signer: material.attachment_signer(new_binding),
            permit_signer: material.static_permit_signer(), ledger, local_target,
            previous_attach_epoch: previous_epoch, previous_permit: previous },
        Box::new(CoreRecorder(Arc::new(Mutex::new(CoreRecord::default())))), real_tls::NOW_US,
    ).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut new_edge = None;
    let mut new_core = None;
    while new_edge.is_none() || new_core.is_none() {
        if new_edge.is_none()
            && let EdgeAttachEvent::Attached(value) = edge_session.poll(real_tls::NOW_US, now).unwrap()
        {
            new_edge = Some(value);
        }
        if new_core.is_none()
            && let CoreAttachEvent::Committed(value) = core_session.poll(real_tls::NOW_US).unwrap()
        {
            new_core = Some(value);
        }
        assert!(Instant::now() < deadline, "fresh ATTACH did not complete");
        std::thread::sleep(Duration::from_millis(1));
    }
    let new_edge = new_edge.unwrap();
    let new_core = new_core.unwrap();
    assert_eq!(new_edge.permit, new_core.permit);
    assert_ne!(new_edge.permit.session_id(), old.session_id());
    assert_eq!(new_edge.permit.permit_seq(), old.permit_seq() + 1);
    assert_eq!(new_edge.grant.attach_epoch(), core_attached.grant.attach_epoch() + 1);
}

#[test]
fn real_named_direct_attach_vertical() {
    drive_attach(false, false);
}

#[test]
fn real_named_wss_attach_vertical() {
    drive_attach(true, false);
}

#[test]
fn real_named_direct_clock_rollback_closes_attached_session() {
    drive_attach(false, true);
}

#[test]
fn real_named_wss_clock_rollback_closes_attached_session() {
    drive_attach(true, true);
}
