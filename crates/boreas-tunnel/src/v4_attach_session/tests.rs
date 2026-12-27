//! Bounded ATTACH wire/request vectors plus the real named-inner sign/verify
//! vertical. The vertical uses the existing in-process root, policy, leaf and
//! named-TLS fixture; there is no fake trust token or in-memory durability
//! substitute.

use boreas_proto::v4::frame::MAX_FRAME_PAYLOAD;
use std::{
    num::{NonZeroU16, NonZeroU64},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use boreas_proto::v4::hello::{
    Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode, TargetCore,
};

use crate::{
    v4_admission::{Class, State, VerifiedChannel},
    v4_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange},
    v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
    v4_inner_named::VerifiedNamedInner,
    ws::WsKeepaliveInterval,
};

use crate::v4_inner_named::real_tls_tests as real_tls;

use super::*;

fn core_guard(
    exchange: &VerifiedHelloExchange,
    initial: &VerifiedInitialAccess,
    core: &VerifiedCoreOperational,
    now_us: u64,
    now: MonoTime,
) -> AdmissionGuard {
    let end = initial
        .expires()
        .min(exchange.policy().validity().1)
        .min(exchange.anchor_validity().1)
        .min(exchange.verified_edge_hop().unwrap().validity().1)
        .min(core.authorization_validity().1)
        .min(core.hop_validity().1);
    let deadline = mono_deadline(now, now_us, end).unwrap();
    AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            Class::Device {
                node_id: NonZeroU16::new(initial.device_id()).unwrap(),
                generation: NonZeroU64::new(initial.identity_generation()).unwrap(),
            },
            AuthEpoch::from_raw(initial.auth_epoch()).unwrap(),
            CapabilitySet::from_bits(u32::from(initial.capabilities().bits())).unwrap(),
            deadline,
        )
        .unwrap(),
    )
}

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
    AttachResponse::new([0x31; 32], grant, Some(permit))
}

#[test]
fn negotiated_frame_sizes_must_fit_both_attach_directions() {
    let response = u32::try_from(ATTACH_RESPONSE_LEN).unwrap();
    let request = u32::try_from(ATTACH_REQUEST_LEN).unwrap();
    assert_eq!(
        validate_attach_frame_sizes(response, request, response, request),
        Ok(())
    );
    assert_eq!(
        validate_attach_frame_sizes(response - 1, request, response, request),
        Err(AttachError::FrameLimit)
    );
    assert_eq!(
        validate_attach_frame_sizes(response, request - 1, response, request),
        Err(AttachError::FrameLimit)
    );
    assert_eq!(
        validate_attach_frame_sizes(response, request, response - 1, request),
        Err(AttachError::FrameLimit)
    );
    assert_eq!(
        validate_attach_frame_sizes(response, request, response, request - 1),
        Err(AttachError::FrameLimit)
    );
    assert_eq!(
        validate_attach_frame_sizes(4096, 4096, 4096, 4096),
        Err(AttachError::FrameLimit)
    );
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
    let mut unknown_flag = request().encode();
    unknown_flag[1] = 2;
    assert_eq!(
        AttachRequest::parse(&unknown_flag),
        Err(AttachError::InvalidRequest)
    );
    // Bit 0 (`REQUEST_FLAG_DYNAMIC_BOOTSTRAP`) is the explicit dynamic grant-only flag:
    // canonical parse round-trips it and exposes `is_dynamic_bootstrap()`.
    let mut dyn_flag = request().encode();
    dyn_flag[1] = REQUEST_FLAG_DYNAMIC_BOOTSTRAP;
    assert!(AttachRequest::parse(&dyn_flag).expect("dynamic flag valid").is_dynamic_bootstrap());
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
    assert_eq!(parsed.permit().unwrap().tbs().len(), PERMIT_TBS_LEN);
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
            if grant == request.signed_grant && Some(permit) == request.signed_permit {
                return Ok(());
            }
            return Err(AttachCommitError::Rejected);
        }
        record.key = Some(request.idempotency_key);
        record.grant = Some(request.signed_grant.clone());
        record.permit = request.signed_permit.cloned();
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
            if grant == request.signed_grant && Some(permit) == request.signed_permit {
                return Ok(());
            }
            return Err(AttachCommitError::Rejected);
        }
        record.grant = Some(request.signed_grant.clone());
        record.permit = request.signed_permit.cloned();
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
    hello_pair_for_classes(edge, core, &[class])
}

fn hello_pair_for_classes(
    edge: VerifiedNamedInner,
    core: VerifiedNamedInner,
    classes: &[Lane],
) -> (VerifiedHelloExchange, VerifiedHelloExchange) {
    let peer = edge.peer();
    let net = peer.net_id();
    let mut lanes = [0; 8];
    let mut class_bits = 0;
    for class in classes {
        lanes[usize::from(class.code() - 1)] = 16_384;
        class_bits |= 1 << (class.code() - 1);
    }
    let limits = Limits::new(
        16_384 * classes.len() as u32,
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
        classes: class_bits,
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
                        granted_classes: class_bits,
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
    let edge_hop = core.verified_edge_hop().unwrap();
    assert_eq!(
        (edge_hop.device_id(), edge_hop.identity_generation()),
        (initial.device_id(), initial.identity_generation())
    );
    assert!(edge_hop.validity().0 <= real_tls::NOW_US && real_tls::NOW_US < edge_hop.validity().1);
    assert!(edge.verified_edge_hop().is_none());
    let operational = material.verified_core_operational();
    let target = LocalCoreTarget::from_verified(LOCAL_TARGET).unwrap();
    assert_eq!(
        validate_exchange_authority(
            &edge,
            EndpointRole::Edge,
            &initial,
            &operational,
            target,
            real_tls::NOW_US
        ),
        Ok(())
    );
    assert_eq!(
        validate_exchange_authority(
            &core,
            EndpointRole::Core,
            &initial,
            &operational,
            target,
            real_tls::NOW_US
        ),
        Ok(())
    );
    assert_eq!(
        validate_exchange_authority(
            &edge,
            EndpointRole::Core,
            &initial,
            &operational,
            target,
            real_tls::NOW_US
        ),
        Err(AttachError::PeerMismatch)
    );
    let foreign_initial = foreign_material.verified_initial_access();
    let foreign_core = foreign_material.verified_core_operational();
    assert_eq!(
        validate_exchange_authority(
            &edge,
            EndpointRole::Edge,
            &foreign_initial,
            &foreign_core,
            target,
            real_tls::NOW_US
        ),
        Err(AttachError::TargetMismatch)
    );
    let class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).unwrap(),
        generation: NonZeroU64::new(initial.identity_generation()).unwrap(),
    };
    let epoch = AuthEpoch::from_raw(initial.auth_epoch()).unwrap();
    let caps = CapabilitySet::from_bits(u32::from(initial.capabilities().bits())).unwrap();
    let guard = |class, epoch, caps| {
        AdmissionGuard::new(
            VerifiedChannel::from_verified_access(class, epoch, caps, MonoTime::from_millis(10))
                .unwrap(),
        )
    };
    assert_eq!(
        validate_edge_guard(&initial, &guard(class, epoch, caps)),
        Ok(())
    );
    let wrong_class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).unwrap(),
        generation: NonZeroU64::new(initial.identity_generation() + 1).unwrap(),
    };
    assert_eq!(
        validate_edge_guard(&initial, &guard(wrong_class, epoch, caps)),
        Err(AttachError::PeerMismatch)
    );
    let wrong_epoch = AuthEpoch::from_raw(initial.auth_epoch() + 1).unwrap();
    assert_eq!(
        validate_edge_guard(&initial, &guard(class, wrong_epoch, caps)),
        Err(AttachError::AccessMismatch)
    );
    assert_eq!(
        validate_edge_guard(&initial, &guard(class, epoch, CapabilitySet::NONE)),
        Err(AttachError::AccessMismatch)
    );
}

#[test]
fn authenticated_public_only_hello_never_enables_attach() {
    let material = real_tls::material();
    let (edge, core) = real_tls::pair(&material.edge_client(), &material.core_acceptor());
    let (edge, core) = hello_pair_for_class(edge.unwrap(), core.unwrap(), Lane::Public);
    assert_eq!(
        validate_attach_frame_limits(&edge),
        Err(AttachError::FrameLimit)
    );
    assert_eq!(
        validate_attach_frame_limits(&core),
        Err(AttachError::FrameLimit)
    );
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
            assignment: Some(assignment.clone()),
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
    let core_admission = core_guard(
        &core_exchange,
        &initial,
        &core_operational,
        real_tls::NOW_US,
        now,
    );
    let mut core_session = attach_core(
        core_exchange,
        keepalive,
        CoreAttachInput {
            admission: core_admission,
            initial_access: initial.clone(),
            assignment: Some(assignment.clone()),
            core: core_operational,
            attachment_signer: material.attachment_signer(binding),
            permit_signer: material.static_permit_signer(),
            dynamic_enabled: false,
            ledger: StaticPermitLedger::new(initial.net_id()).expect("permit ledger"),
            local_target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        Box::new(CoreRecorder(core_record.clone())),
        real_tls::NOW_US,
        now,
    )
    .expect("Core attach session");

    assert_eq!(edge_session.finish_attach(), Err(AttachError::WrongState));
    assert_eq!(core_session.finish_attach(), Err(AttachError::WrongState));
    assert_eq!(edge_session.fin_status(), AttachFinStatus::NotRequested);
    assert_eq!(core_session.fin_status(), AttachFinStatus::NotRequested);
    let mut edge_attached = None;
    let mut core_attached = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while edge_attached.is_none() || core_attached.is_none() {
        if core_attached.is_none() {
            match core_session
                .poll(real_tls::NOW_US, now)
                .expect("Core attach")
            {
                CoreAttachEvent::GrantOnlyCommitted(_) => panic!("unexpected grant-only on static test"),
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
                EdgeAttachEvent::GrantOnlyAttached(_) => panic!("unexpected grant-only on static test"),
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
    assert_eq!(
        edge_session.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
    assert_eq!(
        core_session.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    assert_eq!(
        core_session.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
    assert_eq!(
        edge_session.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    assert!(!core_session.credit.ledger.has_outstanding_inbound());
    assert!(!edge_session.credit.ledger.has_outstanding_inbound());
    // Request Edge first, while its response-release credit is still pending.
    // Its FIN must follow that credit. Core remains open until explicitly asked.
    edge_session.finish_attach().unwrap();
    edge_session.finish_attach().unwrap();
    assert_eq!(edge_session.fin_status(), AttachFinStatus::Pending);
    assert_eq!(core_session.fin_status(), AttachFinStatus::NotRequested);
    let credit_deadline = Instant::now() + Duration::from_secs(10);
    let mut core_saw_fin = false;
    loop {
        match core_session
            .poll(real_tls::NOW_US, now)
            .expect("Core credit and Edge FIN")
        {
            CoreAttachEvent::Fin { id, outcome } => {
                assert_eq!(id, core_attached.stream);
                assert_eq!(outcome, FinOutcome::HalfClosedRemote);
                assert!(!core_saw_fin, "duplicate Edge FIN");
                core_saw_fin = true;
            }
            CoreAttachEvent::Idle => {}
            other => panic!("unexpected Core event: {other:?}"),
        }
        match edge_session
            .poll(real_tls::NOW_US, now)
            .expect("Edge credit and FIN")
        {
            EdgeAttachEvent::Idle => {}
            other => panic!("unexpected Edge event: {other:?}"),
        }
        if core_saw_fin
            && edge_session.fin_status() == AttachFinStatus::Sent
            && edge_session
                .credit
                .ledger
                .outbound_available(Lane::Attach)
                .unwrap()
                == edge_session
                    .io
                    .outbound_limits()
                    .lanes()
                    .ceiling(Lane::Attach.code())
                    .unwrap()
            && core_session
                .credit
                .ledger
                .outbound_available(Lane::Attach)
                .unwrap()
                == core_session
                    .io
                    .outbound_limits()
                    .lanes()
                    .ceiling(Lane::Attach.code())
                    .unwrap()
        {
            break;
        }
        assert!(
            Instant::now() < credit_deadline,
            "ATTACH credit/Edge FIN did not settle"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!edge_session.attach_stream_closed());
    assert!(!core_session.attach_stream_closed());
    assert_eq!(
        core_session.server.streams.state(core_attached.stream),
        Some(crate::v4_stream::StreamState::HalfClosedRemote)
    );
    assert_eq!(core_session.fin_status(), AttachFinStatus::NotRequested);
    core_session.finish_attach().unwrap();
    core_session.finish_attach().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut edge_saw_fin = false;
    loop {
        match core_session.poll(real_tls::NOW_US, now).expect("Core FIN") {
            CoreAttachEvent::Idle => {}
            other => panic!("unexpected Core event: {other:?}"),
        }
        match edge_session
            .poll(real_tls::NOW_US, now)
            .expect("Edge receives FIN")
        {
            EdgeAttachEvent::Frame(frame) if frame.header().kind() == FrameKind::StreamFin => {
                assert_eq!(frame.header().stream_id(), edge_attached.stream.raw());
                assert!(!edge_saw_fin, "duplicate Core FIN");
                edge_saw_fin = true;
            }
            EdgeAttachEvent::Idle => {}
            other => panic!("unexpected Edge event: {other:?}"),
        }
        if edge_saw_fin
            && edge_session.attach_stream_closed()
            && core_session.attach_stream_closed()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "ATTACH FIN exchange did not settle"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(edge_session.fin_status(), AttachFinStatus::Sent);
    assert_eq!(core_session.fin_status(), AttachFinStatus::Sent);
    assert_eq!(
        edge_session.credit.mux.stream_state(edge_attached.stream),
        None
    );
    assert_eq!(
        core_session.credit.mux.stream_state(core_attached.stream),
        None
    );
    assert_eq!(
        core_session.server.streams.state(core_attached.stream),
        None
    );
    assert_eq!(core_session.server.state, ServerState::Closed);
    assert_eq!(
        edge_session.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
    assert_eq!(
        core_session.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    assert_eq!(
        core_session.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
    assert_eq!(
        edge_session.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    edge_session.finish_attach().unwrap();
    core_session.finish_attach().unwrap();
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
    let clearance = boreas_pki::v4_static::ReuseClearance {
        address: boreas_pki::v4_static::V4Address::new(old.address()),
        assignment_id: old.assignment_id(),
        assignment_epoch: old.assignment_epoch(),
        anchor_generation: old.anchor_generation(),
        ended_permit_seq: Some(old.permit_seq()),
        ended_session_id: Some(old.session_id()),
        evidence: [0x72; 32],
    };
    let mut stale = clearance;
    stale.ended_permit_seq = Some(old.permit_seq() + 1);
    assert!(
        crate::v4_static_recovery::restore_reusable_static_ledger(
            &assignment,
            &core_attached.grant,
            old,
            [0x71; 32],
            &stale,
        )
        .is_err()
    );
    assert!(
        crate::v4_static_recovery::restore_reusable_static_ledger(
            &assignment,
            &core_attached.grant,
            old,
            [0; 32],
            &clearance,
        )
        .is_err()
    );
    let mut ledger = crate::v4_static_recovery::restore_reusable_static_ledger(
        &assignment,
        &core_attached.grant,
        old,
        [0x71; 32],
        &clearance,
    )
    .expect("verified old holder can be restored and cleared with authority evidence");
    let mut request = old.to_ledger_request(None);
    let mut facts = boreas_pki::v4_static::AttachmentFacts {
        net_id: old.net_id(),
        session_id: old.session_id(),
        subject: old.subject_hash(),
        identity_generation: old.identity_generation(),
        access_epoch: old.access_epoch(),
        attach_epoch: old.attach_epoch(),
        target_core_id: old.anchor_core(),
        target_core_generation: old.anchor_generation(),
        instance_id: None,
    };
    assert!(
        ledger.acquire(&facts, &request).is_err(),
        "old permit must not replay"
    );
    request.permit_seq += 1;
    request.permit_id = [0xa4; 16];
    request.session_id = [0xa5; 16];
    request.attach_epoch += 1;
    facts.session_id = request.session_id;
    facts.attach_epoch = request.attach_epoch;
    ledger
        .acquire(&facts, &request)
        .expect("new session after exact clearance");
    assert!(
        ledger.clear_for_reuse(&clearance).is_err(),
        "old clearance cannot clear new holder"
    );

    // A real attached session must continue pumping its negotiated keepalive;
    // successful ATTACH alone does not prove either Ping or Pong was flushed.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(matches!(
            edge_session.poll(real_tls::NOW_US, now).unwrap(),
            EdgeAttachEvent::Idle
        ));
        assert!(matches!(
            core_session.poll(real_tls::NOW_US, now).unwrap(),
            CoreAttachEvent::Idle
        ));
        let matched = if use_wss {
            edge_session.io.wss_matched_pongs().unwrap_or(0) > 0
        } else {
            let edge_stats = edge_session.io.direct_control_stats();
            let core_stats = core_session.io.direct_control_stats();
            edge_stats.probes_sent > 0
                && edge_stats.echoes_matched > 0
                && core_stats.echoes_sent > 0
                && core_stats.probes_sent == 0
        };
        if matched {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "attached session did not match heartbeat echo"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Even a responsive transport cannot extend signed attachment/permit
    // lifetimes. The boundary is exclusive on both peers.
    let invalid_time = if rollback {
        real_tls::NOW_US - 1
    } else {
        edge_attached
            .grant
            .validity()
            .1
            .min(edge_attached.permit.validity().1)
    };
    assert!(matches!(
        edge_session.poll(invalid_time, now),
        Err(AttachError::Expired)
    ));
    assert!(matches!(
        core_session.poll(invalid_time, now),
        Err(AttachError::Expired)
    ));
    assert!(matches!(
        edge_session.poll(real_tls::NOW_US, now),
        Err(AttachError::Expired)
    ));
    assert!(matches!(
        core_session.poll(real_tls::NOW_US, now),
        Err(AttachError::Expired)
    ));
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
            signed_permit: Some(&core_attached.signed_permit),
            verified_grant: &core_attached.grant,
            verified_permit: Some(&core_attached.permit),
            assignment: Some(&assignment),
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
            signed_permit: Some(&core_attached.signed_permit),
            verified_grant: &core_attached.grant,
            verified_permit: Some(&core_attached.permit),
            assignment: Some(&assignment),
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
            signed_permit: Some(&core_attached.signed_permit),
            verified_grant: &core_attached.grant,
            verified_permit: Some(&core_attached.permit),
            assignment: Some(&assignment),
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
            signed_permit: Some(&core_attached.signed_permit),
            verified_grant: &core_attached.grant,
            verified_permit: Some(&core_attached.permit),
            assignment: Some(&assignment),
            now_us: real_tls::NOW_US,
        })
        .expect("exact edge ingest");
    assert_eq!(
        edge_probe.ingest(EdgeAttachIngestRequest {
            signed_grant: &conflicting_grant,
            signed_permit: Some(&core_attached.signed_permit),
            verified_grant: &core_attached.grant,
            verified_permit: Some(&core_attached.permit),
            assignment: Some(&assignment),
            now_us: real_tls::NOW_US,
        }),
        Err(AttachCommitError::Rejected)
    );
    edge_session.terminate_authorization(now);
    core_session.terminate_authorization(now);
    assert!(edge_session.attached().is_none());
    assert!(core_session.committed().is_none());
    assert!(matches!(
        edge_session.poll(real_tls::NOW_US, now),
        Err(AttachError::Expired)
    ));
    assert!(matches!(
        core_session.poll(real_tls::NOW_US, now),
        Err(AttachError::Expired)
    ));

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
    let ledger = crate::v4_static_recovery::restore_reusable_static_ledger(
        &assignment,
        &core_attached.grant,
        old,
        [0x71; 32],
        &clearance,
    )
    .unwrap();
    let guard = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            class,
            auth,
            granted,
            MonoTime::from_millis(expires_ms),
        )
        .unwrap(),
    );
    let previous = Some(old.position());
    let previous_epoch = Some(core_attached.grant.attach_epoch());
    let request = AttachRequest::from_initial_access(
        &initial,
        LOCAL_TARGET,
        core_attached.grant.attach_epoch() + 1,
        [0x92; 32],
        real_tls::NOW_US + 40_000,
    )
    .unwrap();
    let mut edge_session = attach_edge(
        edge_exchange,
        keepalive,
        EdgeAttachInput {
            initial_access: initial.clone(),
            core: material.verified_core_operational(),
            assignment: Some(assignment.clone()),
            admission: guard,
            local_target,
            previous_attach_epoch: previous_epoch,
            previous_permit: previous,
        },
        request,
        REQUEST_ID + 1,
        [0x67; 16],
        real_tls::NOW_US,
        now,
        Box::new(EdgeRecorder(Arc::new(Mutex::new(EdgeRecord::default())))),
    )
    .unwrap();
    let core_operational = material.verified_core_operational();
    let core_admission = core_guard(
        &core_exchange,
        &initial,
        &core_operational,
        real_tls::NOW_US,
        now,
    );
    let mut core_session = attach_core(
        core_exchange,
        keepalive,
        CoreAttachInput {
            admission: core_admission,
            initial_access: initial.clone(),
            assignment: Some(assignment.clone()),
            core: material.verified_core_operational(),
            attachment_signer: material.attachment_signer(new_binding),
            dynamic_enabled: false,
            permit_signer: material.static_permit_signer(),
            ledger,
            local_target,
            previous_attach_epoch: previous_epoch,
            previous_permit: previous,
        },
        Box::new(CoreRecorder(Arc::new(Mutex::new(CoreRecord::default())))),
        real_tls::NOW_US,
        now,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut new_edge = None;
    let mut new_core = None;
    while new_edge.is_none() || new_core.is_none() {
        if new_edge.is_none()
            && let EdgeAttachEvent::Attached(value) =
                edge_session.poll(real_tls::NOW_US, now).unwrap()
        {
            new_edge = Some(value);
        }
        if new_core.is_none()
            && let CoreAttachEvent::Committed(value) =
                core_session.poll(real_tls::NOW_US, now).unwrap()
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
    assert_eq!(
        new_edge.grant.attach_epoch(),
        core_attached.grant.attach_epoch() + 1
    );

    // Exercise the reverse close ordering on the second real transport.
    core_session.finish_attach().unwrap();
    let mut edge_saw_fin = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match edge_session.poll(real_tls::NOW_US, now).unwrap() {
            EdgeAttachEvent::Frame(frame) if frame.header().kind() == FrameKind::StreamFin => {
                assert_eq!(frame.header().stream_id(), new_edge.stream.raw());
                assert!(!edge_saw_fin);
                edge_saw_fin = true;
            }
            EdgeAttachEvent::Idle => {}
            other => panic!("unexpected Edge event: {other:?}"),
        }
        match core_session.poll(real_tls::NOW_US, now).unwrap() {
            CoreAttachEvent::Idle => {}
            other => panic!("unexpected Core event: {other:?}"),
        }
        if edge_saw_fin && core_session.fin_status() == AttachFinStatus::Sent {
            break;
        }
        assert!(Instant::now() < deadline, "Core-first FIN did not arrive");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!edge_session.attach_stream_closed());
    edge_session.finish_attach().unwrap();
    let mut core_saw_fin = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match core_session.poll(real_tls::NOW_US, now).unwrap() {
            CoreAttachEvent::Fin { id, outcome } => {
                assert_eq!(id, new_core.stream);
                assert_eq!(outcome, FinOutcome::Closed);
                assert!(!core_saw_fin);
                core_saw_fin = true;
            }
            CoreAttachEvent::Idle => {}
            other => panic!("unexpected Core event: {other:?}"),
        }
        match edge_session.poll(real_tls::NOW_US, now).unwrap() {
            EdgeAttachEvent::Idle => {}
            other => panic!("unexpected Edge event: {other:?}"),
        }
        if core_saw_fin
            && edge_session.attach_stream_closed()
            && core_session.attach_stream_closed()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Core-first FIN exchange did not settle"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(edge_session.credit.mux.stream_state(new_edge.stream), None);
    assert_eq!(core_session.server.streams.state(new_core.stream), None);
    assert_eq!(
        edge_session.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
    assert_eq!(
        core_session.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    assert_eq!(
        edge_session.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    assert_eq!(
        core_session.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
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

fn accounting_test_frame(kind: FrameKind, stream: u32, body: &[u8]) -> Frame {
    let header = FrameHeader::new(kind, stream, body.len() as u32).unwrap();
    let mut bytes = header.encode().to_vec();
    bytes.extend_from_slice(body);
    boreas_proto::v4::Decoder::new()
        .push(&bytes)
        .unwrap()
        .into_frame()
        .unwrap()
}

#[test]
fn attach_credit_applies_cumulative_updates_and_rejects_future_release() {
    let mut ceilings = [0; 8];
    ceilings[usize::from(Lane::Attach.code()) - 1] = 64;
    let limits = crate::v4_credit::LaneLimits::new(ceilings);
    let mut lanes = [Budget::ZERO; 8];
    let budget = Budget::new(80, 1);
    lanes[usize::from(Lane::Attach.code()) - 1] = budget;
    let mut state = AttachCredit {
        ledger: IoCredit::new(limits, limits).unwrap(),
        mux: MuxDriver::new(Role::Initiator, 1).unwrap(),
        queue: MuxQueue::new(
            QueueConfig::new(budget, Budget::ZERO, lanes, lanes, Budget::ZERO).unwrap(),
        ),
        outbound: None,
        release: None,
        address_release: None,
    };
    let reservation = state
        .ledger
        .enqueue_data(&mut state.queue, Lane::Attach, 10, ())
        .unwrap();
    assert_eq!(state.ledger.outbound_sent(Lane::Attach), 0);
    state.ledger.mark_sent(reservation).unwrap();
    let update = |total| {
        let credit = ConnCredit::new(LaneId::new(Lane::Attach.code()).unwrap(), total);
        accounting_test_frame(FrameKind::ConnCredit, 0, &credit.encode())
    };
    state.apply(&update(6)).unwrap();
    state.apply(&update(6)).unwrap();
    state.apply(&update(4)).unwrap();
    assert_eq!(state.ledger.outbound_available(Lane::Attach), Ok(60));
    assert!(state.apply(&update(11)).is_err());
    assert!(state.ledger.is_poisoned());
}

#[test]
fn attach_credit_mirror_fin_and_reset_do_not_release_sent_credit() {
    let mut ceilings = [0; 8];
    ceilings[usize::from(Lane::Attach.code()) - 1] = 32;
    let limits = crate::v4_credit::LaneLimits::new(ceilings);
    let mut lanes = [Budget::ZERO; 8];
    let budget = Budget::new(48, 1);
    lanes[usize::from(Lane::Attach.code()) - 1] = budget;
    let mut state = AttachCredit {
        ledger: IoCredit::new(limits, limits).unwrap(),
        mux: MuxDriver::new(Role::Initiator, 1).unwrap(),
        queue: MuxQueue::new(
            QueueConfig::new(budget, Budget::ZERO, lanes, lanes, Budget::ZERO).unwrap(),
        ),
        outbound: None,
        release: None,
        address_release: None,
    };
    let id = StreamId::from_wire(1).unwrap();
    state.edge_open(id).unwrap();
    let reservation = state
        .ledger
        .enqueue_data(&mut state.queue, Lane::Attach, 10, ())
        .unwrap();
    state.ledger.mark_sent(reservation).unwrap();
    let fin = accounting_test_frame(FrameKind::StreamFin, id.raw(), &[]);
    assert!(matches!(
        state.classify(&fin).unwrap(),
        DriverEvent::Fin {
            outcome: FinOutcome::HalfClosedRemote,
            ..
        }
    ));
    let reset = accounting_test_frame(FrameKind::StreamRst, id.raw(), &[0, 1]);
    assert!(matches!(
        state.classify(&reset).unwrap(),
        DriverEvent::Reset {
            outcome: ResetOutcome::Applied { .. },
            ..
        }
    ));
    assert_eq!(state.ledger.outbound_sent(Lane::Attach), 10);
    assert_eq!(state.ledger.outbound_available(Lane::Attach), Ok(22));
}

#[test]
fn fin_request_and_reset_progress_are_honest_and_idempotent() {
    let mut fin = AttachFin::new();
    fin.request().unwrap();
    fin.request().unwrap();
    assert_eq!(fin.status, AttachFinStatus::Pending);
    fin.remote_fin(FinOutcome::HalfClosedRemote);
    assert!(!fin.complete());
    fin.remote_reset(ResetOutcome::Applied {
        class: Lane::Attach,
    });
    assert_eq!(fin.status, AttachFinStatus::Reset);
    assert!(!fin.complete());
    assert_eq!(fin.request(), Err(AttachError::WrongState));

    // A queued FIN cannot be discarded on reset; only the real flush advances
    // the status, and reset never counts as a successful bilateral FIN.
    let mut fin = AttachFin::new();
    fin.request().unwrap();
    fin.status = AttachFinStatus::Queued;
    fin.remote_reset(ResetOutcome::Applied {
        class: Lane::Attach,
    });
    assert_eq!(fin.status, AttachFinStatus::Queued);
    fin.flushed();
    assert_eq!(fin.status, AttachFinStatus::Sent);
    assert!(!fin.complete());

    let mut fin = AttachFin::new();
    fin.remote_fin(FinOutcome::Ignored);
    fin.remote_reset(ResetOutcome::Ignored);
    assert!(!fin.remote_fin);
    fin.request().unwrap();
    assert_eq!(fin.status, AttachFinStatus::Pending);
}

// The Core ATTACH owner intentionally is not converted into a business owner
// here. Observe the real wire on that same Core transport instead, without
// constructing a guard or pretending Core-side business admission happened.
fn real_edge_handoff(use_wss: bool) {
    let material = real_tls::material();
    let (edge, core) = if use_wss {
        real_tls::wss_pair(&material.edge_client(), &material.core_acceptor())
    } else {
        real_tls::pair(&material.edge_client(), &material.core_acceptor())
    };
    let (edge_exchange, core_exchange) = hello_pair_for_classes(
        edge.unwrap(),
        core.unwrap(),
        &[Lane::Attach, Lane::Business],
    );
    let binding = ChannelBinding::from_exporter(edge_exchange.channel_binding());
    let now = MonoTime::from_millis(0);
    let initial = material.verified_initial_access();
    let assignment = material.verified_static_assignment();
    let core = material.verified_core_operational();
    let class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).unwrap(),
        generation: NonZeroU64::new(initial.identity_generation()).unwrap(),
    };
    let caps = CapabilitySet::from_bits(u32::from(initial.capabilities().bits())).unwrap();
    let guard = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            class,
            AuthEpoch::from_raw(initial.auth_epoch()).unwrap(),
            caps,
            MonoTime::from_millis((initial.expires() - real_tls::NOW_US) / 1_000),
        )
        .unwrap(),
    );
    let target = LocalCoreTarget::from_verified(LOCAL_TARGET).unwrap();
    let keepalive = WsKeepaliveInterval::new(1).unwrap();
    let request = AttachRequest::from_initial_access(
        &initial,
        LOCAL_TARGET,
        1,
        CLIENT_NONCE,
        real_tls::NOW_US + 40_000,
    )
    .unwrap();
    let mut edge = attach_edge(
        edge_exchange,
        keepalive,
        EdgeAttachInput {
            initial_access: initial.clone(),
            core: core.clone(),
            assignment: Some(assignment.clone()),
            admission: guard,
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        request,
        REQUEST_ID,
        REQUEST_KEY,
        real_tls::NOW_US,
        now,
        Box::new(EdgeRecorder(Arc::new(Mutex::new(EdgeRecord::default())))),
    )
    .unwrap();
    let core_admission = core_guard(&core_exchange, &initial, &core, real_tls::NOW_US, now);
    let mut core = attach_core(
        core_exchange,
        keepalive,
        CoreAttachInput {
            admission: core_admission,
            initial_access: initial.clone(),
            assignment: Some(assignment.clone()),
            core,
            attachment_signer: material.attachment_signer(binding),
            permit_signer: material.static_permit_signer(),
            dynamic_enabled: false,
            ledger: StaticPermitLedger::new(initial.net_id()).unwrap(),
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        Box::new(CoreRecorder(Arc::new(Mutex::new(CoreRecord::default())))),
        real_tls::NOW_US,
        now,
    )
    .unwrap();

    // Consuming failure returns the real owner, usable to continue the exchange.
    let (error, returned) = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Err(value) => value,
        Ok(_) => panic!("handoff before ingest"),
    };
    assert_eq!(error, BridgeError::Busy);
    edge = *returned;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut attached = None;
    let mut committed = false;
    while attached.is_none() || !committed {
        if attached.is_none()
            && let EdgeAttachEvent::Attached(value) = edge.poll(real_tls::NOW_US, now).unwrap()
        {
            attached = Some(value);
        }
        if !committed
            && let CoreAttachEvent::Committed(_) = core.poll(real_tls::NOW_US, now).unwrap()
        {
            committed = true;
        }
        assert!(Instant::now() < deadline, "real ATTACH did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
    let attached = attached.unwrap();
    edge.finish_attach().unwrap();
    let (error, returned) = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Err(value) => value,
        Ok(_) => panic!("handoff with only a requested FIN"),
    };
    assert_eq!(error, BridgeError::Busy);
    edge = *returned;
    core.finish_attach().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !edge.attach_stream_closed() || !core.attach_stream_closed() {
        edge.poll(real_tls::NOW_US, now).unwrap();
        core.poll(real_tls::NOW_US, now).unwrap();
        assert!(
            Instant::now() < deadline,
            "real bilateral FIN did not finish"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        edge.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
    assert_eq!(
        edge.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    assert!(matches!(
        edge.guard().attachment_state(now),
        State::Current(_)
    ));
    assert!(matches!(edge.guard().address_state(now), State::Current(_)));

    // The conversion checks caller time, but never mutates on rejection.
    let (error, returned) = match edge.into_business_session(real_tls::NOW_US - 1, now, 1, 2) {
        Err(value) => value,
        Ok(_) => panic!("rollback accepted"),
    };
    assert_eq!(error, BridgeError::Authorization);
    edge = *returned;
    let (error, returned) = match edge.into_business_session(attached.grant.validity().1, now, 1, 2)
    {
        Err(value) => value,
        Ok(_) => panic!("expired attachment accepted"),
    };
    assert_eq!(error, BridgeError::Authorization);
    edge = *returned;
    let (error, returned) =
        match edge.into_business_session(real_tls::NOW_US, attached.address.valid_until, 1, 2) {
            Err(value) => value,
            Ok(_) => panic!("expired monotonic authorization accepted"),
        };
    assert_eq!(error, BridgeError::Authorization);
    edge = *returned;

    // A lower-transport output owned by ATTACH must be flushed by that owner.
    let duplicate = ConnCredit::new(LaneId::new(Lane::Attach.code()).unwrap(), 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !edge
        .io
        .queue_frame(duplicate.header().unwrap(), &duplicate.encode())
        .unwrap()
    {
        edge.poll(real_tls::NOW_US, now).unwrap();
        core.poll(real_tls::NOW_US, now).unwrap();
        assert!(Instant::now() < deadline, "writer remained busy");
    }
    let (error, returned) = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Err(value) => value,
        Ok(_) => panic!("untracked write was lost"),
    };
    assert_eq!(error, BridgeError::Busy);
    edge = *returned;
    let deadline = Instant::now() + Duration::from_secs(10);
    while edge.io.has_untracked_output() {
        edge.poll(real_tls::NOW_US, now).unwrap();
        core.poll(real_tls::NOW_US, now).unwrap();
        assert!(Instant::now() < deadline, "queued credit did not flush");
    }

    // Replay the same real cumulative watermark as a pending update. This is
    // idempotent on the peer and proves it moves, rather than being reset.
    edge.credit.release = Some(ATTACH_RESPONSE_LEN as u64);
    let mut business = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("handoff failed: {error:?}"),
    };
    assert!(matches!(
        business.guard().attachment_state(now),
        State::Current(_)
    ));
    assert!(matches!(
        business.guard().address_state(now),
        State::Current(_)
    ));
    let open = StreamOpen::new(StreamOpenFields {
        class: Lane::Business.code(),
        request_id: 0,
        auth_epoch: initial.auth_epoch(),
        target_core: LOCAL_TARGET,
        capability: CapabilitySet::BUSINESS.bits(),
        address_ref: attached.address.address_ref.as_bytes(),
        idempotency_key: [0; 16],
    });
    let id = business.open(open, now).unwrap();
    assert_eq!(
        id.raw(),
        attached.stream.raw() + 2,
        "dispatch ID history was reset"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_credit = false;
    let mut saw_open = false;
    let mut sent_request_credit = false;
    let mut request_credit_flushed = false;
    let mut edge_ready_for_reset = false;
    while !saw_credit || !saw_open || !request_credit_flushed || !edge_ready_for_reset {
        assert!(
            business
                .poll_authorized(now, real_tls::NOW_US)
                .unwrap()
                .is_none()
        );
        if let Some(frame) = core.io.poll_frame().unwrap() {
            match frame.header().kind() {
                FrameKind::ConnCredit => {
                    let credit = ConnCredit::parse_frame(&frame).unwrap();
                    assert_eq!(credit.lane().code(), Lane::Attach.code());
                    if credit.released_total() != 0 {
                        assert_eq!(credit.released_total(), ATTACH_RESPONSE_LEN as u64);
                        saw_credit = true;
                    }
                }
                FrameKind::StreamOpen => {
                    assert_eq!(frame.header().stream_id(), id.raw());
                    assert_eq!(StreamOpen::parse(frame.payload()).unwrap(), open);
                    saw_open = true;
                }
                other => panic!("unexpected frame after handoff: {other:?}"),
            }
        }
        if saw_open && !sent_request_credit {
            let request_credit = ConnCredit::new(
                LaneId::new(Lane::Attach.code()).unwrap(),
                ATTACH_REQUEST_LEN as u64,
            );
            if core
                .io
                .queue_frame(request_credit.header().unwrap(), &request_credit.encode())
                .unwrap()
            {
                sent_request_credit = true;
            }
        }
        if sent_request_credit && !request_credit_flushed {
            request_credit_flushed = core.io.flush_queued().unwrap();
        }
        if saw_open && saw_credit && request_credit_flushed && !edge_ready_for_reset {
            match business.finish(id, now) {
                Ok(()) => edge_ready_for_reset = true,
                Err(BridgeError::Busy) => {}
                Err(error) => panic!("business OPEN was not usable: {error:?}"),
            }
        }
        assert!(
            Instant::now() < deadline,
            "handoff output did not reach peer"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    // The following reset is ordered after the credit on the same real stream.
    // Receiving it proves the bridge accepted the old ATTACH watermark; a
    // reset sender ledger would reject that watermark as beyond bytes sent.
    let reset_header = FrameHeader::new(FrameKind::StreamRst, id.raw(), 2).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !core
        .io
        .queue_frame(reset_header, &7u16.to_be_bytes())
        .unwrap()
    {
        business.poll_authorized(now, real_tls::NOW_US).unwrap();
        core.io.flush_queued().unwrap();
        assert!(Instant::now() < deadline, "Core reset queue remained busy");
    }
    let mut saw_reset = false;
    while !saw_reset {
        core.io.flush_queued().unwrap();
        match business.poll_authorized(now, real_tls::NOW_US).unwrap() {
            Some(crate::v4_business_session::SessionEvent::Reset {
                id: received,
                code: 7,
            }) => {
                assert_eq!(received, id);
                saw_reset = true;
            }
            None => {}
            other => panic!("unexpected post-handoff event: {other:?}"),
        }
        assert!(Instant::now() < deadline, "post-credit reset not delivered");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn real_direct_edge_attach_to_business_handoff() {
    real_edge_handoff(false);
}

#[test]
fn real_wss_edge_attach_to_business_handoff() {
    real_edge_handoff(true);
}

pub(crate) struct RuntimeAttachFixture {
    pub(crate) material: real_tls::Material,
    pub(crate) initial: VerifiedInitialAccess,
    pub(crate) attached: Box<EdgeAttached>,
    pub(crate) edge: BusinessSession,
    pub(crate) core: BusinessSession,
}

/// Test-only vertical driver: real named TLS, HELLO, signed ATTACH, durable
/// recorder, bilateral FIN and original-transport handoff. No authority is
/// manufactured here; its caller still needs peer address/revocation evidence.
pub(crate) fn runtime_attached_pair() -> RuntimeAttachFixture {
    bilateral_attached_pair(false)
}

/// One real ATTACH exchange driven to `Attached` on both peers but stopped
/// immediately before either owner hands its transport to BUSINESS.
pub(crate) struct AttachedOwners {
    material: real_tls::Material,
    initial: VerifiedInitialAccess,
    attached: Box<EdgeAttached>,
    edge: EdgeAttachSession,
    core: CoreAttachSession,
    /// Owning dynamic bundle retained by this pair only after the dynamic
    /// test has installed it on both owners. Tests clone it back into a
    /// bundle for every negative case so the guard keeps the real proof.
    dynamic: Option<OwnedDynamicLeaseBundle>,
}

/// A peer the Core holds no static assignment for may only bootstrap a dynamic
/// lease. Its validly authorized *static* request must be refused before the
/// Core signs or durably commits anything.
#[test]
fn static_request_without_a_core_assignment_is_refused_before_commit() {
    let material = real_tls::material();
    let (edge, core) = real_tls::pair(&material.edge_client(), &material.core_acceptor());
    let (edge_exchange, core_exchange) =
        hello_pair_for_classes(edge.unwrap(), core.unwrap(), &[Lane::Attach, Lane::Business]);
    let binding = ChannelBinding::from_exporter(edge_exchange.channel_binding());
    let now = MonoTime::from_millis(1);
    let initial = material.verified_initial_access();
    let operational = material.verified_core_operational();
    let target = LocalCoreTarget::from_verified(LOCAL_TARGET).unwrap();
    let keepalive = WsKeepaliveInterval::new(1).unwrap();
    let request = AttachRequest::from_initial_access(
        &initial,
        LOCAL_TARGET,
        1,
        CLIENT_NONCE,
        real_tls::NOW_US + 40_000,
    )
    .unwrap();
    assert!(!request.is_dynamic_bootstrap());
    let mut edge = attach_edge(
        edge_exchange,
        keepalive,
        EdgeAttachInput {
            initial_access: initial.clone(),
            core: operational.clone(),
            assignment: Some(material.verified_static_assignment()),
            admission: core_guard(&core_exchange, &initial, &operational, real_tls::NOW_US, now),
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        request,
        REQUEST_ID,
        REQUEST_KEY,
        real_tls::NOW_US,
        now,
        Box::new(EdgeRecorder(Arc::new(Mutex::new(EdgeRecord::default())))),
    )
    .unwrap();
    let record = Arc::new(Mutex::new(CoreRecord::default()));
    let admission = core_guard(&core_exchange, &initial, &operational, real_tls::NOW_US, now);
    let mut core = attach_core(
        core_exchange,
        keepalive,
        CoreAttachInput {
            admission,
            initial_access: initial.clone(),
            assignment: None,
            core: operational,
            attachment_signer: material.attachment_signer(binding),
            permit_signer: material.static_permit_signer(),
            dynamic_enabled: true,
            ledger: StaticPermitLedger::new(initial.net_id()).unwrap(),
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        Box::new(CoreRecorder(record.clone())),
        real_tls::NOW_US,
        now,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let refusal = loop {
        let _ = edge.poll(real_tls::NOW_US, now);
        match core.poll(real_tls::NOW_US, now) {
            Err(error) => break error,
            Ok(CoreAttachEvent::Committed(_)) => panic!("static attach without an assignment"),
            Ok(_) => assert!(Instant::now() < deadline, "no decision"),
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(refusal, AttachError::AccessMismatch);
    assert_eq!(record.lock().unwrap().calls, 0, "nothing was committed");
}

fn drive_attached_owners(use_wss: bool) -> AttachedOwners {
    let material = real_tls::material();
    let (edge, core) = if use_wss {
        real_tls::wss_pair(&material.edge_client(), &material.core_acceptor())
    } else {
        real_tls::pair(&material.edge_client(), &material.core_acceptor())
    };
    let (edge_exchange, core_exchange) = hello_pair_for_classes(
        edge.unwrap(),
        core.unwrap(),
        &[Lane::Attach, Lane::Business],
    );
    let binding = ChannelBinding::from_exporter(edge_exchange.channel_binding());
    let now = MonoTime::from_millis(1);
    let initial = material.verified_initial_access();
    let assignment = material.verified_static_assignment();
    let core = material.verified_core_operational();
    let class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).unwrap(),
        generation: NonZeroU64::new(initial.identity_generation()).unwrap(),
    };
    let caps = CapabilitySet::from_bits(u32::from(initial.capabilities().bits())).unwrap();
    let guard = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            class,
            AuthEpoch::from_raw(initial.auth_epoch()).unwrap(),
            caps,
            MonoTime::from_millis((initial.expires() - real_tls::NOW_US) / 1_000),
        )
        .unwrap(),
    );
    let target = LocalCoreTarget::from_verified(LOCAL_TARGET).unwrap();
    let keepalive = WsKeepaliveInterval::new(1).unwrap();
    let request = AttachRequest::from_initial_access(
        &initial,
        LOCAL_TARGET,
        1,
        CLIENT_NONCE,
        real_tls::NOW_US + 40_000,
    )
    .unwrap();
    let mut edge = attach_edge(
        edge_exchange,
        keepalive,
        EdgeAttachInput {
            initial_access: initial.clone(),
            core: core.clone(),
            assignment: Some(assignment.clone()),
            admission: guard,
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        request,
        REQUEST_ID,
        REQUEST_KEY,
        real_tls::NOW_US,
        now,
        Box::new(EdgeRecorder(Arc::new(Mutex::new(EdgeRecord::default())))),
    )
    .unwrap();
    let core_admission = core_guard(&core_exchange, &initial, &core, real_tls::NOW_US, now);
    let mut core = attach_core(
        core_exchange,
        keepalive,
        CoreAttachInput {
            admission: core_admission,
            initial_access: initial.clone(),
            assignment: Some(assignment.clone()),
            core,
            attachment_signer: material.attachment_signer(binding),
            permit_signer: material.static_permit_signer(),
            dynamic_enabled: false,
            ledger: StaticPermitLedger::new(initial.net_id()).unwrap(),
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        Box::new(CoreRecorder(Arc::new(Mutex::new(CoreRecord::default())))),
        real_tls::NOW_US,
        now,
    )
    .unwrap();

    let (error, returned) = match Box::new(core).into_business_session(real_tls::NOW_US, now, 1, 2)
    {
        Err(value) => value,
        Ok(_) => panic!("Core handed off before commit"),
    };
    assert_eq!(error, BridgeError::Busy);
    core = *returned;
    // Consuming failure returns the real owner, usable to continue the exchange.
    let (error, returned) = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Err(value) => value,
        Ok(_) => panic!("handoff before ingest"),
    };
    assert_eq!(error, BridgeError::Busy);
    edge = *returned;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut attached = None;
    let mut committed = false;
    while attached.is_none() || !committed {
        if attached.is_none()
            && let EdgeAttachEvent::Attached(value) = edge.poll(real_tls::NOW_US, now).unwrap()
        {
            attached = Some(value);
        }
        if !committed
            && let CoreAttachEvent::Committed(_) = core.poll(real_tls::NOW_US, now).unwrap()
        {
            committed = true;
        }
        assert!(Instant::now() < deadline, "real ATTACH did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
    let attached = attached.unwrap();
    edge.finish_attach().unwrap();
    let (error, returned) = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Err(value) => value,
        Ok(_) => panic!("handoff with only a requested FIN"),
    };
    assert_eq!(error, BridgeError::Busy);
    edge = *returned;
    core.finish_attach().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !edge.attach_stream_closed() || !core.attach_stream_closed() {
        edge.poll(real_tls::NOW_US, now).unwrap();
        core.poll(real_tls::NOW_US, now).unwrap();
        assert!(
            Instant::now() < deadline,
            "real bilateral FIN did not finish"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        core.dispatch.next_peer_id().unwrap().raw(),
        attached.stream.raw() + 2
    );
    assert_eq!(
        core.credit.ledger.outbound_sent(Lane::Attach),
        ATTACH_RESPONSE_LEN as u64
    );
    assert_eq!(
        core.credit.ledger.inbound_released(Lane::Attach),
        ATTACH_REQUEST_LEN as u64
    );
    // An unsent, real cumulative watermark moves with the original ledger.
    core.credit.release = Some(ATTACH_REQUEST_LEN as u64);
    AttachedOwners {
        material,
        initial,
        attached,
        edge,
        core,
        dynamic: None,
    }
}

fn bilateral_attached_pair(use_wss: bool) -> RuntimeAttachFixture {
    let AttachedOwners {
        material,
        initial,
        attached,
        edge,
        core,
        dynamic: _,
    } = drive_attached_owners(use_wss);
    let now = MonoTime::from_millis(1);
    let b = match Box::new(core).into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("Core handoff failed: {error:?}"),
    };
    let a = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("Edge handoff failed: {error:?}"),
    };
    RuntimeAttachFixture {
        material,
        initial,
        attached,
        edge: a,
        core: b,
    }
}

fn real_bilateral_handoff(use_wss: bool) {
    let fixture = bilateral_attached_pair(use_wss);
    let (mut a, mut b, initial, attached) = (
        fixture.edge,
        fixture.core,
        fixture.initial,
        fixture.attached,
    );
    let now = MonoTime::from_millis(1);
    assert!(matches!(b.guard().attachment_state(now), State::Current(_)));
    assert!(matches!(b.guard().address_state(now), State::Current(_)));
    let open = StreamOpen::new(StreamOpenFields {
        class: Lane::Business.code(),
        request_id: 0,
        auth_epoch: initial.auth_epoch(),
        target_core: LOCAL_TARGET,
        capability: CapabilitySet::BUSINESS.bits(),
        address_ref: attached.address.address_ref.as_bytes(),
        idempotency_key: [0; 16],
    });
    let id = a.open(open, now).unwrap();
    assert_eq!(id.raw(), attached.stream.raw() + 2);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_authorized(now, real_tls::NOW_US).unwrap();
        if matches!(b.poll_authorized(now, real_tls::NOW_US).unwrap(), Some(crate::v4_business_session::SessionEvent::Open { id: got, lane: Lane::Business }) if got == id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Core did not admit BUSINESS over transferred transport"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    // Session admission is ciphertext transport only, never packet permission.
    b.guard().revoke(now);
    assert!(matches!(
        b.poll_authorized(now, real_tls::NOW_US),
        Err(BridgeError::Authorization)
    ));
    assert!(matches!(
        a.poll_authorized(MonoTime::from_millis(0), real_tls::NOW_US),
        Err(BridgeError::Authorization)
    ));
    // The monotonic poll cannot see the sealed UTC windows, so it fails closed
    // instead of inventing an instant from the admission clock.
    assert!(matches!(a.poll(now), Err(BridgeError::Authorization)));
}

/// Mint a seal from this Edge owner exactly as its handoff would, but with a
/// caller-supplied address proof. Used to prove the seal refuses an installed
/// proof whose actual IPv4 disagrees with the verified permit/assignment.
fn edge_seal_with_address(
    owners: &AttachedOwners,
    proof: AddressProof,
) -> Result<AttachmentEvidenceSeal, AttachError> {
    seal_attachment_evidence(
        owners.edge.exchange_peer,
        owners.edge.exchange_binding,
        VerifiedHopEvidence::Core(owners.edge.verified_core_hop.clone()),
        &owners.attached.grant,
        &owners.attached.permit,
        &owners.attached.assignment,
        proof,
        owners.edge.dispatch.policy().guard(),
        &owners.edge.client.initial_access,
        &owners.edge.client.core,
        owners.edge.policy_validity,
        real_tls::NOW_US,
    )
}

/// Mint from the Edge owner with an explicit guard, so a non-Device class can
/// be held to the same sealing rules.
fn edge_seal_with_guard(
    owners: &AttachedOwners,
    guard: &AdmissionGuard,
    proof: AddressProof,
) -> Result<AttachmentEvidenceSeal, AttachError> {
    seal_attachment_evidence(
        owners.edge.exchange_peer,
        owners.edge.exchange_binding,
        VerifiedHopEvidence::Core(owners.edge.verified_core_hop.clone()),
        &owners.attached.grant,
        &owners.attached.permit,
        &owners.attached.assignment,
        proof,
        guard,
        &owners.edge.client.initial_access,
        &owners.edge.client.core,
        owners.edge.policy_validity,
        real_tls::NOW_US,
    )
}

/// The same, from the Core owner of the same session, so the Core-side seal is
/// held to the identical actual-IPv4 comparison.
fn core_seal_with_address(
    owners: &AttachedOwners,
    proof: AddressProof,
) -> Result<AttachmentEvidenceSeal, AttachError> {
    let edge_hop = owners
        .core
        .verified_edge_hop
        .clone()
        .expect("verified Edge hop");
    seal_attachment_evidence(
        owners.core.exchange_peer,
        owners.core.exchange_binding,
        VerifiedHopEvidence::Edge(edge_hop),
        &owners.attached.grant,
        &owners.attached.permit,
        owners.core.server.assignment.as_ref().expect("static assignment"),
        proof,
        owners.core.dispatch.policy().guard(),
        &owners.core.server.initial_access,
        &owners.core.server.core,
        owners.core.policy_validity,
        real_tls::NOW_US,
    )
}

/// Both peers install and seal the same actual IPv4, and that IPv4 is the one
/// in the verified permit and static assignment rather than a placeholder,
/// a reference-derived value or the second Edge's address.
fn real_actual_ipv4_is_equal_on_both_peers(use_wss: bool) {
    let owners = drive_attached_owners(use_wss);
    let now = MonoTime::from_millis(1);
    let installed = owners.attached.address;
    let assignment_octets = owners
        .material
        .verified_static_assignment()
        .address()
        .octets();
    assert_eq!(installed.address, owners.attached.permit.address());
    assert_eq!(installed.address, assignment_octets);
    assert_ne!(installed.address, [0, 0, 0, 0]);
    assert_ne!(installed.address, [255, 255, 255, 255]);
    // The fixture issues a second, distinct Edge address; the proof must not
    // be that one, so equality below is not just a shared constant.
    let (_, second_assignment) = owners.material.second_edge_evidence();
    assert_ne!(installed.address, second_assignment.address().octets());

    // Both guards report a current static proof for this session.
    assert!(matches!(
        owners.edge.guard().address_state(now),
        State::Current(_)
    ));
    assert!(matches!(
        owners.core.dispatch.policy().guard().address_state(now),
        State::Current(_)
    ));

    // A seal minted from this exact proof carries the same IPv4 on both sides.
    let edge_seal = edge_seal_with_address(&owners, installed).expect("edge seal");
    let core_seal = core_seal_with_address(&owners, installed).expect("core seal");
    assert_eq!(edge_seal.address().address, installed.address);
    assert_eq!(core_seal.address().address, installed.address);
    assert_eq!(edge_seal.address().address, core_seal.address().address);
    assert_eq!(edge_seal.address(), core_seal.address());
    assert_eq!(
        edge_seal.grant().session_id(),
        core_seal.grant().session_id()
    );
    assert!(edge_seal.poll_authorized(real_tls::NOW_US));
    assert!(core_seal.poll_authorized(real_tls::NOW_US));

    // The real handoffs must seal that same IPv4 rather than a fresh value.
    let now = MonoTime::from_millis(1);
    let edge = owners.edge;
    let core = owners.core;
    let business = match Box::new(core).into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("Core handoff failed: {error:?}"),
    };
    let core_seal = business.attachment_evidence().expect("core seal").clone();
    let business = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("Edge handoff failed: {error:?}"),
    };
    let edge_seal = business.attachment_evidence().expect("edge seal").clone();
    assert_eq!(edge_seal.address().address, installed.address);
    assert_eq!(core_seal.address().address, installed.address);
    assert_eq!(edge_seal.address(), core_seal.address());
}

/// Evidence that names a different IPv4 than the verified permit cannot reach
/// the handoff: the seal refuses it, and a guard holding it would not be the
/// proof this session actually installed.
fn real_wrong_actual_ipv4_cannot_reach_handoff(use_wss: bool) {
    let owners = drive_attached_owners(use_wss);
    let now = MonoTime::from_millis(1);
    let installed = owners.attached.address;
    let permit_octets = owners.attached.permit.address();
    assert_eq!(installed.address, permit_octets);

    // Every modification of just the IPv4 bytes must fail closed, on both the
    // Edge and the Core minting path.
    let mut candidates = Vec::new();
    let flip = |bytes: [u8; 4], candidates: &mut Vec<[u8; 4]>| {
        if bytes != installed.address && bytes != [0, 0, 0, 0] {
            candidates.push(bytes);
        }
    };
    for octet in 0..4 {
        let mut wrong = installed.address;
        wrong[octet] ^= 0xff;
        flip(wrong, &mut candidates);
        let mut wrong = installed.address;
        wrong[octet] = wrong[octet].wrapping_add(1);
        flip(wrong, &mut candidates);
    }
    flip([0, 0, 0, 0], &mut candidates);
    flip([255, 255, 255, 255], &mut candidates);
    // A neighbouring address of the same assignment prefix must be refused too.
    let mut neighbour = installed.address;
    neighbour[3] = neighbour[3].wrapping_add(1);
    flip(neighbour, &mut candidates);
    let neighbour = neighbour;
    // The second Edge's genuine, separately signed address is still wrong here.
    let (_, second_assignment) = owners.material.second_edge_evidence();
    flip(second_assignment.address().octets(), &mut candidates);
    assert!(!candidates.is_empty());

    for wrong in candidates {
        let mut proof = installed;
        proof.address = wrong;
        assert_ne!(proof.address, permit_octets);
        assert_eq!(
            edge_seal_with_address(&owners, proof),
            Err(AttachError::AccessMismatch)
        );
        assert_eq!(
            core_seal_with_address(&owners, proof),
            Err(AttachError::AccessMismatch)
        );
        // The rest of the proof is untouched, so the refusal is caused only by
        // the actual IPv4 and not by an epoch, reference or deadline change.
        assert_eq!(proof.epoch, installed.epoch);
        assert_eq!(proof.address_ref, installed.address_ref);
        assert_eq!(proof.valid_until, installed.valid_until);
    }

    // The unmodified proof still mints on both peers, so the check above
    // rejects tampering rather than every proof.
    assert!(edge_seal_with_address(&owners, installed).is_ok());
    assert!(core_seal_with_address(&owners, installed).is_ok());

    // A guard that never installed this session's proof has no current address
    // at all, so a wrong proof cannot be substituted by installing it on a
    // fresh guard: admission requires the attachment it binds first.
    let mut fresh_guard = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            Class::Device {
                node_id: NonZeroU16::new(owners.initial.device_id()).unwrap(),
                generation: NonZeroU64::new(owners.initial.identity_generation()).unwrap(),
            },
            AuthEpoch::from_raw(owners.initial.auth_epoch()).unwrap(),
            CapabilitySet::from_bits(u32::from(owners.initial.capabilities().bits())).unwrap(),
            MonoTime::from_millis((owners.initial.expires() - real_tls::NOW_US) / 1_000),
        )
        .unwrap(),
    );
    let mut wrong = installed;
    wrong.address = neighbour;
    assert_eq!(
        fresh_guard.install_address(wrong, now),
        Err(AdmissionError::AttachmentRequired),
        "an address proof cannot be installed without the attachment it binds",
    );
    assert!(matches!(fresh_guard.address_state(now), State::None));
    assert!(matches!(
        owners.edge.guard().address_state(now),
        State::Current(_)
    ));
    assert!(matches!(
        owners.core.dispatch.policy().guard().address_state(now),
        State::Current(_)
    ));
    assert!(now < installed.valid_until);

    // Finally, the real handoffs of this session carry the permit IPv4, not
    // the rejected candidates, and never derive an address from the ref.
    let edge = owners.edge;
    let core = owners.core;
    let business = match Box::new(core).into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("Core handoff failed: {error:?}"),
    };
    let core_seal = business.attachment_evidence().expect("core seal").clone();
    let business = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("Edge handoff failed: {error:?}"),
    };
    let edge_seal = business.attachment_evidence().expect("edge seal").clone();
    assert_eq!(edge_seal.address().address, permit_octets);
    assert_eq!(core_seal.address().address, permit_octets);
    // The reference stays opaque: its leading bytes are not the IPv4 and no
    // seal may reconstruct the address from it.
    assert_ne!(installed.address_ref.as_bytes()[..4], permit_octets[..]);
}

fn assert_seal(seal: &AttachmentEvidenceSeal, attached: &EdgeAttached) {
    assert_eq!(seal.grant(), &attached.grant);
    assert_eq!(seal.permit(), Some(&attached.permit));
    assert_eq!(seal.assignment(), Some(&attached.assignment));
    assert_eq!(seal.address(), attached.address);
    assert_eq!(
        seal.address().address,
        seal.permit().expect("static seal permit").address()
    );
    assert_eq!(
        seal.address().address,
        seal.assignment()
            .expect("static seal assignment")
            .address()
            .octets()
    );
    // Debug must name the redaction and must not inline the exporter bytes.
    let rendered = format!("{seal:?}");
    assert!(rendered.contains("channel_binding: \"<redacted>\""));
    assert!(!rendered.contains("ChannelBinding("));
}

/// Two independent real TLS sessions. Evidence verified for one must not be
/// assemblable into the seal the other session hands to its business owner.
fn real_cross_session_evidence(use_wss: bool) {
    let mut first = bilateral_attached_pair(use_wss);
    let mut second = bilateral_attached_pair(use_wss);
    let now = MonoTime::from_millis(1);
    let edge_seal = first.edge.attachment_evidence().expect("edge seal").clone();
    let core_seal = first.core.attachment_evidence().expect("core seal").clone();
    assert_eq!(
        edge_seal.grant().session_id(),
        core_seal.grant().session_id()
    );
    assert_eq!(edge_seal.channel_binding(), core_seal.channel_binding());
    assert!(matches!(edge_seal.hop(), VerifiedHopEvidence::Core(_)));
    assert!(matches!(core_seal.hop(), VerifiedHopEvidence::Edge(_)));
    assert_ne!(edge_seal.peer().role(), core_seal.peer().role());
    assert_seal(&edge_seal, &first.attached);
    assert_seal(&core_seal, &first.attached);
    assert_eq!(core_seal.address(), first.attached.address);

    // The other session's verified evidence differs in peer, exporter binding
    // and derived session id, so it cannot stand in for this session's seal.
    let other = second.edge.attachment_evidence().unwrap().clone();
    assert_ne!(other.channel_binding(), edge_seal.channel_binding());
    assert_ne!(other.grant().session_id(), edge_seal.grant().session_id());
    // The same device keys and client nonce are reused by this fixture. The
    // channel exporter alone must still prevent cross-session substitution.
    assert_eq!(
        other.peer().hop_spki_sha256(),
        edge_seal.peer().hop_spki_sha256()
    );
    assert_eq!(
        other.grant().client_nonce(),
        edge_seal.grant().client_nonce()
    );
    assert!(first.edge.poll_authorized(now, real_tls::NOW_US).is_ok());
    assert!(second.edge.poll_authorized(now, real_tls::NOW_US).is_ok());

    // Replaying the other session's verified grant against this session's
    // exporter binding fails closed: the session id will not re-derive.
    let rebound = boreas_pki::v4_attach::AttachmentGrant::new(
        edge_seal.channel_binding(),
        other.grant().net_id(),
        other.grant().attachment_id(),
        other.grant().device_id(),
        other.grant().identity_generation(),
        other.grant().access_epoch(),
        other.grant().attach_epoch(),
        other.grant().target_core_id(),
        other.grant().target_core_generation(),
        other.grant().client_nonce(),
        other.grant().server_nonce(),
        other.grant().validity().0,
        other.grant().validity().1,
    )
    .unwrap();
    assert_ne!(rebound.session_id(), other.grant().session_id());
    // And this session's own grant re-derives only against its own binding.
    let own = boreas_pki::v4_attach::AttachmentGrant::new(
        edge_seal.channel_binding(),
        edge_seal.grant().net_id(),
        edge_seal.grant().attachment_id(),
        edge_seal.grant().device_id(),
        edge_seal.grant().identity_generation(),
        edge_seal.grant().access_epoch(),
        edge_seal.grant().attach_epoch(),
        edge_seal.grant().target_core_id(),
        edge_seal.grant().target_core_generation(),
        edge_seal.grant().client_nonce(),
        edge_seal.grant().server_nonce(),
        edge_seal.grant().validity().0,
        edge_seal.grant().validity().1,
    )
    .unwrap();
    assert_eq!(own.session_id(), edge_seal.grant().session_id());
    let crossed = boreas_pki::v4_attach::AttachmentGrant::new(
        other.channel_binding(),
        edge_seal.grant().net_id(),
        edge_seal.grant().attachment_id(),
        edge_seal.grant().device_id(),
        edge_seal.grant().identity_generation(),
        edge_seal.grant().access_epoch(),
        edge_seal.grant().attach_epoch(),
        edge_seal.grant().target_core_id(),
        edge_seal.grant().target_core_generation(),
        edge_seal.grant().client_nonce(),
        edge_seal.grant().server_nonce(),
        edge_seal.grant().validity().0,
        edge_seal.grant().validity().1,
    )
    .unwrap();
    assert_ne!(crossed.session_id(), edge_seal.grant().session_id());
}

/// The sealed IPv4 must be the assignment/permit address, a group guard is not
/// a device attachment, and an elapsed trusted UTC instant fails closed.
fn real_seal_binds_address_class_and_utc(use_wss: bool) {
    let mut fixture = bilateral_attached_pair(use_wss);
    let seal = fixture.edge.attachment_evidence().expect("edge seal");
    let octets = seal
        .assignment()
        .expect("static seal assignment")
        .address()
        .octets();
    assert_eq!(seal.permit().expect("static seal permit").address(), octets);
    assert_eq!(
        seal.permit()
            .expect("static seal permit")
            .assignment_epoch(),
        seal.assignment()
            .expect("static seal assignment")
            .assignment_epoch()
    );
    assert_ne!(octets, [0, 0, 0, 0]);
    assert!(seal.poll_authorized(real_tls::NOW_US));
    // The fixture's assignment/access/policy windows open after zero. Zero is
    // still a representable not_before, so expiry is the exclusive end rather
    // than any assumption that a zero start is invalid.
    assert!(
        seal.assignment()
            .expect("static seal assignment")
            .validity()
            .0
            > 0
    );
    assert!(!seal.poll_authorized(0));
    assert!(
        !seal.poll_authorized(
            seal.assignment()
                .expect("static seal assignment")
                .validity()
                .0
                - 1
        )
    );
    assert!(seal.grant().validity().0 == real_tls::NOW_US);
    assert!(seal.permit().expect("static seal permit").validity().0 == real_tls::NOW_US);
    let expired = [
        seal.grant().validity().1,
        seal.permit().expect("static seal permit").validity().1,
        seal.assignment()
            .expect("static seal assignment")
            .validity()
            .1,
        seal.access_validity().1,
        seal.core_authorization_validity().1,
        seal.core_hop_validity().1,
        seal.policy_validity().1,
    ]
    .into_iter()
    .min()
    .unwrap();
    assert!(expired > real_tls::NOW_US);
    assert!(!seal.poll_authorized(expired));
    assert!(seal.poll_authorized(expired - 1));
    assert!(matches!(fixture.edge.guard().class(), Class::Device { .. }));
    assert!(matches!(fixture.core.guard().class(), Class::Device { .. }));
    let group = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            Class::Group {
                group_id: NonZeroU64::new(1).unwrap(),
                generation: NonZeroU64::new(1).unwrap(),
            },
            AuthEpoch::from_raw(fixture.initial.auth_epoch()).unwrap(),
            CapabilitySet::from_bits(u32::from(fixture.initial.capabilities().bits())).unwrap(),
            MonoTime::from_millis(2),
        )
        .unwrap(),
    );
    assert!(matches!(group.class(), Class::Group { .. }));
    assert_ne!(
        (group.class(), group.auth_epoch()),
        (
            fixture.edge.guard().class(),
            fixture.edge.guard().auth_epoch()
        ),
    );
}

#[test]
fn real_direct_seal_rejects_elapsed_utc_and_binds_device_address() {
    real_seal_binds_address_class_and_utc(false);
}
#[test]
fn real_wss_seal_rejects_elapsed_utc_and_binds_device_address() {
    real_seal_binds_address_class_and_utc(true);
}

#[test]
fn real_direct_seal_carries_the_permit_ipv4_on_both_peers() {
    real_actual_ipv4_is_equal_on_both_peers(false);
}
#[test]
fn real_wss_seal_carries_the_permit_ipv4_on_both_peers() {
    real_actual_ipv4_is_equal_on_both_peers(true);
}

#[test]
fn real_direct_wrong_proof_ipv4_cannot_reach_handoff() {
    real_wrong_actual_ipv4_cannot_reach_handoff(false);
}
#[test]
fn real_wss_wrong_proof_ipv4_cannot_reach_handoff() {
    real_wrong_actual_ipv4_cannot_reach_handoff(true);
}

/// A shared group is a different subject from a static device assignment, so
/// the seal stays fail-closed for it instead of reusing this device evidence.
#[test]
fn real_group_class_guard_cannot_seal_a_device_attachment() {
    let owners = drive_attached_owners(false);
    let now = MonoTime::from_millis(1);
    let installed = owners.attached.address;
    let mut group = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            Class::Group {
                group_id: NonZeroU64::new(1).unwrap(),
                generation: NonZeroU64::new(1).unwrap(),
            },
            installed.auth_epoch,
            CapabilitySet::from_bits(u32::from(owners.initial.capabilities().bits())).unwrap(),
            MonoTime::from_millis((owners.initial.expires() - real_tls::NOW_US) / 1_000),
        )
        .unwrap(),
    );
    assert!(matches!(group.class(), Class::Group { .. }));
    // Admission itself accepts an edge group, so the refusal below is the
    // seal's subject check and not an install-time shortcut.
    group
        .install_attachment(
            AttachmentReceipt {
                auth_epoch: installed.auth_epoch,
                attach_epoch: installed.attach_epoch,
                valid_until: installed.valid_until,
            },
            now,
        )
        .unwrap();
    group.install_address(installed, now).unwrap();
    assert!(matches!(group.address_state(now), State::Current(_)));
    assert_eq!(
        edge_seal_with_guard(&owners, &group, installed),
        Err(AttachError::PeerMismatch),
    );
    // The same proof under this session's real Device guard still seals.
    assert!(edge_seal_with_guard(&owners, owners.edge.guard(), installed).is_ok());
    assert!(matches!(owners.edge.guard().class(), Class::Device { .. }));
}

#[test]
fn real_direct_cross_session_evidence_cannot_be_synthesized() {
    real_cross_session_evidence(false);
}
#[test]
fn real_wss_cross_session_evidence_cannot_be_synthesized() {
    real_cross_session_evidence(true);
}

#[test]
fn real_direct_bilateral_attach_business_handoff() {
    real_bilateral_handoff(false);
}
#[test]
fn real_wss_bilateral_attach_business_handoff() {
    real_bilateral_handoff(true);
}

#[test]
fn edge_attach_rejects_guard_beyond_verified_deadline() {
    let material = real_tls::material();
    let (edge, core) = real_tls::pair(&material.edge_client(), &material.core_acceptor());
    let (edge, _core) = hello_pair(edge.unwrap(), core.unwrap());
    let initial = material.verified_initial_access();
    let operational = material.verified_core_operational();
    let expires = edge
        .policy()
        .validity()
        .1
        .min(initial.expires())
        .min(operational.authorization_validity().1)
        .min(operational.hop_validity().1);
    let guard = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            Class::Device {
                node_id: NonZeroU16::new(initial.device_id()).unwrap(),
                generation: NonZeroU64::new(initial.identity_generation()).unwrap(),
            },
            AuthEpoch::from_raw(initial.auth_epoch()).unwrap(),
            CapabilitySet::from_bits(u32::from(initial.capabilities().bits())).unwrap(),
            MonoTime::from_millis((expires - real_tls::NOW_US) / 1000 + 1),
        )
        .unwrap(),
    );
    let request = AttachRequest::from_initial_access(
        &initial,
        LOCAL_TARGET,
        1,
        CLIENT_NONCE,
        real_tls::NOW_US + 40_000,
    )
    .unwrap();
    let input = EdgeAttachInput {
        initial_access: initial,
        core: operational,
        assignment: Some(material.verified_static_assignment()),
        admission: guard,
        local_target: LocalCoreTarget::from_verified(LOCAL_TARGET).unwrap(),
        previous_attach_epoch: None,
        previous_permit: None,
    };
    let result = attach_edge(
        edge,
        WsKeepaliveInterval::new(1).unwrap(),
        input,
        request,
        REQUEST_ID,
        REQUEST_KEY,
        real_tls::NOW_US,
        MonoTime::from_millis(0),
        Box::new(EdgeRecorder(Arc::new(Mutex::new(EdgeRecord::default())))),
    );
    assert!(matches!(result, Err(AttachError::AccessMismatch)));
}

#[test]
fn attach_transport_loss_is_not_protocol_or_authorization_failure() {
    use crate::{v4_inner_progress::InnerProgressError, v4_session_io::SessionIoError};
    use std::io::ErrorKind;
    assert_eq!(
        classify_attach_io(SessionIoError::Closed),
        AttachError::TransportLost
    );
    assert_eq!(
        classify_attach_io(SessionIoError::HeartbeatTimeout),
        AttachError::HeartbeatTimeout
    );
    assert_eq!(
        classify_attach_io(SessionIoError::Transport(InnerProgressError::Transport(
            ErrorKind::ConnectionReset
        ))),
        AttachError::TransportLost
    );
    assert_eq!(
        classify_attach_io(SessionIoError::Transport(InnerProgressError::RecordLayer)),
        AttachError::Protocol
    );
    assert_eq!(
        classify_attach_io(SessionIoError::Transport(InnerProgressError::Transport(
            ErrorKind::PermissionDenied
        ))),
        AttachError::Io
    );
}

/// The address evidence branch is static-only: a dynamic proof and a proof
/// naming any other IPv4, reference or epoch cannot be sealed through the
/// static constructor, and the ATTACH inputs carry no dynamic evidence at all.
#[test]
fn static_address_evidence_rejects_dynamic_and_mismatched_proofs() {
    let owners = drive_attached_owners(false);
    let installed = owners.attached.address;
    let permit = &owners.attached.permit;
    let assignment = &owners.attached.assignment;

    // The genuine static proof seals as the Static branch, carrying the
    // permit ticket and the exact permit IPv4.
    let evidence = AddressEvidence::from_static_proof(installed, permit, assignment)
        .expect("genuine static proof seals");
    assert!(evidence.is_static());
    assert_eq!(evidence.proof(), installed);
    assert_eq!(evidence.address(), permit.address());
    assert_eq!(
        evidence.permit_ticket(),
        Some((permit.permit_id(), permit.permit_seq()))
    );
    assert!(!attach_input_is_dynamic());

    // Flipping only the mode tag must fail: a static permit may not be
    // relabelled as a dynamic lease.
    let mut dynamic = installed;
    dynamic.mode = AddressMode::Dynamic;
    assert_eq!(
        AddressEvidence::from_static_proof(dynamic, permit, assignment),
        Err(AttachError::AccessMismatch),
    );

    // A neighbouring IPv4 under the same reference/epoch is refused.
    let mut wrong_ip = installed;
    wrong_ip.address[3] = wrong_ip.address[3].wrapping_add(1);
    assert_eq!(
        AddressEvidence::from_static_proof(wrong_ip, permit, assignment),
        Err(AttachError::AccessMismatch),
    );

    // A reference that does not name this assignment is refused, even when
    // the IPv4 is the permit's.
    let mut wrong_ref = installed;
    wrong_ref.address_ref = AddressRef::from_bytes([0x77; 16]).unwrap();
    assert_eq!(
        AddressEvidence::from_static_proof(wrong_ref, permit, assignment),
        Err(AttachError::AccessMismatch),
    );

    // An address epoch that is not the permit sequence is refused.
    let mut wrong_epoch = installed;
    wrong_epoch.epoch = AddressEpoch::from_raw(permit.permit_seq() + 1).unwrap();
    assert_eq!(
        AddressEvidence::from_static_proof(wrong_epoch, permit, assignment),
        Err(AttachError::AccessMismatch),
    );

    // Dynamic requests get an explicit refusal, never a static attachment.
    let refused = DynamicAddressNotAvailable;
    assert_eq!(
        refused.to_string(),
        "dynamic address evidence is not available on the ATTACH path"
    );
    assert_eq!(
        AttachError::DynamicAddressNotAvailable.message(),
        "dynamic address evidence is not available on the static attach path"
    );
}

/// The seal records the Static branch and stays bound to the installed
/// address bytes, epoch and session even after the guard's proof goes stale.
#[test]
fn seal_records_static_branch_and_follows_guard_address_state() {
    let owners = drive_attached_owners(false);
    let installed = owners.attached.address;
    let seal = edge_seal_with_address(&owners, installed).expect("edge seal");
    let evidence = seal.address_evidence();
    assert!(evidence.is_static());
    assert_eq!(evidence.proof(), seal.address());
    assert_eq!(evidence.address(), seal.address().address);
    assert_eq!(
        evidence.permit_ticket(),
        Some((
            seal.permit().expect("static seal permit").permit_id(),
            seal.permit().expect("static seal permit").permit_seq()
        )),
    );
    assert_eq!(
        seal.address().epoch,
        AddressEpoch::from_raw(seal.permit().expect("static seal permit").permit_seq()).unwrap()
    );
    assert_eq!(
        seal.address().address_ref.as_bytes(),
        seal.permit().expect("static seal permit").assignment_id()
    );
    assert_eq!(
        seal.address().address,
        seal.permit().expect("static seal permit").address()
    );
    assert_eq!(
        seal.address().address,
        seal.assignment()
            .expect("static seal assignment")
            .address()
            .octets()
    );
    assert_eq!(
        seal.grant().session_id(),
        owners.attached.grant.session_id()
    );

    // The guard's current view must name the same IPv4/epoch/reference as the
    // seal; once the monotonic deadline passes, neither the guard nor the
    // seal's own validity may be presented as current.
    let now = MonoTime::from_millis(1);
    match owners.edge.guard().address_state(now) {
        State::Current(view) => {
            assert_eq!(view.mode, AddressMode::Static);
            assert_eq!(view.address, seal.address().address);
            assert_eq!(view.epoch, seal.address().epoch);
            assert_eq!(view.address_ref, seal.address().address_ref);
            assert_eq!(view.expires_at, seal.address().valid_until);
        }
        other => panic!("seal address must be current in the guard: {other:?}"),
    }
    let stale = installed.valid_until;
    assert!(matches!(
        owners.edge.guard().address_state(stale),
        State::Stale
    ));
    assert!(stale >= seal.address().valid_until);
}

// ---------------------------------------------------------------------------
// Dynamic lease seam over the real ATTACH owners. Every bundle below is
// built from the verified objects of this very attachment; tamper cases
// clone the retained bundle and mark it with the tested change, so the
// guard keeps the real proof and only the evidence varies.
// ---------------------------------------------------------------------------

use boreas_pki::v4_address_directory::{Directory as TestDirectory, Range as TestRange};
use boreas_pki::v4_dynamic_lease::{
    LeaseSigner as TestLeaseSigner, verify_dynamic_use_permit as test_dynamic_permit,
    verify_envelope as test_verify_envelope,
};
use boreas_pki::v4_lease::{
    AllocatorEpoch as TestAllocatorEpoch, CoreId as TestCoreId, LeaseAddress as TestLeaseAddress,
    LeaseBinding as TestLeaseBinding, LeaseEpoch as TestLeaseEpoch, LeaseId as TestLeaseId,
    SessionId as TestSessionId,
};

/// Test-only IdentityAuthority authorized by the *same root* as the policy
/// and attachment fixture. The fixture root signs the candidate; the IA then
/// signs the device statement. No token or trust chain is forged.
fn test_identity_authority(
    owners: &AttachedOwners,
) -> (
    boreas_pki::root_authorization::VerifiedIssuerAuthorization,
    openssl::pkey::PKey<openssl::pkey::Private>,
    openssl::pkey::PKey<openssl::pkey::Private>,
) {
    use openssl::pkey::{KeyType, PKey};
    let (_, _, policy) = owners.material.e2e_keys();
    let ia_ed = PKey::generate_ed25519().expect("test IA Ed25519 key");
    let ia_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x52; 32])
        .expect("test IA ML-DSA-65 key");
    let candidate = boreas_pki::root_authorization::RootAuthorizationCandidate {
        net_id: policy.net_id(),
        issuer_key_id: vec![3],
        issuer_generation: 7,
        purpose: boreas_pki::root_authorization::Purpose::Identity,
        ed25519_public_key_der: ia_ed.public_key_to_der().expect("IA Ed SPKI"),
        mldsa_parameter_set: boreas_proto::objects::MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: ia_pq.public_key_to_der().expect("IA PQ SPKI"),
        scope: boreas_pki::root_authorization::Scope::Identity {
            roles: vec![boreas_pki::NodeRole::Edge],
            home_cores: vec![owners.attached.grant.target_core_id()],
        },
        not_before: 900_000,
        expires: 1_100_000,
        chain_depth: 1,
        may_delegate: false,
    };
    let issuer = owners.material.issue_test_identity_authority(&candidate);
    (issuer, ia_ed, ia_pq)
}

fn device_identity_for(owners: &AttachedOwners) -> VerifiedDeviceIdentity {
    use openssl::pkey::{KeyType, PKey};
    let (issuer, ia_ed, ia_pq) = test_identity_authority(owners);
    let (_, _, policy) = owners.material.e2e_keys();
    let grant = &owners.attached.grant;
    // Fresh device keys whose *public* halves the identity binds. The
    // verified token attests the signed key binding, not possession; the
    // private halves are dropped here, as at any offline-issuance site.
    let device_ed = PKey::generate_ed25519().expect("device Ed25519 key");
    let device_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x39; 32])
        .expect("device ML-DSA-65 key");
    let record = issuer.issuer_record();
    // Intersect the grant, issuer and policy windows, so the statement is
    // inside every window `verify` will check, at NOW_US and beyond.
    let (not_before, expires) = (
        grant
            .validity()
            .0
            .max(issuer.validity().0)
            .max(policy.validity().0),
        grant
            .validity()
            .1
            .min(issuer.validity().1)
            .min(policy.validity().1),
    );
    let statement = boreas_proto::v4_device_identity::DeviceIdentity {
        net_id: policy.net_id(),
        issuer_key_id: record.issuer_key_id,
        issuer_generation: record.issuer_generation,
        issuer_authorization_epoch: 1,
        device_id: grant.device_id(),
        identity_generation: grant.identity_generation(),
        seq: 1,
        not_before,
        expires,
        previous_object_hash: None,
        home_core_id: grant.target_core_id(),
        ed25519_pub: device_ed
            .raw_public_key()
            .expect("device Ed pub")
            .try_into()
            .expect("device Ed pub length"),
        mldsa_pub: device_pq.raw_public_key().expect("device PQ pub"),
        policy_epoch: policy.seq(),
        scope: vec![1],
    };
    let expected = boreas_pki::v4_device_identity::ExpectedDevice {
        device_id: grant.device_id(),
        home_core_id: grant.target_core_id(),
        identity_generation: grant.identity_generation(),
        policy_epoch: policy.seq(),
        issuer_epoch: 1,
    };
    // Offline issuance signs and re-verifies internally; verify again
    // explicitly so the bundle's token comes from the public verifier.
    let raw = boreas_pki::v4_device_identity::issue(
        &statement,
        &issuer,
        &policy,
        expected,
        real_tls::NOW_US,
        &ia_ed.private_key_to_der().expect("IA Ed DER"),
        &ia_pq.private_key_to_der().expect("IA PQ DER"),
    )
    .expect("IA-issued device identity");
    boreas_pki::v4_device_identity::verify(&raw, &issuer, &policy, expected, real_tls::NOW_US)
        .expect("verified device identity")
}

fn dynamic_bundle_for(owners: &AttachedOwners) -> OwnedDynamicLeaseBundle {
    let attached = &owners.attached;
    let grant = &attached.grant;
    // Directory in the overlay pool: real_tls overlay is [10,20,0,0]
    let lease_address = [10u8, 20, 1, 1];
    let directory = {
        let (_, policy0, _, _, _, _) = owners.material.address_test_evidence(&[]);
        let d = TestDirectory {
            net: grant.net_id(),
            policy_digest: policy0.policy_digest(),
            sequence: 1,
            not_before: 900_000,
            expires: 1_100_000,
            ranges: vec![TestRange {
                core: grant.target_core_id(),
                allocator_epoch: 1,
                first: u32::from_be_bytes([10, 20, 1, 0]),
                last: u32::from_be_bytes([10, 20, 1, 255]),
            }],
            static_reservations: vec![],
        };
        let raw = d.encode().unwrap();
        let (pin, policy, ed, pq, _, _) = owners.material.address_test_evidence(&raw);
        let hash = openssl::sha::sha256(&raw);
        boreas_pki::v4_address_directory::verify(
            &raw,
            &ed,
            &pq,
            &pin,
            &policy,
            1,
            hash,
            real_tls::NOW_US,
        )
        .unwrap()
    };
    let (lease_epoch, allocator_epoch) = (2u64, 1u64);
    let binding = TestLeaseBinding::new(
        TestLeaseId::from_bytes([0x71; 16]),
        TestSessionId::from_bytes(grant.session_id().as_bytes()),
        TestLeaseAddress::new(std::net::Ipv4Addr::from(lease_address)).unwrap(),
        TestCoreId::new(grant.target_core_id()).unwrap(),
        TestAllocatorEpoch::new(allocator_epoch).unwrap(),
        TestLeaseEpoch::new(lease_epoch).unwrap(),
    );
    let core = owners.material.verified_core_operational();
    let (_, _, _, _, ed_der, pq_der) = owners.material.address_test_evidence(&[]);
    let (ed_der, pq_der) = (ed_der, pq_der);
    let signer = TestLeaseSigner::new(core.clone(), &ed_der, &pq_der).unwrap();
    let lease_expires = grant.validity().1.min(directory.validity().1);
    let certificate = signer
        .sign(
            &directory,
            grant,
            binding,
            real_tls::NOW_US,
            lease_expires,
            real_tls::NOW_US,
        )
        .unwrap()
        .encode()
        .unwrap();
    let identity = device_identity_for(owners);

    // ACK/commit from the verified chain:
    let lease =
        test_verify_envelope(&certificate, &core, &directory, grant, real_tls::NOW_US).unwrap();
    let permit = test_dynamic_permit(&lease, grant, real_tls::NOW_US).unwrap();
    let commit = CommittedLeaseBinding::from_verified(&lease, &permit);
    let certificate_hash = openssl::sha::sha256(&certificate);
    let ack = boreas_proto::v4::address::Message::AckResult {
        lease: commit.lease_id,
        epoch: permit.lease_epoch(),
        session: grant.session_id().as_bytes(),
        address: lease_address,
        correlation: [0x33; 16],
        certificate_hash,
        expires: lease.expires(),
    };
    // Proof epoch must strictly advance over the installed static proof
    // (permit_seq 1), so lease_epoch is >= 2.
    let lease_epoch = permit.lease_epoch();
    let auth = AuthEpoch::from_raw(grant.access_epoch()).unwrap();
    let attach = AttachEpoch::from_raw(grant.attach_epoch()).unwrap();
    let proof = AddressProof {
        mode: AddressMode::Dynamic,
        auth_epoch: auth,
        attach_epoch: attach,
        epoch: AddressEpoch::from_raw(lease_epoch).unwrap(),
        address_ref: AddressRef::from_bytes(permit.lease_id()).unwrap(),
        valid_until: attached.address.valid_until,
        address: lease_address,
    };
    OwnedDynamicLeaseBundle {
        certificate,
        core,
        directory,
        identity,
        ack_result: ack,
        commit,
        revoked: false,
        fenced: false,
        proof,
    }
}

fn install_dynamic(owners: &mut AttachedOwners) {
    let bundle = dynamic_bundle_for(owners);
    let now = MonoTime::from_millis(1);
    owners
        .edge
        .install_dynamic_address(bundle.clone(), real_tls::NOW_US, now)
        .unwrap();
    owners
        .core
        .install_dynamic_address(bundle.clone(), real_tls::NOW_US, now)
        .unwrap();
    owners.dynamic = Some(bundle);
}

#[test]
fn dynamic_install_seals_no_static_permit_or_assignment() {
    let mut owners = drive_attached_owners(false);
    install_dynamic(&mut owners);
    let now = MonoTime::from_millis(1);
    assert!(owners.edge.will_seal_dynamic());
    assert!(owners.core.will_seal_dynamic());
    assert!(matches!(
        owners.edge.guard().address_state(now),
        State::Current(_)
    ));
    assert!(matches!(
        owners.core.guard().address_state(now),
        State::Current(_)
    ));
    let edge = owners.edge;
    let core = owners.core;
    let business = match Box::new(core).into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("core dynamic handoff failed: {error:?}"),
    };
    let seal = business
        .attachment_evidence()
        .expect("core dynamic seal")
        .clone();
    assert!(seal.is_dynamic_address());
    assert!(!seal.is_static_address());
    assert_eq!(seal.permit(), None);
    assert_eq!(seal.assignment(), None);
    assert!(seal.dynamic_permit().is_some());
    assert!(seal.address_evidence().is_dynamic());
    assert_eq!(seal.address().address, [10, 20, 1, 1]);
    assert_eq!(seal.address().epoch, AddressEpoch::from_raw(2).unwrap());
    let business = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("edge dynamic handoff failed: {error:?}"),
    };
    let seal = business
        .attachment_evidence()
        .expect("edge dynamic seal")
        .clone();
    assert!(seal.is_dynamic_address());
    assert_eq!(seal.permit(), None);
    assert_eq!(seal.assignment(), None);
    assert_eq!(seal.address().address, [10, 20, 1, 1]);
    assert!(seal.poll_authorized(real_tls::NOW_US));
    // Static seal content must never appear: the permit/assignment of the
    // wire response are not the seal's evidence.
    let net_id = owners.initial.net_id();
    assert_ne!(
        seal.address().address,
        [net_id[0], net_id[1], net_id[2], net_id[3]]
    );
}

#[test]
fn dynamic_wrong_ack_commit_or_proof_is_rejected() {
    let mut owners = drive_attached_owners(false);
    install_dynamic(&mut owners);
    let now = MonoTime::from_millis(1);
    let good = owners.dynamic.clone().unwrap();

    // Wrong ACK expiry/address/session/lease/epoch/certificate_hash.
    // (`correlation` is channel-authenticated only: a wrong correlation on a
    // genuinely signed certificate is not something `verify_envelope` +
    // `from_ack_result` can reject here, and treating a tampered correlation
    // as "wrong" would be the wrong test.)
    for mutate in [
        |b: &mut OwnedDynamicLeaseBundle| {
            if let boreas_proto::v4::address::Message::AckResult { expires, .. } = &mut b.ack_result
            {
                *expires += 1;
            }
        },
        |b: &mut OwnedDynamicLeaseBundle| {
            if let boreas_proto::v4::address::Message::AckResult { address, .. } = &mut b.ack_result
            {
                address[3] += 1;
            }
        },
        |b: &mut OwnedDynamicLeaseBundle| {
            if let boreas_proto::v4::address::Message::AckResult { session, .. } = &mut b.ack_result
            {
                session[0] ^= 0xff;
            }
        },
        |b: &mut OwnedDynamicLeaseBundle| {
            if let boreas_proto::v4::address::Message::AckResult { lease, .. } = &mut b.ack_result {
                lease[0] ^= 0xff;
            }
        },
        |b: &mut OwnedDynamicLeaseBundle| {
            if let boreas_proto::v4::address::Message::AckResult { epoch, .. } = &mut b.ack_result {
                *epoch += 1;
            }
        },
        |b: &mut OwnedDynamicLeaseBundle| {
            if let boreas_proto::v4::address::Message::AckResult {
                certificate_hash, ..
            } = &mut b.ack_result
            {
                certificate_hash[0] ^= 0xff;
            }
        },
    ] {
        let mut bad = good.clone();
        mutate(&mut bad);
        // Direct seal check against the live guard (which still holds the
        // real dynamic proof), so only the ACK differs.
        let result = seal_dynamic_attachment_evidence(
            owners.edge.exchange_peer,
            owners.edge.exchange_binding,
            VerifiedHopEvidence::Core(owners.edge.verified_core_hop.clone()),
            &owners.attached.grant,
            &bad.as_borrowed(),
            owners.edge.guard(),
            &owners.edge.client.initial_access,
            &owners.edge.client.core,
            owners.edge.policy_validity,
            real_tls::NOW_US,
            now,
        );
        assert!(result.is_err(), "wrong ACK must not seal");
    }

    // Wrong commit expiry/epoch/address/session/lease.
    for mutate in [
        |b: &mut OwnedDynamicLeaseBundle| b.commit.expires_us += 1,
        |b: &mut OwnedDynamicLeaseBundle| b.commit.lease_epoch += 1,
        |b: &mut OwnedDynamicLeaseBundle| b.commit.address[3] += 1,
        |b: &mut OwnedDynamicLeaseBundle| b.commit.session_id[0] ^= 0xff,
        |b: &mut OwnedDynamicLeaseBundle| b.commit.lease_id[0] ^= 0xff,
        |b: &mut OwnedDynamicLeaseBundle| b.commit.allocator_epoch += 1,
    ] {
        let mut bad = good.clone();
        mutate(&mut bad);
        let result = seal_dynamic_attachment_evidence(
            owners.edge.exchange_peer,
            owners.edge.exchange_binding,
            VerifiedHopEvidence::Core(owners.edge.verified_core_hop.clone()),
            &owners.attached.grant,
            &bad.as_borrowed(),
            owners.edge.guard(),
            &owners.edge.client.initial_access,
            &owners.edge.client.core,
            owners.edge.policy_validity,
            real_tls::NOW_US,
            now,
        );
        assert!(result.is_err(), "wrong commit must not seal");
    }

    // Wrong proof: neighbouring IPv4, wrong ref, wrong epoch.
    for mutate in [
        |p: &mut AddressProof| p.address[3] += 1,
        |p: &mut AddressProof| {
            p.address_ref = AddressRef::from_bytes([0x77; 16]).unwrap();
        },
        |p: &mut AddressProof| p.epoch = AddressEpoch::from_raw(3).unwrap(),
    ] {
        let mut bad = good.clone();
        mutate(&mut bad.proof);
        let result = seal_dynamic_attachment_evidence(
            owners.edge.exchange_peer,
            owners.edge.exchange_binding,
            VerifiedHopEvidence::Core(owners.edge.verified_core_hop.clone()),
            &owners.attached.grant,
            &bad.as_borrowed(),
            owners.edge.guard(),
            &owners.edge.client.initial_access,
            &owners.edge.client.core,
            owners.edge.policy_validity,
            real_tls::NOW_US,
            now,
        );
        assert!(result.is_err(), "wrong proof must not seal");
    }
    assert!(owners.edge.dynamic().is_some());
}

#[test]
fn dynamic_revoked_or_fenced_handoff_fails_closed() {
    let mut owners = drive_attached_owners(false);
    install_dynamic(&mut owners);
    let now = MonoTime::from_millis(1);
    owners.edge.refresh_dynamic_revocation(true, false).unwrap();
    let edge = owners.edge;
    let (error, _returned) = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Err(value) => value,
        Ok(_) => panic!("revoked dynamic handoff must fail"),
    };
    assert_eq!(error, BridgeError::Protocol);
}

#[test]
fn dynamic_static_permits_stay_absent_after_handoff() {
    let mut owners = drive_attached_owners(false);
    install_dynamic(&mut owners);
    let now = MonoTime::from_millis(1);
    let edge = owners.edge;
    let core = owners.core;
    let mut business = match edge.into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("edge dynamic handoff failed: {error:?}"),
    };
    let seal = business
        .attachment_evidence()
        .expect("edge dynamic seal")
        .clone();
    assert_eq!(seal.permit(), None);
    assert_eq!(seal.assignment(), None);
    assert!(seal.dynamic_permit().is_some());
    // The BusinessSession must carry the dynamic seal (poll uses seal).
    assert!(business.is_sealed());
    assert!(business.poll_authorized(now, real_tls::NOW_US).is_ok());
    drop(business);
    let mut business = match Box::new(core).into_business_session(real_tls::NOW_US, now, 1, 2) {
        Ok(value) => value,
        Err((error, _)) => panic!("core dynamic handoff failed: {error:?}"),
    };
    let seal = business
        .attachment_evidence()
        .expect("core dynamic seal")
        .clone();
    assert_eq!(seal.permit(), None);
    assert_eq!(seal.assignment(), None);
    assert!(seal.dynamic_permit().is_some());
    // Guard now holds the dynamic view, not the static one.
    assert!(matches!(
        business.guard().address_state(now),
        State::Current(_)
    ));
}

#[test]
fn dynamic_epoch_must_advance_over_static() {
    let mut owners = drive_attached_owners(false);
    let mut bundle = dynamic_bundle_for(&owners);
    // Force a non-advancing epoch: lease_epoch 1 == permit_seq 1.
    bundle.proof.epoch = AddressEpoch::from_raw(1).unwrap();
    let now = MonoTime::from_millis(1);
    let result = owners
        .edge
        .install_dynamic_address(bundle, real_tls::NOW_US, now);
    assert!(result.is_err(), "non-advancing proof epoch must be refused");
    assert!(!owners.edge.will_seal_dynamic());
}


// ---------------------------------------------------------------------------
// End-to-end grant-only dynamic bootstrap + same-connection ADDRESS lane
use crate::v4_inner_named::real_tls_tests;
use openssl::pkey::{PKey, Private};
// ---------------------------------------------------------------------------

#[derive(Default)]
struct GrantOnlyRecord {
    calls: usize,
    grant: Option<SignedAttachmentGrant>,
    had_permit: bool,
}

struct GrantOnlyCoreCommit(Arc<Mutex<GrantOnlyRecord>>);
impl CoreAttachCommit for GrantOnlyCoreCommit {
    fn commit(&mut self, request: CoreAttachCommitRequest<'_>) -> Result<(), AttachCommitError> {
        if request.signed_permit.is_some() || request.verified_permit.is_some() || request.assignment.is_some() {
            return Err(AttachCommitError::Rejected);
        }
        let mut rec = self.0.lock().unwrap();
        if let Some(prev) = &rec.grant {
            if prev == request.signed_grant { return Ok(()); }
            return Err(AttachCommitError::Rejected);
        }
        rec.calls += 1;
        rec.grant = Some(request.signed_grant.clone());
        Ok(())
    }
}

struct GrantOnlyEdgeIngest(Arc<Mutex<GrantOnlyRecord>>);
impl EdgeAttachIngest for GrantOnlyEdgeIngest {
    fn ingest(&mut self, request: EdgeAttachIngestRequest<'_>) -> Result<(), AttachCommitError> {
        if request.signed_permit.is_some() || request.verified_permit.is_some() || request.assignment.is_some() {
            return Err(AttachCommitError::Rejected);
        }
        let mut rec = self.0.lock().unwrap();
        if rec.grant.is_some() { return Err(AttachCommitError::Rejected); }
        rec.calls += 1;
        rec.grant = Some(request.signed_grant.clone());
        rec.had_permit = false;
        Ok(())
    }
}

fn test_identity_authority_for(m: &real_tls_tests::Material, core_id: u8) -> (
    boreas_pki::root_authorization::VerifiedIssuerAuthorization,
    PKey<Private>,
    PKey<Private>,
) {
    use openssl::pkey::{KeyType, PKey};
    let (_, _, policy) = m.e2e_keys();
    let ia_ed = PKey::generate_ed25519().unwrap();
    let ia_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[0x63; 32]).unwrap();
    let candidate = boreas_pki::root_authorization::RootAuthorizationCandidate {
        net_id: policy.net_id(),
        issuer_key_id: vec![9],
        issuer_generation: 1,
        purpose: boreas_pki::root_authorization::Purpose::Identity,
        ed25519_public_key_der: ia_ed.public_key_to_der().unwrap(),
        mldsa_parameter_set: boreas_proto::objects::MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: ia_pq.public_key_to_der().unwrap(),
        scope: boreas_pki::root_authorization::Scope::Identity {
            roles: vec![boreas_pki::NodeRole::Edge],
            home_cores: vec![core_id],
        },
        not_before: 900_000,
        expires: 1_100_000,
        chain_depth: 1,
        may_delegate: false,
    };
    let issuer = m.issue_test_identity_authority(&candidate);
    (issuer, ia_ed, ia_pq)
}

#[allow(clippy::too_many_arguments)]
fn issue_device_identity_for(
    m: &real_tls_tests::Material,
    issuer: &boreas_pki::root_authorization::VerifiedIssuerAuthorization,
    ia_ed: &PKey<Private>,
    ia_pq: &PKey<Private>,
    device_ed: &PKey<Private>,
    device_pq: &PKey<Private>,
    device_id: u16,
    identity_generation: u64,
    home_core_id: u8,
) -> (Vec<u8>, VerifiedDeviceIdentity) {
    let (_, _, policy) = m.e2e_keys();
    let record = issuer.issuer_record();
    let (not_before, expires) = (issuer.validity().0.max(policy.validity().0), issuer.validity().1.min(policy.validity().1));
    let statement = boreas_proto::v4_device_identity::DeviceIdentity {
        net_id: policy.net_id(),
        issuer_key_id: record.issuer_key_id,
        issuer_generation: record.issuer_generation,
        issuer_authorization_epoch: 1,
        device_id,
        identity_generation,
        seq: 1,
        not_before,
        expires,
        previous_object_hash: None,
        home_core_id,
        ed25519_pub: device_ed.raw_public_key().unwrap().try_into().unwrap(),
        mldsa_pub: device_pq.raw_public_key().unwrap(),
        policy_epoch: policy.seq(),
        scope: vec![1],
    };
    let expected = boreas_pki::v4_device_identity::ExpectedDevice {
        device_id,
        home_core_id,
        identity_generation,
        policy_epoch: policy.seq(),
        issuer_epoch: 1,
    };
    let raw = boreas_pki::v4_device_identity::issue(
        &statement,
        issuer,
        &policy,
        expected,
        real_tls::NOW_US,
        &ia_ed.private_key_to_der().unwrap(),
        &ia_pq.private_key_to_der().unwrap(),
    )
    .unwrap();
    let verified = boreas_pki::v4_device_identity::verify(&raw, issuer, &policy, expected, real_tls::NOW_US).unwrap();
    (raw, verified)
}

#[test]
fn grant_only_dynamic_bootstrap_over_real_tls_allocates_signs_ack_and_seals_dynamic() {
    use boreas_proto::v4::{address::Message as AddrMsg, open::StreamOpenFields};
    use boreas_pki::v4_lease::{CoreId, LeaseDuration, LeaseTime};
    use std::os::unix::fs::MetadataExt;
    let material = real_tls::material();
    let (edge, core) = real_tls::pair(&material.edge_client(), &material.core_acceptor());
    let (edge_exchange, core_exchange) = hello_pair_for_classes(
        edge.unwrap(),
        core.unwrap(),
        &[Lane::Attach, Lane::Address, Lane::Business],
    );
    let binding = ChannelBinding::from_exporter(edge_exchange.channel_binding());
    let now = MonoTime::from_millis(1);
    let initial = material.verified_initial_access();
    let core_op = material.verified_core_operational();
    let target = LocalCoreTarget::from_verified(LOCAL_TARGET).unwrap();
    let keepalive = WsKeepaliveInterval::new(1).unwrap();
    let device_class = Class::Device {
        node_id: NonZeroU16::new(initial.device_id()).unwrap(),
        generation: NonZeroU64::new(initial.identity_generation()).unwrap(),
    };
    let caps = CapabilitySet::from_bits(u32::from(initial.capabilities().bits())).unwrap();
    let guard = AdmissionGuard::new(
        VerifiedChannel::from_verified_access(
            device_class,
            AuthEpoch::from_raw(initial.auth_epoch()).unwrap(),
            caps,
            MonoTime::from_millis((initial.expires() - real_tls::NOW_US) / 1_000),
        )
        .unwrap(),
    );
    let edge_rec = Arc::new(Mutex::new(GrantOnlyRecord::default()));
    let core_rec = Arc::new(Mutex::new(GrantOnlyRecord::default()));

    let mut edge_session = attach_edge(
        edge_exchange,
        keepalive,
        EdgeAttachInput {
            initial_access: initial.clone(),
            core: core_op.clone(),
            assignment: None,
            admission: guard,
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        AttachRequest::from_initial_access(
            &initial,
            LOCAL_TARGET,
            1,
            CLIENT_NONCE,
            real_tls::NOW_US + 40_000,
        )
        .unwrap(),
        REQUEST_ID,
        REQUEST_KEY,
        real_tls::NOW_US,
        now,
        Box::new(GrantOnlyEdgeIngest(edge_rec.clone())),
    )
    .unwrap();

    let core_admission = core_guard(&core_exchange, &initial, &core_op, real_tls::NOW_US, now);
    let mut core_session = attach_core(
        core_exchange,
        keepalive,
        CoreAttachInput {
            admission: core_admission,
            initial_access: initial.clone(),
            assignment: Some(material.verified_static_assignment()),
            core: core_op.clone(),
            attachment_signer: material.attachment_signer(binding),
            permit_signer: material.static_permit_signer(),
            dynamic_enabled: true,
            ledger: StaticPermitLedger::new(initial.net_id()).unwrap(),
            local_target: target,
            previous_attach_epoch: None,
            previous_permit: None,
        },
        Box::new(GrantOnlyCoreCommit(core_rec.clone())),
        real_tls::NOW_US,
        now,
    )
    .unwrap();

    let grant_only_deadline = Instant::now() + Duration::from_secs(10);
    let mut edge_grant = None;
    let mut core_grant = None;
    while edge_grant.is_none() || core_grant.is_none() {
        if edge_grant.is_none()
            && let EdgeAttachEvent::GrantOnlyAttached(g) = edge_session.poll(real_tls::NOW_US, now).unwrap() {
            edge_grant = Some(g.grant.clone());
        }
        if core_grant.is_none()
            && let CoreAttachEvent::GrantOnlyCommitted(g) = core_session.poll(real_tls::NOW_US, now).unwrap() {
            core_grant = Some(g.grant.clone());
        }
        assert!(Instant::now() < grant_only_deadline, "grant-only ATTACH did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
    // Confirm no static permit existed on either side and no static address proof installed.
    assert_eq!(edge_session.guard().address_state(now), State::None);
    assert_eq!(core_session.guard().address_state(now), State::None);
    assert_eq!(edge_rec.lock().unwrap().calls, 1);
    assert!(!edge_rec.lock().unwrap().had_permit);
    assert_eq!(core_rec.lock().unwrap().calls, 1);

    // Open the pre-handoff ADDRESS lane on the authenticated session.
    let alloc_nonce = [0x44u8; 16];
    let corr = [0x55u8; 16];
    let open_body = StreamOpen::new(StreamOpenFields {
        class: Lane::Address.code(),
        request_id: 77,
        auth_epoch: initial.auth_epoch(),
        target_core: LOCAL_TARGET,
        capability: CapabilitySet::ADDRESS.bits(),
        address_ref: [0; 16],
        idempotency_key: [0x66; 16],
    });
    let address_id = edge_session.open_address_stream(open_body, now).unwrap();

    // Edge -> Core: pump both pre-handoff sessions until Core gets StreamOpen (Opened) and Allocate.
    let alloc_bytes = AddrMsg::Allocate { nonce: alloc_nonce }.encode().unwrap();
    edge_session.send_address_data(address_id, &alloc_bytes, now).unwrap();
    let mut server_stream = None;
    let pump_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        edge_session.pump_address_data(Some(address_id), real_tls::NOW_US, now).unwrap();
        if server_stream.is_none() {
            if let Some((id, PrehandoffAddressEvent::Opened)) = core_session.pump_address_data(None, real_tls::NOW_US, now).unwrap() {
                server_stream = Some(id);
                assert_eq!(id, address_id);
            }
        } else if let Some((id, PrehandoffAddressEvent::Data(bytes))) = core_session.pump_address_data(server_stream, real_tls::NOW_US, now).unwrap() {
            assert_eq!(id, address_id);
            assert_eq!(bytes, alloc_bytes);
            break;
        }
        assert!(Instant::now() < pump_deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let server_stream = server_stream.unwrap();

    // Build real directory + real LeaseSigner + real pool allocator (Core side) on the verified pool.
    let pool_range = {
        let d = TestDirectory {
            net: initial.net_id(),
            policy_digest: initial.policy_digest(),
            sequence: 1,
            not_before: 900_000,
            expires: 1_100_000,
            ranges: vec![TestRange { core: core_op.core_id(), allocator_epoch: 1, first: u32::from_be_bytes([10, 20, 1, 10]), last: u32::from_be_bytes([10, 20, 1, 20]) }],
            static_reservations: vec![],
        };
        let raw = d.encode().unwrap();
        let (pin, policy, ed, pq, _, _) = material.address_test_evidence(&raw);
        let verified = boreas_pki::v4_address_directory::verify(&raw, &ed, &pq, &pin, &policy, 1, openssl::sha::sha256(&raw), real_tls::NOW_US).unwrap();
        (verified, ed, pq)
    };
    let (directory, _dir_ed, _dir_pq) = pool_range;
    let (_, _, _, _, core_op_ed_der, core_op_pq_der) = material.address_test_evidence(&[]);
    // Core lease signer requires core operational private key; `address_test_evidence` returns core operational key DERs from real_tls_tests.
    let lease_signer = TestLeaseSigner::new(core_op.clone(), &core_op_ed_der, &core_op_pq_der).expect("LeaseSigner binds core operational");

    // Use production `Allocator` + `FileStore` + `LocalCheckpoint` + `AddressAuthority` with a real CurrentState for session check.
    struct TestLiveState;
    impl boreas_pki::v4_address_live::CurrentState for TestLiveState {
        fn check_current(&mut self, access: &boreas_pki::v4_access::VerifiedInitialAccess, attachment: &VerifiedAttachmentGrant, req: &AddrMsg, _: &boreas_pki::v4_address_directory::VerifiedDirectory, _: &boreas_pki::v4_address_fence::VerifiedFence, now: LeaseTime) -> Result<(), boreas_pki::v4_address::AuthorityRejected> {
            if access.subject_hash() != attachment.subject_hash() || now.micros() >= attachment.validity().1 { return Err(boreas_pki::v4_address::AuthorityRejected); }
            if matches!(req, AddrMsg::SignedAck { .. }) || matches!(req, AddrMsg::Allocate { .. }) { Ok(()) } else { Err(boreas_pki::v4_address::AuthorityRejected) }
        }
    }
    let dir = std::env::temp_dir().join(format!("boreas-e2e-lease-{}-{:?}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let owner_uid = std::fs::metadata(&dir).unwrap().uid();
    let pool = directory.pool(CoreId::new(core_op.core_id()).unwrap(), LeaseDuration::from_micros(1_000_000).unwrap(), LeaseDuration::from_micros(60_000_000).unwrap(), LeaseDuration::from_micros(5_000_000).unwrap(), LeaseDuration::from_micros(10_000_000).unwrap()).unwrap();
    // Sign and verify a real allocator fence for this directory/pool:
    let fence_stmt = boreas_pki::v4_address_fence::Statement {
        net: initial.net_id(),
        directory_hash: directory.hash(),
        directory_sequence: directory.sequence(),
        core: core_op.core_id(),
        core_generation: core_op.identity_generation(),
        allocator_epoch: 1,
        incarnation: [0x33; 16],
        sequence: 1,
        not_before: 900_000,
        expires: 1_100_000,
    };
    let fence_raw = fence_stmt.encode().unwrap();
    let (f_ed, f_pq) = material.sign_test_domain(boreas_pki::v4_address_fence::DOMAIN, &fence_raw);
    let (pin, _policy, _, _, _, _) = material.address_test_evidence(&[]);
    let fence = boreas_pki::v4_address_fence::verify(
        &fence_raw,
        &f_ed,
        &f_pq,
        &pin,
        &directory,
        &pool,
        fence_stmt.sequence,
        openssl::sha::sha256(&fence_raw),
        core_op.identity_generation(),
        real_tls::NOW_US,
    )
    .expect("verified fence");

    let cp = boreas_pki::v4_address_store::LocalCheckpoint::create(&dir.join("checkpoint"), owner_uid).unwrap();
    let snapshot = boreas_pki::v4_address::Snapshot::initial(pool.clone(), LeaseTime::from_micros(real_tls::NOW_US));
    let store = boreas_pki::v4_address_store::FileStore::create(&dir.join("leases"), owner_uid, cp, &snapshot).unwrap();
    let current_cell = std::rc::Rc::new(std::cell::RefCell::new(TestLiveState));
    let authority = boreas_pki::v4_address_live::AddressAuthority::new(&directory, &fence, &pool, current_cell);
    let mut allocator = boreas_pki::v4_address::Allocator::recover(store, authority, pool.clone(), LeaseTime::from_micros(real_tls::NOW_US)).unwrap();

    // Core dispatch ALLOCATE on the real message read from the lane:
    let server_assign_resp = boreas_pki::v4_address_dispatch::dispatch(
        &mut allocator,
        &initial,
        core_grant.as_ref().unwrap(),
        &directory,
        &lease_signer,
        AddrMsg::Allocate { nonce: alloc_nonce },
        LeaseDuration::from_micros(10_000_000).unwrap(),
        LeaseTime::from_micros(real_tls::NOW_US),
    )
    .expect("ALLOCATE dispatch").expect("ASSIGN response");
    let AddrMsg::Assign { ref certificate } = server_assign_resp else { panic!("expected Assign") };

    // Core -> Edge: send ASSIGN on the live pre-handoff ADDRESS lane, Edge reads it and verifies with AddressClient + issues dual-signed SignedAck.
    core_session.send_address_data(server_stream, &server_assign_resp.encode().unwrap(), now).unwrap();
    let mut client_owner = crate::v4_address_client::AddressClient::new();
    let edge_access = &initial;
    let edge_att = edge_grant.as_ref().unwrap();
    client_owner.allocate(alloc_nonce).unwrap();
    let mut got_assign = false;
    let mut ack_message = None;
    while ack_message.is_none() {
        if !got_assign
            && let Some((id, PrehandoffAddressEvent::Data(bytes))) = edge_session.pump_address_data(Some(address_id), real_tls::NOW_US, now).unwrap()
        {
                assert_eq!(id, address_id);
                let msg = AddrMsg::decode(&bytes).unwrap();
                let AddrMsg::Assign { certificate } = msg else { panic!("expected Assign wire") };
                let signed_ack = client_owner.assign(&certificate, corr, &core_op, &directory, edge_access, edge_att, real_tls::NOW_US).unwrap();
                // Build real device identity & device dual-signed ACK (production SignedAck verification in dispatch_verified).
                got_assign = true;
                let (issuer, ia_ed, ia_pq) = test_identity_authority_for(&material, core_op.core_id());
                let device_ed = PKey::generate_ed25519().unwrap();
                let device_pq = PKey::private_key_from_seed(None, openssl::pkey::KeyType::ML_DSA_65, None, &[0x39; 32]).unwrap();
                let (device_raw, device_verified) = issue_device_identity_for(
                    &material, &issuer, &ia_ed, &ia_pq, &device_ed, &device_pq,
                    edge_att.device_id(), edge_att.identity_generation(), core_op.core_id(),
                );
                let _ = device_raw;
                let body = boreas_pki::v4_device_lease_ack::AckBody::from_certificate(
                    &certificate, &core_op, &directory, edge_att, corr, real_tls::NOW_US + 1,
                ).unwrap();
                let envelope = boreas_pki::v4_device_lease_ack::sign_for_identity(
                    &body, &device_verified, edge_att,
                    &device_ed.private_key_to_der().unwrap(),
                    &device_pq.private_key_to_der().unwrap(),
                    real_tls::NOW_US + 1,
                ).unwrap();
                let signed_ack_wire = body.into_message(envelope);
                assert_eq!(signed_ack, AddrMsg::Assign { certificate: certificate.clone() });
                ack_message = Some((signed_ack_wire, device_verified));
            }
        assert!(Instant::now() < pump_deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let (signed_ack_wire, device_verified) = ack_message.unwrap();

    // Edge -> Core: send SignedAck over the live pre-handoff lane and receive exact Core AckResult.
    // Remove duplicate Core->Edge line by replacing above after string construction.

    edge_session.send_address_data(address_id, &signed_ack_wire.encode().unwrap(), now).unwrap();
    let mut core_got_ack = false;
    let mut ack_result_msg = None;
    while !core_got_ack {
        if !core_got_ack
            && let Some((id, PrehandoffAddressEvent::Data(bytes))) = core_session.pump_address_data(Some(server_stream), real_tls::NOW_US, now).unwrap()
        {
                assert_eq!(id, server_stream);
                let req = AddrMsg::decode(&bytes).unwrap();
                let resp = boreas_pki::v4_address_dispatch::dispatch_verified(
                    &mut allocator,
                    &initial,
                    core_grant.as_ref().unwrap(),
                    &directory,
                    &lease_signer,
                    &device_verified,
                    req,
                    LeaseDuration::from_micros(10_000_000).unwrap(),
                    LeaseTime::from_micros(real_tls::NOW_US + 10_000),
                )
                .expect("SignedAck dispatch").expect("AckResult response");
                assert!(matches!(resp, AddrMsg::AckResult { .. }));
            core_got_ack = true;
            // Immediately write AckResult back to Edge over same stream:
            core_session.send_address_data(server_stream, &resp.encode().unwrap(), now).unwrap();
        }
        assert!(Instant::now() < pump_deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    while ack_result_msg.is_none() {
        if let Some((_, PrehandoffAddressEvent::Data(bytes))) = edge_session.pump_address_data(Some(address_id), real_tls::NOW_US, now).unwrap() {
            let msg = AddrMsg::decode(&bytes).unwrap();
            assert!(matches!(msg, AddrMsg::AckResult { .. }));
            client_owner.ack_result(&msg, edge_access, edge_att, real_tls::NOW_US + 20_000).unwrap();
            ack_result_msg = Some(msg.clone());
            assert_eq!(client_owner.phase(), crate::v4_address_client::Phase::Active);
            assert!(matches!(
                boreas_pki::v4_dynamic_lease::verify_envelope(certificate, &core_op, &directory, edge_att, real_tls::NOW_US + 20_000).map(|l| l.binding().address().address().octets()),
                Ok(ip) if ip == client_owner.binding().unwrap().address
            ));
        }
        assert!(Instant::now() < pump_deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    let ack_result_wire = ack_result_msg.unwrap();

    // Close ADDRESS stream bilaterally on the live connection before handoff.
    edge_session.close_address_stream(address_id, now).unwrap();
    let close_deadline = Instant::now() + Duration::from_secs(10);
    let mut edge_closed = false;
    let mut core_closed = false;
    // Pump residual credit and FIN events via `pump_address_data` on both sides (also pump transport via `poll`? Don't call poll() on attach sessions because non-attach RST/FIN not handled there -> use pump_address_data for stream close and a credit-only flush for residual credit).
    while !(edge_closed && core_closed) {
        if !core_closed
            && let Some((_, ev)) = core_session.pump_address_data(Some(server_stream), real_tls::NOW_US, now).unwrap()
            && matches!(ev, PrehandoffAddressEvent::Closed)
        {
            core_session.close_address_stream(server_stream, now).unwrap();
            core_closed = true;
        }
        if !edge_closed
            && let Some((_, ev)) = edge_session.pump_address_data(Some(address_id), real_tls::NOW_US, now).unwrap()
            && matches!(ev, PrehandoffAddressEvent::Closed)
        {
            edge_closed = true;
        }
        assert!(Instant::now() < close_deadline, "pre-handoff ADDRESS close did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }

    // Build real OwnedDynamicLeaseBundle from the committed allocator certificate + AckResult + verified device identity.
    let lease = boreas_pki::v4_dynamic_lease::verify_envelope(certificate, &core_op, &directory, edge_att, real_tls::NOW_US + 20_000).unwrap();
    let dyn_permit = boreas_pki::v4_dynamic_lease::verify_dynamic_use_permit(&lease, edge_att, real_tls::NOW_US + 20_000).unwrap();
    let commit = CommittedLeaseBinding::from_verified(&lease, &dyn_permit);
    let mut edge_session_inner = edge_session;
    let auth = AuthEpoch::from_raw(edge_att.access_epoch()).unwrap();
    let attach = AttachEpoch::from_raw(edge_att.attach_epoch()).unwrap();
    let proof = AddressProof {
        mode: AddressMode::Dynamic,
        auth_epoch: auth,
        attach_epoch: attach,
        epoch: AddressEpoch::from_raw(dyn_permit.lease_epoch()).unwrap(),
        address_ref: AddressRef::from_bytes(dyn_permit.lease_id()).unwrap(),
        valid_until: now.checked_add_millis((commit.expires_us - (real_tls::NOW_US + 20_000)) / 1_000).unwrap(),
        address: dyn_permit.address(),
    };
    let bundle = OwnedDynamicLeaseBundle {
        certificate: certificate.clone(),
        core: core_op.clone(),
        directory: directory.clone(),
        identity: device_verified.clone(),
        ack_result: ack_result_wire,
        commit,
        revoked: false,
        fenced: false,
        proof,
    };
    edge_session_inner.install_dynamic_address(bundle.clone(), real_tls::NOW_US + 20_000, now).unwrap();
    core_session.install_dynamic_address(bundle.clone(), real_tls::NOW_US + 20_000, now).unwrap();

    // Now bilateral ATTACH FIN and dynamic handoff.
    edge_session_inner.finish_attach().unwrap();
    core_session.finish_attach().unwrap();
    let fin_deadline = Instant::now() + Duration::from_secs(10);
    while !edge_session_inner.attach_stream_closed() || !core_session.attach_stream_closed() {
        let _ = edge_session_inner.poll(real_tls::NOW_US + 20_000, now);
        let _ = core_session.poll(real_tls::NOW_US + 20_000, now);
        assert!(Instant::now() < fin_deadline, "bilateral ATTACH FIN did not complete");
        std::thread::sleep(Duration::from_millis(1));
    }
    let edge_business = match Box::new(edge_session_inner).into_business_session(real_tls::NOW_US + 20_000, now, 1, 2) {
        Ok(b) => b,
        Err((e, _)) => panic!("edge dynamic handoff failed: {e:?}"),
    };
    let core_business = match Box::new(core_session).into_business_session(real_tls::NOW_US + 20_000, now, 1, 2) {
        Ok(b) => b,
        Err((e, _)) => panic!("core dynamic handoff failed: {e:?}"),
    };
    for b in [&edge_business, &core_business] {
        let seal = b.attachment_evidence().expect("seal");
        assert!(seal.is_dynamic_address());
        assert!(!seal.is_static_address());
        assert_eq!(seal.permit(), None);
        assert_eq!(seal.assignment(), None);
        assert_eq!(seal.address().address, commit.address);
        assert!(seal.dynamic_permit().is_some());
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
