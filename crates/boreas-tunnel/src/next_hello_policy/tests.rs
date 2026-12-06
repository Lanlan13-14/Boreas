//! Unit vectors for the v4 `HELLO` / `HELLO_ACK` policy validator.
//!
//! The project does not run cargo locally; these tests are static review and CI
//! evidence. Every negative case asserts the exact fieldless error so a later
//! reordering cannot silently turn a refusal into acceptance.

use boreas_proto::next::hello::{
    HELLO_VERSION, Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode,
    TargetCore,
};

use super::{
    CORE_CLASSES, CoreTarget, EDGE_CLASSES, EndpointRole, HelloPolicy, HelloPolicyError, NetworkId,
    PeerRole, VerifiedPeer,
};

const NET_A: [u8; 16] = [0xA1; 16];
const NET_B: [u8; 16] = [0xA2; 16];
const NODE: u16 = 0x0102;
const GENERATION: u64 = 0x0102_0304_0506_0708;
const EPOCH: u64 = 0x1122_3344_5566_7788;
const CAPABILITIES: u64 = 0b101;
const LOCAL_CAPABILITIES: u64 = 0b111;

/// A class bitmap bit is `1 << (class - 1)`, matching the proto test vector.
fn class_bit(class: u8) -> u16 {
    1u16 << (class - 1)
}

fn classes_mask(classes: &[u8]) -> u16 {
    classes
        .iter()
        .fold(0u16, |mask, class| mask | class_bit(*class))
}

fn classes_for(peer: PeerRole) -> u16 {
    match peer {
        PeerRole::EdgeDevice | PeerRole::EdgeGroup => EDGE_CLASSES,
        PeerRole::Core => CORE_CLASSES,
    }
}

fn lane_array(mask: u16, ceiling: u32) -> [u32; 8] {
    let mut lanes = [0u32; 8];
    for (index, lane) in lanes.iter_mut().enumerate() {
        if mask & (1u16 << index) != 0 {
            *lane = ceiling;
        }
    }
    lanes
}

fn network() -> NetworkId {
    NetworkId::from_local(NET_A).unwrap()
}

fn core_target() -> CoreTarget {
    CoreTarget::from_local(NODE, GENERATION).unwrap()
}

fn local_limits() -> Limits {
    Limits::new(
        131_072,
        16_384,
        64,
        16_384,
        LaneCeilings::from_array([16_384, 0, 16_384, 8_192, 4_096, 16_384, 4_096, 8_192]),
    )
    .unwrap()
}

fn local_limits_with(max_streams: u16, max_frame: u32) -> Limits {
    Limits::new(
        131_072,
        16_384,
        max_streams,
        max_frame,
        LaneCeilings::from_array([16_384, 0, 16_384, 8_192, 4_096, 16_384, 4_096, 8_192]),
    )
    .unwrap()
}

fn policy(local_role: EndpointRole) -> HelloPolicy {
    HelloPolicy::new(
        local_role,
        network(),
        core_target(),
        LOCAL_CAPABILITIES,
        local_limits(),
    )
}

fn peer_limits(mask: u16) -> Limits {
    Limits::new(
        65_536,
        16_384,
        32,
        8_192,
        LaneCeilings::from_array(lane_array(mask, 4_096)),
    )
    .unwrap()
}

fn hello_fields(peer: PeerRole, classes: u16) -> HelloFields {
    HelloFields {
        version_min: 1,
        version_max: 1,
        net_id: NET_A,
        target_core: TargetCore::new(NODE, GENERATION).unwrap(),
        mode: peer.expected_mode(),
        capabilities: CAPABILITIES,
        limits: peer_limits(classes),
        classes,
        conn_epoch: EPOCH,
    }
}

fn hello(peer: PeerRole, classes: u16) -> Hello {
    Hello::new(hello_fields(peer, classes)).unwrap()
}

fn native_hello(peer: PeerRole) -> Hello {
    hello(peer, classes_for(peer))
}

fn ack_fields(hello: &Hello) -> HelloAckFields {
    HelloAckFields {
        version: HELLO_VERSION,
        net_id: NET_A,
        transport_id: [0u8; 16],
        limits: peer_limits(hello.classes()),
        granted_classes: hello.classes(),
        conn_epoch: hello.conn_epoch(),
        server_time: 0,
    }
}

fn ack(hello: &Hello) -> HelloAck {
    HelloAck::new(ack_fields(hello)).unwrap()
}

fn ack_with_granted(hello: &Hello, granted: u16) -> HelloAck {
    let mut fields = ack_fields(hello);
    fields.granted_classes = granted;
    fields.limits = peer_limits(granted);
    HelloAck::new(fields).unwrap()
}

fn verified(peer: PeerRole) -> VerifiedPeer {
    VerifiedPeer::from_preverified_role(peer)
}

#[test]
fn class_bitmaps_match_the_proto_vector_numbering() {
    assert_eq!(class_bit(1), 0x0001);
    assert_eq!(class_bit(8), 0x0080);
    assert_eq!(classes_mask(&[1, 3]), 0x0005);
    assert_eq!(EDGE_CLASSES, classes_mask(&[1, 3, 4, 5, 6, 7]));
    assert_eq!(CORE_CLASSES, classes_mask(&[1, 3, 6, 7, 8]));
}

#[test]
fn edge_to_core_hello_accepts_device_and_group_modes() {
    let policy = policy(EndpointRole::Core);
    for peer in [PeerRole::EdgeDevice, PeerRole::EdgeGroup] {
        let hello = native_hello(peer);
        assert_eq!(policy.validate_hello(&hello, &verified(peer)), Ok(()));
    }
}

#[test]
fn core_to_core_hello_is_native_v4_only() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    assert_eq!(
        policy.validate_hello(&hello, &verified(PeerRole::Core)),
        Ok(())
    );
}

#[test]
fn ack_is_accepted_from_a_core_for_both_supported_topologies() {
    let edge_policy = policy(EndpointRole::Edge);
    let edge_hello = hello(PeerRole::Core, EDGE_CLASSES);
    let edge_ack = ack(&edge_hello);
    assert_eq!(
        edge_policy.validate_ack(&edge_hello, &edge_ack, &verified(PeerRole::Core)),
        Ok(())
    );

    let core_policy = policy(EndpointRole::Core);
    let core_hello = native_hello(PeerRole::Core);
    let core_ack = ack(&core_hello);
    assert_eq!(
        core_policy.validate_ack(&core_hello, &core_ack, &verified(PeerRole::Core)),
        Ok(())
    );
}

#[test]
fn ack_granted_classes_may_be_a_strict_subset_of_the_request() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    let granted = class_bit(1) | class_bit(3) | class_bit(7);
    let ack = ack_with_granted(&hello, granted);
    assert_eq!(
        policy.validate_ack(&hello, &ack, &verified(PeerRole::Core)),
        Ok(())
    );
}

#[test]
fn hello_capability_bits_are_only_bounded_by_local_support() {
    let policy = policy(EndpointRole::Core);
    let peer = verified(PeerRole::EdgeDevice);
    for capabilities in [0, 1, CAPABILITIES, LOCAL_CAPABILITIES] {
        let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES);
        fields.capabilities = capabilities;
        let hello = Hello::new(fields).unwrap();
        assert_eq!(policy.validate_hello(&hello, &peer), Ok(()));
    }

    let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES);
    fields.capabilities = LOCAL_CAPABILITIES | (1u64 << 3);
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::CapabilityNotSupported)
    );
}

#[test]
fn ack_correlation_values_are_not_credentials() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    let mut fields = ack_fields(&hello);
    fields.transport_id = [0u8; 16];
    fields.server_time = u64::MAX;
    let ack = HelloAck::new(fields).unwrap();
    assert_eq!(
        policy.validate_ack(&hello, &ack, &verified(PeerRole::Core)),
        Ok(())
    );
}

#[test]
fn local_constructors_refuse_zero_identity_values() {
    assert_eq!(NetworkId::from_local([0u8; 16]), None);
    assert!(NetworkId::from_local(NET_A).is_some());
    assert_eq!(CoreTarget::from_local(0, GENERATION), None);
    assert_eq!(CoreTarget::from_local(NODE, 0), None);
    assert!(CoreTarget::from_local(NODE, GENERATION).is_some());
}

#[test]
fn hello_network_and_target_must_match_exactly() {
    let policy = policy(EndpointRole::Core);
    let peer = verified(PeerRole::EdgeDevice);

    let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES);
    fields.net_id = NET_B;
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::NetworkMismatch)
    );

    let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES);
    fields.target_core = TargetCore::new(NODE + 1, GENERATION).unwrap();
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::TargetCoreMismatch)
    );

    let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES);
    fields.target_core = TargetCore::new(NODE, GENERATION + 1).unwrap();
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::TargetCoreMismatch)
    );
}

#[test]
fn hello_mode_must_match_the_preverified_role_and_rejects_a_and_b_modes() {
    let policy = policy(EndpointRole::Core);
    let cases = [
        (PeerRole::EdgeDevice, Mode::Group),
        (PeerRole::EdgeGroup, Mode::Device),
        (PeerRole::Core, Mode::Device),
        (PeerRole::EdgeDevice, Mode::Anonymous),
        (PeerRole::EdgeDevice, Mode::Enrollment),
        (PeerRole::Core, Mode::Anonymous),
        (PeerRole::Core, Mode::Enrollment),
    ];
    for (peer_role, mode) in cases {
        let mut fields = hello_fields(peer_role, classes_for(peer_role));
        fields.mode = mode;
        assert_eq!(
            policy.validate_hello(&Hello::new(fields).unwrap(), &verified(peer_role)),
            Err(HelloPolicyError::PeerModeMismatch),
            "{peer_role:?} {mode:?}"
        );
    }
}

#[test]
fn hello_zero_connection_epoch_is_refused() {
    let policy = policy(EndpointRole::Core);
    let peer = verified(PeerRole::EdgeDevice);
    let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES);
    fields.conn_epoch = 0;
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::ZeroConnEpoch)
    );
}

#[test]
fn hello_unknown_class_bits_are_refused_before_lane_equality() {
    let policy = policy(EndpointRole::Core);
    let peer = verified(PeerRole::EdgeDevice);
    let mut fields = hello_fields(PeerRole::EdgeDevice, 0);
    fields.classes = 0x0100;
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::UnknownClassBit)
    );
}

#[test]
fn hello_classes_are_limited_by_the_preverified_peer_role() {
    let policy = policy(EndpointRole::Core);

    let edge_revoke = EDGE_CLASSES | class_bit(8);
    assert_eq!(
        policy.validate_hello(
            &hello(PeerRole::EdgeDevice, edge_revoke),
            &verified(PeerRole::EdgeDevice)
        ),
        Err(HelloPolicyError::ClassesNotAllowed)
    );

    let core_attach = CORE_CLASSES | class_bit(4);
    assert_eq!(
        policy.validate_hello(
            &hello(PeerRole::Core, core_attach),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::ClassesNotAllowed)
    );
}

#[test]
fn lane_ceilings_must_be_exactly_the_class_bitmap() {
    let policy = policy(EndpointRole::Core);
    let peer = verified(PeerRole::EdgeDevice);

    let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES);
    fields.limits = peer_limits(EDGE_CLASSES & !class_bit(3));
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LaneMaskMismatch)
    );

    let mut fields = hello_fields(PeerRole::EdgeDevice, EDGE_CLASSES & !class_bit(4));
    assert_eq!(fields.classes & class_bit(4), 0);
    fields.limits = peer_limits(EDGE_CLASSES);
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LaneMaskMismatch)
    );

    let mut fields = hello_fields(PeerRole::EdgeDevice, 0);
    fields.limits = peer_limits(EDGE_CLASSES);
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LaneMaskMismatch)
    );
}

#[test]
fn advertised_limits_must_fit_the_local_ceiling() {
    let policy = policy(EndpointRole::Core);
    let peer = verified(PeerRole::Core);
    let base = native_hello(PeerRole::Core);

    let mut fields = base.fields();
    fields.limits = Limits::new(
        262_144,
        16_384,
        32,
        8_192,
        LaneCeilings::from_array(lane_array(CORE_CLASSES, 4_096)),
    )
    .unwrap();
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LimitsExceeded)
    );

    let mut fields = base.fields();
    fields.limits = Limits::new(
        65_536,
        32_768,
        32,
        8_192,
        LaneCeilings::from_array(lane_array(CORE_CLASSES, 4_096)),
    )
    .unwrap();
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LimitsExceeded)
    );

    let mut lanes = lane_array(CORE_CLASSES, 4_096);
    lanes[0] = 32_768;
    let mut fields = base.fields();
    fields.limits =
        Limits::new(65_536, 16_384, 32, 8_192, LaneCeilings::from_array(lanes)).unwrap();
    assert_eq!(
        policy.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LimitsExceeded)
    );

    let strict_streams = HelloPolicy::new(
        EndpointRole::Core,
        network(),
        core_target(),
        LOCAL_CAPABILITIES,
        local_limits_with(32, 16_384),
    );
    let mut fields = base.fields();
    fields.limits = Limits::new(
        65_536,
        16_384,
        64,
        8_192,
        LaneCeilings::from_array(lane_array(CORE_CLASSES, 4_096)),
    )
    .unwrap();
    assert_eq!(
        strict_streams.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LimitsExceeded)
    );

    let strict_frame = HelloPolicy::new(
        EndpointRole::Core,
        network(),
        core_target(),
        LOCAL_CAPABILITIES,
        local_limits_with(64, 8_192),
    );
    let mut fields = base.fields();
    fields.limits = Limits::new(
        65_536,
        16_384,
        32,
        16_384,
        LaneCeilings::from_array(lane_array(CORE_CLASSES, 4_096)),
    )
    .unwrap();
    assert_eq!(
        strict_frame.validate_hello(&Hello::new(fields).unwrap(), &peer),
        Err(HelloPolicyError::LimitsExceeded)
    );
}

#[test]
fn hello_is_refused_at_an_edge_endpoint() {
    let policy = policy(EndpointRole::Edge);
    for peer in [PeerRole::EdgeDevice, PeerRole::EdgeGroup, PeerRole::Core] {
        let hello = native_hello(peer);
        assert_eq!(
            policy.validate_hello(&hello, &verified(peer)),
            Err(HelloPolicyError::TopologyNotSupported)
        );
    }
}

#[test]
fn ack_must_come_from_a_core() {
    let policy = policy(EndpointRole::Edge);
    let hello = hello(PeerRole::Core, EDGE_CLASSES);
    let ack = ack(&hello);
    for peer in [PeerRole::EdgeDevice, PeerRole::EdgeGroup] {
        assert_eq!(
            policy.validate_ack(&hello, &ack, &verified(peer)),
            Err(HelloPolicyError::TopologyNotSupported)
        );
    }
}

#[test]
fn ack_version_must_be_native_v4() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    for version in [0u8, 2, u8::MAX] {
        let mut fields = ack_fields(&hello);
        fields.version = version;
        assert_eq!(
            policy.validate_ack(
                &hello,
                &HelloAck::new(fields).unwrap(),
                &verified(PeerRole::Core)
            ),
            Err(HelloPolicyError::UnsupportedVersion),
            "{version}"
        );
    }
}

#[test]
fn ack_network_must_equal_both_local_and_hello() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    let mut fields = ack_fields(&hello);
    fields.net_id = NET_B;
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::NetworkMismatch)
    );

    let mut hello_fields = hello.fields();
    hello_fields.net_id = NET_B;
    let foreign_hello = Hello::new(hello_fields).unwrap();
    let mut fields = ack_fields(&foreign_hello);
    fields.net_id = NET_B;
    assert_eq!(
        policy.validate_ack(
            &foreign_hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::NetworkMismatch)
    );

    let mut fields = ack_fields(&foreign_hello);
    fields.net_id = NET_A;
    assert_eq!(
        policy.validate_ack(
            &foreign_hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::NetworkMismatch)
    );
}

#[test]
fn ack_epoch_must_be_nonzero_and_exactly_echoed() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);

    let mut fields = ack_fields(&hello);
    fields.conn_epoch = 0;
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::ZeroConnEpoch)
    );

    let mut fields = ack_fields(&hello);
    fields.conn_epoch = EPOCH + 1;
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::ConnEpochMismatch)
    );

    let mut hello_fields = hello.fields();
    hello_fields.conn_epoch = 0;
    let zero_hello = Hello::new(hello_fields).unwrap();
    assert_eq!(
        policy.validate_ack(&zero_hello, &ack(&zero_hello), &verified(PeerRole::Core)),
        Err(HelloPolicyError::ZeroConnEpoch)
    );
}

#[test]
fn ack_granted_classes_must_fit_the_local_role_before_being_requested() {
    let edge_policy = policy(EndpointRole::Edge);
    let edge_hello = hello(PeerRole::Core, EDGE_CLASSES);
    let edge_ack = ack_with_granted(&edge_hello, EDGE_CLASSES | class_bit(8));
    assert_eq!(
        edge_policy.validate_ack(&edge_hello, &edge_ack, &verified(PeerRole::Core)),
        Err(HelloPolicyError::GrantedClassesNotAllowed)
    );

    let core_policy = policy(EndpointRole::Core);
    let core_hello = native_hello(PeerRole::Core);
    let core_ack = ack_with_granted(&core_hello, CORE_CLASSES | class_bit(4));
    assert_eq!(
        core_policy.validate_ack(&core_hello, &core_ack, &verified(PeerRole::Core)),
        Err(HelloPolicyError::GrantedClassesNotAllowed)
    );
}

#[test]
fn ack_cannot_grant_classes_the_hello_did_not_declare() {
    let policy = policy(EndpointRole::Core);
    let hello = hello(PeerRole::Core, CORE_CLASSES & !class_bit(8));
    let ack = ack_with_granted(&hello, CORE_CLASSES);
    assert_eq!(
        policy.validate_ack(&hello, &ack, &verified(PeerRole::Core)),
        Err(HelloPolicyError::GrantedClassesNotRequested)
    );
}

#[test]
fn ack_unknown_granted_bits_are_refused() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    let mut fields = ack_fields(&hello);
    fields.granted_classes = 0x0100;
    fields.limits = peer_limits(0);
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::UnknownClassBit)
    );
}

#[test]
fn ack_lane_ceilings_must_be_exactly_the_granted_bitmap() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    let granted = class_bit(1) | class_bit(3);

    let mut fields = ack_fields(&hello);
    fields.granted_classes = granted;
    fields.limits = peer_limits(class_bit(1));
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::LaneMaskMismatch)
    );

    let mut fields = ack_fields(&hello);
    fields.granted_classes = granted;
    fields.limits = peer_limits(granted | class_bit(4));
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::LaneMaskMismatch)
    );
}

#[test]
fn ack_limits_must_fit_the_local_ceiling() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);

    let mut fields = ack_fields(&hello);
    fields.limits = Limits::new(
        262_144,
        16_384,
        32,
        8_192,
        LaneCeilings::from_array(lane_array(CORE_CLASSES, 4_096)),
    )
    .unwrap();
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::LimitsExceeded)
    );

    let mut lanes = lane_array(CORE_CLASSES, 4_096);
    lanes[0] = 32_768;
    let mut fields = ack_fields(&hello);
    fields.limits =
        Limits::new(65_536, 16_384, 32, 8_192, LaneCeilings::from_array(lanes)).unwrap();
    assert_eq!(
        policy.validate_ack(
            &hello,
            &HelloAck::new(fields).unwrap(),
            &verified(PeerRole::Core)
        ),
        Err(HelloPolicyError::LimitsExceeded)
    );
}

#[test]
fn validation_is_pure_and_returns_no_verified_value() {
    let policy = policy(EndpointRole::Core);
    let hello = native_hello(PeerRole::Core);
    let ack = ack(&hello);
    let peer = verified(PeerRole::Core);

    for _ in 0..3 {
        let hello_result: Result<(), HelloPolicyError> = policy.validate_hello(&hello, &peer);
        let ack_result: Result<(), HelloPolicyError> = policy.validate_ack(&hello, &ack, &peer);
        assert_eq!(hello_result, Ok(()));
        assert_eq!(ack_result, Ok(()));
    }
}
