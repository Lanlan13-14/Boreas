//! Mechanic vectors for the v4 named-Edge HELLO/ACK exchange.
//!
//! The real `VerifiedNamedInner` has a private constructor, so these tests drive
//! the same bounded wire functions over a mock `Duplex`. They cover exact
//! frame bytes, order, wrong-type short-circuiting, no read past the handshake,
//! policy refusals, caller-owned ACK selection, deadline arming and the
//! success-only timeout reset. The project does not run cargo locally; CI is
//! the execution evidence.

use std::{
    cell::{Cell, RefCell},
    io::{self, Cursor, Read, Write},
    time::{Duration, Instant},
};

use boreas_proto::next::{
    frame::{FrameHeader, FrameKind, HEADER_LEN},
    hello::{
        HELLO_VERSION, Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode,
        TargetCore,
    },
};

use crate::{
    next_hello_policy::{
        CoreTarget, EndpointRole, HelloPolicy, HelloPolicyError, NetworkId, PeerRole,
    },
    next_inner_named::{VerifiedNamedInner, VerifiedNamedPeer},
    stream::Duplex,
};

use super::{
    ExchangeContext, HelloExchangeBounds, HelloExchangeError, VerifiedHelloExchange, run_core,
    run_edge,
};

const NET: [u8; 16] = [0xA1; 16];
const OTHER_NET: [u8; 16] = [0xA2; 16];
const NODE: u16 = 0x0102;
const GENERATION: u64 = 0x0102_0304_0506_0708;
const EPOCH: u64 = 0x1122_3344_5566_7788;
const CAPABILITIES: u64 = 0b101;
const LOCAL_CAPABILITIES: u64 = 0b111;
const EDGE_CLASSES: u16 = 0x007D;

fn class_bit(class: u8) -> u16 {
    1u16 << (class - 1)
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

fn policy(local_role: EndpointRole) -> HelloPolicy {
    HelloPolicy::new(
        local_role,
        NetworkId::from_local(NET).unwrap(),
        CoreTarget::from_local(NODE, GENERATION).unwrap(),
        LOCAL_CAPABILITIES,
        local_limits(),
    )
}

fn context(
    policy: HelloPolicy,
    target_node: u16,
    target_generation: u64,
    local_limits: Limits,
    bounds: HelloExchangeBounds,
) -> ExchangeContext {
    ExchangeContext {
        policy,
        network_id: NET,
        target_node,
        target_generation,
        local_limits,
        bounds,
    }
}

fn hello() -> Hello {
    Hello::new(HelloFields {
        version_min: 1,
        version_max: 1,
        net_id: NET,
        target_core: TargetCore::new(NODE, GENERATION).unwrap(),
        mode: Mode::Device,
        capabilities: CAPABILITIES,
        limits: peer_limits(EDGE_CLASSES),
        classes: EDGE_CLASSES,
        conn_epoch: EPOCH,
    })
    .unwrap()
}

fn ack_for(hello: &Hello) -> HelloAck {
    HelloAck::new(HelloAckFields {
        version: HELLO_VERSION,
        net_id: NET,
        transport_id: [0x33; 16],
        limits: peer_limits(hello.classes()),
        granted_classes: hello.classes(),
        conn_epoch: hello.conn_epoch(),
        server_time: 1_700_000_000_000_000,
    })
    .unwrap()
}

fn ack_with_granted(hello: &Hello, granted: u16) -> HelloAck {
    let fields = HelloAckFields {
        version: HELLO_VERSION,
        net_id: NET,
        transport_id: [0x33; 16],
        limits: peer_limits(granted),
        granted_classes: granted,
        conn_epoch: hello.conn_epoch(),
        server_time: 1,
    };
    HelloAck::new(fields).unwrap()
}

fn valid_bounds() -> HelloExchangeBounds {
    HelloExchangeBounds::new(
        Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("test deadline fits"),
        Duration::from_millis(50),
    )
    .unwrap()
}

fn expired_bounds() -> HelloExchangeBounds {
    HelloExchangeBounds::new(
        Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("test monotonic clock has history"),
        Duration::from_millis(50),
    )
    .unwrap()
}

fn wire_hello(hello: &Hello) -> Vec<u8> {
    let mut wire = hello.header().unwrap().encode().to_vec();
    wire.extend_from_slice(&hello.encode());
    wire
}

fn wire_ack(ack: &HelloAck) -> Vec<u8> {
    let mut wire = ack.header().unwrap().encode().to_vec();
    wire.extend_from_slice(&ack.encode());
    wire
}

fn raw_header(kind_code: u8, payload_len: u32) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(b"BNX\x01");
    header[4] = 1;
    header[5] = kind_code;
    header[12..16].copy_from_slice(&payload_len.to_be_bytes());
    header
}

struct Harness {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    max_read: usize,
    timeouts: RefCell<Vec<Option<Duration>>>,
    clears: Cell<usize>,
}

impl Harness {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
            max_read: usize::MAX,
            timeouts: RefCell::new(Vec::new()),
            clears: Cell::new(0),
        }
    }

    fn limited(input: Vec<u8>, max_read: usize) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
            max_read,
            timeouts: RefCell::new(Vec::new()),
            clears: Cell::new(0),
        }
    }

    fn remaining_input(&self) -> usize {
        let length = self.input.get_ref().len();
        length - usize::try_from(self.input.position()).unwrap()
    }

    fn timeouts(&self) -> Vec<Option<Duration>> {
        self.timeouts.borrow().clone()
    }

    fn clear_count(&self) -> usize {
        self.clears.get()
    }
}

impl Read for Harness {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let length = out.len().min(self.max_read);
        self.input.read(&mut out[..length])
    }
}

impl Write for Harness {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Duplex for Harness {
    fn has_buffered_input(&self) -> bool {
        self.remaining_input() != 0
    }

    fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.timeouts.borrow_mut().push(timeout);
        Ok(())
    }

    fn clear_handshake_deadline(&self) -> io::Result<()> {
        self.clears.set(self.clears.get() + 1);
        Ok(())
    }
}

#[test]
fn edge_writes_exact_hello_then_consumes_exactly_one_ack() {
    let hello = hello();
    let ack = ack_for(&hello);
    let mut harness = Harness::new(wire_ack(&ack));

    let result = run_edge(
        &mut harness,
        &hello,
        context(
            policy(EndpointRole::Edge),
            NODE,
            GENERATION,
            local_limits(),
            valid_bounds(),
        ),
    )
    .unwrap();

    assert_eq!(result, ack);
    assert_eq!(harness.output, wire_hello(&hello));
    assert_eq!(harness.remaining_input(), 0);
    assert_eq!(harness.clear_count(), 1);
}

#[test]
fn edge_does_not_read_past_the_ack() {
    let hello = hello();
    let ack = ack_for(&hello);
    let mut input = wire_ack(&ack);
    input.extend_from_slice(b"tail");
    let mut harness = Harness::new(input);

    run_edge(
        &mut harness,
        &hello,
        context(
            policy(EndpointRole::Edge),
            NODE,
            GENERATION,
            local_limits(),
            valid_bounds(),
        ),
    )
    .unwrap();

    assert_eq!(harness.remaining_input(), 4);
}

#[test]
fn edge_short_reads_are_reassembled_without_read_exact() {
    let hello = hello();
    let ack = ack_for(&hello);
    let mut harness = Harness::limited(wire_ack(&ack), 3);

    run_edge(
        &mut harness,
        &hello,
        context(
            policy(EndpointRole::Edge),
            NODE,
            GENERATION,
            local_limits(),
            valid_bounds(),
        ),
    )
    .unwrap();

    assert_eq!(harness.remaining_input(), 0);
    assert_eq!(harness.output, wire_hello(&hello));
    assert!(harness.timeouts().len() > 5);
}

#[test]
fn edge_wrong_frame_type_is_refused_before_payload_read() {
    let hello = hello();
    let header = FrameHeader::new(FrameKind::Auth, 0, 1).unwrap().encode();
    let mut input = header.to_vec();
    input.push(0xAA);
    let mut harness = Harness::new(input);

    assert_eq!(
        run_edge(
            &mut harness,
            &hello,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::WrongFrameType)
    );
    assert_eq!(harness.remaining_input(), 1);
    assert_eq!(harness.output, wire_hello(&hello));
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn edge_bad_header_and_oversized_payload_are_refused_before_payload_read() {
    let hello = hello();
    let mut bad_magic = [0u8; HEADER_LEN];
    bad_magic[0..4].copy_from_slice(b"XXXX");
    let mut harness = Harness::new(bad_magic.to_vec());
    assert_eq!(
        run_edge(
            &mut harness,
            &hello,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::BadFrame)
    );

    let oversized = raw_header(0x01, 1_025);
    let mut input = oversized.to_vec();
    input.extend_from_slice(&[0u8; 32]);
    let mut harness = Harness::new(input);
    assert_eq!(
        run_edge(
            &mut harness,
            &hello,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::BadFrame)
    );
    assert_eq!(harness.remaining_input(), 32);
}

#[test]
fn edge_closed_stream_is_terminal() {
    let hello = hello();
    let mut harness = Harness::new(Vec::new());
    assert_eq!(
        run_edge(
            &mut harness,
            &hello,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::Closed)
    );
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn edge_policy_refuses_bad_ack_and_does_not_reset_timeout() {
    let hello = hello();

    let mut fields = ack_for(&hello).fields();
    fields.conn_epoch = EPOCH + 1;
    let bad_epoch = HelloAck::new(fields).unwrap();
    let mut harness = Harness::new(wire_ack(&bad_epoch));
    assert_eq!(
        run_edge(
            &mut harness,
            &hello,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::Policy(
            HelloPolicyError::ConnEpochMismatch
        ))
    );
    assert_eq!(harness.clear_count(), 0);

    let revoke = EDGE_CLASSES | class_bit(8);
    let local_role_denied = ack_with_granted(&hello, revoke);
    let mut harness = Harness::new(wire_ack(&local_role_denied));
    assert_eq!(
        run_edge(
            &mut harness,
            &hello,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::Policy(
            HelloPolicyError::GrantedClassesNotAllowed
        ))
    );
    assert_eq!(harness.clear_count(), 0);

    let mut subset_fields = hello.fields();
    subset_fields.classes = class_bit(1) | class_bit(7);
    subset_fields.limits = peer_limits(subset_fields.classes);
    let subset = Hello::new(subset_fields).unwrap();
    let unrequested = ack_with_granted(&subset, class_bit(4));
    let mut harness = Harness::new(wire_ack(&unrequested));
    assert_eq!(
        run_edge(
            &mut harness,
            &subset,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::Policy(
            HelloPolicyError::GrantedClassesNotRequested
        ))
    );
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn edge_local_hello_is_bound_to_verified_inner_facts() {
    let policy = policy(EndpointRole::Edge);

    let mut group_mode = hello().fields();
    group_mode.mode = Mode::Group;
    let group_mode = Hello::new(group_mode).unwrap();

    let mut other_net = hello().fields();
    other_net.net_id = OTHER_NET;
    let other_net = Hello::new(other_net).unwrap();

    let mut other_node = hello().fields();
    other_node.target_core = TargetCore::new(NODE + 1, GENERATION).unwrap();
    let other_node = Hello::new(other_node).unwrap();

    let mut other_generation = hello().fields();
    other_generation.target_core = TargetCore::new(NODE, GENERATION + 1).unwrap();
    let other_generation = Hello::new(other_generation).unwrap();

    let mut zero_epoch = hello().fields();
    zero_epoch.conn_epoch = 0;
    let zero_epoch = Hello::new(zero_epoch).unwrap();

    let mut edge_revoke = hello().fields();
    edge_revoke.classes = EDGE_CLASSES | class_bit(8);
    edge_revoke.limits = peer_limits(edge_revoke.classes);
    let edge_revoke = Hello::new(edge_revoke).unwrap();

    let mut lane_mismatch = hello().fields();
    lane_mismatch.limits = peer_limits(EDGE_CLASSES & !class_bit(3));
    let lane_mismatch = Hello::new(lane_mismatch).unwrap();

    for bad in [
        group_mode,
        other_net,
        other_node,
        other_generation,
        zero_epoch,
        edge_revoke,
        lane_mismatch,
    ] {
        let mut harness = Harness::new(wire_ack(&ack_for(&hello())));
        assert_eq!(
            run_edge(
                &mut harness,
                &bad,
                context(policy, NODE, GENERATION, local_limits(), valid_bounds()),
            ),
            Err(HelloExchangeError::LocalHello)
        );
        assert!(harness.output.is_empty());
        assert_eq!(harness.clear_count(), 0);
    }
}

#[test]
fn core_reads_hello_builds_caller_ack_and_writes_it() {
    let hello = hello();
    let mut harness = Harness::new(wire_hello(&hello));
    let builder_calls = Cell::new(0);

    let (validated, built) = run_core(
        &mut harness,
        context(
            policy(EndpointRole::Core),
            NODE,
            GENERATION,
            local_limits(),
            valid_bounds(),
        ),
        PeerRole::EdgeDevice,
        |received| {
            builder_calls.set(builder_calls.get() + 1);
            assert_eq!(received, &hello);
            Ok(ack_for(received))
        },
    )
    .unwrap();

    assert_eq!(validated, hello);
    assert_eq!(built, ack_for(&hello));
    assert_eq!(builder_calls.get(), 1);
    assert_eq!(harness.output, wire_ack(&built));
    assert_eq!(harness.remaining_input(), 0);
    assert_eq!(harness.clear_count(), 1);
}

#[test]
fn core_does_not_read_past_the_hello() {
    let hello = hello();
    let mut input = wire_hello(&hello);
    input.extend_from_slice(b"tail");
    let mut harness = Harness::new(input);

    run_core(
        &mut harness,
        context(
            policy(EndpointRole::Core),
            NODE,
            GENERATION,
            local_limits(),
            valid_bounds(),
        ),
        PeerRole::EdgeDevice,
        |received| Ok(ack_for(received)),
    )
    .unwrap();

    assert_eq!(harness.remaining_input(), 4);
}

#[test]
fn core_wrong_frame_type_is_refused_before_payload_read() {
    let header = FrameHeader::new(FrameKind::HelloAck, 0, 1)
        .unwrap()
        .encode();
    let mut input = header.to_vec();
    input.push(0xAA);
    let mut harness = Harness::new(input);

    assert_eq!(
        run_core(
            &mut harness,
            context(
                policy(EndpointRole::Core),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
            PeerRole::EdgeDevice,
            |received| Ok(ack_for(received)),
        ),
        Err(HelloExchangeError::WrongFrameType)
    );
    assert_eq!(harness.remaining_input(), 1);
    assert!(harness.output.is_empty());
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn core_policy_refuses_bad_hello_before_calling_builder() {
    let mut fields = hello().fields();
    fields.net_id = OTHER_NET;
    let foreign = Hello::new(fields).unwrap();
    let mut harness = Harness::new(wire_hello(&foreign));
    let builder_calls = Cell::new(0);

    assert_eq!(
        run_core(
            &mut harness,
            context(
                policy(EndpointRole::Core),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
            PeerRole::EdgeDevice,
            |received| {
                builder_calls.set(builder_calls.get() + 1);
                Ok(ack_for(received))
            },
        ),
        Err(HelloExchangeError::Policy(
            HelloPolicyError::NetworkMismatch
        ))
    );
    assert_eq!(builder_calls.get(), 0);
    assert!(harness.output.is_empty());
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn core_builder_refusal_writes_no_ack() {
    let hello = hello();
    let mut harness = Harness::new(wire_hello(&hello));
    assert_eq!(
        run_core(
            &mut harness,
            context(
                policy(EndpointRole::Core),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
            PeerRole::EdgeDevice,
            |_| Err(HelloExchangeError::AckBuild),
        ),
        Err(HelloExchangeError::AckBuild)
    );
    assert!(harness.output.is_empty());
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn core_refuses_an_ack_that_grants_more_than_the_validated_hello() {
    let hello = hello();
    let mut harness = Harness::new(wire_hello(&hello));

    assert_eq!(
        run_core(
            &mut harness,
            context(
                policy(EndpointRole::Core),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
            PeerRole::EdgeDevice,
            |received| Ok(ack_with_granted(received, EDGE_CLASSES | class_bit(8))),
        ),
        Err(HelloExchangeError::LocalAck)
    );
    assert!(harness.output.is_empty());
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn core_refuses_ack_echo_or_lane_mismatches_from_the_builder() {
    let hello = hello();
    let policy = policy(EndpointRole::Core);

    let mut bad_epoch = ack_for(&hello).fields();
    bad_epoch.conn_epoch = EPOCH + 1;
    let bad_epoch = HelloAck::new(bad_epoch).unwrap();
    let mut harness = Harness::new(wire_hello(&hello));
    assert_eq!(
        run_core(
            &mut harness,
            context(policy, NODE, GENERATION, local_limits(), valid_bounds()),
            PeerRole::EdgeDevice,
            |_| Ok(bad_epoch),
        ),
        Err(HelloExchangeError::LocalAck)
    );

    let mut bad_net = ack_for(&hello).fields();
    bad_net.net_id = OTHER_NET;
    let bad_net = HelloAck::new(bad_net).unwrap();
    let mut harness = Harness::new(wire_hello(&hello));
    assert_eq!(
        run_core(
            &mut harness,
            context(policy, NODE, GENERATION, local_limits(), valid_bounds()),
            PeerRole::EdgeDevice,
            |_| Ok(bad_net),
        ),
        Err(HelloExchangeError::LocalAck)
    );

    let mut lane_mismatch = ack_for(&hello).fields();
    lane_mismatch.granted_classes = class_bit(1) | class_bit(3);
    lane_mismatch.limits = peer_limits(class_bit(1));
    let lane_mismatch = HelloAck::new(lane_mismatch).unwrap();
    let mut harness = Harness::new(wire_hello(&hello));
    assert_eq!(
        run_core(
            &mut harness,
            context(policy, NODE, GENERATION, local_limits(), valid_bounds()),
            PeerRole::EdgeDevice,
            |_| Ok(lane_mismatch),
        ),
        Err(HelloExchangeError::LocalAck)
    );
}

#[test]
fn edge_outgoing_hello_limits_must_fit_the_configured_ceiling() {
    let hello = hello();
    let mut fields = hello.fields();
    fields.limits = Limits::new(
        262_144,
        16_384,
        32,
        8_192,
        LaneCeilings::from_array(lane_array(EDGE_CLASSES, 4_096)),
    )
    .unwrap();
    let oversized = Hello::new(fields).unwrap();
    let mut harness = Harness::new(wire_ack(&ack_for(&hello)));

    assert_eq!(
        run_edge(
            &mut harness,
            &oversized,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::LocalHello)
    );
    assert!(harness.output.is_empty());
    assert_eq!(harness.clear_count(), 0);

    let mut lanes = lane_array(EDGE_CLASSES, 4_096);
    lanes[0] = 32_768;
    let mut fields = hello.fields();
    fields.limits =
        Limits::new(65_536, 16_384, 32, 8_192, LaneCeilings::from_array(lanes)).unwrap();
    let oversized_lane = Hello::new(fields).unwrap();
    let mut harness = Harness::new(wire_ack(&ack_for(&hello)));
    assert_eq!(
        run_edge(
            &mut harness,
            &oversized_lane,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                valid_bounds(),
            ),
        ),
        Err(HelloExchangeError::LocalHello)
    );
}

#[test]
fn core_builder_ack_limits_must_fit_the_configured_ceiling() {
    let hello = hello();
    let ceiling = Limits::new(
        65_536,
        16_384,
        32,
        8_192,
        LaneCeilings::from_array(lane_array(EDGE_CLASSES, 4_096)),
    )
    .unwrap();
    let mut fields = ack_for(&hello).fields();
    fields.limits = Limits::new(
        131_072,
        16_384,
        32,
        8_192,
        LaneCeilings::from_array(lane_array(EDGE_CLASSES, 8_192)),
    )
    .unwrap();
    let oversized = HelloAck::new(fields).unwrap();
    let mut harness = Harness::new(wire_hello(&hello));

    assert_eq!(
        run_core(
            &mut harness,
            context(
                policy(EndpointRole::Core),
                NODE,
                GENERATION,
                ceiling,
                valid_bounds(),
            ),
            PeerRole::EdgeDevice,
            |_| Ok(oversized),
        ),
        Err(HelloExchangeError::LocalAck)
    );
    assert!(harness.output.is_empty());
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn core_target_is_bound_to_the_inner_target_not_only_caller_policy() {
    let hello = hello();
    let policy = policy(EndpointRole::Core);

    for (node, generation) in [(NODE + 1, GENERATION), (NODE, GENERATION + 1)] {
        let mut harness = Harness::new(wire_hello(&hello));
        let builder_calls = Cell::new(0);
        assert_eq!(
            run_core(
                &mut harness,
                context(policy, node, generation, local_limits(), valid_bounds()),
                PeerRole::EdgeDevice,
                |received| {
                    builder_calls.set(builder_calls.get() + 1);
                    Ok(ack_for(received))
                },
            ),
            Err(HelloExchangeError::Policy(
                HelloPolicyError::TargetCoreMismatch
            ))
        );
        assert_eq!(builder_calls.get(), 0);
        assert!(harness.output.is_empty());
        assert_eq!(harness.clear_count(), 0);
    }
}

#[test]
fn expired_deadline_is_checked_before_any_transport_operation() {
    let hello = hello();
    let mut harness = Harness::new(wire_ack(&ack_for(&hello)));
    assert_eq!(
        run_edge(
            &mut harness,
            &hello,
            context(
                policy(EndpointRole::Edge),
                NODE,
                GENERATION,
                local_limits(),
                expired_bounds(),
            ),
        ),
        Err(HelloExchangeError::Deadline)
    );
    assert!(harness.timeouts().is_empty());
    assert!(harness.output.is_empty());
    assert_eq!(harness.clear_count(), 0);
}

#[test]
fn bounds_require_nonzero_per_operation_and_budget() {
    assert_eq!(
        HelloExchangeBounds::new(Instant::now(), Duration::ZERO),
        Err(HelloExchangeError::InvalidBounds)
    );
    assert_eq!(
        HelloExchangeBounds::from_budget(Duration::ZERO, Duration::from_millis(1)),
        Err(HelloExchangeError::InvalidBounds)
    );
}

#[test]
fn per_operation_timeout_is_capped_by_the_absolute_remainder() {
    let hello = hello();
    let mut harness = Harness::new(wire_ack(&ack_for(&hello)));
    let bounds = HelloExchangeBounds::new(
        Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("test deadline fits"),
        Duration::from_millis(5),
    )
    .unwrap();

    run_edge(
        &mut harness,
        &hello,
        context(
            policy(EndpointRole::Edge),
            NODE,
            GENERATION,
            local_limits(),
            bounds,
        ),
    )
    .unwrap();

    let timeouts = harness.timeouts();
    assert!(!timeouts.is_empty());
    for timeout in timeouts {
        let timeout = timeout.expect("each blocking operation is armed");
        assert!(timeout <= Duration::from_millis(5));
        assert!(timeout >= Duration::from_millis(1));
    }
    assert_eq!(harness.clear_count(), 1);
}

#[test]
#[allow(
    clippy::type_complexity,
    reason = "this test deliberately checks the complete public callback signature"
)]
fn public_signatures_expose_named_inner_and_endpoint_role() {
    let _: fn(
        VerifiedNamedInner,
        Hello,
        HelloPolicy,
        Limits,
        HelloExchangeBounds,
    ) -> Result<VerifiedHelloExchange, HelloExchangeError> = VerifiedHelloExchange::edge_initiate;

    let _: fn(
        VerifiedNamedInner,
        HelloPolicy,
        Limits,
        HelloExchangeBounds,
        fn(&Hello, VerifiedNamedPeer) -> Result<HelloAck, HelloExchangeError>,
    ) -> Result<VerifiedHelloExchange, HelloExchangeError> = VerifiedHelloExchange::core_accept::<
        fn(&Hello, VerifiedNamedPeer) -> Result<HelloAck, HelloExchangeError>,
    >;

    let _: fn(VerifiedHelloExchange) -> VerifiedNamedInner =
        VerifiedHelloExchange::into_named_inner;
    let _: fn(&VerifiedHelloExchange) -> EndpointRole = VerifiedHelloExchange::local_role;
    let _: fn(&VerifiedHelloExchange) -> Limits = VerifiedHelloExchange::hello_limits;
    let _: fn(&VerifiedHelloExchange) -> Limits = VerifiedHelloExchange::ack_limits;
}
