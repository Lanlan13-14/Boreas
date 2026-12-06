//! Named v4 handshake and Direct heartbeat over real, authenticated loopback.
//! These are transport/session tests, not proof of node or TUN admission.

use std::time::{Duration, Instant};

use boreas_proto::next::{
    FrameHeader, FrameKind,
    hello::{Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode, TargetCore},
};

use crate::{
    next_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange},
    next_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId},
    next_session_io::SessionIo,
    ws::WsKeepaliveInterval,
};

use super::{VerifiedNamedInner, real_tls_tests};

fn exchange_pair(
    edge: VerifiedNamedInner,
    core: VerifiedNamedInner,
) -> (VerifiedHelloExchange, VerifiedHelloExchange) {
    let peer = edge.peer();
    let net = peer.net_id();
    let limits = Limits::new(
        4096,
        4096,
        4,
        4096,
        LaneCeilings::from_array([4096, 0, 0, 0, 0, 0, 0, 0]),
    )
    .unwrap();
    let hello = Hello::new(HelloFields {
        version_min: 1,
        version_max: 1,
        net_id: net,
        target_core: TargetCore::new(peer.node_id(), peer.identity_generation()).unwrap(),
        mode: Mode::Device,
        capabilities: 0,
        limits,
        classes: 1,
        conn_epoch: 7,
    })
    .unwrap();
    let policy = |role| {
        HelloPolicy::new(
            role,
            NetworkId::from_local(net).unwrap(),
            CoreTarget::from_local(peer.node_id(), peer.identity_generation()).unwrap(),
            0,
            limits,
        )
    };
    let bounds =
        HelloExchangeBounds::from_budget(Duration::from_secs(10), Duration::from_secs(3)).unwrap();
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            VerifiedHelloExchange::core_accept(
                core,
                policy(EndpointRole::Core),
                limits,
                bounds,
                |received, edge_peer| {
                    assert_eq!(edge_peer.role(), boreas_crypto::NodeRole::Edge);
                    // The test fixture enables one class independently of the
                    // Edge's request. The request only contributes the echo epoch.
                    Ok(HelloAck::new(HelloAckFields {
                        version: 1,
                        net_id: net,
                        transport_id: [0x55; 16],
                        limits,
                        granted_classes: 1,
                        conn_epoch: received.conn_epoch(),
                        server_time: real_tls_tests::NOW_US,
                    })
                    .unwrap())
                },
            )
            .expect("Core verified the Edge's HELLO")
        });
        let client = VerifiedHelloExchange::edge_initiate(
            edge,
            hello,
            policy(EndpointRole::Edge),
            limits,
            bounds,
        )
        .expect("Edge verified the Core's HELLO_ACK");
        (client, server.join().unwrap())
    })
}

#[test]
fn real_named_direct_session_pumps_heartbeat_and_both_frame_directions() {
    let material = real_tls_tests::material();
    let (edge, core) = real_tls_tests::pair(&material.edge_client(), &material.core_acceptor());
    let (edge, core) = exchange_pair(edge.unwrap(), core.unwrap());
    assert_eq!(
        edge.channel_binding().expose_for_comparison(),
        core.channel_binding().expose_for_comparison()
    );
    let interval = WsKeepaliveInterval::new(1).unwrap();
    let mut edge = SessionIo::new(edge, interval).unwrap();
    let mut core = SessionIo::new(core, interval).unwrap();
    assert!(edge.next_wake(Instant::now()).is_some());
    assert!(core.next_wake(Instant::now()).is_none());

    let header = FrameHeader::new(FrameKind::StreamData, 1, 4).unwrap();
    assert!(edge.queue_frame(header, b"edge").unwrap());
    let header = FrameHeader::new(FrameKind::StreamData, 2, 4).unwrap();
    assert!(core.queue_frame(header, b"core").unwrap());
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut delivered = [false; 2];
    while Instant::now() < deadline {
        if let Some(frame) = edge.poll_frame().expect("Edge I/O") {
            eprintln!(
                "direct Edge received {}: {:?}",
                frame.header().stream_id(),
                frame.header().kind()
            );
            assert!(!delivered[0]);
            assert_eq!(frame.header().stream_id(), 2);
            assert_eq!(frame.payload(), b"core");
            delivered[0] = true;
        }
        if let Some(frame) = core.poll_frame().expect("Core I/O") {
            eprintln!(
                "direct Core received {}: {:?}",
                frame.header().stream_id(),
                frame.header().kind()
            );
            if delivered[1] {
                eprintln!("edge transport stats: {:?}", edge.inner_stats());
                eprintln!("core transport stats: {:?}", core.inner_stats());
            }
            assert!(!delivered[1]);
            assert_eq!(frame.header().stream_id(), 1);
            assert_eq!(frame.payload(), b"edge");
            delivered[1] = true;
        }
        if delivered == [true; 2] && edge.direct_control_stats().echoes_matched > 0 {
            assert!(edge.direct_control_stats().probes_sent > 0);
            assert!(core.direct_control_stats().echoes_sent > 0);
            assert_eq!(core.direct_control_stats().probes_sent, 0);
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("both frame directions and a matched Direct echo did not finish within the test budget");
}

#[test]
fn real_named_wss_session_exchanges_frames_and_matches_idle_echoes() {
    let material = real_tls_tests::material();
    let (edge, core) = real_tls_tests::wss_pair(&material.edge_client(), &material.core_acceptor());
    let (edge, core) = exchange_pair(edge.unwrap(), core.unwrap());
    let interval = WsKeepaliveInterval::new(1).unwrap();
    let mut edge = SessionIo::new(edge, interval).unwrap();
    let mut core = SessionIo::new(core, interval).unwrap();
    assert!(core.wss_matched_pongs().is_some());
    assert!(core.next_wake(Instant::now()).is_none());

    assert!(
        edge.queue_frame(
            FrameHeader::new(FrameKind::StreamData, 1, 4).unwrap(),
            b"edge"
        )
        .unwrap()
    );
    assert!(
        core.queue_frame(
            FrameHeader::new(FrameKind::StreamData, 2, 4).unwrap(),
            b"core"
        )
        .unwrap()
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut delivered = [false; 2];
    while Instant::now() < deadline {
        if let Some(frame) = edge.poll_frame().expect("Edge WSS I/O") {
            assert_eq!(frame.header().stream_id(), 2);
            assert_eq!(frame.payload(), b"core");
            delivered[0] = true;
        }
        if let Some(frame) = core.poll_frame().expect("Core WSS I/O") {
            assert_eq!(frame.header().stream_id(), 1);
            assert_eq!(frame.payload(), b"edge");
            delivered[1] = true;
        }
        if delivered == [true; 2] && edge.wss_matched_pongs().is_some_and(|count| count > 0) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!(
        "WSS frames and a matched post-authentication Pong did not finish within the test budget"
    );
}
