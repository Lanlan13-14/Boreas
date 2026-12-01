use super::*;
use boreas_tunnel::{
    VerifiedNodeIdentity,
    directory::{DirectoryIngest, pki_verifier::PkiObjectVerifier},
    node_runtime::routing::{CurrentGraph, RouteError},
};
fn directory(f: &Fixture, now: u64) -> DirectoryIngest<PkiObjectVerifier> {
    let (trust, _) = mesh_trust(&f.roots, &f.policy, now).unwrap();
    let mut directory = DirectoryIngest::new(PkiObjectVerifier::new(trust));
    for n in &f.nodes {
        directory.verify_and_apply(&n.identity, now);
    }
    for n in &f.nodes {
        directory.verify_and_apply(&n.lsa, now);
    }
    directory
}
fn members(
    f: &Fixture,
    directory: &mut DirectoryIngest<PkiObjectVerifier>,
    now: u64,
) -> Vec<VerifiedNodeIdentity> {
    f.nodes
        .iter()
        .map(|node| {
            let object = directory
                .verifier_mut()
                .trust_mut()
                .verify_and_authorize(&node.identity, now)
                .unwrap();
            VerifiedNodeIdentity::from_verified_object(&object, &f.policy).unwrap()
        })
        .collect()
}
#[test]
fn signed_dynamic_graph_derives_best_path_without_manual_source_destination_mode() {
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let mono = Instant::now();
    let mut directory = directory(&f, now);
    let members = members(&f, &mut directory, now);
    let mut status = f.status(1);
    let graph =
        CurrentGraph::load(&mut directory, &mut status, f.policy, &members, now, mono).unwrap();
    let permit = graph
        .plan(
            &mut directory,
            &mut status,
            members[0].node_id(),
            members[2].node_id(),
            now,
            mono,
        )
        .unwrap();
    // Signed RTT 1->2->3 is 2+3 versus the signed direct 1->3 cost 20.
    assert_eq!(permit.cores().collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(permit.hops(), 2);
    assert_eq!(permit.source(), &members[0]);
    assert_eq!(permit.destination(), &members[2]);
    permit
        .revalidate(&graph, &mut directory, &mut status, now, mono)
        .unwrap();
    let reverse = graph
        .plan(
            &mut directory,
            &mut status,
            members[2].node_id(),
            members[0].node_id(),
            now,
            mono,
        )
        .unwrap();
    assert_eq!(reverse.cores().collect::<Vec<_>>(), [3, 2, 1]);
    // Wrong configured identity isn't a Core membership token.
    assert!(matches!(
        graph.plan(
            &mut directory,
            &mut status,
            members[0].node_id(),
            0x0204,
            now,
            mono
        ),
        Err(RouteError::Pending)
    ));
    // Omit intermediate authorization: no route may silently retain it.
    let limited = CurrentGraph::load(
        &mut directory,
        &mut status,
        f.policy,
        &[members[0].clone(), members[2].clone()],
        now,
        mono,
    )
    .unwrap();
    assert_eq!(
        limited
            .plan(
                &mut directory,
                &mut status,
                members[0].node_id(),
                members[2].node_id(),
                now,
                mono
            )
            .unwrap()
            .cores()
            .collect::<Vec<_>>(),
        [1, 3]
    );
    assert!(
        permit
            .revalidate(&limited, &mut directory, &mut status, now, mono)
            .is_err()
    );
}
#[test]
fn signed_dynamic_graph_stale_status_closes_business_without_erasing_directory() {
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let mono = Instant::now();
    let mut directory = directory(&f, now);
    let members = members(&f, &mut directory, now);
    let mut status = f.status(1);
    let graph =
        CurrentGraph::load(&mut directory, &mut status, f.policy, &members, now, mono).unwrap();
    let permit = graph
        .plan(
            &mut directory,
            &mut status,
            members[0].node_id(),
            members[1].node_id(),
            now,
            mono,
        )
        .unwrap();
    let later = now + 121_000_000;
    let later_mono = mono + Duration::from_secs(121);
    assert!(
        permit
            .revalidate(&graph, &mut directory, &mut status, later, later_mono)
            .is_err()
    );
    assert!(!directory.snapshot().active.is_empty());
    assert!(
        CurrentGraph::load(
            &mut directory,
            &mut status,
            f.policy,
            &members,
            later,
            later_mono
        )
        .is_err()
    );
}

#[test]
fn dynamic_identity_view_rotates_without_a_new_listener_and_fences_old_guards() {
    use boreas_tunnel::{PeerIdentityExtractor, node_runtime::identity::LiveIdentities};
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let mut directory = directory(&f, now);
    let mut status = f.status(1);
    let live = LiveIdentities::default();
    assert!(live.extract(&[]).is_none());
    assert!(live.resolve_spki_hash(&[0; 32]).is_none());
    assert_eq!(
        live.publish(&mut directory, &mut status, f.policy, now, Instant::now())
            .unwrap(),
        4
    );
    let verified = members(&f, &mut directory, now);
    let cert = openssl::x509::X509::from_pem(&f.nodes[0].pem.certificate_pem).unwrap();
    let der = cert.to_der().unwrap();
    let spki = cert.public_key().unwrap().public_key_to_der().unwrap();
    let digest = openssl::sha::sha256(&spki);
    let peer = verified[0].peer_identity();
    assert_eq!(live.extract(&der), Some(peer));
    assert_eq!(live.resolve_spki_hash(&digest), Some((spki, peer)));
    let epoch = live.capture(peer).unwrap();
    assert_eq!(epoch.identity(), &verified[0]);
    assert!(epoch.is_current());
    live.publish(&mut directory, &mut status, f.policy, now, Instant::now())
        .unwrap();
    assert!(
        epoch.is_current(),
        "healthy renewal must retain this exact guard"
    );
    let (trust, _) = mesh_trust(&f.roots, &f.policy, now).unwrap();
    let mut subset = DirectoryIngest::new(PkiObjectVerifier::new(trust));
    for node in &f.nodes[1..] {
        assert!(subset.verify_and_apply(&node.identity, now).is_applied());
    }
    assert_eq!(
        live.publish(&mut subset, &mut status, f.policy, now, Instant::now())
            .unwrap(),
        3
    );
    assert!(!epoch.is_current());
    assert!(live.extract(&der).is_none());
    assert!(live.resolve_spki_hash(&digest).is_none());
    assert!(live.capture(peer).is_none());
    live.publish(&mut directory, &mut status, f.policy, now, Instant::now())
        .unwrap();
    assert!(
        !epoch.is_current(),
        "removed identity must not resurrect an old connection"
    );
    let replacement = live.capture(peer).unwrap();
    assert!(replacement.is_current());
    live.clear();
    // No old-reader observation is required to latch withdrawal.
    live.publish(&mut directory, &mut status, f.policy, now, Instant::now())
        .unwrap();
    assert!(!replacement.is_current());
    assert!(live.capture(peer).unwrap().is_current());
}

#[test]
fn identity_view_withdraws_on_stale_status_and_cannot_extend_deadlines_by_republication() {
    use boreas_tunnel::{PeerIdentityExtractor, node_runtime::identity::LiveIdentities};
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let mut directory = directory(&f, now);
    let mut status = f.status(1);
    let live = LiveIdentities::default();
    let identity = members(&f, &mut directory, now)[0].clone();
    let peer = identity.peer_identity();
    live.publish(&mut directory, &mut status, f.policy, now, Instant::now())
        .unwrap();
    let epoch = live.capture(peer).unwrap();
    assert!(epoch.is_current());
    // Failed publication must withdraw the still-reachable prior map; callers
    // need not know why durable status refused authorization.
    assert!(
        live.publish(
            &mut directory,
            &mut status,
            f.policy,
            now + 121_000_000,
            Instant::now() + Duration::from_secs(121)
        )
        .is_err()
    );
    assert!(!epoch.is_current());
    assert!(live.capture(peer).is_none());
    assert!(live.resolve_spki_hash(&[0; 32]).is_none());
    assert!(!directory.snapshot().active.is_empty());
    // No owner tick is needed for expiry: readers check the monotonic clock.
    let f2 = Fixture::new();
    let now2 = utc_now().unwrap();
    let mut dir2 = self::directory(&f2, now2);
    let mut status2 = f2.status(1);
    let past = Instant::now()
        .checked_sub(Duration::from_secs(121))
        .unwrap();
    assert_eq!(
        live.publish(&mut dir2, &mut status2, f2.policy, now2, past)
            .unwrap(),
        0
    );
    assert!(live.capture(peer).is_none());
}

#[test]
fn independent_authenticated_ingress_exchanges_originals_then_owner_cancels_revoked_session() {
    use boreas_crypto::{Policy, pq_wg::PqWgIdentity};
    use boreas_tunnel::{
        LinkClient, LinkServer, PqWgInnerAcceptor, PqWgInnerConnector, SessionPolicy,
        node_runtime::{
            control,
            control_wire::{ObjectKind, Operation, RawObject},
            identity::LiveIdentities,
            ingress::{IngressOwner, ListenerConfig},
        },
    };
    use std::sync::{Arc, mpsc};
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let mut directory = directory(&f, now);
    let mut status = f.status(1);
    let peers = members(&f, &mut directory, now);
    let live = LiveIdentities::default();
    live.publish(&mut directory, &mut status, f.policy, now, Instant::now())
        .unwrap();
    let admission = Admission::new(Limits {
        handshakes_global: 4,
        authenticated_global: 4,
        authenticated_per_peer: 4,
        bytes_global: 4 * 1024 * 1024,
    });
    let local = peers[0].peer_identity();
    let remote = peers[1].peer_identity();
    let key = PqWgIdentity::from_private_key_pem(&f.nodes[0].pem.private_key_pem).unwrap();
    let server = Arc::new(LinkServer::new(Box::new(
        PqWgInnerAcceptor::new(key, Policy::production_default(), Arc::new(live.clone())).unwrap(),
    )));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut ingress = IngressOwner::new(live.clone(), admission.clone(), 4).unwrap();
    ingress
        .add(
            listener,
            ListenerConfig {
                server,
                outer: None,
                local,
                path_role: PathRole::Dir,
                mtu: 1360,
                handle: Arc::new(move |accepted, socket, guard| {
                    control::serve_once(
                        &mut accepted.session,
                        socket,
                        Instant::now() + Duration::from_secs(5),
                        || guard.is_current(),
                        |op, originals| {
                            assert_eq!(op, Operation::Directory);
                            assert!(originals.is_empty());
                            Ok(vec![RawObject {
                                kind: ObjectKind::Identity,
                                bytes: vec![7; 8192],
                            }])
                        },
                    )?;
                    // Deliberately block in real authenticated I/O. Owner-side revocation
                    // must actively shutdown the socket, not merely flip a local boolean.
                    let _ = accepted.session.recv_frame()?;
                    Ok(())
                }),
            },
        )
        .unwrap();
    let client_key = PqWgIdentity::from_private_key_pem(&f.nodes[1].pem.private_key_pem).unwrap();
    let client_live = live.clone();
    let (done_tx, done) = mpsc::channel();
    let client = thread::spawn(move || {
        let inner = PqWgInnerConnector::new(
            client_key,
            Policy::production_default(),
            Arc::new(client_live),
        )
        .unwrap();
        let mut session = LinkClient::new_direct(Box::new(inner))
            .connect_until(
                &Endpoint::direct(address),
                SessionPolicy {
                    local: remote,
                    expected_peer: local,
                    path_role: PathRole::Dir,
                    security_mode: boreas_proto::SecurityMode::E2eRequired,
                    suite: boreas_proto::messages::Suite::Pq768,
                    mtu_cap: 1360,
                    identity_registered: true,
                    allow_pq1024: false,
                    allow_hop_only: false,
                    allowed_peer_roles: vec![local.role],
                },
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        let socket = session.transport_socket().unwrap();
        let response = control::exchange(
            &mut session,
            &socket,
            Instant::now() + Duration::from_secs(5),
            Operation::Directory,
            &[],
            || true,
        )
        .unwrap();
        assert_eq!(
            response,
            vec![RawObject {
                kind: ObjectKind::Identity,
                bytes: vec![7; 8192]
            }]
        );
        done_tx.send(()).unwrap();
        assert!(session.recv_frame().is_err());
    });
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        ingress.tick().unwrap();
        if done.try_recv().is_ok() {
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    live.clear();
    while ingress.active() != 0 {
        ingress.tick().unwrap();
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    ingress.shutdown().unwrap();
    client.join().unwrap();
    let credits = admission.snapshot().unwrap();
    assert_eq!(credits.authenticated, 0);
    assert_eq!(credits.handshakes, 0);
    assert_eq!(credits.bytes, 0);
    assert_eq!(ingress.counters().accepted, 1);
    assert_eq!(ingress.counters().failed, 1);
}

#[test]
fn unauthenticated_ingress_is_bounded_and_shutdown_joins_blocked_handshakes() {
    use boreas_crypto::{Policy, pq_wg::PqWgIdentity};
    use boreas_tunnel::{
        LinkServer, PqWgInnerAcceptor,
        node_runtime::{
            identity::LiveIdentities,
            ingress::{IngressOwner, ListenerConfig},
        },
    };
    use std::sync::Arc;
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let mut directory = directory(&f, now);
    let mut status = f.status(1);
    let local = members(&f, &mut directory, now)[0].peer_identity();
    let live = LiveIdentities::default();
    live.publish(&mut directory, &mut status, f.policy, now, Instant::now())
        .unwrap();
    let admission = Admission::new(Limits {
        handshakes_global: 1,
        authenticated_global: 1,
        authenticated_per_peer: 1,
        bytes_global: 1024 * 1024,
    });
    let key = PqWgIdentity::from_private_key_pem(&f.nodes[0].pem.private_key_pem).unwrap();
    let server = Arc::new(LinkServer::new(Box::new(
        PqWgInnerAcceptor::new(key, Policy::production_default(), Arc::new(live.clone())).unwrap(),
    )));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut ingress = IngressOwner::new(live, admission.clone(), 1).unwrap();
    ingress
        .add(
            listener,
            ListenerConfig {
                server,
                outer: None,
                local,
                path_role: PathRole::Dir,
                mtu: 1360,
                handle: Arc::new(|_, _, _| panic!("unauthenticated client reached handler")),
            },
        )
        .unwrap();
    let _slow = std::net::TcpStream::connect(address).unwrap();
    let _excess = std::net::TcpStream::connect(address).unwrap();
    let start = Instant::now();
    ingress.tick().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(ingress.active(), 1);
    assert_eq!(ingress.counters().saturated, 1);
    ingress.shutdown().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(ingress.active(), 0);
    let credits = admission.snapshot().unwrap();
    assert_eq!(credits.handshakes, 0);
    assert_eq!(credits.authenticated, 0);
    assert_eq!(credits.bytes, 0);
}

#[test]
fn durable_control_authority_reverifies_originals_on_restart_and_applies_denial_before_publication()
{
    use boreas_tunnel::node_runtime::{
        authority::AuthorityService,
        control_wire::{ObjectKind, RawObject},
    };
    use std::os::unix::fs::MetadataExt;
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let path = f._temp.0.join("directory-authority");
    let uid = std::fs::metadata(&f._temp.0).unwrap().uid();
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    let mut service = AuthorityService::open(
        f.policy,
        trust,
        f.status(1),
        &path,
        uid,
        now,
        Instant::now(),
    )
    .unwrap();
    let live = service.identities();
    assert_eq!(service.current_count(now, Instant::now()).unwrap(), 0);
    let mut originals = Vec::new();
    for node in &f.nodes {
        originals.push(RawObject {
            kind: ObjectKind::Lsa,
            bytes: node.lsa.clone(),
        });
    }
    for node in &f.nodes {
        originals.push(RawObject {
            kind: ObjectKind::Identity,
            bytes: node.identity.clone(),
        });
    }
    assert_eq!(service.ingest(&originals, now, Instant::now()).unwrap(), 8);
    assert_eq!(service.current_count(now, Instant::now()).unwrap(), 4);
    let mut d = directory(&f, now);
    let peer = members(&f, &mut d, now)[1].peer_identity();
    assert!(live.capture(peer).is_some());
    let wrong = RawObject {
        kind: ObjectKind::Identity,
        bytes: f.node(2).lsa.clone(),
    };
    assert!(service.ingest(&[wrong], now, Instant::now()).is_err());
    assert!(
        live.capture(peer).is_some(),
        "bad type cannot alter the existing signed slot"
    );
    let before = service.directory().snapshot();
    let exported = service.next_page(now).unwrap();
    assert!(exported.iter().any(|o| o.kind == ObjectKind::Status));
    assert_eq!(exported.len(), 9);
    drop(service);
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    let mut restarted = AuthorityService::open(
        f.policy,
        trust,
        f.status(1),
        &path,
        uid,
        now,
        Instant::now(),
    )
    .unwrap();
    assert_eq!(restarted.directory().snapshot(), before);
    assert_eq!(restarted.current_count(now, Instant::now()).unwrap(), 4);
    let live = restarted.identities();
    let guard = live.capture(peer).unwrap();
    let subject =
        AuthenticatedPeer::new(peer.net_id, peer.node_id, peer.identity_generation).unwrap();
    let denial = identity_evidence(&f, subject, true);
    restarted
        .ingest(
            &[RawObject {
                kind: ObjectKind::IdentityRevocation,
                bytes: denial,
            }],
            utc_now().unwrap(),
            Instant::now(),
        )
        .unwrap();
    assert!(!guard.is_current());
    assert!(live.capture(peer).is_none());
    drop(restarted);
    let now = utc_now().unwrap();
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    let mut final_restart = AuthorityService::open(
        f.policy,
        trust,
        f.status(1),
        &path,
        uid,
        now,
        Instant::now(),
    )
    .unwrap();
    assert_eq!(final_restart.current_count(now, Instant::now()).unwrap(), 3);
    assert!(final_restart.identities().capture(peer).is_none());
}

#[test]
fn durable_control_catalogue_restores_fork_as_fail_closed_instead_of_old_head() {
    use boreas_tunnel::node_runtime::{
        authority::AuthorityService,
        control_wire::{ObjectKind, RawObject},
    };
    use std::os::unix::fs::MetadataExt;
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let path = f._temp.0.join("directory-fork");
    let uid = std::fs::metadata(&f._temp.0).unwrap().uid();
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    let mut service = AuthorityService::open(
        f.policy,
        trust,
        f.status(1),
        &path,
        uid,
        now,
        Instant::now(),
    )
    .unwrap();
    let raw = [
        RawObject {
            kind: ObjectKind::Identity,
            bytes: f.node(2).identity.clone(),
        },
        RawObject {
            kind: ObjectKind::Lsa,
            bytes: f.node(2).lsa.clone(),
        },
    ];
    service.ingest(&raw, now, Instant::now()).unwrap();
    let fork = change_lsa(f.node(2), |obj| {
        let ObjectBody::CoreLsa(lsa) = &mut obj.body else {
            unreachable!()
        };
        lsa.neighbors[0].rtt_p50_ms += 1;
    });
    assert!(
        service
            .ingest(
                &[RawObject {
                    kind: ObjectKind::Lsa,
                    bytes: fork
                }],
                now,
                Instant::now()
            )
            .is_err()
    );
    assert!(service.current_count(now, Instant::now()).is_err());
    drop(service);
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    assert!(
        AuthorityService::open(
            f.policy,
            trust,
            f.status(1),
            &path,
            uid,
            now,
            Instant::now()
        )
        .is_err()
    );
}

#[test]
fn authenticated_control_service_commits_remote_originals_before_reply_and_reloads_them() {
    use boreas_crypto::{Policy, pq_wg::PqWgIdentity};
    use boreas_proto::{
        SecurityMode,
        messages::{PathRole, Suite},
    };
    use boreas_tunnel::{
        Endpoint, LinkClient, LinkServer, PqWgInnerAcceptor, PqWgInnerConnector,
        node_runtime::{
            authority::AuthorityService,
            control, control_service,
            control_wire::{ObjectKind, Operation, RawObject},
            ingress::{IngressOwner, ListenerConfig},
        },
        resource::{Admission, Limits},
        session::SessionPolicy,
    };
    use std::{
        net::TcpStream,
        os::unix::fs::MetadataExt,
        sync::{Arc, Mutex},
    };
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let uid = std::fs::metadata(&f._temp.0).unwrap().uid();
    let path = f._temp.0.join("directory-network");
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    let mut service = AuthorityService::open(
        f.policy,
        trust,
        f.status(1),
        &path,
        uid,
        now,
        Instant::now(),
    )
    .unwrap();
    let seeds: Vec<_> = f.nodes[..2]
        .iter()
        .map(|node| RawObject {
            kind: ObjectKind::Identity,
            bytes: node.identity.clone(),
        })
        .collect();
    service.ingest(&seeds, now, Instant::now()).unwrap();
    let live = service.identities();
    let mut d = directory(&f, now);
    let peers = members(&f, &mut d, now);
    let local = peers[0].peer_identity();
    let remote = peers[1].peer_identity();
    let shared = Arc::new(Mutex::new(service));
    let server = Arc::new(LinkServer::new(Box::new(
        PqWgInnerAcceptor::new(
            PqWgIdentity::from_private_key_pem(&f.node(1).pem.private_key_pem).unwrap(),
            Policy::production_default(),
            Arc::new(live.clone()),
        )
        .unwrap(),
    )));
    let admission = Admission::new(Limits {
        handshakes_global: 4,
        authenticated_global: 4,
        authenticated_per_peer: 4,
        bytes_global: 2 * 1024 * 1024,
    });
    let mut owner = IngressOwner::new(live.clone(), admission, 4).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    owner
        .add(
            listener,
            ListenerConfig {
                server,
                outer: None,
                local,
                path_role: PathRole::Dir,
                mtu: 1360,
                handle: control_service::directory_handler(shared.clone()),
            },
        )
        .unwrap();
    let key = f.node(2).pem.private_key_pem.clone();
    let extractor = live.clone();
    let identity3 = f.node(3).identity.clone();
    let client = thread::spawn(move || {
        let connector = PqWgInnerConnector::new(
            PqWgIdentity::from_private_key_pem(&key).unwrap(),
            Policy::production_default(),
            Arc::new(extractor),
        )
        .unwrap();
        let client = LinkClient::new_direct(Box::new(connector));
        let socket = TcpStream::connect(address).unwrap();
        let watch = socket.try_clone().unwrap();
        let policy = SessionPolicy {
            local: remote,
            expected_peer: local,
            path_role: PathRole::Dir,
            security_mode: SecurityMode::E2eRequired,
            suite: Suite::Pq768,
            mtu_cap: 1360,
            identity_registered: true,
            allow_pq1024: false,
            allow_hop_only: false,
            allowed_peer_roles: vec![local.role],
        };
        let mut session = client
            .connect_preconnected_until(
                socket,
                Endpoint::direct(address).target(),
                policy,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        control::exchange(
            &mut session,
            &watch,
            Instant::now() + Duration::from_secs(5),
            Operation::Directory,
            &[RawObject {
                kind: ObjectKind::Identity,
                bytes: identity3,
            }],
            || true,
        )
        .unwrap()
    });
    let deadline = Instant::now() + Duration::from_secs(7);
    while !client.is_finished() {
        owner.tick().unwrap();
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    let reply = client.join().unwrap();
    assert!(
        reply
            .iter()
            .any(|o| o.kind == ObjectKind::Identity && o.bytes == f.node(3).identity)
    );
    assert!(live.capture(peers[2].peer_identity()).is_some());
    owner.shutdown().unwrap();
    drop(owner);
    drop(shared);
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    let reloaded = AuthorityService::open(
        f.policy,
        trust,
        f.status(1),
        &path,
        uid,
        utc_now().unwrap(),
        Instant::now(),
    )
    .unwrap();
    assert!(
        reloaded
            .identities()
            .capture(peers[2].peer_identity())
            .is_some()
    );
}

#[test]
fn periodic_directory_owner_exchanges_originals_without_blocking_packet_owner() {
    use boreas_crypto::{Policy, pq_wg::PqWgIdentity};
    use boreas_proto::messages::PathRole;
    use boreas_tunnel::{
        Endpoint, LinkServer, PqWgInnerAcceptor, PqWgInnerConnector,
        node_runtime::{
            authority::AuthorityService,
            control_service,
            control_wire::{ObjectKind, RawObject},
            directory_sync::{DirectorySync, SyncTarget},
            ingress::{IngressOwner, ListenerConfig},
        },
        resource::{Admission, Limits},
    };
    use std::{
        os::unix::fs::MetadataExt,
        sync::{Arc, Mutex},
    };
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let uid = std::fs::metadata(&f._temp.0).unwrap().uid();
    let mut d = directory(&f, now);
    let peers = members(&f, &mut d, now);
    let mut services = Vec::new();
    let mut lives = Vec::new();
    for core in 1..=2 {
        let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
        let mut service = AuthorityService::open(
            f.policy,
            trust,
            f.status(core),
            &f._temp.0.join(format!("sync-dir-{core}")),
            uid,
            now,
            Instant::now(),
        )
        .unwrap();
        let range = if core == 1 {
            vec![1, 2, 3]
        } else {
            vec![1, 2, 4]
        };
        let raw: Vec<_> = range
            .into_iter()
            .map(|id| RawObject {
                kind: ObjectKind::Identity,
                bytes: f.node(id).identity.clone(),
            })
            .collect();
        service.ingest(&raw, now, Instant::now()).unwrap();
        lives.push(service.identities());
        services.push(Arc::new(Mutex::new(service)));
    }
    let admission = Admission::new(Limits {
        handshakes_global: 8,
        authenticated_global: 8,
        authenticated_per_peer: 4,
        bytes_global: 8 * 1024 * 1024,
    });
    let server = Arc::new(LinkServer::new(Box::new(
        PqWgInnerAcceptor::new(
            PqWgIdentity::from_private_key_pem(&f.node(2).pem.private_key_pem).unwrap(),
            Policy::production_default(),
            Arc::new(lives[1].clone()),
        )
        .unwrap(),
    )));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut ingress = IngressOwner::new(lives[1].clone(), admission.clone(), 4).unwrap();
    ingress
        .add(
            listener,
            ListenerConfig {
                server,
                outer: None,
                local: peers[1].peer_identity(),
                path_role: PathRole::Dir,
                mtu: 1360,
                handle: control_service::directory_handler(services[1].clone()),
            },
        )
        .unwrap();
    let key = f.node(1).pem.private_key_pem.clone();
    let identities = lives[0].clone();
    let inner = Arc::new(move || {
        Ok(Box::new(PqWgInnerConnector::new(
            PqWgIdentity::from_private_key_pem(&key).unwrap(),
            Policy::production_default(),
            Arc::new(identities.clone()),
        )?) as Box<dyn boreas_tunnel::InnerTlsConnector>)
    });
    let outer = Arc::new(
        || -> Result<Box<dyn boreas_tunnel::OuterTlsConnector>, TunnelError> {
            panic!("Direct periodic sync must not create outer TLS")
        },
    );
    let mut sync = DirectorySync::new(
        services[0].clone(),
        peers[0].peer_identity(),
        admission.clone(),
        inner,
        outer,
    )
    .unwrap();
    sync.add(SyncTarget {
        peer: peers[1].peer_identity(),
        endpoint: Endpoint::direct(address),
    })
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(7);
    while sync.counters().succeeded == 0 {
        let turn = Instant::now();
        sync.tick().unwrap();
        ingress.tick().unwrap();
        assert!(turn.elapsed() < Duration::from_millis(500));
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(lives[0].capture(peers[3].peer_identity()).is_some());
    assert!(lives[1].capture(peers[2].peer_identity()).is_some());
    let health=sync.healthy_neighbors(Instant::now());assert_eq!(health.len(),1);assert_eq!(health[0].peer_core_id,2);assert_eq!(health[0].loss_ppm,0);
    assert!(sync.healthy_neighbors(Instant::now()+Duration::from_secs(16)).is_empty());
    lives[0].clear();assert!(sync.healthy_neighbors(Instant::now()).is_empty());
    sync.shutdown().unwrap();
    ingress.shutdown().unwrap();
    let counts = admission.snapshot().unwrap();
    assert_eq!(counts.handshakes, 0);
    assert_eq!(counts.authenticated, 0);
    assert_eq!(counts.bytes, 0);
}

#[test]
fn independent_control_thread_serves_public_recovery_without_any_business_route() {
    use boreas_tunnel::{
        TunnelError,
        node_runtime::{
            authority::AuthorityService,
            control_owner::ControlOwner,
            directory_sync::DirectorySync,
            ingress::IngressOwner,
            recovery::{self, server::RecoveryOwner},
        },
        resource::{Admission, Limits},
    };
    use std::{
        os::unix::fs::MetadataExt,
        sync::{Arc, Mutex},
    };
    let f = Fixture::new();
    let now = utc_now().unwrap();
    let uid = std::fs::metadata(&f._temp.0).unwrap().uid();
    let trust = mesh_trust(&f.roots, &f.policy, now).unwrap().0;
    let authority = AuthorityService::open(
        f.policy,
        trust,
        f.status(1),
        &f._temp.0.join("owner-dir"),
        uid,
        now,
        Instant::now(),
    )
    .unwrap();
    let live = authority.identities();
    let shared = Arc::new(Mutex::new(authority));
    let mut dir = directory(&f, now);
    let peer = members(&f, &mut dir, now)[0].peer_identity();
    let admission = Admission::new(Limits {
        handshakes_global: 8,
        authenticated_global: 8,
        authenticated_per_peer: 4,
        bytes_global: 8 * 1024 * 1024,
    });
    let ingress = IngressOwner::new(live.clone(), admission.clone(), 4).unwrap();
    let inner = Arc::new(
        || -> Result<Box<dyn boreas_tunnel::InnerTlsConnector>, TunnelError> {
            panic!("no route means no business connector")
        },
    );
    let outer = Arc::new(
        || -> Result<Box<dyn boreas_tunnel::OuterTlsConnector>, TunnelError> {
            panic!("no CDN configured")
        },
    );
    let sync = DirectorySync::new(shared.clone(), peer, admission.clone(), inner, outer).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let recovery = RecoveryOwner::new(listener, admission.clone(), 4).unwrap();
    let owner = ControlOwner::new(shared, ingress, sync, Some(recovery), Vec::new()).unwrap();
    let mut control = owner.spawn().unwrap();
    assert!(control.is_running());
    assert!(live.capture(peer).is_none());
    let tcp = std::net::TcpStream::connect(address).unwrap();
    let public = recovery::fetch(&tcp, Instant::now() + Duration::from_secs(2)).unwrap();
    assert_eq!(public.len(), 1);
    assert_eq!(public[0].bytes, f.status);
    assert!(control.is_running());
    let stop = Instant::now();
    control.shutdown().unwrap();
    assert!(stop.elapsed() < Duration::from_secs(1));
    assert!(!control.is_running());
    let counts = admission.snapshot().unwrap();
    assert_eq!(counts.handshakes, 0);
    assert_eq!(counts.bytes, 0);
}

#[test]
fn public_recovery_sync_bootstraps_missing_status_without_bypassing_any_identity_gate() {
    use boreas_pki::status_store::StatusStore;
    use boreas_tunnel::node_runtime::{authority::AuthorityService,control_wire::{ObjectKind,RawObject},recovery::{server::RecoveryOwner,sync::RecoverySync}};
    use boreas_tunnel::resource::{Admission,Limits};
    use std::{os::unix::fs::MetadataExt,sync::{Arc,Mutex}};
    let f=Fixture::new();let now=utc_now().unwrap();let uid=std::fs::metadata(&f._temp.0).unwrap().uid();
    let(trust,revocations)=mesh_trust(&f.roots,&f.policy,now).unwrap();
    let status=StatusStore::open_with_identity_revocations(f._temp.0.join("bootstrap-status"),NET,uid,trust,f.policy.root_key_fingerprint(),revocations).unwrap();
    let trust=mesh_trust(&f.roots,&f.policy,now).unwrap().0;
    let mut service=AuthorityService::open(f.policy,trust,status,&f._temp.0.join("bootstrap-dir"),uid,now,Instant::now()).unwrap();
    let mut identities=directory(&f,now);let peer=members(&f,&mut identities,now)[0].peer_identity();let live=service.identities();
    service.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:f.node(1).identity.clone()}],now,Instant::now()).unwrap();assert!(live.capture(peer).is_none());
    let shared=Arc::new(Mutex::new(service));let admission=Admission::new(Limits{handshakes_global:8,authenticated_global:0,authenticated_per_peer:0,bytes_global:8*1024*1024});
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();
    let mut server=RecoveryOwner::new(listener,admission.clone(),4).unwrap();server.publish(vec![RawObject{kind:ObjectKind::Status,bytes:f.status.clone()}]).unwrap();
    let mut sync=RecoverySync::new(shared,admission.clone());sync.add(address).unwrap();let until=Instant::now()+Duration::from_secs(5);
    while sync.counters().succeeded==0 {sync.tick().unwrap();server.tick().unwrap();assert!(Instant::now()<until);thread::yield_now();}
    assert!(live.capture(peer).unwrap().is_current());sync.shutdown().unwrap();server.shutdown().unwrap();
    let counts=admission.snapshot().unwrap();assert_eq!(counts.bytes,0);assert_eq!(counts.handshakes,0);assert_eq!(counts.authenticated,0);
}

#[test]
#[ignore="requires Actions root in isolated network namespace"]
fn real_single_tun_unified_node_keeps_independent_recovery_alive_without_routes() {
    use boreas_tun::linux::{LinuxTunDevice,TunConfig};
    use boreas_tunnel::{TunnelError,node_runtime::{authority::AuthorityService,control_owner::ControlOwner,directory_sync::DirectorySync,
        ingress::IngressOwner,node::NodeOwner,owner::RuntimeOwner,recovery::{self,server::RecoveryOwner}},resource::{Admission,Limits}};
    use std::{os::unix::fs::MetadataExt,sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}}};
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(),Ok("true"));assert_eq!(unsafe{libc::geteuid()},0);
    let f=Fixture::new();let now=utc_now().unwrap();let uid=std::fs::metadata(&f._temp.0).unwrap().uid();let trust=mesh_trust(&f.roots,&f.policy,now).unwrap().0;
    let authority=AuthorityService::open(f.policy,trust,f.status(1),&f._temp.0.join("unified-dir"),uid,now,Instant::now()).unwrap();
    let live=authority.identities();let shared=Arc::new(Mutex::new(authority));let mut dir=directory(&f,now);let identity=members(&f,&mut dir,now)[0].clone();
    let admission=Admission::new(Limits{handshakes_global:8,authenticated_global:8,authenticated_per_peer:4,bytes_global:8*1024*1024});
    let ingress=IngressOwner::new(live,admission.clone(),4).unwrap();
    let inner=Arc::new(||->Result<Box<dyn boreas_tunnel::InnerTlsConnector>,TunnelError>{panic!("must stay route-free")});
    let outer=Arc::new(||->Result<Box<dyn boreas_tunnel::OuterTlsConnector>,TunnelError>{panic!("no CDN")});
    let sync=DirectorySync::new(shared.clone(),identity.peer_identity(),admission.clone(),inner,outer).unwrap();
    let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();let recovery=RecoveryOwner::new(listener,admission.clone(),4).unwrap();
    let control=ControlOwner::new(shared,ingress,sync,Some(recovery),Vec::new()).unwrap().spawn().unwrap();
    let(_device,queue)=LinuxTunDevice::create(TunConfig{mtu:1360,..Default::default()}).unwrap();
    let packets=RuntimeOwner::new(queue,identity.vip().into(),admission.clone()).unwrap();let mut node=NodeOwner::new(packets,control).unwrap();
    assert_eq!(node.route_count(),0);let handle=node.handle();let ran=Arc::new(AtomicBool::new(false));let executed=ran.clone();
    let worker=thread::spawn(move||handle.submit(move |_|{executed.store(true,Ordering::Release);},Instant::now()+Duration::from_secs(3)).unwrap());
    let until=Instant::now()+Duration::from_secs(3);while !worker.is_finished(){node.tick().unwrap();assert!(Instant::now()<until);thread::yield_now();}worker.join().unwrap();
    while !ran.load(Ordering::Acquire){node.tick().unwrap();assert!(Instant::now()<until);thread::yield_now();}
    let socket=std::net::TcpStream::connect(address).unwrap();let public=recovery::fetch(&socket,Instant::now()+Duration::from_secs(2)).unwrap();assert_eq!(public[0].bytes,f.status);
    let stop=AtomicBool::new(true);node.run_until(&stop).unwrap();assert!(node.tick().is_err());let counts=admission.snapshot().unwrap();assert_eq!(counts.bytes,0);assert_eq!(counts.handshakes,0);
}

#[test]
fn root_membership_and_scoped_endpoints_require_real_dual_signatures_and_exact_identity(){
    use boreas_proto::node_directory::{self as wire,Member,Membership,Endpoints,Envelope,MEMBERSHIP_TYPE,ENDPOINT_TYPE};
    use boreas_pki::{node_directory::{verify_membership,verify_endpoints},root_authorization::verify_raw};
    let f=Fixture::new();let now=utc_now().unwrap();let ca=f._temp.0.join("ca");
    let root_ed=PKey::private_key_from_der(&read(&ca,"root.ed25519.key")).unwrap();let root_ml=PKey::private_key_from_der(&read(&ca,"root.mldsa65.key")).unwrap();
    let pin=NetworkRootPin::provisioned(NET,f.roots.root_ed25519_pub_der.clone(),MldsaParameterSet::Mldsa65,f.roots.root_mldsa65_pub_der.clone()).unwrap();
    let mut directory=directory(&f,now);let identities=members(&f,&mut directory,now);let id=&identities[0];
    let membership=Membership{net:NET,root:f.policy.root_key_fingerprint(),policy:f.policy.policy_digest(),seq:1,issued:now,expires:now+60_000_000,members:vec![Member{core:1,identity_generation:id.identity_generation(),identity_hash:id.object_hash()}]};
    let raw=membership.encode().unwrap();let msg=wire::signature_input(MEMBERSHIP_TYPE,&raw).unwrap();
    let signed=Envelope{kind:MEMBERSHIP_TYPE,tbs:raw.clone(),ed:sign(&root_ed,&msg),pq:sign(&root_ml,&msg)}.encode().unwrap();
    let verified=verify_membership(&signed,&pin,&f.policy,now).unwrap();assert!(verified.permits(1,id.identity_generation(),id.object_hash()));
    let core=f.node(1);let forged=Envelope{kind:MEMBERSHIP_TYPE,tbs:raw,ed:sign(&core.lsa_ed,&msg),pq:sign(&core.lsa_ml,&msg)}.encode().unwrap();assert!(verify_membership(&forged,&pin,&f.policy,now).is_err());
    let authorization=f.roots.authorizations.iter().find(|a|RootAuthorizationCandidate::decode_candidate(&a.raw_candidate).unwrap().purpose==Purpose::CoreOperational&&RootAuthorizationCandidate::decode_candidate(&a.raw_candidate).unwrap().issuer_key_id==b"test-core-1").unwrap();
    let grant=verify_raw(&authorization.raw_candidate,&authorization.ed25519_signature,&authorization.mldsa_signature,&pin,NET,now).unwrap();
    let endpoints=Endpoints{net:NET,policy:f.policy.policy_digest(),core:1,identity_generation:id.identity_generation(),identity_hash:id.object_hash(),issuer:b"test-core-1".to_vec(),issuer_generation:1,seq:1,issued:now,expires:now+30_000_000,locators:vec![wire::Locator{service:wire::Service::Directory,url:"direct://127.0.0.1:7443".into(),region:"ap".into(),weight:1,capacity:1000}]};
    let pack=|body:&Endpoints|{let raw=body.encode().unwrap();let msg=wire::signature_input(ENDPOINT_TYPE,&raw).unwrap();Envelope{kind:ENDPOINT_TYPE,tbs:raw,ed:sign(&core.lsa_ed,&msg),pq:sign(&core.lsa_ml,&msg)}.encode().unwrap()};
    let signed=pack(&endpoints);verify_endpoints(&signed,&grant,&verified,&f.policy,now).unwrap();
    use boreas_pki::node_directory::signing::{sign_membership_offline,EndpointSigner};
    let root_signed=sign_membership_offline(&membership,&pin,&f.policy,&root_ed.private_key_to_der().unwrap(),&root_ml.private_key_to_der().unwrap(),now).unwrap();
    verify_membership(&root_signed,&pin,&f.policy,now).unwrap();
    let endpoint_signer=EndpointSigner::new(grant.clone(),&core.lsa_ed.private_key_to_der().unwrap(),&core.lsa_ml.private_key_to_der().unwrap()).unwrap();
    let own_signed=endpoint_signer.issue(&endpoints,&verified,&f.policy,now).unwrap();verify_endpoints(&own_signed,&grant,&verified,&f.policy,now).unwrap();
    let mut wrong=endpoints.clone();wrong.core=2;assert!(verify_endpoints(&pack(&wrong),&grant,&verified,&f.policy,now).is_err());
    wrong=endpoints.clone();wrong.identity_hash[0]^=1;assert!(verify_endpoints(&pack(&wrong),&grant,&verified,&f.policy,now).is_err());
    assert!(verify_endpoints(&signed,&grant,&verified,&f.policy,endpoints.expires).is_err());
    let mut damaged=Envelope::decode(&signed).unwrap();damaged.pq[1]^=1;assert!(verify_endpoints(&damaged.encode().unwrap(),&grant,&verified,&f.policy,now).is_err());
    use boreas_tunnel::node_runtime::{signed_directory::{DirectoryTrust,SignedDirectory},identity::LiveIdentities,control_wire::{ObjectKind,RawObject}};
    use std::os::unix::fs::MetadataExt;
    let trust=||DirectoryTrust{pin:pin.clone(),grants:vec![grant.clone()]};let path=f._temp.0.join("signed-core-directory");let uid=fs::metadata(&f._temp.0).unwrap().uid();
    let mut current=SignedDirectory::open(f.policy,trust(),&path,uid,now).unwrap();
    current.ingest(&RawObject{kind:ObjectKind::Membership,bytes:root_signed.clone()},now).unwrap();
    current.ingest(&RawObject{kind:ObjectKind::Endpoint,bytes:signed.clone()},now).unwrap();
    let mut status=f.status(1);let live=LiveIdentities::default();live.publish(&mut directory,&mut status,f.policy,now,Instant::now()).unwrap();let epoch=live.capture(id.peer_identity()).unwrap();
    assert_eq!(current.current(&epoch,&status,now,Instant::now()).unwrap().body(),&endpoints);drop(current);
    let mut current=SignedDirectory::open(f.policy,trust(),&path,uid,now).unwrap();assert_eq!(current.originals().len(),2);
    assert!(current.current(&epoch,&status,endpoints.expires,Instant::now()).is_err());
    let mut fork=endpoints.clone();fork.locators[0].capacity=2000;assert!(current.ingest(&RawObject{kind:ObjectKind::Endpoint,bytes:pack(&fork)},now).is_err());drop(current);
    assert!(SignedDirectory::open(f.policy,trust(),&path,uid,now).is_err());
    use boreas_tunnel::node_runtime::authority::AuthorityService;
    let managed=f._temp.0.join("managed-directory");let management=mesh_trust(&f.roots,&f.policy,now).unwrap().0;
    let mut authority=AuthorityService::open(f.policy,management,f.named_status(1,"managed-status"),&f._temp.0.join("managed-objects"),uid,now,Instant::now()).unwrap().with_signed_directory(trust(),&managed,uid,now).unwrap();
    authority.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:f.node(1).identity.clone()},RawObject{kind:ObjectKind::Endpoint,bytes:signed.clone()},RawObject{kind:ObjectKind::Membership,bytes:root_signed.clone()}],now,Instant::now()).unwrap();
    let managed_epoch=authority.identities().capture(id.peer_identity()).unwrap();assert_eq!(authority.current_endpoints(&managed_epoch,now,Instant::now()).unwrap().body(),&endpoints);
    let exported=authority.next_page(now).unwrap();assert!(exported.contains(&RawObject{kind:ObjectKind::Membership,bytes:root_signed}));assert!(exported.contains(&RawObject{kind:ObjectKind::Endpoint,bytes:signed}));
}

#[test]
fn node_v3_online_publishers_renew_with_durable_single_writer_and_no_root_keys() {
    use boreas_pki::{runtime_publisher::{OnlineCore,OnlineStatus},node_directory::{verify_membership,verify_endpoints},node_directory::signing::sign_membership_offline};
    use boreas_proto::node_directory::{Membership,Member,Locator};
    use std::os::unix::fs::MetadataExt;
    let f=Fixture::new();let now=utc_now().unwrap();let uid=fs::metadata(&f._temp.0).unwrap().uid();
    let mut directory=directory(&f,now);let identities=members(&f,&mut directory,now);let id=&identities[0];
    let pin=NetworkRootPin::provisioned(NET,f.roots.root_ed25519_pub_der.clone(),MldsaParameterSet::Mldsa65,f.roots.root_mldsa65_pub_der.clone()).unwrap();
    let(_,grants)=f.roots.verify_all(NET,now).unwrap();let core_grant=grants.iter().find(|a|a.issuer_record().issuer_key_id==b"test-core-1").unwrap().clone();
    let status_grant=grants.iter().find(|a|a.issuer_record().authority==boreas_pki::Authority::StatusSigner).unwrap().clone();
    let core=f.node(1);let core_path=f._temp.0.join("online-core");let ca=f._temp.0.join("ca");
    let membership=Membership{net:NET,root:f.policy.root_key_fingerprint(),policy:f.policy.policy_digest(),seq:1,issued:now,expires:now+60_000_000,members:vec![Member{core:1,identity_generation:id.identity_generation(),identity_hash:id.object_hash()}]};
    let signed=sign_membership_offline(&membership,&pin,&f.policy,&read(&ca,"root.ed25519.key"),&read(&ca,"root.mldsa65.key"),now).unwrap();
    let membership=verify_membership(&signed,&pin,&f.policy,now).unwrap();
    let mut publisher=OnlineCore::open(core_grant.clone(),core.lsa_ed.clone(),core.lsa_ml.clone(),&core_path,uid,f.policy,id.identity_generation()).unwrap();
    assert!(OnlineCore::open(core_grant.clone(),core.lsa_ed.clone(),core.lsa_ml.clone(),&core_path,uid,f.policy,id.identity_generation()).is_err());
    let lsa=publisher.renew_lsa(vec![],now,30_000_000).unwrap();let mut verifier=mesh_trust(&f.roots,&f.policy,now).unwrap().0;
    let original=verifier.verify_and_authorize(&lsa,now).unwrap();assert_eq!(original.object().seq,1);
    let endpoints=publisher.renew_endpoints(&membership,vec![Locator{service:boreas_proto::node_directory::Service::Directory,url:"direct://127.0.0.1:8443".into(),region:"ap".into(),weight:1,capacity:1000}],now,30_000_000).unwrap();
    assert_eq!(verify_endpoints(&endpoints,&core_grant,&membership,&f.policy,now).unwrap().body().seq,2);drop(publisher);
    let mut publisher=OnlineCore::open(core_grant,core.lsa_ed.clone(),core.lsa_ml.clone(),&core_path,uid,f.policy,id.identity_generation()).unwrap();
    assert_eq!(verifier.verify_and_authorize(&publisher.renew_lsa(vec![],now,30_000_000).unwrap(),now).unwrap().object().seq,3);
    assert!(publisher.renew_lsa(vec![],now-1,30_000_000).is_err());drop(publisher);
    let status_ed=PKey::private_key_from_der(&read(&ca,"status.ed25519.key")).unwrap();let status_ml=PKey::private_key_from_der(&read(&ca,"status.mldsa65.key")).unwrap();
    let path=f._temp.0.join("online-status");let mut publisher=OnlineStatus::open(status_grant.clone(),status_ed.clone(),status_ml.clone(),&path,uid,f.policy).unwrap();
    let raw=publisher.renew(vec![],now,30_000_000).unwrap();let status=verifier.verify_and_authorize(&raw,now).unwrap();assert_eq!(status.object().seq,1);drop(publisher);
    let mut publisher=OnlineStatus::open(status_grant,status_ed,status_ml,&path,uid,f.policy).unwrap();let raw=publisher.renew(vec![],now,30_000_000).unwrap();assert_eq!(verifier.verify_and_authorize(&raw,now).unwrap().object().seq,2);
}

#[test]
fn durable_business_route_requires_current_offline_membership_not_configured_core_identity() {
    use boreas_pki::node_directory::signing::sign_membership_offline;
    use boreas_proto::node_directory::{Membership,Member};
    use boreas_tunnel::node_runtime::{authority::AuthorityService,signed_directory::DirectoryTrust,control_wire::{ObjectKind,RawObject}};
    use std::os::unix::fs::MetadataExt;
    let f=Fixture::new();let now=utc_now().unwrap();let mono=Instant::now();
    let uid=fs::metadata(&f._temp.0).unwrap().uid();let mut directory=directory(&f,now);let ids=members(&f,&mut directory,now);
    let pin=NetworkRootPin::provisioned(NET,f.roots.root_ed25519_pub_der.clone(),MldsaParameterSet::Mldsa65,f.roots.root_mldsa65_pub_der.clone()).unwrap();
    let (_,grants)=f.roots.verify_all(NET,now).unwrap();
    let mut authority=AuthorityService::open(f.policy,mesh_trust(&f.roots,&f.policy,now).unwrap().0,f.named_status(1,"business-status"),&f._temp.0.join("business-catalog"),uid,now,mono).unwrap().with_signed_directory(DirectoryTrust{pin:pin.clone(),grants},&f._temp.0.join("business-members"),uid,now).unwrap();
    let mut originals=Vec::new();for node in &f.nodes{originals.push(RawObject{kind:ObjectKind::Identity,bytes:node.identity.clone()});originals.push(RawObject{kind:ObjectKind::Lsa,bytes:node.lsa.clone()});}
    authority.ingest(&originals,now,mono).unwrap();
    assert!(!authority.identities().snapshot().is_empty());assert!(authority.business_peers(now,mono).is_empty());
    assert!(authority.business_route(ids[0].node_id(),ids[2].node_id(),now,mono).is_err());
    let membership=Membership{net:NET,root:f.policy.root_key_fingerprint(),policy:f.policy.policy_digest(),seq:1,issued:now,expires:now+60_000_000,members:ids.iter().map(|id|Member{core:((id.node_id()>>8)+1)as u8,identity_generation:id.identity_generation(),identity_hash:id.object_hash()}).collect()};
    let ca=f._temp.0.join("ca");let signed=sign_membership_offline(&membership,&pin,&f.policy,&read(&ca,"root.ed25519.key"),&read(&ca,"root.mldsa65.key"),now).unwrap();
    authority.ingest(&[RawObject{kind:ObjectKind::Membership,bytes:signed}],now,mono).unwrap();
    let permit=authority.business_route(ids[0].node_id(),ids[2].node_id(),now,mono).unwrap();assert_eq!(permit.cores().collect::<Vec<_>>(),[1,2,3]);authority.business_revalidate(&permit,now,mono).unwrap();
    assert!(authority.business_peers(membership.expires,mono).is_empty());assert!(authority.business_revalidate(&permit,membership.expires,mono).is_err());
}

#[test]
fn node_v3_periodic_control_publication_outlives_seed_status_and_survives_restarts(){
 use boreas_pki::{runtime_publisher::{OnlineCore,OnlineStatus},node_directory::signing::sign_membership_offline};
 use boreas_proto::node_directory::{Membership,Member,Locator};
 use boreas_tunnel::node_runtime::{authority::AuthorityService,signed_directory::DirectoryTrust,publication::PublicationOwner,control_wire::{RawObject,ObjectKind}};
 use std::{os::unix::fs::MetadataExt,sync::{Arc,Mutex}};
 let f=Fixture::new();let now=utc_now().unwrap();let mono=Instant::now();let uid=fs::metadata(&f._temp.0).unwrap().uid();
 let mut dir=directory(&f,now);let ids=members(&f,&mut dir,now);let local=&ids[0];let core=f.node(1);let ca=f._temp.0.join("ca");
 let pin=NetworkRootPin::provisioned(NET,f.roots.root_ed25519_pub_der.clone(),MldsaParameterSet::Mldsa65,f.roots.root_mldsa65_pub_der.clone()).unwrap();
 let(_,grants)=f.roots.verify_all(NET,now).unwrap();let core_grant=grants.iter().find(|g|g.issuer_record().issuer_key_id==b"test-core-1").unwrap().clone();let status_grant=grants.iter().find(|g|g.issuer_record().authority==boreas_pki::Authority::StatusSigner).unwrap().clone();
 let membership=Membership{net:NET,root:f.policy.root_key_fingerprint(),policy:f.policy.policy_digest(),seq:1,issued:now,expires:now+180_000_000,members:vec![Member{core:1,identity_generation:local.identity_generation(),identity_hash:local.object_hash()}]};
 let signed=sign_membership_offline(&membership,&pin,&f.policy,&read(&ca,"root.ed25519.key"),&read(&ca,"root.mldsa65.key"),now).unwrap();
 let mut authority=AuthorityService::open(f.policy,mesh_trust(&f.roots,&f.policy,now).unwrap().0,f.named_status(1,"renewal-status"),&f._temp.0.join("renewal-catalog"),uid,now,mono).unwrap().with_signed_directory(DirectoryTrust{pin,grants},&f._temp.0.join("renewal-membership"),uid,now).unwrap();
 authority.ingest(&[RawObject{kind:ObjectKind::Identity,bytes:core.identity.clone()},RawObject{kind:ObjectKind::Membership,bytes:signed}],now,mono).unwrap();let shared=Arc::new(Mutex::new(authority));
 let core_path=f._temp.0.join("renewal-core");let mut signer=OnlineCore::open(core_grant.clone(),core.lsa_ed.clone(),core.lsa_ml.clone(),&core_path,uid,f.policy,local.identity_generation()).unwrap();signer.import_lsa(&core.lsa,now).unwrap();
 let status_path=f._temp.0.join("renewal-signer");let ed=PKey::private_key_from_der(&read(&ca,"status.ed25519.key")).unwrap();let pq=PKey::private_key_from_der(&read(&ca,"status.mldsa65.key")).unwrap();
 let mut status=OnlineStatus::open(status_grant.clone(),ed.clone(),pq.clone(),&status_path,uid,f.policy).unwrap();status.import_snapshot(&f.status,now).unwrap();
 let mut publication=PublicationOwner::new(shared.clone()).with_status(status).with_core(signer,vec![Locator{service:boreas_proto::node_directory::Service::Directory,url:"direct://127.0.0.1:7443".into(),region:String::new(),weight:1,capacity:10}]).unwrap();
 let clock=Instant::now();
 for seconds in (0..=140).step_by(20){let utc=now+seconds*1_000_000;let at=clock+Duration::from_secs(seconds);assert!(publication.tick(utc,at,Vec::new()).unwrap());let owner=shared.lock().unwrap();owner.status().check_active_snapshot(utc,at).unwrap();let epoch=owner.identities().snapshot().into_iter().find(|e|e.identity().node_id()==local.node_id()).unwrap();assert!(owner.current_endpoints(&epoch,utc,at).is_ok());}
 assert_eq!(shared.lock().unwrap().status().sequence(),Some(9));drop(publication);
 let mut restarted=OnlineStatus::open(status_grant,ed,pq,&status_path,uid,f.policy).unwrap();restarted.import_snapshot(&f.status,now+140_000_000).unwrap();let raw=restarted.renew(restarted.current_revocations().to_vec(),now+141_000_000,60_000_000).unwrap();let decoded=SignedObject::decode(&raw).unwrap();assert_eq!(objects::decode_tbs(&decoded.raw_tbs).unwrap().seq,10);
 let mut restarted=OnlineCore::open(core_grant,core.lsa_ed.clone(),core.lsa_ml.clone(),&core_path,uid,f.policy,local.identity_generation()).unwrap();restarted.import_lsa(&core.lsa,now+141_000_000).unwrap();let raw=restarted.renew_lsa(Vec::new(),now+141_000_000,30_000_000).unwrap();assert_eq!(objects::decode_tbs(&SignedObject::decode(&raw).unwrap().raw_tbs).unwrap().seq,18);
}
