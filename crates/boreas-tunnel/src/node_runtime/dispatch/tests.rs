use super::*;
use crate::resource::Limits;
use boreas_tun::PacketIo;

fn ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 42, 1, n)
}
fn packet(source: Ipv4Addr, destination: Ipv4Addr, mark: u8) -> Vec<u8> {
    let mut p = vec![0u8; 21];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&21u16.to_be_bytes());
    p[8] = 64;
    p[9] = 253;
    p[12..16].copy_from_slice(&source.octets());
    p[16..20].copy_from_slice(&destination.octets());
    p[20] = mark;
    let mut sum: u32 = p[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|n| u32::from(u16::from_be_bytes([n[0], n[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p
}
fn admission() -> Admission {
    Admission::new(Limits {
        handshakes_global: 8,
        authenticated_global: 64,
        authenticated_per_peer: 4,
        bytes_global: 32 * 1024 * 1024,
    })
}
fn install(d: &mut Dispatcher, peer: u8, a: &Admission) -> (Generation, WorkerPackets) {
    d.install(
        PointToPoint::try_new(ip(1), ip(peer), 1360).unwrap(),
        a,
        Arc::new(SocketCancellation::default()),
    )
    .unwrap()
}

#[test]
fn simultaneous_destinations_are_isolated_and_round_robin() {
    let a = admission();
    let mut d = Dispatcher::new(ip(1), 1360).unwrap();
    let (_, first) = install(&mut d, 2, &a);
    let (_, second) = install(&mut d, 3, &a);
    d.dispatch(packet(ip(1), ip(2), 2)).unwrap();
    d.dispatch(packet(ip(1), ip(3), 3)).unwrap();
    assert_eq!(first.read_packet().unwrap().unwrap()[20], 2);
    assert_eq!(second.read_packet().unwrap().unwrap()[20], 3);
    for mark in 0..3 {
        first.write_packet(&packet(ip(2), ip(1), mark)).unwrap();
    }
    second.write_packet(&packet(ip(3), ip(1), 9)).unwrap();
    assert_eq!(d.receive().unwrap().unwrap().bytes[20], 0);
    assert_eq!(d.receive().unwrap().unwrap().bytes[20], 9);
    assert_eq!(d.receive().unwrap().unwrap().bytes[20], 1);
}

#[test]
fn replacement_fences_old_worker_and_discards_both_old_queues() {
    let a = admission();
    let mut d = Dispatcher::new(ip(1), 1360).unwrap();
    let (old_generation, old) = install(&mut d, 2, &a);
    d.dispatch(packet(ip(1), ip(2), 1)).unwrap();
    old.write_packet(&packet(ip(2), ip(1), 2)).unwrap();
    let pending = d.receive().unwrap().unwrap();
    assert_eq!(d.pending_bytes(&pending).unwrap()[20], 2);
    let (new_generation, new) = install(&mut d, 2, &a);
    assert_eq!(d.pending_bytes(&pending), Err(DispatchError::EpochMismatch));
    assert_ne!(old_generation, new_generation);
    assert!(old.is_closed());
    assert_eq!(old.read_packet(), Err(TunError::QueueClosed));
    assert_eq!(
        old.write_packet(&packet(ip(2), ip(1), 3)),
        Err(TunError::QueueClosed)
    );
    assert!(!d.remove(ip(2), old_generation));
    assert!(d.receive().unwrap().is_none());
    assert!(new.read_packet().unwrap().is_none());
    d.dispatch(packet(ip(1), ip(2), 4)).unwrap();
    assert_eq!(new.read_packet().unwrap().unwrap()[20], 4);
    assert!(d.remove(ip(2), new_generation));
    assert!(new.is_closed());
}

#[test]
fn spoofing_third_destination_and_bad_checksum_fail_closed() {
    let a = admission();
    let mut d = Dispatcher::new(ip(1), 1360).unwrap();
    let (_, w) = install(&mut d, 2, &a);
    assert_eq!(
        d.dispatch(packet(ip(2), ip(1), 0)),
        Err(DispatchError::SourceMismatch)
    );
    assert_eq!(
        d.dispatch(packet(ip(1), ip(3), 0)),
        Err(DispatchError::NoRoute)
    );
    assert_eq!(
        w.write_packet(&packet(ip(3), ip(1), 0)),
        Err(TunError::InvalidConfiguration)
    );
    let mut corrupt = packet(ip(1), ip(2), 0);
    corrupt[10] ^= 1;
    assert_eq!(d.dispatch(corrupt), Err(DispatchError::InvalidPacket));
    assert!(w.read_packet().unwrap().is_none());
}

#[test]
fn bounded_queues_report_saturation_without_cross_peer_fallback() {
    let a = admission();
    let mut d = Dispatcher::new(ip(1), 1360).unwrap();
    let (_, first) = install(&mut d, 2, &a);
    let (_, second) = install(&mut d, 3, &a);
    for _ in 0..PACKETS_PER_DIRECTION {
        d.dispatch(packet(ip(1), ip(2), 0)).unwrap();
    }
    assert_eq!(
        d.dispatch(packet(ip(1), ip(2), 0)),
        Err(DispatchError::QueueFull)
    );
    assert!(second.read_packet().unwrap().is_none());
    for _ in 0..PACKETS_PER_DIRECTION {
        first.write_packet(&packet(ip(2), ip(1), 0)).unwrap();
    }
    first.write_packet(&packet(ip(2), ip(1), 77)).unwrap();
    assert!(first.inbound_blocked());
    assert_eq!(
        first.write_packet(&packet(ip(2), ip(1), 78)),
        Err(TunError::QueueFull)
    );
    assert!(!first.flush_inbound().unwrap());
    for _ in 0..PACKETS_PER_DIRECTION {
        assert_eq!(d.receive().unwrap().unwrap().bytes[20], 0);
    }
    assert!(first.flush_inbound().unwrap());
    assert!(!first.inbound_blocked());
    assert_eq!(d.receive().unwrap().unwrap().bytes[20], 77);
    assert!(d.receive().unwrap().is_none());
}

#[test]
fn memory_credit_covers_retired_worker_until_it_is_dropped() {
    let a = admission();
    let mut d = Dispatcher::new(ip(1), 1360).unwrap();
    let (generation, w) = install(&mut d, 2, &a);
    let bytes = a.snapshot().unwrap().bytes;
    assert!(bytes >= 2 * PACKETS_PER_DIRECTION * 1360);
    assert!(d.remove(ip(2), generation));
    assert_eq!(a.snapshot().unwrap().bytes, bytes);
    drop(w);
    assert_eq!(a.snapshot().unwrap().bytes, 0);
}

#[test]
fn no_route_is_live_state_and_drop_cancels_workers() {
    let a = admission();
    let mut d = Dispatcher::new(ip(1), 1360).unwrap();
    assert!(d.receive().unwrap().is_none());
    assert_eq!(
        d.dispatch(packet(ip(1), ip(2), 0)),
        Err(DispatchError::NoRoute)
    );
    let (_, w) = install(&mut d, 2, &a);
    assert_eq!(d.route_count(), 1);
    drop(d);
    assert!(w.is_closed());
    assert_eq!(w.read_packet(), Err(TunError::QueueClosed));
}

#[test]
fn retained_outbound_is_exact_and_epoch_fenced(){
 let a=admission();let mut d=Dispatcher::new(ip(1),1360).unwrap();let(_,old)=install(&mut d,2,&a);
 for mark in 0..PACKETS_PER_DIRECTION{d.dispatch(packet(ip(1),ip(2),mark as u8)).unwrap();}
 let raw=packet(ip(1),ip(2),250);let route=d.route_for_packet(&raw).unwrap();
 let(error,raw)=d.dispatch_retained(raw).unwrap_err();assert_eq!(error,DispatchError::QueueFull);assert_eq!(raw[20],250);
 old.read_packet().unwrap();assert!(d.route_current(route));d.dispatch_retained(raw).unwrap();
 let(_,new)=install(&mut d,2,&a);assert!(!d.route_current(route));assert!(new.read_packet().unwrap().is_none());
}
