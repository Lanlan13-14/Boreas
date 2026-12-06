//! Real descriptor regression: a saturated worker must park the sole TUN owner.
use super::*;
use boreas_tun::{PacketIo, linux::{LinuxTunDevice, TunConfig}};
use crate::{packet_path::PointToPoint, resource::Limits};
use std::{net::UdpSocket, process::Command};

fn ip(args: &[&str]) {
    assert!(Command::new("ip").args(args).status().unwrap().success());
}
fn datagram(mark: u8, reverse: bool) -> Vec<u8> {
    let mut packet = vec![0; 21];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&21u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 253;
    let (local, peer) = ([10, 42, 1, 1], [10, 42, 1, 2]);
    packet[12..16].copy_from_slice(if reverse { &peer } else { &local });
    packet[16..20].copy_from_slice(if reverse { &local } else { &peer });
    packet[20] = mark;
    let mut sum: u32 = packet[..20].as_chunks::<2>().0.iter()
        .map(|word| u32::from(u16::from_be_bytes(*word))).sum();
    while sum > 65535 { sum = (sum & 65535) + (sum >> 16); }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet
}
fn saturated() -> (Arc<LinuxTunDevice>, RuntimeOwner, WorkerPackets, RouteHandle) {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    // SAFETY: no arguments or pointers.
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let (device, queue) = LinuxTunDevice::create(TunConfig { mtu: 1360, ..Default::default() }).unwrap();
    ip(&["addr", "add", "10.42.1.1/32", "dev", device.name()]);
    ip(&["link", "set", device.name(), "up"]);
    ip(&["route", "add", "10.42.1.2/32", "dev", device.name()]);
    let admission = Admission::new(Limits {
        handshakes_global: 8, authenticated_global: 64,
        authenticated_per_peer: 4, bytes_global: 32 * 1024 * 1024,
    });
    let mut owner = RuntimeOwner::new(queue, Ipv4Addr::new(10,42,1,1), admission.clone()).unwrap();
    let (_, worker) = owner.dispatcher.install(
        PointToPoint::try_new(Ipv4Addr::new(10,42,1,1), Ipv4Addr::new(10,42,1,2), 1360).unwrap(),
        &admission, Arc::new(SocketCancellation::default()),
    ).unwrap();
    for mark in 0..super::super::dispatch::PACKETS_PER_DIRECTION {
        owner.dispatcher.dispatch(datagram(mark as u8, false)).unwrap();
    }
    let packet = datagram(64, false);
    let route = owner.dispatcher.route_for_packet(&packet).unwrap();
    owner.outbound_pending = Some((route, packet));
    // Make the real TUN readable while no worker capacity is available.
    let udp = UdpSocket::bind("10.42.1.1:0").unwrap();
    udp.send_to(b"host-backlog", "10.42.1.2:19001").unwrap();
    let mut fd = libc::pollfd { fd: owner.tun.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: initialized descriptor borrows the owner's live TUN.
    assert_eq!(unsafe { libc::poll(&mut fd, 1, 1000) }, 1);
    assert_ne!(fd.revents & libc::POLLIN, 0);
    (device, owner, worker, route)
}

#[test]
#[ignore = "Actions root, isolated netns and real TUN required"]
fn full_worker_parks_without_losing_capacity_wake_or_reverse_progress() {
    let (_device, mut owner, worker, route) = saturated();
    assert!(!owner.tick().unwrap(), "a full retained packet is not progress");
    let started = Instant::now();
    owner.wait(Duration::from_millis(10)).unwrap();
    assert!(started.elapsed() >= Duration::from_millis(5), "unconsumable TUN backlog woke owner");
    assert_eq!(owner.counters.tun_read, 0);
    // Opposite-direction packets still wake and progress while outbound is full.
    worker.write_packet(&datagram(99, true)).unwrap();
    assert!(owner.tick().unwrap());
    assert_eq!(owner.counters.tun_written, 1);
    assert!(owner.outbound_pending.is_some());
    // Free exactly one slot; the owner must observe the capacity notification.
    assert_eq!(worker.read_packet().unwrap().unwrap()[20], 0);
    let started = Instant::now();
    owner.wait(Duration::from_millis(10)).unwrap();
    assert!(started.elapsed() < Duration::from_millis(10));
    assert!(owner.tick().unwrap());
    for mark in 1..=64 {
        assert_eq!(worker.read_packet().unwrap().unwrap()[20], mark);
    }
    // The host backlog remains one whole retained packet, never duplicated.
    assert!(owner.outbound_pending.is_some());
    assert!(owner.dispatcher.retire(route));
    assert!(owner.tick().unwrap());
    assert!(owner.outbound_pending.is_none());
    assert_eq!(owner.counters.retired_pending, 1);
    assert!(worker.is_closed());
}

fn cpu_seconds() -> f64 {
    let mut value = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: writable initialized timespec; no pointer is retained.
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut value) }, 0);
    value.tv_sec as f64 + value.tv_nsec as f64 / 1e9
}
#[test]
#[ignore = "CI-only paired release-profile blocked-owner CPU diagnostic"]
fn blocked_owner_cpu_diagnostic() {
    let (_device, mut owner, _worker, _) = saturated();
    let start = Instant::now();
    let cpu = cpu_seconds();
    let mut ticks = 0u64;
    while start.elapsed() < Duration::from_millis(300) {
        if !owner.tick().unwrap() { owner.wait(Duration::from_millis(10)).unwrap(); }
        ticks += 1;
    }
    println!("blocked_owner ticks={ticks} wall_seconds={:.9} cpu_seconds={:.9}", start.elapsed().as_secs_f64(), cpu_seconds() - cpu);
    assert_eq!(owner.counters.tun_read, 0);
    assert_eq!(owner.outbound_pending.as_ref().unwrap().1, datagram(64, false));
}
