//! Real dual-signed static-address evidence through the production ACL adapter.
//!
//! Unit source-ACL coverage only. Every view below sets `attachment: None`:
//! this fixture owns no sealed ATTACH session, so nothing here exercises the
//! seal cross-check (`local_matches_seal` / the seal branch of
//! `expected_addresses`), and no test constructs a real
//! `AttachmentEvidenceSeal`. The seal path is fail-closed by construction and
//! still has no direct test.
//!
//! All objects below are produced by their real verifiers and the channel
//! binding comes from a real named-TLS session. Freshly signed test fixtures do
//! not appear in production code or establish production revocation freshness.

use super::*;
use crate::v4_authority_gate::{AuthorityGate, GateError};
use crate::v4_business_authority::tests::ip_packet;
use crate::v4_inner_named::real_tls_tests::{NOW_US, material};
use boreas_pki::{
    v4_attach::{
        AttachmentExpectation, AttachmentGrant, AttachmentGrantVerification, ChannelBinding,
        verify_attachment_grant,
    },
    v4_revoke_fence::FenceIndex,
    v4_static::StaticPermitLedger,
    v4_static_permit::{StaticUsePermitVerification, verify_static_use_permit},
    v4_static_trust::VerifiedStaticAssignment,
};
use std::{
    fs,
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct EndpointEvidence {
    access: VerifiedInitialAccess,
    attachment: VerifiedAttachmentGrant,
    permit: VerifiedStaticUsePermit,
}
struct Evidence {
    local: EndpointEvidence,
    peer: EndpointEvidence,
    ownership: StaticPermitLedger,
    revocations: FenceIndex,
    revocation_log: RevocationLog,
    acl: PacketAcl,
}
impl CurrentStateSource for Evidence {
    fn with_checked(&self, check: &mut dyn FnMut(&CurrentState<'_>) -> bool) -> bool {
        // The view borrows this owner and exists only for the callback. It is
        // not stored or returned after `check` returns.
        check(&CurrentState {
            now_us: NOW_US,
            local: StaticEndpoint {
                access: &self.local.access,
                attachment: &self.local.attachment,
                permit: &self.local.permit,
            },
            peer: StaticEndpoint {
                access: &self.peer.access,
                attachment: &self.peer.attachment,
                permit: &self.peer.permit,
            },
            ownership: &self.ownership,
            revocations: &self.revocations,
            revocation_log: &self.revocation_log,
            acl: &self.acl,
            // Unit source-ACL only: this fixture owns no ATTACH session, so no
            // seal is cross-checked here. The exact-source and ACL checks
            // still apply; `None` relaxes nothing else.
            attachment: None,
        })
    }
}

fn endpoint(
    material: &crate::v4_inner_named::real_tls_tests::Material,
    access: VerifiedInitialAccess,
    assignment: VerifiedStaticAssignment,
    binding: ChannelBinding,
    marker: u8,
    ownership: &mut StaticPermitLedger,
) -> EndpointEvidence {
    let core = material.verified_core_operational();
    let client_nonce = [marker; 32];
    let server_nonce = [marker + 1; 32];
    let grant = AttachmentGrant::new(
        binding,
        access.net_id(),
        [marker; 16],
        access.device_id(),
        access.identity_generation(),
        access.auth_epoch(),
        1,
        access.target_core_id(),
        access.target_core_generation(),
        client_nonce,
        server_nonce,
        NOW_US - 1,
        NOW_US + 10_000,
    )
    .unwrap();
    let signed = material
        .attachment_signer(binding)
        .sign(&grant, NOW_US)
        .unwrap();
    let attachment = verify_attachment_grant(&AttachmentGrantVerification {
        signed: &signed,
        core: &core,
        binding,
        expected: &AttachmentExpectation {
            net_id: access.net_id(),
            device_id: access.device_id(),
            identity_generation: access.identity_generation(),
            access_epoch: access.auth_epoch(),
            target_core_id: access.target_core_id(),
            target_core_generation: access.target_core_generation(),
            client_nonce,
            server_nonce,
        },
        previous_attach_epoch: None,
        now_us: NOW_US,
    })
    .unwrap();
    ownership
        .register_assignment(&assignment.to_ledger_assignment())
        .unwrap();
    let acquisition = ownership
        .acquire(
            &attachment.attachment_facts(),
            &boreas_pki::v4_static::PermitRequest {
                address: assignment.address(),
                assignment_id: assignment.assignment_id(),
                assignment_epoch: assignment.assignment_epoch(),
                permit_id: [marker + 2; 16],
                permit_seq: 1,
                identity_generation: access.identity_generation(),
                access_epoch: access.auth_epoch(),
                attach_epoch: 1,
                session_id: attachment.session_id().as_bytes(),
                instance_id: None,
                anchor_generation: access.target_core_generation(),
                predecessor_permit_seq: None,
            },
        )
        .unwrap();
    let signed = material
        .static_permit_signer()
        .issue(
            &assignment,
            &attachment,
            &acquisition.permit(),
            NOW_US - 1,
            NOW_US + 10_000,
            None,
            NOW_US,
        )
        .unwrap();
    let permit = verify_static_use_permit(&StaticUsePermitVerification {
        signed: &signed,
        core: &core,
        assignment: &assignment,
        attachment: &attachment,
        previous_permit: None,
        now_us: NOW_US,
    })
    .unwrap();
    EndpointEvidence {
        access,
        attachment,
        permit,
    }
}

fn fixture() -> (AuthorityGate<Evidence>, PeerIdentity, PeerIdentity, Vec<u8>) {
    let material = material();
    let access = material.verified_initial_access();
    let (edge_inner, core_inner) = crate::v4_inner_named::real_tls_tests::pair(
        &material.edge_client(),
        &material.core_acceptor(),
    );
    let edge_binding = ChannelBinding::from_exporter(edge_inner.unwrap().channel_binding());
    let core_binding = ChannelBinding::from_exporter(core_inner.unwrap().channel_binding());
    assert_eq!(edge_binding, core_binding);
    let (_, _, policy) = material.e2e_keys();
    let local_id = PeerIdentity::policy_bound(
        access.net_id(),
        access.device_id(),
        access.identity_generation(),
        NodeRole::Edge,
        policy,
    )
    .unwrap();
    let (peer_access, peer_assignment) = material.second_edge_evidence();
    let peer_id = PeerIdentity::policy_bound(
        peer_access.net_id(),
        peer_access.device_id(),
        peer_access.identity_generation(),
        NodeRole::Edge,
        policy,
    )
    .unwrap();
    let net = local_id.net_id;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "boreas-static-packet-authority-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let owner = fs::metadata(&dir).unwrap().uid();
    let revocation_log = RevocationLog::create(
        &dir.join("revocations"),
        owner,
        net,
        access.target_core_id(),
        access.target_core_generation(),
        b"real-static-packet-authority-test",
    )
    .unwrap();
    let mut ownership = StaticPermitLedger::new(net).unwrap();
    let local = endpoint(
        &material,
        access,
        material.verified_static_assignment(),
        edge_binding,
        0x31,
        &mut ownership,
    );
    let peer = endpoint(
        &material,
        peer_access,
        peer_assignment,
        core_binding,
        0x41,
        &mut ownership,
    );
    let local_ip = Ipv4Addr::from(local.permit.address());
    let peer_ip = Ipv4Addr::from(peer.permit.address());
    let forward = AclRule {
        source: local_ip,
        destination: peer_ip,
        protocol: TransportProtocol::Udp,
        source_port: 1234,
        destination_port: 5353,
    };
    let reverse = AclRule {
        source: peer_ip,
        destination: local_ip,
        protocol: TransportProtocol::Udp,
        source_port: 5353,
        destination_port: 1234,
    };
    let acl = PacketAcl::new(vec![forward, reverse]).unwrap();
    // Remove the directory entry while the owned log stays open. This test owns
    // the freshly created unique directory and no pre-existing state is deleted.
    fs::remove_file(dir.join("revocations.lock")).unwrap();
    fs::remove_file(dir.join("revocations")).unwrap();
    fs::remove_dir(&dir).unwrap();
    let state = Evidence {
        local,
        peer,
        ownership,
        revocations: FenceIndex::new(net).unwrap(),
        revocation_log,
        acl,
    };
    let mut payload = vec![0; 8];
    payload[..2].copy_from_slice(&forward.source_port.to_be_bytes());
    payload[2..4].copy_from_slice(&forward.destination_port.to_be_bytes());
    payload[4..6].copy_from_slice(&8u16.to_be_bytes());
    let packet = ip_packet(17, &payload, 0, &[]);
    let mut packet = packet;
    packet[12..16].copy_from_slice(&local_ip.octets());
    packet[16..20].copy_from_slice(&peer_ip.octets());
    packet[10..12].fill(0);
    let mut sum = 0u32;
    for pair in packet[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    (AuthorityGate::new(state), local_id, peer_id, packet)
}

/// Unit source-ACL check (no seal): the exact ACL pair is allowed and the
/// guarded action runs exactly once under the same gate; a later ACL update
/// denying all is observed immediately.
#[test]
fn real_dual_signed_evidence_allows_only_exact_acl_and_atomic_action() {
    let (gate, local, peer, packet) = fixture();
    assert!(gate.lease(|_| true).is_none());
    assert!(gate.reopen_if(|_| true));
    let authority = StaticPacketAuthority::new(gate.lease(|_| true).unwrap());
    assert!(authority.current(local, peer));
    assert!(authority.authorize(local, peer, Direction::ToPeer, &packet));
    assert!(!authority.authorize(peer, local, Direction::ToPeer, &packet));
    let mut denied = packet.clone();
    denied[23] = 54;
    assert!(!authority.authorize(local, peer, Direction::ToPeer, &denied));
    let mut calls = 0;
    let result = authority.with_authorized(local, peer, Direction::ToPeer, &packet, || {
        calls += 1;
        17
    });
    assert_eq!(result, Some(17));
    assert_eq!(calls, 1);
    gate.invalidate_and_update::<()>(|state| {
        state.acl = PacketAcl::new(vec![]).unwrap();
        Ok(())
    })
    .unwrap();
    assert!(!authority.current(local, peer));
    assert_eq!(
        authority.with_authorized(local, peer, Direction::ToPeer, &packet, || {
            calls += 1;
            18
        }),
        None
    );
    assert_eq!(calls, 1);
}

/// Unit source-ACL check (no seal): a wrong peer identity and an empty ACL
/// both fail closed.
#[test]
fn signed_bindings_and_empty_acl_fail_closed() {
    let (gate, local, peer, packet) = fixture();
    let wrong = PeerIdentity::policy_bound(
        peer.net_id,
        peer.node_id + 1,
        peer.identity_generation,
        NodeRole::Edge,
        peer.policy().unwrap(),
    )
    .unwrap();
    assert!(gate.reopen_if(|_| true));
    let authority = StaticPacketAuthority::new(gate.lease(|_| true).unwrap());
    assert!(!authority.current(local, wrong));
    gate.invalidate_and_update::<()>(|state| {
        state.acl = PacketAcl::new(vec![]).unwrap();
        Ok(())
    })
    .unwrap();
    assert!(gate.reopen_if(|_| true));
    let authority = StaticPacketAuthority::new(gate.lease(|_| true).unwrap());
    assert!(!authority.authorize(local, peer, Direction::ToPeer, &packet));
}

/// Unit source-ACL check (no seal): the packet's own source address must be
/// the exact IPv4 of the signed permit for that direction. An otherwise
/// identical packet whose header names a different source is refused even
/// though the ACL contains a rule for the permit pair, and the reverse
/// direction cannot borrow the permit.
#[test]
fn packet_source_must_equal_the_exact_permit_address() {
    let (gate, local, peer, packet) = fixture();
    assert!(gate.reopen_if(|_| true));
    let authority = StaticPacketAuthority::new(gate.lease(|_| true).unwrap());
    assert!(authority.authorize(local, peer, Direction::ToPeer, &packet));
    // A spoofed source that is not the local permit address. The ACL rule
    // still names the exact permit pair, so only the source comparison in
    // `packet_rule`/`PacketAcl::allows` can deny this.
    let mut spoofed = packet.clone();
    spoofed[12] = 10;
    spoofed[13] = 200;
    spoofed[14] = 0;
    spoofed[15] = 9;
    spoofed[10..12].fill(0);
    let mut sum = 0u32;
    for pair in spoofed[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    spoofed[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    assert!(!authority.authorize(local, peer, Direction::ToPeer, &spoofed));
    // The forward packet's header source is the local permit, so claiming it
    // arrived from the peer is refused: FromPeer requires the peer permit as
    // the source.
    assert!(!authority.authorize(local, peer, Direction::FromPeer, &packet));
    let mut invoked = false;
    assert_eq!(
        authority.with_authorized(local, peer, Direction::ToPeer, &spoofed, || {
            invoked = true;
            1
        }),
        None
    );
    assert!(!invoked);
}
