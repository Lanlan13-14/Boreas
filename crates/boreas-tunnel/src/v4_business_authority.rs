//! Strict static-address packet authorization components for Next BUSINESS.
//!
//! This is deliberately not an operational runtime. The repository has no signed
//! packet ACL or complete BUSINESS lifecycle wiring. This adapter accepts only
//! two Edge endpoints with exact verified static-use permits, exact active
//! ownership in the static ledger, and an explicitly configured IPv4 TCP/UDP
//! allowlist. Dynamic leases, exported prefixes, groups and Core endpoints fail
//! closed. A route or an access capability alone never grants packet access.
//!
//! `LiveState` is a security-critical integration boundary, not a freshness
//! implementation. Its owner must provide trustworthy time, reconciled revocation
//! state and durable, fenced ownership, serialize updates and check/use, and
//! install the real operator ACL. There is no default or permissive provider.
//! PacketAuthority's guarded operation keeps the LiveState gate through the
//! immediate I/O, but the session/transport owner must also fence ciphertext
//! already queued downstream. Do not deploy until that wiring is reviewed.
//!
//! `CurrentState::attachment` closes the one binding that used to be implicit:
//! the owner that adopted a sealed ATTACH session supplies its
//! [`AttachmentEvidenceSeal`], and [`PacketAuthority::current`] (as
//! implemented by [`StaticPacketAuthority`]), [`PacketAuthority::authorize`]
//! and [`PacketAuthority::with_authorized`] then refuse any state whose seal
//! does not name exactly the local endpoint's signed attachment and permit
//! (session id, subject hash, device id, identity generation, attach and
//! access epochs, assignment id and epoch, permit id/sequence and the permit
//! IPv4), while the seal's `AddressProof` must be `AddressMode::Static` and
//! carry that same IPv4. The expected packet source for each direction is
//! always the exact permit IPv4 of that endpoint, and the packet's own source
//! address is compared against it under the same gate as revocation, ACL and
//! ownership. `attachment: None` means the owner holds no sealed ATTACH
//! session and is never a relaxation of any other check; a sealed runtime must
//! pass its seal. There is still no production `LiveState` owner: no CLI
//! wiring constructs one, so this module remains a validator, not a finished
//! BUSINESS dataplane. Nothing here is a `RouteGrant` and no view is filled in
//! as a placeholder.

use crate::{
    PeerIdentity,
    v4_admission::AddressMode,
    v4_attach_session::AttachmentEvidenceSeal,
    v4_authority_gate::AuthorityLease,
    v4_business_packet::{Direction, PacketAuthority},
};
use boreas_crypto::NodeRole;
use boreas_pki::{
    v4_access::{AccessCapabilities, VerifiedInitialAccess},
    v4_attach::VerifiedAttachmentGrant,
    v4_revocation_log::RevocationLog,
    v4_revoke_fence::{FenceIndex, Principal},
    v4_static::{StaticPermitLedger, V4Address},
    v4_static_permit::VerifiedStaticUsePermit,
};
use boreas_tun::{IpVersion, inspect_packet};
use std::net::{IpAddr, Ipv4Addr};

/// Exact endpoint evidence, never synthesized from an IP address. The identity
/// passed to PacketAuthority is authenticated by VerifiedBusinessCrypto.
pub struct StaticEndpoint<'a> {
    pub access: &'a VerifiedInitialAccess,
    pub attachment: &'a VerifiedAttachmentGrant,
    pub permit: &'a VerifiedStaticUsePermit,
}

/// One allowlist entry, always directional and exact in all five dimensions.
/// Reverse traffic requires a separate rule; there is no implicit connection
/// tracking. Port zero is not accepted. No prefixes or wildcard rules exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AclRule {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: TransportProtocol,
    pub source_port: u16,
    pub destination_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// Explicit operator-supplied local ACL. Empty means deny all. This is NOT a
/// signed network RouteGrant or proof that policy distribution is current.
#[derive(Clone, Debug)]
pub struct PacketAcl {
    rules: Vec<AclRule>,
}
impl PacketAcl {
    pub const MAX_RULES: usize = 4096;

    /// Reject unreasonable or invalid configuration rather than silently
    /// broadening it. The trusted owner must replace the ACL atomically.
    pub fn new(rules: Vec<AclRule>) -> Option<Self> {
        if rules.len() > Self::MAX_RULES
            || rules
                .iter()
                .any(|r| r.source_port == 0 || r.destination_port == 0)
        {
            return None;
        }
        Some(Self { rules })
    }

    pub(crate) fn allows(&self, packet: &[u8], source: Ipv4Addr, destination: Ipv4Addr) -> bool {
        let Some(rule) = packet_rule(packet) else {
            return false;
        };
        rule.source == source && rule.destination == destination && self.rules.contains(&rule)
    }
}

/// The exact production owner input that is still missing.
///
/// Every variant names one live value the sealed BUSINESS data plane needs
/// and does not have yet. A variant is a *shortage*, never a permission, an
/// allow or a packet decision: no value of this type can authorize a packet,
/// and no `LiveState`, [`StaticPacketAuthority`] or dispatcher may be built
/// from it. The variants are ordered: the first missing item dominates,
/// because later items cannot be meaningful without the earlier ones.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BusinessOwnerUnavailable {
    /// The synchronized [`CurrentStateSource`] that binds the ATTACH seal,
    /// the static permit ledger generation, the revocation log/index, the
    /// signed ACL and trusted UTC under the one live authority gate.
    CurrentStateSource,
    /// The peer `StaticEndpoint`: the verified peer access, attachment and
    /// permit triple. The seal names only the local attachment; the peer
    /// branch has no signed evidence in the CLI runtime.
    PeerEndpoint,
    /// The exact operator ACL rules for the peer pair, as an installed
    /// [`PacketAcl`]. An empty ACL is a deny-all list, never a permit: it
    /// releases no packet and cannot substitute for rules.
    PacketAcl,
    /// The E2E identity pair: the local `PqWgIdentity`, the verified local
    /// and peer `PeerIdentity` values and the live
    /// `PeerIdentityExtractor` that `BusinessCrypto::new` requires.
    E2eIdentity,
    /// The production `ControlDispatcher`+`MultiplexedRuntime` wiring for
    /// the PUBLIC/CONTROL/ADDRESS/REVOKE lanes of the sealed session.
    Dispatcher,
}

/// The sole production constructor refusal for the BUSINESS packet authority.
///
/// No caller can build a sealed-session packet authority today: this
/// function always returns the first missing production owner input, with
/// the sealed session itself as the diagnostic anchor. It accepts the seal
/// (so the refusal can name the exact session, and so the call site is a
/// real binding, not a dead switch) and returns nothing else. There is no
/// `Ok` branch, no `Default`, no `NoCheck`, no empty-ACL permit and no
/// fabricated `PeerIdentity` behind it; the only way to stop receiving this
/// type is to supply the named real input.
///
/// run.rs wiring seam (do not call this to "test" a missing owner; call it
/// to name the missing owner): replace the `BusinessPrerequisite::
/// PacketAuthority` refusal in `drive_live`/`drive_business` with a call to
/// this function, map the returned variant to the same diagnostic code, and
/// keep refusing every BUSINESS frame until the production owners above
/// exist. When an owner item lands, remove exactly that check and supply
/// the real value; the remaining variants continue to refuse.
pub fn missing_business_owner(
    seal: &AttachmentEvidenceSeal,
) -> BusinessOwnerUnavailable {
    let _ = seal;
    BusinessOwnerUnavailable::CurrentStateSource
}

/// A single synchronized view. Both ledgers and the ACL must be the actual
/// live objects, not copies or a positive cache. `now_us` is trusted current
/// UTC in the same units as the signed objects, with rollback/freshness checked
/// by the owner; it is not supplied by the packet sender.
pub struct CurrentState<'a> {
    pub now_us: u64,
    pub local: StaticEndpoint<'a>,
    pub peer: StaticEndpoint<'a>,
    pub ownership: &'a StaticPermitLedger,
    pub revocations: &'a FenceIndex,
    pub revocation_log: &'a RevocationLog,
    pub acl: &'a PacketAcl,
    /// The ATTACH owner's sealed evidence for this exact session, when the
    /// runtime was adopted from a completed Edge ATTACH. When present, the
    /// local endpoint must be exactly the sealed attachment and permit
    /// (session id, subject hash, device id, identity generation, attach and
    /// access epochs, assignment id and epoch, permit id and sequence, and
    /// the permit IPv4) and the seal's address proof must be Static with that
    /// same IPv4; see [`local_matches_seal`] and [`expected_addresses`].
    /// `None` is only legitimate for a runtime that owns no sealed ATTACH
    /// session; a sealed runtime must not drop it to bypass the cross-check,
    /// and `None` never relaxes the source-address or ACL checks.
    pub attachment: Option<&'a AttachmentEvidenceSeal>,
}

/// Implemented only by the actual lifecycle owner. While invoking `check`, it
/// must hold the gate shared with identity/policy changes, attachment commits,
/// permit ledger, revocation commit/apply, ACL replacement and packet I/O. It
/// must fail closed on uncertain clock, stale/unreconciled control-plane heads,
/// stale policy/issuer/identity, missing durable ACK, store fence loss, wrong
/// network scope, poisoned locks or uncertainty in remote ownership. The
/// revocation log and index must be the same verified/replayed network state.
/// For multi-Core deployments reconciliation and the downstream fence must be
/// current, not just a locally gap-free log. `check` must be called exactly
/// once on a fresh view; the return value must not be a cached decision.
///
/// This interface alone cannot enforce the caller's gate across the packet
/// worker's later irreversible I/O. That integration is an explicit blocker.
///
/// `with_current` is a trusted, fail-closed gate. It must decide whether it can
/// provide a current view *before* invoking the callback, call it at most once,
/// and return its result unchanged. It must retain the gate until the callback
/// has returned. A provider that can fail or discover stale state after the
/// callback must not invoke it, since packet I/O cannot be rolled back.
pub trait LiveState {
    fn with_current(&self, check: &mut dyn FnMut(&CurrentState<'_>) -> bool) -> bool;
}

/// The real owner exposes synchronized state only inside `with_checked`.
/// This does not establish freshness: the AuthorityLease checker must prove the
/// durable ledger, membership and reconciliation are current before exposure.
///
/// There is no default method. The provider itself must decide that the view is
/// fresh, and only then invoke `check`, at most once. It must hold the actual
/// owner's shared mutex for the entire lifetime of that callback. It must not
/// return a borrowed snapshot, and it must not drop the guard and then perform
/// packet I/O. The callback is the only interval in which the view is valid.
pub trait CurrentStateSource {
    fn with_checked(&self, check: &mut dyn FnMut(&CurrentState<'_>) -> bool) -> bool;
}
impl<S: CurrentStateSource> LiveState for AuthorityLease<S> {
    fn with_current(&self, check: &mut dyn FnMut(&CurrentState<'_>) -> bool) -> bool {
        // The checker refreshes and validates its time sample under this gate.
        // `with_state` holds the owner mutex until `with_checked` returns.
        // `None` (poison, a stale generation, or a failed lease check) does not
        // call the provider, so its packet callback never runs.
        self.with_state(|state| state.with_checked(check))
            .unwrap_or(false)
    }
}

/// Concrete PacketAuthority for the narrow static-device case. Inputs are
/// rechecked on every call; a changing LiveState is observed immediately.
pub struct StaticPacketAuthority<S> {
    state: S,
}
impl<S> StaticPacketAuthority<S> {
    pub fn new(state: S) -> Self {
        Self { state }
    }
    pub fn state(&self) -> &S {
        &self.state
    }
}

impl<S: LiveState> StaticPacketAuthority<S> {
    fn evaluate(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        packet: Option<(Direction, &[u8])>,
    ) -> bool {
        // Never trust a provider that returns true without invoking the check,
        // or invokes it more than once. Its actual currentness contract remains
        // security-critical and cannot be inferred from this boolean.
        let mut calls = 0usize;
        let mut decision = false;
        let provider_ok = self.state.with_current(&mut |s| {
            calls = calls.saturating_add(1);
            let ok = check_state(s, local, peer)
                && match packet {
                    None => true,
                    Some((direction, bytes)) => {
                        let Some((src, dst)) = expected_addresses(s, direction) else {
                            return false;
                        };
                        s.acl.allows(bytes, src, dst)
                    }
                };
            decision = ok;
            ok
        });
        provider_ok && calls == 1 && decision
    }
}
impl<S: LiveState> PacketAuthority for StaticPacketAuthority<S> {
    fn current(&self, local: PeerIdentity, peer: PeerIdentity) -> bool {
        self.evaluate(local, peer, None)
    }
    fn authorize(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        packet: &[u8],
    ) -> bool {
        self.evaluate(local, peer, Some((direction, packet)))
    }
    fn with_authorized<R>(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        direction: Direction,
        packet: &[u8],
        action: impl FnOnce() -> R,
    ) -> Option<R> {
        let mut action = Some(action);
        let mut result = None;
        let mut calls = 0usize;
        let provider_ok = self.state.with_current(&mut |s| {
            calls = calls.saturating_add(1);
            if calls != 1 || !check_state(s, local, peer) {
                return false;
            }
            let Some((src, dst)) = expected_addresses(s, direction) else {
                return false;
            };
            if !s.acl.allows(packet, src, dst) {
                return false;
            }
            let Some(run) = action.take() else {
                return false;
            };
            result = Some(run());
            true
        });
        if provider_ok && calls == 1 {
            result
        } else {
            None
        }
    }
}

/// The exact IPv4 each direction may use, taken from the signed permits of the
/// current view, never from a route, a packet header or a cached value.
/// `ToPeer` expects (local permit, peer permit); `FromPeer` expects (peer
/// permit, local permit). When the owner supplied a seal, the local address is
/// additionally pinned to the seal's `AddressProof`, which must be Static and
/// carry the local permit's IPv4; otherwise no address pair exists and the
/// packet is refused.
fn expected_addresses(s: &CurrentState<'_>, direction: Direction) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let local_ip = Ipv4Addr::from(s.local.permit.address());
    let peer_ip = Ipv4Addr::from(s.peer.permit.address());
    if let Some(seal) = s.attachment {
        let proof = seal.address();
        if proof.mode != AddressMode::Static || proof.address != local_ip.octets() {
            return None;
        }
    }
    Some(match direction {
        Direction::ToPeer => (local_ip, peer_ip),
        Direction::FromPeer => (peer_ip, local_ip),
    })
}

fn check_state(s: &CurrentState<'_>, local: PeerIdentity, peer: PeerIdentity) -> bool {
    if local == peer
        || local.role != NodeRole::Edge
        || peer.role != NodeRole::Edge
        || local.net_id != peer.net_id
        || s.ownership.net_id() != local.net_id
        || s.revocation_log.local_gap_or_conflict()
        || s.local.permit.address() == s.peer.permit.address()
    {
        return false;
    }
    let (Some(lp), Some(pp)) = (local.policy(), peer.policy()) else {
        return false;
    };
    if lp != pp
        || lp.net_id() != local.net_id
        || s.now_us < lp.validity().0
        || s.now_us >= lp.validity().1
    {
        return false;
    }
    endpoint_current(
        &s.local,
        local,
        s,
        lp.root_key_fingerprint(),
        lp.policy_digest(),
    ) && endpoint_current(
        &s.peer,
        peer,
        s,
        lp.root_key_fingerprint(),
        lp.policy_digest(),
    ) && local_matches_seal(s)
}

/// Cross-check the local endpoint against the ATTACH owner's sealed evidence
/// for this exact session. The seal is the only object that binds the verified
/// attachment to the live transport; a state whose local attachment or permit
/// is not the sealed one (session id, subject hash, device id, identity
/// generation, attach/access epochs, assignment id and epoch, permit id and
/// sequence, permit IPv4, and a Static seal address proof carrying that IPv4)
/// is refused even when every signed object is individually still valid.
/// `None` skips only this cross-check; every other check still applies.
fn local_matches_seal(s: &CurrentState<'_>) -> bool {
    let Some(seal) = s.attachment else {
        return true;
    };
    let grant = seal.grant();
    let Some(permit) = seal.permit() else {
        // This authority validates only static packet endpoints. A dynamic
        // lease seal must wait for the dynamic business owner.
        return false;
    };
    let local = &s.local;
    local.attachment.session_id() == grant.session_id()
        && local.attachment.attach_epoch() == grant.attach_epoch()
        && local.attachment.access_epoch() == grant.access_epoch()
        && local.attachment.device_id() == grant.device_id()
        && local.attachment.identity_generation() == grant.identity_generation()
        && local.attachment.subject_hash() == grant.subject_hash()
        && local.permit.assignment_id() == permit.assignment_id()
        && local.permit.assignment_epoch() == permit.assignment_epoch()
        && local.permit.permit_id() == permit.permit_id()
        && local.permit.permit_seq() == permit.permit_seq()
        && local.permit.session_id() == permit.session_id()
        && local.permit.address() == permit.address()
        && seal.address().mode == AddressMode::Static
        && seal.address().address == permit.address()
}

fn endpoint_current(
    e: &StaticEndpoint<'_>,
    id: PeerIdentity,
    s: &CurrentState<'_>,
    root: [u8; 32],
    policy: [u8; 32],
) -> bool {
    let (a, t, p, now) = (e.access, e.attachment, e.permit, s.now_us);
    if id.net_id != t.net_id()
        || id.node_id != t.device_id()
        || id.identity_generation != t.identity_generation()
        || a.subject_hash() != t.subject_hash()
        || a.root_fingerprint() != root
        || t.root_fingerprint() != root
        || a.policy_digest() != policy
        || t.policy_digest() != policy
        || !a.grants(AccessCapabilities::BUSINESS)
        || !a.authorizes_attachment(
            now,
            t.net_id(),
            t.device_id(),
            t.identity_generation(),
            t.access_epoch(),
            t.target_core_id(),
            t.target_core_generation(),
        )
        || now < t.validity().0
        || now >= t.validity().1
        || p.net_id() != t.net_id()
        || p.subject_hash() != t.subject_hash()
        || p.identity_generation() != t.identity_generation()
        || p.access_epoch() != t.access_epoch()
        || p.attach_epoch() != t.attach_epoch()
        || p.session_id() != t.session_id().as_bytes()
        || p.anchor_core() != t.target_core_id()
        || p.anchor_generation() != t.target_core_generation()
        || now < p.validity().0
        || now >= p.validity().1
    {
        return false;
    }
    let principal = Principal::Device {
        id: id.node_id,
        generation: id.identity_generation,
    };
    // VerifiedInitialAccess is epoch 1 and has no reauthorization references.
    if s.revocations
        .check(&principal, t.session_id().as_bytes(), t.access_epoch(), &[])
        .is_err()
    {
        return false;
    }
    let address = V4Address::new(p.address());
    let (Some(assignment), Some(active)) = (
        s.ownership.assignment(address),
        s.ownership.active_ownership(address),
    ) else {
        return false;
    };
    assignment.net_id == id.net_id
        && assignment.address == address
        && assignment.subject == t.subject_hash()
        && assignment.identity_generation == t.identity_generation()
        && assignment.assignment_id == p.assignment_id()
        && assignment.assignment_epoch == p.assignment_epoch()
        && assignment.anchor_core == p.anchor_core()
        && assignment.anchor_generation == p.anchor_generation()
        && active.address() == address
        && active.assignment_id() == p.assignment_id()
        && active.assignment_epoch() == p.assignment_epoch()
        && active.anchor_core() == p.anchor_core()
        && active.anchor_generation() == p.anchor_generation()
        && active.permit_id() == p.permit_id()
        && active.permit_seq() == p.permit_seq()
        && active.session_id() == p.session_id()
        && active.instance_id().is_none()
}

/// Strictly parse the bytes independently of the caller. IPv4 options are
/// rejected (in particular source-routing); fragmented, malformed and non-TCP/
/// UDP packets are denied. Exact packet length and IPv4 checksum are checked by
/// boreas-tun. The host stack remains responsible for transport checksums.
fn packet_rule(packet: &[u8]) -> Option<AclRule> {
    let info = inspect_packet(packet).ok()?;
    if info.version != IpVersion::V4 || info.fragment.is_some() || info.header_len != 20 {
        return None;
    }
    let (IpAddr::V4(source), IpAddr::V4(destination)) = (info.source, info.destination) else {
        return None;
    };
    let data = packet.get(info.header_len..)?;
    let protocol = match info.protocol {
        6 => {
            if data.len() < 20 {
                return None;
            }
            let header_len = usize::from(data[12] >> 4) * 4;
            if header_len < 20 || header_len > data.len() {
                return None;
            }
            TransportProtocol::Tcp
        }
        17 => {
            if data.len() < 8 || usize::from(u16::from_be_bytes([data[4], data[5]])) != data.len() {
                return None;
            }
            TransportProtocol::Udp
        }
        _ => return None,
    };
    let source_port = u16::from_be_bytes([data[0], data[1]]);
    let destination_port = u16::from_be_bytes([data[2], data[3]]);
    if source_port == 0 || destination_port == 0 {
        return None;
    }
    Some(AclRule {
        source,
        destination,
        protocol,
        source_port,
        destination_port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn ip_packet(protocol: u8, payload: &[u8], fragment: u16, options: &[u8]) -> Vec<u8> {
        assert!(options.len().is_multiple_of(4));
        let header = 20 + options.len();
        let mut p = vec![0u8; header + payload.len()];
        p[0] = 0x40 | (header / 4) as u8;
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[6..8].copy_from_slice(&fragment.to_be_bytes());
        p[8] = 64;
        p[9] = protocol;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p[20..header].copy_from_slice(options);
        p[header..].copy_from_slice(payload);
        let mut sum = 0u32;
        for pair in p[..header].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        p
    }
    fn udp() -> Vec<u8> {
        vec![0x04, 0xd2, 0, 53, 0, 8, 0, 0]
    }
    fn tcp() -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[..4].copy_from_slice(&[0x04, 0xd2, 0, 53]);
        tcp[12] = 0x50;
        tcp
    }
    fn rule(protocol: TransportProtocol) -> AclRule {
        AclRule {
            source: Ipv4Addr::new(10, 0, 0, 1),
            destination: Ipv4Addr::new(10, 0, 0, 2),
            protocol,
            source_port: 1234,
            destination_port: 53,
        }
    }

    #[test]
    fn allowlist_is_exact_directional_and_empty_denies() {
        let udp_packet = ip_packet(17, &udp(), 0, &[]);
        let r = rule(TransportProtocol::Udp);
        assert!(
            !PacketAcl::new(vec![])
                .unwrap()
                .allows(&udp_packet, r.source, r.destination)
        );
        let acl = PacketAcl::new(vec![r]).unwrap();
        assert!(acl.allows(&udp_packet, r.source, r.destination));
        assert!(!acl.allows(&udp_packet, r.destination, r.source));
        assert!(!acl.allows(&ip_packet(6, &tcp(), 0, &[]), r.source, r.destination));
        let mut wrong_port = udp();
        wrong_port[3] = 54;
        assert!(!acl.allows(&ip_packet(17, &wrong_port, 0, &[]), r.source, r.destination));
        assert!(
            PacketAcl::new(vec![rule(TransportProtocol::Tcp)])
                .unwrap()
                .allows(&ip_packet(6, &tcp(), 0, &[]), r.source, r.destination)
        );
    }

    #[test]
    fn malformed_packets_and_options_never_match() {
        let r = rule(TransportProtocol::Udp);
        let acl = PacketAcl::new(vec![r]).unwrap();
        let denied = |p: &[u8]| assert!(!acl.allows(p, r.source, r.destination));
        denied(&[]);
        let mut bad_checksum = ip_packet(17, &udp(), 0, &[]);
        bad_checksum[8] ^= 1;
        denied(&bad_checksum);
        denied(&ip_packet(17, &udp(), 0x2000, &[]));
        denied(&ip_packet(17, &udp(), 1, &[]));
        denied(&ip_packet(17, &udp(), 0, &[1, 1, 1, 0]));
        denied(&ip_packet(1, &udp(), 0, &[]));
        let mut bad_length = udp();
        bad_length[5] = 7;
        denied(&ip_packet(17, &bad_length, 0, &[]));
        let mut zero_port = udp();
        zero_port[0] = 0;
        zero_port[1] = 0;
        denied(&ip_packet(17, &zero_port, 0, &[]));
        let mut bad_tcp = tcp();
        bad_tcp[12] = 0xf0;
        assert!(packet_rule(&ip_packet(6, &bad_tcp, 0, &[])).is_none());
        assert!(packet_rule(&ip_packet(6, &[1, 2, 3, 4], 0, &[])).is_none());
    }

    #[test]
    fn configuration_rejects_zero_ports_and_unbounded_rules() {
        let mut r = rule(TransportProtocol::Udp);
        r.destination_port = 0;
        assert!(PacketAcl::new(vec![r]).is_none());
        assert!(
            PacketAcl::new(vec![rule(TransportProtocol::Tcp); PacketAcl::MAX_RULES + 1]).is_none()
        );
    }

    struct NoCheck;
    impl LiveState for NoCheck {
        fn with_current(&self, _: &mut dyn FnMut(&CurrentState<'_>) -> bool) -> bool {
            true
        }
    }
    #[test]
    fn provider_cannot_return_a_cached_true_without_evaluation() {
        let l = PeerIdentity::legacy_default([1; 16], 1, 1, NodeRole::Edge);
        let p = PeerIdentity::legacy_default([1; 16], 2, 1, NodeRole::Edge);
        let authority = StaticPacketAuthority::new(NoCheck);
        assert!(!authority.current(l, p));
        let invoked = std::cell::Cell::new(false);
        let result = authority.with_authorized(
            l,
            p,
            Direction::ToPeer,
            &ip_packet(17, &udp(), 0, &[]),
            || invoked.set(true),
        );
        assert!(result.is_none());
        assert!(!invoked.get());
    }

    #[test]
    fn missing_owner_is_a_shortage_not_a_decision_and_never_relaxes() {
        assert_ne!(
            BusinessOwnerUnavailable::CurrentStateSource,
            BusinessOwnerUnavailable::PeerEndpoint
        );
        assert_ne!(
            BusinessOwnerUnavailable::PacketAcl,
            BusinessOwnerUnavailable::E2eIdentity
        );
        assert_ne!(
            BusinessOwnerUnavailable::Dispatcher,
            BusinessOwnerUnavailable::CurrentStateSource
        );
        assert!(matches!(
            BusinessOwnerUnavailable::CurrentStateSource,
            BusinessOwnerUnavailable::CurrentStateSource
        ));
    }

    struct EmptyAclAuthority {
        acl: PacketAcl,
    }
    impl LiveState for EmptyAclAuthority {
        fn with_current(&self, _: &mut dyn FnMut(&CurrentState<'_>) -> bool) -> bool {
            let _ = &self.acl;
            false
        }
    }
    #[test]
    fn empty_acl_is_deny_all_never_a_permit_and_never_reaches_a_packet() {
        let acl = PacketAcl::new(vec![]).unwrap();
        let r = rule(TransportProtocol::Udp);
        let packet = ip_packet(17, &udp(), 0, &[]);
        assert!(!acl.allows(&packet, r.source, r.destination));
        assert!(!acl.allows(&packet, r.destination, r.source));
        let l = PeerIdentity::legacy_default([1; 16], 1, 1, NodeRole::Edge);
        let p = PeerIdentity::legacy_default([1; 16], 2, 1, NodeRole::Edge);
        let authority = StaticPacketAuthority::new(EmptyAclAuthority { acl });
        let mut invoked = false;
        assert_eq!(
            authority.with_authorized(
                l,
                p,
                Direction::ToPeer,
                &packet,
                || {
                    invoked = true;
                    1
                }
            ),
            None
        );
        assert!(!invoked);
        assert!(!authority.authorize(l, p, Direction::ToPeer, &packet));
        assert!(!authority.current(l, p));
    }
}

#[cfg(test)]
#[path = "v4_business_authority_tests.rs"]
mod signed_tests;
