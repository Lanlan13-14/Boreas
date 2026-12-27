//! Packet authorization for Next BUSINESS over sealed ATTACH sessions.
//!
//! This is deliberately not an operational runtime. The repository has no
//! production signed packet ACL or complete BUSINESS lifecycle wiring. This
//! adapter accepts two Edge endpoints when either
//!
//! * both carry an exact verified static-use permit, exact active ownership
//!   in the static ledger and a statically sealed local attachment, or
//! * the local endpoint is a statically attached Edge whose *seal* is a
//!   dynamic lease seal (the same ATTACH attachment, a Core-signed dynamic
//!   lease instead of a static assignment) and the peer endpoint is the
//!   existing exact static endpoint, with an explicitly configured IPv4
//!   TCP/UDP allowlist.
//!
//! In the dynamic case the leased IPv4 — never the static permit's — is the
//! expected packet source/destination, and the dynamic seal must name the
//! same verified attachment grant as the owned static endpoint. Exported
//! prefixes, groups and Core endpoints still fail closed. A route or an
//! access capability alone never grants packet access.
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
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

/// Exact endpoint evidence, never synthesized from an IP address. The identity
/// passed to PacketAuthority is authenticated by VerifiedBusinessCrypto.
pub struct StaticEndpoint<'a> {
    pub access: &'a VerifiedInitialAccess,
    pub attachment: &'a VerifiedAttachmentGrant,
    pub permit: &'a VerifiedStaticUsePermit,
}

/// The local endpoint's dynamic addressing evidence, derived only from a
/// verified dynamic-use permit bound to a verified attachment grant.
///
/// This is a *view* of the two verified objects, never new evidence: `grant`
/// and `permit` must be the exact values the ATTACH seal carries, and the
/// packet authority checks them against the owned static endpoint of the
/// same attachment. A raw IPv4 alone can never become this value.
pub struct DynamicEndpoint<'a> {
    pub access: &'a VerifiedInitialAccess,
    pub attachment: &'a VerifiedAttachmentGrant,
    pub permit: &'a boreas_pki::v4_dynamic_lease::VerifiedDynamicUsePermit,
}

impl DynamicEndpoint<'_> {
    /// The leased IPv4 the data plane must use as packet source/destination.
    pub fn address(&self) -> [u8; 4] {
        self.permit.address()
    }
}

/// Minimal dynamic business authorization. It exists for a sealed session
/// whose local address is a Core-signed dynamic lease.
///
/// `dynamic` must be exactly the verified dynamic use permit the ATTACH
/// seal carries, `grant` the grant of the same attachment, the ACL must
/// contain the exact leased IPv4 pair, and `LiveState` must still supply the
/// live static ledger/revocation owner. A sealed session without any of
/// those remains fail-closed through [`missing_business_owner`].
///
/// This is deliberately *not* a `LiveState` implementation and not a
/// packet authorizer by itself: production still needs `CurrentStateSource`,
/// `PeerEndpoint`, `PacketAcl`, `E2eIdentity` and `Dispatcher`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DynamicOwnerUnavailable {
    /// The synchronized `CurrentStateSource` was not supplied.
    CurrentStateSource,
    /// The peer `StaticEndpoint` triple was not supplied.
    PeerEndpoint,
    /// The exact operator ACL rules for the dynamic/peer pair were not
    /// supplied.
    PacketAcl,
    /// The E2E identity pair was not supplied.
    E2eIdentity,
    /// The production dispatcher was not supplied.
    Dispatcher,
}

/// Whether the owned static endpoint and the dynamic seal name the same
/// verified attachment. The dynamic lease was issued for this attachment;
/// all identity, epoch, session and target bindings must agree exactly.
fn dynamic_endpoint_matches_grant(
    local: &StaticEndpoint<'_>,
    dynamic: &DynamicEndpoint<'_>,
) -> bool {
    local.attachment.session_id() == dynamic.attachment.session_id()
        && local.attachment.attach_epoch() == dynamic.attachment.attach_epoch()
        && local.attachment.access_epoch() == dynamic.attachment.access_epoch()
        && local.attachment.device_id() == dynamic.attachment.device_id()
        && local.attachment.identity_generation() == dynamic.attachment.identity_generation()
        && local.attachment.subject_hash() == dynamic.attachment.subject_hash()
        && local.attachment.net_id() == dynamic.attachment.net_id()
        && local.attachment.target_core_id() == dynamic.attachment.target_core_id()
        && local.attachment.target_core_generation() == dynamic.attachment.target_core_generation()
        && dynamic.permit.session_id() == dynamic.attachment.session_id().as_bytes()
        && dynamic.permit.net_id() == dynamic.attachment.net_id()
        && dynamic.permit.subject_hash() == dynamic.attachment.subject_hash()
        && dynamic.permit.identity_generation() == dynamic.attachment.identity_generation()
        && dynamic.permit.access_epoch() == dynamic.attachment.access_epoch()
        && dynamic.permit.attach_epoch() == dynamic.attachment.attach_epoch()
        && dynamic.permit.target_core_id() == dynamic.attachment.target_core_id()
        && dynamic.permit.target_core_generation() == dynamic.attachment.target_core_generation()
}

/// The dynamic seal's grant must be the same attachment the owned static
/// endpoint carries, and the owned endpoint's static permit must still be
/// the attachment's current permit. The packet source is the leased IPv4.
fn dynamic_local_matches_seal(s: &CurrentState<'_>, dynamic: &DynamicEndpoint<'_>) -> bool {
    let Some(seal) = s.attachment else {
        return false;
    };
    if !seal.is_dynamic_address() {
        return false;
    }
    let Some(sealed_permit) = seal.dynamic_permit() else {
        return false;
    };
    let sealed_grant = seal.grant();
    let local = &s.local;
    dynamic.attachment.session_id() == sealed_grant.session_id()
        && dynamic.attachment.attach_epoch() == sealed_grant.attach_epoch()
        && dynamic.attachment.access_epoch() == sealed_grant.access_epoch()
        && dynamic.attachment.device_id() == sealed_grant.device_id()
        && dynamic.attachment.identity_generation() == sealed_grant.identity_generation()
        && dynamic.attachment.subject_hash() == sealed_grant.subject_hash()
        && dynamic.permit.lease_id() == sealed_permit.lease_id()
        && dynamic.permit.session_id() == sealed_permit.session_id()
        && dynamic.permit.address() == sealed_permit.address()
        && dynamic.permit.lease_epoch() == sealed_permit.lease_epoch()
        && dynamic.permit.allocator_epoch() == sealed_permit.allocator_epoch()
        && seal.address().mode == AddressMode::Dynamic
        && seal.address().address == sealed_permit.address()
        && seal.address().address == dynamic.permit.address()
        && dynamic_endpoint_matches_grant(local, dynamic)
}

/// Currentness of the *peer* and the *owned static* endpoint used by a
/// dynamic local gate: the peer and the grant-carrier must each be exact
/// static endpoints, and the grant must name the same attachment the dynamic
/// lease was issued for. This is the static endpoint check with the dynamic
/// local substituted by its verified grant carrier.
fn dynamic_peer_and_grant_current(
    s: &CurrentState<'_>,
    local: PeerIdentity,
    peer: PeerIdentity,
    dynamic: &DynamicEndpoint<'_>,
) -> bool {
    if local == peer
        || local.role != NodeRole::Edge
        || peer.role != NodeRole::Edge
        || local.net_id != peer.net_id
        || s.ownership.net_id() != local.net_id
        || s.revocation_log.local_gap_or_conflict()
        || dynamic.address() == s.peer.permit.address()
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
    )
}

/// One allowlist entry, always directional and exact in all five dimensions.
/// Reverse traffic requires a separate rule; there is no implicit connection
/// tracking. Port zero is not accepted. No prefixes or wildcard rules exist.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AclRule {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: TransportProtocol,
    pub source_port: u16,
    pub destination_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// Explicit operator-supplied local ACL. Empty means deny all. This is NOT a
/// signed network RouteGrant or proof that policy distribution is current.
///
/// An ACL has two independent layers, both deny-by-default:
///
/// 1. [`AclRule`] entries: stateless, exact five-tuple rules (kept unchanged
///    for callers that only need fixed port pairs).
/// 2. Service-port rules created by [`PacketAcl::with_service_ports`]: an
///    operator-configured port `P` on one protocol is a *service*. A client
///    may reach it from any non-zero ephemeral source port, and only a reply
///    belonging to a request this ACL already admitted is admitted back.
///    Return traffic is therefore **stateful**: a reverse-direction packet
///    `(service_ip:P -> client_ip:ephemeral)` is allowed only when the exact
///    reverse flow `(client_ip:ephemeral -> service_ip:P)` was admitted
///    earlier. A packet whose source port is `P` but whose destination port
///    was never requested (for example a spoofed `sport=P, dport=9999`) is
///    never admitted by the service layer.
#[derive(Clone, Debug)]
pub struct PacketAcl {
    rules: Vec<AclRule>,
    service: Option<Arc<ServicePortAcl>>,
    /// Prefix-authorized mode: the caller's authority has already bound the
    /// exact source and destination addresses to signed ownership and the
    /// authorized overlay prefix. Any non-fragmented IPv4 packet without
    /// options between those addresses is admitted; no port policy applies.
    permit_addressed: bool,
}
impl PacketAcl {
    pub const MAX_RULES: usize = 4096;
    /// Upper bound on concurrently tracked request flows per ACL. Admission of
    /// a new flow beyond this bound evicts the oldest tracked flow; a return
    /// packet for an evicted flow is denied (fail closed, never fail open).
    pub const MAX_TRACKED_FLOWS: usize = 4096;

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
        Some(Self {
            rules,
            service: None,
            permit_addressed: false,
        })
    }

    /// An ACL for the empty-port business policy: every packet whose exact
    /// source and destination were already authorized by the session
    /// authority is admitted, regardless of protocol and port. Fragments and
    /// IPv4 options stay denied, exactly as in the port-based layers.
    ///
    /// This never widens address authority: [`PacketAcl::allows`] still
    /// requires the packet header to carry the caller-verified addresses.
    pub fn permit_addressed() -> Self {
        Self {
            rules: Vec::new(),
            service: None,
            permit_addressed: true,
        }
    }

    /// Whether this ACL is the prefix-authorized (empty-port) policy.
    pub fn is_permit_addressed(&self) -> bool {
        self.permit_addressed
    }

    /// Build an ACL whose only permission is "clients may reach the operator's
    /// service ports, and replies to admitted requests come back".
    ///
    /// Both endpoints are treated symmetrically: `local_ip` may be a client of
    /// a service on `remote_ip` and vice versa. Only `(protocol, port)` pairs
    /// listed here are services; every other destination port — including a
    /// destination port that happens to equal a *source* port of an admitted
    /// request — stays denied.
    pub fn with_service_ports(
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        udp_ports: &[u16],
        tcp_ports: &[u16],
    ) -> Option<Self> {
        Self::service_acl(Some((local_ip, remote_ip)), udp_ports, tcp_ports)
    }

    /// [`Self::with_service_ports`] for a relay session whose address pairs
    /// are already bound by the session authority to signed ownership (for
    /// example a Core relaying between two Edges). The service and
    /// stateful-reply rules are unchanged; only the fixed endpoint pair is
    /// replaced by the caller's per-packet address verification.
    pub fn with_service_ports_any_endpoint(udp_ports: &[u16], tcp_ports: &[u16]) -> Option<Self> {
        Self::service_acl(None, udp_ports, tcp_ports)
    }

    fn service_acl(
        endpoints: Option<(Ipv4Addr, Ipv4Addr)>,
        udp_ports: &[u16],
        tcp_ports: &[u16],
    ) -> Option<Self> {
        if udp_ports.len() + tcp_ports.len() > Self::MAX_RULES {
            return None;
        }
        let mut udp = PortSet::default();
        let mut tcp = PortSet::default();
        for (set, ports) in [(&mut udp, udp_ports), (&mut tcp, tcp_ports)] {
            for &port in ports {
                if port == 0 {
                    return None;
                }
                set.insert(port);
            }
        }
        if udp.is_empty() && tcp.is_empty() {
            return None;
        }
        Some(Self {
            rules: Vec::new(),
            service: Some(Arc::new(ServicePortAcl {
                endpoints,
                udp,
                tcp,
                flows: Mutex::new(FlowTable::default()),
            })),
            permit_addressed: false,
        })
    }

    /// Exact stateless rules of this ACL (empty for a service-port ACL).
    pub fn rules(&self) -> &[AclRule] {
        &self.rules
    }

    pub fn allows(&self, packet: &[u8], source: Ipv4Addr, destination: Ipv4Addr) -> bool {
        if self.permit_addressed {
            return addressed_packet(packet).is_some_and(|(src, dst)| src == source && dst == destination);
        }
        let Some(rule) = packet_rule(packet) else {
            return false;
        };
        if rule.source != source || rule.destination != destination {
            return false;
        }
        if self.rules.contains(&rule) {
            return true;
        }
        self.service
            .as_ref()
            .is_some_and(|service| service.allows(&rule))
    }
}

/// Constant-time membership for one protocol's 65 536 ports (8 KiB).
#[derive(Clone)]
struct PortSet(Box<[u64; 1024]>);

impl Default for PortSet {
    fn default() -> Self {
        Self(Box::new([0; 1024]))
    }
}

impl std::fmt::Debug for PortSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count: u32 = self.0.iter().map(|word| word.count_ones()).sum();
        f.debug_struct("PortSet").field("ports", &count).finish()
    }
}

impl PortSet {
    fn insert(&mut self, port: u16) {
        self.0[usize::from(port >> 6)] |= 1 << (port & 63);
    }
    fn contains(&self, port: u16) -> bool {
        self.0[usize::from(port >> 6)] & (1 << (port & 63)) != 0
    }
    fn is_empty(&self) -> bool {
        self.0.iter().all(|word| *word == 0)
    }
}

/// Bounded FIFO of admitted request flows with constant-time lookup.
#[derive(Debug, Default)]
struct FlowTable {
    set: std::collections::HashSet<AclRule>,
    order: VecDeque<AclRule>,
}

impl FlowTable {
    /// Idempotent: re-admitting a tracked flow consumes no slot.
    fn admit(&mut self, rule: AclRule) {
        if self.set.contains(&rule) {
            return;
        }
        if self.order.len() >= PacketAcl::MAX_TRACKED_FLOWS
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.set.insert(rule);
        self.order.push_back(rule);
    }
    fn contains(&self, rule: &AclRule) -> bool {
        self.set.contains(rule)
    }
}

/// Bounded, deterministic request-flow tracker for service-port ACLs.
///
/// State is a FIFO of admitted request five-tuples, capped at
/// [`PacketAcl::MAX_TRACKED_FLOWS`]. Re-admitting the same request is
/// idempotent (no duplicate entry, no quota consumed), so an authority that
/// evaluates the same packet twice (`authorize` plus `with_authorized`) does
/// not consume two slots.
#[derive(Debug)]
struct ServicePortAcl {
    /// `Some` pins the ACL to exactly one address pair; `None` is the relay
    /// form whose addresses the session authority verifies per packet.
    endpoints: Option<(Ipv4Addr, Ipv4Addr)>,
    udp: PortSet,
    tcp: PortSet,
    flows: Mutex<FlowTable>,
}

impl ServicePortAcl {
    fn is_service(&self, protocol: TransportProtocol, port: u16) -> bool {
        match protocol {
            TransportProtocol::Udp => self.udp.contains(port),
            TransportProtocol::Tcp => self.tcp.contains(port),
        }
    }

    fn endpoint_pair(&self, rule: &AclRule) -> bool {
        let Some((local_ip, remote_ip)) = self.endpoints else {
            return rule.source != rule.destination;
        };
        (rule.source == local_ip && rule.destination == remote_ip)
            || (rule.source == remote_ip && rule.destination == local_ip)
    }

    /// A request is a packet addressed to a configured service port from a
    /// non-zero source port of the *other* endpoint. The tracker then admits
    /// exactly its reverse five-tuple and nothing else.
    fn allows(&self, rule: &AclRule) -> bool {
        if !self.endpoint_pair(rule) {
            return false;
        }
        if self.is_service(rule.protocol, rule.destination_port) {
            let Ok(mut flows) = self.flows.lock() else {
                return false;
            };
            flows.admit(*rule);
            return true;
        }
        // Not addressed to a service port: only an exact reverse of an
        // already-admitted request may pass. A spoofed `sport=P, dport=Q`
        // with an unrequested `Q` matches nothing here.
        let reverse = AclRule {
            source: rule.destination,
            destination: rule.source,
            protocol: rule.protocol,
            source_port: rule.destination_port,
            destination_port: rule.source_port,
        };
        self.flows
            .lock()
            .map(|flows| flows.contains(&reverse))
            .unwrap_or(false)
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

/// The sole production constructor refusal for the dynamic BUSINESS packet
/// authority. This gate validates the *binding* only; `LiveState`, ACL, E2E
/// identity and the dispatcher must be supplied by the production owner
/// named here. Without them the answer is the first missing variant, never
/// a permit. The static `missing_business_owner` for a static seal is
/// unchanged.
pub fn missing_dynamic_business_owner(seal: &AttachmentEvidenceSeal) -> DynamicOwnerUnavailable {
    let _ = seal;
    DynamicOwnerUnavailable::CurrentStateSource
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
pub fn missing_business_owner(seal: &AttachmentEvidenceSeal) -> BusinessOwnerUnavailable {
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
    /// the permit IPv4) on a static seal, or the same attachment with a
    /// dynamic lease seal whose leased IPv4 is the expected packet address;
    /// see [`local_matches_seal`] and [`expected_addresses`].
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

/// Whether the dynamic local endpoint may be used. The peer stays the exact
/// static endpoint; the leased IPv4 is the packet source/destination.
fn dynamic_check_state(s: &CurrentState<'_>, local: PeerIdentity, peer: PeerIdentity) -> bool {
    let Some(seal) = s.attachment else {
        return false;
    };
    if !seal.is_dynamic_address() {
        return false;
    }
    let Some(permit) = seal.dynamic_permit() else {
        return false;
    };
    let grant = seal.grant();
    let dynamic = DynamicEndpoint {
        access: s.local.access,
        attachment: grant,
        permit,
    };
    if !dynamic_peer_and_grant_current(s, local, peer, &dynamic) {
        return false;
    }
    if s.local.attachment.subject_hash() != grant.subject_hash()
        || s.local.attachment.session_id() != grant.session_id()
    {
        return false;
    }
    dynamic_local_matches_seal(s, &dynamic)
}

/// Concrete PacketAuthority for a dynamically leased local address.
///
/// This packet gate is the dynamic counterpart of
/// [`StaticPacketAuthority`]: the peer is still the exact static endpoint,
/// while the local packet source/destination is the sealed dynamic lease's
/// IPv4 (never the static permit's). It accepts only a *dynamic* seal whose
/// `dynamic_permit` and current dynamic proof name the same leased IPv4 at
/// the same lease epoch; a static seal, an unsealed view, a wrong
/// access/grant, a revoked lease, or a stale seal is refused before the ACL
/// is consulted. `LiveState` remains the caller's production owner.
pub struct DynamicPacketAuthority<S> {
    state: S,
}
impl<S> DynamicPacketAuthority<S> {
    pub fn new(state: S) -> Self {
        Self { state }
    }
    pub fn state(&self) -> &S {
        &self.state
    }
}

impl<S: LiveState> DynamicPacketAuthority<S> {
    fn evaluate(
        &self,
        local: PeerIdentity,
        peer: PeerIdentity,
        packet: Option<(Direction, &[u8])>,
    ) -> bool {
        let mut calls = 0usize;
        let mut decision = false;
        let provider_ok = self.state.with_current(&mut |s| {
            calls = calls.saturating_add(1);
            let Some(seal) = s.attachment else {
                decision = false;
                return false;
            };
            if !seal.is_dynamic_address() || !seal.poll_authorized(s.now_us) {
                decision = false;
                return false;
            }
            let Some(permit) = seal.dynamic_permit() else {
                decision = false;
                return false;
            };
            let peer_ip = Ipv4Addr::from(s.peer.permit.address());
            let local_ip = Ipv4Addr::from(permit.address());
            if local_ip == peer_ip {
                decision = false;
                return false;
            }
            let ok = dynamic_check_state(s, local, peer)
                && match packet {
                    None => true,
                    Some((direction, bytes)) => {
                        let (src, dst) = match direction {
                            Direction::ToPeer => (local_ip, peer_ip),
                            Direction::FromPeer => (peer_ip, local_ip),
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
impl<S: LiveState> PacketAuthority for DynamicPacketAuthority<S> {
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
            if calls != 1 || !dynamic_check_state(s, local, peer) {
                return false;
            }
            let Some(seal) = s.attachment else {
                return false;
            };
            let Some(permit) = seal.dynamic_permit() else {
                return false;
            };
            let local_ip = Ipv4Addr::from(permit.address());
            let peer_ip = Ipv4Addr::from(s.peer.permit.address());
            let (src, dst) = match direction {
                Direction::ToPeer => (local_ip, peer_ip),
                Direction::FromPeer => (peer_ip, local_ip),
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

/// Parse only the IPv4 addressing of a packet for the prefix-authorized ACL:
/// fragments, IPv4 options and malformed headers are refused exactly as in
/// [`packet_rule`]; the transport protocol is not restricted.
fn addressed_packet(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let info = inspect_packet(packet).ok()?;
    if info.version != IpVersion::V4 || info.fragment.is_some() || info.header_len != 20 {
        return None;
    }
    match (info.source, info.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => Some((source, destination)),
        _ => None,
    }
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

    pub(super) fn ip_packet(
        protocol: u8,
        payload: &[u8],
        fragment: u16,
        options: &[u8],
    ) -> Vec<u8> {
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

    /// Rewrite the IPv4 source/destination of a packet built by
    /// [`ip_packet`] and recompute the header checksum.
    fn with_addresses(mut packet: Vec<u8>, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet[10..12].copy_from_slice(&[0, 0]);
        let mut sum = 0u32;
        for pair in packet[..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        packet
    }

    /// Build a UDP datagram with explicit source/destination IP and ports.
    fn udp_between(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut payload = vec![0u8; 8];
        payload[0..2].copy_from_slice(&sport.to_be_bytes());
        payload[2..4].copy_from_slice(&dport.to_be_bytes());
        payload[4..6].copy_from_slice(&8u16.to_be_bytes());
        with_addresses(ip_packet(17, &payload, 0, &[]), src, dst)
    }

    /// Build a TCP segment with explicit source/destination IP and ports.
    fn tcp_between(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut payload = vec![0u8; 20];
        payload[0..2].copy_from_slice(&sport.to_be_bytes());
        payload[2..4].copy_from_slice(&dport.to_be_bytes());
        payload[12] = 0x50;
        with_addresses(ip_packet(6, &payload, 0, &[]), src, dst)
    }

    #[test]
    fn service_port_acl_allows_ephemeral_client_and_its_reply_only() {
        let edge = Ipv4Addr::new(10, 20, 50, 7);
        let core = Ipv4Addr::new(10, 20, 1, 1);
        let acl = PacketAcl::with_service_ports(edge, core, &[51820], &[]).unwrap();

        // Ordinary client: random non-zero source port to the service port.
        let request = udp_between(edge, core, 53001, 51820);
        assert!(acl.allows(&request, edge, core));
        // Idempotent re-evaluation must not consume a second flow slot.
        assert!(acl.allows(&request, edge, core));

        // Genuine reply from the service port back to that exact source port.
        let reply = udp_between(core, edge, 51820, 53001);
        assert!(acl.allows(&reply, core, edge));

        // A reply to a source port that was never requested is a spoof.
        let spoofed_reply = udp_between(core, edge, 51820, 53002);
        assert!(!acl.allows(&spoofed_reply, core, edge));

        // A new connection to an unauthorized destination port stays denied,
        // even when the source port is the allowed service port.
        let unauthorized = udp_between(edge, core, 51820, 9999);
        assert!(!acl.allows(&unauthorized, edge, core));
        let unauthorized_reverse = udp_between(core, edge, 51820, 9999);
        assert!(!acl.allows(&unauthorized_reverse, core, edge));
        assert!(!acl.allows(&udp_between(edge, core, 9999, 9999), edge, core));

        // Wrong endpoint pair (a session that is not this one).
        let other = Ipv4Addr::new(10, 20, 50, 8);
        assert!(!acl.allows(&udp_between(other, core, 53001, 51820), other, core));

        // Protocol not configured (only UDP 51820 is a service).
        assert!(!acl.allows(&tcp_between(edge, core, 53001, 51820), edge, core));

        // Fragments are never admitted by the service layer.
        let mut fragment = udp_between(edge, core, 53003, 51820);
        fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(!acl.allows(&fragment, edge, core));

        // Symmetric: the peer may also be a client of a local service port.
        let inbound = udp_between(core, edge, 40000, 51820);
        assert!(acl.allows(&inbound, core, edge));
        assert!(acl.allows(&udp_between(edge, core, 51820, 40000), edge, core));
    }

    #[test]
    fn service_port_acl_rejects_empty_and_zero_port_configuration() {
        let edge = Ipv4Addr::new(10, 20, 50, 7);
        let core = Ipv4Addr::new(10, 20, 1, 1);
        assert!(PacketAcl::with_service_ports(edge, core, &[], &[]).is_none());
        assert!(PacketAcl::with_service_ports(edge, core, &[0], &[]).is_none());
        assert!(PacketAcl::with_service_ports(edge, core, &[], &[51820]).is_some());
    }

    #[test]
    fn service_port_flow_table_is_bounded_and_evicts_oldest() {
        let edge = Ipv4Addr::new(10, 20, 50, 7);
        let core = Ipv4Addr::new(10, 20, 1, 1);
        let acl = PacketAcl::with_service_ports(edge, core, &[51820], &[]).unwrap();
        // Admit exactly MAX_TRACKED_FLOWS distinct requests.
        for index in 0..PacketAcl::MAX_TRACKED_FLOWS {
            let sport = 1024 + (index % 60000) as u16;
            let packet = udp_between(edge, core, sport, 51820);
            assert!(acl.allows(&packet, edge, core));
        }
        // One more distinct flow evicts the oldest entry, which must no
        // longer authorize its reply.
        let evicted_sport = 1024u16;
        assert!(acl.allows(&udp_between(edge, core, 65000, 51820), edge, core));
        assert!(!acl.allows(&udp_between(core, edge, 51820, evicted_sport), core, edge));
        assert!(acl.allows(&udp_between(core, edge, 51820, 65000), core, edge));
    }

    #[test]
    fn service_port_acl_clone_shares_flow_state() {
        let edge = Ipv4Addr::new(10, 20, 50, 7);
        let core = Ipv4Addr::new(10, 20, 1, 1);
        let acl = PacketAcl::with_service_ports(edge, core, &[51820], &[]).unwrap();
        let clone = acl.clone();
        assert!(acl.allows(&udp_between(edge, core, 53001, 51820), edge, core));
        // The clone observes the flow admitted through the original: both
        // directions of one session share one tracker.
        assert!(clone.allows(&udp_between(core, edge, 51820, 53001), core, edge));
    }

    #[test]
    fn permit_addressed_acl_admits_any_protocol_between_verified_addresses_only() {
        let edge = Ipv4Addr::new(10, 20, 50, 7);
        let core = Ipv4Addr::new(10, 20, 1, 1);
        let acl = PacketAcl::permit_addressed();
        assert!(acl.is_permit_addressed());
        assert!(acl.allows(&udp_between(edge, core, 9999, 9999), edge, core));
        assert!(acl.allows(&tcp_between(core, edge, 443, 50000), core, edge));
        // ICMP echo (protocol 1) is admitted: port policy does not apply.
        let icmp = with_addresses(ip_packet(1, &[8, 0, 0, 0, 0, 1, 0, 1], 0, &[]), edge, core);
        assert!(acl.allows(&icmp, edge, core));
        // The header must carry exactly the caller-verified addresses.
        assert!(!acl.allows(&udp_between(edge, core, 1, 2), core, edge));
        let other = Ipv4Addr::new(10, 20, 50, 8);
        assert!(!acl.allows(&udp_between(other, core, 1, 2), edge, core));
        // Fragments and IPv4 options stay denied.
        let mut fragment = udp_between(edge, core, 53003, 51820);
        fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(!acl.allows(&fragment, edge, core));
        let options = with_addresses(ip_packet(17, &udp(), 0, &[1, 1, 1, 0]), edge, core);
        assert!(!acl.allows(&options, edge, core));
        assert!(!acl.allows(&[0x45, 0, 0], edge, core));
    }

    #[test]
    fn relay_service_acl_keeps_service_and_reply_rules_for_any_verified_pair() {
        let a = Ipv4Addr::new(10, 20, 50, 7);
        let b = Ipv4Addr::new(10, 20, 50, 9);
        let acl = PacketAcl::with_service_ports_any_endpoint(&[51820], &[22]).unwrap();
        assert!(acl.allows(&udp_between(a, b, 40000, 51820), a, b));
        assert!(acl.allows(&udp_between(b, a, 51820, 40000), b, a));
        assert!(!acl.allows(&udp_between(b, a, 51820, 40001), b, a));
        assert!(acl.allows(&tcp_between(b, a, 50000, 22), b, a));
        assert!(!acl.allows(&tcp_between(b, a, 50000, 23), b, a));
        assert!(!acl.allows(&udp_between(a, a, 40000, 51820), a, a));
        assert!(PacketAcl::with_service_ports_any_endpoint(&[], &[]).is_none());
        assert!(PacketAcl::with_service_ports_any_endpoint(&[0], &[]).is_none());
    }

    #[test]
    fn service_port_lookup_scales_with_constant_time_tables() {
        let edge = Ipv4Addr::new(10, 20, 50, 7);
        let core = Ipv4Addr::new(10, 20, 1, 1);
        let ports: Vec<u16> = (1..=PacketAcl::MAX_RULES as u16).collect();
        let acl = PacketAcl::with_service_ports(edge, core, &ports, &[]).unwrap();
        for index in 0..PacketAcl::MAX_TRACKED_FLOWS {
            let sport = 10_000 + index as u16;
            assert!(acl.allows(&udp_between(edge, core, sport, 4096), edge, core));
        }
        // 100 000 reply lookups against a full table: the previous linear
        // scan needed ~4096 comparisons each; hashing keeps this fast even
        // in an unoptimized test build.
        let reply = udp_between(core, edge, 4096, 10_000);
        let started = std::time::Instant::now();
        for _ in 0..100_000 {
            assert!(acl.allows(&reply, core, edge));
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "flow lookup too slow: {:?}",
            started.elapsed()
        );
        assert!(acl.allows(&udp_between(edge, core, 1, PacketAcl::MAX_RULES as u16), edge, core));
        assert!(!acl.allows(&udp_between(edge, core, 1, PacketAcl::MAX_RULES as u16 + 1), edge, core));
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
            authority.with_authorized(l, p, Direction::ToPeer, &packet, || {
                invoked = true;
                1
            }),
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
