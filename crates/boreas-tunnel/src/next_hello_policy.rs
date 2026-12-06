//! Boreas Next **B5c candidate**: `HELLO` / `HELLO_ACK` policy validation after
//! the inner channel and before the multiplexed session exists.

#![allow(
    dead_code,
    reason = "the node startup owner is not yet wired; tests cover the full policy"
)]
//!
//! This module answers one question for the session integration adapter: *does
//! the peer's handshake declaration agree with the facts the verifier already
//! established and with this endpoint's local policy?* It performs no TLS, no
//! cryptography, no serialization, no I/O, no allocation and no clock read. It
//! keeps no state and returns no token.
//!
//! # Position in the handshake
//!
//! ```text
//! outer transport -> inner channel proves the peer -> this policy -> mux
//! ```
//!
//! The inner channel (BWG3 for the only enabled class C) has already produced a
//! verified peer role and checked identity currency, revocation and directory
//! freshness. [`VerifiedPeer`] carries only that preverified role, never a
//! `HELLO` field. [`HelloPolicy`] carries local configuration only: the network
//! id, the exact Core target, the local endpoint role, the locally supported
//! capability bits and the local limits ceiling. Neither input can be built
//! from peer bytes by this module.
//!
//! # Nothing verified is returned
//!
//! [`HelloPolicy::validate_hello`] and [`HelloPolicy::validate_ack`] return
//! `Result<(), HelloPolicyError>`. They deliberately do not return an identity,
//! a peer id, a capability grant, a class grant, an authorization token or a
//! "session established" type. A successful check means only "this declaration
//! is consistent"; authentication, epoch currency, attachment, address
//! ownership and every per-operation authorization remain separate decisions.
//!
//! # Supported topologies
//!
//! Only native v4 class C is in scope. There is no v3 compatibility, no class
//! A/B anonymous or enrollment path, and no Edge-to-Edge link.
//!
//! | `HELLO` direction | validator's [`EndpointRole`] | preverified [`PeerRole`] |
//! |---|---|---|
//! | Edge -> Core | `Core` (accepting side) | `EdgeDevice` / `EdgeGroup` |
//! | Core -> Core | `Core` (accepting side) | `Core` |
//!
//! A `HELLO` is only ever validated by the accepting Core, so
//! [`HelloPolicy::validate_hello`] refuses a policy whose local role is `Edge`.
//! An `ACK` is only ever validated by the initiator, so
//! [`HelloPolicy::validate_ack`] requires the preverified peer to be `Core`;
//! the local role may be `Edge` (Edge -> Core) or `Core` (Core -> Core).
//! Direct and WSS are not inputs: both transports feed the same inner channel,
//! so transport choice must not change any check here.
//!
//! # `HELLO` checks
//!
//! | # | check | failure |
//! |---:|---|---|
//! | 1 | local role is `Core` | [`HelloPolicyError::TopologyNotSupported`] |
//! | 2 | `net_id` equals the local [`NetworkId`] exactly | [`HelloPolicyError::NetworkMismatch`] |
//! | 3 | `target_core.node_id` and `identity_generation` equal [`CoreTarget`] exactly | [`HelloPolicyError::TargetCoreMismatch`] |
//! | 4 | `mode` equals the preverified role's mode | [`HelloPolicyError::PeerModeMismatch`] |
//! | 5 | `version_min..=version_max` covers [`HELLO_VERSION`] | [`HelloPolicyError::UnsupportedVersion`] |
//! | 6 | `conn_epoch != 0` | [`HelloPolicyError::ZeroConnEpoch`] |
//! | 7 | no capability bit outside the local support mask | [`HelloPolicyError::CapabilityNotSupported`] |
//! | 8 | the class bitmap names only classes `1..=8` | [`HelloPolicyError::UnknownClassBit`] |
//! | 9 | the class bitmap is a subset of the peer role's allowed classes | [`HelloPolicyError::ClassesNotAllowed`] |
//! | 10 | `limits.lanes` enabled mask equals `classes` exactly | [`HelloPolicyError::LaneMaskMismatch`] |
//! | 11 | every advertised limit is at most the local policy maximum | [`HelloPolicyError::LimitsExceeded`] |
//!
//! # `HELLO_ACK` checks
//!
//! [`HelloPolicy::validate_ack`] must be given the same `HELLO` that
//! [`HelloPolicy::validate_hello`] accepted. It compares the ACK with that
//! declaration and with local policy:
//!
//! | # | check | failure |
//! |---:|---|---|
//! | 1 | preverified peer role is `Core` | [`HelloPolicyError::TopologyNotSupported`] |
//! | 2 | `version == HELLO_VERSION` and lies inside the HELLO range | [`HelloPolicyError::UnsupportedVersion`] |
//! | 3 | `net_id` equals local and equals `HELLO.net_id` exactly | [`HelloPolicyError::NetworkMismatch`] |
//! | 4 | `conn_epoch != 0` | [`HelloPolicyError::ZeroConnEpoch`] |
//! | 5 | `conn_epoch == HELLO.conn_epoch` exactly | [`HelloPolicyError::ConnEpochMismatch`] |
//! | 6 | `granted_classes` names only classes `1..=8` | [`HelloPolicyError::UnknownClassBit`] |
//! | 7 | `granted_classes` is a subset of the local role's allowed classes | [`HelloPolicyError::GrantedClassesNotAllowed`] |
//! | 8 | `granted_classes` is a subset of `HELLO.classes` | [`HelloPolicyError::GrantedClassesNotRequested`] |
//! | 9 | `limits.lanes` enabled mask equals `granted_classes` exactly | [`HelloPolicyError::LaneMaskMismatch`] |
//! | 10 | every advertised limit is at most the local policy maximum | [`HelloPolicyError::LimitsExceeded`] |
//!
//! The local role is the role of the endpoint *receiving* the ACK, so in
//! Edge -> Core the granted set cannot contain `REVOKE`, and in Core -> Core it
//! cannot contain `ATTACH` or `ADDRESS`. `granted_classes` is a class bitmap,
//! not a capability grant, and it authorizes no operation.
//!
//! Candidate note: the session contract does not state the relation between
//! `HELLO.classes` and `HELLO_ACK.granted_classes`. This validator requires the
//! granted set to be a subset of **both** the ACK-receiving endpoint's role and
//! the HELLO class bitmap, and never requires equality. That is a fail-closed
//! reading of the credit review's "lane set = the role's granted classes"; a
//! later contract may pin a different relation. Bounding grants by the
//! ACK-receiving role, rather than by the Core sender's role, is required
//! because `REVOKE` is Core-to-Core only and `ATTACH`/`ADDRESS` are Edge-only.
//!
//! # Class bitmap and lane-mask equality
//!
//! A class bitmap bit is `1 << (class - 1)`: class 1 is bit 0 and class 8 is
//! bit 7. The session contract says only "u16 bitmap"; the existing proto
//! vector (`HELLO_HEX`) uses `classes = 0x0005` while enabling lanes for class
//! 1 and class 3, which is consistent only with `class - 1` indexing. If the
//! wire contract later freezes a different numbering, this validator fails
//! closed on the equality check instead of silently accepting a weaker rule.
//!
//! `limits.lanes` is an eight-element array indexed by `class - 1`, and a zero
//! ceiling disables that class. Equality is exact in both directions: a class in
//! the bitmap with a zero lane fails, and a non-zero lane for a class outside
//! the bitmap fails. A high bitmap bit that names no class is rejected before
//! the equality check.
//!
//! # Capabilities are claims, never grants
//!
//! The proto codec intentionally exposes `capabilities` as an uninterpreted
//! `u64` and states that no v4 capability registry exists yet. This module
//! therefore checks only that every declared bit is inside the caller-supplied
//! **local support** mask. A zero support mask means the peer must claim zero
//! bits. It does not compare capability bits with `granted_classes`, infer a
//! grant, or produce a granted capability set.
//!
//! The session contract's per-stream wording that a `STREAM_OPEN.capability`
//! "is within `granted_classes`" mixes a `u32` capability bitmap with the
//! `u16` class bitmap and is not applied here; it belongs to the per-stream
//! schema review, not to the handshake. Implementing a mapping now would invent
//! an authorization rule, while ignoring the field is the only fail-closed
//! handshake behaviour.
//!
//! # Limits are bounded, not negotiated
//!
//! The codec already enforces the structural bounds (`conn_window > 0`,
//! `0 < stream_window <= conn_window`, `max_streams <= 64`,
//! `max_frame <= 16384`, lane total `<= conn_window`). This module adds the
//! §4.4 #7 relation: each value the peer advertises as its receive ceiling must
//! be no larger than the corresponding local policy maximum, including each
//! per-class lane ceiling. It never clamps, reduces or computes an effective
//! value. A local lane ceiling of zero therefore refuses any peer lane that is
//! enabled.
//!
//! # Explicitly not checked here
//!
//! * Peer identity currency, revocation, directory freshness and the
//!   `IdentityEpoch` comparison belong to the verifier and live-identity layer.
//! * `HELLO_ACK` has no `target_core` field. The ACK is bound to the expected
//!   Core only by the inner channel's verified identity; this module cannot and
//!   does not re-authenticate that binding.
//! * `transport_id` is a correlation identifier only. It is never a credential,
//!   nonce, MAC input, key, route permission or revocation right; zero is not
//!   given a new meaning here.
//! * `server_time` is uninterpreted because this module has no clock and the
//!   contract assigns freshness/skew to a caller with a time policy. It is not
//!   an authorization value.
//! * `conn_epoch` is checked non-zero and echoed exactly, but it remains a
//!   correlation value only: never a nonce, MAC input or key.
//! * No wire error code is chosen. The caller maps a policy failure to
//!   `GOAWAY` or closes the connection before the mux is entered.

#![forbid(unsafe_code)]

use std::{
    fmt,
    num::{NonZeroU16, NonZeroU64},
};

use boreas_proto::next::hello::{
    HELLO_VERSION, Hello, HelloAck, ID_LEN, LaneCeilings, Limits, Mode,
};

/// Bits for classes `1..=8` in an `u16` class bitmap.
const CLASS_BITMAP_KNOWN: u16 = 0x00FF;

/// Classes an Edge device or group session may use: PUBLIC, CONTROL, ATTACH,
/// ADDRESS, BUSINESS and EVENT. `ENROLL` and `REVOKE` are excluded.
const EDGE_CLASSES: u16 = 0x007D;

/// Classes a Core session may use: PUBLIC, CONTROL, BUSINESS, EVENT and
/// REVOKE. `ATTACH`, `ADDRESS` and `ENROLL` are excluded.
const CORE_CLASSES: u16 = 0x00E5;

/// Which end of a v4 session this policy belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointRole {
    /// An Edge endpoint. It never accepts an inbound v4 session.
    Edge,
    /// A Core endpoint. It accepts Edge -> Core and Core -> Core sessions.
    Core,
}

impl EndpointRole {
    /// Classes the local endpoint may use on a v4 session.
    const fn allowed_classes(self) -> u16 {
        match self {
            Self::Edge => EDGE_CLASSES,
            Self::Core => CORE_CLASSES,
        }
    }
}

/// The role the inner channel proved for the peer.
///
/// This is a role class, not a peer identity: no node id, group id, core id,
/// generation, network id or certificate is present or returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerRole {
    /// Authenticated Edge device.
    EdgeDevice,
    /// Authenticated Edge shared-group credential.
    EdgeGroup,
    /// Authenticated Core.
    Core,
}

impl PeerRole {
    /// Exact `HELLO.mode` this role must declare.
    const fn expected_mode(self) -> Mode {
        match self {
            Self::EdgeDevice => Mode::Device,
            Self::EdgeGroup => Mode::Group,
            Self::Core => Mode::Core,
        }
    }

    /// Classes the peer may use in `HELLO.classes` and for its own lanes.
    const fn allowed_classes(self) -> u16 {
        match self {
            Self::EdgeDevice | Self::EdgeGroup => EDGE_CLASSES,
            Self::Core => CORE_CLASSES,
        }
    }
}

/// Preverified peer facts accepted by this policy.
///
/// [`Self::from_preverified_role`] is crate-visible because only the session
/// integration adapter may call it, and only with the role produced by the
/// inner-channel verifier after authentication. It must never be built from
/// `HELLO.mode`, a locator, an `ACK`, a transport id or any other peer claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedPeer {
    role: PeerRole,
}

impl VerifiedPeer {
    /// Bind the role the verifier authenticated.
    #[must_use]
    pub(crate) const fn from_preverified_role(role: PeerRole) -> Self {
        Self { role }
    }

    /// The preverified role.
    const fn role(self) -> PeerRole {
        self.role
    }
}

/// A non-zero local `NetworkID`, exactly sixteen bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkId([u8; ID_LEN]);

impl NetworkId {
    /// Build from trusted local configuration; all zero is refused.
    #[must_use]
    pub fn from_local(bytes: [u8; ID_LEN]) -> Option<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            None
        } else {
            Some(Self(bytes))
        }
    }

    /// Raw local network id.
    const fn as_bytes(self) -> [u8; ID_LEN] {
        self.0
    }
}

/// The exact Core node and identity generation a `HELLO` must target.
///
/// On the accepting side this is the local Core. On an Edge initiator it is the
/// Core that was dialed. `HELLO_ACK` does not repeat this field, so only
/// `HELLO` validation compares it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreTarget {
    node_id: NonZeroU16,
    identity_generation: NonZeroU64,
}

impl CoreTarget {
    /// Build from verified local configuration; either zero is refused.
    #[must_use]
    pub fn from_local(node_id: u16, identity_generation: u64) -> Option<Self> {
        Some(Self {
            node_id: NonZeroU16::new(node_id)?,
            identity_generation: NonZeroU64::new(identity_generation)?,
        })
    }
}

/// Why a handshake declaration was refused.
///
/// Every variant is fieldless: an error never echoes a network id, node,
/// generation, epoch, class bitmap, capability bitmap, limit or transport id,
/// and never chooses a numeric wire code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HelloPolicyError {
    /// The policy's endpoint role cannot validate this handshake direction, or
    /// the ACK did not come from a preverified Core.
    TopologyNotSupported,
    /// The declared network id is not the local network id exactly.
    NetworkMismatch,
    /// `HELLO.target_core` is not the exact local Core target.
    TargetCoreMismatch,
    /// `HELLO.mode` does not match the preverified peer role.
    PeerModeMismatch,
    /// The version range or selected version is not native v4 version 1.
    UnsupportedVersion,
    /// `conn_epoch` is zero in `HELLO` or `HELLO_ACK`.
    ZeroConnEpoch,
    /// `HELLO_ACK.conn_epoch` is not the exact `HELLO.conn_epoch` echo.
    ConnEpochMismatch,
    /// A capability bit is outside the local support mask.
    CapabilityNotSupported,
    /// A class bitmap has a bit outside classes `1..=8`.
    UnknownClassBit,
    /// `HELLO.classes` is not allowed for the preverified peer role.
    ClassesNotAllowed,
    /// `HELLO_ACK.granted_classes` is not allowed for the local role.
    GrantedClassesNotAllowed,
    /// `HELLO_ACK.granted_classes` contains a class the HELLO did not declare.
    GrantedClassesNotRequested,
    /// `limits.lanes` enabled mask does not equal the class bitmap.
    LaneMaskMismatch,
    /// An advertised limit is larger than the local policy maximum.
    LimitsExceeded,
}

impl HelloPolicyError {
    /// Static diagnostic text. Contains no input bytes and no numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::TopologyNotSupported => {
                "handshake direction is outside the native v4 Core/Edge topology"
            }
            Self::NetworkMismatch => "network identifier does not match the local network",
            Self::TargetCoreMismatch => {
                "target core node or identity generation does not match the local core"
            }
            Self::PeerModeMismatch => "HELLO mode does not match the preverified peer role",
            Self::UnsupportedVersion => "protocol version is not native v4 version 1",
            Self::ZeroConnEpoch => "connection epoch is zero",
            Self::ConnEpochMismatch => "HELLO_ACK does not echo the exact connection epoch",
            Self::CapabilityNotSupported => "capability bits are outside local support",
            Self::UnknownClassBit => "class bitmap names a class outside classes 1 through 8",
            Self::ClassesNotAllowed => "HELLO class bitmap is not allowed for the peer role",
            Self::GrantedClassesNotAllowed => {
                "HELLO_ACK granted classes are not allowed for the local role"
            }
            Self::GrantedClassesNotRequested => {
                "HELLO_ACK granted classes exceed the HELLO class bitmap"
            }
            Self::LaneMaskMismatch => "lane ceilings do not exactly match the class bitmap",
            Self::LimitsExceeded => "advertised limits exceed the local policy maximum",
        }
    }
}

impl fmt::Display for HelloPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for HelloPolicyError {}

/// Local policy for one v4 handshake.
///
/// All inputs are trusted: local configuration for the role, network, target,
/// capability support and limits, plus [`VerifiedPeer`] at check time. The
/// policy is immutable and has no interior state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloPolicy {
    local_role: EndpointRole,
    network_id: NetworkId,
    core_target: CoreTarget,
    supported_capabilities: u64,
    limits: Limits,
}

impl HelloPolicy {
    /// Assemble local handshake policy.
    ///
    /// `supported_capabilities` is local support, not a grant and not a
    /// verifier output. `limits` is the local ceiling applied to every peer
    /// advertisement in either direction.
    #[must_use]
    pub const fn new(
        local_role: EndpointRole,
        network_id: NetworkId,
        core_target: CoreTarget,
        supported_capabilities: u64,
        limits: Limits,
    ) -> Self {
        Self {
            local_role,
            network_id,
            core_target,
            supported_capabilities,
            limits,
        }
    }

    /// Validate a decoded `HELLO` on the accepting Core.
    ///
    /// Checks run in the order documented on the module. On success the caller
    /// may use the declaration only as input to `HELLO_ACK` construction; this
    /// method confirms no identity and grants no authority.
    pub fn validate_hello(
        &self,
        hello: &Hello,
        peer: &VerifiedPeer,
    ) -> Result<(), HelloPolicyError> {
        if self.local_role != EndpointRole::Core {
            return Err(HelloPolicyError::TopologyNotSupported);
        }
        if hello.net_id() != self.network_id.as_bytes() {
            return Err(HelloPolicyError::NetworkMismatch);
        }
        let target = hello.target_core();
        if target.node_id() != self.core_target.node_id.get()
            || target.identity_generation() != self.core_target.identity_generation.get()
        {
            return Err(HelloPolicyError::TargetCoreMismatch);
        }
        if hello.mode() != peer.role().expected_mode() {
            return Err(HelloPolicyError::PeerModeMismatch);
        }
        if !hello.covers_version(HELLO_VERSION) {
            return Err(HelloPolicyError::UnsupportedVersion);
        }
        if hello.conn_epoch() == 0 {
            return Err(HelloPolicyError::ZeroConnEpoch);
        }
        if hello.capabilities() & !self.supported_capabilities != 0 {
            return Err(HelloPolicyError::CapabilityNotSupported);
        }
        let classes = hello.classes();
        if classes & !CLASS_BITMAP_KNOWN != 0 {
            return Err(HelloPolicyError::UnknownClassBit);
        }
        if classes & !peer.role().allowed_classes() != 0 {
            return Err(HelloPolicyError::ClassesNotAllowed);
        }
        if lane_mask(hello.limits().lanes()) != classes {
            return Err(HelloPolicyError::LaneMaskMismatch);
        }
        self.check_limits(hello.limits())
    }

    /// Validate a decoded `HELLO_ACK` on the initiator.
    ///
    /// `hello` must be the exact declaration already accepted by
    /// [`Self::validate_hello`]. The method rechecks only the ACK's relation to
    /// that declaration and local policy; it returns no negotiated values and
    /// grants no authority.
    pub fn validate_ack(
        &self,
        hello: &Hello,
        ack: &HelloAck,
        peer: &VerifiedPeer,
    ) -> Result<(), HelloPolicyError> {
        if peer.role() != PeerRole::Core {
            return Err(HelloPolicyError::TopologyNotSupported);
        }
        if ack.version() != HELLO_VERSION || !hello.covers_version(ack.version()) {
            return Err(HelloPolicyError::UnsupportedVersion);
        }
        if ack.net_id() != self.network_id.as_bytes() || ack.net_id() != hello.net_id() {
            return Err(HelloPolicyError::NetworkMismatch);
        }
        if ack.conn_epoch() == 0 {
            return Err(HelloPolicyError::ZeroConnEpoch);
        }
        if ack.conn_epoch() != hello.conn_epoch() {
            return Err(HelloPolicyError::ConnEpochMismatch);
        }
        let granted = ack.granted_classes();
        if granted & !CLASS_BITMAP_KNOWN != 0 {
            return Err(HelloPolicyError::UnknownClassBit);
        }
        if granted & !self.local_role.allowed_classes() != 0 {
            return Err(HelloPolicyError::GrantedClassesNotAllowed);
        }
        if granted & !hello.classes() != 0 {
            return Err(HelloPolicyError::GrantedClassesNotRequested);
        }
        if lane_mask(ack.limits().lanes()) != granted {
            return Err(HelloPolicyError::LaneMaskMismatch);
        }
        self.check_limits(ack.limits())
    }

    /// Every advertised value must fit the local policy ceiling.
    fn check_limits(&self, peer: Limits) -> Result<(), HelloPolicyError> {
        let local = self.limits;
        if peer.conn_window() > local.conn_window()
            || peer.stream_window() > local.stream_window()
            || peer.max_streams() > local.max_streams()
            || peer.max_frame() > local.max_frame()
        {
            return Err(HelloPolicyError::LimitsExceeded);
        }
        let peer_lanes = peer.lanes().as_array();
        let local_lanes = local.lanes().as_array();
        for (peer_ceiling, local_ceiling) in peer_lanes.iter().zip(local_lanes.iter()) {
            if *peer_ceiling > *local_ceiling {
                return Err(HelloPolicyError::LimitsExceeded);
            }
        }
        Ok(())
    }
}

/// Enabled classes expressed as `1 << (class - 1)` bits.
const fn lane_mask(lanes: LaneCeilings) -> u16 {
    let ceilings = lanes.as_array();
    let mut mask = 0u16;
    let mut index = 0;
    while index < ceilings.len() {
        if ceilings[index] != 0 {
            mask |= 1u16 << index;
        }
        index += 1;
    }
    mask
}

#[cfg(test)]
mod tests;
