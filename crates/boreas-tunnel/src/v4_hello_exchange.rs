//! Boreas Next **B5d candidate**: the real named-Edge `HELLO` / `HELLO_ACK`
//! exchange on an already verified named inner channel.
//!
//! This is the wire step between [`VerifiedNamedInner`] and the multiplexed
//! session. It consumes only a verified named inner token, sends or receives
//! exactly one `HELLO` and one `HELLO_ACK`, runs the checks in
//! [`crate::v4_hello_policy`], and then returns an opaque
//! [`VerifiedHelloExchange`] that still owns the same verified inner token and
//! its exporter. There is no raw-stream constructor and no second
//! authentication step on this path.
//!
//! # Direction and native scope
//!
//! Native v4 named Edge and Core initiators are supported:
//!
//! | function | verified peer | local role | wire order |
//! |---|---|---|---|
//! | [`VerifiedHelloExchange::edge_initiate`] | `Core` | `Edge` | send `HELLO`, receive `HELLO_ACK` |
//! | [`VerifiedHelloExchange::core_accept`] | `Edge` | `Core` | receive `HELLO`, send `HELLO_ACK` |
//! | [`VerifiedHelloExchange::core_initiate`] | `Core` | `Core` | send `HELLO`, receive `HELLO_ACK` |
//! | [`VerifiedHelloExchange::core_accept_core`] | `Core` | `Core` | receive `HELLO`, send `HELLO_ACK` |
//!
//! The local role is stored when the exchange is constructed and is never
//! inferred from a peer field. The verified peer role is read only from
//! [`VerifiedNamedPeer`], never from `HELLO.mode`. `AUTH`/`AUTH_RESULT` are not
//! registered or sent here; any other frame type is refused before its payload
//! is read. TLS binds the exchange to a fresh authenticated channel, but an
//! epoch echo is not a durable replay cache: callers must enforce cross-session
//! epoch currency and current revocation and policy before admitting operations.
//!
//! # Local declaration binding
//!
//! The outgoing `HELLO` is supplied by the trusted caller, but before it is
//! written this module binds it to the verified inner facts:
//!
//! * `mode == Device` for Edge or `mode == Core` for Core;
//! * `net_id` equals the verified network policy id;
//! * `target_core.node_id` and `identity_generation` equal the verified Core
//!   peer learned from the inner channel;
//! * the version range covers v4 and `conn_epoch != 0`;
//! * `classes` is inside the initiator role's allowed set and `limits.lanes` is
//!   exactly the class bitmap;
//! * every advertised limit fits the caller-supplied configured ceiling.
//!
//! A caller error cannot make this module send a declaration for a different
//! network, Core, role or lane set.
//!
//! # Server ACK selection is caller-owned
//!
//! [`VerifiedHelloExchange::core_accept`] calls the caller's builder with the
//! exact validated `HELLO` and the preverified [`VerifiedNamedPeer`] facts.
//! The library never mirrors `HELLO.classes`, never grants a lane, and never
//! derives a capability from the transport. Before writing the returned ACK it
//! re-checks:
//!
//! * version is v4 version 1 and the network id equals the verified policy and
//!   the validated `HELLO`;
//! * `conn_epoch` is non-zero and exactly echoes the validated `HELLO`;
//! * `granted_classes` is a subset of the validated `HELLO.classes`;
//! * `limits.lanes` is exactly the granted class bitmap and every limit fits
//!   the caller-supplied configured ceiling;
//! * the incoming `target_core` equals the target derived from
//!   `VerifiedNamedInner::target_core()`, not only the caller's policy copy.
//!
//! Limits are declarations, not authorization. A caller that wants different
//! grants must write a different builder; this module will not recover them
//! from the peer declaration.
//!
//! # Bounded I/O and deadlines
//!
//! Reads and writes are exactly one 16-byte [`HEADER_LEN`] header followed by
//! the declared payload. `Hello` / `HelloAck` payloads are `1..=1024` bytes;
//! the frame type is checked after the header and **before** the payload, so a
//! refused `AUTH` or stream frame is never pre-read. No `BufReader`, lookahead
//! or extra read is used.
//!
//! The authenticated inner handshake already cleared its TLS deadline. This
//! module installs a temporary per-operation socket timeout before every
//! blocking read, write and flush, capped by the caller's absolute deadline.
//! It never treats `set_io_timeout(None)` as a re-arm. Every retry of
//! `Interrupted` or a short read re-checks the absolute deadline. Only after
//! the complete exchange and all policy checks succeed does it clear the
//! temporary timeout again. A failed exchange leaves the stream terminal and
//! never returns the token.
//!
//! `DeadlineIo` is not reused here because the verified token retains the
//! original `EstablishedStream`; this module uses the same per-operation
//! timeout discipline directly through [`Duplex`] and checks the absolute
//! deadline itself.
//!
//! # Deliberately not included
//!
//! No `AUTH` frame, no v3 compatibility, no TLS/profile downgrade, no runtime
//! wiring, no stream/mux state, and no authorization. The handshake declarations
//! are bound to the verified channel, but ATTACH, ADDRESS, BUSINESS, REVOKE and
//! every per-operation permission remain separate decisions.

#![cfg(feature = "openssl-inner-tls")]
#![forbid(unsafe_code)]
// Candidate boundary: the startup owner will call the two public constructors.
// Until that wiring lands they are unreferenced in non-test feature builds.
#![allow(dead_code)]

use std::{
    fmt, io,
    time::{Duration, Instant},
};

use boreas_crypto::{NegotiatedParameters, NodeRole, backend::v4_channel::ExporterSecret};
use boreas_pki::{
    NodeRole as PkiNodeRole, VerifiedNetworkContext, v4_core_trust::ExpectedCoreHop, node_id,
};
use boreas_proto::v4::{
    frame::{FrameHeader, FrameKind, HEADER_LEN},
    hello::{HELLO_VERSION, Hello, HelloAck, LaneCeilings, Limits, Mode},
};

pub use crate::v4_hello_policy::EndpointRole;

use crate::{
    v4_endpoint::V4Transport,
    v4_hello_policy::{HelloPolicy, HelloPolicyError, PeerRole, VerifiedPeer},
    v4_inner_named::{VerifiedNamedInner, VerifiedNamedPeer},
    stream::Duplex,
};

/// Largest legal `HELLO` / `HELLO_ACK` payload.
const MAX_HELLO_PAYLOAD: usize = Hello::MAX_PAYLOAD_LEN;

/// Never install a zero socket timeout: some platforms treat zero as "forever".
const MIN_IO_TIMEOUT: Duration = Duration::from_millis(1);

/// Classes a named Edge may declare. This mirrors the session contract's Edge
/// set; the full role check for incoming declarations is still performed by
/// [`HelloPolicy`].
const EDGE_CLASSES: u16 = 0x007D;

/// One absolute handshake deadline plus the per-blocking-operation socket cap.
///
/// Both values are supplied by the caller; there is no hidden default. The
/// absolute deadline is checked before every read, write and flush, and the
/// installed socket timeout is `min(remaining, per_operation_timeout)`, floored
/// at one millisecond because some platforms treat a zero timeout as "forever".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloExchangeBounds {
    deadline: Instant,
    per_operation_timeout: Duration,
}

impl HelloExchangeBounds {
    /// Build from an absolute deadline and a non-zero per-operation cap.
    pub fn new(
        absolute_deadline: Instant,
        per_operation_timeout: Duration,
    ) -> Result<Self, HelloExchangeError> {
        if per_operation_timeout.is_zero() {
            return Err(HelloExchangeError::InvalidBounds);
        }
        Ok(Self {
            deadline: absolute_deadline,
            per_operation_timeout,
        })
    }

    /// Build from a budget measured from now and a non-zero per-operation cap.
    pub fn from_budget(
        budget: Duration,
        per_operation_timeout: Duration,
    ) -> Result<Self, HelloExchangeError> {
        if budget.is_zero() || per_operation_timeout.is_zero() {
            return Err(HelloExchangeError::InvalidBounds);
        }
        let deadline = Instant::now()
            .checked_add(budget)
            .ok_or(HelloExchangeError::InvalidBounds)?;
        Self::new(deadline, per_operation_timeout)
    }
}

/// Trusted inputs shared by the two wire orders.
#[derive(Clone, Copy)]
struct ExchangeContext {
    policy: HelloPolicy,
    network_id: [u8; 16],
    target_node: u16,
    target_generation: u64,
    local_limits: Limits,
    bounds: HelloExchangeBounds,
}

/// Why the `HELLO` / `HELLO_ACK` exchange was refused.
///
/// Variants are fieldless except transport kinds and the existing policy error;
/// none echoes peer bytes, identifiers, epochs, classes or limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HelloExchangeError {
    /// A deadline or per-operation timeout was zero or unrepresentable.
    InvalidBounds,
    /// The absolute deadline elapsed or a per-operation socket timeout fired.
    Deadline,
    /// The inner stream ended before a complete frame arrived.
    Closed,
    /// A non-timeout transport failure.
    Io(io::ErrorKind),
    /// A non-empty write was acknowledged with zero bytes.
    WriteZero,
    /// The 16-byte header is not a valid v4 frame header.
    BadFrame,
    /// The payload is not canonical `HELLO` / `HELLO_ACK`.
    BadPayload,
    /// The peer sent a type other than the expected handshake type.
    WrongFrameType,
    /// The caller's outgoing `HELLO` does not match the verified inner facts.
    LocalHello,
    /// The caller's builder returned an ACK inconsistent with the validated
    /// `HELLO`.
    LocalAck,
    /// The verified Core target cannot be mapped to a `HELLO` target.
    CoreTarget,
    /// The preverified peer role is not the role this direction requires.
    PeerRoleUnsupported,
    /// The existing handshake policy refused a declaration.
    Policy(HelloPolicyError),
    /// The caller's ACK builder refused to select grants.
    AckBuild,
}

impl HelloExchangeError {
    /// Static diagnostic text. Contains no input bytes and no numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidBounds => "HELLO exchange bounds are zero or unrepresentable",
            Self::Deadline => "HELLO/ACK exchange deadline elapsed",
            Self::Closed => "inner stream closed during the HELLO/ACK exchange",
            Self::Io(_) => "inner stream I/O failed during the HELLO/ACK exchange",
            Self::WriteZero => "inner stream accepted zero bytes for a non-empty write",
            Self::BadFrame => "frame header is not a valid v4 handshake header",
            Self::BadPayload => "HELLO or HELLO_ACK payload is not canonical",
            Self::WrongFrameType => "peer sent a frame other than the expected HELLO or HELLO_ACK",
            Self::LocalHello => "outgoing HELLO does not match verified inner-channel facts",
            Self::LocalAck => "built HELLO_ACK does not match the validated HELLO",
            Self::CoreTarget => "verified Core target cannot be represented as a HELLO target",
            Self::PeerRoleUnsupported => {
                "verified peer role is outside the named Edge/Core exchange"
            }
            Self::Policy(error) => error.message(),
            Self::AckBuild => "caller ACK builder refused the handshake",
        }
    }
}

impl fmt::Display for HelloExchangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(
                formatter,
                "inner stream I/O failed during the HELLO/ACK exchange: {kind:?}"
            ),
            Self::Policy(error) => fmt::Display::fmt(error, formatter),
            _ => formatter.write_str(self.message()),
        }
    }
}

impl std::error::Error for HelloExchangeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(error) => Some(error),
            _ => None,
        }
    }
}

/// An authenticated named inner channel whose `HELLO` / `HELLO_ACK` exchange
/// completed and passed policy.
///
/// Fields are private and there is no public constructor. The verified token is
/// retained by value, so this type cannot be produced from a raw stream and the
/// exporter cannot be separated from the verified facts.
pub struct VerifiedHelloExchange {
    inner: VerifiedNamedInner,
    local_role: EndpointRole,
    hello: Hello,
    ack: HelloAck,
}

impl VerifiedHelloExchange {
    /// Named Edge side: bind the caller's `HELLO`, send it, then receive and
    /// validate the Core's `HELLO_ACK`.
    ///
    /// The caller's `policy` must describe the same Edge local role, network,
    /// Core target and limits the caller used to build `outgoing_hello`.
    /// `local_limits` is the trusted configured ceiling for the outgoing
    /// `HELLO.limits`.
    pub fn edge_initiate(
        mut inner: VerifiedNamedInner,
        outgoing_hello: Hello,
        policy: HelloPolicy,
        local_limits: Limits,
        bounds: HelloExchangeBounds,
    ) -> Result<Self, HelloExchangeError> {
        let local_role = EndpointRole::Edge;
        let verified_peer = verified_peer_role(&inner)?;
        if !inner.is_initiator()
            || inner.local_role() != NodeRole::Edge
            || verified_peer != PeerRole::Core
        {
            return Err(HelloExchangeError::PeerRoleUnsupported);
        }
        let network_id = inner.policy().net_id();
        let core = inner.peer();
        let context = ExchangeContext {
            policy,
            network_id,
            target_node: core.node_id(),
            target_generation: core.identity_generation(),
            local_limits,
            bounds,
        };
        let ack = run_edge(inner.established_mut(), &outgoing_hello, context)?;
        Ok(Self {
            inner,
            local_role,
            hello: outgoing_hello,
            ack,
        })
    }

    /// Core initiator: verify the Core declaration and ACK against the
    /// root-authenticated target and the caller's Core HELLO policy.
    pub fn core_initiate(
        mut inner: VerifiedNamedInner,
        outgoing_hello: Hello,
        policy: HelloPolicy,
        local_limits: Limits,
        bounds: HelloExchangeBounds,
    ) -> Result<Self, HelloExchangeError> {
        if !inner.is_initiator()
            || inner.local_role() != NodeRole::Core
            || verified_peer_role(&inner)? != PeerRole::Core
        {
            return Err(HelloExchangeError::PeerRoleUnsupported);
        }
        let target = inner.target_core();
        let target_node = node_id(target.core_id(), 1, PkiNodeRole::Core)
            .map_err(|_| HelloExchangeError::CoreTarget)?;
        let peer = inner.peer();
        if peer.node_id() != target_node
            || peer.identity_generation() != target.identity_generation()
        {
            return Err(HelloExchangeError::CoreTarget);
        }
        let context = ExchangeContext {
            policy,
            network_id: inner.policy().net_id(),
            target_node,
            target_generation: target.identity_generation(),
            local_limits,
            bounds,
        };
        let ack = run_core_initiator(inner.established_mut(), &outgoing_hello, context)?;
        Ok(Self {
            inner,
            local_role: EndpointRole::Core,
            hello: outgoing_hello,
            ack,
        })
    }

    /// Core acceptor: only an independently verified Core peer may use this
    /// path; local grants are selected by the supplied builder as for Edge.
    pub fn core_accept_core<F>(
        mut inner: VerifiedNamedInner,
        policy: HelloPolicy,
        local_limits: Limits,
        bounds: HelloExchangeBounds,
        build_ack: F,
    ) -> Result<Self, HelloExchangeError>
    where
        F: FnOnce(&Hello, VerifiedNamedPeer) -> Result<HelloAck, HelloExchangeError>,
    {
        if inner.is_initiator()
            || inner.local_role() != NodeRole::Core
            || verified_peer_role(&inner)? != PeerRole::Core
        {
            return Err(HelloExchangeError::PeerRoleUnsupported);
        }
        let target = inner.target_core();
        let target_node = node_id(target.core_id(), 1, PkiNodeRole::Core)
            .map_err(|_| HelloExchangeError::CoreTarget)?;
        let peer = inner.peer();
        let context = ExchangeContext {
            policy,
            network_id: inner.policy().net_id(),
            target_node,
            target_generation: target.identity_generation(),
            local_limits,
            bounds,
        };
        let (hello, ack) = run_core(inner.established_mut(), context, PeerRole::Core, |hello| {
            build_ack(hello, peer)
        })?;
        Ok(Self {
            inner,
            local_role: EndpointRole::Core,
            hello,
            ack,
        })
    }

    /// Named Core side: receive and validate the Edge's `HELLO`, ask the caller
    /// to select grants, self-check that ACK, then send it.
    ///
    /// The builder receives the exact validated declaration and the
    /// preverified peer facts. It must derive any grant from local authority,
    /// never from `Hello` fields alone. `local_limits` is the trusted configured
    /// ceiling for the returned `HELLO_ACK.limits`.
    pub fn core_accept<F>(
        mut inner: VerifiedNamedInner,
        policy: HelloPolicy,
        local_limits: Limits,
        bounds: HelloExchangeBounds,
        build_ack: F,
    ) -> Result<Self, HelloExchangeError>
    where
        F: FnOnce(&Hello, VerifiedNamedPeer) -> Result<HelloAck, HelloExchangeError>,
    {
        let local_role = EndpointRole::Core;
        let verified_peer = verified_peer_role(&inner)?;
        if inner.is_initiator()
            || inner.local_role() != NodeRole::Core
            || verified_peer != PeerRole::EdgeDevice
        {
            return Err(HelloExchangeError::PeerRoleUnsupported);
        }
        let network_id = inner.policy().net_id();
        let target = inner.target_core();
        let local_core_node = node_id(target.core_id(), 1, PkiNodeRole::Core)
            .map_err(|_| HelloExchangeError::CoreTarget)?;
        let local_core_generation = target.identity_generation();
        let peer = inner.peer();
        let context = ExchangeContext {
            policy,
            network_id,
            target_node: local_core_node,
            target_generation: local_core_generation,
            local_limits,
            bounds,
        };
        let (hello, ack) = run_core(inner.established_mut(), context, verified_peer, |hello| {
            build_ack(hello, peer)
        })?;
        Ok(Self {
            inner,
            local_role,
            hello,
            ack,
        })
    }

    /// Role this endpoint holds for the session. Set by the constructor, never
    /// read from `HELLO.mode` or any other peer field.
    #[must_use]
    pub const fn local_role(&self) -> EndpointRole {
        self.local_role
    }

    /// The direction of this authenticated transport, independent of node role.
    #[must_use]
    pub const fn is_initiator(&self) -> bool {
        self.inner.is_initiator()
    }

    /// Consume the exchange and return the same verified named inner token.
    /// The token retains the exporter and every verified fact.
    #[must_use]
    pub fn into_named_inner(self) -> VerifiedNamedInner {
        self.inner
    }

    /// Initiator declaration.
    #[must_use]
    pub const fn hello(&self) -> &Hello {
        &self.hello
    }

    /// Responder declaration.
    #[must_use]
    pub const fn ack(&self) -> &HelloAck {
        &self.ack
    }

    /// Initiator receive limits (`HELLO.limits`). A declaration, not a grant.
    #[must_use]
    pub fn hello_limits(&self) -> Limits {
        self.hello.limits()
    }

    /// Responder receive limits (`HELLO_ACK.limits`). A declaration, not a
    /// grant.
    #[must_use]
    pub fn ack_limits(&self) -> Limits {
        self.ack.limits()
    }

    /// Verified peer facts retained from the inner channel.
    #[must_use]
    pub fn peer(&self) -> VerifiedNamedPeer {
        self.inner.peer()
    }

    /// Exact DER SPKI of the authenticated peer's inner leaf certificate.
    pub fn peer_spki_der(&self) -> Result<Vec<u8>, crate::v4_inner_named::NamedInnerError> {
        self.inner.peer_spki_der()
    }

    /// Root-verified Core hop proof, when the named peer is a Core.
    #[must_use]
    pub fn verified_core_hop(&self) -> Option<&boreas_pki::v4_core_trust::VerifiedCoreHopKey> {
        self.inner.verified_core_hop()
    }

    /// Root-verified named Edge hop proof, when the peer is an Edge.
    #[must_use]
    pub fn verified_edge_hop(&self) -> Option<&boreas_pki::v4_edge_trust::VerifiedNamedEdgeHop> {
        self.inner.verified_edge_hop()
    }

    /// Root-verified local Core hop proof for a Core-to-Core connection.
    #[must_use]
    pub fn local_core_hop(&self) -> Option<&boreas_pki::v4_core_trust::VerifiedCoreHopKey> {
        self.inner.local_core_hop()
    }

    /// Root-authorized identity authority validity for this channel.
    #[must_use]
    pub const fn anchor_validity(&self) -> (u64, u64) {
        self.inner.anchor_validity()
    }

    /// Negotiated inner-TLS facts.
    #[must_use]
    pub fn negotiated(&self) -> NegotiatedParameters {
        self.inner.negotiated()
    }

    /// Verified Core target.
    #[must_use]
    pub fn target_core(&self) -> ExpectedCoreHop {
        self.inner.target_core()
    }

    /// Verified network policy.
    #[must_use]
    pub fn policy(&self) -> VerifiedNetworkContext {
        self.inner.policy()
    }

    /// Outer transport class.
    #[must_use]
    pub fn transport_class(&self) -> V4Transport {
        self.inner.transport_class()
    }

    /// Exporter-derived channel binding. The value must not be logged.
    #[must_use]
    pub fn channel_binding(&self) -> &ExporterSecret {
        self.inner.channel_binding()
    }
}

impl fmt::Debug for VerifiedHelloExchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedHelloExchange")
            .field("local_role", &self.local_role)
            .field("peer", &self.inner.peer())
            .field("negotiated", &self.inner.negotiated())
            .field("target_core", &self.inner.target_core())
            .field("transport_class", &self.inner.transport_class())
            .field("hello", &self.hello)
            .field("ack", &self.ack)
            .field("channel_binding", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Edge wire order and ACK validation over an already verified stream.
fn run_edge<S: Duplex + ?Sized>(
    stream: &mut S,
    hello: &Hello,
    context: ExchangeContext,
) -> Result<HelloAck, HelloExchangeError> {
    check_local_edge_hello(
        hello,
        context.network_id,
        context.target_node,
        context.target_generation,
        context.local_limits,
    )?;
    write_hello(stream, hello, context.bounds)?;
    let ack = read_ack(stream, context.bounds)?;
    context
        .policy
        .validate_ack(
            hello,
            &ack,
            &VerifiedPeer::from_preverified_role(PeerRole::Core),
        )
        .map_err(HelloExchangeError::Policy)?;
    if ack.net_id() != context.network_id {
        return Err(HelloExchangeError::LocalAck);
    }
    stream.clear_handshake_deadline().map_err(map_io)?;
    Ok(ack)
}

/// Core initiator wire order. Validate the declaration locally with the same
/// Core policy used on receipt; this checks policy role, mode, capabilities,
/// classes, limits, network and exact target before any bytes are sent.
fn run_core_initiator<S: Duplex + ?Sized>(
    stream: &mut S,
    hello: &Hello,
    context: ExchangeContext,
) -> Result<HelloAck, HelloExchangeError> {
    context
        .policy
        .validate_hello(hello, &VerifiedPeer::from_preverified_role(PeerRole::Core))
        .map_err(HelloExchangeError::Policy)?;
    let target = hello.target_core();
    if hello.net_id() != context.network_id
        || target.node_id() != context.target_node
        || target.identity_generation() != context.target_generation
        || !limits_within(hello.limits(), context.local_limits)
    {
        return Err(HelloExchangeError::LocalHello);
    }
    write_hello(stream, hello, context.bounds)?;
    let ack = read_ack(stream, context.bounds)?;
    context
        .policy
        .validate_ack(
            hello,
            &ack,
            &VerifiedPeer::from_preverified_role(PeerRole::Core),
        )
        .map_err(HelloExchangeError::Policy)?;
    if ack.net_id() != context.network_id {
        return Err(HelloExchangeError::LocalAck);
    }
    stream.clear_handshake_deadline().map_err(map_io)?;
    Ok(ack)
}

/// Core wire order, caller-owned ACK selection and local ACK self-check.
fn run_core<S: Duplex + ?Sized, F>(
    stream: &mut S,
    context: ExchangeContext,
    peer_role: PeerRole,
    build_ack: F,
) -> Result<(Hello, HelloAck), HelloExchangeError>
where
    F: FnOnce(&Hello) -> Result<HelloAck, HelloExchangeError>,
{
    let hello = read_hello(stream, context.bounds)?;
    context
        .policy
        .validate_hello(&hello, &VerifiedPeer::from_preverified_role(peer_role))
        .map_err(HelloExchangeError::Policy)?;
    if hello.net_id() != context.network_id {
        return Err(HelloExchangeError::Policy(
            HelloPolicyError::NetworkMismatch,
        ));
    }
    let target = hello.target_core();
    if target.node_id() != context.target_node
        || target.identity_generation() != context.target_generation
    {
        return Err(HelloExchangeError::Policy(
            HelloPolicyError::TargetCoreMismatch,
        ));
    }
    let ack = build_ack(&hello)?;
    check_local_ack(&ack, &hello, context.network_id, context.local_limits)?;
    write_ack(stream, &ack, context.bounds)?;
    stream.clear_handshake_deadline().map_err(map_io)?;
    Ok((hello, ack))
}

/// The outgoing Edge declaration must match the verified inner facts.
fn check_local_edge_hello(
    hello: &Hello,
    local_network: [u8; 16],
    core_node: u16,
    core_generation: u64,
    local_limits: Limits,
) -> Result<(), HelloExchangeError> {
    if hello.mode() != Mode::Device || hello.net_id() != local_network {
        return Err(HelloExchangeError::LocalHello);
    }
    let target = hello.target_core();
    if target.node_id() != core_node || target.identity_generation() != core_generation {
        return Err(HelloExchangeError::LocalHello);
    }
    if !hello.covers_version(HELLO_VERSION) || hello.conn_epoch() == 0 {
        return Err(HelloExchangeError::LocalHello);
    }
    if hello.classes() & !EDGE_CLASSES != 0
        || lane_mask(hello.limits().lanes()) != hello.classes()
        || !limits_within(hello.limits(), local_limits)
    {
        return Err(HelloExchangeError::LocalHello);
    }
    Ok(())
}

/// A locally built ACK must still echo the validated declaration and keep the
/// granted lanes exactly equal to the class bitmap.
fn check_local_ack(
    ack: &HelloAck,
    hello: &Hello,
    local_network: [u8; 16],
    local_limits: Limits,
) -> Result<(), HelloExchangeError> {
    if ack.version() != HELLO_VERSION
        || ack.net_id() != local_network
        || ack.net_id() != hello.net_id()
    {
        return Err(HelloExchangeError::LocalAck);
    }
    if ack.conn_epoch() == 0 || ack.conn_epoch() != hello.conn_epoch() {
        return Err(HelloExchangeError::LocalAck);
    }
    if ack.granted_classes() & !hello.classes() != 0
        || lane_mask(ack.limits().lanes()) != ack.granted_classes()
        || !limits_within(ack.limits(), local_limits)
    {
        return Err(HelloExchangeError::LocalAck);
    }
    Ok(())
}

/// Verified role mapped from the inner-channel facts, never from `HELLO.mode`.
fn verified_peer_role(inner: &VerifiedNamedInner) -> Result<PeerRole, HelloExchangeError> {
    match inner.peer().role() {
        NodeRole::Edge => Ok(PeerRole::EdgeDevice),
        NodeRole::Core => Ok(PeerRole::Core),
        NodeRole::EnrollmentService => Err(HelloExchangeError::PeerRoleUnsupported),
    }
}

/// Read exactly one header and, only for the expected type, its bounded payload.
fn read_frame<S: Duplex + ?Sized>(
    stream: &mut S,
    expected: FrameKind,
    bounds: HelloExchangeBounds,
) -> Result<Vec<u8>, HelloExchangeError> {
    let mut header_bytes = [0u8; HEADER_LEN];
    read_exact_deadline(stream, &mut header_bytes, bounds)?;
    let header = FrameHeader::parse(&header_bytes).map_err(|_| HelloExchangeError::BadFrame)?;
    if header.kind() != expected {
        return Err(HelloExchangeError::WrongFrameType);
    }
    let payload_len =
        usize::try_from(header.payload_len()).map_err(|_| HelloExchangeError::BadFrame)?;
    if payload_len == 0 || payload_len > MAX_HELLO_PAYLOAD {
        return Err(HelloExchangeError::BadFrame);
    }
    let mut payload = vec![0u8; payload_len];
    read_exact_deadline(stream, &mut payload, bounds)?;
    Ok(payload)
}

fn read_hello<S: Duplex + ?Sized>(
    stream: &mut S,
    bounds: HelloExchangeBounds,
) -> Result<Hello, HelloExchangeError> {
    let payload = read_frame(stream, FrameKind::Hello, bounds)?;
    Hello::parse(&payload).map_err(|_| HelloExchangeError::BadPayload)
}

fn read_ack<S: Duplex + ?Sized>(
    stream: &mut S,
    bounds: HelloExchangeBounds,
) -> Result<HelloAck, HelloExchangeError> {
    let payload = read_frame(stream, FrameKind::HelloAck, bounds)?;
    HelloAck::parse(&payload).map_err(|_| HelloExchangeError::BadPayload)
}

fn write_hello<S: Duplex + ?Sized>(
    stream: &mut S,
    hello: &Hello,
    bounds: HelloExchangeBounds,
) -> Result<(), HelloExchangeError> {
    let header = hello.header().map_err(|_| HelloExchangeError::BadFrame)?;
    write_frame(stream, header, &hello.encode(), bounds)
}

fn write_ack<S: Duplex + ?Sized>(
    stream: &mut S,
    ack: &HelloAck,
    bounds: HelloExchangeBounds,
) -> Result<(), HelloExchangeError> {
    let header = ack.header().map_err(|_| HelloExchangeError::BadFrame)?;
    write_frame(stream, header, &ack.encode(), bounds)
}

fn write_frame<S: Duplex + ?Sized>(
    stream: &mut S,
    header: FrameHeader,
    payload: &[u8],
    bounds: HelloExchangeBounds,
) -> Result<(), HelloExchangeError> {
    if payload.is_empty()
        || payload.len() > MAX_HELLO_PAYLOAD
        || usize::try_from(header.payload_len()).ok() != Some(payload.len())
    {
        return Err(HelloExchangeError::BadFrame);
    }
    write_all_deadline(stream, &header.encode(), bounds)?;
    write_all_deadline(stream, payload, bounds)?;
    flush_deadline(stream, bounds)
}

/// Install `min(remaining, per-operation)` before one blocking operation.
fn arm_io<S: Duplex + ?Sized>(
    stream: &S,
    bounds: HelloExchangeBounds,
) -> Result<(), HelloExchangeError> {
    let remaining = bounds
        .deadline
        .checked_duration_since(Instant::now())
        .ok_or(HelloExchangeError::Deadline)?;
    if remaining.is_zero() {
        return Err(HelloExchangeError::Deadline);
    }
    let timeout = remaining
        .min(bounds.per_operation_timeout)
        .max(MIN_IO_TIMEOUT);
    stream.set_io_timeout(Some(timeout)).map_err(map_io)
}

fn read_exact_deadline<S: Duplex + ?Sized>(
    stream: &mut S,
    out: &mut [u8],
    bounds: HelloExchangeBounds,
) -> Result<(), HelloExchangeError> {
    let mut filled = 0usize;
    while filled < out.len() {
        arm_io(stream, bounds)?;
        match stream.read(&mut out[filled..]) {
            Ok(0) => return Err(HelloExchangeError::Closed),
            Ok(read) => {
                let remaining = out.len() - filled;
                if read > remaining {
                    return Err(HelloExchangeError::Io(io::ErrorKind::InvalidData));
                }
                filled += read;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(map_io(error)),
        }
    }
    Ok(())
}

fn write_all_deadline<S: Duplex + ?Sized>(
    stream: &mut S,
    input: &[u8],
    bounds: HelloExchangeBounds,
) -> Result<(), HelloExchangeError> {
    let mut written = 0usize;
    while written < input.len() {
        arm_io(stream, bounds)?;
        match stream.write(&input[written..]) {
            Ok(0) => return Err(HelloExchangeError::WriteZero),
            Ok(count) => {
                let remaining = input.len() - written;
                if count > remaining {
                    return Err(HelloExchangeError::Io(io::ErrorKind::InvalidData));
                }
                written += count;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(map_io(error)),
        }
    }
    Ok(())
}

fn flush_deadline<S: Duplex + ?Sized>(
    stream: &mut S,
    bounds: HelloExchangeBounds,
) -> Result<(), HelloExchangeError> {
    loop {
        arm_io(stream, bounds)?;
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(map_io(error)),
        }
    }
}

fn map_io(error: io::Error) -> HelloExchangeError {
    match crate::ws::lost_transport(&error).unwrap_or(error.kind()) {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => HelloExchangeError::Deadline,
        io::ErrorKind::UnexpectedEof => HelloExchangeError::Closed,
        kind => HelloExchangeError::Io(kind),
    }
}

/// Enabled classes expressed as `1 << (class - 1)` bits.
fn lane_mask(lanes: LaneCeilings) -> u16 {
    let ceilings = lanes.as_array();
    let mut mask = 0u16;
    for (index, ceiling) in ceilings.iter().enumerate() {
        if *ceiling != 0 {
            mask |= 1u16 << index;
        }
    }
    mask
}

/// Every advertised value must fit the trusted configured ceiling.
fn limits_within(advertised: Limits, ceiling: Limits) -> bool {
    let advertised_lanes = advertised.lanes().as_array();
    let ceiling_lanes = ceiling.lanes().as_array();
    advertised.conn_window() <= ceiling.conn_window()
        && advertised.stream_window() <= ceiling.stream_window()
        && advertised.max_streams() <= ceiling.max_streams()
        && advertised.max_frame() <= ceiling.max_frame()
        && advertised_lanes
            .iter()
            .zip(ceiling_lanes.iter())
            .all(|(advertised_lane, ceiling_lane)| *advertised_lane <= *ceiling_lane)
}

#[cfg(test)]
mod tests;
