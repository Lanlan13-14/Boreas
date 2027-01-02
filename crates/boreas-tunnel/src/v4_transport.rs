//! Boreas Next **B2**: the reusable v4 outer-transport adapter.
//!
//! Exactly two outer classes exist in v4: explicit Direct TCP, and explicit
//! WSS (outer TLS + HTTP/1.1 Upgrade + WebSocket) over that TCP socket. This
//! module turns one of them into a [`TransportSession`], which is the only
//! thing the v4 inner channel may read from.
//!
//! # What a [`TransportSession`] is, and is not
//!
//! It carries **outer bytes and the class that produced them**, nothing else.
//! There is deliberately no peer identity, no `net_id`, no `SessionPolicy`, no
//! suite and no "verified" marker here. Those belong to the inner channel
//! (`BWG3` for class C, `BID-1` for A/B) and to the session layer above it.
//! Consequently no code can obtain an authenticated-session type from a
//! transport object: a session can only be created by an inner handshake that
//! runs *on* this stream, never by dialling or accepting one.
//!
//! # Hard rules encoded by the types
//!
//! 1. **The class is an input, never an inference.** [`dial_wss`] refuses any
//!    locator whose scheme is not `wss`, including `ws://`/`http://` aliases,
//!    so a plaintext-WebSocket downgrade cannot be reached through this seam.
//!    Inbound, [`DirectIngress`] and [`WssIngress`] are distinct types: a
//!    listener is provisioned as one class and cannot change it at runtime.
//! 2. **Nothing is read before the inner channel is verified.** Direct
//!    hand-off performs no probe read at all; the caller sees the peer's first
//!    byte. No magic, version byte or first-frame inspection happens here, so
//!    there is no pre-authentication parse of Boreas bytes.
//! 3. **Redirects are bounded and identity-checked.** `301`/`302`/`307`/`308`
//!    reuse the URL policy: no `wss` downgrade, no loop, at most five hops, and
//!    one absolute deadline for the whole attempt. A redirect may change the
//!    route only through a newly validated URL; it never carries the previous
//!    origin's dial, Host or TLS-name override, and no authenticated session
//!    survives it.
//! 4. **The WSS request path is checked before `101`.** The inbound accept
//!    reuses the existing bounded HTTP head parser and the configured path; a
//!    mismatch fails the upgrade instead of answering `101 Switching
//!    Protocols`. This module adds no HTTP server of its own.
//! 5. **Outer TLS is the existing seam.** [`dial_wss`]/[`WssIngress::accept`]
//!    call [`OuterTlsConnector::connect`] with the endpoint's own TLS name and
//!    [`OuterTlsAcceptor::accept`]; verification, SNI and the TLS 1.3 floor
//!    stay in that reviewed backend. This adapter can weaken neither, and has
//!    no branch that skips outer TLS.
//! 6. **The WSS heartbeat interval is explicit and its direction is decided
//!    only after authentication.** [`dial_wss`] and [`WssIngress::new`] take
//!    the already-validated [`WsKeepaliveInterval`] and store it on the
//!    [`TransportSession`]. The upgraded `WsStream` is placed in
//!    **response-only** v4 mode: it answers a peer Ping with a Pong but
//!    originates no Ping and arms no Pong deadline. Consequently an
//!    unauthenticated peer is never probed and no heartbeat timer exists before
//!    authorization. There is no hidden default and no "keepalive off" switch:
//!    the 120-second default belongs to configuration
//!    (`WsKeepaliveInterval::default()`), so a caller that forgot to decide
//!    does not silently inherit one here.
//!
//!    After the inner channel has authenticated the peer, the verified session
//!    driver binds the two role classes and this endpoint's own interval with
//!    one [`WssHeartbeatActivation`] and applies it exactly once. The rule is
//!    transport-neutral ([`SessionRole::heartbeat_direction`]):
//!
//!    | local role | authenticated peer role | direction |
//!    |---|---|---|
//!    | Core | Core | active |
//!    | Edge | Core | active |
//!    | Core | Edge | response-only |
//!    | Edge | Edge | refused: not a v4 topology |
//!
//!    The direction is independent of which side dialled or accepted, so the
//!    same Core-Core pair is active on both ends of the same connection. A
//!    listener's interval is used only for sessions that listener accepted,
//!    never for a dialled session, and no listener, locator, certificate or
//!    `HELLO` value is treated as a role claim. Direct has no WebSocket layer
//!    and therefore no WSS heartbeat: its byte stream is handed over unchanged,
//!    it never enables OS TCP keepalive, and the transport-neutral direction
//!    remains available for the future mux-level liveness mechanism.
//!
//!    The interval is **per endpoint**, provisioned independently on each side;
//!    the two values need not match and are never negotiated or downgraded.
//!
//! # Deliberate limits (not production acceptance)
//!
//! * No admission, connection counting, identity registration, heartbeat
//!   *scheduling*, or shutdown ownership. This module stores the per-endpoint
//!   interval and the one-shot role decision, but starts no timer thread: the
//!   concrete `WsStream` emits Pings and enforces the matching Pong deadline
//!   from its own `progress_io`, and only after activation. The v4 listener
//!   owner must reserve its own credit *before* calling the accept methods,
//!   exactly as the v3 runtime reserves admission before outer TLS. Reusable
//!   seams stay reentrant on purpose; they own no global state.
//! * Deadlines are absolute at operation boundaries via the existing
//!   `DeadlineIo` wrapper, plus a per-operation socket budget handed to the
//!   outer-TLS backend. That backend may still loop inside one call, so this is
//!   not a hard mid-syscall cancellation; the owner-clone handshake guard that
//!   provides that lives in the v3 runtime and is not duplicated here. No
//!   weaker substitute is claimed.
//! * The returned stream is still *armed* with the handshake deadline. The
//!   consumer must run the inner handshake and every identity/policy check under
//!   that same budget, then call [`Duplex::clear_handshake_deadline`].
//!   Leaving it armed would turn a legitimately idle v4 link into a timeout.
//! * No HTTP/2 Extended CONNECT, no CDN/origin proxying, no query strings in
//!   the request target beyond what the existing URL type already accepted.
//!
//! # Event-loop contract for the returned `Box<dyn Duplex>`
//!
//! The value from [`TransportSession::into_stream`] keeps every `Duplex`
//! capability of the layer below it, so a v4 owner can use the same loop for
//! both classes:
//!
//! | need | how the returned stream answers |
//! |---|---|
//! | timed read | ordinary `Read`; while the handshake deadline is armed each operation installs the remaining budget as a socket timeout, and after [`Duplex::clear_handshake_deadline`] it is plain blocking I/O again |
//! | idle probe | [`Duplex::has_buffered_input`] (true for buffered TLS/WS bytes, not only socket data) and [`Duplex::has_pending_output`] |
//! | idle wait | [`Duplex::wait_progress`] with an explicit **bounded** timeout; this is the `poll` seam the runtime already uses |
//! | heartbeat | after one-shot activation, [`Duplex::progress_io`] originates at most one bounded Ping per local interval and enforces the fixed matching-Pong deadline; in response-only mode the same call only answers peer Pings and flushes controls |
//! | heartbeat wake | `next_wss_heartbeat_wake` is the earliest actionable heartbeat instant; it is `None` for Direct, before activation, and while response-only |
//!
//! Ordering matters and is not optional: run the inner handshake under the
//! deadline, complete every identity/policy check, then
//! `clear_handshake_deadline()`, then apply the [`WssHeartbeatActivation`] once
//! (WSS only), then `enable_progress()`, then loop `wait_progress(cap, write)`
//! -> `progress_io()` -> read/write. Nothing may configure or schedule a
//! heartbeat before the clear; the activation value is the only way to leave
//! response-only. Derive `cap` from `next_wss_heartbeat_wake` when it
//! is `Some`, and use a bounded fallback no larger than the local interval when
//! it is `None`; never leave the wait unbounded.
//!
//! ```text
//! // after the inner verification: clear the deadline, apply the one-shot
//! // WSS decision (WSS only), then enable progress.
//! loop {
//!     let cap = stream.next_wss_heartbeat_wake()
//!         .map_or(fallback_cap, |wake| fallback_cap.min(wake - now));
//!     match stream.wait_progress(cap, false) {
//!         Err(e) if e.kind() == WouldBlock || e.kind() == TimedOut => {}
//!         Err(e) => return Err(e),          // a real transport failure
//!         Ok(()) => {}
//!     }
//!     stream.progress_io()?;   // the only place a Ping is emitted; response-only
//!                              // mode answers peer Pings but originates none
//!     // then attempt the bounded read/write the loop wanted
//! }
//! ```
//!
//! A `wait_progress` timeout is the **normal** wake-up, not an error and not a
//! reason to return: it is exactly the moment `progress_io` must run, or the
//! keepalive can never be sent. On a Direct stream the same calls are
//! socket-level only: `wait_progress` is a Linux `poll` and returns
//! `Unsupported` on other platforms, and `progress_io` reports socket
//! readiness without any protocol keepalive. Callers must not treat that
//! difference as a failure of the loop.

use std::{
    fmt, io,
    net::{IpAddr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use crate::{
    TunnelError,
    error::UNTRUSTED_OUTER_CERTIFICATE,
    stream::{DeadlineIo, Duplex},
    tls::{OuterTlsAcceptor, OuterTlsConnector},
    v4_endpoint::V4Transport,
    ws::{self, WsError, WsKeepaliveInterval},
    ws_endpoint::{RedirectChain, WsEndpoint, WsEndpointError, WsEndpointResolver, WsScheme},
};

/// Per-attempt ceiling on resolved addresses, matching the existing bounded
/// resolver. A hostile answer cannot turn one dial into an unbounded scan.
pub const MAX_DIAL_ADDRESSES: usize = 16;

/// Some platforms read a zero `SO_RCVTIMEO`/`SO_SNDTIMEO` as "wait forever";
/// never install a zero budget.
const MIN_SOCKET_TIMEOUT: Duration = Duration::from_millis(1);

/// Why an outer transport could not be produced. Variants are the decisions
/// themselves so callers and tests can assert on the exact rule; no
/// peer-supplied text is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V4TransportError {
    /// The locator/scheme is not the class this adapter implements. Includes
    /// every `ws://`/`http://` plaintext-WebSocket alias.
    ClassMismatch,
    /// The upgrade redirect violated the shared URL, downgrade, loop or hop policy.
    Redirect(WsEndpointError),
    /// The configured inbound path is not a valid upgrade target.
    InvalidPath,
    /// An absolute deadline expired before an operation started.
    Deadline,
    /// An `Instant` could not represent the requested budget.
    BudgetOverflow,
    /// The TCP dial itself failed.
    Dial(io::ErrorKind),
    /// Name resolution failed, including resolver capacity or its deadline.
    Resolve(io::ErrorKind),
    /// I/O failed after the socket existed (outer TLS or upgrade).
    Io(io::ErrorKind),
    /// The outer-TLS seam refused or failed; details stay local to that layer.
    OuterTls(&'static str),
    /// Completed a browser HTTP page response; no tunnel session was created.
    HttpComplete,
    /// The WebSocket upgrade or framing boundary rejected the connection.
    Upgrade(WsError),
}

impl fmt::Display for V4TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClassMismatch => f.write_str("transport class mismatch"),
            Self::Redirect(error) => write!(f, "redirect rejected: {error}"),
            Self::InvalidPath => f.write_str("invalid WebSocket path"),
            Self::Deadline => f.write_str("handshake deadline exceeded"),
            Self::BudgetOverflow => f.write_str("handshake budget overflow"),
            Self::Dial(kind) => write!(f, "dial failed: {kind:?}"),
            Self::Resolve(kind) => write!(f, "resolution failed: {kind:?}"),
            Self::Io(kind) => write!(f, "transport I/O failed: {kind:?}"),
            Self::OuterTls(reason) => write!(f, "outer TLS rejected: {reason}"),
            Self::HttpComplete => {
                f.write_str("HTTP fallback page served; no tunnel session was created")
            }
            Self::Upgrade(error) => write!(f, "upgrade rejected: {error}"),
        }
    }
}

impl std::error::Error for V4TransportError {}

impl V4TransportError {
    fn io(kind: io::ErrorKind) -> Self {
        Self::Io(kind)
    }
}

/// Absolute deadline `budget` from now, rejecting a budget that cannot be
/// represented instead of panicking.
pub fn deadline_after(budget: Duration) -> Result<Instant, V4TransportError> {
    Instant::now()
        .checked_add(budget)
        .ok_or(V4TransportError::BudgetOverflow)
}

fn remaining(deadline: Instant) -> Result<Duration, V4TransportError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(V4TransportError::Deadline)
}

/// The role one end of a v4 session owns or proved.
///
/// This is a role class, not an identity and not a peer claim. The local value
/// must come from verified local configuration; the peer value must come from
/// the completed inner verification. [`Self::heartbeat_direction`] is
/// deliberately transport-neutral so the future Direct mux-level liveness
/// mechanism reuses exactly one rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRole {
    /// A Core endpoint (Core -> Core or Core -> Edge).
    Core,
    /// An Edge endpoint (Edge -> Core only).
    Edge,
}

impl SessionRole {
    /// The only heartbeat direction this role pair permits.
    ///
    /// The result is independent of which side dialled or accepted: a Core
    /// accepting a Core uses the same row as a Core dialling a Core. No
    /// interval, transport or timer is part of this decision.
    pub const fn heartbeat_direction(
        self,
        peer: Self,
    ) -> Result<HeartbeatDirection, HeartbeatRoleError> {
        match (self, peer) {
            (Self::Core, Self::Core) | (Self::Edge, Self::Core) => Ok(HeartbeatDirection::Active),
            // A Core must not originate heartbeat traffic toward an Edge.
            (Self::Core, Self::Edge) => Ok(HeartbeatDirection::ResponseOnly),
            // An Edge never accepts a v4 session, so Edge -> Edge cannot be an
            // authenticated topology.
            (Self::Edge, Self::Edge) => Err(HeartbeatRoleError::TopologyNotSupported),
        }
    }
}

/// Which side may originate heartbeat probes on one authenticated session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatDirection {
    /// This side originates periodic probes at its own local interval.
    Active,
    /// This side never originates a probe; it answers the peer's.
    ResponseOnly,
}

/// Why a role pair has no v4 heartbeat direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeartbeatRoleError {
    /// Edge -> Edge is not a v4 topology (an Edge never accepts a session).
    TopologyNotSupported,
}

impl HeartbeatRoleError {
    /// Static diagnostic text, with no peer input.
    pub const fn message(self) -> &'static str {
        match self {
            Self::TopologyNotSupported => "role pair is not a v4 session topology",
        }
    }
}

impl fmt::Display for HeartbeatRoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for HeartbeatRoleError {}

/// A one-shot decision that binds the authenticated roles to this endpoint's
/// own WSS interval.
///
/// There is no public constructor: the `from_verified_roles` constructor is
/// crate-visible, so only the tunnel's verified session driver can produce one
/// after the inner channel authenticated both roles. The value is not `Clone`
/// and [`Self::apply`] consumes it, so one connection cannot be activated
/// twice. It does not authenticate anything by itself and carries no state.
pub struct WssHeartbeatActivation {
    interval: WsKeepaliveInterval,
    direction: HeartbeatDirection,
}

impl WssHeartbeatActivation {
    /// Bind the role decision to this endpoint's own validated WSS interval.
    ///
    /// `local` is the verified local endpoint role and `peer` is the role the
    /// inner channel authenticated. A locator, listener, certificate name or
    /// `HELLO` claim must never be substituted for either role.
    #[allow(
        dead_code,
        reason = "the verified session driver composes this in the next slice"
    )]
    pub(crate) fn from_verified_roles(
        local: SessionRole,
        peer: SessionRole,
        interval: WsKeepaliveInterval,
    ) -> Result<Self, HeartbeatRoleError> {
        Ok(Self {
            direction: local.heartbeat_direction(peer)?,
            interval,
        })
    }

    /// The decided direction.
    pub const fn direction(&self) -> HeartbeatDirection {
        self.direction
    }

    /// The local interval this decision carries.
    pub const fn interval(&self) -> WsKeepaliveInterval {
        self.interval
    }

    /// Apply the decision once to the authenticated outer stream.
    ///
    /// The caller must have completed the inner verification and successfully
    /// cleared the handshake deadline. `Active` installs this endpoint's local
    /// interval as the periodic Ping schedule; `ResponseOnly` permanently leaves
    /// the stream answering peer Pings without originating any. A Direct stream
    /// has no WebSocket layer and its owner must not construct an activation;
    /// the transport-neutral direction may still drive mux-level liveness.
    pub fn apply(self, stream: &mut dyn Duplex) -> io::Result<()> {
        let interval = match self.direction {
            HeartbeatDirection::Active => Some(self.interval),
            HeartbeatDirection::ResponseOnly => None,
        };
        stream.configure_v4_wss_heartbeat(interval)
    }
}

impl fmt::Debug for WssHeartbeatActivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WssHeartbeatActivation")
            .field("direction", &self.direction)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// One outer connection: bytes plus the class that produced them.
///
/// Fields are private and there is no public constructor, so this value only
/// comes from the four paths below. It is not a session and cannot be turned
/// into one without an inner handshake.
pub struct TransportSession {
    stream: Box<dyn Duplex>,
    class: V4Transport,
    keepalive: Option<WsKeepaliveInterval>,
}

impl TransportSession {
    /// The class this connection was provisioned as. It is fixed by the path
    /// that produced the value, never by the socket or the first bytes.
    pub fn class(&self) -> V4Transport {
        self.class
    }

    /// This endpoint's validated WSS interval, stored for the future one-shot
    /// [`WssHeartbeatActivation`].
    ///
    /// `Some(interval)` is local policy, not an active timer: the stream starts
    /// response-only, so this value alone sends no Ping and schedules nothing.
    /// `None` means the Direct class: there is no WebSocket layer, so there is
    /// no WSS heartbeat. Direct's mux-level liveness is a separate mechanism
    /// that does not use this method.
    pub fn keepalive(&self) -> Option<WsKeepaliveInterval> {
        self.keepalive
    }

    /// The next instant at which the v4 owner must run [`Duplex::progress_io`]
    /// for the WSS heartbeat, if any.
    ///
    /// It is `None` for Direct, before the one-shot activation, and while the
    /// stream is response-only. The value caps a bounded `wait_progress`; it
    /// never makes the wait unbounded.
    pub fn next_heartbeat_wake(&self) -> Option<Instant> {
        self.stream.next_wss_heartbeat_wake()
    }

    /// Hand the outer byte stream to the explicitly configured inner channel.
    ///
    /// The handshake deadline remains armed (see the module limits); the
    /// consumer clears it after the inner handshake and every authorization
    /// check succeed, then applies the one-shot WSS heartbeat decision once, and
    /// only then enables progress. Capture [`Self::keepalive`] before this call:
    /// the activation carries that local interval and is the only place the v4
    /// WSS stream can learn it.
    pub fn into_stream(self) -> Box<dyn Duplex> {
        self.stream
    }

    /// Wrap an already-established byte stream into a `TransportSession` with the same class and keepalive policy.
    /// Used by upper-layer multiplexer wrappers (e.g. replaying a peeked byte for online invitation probing).
    pub fn wrap_stream(stream: Box<dyn Duplex>, class: V4Transport, keepalive: Option<WsKeepaliveInterval>) -> Self {
        Self { stream, class, keepalive }
    }
}

impl fmt::Debug for TransportSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportSession")
            .field("class", &self.class)
            .field("keepalive", &self.keepalive)
            .finish_non_exhaustive()
    }
}

/// Where the adapter obtains a TCP socket.
///
/// A dialer may choose among the addresses it is given and must respect the
/// deadline, but it cannot change the URL, TLS name, request path or class;
/// those are already fixed by the caller. Injecting this seam is what lets the
/// v4 owner share socket policy with its other listeners.
pub trait TransportDialer: Send + Sync {
    fn dial(&self, address: SocketAddr, deadline: Instant) -> io::Result<TcpStream>;

    /// Choose one connected TCP socket from `addresses`.
    ///
    /// The default keeps every injected or custom dialer on its own `dial`
    /// implementation, raced with the existing blocking batch helper. A custom
    /// `dial` cannot be cancelled, so that helper still waits out the current
    /// batch. [`SystemDialer`] overrides this with the bounded nonblocking
    /// race. Either path returns a TCP socket only: URL, Host, TLS name and
    /// the TLS handshake stay with the caller and are not raced here.
    fn connect_candidates(
        &self,
        addresses: &[SocketAddr],
        deadline: Instant,
    ) -> io::Result<TcpStream> {
        crate::endpoint_latency::connect_lowest_latency_with(
            addresses,
            deadline,
            |address, until| self.dial(address, until),
        )
    }
}

/// Select the best successful TCP handshake from bounded resolved addresses.
/// URL/TLS/Host identity remains owned by the original endpoint; failure sockets
/// are closed and the winning connected socket is reused for the handshake.
/// This stops at TCP. The caller performs TLS, if any, on the returned socket.
pub fn dial_lowest_latency(
    dialer: &dyn TransportDialer,
    addresses: &[SocketAddr],
    deadline: Instant,
) -> Result<TcpStream, V4TransportError> {
    if addresses.is_empty() {
        return Err(V4TransportError::Dial(io::ErrorKind::InvalidInput));
    }
    dialer
        .connect_candidates(addresses, deadline)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                V4TransportError::Deadline
            } else {
                V4TransportError::Dial(error.kind())
            }
        })
}

/// `TcpStream::connect_timeout` under the caller's remaining budget.
pub struct SystemDialer;

impl TransportDialer for SystemDialer {
    fn dial(&self, address: SocketAddr, deadline: Instant) -> io::Result<TcpStream> {
        let budget = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "dial deadline"))?;
        let tcp = TcpStream::connect_timeout(&address, budget)?;
        tcp.set_nodelay(true)?;
        Ok(tcp)
    }

    /// Production multi-address dial. Uses the existing nonblocking race
    /// (16-address cap, batches of 4, 12 global probes, absolute deadline)
    /// instead of a blocking closure per candidate. The winner is a plain TCP
    /// socket with `TCP_NODELAY`; read/write budgets are still installed by
    /// the caller before any TLS handshake.
    fn connect_candidates(
        &self,
        addresses: &[SocketAddr],
        deadline: Instant,
    ) -> io::Result<TcpStream> {
        let tcp = crate::endpoint_latency::connect_lowest_latency(addresses, deadline)?;
        tcp.set_nodelay(true)?;
        Ok(tcp)
    }
}

/// Install a per-operation socket budget before handing a raw socket to the
/// outer-TLS backend. This is a transport hint, not an absolute deadline: the
/// backend may perform several socket calls inside one `connect`/`accept`.
fn arm_socket_budget(tcp: &TcpStream, deadline: Instant) -> Result<(), V4TransportError> {
    let budget = remaining(deadline)?.max(MIN_SOCKET_TIMEOUT);
    tcp.set_read_timeout(Some(budget))
        .map_err(|error| V4TransportError::io(error.kind()))?;
    tcp.set_write_timeout(Some(budget))
        .map_err(|error| V4TransportError::io(error.kind()))
}

fn map_outer_tls(error: TunnelError) -> V4TransportError {
    match error {
        TunnelError::Timeout => V4TransportError::Deadline,
        TunnelError::Io(kind) => V4TransportError::Io(kind),
        TunnelError::Closed => V4TransportError::Io(io::ErrorKind::ConnectionAborted),
        // The connector reports a cut or stalled handshake by reason text.
        TunnelError::InnerTls("outer handshake reset") => {
            V4TransportError::Io(io::ErrorKind::ConnectionReset)
        }
        TunnelError::InnerTls("outer tls timeout") => V4TransportError::Deadline,
        TunnelError::InnerTls(reason @ UNTRUSTED_OUTER_CERTIFICATE) => {
            V4TransportError::OuterTls(reason)
        }
        _ => V4TransportError::OuterTls("outer TLS rejected the connection"),
    }
}

/// Dial the Direct class: TCP only, no outer TLS, no WebSocket, no probe.
///
/// The returned stream starts at the first byte the peer sends, which is the
/// inner channel's first byte; nothing is consumed here to guess a version.
/// Direct has no WebSocket layer, so this path neither sends WS control frames
/// nor enables OS TCP keepalive; mux-level liveness remains a separate,
/// transport-neutral mechanism.
pub fn dial_direct(
    dialer: &dyn TransportDialer,
    address: SocketAddr,
    deadline: Instant,
) -> Result<TransportSession, V4TransportError> {
    remaining(deadline)?;
    let tcp = dialer
        .dial(address, deadline)
        .map_err(|error| V4TransportError::Dial(error.kind()))?;
    remaining(deadline)?;
    Ok(TransportSession {
        stream: Box::new(DeadlineIo::new(tcp, deadline, false)),
        class: V4Transport::Direct,
        keepalive: None,
    })
}

/// Dial the Direct class from a `(host, port)` pair, resolving DNS hostnames
/// through the same bounded resolver and latency race WSS uses.
///
/// If `host` parses as an [`IpAddr`] it uses the exact plain [`dial_direct`]
/// single-socket path (resolver never consulted); a single resolved domain
/// address does the same.
/// Otherwise `resolver.resolve(host, port, deadline)` supplies the candidate
/// set (the resolver already caps at [`MAX_DIAL_ADDRESSES`], deduplicates and
/// follows A/AAAA/CNAME via the system resolver); an empty result is rejected
/// and the slice is raced exactly as in [`dial_wss`]. Wraps identically to
/// [`dial_direct`]: `class: V4Transport::Direct`, `keepalive: None`.
pub fn dial_direct_resolved(
    dialer: &dyn TransportDialer,
    resolver: &dyn WsEndpointResolver,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<TransportSession, V4TransportError> {
    remaining(deadline)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return dial_direct(dialer, SocketAddr::new(ip, port), deadline);
    }
    let addresses = resolver
        .resolve(host, port, deadline)
        .map_err(|error| V4TransportError::Resolve(error.kind()))?;
    if addresses.is_empty() || addresses.len() > MAX_DIAL_ADDRESSES {
        return Err(V4TransportError::Resolve(io::ErrorKind::InvalidInput));
    }
    remaining(deadline)?;
    let tcp = if addresses.len() == 1 {
        // Single resolved address: identical path to plain IP Direct.
        dialer
            .dial(addresses[0], deadline)
            .map_err(|error| V4TransportError::Dial(error.kind()))?
    } else {
        dial_lowest_latency(dialer, &addresses, deadline)?
    };
    remaining(deadline)?;
    Ok(TransportSession {
        stream: Box::new(DeadlineIo::new(tcp, deadline, false)),
        class: V4Transport::Direct,
        keepalive: None,
    })
}

/// Dial the WSS class: TCP, then outer TLS with the endpoint's own TLS name,
/// then the existing bounded HTTP/1.1 WebSocket upgrade.
///
/// `resolver` is only consulted when the endpoint carries no dial override, so
/// a pinned route is not re-resolved. Redirects reuse the bounded URL policy:
/// at most five hops, never a `wss` downgrade, never a loop, and one absolute
/// budget for every dial, TLS handshake and upgrade. Dial/Host/TLS overrides
/// never cross an origin boundary.
/// `keepalive` is the operator-provisioned local v4 WSS interval. It is stored
/// for the post-authentication one-shot activation and never defaulted here;
/// the upgraded `WsStream` itself starts response-only and originates nothing.
pub fn dial_wss(
    dialer: &dyn TransportDialer,
    resolver: &dyn WsEndpointResolver,
    endpoint: &WsEndpoint,
    outer: &dyn OuterTlsConnector,
    keepalive: WsKeepaliveInterval,
    deadline: Instant,
) -> Result<TransportSession, V4TransportError> {
    // Keep every redirect inside the original establishment budget. Endpoint
    // routing/name overrides survive only while the URL origin is unchanged.
    if endpoint.url().scheme() != WsScheme::Wss {
        return Err(V4TransportError::ClassMismatch);
    }
    let mut endpoint = endpoint.clone();
    let mut redirects = RedirectChain::new(&endpoint);
    loop {
        remaining(deadline)?;
        // The pinned route is a single validated address: a stack array
        // suffices, so the common override path allocates nothing for the
        // candidate set. Resolver results stay bounded (cap 16 in the
        // resolver) before they reach the same dial path.
        let single;
        let resolved;
        let addresses: &[SocketAddr] = match endpoint.dial_address() {
            Some(address) => {
                single = [address];
                &single
            }
            None => {
                resolved = resolver
                    .resolve(endpoint.url().host(), endpoint.url().port(), deadline)
                    .map_err(|error| V4TransportError::Resolve(error.kind()))?;
                &resolved
            }
        };
        remaining(deadline)?;
        let tcp = dial_lowest_latency(dialer, addresses, deadline)?;
        remaining(deadline)?;
        arm_socket_budget(&tcp, deadline)?;
        let stream = outer
            .connect(tcp, endpoint.tls_name())
            .map_err(map_outer_tls)?;
        remaining(deadline)?;
        let transport = DeadlineIo::new(stream, deadline, false);
        match ws::client_upgrade_until(
            transport,
            &endpoint.ws_host(),
            &endpoint.url().request_target(),
            deadline,
        ) {
            Ok(ws::ClientUpgrade::Established(stream)) => {
                remaining(deadline)?;
                return Ok(TransportSession {
                    // Unauthenticated connections remain response-only. The
                    // final transport still carries no Boreas identity claim.
                    stream: Box::new((*stream).with_v4_heartbeat()),
                    class: V4Transport::Wss,
                    keepalive: Some(keepalive),
                });
            }
            Ok(ws::ClientUpgrade::Redirect(location)) => {
                remaining(deadline)?;
                endpoint = redirects
                    .follow(&endpoint, &location)
                    .map_err(V4TransportError::Redirect)?;
            }
            Err(WsError::Timeout) => return Err(V4TransportError::Deadline),
            Err(error) => return Err(V4TransportError::Upgrade(error)),
        }
    }
}

/// Inbound Direct listener kind: one class, no HTTP, no TLS.
///
/// There is nothing to negotiate, so `accept` performs no I/O; it hands the
/// freshly accepted socket to the inner channel under one absolute deadline.
/// It sends no WS control frames and enables no OS TCP keepalive.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectIngress;

impl DirectIngress {
    pub const fn new() -> Self {
        Self
    }

    pub fn accept(
        self,
        tcp: TcpStream,
        deadline: Instant,
    ) -> Result<TransportSession, V4TransportError> {
        remaining(deadline)?;
        tcp.set_nodelay(true)
            .map_err(|error| V4TransportError::io(error.kind()))?;
        Ok(TransportSession {
            stream: Box::new(DeadlineIo::new(tcp, deadline, false)),
            class: V4Transport::Direct,
            keepalive: None,
        })
    }
}

/// Inbound WSS listener kind: one class, one configured path.
///
/// The path is validated once at construction and matched against the request
/// line of the bounded HTTP head **before** `101` is written; the existing
/// upgrade parser owns that check, so no second HTTP implementation exists here.
/// The interval is likewise fixed at construction and stored on every accepted
/// [`TransportSession`], but this listener's `WsStream` starts response-only: no
/// Ping is originated and no Pong deadline is armed until the verified session
/// driver activates the authenticated roles. It is a local policy: the dialing
/// peer provisions its own value independently, the two need not match, and
/// nothing negotiates or reconciles them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WssIngress {
    path: String,
    keepalive: WsKeepaliveInterval,
    fallback_page: bool,
}

impl WssIngress {
    /// Reject an unusable path now rather than serve every connection with a
    /// target that can never match.
    pub fn new(path: &str, keepalive: WsKeepaliveInterval) -> Result<Self, V4TransportError> {
        Self::new_with_fallback(path, keepalive, false)
    }

    pub fn new_with_fallback(
        path: &str,
        keepalive: WsKeepaliveInterval,
        fallback_page: bool,
    ) -> Result<Self, V4TransportError> {
        ws::validate_path(path).map_err(|_| V4TransportError::InvalidPath)?;
        Ok(Self {
            path: path.to_owned(),
            keepalive,
            fallback_page,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// The validated local interval this listener hands to accepted sessions;
    /// it is never a hidden default and cannot be zero
    /// (`WsKeepaliveInterval::new` rejects that). Storing it does not start a
    /// timer.
    pub fn keepalive(&self) -> WsKeepaliveInterval {
        self.keepalive
    }

    pub fn fallback_page(&self) -> bool {
        self.fallback_page
    }

    /// Terminate outer TLS, optionally answer a bounded HTTP page, otherwise
    /// complete the configured-path WebSocket upgrade. A page is not a tunnel
    /// session and is not returned to the authenticated dataplane.
    pub fn accept(
        self,
        tcp: TcpStream,
        outer: &dyn OuterTlsAcceptor,
        deadline: Instant,
    ) -> Result<TransportSession, V4TransportError> {
        remaining(deadline)?;
        tcp.set_nodelay(true)
            .map_err(|error| V4TransportError::io(error.kind()))?;
        arm_socket_budget(&tcp, deadline)?;
        let stream = outer.accept(tcp).map_err(map_outer_tls)?;
        remaining(deadline)?;
        let transport = DeadlineIo::new(stream, deadline, false);
        match ws::server_handshake_path_until(
            transport,
            deadline,
            Some(self.path.as_str()),
            self.fallback_page,
        ) {
            Ok(ws::ServerHandshake::Tunnel(stream)) => Ok(TransportSession {
                // Response-only until the inner channel authenticates a role.
                stream: Box::new((*stream).with_v4_heartbeat()),
                class: V4Transport::Wss,
                keepalive: Some(self.keepalive),
            }),
            // With fallback enabled a non-upgrade request is answered with the
            // immutable HTTP page and terminates outside the Boreas session.
            Ok(ws::ServerHandshake::HttpComplete(_)) => Err(V4TransportError::HttpComplete),
            Err(error) => Err(V4TransportError::Upgrade(error)),
        }
    }
}

#[cfg(test)]
mod tests;
