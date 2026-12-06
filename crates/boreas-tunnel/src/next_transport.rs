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
//! 3. **No redirects, initially.** `301`/`302`/`307`/`308` are refused and no
//!    second dial is attempted; a redirect is never a route change.
//! 4. **The WSS request path is checked before `101`.** The inbound accept
//!    reuses the existing bounded HTTP head parser and the configured path; a
//!    mismatch fails the upgrade instead of answering `101 Switching
//!    Protocols`. This module adds no HTTP server of its own.
//! 5. **Outer TLS is the existing seam.** [`dial_wss`]/[`WssIngress::accept`]
//!    call [`OuterTlsConnector::connect`] with the endpoint's own TLS name and
//!    [`OuterTlsAcceptor::accept`]; verification, SNI and the TLS 1.3 floor
//!    stay in that reviewed backend. This adapter can weaken neither, and has
//!    no branch that skips outer TLS.
//! 6. **The WSS keepalive interval is an explicit v4 input.** [`dial_wss`] and
//!    [`WssIngress::new`] take the already-validated
//!    [`WsKeepaliveInterval`] and apply it to the `WsStream` handed to the
//!    inner channel. There is no hidden default and no "keepalive off" switch:
//!    the 125-second default belongs to configuration
//!    (`WsKeepaliveInterval::default()`), so a caller that forgot to decide
//!    does not silently inherit one here. Direct has no WebSocket layer and
//!    therefore no protocol keepalive at all.
//!
//!    The interval is **per endpoint**, provisioned independently on each side;
//!    the two values need not match and are never negotiated or downgraded, so
//!    this is not a shared-session parameter.
//!
//! # Deliberate limits (not production acceptance)
//!
//! * No admission, connection counting, identity registration, keepalive
//!   *scheduling*, or shutdown ownership. The interval is stored, but the ping
//!   is emitted by the existing `Duplex::progress_io` implementation inside
//!   `WsStream`; this module starts no timer thread. The v4 listener owner must
//!   reserve its own credit *before* calling the accept methods, exactly as the
//!   v3 runtime reserves admission before outer TLS. Reusable seams stay
//!   reentrant on purpose; they own no global state.
//! * Deadlines are absolute at operation boundaries via the existing
//!   `DeadlineIo` wrapper, plus a per-operation socket budget handed to the
//!   outer-TLS backend. That backend may still loop inside one call, so this is
//!   not a hard mid-syscall cancellation; the owner-clone handshake guard that
//!   provides that lives in the v3 runtime and is not duplicated here. No
//!   weaker substitute is claimed.
//! * The returned stream is still *armed* with the handshake deadline. The
//!   consumer must run the inner handshake under that same budget and then call
//!   [`Duplex::clear_handshake_deadline`]; leaving it armed would turn a
//!   legitimately idle v4 link into a timeout.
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
//! | keepalive | [`Duplex::progress_io`] after [`Duplex::enable_progress`]: `WsStream` sends one bounded Ping when the configured interval has elapsed since the last wire write |
//!
//! Ordering matters and is not optional: run the inner handshake, then
//! `clear_handshake_deadline()` (the deadline wrapper refuses
//! `enable_progress` while armed, by design), then `enable_progress()`, then
//! loop `wait_progress(cap, write)` -> `progress_io()` -> read/write. Derive
//! `cap` from [`TransportSession::keepalive`] (the value the caller just
//! provisioned), never leave the wait unbounded: a cap no larger than the
//! interval is fine, because waking at the cap only delays a Ping by at most
//! that cap.
//!
//! ```text
//! loop {
//!     match stream.wait_progress(cap, false) {
//!         Err(e) if e.kind() == WouldBlock || e.kind() == TimedOut => {}
//!         Err(e) => return Err(e),          // a real transport failure
//!         Ok(()) => {}
//!     }
//!     stream.progress_io()?;                // the only place a Ping is emitted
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
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use crate::{
    TunnelError,
    next_endpoint::NextTransport,
    stream::{DeadlineIo, Duplex},
    tls::{OuterTlsAcceptor, OuterTlsConnector},
    ws::{self, WsError, WsKeepaliveInterval},
    ws_endpoint::{WsEndpoint, WsEndpointResolver, WsScheme},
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
pub enum NextTransportError {
    /// The locator/scheme is not the class this adapter implements. Includes
    /// every `ws://`/`http://` plaintext-WebSocket alias.
    ClassMismatch,
    /// The peer answered `3xx`. v4 does not follow redirects at all.
    RedirectRefused,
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
    /// The WebSocket upgrade or framing boundary rejected the connection.
    Upgrade(WsError),
}

impl fmt::Display for NextTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClassMismatch => f.write_str("transport class mismatch"),
            Self::RedirectRefused => f.write_str("redirect refused"),
            Self::InvalidPath => f.write_str("invalid WebSocket path"),
            Self::Deadline => f.write_str("handshake deadline exceeded"),
            Self::BudgetOverflow => f.write_str("handshake budget overflow"),
            Self::Dial(kind) => write!(f, "dial failed: {kind:?}"),
            Self::Resolve(kind) => write!(f, "resolution failed: {kind:?}"),
            Self::Io(kind) => write!(f, "transport I/O failed: {kind:?}"),
            Self::OuterTls(reason) => write!(f, "outer TLS rejected: {reason}"),
            Self::Upgrade(error) => write!(f, "upgrade rejected: {error}"),
        }
    }
}

impl std::error::Error for NextTransportError {}

impl NextTransportError {
    fn io(kind: io::ErrorKind) -> Self {
        Self::Io(kind)
    }
}

/// Absolute deadline `budget` from now, rejecting a budget that cannot be
/// represented instead of panicking.
pub fn deadline_after(budget: Duration) -> Result<Instant, NextTransportError> {
    Instant::now()
        .checked_add(budget)
        .ok_or(NextTransportError::BudgetOverflow)
}

fn remaining(deadline: Instant) -> Result<Duration, NextTransportError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(NextTransportError::Deadline)
}

/// One outer connection: bytes plus the class that produced them.
///
/// Fields are private and there is no public constructor, so this value only
/// comes from the four paths below. It is not a session and cannot be turned
/// into one without an inner handshake.
pub struct TransportSession {
    stream: Box<dyn Duplex>,
    class: NextTransport,
    keepalive: Option<WsKeepaliveInterval>,
}

impl TransportSession {
    /// The class this connection was provisioned as. It is fixed by the path
    /// that produced the value, never by the socket or the first bytes.
    pub fn class(&self) -> NextTransport {
        self.class
    }

    /// The scheduling policy of this connection, as a typed value.
    ///
    /// `Some(interval)` means the v4 owner may cap its idle `wait_progress`
    /// wait by that interval and must call [`Duplex::progress_io`] when the cap
    /// expires. `None` means the Direct class: there is no WebSocket layer, so
    /// there is no protocol keepalive to schedule.
    pub fn keepalive(&self) -> Option<WsKeepaliveInterval> {
        self.keepalive
    }

    /// Hand the outer byte stream to the explicitly configured inner channel.
    ///
    /// The handshake deadline remains armed (see the module limits); the
    /// consumer clears it after the inner handshake succeeds.
    pub fn into_stream(self) -> Box<dyn Duplex> {
        self.stream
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
}

/// Install a per-operation socket budget before handing a raw socket to the
/// outer-TLS backend. This is a transport hint, not an absolute deadline: the
/// backend may perform several socket calls inside one `connect`/`accept`.
fn arm_socket_budget(tcp: &TcpStream, deadline: Instant) -> Result<(), NextTransportError> {
    let budget = remaining(deadline)?.max(MIN_SOCKET_TIMEOUT);
    tcp.set_read_timeout(Some(budget))
        .map_err(|error| NextTransportError::io(error.kind()))?;
    tcp.set_write_timeout(Some(budget))
        .map_err(|error| NextTransportError::io(error.kind()))
}

fn map_outer_tls(error: TunnelError) -> NextTransportError {
    match error {
        TunnelError::Timeout => NextTransportError::Deadline,
        TunnelError::Io(kind) => NextTransportError::Io(kind),
        TunnelError::Closed => NextTransportError::Io(io::ErrorKind::ConnectionAborted),
        _ => NextTransportError::OuterTls("outer TLS rejected the connection"),
    }
}

/// Dial the Direct class: TCP only, no outer TLS, no WebSocket, no probe.
///
/// The returned stream starts at the first byte the peer sends, which is the
/// inner channel's first byte; nothing is consumed here to guess a version.
pub fn dial_direct(
    dialer: &dyn TransportDialer,
    address: SocketAddr,
    deadline: Instant,
) -> Result<TransportSession, NextTransportError> {
    remaining(deadline)?;
    let tcp = dialer
        .dial(address, deadline)
        .map_err(|error| NextTransportError::Dial(error.kind()))?;
    remaining(deadline)?;
    Ok(TransportSession {
        stream: Box::new(DeadlineIo::new(tcp, deadline, false)),
        class: NextTransport::Direct,
        keepalive: None,
    })
}

/// Dial the WSS class: TCP, then outer TLS with the endpoint's own TLS name,
/// then the existing bounded HTTP/1.1 WebSocket upgrade.
///
/// `resolver` is only consulted when the endpoint carries no dial override, so
/// a pinned route is not re-resolved. Redirects are refused, not followed.
/// `keepalive` is the operator-provisioned v4 WSS policy; it is applied to the
/// upgraded `WsStream`, never defaulted here.
pub fn dial_wss(
    dialer: &dyn TransportDialer,
    resolver: &dyn WsEndpointResolver,
    endpoint: &WsEndpoint,
    outer: &dyn OuterTlsConnector,
    keepalive: WsKeepaliveInterval,
    deadline: Instant,
) -> Result<TransportSession, NextTransportError> {
    // `ws://` and the `http://` alias parse as `WsScheme::Ws`: a plaintext
    // WebSocket is not a v4 class and must not be reachable from here.
    if endpoint.url().scheme() != WsScheme::Wss {
        return Err(NextTransportError::ClassMismatch);
    }
    remaining(deadline)?;
    let addresses = match endpoint.dial_address() {
        Some(address) => vec![address],
        None => resolver
            .resolve(endpoint.url().host(), endpoint.url().port(), deadline)
            .map_err(|error| NextTransportError::Resolve(error.kind()))?,
    };
    let mut last = io::ErrorKind::NotFound;
    let mut connected = None;
    for address in addresses.into_iter().take(MAX_DIAL_ADDRESSES) {
        match dialer.dial(address, deadline) {
            Ok(tcp) => {
                connected = Some(tcp);
                break;
            }
            Err(error) => last = error.kind(),
        }
        // A budget consumed by failed attempts is a deadline, not a dial error.
        remaining(deadline)?;
    }
    let tcp = connected.ok_or(NextTransportError::Dial(last))?;

    remaining(deadline)?;
    arm_socket_budget(&tcp, deadline)?;
    let stream = outer
        .connect(tcp, endpoint.tls_name())
        .map_err(map_outer_tls)?;
    remaining(deadline)?;
    let transport = DeadlineIo::new(stream, deadline, false);
    // The upgrade runs entirely inside the deadline-armed outer stream, and a
    // `3xx` is terminal: the socket is dropped below and never redialled.
    match ws::client_upgrade_until(
        transport,
        &endpoint.ws_host(),
        &endpoint.url().request_target(),
        deadline,
    ) {
        Ok(ws::ClientUpgrade::Established(stream)) => Ok(TransportSession {
            stream: Box::new((*stream).with_keepalive(keepalive)),
            class: NextTransport::Wss,
            keepalive: Some(keepalive),
        }),
        Ok(ws::ClientUpgrade::Redirect(_)) => Err(NextTransportError::RedirectRefused),
        Err(error) => Err(NextTransportError::Upgrade(error)),
    }
}

/// Inbound Direct listener kind: one class, no HTTP, no TLS.
///
/// There is nothing to negotiate, so `accept` performs no I/O; it hands the
/// freshly accepted socket to the inner channel under one absolute deadline.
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
    ) -> Result<TransportSession, NextTransportError> {
        remaining(deadline)?;
        tcp.set_nodelay(true)
            .map_err(|error| NextTransportError::io(error.kind()))?;
        Ok(TransportSession {
            stream: Box::new(DeadlineIo::new(tcp, deadline, false)),
            class: NextTransport::Direct,
            keepalive: None,
        })
    }
}

/// Inbound WSS listener kind: one class, one configured path.
///
/// The path is validated once at construction and matched against the request
/// line of the bounded HTTP head **before** `101` is written; the existing
/// upgrade parser owns that check, so no second HTTP implementation exists here.
/// The keepalive interval is likewise fixed at construction and applied to this
/// listener's `WsStream`. It is a local policy: the dialing peer provisions its
/// own value independently, the two need not match, and nothing negotiates or
/// reconciles them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WssIngress {
    path: String,
    keepalive: WsKeepaliveInterval,
}

impl WssIngress {
    /// Reject an unusable path now rather than serve every connection with a
    /// target that can never match.
    pub fn new(path: &str, keepalive: WsKeepaliveInterval) -> Result<Self, NextTransportError> {
        ws::validate_path(path).map_err(|_| NextTransportError::InvalidPath)?;
        Ok(Self {
            path: path.to_owned(),
            keepalive,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// The validated interval this listener applies; it is never a hidden
    /// default and cannot be zero (`WsKeepaliveInterval::new` rejects that).
    pub fn keepalive(&self) -> WsKeepaliveInterval {
        self.keepalive
    }

    /// Terminate outer TLS with the configured acceptor, then upgrade.
    ///
    /// The static-fallback response path is deliberately disabled
    /// (`fallback = false`), so a non-upgrade request is rejected rather than
    /// answered with a page: this seam never produces a non-tunnel success.
    pub fn accept(
        self,
        tcp: TcpStream,
        outer: &dyn OuterTlsAcceptor,
        deadline: Instant,
    ) -> Result<TransportSession, NextTransportError> {
        remaining(deadline)?;
        tcp.set_nodelay(true)
            .map_err(|error| NextTransportError::io(error.kind()))?;
        arm_socket_budget(&tcp, deadline)?;
        let stream = outer.accept(tcp).map_err(map_outer_tls)?;
        remaining(deadline)?;
        let transport = DeadlineIo::new(stream, deadline, false);
        match ws::server_handshake_path_until(transport, deadline, Some(self.path.as_str()), false)
        {
            Ok(ws::ServerHandshake::Tunnel(stream)) => Ok(TransportSession {
                stream: Box::new((*stream).with_keepalive(self.keepalive)),
                class: NextTransport::Wss,
                keepalive: Some(self.keepalive),
            }),
            // Unreachable with `fallback = false`; fail closed rather than
            // inventing a second, non-tunnel return type.
            Ok(ws::ServerHandshake::HttpComplete(_)) => {
                Err(NextTransportError::Upgrade(WsError::BadUpgrade))
            }
            Err(error) => Err(NextTransportError::Upgrade(error)),
        }
    }
}

#[cfg(test)]
mod tests;
