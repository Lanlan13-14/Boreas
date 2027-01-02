//! Offline v4 transport startup plan.
//!
//! A [`RuntimePlan`] is a pure projection of an already validated [`Config`]:
//! it opens no socket, reads no file, resolves no name, loads no key material
//! and starts no daemon. The future CLI uses it to provision the exact listener
//! or dial target; the plan is not evidence that a transport is running.
//!
//! Core is the attachment authority and the only role that listens. A Core plan
//! therefore owns ingress plus the local ping policy for both transports, while
//! an Edge plan owns one outgoing target and no listener at all.
//!
//! Two independent local intervals are carried:
//!
//! * `wss_ping_interval` for WebSocket control Pings;
//! * `direct_ping_interval` for authenticated v4 `PING`/`PONG` inside the
//!   tunnel, never an OS TCP keepalive.
//!
//! Core keeps both exact values for Core-to-Core links. Edge keeps only the
//! interval of its selected endpoint transport. The plan never activates a
//! timer, never names an authenticated role, never negotiates or adopts a peer
//! value, and never substitutes one transport's interval for the other.
//!
//! WSS ingress is response-only in this plan: [`WssIngress::accept`] answers
//! peer control frames but originates no Ping and arms no timer until a
//! separate verified-role driver activates the local interval. Core egress and
//! Edge egress likewise carry local policy only; the runtime must not start a
//! timer until it has verified the role pair (Core-to-Core on a Core,
//! Edge-to-Core on an Edge). `Config::role` is a document shape, not an
//! authorization; this plan never compares it with a verified identity and
//! never treats a locator as a grant.
//!
//! Inline TLS material is borrowed from the model, never copied, and
//! [`fmt::Debug`] never renders its bytes.

#![allow(
    dead_code,
    reason = "the v4 runtime wiring consumes this plan in the next layer"
)]

use std::{fmt, net::SocketAddr};

use boreas_tunnel::{
    v4_endpoint::{V4Endpoint, V4Transport},
    v4_transport::{DirectIngress, WssIngress},
    ws::WsKeepaliveInterval,
    ws_endpoint::WsEndpoint,
};

use super::model::{
    Body, Config, Core as CoreBody, Edge as EdgeBody, Endpoint, EndpointKind, Role, TlsMaterial,
    Transport,
};

/// Why an already validated model could not be projected into a transport plan.
///
/// These are internal-consistency failures, not a second schema: the guarded v4
/// loader has already accepted the document. No variant carries operator text
/// or secret bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    /// `Config::role` and the typed body shape disagree.
    RoleBodyMismatch,
    /// A typed locator no longer matches its declared transport.
    Locator,
    /// The selected transport's validated local ping interval is absent.
    PingIntervalMissing,
    /// A WSS listener has no inline TLS material.
    WssTlsMissing,
    /// `WssIngress::new` rejected the already validated advertised path.
    WssPath,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RoleBodyMismatch => "configuration role and body disagree",
            Self::Locator => "validated locator does not match its transport",
            Self::PingIntervalMissing => {
                "validated ping interval is missing for the selected transport"
            }
            Self::WssTlsMissing => "WSS listener is missing inline TLS material",
            Self::WssPath => "validated WSS path was rejected",
        })
    }
}

impl std::error::Error for PlanError {}

/// Role-partitioned transport startup plan.
#[derive(Debug)]
pub enum RuntimePlan<'a> {
    /// Core: one or two ingress listeners plus both local ping values.
    Core(CorePlan<'a>),
    /// Edge: one outgoing target, never a listener.
    Edge(EdgePlan),
}

impl<'a> RuntimePlan<'a> {
    /// Project a validated configuration into its startup transport plan.
    ///
    /// This borrows the configuration only. It performs no I/O, starts no
    /// timer and grants no authority to any endpoint.
    pub fn new(config: &'a Config) -> Result<Self, PlanError> {
        match (&config.body, config.role) {
            (Body::Core(core), Role::Core) => Ok(Self::Core(CorePlan::new(config, core)?)),
            (Body::Edge(edge), Role::Edge) => Ok(Self::Edge(EdgePlan::new(config, edge)?)),
            _ => Err(PlanError::RoleBodyMismatch),
        }
    }

    pub fn role(&self) -> Role {
        match self {
            Self::Core(_) => Role::Core,
            Self::Edge(_) => Role::Edge,
        }
    }

    pub fn as_core(&self) -> Option<&CorePlan<'a>> {
        match self {
            Self::Core(core) => Some(core),
            Self::Edge(_) => None,
        }
    }

    pub fn as_edge(&self) -> Option<&EdgePlan> {
        match self {
            Self::Edge(edge) => Some(edge),
            Self::Core(_) => None,
        }
    }
}

/// Core transport startup plan.
///
/// One or two listeners, each exactly one transport on its own socket.
/// Proposal §4.1: either listener, once enabled, is a full-service entry.
/// Stream class is chosen after the transport session exists; this plan must
/// not attach a service-specific port or drop a class because the other
/// transport is absent. Both ping values are the exact validated local policy.
/// They become schedulable only after the runtime has authenticated a
/// Core-to-Core session; an Edge peer must be answered but never receives the
/// Core's initiating interval.
#[derive(Debug)]
pub struct CorePlan<'a> {
    ingress: Vec<CoreIngress<'a>>,
    direct_ping_interval: WsKeepaliveInterval,
    wss_ping_interval: WsKeepaliveInterval,
}

impl<'a> CorePlan<'a> {
    fn new(config: &'a Config, core: &'a CoreBody) -> Result<Self, PlanError> {
        // A Core always has both local values, even when every listener uses
        // only one transport: it may open the other transport at runtime.
        let direct_ping_interval = config
            .direct_ping_interval
            .ok_or(PlanError::PingIntervalMissing)?;
        let wss_ping_interval = config
            .wss_ping_interval
            .ok_or(PlanError::PingIntervalMissing)?;
        let mut ingress = Vec::with_capacity(core.listeners.len());
        for listener in &core.listeners {
            let bind = listener.bind.socket();
            ingress.push(match listener.transport {
                Transport::Direct => CoreIngress::Direct {
                    bind,
                    ingress: DirectIngress::new(),
                },
                Transport::Wss => {
                    let material = listener.tls.as_ref().ok_or(PlanError::WssTlsMissing)?;
                    let locator = parse_locator(&listener.advertise)?;
                    let url = locator.wss_url().ok_or(PlanError::Locator)?;
                    // `WssIngress` stores the local value for a later verified
                    // activation, but `accept` itself is response-only.
                    let ingress = WssIngress::new_with_fallback(
                        url.path(),
                        wss_ping_interval,
                        listener.fallback_page,
                    )
                    .map_err(|_| PlanError::WssPath)?;
                    CoreIngress::Wss {
                        bind,
                        ingress,
                        tls: WssTls { material },
                    }
                }
            });
        }
        Ok(Self {
            ingress,
            direct_ping_interval,
            wss_ping_interval,
        })
    }

    /// Listeners in declared order; the validated schema owns the one-or-two rule.
    pub fn ingress(&self) -> &[CoreIngress<'a>] {
        &self.ingress
    }

    /// Exact local Direct interval for authenticated v4 `PING`/`PONG`.
    ///
    /// This is unverified local policy, not an active timer. The runtime may
    /// use it only after a Core-to-Core session is authenticated; Direct
    /// heartbeat never becomes an OS TCP keepalive.
    pub fn direct_ping_interval(&self) -> WsKeepaliveInterval {
        self.direct_ping_interval
    }

    /// Exact local WebSocket Ping interval.
    ///
    /// This is unverified local policy, not an active timer. The runtime may
    /// use it only after a Core-to-Core session is authenticated. WSS ingress
    /// starts response-only and never originates a Ping before that point.
    pub fn wss_ping_interval(&self) -> WsKeepaliveInterval {
        self.wss_ping_interval
    }

    /// Build the dial target for a Core endpoint that the caller has already
    /// authenticated and authorized as another Core.
    ///
    /// The locator contributes only a Direct address or a canonical WSS URL.
    /// It never contributes authority. The returned interval is this Core's
    /// local policy for the selected transport; it becomes active only after
    /// the runtime verifies the Core-to-Core role pair. This method neither
    /// schedules nor negotiates anything.
    pub fn egress(&self, authorized_core: &V4Endpoint) -> Result<Egress, PlanError> {
        egress_from(
            authorized_core,
            Some(self.direct_ping_interval),
            Some(self.wss_ping_interval),
        )
    }
}

/// One Core listener, already converted to the transport adapter that will
/// accept on its bind socket.
///
/// Ingress is unverified startup state: neither variant carries an active
/// heartbeat schedule. For WSS, the adapter holds the local interval only so a
/// later verified-role driver can activate it; `accept` remains response-only.
/// For Direct, heartbeat is a post-authentication mux concern and is not
/// attached to this ingress at all.
#[derive(Debug)]
pub enum CoreIngress<'a> {
    /// Plain TCP: `DirectIngress::accept` hands the socket to the inner channel.
    Direct {
        bind: SocketAddr,
        ingress: DirectIngress,
    },
    /// Outer TLS plus HTTP upgrade with the path fixed at startup.
    Wss {
        bind: SocketAddr,
        ingress: WssIngress,
        /// Inline material borrowed from the validated configuration.
        tls: WssTls<'a>,
    },
}

impl<'a> CoreIngress<'a> {
    pub fn bind(&self) -> SocketAddr {
        match self {
            Self::Direct { bind, .. } | Self::Wss { bind, .. } => *bind,
        }
    }

    pub fn transport(&self) -> Transport {
        match self {
            Self::Direct { .. } => Transport::Direct,
            Self::Wss { .. } => Transport::Wss,
        }
    }

    /// Plain TCP adapter. Direct heartbeat is activated later by the mux after
    /// role verification, not by this ingress.
    pub fn as_direct(&self) -> Option<DirectIngress> {
        match self {
            Self::Direct { ingress, .. } => Some(*ingress),
            Self::Wss { .. } => None,
        }
    }

    /// Response-only WSS startup adapter. The adapter's stored interval is
    /// local policy for a later verified activation, not a running timer.
    pub fn as_wss(&self) -> Option<&WssIngress> {
        match self {
            Self::Wss { ingress, .. } => Some(ingress),
            Self::Direct { .. } => None,
        }
    }

    pub fn tls(&self) -> Option<&WssTls<'a>> {
        match self {
            Self::Wss { tls, .. } => Some(tls),
            Self::Direct { .. } => None,
        }
    }
}

/// Borrowed inline TLS material for one WSS ingress.
///
/// No bytes are copied. The accessors exist only for the future TLS acceptor
/// provisioning step, which must not log them either; [`fmt::Debug`] is
/// redacted.
#[derive(Clone, Copy)]
pub struct WssTls<'a> {
    material: &'a TlsMaterial,
}

impl WssTls<'_> {
    pub fn certificate_chain(&self) -> &str {
        self.material.certificate_chain.as_str()
    }

    pub fn private_key(&self) -> &str {
        self.material.private_key.expose()
    }
}

impl fmt::Debug for WssTls<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WssTls")
            .field("certificate_chain", &"<redacted>")
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Edge transport startup plan.
///
/// An Edge attaches to a Core; it has no listener and therefore no ingress
/// value to provision. Only the selected endpoint transport contributes an
/// interval; the unselected model field remains `None` and is never invented
/// here.
#[derive(Debug)]
pub struct EdgePlan {
    outgoing: Egress,
    /// Preferred first (`endpoint`), then validated fallback domains in
    /// configuration order. Always has at least one element.
    candidates: Vec<Egress>,
}

impl EdgePlan {
    fn new(config: &Config, edge: &EdgeBody) -> Result<Self, PlanError> {
        let mut candidates = Vec::with_capacity(1 + edge.endpoints.len());
        for endpoint in std::iter::once(&edge.endpoint).chain(edge.endpoints.iter()) {
            let locator = parse_locator(endpoint)?;
            candidates.push(egress_from(
                &locator,
                config.direct_ping_interval,
                config.wss_ping_interval,
            )?);
        }
        let outgoing = candidates.first().ok_or(PlanError::Locator)?.clone();
        Ok(Self { outgoing, candidates })
    }

    /// The preferred outgoing target (`endpoint`).
    pub fn outgoing(&self) -> &Egress {
        &self.outgoing
    }

    /// All ordered outgoing candidates (preferred domain first, then
    /// configured fallback domains).
    pub fn outgoing_all(&self) -> &[Egress] {
        &self.candidates
    }
}

/// One outgoing target, shared by Edge and Core egress.
///
/// Both variants carry the exact local interval for their own transport. The
/// value is unverified local policy: the runtime must not start a timer until
/// it has authenticated the expected role pair, and it must never adopt or
/// negotiate a peer's interval. Direct heartbeat uses authenticated v4
/// `PING`/`PONG` inside the tunnel, not an OS TCP keepalive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Egress {
    /// Direct target host, taken from the canonical locator. For a numeric
    /// locator this is the IP literal's canonical string; for a domain
    /// locator it is the lowercase canonical DNS hostname. Dialling resolves
    /// a hostname via the system resolver with the same multi-IP race as WSS.
    Direct {
        host: String,
        port: u16,
        /// Exact local Direct `PING`/`PONG` interval.
        ping_interval: WsKeepaliveInterval,
    },
    /// WSS endpoint with the exact local WebSocket Ping interval.
    Wss {
        endpoint: WsEndpoint,
        /// Exact local WebSocket Ping interval.
        ping_interval: WsKeepaliveInterval,
    },
}

impl Egress {
    pub fn transport(&self) -> Transport {
        match self {
            Self::Direct { .. } => Transport::Direct,
            Self::Wss { .. } => Transport::Wss,
        }
    }

    /// `Some((host, port))` for any Direct egress: an IP-literal host
    /// string for numeric locators, or the canonical DNS hostname for
    /// domain locators. `None` for WSS.
    pub fn direct_host_port(&self) -> Option<(&str, u16)> {
        match self {
            Self::Direct { host, port, .. } => Some((host.as_str(), *port)),
            Self::Wss { .. } => None,
        }
    }

    /// `Some` only when the Direct host is a literal IP address. A domain
    /// Direct egress deliberately has no `SocketAddr` until resolution.
    pub fn direct_address(&self) -> Option<SocketAddr> {
        match self {
            Self::Direct { host, port, .. } => {
                host.parse().ok().map(|ip| SocketAddr::new(ip, *port))
            }
            Self::Wss { .. } => None,
        }
    }

    pub fn wss(&self) -> Option<(&WsEndpoint, WsKeepaliveInterval)> {
        match self {
            Self::Wss {
                endpoint,
                ping_interval,
            } => Some((endpoint, *ping_interval)),
            Self::Direct { .. } => None,
        }
    }

    /// The exact local interval for this egress's selected transport.
    pub fn ping_interval(&self) -> WsKeepaliveInterval {
        match self {
            Self::Direct { ping_interval, .. } | Self::Wss { ping_interval, .. } => *ping_interval,
        }
    }
}

/// Reparse a canonical model locator and confirm its recorded kind still
/// matches. `V4Endpoint` remains the only locator grammar.
fn parse_locator(endpoint: &Endpoint) -> Result<V4Endpoint, PlanError> {
    let parsed: V4Endpoint = endpoint.as_str().parse().map_err(|_| PlanError::Locator)?;
    let expected = match endpoint.kind() {
        EndpointKind::Direct => V4Transport::Direct,
        EndpointKind::Wss => V4Transport::Wss,
    };
    if parsed.transport() != expected {
        return Err(PlanError::Locator);
    }
    Ok(parsed)
}

/// Classify an already typed locator and attach the local interval for its
/// transport. A missing interval is an error, never a default and never a
/// fallback to the other transport's value.
fn egress_from(
    locator: &V4Endpoint,
    direct_ping_interval: Option<WsKeepaliveInterval>,
    wss_ping_interval: Option<WsKeepaliveInterval>,
) -> Result<Egress, PlanError> {
    match locator.transport() {
        V4Transport::Direct => {
            let (host, port) = locator.direct_host_port().ok_or(PlanError::Locator)?;
            Ok(Egress::Direct {
                host: host.into_owned(),
                port,
                ping_interval: direct_ping_interval.ok_or(PlanError::PingIntervalMissing)?,
            })
        }
        V4Transport::Wss => {
            let ping_interval = wss_ping_interval.ok_or(PlanError::PingIntervalMissing)?;
            let url = locator.wss_url().ok_or(PlanError::Locator)?.clone();
            // No dial-address, Host or TLS-name override: the canonical
            // `V4Endpoint` URL is the whole WSS target.
            Ok(Egress::Wss {
                endpoint: WsEndpoint::new(url),
                ping_interval,
            })
        }
    }
}

#[cfg(test)]
mod tests;
