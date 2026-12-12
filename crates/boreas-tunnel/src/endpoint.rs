//! Explicit outer-transport boundary. Direct TCP never constructs outer TLS;
//! WSS is available only for an explicitly provisioned CDN ingress/origin.
//! This is local endpoint metadata, not a new on-wire negotiation.

use std::{net::{SocketAddr, TcpStream}, ops::Deref, time::Instant};

use crate::{AcceptedSession, ClientTarget, InnerTlsConnector, LinkClient, LinkServer,
    OuterTlsAcceptor, OuterTlsConnector, PeerIdentity, SessionPolicy, TunnelError,
    resource::Admission};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EndpointTransport {
    #[default]
    Direct,
    CdnWss,
}

/// A locator plus its operator-provisioned transport class. Socket addresses,
/// ports, TLS names and redirects cannot promote a Direct endpoint to CDN.
#[derive(Clone, Debug)]
pub struct Endpoint {
    target: ClientTarget,
    transport: EndpointTransport,
}

impl Endpoint {
    pub fn direct(address: SocketAddr) -> Self {
        Self { target: ClientTarget { address, ws_host: String::new(),
            tls_server_name: String::new(), path: String::new() },
            transport: EndpointTransport::Direct }
    }

    pub fn cdn_wss(mut target: ClientTarget) -> Result<Self, TunnelError> {
        if target.tls_server_name.is_empty() || target.ws_host.is_empty() {
            return Err(TunnelError::Unsupported("CDN WSS requires an explicit TLS name and Host"));
        }
        crate::ws::validate_path(&target.path)?;
        // One canonical Host for every comparison: the default wss port is omitted.
        target.ws_host = crate::ws_endpoint::canonical_authority(
            &target.ws_host,
            crate::ws_endpoint::WsScheme::Wss,
        )
        .map_err(|_| TunnelError::Unsupported("CDN WSS Host is invalid"))?;
        Ok(Self { target, transport: EndpointTransport::CdnWss })
    }

    pub fn transport(&self) -> EndpointTransport { self.transport }
    pub fn target(&self) -> &ClientTarget { &self.target }

    /// The factory is deliberately lazy: Direct never loads CA files or
    /// creates a TLS connector, even when credentials are installed nearby.
    pub fn link_client<O: OuterTlsConnector + 'static>(
        &self,
        inner: Box<dyn InnerTlsConnector>,
        outer: &dyn Fn() -> Result<O, TunnelError>,
    ) -> Result<LinkClient, TunnelError> {
        Ok(match self.transport {
            EndpointTransport::Direct => LinkClient::new_direct(inner),
            EndpointTransport::CdnWss => LinkClient::new(Box::new(outer()?), inner),
        })
    }
}

impl Deref for Endpoint {
    type Target = ClientTarget;
    fn deref(&self) -> &ClientTarget { &self.target }
}

/// A listener is provisioned independently from its outgoing endpoints; mixed
/// Direct/CDN relays therefore cannot accidentally inherit outer TLS.
#[derive(Clone, Copy)]
pub enum Ingress<'a> {
    Direct,
    CdnOrigin(&'a dyn OuterTlsAcceptor),
}

impl Ingress<'_> {
    pub fn accept_until(
        self, server: &LinkServer, tcp: TcpStream, policy: SessionPolicy,
        deadline: Instant, admission: &Admission,
    ) -> Result<AcceptedSession, TunnelError> {
        self.accept_with_policy(server, tcp, deadline, admission, |_| Ok(policy))
    }

    /// Select policy only from the already-authenticated PQ SPKI identity.
    /// Unknown, stale or revoked identities must be rejected by the selector;
    /// no SessionHello claims or remote address reach this authorization seam.
    pub fn accept_with_policy(
        self, server: &LinkServer, tcp: TcpStream, deadline: Instant,
        admission: &Admission,
        policy: impl FnOnce(PeerIdentity) -> Result<SessionPolicy, TunnelError>,
    ) -> Result<AcceptedSession, TunnelError> {
        match self {
            Self::Direct => server.accept_direct_stream_with_policy(tcp, deadline, admission, policy),
            Self::CdnOrigin(outer) => server.accept_tls_stream_with_policy(tcp, outer, deadline, admission, policy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_has_no_tls_or_websocket_metadata() {
        let endpoint = Endpoint::direct("127.0.0.1:443".parse().unwrap());
        assert_eq!(endpoint.transport(), EndpointTransport::Direct);
        assert!(endpoint.tls_server_name.is_empty());
        assert!(endpoint.ws_host.is_empty());
        assert!(endpoint.path.is_empty());
    }
    #[test]
    fn cdn_marker_does_not_replace_required_wss_parameters() {
        let target = Endpoint::direct("127.0.0.1:443".parse().unwrap());
        assert!(Endpoint::cdn_wss(target.target().clone()).is_err());
    }
    #[test]
    fn direct_never_constructs_outer_tls() {
        use crate::tls::{TestOnlyPlaintextOuter, TestOnlyPlaintextTls};
        let peer = PeerIdentity::legacy_default([1; 16], 1, 1, boreas_crypto::NodeRole::Core);
        let endpoint = Endpoint::direct("127.0.0.1:443".parse().unwrap());
        let outer = || -> Result<TestOnlyPlaintextOuter, TunnelError> {
            panic!("Direct must not create outer TLS")
        };
        let client = endpoint.link_client(Box::new(TestOnlyPlaintextTls { peer }), &outer).unwrap();
        assert_eq!(client.mode(), crate::TransportMode::Direct);
    }
}
