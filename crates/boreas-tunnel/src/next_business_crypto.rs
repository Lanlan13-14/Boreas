//! Real PQ E2E handshake over one independently pumped BUSINESS pipe.
//! The PQ protocol uses signed ML-DSA identities, not X.509 on the wire.
//! `PeerIdentityExtractor` must resolve only current verified PKI identities;
//! the caller must separately bind fresh access, address and ACL evidence.

use crate::{
    next_business_pipe::BusinessPipe,
    tls::{PeerIdentity, PeerIdentityExtractor},
};
use boreas_crypto::{
    Policy,
    pq_wg::{PqWgAcceptor, PqWgConnector, PqWgIdentity, PqWgLayer, PqWgPeerResolver, PqWgStream},
};
use openssl::sha::sha256;
use std::{io::Write, sync::Arc};

struct Resolver(Arc<dyn PeerIdentityExtractor>);
impl PqWgPeerResolver for Resolver {
    fn resolve_spki_hash(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        self.0.resolve_spki_hash(hash).map(|(key, _)| key)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakeError {
    Setup,
    Identity,
    Handshake,
    Timeout,
}

/// Private stream and identity fields prevent bypassing handshake verification.
pub struct VerifiedBusinessCrypto {
    pub(crate) stream: PqWgStream<BusinessPipe>,
    pub(crate) local: PeerIdentity,
    pub(crate) peer: PeerIdentity,
}
impl VerifiedBusinessCrypto {
    pub fn local(&self) -> PeerIdentity {
        self.local
    }
    pub fn peer(&self) -> PeerIdentity {
        self.peer
    }
    pub fn fence(&self) -> crate::next_business_pipe::SessionFence {
        self.stream.get_ref().fence()
    }
}

/// The local signing key and expected peer must both resolve exactly to
/// verified, policy-bound identities, not self-asserted wire claims.
pub struct BusinessCrypto {
    connector: PqWgConnector,
    acceptor: PqWgAcceptor,
    extractor: Arc<dyn PeerIdentityExtractor>,
    local: PeerIdentity,
    expected: PeerIdentity,
}
impl BusinessCrypto {
    pub fn new(
        identity: PqWgIdentity,
        local: PeerIdentity,
        expected: PeerIdentity,
        extractor: Arc<dyn PeerIdentityExtractor>,
    ) -> Result<Self, HandshakeError> {
        if local == expected
            || local.net_id != expected.net_id
            || local.policy().is_none()
            || local.policy() != expected.policy()
        {
            return Err(HandshakeError::Identity);
        }
        let (key, mapped) = extractor
            .resolve_spki_hash(identity.spki_hash())
            .ok_or(HandshakeError::Identity)?;
        if key != identity.public_spki() || mapped != local {
            return Err(HandshakeError::Identity);
        }
        let resolver: Arc<dyn PqWgPeerResolver> = Arc::new(Resolver(extractor.clone()));
        let connector = PqWgConnector::new(
            identity.clone(),
            resolver.clone(),
            Policy::production_default(),
            PqWgLayer::E2e,
        )
        .map_err(|_| HandshakeError::Setup)?;
        let acceptor = PqWgAcceptor::new(
            identity,
            resolver,
            Policy::production_default(),
            PqWgLayer::E2e,
        )
        .map_err(|_| HandshakeError::Setup)?;
        Ok(Self {
            connector,
            acceptor,
            extractor,
            local,
            expected,
        })
    }
    pub(crate) fn authority_current(
        &self,
        authority: &impl crate::next_business_packet::PacketAuthority,
    ) -> bool {
        authority.current(self.local, self.expected)
    }
    /// Execute on a bounded worker, never on the session owner thread.
    pub fn connect(&self, pipe: BusinessPipe) -> Result<VerifiedBusinessCrypto, HandshakeError> {
        let stream = self
            .connector
            .connect(pipe)
            .map_err(|_| HandshakeError::Handshake)?;
        self.verify(stream)
    }
    pub fn accept(&self, pipe: BusinessPipe) -> Result<VerifiedBusinessCrypto, HandshakeError> {
        let stream = self
            .acceptor
            .accept(pipe)
            .map_err(|_| HandshakeError::Handshake)?;
        self.verify(stream)
    }
    fn verify(
        &self,
        mut stream: PqWgStream<BusinessPipe>,
    ) -> Result<VerifiedBusinessCrypto, HandshakeError> {
        let spki = stream.peer_spki();
        let (key, peer) = self
            .extractor
            .resolve_spki_hash(&sha256(spki))
            .ok_or(HandshakeError::Identity)?;
        if key != spki || peer != self.expected {
            return Err(HandshakeError::Identity);
        }
        // The initiator's final confirmation is written directly by pq_wg and
        // must reach the session before this worker enters nonblocking mode.
        stream
            .get_mut()
            .flush()
            .map_err(|_| HandshakeError::Handshake)?;
        stream
            .get_mut()
            .set_nonblocking()
            .map_err(|_| HandshakeError::Timeout)?;
        Ok(VerifiedBusinessCrypto {
            stream,
            local: self.local,
            peer,
        })
    }
}
