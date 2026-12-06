//! Boreas Next **B4a**: candidate v4 named-node inner connection.
//!
//! This module turns one [`TransportSession`] plus independently provisioned
//! trust material into a [`VerifiedNamedInner`]: a stream that exists only
//! after the strict inner-TLS handshake, the exact inner-TLS profile check, the
//! independently verified network policy, the exact named peer binding, and a
//! fixed exporter derivation have all succeeded.
//!
//! # Direction of this slice
//!
//! Only one direction is implemented: a **named Edge dials a Core**, and the
//! Core accepts that named Edge. It is deliberately not a general role matrix.
//! Core–Core may reuse the same private-constructor token and the same
//! [`VerifiedNamedInner`] shape later; it must add its own peer verification,
//! not relabel an Edge as a Core.
//!
//! # What each side proves
//!
//! **Client ([`NamedEdgeClient`], the Edge).** It proves the server is the
//! expected Core:
//!
//! 1. the reviewed backend completed TLS 1.3 with
//!    `X25519MLKEM768`/`mldsa65`, one of two reviewed AEADs, no resumption and
//!    no 0-RTT, and the chain verified to the configured anchor;
//! 2. the anchor certificate's SubjectPublicKeyInfo is byte-equal to the
//!    ML-DSA-65 IdentityAuthority key in a `NetworkRoot`-signed
//!    `RootAuthorizationCandidate`, and the `RootsBundle` fingerprint equals the
//!    independently verified network policy's root fingerprint;
//! 3. a v4 root-signed `CoreHopKeyBinding` statement names the same network,
//!    the independently configured CoreID and generation, the exact network
//!    policy digest, and the SHA-256 of the handshake's peer SPKI. This is the
//!    sibling [`boreas_pki::next_core_trust`] seam; it proves the Core role and
//!    hop key binding, not merely "some root-authorized node";
//! 4. the verified CoreID is inside the IdentityAuthority's root-authorized
//!    role/home-Core scope.
//!
//! No locator, DNS name, IP address, WSS site certificate, `HELLO` field,
//! certificate common name or self-asserted peer value contributes to any of
//! those checks.
//!
//! The dialing side does not parse its own certificate's role. Its Edge identity
//! is accepted only by the Core's named-Edge verification; a Core credential
//! presented as the dialing key must be rejected there, never relabelled as an
//! Edge.
//!
//! **Server ([`NamedCoreAcceptor`], the Core).** It requires a
//! [`VerifiedNamedEdge`] token, and after the handshake it requires the
//! SHA-256 of the peer leaf SPKI to equal that token's bound hash, exactly.
//!
//! # The server Edge seam is pending, and fail-closed
//!
//! There is no reviewed **v4 native signed Edge** binding in this tree. The
//! existing v3 `NodeIdentity`/`VerifiedObject` path is intentionally **not**
//! used as the final v4 authorization: that would be a v3 compatibility path.
//! Consequently [`VerifiedNamedEdge`] has private fields and **no production
//! constructor**. The only constructor is
//! [`VerifiedNamedEdge::fixture_for_tests`], compiled under `cfg(test)` for the
//! unit tests in this module. In a non-test build no Edge token can be made, so
//! [`NamedCoreAcceptor`] cannot be constructed at all: the server fails closed
//! instead of accepting an unverified peer.
//!
//! What a real seam must provide (not invented here):
//!
//! ```text
//! boreas_pki::next_edge_trust::verify_named_edge_binding(...)
//!   -> VerifiedNamedEdge (opaque, private fields, no public constructor)
//! ```
//!
//! with the same shape as `next_core_trust`: an exact fixed-layout,
//! root-signed (or root-delegated under separate review) statement binding
//! `net_id`, Edge `node_id`, identity generation, home CoreID, network policy
//! digest, the SHA-256 of the Edge hop SPKI, and a half-open validity window.
//! The unit-test fixture fabricates that token, but the handshake binding
//! check against the peer SPKI is still real: a fixture token for a different
//! key is rejected.
//!
//! # Pending PKI provisioning/input API
//!
//! This slice consumes, but does not create, the following. None of them is
//! invented here:
//!
//! * `RootsBundle` bytes and the `identity-ca.pem` certificate. There is no
//!   public runtime API that loads them from a deployed node. `root-pin` is a
//!   512-byte fingerprint field and cannot carry a root certificate.
//! * `VerifiedNetworkContext`. It must come from
//!   `verify_network_policy(...).require_default_runtime()` against an
//!   independently provisioned `NetworkRootPin`.
//! * A public typed `VerifiedIdentityAuthority`. `VerifiedIssuerAuthorization`
//!   does not expose its root fingerprint publicly, so this module binds
//!   through `RootsBundle::verify_all` instead of an already-verified issuer
//!   token.
//! * Path B (root X.509 CA anchor + root-signed IA intermediate certificate).
//!   This slice implements path A only: a pre-provisioned IA certificate whose
//!   SPKI is matched to the root authorization, with the backend sending the
//!   leaf only.
//! * CoreHop statement issuance. It is an offline NetworkRoot operation; no
//!   signer API exists in this tree.
//! * The v4 native signed named-Edge binding described above.
//! * `InnerTlsSession::from_verified_tls(PeerIdentity, NegotiatedParameters)`.
//!   Without it a `VerifiedNamedInner` cannot become an `EstablishedInner` or a
//!   runtime session.
//!
//! # Deadline ordering is part of the authorization
//!
//! The handshake deadline armed by [`TransportSession::into_stream`] stays armed
//! through identity and policy verification. It is cleared only after every
//! check and the exporter derivation have succeeded. `DeadlineIo` itself refuses
//! a clear after the absolute deadline has elapsed, so a slow verification
//! fails closed instead of upgrading an expired handshake.
//!
//! # Exporter
//!
//! The channel binding comes from the locked OpenSSL safe
//! `SslRef::export_keying_material` call wrapped by
//! [`boreas_crypto::backend::next_channel`]. Its context is the reviewed fixed
//! layout `context-version(1) || net_id(16) || target_core(u16) ||
//! target_generation(u64)`; both ends supply the Core ID and generation they
//! independently know. No nonce, hash, `transport_id` or single-side secret is
//! substituted. A separate TLS-profile byte does not exist in that reviewed
//! context; adding one is a `boreas-crypto` change, not a local improvisation.
//!
//! # Deliberately not included
//!
//! * No runtime wiring: this module is a feature-gated candidate slice. Nothing
//!   in `boreas <config>` reaches it; the server half additionally has no
//!   production Edge token.
//! * No WebSocket progress retry integration.
//!   [`VerifiedNamedInner::into_established`] returns the reviewed
//!   [`boreas_crypto::backend::EstablishedStream`] unchanged. That type's
//!   `Duplex` implementation does not forward `enable_progress`/`progress_io`/
//!   `wait_progress`, so WSS keepalive during idle remains a separate,
//!   explicitly owned integration task. No nonblocking shortcut is implemented
//!   here.
//! * No class A/B anonymous or enrollment path. The backend requires a client
//!   certificate, so this slice cannot admit an unauthenticated ingress.
//! * No revocation, status, current-generation or policy anti-rollback check
//!   beyond the signed windows already checked here.
//! * No signed Core `NodeIdentity`/VIP lookup. The client proves the CoreID,
//!   generation and hop key from the root-signed CoreHop statement; a VIP/role
//!   object for that Core remains an admission-layer follow-up.
//! * The anchor certificate's own X.509 validity is enforced by the backend's
//!   chain verification; the root authorization window is enforced here.
//! * No `InnerTlsSession`/`EstablishedInner`: `tls.rs` has no
//!   `from_verified_tls` constructor, so this token cannot yet become a runtime
//!   session by itself. See the pending list in the module comments below.

#![cfg(feature = "openssl-inner-tls")]
#![forbid(unsafe_code)]
// A candidate slice that is not wired to the runtime. OpenSSL-dependent
// establishment paths cannot be exercised without a real PKI fixture, so the
// public surface is intentionally allowed to be unreferenced here.
#![allow(dead_code)]

use std::fmt;

use boreas_crypto::backend::next_channel::{ExporterContext, ExporterSecret, export_next_channel};
use boreas_crypto::backend::{
    EstablishedStream, MAX_CERTIFICATE_PEM_BYTES, OpenSslAcceptor, OpenSslConnector, PemIdentity,
};
use boreas_crypto::{
    Aead, HybridGroup, IdentitySignature, NegotiatedParameters, NodeRole, Policy, TlsVersion,
};
use boreas_pki::management::IssuerRecord;
use boreas_pki::next_core_trust::{
    CORE_HOP_TBS_LEN, CoreHopAuthority, CoreHopVerification, ExpectedCoreHop, MAX_TRUSTED_TIME_US,
    verify_core_hop_key_binding,
};
use boreas_pki::provisioning::RootsBundle;
use boreas_pki::{
    Authority, MAX_HOME_CORE_ID, NetworkRootPin, NodeRole as PkiNodeRole, VerifiedNetworkContext,
};
use boreas_proto::objects::MldsaParameterSet;
use openssl::pkey::KeyType;
use openssl::sha::sha256;
use openssl::x509::X509;

use crate::next_endpoint::NextTransport;
use crate::next_transport::TransportSession;
use crate::stream::Duplex;
use crate::tls::PeerIdentity;

/// Upper bound on a peer SubjectPublicKeyInfo DER, matching the reviewed
/// backend's chain-check bound.
const MAX_SPKI_DER: usize = 4096;

/// Local bound on a presented statement signature before the verifier applies
/// its exact per-algorithm length rule.
const MAX_SIGNATURE_BYTES: usize = 8 * 1024;

/// Why a named inner connection was refused.
///
/// Variants are fieldless so a refusal can never echo a peer key, identifier,
/// locator, certificate or signature into a log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NamedInnerError {
    /// The transport failed before or after the handshake.
    Transport,
    /// The absolute handshake deadline had elapsed when authorization finished.
    Deadline,
    /// The strict TLS handshake did not complete.
    Handshake,
    /// The negotiated facts are not the single reviewed pq768 profile.
    Profile,
    /// The local certificate, key and anchor could not form a valid identity.
    LocalIdentity,
    /// The anchor or root material is inconsistent or not root-authorized.
    TrustAnchor,
    /// The policy token and the connection disagree on the network.
    Policy,
    /// The peer leaf key is absent, oversized, or not ML-DSA-65.
    PeerKey,
    /// The root-signed Core hop binding did not verify for this peer.
    CoreBinding,
    /// The root-authorized IdentityAuthority scope does not cover this Core.
    CoreScope,
    /// The presented Edge binding is missing, malformed or for another key.
    EdgeBinding,
    /// The root-authorized IdentityAuthority scope does not cover this Edge.
    EdgeScope,
    /// A signed validity window does not include the caller's trusted time.
    Validity,
    /// The exporter derivation failed or the completed stream was not eligible.
    Exporter,
}

impl NamedInnerError {
    /// Static diagnostic text with no input bytes and no numbers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Transport => "inner transport failed",
            Self::Deadline => "inner handshake deadline elapsed before authorization",
            Self::Handshake => "strict inner TLS handshake failed",
            Self::Profile => "inner TLS profile is not the reviewed pq768 profile",
            Self::LocalIdentity => "local inner TLS identity is unusable",
            Self::TrustAnchor => "independent identity anchor is not root-authorized",
            Self::Policy => "connection and verified policy name different networks",
            Self::PeerKey => "peer certificate key is not the reviewed ML-DSA-65 SPKI",
            Self::CoreBinding => "root-signed Core hop binding rejected the peer",
            Self::CoreScope => "identity authority scope does not cover this Core",
            Self::EdgeBinding => "named Edge binding rejected the peer",
            Self::EdgeScope => "identity authority scope does not cover this Edge",
            Self::Validity => "signed validity window does not include trusted time",
            Self::Exporter => "channel exporter derivation failed",
        }
    }
}

impl fmt::Display for NamedInnerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for NamedInnerError {}

/// Independently configured named Edge.
///
/// The values must come from local configuration or an offline provisioning
/// step, never from a locator, DNS, `HELLO` or the peer's own claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedNamedEdge {
    node_id: u16,
    identity_generation: u64,
}

impl ExpectedNamedEdge {
    /// Validate the expected node and generation; zero is refused.
    pub fn new(node_id: u16, identity_generation: u64) -> Result<Self, NamedInnerError> {
        if node_id == 0 || identity_generation == 0 {
            return Err(NamedInnerError::EdgeBinding);
        }
        Ok(Self {
            node_id,
            identity_generation,
        })
    }

    /// Expected NodeID.
    #[must_use]
    pub const fn node_id(self) -> u16 {
        self.node_id
    }

    /// Expected identity generation.
    #[must_use]
    pub const fn identity_generation(self) -> u64 {
        self.identity_generation
    }
}

/// Exact v4 Core hop evidence presented alongside the client handshake.
///
/// The bytes are untrusted input. This module never derives trust from their
/// presence, origin or transport; only
/// [`boreas_pki::next_core_trust::verify_core_hop_key_binding`] may turn them
/// into a verified binding, and only after the peer SPKI is known.
pub struct CoreHopEvidence {
    statement: Vec<u8>,
    ed25519_signature: Vec<u8>,
    mldsa65_signature: Vec<u8>,
}

impl CoreHopEvidence {
    /// Bound the three byte strings before they reach the verifier.
    ///
    /// This only rejects obviously unusable shapes. Exact statement layout and
    /// both signature lengths are still enforced by the sibling verifier.
    pub fn new(
        statement: &[u8],
        ed25519_signature: &[u8],
        mldsa65_signature: &[u8],
    ) -> Result<Self, NamedInnerError> {
        if statement.len() != CORE_HOP_TBS_LEN {
            return Err(NamedInnerError::CoreBinding);
        }
        if ed25519_signature.is_empty() || ed25519_signature.len() > MAX_SIGNATURE_BYTES {
            return Err(NamedInnerError::CoreBinding);
        }
        if mldsa65_signature.is_empty() || mldsa65_signature.len() > MAX_SIGNATURE_BYTES {
            return Err(NamedInnerError::CoreBinding);
        }
        Ok(Self {
            statement: statement.to_vec(),
            ed25519_signature: ed25519_signature.to_vec(),
            mldsa65_signature: mldsa65_signature.to_vec(),
        })
    }

    fn statement(&self) -> &[u8] {
        &self.statement
    }

    fn ed25519_signature(&self) -> &[u8] {
        &self.ed25519_signature
    }

    fn mldsa65_signature(&self) -> &[u8] {
        &self.mldsa65_signature
    }
}

impl fmt::Debug for CoreHopEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreHopEvidence")
            .field("statement_len", &self.statement.len())
            .field("ed25519_signature_len", &self.ed25519_signature.len())
            .field("mldsa65_signature_len", &self.mldsa65_signature.len())
            .finish()
    }
}

/// An IdentityAuthority certificate whose key is independently root-authorized.
///
/// The type has no public constructor: only [`Self::provision`] can create it,
/// and that call re-verifies the whole `RootsBundle` against the already
/// verified network policy. A self-signed certificate that merely looks like an
/// identity CA is not accepted.
#[derive(Clone)]
pub struct AuthorizedTrustAnchor {
    certificate_pem: Vec<u8>,
    net_id: [u8; 16],
    root: NetworkRootPin,
    root_fingerprint: [u8; 32],
    issuer: IssuerRecord,
    not_before: u64,
    expires: u64,
}

impl AuthorizedTrustAnchor {
    /// Bind one IdentityAuthority certificate to root-authorized material.
    ///
    /// Checks, in order: the verified policy window at `now_us`; the bundle and
    /// policy name the same network; every root signature in the bundle
    /// verifies at `now_us`; the derived root fingerprint equals the policy's
    /// independently verified fingerprint; the anchor PEM contains exactly one
    /// ML-DSA-65 certificate; exactly one `IdentityAuthority` authorization in
    /// the bundle carries that exact SPKI; and the reconstructed root pin has
    /// the same fingerprint.
    pub fn provision(
        roots: &RootsBundle,
        policy: VerifiedNetworkContext,
        identity_authority_certificate_pem: &[u8],
        now_us: u64,
    ) -> Result<Self, NamedInnerError> {
        require_policy_time(&policy, now_us)?;
        if roots.net_id != policy.net_id() {
            return Err(NamedInnerError::Policy);
        }

        let (root_fingerprint, authorizations) = roots
            .verify_all(policy.net_id(), now_us)
            .map_err(|_| NamedInnerError::TrustAnchor)?;
        if root_fingerprint != policy.root_key_fingerprint() {
            return Err(NamedInnerError::TrustAnchor);
        }

        let spki = single_ml_dsa_spki(identity_authority_certificate_pem)?;
        let mut matched: Option<(IssuerRecord, u64, u64)> = None;
        for authorization in &authorizations {
            let record = authorization.issuer_record();
            if record.authority != Authority::IdentityAuthority
                || record.mldsa_parameter_set != MldsaParameterSet::Mldsa65
                || record.mldsa_public_key_der != spki
            {
                continue;
            }
            if matched.is_some() {
                // Two root authorizations claim the same anchor key: ambiguous.
                return Err(NamedInnerError::TrustAnchor);
            }
            let (not_before, expires) = authorization.validity();
            matched = Some((record, not_before, expires));
        }
        let Some((issuer, not_before, expires)) = matched else {
            return Err(NamedInnerError::TrustAnchor);
        };

        let root = roots
            .network_root_pin()
            .map_err(|_| NamedInnerError::TrustAnchor)?;
        if root
            .fingerprint()
            .map_err(|_| NamedInnerError::TrustAnchor)?
            != root_fingerprint
        {
            return Err(NamedInnerError::TrustAnchor);
        }

        Ok(Self {
            certificate_pem: identity_authority_certificate_pem.to_vec(),
            net_id: policy.net_id(),
            root,
            root_fingerprint,
            issuer,
            not_before,
            expires,
        })
    }

    /// The exact anchor certificate PEM the backend installs.
    #[must_use]
    pub fn certificate_pem(&self) -> &[u8] {
        &self.certificate_pem
    }

    /// Network this anchor belongs to.
    #[must_use]
    pub const fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// Independently verified root fingerprint.
    #[must_use]
    pub const fn root_fingerprint(&self) -> [u8; 32] {
        self.root_fingerprint
    }

    /// Root-authorized issuer generation.
    #[must_use]
    pub fn issuer_generation(&self) -> u64 {
        self.issuer.issuer_generation
    }

    /// Anchor validity window `[not_before, expires)`.
    #[must_use]
    pub const fn validity(&self) -> (u64, u64) {
        (self.not_before, self.expires)
    }

    fn require_valid(&self, now_us: u64) -> Result<(), NamedInnerError> {
        if now_us > MAX_TRUSTED_TIME_US || now_us < self.not_before || now_us >= self.expires {
            return Err(NamedInnerError::Validity);
        }
        Ok(())
    }
}

impl fmt::Debug for AuthorizedTrustAnchor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizedTrustAnchor")
            .field("certificate_pem_len", &self.certificate_pem.len())
            .field("net_id", &self.net_id)
            .field("issuer_generation", &self.issuer.issuer_generation)
            .field("validity", &(self.not_before, self.expires))
            .finish_non_exhaustive()
    }
}

/// A named Edge binding verified independently of the TLS transport.
///
/// Fields are private and there is no production constructor. In a non-test
/// build this type cannot be created, so [`NamedCoreAcceptor`] cannot be
/// constructed: the Core refuses Edge acceptance until a real v4 signed Edge
/// seam exists. The `cfg(test)` fixture below is the only constructor, and the
/// acceptor still checks the fixture's hash against the handshake SPKI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedNamedEdge {
    net_id: [u8; 16],
    node_id: u16,
    identity_generation: u64,
    home_core_id: u8,
    hop_spki_sha256: [u8; 32],
    not_before: u64,
    expires: u64,
}

impl VerifiedNamedEdge {
    /// Test-only binding fixture.
    ///
    /// This does **not** verify a signature and must never be reachable from a
    /// non-test build or exposed as a public constructor. It exists so unit
    /// tests can exercise the acceptor's exact SPKI/time/scope checks. A real
    /// implementation must replace it with an opaque token returned by the
    /// root-signed v4 Edge binding verifier.
    #[cfg(test)]
    pub(crate) fn fixture_for_tests(
        net_id: [u8; 16],
        node_id: u16,
        identity_generation: u64,
        home_core_id: u8,
        hop_spki_sha256: [u8; 32],
        not_before: u64,
        expires: u64,
    ) -> Result<Self, NamedInnerError> {
        if net_id == [0; 16]
            || node_id == 0
            || identity_generation == 0
            || !(1..=MAX_HOME_CORE_ID).contains(&home_core_id)
            || hop_spki_sha256 == [0; 32]
            || not_before == 0
            || not_before >= expires
            || expires > MAX_TRUSTED_TIME_US
            || home_core_of(node_id) != Some(home_core_id)
        {
            return Err(NamedInnerError::EdgeBinding);
        }
        Ok(Self {
            net_id,
            node_id,
            identity_generation,
            home_core_id,
            hop_spki_sha256,
            not_before,
            expires,
        })
    }

    /// Network named by the binding.
    #[must_use]
    pub const fn net_id(&self) -> [u8; 16] {
        self.net_id
    }

    /// Edge NodeID named by the binding.
    #[must_use]
    pub const fn node_id(&self) -> u16 {
        self.node_id
    }

    /// Edge identity generation named by the binding.
    #[must_use]
    pub const fn identity_generation(&self) -> u64 {
        self.identity_generation
    }

    /// Home Core named by the binding.
    #[must_use]
    pub const fn home_core_id(&self) -> u8 {
        self.home_core_id
    }

    /// Exact SHA-256 of the bound Edge hop SPKI.
    #[must_use]
    pub const fn hop_spki_sha256(&self) -> [u8; 32] {
        self.hop_spki_sha256
    }

    /// Binding validity window `[not_before, expires)`.
    #[must_use]
    pub const fn validity(&self) -> (u64, u64) {
        (self.not_before, self.expires)
    }

    fn require_valid(&self, now_us: u64) -> Result<(), NamedInnerError> {
        if now_us < self.not_before || now_us >= self.expires {
            return Err(NamedInnerError::Validity);
        }
        Ok(())
    }
}

/// Verified peer facts of one named inner connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedNamedPeer {
    identity: PeerIdentity,
    hop_spki_sha256: [u8; 32],
}

impl VerifiedNamedPeer {
    fn new(identity: PeerIdentity, hop_spki_sha256: [u8; 32]) -> Self {
        Self {
            identity,
            hop_spki_sha256,
        }
    }

    /// The policy-bound peer identity, ready for a later
    /// `InnerTlsSession::from_verified_tls` seam.
    #[must_use]
    pub fn identity(self) -> PeerIdentity {
        self.identity
    }

    /// Verified role.
    #[must_use]
    pub const fn role(self) -> NodeRole {
        self.identity.role
    }

    /// Verified network.
    #[must_use]
    pub const fn net_id(self) -> [u8; 16] {
        self.identity.net_id
    }

    /// Verified NodeID.
    #[must_use]
    pub const fn node_id(self) -> u16 {
        self.identity.node_id
    }

    /// Verified identity generation.
    #[must_use]
    pub const fn identity_generation(self) -> u64 {
        self.identity.identity_generation
    }

    /// CoreID for a Core peer, derived from the permanent Core slot mapping.
    ///
    /// This is a deterministic policy mapping, not a peer claim. It is `None`
    /// for every non-Core role.
    #[must_use]
    pub fn core_id(self) -> Option<u8> {
        if self.identity.role != NodeRole::Core {
            return None;
        }
        let core = (self.identity.node_id >> 8).checked_add(1)?;
        (core <= u16::from(MAX_HOME_CORE_ID)).then_some(core as u8)
    }

    /// Exact SHA-256 of the peer leaf SPKI.
    #[must_use]
    pub const fn hop_spki_sha256(self) -> [u8; 32] {
        self.hop_spki_sha256
    }
}

/// A named inner connection that passed every check in this module.
///
/// Fields are private and the constructor is private: only
/// [`NamedEdgeClient::connect`] and [`NamedCoreAcceptor::accept`] can produce a
/// value. The handshake deadline has already been cleared, and no method can
/// re-arm it or reopen the identity decision.
pub struct VerifiedNamedInner {
    established: EstablishedStream<Box<dyn Duplex>>,
    peer: VerifiedNamedPeer,
    negotiated: NegotiatedParameters,
    exporter: ExporterSecret,
    target_core: ExpectedCoreHop,
    policy: VerifiedNetworkContext,
    class: NextTransport,
}

impl VerifiedNamedInner {
    #[allow(clippy::too_many_arguments)]
    fn new(
        established: EstablishedStream<Box<dyn Duplex>>,
        peer: VerifiedNamedPeer,
        negotiated: NegotiatedParameters,
        exporter: ExporterSecret,
        target_core: ExpectedCoreHop,
        policy: VerifiedNetworkContext,
        class: NextTransport,
    ) -> Self {
        Self {
            established,
            peer,
            negotiated,
            exporter,
            target_core,
            policy,
            class,
        }
    }

    /// Verified peer facts.
    #[must_use]
    pub fn peer(&self) -> VerifiedNamedPeer {
        self.peer
    }

    /// Facts the strict backend already validated.
    #[must_use]
    pub fn negotiated(&self) -> NegotiatedParameters {
        self.negotiated
    }

    /// Independently configured Core target.
    #[must_use]
    pub fn target_core(&self) -> ExpectedCoreHop {
        self.target_core
    }

    /// Verified network policy used for this connection.
    #[must_use]
    pub fn policy(&self) -> VerifiedNetworkContext {
        self.policy
    }

    /// Outer transport class this connection was provisioned as.
    #[must_use]
    pub const fn transport_class(&self) -> NextTransport {
        self.class
    }

    /// The exporter-derived channel binding.
    ///
    /// The value must not be formatted or logged. Take or compare it before
    /// consuming the stream with [`Self::into_established`].
    #[must_use]
    pub fn channel_binding(&self) -> &ExporterSecret {
        &self.exporter
    }

    /// Hand the authenticated stream to the data plane.
    ///
    /// The returned type is the reviewed backend stream unchanged. Its `Duplex`
    /// implementation does not forward WebSocket progress calls, so an idle WSS
    /// keepalive remains the separate integration task. Do not install a
    /// nonblocking socket and then use blocking SSL read/write semantics on it.
    #[must_use]
    pub fn into_established(self) -> EstablishedStream<Box<dyn Duplex>> {
        self.established
    }

    /// Hand every verified fact and the stream to the session adapter.
    ///
    /// The exporter secret is moved, not cloned, and is wiped when dropped.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn into_parts(
        self,
    ) -> (
        EstablishedStream<Box<dyn Duplex>>,
        VerifiedNamedPeer,
        NegotiatedParameters,
        ExporterSecret,
    ) {
        (self.established, self.peer, self.negotiated, self.exporter)
    }
}

impl fmt::Debug for VerifiedNamedInner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedNamedInner")
            .field("peer", &self.peer)
            .field("negotiated", &self.negotiated)
            .field("target_core", &self.target_core)
            .field("class", &self.class)
            .field("channel_binding", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Client half: a named Edge dialing an expected Core.
pub struct NamedEdgeClient {
    connector: OpenSslConnector,
    anchor: AuthorizedTrustAnchor,
    policy: VerifiedNetworkContext,
    expected_core: ExpectedCoreHop,
    evidence: CoreHopEvidence,
}

impl NamedEdgeClient {
    /// Build the strict connector from local identity bytes and the authorized
    /// anchor.
    ///
    /// The caller supplies PEM bytes rather than paths so this layer performs no
    /// file I/O. The backend still enforces its own size bounds, ML-DSA-65 key
    /// types, certificate/key match and the single reviewed policy.
    pub fn new(
        local_certificate_pem: &[u8],
        local_private_key_pem: &[u8],
        anchor: AuthorizedTrustAnchor,
        policy: VerifiedNetworkContext,
        expected_core: ExpectedCoreHop,
        evidence: CoreHopEvidence,
    ) -> Result<Self, NamedInnerError> {
        if anchor.net_id != policy.net_id() {
            return Err(NamedInnerError::Policy);
        }
        let identity = PemIdentity {
            certificate_pem: local_certificate_pem.to_vec(),
            private_key_pem: local_private_key_pem.to_vec(),
            trust_anchor_pem: anchor.certificate_pem.clone(),
        };
        let connector =
            OpenSslConnector::from_pem_identity(&identity, Policy::production_default())
                .map_err(|_| NamedInnerError::LocalIdentity)?;
        Ok(Self {
            connector,
            anchor,
            policy,
            expected_core,
            evidence,
        })
    }

    /// Run the strict handshake and authorize the expected Core.
    ///
    /// `now_us` is caller-supplied trusted UTC microseconds. The transport's
    /// handshake deadline stays armed until every check has passed.
    pub fn connect(
        &self,
        transport: TransportSession,
        now_us: u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        let class = transport.class();
        let established = self
            .connector
            .connect(transport.into_stream())
            .map_err(|_| NamedInnerError::Handshake)?;
        self.authorize(established, class, now_us)
    }

    fn authorize(
        &self,
        established: EstablishedStream<Box<dyn Duplex>>,
        class: NextTransport,
        now_us: u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        let negotiated = established.negotiated();
        require_profile(negotiated)?;
        require_policy_time(&self.policy, now_us)?;
        self.anchor.require_valid(now_us)?;

        let peer_spki = verified_peer_spki(&established)?;
        let verified = verify_core_hop_key_binding(&CoreHopVerification {
            statement: self.evidence.statement(),
            ed25519_signature: self.evidence.ed25519_signature(),
            mldsa65_signature: self.evidence.mldsa65_signature(),
            root: &self.anchor.root,
            expected_core: self.expected_core,
            policy: &self.policy,
            verified_peer_spki_der: &peer_spki,
            now_us,
        })
        .map_err(|_| NamedInnerError::CoreBinding)?;

        if verified.net_id() != self.policy.net_id() {
            return Err(NamedInnerError::Policy);
        }
        if verified.root_fingerprint() != self.anchor.root_fingerprint {
            return Err(NamedInnerError::TrustAnchor);
        }
        if verified.authority() != CoreHopAuthority::NetworkRoot {
            return Err(NamedInnerError::CoreBinding);
        }
        if !scope_covers(&self.anchor.issuer, PkiNodeRole::Core, verified.core_id()) {
            return Err(NamedInnerError::CoreScope);
        }

        let core_id = verified.core_id();
        let identity_generation = verified.identity_generation();
        let node_id = core_node_id(core_id)?;
        let peer_identity = PeerIdentity::policy_bound(
            verified.net_id(),
            node_id,
            identity_generation,
            NodeRole::Core,
            self.policy,
        )
        .ok_or(NamedInnerError::Policy)?;
        let peer = VerifiedNamedPeer::new(peer_identity, sha256(&peer_spki));

        let exporter = export_next_channel(
            &established,
            exporter_context(self.policy.net_id(), core_id, identity_generation),
        )
        .map_err(|_| NamedInnerError::Exporter)?;

        clear_authorized_deadline(&established)?;

        Ok(VerifiedNamedInner::new(
            established,
            peer,
            negotiated,
            exporter,
            self.expected_core,
            self.policy,
            class,
        ))
    }
}

/// Server half: a Core accepting exactly one named Edge.
///
/// Construction requires a [`VerifiedNamedEdge`] token, which has no production
/// constructor in this tree. Until the real v4 signed Edge seam exists, a
/// non-test build cannot accept any Edge here; that is the deliberate
/// fail-closed state, not a bypass.
pub struct NamedCoreAcceptor {
    acceptor: OpenSslAcceptor,
    anchor: AuthorizedTrustAnchor,
    policy: VerifiedNetworkContext,
    own_core: ExpectedCoreHop,
    expected_edge: ExpectedNamedEdge,
    verified_edge: VerifiedNamedEdge,
}

impl NamedCoreAcceptor {
    /// Build the strict acceptor from local Core identity bytes plus the
    /// independently verified named Edge binding.
    pub fn new(
        local_certificate_pem: &[u8],
        local_private_key_pem: &[u8],
        anchor: AuthorizedTrustAnchor,
        policy: VerifiedNetworkContext,
        own_core: ExpectedCoreHop,
        expected_edge: ExpectedNamedEdge,
        verified_edge: VerifiedNamedEdge,
    ) -> Result<Self, NamedInnerError> {
        if anchor.net_id != policy.net_id() || verified_edge.net_id != policy.net_id() {
            return Err(NamedInnerError::Policy);
        }
        if verified_edge.node_id != expected_edge.node_id
            || verified_edge.identity_generation != expected_edge.identity_generation
        {
            return Err(NamedInnerError::EdgeBinding);
        }
        let identity = PemIdentity {
            certificate_pem: local_certificate_pem.to_vec(),
            private_key_pem: local_private_key_pem.to_vec(),
            trust_anchor_pem: anchor.certificate_pem.clone(),
        };
        let acceptor = OpenSslAcceptor::from_pem_identity(&identity, Policy::production_default())
            .map_err(|_| NamedInnerError::LocalIdentity)?;
        Ok(Self {
            acceptor,
            anchor,
            policy,
            own_core,
            expected_edge,
            verified_edge,
        })
    }

    /// Run the strict handshake and authorize the named Edge.
    pub fn accept(
        &self,
        transport: TransportSession,
        now_us: u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        let class = transport.class();
        let established = self
            .acceptor
            .accept(transport.into_stream())
            .map_err(|_| NamedInnerError::Handshake)?;
        self.authorize(established, class, now_us)
    }

    fn authorize(
        &self,
        established: EstablishedStream<Box<dyn Duplex>>,
        class: NextTransport,
        now_us: u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        let negotiated = established.negotiated();
        require_profile(negotiated)?;
        require_policy_time(&self.policy, now_us)?;
        self.anchor.require_valid(now_us)?;
        self.verified_edge.require_valid(now_us)?;

        let peer_spki = verified_peer_spki(&established)?;
        if sha256(&peer_spki) != self.verified_edge.hop_spki_sha256 {
            return Err(NamedInnerError::EdgeBinding);
        }
        if home_core_of(self.verified_edge.node_id) != Some(self.verified_edge.home_core_id) {
            return Err(NamedInnerError::EdgeBinding);
        }
        if !scope_covers(
            &self.anchor.issuer,
            PkiNodeRole::Edge,
            self.verified_edge.home_core_id,
        ) {
            return Err(NamedInnerError::EdgeScope);
        }
        if self.verified_edge.node_id != self.expected_edge.node_id
            || self.verified_edge.identity_generation != self.expected_edge.identity_generation
        {
            return Err(NamedInnerError::EdgeBinding);
        }

        let peer_identity = PeerIdentity::policy_bound(
            self.verified_edge.net_id,
            self.verified_edge.node_id,
            self.verified_edge.identity_generation,
            NodeRole::Edge,
            self.policy,
        )
        .ok_or(NamedInnerError::Policy)?;
        let peer = VerifiedNamedPeer::new(peer_identity, sha256(&peer_spki));

        let exporter = export_next_channel(
            &established,
            exporter_context(
                self.policy.net_id(),
                self.own_core.core_id(),
                self.own_core.identity_generation(),
            ),
        )
        .map_err(|_| NamedInnerError::Exporter)?;

        clear_authorized_deadline(&established)?;

        Ok(VerifiedNamedInner::new(
            established,
            peer,
            negotiated,
            exporter,
            self.own_core,
            self.policy,
            class,
        ))
    }
}

fn require_profile(negotiated: NegotiatedParameters) -> Result<(), NamedInnerError> {
    Policy::production_default()
        .validate_negotiated(negotiated)
        .map_err(|_| NamedInnerError::Profile)?;
    if negotiated.version != TlsVersion::Tls13
        || negotiated.group != HybridGroup::X25519MlKem768
        || negotiated.peer_signature != IdentitySignature::MlDsa65
        || !matches!(
            negotiated.aead,
            Aead::Aes256GcmSha384 | Aead::ChaCha20Poly1305Sha256
        )
        || negotiated.resumed
        || negotiated.zero_rtt
    {
        return Err(NamedInnerError::Profile);
    }
    Ok(())
}

fn require_policy_time(
    policy: &VerifiedNetworkContext,
    now_us: u64,
) -> Result<(), NamedInnerError> {
    let (not_before, expires) = policy.validity();
    if now_us < not_before || now_us >= expires {
        return Err(NamedInnerError::Validity);
    }
    Ok(())
}

fn verified_peer_spki<S>(established: &EstablishedStream<S>) -> Result<Vec<u8>, NamedInnerError> {
    let certificate = established.peer_certificate();
    let key = certificate
        .public_key()
        .map_err(|_| NamedInnerError::PeerKey)?;
    if !key.is_a(KeyType::ML_DSA_65) {
        return Err(NamedInnerError::PeerKey);
    }
    let spki = key
        .public_key_to_der()
        .map_err(|_| NamedInnerError::PeerKey)?;
    if spki.is_empty() || spki.len() > MAX_SPKI_DER {
        return Err(NamedInnerError::PeerKey);
    }
    Ok(spki)
}

fn exporter_context(net_id: [u8; 16], core_id: u8, identity_generation: u64) -> ExporterContext {
    ExporterContext::new(net_id, u16::from(core_id), identity_generation)
}

fn clear_authorized_deadline<S: Duplex>(
    established: &EstablishedStream<S>,
) -> Result<(), NamedInnerError> {
    established
        .get_ref()
        .clear_handshake_deadline()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::TimedOut {
                NamedInnerError::Deadline
            } else {
                NamedInnerError::Transport
            }
        })
}

fn core_node_id(core_id: u8) -> Result<u16, NamedInnerError> {
    boreas_pki::node_id(core_id, 1, PkiNodeRole::Core).map_err(|_| NamedInnerError::CoreBinding)
}

/// Home Core encoded by the permanent Edge slot mapping.
///
/// This is a policy mapping from `boreas-pki`, not a peer claim. A future v4
/// Edge identity mapping change must update this check together with the PKI
/// mapping instead of silently accepting an inconsistent binding.
fn home_core_of(node_id: u16) -> Option<u8> {
    let host = (node_id & 0xff) as u8;
    if !(2..=251).contains(&host) {
        return None;
    }
    let core = (node_id >> 8).checked_add(1)?;
    (core <= u16::from(MAX_HOME_CORE_ID)).then_some(core as u8)
}

fn scope_covers(issuer: &IssuerRecord, role: PkiNodeRole, home_core_id: u8) -> bool {
    !issuer.scope.allowed_roles.is_empty()
        && issuer.scope.allowed_roles.contains(&role)
        && issuer.scope.allowed_home_cores.contains(&home_core_id)
}

fn single_ml_dsa_spki(pem: &[u8]) -> Result<Vec<u8>, NamedInnerError> {
    if pem.is_empty() || pem.len() as u64 > MAX_CERTIFICATE_PEM_BYTES {
        return Err(NamedInnerError::TrustAnchor);
    }
    let certificates = X509::stack_from_pem(pem).map_err(|_| NamedInnerError::TrustAnchor)?;
    if certificates.len() != 1 {
        return Err(NamedInnerError::TrustAnchor);
    }
    let key = certificates[0]
        .public_key()
        .map_err(|_| NamedInnerError::TrustAnchor)?;
    if !key.is_a(KeyType::ML_DSA_65) {
        return Err(NamedInnerError::TrustAnchor);
    }
    let spki = key
        .public_key_to_der()
        .map_err(|_| NamedInnerError::TrustAnchor)?;
    if spki.is_empty() || spki.len() > MAX_SPKI_DER {
        return Err(NamedInnerError::TrustAnchor);
    }
    Ok(spki)
}

#[cfg(test)]
mod tests;
