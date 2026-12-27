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
//! Named Edge -> Core and named Core -> Core are supported. The Core path
//! verifies a distinct root-signed Core hop binding for each endpoint. The
//! caller must independently provide current expected generations and policy;
//! signed validity alone does not prove revocation or anti-rollback state.
//!
//! # Shared listener (one entrance, several named peers)
//!
//! A Core does not need a second port or a second certificate to serve Core
//! peers. [`NamedCoreAcceptor::with_core_peers`] turns an Edge-built acceptor
//! into one shared entrance for the provisioned named Edge plus up to
//! [`MAX_SHARED_CORE_PEERS`] independently expected Core peers. The same
//! listener, local certificate and strict TLS handshake are used for all of
//! them; no extra port is opened. Which provisioned peer is connecting is
//! decided only by the SHA-256 of the peer leaf SPKI from the *completed*
//! chain-verified handshake, compared with the hop hash of each raw statement:
//! exactly one statement may name that hash, otherwise the connection is
//! refused. The selected candidate is then verified in full (both root
//! signatures, expected identity, network, policy digest, real SPKI, issuer
//! scope and signed validity), the local Core evidence is verified on every
//! such connection, and no second handshake or ordered trial is ever run. No
//! HELLO field, locator, DNS name, IP address or certificate name takes part in
//! the selection, and a selection failure never downgrades to a weaker check.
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
//!    sibling [`boreas_pki::v4_core_trust`] seam; it proves the Core role and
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
//! **Core initiator and acceptor.** Each additionally checks its own CoreHop
//! evidence against its configured local leaf SPKI, its expected CoreID and
//! generation, the same root, policy digest, validity and issuer scope. Each
//! verifies the remote Core against the SPKI in the completed mutual TLS
//! handshake and an independently supplied expected Core identity. TLS
//! CertificateVerify supplies channel freshness; the signed binding is a
//! reusable long-term credential, not a replay cache.
//!
//! **Server ([`NamedCoreAcceptor`], the Core).** Independently provisioned Edge
//! evidence is verified only against the key from the completed strict mTLS
//! handshake. The native v4 statement binds the network, named device slot,
//! generation, home Core, exact policy digest, peer leaf SPKI and validity.
//! It uses a distinct signing domain and cannot be substituted for Core
//! evidence. No old `NodeIdentity` fallback, peer assertion, or fixture token
//! can authorize the handshake. A hop binding is not an access authorization.
//! The same holds on a shared listener built with
//! [`NamedCoreAcceptor::with_core_peers`]: the real handshake SPKI selects one
//! of the provisioned candidates and only that candidate's full verification
//! can authorize the connection.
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
//! [`boreas_crypto::backend::v4_channel`]. Its context is the reviewed fixed
//! layout `context-version(1) || net_id(16) || target_core(u16) ||
//! target_generation(u64)`; both ends supply the Core ID and generation they
//! independently know. No nonce, hash, `transport_id` or single-side secret is
//! substituted. A separate TLS-profile byte does not exist in that reviewed
//! context; adding one is a `boreas-crypto` change, not a local improvisation.
//!
//! # Deliberately not included
//!
//! * No node startup wiring: this module is a feature-gated candidate slice.
//!   Nothing in `boreas <config>` reaches it yet.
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

use boreas_crypto::backend::v4_channel::{ExporterContext, ExporterSecret, export_v4_channel};
use boreas_crypto::backend::{
    EstablishedStream, MAX_CERTIFICATE_PEM_BYTES, MAX_PRIVATE_KEY_PEM_BYTES, OpenSslAcceptor,
    OpenSslConnector, PemIdentity,
};
use boreas_crypto::{
    Aead, HybridGroup, IdentitySignature, NegotiatedParameters, NodeRole, Policy, TlsVersion,
};
use boreas_pki::management::IssuerRecord;
use boreas_pki::provisioning::RootsBundle;
use boreas_pki::v4_core_trust::{
    CORE_HOP_TBS_LEN, CoreHopAuthority, CoreHopStatement, CoreHopVerification, ExpectedCoreHop,
    MAX_TRUSTED_TIME_US, VerifiedCoreHopKey, verify_core_hop_key_binding,
};
use boreas_pki::v4_edge_trust::{
    ExpectedNamedEdgeHop, NAMED_EDGE_HOP_TBS_LEN, NamedEdgeHopStatement, NamedEdgeHopVerification,
    VerifiedNamedEdgeHop, verify_named_edge_hop_binding,
};
use boreas_pki::{
    Authority, MAX_HOME_CORE_ID, NetworkRootPin, NodeRole as PkiNodeRole, VerifiedNetworkContext,
};
use boreas_proto::objects::MldsaParameterSet;
use openssl::pkey::KeyType;
use openssl::sha::sha256;
use openssl::x509::X509;

use crate::stream::Duplex;
use crate::tls::PeerIdentity;
use crate::v4_endpoint::V4Transport;
use crate::v4_transport::TransportSession;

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

/// Exact v4 Core hop evidence presented alongside the client handshake.
///
/// The bytes are untrusted input. This module never derives trust from their
/// presence, origin or transport; only
/// [`boreas_pki::v4_core_trust::verify_core_hop_key_binding`] may turn them
/// into a verified binding, and only after the peer SPKI is known. `Clone` and
/// `Debug` only copy or describe these raw public bytes; neither creates a
/// verified token or upgrades trust.
#[derive(Clone)]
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

    pub fn statement(&self) -> &[u8] {
        &self.statement
    }

    pub fn ed25519_signature(&self) -> &[u8] {
        &self.ed25519_signature
    }

    pub fn mldsa65_signature(&self) -> &[u8] {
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
    /// The same bundle `provision` just verified. Retained so a later status
    /// store can select its `StatusSigner` without a second unsigned read.
    roots: RootsBundle,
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
            roots: roots.clone(),
        })
    }

    /// Roots bundle already verified by [`Self::provision`]. Callers that need
    /// a `StatusSigner` must re-run `verify_all`; this does not skip that check.
    #[must_use]
    pub fn roots(&self) -> &RootsBundle {
        &self.roots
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

/// Independently supplied Edge evidence, checked against the mTLS leaf at
/// acceptance. Owning these bytes is not proof of identity or permission.
/// `Clone` copies raw public bytes only; it creates no verified token.
#[derive(Clone)]
pub struct EdgeHopEvidence {
    statement: [u8; NAMED_EDGE_HOP_TBS_LEN],
    ed25519_signature: [u8; 64],
    mldsa65_signature: Box<[u8; 3309]>,
}

impl EdgeHopEvidence {
    pub fn new(
        statement: &[u8],
        ed25519_signature: &[u8],
        mldsa65_signature: &[u8],
    ) -> Result<Self, NamedInnerError> {
        Ok(Self {
            statement: statement
                .try_into()
                .map_err(|_| NamedInnerError::EdgeBinding)?,
            ed25519_signature: ed25519_signature
                .try_into()
                .map_err(|_| NamedInnerError::EdgeBinding)?,
            mldsa65_signature: Box::new(
                mldsa65_signature
                    .try_into()
                    .map_err(|_| NamedInnerError::EdgeBinding)?,
            ),
        })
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
    class: V4Transport,
    /// Verified peer Core hop token, absent when the peer is an Edge.
    verified_core_hop: Option<VerifiedCoreHopKey>,
    verified_edge_hop: Option<VerifiedNamedEdgeHop>,
    /// Verified local Core hop token for a Core-to-Core connection.
    local_core_hop: Option<VerifiedCoreHopKey>,
    anchor_validity: (u64, u64),
    local_role: NodeRole,
    initiator: bool,
}

impl VerifiedNamedInner {
    /// Exact DER SPKI of the authenticated peer's leaf certificate (its ML-DSA-65
    /// node identity key), obtained from the completed inner TLS session.
    pub fn peer_spki_der(&self) -> Result<Vec<u8>, NamedInnerError> {
        verified_peer_spki(&self.established)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "all verified channel facts must remain bound"
    )]
    fn new(
        established: EstablishedStream<Box<dyn Duplex>>,
        peer: VerifiedNamedPeer,
        negotiated: NegotiatedParameters,
        exporter: ExporterSecret,
        target_core: ExpectedCoreHop,
        policy: VerifiedNetworkContext,
        class: V4Transport,
        verified_core_hop: Option<VerifiedCoreHopKey>,
        verified_edge_hop: Option<VerifiedNamedEdgeHop>,
        local_core_hop: Option<VerifiedCoreHopKey>,
        anchor_validity: (u64, u64),
        local_role: NodeRole,
        initiator: bool,
    ) -> Self {
        Self {
            established,
            peer,
            negotiated,
            exporter,
            target_core,
            policy,
            class,
            verified_core_hop,
            verified_edge_hop,
            local_core_hop,
            anchor_validity,
            local_role,
            initiator,
        }
    }

    /// The verified peer Core hop token on either Core-peer path; `None` when
    /// the peer is an Edge.
    #[must_use]
    pub fn verified_core_hop(&self) -> Option<&VerifiedCoreHopKey> {
        self.verified_core_hop.as_ref()
    }

    /// Root-verified named Edge hop token when the peer is an Edge.
    #[must_use]
    pub fn verified_edge_hop(&self) -> Option<&VerifiedNamedEdgeHop> {
        self.verified_edge_hop.as_ref()
    }

    /// Local Core hop proof verified against the actual local key and root.
    #[must_use]
    pub fn local_core_hop(&self) -> Option<&VerifiedCoreHopKey> {
        self.local_core_hop.as_ref()
    }

    /// Root-authorized identity authority validity for this channel.
    #[must_use]
    pub const fn anchor_validity(&self) -> (u64, u64) {
        self.anchor_validity
    }

    /// Local role fixed by the authenticated constructor, never by HELLO.
    #[must_use]
    pub const fn local_role(&self) -> NodeRole {
        self.local_role
    }

    /// True only for a verified TLS connector, false for an acceptor.
    #[must_use]
    pub const fn is_initiator(&self) -> bool {
        self.initiator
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
    pub const fn transport_class(&self) -> V4Transport {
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

    /// Use the strict verified stream for the bounded HELLO/ACK exchange. The
    /// caller must keep the same verified peer and exporter on the result.
    pub(crate) fn established_mut(&mut self) -> &mut EstablishedStream<Box<dyn Duplex>> {
        &mut self.established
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
    local_core: Option<LocalCoreEvidence>,
}

/// Root-signed local Core identity, checked against the local TLS leaf.
struct LocalCoreEvidence {
    expected: ExpectedCoreHop,
    evidence: CoreHopEvidence,
    spki: Vec<u8>,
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
        let identity = local_identity(
            local_certificate_pem,
            local_private_key_pem,
            &anchor,
            &policy,
        )?;
        let connector =
            OpenSslConnector::from_pem_identity(&identity, Policy::production_default())
                .map_err(|_| NamedInnerError::LocalIdentity)?;
        Ok(Self {
            connector,
            anchor,
            policy,
            expected_core,
            evidence,
            local_core: None,
        })
    }

    /// Build a Core initiator using the same strict connector as an Edge.
    /// Both expected identities and the verified policy must come from current,
    /// independent local state, not from a peer or a locator. Local evidence
    /// must bind the exact local certificate key and is rechecked at connect.
    #[allow(clippy::too_many_arguments)]
    pub fn new_core(
        local_certificate_pem: &[u8],
        local_private_key_pem: &[u8],
        anchor: AuthorizedTrustAnchor,
        policy: VerifiedNetworkContext,
        local_core: ExpectedCoreHop,
        local_evidence: CoreHopEvidence,
        expected_core: ExpectedCoreHop,
        evidence: CoreHopEvidence,
    ) -> Result<Self, NamedInnerError> {
        let spki = single_ml_dsa_spki(local_certificate_pem)
            .map_err(|_| NamedInnerError::LocalIdentity)?;
        let mut client = Self::new(
            local_certificate_pem,
            local_private_key_pem,
            anchor,
            policy,
            expected_core,
            evidence,
        )?;
        client.local_core = Some(LocalCoreEvidence {
            expected: local_core,
            evidence: local_evidence,
            spki,
        });
        Ok(client)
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
        class: V4Transport,
        now_us: u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        let negotiated = established.negotiated();
        require_profile(negotiated)?;
        require_policy_time(&self.policy, now_us)?;
        self.anchor.require_valid(now_us)?;
        let local_core_hop = self
            .local_core
            .as_ref()
            .map(|local| {
                verify_core_evidence(
                    &self.anchor,
                    &self.policy,
                    local.expected,
                    &local.evidence,
                    &local.spki,
                    now_us,
                )
            })
            .transpose()?;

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

        let exporter = export_v4_channel(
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
            Some(verified),
            None,
            local_core_hop,
            self.anchor.validity(),
            if self.local_core.is_some() {
                NodeRole::Core
            } else {
                NodeRole::Edge
            },
            true,
        ))
    }
}

/// Server half: a Core accepting named inner connections on one listener.
///
/// [`Self::new`] provisions exactly one named Edge and [`Self::new_core`]
/// exactly one named Core peer; both keep their single-peer behaviour and
/// refusal classes. [`Self::with_core_peers`] upgrades an Edge-built acceptor
/// in place into a **shared entrance**: the same listener, local certificate,
/// port and strict TLS handshake serve the provisioned named Edge and up to
/// [`MAX_SHARED_CORE_PEERS`] independently expected Core peers. Which
/// candidate applies is selected only from the chain-verified peer SPKI of the
/// completed handshake (see the module documentation). There is no second
/// handshake, no ordered trial of candidates, no fallback to a weaker check,
/// and no HELLO, locator, DNS or certificate-name input in the selection.
///
/// The provisioned Edge ID and signed evidence are never read from HELLO. The
/// actual TLS peer must match them before any application frame is consumed.
/// Edges admitted later come from local records through
/// [`Self::accept_with_admitted_edges`], under the same checks.
pub struct NamedCoreAcceptor {
    acceptor: OpenSslAcceptor,
    anchor: AuthorizedTrustAnchor,
    policy: VerifiedNetworkContext,
    own_core: ExpectedCoreHop,
    peer: ExpectedNamedPeer,
    local_core: Option<LocalCoreEvidence>,
    /// The exact configured local certificate PEM. Retained only so
    /// [`Self::with_core_peers`] can derive the local hop SPKI from the real
    /// certificate, exactly as [`Self::new_core`] does. It is never exposed.
    local_certificate_pem: Vec<u8>,
}

/// Local lookup of an independently provisioned Edge by the SHA-256 of its
/// chain-verified TLS SPKI; see [`NamedCoreAcceptor::accept_with_admitted_edges`].
pub type AdmittedEdgeLookup<'a> =
    dyn Fn([u8; 32]) -> Option<(ExpectedNamedEdgeHop, EdgeHopEvidence)> + 'a;

/// Maximum number of remotely expected Core peers served by one shared
/// entrance built with [`NamedCoreAcceptor::with_core_peers`].
pub const MAX_SHARED_CORE_PEERS: usize = 15;

enum ExpectedNamedPeer {
    Edge(ExpectedNamedEdgeHop, EdgeHopEvidence),
    Core(ExpectedCoreHop, CoreHopEvidence),
    /// Shared entrance: the provisioned named Edge plus independently expected
    /// Core peers. Only the real handshake SPKI selects exactly one candidate.
    Mixed {
        edge: (ExpectedNamedEdgeHop, EdgeHopEvidence),
        cores: Vec<(ExpectedCoreHop, CoreHopEvidence)>,
    },
}

/// The single candidate a shared entrance selected from the real peer SPKI.
#[derive(Clone, Copy)]
enum MixedSelection {
    Edge,
    Core(usize),
}

/// Everything a shared-entrance builder needs from the already built Edge
/// acceptor. Read once, before any field is mutated, so a refused builder
/// leaves the original acceptor untouched.
struct MixedBase {
    edge: (ExpectedNamedEdgeHop, EdgeHopEvidence),
    own_core: ExpectedCoreHop,
    policy: VerifiedNetworkContext,
    local_spki: Vec<u8>,
}

impl NamedCoreAcceptor {
    /// Apply [`Self::with_core_peers`] to an Edge-built acceptor in place, and
    /// report whether the shared entrance was installed.
    ///
    /// `Ok(false)` is returned when the acceptor is not an Edge-built one; every
    /// other refusal is the exact [`NamedInnerError`] the public builder
    /// returns, and in both cases the acceptor is left exactly as it was.
    fn apply_core_peers(
        &mut self,
        own_evidence: CoreHopEvidence,
        peers: &[(ExpectedCoreHop, CoreHopEvidence)],
    ) -> Result<bool, NamedInnerError> {
        let ExpectedNamedPeer::Edge(expected_edge, edge_evidence) = &self.peer else {
            return Ok(false);
        };
        if self.local_core.is_some() {
            return Ok(false);
        }
        let base = MixedBase {
            edge: (*expected_edge, edge_evidence.clone()),
            own_core: self.own_core,
            policy: self.policy,
            local_spki: single_ml_dsa_spki(&self.local_certificate_pem)
                .map_err(|_| NamedInnerError::LocalIdentity)?,
        };
        if peers.is_empty() || peers.len() > MAX_SHARED_CORE_PEERS {
            return Err(NamedInnerError::LocalIdentity);
        }
        let mixed = mixed_peer_set(&base, &own_evidence, peers)?;
        self.local_core = Some(LocalCoreEvidence {
            expected: base.own_core,
            evidence: own_evidence,
            spki: base.local_spki,
        });
        self.peer = mixed;
        Ok(true)
    }
}

impl NamedCoreAcceptor {
    /// Build the strict acceptor from local Core identity bytes plus the
    /// independently provisioned named Edge evidence.
    pub fn new(
        local_certificate_pem: &[u8],
        local_private_key_pem: &[u8],
        anchor: AuthorizedTrustAnchor,
        policy: VerifiedNetworkContext,
        own_core: ExpectedCoreHop,
        expected_edge: ExpectedNamedEdgeHop,
        evidence: EdgeHopEvidence,
    ) -> Result<Self, NamedInnerError> {
        let identity = local_identity(
            local_certificate_pem,
            local_private_key_pem,
            &anchor,
            &policy,
        )?;
        let acceptor = OpenSslAcceptor::from_pem_identity(&identity, Policy::production_default())
            .map_err(|_| NamedInnerError::LocalIdentity)?;
        Ok(Self {
            acceptor,
            anchor,
            policy,
            own_core,
            peer: ExpectedNamedPeer::Edge(expected_edge, evidence),
            local_core: None,
            local_certificate_pem: local_certificate_pem.to_vec(),
        })
    }

    /// Build a Core acceptor for one independently expected Core peer.
    /// The local target and peer generation must be current trusted inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn new_core(
        local_certificate_pem: &[u8],
        local_private_key_pem: &[u8],
        anchor: AuthorizedTrustAnchor,
        policy: VerifiedNetworkContext,
        own_core: ExpectedCoreHop,
        own_evidence: CoreHopEvidence,
        expected_peer: ExpectedCoreHop,
        peer_evidence: CoreHopEvidence,
    ) -> Result<Self, NamedInnerError> {
        let spki = single_ml_dsa_spki(local_certificate_pem)
            .map_err(|_| NamedInnerError::LocalIdentity)?;
        let identity = local_identity(
            local_certificate_pem,
            local_private_key_pem,
            &anchor,
            &policy,
        )?;
        let acceptor = OpenSslAcceptor::from_pem_identity(&identity, Policy::production_default())
            .map_err(|_| NamedInnerError::LocalIdentity)?;
        Ok(Self {
            acceptor,
            anchor,
            policy,
            own_core,
            peer: ExpectedNamedPeer::Core(expected_peer, peer_evidence),
            local_core: Some(LocalCoreEvidence {
                expected: own_core,
                evidence: own_evidence,
                spki,
            }),
            local_certificate_pem: local_certificate_pem.to_vec(),
        })
    }

    /// Turn an Edge-built acceptor into one shared Core entrance serving the
    /// provisioned named Edge **and** several independently expected Core
    /// peers, on the same listener and without any additional port.
    ///
    /// `own_evidence` is the root-signed Core hop evidence of this Core, bound
    /// to `own_core`; the local hop SPKI is taken from the real configured
    /// certificate exactly as in [`Self::new_core`], and it is verified on
    /// every accepted connection. `peers` are `(expected Core, evidence)`
    /// pairs whose expectations come from current independent local state,
    /// never from a locator or HELLO.
    ///
    /// This is a structural pre-check only: it rejects an empty or oversized
    /// peer set (`> `[`MAX_SHARED_CORE_PEERS`]), a duplicate CoreID, the local
    /// Core itself (self loop), and any statement (own or peer) that does not
    /// decode to a valid v4 Core hop shape or disagrees with the expected
    /// CoreID/generation, the verified policy's network or policy digest, or
    /// the signed validity-window shape. The Edge evidence must decode as a
    /// valid named Edge statement. No root signature is verified here and no
    /// trust is created: every signature, scope, SPKI and time check still
    /// runs in [`Self::accept`] against the real handshake key.
    ///
    /// The builder may be applied exactly once, and only to an acceptor built
    /// with [`Self::new`]; a second call or a call on a [`Self::new_core`]
    /// acceptor is refused with [`NamedInnerError::LocalIdentity`].
    pub fn with_core_peers(
        mut self,
        own_evidence: CoreHopEvidence,
        peers: Vec<(ExpectedCoreHop, CoreHopEvidence)>,
    ) -> Result<Self, NamedInnerError> {
        match self.apply_core_peers(own_evidence, &peers) {
            Ok(true) => Ok(self),
            Ok(false) => Err(NamedInnerError::LocalIdentity),
            Err(error) => Err(error),
        }
    }

    /// Run the strict handshake once and authorize the provisioned named peer.
    pub fn accept(
        &self,
        transport: TransportSession,
        now_us: u64,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        self.accept_with_admitted_edges(transport, now_us, &|_| None)
    }

    /// [`Self::accept`], additionally serving Edges admitted after this
    /// acceptor was built.
    ///
    /// `admitted` is consulted only once the strict mTLS handshake completed,
    /// and only when no provisioned candidate names the peer key. It receives
    /// the SHA-256 of the chain-verified peer SPKI and must answer from
    /// independently provisioned local records, never from peer-sent bytes.
    /// Its answer is evidence, not trust: it passes the same root-signature,
    /// scope, policy, time and SPKI checks as the provisioned named Edge.
    /// An acceptor built with [`Self::new_core`] never consults it.
    pub fn accept_with_admitted_edges(
        &self,
        transport: TransportSession,
        now_us: u64,
        admitted: &AdmittedEdgeLookup<'_>,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        let class = transport.class();
        let established = self
            .acceptor
            .accept(transport.into_stream())
            .map_err(|_| NamedInnerError::Handshake)?;
        self.authorize(established, class, now_us, admitted)
    }

    /// Whether a provisioned candidate's statement names this peer key.
    fn provisions_key(&self, spki_sha256: [u8; 32]) -> bool {
        let edge_named = |evidence: &EdgeHopEvidence| {
            NamedEdgeHopStatement::decode_tbs(&evidence.statement)
                .is_ok_and(|statement| statement.hop_spki_sha256 == spki_sha256)
        };
        match &self.peer {
            ExpectedNamedPeer::Edge(_, evidence) => edge_named(evidence),
            ExpectedNamedPeer::Core(..) => true,
            ExpectedNamedPeer::Mixed { edge, cores } => {
                edge_named(&edge.1)
                    || cores.iter().any(|(_, evidence)| {
                        CoreHopStatement::decode_tbs(evidence.statement())
                            .is_ok_and(|statement| statement.hop_spki_sha256 == spki_sha256)
                    })
            }
        }
    }

    fn authorize(
        &self,
        established: EstablishedStream<Box<dyn Duplex>>,
        class: V4Transport,
        now_us: u64,
        admitted: &AdmittedEdgeLookup<'_>,
    ) -> Result<VerifiedNamedInner, NamedInnerError> {
        let negotiated = established.negotiated();
        require_profile(negotiated)?;
        require_policy_time(&self.policy, now_us)?;
        self.anchor.require_valid(now_us)?;

        // Present for every Core-built and shared-entrance connection; the
        // local Core identity is proven against the real local leaf key.
        let local_core_hop = self
            .local_core
            .as_ref()
            .map(|local| {
                verify_core_evidence(
                    &self.anchor,
                    &self.policy,
                    local.expected,
                    &local.evidence,
                    &local.spki,
                    now_us,
                )
            })
            .transpose()?;
        let peer_spki = verified_peer_spki(&established)?;
        let peer_key = sha256(&peer_spki);
        let admitted_edge = if self.provisions_key(peer_key) {
            None
        } else {
            admitted(peer_key)
        };
        let (peer, verified_core_hop, verified_edge_hop) = match &self.peer {
            _ if admitted_edge.is_some() => {
                let (expected_edge, evidence) =
                    admitted_edge.as_ref().ok_or(NamedInnerError::PeerKey)?;
                let (peer, verified) = authorize_edge_peer(
                    &self.anchor,
                    &self.policy,
                    *expected_edge,
                    evidence,
                    &peer_spki,
                    now_us,
                )?;
                (peer, None, Some(verified))
            }
            ExpectedNamedPeer::Edge(expected_edge, evidence) => {
                let (peer, verified) = authorize_edge_peer(
                    &self.anchor,
                    &self.policy,
                    *expected_edge,
                    evidence,
                    &peer_spki,
                    now_us,
                )?;
                (peer, None, Some(verified))
            }
            ExpectedNamedPeer::Core(expected, evidence) => {
                let (peer, verified) = authorize_core_peer(
                    &self.anchor,
                    &self.policy,
                    *expected,
                    evidence,
                    &peer_spki,
                    now_us,
                )?;
                (peer, Some(verified), None)
            }
            ExpectedNamedPeer::Mixed { edge, cores } => {
                match select_mixed_candidate(edge, cores, sha256(&peer_spki))? {
                    MixedSelection::Edge => {
                        let (peer, verified) = authorize_edge_peer(
                            &self.anchor,
                            &self.policy,
                            edge.0,
                            &edge.1,
                            &peer_spki,
                            now_us,
                        )?;
                        (peer, None, Some(verified))
                    }
                    MixedSelection::Core(index) => {
                        let (expected, evidence) = &cores[index];
                        let (peer, verified) = authorize_core_peer(
                            &self.anchor,
                            &self.policy,
                            *expected,
                            evidence,
                            &peer_spki,
                            now_us,
                        )?;
                        (peer, Some(verified), None)
                    }
                }
            }
        };

        let exporter = export_v4_channel(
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
            verified_core_hop,
            verified_edge_hop,
            local_core_hop,
            self.anchor.validity(),
            NodeRole::Core,
            false,
        ))
    }
}

/// Validate every statement of a shared-entrance candidate set and build the
/// private `Mixed` peer value.
///
/// Edge evidence must decode as a named Edge statement. Own and peer Core
/// statements must decode, agree with the verified policy and their expected
/// CoreID/generation, and name pairwise distinct CoreIDs other than the local
/// Core. Nothing here verifies a signature; that happens per connection in
/// [`NamedCoreAcceptor::accept`] against the real handshake key.
fn mixed_peer_set(
    base: &MixedBase,
    own_evidence: &CoreHopEvidence,
    peers: &[(ExpectedCoreHop, CoreHopEvidence)],
) -> Result<ExpectedNamedPeer, NamedInnerError> {
    NamedEdgeHopStatement::decode_tbs(&base.edge.1.statement)
        .map_err(|_| NamedInnerError::EdgeBinding)?;
    require_core_candidate_shape(&base.policy, base.own_core, own_evidence)?;
    let mut seen_core_ids = [false; MAX_HOME_CORE_ID as usize + 1];
    let mut cores = Vec::with_capacity(peers.len());
    for (expected, evidence) in peers {
        let statement = require_core_candidate_shape(&base.policy, *expected, evidence)?;
        let core_id = statement.core_id;
        if core_id == base.own_core.core_id() || seen_core_ids[usize::from(core_id)] {
            return Err(NamedInnerError::CoreBinding);
        }
        seen_core_ids[usize::from(core_id)] = true;
        cores.push((*expected, evidence.clone()));
    }
    Ok(ExpectedNamedPeer::Mixed {
        edge: base.edge.clone(),
        cores,
    })
}

/// Select exactly one shared-entrance candidate from the real peer SPKI hash.
///
/// The raw (still unverified) statement hop hashes are compared with the
/// SHA-256 of the chain-verified peer SPKI. A statement that does not decode
/// fails closed. Exactly one statement may name that hash: none means the peer
/// is not provisioned, more than one is a provisioning conflict; both are
/// refused with [`NamedInnerError::PeerKey`] without echoing which candidate
/// was involved. The selected candidate is then fully verified by its own
/// verifier; nothing here grants trust.
fn select_mixed_candidate(
    edge: &(ExpectedNamedEdgeHop, EdgeHopEvidence),
    cores: &[(ExpectedCoreHop, CoreHopEvidence)],
    peer_spki_sha256: [u8; 32],
) -> Result<MixedSelection, NamedInnerError> {
    let edge_statement = NamedEdgeHopStatement::decode_tbs(&edge.1.statement)
        .map_err(|_| NamedInnerError::EdgeBinding)?;
    let mut selected =
        (edge_statement.hop_spki_sha256 == peer_spki_sha256).then_some(MixedSelection::Edge);
    for (index, (_, evidence)) in cores.iter().enumerate() {
        let statement = CoreHopStatement::decode_tbs(evidence.statement())
            .map_err(|_| NamedInnerError::CoreBinding)?;
        if statement.hop_spki_sha256 != peer_spki_sha256 {
            continue;
        }
        if selected.is_some() {
            return Err(NamedInnerError::PeerKey);
        }
        selected = Some(MixedSelection::Core(index));
    }
    selected.ok_or(NamedInnerError::PeerKey)
}

/// Structural pre-check of one Core hop statement against local expectations.
///
/// Decoding enforces the exact fixed layout, schema/type/usage/authority
/// bytes, in-range CoreID and generation and the validity-window shape. The
/// network, policy digest, expected CoreID and expected generation must agree
/// with independently held local values. Signatures are not checked here.
fn require_core_candidate_shape(
    policy: &VerifiedNetworkContext,
    expected: ExpectedCoreHop,
    evidence: &CoreHopEvidence,
) -> Result<CoreHopStatement, NamedInnerError> {
    let statement = CoreHopStatement::decode_tbs(evidence.statement())
        .map_err(|_| NamedInnerError::CoreBinding)?;
    if statement.net_id != policy.net_id() {
        return Err(NamedInnerError::Policy);
    }
    if statement.network_policy_digest != policy.policy_digest() {
        return Err(NamedInnerError::Policy);
    }
    if statement.core_id != expected.core_id()
        || statement.identity_generation != expected.identity_generation()
    {
        return Err(NamedInnerError::CoreBinding);
    }
    Ok(statement)
}

/// Verify the completed handshake key as the one provisioned named Edge.
fn authorize_edge_peer(
    anchor: &AuthorizedTrustAnchor,
    policy: &VerifiedNetworkContext,
    expected_edge: ExpectedNamedEdgeHop,
    evidence: &EdgeHopEvidence,
    peer_spki: &[u8],
    now_us: u64,
) -> Result<(VerifiedNamedPeer, VerifiedNamedEdgeHop), NamedInnerError> {
    let verified = verify_named_edge_hop_binding(&NamedEdgeHopVerification {
        statement: &evidence.statement,
        ed25519_signature: &evidence.ed25519_signature,
        mldsa65_signature: evidence.mldsa65_signature.as_slice(),
        root: &anchor.root,
        expected_edge,
        policy,
        verified_peer_spki_der: peer_spki,
        now_us,
    })
    .map_err(|_| NamedInnerError::EdgeBinding)?;
    if verified.root_fingerprint() != anchor.root_fingerprint {
        return Err(NamedInnerError::TrustAnchor);
    }
    if !scope_covers(&anchor.issuer, PkiNodeRole::Edge, verified.home_core_id()) {
        return Err(NamedInnerError::EdgeScope);
    }
    let identity = PeerIdentity::policy_bound(
        verified.net_id(),
        verified.device_id(),
        verified.identity_generation(),
        NodeRole::Edge,
        *policy,
    )
    .ok_or(NamedInnerError::Policy)?;
    Ok((
        VerifiedNamedPeer::new(identity, verified.hop_spki_sha256()),
        verified,
    ))
}

/// Verify the completed handshake key as one independently expected Core.
fn authorize_core_peer(
    anchor: &AuthorizedTrustAnchor,
    policy: &VerifiedNetworkContext,
    expected: ExpectedCoreHop,
    evidence: &CoreHopEvidence,
    peer_spki: &[u8],
    now_us: u64,
) -> Result<(VerifiedNamedPeer, VerifiedCoreHopKey), NamedInnerError> {
    let verified = verify_core_evidence(anchor, policy, expected, evidence, peer_spki, now_us)?;
    let identity = PeerIdentity::policy_bound(
        verified.net_id(),
        core_node_id(verified.core_id())?,
        verified.identity_generation(),
        NodeRole::Core,
        *policy,
    )
    .ok_or(NamedInnerError::Policy)?;
    Ok((
        VerifiedNamedPeer::new(identity, verified.hop_spki_sha256()),
        verified,
    ))
}

/// Check a Core binding against an independently obtained local or peer SPKI.
fn verify_core_evidence(
    anchor: &AuthorizedTrustAnchor,
    policy: &VerifiedNetworkContext,
    expected: ExpectedCoreHop,
    evidence: &CoreHopEvidence,
    spki: &[u8],
    now_us: u64,
) -> Result<VerifiedCoreHopKey, NamedInnerError> {
    let verified = verify_core_hop_key_binding(&CoreHopVerification {
        statement: evidence.statement(),
        ed25519_signature: evidence.ed25519_signature(),
        mldsa65_signature: evidence.mldsa65_signature(),
        root: &anchor.root,
        expected_core: expected,
        policy,
        verified_peer_spki_der: spki,
        now_us,
    })
    .map_err(|_| NamedInnerError::CoreBinding)?;
    if verified.net_id() != policy.net_id() {
        return Err(NamedInnerError::Policy);
    }
    if verified.root_fingerprint() != anchor.root_fingerprint {
        return Err(NamedInnerError::TrustAnchor);
    }
    if verified.authority() != CoreHopAuthority::NetworkRoot {
        return Err(NamedInnerError::CoreBinding);
    }
    if !scope_covers(&anchor.issuer, PkiNodeRole::Core, verified.core_id()) {
        return Err(NamedInnerError::CoreScope);
    }
    Ok(verified)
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

fn local_identity(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    anchor: &AuthorizedTrustAnchor,
    policy: &VerifiedNetworkContext,
) -> Result<PemIdentity, NamedInnerError> {
    if anchor.net_id != policy.net_id() {
        return Err(NamedInnerError::Policy);
    }
    if anchor.root_fingerprint != policy.root_key_fingerprint() {
        return Err(NamedInnerError::TrustAnchor);
    }
    if certificate_pem.is_empty()
        || certificate_pem.len() as u64 > MAX_CERTIFICATE_PEM_BYTES
        || private_key_pem.is_empty()
        || private_key_pem.len() as u64 > MAX_PRIVATE_KEY_PEM_BYTES
    {
        return Err(NamedInnerError::LocalIdentity);
    }
    Ok(PemIdentity {
        certificate_pem: certificate_pem.to_vec(),
        private_key_pem: private_key_pem.to_vec(),
        trust_anchor_pem: anchor.certificate_pem.clone(),
    })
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
#[path = "v4_inner_named/real_tls_tests.rs"]
pub(crate) mod real_tls_tests;
#[cfg(test)]
#[path = "v4_inner_named/session_tls_tests.rs"]
pub(crate) mod session_tls_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod core_core_tests {
    //! In-process, root-signed Core-to-Core mTLS and HELLO vectors.
    use super::real_tls_tests;
    use super::{
        AuthorizedTrustAnchor, CoreHopEvidence, EdgeHopEvidence, MAX_SHARED_CORE_PEERS,
        NamedCoreAcceptor, NamedEdgeClient, NamedInnerError,
    };
    use crate::v4_hello_exchange::{HelloExchangeBounds, VerifiedHelloExchange};
    use crate::v4_hello_policy::{CoreTarget, EndpointRole, HelloPolicy, NetworkId};
    use boreas_crypto::NodeRole;
    use boreas_pki::provisioning::{RootsBundle, SignedRootAuthorization};
    use boreas_pki::root_authorization::{
        MAX_CHAIN_DEPTH, NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope,
    };
    use boreas_pki::v4_core_trust::{
        CORE_HOP_TBS_LEN, CoreHopAuthority, CoreHopStatement, ExpectedCoreHop, SIGNING_DOMAIN,
    };
    use boreas_pki::v4_edge_trust::{
        EdgeHopAuthority, ExpectedNamedEdgeHop, NamedEdgeHopStatement,
    };
    use boreas_pki::{NodeRole as PkiNodeRole, verify_network_policy};
    use boreas_proto::network_policy::NetworkPolicyCandidate;
    use boreas_proto::objects::MldsaParameterSet;
    use boreas_proto::v4::hello::{
        Hello, HelloAck, HelloAckFields, HelloFields, LaneCeilings, Limits, Mode, TargetCore,
    };
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::{KeyType, PKey, Private};
    use openssl::sign::Signer;
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use openssl::x509::{X509, X509Name, X509NameBuilder};
    use std::time::Duration;

    const NET_ID: [u8; 16] = [0x4e; 16];
    const WINDOW_START_US: u64 = 900_000;
    const NOW_US: u64 = 1_000_000;
    const WINDOW_END_US: u64 = 1_100_000;
    const CORE_ID: u8 = 4;
    const CORE2_ID: u8 = 5;
    const GEN1: u64 = 3;
    const GEN2: u64 = 9;
    const ROOT_AUTHORIZATION_DOMAIN: &[u8] = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0";
    struct RootKeys {
        ed: PKey<Private>,
        pq: PKey<Private>,
    }

    impl RootKeys {
        fn generate(seed: u8) -> Self {
            Self {
                ed: PKey::generate_ed25519().expect("in-process Ed25519 root key"),
                pq: mldsa_key(seed),
            }
        }

        fn pin(&self) -> NetworkRootPin {
            NetworkRootPin::provisioned(
                NET_ID,
                self.ed.public_key_to_der().expect("root Ed25519 SPKI"),
                MldsaParameterSet::Mldsa65,
                self.pq.public_key_to_der().expect("root ML-DSA-65 SPKI"),
            )
            .expect("NetworkRoot pin")
        }

        fn bundle(&self, ia_certificate: &X509, ia_ed: &PKey<Private>) -> RootsBundle {
            let candidate = RootAuthorizationCandidate {
                net_id: NET_ID,
                issuer_key_id: b"boreas-test-ia".to_vec(),
                issuer_generation: 1,
                purpose: Purpose::Identity,
                ed25519_public_key_der: ia_ed.public_key_to_der().expect("IA Ed25519 SPKI"),
                mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                mldsa_public_key_der: ia_certificate
                    .public_key()
                    .expect("IA public key")
                    .public_key_to_der()
                    .expect("IA SPKI"),
                scope: Scope::Identity {
                    roles: vec![PkiNodeRole::Edge, PkiNodeRole::Core],
                    home_cores: vec![CORE_ID, CORE2_ID],
                },
                not_before: WINDOW_START_US,
                expires: WINDOW_END_US,
                chain_depth: MAX_CHAIN_DEPTH,
                may_delegate: false,
            };
            let raw = candidate.encode_candidate().expect("root authorization");
            let (ed_sig, pq_sig) = self.sign_domain(ROOT_AUTHORIZATION_DOMAIN, &raw);
            RootsBundle {
                net_id: NET_ID,
                root_ed25519_pub_der: self.ed.public_key_to_der().expect("root Ed25519 SPKI"),
                root_mldsa65_pub_der: self.pq.public_key_to_der().expect("root ML-DSA-65 SPKI"),
                authorizations: vec![SignedRootAuthorization {
                    raw_candidate: raw,
                    ed25519_signature: ed_sig,
                    mldsa_signature: pq_sig,
                }],
            }
        }

        /// Both mandatory root signatures over `domain || message`.
        fn sign_domain(&self, domain: &[u8], message: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let mut signed = Vec::with_capacity(domain.len() + message.len());
            signed.extend_from_slice(domain);
            signed.extend_from_slice(message);
            (sign(&self.ed, &signed), sign(&self.pq, &signed))
        }
    }

    fn sign(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
        let mut signer = Signer::new_without_digest(key).expect("ML-DSA/Ed25519 signer");
        signer
            .sign_oneshot_to_vec(message)
            .expect("in-process signature")
    }

    fn mldsa_key(seed: u8) -> PKey<Private> {
        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
            .expect("in-process ML-DSA-65 key")
    }

    fn verified_policy(
        keys: &RootKeys,
        pin: &NetworkRootPin,
    ) -> boreas_pki::VerifiedNetworkContext {
        let candidate = NetworkPolicyCandidate {
            net_id: NET_ID,
            root_key_fingerprint: pin.fingerprint().expect("root pin fingerprint"),
            overlay_base: [10, 20, 0, 0],
            version: 1,
            seq: 1,
            issued_at: WINDOW_START_US,
            expires: WINDOW_END_US,
        };
        let raw = candidate.encode_tbs().expect("network policy TBS");
        let message = NetworkPolicyCandidate::signature_input(&raw).expect("policy signing input");
        let (ed_sig, pq_sig) = (sign(&keys.ed, &message), sign(&keys.pq, &message));
        verify_network_policy(&raw, &ed_sig, &pq_sig, pin, NET_ID, NOW_US)
            .expect("root-signed policy")
            .require_default_runtime()
            .expect("default v4 runtime policy")
    }

    fn x509_name(cn: &str) -> X509Name {
        let mut name = X509NameBuilder::new().expect("X509Name");
        name.append_entry_by_text("CN", cn).expect("CN");
        name.build()
    }

    fn serial(value: u32) -> openssl::asn1::Asn1Integer {
        BigNum::from_u32(value)
            .expect("serial BigNum")
            .to_asn1_integer()
            .expect("serial Asn1Integer")
    }

    /// Self-signed ML-DSA-65 IdentityAuthority CA. This is the pre-provisioned
    /// "path A" certificate; its SPKI is separately matched to the root grant by
    /// `AuthorizedTrustAnchor::provision`.
    fn ca_certificate(key: &PKey<Private>, cn: &str, digest: MessageDigest) -> X509 {
        let subject = x509_name(cn);
        let mut builder = X509::builder().expect("CA X509Builder");
        builder.set_version(2).expect("CA version");
        builder
            .set_serial_number(&serial(0x1000))
            .expect("CA serial");
        builder.set_subject_name(&subject).expect("CA subject");
        builder.set_issuer_name(&subject).expect("CA issuer");
        builder.set_pubkey(key).expect("CA pubkey");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("CA not_before"))
            .expect("CA not_before");
        builder
            .set_not_after(&Asn1Time::days_from_now(2).expect("CA not_after"))
            .expect("CA not_after");
        builder
            .append_extension(
                BasicConstraints::new()
                    .critical()
                    .ca()
                    .pathlen(0)
                    .build()
                    .expect("CA basic constraints"),
            )
            .expect("CA basic constraints");
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .expect("CA key usage"),
            )
            .expect("CA key usage");
        builder.sign(key, digest).expect("CA signature");
        builder.build()
    }

    fn leaf_certificate(
        key: &PKey<Private>,
        ca: &openssl::x509::X509Ref,
        ca_key: &PKey<Private>,
        cn: &str,
        serial_value: u32,
        digest: MessageDigest,
    ) -> X509 {
        let subject = x509_name(cn);
        let mut builder = X509::builder().expect("leaf X509Builder");
        builder.set_version(2).expect("leaf version");
        builder
            .set_serial_number(&serial(serial_value))
            .expect("leaf serial");
        builder.set_subject_name(&subject).expect("leaf subject");
        builder
            .set_issuer_name(ca.subject_name())
            .expect("leaf issuer");
        builder.set_pubkey(key).expect("leaf pubkey");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("leaf not_before"))
            .expect("leaf not_before");
        builder
            .set_not_after(&Asn1Time::days_from_now(2).expect("leaf not_after"))
            .expect("leaf not_after");
        builder
            .append_extension(
                BasicConstraints::new()
                    .critical()
                    .build()
                    .expect("leaf basic constraints"),
            )
            .expect("leaf basic constraints");
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .expect("leaf key usage"),
            )
            .expect("leaf key usage");
        builder
            .append_extension(
                ExtendedKeyUsage::new()
                    .client_auth()
                    .server_auth()
                    .build()
                    .expect("leaf extended key usage"),
            )
            .expect("leaf extended key usage");
        builder
            .append_extension(
                SubjectAlternativeName::new()
                    .dns(cn)
                    .build(&builder.x509v3_context(Some(ca), None))
                    .expect("leaf SAN"),
            )
            .expect("leaf SAN");
        builder.sign(ca_key, digest).expect("leaf signature");
        builder.build()
    }

    struct LeafMaterial {
        certificate_pem: Vec<u8>,
        private_key_pem: Vec<u8>,
        spki_der: Vec<u8>,
    }

    impl LeafMaterial {
        fn new(key: &PKey<Private>, certificate: &X509) -> Self {
            Self {
                certificate_pem: certificate.to_pem().expect("leaf certificate PEM"),
                private_key_pem: key
                    .private_key_to_pem_pkcs8()
                    .expect("leaf private key PEM"),
                spki_der: key.public_key_to_der().expect("leaf SPKI"),
            }
        }
    }

    struct Fixture {
        keys: RootKeys,
        anchor: AuthorizedTrustAnchor,
        policy: boreas_pki::VerifiedNetworkContext,
        client: LeafMaterial,
        server: LeafMaterial,
    }
    impl Fixture {
        fn new() -> Self {
            let keys = RootKeys::generate(7);
            let policy = verified_policy(&keys, &keys.pin());
            let ia = mldsa_key(0x51);
            let ia_ed = PKey::generate_ed25519().unwrap();
            let ca = ca_certificate(&ia, "test IA", MessageDigest::null());
            let roots = keys.bundle(&ca, &ia_ed);
            let anchor =
                AuthorizedTrustAnchor::provision(&roots, policy, &ca.to_pem().unwrap(), NOW_US)
                    .unwrap();
            let key1 = mldsa_key(0x61);
            let key2 = mldsa_key(0x71);
            let cert1 = leaf_certificate(&key1, &ca, &ia, "core4", 0x2004, MessageDigest::null());
            let cert2 = leaf_certificate(&key2, &ca, &ia, "core5", 0x2005, MessageDigest::null());
            Self {
                keys,
                anchor,
                policy,
                client: LeafMaterial::new(&key1, &cert1),
                server: LeafMaterial::new(&key2, &cert2),
            }
        }
        fn expected(id: u8, generation: u64) -> ExpectedCoreHop {
            ExpectedCoreHop::new(id, generation).unwrap()
        }
        fn evidence(
            &self,
            id: u8,
            generation: u64,
            leaf: &LeafMaterial,
            digest: [u8; 32],
        ) -> CoreHopEvidence {
            let raw = CoreHopStatement {
                net_id: NET_ID,
                core_id: id,
                identity_generation: generation,
                authority: CoreHopAuthority::NetworkRoot,
                authority_ref: [0; 16],
                hop_spki_sha256: openssl::sha::sha256(&leaf.spki_der),
                network_policy_digest: digest,
                not_before: WINDOW_START_US,
                expires: WINDOW_END_US,
            }
            .encode_tbs()
            .unwrap();
            let (ed, pq) = self.keys.sign_domain(SIGNING_DOMAIN, &raw);
            CoreHopEvidence::new(&raw, &ed, &pq).unwrap()
        }
        fn ev1(&self) -> CoreHopEvidence {
            self.evidence(CORE_ID, GEN1, &self.client, self.policy.policy_digest())
        }
        fn ev2(&self) -> CoreHopEvidence {
            self.evidence(CORE2_ID, GEN2, &self.server, self.policy.policy_digest())
        }
        fn client_with(
            &self,
            local: CoreHopEvidence,
            target: ExpectedCoreHop,
            remote: CoreHopEvidence,
        ) -> NamedEdgeClient {
            NamedEdgeClient::new_core(
                &self.client.certificate_pem,
                &self.client.private_key_pem,
                self.anchor.clone(),
                self.policy,
                Self::expected(CORE_ID, GEN1),
                local,
                target,
                remote,
            )
            .unwrap()
        }
        fn client(&self) -> NamedEdgeClient {
            self.client_with(self.ev1(), Self::expected(CORE2_ID, GEN2), self.ev2())
        }
        fn server_with(
            &self,
            expected: ExpectedCoreHop,
            remote: CoreHopEvidence,
        ) -> NamedCoreAcceptor {
            NamedCoreAcceptor::new_core(
                &self.server.certificate_pem,
                &self.server.private_key_pem,
                self.anchor.clone(),
                self.policy,
                Self::expected(CORE2_ID, GEN2),
                self.ev2(),
                expected,
                remote,
            )
            .unwrap()
        }
        fn server(&self) -> NamedCoreAcceptor {
            self.server_with(Self::expected(CORE_ID, GEN1), self.ev1())
        }
    }
    fn limits() -> Limits {
        Limits::new(
            4096,
            4096,
            4,
            4096,
            LaneCeilings::from_array([4096, 0, 0, 0, 0, 0, 0, 0]),
        )
        .unwrap()
    }
    fn hello(node: u16, generation: u64, mode: Mode) -> Hello {
        Hello::new(HelloFields {
            version_min: 1,
            version_max: 1,
            net_id: NET_ID,
            target_core: TargetCore::new(node, generation).unwrap(),
            mode,
            capabilities: 0,
            limits: limits(),
            classes: 1,
            conn_epoch: 7,
        })
        .unwrap()
    }
    fn hello_policy(node: u16, generation: u64, role: EndpointRole) -> HelloPolicy {
        HelloPolicy::new(
            role,
            NetworkId::from_local(NET_ID).unwrap(),
            CoreTarget::from_local(node, generation).unwrap(),
            0,
            limits(),
        )
    }
    fn bounds() -> HelloExchangeBounds {
        HelloExchangeBounds::from_budget(Duration::from_secs(10), Duration::from_secs(3)).unwrap()
    }

    #[test]
    fn real_core_to_core_tls_and_hello_binds_both_peers_and_target() {
        let fixture = Fixture::new();
        let (client, server) = real_tls_tests::pair(&fixture.client(), &fixture.server());
        let client = client.unwrap();
        let server = server.unwrap();
        assert_eq!(client.local_role(), NodeRole::Core);
        assert_eq!(server.local_role(), NodeRole::Core);
        assert_eq!(client.peer().core_id(), Some(CORE2_ID));
        assert_eq!(client.peer().identity_generation(), GEN2);
        assert_eq!(server.peer().core_id(), Some(CORE_ID));
        assert_eq!(server.peer().identity_generation(), GEN1);
        assert!(client.verified_core_hop().is_some());
        assert!(server.verified_core_hop().is_some());
        assert_eq!(
            client.channel_binding().expose_for_comparison(),
            server.channel_binding().expose_for_comparison()
        );
        let node = client.peer().node_id();
        std::thread::scope(|scope| {
            let responder = scope.spawn(|| {
                VerifiedHelloExchange::core_accept_core(
                    server,
                    hello_policy(node, GEN2, EndpointRole::Core),
                    limits(),
                    bounds(),
                    |msg, peer| {
                        assert_eq!(peer.core_id(), Some(CORE_ID));
                        Ok(HelloAck::new(HelloAckFields {
                            version: 1,
                            net_id: NET_ID,
                            transport_id: [3; 16],
                            limits: limits(),
                            granted_classes: 1,
                            conn_epoch: msg.conn_epoch(),
                            server_time: NOW_US,
                        })
                        .unwrap())
                    },
                )
                .unwrap()
            });
            let initiator = VerifiedHelloExchange::core_initiate(
                client,
                hello(node, GEN2, Mode::Core),
                hello_policy(node, GEN2, EndpointRole::Core),
                limits(),
                bounds(),
            )
            .unwrap();
            let responder = responder.join().unwrap();
            assert_eq!(initiator.local_role(), EndpointRole::Core);
            assert_eq!(responder.local_role(), EndpointRole::Core);
            let initiator_hop = initiator.verified_core_hop().unwrap();
            let responder_hop = responder.verified_core_hop().unwrap();
            assert_eq!(initiator.local_core_hop().unwrap().core_id(), CORE_ID);
            assert_eq!(responder.local_core_hop().unwrap().core_id(), CORE2_ID);
            assert_eq!(
                (initiator_hop.core_id(), initiator_hop.identity_generation()),
                (CORE2_ID, GEN2)
            );
            assert_eq!(
                (responder_hop.core_id(), responder_hop.identity_generation()),
                (CORE_ID, GEN1)
            );
            assert!(initiator_hop.validity().0 <= NOW_US && NOW_US < initiator_hop.validity().1);
            assert!(responder_hop.validity().0 <= NOW_US && NOW_US < responder_hop.validity().1);
            assert_eq!(
                initiator.channel_binding().expose_for_comparison(),
                responder.channel_binding().expose_for_comparison()
            );
        });
    }

    #[test]
    fn core_mtls_rejects_wrong_remote_generation_key_and_policy() {
        let f = Fixture::new();
        for (expected, evidence) in [
            (Fixture::expected(CORE_ID, GEN1 + 1), f.ev1()),
            (
                Fixture::expected(CORE_ID, GEN1),
                f.evidence(CORE_ID, GEN1, &f.server, f.policy.policy_digest()),
            ),
            (
                Fixture::expected(CORE_ID, GEN1),
                f.evidence(CORE_ID, GEN1, &f.client, [7; 32]),
            ),
        ] {
            let (_, server) = real_tls_tests::pair(&f.client(), &f.server_with(expected, evidence));
            assert_eq!(server.err(), Some(NamedInnerError::CoreBinding));
        }
    }

    #[test]
    fn core_mtls_rejects_wrong_local_key_and_target_generation() {
        let f = Fixture::new();
        let bad_local = f.evidence(CORE_ID, GEN1, &f.server, f.policy.policy_digest());
        let (client, _) = real_tls_tests::pair(
            &f.client_with(bad_local, Fixture::expected(CORE2_ID, GEN2), f.ev2()),
            &f.server(),
        );
        assert_eq!(client.err(), Some(NamedInnerError::CoreBinding));
        let (client, _) = real_tls_tests::pair(
            &f.client_with(f.ev1(), Fixture::expected(CORE2_ID, GEN2 + 1), f.ev2()),
            &f.server(),
        );
        assert_eq!(client.err(), Some(NamedInnerError::CoreBinding));
    }

    #[test]
    fn core_hello_rejects_edge_mode_wrong_target_and_wrong_local_role_before_io() {
        let f = Fixture::new();
        for (mode, generation, role) in [
            (Mode::Device, GEN2, EndpointRole::Core),
            (Mode::Core, GEN2 + 1, EndpointRole::Core),
            (Mode::Core, GEN2, EndpointRole::Edge),
        ] {
            let (client, _server) = real_tls_tests::pair(&f.client(), &f.server());
            let client = client.unwrap();
            let node = client.peer().node_id();
            assert!(
                VerifiedHelloExchange::core_initiate(
                    client,
                    hello(node, generation, mode),
                    hello_policy(node, generation, role),
                    limits(),
                    bounds()
                )
                .is_err()
            );
        }
        let (client, _server) = real_tls_tests::pair(&f.client(), &f.server());
        let client = client.unwrap();
        let node = client.peer().node_id();
        assert!(
            VerifiedHelloExchange::edge_initiate(
                client,
                hello(node, GEN2, Mode::Device),
                hello_policy(node, GEN2, EndpointRole::Edge),
                limits(),
                bounds()
            )
            .is_err()
        );
    }

    #[test]
    fn core_mtls_rejects_bad_root_signature_and_wrong_local_responder() {
        let f = Fixture::new();
        let statement = CoreHopStatement {
            net_id: NET_ID,
            core_id: CORE_ID,
            identity_generation: GEN1,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: openssl::sha::sha256(&f.client.spki_der),
            network_policy_digest: f.policy.policy_digest(),
            not_before: WINDOW_START_US,
            expires: WINDOW_END_US,
        }
        .encode_tbs()
        .unwrap();
        let (mut ed, pq) = f.keys.sign_domain(SIGNING_DOMAIN, &statement);
        ed[0] ^= 1;
        let invalid = CoreHopEvidence::new(&statement, &ed, &pq).unwrap();
        let (_, server) = real_tls_tests::pair(
            &f.client(),
            &f.server_with(Fixture::expected(CORE_ID, GEN1), invalid),
        );
        assert_eq!(server.err(), Some(NamedInnerError::CoreBinding));

        let wrong_own = f.evidence(CORE2_ID, GEN2, &f.client, f.policy.policy_digest());
        let server = NamedCoreAcceptor::new_core(
            &f.server.certificate_pem,
            &f.server.private_key_pem,
            f.anchor.clone(),
            f.policy,
            Fixture::expected(CORE2_ID, GEN2),
            wrong_own,
            Fixture::expected(CORE_ID, GEN1),
            f.ev1(),
        )
        .unwrap();
        let (_, result) = real_tls_tests::pair(&f.client(), &server);
        assert_eq!(result.err(), Some(NamedInnerError::CoreBinding));
    }

    #[test]
    fn real_core_to_core_wss_keeps_peer_identity_and_binding() {
        let f = Fixture::new();
        let (client, server) = real_tls_tests::wss_pair(&f.client(), &f.server());
        let client = client.unwrap();
        let server = server.unwrap();
        assert_eq!(client.peer().core_id(), Some(CORE2_ID));
        assert_eq!(server.peer().core_id(), Some(CORE_ID));
        assert_eq!(
            client.channel_binding().expose_for_comparison(),
            server.channel_binding().expose_for_comparison()
        );
    }

    #[test]
    fn core_hello_rejects_reversed_tls_direction() {
        let f = Fixture::new();
        let (_client, server) = real_tls_tests::pair(&f.client(), &f.server());
        let server = server.unwrap();
        let node = server.peer().node_id();
        assert!(
            VerifiedHelloExchange::core_initiate(
                server,
                hello(node, GEN1, Mode::Core),
                hello_policy(node, GEN1, EndpointRole::Core),
                limits(),
                bounds()
            )
            .is_err()
        );
        let (client, _server) = real_tls_tests::pair(&f.client(), &f.server());
        let client = client.unwrap();
        let node = client.peer().node_id();
        assert!(
            VerifiedHelloExchange::core_accept_core(
                client,
                hello_policy(node, GEN2, EndpointRole::Core),
                limits(),
                bounds(),
                |_, _| unreachable!()
            )
            .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // Shared-entrance (Mixed) regression vectors, over the same real mTLS
    // fixture as the Core-to-Core tests above.
    // -----------------------------------------------------------------------

    const EDGE2_DEVICE_ID: u16 = 0x0302;
    const EDGE2_GENERATION: u64 = 7;
    const EDGE_SIGNING_DOMAIN: &[u8] = b"BOREAS-V4-NAMED-EDGE-HOP-KEY-BINDING\0";

    /// Core 5 (`server` leaf) is the shared entrance: Core 4 (`client` leaf)
    /// and one named Edge (`edge` leaf, home Core 4) dial it.
    struct MixedFixture {
        base: Fixture,
        edge: LeafMaterial,
        /// A leaf that chains to the same IA but is named by no statement.
        stranger: LeafMaterial,
    }

    impl MixedFixture {
        fn new() -> Self {
            let base = Fixture::new();
            let edge_key = mldsa_key(0x81);
            // `Fixture` keeps its IA private key private, and a leaf must chain
            // to the exact CA certificate the anchor was provisioned from, so
            // the Edge leaf is issued by the deterministic CA that
            // `Fixture::new` rebuilds on every call (same seed, same key).
            let ia = mldsa_key(0x51);
            let ca = ca_certificate(&ia, "test IA", MessageDigest::null());
            let cert = leaf_certificate(
                &edge_key,
                &ca,
                &ia,
                "edge-4-2",
                0x2402,
                MessageDigest::null(),
            );
            let stranger_key = mldsa_key(0x91);
            let stranger_cert = leaf_certificate(
                &stranger_key,
                &ca,
                &ia,
                "stranger",
                0x2501,
                MessageDigest::null(),
            );
            Self {
                base,
                edge: LeafMaterial::new(&edge_key, &cert),
                stranger: LeafMaterial::new(&stranger_key, &stranger_cert),
            }
        }

        fn own(&self) -> ExpectedCoreHop {
            Fixture::expected(CORE2_ID, GEN2)
        }

        fn own_evidence(&self) -> CoreHopEvidence {
            self.base.ev2()
        }

        fn peer_core(&self) -> (ExpectedCoreHop, CoreHopEvidence) {
            (Fixture::expected(CORE_ID, GEN1), self.base.ev1())
        }

        fn edge_evidence(&self, hop_spki: &[u8], domain: &[u8]) -> EdgeHopEvidence {
            let home_core_id = u8::try_from((EDGE2_DEVICE_ID >> 8) + 1).expect("home Core");
            let statement = NamedEdgeHopStatement {
                net_id: NET_ID,
                device_id: EDGE2_DEVICE_ID,
                home_core_id,
                identity_generation: EDGE2_GENERATION,
                authority: EdgeHopAuthority::NetworkRoot,
                authority_ref: [0; 16],
                hop_spki_sha256: openssl::sha::sha256(hop_spki),
                network_policy_digest: self.base.policy.policy_digest(),
                not_before: WINDOW_START_US,
                expires: WINDOW_END_US,
            };
            let raw = statement.encode_tbs().expect("named Edge TBS");
            let (ed, pq) = self.base.keys.sign_domain(domain, &raw);
            EdgeHopEvidence::new(&raw, &ed, &pq).expect("named Edge evidence")
        }

        /// Edge-built acceptor for Core 5, then upgraded in place.
        fn mixed_acceptor(
            &self,
            peers: Vec<(ExpectedCoreHop, CoreHopEvidence)>,
        ) -> Result<NamedCoreAcceptor, NamedInnerError> {
            let edge_expected =
                ExpectedNamedEdgeHop::new(EDGE2_DEVICE_ID, EDGE2_GENERATION).expect("Edge slot");
            NamedCoreAcceptor::new(
                &self.base.server.certificate_pem,
                &self.base.server.private_key_pem,
                self.base.anchor.clone(),
                self.base.policy,
                self.own(),
                edge_expected,
                self.edge_evidence(&self.edge.spki_der, EDGE_SIGNING_DOMAIN),
            )
            .expect("Edge-built acceptor")
            .with_core_peers(self.own_evidence(), peers)
        }

        fn edge_client(&self) -> NamedEdgeClient {
            self.dialer(&self.edge)
        }

        /// A valid chain-verified client whose key no statement names.
        fn stranger_client(&self) -> NamedEdgeClient {
            self.dialer(&self.stranger)
        }

        fn dialer(&self, leaf: &LeafMaterial) -> NamedEdgeClient {
            NamedEdgeClient::new(
                &leaf.certificate_pem,
                &leaf.private_key_pem,
                self.base.anchor.clone(),
                self.base.policy,
                self.own(),
                self.base.evidence(
                    CORE2_ID,
                    GEN2,
                    &self.base.server,
                    self.base.policy.policy_digest(),
                ),
            )
            .expect("named client")
        }
    }

    #[test]
    fn mixed_builder_rejects_empty_oversized_self_loop_and_duplicate_cores() {
        let f = MixedFixture::new();
        // Empty set.
        assert_eq!(
            f.mixed_acceptor(Vec::new()).err(),
            Some(NamedInnerError::LocalIdentity)
        );
        // More than the reviewed maximum, independent of the entries' content.
        let oversize = vec![f.peer_core(); MAX_SHARED_CORE_PEERS + 1];
        assert_eq!(
            f.mixed_acceptor(oversize).err(),
            Some(NamedInnerError::LocalIdentity)
        );
        // Exactly the reviewed maximum passes the size bound; the duplicate
        // refusal that follows proves ordering is not the reason it fails.
        let full = vec![f.peer_core(); MAX_SHARED_CORE_PEERS];
        assert_eq!(
            f.mixed_acceptor(full).err(),
            Some(NamedInnerError::CoreBinding)
        );
        // The local Core itself as a remote candidate (self loop).
        let (own_expected, own_evidence) = (f.own(), f.own_evidence());
        assert_eq!(
            f.mixed_acceptor(vec![(own_expected, own_evidence)]).err(),
            Some(NamedInnerError::CoreBinding)
        );
        // The same remote Core provisioned twice.
        let duplicated = vec![f.peer_core(), f.peer_core()];
        assert_eq!(
            f.mixed_acceptor(duplicated).err(),
            Some(NamedInnerError::CoreBinding)
        );
    }

    #[test]
    fn mixed_builder_rejects_generation_and_evidence_mismatch() {
        let f = MixedFixture::new();
        // Expected generation disagrees with the statement generation.
        let (expected, evidence) = f.peer_core();
        let wrong_generation = ExpectedCoreHop::new(CORE_ID, GEN1 + 1).expect("expected Core");
        assert_eq!(
            f.mixed_acceptor(vec![(wrong_generation, evidence)]).err(),
            Some(NamedInnerError::CoreBinding)
        );
        // Evidence statement does not decode to a Core hop shape.
        let garbage = CoreHopEvidence::new(&[0xff; CORE_HOP_TBS_LEN], &[1; 64], &[2; 3309])
            .expect("bounded evidence");
        assert_eq!(
            f.mixed_acceptor(vec![(expected, garbage)]).err(),
            Some(NamedInnerError::CoreBinding)
        );
        // Expected CoreID disagrees with the statement CoreID.
        let (expected2, evidence2) = f.peer_core();
        let wrong_core = ExpectedCoreHop::new(CORE_ID + 1, GEN1).expect("expected Core");
        assert_eq!(
            f.mixed_acceptor(vec![(wrong_core, evidence2)]).err(),
            Some(NamedInnerError::CoreBinding)
        );
        // Statement signed for another policy digest.
        let wrong_policy = f.base.evidence(CORE_ID, GEN1, &f.base.client, [9; 32]);
        assert_eq!(
            f.mixed_acceptor(vec![(expected2, wrong_policy)]).err(),
            Some(NamedInnerError::Policy)
        );
        // Statement for another network.
        let raw = CoreHopStatement {
            net_id: [0x5a; 16],
            core_id: CORE_ID,
            identity_generation: GEN1,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: openssl::sha::sha256(&f.base.client.spki_der),
            network_policy_digest: f.base.policy.policy_digest(),
            not_before: WINDOW_START_US,
            expires: WINDOW_END_US,
        }
        .encode_tbs()
        .unwrap();
        let (ed, pq) = f.base.keys.sign_domain(SIGNING_DOMAIN, &raw);
        let other_net = CoreHopEvidence::new(&raw, &ed, &pq).unwrap();
        assert_eq!(
            f.mixed_acceptor(vec![(expected2, other_net)]).err(),
            Some(NamedInnerError::Policy)
        );
        // A validity window with an inverted shape cannot be encoded by
        // `encode_tbs`, so the shape bound is reached by corrupting the
        // encoded window of an otherwise valid statement.
        let mut inverted = f.base.ev1().statement().to_vec();
        inverted[93..101].copy_from_slice(&WINDOW_END_US.to_be_bytes());
        inverted[101..109].copy_from_slice(&WINDOW_START_US.to_be_bytes());
        let valid = f.base.ev1();
        let inverted = CoreHopEvidence::new(
            &inverted,
            valid.ed25519_signature(),
            valid.mldsa65_signature(),
        )
        .unwrap();
        assert_eq!(
            f.mixed_acceptor(vec![(expected2, inverted)]).err(),
            Some(NamedInnerError::CoreBinding)
        );
        // Local Core evidence disagrees with the local generation.
        let edge_expected =
            ExpectedNamedEdgeHop::new(EDGE2_DEVICE_ID, EDGE2_GENERATION).expect("Edge slot");
        let acceptor = NamedCoreAcceptor::new(
            &f.base.server.certificate_pem,
            &f.base.server.private_key_pem,
            f.base.anchor.clone(),
            f.base.policy,
            f.own(),
            edge_expected,
            f.edge_evidence(&f.edge.spki_der, EDGE_SIGNING_DOMAIN),
        )
        .expect("Edge-built acceptor");
        let bad_own = f.base.evidence(
            CORE2_ID,
            GEN2 + 1,
            &f.base.server,
            f.base.policy.policy_digest(),
        );
        assert_eq!(
            acceptor.with_core_peers(bad_own, vec![f.peer_core()]).err(),
            Some(NamedInnerError::CoreBinding)
        );
    }

    #[test]
    fn mixed_builder_refuses_a_second_application_and_a_core_built_acceptor() {
        let f = MixedFixture::new();
        let once = f
            .mixed_acceptor(vec![f.peer_core()])
            .expect("shared entrance");
        // A second builder call on the same object is refused.
        assert_eq!(
            once.with_core_peers(f.own_evidence(), vec![f.peer_core()])
                .err(),
            Some(NamedInnerError::LocalIdentity)
        );
        // A Core-built acceptor has no Edge peer to share the entrance with.
        assert_eq!(
            f.base
                .server()
                .with_core_peers(f.own_evidence(), vec![f.peer_core()])
                .err(),
            Some(NamedInnerError::LocalIdentity)
        );
    }

    #[test]
    fn mixed_acceptor_authorizes_the_core_peer_over_real_mtls() {
        let f = MixedFixture::new();
        let acceptor = f
            .mixed_acceptor(vec![f.peer_core()])
            .expect("shared entrance");
        let (client, server) = real_tls_tests::pair(&f.base.client(), &acceptor);
        let client = client.expect("Core 4 must accept Core 5");
        let server = server.expect("Core 5 must accept Core 4 through the shared entrance");

        // The Core peer was verified by the Core branch, not by the Edge one.
        assert_eq!(server.local_role(), NodeRole::Core);
        assert_eq!(server.peer().role(), NodeRole::Core);
        assert_eq!(server.peer().core_id(), Some(CORE_ID));
        assert_eq!(server.peer().identity_generation(), GEN1);
        assert!(server.verified_core_hop().is_some());
        assert!(server.verified_edge_hop().is_none());
        // The local Core evidence was verified on this Mixed connection too.
        let local = server
            .local_core_hop()
            .expect("local Core hop must be verified on a Mixed connection");
        assert_eq!(
            (local.core_id(), local.identity_generation()),
            (CORE2_ID, GEN2)
        );
        assert_eq!(
            server.peer().hop_spki_sha256(),
            openssl::sha::sha256(&f.base.client.spki_der),
            "the peer is bound to the SPKI actually seen on the wire"
        );
        assert_eq!(
            client.channel_binding().expose_for_comparison(),
            server.channel_binding().expose_for_comparison(),
            "both ends must derive the same exporter"
        );
    }

    #[test]
    fn mixed_acceptor_authorizes_the_edge_peer_on_the_same_listener() {
        let f = MixedFixture::new();
        // Both a Core and the Edge are provisioned on one entrance.
        let acceptor = f
            .mixed_acceptor(vec![f.peer_core()])
            .expect("shared entrance");
        let (client, server) = real_tls_tests::pair(&f.edge_client(), &acceptor);
        let client = client.expect("Edge must accept Core 5");
        let server = server.expect("Core 5 must accept the named Edge through the shared entrance");

        assert_eq!(server.peer().role(), NodeRole::Edge);
        assert_eq!(server.peer().node_id(), EDGE2_DEVICE_ID);
        assert_eq!(server.peer().identity_generation(), EDGE2_GENERATION);
        assert!(server.verified_edge_hop().is_some());
        assert!(server.verified_core_hop().is_none());
        assert!(
            server.local_core_hop().is_some(),
            "local Core evidence is still verified on the Edge path"
        );
        assert_eq!(
            client.channel_binding().expose_for_comparison(),
            server.channel_binding().expose_for_comparison()
        );
    }

    #[test]
    fn mixed_acceptor_rejects_an_unprovisioned_peer_without_downgrading() {
        let f = MixedFixture::new();
        // Core 4 and the named Edge are provisioned. A third leaf chains to
        // the same IA, so the strict handshake itself succeeds, but no
        // statement names its key: the shared entrance must refuse it.
        let acceptor = f
            .mixed_acceptor(vec![f.peer_core()])
            .expect("shared entrance");
        let (client, server) = real_tls_tests::pair(&f.stranger_client(), &acceptor);
        assert!(
            client.is_ok(),
            "the unprovisioned peer itself sees a valid Core"
        );
        assert_eq!(
            server.err(),
            Some(NamedInnerError::PeerKey),
            "a handshake key named by no statement must be refused"
        );
    }

    /// Edge-only and shared entrances behave the same for admitted Edges.
    fn both_entrances(f: &MixedFixture) -> [NamedCoreAcceptor; 2] {
        let edge_only = NamedCoreAcceptor::new(
            &f.base.server.certificate_pem,
            &f.base.server.private_key_pem,
            f.base.anchor.clone(),
            f.base.policy,
            f.own(),
            ExpectedNamedEdgeHop::new(EDGE2_DEVICE_ID, EDGE2_GENERATION).expect("Edge slot"),
            f.edge_evidence(&f.edge.spki_der, EDGE_SIGNING_DOMAIN),
        )
        .expect("Edge-built acceptor");
        [edge_only, f.mixed_acceptor(vec![f.peer_core()]).expect("shared entrance")]
    }

    #[test]
    fn admitted_edge_is_served_only_with_root_signed_evidence_for_its_real_key() {
        let f = MixedFixture::new();
        let slot = || ExpectedNamedEdgeHop::new(EDGE2_DEVICE_ID, EDGE2_GENERATION).expect("slot");
        let good = || f.edge_evidence(&f.stranger.spki_der, EDGE_SIGNING_DOMAIN);
        for acceptor in both_entrances(&f) {
            let served = |evidence: &(dyn Fn() -> Option<EdgeHopEvidence> + Sync)| {
                real_tls_tests::pair_admitting(&f.stranger_client(), &acceptor, &|key| {
                    assert_eq!(key, openssl::sha::sha256(&f.stranger.spki_der));
                    evidence().map(|evidence| (slot(), evidence))
                })
                .1
            };
            let inner = served(&|| Some(good())).expect("admitted Edge");
            assert_eq!(inner.peer().identity().node_id, EDGE2_DEVICE_ID);
            assert!(inner.verified_edge_hop().is_some());

            assert!(served(&|| None).is_err(), "no record, no admission");
            // Evidence for another key, a wrong signing domain, or one flipped
            // signature bit never admits the peer that is really connected.
            assert_eq!(
                served(&|| Some(f.edge_evidence(&f.edge.spki_der, EDGE_SIGNING_DOMAIN))).err(),
                Some(NamedInnerError::EdgeBinding)
            );
            assert_eq!(
                served(&|| Some(f.edge_evidence(&f.stranger.spki_der, b"OTHER-DOMAIN\0"))).err(),
                Some(NamedInnerError::EdgeBinding)
            );
            assert_eq!(
                served(&|| {
                    let mut bad = good();
                    bad.mldsa65_signature[100] ^= 1;
                    Some(bad)
                })
                .err(),
                Some(NamedInnerError::EdgeBinding)
            );
        }
    }

    #[test]
    fn admission_lookup_never_overrides_a_provisioned_peer() {
        let f = MixedFixture::new();
        for acceptor in both_entrances(&f) {
            let (_, server) =
                real_tls_tests::pair_admitting(&f.edge_client(), &acceptor, &|_| {
                    panic!("the named Edge must not reach the admission lookup")
                });
            assert!(server.is_ok());
        }
    }

    #[test]
    fn mixed_acceptor_refuses_two_candidates_naming_the_same_hop_key() {
        let f = MixedFixture::new();
        // The Edge statement and a Core statement both name the Edge leaf
        // SPKI. The hash comparison is ambiguous, so no candidate is tried.
        let (expected, _evidence) = f.peer_core();
        let ambiguous = f
            .base
            .evidence(CORE_ID, GEN1, &f.edge, f.base.policy.policy_digest());
        let acceptor = f
            .mixed_acceptor(vec![(expected, ambiguous)])
            .expect("shared entrance");
        let (client, server) = real_tls_tests::pair(&f.edge_client(), &acceptor);
        assert!(client.is_ok());
        assert_eq!(
            server.err(),
            Some(NamedInnerError::PeerKey),
            "an ambiguous hop-hash selection must be refused"
        );
    }

    #[test]
    fn mixed_acceptor_rejects_a_tampered_core_signature() {
        let f = MixedFixture::new();
        // Same statement bytes, one flipped Ed25519 signature byte: the
        // candidate is selected by its true SPKI hash and then refused by the
        // full root-signature verification.
        let (expected, evidence) = f.peer_core();
        let mut ed = evidence.ed25519_signature().to_vec();
        ed[0] ^= 1;
        let tampered =
            CoreHopEvidence::new(evidence.statement(), &ed, evidence.mldsa65_signature())
                .expect("bounded evidence");
        let acceptor = f
            .mixed_acceptor(vec![(expected, tampered)])
            .expect("shared entrance");
        let (_, server) = real_tls_tests::pair(&f.base.client(), &acceptor);
        assert_eq!(
            server.err(),
            Some(NamedInnerError::CoreBinding),
            "a tampered root signature must not authorize a Core peer"
        );
    }

    #[test]
    fn mixed_acceptor_rejects_a_tampered_edge_signature() {
        let f = MixedFixture::new();
        let edge_expected =
            ExpectedNamedEdgeHop::new(EDGE2_DEVICE_ID, EDGE2_GENERATION).expect("Edge slot");
        let evidence = f.edge_evidence(&f.edge.spki_der, EDGE_SIGNING_DOMAIN);
        let mut ed = evidence.ed25519_signature;
        ed[0] ^= 1;
        let tampered = EdgeHopEvidence::new(
            &evidence.statement,
            &ed,
            evidence.mldsa65_signature.as_slice(),
        )
        .expect("bounded evidence");
        let acceptor = NamedCoreAcceptor::new(
            &f.base.server.certificate_pem,
            &f.base.server.private_key_pem,
            f.base.anchor.clone(),
            f.base.policy,
            f.own(),
            edge_expected,
            tampered,
        )
        .expect("Edge-built acceptor")
        .with_core_peers(f.own_evidence(), vec![f.peer_core()])
        .expect("shared entrance");
        let (_, server) = real_tls_tests::pair(&f.edge_client(), &acceptor);
        assert_eq!(
            server.err(),
            Some(NamedInnerError::EdgeBinding),
            "a tampered Edge signature must not authorize an Edge peer"
        );
    }
}
