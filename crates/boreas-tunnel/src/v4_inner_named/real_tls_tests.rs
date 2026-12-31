//! Real, in-process mutual-TLS harness for the v4 **named Edge -> Core** hop.
//!
//! This is the fixture the named-inner slice was missing: every trust input is
//! generated here with the locked OpenSSL backend (no CLI, no binary, no
//! network peer, no v3 token), and the two ends run the *actual*
//! [`NamedEdgeClient`] and [`NamedCoreAcceptor`] authorization paths over a
//! loopback Direct TCP connection.
//!
//! What the fixture proves:
//!
//! * an ephemeral NetworkRoot (Ed25519 + ML-DSA-65) signs a real
//!   `RootAuthorizationCandidate` for a self-signed ML-DSA-65 IdentityAuthority
//!   CA, so [`AuthorizedTrustAnchor::provision`] accepts the anchor only after
//!   `RootsBundle::verify_all` matches the anchor SPKI to the root grant;
//! * the same root signs the v4 Core hop and named Edge hop statements, each
//!   over its own domain, binding the exact SPKI of the in-process Core/Edge
//!   leaf certificates;
//! * the Edge dials the Core over loopback TCP (`dial_direct`), the Core accepts
//!   through `DirectIngress`, and both ends complete the strict inner TLS 1.3
//!   handshake (X25519MLKEM768 / mldsa65, reviewed AEADs, no resumption, no
//!   0-RTT) with the peer leaf chaining to the provisioned IA anchor;
//! * both ends independently bind the verified peer to the named Edge slot /
//!   generation and the target Core ID / generation, and derive the *same*
//!   32-byte exporter for `context-version || net_id || target_core ||
//!   target_generation`;
//! * the verified stream still carries application bytes after authorization;
//! * the same named handshake and exporter equality also hold over a real WSS
//!   connection: in-process P-256 outer Web-PKI, outer TLS 1.3, and the
//!   in-tree WebSocket upgrade via `dial_wss`/`WssIngress`;
//! * wrong named Edge (slot), wrong hop key (another SPKI in the statement),
//!   wrong Core target on the client, and a statement signed with the *other*
//!   protocol domain are all refused before any exporter is handed out.
//!
//! Deliberately out of scope here (reported, not faked):
//!
//! * The WSS path proves a private outer PKI and the upgrade only. It does not
//!   prove public Web-PKI trust, redirect refusal, CDN/origin separation or
//!   outer TLS as any kind of inner identity.
//! * No HELLO exchange, heartbeat, session handoff or runtime wiring. This file
//!   stops at `VerifiedNamedInner` plus one live byte in each direction; the
//!   session slice that consumes it is separate.
//! * No revocation/status/current-generation anti-rollback beyond the signed
//!   validity windows already checked by the verifiers.
//! * No file I/O, no private-key logging, no `unsafe`, no bypass of any
//!   certificate, signature, scope or policy check.
//!
//! The fixture runs in-process only where `boreas-tunnel` is built with
//! `openssl-inner-tls` and the pinned OpenSSL provider supports ML-DSA-65
//! (the existing `rust-tls` CI job). It never dials a non-loopback address.
//!
//! # Reusable API
//!
//! `pub(crate)` helpers so the session/HELLO slice can drive the same verified
//! transport without duplicating trust material:
//!
//! * [`material`] / [`Material::edge_client`] / [`Material::core_acceptor`];
//! * [`pair`] for Direct and [`wss_pair`] for WSS, both returning
//!   `(client, server)` `Result<VerifiedNamedInner, NamedInnerError>`;
//! * [`NOW_US`] as the trusted authorization instant used by both ends.

#![cfg(all(test, feature = "openssl-inner-tls"))]
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use boreas_crypto::{
    Aead, HybridGroup, IdentitySignature, NegotiatedParameters, NodeRole, TlsVersion,
};
use boreas_pki::NodeRole as PkiNodeRole;
use boreas_pki::provisioning::{RootsBundle, SignedRootAuthorization};
use boreas_pki::root_authorization::{
    MAX_CHAIN_DEPTH, NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope,
};
use boreas_pki::v4_access::{
    AccessCapabilities, ExpectedInitialAccess, INITIAL_ACCESS_EPOCH, InitialAccessStatement,
    InitialAccessVerification, SIGNING_DOMAIN as ACCESS_SIGNING_DOMAIN, VerifiedInitialAccess,
    verify_initial_access,
};
use boreas_pki::v4_attach::{
    ChannelBinding, CoreAttachmentSigner, VerifiedCoreOperational, verify_core_operational,
};
use boreas_pki::v4_core_trust::{
    CoreHopAuthority, CoreHopStatement, CoreHopVerification, ExpectedCoreHop,
    SIGNING_DOMAIN as CORE_SIGNING_DOMAIN, VerifiedCoreHopKey, verify_core_hop_key_binding,
};
use boreas_pki::v4_edge_trust::{
    EdgeHopAuthority, ExpectedNamedEdgeHop, NamedEdgeHopStatement,
    SIGNING_DOMAIN as EDGE_SIGNING_DOMAIN,
};
use boreas_pki::v4_static_permit::CoreStaticPermitSigner;
use boreas_pki::v4_static_trust::{
    Anchor, DeviceSubject, ExpectedStaticAssignment, SIGNING_DOMAIN as STATIC_SIGNING_DOMAIN,
    StaticAssignmentAuthority, StaticAssignmentStatement, StaticAssignmentVerification,
    VerifiedStaticAssignment, verify_static_assignment,
};
use boreas_pki::{VerifiedNetworkContext, verify_network_policy};
use boreas_proto::network_policy::NetworkPolicyCandidate;
use boreas_proto::objects::MldsaParameterSet;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::sign::Signer;
use openssl::x509::X509;
use openssl::x509::X509Name;
use openssl::x509::X509NameBuilder;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};

use crate::openssl_inner_tls::{OpenSslOuterTlsAcceptor, OpenSslOuterTlsConnector};
use crate::v4_endpoint::V4Transport;
use crate::v4_inner_named::{
    AuthorizedTrustAnchor, CoreHopEvidence, EdgeHopEvidence, NamedCoreAcceptor, NamedEdgeClient,
    NamedInnerError, VerifiedNamedInner,
};
use crate::v4_transport::{
    DirectIngress, SystemDialer, TransportSession, WssIngress, dial_direct, dial_wss,
};
use crate::ws::WsKeepaliveInterval;
use crate::ws_endpoint::{SystemWsEndpointResolver, WsEndpoint};

/// The reviewed governance window used only by the signed statements and the
/// network policy. X.509 validity below uses the real clock, so these two
/// time bases are deliberately independent.
const NET_ID: [u8; 16] = [0x4e; 16];
const WINDOW_START_US: u64 = 900_000;
pub(crate) const NOW_US: u64 = 1_000_000;
const WINDOW_END_US: u64 = 1_100_000;

const CORE_ID: u8 = 4;
const CORE_GENERATION: u64 = 3;
/// Permanent Edge slot: home Core 4, host octet 2.
const EDGE_DEVICE_ID: u16 = 0x0302;
const EDGE_GENERATION: u64 = 7;

/// The reviewed root-authorization signing domain. It is `pub(crate)`-only in
/// `boreas-pki`, so the offline-issuance side is mirrored here byte-for-byte,
/// exactly as the statement-domain fixtures in `boreas-pki` do.
const ROOT_AUTHORIZATION_DOMAIN: &[u8] = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0";

const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------
// Ephemeral root / policy / statement signing (all in-process).
// ---------------------------------------------------------------------------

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
                // The shared entrance fixture also provisions a second Core
                // peer (PEER_CORE_ID); the IA must cover both home Cores or
                // the peer Core is correctly refused with CoreScope.
                home_cores: vec![CORE_ID, PEER_CORE_ID],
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

fn verified_policy(keys: &RootKeys, pin: &NetworkRootPin) -> boreas_pki::VerifiedNetworkContext {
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

// ---------------------------------------------------------------------------
// Verified Access / Attach / Static material used by the ATTACH vertical.
// ---------------------------------------------------------------------------

fn core_hop_token(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    policy: &boreas_pki::VerifiedNetworkContext,
    core_spki_der: &[u8],
) -> VerifiedCoreHopKey {
    let statement = CoreHopStatement {
        net_id: NET_ID,
        core_id: CORE_ID,
        identity_generation: CORE_GENERATION,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(core_spki_der),
        network_policy_digest: policy.policy_digest(),
        not_before: WINDOW_START_US,
        expires: WINDOW_END_US,
    };
    let raw = statement.encode_tbs().expect("Core hop TBS");
    let (ed, pq) = keys.sign_domain(CORE_SIGNING_DOMAIN, &raw);
    verify_core_hop_key_binding(&CoreHopVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        expected_core: ExpectedCoreHop::new(CORE_ID, CORE_GENERATION).expect("expected Core"),
        policy,
        verified_peer_spki_der: core_spki_der,
        now_us: NOW_US,
    })
    .expect("verified Core hop")
}

fn core_operational_token(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    core_hop: &VerifiedCoreHopKey,
    core_ed: &PKey<Private>,
    core_pq: &PKey<Private>,
) -> VerifiedCoreOperational {
    let candidate = RootAuthorizationCandidate {
        net_id: NET_ID,
        issuer_key_id: b"core-operational".to_vec(),
        issuer_generation: 1,
        purpose: Purpose::CoreOperational,
        ed25519_public_key_der: core_ed.public_key_to_der().expect("operational Ed SPKI"),
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: core_pq.public_key_to_der().expect("operational PQ SPKI"),
        scope: Scope::CoreOperational { core_id: CORE_ID },
        not_before: WINDOW_START_US,
        expires: WINDOW_END_US,
        chain_depth: 1,
        may_delegate: false,
    };
    let raw = candidate
        .encode_candidate()
        .expect("Core operational authorization");
    let (ed, pq) = keys.sign_domain(ROOT_AUTHORIZATION_DOMAIN, &raw);
    verify_core_operational(&raw, &ed, &pq, pin, core_hop, NOW_US)
        .expect("verified Core operational")
}

fn initial_access_token_for(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    policy: &boreas_pki::VerifiedNetworkContext,
    device_id: u16,
    identity_generation: u64,
) -> VerifiedInitialAccess {
    let statement = InitialAccessStatement {
        net_id: NET_ID,
        device: DeviceSubject {
            device_id,
            identity_generation,
        },
        access_epoch: INITIAL_ACCESS_EPOCH,
        target_core_id: CORE_ID,
        target_core_generation: CORE_GENERATION,
        capabilities: AccessCapabilities::EDGE_ALLOWED,
        network_policy_digest: policy.policy_digest(),
        not_before: WINDOW_START_US,
        expires: WINDOW_END_US,
    };
    let raw = statement.encode_tbs().expect("InitialAccess TBS");
    let (ed, pq) = keys.sign_domain(ACCESS_SIGNING_DOMAIN, &raw);
    verify_initial_access(&InitialAccessVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        policy,
        expected: ExpectedInitialAccess {
            net_id: NET_ID,
            device_id,
            identity_generation,
            access_epoch: INITIAL_ACCESS_EPOCH,
            target_core_id: CORE_ID,
            target_core_generation: CORE_GENERATION,
        },
        now_us: NOW_US,
    })
    .expect("verified InitialAccess")
}

fn static_assignment_token_for(
    keys: &RootKeys,
    pin: &NetworkRootPin,
    policy: &boreas_pki::VerifiedNetworkContext,
    device_id: u16,
    identity_generation: u64,
    address: [u8; 4],
    assignment_id: [u8; 16],
) -> VerifiedStaticAssignment {
    let subject = DeviceSubject {
        device_id,
        identity_generation,
    };
    let anchor = Anchor {
        core_id: CORE_ID,
        generation: CORE_GENERATION,
    };
    let statement = StaticAssignmentStatement {
        net_id: NET_ID,
        assignment_id,
        address,
        prefix_len: 32,
        subject,
        assignment_epoch: 1,
        anchor,
        max_instances: 1,
        authority: StaticAssignmentAuthority::NetworkRoot,
        network_policy_digest: policy.policy_digest(),
        not_before: WINDOW_START_US,
        expires: WINDOW_END_US,
    };
    let raw = statement.encode_tbs().expect("StaticAssignment TBS");
    let (ed, pq) = keys.sign_domain(STATIC_SIGNING_DOMAIN, &raw);
    verify_static_assignment(&StaticAssignmentVerification {
        statement: &raw,
        ed25519_signature: &ed,
        mldsa65_signature: &pq,
        root: pin,
        policy,
        expected: ExpectedStaticAssignment {
            subject: Some(subject),
            anchor: Some(anchor),
        },
        now_us: NOW_US,
    })
    .expect("verified StaticAssignment")
}

// ---------------------------------------------------------------------------
// Ephemeral X.509 material: self-signed IA CA, Core leaf, Edge leaf.
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Complete fixture material.
// ---------------------------------------------------------------------------

pub(crate) struct Material {
    keys: RootKeys,
    anchor: AuthorizedTrustAnchor,
    policy: boreas_pki::VerifiedNetworkContext,
    core: LeafMaterial,
    edge: LeafMaterial,
    /// Core hop leaf keys. The reviewed contract in `v4_attach` requires the
    /// `CoreOperational` ML-DSA key to *be* the hop leaf SPKI, so the same
    /// leaf signs grants; there is no separate operational key pair.
    core_operational_ed: PKey<Private>,
    core_operational_pq: PKey<Private>,
    core_operational: VerifiedCoreOperational,
    initial_access: VerifiedInitialAccess,
    static_assignment: VerifiedStaticAssignment,
}

pub(crate) fn material() -> Material {
    let keys = RootKeys::generate(7);
    let pin = keys.pin();
    let policy = verified_policy(&keys, &pin);

    let ia_key = mldsa_key(0x51);
    let ia_ed = PKey::generate_ed25519().expect("IA Ed25519 key");
    let ia_certificate = ca_certificate(
        &ia_key,
        "Boreas Test Identity Authority",
        MessageDigest::null(),
    );
    let ia_pem = ia_certificate.to_pem().expect("IA certificate PEM");
    let roots = keys.bundle(&ia_certificate, &ia_ed);
    let anchor = AuthorizedTrustAnchor::provision(&roots, policy, &ia_pem, NOW_US)
        .expect("root-authorized IA anchor");

    let core_key = mldsa_key(0x61);
    let core_certificate = leaf_certificate(
        &core_key,
        &ia_certificate,
        &ia_key,
        "core-4.boreas.internal",
        0x2004,
        MessageDigest::null(),
    );
    let edge_key = mldsa_key(0x71);
    let edge_certificate = leaf_certificate(
        &edge_key,
        &ia_certificate,
        &ia_key,
        "edge-4-2.boreas.internal",
        0x2302,
        MessageDigest::null(),
    );

    let core_leaf = LeafMaterial::new(&core_key, &core_certificate);
    let core_hop = core_hop_token(&keys, &pin, &policy, &core_leaf.spki_der);
    let core_operational_ed = PKey::generate_ed25519().expect("operational Ed25519 key");
    let core_operational_pq = core_key.clone();
    let core_operational = core_operational_token(
        &keys,
        &pin,
        &core_hop,
        &core_operational_ed,
        &core_operational_pq,
    );
    let initial_access =
        initial_access_token_for(&keys, &pin, &policy, EDGE_DEVICE_ID, EDGE_GENERATION);
    let static_assignment = static_assignment_token_for(
        &keys,
        &pin,
        &policy,
        EDGE_DEVICE_ID,
        EDGE_GENERATION,
        [10, 20, 2, 5],
        [0x91; 16],
    );

    Material {
        keys,
        anchor,
        policy,
        core: core_leaf,
        edge: LeafMaterial::new(&edge_key, &edge_certificate),
        core_operational_ed,
        core_operational_pq,
        core_operational,
        initial_access,
        static_assignment,
    }
}

impl Material {
    pub(crate) fn e2e_keys(&self) -> (&[u8], &[u8], boreas_pki::VerifiedNetworkContext) {
        (
            &self.edge.private_key_pem,
            &self.core.private_key_pem,
            self.policy,
        )
    }
    fn expected_core(&self) -> ExpectedCoreHop {
        ExpectedCoreHop::new(CORE_ID, CORE_GENERATION).expect("expected Core")
    }

    fn expected_edge(&self) -> ExpectedNamedEdgeHop {
        ExpectedNamedEdgeHop::new(EDGE_DEVICE_ID, EDGE_GENERATION).expect("expected Edge")
    }

    pub(crate) fn verified_initial_access(&self) -> VerifiedInitialAccess {
        self.initial_access.clone()
    }

    pub(crate) fn verified_static_assignment(&self) -> VerifiedStaticAssignment {
        self.static_assignment.clone()
    }

    /// Independent root-signed evidence for a second Edge. This is test-only
    /// issuance: production still has to authenticate, persist and reconcile it.
    pub(crate) fn second_edge_evidence(&self) -> (VerifiedInitialAccess, VerifiedStaticAssignment) {
        let access =
            initial_access_token_for(&self.keys, &self.keys.pin(), &self.policy, 0x0303, 8);
        let assignment = static_assignment_token_for(
            &self.keys,
            &self.keys.pin(),
            &self.policy,
            0x0303,
            8,
            [10, 20, 2, 6],
            [0x92; 16],
        );
        (access, assignment)
    }

    pub(crate) fn address_test_evidence(
        &self,
        message: &[u8],
    ) -> (
        NetworkRootPin,
        VerifiedNetworkContext,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    ) {
        let (ed, pq) = self
            .keys
            .sign_domain(boreas_pki::v4_address_directory::DOMAIN, message);
        (
            self.keys.pin(),
            self.policy,
            ed,
            pq,
            self.core_operational_ed
                .private_key_to_der()
                .expect("Core Ed private DER"),
            self.core_operational_pq
                .private_key_to_der()
                .expect("Core PQ private DER"),
        )
    }

    pub(crate) fn issue_test_identity_authority(
        &self,
        candidate: &boreas_pki::root_authorization::RootAuthorizationCandidate,
    ) -> boreas_pki::root_authorization::VerifiedIssuerAuthorization {
        let raw = candidate.encode_candidate().expect("test IA authorization");
        let (ed_signature, mldsa_signature) = self
            .keys
            .sign_domain(b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0", &raw);
        boreas_pki::root_authorization::verify_raw(
            &raw,
            &ed_signature,
            &mldsa_signature,
            &self.keys.pin(),
            self.policy.net_id(),
            NOW_US,
        )
        .expect("fixture-root-authorized test IA")
    }

    pub(crate) fn sign_test_domain(&self, domain: &[u8], message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        self.keys.sign_domain(domain, message)
    }

    pub(crate) fn verified_core_operational(&self) -> VerifiedCoreOperational {
        self.core_operational.clone()
    }

    pub(crate) fn attachment_signer(&self, binding: ChannelBinding) -> CoreAttachmentSigner {
        CoreAttachmentSigner::new(
            self.core_operational.clone(),
            binding,
            &self
                .core_operational_ed
                .private_key_to_der()
                .expect("operational Ed private DER"),
            &self
                .core_operational_pq
                .private_key_to_der()
                .expect("operational PQ private DER"),
        )
        .expect("attachment signer")
    }

    pub(crate) fn static_permit_signer(&self) -> CoreStaticPermitSigner {
        CoreStaticPermitSigner::new(
            self.core_operational.clone(),
            &self
                .core_operational_ed
                .private_key_to_der()
                .expect("operational Ed private DER"),
            &self
                .core_operational_pq
                .private_key_to_der()
                .expect("operational PQ private DER"),
        )
        .expect("static permit signer")
    }

    /// Root-signed Core hop evidence binding the actual Core leaf SPKI.
    fn core_evidence(&self, core_id: u8) -> CoreHopEvidence {
        let statement = CoreHopStatement {
            net_id: NET_ID,
            core_id,
            identity_generation: CORE_GENERATION,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: openssl::sha::sha256(&self.core.spki_der),
            network_policy_digest: self.policy.policy_digest(),
            not_before: WINDOW_START_US,
            expires: WINDOW_END_US,
        };
        let raw = statement.encode_tbs().expect("Core hop TBS");
        let (ed_sig, pq_sig) = self.keys.sign_domain(CORE_SIGNING_DOMAIN, &raw);
        CoreHopEvidence::new(&raw, &ed_sig, &pq_sig).expect("Core hop evidence")
    }

    /// Root-signed named Edge evidence binding `hop_spki` at `device_id`.
    fn edge_evidence(&self, device_id: u16, hop_spki: &[u8], domain: &[u8]) -> EdgeHopEvidence {
        let home_core_id = u8::try_from((device_id >> 8) + 1).expect("home Core");
        let statement = NamedEdgeHopStatement {
            net_id: NET_ID,
            device_id,
            home_core_id,
            identity_generation: EDGE_GENERATION,
            authority: EdgeHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: openssl::sha::sha256(hop_spki),
            network_policy_digest: self.policy.policy_digest(),
            not_before: WINDOW_START_US,
            expires: WINDOW_END_US,
        };
        let raw = statement.encode_tbs().expect("named Edge TBS");
        let (ed_sig, pq_sig) = self.keys.sign_domain(domain, &raw);
        EdgeHopEvidence::new(&raw, &ed_sig, &pq_sig).expect("named Edge evidence")
    }

    pub(crate) fn edge_client(&self) -> NamedEdgeClient {
        NamedEdgeClient::new(
            &self.edge.certificate_pem,
            &self.edge.private_key_pem,
            self.anchor.clone(),
            self.policy,
            self.expected_core(),
            self.core_evidence(CORE_ID),
        )
        .expect("named Edge client")
    }

    pub(crate) fn core_acceptor(&self) -> NamedCoreAcceptor {
        self.core_acceptor_with(
            self.expected_edge(),
            self.edge_evidence(EDGE_DEVICE_ID, &self.edge.spki_der, EDGE_SIGNING_DOMAIN),
        )
    }

    fn core_acceptor_with(
        &self,
        expected_edge: ExpectedNamedEdgeHop,
        evidence: EdgeHopEvidence,
    ) -> NamedCoreAcceptor {
        NamedCoreAcceptor::new(
            &self.core.certificate_pem,
            &self.core.private_key_pem,
            self.anchor.clone(),
            self.policy,
            self.expected_core(),
            expected_edge,
            evidence,
        )
        .expect("named Core acceptor")
    }
}

// ---------------------------------------------------------------------------
// Loopback Direct transport.
// ---------------------------------------------------------------------------

/// Dial and accept one real Direct loopback connection, then run both named
/// authorization paths concurrently. The TCP connect completes before
/// `accept()`, so neither side can hang waiting for the other to appear.
pub(crate) fn pair(
    client: &NamedEdgeClient,
    acceptor: &NamedCoreAcceptor,
) -> (
    Result<VerifiedNamedInner, NamedInnerError>,
    Result<VerifiedNamedInner, NamedInnerError>,
) {
    pair_admitting(client, acceptor, &|_| None)
}

/// [`pair`] with a local admission lookup on the accepting side.
pub(crate) fn pair_admitting(
    client: &NamedEdgeClient,
    acceptor: &NamedCoreAcceptor,
    admitted: &(dyn Fn([u8; 32]) -> Option<(ExpectedNamedEdgeHop, EdgeHopEvidence)> + Sync),
) -> (
    Result<VerifiedNamedInner, NamedInnerError>,
    Result<VerifiedNamedInner, NamedInnerError>,
) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback listener");
    let address = listener.local_addr().expect("loopback address");
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;

    let client_transport: TransportSession =
        dial_direct(&SystemDialer, address, deadline).expect("Direct dial");
    let (tcp, _) = listener.accept().expect("accept Direct connection");
    let server_transport: TransportSession = DirectIngress::new()
        .accept(tcp, deadline)
        .expect("Direct accept");

    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            acceptor.accept_with_admitted_edges(server_transport, NOW_US, &|key| admitted(key))
        });
        let client_result = client.connect(client_transport, NOW_US);
        (
            client_result,
            server.join().expect("Core acceptor thread panicked"),
        )
    })
}

// ---------------------------------------------------------------------------
// Loopback WSS transport with a separate in-process outer Web-PKI.
// ---------------------------------------------------------------------------

/// The outer Web-PKI name. It is a routing/site name only: the inner named
/// identity is proven by the statements, never by this certificate.
const WSS_TLS_NAME: &str = "wss.boreas.internal";
const WSS_PATH: &str = "/tunnel";

fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256 group");
    let key = EcKey::generate(&group).expect("P-256 key");
    PKey::from_ec_key(key).expect("P-256 key handle")
}

struct OuterTls {
    acceptor: OpenSslOuterTlsAcceptor,
    connector: OpenSslOuterTlsConnector,
}

/// A private outer CA plus a server certificate whose DNS SAN is exactly
/// [`WSS_TLS_NAME`]. This is a separate PKI from the inner IA by construction.
fn outer_tls() -> OuterTls {
    let ca_key = ec_key();
    let ca = ca_certificate(
        &ca_key,
        "Boreas Test Outer Web-PKI CA",
        MessageDigest::sha256(),
    );
    let leaf_key = ec_key();
    let leaf = leaf_certificate(
        &leaf_key,
        &ca,
        &ca_key,
        WSS_TLS_NAME,
        0x3001,
        MessageDigest::sha256(),
    );
    OuterTls {
        acceptor: OpenSslOuterTlsAcceptor::from_pem(
            &leaf.to_pem().expect("outer leaf PEM"),
            &leaf_key
                .private_key_to_pem_pkcs8()
                .expect("outer private key PEM"),
        )
        .expect("outer TLS acceptor"),
        connector: OpenSslOuterTlsConnector::with_root_certificates(
            &ca.to_pem().expect("outer CA PEM"),
        )
        .expect("outer TLS connector"),
    }
}

/// Blocking accept bounded by the fixture deadline, so a failed client cannot
/// leave the scoped server thread waiting forever.
fn bounded_accept(listener: &TcpListener) -> std::net::TcpStream {
    listener
        .set_nonblocking(true)
        .expect("nonblocking WSS listener");
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    loop {
        match listener.accept() {
            Ok((tcp, _)) => {
                tcp.set_nonblocking(false).expect("blocking WSS socket");
                return tcp;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "WSS accept deadline elapsed");
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("WSS accept failed: {error}"),
        }
    }
}

/// Dial and accept one real WSS connection (outer TLS 1.3 + HTTP upgrade over
/// loopback), then run both named authorization paths concurrently.
pub(crate) fn wss_pair(
    client: &NamedEdgeClient,
    acceptor: &NamedCoreAcceptor,
) -> (
    Result<VerifiedNamedInner, NamedInnerError>,
    Result<VerifiedNamedInner, NamedInnerError>,
) {
    let outer = outer_tls();
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind WSS loopback listener");
    let address = listener.local_addr().expect("WSS loopback address");
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    let endpoint = WsEndpoint::parse(&format!("wss://{WSS_TLS_NAME}{WSS_PATH}"))
        .expect("WSS endpoint")
        .with_overrides(Some(address), None, None)
        .expect("WSS dial override");
    let ingress = WssIngress::new(WSS_PATH, WsKeepaliveInterval::default()).expect("WSS ingress");

    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let tcp = bounded_accept(&listener);
            let session = ingress
                .accept(tcp, &outer.acceptor, deadline)
                .expect("WSS ingress accept");
            acceptor.accept(session, NOW_US)
        });
        let session = dial_wss(
            &SystemDialer,
            &SystemWsEndpointResolver,
            &endpoint,
            &outer.connector,
            WsKeepaliveInterval::default(),
            deadline,
        )
        .expect("WSS dial");
        let client_result = client.connect(session, NOW_US);
        (
            client_result,
            server.join().expect("Core WSS thread panicked"),
        )
    })
}

fn assert_strict(negotiated: NegotiatedParameters, end: &str) {
    assert_eq!(negotiated.version, TlsVersion::Tls13, "{end}: TLS version");
    assert_eq!(
        negotiated.group,
        HybridGroup::X25519MlKem768,
        "{end}: hybrid group"
    );
    assert_eq!(
        negotiated.peer_signature,
        IdentitySignature::MlDsa65,
        "{end}: peer signature"
    );
    assert!(
        matches!(
            negotiated.aead,
            Aead::Aes256GcmSha384 | Aead::ChaCha20Poly1305Sha256
        ),
        "{end}: AEAD outside the reviewed set"
    );
    assert!(!negotiated.resumed, "{end}: resumption must stay off");
    assert!(!negotiated.zero_rtt, "{end}: 0-RTT must stay off");
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

#[test]
fn named_edge_and_core_mutual_tls_shares_the_exporter_over_direct_loopback() {
    let material = material();
    let client = material.edge_client();
    let acceptor = material.core_acceptor();

    let (client_result, server_result) = pair(&client, &acceptor);
    let client_inner = client_result.expect("Edge must accept the named Core");
    let server_inner = server_result.expect("Core must accept the named Edge");

    for (end, inner) in [("edge", &client_inner), ("core", &server_inner)] {
        assert_strict(inner.negotiated(), end);
        assert_eq!(
            inner.transport_class(),
            V4Transport::Direct,
            "{end}: transport class"
        );
        assert_eq!(inner.policy().net_id(), NET_ID, "{end}: network");
    }

    // The Edge verified the exact Core slot/generation and the Core leaf SPKI.
    let core_peer = client_inner.peer();
    assert_eq!(core_peer.role(), NodeRole::Core, "Edge sees Core role");
    assert_eq!(core_peer.net_id(), NET_ID);
    assert_eq!(core_peer.core_id(), Some(CORE_ID));
    assert_eq!(core_peer.identity_generation(), CORE_GENERATION);
    assert_eq!(
        core_peer.hop_spki_sha256(),
        openssl::sha::sha256(&material.core.spki_der),
        "Edge binds the Core leaf SPKI it saw on the wire"
    );

    // The Core verified the exact named Edge slot/generation and Edge SPKI.
    let edge_peer = server_inner.peer();
    assert_eq!(edge_peer.role(), NodeRole::Edge, "Core sees Edge role");
    assert_eq!(edge_peer.net_id(), NET_ID);
    assert_eq!(edge_peer.node_id(), EDGE_DEVICE_ID);
    assert_eq!(edge_peer.identity_generation(), EDGE_GENERATION);
    assert_eq!(
        edge_peer.hop_spki_sha256(),
        openssl::sha::sha256(&material.edge.spki_der),
        "Core binds the Edge leaf SPKI it saw on the wire"
    );

    // Both ends derive the same exporter for the same reviewed context.
    let client_exporter: [u8; 32] = *client_inner.channel_binding().expose_for_comparison();
    let server_exporter: [u8; 32] = *server_inner.channel_binding().expose_for_comparison();
    assert_eq!(
        client_exporter, server_exporter,
        "both ends must derive the same exporter over this handshake"
    );
    assert_ne!(client_exporter, [0u8; 32], "exporter must not be zeroed");

    // The authorized stream still carries application bytes.
    let mut client_stream = client_inner.into_established();
    let mut server_stream = server_inner.into_established();
    client_stream
        .write_all(b"named-edge-core")
        .expect("write over the verified stream");
    let mut received = [0u8; 15];
    server_stream
        .read_exact(&mut received)
        .expect("read over the verified stream");
    assert_eq!(&received, b"named-edge-core");
}

#[test]
fn wrong_expected_edge_and_wrong_hop_key_are_rejected() {
    let material = material();

    // The statement names a different permanent Edge slot than the configured one.
    let wrong_slot = ExpectedNamedEdgeHop::new(0x0303, EDGE_GENERATION).expect("Edge slot");
    let acceptor = material.core_acceptor_with(
        wrong_slot,
        material.edge_evidence(EDGE_DEVICE_ID, &material.edge.spki_der, EDGE_SIGNING_DOMAIN),
    );
    let (_, server_result) = pair(&material.edge_client(), &acceptor);
    assert_eq!(
        server_result.err(),
        Some(NamedInnerError::EdgeBinding),
        "a different named Edge slot must be refused"
    );

    // The statement is otherwise valid but binds another key's SPKI: the
    // handshake proves a different private key than the named Edge evidence.
    let other_spki = mldsa_key(0x77)
        .public_key_to_der()
        .expect("other Edge SPKI");
    let acceptor = material.core_acceptor_with(
        material.expected_edge(),
        material.edge_evidence(EDGE_DEVICE_ID, &other_spki, EDGE_SIGNING_DOMAIN),
    );
    let (_, server_result) = pair(&material.edge_client(), &acceptor);
    assert_eq!(
        server_result.err(),
        Some(NamedInnerError::EdgeBinding),
        "evidence bound to another hop key must be refused"
    );
}

#[test]
fn named_edge_and_core_mutual_tls_shares_the_exporter_over_wss_upgrade() {
    let material = material();
    let client = material.edge_client();
    let acceptor = material.core_acceptor();

    let (client_result, server_result) = wss_pair(&client, &acceptor);
    let client_inner = client_result.expect("Edge must accept the named Core over WSS");
    let server_inner = server_result.expect("Core must accept the named Edge over WSS");

    for (end, inner) in [("edge", &client_inner), ("core", &server_inner)] {
        assert_strict(inner.negotiated(), end);
        assert_eq!(
            inner.transport_class(),
            V4Transport::Wss,
            "{end}: transport class"
        );
    }

    let core_peer = client_inner.peer();
    assert_eq!(core_peer.role(), NodeRole::Core);
    assert_eq!(core_peer.core_id(), Some(CORE_ID));
    assert_eq!(core_peer.identity_generation(), CORE_GENERATION);

    let edge_peer = server_inner.peer();
    assert_eq!(edge_peer.role(), NodeRole::Edge);
    assert_eq!(edge_peer.node_id(), EDGE_DEVICE_ID);
    assert_eq!(edge_peer.identity_generation(), EDGE_GENERATION);

    assert_eq!(
        client_inner.channel_binding().expose_for_comparison(),
        server_inner.channel_binding().expose_for_comparison(),
        "the exporter must match across the WSS transport too"
    );
}

#[test]
fn wrong_core_target_is_rejected_by_the_edge_client() {
    let material = material();
    let client = NamedEdgeClient::new(
        &material.edge.certificate_pem,
        &material.edge.private_key_pem,
        material.anchor.clone(),
        material.policy,
        ExpectedCoreHop::new(CORE_ID + 1, CORE_GENERATION).expect("other Core"),
        material.core_evidence(CORE_ID),
    )
    .expect("Edge client with a different expected Core");
    let acceptor = material.core_acceptor();

    let (client_result, _) = pair(&client, &acceptor);
    assert_eq!(
        client_result.err(),
        Some(NamedInnerError::CoreBinding),
        "a Core hop statement for another CoreID must be refused"
    );
}

#[test]
fn edge_statement_signed_in_the_core_domain_is_rejected() {
    let material = material();
    // Same statement bytes, same root keys, wrong protocol domain: the named
    // Edge verifier must not accept a Core-domain signature.
    let acceptor = material.core_acceptor_with(
        material.expected_edge(),
        material.edge_evidence(EDGE_DEVICE_ID, &material.edge.spki_der, CORE_SIGNING_DOMAIN),
    );
    let (_, server_result) = pair(&material.edge_client(), &acceptor);
    assert_eq!(
        server_result.err(),
        Some(NamedInnerError::EdgeBinding),
        "a Core-domain signature must not authorize a named Edge"
    );
}

// ---------------------------------------------------------------------------
// Shared-entrance (Mixed) acceptance vectors over this fixture.
//
// The parent module (`v4_inner_named.rs`) already covers the Mixed entrance
// over Direct loopback: a Core peer is authorized with
// `verified_core_hop().is_some()` / `verified_edge_hop().is_none()`, an Edge
// peer on the same entrance with the mirror proofs, an unprovisioned peer
// refused without downgrading, two candidates naming the same hop key
// refused, and tampered Core/Edge signatures refused. Those vectors use a
// `MixedFixture` that is private to the parent's test module, so this file
// cannot reuse it; instead it rebuilds the same shared entrance from this
// fixture's own `Material` and adds the two vectors the parent does not
// cover: the same entrance over the WSS upgrade, and a Core candidate whose
// statement was signed in the wrong protocol domain.
//
// Both use the one acceptor/listener API the production code exposes: an
// Edge-built `NamedCoreAcceptor::new` upgraded in place by
// `with_core_peers`. `with_core_peers` is only reachable on an Edge-built
// acceptor, which is exactly the shared entrance; there is no second port,
// no second listener and no new API here.
//
// `Material` holds a single Core leaf, but the shared entrance rejects a
// peer Core whose CoreID equals the local one, so the second Core leaf is
// issued here from the same deterministic IdentityAuthority that
// `material()` builds on every call (`mldsa_key(0x51)` as CA key) --
// the exact same trick the parent's `MixedFixture::new` uses. TLS 1.3, the
// real certificate chain, SPKI binding and the exporter check are all
// exercised by the production accept path and `pair`/`wss_pair`.

/// The remote Core sharing the entrance: CoreID 5, generation 9.
const PEER_CORE_ID: u8 = 5;
const PEER_CORE_GENERATION: u64 = 9;

pub(crate) struct MixedMaterial {
    base: Material,
    peer_core: LeafMaterial,
}

pub(crate) fn mixed_material() -> MixedMaterial {
    MixedMaterial::new()
}

impl MixedMaterial {
    /// Core4 (base.core) and Core5 (peer_core) PQ private PEMs + SPKIs.
    pub(crate) fn core_e2e_keys(&self) -> (&[u8], &[u8], &[u8], &[u8]) {
        (
            &self.base.core.private_key_pem,
            &self.peer_core.private_key_pem,
            &self.base.core.spki_der,
            &self.peer_core.spki_der,
        )
    }
}

impl MixedMaterial {
    fn new() -> Self {
        let base = material();
        let ia_key = mldsa_key(0x51);
        let ia = ca_certificate(
            &ia_key,
            "Boreas Test Identity Authority",
            MessageDigest::null(),
        );
        let peer_key = mldsa_key(0x41);
        let peer_cert = leaf_certificate(
            &peer_key,
            &ia,
            &ia_key,
            "core-5.boreas.internal",
            0x2405,
            MessageDigest::null(),
        );
        Self {
            base,
            peer_core: LeafMaterial::new(&peer_key, &peer_cert),
        }
    }

    /// Root-signed Core hop evidence binding `spki_der` at an arbitrary
    /// CoreID/generation. `Material::core_evidence` is fixed to the local
    /// Core, hence this local issuer.
    fn core_evidence(&self, core_id: u8, generation: u64, spki_der: &[u8]) -> CoreHopEvidence {
        let statement = CoreHopStatement {
            net_id: NET_ID,
            core_id,
            identity_generation: generation,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: openssl::sha::sha256(spki_der),
            network_policy_digest: self.base.policy.policy_digest(),
            not_before: WINDOW_START_US,
            expires: WINDOW_END_US,
        };
        let raw = statement.encode_tbs().expect("Core hop TBS");
        let (ed_sig, pq_sig) = self.base.keys.sign_domain(CORE_SIGNING_DOMAIN, &raw);
        CoreHopEvidence::new(&raw, &ed_sig, &pq_sig).expect("Core hop evidence")
    }

    /// Edge-built acceptor for the local Core (CoreID 4), upgraded in place
    /// into the shared entrance that also admits the provisioned Core peer.
    pub(crate) fn mixed_acceptor(&self) -> NamedCoreAcceptor {
        let expected_peer =
            ExpectedCoreHop::new(PEER_CORE_ID, PEER_CORE_GENERATION).expect("expected peer Core");
        self.base
            .core_acceptor()
            .with_core_peers(
                self.core_evidence(CORE_ID, CORE_GENERATION, &self.base.core.spki_der),
                vec![(
                    expected_peer,
                    self.core_evidence(
                        PEER_CORE_ID,
                        PEER_CORE_GENERATION,
                        &self.peer_core.spki_der,
                    ),
                )],
            )
            .expect("Edge-built acceptor upgraded to the shared entrance")
    }

    /// The Core peer dialing the shared entrance, built with the production
    /// `NamedEdgeClient::new_core` constructor: the peer is itself a Core,
    /// so its client carries its own local Core evidence (CoreID 5,
    /// generation 9, bound to its leaf SPKI) in addition to the expected
    /// target evidence for the local Core. `VerifiedNamedInner::local_role`
    /// is `NodeRole::Core` only via `new_core`; a plain `new` client would
    /// present as an Edge and would not be a real Core peer.
    pub(crate) fn core_peer_client(&self) -> NamedEdgeClient {
        NamedEdgeClient::new_core(
            &self.peer_core.certificate_pem,
            &self.peer_core.private_key_pem,
            self.base.anchor.clone(),
            self.base.policy,
            ExpectedCoreHop::new(PEER_CORE_ID, PEER_CORE_GENERATION).expect("expected own Core"),
            self.core_evidence(PEER_CORE_ID, PEER_CORE_GENERATION, &self.peer_core.spki_der),
            ExpectedCoreHop::new(CORE_ID, CORE_GENERATION).expect("expected local Core"),
            self.core_evidence(CORE_ID, CORE_GENERATION, &self.base.core.spki_der),
        )
        .expect("named Core peer client")
    }
}

#[test]
fn mixed_entrance_admits_core_and_edge_peers_over_the_wss_upgrade() {
    let m = MixedMaterial::new();
    let acceptor = m.mixed_acceptor();

    // Core peer over WSS: verified by the Core branch, no Edge proof, and
    // the local Core evidence is still verified on this connection.
    let (client_result, server_result) = wss_pair(&m.core_peer_client(), &acceptor);
    let client_inner = client_result.expect("Core peer must accept the local Core over WSS");
    let server_inner = server_result.expect("shared entrance must accept the Core peer over WSS");
    assert_eq!(
        client_inner.local_role(),
        NodeRole::Core,
        "the Core peer presents as a Core on its own side"
    );
    assert_eq!(
        client_inner.peer().core_id(),
        Some(CORE_ID),
        "the Core peer targeted the local Core"
    );
    assert_strict(server_inner.negotiated(), "entrance");
    assert_eq!(
        server_inner.transport_class(),
        V4Transport::Wss,
        "entrance: transport class"
    );
    assert_eq!(
        server_inner.peer().role(),
        NodeRole::Core,
        "the Core branch selected this peer"
    );
    assert_eq!(server_inner.peer().core_id(), Some(PEER_CORE_ID));
    assert_eq!(
        server_inner.peer().identity_generation(),
        PEER_CORE_GENERATION
    );
    assert!(
        server_inner.verified_core_hop().is_some(),
        "the Core peer must carry the Core proof"
    );
    assert!(
        server_inner.verified_edge_hop().is_none(),
        "a Core peer must not carry an Edge proof"
    );
    assert_eq!(
        server_inner
            .local_core_hop()
            .expect("local Core evidence is verified on a Mixed connection")
            .core_id(),
        CORE_ID
    );
    assert_eq!(
        server_inner.peer().hop_spki_sha256(),
        openssl::sha::sha256(&m.peer_core.spki_der),
        "the peer is bound to the SPKI actually seen on the wire"
    );
    assert_eq!(
        client_inner.channel_binding().expose_for_comparison(),
        server_inner.channel_binding().expose_for_comparison(),
        "both ends must derive the same exporter over WSS"
    );

    // Edge peer over the same acceptor: verified by the Edge branch, no
    // Core proof. `pair` re-binds a fresh loopback listener each call; the
    // entrance itself is unchanged and no additional port is involved.
    let (client_result, server_result) = pair(&m.base.edge_client(), &acceptor);
    let server_inner = server_result.expect("shared entrance must accept the Edge peer");
    assert!(client_result.is_ok(), "the Edge peer sees a valid Core");
    assert_eq!(
        server_inner.peer().role(),
        NodeRole::Edge,
        "the Edge branch selected this peer"
    );
    assert_eq!(server_inner.peer().node_id(), EDGE_DEVICE_ID);
    assert_eq!(server_inner.peer().identity_generation(), EDGE_GENERATION);
    assert!(
        server_inner.verified_edge_hop().is_some(),
        "the Edge peer must carry the Edge proof"
    );
    assert!(
        server_inner.verified_core_hop().is_none(),
        "an Edge peer must not carry a Core proof"
    );
}

#[test]
fn mixed_entrance_refuses_a_core_candidate_signed_in_the_edge_domain() {
    let m = MixedMaterial::new();
    // A structurally valid Core statement naming the peer Core's SPKI, but
    // signed over the named-Edge protocol domain. The shape check passes,
    // the candidate is selected by its true SPKI hash, and then the full
    // root-signature verification refuses it; there is no fallback to the
    // Edge branch and no authorization. This mirrors
    // `edge_statement_signed_in_the_core_domain_is_rejected` for the Core
    // branch, which the parent does not cover.
    let statement = CoreHopStatement {
        net_id: NET_ID,
        core_id: PEER_CORE_ID,
        identity_generation: PEER_CORE_GENERATION,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&m.peer_core.spki_der),
        network_policy_digest: m.base.policy.policy_digest(),
        not_before: WINDOW_START_US,
        expires: WINDOW_END_US,
    };
    let raw = statement.encode_tbs().expect("Core hop TBS");
    let (ed_sig, pq_sig) = m.base.keys.sign_domain(EDGE_SIGNING_DOMAIN, &raw);
    let wrong_domain =
        CoreHopEvidence::new(&raw, &ed_sig, &pq_sig).expect("bounded Core-shaped evidence");
    let acceptor = m
        .base
        .core_acceptor()
        .with_core_peers(
            m.core_evidence(CORE_ID, CORE_GENERATION, &m.base.core.spki_der),
            vec![(
                ExpectedCoreHop::new(PEER_CORE_ID, PEER_CORE_GENERATION).expect("expected Core"),
                wrong_domain,
            )],
        )
        .expect("Edge-built acceptor upgraded to the shared entrance");
    let (_, server_result) = pair(&m.core_peer_client(), &acceptor);
    assert_eq!(
        server_result.err(),
        Some(NamedInnerError::CoreBinding),
        "an Edge-domain signature must not authorize a Core peer through the shared entrance"
    );
}
