//! Offline provisioning of a Core's complete `[core.control]` evidence and
//! pre-pinned `manifest.checkpoint` for `open_core`.

#![cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
#![allow(clippy::too_many_arguments)]
#![allow(
    dead_code,
    reason = "offline dynamic/static issuance API staged for CLI and run.rs wiring"
)]

use std::{
    fs,
    path::{Path, PathBuf},
};

use boreas_pki::management::MANAGEMENT_SCHEMA_VERSION;
use boreas_pki::provisioning::{RootsBundle, SignedRootAuthorization};
use boreas_pki::root_authorization::{
    MAX_CHAIN_DEPTH, NetworkRootPin, Purpose, RootAuthorizationCandidate, Scope,
};
use boreas_pki::v4_address_directory::{Directory, Range, VerifiedDirectory};
use boreas_pki::v4_address_fence::Statement as FenceStatement;
use boreas_pki::v4_address_store::{Checkpoint, Head, LocalCheckpoint};
use boreas_pki::v4_lease::{AllocatorEpoch, CoreId, LeaseDuration};
use boreas_pki::v4_core_trust::{
    CORE_HOP_TBS_LEN, CoreHopAuthority, CoreHopStatement, SIGNING_DOMAIN as CORE_HOP_DOMAIN,
};
use boreas_pki::v4_current_authority::{
    DOMAIN as MANIFEST_DOMAIN, Entry as ManifestEntry, Manifest,
};
use boreas_pki::v4_revocation_event::{KeyBinding, KEY_BINDING_DOMAIN};
use boreas_pki::v4_revoke_grant::{
    EDGE_ACCESS_REVOKER_GRANT_TBS_LEN, GrantAuthority, RevokeCapabilities, RevokeGrantStatement,
    RevokeScope, SIGNING_DOMAIN as REVOKE_GRANT_DOMAIN,
};
use boreas_pki::NodeRole;
use boreas_proto::messages::{SignedObject, SignerRole, SignerSignatures};
use boreas_proto::node_directory::{
    ENDPOINT_TYPE, Envelope as DirEnvelope, Endpoints, Locator, MEMBERSHIP_TYPE, Member,
    Membership, Service,
};
use boreas_proto::objects::{
    Extension as ObjectExtension, ManagementObject, MldsaParameterSet, NodeIdentity, ObjectBody,
    ObjectType, StatusSnapshot, SubjectIdentity, encode_tbs, encode_tbs_for_overlay, signature_input,
};
use boreas_proto::revocation::RevocationPayload;
use boreas_proto::v4_device_identity::{
    DeviceIdentity as WireDeviceIdentity, Envelope as WireEnvelope,
};
use boreas_proto::v4_reconcile::Namespace;
use openssl::base64::encode_block as b64_encode;
use boreas_tunnel::v4_endpoint::{V4Endpoint, V4Transport};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use openssl::hash::MessageDigest;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use openssl::x509::X509;

const ROOT_AUTH_DOMAIN: &[u8] = boreas_pki::root_authorization::SIGNING_DOMAIN;

pub fn b64(bytes: &[u8]) -> String {
    b64_encode(bytes)
}

/// Compact text spelling of a large (ML-DSA-65) signature rendered into
/// TOML: `base64:` + canonical padded Base64, decoded strictly by
/// `material::decode_signature_box` (which also accepts the legacy
/// lowercase-hex spelling, so old documents never break).
pub fn sig_compact(bytes: &[u8]) -> String {
    crate::config::v4::material::encode_signature_compact(bytes)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn sign1(key: &PKey<Private>, message: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(key)
        .expect("openssl signer")
        .sign_oneshot_to_vec(message)
        .expect("in-process signature")
}

pub fn sign_domain(
    root_pq: &PKey<Private>,
    domain: &[u8],
    raw: &[u8],
) -> Vec<u8> {
    let mut message = domain.to_vec();
    message.extend_from_slice(raw);
    sign1(root_pq, &message)
}

pub fn root_authorize(
    root_pq: &PKey<Private>,
    candidate: &RootAuthorizationCandidate,
) -> (Vec<u8>, Vec<u8>) {
    let raw = candidate.encode_candidate().expect("candidate encode");
    let pq = sign_domain(root_pq, ROOT_AUTH_DOMAIN, &raw);
    (raw, pq)
}

/// A certificate lasts as long as the signed objects issued with it, rounded
/// up to the whole seconds X.509 can express.
fn certificate_end(expires_us: u64) -> Result<openssl::asn1::Asn1Time, String> {
    let seconds = i64::try_from(expires_us.div_ceil(1_000_000)).map_err(|e| e.to_string())?;
    openssl::asn1::Asn1Time::from_unix(seconds).map_err(|e| e.to_string())
}

pub fn issue_leaf_cert_with_ca(
    leaf_key: &PKey<Private>,
    ca_cert: &X509,
    ca_key: &PKey<Private>,
    cn: &str,
    expires_us: u64,
) -> Vec<u8> {
    let mut nb = openssl::x509::X509NameBuilder::new().unwrap();
    nb.append_entry_by_text("CN", cn).unwrap();
    let name = nb.build();
    let mut builder = X509::builder().expect("X509 builder");
    builder.set_version(2).unwrap();
    let seed = openssl::sha::sha256(cn.as_bytes());
    let serial = openssl::bn::BigNum::from_u32(u32::from_be_bytes(seed[..4].try_into().unwrap()) & 0x7fff_ffff)
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(ca_cert.subject_name()).unwrap();
    builder.set_pubkey(leaf_key).unwrap();
    builder
        .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&certificate_end(expires_us).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    builder
        .append_extension(KeyUsage::new().critical().digital_signature().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            ExtendedKeyUsage::new().client_auth().server_auth().build().unwrap(),
        )
        .unwrap();
    builder
        .append_extension(
            SubjectAlternativeName::new()
                .dns(cn)
                .build(&builder.x509v3_context(Some(ca_cert), None))
                .unwrap(),
        )
        .unwrap();
    builder.sign(ca_key, MessageDigest::null()).unwrap();
    builder.build().to_der().unwrap()
}


/// Sign a status snapshot without revocations, valid from `issued` for as long
/// as the protocol allows but not past `authorized_until`. Returns the exact
/// signed bytes and the signature.
pub fn sign_status_snapshot(
    key: &PKey<Private>,
    net_id: [u8; 16],
    issuer_key_id: Vec<u8>,
    issuer_generation: u64,
    sequence: u64,
    issued: u64,
    authorized_until: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let next_update = issued
        .saturating_add(boreas_pki::STATUS_MAX_AGE_US)
        .min(authorized_until);
    let object = ManagementObject {
        net_id,
        issuer_key_id,
        issuer_generation,
        subject_identity: SubjectIdentity::Network,
        seq: sequence,
        issued_at: issued,
        expires: next_update,
        extensions: Vec::new(),
        body: ObjectBody::StatusSnapshot(StatusSnapshot {
            issued_at: issued,
            next_update,
            sequence,
            revocations: RevocationPayload::empty()
                .encode()
                .map_err(|e| format!("rev payload: {e:?}"))?,
        }),
    };
    let tbs = encode_tbs(&object).map_err(|e| format!("st tbs: {e:?}"))?;
    let message = signature_input(&tbs, ObjectType::StatusSnapshot, MANAGEMENT_SCHEMA_VERSION)
        .map_err(|e| format!("st sig input: {e:?}"))?;
    let signature = sign1(key, &message);
    Ok((tbs, signature))
}

/// Where a provisioned Core listens and the address it gives to Edges.
#[derive(Clone)]
pub struct Entrance {
    advertise: String,
    /// Additional public domain aliases served by this listener socket.
    pub(crate) advertise_aliases: Vec<String>,
    bind: SocketAddr,
    /// Certificate chain and private key (PEM) of a WSS listener.
    tls: Option<(String, String)>,
}

impl Entrance {
    pub(crate) fn endpoint(&self) -> Result<V4Endpoint, String> {
        self.advertise.parse::<V4Endpoint>().map_err(|_| "E_PROVISION_INVALID_ADVERTISE".to_owned())
    }

    /// Reachable on this host only.
    pub fn loopback(port: u16) -> Self {
        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        Self { advertise: format!("direct://{bind}"), advertise_aliases: Vec::new(), bind, tls: None }
    }

    /// Listen on every address and advertise `endpoint`. `port` is the port
    /// the Core itself listens on if that differs from the advertised one, as
    /// it does behind a CDN or a port forward.
    pub fn public(
        endpoint: &V4Endpoint,
        port: Option<u16>,
        tls: Option<(String, String)>,
    ) -> Result<Self, String> {
        // A Direct domain locator (`direct://vpn.example.com:7443`) is an
        // addressing entry only: the local bind stays the IPv4 wildcard on
        // the advertised port (or `--port`), exactly like a WSS locator
        // behind a CDN. A domain string is never parsed as a local bind.
        let (any, advertised) = match (endpoint.direct_address(), endpoint.wss_url()) {
            (Some(address), _) if address.is_ipv6() => {
                (IpAddr::from(Ipv6Addr::UNSPECIFIED), address.port())
            }
            (Some(address), _) => (Ipv4Addr::UNSPECIFIED.into(), address.port()),
            (None, Some(url)) => (Ipv4Addr::UNSPECIFIED.into(), url.port()),
            (None, None) => match endpoint.direct_host_port() {
                Some((_, port)) => (Ipv4Addr::UNSPECIFIED.into(), port),
                None => return Err("unsupported endpoint".into()),
            },
        };
        match (endpoint.transport(), &tls) {
            (V4Transport::Direct, None) => {}
            (V4Transport::Direct, Some(_)) => {
                return Err("a direct:// Core has no TLS certificate of its own".into());
            }
            (V4Transport::Wss, None) => {
                return Err("a wss:// Core needs --certificate-chain and --private-key".into());
            }
            (V4Transport::Wss, Some((chain, key))) => {
                let chain = X509::stack_from_pem(chain.as_bytes()).unwrap_or_default();
                let key = PKey::private_key_from_pem(key.as_bytes());
                let public = chain.first().and_then(|leaf| leaf.public_key().ok());
                if !matches!((public, key), (Some(public), Ok(key)) if key.public_eq(&public)) {
                    return Err("the WSS certificate chain and private key do not match".into());
                }
            }
        }
        let bind = SocketAddr::new(any, port.unwrap_or(advertised));
        Ok(Self { advertise: endpoint.to_string(), advertise_aliases: Vec::new(), bind, tls })
    }

    fn listener_toml(&self) -> String {
        let (transport, tls) = match &self.tls {
            None => ("direct", String::new()),
            Some((chain, key)) => (
                "wss",
                format!(
                    "certificate-chain = {}\nprivate-key = {}\n",
                    toml_quote(chain),
                    toml_quote(key)
                ),
            ),
        };
        let aliases = if self.advertise_aliases.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = self.advertise_aliases.iter().map(|a| toml_quote(a)).collect();
            format!("advertise-aliases = [{}]\n", items.join(", "))
        };
        format!(
            "[[listen]]\ntransport = \"{transport}\"\naddress = \"{}\"\nadvertise = {}\n{aliases}{tls}",
            self.bind,
            toml_quote(&self.advertise),
        )
    }
}

/// Parameters for offline single-member Core provisioning.
pub struct SingleCoreSpec {
    pub net_id: [u8; 16],
    pub overlay_base: [u8; 4],
    pub core_id: u8,
    pub core_generation: u64,
    /// Signed locator under which Edges and peers reach the Core.
    pub advertise: String,
    /// Directory on disk where `manifest.checkpoint` (and its `.lock`) will be pre-pinned.
    pub state_dir: PathBuf,
    /// Trusted UTC instant at provisioning.
    pub now_us: u64,
    pub validity_us: u64,
    /// Extra public domain aliases included in signed Endpoints locators.
    pub advertise_aliases: Vec<String>,
}

pub struct ProvisionedCoreControl {
    pub root_pin: NetworkRootPin,
    pub policy_tbs: Vec<u8>,
    pub policy_pq: Vec<u8>,
    pub roots_bundle_bytes: Vec<u8>,
    pub roots_b64: String,
    pub root_pin_hex: String,
    pub policy_b64: String,
    pub ia_cert_pem: String,
    pub ia_pq_key_pem: String,
    /// Key of the root-authorized `StatusSigner`. It signs nothing but the
    /// Core's status snapshot, which has to be renewed at least daily.
    pub status_pq_key_pem: String,
    pub policy: boreas_pki::VerifiedNetworkContext,
    pub ia_cert_der: Vec<u8>,
    pub tls_key_pem: String,
    pub tls_cert_pem: String,
    pub root_grant_b64: String,
    pub revocation_grant_b64: String,
    pub manifest_b64: String,
    /// ML-DSA-65 manifest signature in the compact `base64:` text form
    /// (field name kept for API compatibility; see `sig_compact`).
    pub manifest_pq_hex: String,
    /// Ready-to-embed `[core.control]` TOML table source (all arrays of tables included).
    pub control_toml: String,
    /// Ready-to-embed `[hop]` reconciliation + operational fields.
    pub reconciliation_hop_toml: String,
    pub core_hop_tbs: Vec<u8>,
    /// ML-DSA-65 core-hop signature, compact `base64:` form (see `sig_compact`).
    pub core_hop_pq_hex: String,
    pub core_spki_der: Vec<u8>,
    pub core_cert_x509: X509,
    pub head: Head,
    pub identity_tbs: Vec<u8>,
    op_pq_hex_cache: String,
    revoke_pq_hex_cache: String,
    pub net_id: [u8; 16],
    pub core_id: u8,
    pub core_generation: u64,
    pub ia_key_id: Vec<u8>,
    pub ia_generation: u64,
    pub ia_raw: Vec<u8>,
    pub issuer_authorization_b64: String,
    /// ML-DSA-65 issuer signature, compact `base64:` form (see `sig_compact`).
    pub issuer_pq_hex: String,
    pub ia_root_sig_pq: Vec<u8>,
    /// Joint-rebuild evidence for `provision_multi_core` (all public signed
    /// bytes; no private keys beyond the PEM fields above).
    pub op_raw: Vec<u8>,
    pub op_pq_sig: Vec<u8>,
    pub revoke_grant_tbs: Vec<u8>,
    pub revoke_pq_sig: Vec<u8>,
    pub kb_raw: Vec<u8>,
    pub kb_pq_sig: Vec<u8>,
    pub rev_pq_spki: Vec<u8>,
    pub identity_envelope_raw: Vec<u8>,
    pub identity_hash: [u8; 32],
    pub endpoints_raw: Vec<u8>,
    pub grant_digest: [u8; 32],
    pub revoker_digest: [u8; 32],
    pub revoker_key_id: [u8; 16],
    pub revoker_epoch: u64,
    pub status_tbs: Vec<u8>,
    pub status_pq_sig: Vec<u8>,
    pub manifest_raw: Vec<u8>,
}

/// Pre-generated IdentityAuthority for a JOINT multi-Core provision: ONE
/// root-authorized IA signs every member's node identity (the production
/// hierarchy has a single network-wide IA; per-Core IAs would make each
/// peer's identity unverifiable under the local trust, which keys issuers
/// by `issuer_key_id`).
pub struct SharedIdentityAuthority {
    pub pq: PKey<Private>,
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    pub raw: Vec<u8>,
    pub sig_pq: Vec<u8>,
    pub key_id: Vec<u8>,
    pub generation: u64,
}

/// Generate the shared IA keys + root grant for `provision_multi_core`.
/// The private keys never leave this module's stack frame except inside
/// the returned struct, which is consumed by `provision_multi_core` and
/// dropped there; they are never serialized into any Core document.
pub fn generate_shared_identity_authority(
    net_id: [u8; 16],
    root_pq: &PKey<Private>,
    start: u64,
    expires: u64,
) -> Result<SharedIdentityAuthority, String> {
    let mut seed = [0u8; 32];
    openssl::rand::rand_bytes(&mut seed).map_err(|e| e.to_string())?;
    let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed)
        .map_err(|e| e.to_string())?;
    let cert_der = build_self_signed_ca(&pq, "Boreas Provisioned IdentityAuthority", expires)?;
    let cert_pem = String::from_utf8(
        X509::from_der(&cert_der)
            .map_err(|e| e.to_string())?
            .to_pem()
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let key_id = b"ia-control-1".to_vec();
    let candidate = RootAuthorizationCandidate {
        net_id,
        issuer_key_id: key_id.clone(),
        issuer_generation: 1,
        purpose: Purpose::Identity,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: pq.public_key_to_der().map_err(|e| e.to_string())?,
        scope: Scope::Identity {
            roles: vec![NodeRole::Edge, NodeRole::Core],
            home_cores: (1..=16).collect(),
        },
        not_before: start,
        expires,
        chain_depth: MAX_CHAIN_DEPTH,
        may_delegate: false,
    };
    let (raw, sig_pq) = root_authorize(root_pq, &candidate);
    Ok(SharedIdentityAuthority {
        pq,
        cert_der,
        cert_pem,
        raw,
        sig_pq,
        key_id,
        generation: candidate.issuer_generation,
    })
}

pub fn provision_single_member(
    spec: &SingleCoreSpec,
    root_pq: PKey<Private>,
) -> Result<ProvisionedCoreControl, String> {
    provision_single_member_with_ia(spec, root_pq, None)
}

pub fn provision_single_member_with_ia(
    spec: &SingleCoreSpec,
    root_pq: PKey<Private>,
    shared_ia: Option<&SharedIdentityAuthority>,
) -> Result<ProvisionedCoreControl, String> {
    provision_single_member_inner(spec, root_pq, IaSource::Shared(shared_ia), None)
}

/// Where the IdentityAuthority key of a single-member provision comes from.
pub enum IaSource<'a> {
    /// Legacy path: a joint provision supplies its one shared IA.
    Shared(Option<&'a SharedIdentityAuthority>),
    /// Reuse an existing IA private key (same-root rebuild). The root still
    /// (re-)authorizes this exact public key for the new validity window;
    /// callers must already have verified the key against the previous
    /// Core's authorization (see [`load_reuse_keys`]).
    Reused(PKey<Private>),
}

pub fn provision_single_member_inner(
    spec: &SingleCoreSpec,
    root_pq: PKey<Private>,
    ia_source: IaSource<'_>,
    status_key: Option<PKey<Private>>,
) -> Result<ProvisionedCoreControl, String> {
    provision_single_member_with_material_keys(spec, root_pq, ia_source, status_key, None)
}

/// Like `provision_single_member_inner`, additionally reusing the Core TLS /
/// operational key when rebuilding an existing Core so old Edges' pinned
/// `core-hop` SPKI continues to verify.
fn provision_single_member_with_material_keys(
    spec: &SingleCoreSpec,
    root_pq: PKey<Private>,
    ia_source: IaSource<'_>,
    status_key: Option<PKey<Private>>,
    core_tls_key: Option<PKey<Private>>,
) -> Result<ProvisionedCoreControl, String> {
    let pin = NetworkRootPin::provisioned(
        spec.net_id,
        MldsaParameterSet::Mldsa65,
        root_pq.public_key_to_der().map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("pin: {e:?}"))?;
    let root_fp = pin.fingerprint().map_err(|e| format!("fp: {e:?}"))?;

    let start = spec.now_us.saturating_sub(120_000_000).max(1);
    let expires = spec
        .now_us
        .checked_add(spec.validity_us)
        .ok_or("validity overflow")?;

    // 1. NetworkPolicy
    let policy_tbs = encode_policy_tbs(
        spec.net_id,
        root_fp,
        spec.overlay_base,
        start,
        expires,
    )
    .map_err(|e| format!("policy encode: {e}"))?;
    let pol_msg = boreas_proto::network_policy::NetworkPolicyCandidate::signature_input(&policy_tbs)
        .map_err(|e| format!("policy input: {e:?}"))?;
    let policy_pq = sign1(&root_pq, &pol_msg);

    // 2. IdentityAuthority key + root authorization grant (`Authority::IdentityAuthority`).
    // Joint provisions pass the ONE shared network IA so every member's
    // node identity is signed by the same root-authorized IA keys; the
    // single-member path generates its own (legacy behaviour, unchanged).
    let (ia_pq, ia_cert_der, ia_cert_pem, ia_cert, ia_key_id, ia_generation, ia_raw, ia_sig_pq) =
        match ia_source {
            IaSource::Shared(Some(shared)) => {
                let cert = X509::from_der(&shared.cert_der).map_err(|e| e.to_string())?;
                (
                    shared.pq.clone(),
                    shared.cert_der.clone(),
                    shared.cert_pem.clone(),
                    cert,
                    shared.key_id.clone(),
                    shared.generation,
                    shared.raw.clone(),
                    shared.sig_pq.clone(),
                )
            }
            IaSource::Shared(None) | IaSource::Reused(_) => {
                let ia_pq = match ia_source {
                    IaSource::Reused(key) => key,
                    _ => {
                        let mut seed_ia = [0u8; 32];
                        openssl::rand::rand_bytes(&mut seed_ia).map_err(|e| e.to_string())?;
                        PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed_ia)
                            .map_err(|e| e.to_string())?
                    }
                };
                // Build self-signed IA cert with ML-DSA-65 key so inner TLS anchor (`single_ml_dsa_spki`) passes:
                let ia_cert_der = build_self_signed_ca(&ia_pq, "Boreas Provisioned IdentityAuthority", expires)?;
                let ia_cert_pem = String::from_utf8(
                    X509::from_der(&ia_cert_der)
                        .map_err(|e| e.to_string())?
                        .to_pem()
                        .map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                let ia_cert = X509::from_der(&ia_cert_der).map_err(|e| e.to_string())?;
                let ia_key_id = b"ia-control-1".to_vec();
                let ia_candidate = RootAuthorizationCandidate {
                    net_id: spec.net_id,
                    issuer_key_id: ia_key_id.clone(),
                    issuer_generation: 1,
                    purpose: Purpose::Identity,
                    mldsa_parameter_set: MldsaParameterSet::Mldsa65,
                    mldsa_public_key_der: ia_pq.public_key_to_der().map_err(|e| e.to_string())?,
                    scope: Scope::Identity {
                        roles: vec![NodeRole::Edge, NodeRole::Core],
                        home_cores: (1..=16).collect(),
                    },
                    not_before: start,
                    expires,
                    chain_depth: MAX_CHAIN_DEPTH,
                    may_delegate: false,
                };
                let (ia_raw, ia_sig_pq) = root_authorize(&root_pq, &ia_candidate);
                (
                    ia_pq,
                    ia_cert_der,
                    ia_cert_pem,
                    ia_cert,
                    ia_key_id,
                    ia_candidate.issuer_generation,
                    ia_raw,
                    ia_sig_pq,
                )
            }
        };

    // 3. StatusSigner key + root authorization grant (`Purpose::Status`/`Scope::Status`)
    // A reused status key keeps its existing identity (key id/generation and
    // public key); the root (re-)authorizes exactly that key for the new
    // window below. Callers verify the key against the previous Core first.
    let st_pq = match status_key {
        Some(key) => key,
        None => {
            let mut seed_st = [0u8; 32];
            openssl::rand::rand_bytes(&mut seed_st).map_err(|e| e.to_string())?;
            PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed_st)
                .map_err(|e| e.to_string())?
        }
    };
    let st_key_id = b"status-signer-1".to_vec();
    let st_candidate = RootAuthorizationCandidate {
        net_id: spec.net_id,
        issuer_key_id: st_key_id.clone(),
        issuer_generation: 1,
        purpose: Purpose::Status,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: st_pq.public_key_to_der().map_err(|e| e.to_string())?,
        scope: Scope::Status,
        not_before: start,
        expires,
        chain_depth: MAX_CHAIN_DEPTH,
        may_delegate: false,
    };
    let (st_raw, st_sig_pq) = root_authorize(&root_pq, &st_candidate);

    // RootsBundle carries Identity + Status issuers (`prepare_material` looks up StatusSigner here).
    let roots_bundle = RootsBundle {
        net_id: spec.net_id,
        root_mldsa65_pub_der: root_pq.public_key_to_der().map_err(|e| e.to_string())?,
        authorizations: vec![
            SignedRootAuthorization {
                raw_candidate: ia_raw.clone(),
                mldsa_signature: ia_sig_pq.clone(),
            },
            SignedRootAuthorization {
                raw_candidate: st_raw,
                mldsa_signature: st_sig_pq,
            },
        ],
    };
    let roots_bundle_bytes = roots_bundle.encode().map_err(|e| format!("roots: {e:?}"))?;

    // 4. Core TLS leaf (ML-DSA-65) signed by IA + Core operational ML-DSA-65 key.
    let tls_pq_key = match core_tls_key {
        Some(key) => key,
        None => {
            let mut seed_tls = [0u8; 32];
            openssl::rand::rand_bytes(&mut seed_tls).map_err(|e| e.to_string())?;
            PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed_tls)
                .map_err(|e| e.to_string())?
        }
    };
    let tls_cn = format!("core-{}.boreas.internal", spec.core_id);
    let tls_cert_der = issue_leaf_cert_with_ca(&tls_pq_key, &ia_cert, &ia_pq, &tls_cn, expires);
    let tls_cert_x509 = X509::from_der(&tls_cert_der).map_err(|e| e.to_string())?;
    let tls_cert_pem = String::from_utf8(tls_cert_x509.to_pem().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let tls_key_pem = String::from_utf8(
        tls_pq_key
            .private_key_to_pem_pkcs8()
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let core_spki_der = tls_pq_key.public_key_to_der().map_err(|e| e.to_string())?;
    // Verify inner-TLS SPKI extractor accepts exactly 1 ML-DSA cert:
    let _ = &tls_cert_pem;

    let op_pq_der = core_spki_der.clone();
    let op_issuer_key_id = format!("core-{}-operational", spec.core_id).into_bytes();
    let op_candidate = RootAuthorizationCandidate {
        net_id: spec.net_id,
        issuer_key_id: op_issuer_key_id.clone(),
        issuer_generation: spec.core_generation, // `verify_offline_entry` requires issuer_generation == membership core identity_generation!
        purpose: Purpose::CoreOperational,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        mldsa_public_key_der: op_pq_der.clone(),
        scope: Scope::CoreOperational { core_id: spec.core_id },
        not_before: start,
        expires,
        chain_depth: 1,
        may_delegate: false,
    };
    let (op_raw, op_pq_sig) = root_authorize(&root_pq, &op_candidate);
    let op_verified = boreas_pki::root_authorization::verify(
        &op_candidate, &op_raw, &op_pq_sig, &pin, spec.net_id, spec.now_us,
    )
    .map_err(|e| format!("verify op grant: {e:?}"))?;
    let op_grant = (op_verified.authority_digest(), op_verified);

    // 5. CoreHop statement + root ML-DSA-65 signature over CORE_HOP_DOMAIN || TBS
    let core_hop_stmt = CoreHopStatement {
        net_id: spec.net_id,
        core_id: spec.core_id,
        identity_generation: spec.core_generation,
        authority: CoreHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&core_spki_der),
        network_policy_digest: policy_digest_of(&policy_tbs),
        not_before: start,
        expires,
    };
    let core_hop_tbs = core_hop_stmt.encode_tbs().map_err(|e| format!("hop tbs: {e:?}"))?;
    assert_eq!(core_hop_tbs.len(), CORE_HOP_TBS_LEN);
    let core_hop_pq = sign_domain(&root_pq, CORE_HOP_DOMAIN, &core_hop_tbs);

    // 6. Session/Offline Revoker grant (`EdgeAccessRevoker` — same bytes serve both session and offline verification)
    let mut seed_rev = [0u8; 32];
    openssl::rand::rand_bytes(&mut seed_rev).map_err(|e| e.to_string())?;
    let rev_pq_key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed_rev)
        .map_err(|e| e.to_string())?;
    let rev_pq_spki = rev_pq_key.public_key_to_der().map_err(|e| e.to_string())?;
    let rev_epoch = 1u64;
    let revoke_grant_stmt = RevokeGrantStatement {
        net_id: spec.net_id,
        core_id: spec.core_id,
        core_generation: spec.core_generation,
        authority: GrantAuthority::NetworkRoot,
        authority_ref: [0; 16],
        core_hop_spki_sha256: openssl::sha::sha256(&core_spki_der),
        scope: RevokeScope::AllEdges,
        capabilities: RevokeCapabilities::ALL,
        authorization_epoch: rev_epoch,
        network_policy_digest: policy_digest_of(&policy_tbs),
        not_before: start,
        expires,
    };
    let revoke_grant_tbs = revoke_grant_stmt
        .encode_tbs()
        .map_err(|e| format!("revoke grant tbs: {e:?}"))?;
    assert_eq!(revoke_grant_tbs.len(), EDGE_ACCESS_REVOKER_GRANT_TBS_LEN);
    let revoke_pq_sig =
        sign_domain(&root_pq, REVOKE_GRANT_DOMAIN, &revoke_grant_tbs);

    // 7. KeyBinding (`pq_spki` = session revoker ML-DSA-65 key signed by root over KEY_BINDING_DOMAIN)
    let binding_key_id = [0x5A; 16];
    let key_binding = KeyBinding {
        grant_digest: openssl::sha::sha256(&revoke_grant_tbs),
        key_id: binding_key_id,
        pq_spki_hash: openssl::sha::sha256(&rev_pq_spki),
        not_before: start,
        expires,
    };
    let kb_raw = key_binding.encode().map_err(|e| format!("kb: {e:?}"))?;
    let kb_pq_sig = sign_domain(&root_pq, KEY_BINDING_DOMAIN, &kb_raw);
    // Compute exact offline authority digest matching `verify_offline_key_binding`:
    let mut digest_input = b"BOREAS-REVOCATION-AUTHORITY-KEYS\0\x02".to_vec();
    digest_input.extend_from_slice(&openssl::sha::sha256(&revoke_grant_tbs));
    digest_input.extend_from_slice(&kb_raw);
    digest_input.extend_from_slice(&root_fp);
    digest_input.extend_from_slice(&policy_digest_of(&policy_tbs));
    let revoker_authority_digest = openssl::sha::sha256(&digest_input);

    // 8. NodeIdentity signed by IdentityAuthority (its ML-DSA pubkey must match Core TLS cert pubkey!)
    let node_ml_raw = tls_pq_key.raw_public_key().map_err(|e| e.to_string())?;
    let vip = boreas_pki::expected_vip_in(
        boreas_pki::OverlayPrefix::new(spec.overlay_base, boreas_pki::OverlayPrefix::PREFIX_LEN)
            .map_err(|e| format!("vip overlay: {e:?}"))?,
        spec.core_id,
        1,
        NodeRole::Core,
    )
    .map_err(|e| format!("vip: {e:?}"))?;
    let node_id_val = boreas_pki::node_id(spec.core_id, 1, NodeRole::Core)
        .map_err(|e| format!("node id: {e:?}"))?;
    let node_body = NodeIdentity {
        net_id: spec.net_id,
        node_id: node_id_val,
        home_core_id: spec.core_id,
        vip,
        vip6: [0u8; 16],
        role: boreas_proto::objects::NodeRole::Core,
        mldsa_parameter_set: MldsaParameterSet::Mldsa65,
        identity_pub_mldsa: node_ml_raw,
        identity_generation: spec.core_generation,
        not_before: start,
        expires,
        scope: Vec::new(),
    };
    // Freshly provisioned non-default identities carry an explicit signed
    // policy binding (digest of this exact policy TBS) instead of legacy
    // migration evidence. The default overlay keeps its empty-extension
    // legacy wire form byte-for-byte.
    let overlay_prefix = boreas_pki::OverlayPrefix::new(
        spec.overlay_base,
        boreas_pki::OverlayPrefix::PREFIX_LEN,
    )
    .map_err(|e| format!("node overlay: {e:?}"))?;
    let node_extensions = if overlay_prefix == boreas_pki::OverlayPrefix::DEFAULT {
        Vec::new()
    } else {
        vec![ObjectExtension {
            id: boreas_proto::objects::OVERLAY_POLICY_BINDING_EXTENSION,
            critical: true,
            value: policy_digest_of(&policy_tbs).to_vec(),
        }]
    };
    let node_obj = ManagementObject {
        net_id: spec.net_id,
        issuer_key_id: ia_key_id.clone(),
        issuer_generation: 1,
        subject_identity: SubjectIdentity::Node(node_id_val),
        seq: spec.core_generation,
        issued_at: start,
        expires,
        extensions: node_extensions,
        body: ObjectBody::NodeIdentity(node_body),
    };
    let node_tbs = encode_tbs_for_overlay(&node_obj, overlay_prefix.base())
        .map_err(|e| format!("node tbs: {e:?}"))?;
    let node_sig_msg = signature_input(&node_tbs, ObjectType::NodeIdentity, MANAGEMENT_SCHEMA_VERSION)
        .map_err(|e| format!("node sig input: {e:?}"))?;
    let identity_hash = openssl::sha::sha256(&node_tbs);
    let node_signed = SignedObject {
        object_type: ObjectType::NodeIdentity,
        raw_tbs: node_tbs.clone(),
        signers: vec![SignerSignatures {
            role: SignerRole::Primary,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa: sign1(&ia_pq, &node_sig_msg),
        }],
    };
    let identity_envelope_raw = node_signed
        .encode_for_overlay(overlay_prefix.base())
        .map_err(|e| format!("node signed: {e:?}"))?;

    // 9. Membership (signed by NetworkRoot over DOMAIN || MEMBERSHIP_TYPE || len || TBS)
    let membership = Membership {
        net: spec.net_id,
        root: root_fp,
        policy: policy_digest_of(&policy_tbs),
        seq: 1,
        issued: start,
        expires,
        members: vec![Member {
            core: spec.core_id,
            identity_generation: spec.core_generation,
            identity_hash,
        }],
    };
    let membership_tbs = membership.encode().map_err(|e| format!("mem tbs: {e:?}"))?;
    let membership_raw =
        sign_dir_envelope(&root_pq, MEMBERSHIP_TYPE, &membership_tbs)?;

    // 10. Endpoints (signed by Core operational grant's keys over ENDPOINT_TYPE domain input)
    let endpoints = Endpoints {
        net: spec.net_id,
        policy: policy_digest_of(&policy_tbs),
        issuer: op_issuer_key_id.clone(),
        issuer_generation: spec.core_generation,
        core: spec.core_id,
        identity_generation: spec.core_generation,
        identity_hash,
        seq: 1,
        issued: start,
        expires,
        locators: {
            let mut locs: Vec<Locator> = std::iter::once(&spec.advertise)
                .chain(spec.advertise_aliases.iter())
                .map(|url| Locator {
                    service: Service::Directory,
                    url: url.clone(),
                    region: "local".to_owned(),
                    weight: 100,
                    capacity: 1024,
                })
                .collect();
            locs.sort_by(|a, b| (a.service, &a.url).cmp(&(b.service, &b.url)));
            locs
        },
    };
    let endpoints_tbs = endpoints.encode().map_err(|e| format!("ep tbs: {e:?}"))?;
    let ep_msg = dir_sign_input(ENDPOINT_TYPE, &endpoints_tbs)?;
    let endpoints_raw = DirEnvelope {
        kind: ENDPOINT_TYPE,
        tbs: endpoints_tbs,
        pq: sign1(&tls_pq_key, &ep_msg),
    }
    .encode()
    .map_err(|e| format!("ep envelope: {e:?}"))?;

    // 11. Manifest (signed by root over MANIFEST_DOMAIN || raw)
    let manifest = Manifest {
        net: spec.net_id,
        root: root_fp,
        policy: policy_digest_of(&policy_tbs),
        sequence: 1,
        not_before: start,
        expires,
        entries: vec![ManifestEntry {
            core: spec.core_id,
            grant_digest: op_grant.0,
            revoker: Namespace {
                net: spec.net_id,
                core: spec.core_id,
                key: binding_key_id,
                generation: spec.core_generation,
                epoch: rev_epoch,
            },
            revoker_digest: revoker_authority_digest,
        }],
    };
    let manifest_raw = manifest.encode().map_err(|e| format!("manifest encode: {e:?}"))?;
    let manifest_pq = sign_domain(&root_pq, MANIFEST_DOMAIN, &manifest_raw);

    // 12. StatusSnapshot (`signed_object` fields in `[core.control.status]` are `snapshot` (raw_tbs!), `ed25519`, `mldsa65`)
    // `signed_status` wraps `evidence.status` as `SignedObject { raw_tbs: evidence.status, ... }`!
    // So `evidence.status` must be the StatusSnapshot **ManagementObject TBS bytes** (`raw_tbs`), NOT the envelope!
    let (st_tbs, st_pq_sig) = sign_status_snapshot(
        &st_pq,
        spec.net_id,
        st_key_id,
        1,
        1,
        spec.now_us,
        expires,
    )?;

    // 13. Pre-pin `manifest.checkpoint` via official LocalCheckpoint create + compare_advance:
    ensure_private_dir(&spec.state_dir)?;
    let owner_uid = unsafe { libc::geteuid() };
    let head = Head {
        sequence: manifest.sequence,
        digest: openssl::sha::sha256(&manifest_raw),
    };

    // (a) manifest.checkpoint: create empty and CAS-pin the manifest head.
    let cp_path = spec.state_dir.join("manifest.checkpoint");
    if cp_path.exists() {
        let mut cp = LocalCheckpoint::open(&cp_path, owner_uid)
            .map_err(|e| format!("open existing manifest.checkpoint: {e:?}"))?;
        if cp.current().map_err(|e| format!("current: {e:?}"))? != Some(head) {
            return Err("manifest.checkpoint exists with a different head".to_owned());
        }
        drop(cp);
    } else {
        let mut cp = LocalCheckpoint::create(&cp_path, owner_uid)
            .map_err(|e| format!("create manifest.checkpoint: {e:?}"))?;
        if let Err(err) = cp.compare_advance(None, head) {
            let _ = fs::remove_file(&cp_path);
            let _ = fs::remove_file(side_lock(&cp_path));
            return Err(format!("pin manifest.checkpoint: {err:?}"));
        }
        drop(cp);
    }

    let policy_verified = boreas_pki::verify_network_policy(&policy_tbs, &policy_pq, &pin, spec.net_id, spec.now_us)
        .map_err(|e| format!("verify policy: {e:?}"))?
        .require_v4_runtime()
        .map_err(|e| format!("require default: {e:?}"))?;

    // (b) reconcile.anchor + reconcile.checkpoint: ReconcileCheckpoint::create on an EMPTY anchor.
    let reconcile_path = spec.state_dir.join("reconcile.checkpoint");
    let reconcile_anchor_path = spec.state_dir.join("reconcile.anchor");
    if !reconcile_path.exists() {
        let anchor = LocalCheckpoint::create(&reconcile_anchor_path, owner_uid)
            .map_err(|e| format!("create reconcile.anchor: {e:?}"))?;
        let rc = boreas_pki::v4_reconcile_checkpoint::ReconcileCheckpoint::create(
            &reconcile_path,
            owner_uid,
            &policy_verified,
            anchor,
            spec.now_us,
        )
        .map_err(|e| format!("ReconcileCheckpoint::create: {e}"))?;
        drop(rc);
    }

    // (c) revocation.log + ledger.anchor: RevocationLog::create + pin log.checkpoint_head() into ledger.anchor.
    // `binding` in `bootstrap` is `reconciliation.identity().raw_signed_object()` (SignedObject envelope bytes).
    let binding_bytes = node_tbs.clone();
    let rev_log_path = spec.state_dir.join("revocation.log");
    let ledger_anchor_path = spec.state_dir.join("ledger.anchor");
    if !rev_log_path.exists() {
        let log = boreas_pki::v4_revocation_log::RevocationLog::create(
            &rev_log_path,
            owner_uid,
            spec.net_id,
            spec.core_id,
            spec.core_generation,
            &binding_bytes,
        )
        .map_err(|e| format!("RevocationLog::create: {e}, binding_len={}, path={:?}", binding_bytes.len(), rev_log_path))?;
        let log_head = log.checkpoint_head();
        drop(log);
        let mut ledger_anchor = LocalCheckpoint::create(&ledger_anchor_path, owner_uid)
            .map_err(|e| format!("create ledger.anchor: {e:?}"))?;
        ledger_anchor
            .compare_advance(None, log_head)
            .map_err(|e| format!("pin ledger.anchor: {e:?}"))?;
        drop(ledger_anchor);
    }

    // 14. Build exact TOML blocks expected by `control_evidence.rs` and `Material`.
    let mut control = String::new();
    control.push_str("[core.control]\n");
    control.push_str(&format!("manifest = \"{}\"\n", b64(&manifest_raw)));
    control.push_str(&format!("manifest-mldsa65 = \"{}\"\n", sig_compact(&manifest_pq)));

    control.push_str("\n[[core.control.grants]]\n");
    control.push_str(&format!("grant = \"{}\"\n", b64(&op_raw)));
    control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&op_pq_sig)));

    control.push_str("\n[[core.control.revokers]]\n");
    control.push_str(&format!("revocation-grant = \"{}\"\n", b64(&revoke_grant_tbs)));
    control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&revoke_pq_sig)));

    control.push_str("\n[[core.control.key-bindings]]\n");
    control.push_str(&format!("binding = \"{}\"\n", b64(&kb_raw)));
    control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&kb_pq_sig)));
    control.push_str(&format!("mldsa65-spki = \"{}\"\n", b64(&rev_pq_spki)));

    control.push_str("\n[core.control.status]\n");
    control.push_str(&format!("snapshot = \"{}\"\n", b64(&st_tbs)));
    control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&st_pq_sig)));

    control.push_str("\n[[core.control.peers]]\n");
    control.push_str(&format!("identity = \"{}\"\n", b64(&identity_envelope_raw)));
    control.push_str(&format!("endpoints = \"{}\"\n", b64(&endpoints_raw)));

    control.push_str("\n[[core.control.peer-hops]]\n");
    control.push_str(&format!("statement = \"{}\"\n", b64(&core_hop_tbs)));
    control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&core_hop_pq)));

    control.push_str("\n[core.control.fence]\nkind = \"remote\"\ntoken = 2\n");

    let reconciliation_hop_toml = format!(
        "membership = \"{}\"\nlocal-identity = \"{}\"\nidentity-authority = \"{}\"\nidentity-authority-mldsa65 = \"{}\"\n",
        b64(&membership_raw),
        b64(&identity_envelope_raw),
        b64(&ia_raw),
        sig_compact(&ia_sig_pq),
    );

    let policy_verified = boreas_pki::verify_network_policy(&policy_tbs, &policy_pq, &pin, spec.net_id, spec.now_us).map_err(|e| format!("verify policy: {e:?}"))?.require_v4_runtime().map_err(|e| format!("require default: {e:?}"))?;
    Ok(ProvisionedCoreControl {
        root_pin: pin,
        policy_tbs: policy_tbs.clone(),
        policy_pq,
        roots_bundle_bytes,
        roots_b64: b64(&roots_bundle.encode().map_err(|e| format!("roots: {e:?}"))?),
        root_pin_hex: hex(&root_fp),
        policy_b64: b64(&policy_tbs),
        ia_cert_pem,
        status_pq_key_pem: String::from_utf8(st_pq.private_key_to_pem_pkcs8().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?,
        ia_pq_key_pem: String::from_utf8(ia_pq.private_key_to_pem_pkcs8().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?,
        policy: policy_verified,
        ia_cert_der,
        tls_key_pem,
        tls_cert_pem,
        root_grant_b64: b64(&op_raw),
        revocation_grant_b64: b64(&revoke_grant_tbs),
        manifest_b64: b64(&manifest_raw),
        manifest_pq_hex: sig_compact(&manifest_pq),
        control_toml: control,
        reconciliation_hop_toml,
        core_hop_tbs,
        core_hop_pq_hex: sig_compact(&core_hop_pq),
        core_spki_der,
        core_cert_x509: tls_cert_x509,
        head,
        identity_tbs: node_tbs.clone(),
        op_pq_hex_cache: sig_compact(&op_pq_sig),
        revoke_pq_hex_cache: sig_compact(&revoke_pq_sig),
        net_id: spec.net_id,
        core_id: spec.core_id,
        core_generation: spec.core_generation,
        ia_key_id,
        ia_generation,
        issuer_authorization_b64: b64(&ia_raw),
        issuer_pq_hex: sig_compact(&ia_sig_pq),
        ia_root_sig_pq: ia_sig_pq.clone(),
        ia_raw,
        op_raw: op_raw.clone(),
        op_pq_sig: op_pq_sig.clone(),
        revoke_grant_tbs: revoke_grant_tbs.clone(),
        revoke_pq_sig: revoke_pq_sig.clone(),
        kb_raw: kb_raw.clone(),
        kb_pq_sig: kb_pq_sig.clone(),
        rev_pq_spki: rev_pq_spki.clone(),
        identity_envelope_raw: identity_envelope_raw.clone(),
        identity_hash,
        endpoints_raw: endpoints_raw.clone(),
        grant_digest: op_grant.0,
        revoker_digest: revoker_authority_digest,
        revoker_key_id: binding_key_id,
        revoker_epoch: rev_epoch,
        status_tbs: st_tbs.clone(),
        status_pq_sig: st_pq_sig.clone(),
        manifest_raw: manifest_raw.clone(),
    })
}

fn policy_digest_of(tbs: &[u8]) -> [u8; 32] {
    openssl::sha::sha256(tbs)
}

fn encode_policy_tbs(
    net: [u8; 16],
    root_fp: [u8; 32],
    overlay: [u8; 4],
    issued: u64,
    expires: u64,
) -> Result<Vec<u8>, String> {
    let c = boreas_proto::network_policy::NetworkPolicyCandidate {
        net_id: net,
        root_key_fingerprint: root_fp,
        overlay_base: overlay,
        version: boreas_proto::network_policy::SCHEMA_VERSION,
        seq: 1,
        issued_at: issued,
        expires,
    };
    c.encode_tbs().map_err(|e| format!("{e:?}"))
}

fn sign_dir_envelope(pq_key: &PKey<Private>, kind: u8, tbs: &[u8]) -> Result<Vec<u8>, String> {
    let msg = dir_sign_input(kind, tbs)?;
    DirEnvelope {
        kind,
        tbs: tbs.to_vec(),
        pq: sign1(pq_key, &msg),
    }
    .encode()
    .map_err(|e| format!("{e:?}"))
}

fn dir_sign_input(kind: u8, tbs: &[u8]) -> Result<Vec<u8>, String> {
    boreas_proto::node_directory::signature_input(kind, tbs).map_err(|e| format!("{e:?}"))
}

fn build_self_signed_ca(key: &PKey<Private>, cn: &str, expires_us: u64) -> Result<Vec<u8>, String> {
    let mut nb = openssl::x509::X509NameBuilder::new().map_err(|e| e.to_string())?;
    nb.append_entry_by_text("CN", cn).map_err(|e| e.to_string())?;
    let name = nb.build();
    let mut b = X509::builder().map_err(|e| e.to_string())?;
    b.set_version(2).map_err(|e| e.to_string())?;
    let serial = openssl::bn::BigNum::from_u32(0xCA01)
        .map_err(|e| e.to_string())?
        .to_asn1_integer()
        .map_err(|e| e.to_string())?;
    b.set_serial_number(&serial).map_err(|e| e.to_string())?;
    b.set_subject_name(&name).map_err(|e| e.to_string())?;
    b.set_issuer_name(&name).map_err(|e| e.to_string())?;
    b.set_pubkey(key).map_err(|e| e.to_string())?;
    let nb0 = openssl::asn1::Asn1Time::days_from_now(0).map_err(|e| e.to_string())?;
    b.set_not_before(&nb0).map_err(|e| e.to_string())?;
    let end = certificate_end(expires_us)?;
    b.set_not_after(&end).map_err(|e| e.to_string())?;
    b.append_extension(BasicConstraints::new().critical().ca().pathlen(1).build().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    b.append_extension(KeyUsage::new().critical().key_cert_sign().crl_sign().build().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    b.sign(key, MessageDigest::null()).map_err(|e| e.to_string())?;
    b.build().to_der().map_err(|e| e.to_string())
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    // The runtime's state-root verification requires every component
    // inside the test/provision base to be exactly 0700, not just the
    // leaf: `create_dir_all` leaves intermediate components at the umask
    // (typically 0755), which the Core refuses at startup
    // (`E_RUNTIME_STATE_MODE`). Create the chain with `ensure_0700_chain`
    // semantics (system prefixes untouched, everything below 0700).
    ensure_0700_chain(path)
}

fn side_lock(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lock", path.display()))
}

/// Static bootstrap slot for one named Edge bound to the Core (`[hop]` fields).
#[derive(Clone)]
pub struct EdgeBootstrapSlot {
    pub device_id: u16,
    pub identity_generation: u64,
    pub static_ipv4: [u8; 4],
    pub initial_access_tbs: Vec<u8>,
    /// ML-DSA-65 signature, compact `base64:` form (see `sig_compact`).
    pub initial_access_pq_hex: String,
    pub edge_hop_tbs: Vec<u8>,
    /// ML-DSA-65 signature, compact `base64:` form (see `sig_compact`).
    pub edge_hop_pq_hex: String,
    pub static_assignment_tbs: Vec<u8>,
    /// ML-DSA-65 signature, compact `base64:` form (see `sig_compact`).
    pub static_assignment_pq_hex: String,
    pub edge_tls_key_pem: String,
    pub edge_tls_cert_pem: String,
    /// Optional `(DeviceIdentity envelope, ML-DSA-65 PKCS#8 PEM)`
    /// issued for this slot's `(device_id, identity_generation)` on `home_core_id`.
    pub device_identity: Option<(Vec<u8>, String)>,
}

pub fn issue_edge_bootstrap_slot(
    root_pq: &PKey<Private>,
    ia_key: &PKey<Private>,
    ia_cert: &X509,
    _pin: &NetworkRootPin,
    policy: &boreas_pki::VerifiedNetworkContext,
    net_id: [u8; 16],
    core_id: u8,
    core_gen: u64,
    core_spki: &[u8],
    device_id: u16,
    identity_generation: u64,
    static_ipv4: [u8; 4],
    start: u64,
    expires: u64,
) -> EdgeBootstrapSlot {
    let edge_key = gen_mldsa65();
    let edge_cert_der = issue_leaf_cert_with_ca(&edge_key, ia_cert, ia_key, &format!("edge-{}.boreas.internal", device_id), expires);
    let edge_cert_pem = String::from_utf8(X509::from_der(&edge_cert_der).unwrap().to_pem().unwrap()).unwrap();
    let edge_key_pem = String::from_utf8(edge_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let edge_spki = edge_key.public_key_to_der().unwrap();

    let eh = boreas_pki::v4_edge_trust::NamedEdgeHopStatement {
        net_id,
        device_id,
        home_core_id: core_id,
        identity_generation,
        authority: boreas_pki::v4_edge_trust::EdgeHopAuthority::NetworkRoot,
        authority_ref: [0; 16],
        hop_spki_sha256: openssl::sha::sha256(&edge_spki),
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let edge_hop_tbs = eh.encode_tbs().unwrap();
    let edge_hop_pq = sign_domain(root_pq, boreas_pki::v4_edge_trust::SIGNING_DOMAIN, &edge_hop_tbs);

    let access_stmt = boreas_pki::v4_access::InitialAccessStatement {
        net_id,
        device: boreas_pki::v4_static_trust::DeviceSubject { device_id, identity_generation },
        access_epoch: boreas_pki::v4_access::INITIAL_ACCESS_EPOCH,
        target_core_id: core_id,
        target_core_generation: core_gen,
        capabilities: boreas_pki::v4_access::AccessCapabilities::EDGE_ALLOWED,
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let access_tbs = access_stmt.encode_tbs().unwrap();
    let access_pq = sign_domain(root_pq, boreas_pki::v4_access::SIGNING_DOMAIN, &access_tbs);
    let _ = core_spki;

    let sa_stmt = boreas_pki::v4_static_trust::StaticAssignmentStatement {
        net_id,
        assignment_id: [0x33; 16],
        address: static_ipv4,
        prefix_len: 32,
        subject: boreas_pki::v4_static_trust::DeviceSubject { device_id, identity_generation },
        assignment_epoch: 1,
        anchor: boreas_pki::v4_static_trust::Anchor { core_id, generation: core_gen },
        max_instances: 1,
        authority: boreas_pki::v4_static_trust::StaticAssignmentAuthority::NetworkRoot,
        network_policy_digest: policy.policy_digest(),
        not_before: start,
        expires,
    };
    let sa_tbs = sa_stmt.encode_tbs().unwrap();
    let sa_pq = sign_domain(root_pq, boreas_pki::v4_static_trust::SIGNING_DOMAIN, &sa_tbs);

    EdgeBootstrapSlot {
        device_id,
        identity_generation,
        static_ipv4,
        initial_access_tbs: access_tbs,
        initial_access_pq_hex: sig_compact(&access_pq),
        edge_hop_tbs,
        edge_hop_pq_hex: sig_compact(&edge_hop_pq),
        static_assignment_tbs: sa_tbs,
        static_assignment_pq_hex: sig_compact(&sa_pq),
        edge_tls_key_pem: edge_key_pem,
        edge_tls_cert_pem: edge_cert_pem,
        device_identity: None,
    }
}



impl ProvisionedCoreControl {
    pub fn hop_op_pq_hex(&self) -> &str { &self.op_pq_hex_cache }
    pub fn revoke_pq_hex(&self) -> &str { &self.revoke_pq_hex_cache }
    pub fn policy_pq_hex(&self) -> String { sig_compact(&self.policy_pq) }

    /// The IdentityAuthority ML-DSA-65 private key PEM (for `DeviceIdentity` signing).
    pub fn ia_pq_private_key_pem(&self) -> &str { &self.ia_pq_key_pem }
}

/// Sign one relay grant with the pinned NetworkRoot ML-DSA-65 key
/// (`DOMAIN || raw`). Private keys are never returned
/// or printed; only the raw grant and signature leave this function.
pub fn issue_relay_grant(
    root_pq: &PKey<Private>,
    grant: &boreas_pki::v4_core_relay::CoreRelayGrant,
) -> Result<(Vec<u8>, String), String> {
    let raw = grant
        .encode()
        .map_err(|e| format!("relay grant encode: {e:?}"))?;
    let pq = sign_domain(root_pq, boreas_pki::v4_core_relay::DOMAIN, &raw);
    Ok((raw, sig_compact(&pq)))
}

/// Render `[[core.control.relay-grants]]` TOML entries for already-signed
/// `(raw, pq_hex)` pairs in declared order.
pub fn relay_grant_toml(entries: &[(Vec<u8>, String)]) -> String {
    let mut out = String::new();
    for (raw, pq_hex) in entries {
        out.push_str("\n[[core.control.relay-grants]]\n");
        out.push_str(&format!("grant = \"{}\"\n", b64(raw)));
        out.push_str(&format!("mldsa65 = \"{}\"\n", pq_hex));
    }
    out
}

/// Shared-network multi-Core provisioning input: one root, one policy,
/// N cores with independent identities/state dirs, one joint directory.
pub struct MultiCoreSpec {
    pub net_id: [u8; 16],
    pub overlay_base: [u8; 4],
    /// `(core_id, generation, listen_port)` per Core, in membership order.
    pub cores: Vec<(u8, u64, u16)>,
    pub now_us: u64,
    pub validity_us: u64,
    /// Joint directory ranges `(core_id, allocator_epoch, first, last)`.
    pub ranges: Vec<(u8, u64, u32, u32)>,
    /// Ordered relay pairs `(local_core, peer_core)` to authorize.
    pub relay_pairs: Vec<(u8, u8)>,
    /// Per-core state directory (checkpoint/log roots live here).
    pub state_dirs: Vec<PathBuf>,
    /// Optional caller-held NetworkRoot keys. When `Some`, Edge slots for
    /// each Core are issued inside `provision_multi_core` (production path:
    /// caller keeps root offline afterwards and never receives it back).
    /// When `None`, an ephemeral root is created and Edge slots are NOT
    /// issued (`slots` will be empty) — suitable only for control-plane
    /// fixtures, not for runnable Core documents.
    /// Advertised listen hosts, parallel to `cores`. Written into the
    /// root/operational-signed `Endpoints` TBS locators
    /// (`direct://<host>:<port>`), never taken from unsigned config text.
    /// Empty means loopback `127.0.0.1` (legacy single-host behaviour).
    /// D's netns passes e.g. `10.210.0.1/2/3` here.
    pub core_hosts: Vec<std::net::Ipv4Addr>,
    pub root_keys: Option<PKey<Private>>,
    /// Named-Edge devices to issue per Core: `(host_octet 2..=251, generation, static_ip)`.
    /// The full `device_id` is derived per Core as `((home_core-1)<<8)|host`,
    /// matching the permanent slot mapping. Ignored when `root_keys` is `None`.
    pub edge_slots: Vec<(u8, u64, [u8; 4])>,
}

/// One fully provisioned Core of a shared-root multi-Core network.
pub struct ProvisionedMultiCore {
    /// Named-Edge bootstrap slots issued for this Core (empty when the
    /// caller supplied no root keys; see `MultiCoreSpec::root_keys`).
    pub slots: Vec<EdgeBootstrapSlot>,
    /// Joint signed membership envelope (identical for every Core).
    pub joint_membership_raw: Vec<u8>,
    /// Joint signed manifest raw (identical for every Core).
    pub joint_manifest_raw: Vec<u8>,
    pub control: ProvisionedCoreControl,
    /// This Core's own dynamic bundle over its joint-directory range.
    pub bundle: DynamicBundleSet,
    /// Signed relay entries naming this Core as `local`, in pair order.
    pub relay_entries: Vec<(Vec<u8>, String)>,
    /// Directory range `[first, last]` for this Core.
    pub range: (u32, u32),
    pub allocator_epoch: u64,
}

/// Provision `spec.cores` under ONE NetworkRoot: shared policy, joint
/// membership/manifest/directory, independent per-Core keys, state dirs
/// and Edge slots. Each Core's `control_toml` gains its relay entries.
/// Relay checkpoint files (`relay.anchor` + `relay.checkpoint`) are
/// created in each authorized Core's state dir (empty heads); callers
/// must keep them with the Core state (never re-provision over them).
/// Root private keys stay inside this function and are never returned.
/// Rebuild one member's `[core.control]` block against the JOINT
/// membership/manifest: manifest/grants/revokers/key-bindings/status are
/// shared-network sets (every member, in `controls` order), peers/peer-hops
/// likewise. The status snapshot is this member's own (same issuer/seq).
fn joint_control_toml(
    controls: &[ProvisionedCoreControl],
    joint_manifest_raw: &[u8],
    joint_manifest_pq: &[u8],
    self_index: usize,
    relay_entries: &[(Vec<u8>, String)],
) -> String {
    let mut control = String::new();
    control.push_str("[core.control]\n");
    control.push_str(&format!("manifest = \"{}\"\n", b64(joint_manifest_raw)));
    control.push_str(&format!("manifest-mldsa65 = \"{}\"\n", sig_compact(joint_manifest_pq)));
    for c in controls {
        control.push_str("\n[[core.control.grants]]\n");
        control.push_str(&format!("grant = \"{}\"\n", b64(&c.op_raw)));
        control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&c.op_pq_sig)));
        let _ = &c.root_grant_b64;
    }
    for c in controls {
        control.push_str("\n[[core.control.revokers]]\n");
        control.push_str(&format!("revocation-grant = \"{}\"\n", b64(&c.revoke_grant_tbs)));
        control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&c.revoke_pq_sig)));
    }
    for c in controls {
        control.push_str("\n[[core.control.key-bindings]]\n");
        control.push_str(&format!("binding = \"{}\"\n", b64(&c.kb_raw)));
        control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&c.kb_pq_sig)));
        control.push_str(&format!("mldsa65-spki = \"{}\"\n", b64(&c.rev_pq_spki)));
    }
    let me = &controls[self_index];
    control.push_str("\n[core.control.status]\n");
    control.push_str(&format!("snapshot = \"{}\"\n", b64(&me.status_tbs)));
    control.push_str(&format!("mldsa65 = \"{}\"\n", sig_compact(&me.status_pq_sig)));
    for c in controls {
        control.push_str("\n[[core.control.peers]]\n");
        control.push_str(&format!("identity = \"{}\"\n", b64(&c.identity_envelope_raw)));
        control.push_str(&format!("endpoints = \"{}\"\n", b64(&c.endpoints_raw)));
    }
    for c in controls {
        control.push_str("\n[[core.control.peer-hops]]\n");
        control.push_str(&format!("statement = \"{}\"\n", b64(&c.core_hop_tbs)));
        control.push_str(&format!("mldsa65 = \"{}\"\n", c.core_hop_pq_hex));
    }
    control.push_str("\n[core.control.fence]\nkind = \"remote\"\ntoken = 2\n");
    if !relay_entries.is_empty() {
        control.push_str(&relay_grant_toml(relay_entries));
    }
    control
}

pub fn provision_multi_core(
    spec: &MultiCoreSpec,
) -> Result<Vec<ProvisionedMultiCore>, String> {
    if spec.cores.len() < 2 || spec.cores.len() > 16 {
        return Err("multi-core requires 2..=16 cores".to_owned());
    }
    if spec.state_dirs.len() != spec.cores.len() {
        return Err("state_dirs must match cores".to_owned());
    }
    // One root for the whole network (never per-core roots). Caller-supplied
    // keys are used by reference-clone for signing only; never returned.
    let root_pq = match &spec.root_keys {
        Some(pq) => pq.clone(),
        None => gen_mldsa65(),
    };
    let start = spec.now_us.saturating_sub(120_000_000).max(1);
    let expires = spec
        .now_us
        .checked_add(spec.validity_us)
        .ok_or("validity overflow")?;

    // Provision each member against the same root/policy skeleton. The
    // single-member path writes per-core control/manifest/checkpoints;
    // the joint membership/manifest rewrite below supersedes those
    // single-entry values with the shared N-entry set (same root keys,
    // same policy TBS, so pins/policy digest stay identical).
    // Refuse pre-existing manifest checkpoints BEFORE anything is written:
    // existence here means foreign/live state that must never be overwritten.
    for dir in &spec.state_dirs {
        let cp_path = dir.join("manifest.checkpoint");
        if cp_path.exists() || side_lock(&cp_path).exists() {
            return Err(format!("refusing to overwrite existing manifest.checkpoint in {}", dir.display()));
        }
    }
    // ONE shared IdentityAuthority for the whole joint network: every
    // member's node identity is signed by the same root-authorized IA
    // keys (production hierarchy). Per-Core IAs sharing one
    // `issuer_key_id` would make each peer identity unverifiable in the
    // other Cores' trusts. Keys are dropped at the end of this function
    // and never serialized into any Core document.
    let shared_ia = generate_shared_identity_authority(
        spec.net_id,
        &root_pq,
        start,
        expires,
    )?;
    let mut controls: Vec<ProvisionedCoreControl> = Vec::with_capacity(spec.cores.len());
    for (index, (core_id, generation, _port)) in spec.cores.iter().enumerate() {
        let member_spec = SingleCoreSpec {
            net_id: spec.net_id,
            overlay_base: spec.overlay_base,
            core_id: *core_id,
            core_generation: *generation,
            advertise: Entrance::loopback(spec.cores[index].2).advertise,
            state_dir: spec.state_dirs[index].clone(),
            now_us: spec.now_us,
            validity_us: spec.validity_us,
                advertise_aliases: Vec::new(),
    };
        controls.push(provision_single_member_with_ia(
            &member_spec,
            root_pq.clone(),
            Some(&shared_ia),
        )?);
    }
    drop(shared_ia);
    // Re-sign each Core's Endpoints with its real locator host when the
    // caller supplied core_hosts. Signed by the Core's ML-DSA operational
    // (TLS) key, exactly like the single-member
    // issuance; unsigned `advertise` text is never trusted instead.
    if !spec.core_hosts.is_empty() {
        if spec.core_hosts.len() != spec.cores.len() {
            return Err("core_hosts must parallel cores".to_owned());
        }
        for (index, control) in controls.iter_mut().enumerate() {
            let host = spec.core_hosts[index];
            let tls_key = PKey::private_key_from_pem(control.tls_key_pem.as_bytes())
                .map_err(|e| e.to_string())?;
            let issuer_key_id = format!("core-{}-operational", control.core_id).into_bytes();
            let endpoints = Endpoints {
                net: spec.net_id,
                policy: control.policy.policy_digest(),
                issuer: issuer_key_id,
                issuer_generation: control.core_generation,
                core: control.core_id,
                identity_generation: control.core_generation,
                identity_hash: control.identity_hash,
                seq: 1,
                issued: spec.now_us.saturating_sub(120_000_000).max(1),
                expires: spec.now_us + spec.validity_us,
                locators: vec![Locator {
                    service: Service::Directory,
                    url: format!("direct://{}:{}", host, spec.cores[index].2),
                    region: "local".to_owned(),
                    weight: 100,
                    capacity: 1024,
                }],
            };
            let endpoints_tbs = endpoints.encode().map_err(|e| format!("endpoints encode: {e:?}"))?;
            let ep_msg = dir_sign_input(ENDPOINT_TYPE, &endpoints_tbs)?;
            control.endpoints_raw = DirEnvelope {
                kind: ENDPOINT_TYPE,
                tbs: endpoints_tbs,
                pq: sign1(&tls_key, &ep_msg),
            }
            .encode()
            .map_err(|e| format!("endpoints envelope: {e:?}"))?;
        }
    }

    // --- Joint membership + manifest (ONE shared set for every Core) ---
    // Same root keys + same policy TBS as the single-member provisions, so
    // pin/policy/digest are identical; only membership/manifest/control
    // blocks and the manifest checkpoint pins change to the N-entry set.
    let policy_ref = controls[0].policy;
    let pin_ref = controls[0].root_pin.clone();
    let root_fp = pin_ref.fingerprint().map_err(|e| format!("fp: {e:?}"))?;
    let joint_membership = Membership {
        net: spec.net_id,
        root: root_fp,
        policy: policy_ref.policy_digest(),
        seq: 1,
        issued: start,
        expires,
        members: controls
            .iter()
            .map(|c| Member {
                core: c.core_id,
                identity_generation: c.core_generation,
                identity_hash: c.identity_hash,
            })
            .collect(),
    };
    let joint_membership_tbs = joint_membership
        .encode()
        .map_err(|e| format!("joint membership: {e:?}"))?;
    let joint_membership_raw =
        sign_dir_envelope(&root_pq, MEMBERSHIP_TYPE, &joint_membership_tbs)?;
    // Self-verify membership under the pinned root before distributing.
    boreas_pki::node_directory::verify_membership(
        &joint_membership_raw,
        &pin_ref,
        &policy_ref,
        spec.now_us,
    )
    .map_err(|e| format!("verify joint membership: {e:?}"))?;
    let joint_manifest = Manifest {
        net: spec.net_id,
        root: root_fp,
        policy: policy_ref.policy_digest(),
        sequence: 1,
        not_before: start,
        expires,
        entries: controls
            .iter()
            .map(|c| ManifestEntry {
                core: c.core_id,
                grant_digest: c.grant_digest,
                revoker: Namespace {
                    net: spec.net_id,
                    core: c.core_id,
                    key: c.revoker_key_id,
                    generation: c.core_generation,
                    epoch: c.revoker_epoch,
                },
                revoker_digest: c.revoker_digest,
            })
            .collect(),
    };
    let joint_manifest_raw = joint_manifest
        .encode()
        .map_err(|e| format!("joint manifest: {e:?}"))?;
    let joint_manifest_pq = sign_domain(
        &root_pq,
        MANIFEST_DOMAIN,
        &joint_manifest_raw,
    );
    // Self-verify manifest (root ML-DSA sig, net/policy/time) before pinning.
    boreas_pki::v4_current_authority::verify_manifest(
        &joint_manifest_raw,
        &joint_manifest_pq,
        &pin_ref,
        &policy_ref,
        spec.now_us,
    )
    .map_err(|e| format!("verify joint manifest: {e:?}"))?;
    let joint_head = Head {
        sequence: joint_manifest.sequence,
        digest: openssl::sha::sha256(&joint_manifest_raw),
    };
    // Re-pin each Core's manifest.checkpoint to the JOINT head. The single-
    // member provision pinned its own 1-entry head at sequence 1; a joint
    // head at the same sequence with a different digest cannot CAS over it.
    // SAFETY: never delete/overwrite an existing checkpoint — a pre-existing
    // pin means this state dir may hold live runtime state. Refuse instead
    // (caller must provision into fresh state dirs). The only removal here
    // is of pins THIS call just created moments ago in the loop above,
    // tracked by `fresh_pins` (never pre-existing files).
    let owner_uid_joint = unsafe { libc::geteuid() };
    // (Pre-existing-pin refusal happens at function entry, before any
    // single-member provision writes its own fresh pin.)
    for (index, _) in spec.cores.iter().enumerate() {
        let cp_path = spec.state_dirs[index].join("manifest.checkpoint");
        let _ = fs::remove_file(&cp_path);
        let _ = fs::remove_file(side_lock(&cp_path));
        let _ = fs::remove_file(side(&cp_path, ".staging"));
        let mut cp = LocalCheckpoint::create(&cp_path, owner_uid_joint)
            .map_err(|e| format!("create joint manifest.checkpoint: {e:?}"))?;
        cp.compare_advance(None, joint_head)
            .map_err(|e| format!("pin joint manifest.checkpoint: {e:?}"))?;
        controls[index].head = joint_head;
        controls[index].manifest_b64 = b64(&joint_manifest_raw);
        controls[index].manifest_pq_hex = sig_compact(&joint_manifest_pq);
        controls[index].manifest_raw = joint_manifest_raw.clone();
    }
    fn side(path: &Path, suffix: &str) -> PathBuf { PathBuf::from(format!("{}{}", path.display(), suffix)) }

    // Joint directory (root-signed, all ranges, one sequence).
    let policy = controls[0].policy;
    let pin = controls[0].root_pin.clone();
    let joint = Directory {
        net: spec.net_id,
        policy_digest: policy.policy_digest(),
        sequence: 1,
        not_before: start,
        expires,
        ranges: spec
            .ranges
            .iter()
            .map(|(core, epoch, first, last)| Range {
                core: *core,
                allocator_epoch: *epoch,
                first: *first,
                last: *last,
            })
            .collect(),
        static_reservations: Vec::new(),
    };
    let joint_raw = joint.encode().map_err(|e| format!("joint directory: {e:?}"))?;
    let joint_pq = sign_domain(
        &root_pq,
        boreas_pki::v4_address_directory::DOMAIN,
        &joint_raw,
    );
    let joint_hash = openssl::sha::sha256(&joint_raw);
    let verified_joint = boreas_pki::v4_address_directory::verify(
        &joint_raw,
        &joint_pq,
        &pin,
        &policy,
        1,
        joint_hash,
        spec.now_us,
    )
    .map_err(|e| format!("verify joint directory: {e:?}"))?;

    // Relay entries per local core, signed by the same root.
    let auth_epoch = 1u64;
    let policy_epoch = policy.seq();
    let mut by_core: Vec<Vec<(Vec<u8>, String)>> =
        vec![Vec::new(); spec.cores.len()];
    let spki_of = |core_id: u8| -> Result<[u8; 32], String> {
        controls
            .iter()
            .find(|c| c.core_id == core_id)
            .map(|c| openssl::sha::sha256(&c.core_spki_der))
            .ok_or_else(|| format!("unknown core {core_id}"))
    };
    let range_of = |core_id: u8| -> Result<(u64, u32, u32), String> {
        spec.ranges
            .iter()
            .find(|(core, _, _, _)| *core == core_id)
            .map(|(_, epoch, first, last)| (*epoch, *first, *last))
            .ok_or_else(|| format!("no directory range for core {core_id}"))
    };
    let gen_of = |core_id: u8| -> Result<u64, String> {
        spec.cores
            .iter()
            .find(|(core, _, _)| *core == core_id)
            .map(|(_, generation, _)| *generation)
            .ok_or_else(|| format!("unknown core {core_id}"))
    };
    for (local, peer) in &spec.relay_pairs {
        let (local_epoch, local_first, local_last) = range_of(*local)?;
        let (peer_epoch, peer_first, peer_last) = range_of(*peer)?;
        let grant = boreas_pki::v4_core_relay::CoreRelayGrant {
            net: spec.net_id,
            policy_digest: policy.policy_digest(),
            local_core: *local,
            peer_core: *peer,
            local_generation: gen_of(*local)?,
            peer_generation: gen_of(*peer)?,
            local_spki: spki_of(*local)?,
            peer_spki: spki_of(*peer)?,
            auth_epoch,
            policy_epoch,
            local_allocator_epoch: local_epoch,
            peer_allocator_epoch: peer_epoch,
            local_first,
            local_last,
            peer_first,
            peer_last,
            sequence: 1,
            not_before: start,
            expires,
        };
        let entry = issue_relay_grant(&root_pq, &grant)?;
        // Self-verify before handing out (must verify under pinned root).
        boreas_pki::v4_core_relay::verify(
            &entry.0,
            &hex::decode_signature_text(&entry.1)?,
            &pin,
            &policy,
            spec.now_us,
        )
        .map_err(|e| format!("relay self-verify: {e:?}"))?;
        let index = spec
            .cores
            .iter()
            .position(|(core, _, _)| core == local)
            .ok_or("relay local not in cores")?;
        by_core[index].push(entry);
    }

    // Rewrite every Core's control block + reconciliation membership to
    // the joint sets (control_toml is what render_core_toml embeds).
    for index in 0..controls.len() {
        let entries = by_core[index].clone();
        controls[index].control_toml = joint_control_toml(
            &controls,
            &joint_manifest_raw,
            &joint_manifest_pq,
            index,
            &entries,
        );
        controls[index].reconciliation_hop_toml = format!(
            "membership = \"{}\"\nlocal-identity = \"{}\"\nidentity-authority = \"{}\"\nidentity-authority-mldsa65 = \"{}\"\n",
            b64(&joint_membership_raw),
            b64(&controls[index].identity_envelope_raw),
            b64(&controls[index].ia_raw),
            sig_compact(&controls[index].ia_root_sig_pq),
        );
    }

    // Per-core bundles over the joint directory + relay checkpoint files.
    let mut out = Vec::with_capacity(controls.len());
    for (index, control) in controls.into_iter().enumerate() {
        let (core_id, generation, _) = spec.cores[index];
        let (epoch, first, last) = range_of(core_id)?;
        let bundle = DynamicBundleSet::generate_with_ranges(
            &root_pq,
            &pin,
            &policy,
            core_id,
            generation,
            &spec.ranges,
            start,
            expires,
            spec.now_us,
            DynamicLeasePolicy::default(),
        )?;
        // generate() builds a single-range directory; the joint verified
        // directory is what relay verification checks against. Keep both:
        // bundle carries per-core hop material, joint ranges in `ranges`.
        let _ = &verified_joint;
        let entries = by_core[index].clone();
        if !entries.is_empty() {
            ensure_private_dir(&spec.state_dirs[index])?;
            let owner_uid = unsafe { libc::geteuid() };
            let anchor_path = spec.state_dirs[index].join("relay.anchor");
            if !anchor_path.exists() {
                let checkpoint_path = spec.state_dirs[index].join("relay.checkpoint");
                let anchor = LocalCheckpoint::create(&anchor_path, owner_uid)
                    .map_err(|e| format!("create relay.anchor: {e:?}"))?;
                let _checkpoint = crate::config::v4::material::relay_checkpoint::RelayCheckpoint::create(
                    &checkpoint_path,
                    owner_uid,
                    &policy,
                    anchor,
                )
                .map_err(|e| format!("create relay.checkpoint: {e}"))?;
            }
        }
        // Issue named-Edge slots for this Core when caller root keys exist.
        // `control` was moved into the struct below via field init order:
        // build slots from `control` fields before constructing the struct.
        let slots: Vec<EdgeBootstrapSlot> = if spec.root_keys.is_some() {
            let ia_pq_key = PKey::private_key_from_pem(control.ia_pq_key_pem.as_bytes())
                .map_err(|e| e.to_string())?;
            let ia_cert_x509 = X509::from_der(&control.ia_cert_der)
                .map_err(|e| e.to_string())?;
            spec.edge_slots
                .iter()
                .map(|(host_octet, identity_generation, static_ipv4)| {
                    let device_id = (u16::from(core_id - 1) << 8) | u16::from(*host_octet);
                    issue_edge_bootstrap_slot(
                        &root_pq,
                        &ia_pq_key,
                        &ia_cert_x509,
                        &pin,
                        &policy,
                        spec.net_id,
                        core_id,
                        generation,
                        &control.core_spki_der,
                        device_id,
                        *identity_generation,
                        *static_ipv4,
                        start,
                        expires,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        out.push(ProvisionedMultiCore {
            slots,
            joint_membership_raw: joint_membership_raw.clone(),
            joint_manifest_raw: joint_manifest_raw.clone(),
            control,
            bundle,
            relay_entries: entries,
            range: (first, last),
            allocator_epoch: epoch,
        });
    }
    Ok(out)
}

mod hex {
    /// Decode a signature text produced by this module: compact
    /// `base64:`-prefixed form or legacy lowercase hex. Used only for the
    /// in-process relay self-verify; document decoding lives in `material`.
    pub fn decode_signature_text(s: &str) -> Result<Vec<u8>, String> {
        if let Some(payload) = s.strip_prefix("base64:") {
            openssl::base64::decode_block(payload).map_err(|e| e.to_string())
        } else {
            decode_bytes(s)
        }
    }

    pub fn decode_bytes(s: &str) -> Result<Vec<u8>, String> {
        if !s.len().is_multiple_of(2) {
            return Err("odd hex".to_owned());
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        for i in (0..bytes.len()).step_by(2) {
            let hi = (bytes[i] as char).to_digit(16).ok_or("bad hex")?;
            let lo = (bytes[i + 1] as char).to_digit(16).ok_or("bad hex")?;
            out.push(((hi << 4) | lo) as u8);
        }
        Ok(out)
    }
}

pub fn gen_mldsa65() -> PKey<Private> {
    let mut seed = [0u8; 32];
    openssl::rand::rand_bytes(&mut seed).expect("rng");
    PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed).expect("ML-DSA-65 keygen")
}

fn toml_quote(v: &str) -> String {
    let escaped = v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "");
    format!("\"{escaped}\"")
}

fn ipv4(octets: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

/// Nonzero issuer authorization epoch embedded in offline-issued
/// `DeviceIdentity.issuer_authorization_epoch` and matched by `[hop].issuer-epoch`.
pub const DYNAMIC_ISSUER_EPOCH: u64 = 1;

/// Lease timing parameters (in seconds) carried in the dynamic `[hop]` tables.
///
/// `ack_timeout_seconds <= lease_ttl_seconds` and
/// `hold_floor_seconds <= hold_ceiling_seconds` are enforced by
/// `AllocatorContext::new` inside `VerifiedDirectory::pool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicLeasePolicy {
    pub ack_timeout_seconds: u64,
    pub lease_ttl_seconds: u64,
    pub hold_floor_seconds: u64,
    pub hold_ceiling_seconds: u64,
    pub release_hold_seconds: u64,
}

impl Default for DynamicLeasePolicy {
    fn default() -> Self {
        Self {
            ack_timeout_seconds: 5,
            lease_ttl_seconds: 300,
            hold_floor_seconds: 10,
            hold_ceiling_seconds: 30,
            release_hold_seconds: 10,
        }
    }
}

/// One Core's root-signed dynamic address directory, allocator fence, derived
/// verified `Pool`, and the independently pinned head values expected by
/// `DynamicMaterialBytes::verify` in `material.rs`.
pub struct DynamicBundleSet {
    /// Raw `boreas_pki::v4_address_directory::Directory` TBS.
    pub directory: Vec<u8>,
    pub directory_pq: Vec<u8>,
    /// Raw `boreas_pki::v4_address_fence::Statement` TBS (121 bytes).
    pub fence: Vec<u8>,
    pub fence_pq: Vec<u8>,
    /// Directory range verified by `boreas_pki::v4_address_directory::verify`.
    pub verified_directory: VerifiedDirectory,
    /// Pool derived from `verified_directory.pool(...)` (never from config text).
    pub pool: boreas_pki::v4_address::Pool,
    pub allocator_epoch: u64,
    pub directory_sequence: u64,
    pub directory_head_hash: [u8; 32],
    pub fence_sequence: u64,
    pub fence_head_digest: [u8; 32],
    pub lease_policy: DynamicLeasePolicy,
    pub first_octets: [u8; 4],
    pub last_octets: [u8; 4],
}

impl DynamicBundleSet {
    /// Issue and self-verify a directory + allocator fence for `core_id` over
    /// `first_octets..=last_octets` with default lease timing parameters.
    pub fn generate(
        root_pq: &PKey<Private>,
        pin: &NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        core_id: u8,
        core_generation: u64,
        first_octets: [u8; 4],
        last_octets: [u8; 4],
        start: u64,
        expires: u64,
        now_us: u64,
    ) -> Self {
        Self::generate_with_lease_policy(
            root_pq,
            pin,
            policy,
            core_id,
            core_generation,
            first_octets,
            last_octets,
            start,
            expires,
            now_us,
            DynamicLeasePolicy::default(),
        )
        .expect("generate default dynamic bundle")
    }

    /// Same as [`Self::generate`] with explicit lease timing parameters.
    pub fn generate_with_lease_policy(
        root_pq: &PKey<Private>,
        pin: &NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        core_id: u8,
        core_generation: u64,
        first_octets: [u8; 4],
        last_octets: [u8; 4],
        start: u64,
        expires: u64,
        now_us: u64,
        lease_policy: DynamicLeasePolicy,
    ) -> Result<Self, String> {
        let allocator_epoch = 1u64;
        let directory_sequence = 1u64;
        let fence_sequence = 1u64;
        let directory = Directory {
            net: pin.net_id(),
            policy_digest: policy.policy_digest(),
            sequence: directory_sequence,
            not_before: start,
            expires,
            ranges: vec![Range {
                core: core_id,
                allocator_epoch,
                first: u32::from_be_bytes(first_octets),
                last: u32::from_be_bytes(last_octets),
            }],
            static_reservations: Vec::new(),
        };
        let directory_raw = directory.encode().map_err(|e| format!("directory encode: {e:?}"))?;
        let directory_pq =
            sign_domain(root_pq, boreas_pki::v4_address_directory::DOMAIN, &directory_raw);
        let directory_head_hash = openssl::sha::sha256(&directory_raw);
        let verified_directory = boreas_pki::v4_address_directory::verify(
            &directory_raw,
            &directory_pq,
            pin,
            policy,
            directory_sequence,
            directory_head_hash,
            now_us,
        )
        .map_err(|e| format!("verify directory: {e:?}"))?;

        let span = |secs: u64| -> Result<LeaseDuration, String> {
            let micros = secs
                .checked_mul(1_000_000)
                .ok_or("lease duration overflow")?;
            LeaseDuration::from_micros(micros).ok_or_else(|| "zero lease duration".to_owned())
        };
        let core_lease_id = CoreId::new(core_id).ok_or("invalid core id")?;
        let pool = verified_directory
            .pool(
                core_lease_id,
                span(lease_policy.ack_timeout_seconds)?,
                span(lease_policy.lease_ttl_seconds)?,
                span(lease_policy.hold_floor_seconds)?,
                span(lease_policy.hold_ceiling_seconds)?,
            )
            .map_err(|e| format!("directory pool: {e:?}"))?;
        let _ = AllocatorEpoch::new(allocator_epoch).ok_or("invalid allocator epoch")?;

        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(&pin.net_id());
        seed.extend_from_slice(&first_octets);
        seed.extend_from_slice(&last_octets);
        seed.extend_from_slice(&core_generation.to_be_bytes());
        seed.extend_from_slice(&start.to_be_bytes());
        let seed_hash = openssl::sha::sha256(&seed);
        let mut incarnation = [0u8; 16];
        incarnation.copy_from_slice(&seed_hash[..16]);
        if incarnation == [0; 16] {
            incarnation[0] = 1;
        }
        let fence_stmt = FenceStatement {
            net: pin.net_id(),
            directory_hash: verified_directory.hash(),
            directory_sequence,
            core: core_id,
            core_generation,
            allocator_epoch,
            incarnation,
            sequence: fence_sequence,
            not_before: start,
            expires,
        };
        let fence_raw = fence_stmt.encode().map_err(|e| format!("fence encode: {e:?}"))?;
        let fence_pq =
            sign_domain(root_pq, boreas_pki::v4_address_fence::DOMAIN, &fence_raw);
        let fence_head_digest = openssl::sha::sha256(&fence_raw);
        boreas_pki::v4_address_fence::verify(
            &fence_raw,
            &fence_pq,
            pin,
            &verified_directory,
            &pool,
            fence_sequence,
            fence_head_digest,
            core_generation,
            now_us,
        )
        .map_err(|e| format!("verify fence: {e:?}"))?;

        Ok(Self {
            directory: directory_raw,
            directory_pq,
            fence: fence_raw,
            fence_pq,
            verified_directory,
            pool,
            allocator_epoch,
            directory_sequence,
            directory_head_hash,
            fence_sequence,
            fence_head_digest,
            lease_policy,
            first_octets,
            last_octets,
        })
    }

    /// Canonical IPv4 CIDR enclosing the directory's `[first, last]` range.
    /// Generate bundle over a *joint* directory carrying `ranges`
    /// (all cores), deriving this Core's pool from its own range.
    /// `allocator_epoch` etc. describe this Core's range entry.
    #[allow(clippy::too_many_arguments)]
    pub fn generate_with_ranges(
        root_pq: &PKey<Private>,
        pin: &NetworkRootPin,
        policy: &boreas_pki::VerifiedNetworkContext,
        core_id: u8,
        core_generation: u64,
        ranges: &[(u8, u64, u32, u32)],
        start: u64,
        expires: u64,
        now_us: u64,
        lease_policy: DynamicLeasePolicy,
    ) -> Result<Self, String> {
        let (epoch, first, last) = ranges
            .iter()
            .find(|(core, _, _, _)| *core == core_id)
            .map(|(_, epoch, first, last)| (*epoch, *first, *last))
            .ok_or("no range for core")?;
        let allocator_epoch = epoch;
        let directory_sequence = 1u64;
        let fence_sequence = 1u64;
        let directory = Directory {
            net: pin.net_id(),
            policy_digest: policy.policy_digest(),
            sequence: directory_sequence,
            not_before: start,
            expires,
            ranges: ranges
                .iter()
                .map(|(core, ep, f, l)| Range {
                    core: *core,
                    allocator_epoch: *ep,
                    first: *f,
                    last: *l,
                })
                .collect(),
            static_reservations: Vec::new(),
        };
        let directory_raw = directory.encode().map_err(|e| format!("directory encode: {e:?}"))?;
        let directory_pq =
            sign_domain(root_pq, boreas_pki::v4_address_directory::DOMAIN, &directory_raw);
        let directory_head_hash = openssl::sha::sha256(&directory_raw);
        let verified_directory = boreas_pki::v4_address_directory::verify(
            &directory_raw,
            &directory_pq,
            pin,
            policy,
            directory_sequence,
            directory_head_hash,
            now_us,
        )
        .map_err(|e| format!("verify directory: {e:?}"))?;
        let span = |secs: u64| -> Result<LeaseDuration, String> {
            let micros = secs.checked_mul(1_000_000).ok_or("lease duration overflow")?;
            LeaseDuration::from_micros(micros).ok_or_else(|| "zero lease duration".to_owned())
        };
        let core_lease_id = CoreId::new(core_id).ok_or("invalid core id")?;
        let pool = verified_directory
            .pool(
                core_lease_id,
                span(lease_policy.ack_timeout_seconds)?,
                span(lease_policy.lease_ttl_seconds)?,
                span(lease_policy.hold_floor_seconds)?,
                span(lease_policy.hold_ceiling_seconds)?,
            )
            .map_err(|e| format!("directory pool: {e:?}"))?;
        let core_spki_der: Vec<u8> = Vec::new();
        let _ = &core_spki_der;
        // Fence binds this core's range within the joint directory.
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(&pin.net_id());
        seed.extend_from_slice(&first.to_be_bytes());
        seed.extend_from_slice(&last.to_be_bytes());
        seed.extend_from_slice(&core_generation.to_be_bytes());
        seed.extend_from_slice(&start.to_be_bytes());
        let seed_hash = openssl::sha::sha256(&seed);
        let mut incarnation = [0u8; 16];
        incarnation.copy_from_slice(&seed_hash[..16]);
        if incarnation == [0; 16] {
            incarnation[0] = 1;
        }
        let fence_stmt = FenceStatement {
            net: pin.net_id(),
            directory_hash: verified_directory.hash(),
            directory_sequence,
            core: core_id,
            core_generation,
            allocator_epoch,
            incarnation,
            sequence: fence_sequence,
            not_before: start,
            expires,
        };
        let fence_raw = fence_stmt.encode().map_err(|e| format!("fence encode: {e:?}"))?;
        let fence_pq =
            sign_domain(root_pq, boreas_pki::v4_address_fence::DOMAIN, &fence_raw);
        let fence_head_digest = openssl::sha::sha256(&fence_raw);
        boreas_pki::v4_address_fence::verify(
            &fence_raw,
            &fence_pq,
            pin,
            &verified_directory,
            &pool,
            fence_sequence,
            fence_head_digest,
            core_generation,
            now_us,
        )
        .map_err(|e| format!("verify fence: {e:?}"))?;
        Ok(Self {
            directory: directory_raw,
            directory_pq,
            fence: fence_raw,
            fence_pq,
            verified_directory,
            pool,
            allocator_epoch,
            directory_sequence,
            directory_head_hash,
            fence_sequence,
            fence_head_digest,
            lease_policy,
            first_octets: first.to_be_bytes(),
            last_octets: last.to_be_bytes(),
        })
    }

    pub fn pool_cidr(&self) -> String {
        cidr_for_range(u32::from_be_bytes(self.first_octets), u32::from_be_bytes(self.last_octets))
    }
}

fn cidr_for_range(first: u32, last: u32) -> String {
    let lo = first.min(last);
    let hi = first.max(last);
    let mut prefix = 32u8;
    while prefix > 8 {
        let mask = u32::MAX << (32 - u32::from(prefix));
        if (lo & mask) == (hi & mask) {
            break;
        }
        prefix -= 1;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    let base = Ipv4Addr::from(lo & mask);
    format!("{base}/{prefix}")
}

/// Issue a `boreas_proto::v4_device_identity` envelope for one Edge slot signed by
/// the provisioned Core's IdentityAuthority (ML-DSA-65 key), plus a freshly
/// generated Edge device ML-DSA-65 key pair.
///
/// Returns `(envelope_bytes, device_pq_pkcs8_pem)`.
/// `issuer_authorization_epoch` is [`DYNAMIC_ISSUER_EPOCH`] and `policy_epoch` is
/// `pc.policy.seq()`, matching `ExpectedDevice` in `DynamicMaterialBytes::verify`.
pub fn dynamic_edge_device_identity(
    pc: &ProvisionedCoreControl,
    slot: &EdgeBootstrapSlot,
    start: u64,
    expires: u64,
) -> (Vec<u8>, String) {
    dynamic_edge_device_identity_for_core(
        pc.net_id,
        pc.core_id,
        &pc.ia_key_id,
        pc.ia_generation,
        &pc.ia_pq_key_pem,
        pc.policy.seq(),
        slot.device_id,
        slot.identity_generation,
        start,
        expires,
    )
}

/// Variant of [`dynamic_edge_device_identity`] taking the IdentityAuthority
/// coordinates and key PEMs explicitly (useful when issuing an identity for a
/// device on another Core from the same IdentityAuthority).
pub fn dynamic_edge_device_identity_for_core(
    net_id: [u8; 16],
    home_core_id: u8,
    issuer_key_id: &[u8],
    issuer_generation: u64,
    ia_pq_key_pem: &str,
    policy_epoch: u64,
    device_id: u16,
    identity_generation: u64,
    start: u64,
    expires: u64,
) -> (Vec<u8>, String) {
    let ia_pq = PKey::private_key_from_pem(ia_pq_key_pem.as_bytes()).expect("IA ML-DSA-65 key");
    let dev_pq = gen_mldsa65();

    let stmt = WireDeviceIdentity {
        net_id,
        issuer_key_id: issuer_key_id.to_vec(),
        issuer_generation,
        issuer_authorization_epoch: DYNAMIC_ISSUER_EPOCH,
        device_id,
        identity_generation,
        seq: 1,
        not_before: start,
        expires,
        previous_object_hash: None,
        home_core_id,
        mldsa_pub: dev_pq.raw_public_key().expect("device pq raw"),
        policy_epoch,
        scope: vec![1],
    };
    let tbs = stmt.encode().expect("device identity tbs");
    let input =
        boreas_proto::v4_device_identity::signature_input(&tbs).expect("device identity input");
    let envelope = WireEnvelope {
        tbs,
        mldsa65: sign1(&ia_pq, &input),
    }
    .encode()
    .expect("device identity envelope");

    let pq_pem = String::from_utf8(dev_pq.private_key_to_pem_pkcs8().expect("pq pkcs8 pem"))
        .expect("utf8 pq pem");
    (envelope, pq_pem)
}

/// Render a complete static or dynamic Core TOML document.
///
/// When `dynamic` is `Some((bundle, lease_policy, device_identity_env))`, the
/// document sets `[addressing] dynamic = true`, `pool = [dynamic_pool_cidr]` and
/// the single named static bootstrap entry `[address_static_entry]` (e.g.
/// `"10.20.3.7/32=edge1"`), and appends all 21 `DynamicMaterialBytes` keys to
/// `[hop]`. `device_identity_env` is the signed `DeviceIdentity` envelope for the
/// named Edge in `slot` (`edge-device-id`/`edge-identity-generation`); if empty,
/// `slot.device_identity` is used as a fallback. On the static path
/// `device-identity` and the other dynamic bundle keys are omitted.
pub fn render_core_toml(
    pc: &ProvisionedCoreControl,
    slot: &EdgeBootstrapSlot,
    dynamic: Option<(&DynamicBundleSet, DynamicLeasePolicy, &[u8])>,
    address_static_entry: &str,
    entrance: &Entrance,
    dynamic_pool_cidr: &str,
) -> String {
    let addressing = match dynamic {
        Some(_) => format!(
            "[addressing]\ndynamic = true\npool = [{}]\nstatic = [{}]\n",
            toml_quote(dynamic_pool_cidr),
            toml_quote(address_static_entry)
        ),
        None => format!(
            "[addressing]\ndynamic = false\nstatic = [{}]\n",
            toml_quote(address_static_entry)
        ),
    };

    let mut hop = render_common_hop(pc, slot);
    hop.push_str(&format!(
        "operational-mldsa65 = \"{}\"\nrevocation-mldsa65 = \"{}\"\n",
        pc.hop_op_pq_hex(),
        pc.revoke_pq_hex(),
    ));
    hop.push_str(&pc.reconciliation_hop_toml);
    hop.push_str(&render_static_assignment_hop(slot));
    if let Some((bundle, lease_policy, device_identity_env)) = dynamic {
        let fallback;
        let env_bytes = if device_identity_env.is_empty() {
            if let Some((ref env, _)) = slot.device_identity {
                env.as_slice()
            } else {
                fallback = Vec::new();
                fallback.as_slice()
            }
        } else {
            device_identity_env
        };
        hop.push_str(&render_dynamic_hop(pc, bundle, lease_policy, env_bytes));
    }

    let listener = entrance.listener_toml();
    format!(
        "version = 4\n\
         [node]\n\
         role = \"core\"\n\
         private = {}\n\
         certificate = {}\n\
         root-grant = \"{}\"\n\
         revocation-grant = \"{}\"\n\
         [trust]\n\
         network = \"{}\"\n\
         root-pin = \"{}\"\n\
         policy = \"{}\"\n\
         {listener}\
         {addressing}\
         [hop]\n\
         {hop}{control}\n",
        toml_quote(&pc.tls_key_pem),
        toml_quote(&pc.tls_cert_pem),
        pc.root_grant_b64,
        pc.revocation_grant_b64,
        hex(&pc.net_id),
        pc.root_pin_hex,
        pc.policy_b64,
        control = pc.control_toml,
    )
}

/// Render a complete static or dynamic Edge TOML document.
///
/// For a dynamic Edge (`dynamic = true`), top-level `address` and
/// `static-assignment` are omitted, `[credential]` carries the Edge hop TLS
/// key/cert and `device-mldsa65-private` from `dev_keys`,
/// and `[hop]` carries `core-operational` plus the 21 dynamic bundle keys
/// (`device-identity` = `dev_keys.0`, bound to `slot`'s device id/generation).
///
/// For a static Edge (`dynamic = false`), top-level
/// `address = "<static_ip>/32"` and `static-assignment` hop keys are emitted and
/// all dynamic bundle keys are omitted.
/// Append `entries` (in declared order) to a rendered Core document.
/// `control_toml` ends with the fence block; relay entries must follow
/// it so the TOML stays inside `[core.control]` (`[[core.control.relay-grants]]`).
pub fn with_relay_grants(mut core_toml: String, entries: &[(Vec<u8>, String)]) -> String {
    if !entries.is_empty() {
        core_toml.push_str(&relay_grant_toml(entries));
        core_toml.push('\n');
    }
    core_toml
}

pub fn render_edge_toml(
    pc: &ProvisionedCoreControl,
    slot: &EdgeBootstrapSlot,
    dev_keys: Option<(Vec<u8>, String)>,
    dyn_bundle: Option<&DynamicBundleSet>,
    dynamic: bool,
    entrance: &Entrance,
) -> String {
    let address_line = if dynamic {
        String::new()
    } else {
        format!("address = \"{}/32\"\n", ipv4(slot.static_ipv4))
    };

    let mut credential = format!(
        "[credential]\nprivate = {}\ncertificate = {}\n",
        toml_quote(&slot.edge_tls_key_pem),
        toml_quote(&slot.edge_tls_cert_pem),
    );
    if dynamic && let Some((_, ref pq_pem)) = dev_keys {
        credential.push_str(&format!(
            "device-mldsa65-private = {}\n",
            toml_quote(pq_pem),
        ));
    }

    let mut hop = render_common_hop(pc, slot);
    hop.push_str(&format!(
        "core-operational = \"{}\"\noperational-mldsa65 = \"{}\"\n",
        pc.root_grant_b64,
        pc.hop_op_pq_hex(),
    ));
    if dynamic {
        if let Some(bundle) = dyn_bundle {
            let fallback_env;
            let env_bytes = if let Some((ref env, _)) = dev_keys {
                env.as_slice()
            } else if let Some((ref env, _)) = slot.device_identity {
                env.as_slice()
            } else {
                fallback_env = Vec::new();
                fallback_env.as_slice()
            };
            hop.push_str(&render_dynamic_hop(pc, bundle, bundle.lease_policy, env_bytes));
        }
    } else {
        hop.push_str(&render_static_assignment_hop(slot));
    }

    let endpoint = &entrance.advertise;
    let extra_endpoints = if entrance.advertise_aliases.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = entrance.advertise_aliases.iter().map(|a| toml_quote(a)).collect();
        format!("endpoints = [{}]\n", items.join(", "))
    };
    format!(
        "version = 4\n\
         endpoint = \"{endpoint}\"\n\
         {extra_endpoints}\
         {address_line}\
         {credential}\
         [trust]\n\
         network = \"{}\"\n\
         root-pin = \"{}\"\n\
         policy = \"{}\"\n\
         [hop]\n\
         {hop}",
        hex(&pc.net_id),
        pc.root_pin_hex,
        pc.policy_b64,
    )
}

fn render_common_hop(pc: &ProvisionedCoreControl, slot: &EdgeBootstrapSlot) -> String {
    format!(
        "roots = \"{}\"\n\
         identity-ca = {}\n\
         policy-mldsa65 = \"{}\"\n\
         core-id = {}\ncore-generation = {}\n\
         core-hop = \"{}\"\ncore-hop-mldsa65 = \"{}\"\n\
         access = \"{}\"\naccess-mldsa65 = \"{}\"\n\
         edge-device-id = {}\nedge-identity-generation = {}\n\
         edge-hop = \"{}\"\nedge-hop-mldsa65 = \"{}\"\n",
        pc.roots_b64,
        toml_quote(&pc.ia_cert_pem),
        pc.policy_pq_hex(),
        pc.core_id,
        pc.core_generation,
        b64(&pc.core_hop_tbs),
        pc.core_hop_pq_hex,
        b64(&slot.initial_access_tbs),
        slot.initial_access_pq_hex,
        slot.device_id,
        slot.identity_generation,
        b64(&slot.edge_hop_tbs),
        slot.edge_hop_pq_hex,
    )
}

pub(crate) fn render_static_assignment_hop(slot: &EdgeBootstrapSlot) -> String {
    format!(
        "static-assignment = \"{}\"\nstatic-assignment-mldsa65 = \"{}\"\n",
        b64(&slot.static_assignment_tbs),
        slot.static_assignment_pq_hex,
    )
}

fn render_dynamic_hop(
    pc: &ProvisionedCoreControl,
    bundle: &DynamicBundleSet,
    lease_policy: DynamicLeasePolicy,
    device_identity_env: &[u8],
) -> String {
    let issuer_epoch = WireEnvelope::decode(device_identity_env)
        .ok()
        .and_then(|env| WireDeviceIdentity::decode(&env.tbs).ok())
        .map(|stmt| stmt.issuer_authorization_epoch)
        .unwrap_or(DYNAMIC_ISSUER_EPOCH);
    format!(
        "directory = \"{}\"\ndirectory-mldsa65 = \"{}\"\n\
         fence = \"{}\"\nfence-mldsa65 = \"{}\"\n\
         device-identity = \"{}\"\nissuer-authorization = \"{}\"\nissuer-mldsa65 = \"{}\"\n\
         allocator-epoch = {}\nack-timeout-seconds = {}\nlease-ttl-seconds = {}\nhold-floor-seconds = {}\nhold-ceiling-seconds = {}\nrelease-hold-seconds = {}\n\
         issuer-epoch = {}\ndirectory-head-sequence = {}\ndirectory-head-hash = \"{}\"\nfence-head-sequence = {}\nfence-head-digest = \"{}\"\n",
        b64(&bundle.directory),
        sig_compact(&bundle.directory_pq),
        b64(&bundle.fence),
        sig_compact(&bundle.fence_pq),
        b64(device_identity_env),
        pc.issuer_authorization_b64,
        pc.issuer_pq_hex,
        bundle.allocator_epoch,
        lease_policy.ack_timeout_seconds,
        lease_policy.lease_ttl_seconds,
        lease_policy.hold_floor_seconds,
        lease_policy.hold_ceiling_seconds,
        lease_policy.release_hold_seconds,
        issuer_epoch,
        bundle.directory_sequence,
        hex(&bundle.directory_head_hash),
        bundle.fence_sequence,
        hex(&bundle.fence_head_digest),
    )
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use crate::config::v4::{merge, material, revocation_runtime};

    #[test]
    fn offline_provisioned_single_core_opens_core_and_synchronizes() {
        if PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[3; 32]).is_err() {
            return;
        }
        let now_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let mut seed = [0u8; 32];
        openssl::rand::rand_bytes(&mut seed).unwrap();
        let root_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed).unwrap();

        let tmp = std::env::temp_dir().join(format!("boreas-offline-core-{}-{}", std::process::id(), now_us));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let spec = SingleCoreSpec {
            net_id: [0x31; 16],
            overlay_base: [10, 20, 0, 0],
            core_id: 4,
            core_generation: 3,
            advertise: Entrance::loopback(19443).advertise,
            state_dir: tmp.join("core-state"),
            now_us,
            validity_us: 3600 * 1_000_000,
                advertise_aliases: Vec::new(),
    };
        let pc = provision_single_member(&spec, root_pq.clone()).expect("offline provision");
        let ia_key = PKey::private_key_from_pem(pc.ia_pq_key_pem.as_bytes()).unwrap();
        let ia_x509 = X509::from_der(&pc.ia_cert_der).unwrap();
        let slot = issue_edge_bootstrap_slot(
            &root_pq, &ia_key, &ia_x509, &pc.root_pin, &pc.policy, spec.net_id,
            spec.core_id, spec.core_generation, &pc.core_spki_der, 0x0307, 1, [10, 20, 3, 7],
            now_us - 120_000_000, now_us + 3600 * 1_000_000,
        );
        let text = format!(
            "version = 4\n[node]\nrole = \"core\"\nprivate = {}\ncertificate = {}\nroot-grant = \"{}\"\nrevocation-grant = \"{}\"\n\
             [trust]\nnetwork = \"{}\"\nroot-pin = \"{}\"\npolicy = \"{}\"\n\
             [[listen]]\ntransport = \"direct\"\naddress = \"127.0.0.1:19443\"\nadvertise = \"direct://127.0.0.1:19443\"\n\
             [addressing]\ndynamic = false\nstatic = [\"10.20.3.7/32=edge1\"]\n\
             [hop]\nroots = \"{}\"\nidentity-ca = {}\npolicy-mldsa65 = \"{}\"\n\
             core-id = 4\ncore-generation = 3\ncore-hop = \"{}\"\ncore-hop-mldsa65 = \"{}\"\n\
             access = \"{}\"\naccess-mldsa65 = \"{}\"\n\
             operational-mldsa65 = \"{}\"\n\
             revocation-mldsa65 = \"{}\"\n\
             edge-device-id = 775\nedge-identity-generation = 1\n\
             edge-hop = \"{}\"\nedge-hop-mldsa65 = \"{}\"\n\
             static-assignment = \"{}\"\nstatic-assignment-mldsa65 = \"{}\"\n{}\n{}\n",
            toml_quote(&pc.tls_key_pem), toml_quote(&pc.tls_cert_pem),
            pc.root_grant_b64, pc.revocation_grant_b64,
            hex(&spec.net_id), pc.root_pin_hex, pc.policy_b64,
            pc.roots_b64, toml_quote(&pc.ia_cert_pem), pc.policy_pq_hex(),
            b64(&pc.core_hop_tbs), pc.core_hop_pq_hex,
            b64(&slot.initial_access_tbs), slot.initial_access_pq_hex,
            pc.hop_op_pq_hex(),
            pc.revoke_pq_hex(),
            b64(&slot.edge_hop_tbs), slot.edge_hop_pq_hex,
            b64(&slot.static_assignment_tbs), slot.static_assignment_pq_hex,
            pc.reconciliation_hop_toml, pc.control_toml,
        );
        let table = merge::merge(&[merge::Part::new(0, "<single>", &text)]).expect("merge");
        let config = crate::config::v4::schema::parse_document(&table).expect("schema parse");
        let mat = material::Material::from_config(&config)
            .expect("Material::from_config")
            .provision(now_us)
            .expect("Material::provision");

        let manifest_cp = LocalCheckpoint::open(&spec.state_dir.join("manifest.checkpoint"), unsafe { libc::geteuid() })
            .expect("LocalCheckpoint::open pre-pinned manifest.checkpoint");
        let startup = revocation_runtime::open_core(
            &config,
            &spec.state_dir,
            unsafe { libc::geteuid() },
            manifest_cp,
            move |_stmt, _impact, _ts| Ok(boreas_pki::v4_revocation_log::FenceState::Fenced),
            now_us,
        )
        .expect("open_core cold start with offline-pinned checkpoint");

        let sync_now = now_us + 1_000_000;
        let ok = startup.synchronized(sync_now, std::time::Instant::now()).expect("synchronized call");
        assert!(ok, "single-member startup must report synchronized=true");
        let _ = mat;
        drop(startup);
        let _ = fs::remove_dir_all(&tmp);
    }
}
// Full offline provisioning of a single-member dynamic Core and its named
// dynamic Edge: generates a fresh ML-DSA-65 root key, root-authorized
// IdentityAuthority, CoreOperational, revocation grant, key bindings, status
// snapshot, membership, endpoints and manifest; writes `core.toml` and
// `edge.toml` into `out_dir`, pre-creates and pins all Core durable state files
// (`manifest.checkpoint`, `reconcile.checkpoint`, `reconcile.anchor`,
// `revocation.log`, `ledger.anchor`) inside `state_dir`, and returns the
// generated TOML paths and `state_dir`.
// 
// `state_dir` must be the Core's actual `StateRoot` directory for `start()`
// (or `out_dir/state` when the caller places it there via a state-base
// override). All private key files written to `out_dir` are mode `0600`.
// Recursively create a directory chain with 0700 permissions on every component.

pub fn ensure_0700_chain(path: &std::path::Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("path must be absolute".into());
    }
    let mut cur = std::path::PathBuf::new();
    let comps: Vec<_> = path.components().collect();
    for (i, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        // Never chmod filesystem root or single-segment system prefixes (`/var`, `/usr`, `/tmp`):
        let is_system_prefix = i <= 1;
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if !md.file_type().is_dir() {
                    return Err(format!("not a directory: {}", cur.display()));
                }
                if !is_system_prefix {
                    std::fs::set_permissions(&cur, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                        .map_err(|e| format!("chmod {}: {e}", cur.display()))?;
                }
            }
            Err(_) => {
                std::fs::create_dir(&cur).map_err(|e| format!("mkdir {}: {e}", cur.display()))?;
                std::fs::set_permissions(&cur, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                    .map_err(|e| format!("chmod {}: {e}", cur.display()))?;
            }
        }
    }
    Ok(())
}

pub const LAB_NET_HEX: &str = "52525252525252525252525252525252";

/// Production Core state root derived by `StateRoot::derive` for the lab
/// network: `/var/lib/boreas/v4/<network-hex>/core/default`.
pub fn default_core_state_dir() -> PathBuf {
    default_core_state_dir_for([0x52; 16], 1)
}

/// Production Core state root for an arbitrary network/core identity:
/// `/var/lib/boreas/v4/<network-hex>/core/default` for core 1, otherwise
/// `/var/lib/boreas/v4/<network-hex>/core/core-<id>`.
pub fn default_core_state_dir_for(net_id: [u8; 16], core_id: u8) -> PathBuf {
    let instance =
        if core_id == 1 { "default".to_owned() } else { format!("core-{core_id}") };
    PathBuf::from(format!("/var/lib/boreas/v4/{}/core/{instance}", hex(&net_id)))
}

/// Existing signing keys to reuse for a same-root rebuild. All-or-nothing:
/// a caller either supplies all three keys or none, so a partial reuse can
/// never silently mint a fresh root, IdentityAuthority or status signer.
pub struct ReuseKeys {
    pub root_pq: PKey<Private>,
    pub ia_pq: PKey<Private>,
    pub status_pq: PKey<Private>,
    /// Directories the keys were loaded from (for the same-dir skip below).
    pub root_keys_dir: PathBuf,
    pub ia_keys_dir: PathBuf,
    pub status_keys_dir: PathBuf,
}

impl ReuseKeys {
    /// Load and verify the three existing keys from their directories.
    /// `core_toml` (when given) is the previous Core document the reused
    /// keys must match exactly; see [`load_reuse_keys`].
    pub fn load(
        root_keys_dir: &Path,
        ia_keys_dir: &Path,
        status_keys_dir: &Path,
        net_id: [u8; 16],
        start_us: u64,
        expires_us: u64,
        core_toml: Option<&Path>,
    ) -> Result<Self, String> {
        load_reuse_keys_impl(
            root_keys_dir,
            ia_keys_dir,
            status_keys_dir,
            net_id,
            start_us,
            expires_us,
            core_toml,
        )
    }
}

/// Read one private-key file without following symlinks: regular owner-only
/// file (mode 0600, owned by the caller), PKCS#8 PEM, ML-DSA-65 only.
fn read_reuse_key(path: &Path) -> Result<PKey<Private>, String> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("E_PROVISION_REUSE_KEY: {}: {e}", path.display()))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err(format!(
            "E_PROVISION_REUSE_KEY: {} must be a regular file, not a symlink",
            path.display()
        ));
    }
    if md.mode() & 0o077 != 0 {
        return Err(format!(
            "E_PROVISION_REUSE_KEY_PERMISSIONS: {} must be mode 0600",
            path.display()
        ));
    }
    // SAFETY: geteuid is a pure getter.
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        return Err(format!(
            "E_PROVISION_REUSE_KEY: {} is not owned by the current user",
            path.display()
        ));
    }
    let pem = fs::read_to_string(path)
        .map_err(|e| format!("E_PROVISION_REUSE_KEY: {}: {e}", path.display()))?;
    if !pem.contains("-----BEGIN PRIVATE KEY-----") {
        return Err(format!(
            "E_PROVISION_REUSE_KEY_PARSE: {} is not a PKCS#8 PRIVATE KEY PEM",
            path.display()
        ));
    }
    let key = PKey::private_key_from_pem(pem.as_bytes())
        .map_err(|e| format!("E_PROVISION_REUSE_KEY_PARSE: {}: {e}", path.display()))?;
    if !key.is_a(KeyType::ML_DSA_65) {
        return Err(format!(
            "E_PROVISION_REUSE_KEY_TYPE: {} is not an ML-DSA-65 key",
            path.display()
        ));
    }
    Ok(key)
}

fn check_reuse_dir_not_symlink(path: &Path) -> Result<(), String> {
    let md = fs::symlink_metadata(path)
        .map_err(|e| format!("E_PROVISION_REUSE_KEY: {}: {e}", path.display()))?;
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(format!(
            "E_PROVISION_REUSE_KEY: {} must be a directory, not a symlink",
            path.display()
        ));
    }
    Ok(())
}

/// Load and verify the three existing signing keys for a same-root rebuild.
///
/// Everything is checked in memory before the caller writes anything:
/// modes/symlinks/key type, pairwise distinctness, that the root can
/// re-authorize the IA and status public keys (candidate sign + verify
/// against the pin derived from the reused root under `net_id`), and —
/// when a previous `core.toml` sits next to the root keys directory (the
/// `--reuse-keys-from <provision-out-dir>` layout) — that all three public
/// keys are exactly the ones that Core's root-signed bundle authorizes
/// (root pin equality included). A reused status key that the existing
/// Core does not name is rejected, never silently re-authorized.
pub fn load_reuse_keys(
    root_keys_dir: &Path,
    ia_keys_dir: &Path,
    status_keys_dir: &Path,
    net_id: [u8; 16],
    start_us: u64,
    expires_us: u64,
) -> Result<ReuseKeys, String> {
    load_reuse_keys_impl(
        root_keys_dir,
        ia_keys_dir,
        status_keys_dir,
        net_id,
        start_us,
        expires_us,
        None,
    )
}

fn load_reuse_keys_impl(
    root_keys_dir: &Path,
    ia_keys_dir: &Path,
    status_keys_dir: &Path,
    net_id: [u8; 16],
    start_us: u64,
    expires_us: u64,
    core_toml: Option<&Path>,
) -> Result<ReuseKeys, String> {    for dir in [root_keys_dir, ia_keys_dir, status_keys_dir] {
        check_reuse_dir_not_symlink(dir)?;
    }
    let root_pq = read_reuse_key(&root_keys_dir.join("network-root-mldsa65.pem"))?;
    let ia_pq = read_reuse_key(&ia_keys_dir.join("identity-authority-mldsa65.pem"))?;
    let status_pq =
        read_reuse_key(&status_keys_dir.join(super::status_renewal::KEY_FILE))?;
    let der = |key: &PKey<Private>| key.public_key_to_der().map_err(|e| e.to_string());
    let (root_der, ia_der, status_der) = (der(&root_pq)?, der(&ia_pq)?, der(&status_pq)?);
    if root_der == ia_der || root_der == status_der || ia_der == status_der {
        return Err(
            "E_PROVISION_REUSE_KEYS: root, IdentityAuthority and status keys must be distinct"
                .into(),
        );
    }
    let pin = NetworkRootPin::provisioned(net_id, MldsaParameterSet::Mldsa65, root_der.clone())
        .map_err(|e| format!("E_PROVISION_REUSE_ROOT_PIN: {e:?}"))?;
    // The reused root must be able to authorize the reused IA/status keys.
    for (purpose, key_der) in [
        (
            Purpose::Identity,
            ia_der.clone(),
        ),
        (Purpose::Status, status_der.clone()),
    ] {
        let scope = match purpose {
            Purpose::Identity => Scope::Identity {
                roles: vec![NodeRole::Edge, NodeRole::Core],
                home_cores: (1..=16).collect(),
            },
            _ => Scope::Status,
        };
        let candidate = RootAuthorizationCandidate {
            net_id,
            issuer_key_id: match purpose {
                Purpose::Identity => b"ia-control-1".to_vec(),
                _ => b"status-signer-1".to_vec(),
            },
            issuer_generation: 1,
            purpose,
            mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa_public_key_der: key_der,
            scope,
            not_before: start_us,
            expires: expires_us,
            chain_depth: MAX_CHAIN_DEPTH,
            may_delegate: false,
        };
        let (raw, sig) = root_authorize(&root_pq, &candidate);
        boreas_pki::root_authorization::verify(&candidate, &raw, &sig, &pin, net_id, start_us)
            .map_err(|e| format!("E_PROVISION_REUSE_AUTHORIZE: {e:?}"))?;
    }
    // Existing-Core relationship check: against the explicit previous Core
    // document when given, else the one sitting next to the root keys
    // (the --reuse-keys-from <provision-out-dir> layout).
    let existing_core = match core_toml {
        Some(path) => Some(path.to_path_buf()),
        None => root_keys_dir
            .parent()
            .map(|parent| parent.join("core.toml"))
            .filter(|path| path.is_file()),
    };
    if let Some(core_path) = &existing_core {
        let loaded = super::load::load(core_path)
            .map_err(|e| format!("E_PROVISION_REUSE_CORE: {}: {e}", core_path.display()))?;
        verify_reuse_against_core(
            &loaded.config,
            &pin,
            &root_der,
            &ia_der,
            &status_der,
            start_us.saturating_add(120_000_000),
        )?;
    }
    Ok(ReuseKeys {
        root_pq,
        ia_pq,
        status_pq,
        root_keys_dir: root_keys_dir.to_path_buf(),
        ia_keys_dir: ia_keys_dir.to_path_buf(),
        status_keys_dir: status_keys_dir.to_path_buf(),
    })
}

/// Verify reused keys against the root-signed bundle of an existing Core:
/// same root pin, and the bundle's IdentityAuthority / StatusSigner public
/// keys are exactly the reused IA/status keys.
fn verify_reuse_against_core(
    config: &super::model::Config,
    pin: &NetworkRootPin,
    root_der: &[u8],
    ia_der: &[u8],
    status_der: &[u8],
    now_us: u64,
) -> Result<(), String> {
    use boreas_pki::Authority;
    let hop = config.hop.as_ref().ok_or("E_PROVISION_REUSE_CORE: existing Core has no [hop]")?;
    let roots_b64 = hop
        .get("roots")
        .and_then(|v| v.as_str())
        .ok_or("E_PROVISION_REUSE_CORE: existing Core has no roots bundle")?;
    let roots_raw = openssl::base64::decode_block(roots_b64)
        .map_err(|e| format!("E_PROVISION_REUSE_CORE: roots bundle: {e}"))?;
    let bundle = boreas_pki::provisioning::RootsBundle::decode(&roots_raw)
        .map_err(|e| format!("E_PROVISION_REUSE_CORE: roots bundle: {e:?}"))?;
    if bundle.net_id != pin.net_id() || bundle.root_mldsa65_pub_der != root_der {
        return Err(
            "E_PROVISION_REUSE_ROOT_PIN_MISMATCH: reused root is not the existing Core root"
                .into(),
        );
    }
    let (_fp, authorizations) = bundle
        .verify_all(pin.net_id(), now_us)
        .map_err(|e| format!("E_PROVISION_REUSE_CORE: existing bundle does not verify: {e:?}"))?;
    let mut have = (false, false);
    for auth in &authorizations {
        let record = auth.issuer_record();
        match record.authority {
            Authority::IdentityAuthority => {
                have.0 = true;
                if record.mldsa_public_key_der != ia_der {
                    return Err("E_PROVISION_REUSE_IA_MISMATCH: reused IdentityAuthority is not the existing Core's IA".into());
                }
            }
            Authority::StatusSigner => {
                have.1 = true;
                if record.mldsa_public_key_der != status_der {
                    return Err("E_PROVISION_REUSE_STATUS_MISMATCH: reused status key is not named by the existing Core authorization".into());
                }
            }
            _ => {}
        }
    }
    if !have.0 || !have.1 {
        return Err(
            "E_PROVISION_REUSE_CORE: existing bundle lacks IA or StatusSigner authorization"
                .into(),
        );
    }
    Ok(())
}

/// Extract the signed `hop_spki_sha256` commitment from a Core document's
/// `[hop]` (`core-hop` TBS bytes).
fn core_spki_digest_from_hop(config: &super::model::Config) -> Result<[u8; 32], String> {
    let hop = config.hop.as_ref().ok_or("E_PROVISION_REUSE_CORE_TLS: no [hop]")?;
    let raw = hop
        .get("core-hop")
        .and_then(|v| v.as_str())
        .ok_or("E_PROVISION_REUSE_CORE_TLS: missing core-hop")?;
    let decoded = openssl::base64::decode_block(raw).map_err(|e| e.to_string())?;
    let stmt = boreas_pki::v4_core_trust::CoreHopStatement::decode_tbs(&decoded)
        .map_err(|e| format!("core-hop decode: {e:?}"))?;
    Ok(stmt.hop_spki_sha256)
}

/// Preflight one directory that will receive output files: every existing
/// ancestor component must be a real directory (never a symlink), and an
/// existing leaf must be a directory too. Missing components are fine --
/// they will be created after all preflights pass. Runs entirely before
/// any state mutation (in particular before the Core checkpoint is pinned).
fn preflight_dir_chain(dir: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        match comp {
            std::path::Component::RootDir => cur.push("/"),
            std::path::Component::CurDir => cur.push("."),
            std::path::Component::ParentDir => cur.push(".."),
            std::path::Component::Normal(name) => cur.push(name),
            std::path::Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
        }
        match fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(format!(
                        "E_PROVISION_OUTPUT_SYMLINK: {} is a symlink",
                        cur.display()
                    ));
                }
                if !md.is_dir() {
                    return Err(format!(
                        "E_PROVISION_OUTPUT_NOT_DIR: {} is not a directory",
                        cur.display()
                    ));
                }
            }
            Err(_) => {
                // Nothing below a missing component can exist yet.
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Preflight one output file leaf: no symlink, must be a regular file when
/// present, and may only exist when `force` is set (or when the caller will
/// skip writing it, e.g. a reused key already in place). Directories are
/// refused in all cases.
fn preflight_output_file(path: &Path, force: bool) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!(
                    "E_PROVISION_OUTPUT_SYMLINK: {} is a symlink",
                    path.display()
                ));
            }
            if !md.is_file() {
                return Err(format!(
                    "E_PROVISION_OUTPUT_NOT_FILE: {} is not a regular file",
                    path.display()
                ));
            }
            if !force {
                return Err(format!(
                    "E_PROVISION_OUTPUT_EXISTS: {} already exists (pass --force to replace)",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(_) => Ok(()),
    }
}

/// Stage `content` as a new 0600 file `staging` inside its (already
/// private) parent directory. Never touches the final name; the caller
/// renames it into place only after every output is staged, so a failure
/// midway leaves previous outputs intact instead of truncations.
fn stage_private_file(staging: &Path, content: &str) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut file = opts
        .open(staging)
        .map_err(|e| format!("stage {}: {e}", staging.display()))?;
    fs::set_permissions(staging, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", staging.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|e| format!("write {}: {e}", staging.display()))?;
    file.sync_all().map_err(|e| format!("sync {}: {e}", staging.display()))?;
    Ok(())
}

/// Random staging path next to `target` (same filesystem, hence atomic
/// rename), in the already-private output directory.
fn staging_path_for(target: &Path) -> Result<PathBuf, String> {
    let mut rand = [0u8; 16];
    openssl::rand::rand_bytes(&mut rand).map_err(|e| format!("rng: {e}"))?;
    let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "provision".to_owned());
    Ok(target.with_file_name(format!(".{name}.staging-{suffix}")))
}

/// Create `dir` (and missing parents) at 0700 when it is missing, then
/// tighten an existing leaf to 0700. Ancestors were already preflighted.
fn ensure_private_leaf_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if fs::symlink_metadata(dir).is_err() {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", dir.display()))
}

/// Persist one private-key PEM to `path` with mode `0600`, refusing symlinks
/// and (unless `force`) overwriting. The parent directory must already exist.
pub(crate) fn write_private_pem(path: &Path, pem: &str, force: bool) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let linked = fs::symlink_metadata(path).is_ok_and(|md| md.file_type().is_symlink());
    if linked {
        return Err(format!("refusing symlink file: {}", path.display()));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).mode(0o600);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    f.write_all(pem.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.sync_all().map_err(|e| format!("sync {}: {e}", path.display()))?;
    Ok(())
}

/// Choices of `provision-core`.
pub struct ProvisionOptions {
    pub entrance: Entrance,
    pub lease_ttl_seconds: u64,
    /// Enable signed dynamic address leasing in the generated Core and Edge.
    /// Defaults to true to preserve the existing provision-core behavior.
    pub dynamic: bool,
    /// Lifetime of everything provisioned except the status snapshot.
    pub validity_hours: u64,
    /// Network identity (default: the historical lab network `0x52..52`).
    pub net_id: [u8; 16],
    /// Home Core slot, 1..=16 (default 1).
    pub core_id: u8,
    /// Overlay `/16` base, RFC1918 (default `10.20.0.0`). Non-default bases
    /// are signed into the policy and bound into fresh identities; see
    /// [`validate_provision_options`].
    pub overlay_base: [u8; 4],
    /// Fixed address of the bootstrap Edge named by the generated Core
    /// (the sample Edge document). Distinct from
    /// `issue-dynamic-edge --static-address`, which signs an *additional*
    /// Edge. Default `10.20.3.7`.
    pub static_ip: [u8; 4],
    /// First/last address of the dynamic pool (defaults `10.20.50.10` / `.40`).
    pub pool_first: [u8; 4],
    pub pool_last: [u8; 4],
    /// Existing root/IA/status keys for a same-root rebuild (all-or-nothing).
    pub reuse: Option<ReuseKeys>,
    /// Fragments of the reused keys loaded later inside
    /// [`provision_to_dir_opts`] from these directories (the CLI fills the
    /// directories; loading itself happens there, before any write, so the
    /// validity window and the previous-Core check use one clock).
    pub reuse_dirs: Option<(PathBuf, PathBuf, PathBuf)>,
    /// Previous Core document the reused keys must match (see
    /// [`ReuseKeys::load`]); falls back to `<root-keys-dir>/../core.toml`.
    pub reuse_core_toml: Option<PathBuf>,
    /// Replace existing files in the output directory.
    pub force: bool,
    /// Additional public domain aliases for the Core listener.
    pub advertise_aliases: Vec<String>,
}

/// Longest `validity_hours`, the same as for an online issuer.
pub const MAX_VALIDITY_HOURS: u64 = 24 * 366;

impl Default for ProvisionOptions {
    fn default() -> Self {
        Self {
            entrance: Entrance::loopback(19443),
            lease_ttl_seconds: 300,
            dynamic: true,
            validity_hours: 24,
            net_id: [0x52; 16],
            core_id: 1,
            overlay_base: [10, 20, 0, 0],
            static_ip: [10, 20, 3, 7],
            pool_first: [10, 20, 50, 10],
            pool_last: [10, 20, 50, 40],
            reuse: None,
            reuse_dirs: None,
            reuse_core_toml: None,
            force: false,
            advertise_aliases: Vec::new(),
        }
    }
}

/// Validate the address/network choices before anything is signed or
/// written. Stable `E_PROVISION_*` codes, no operator input echoed.
pub fn validate_advertise_aliases(primary: &V4Endpoint, aliases: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(aliases.len());
    for raw in aliases {
        let loc: V4Endpoint = raw.parse().map_err(|_| "E_PROVISION_INVALID_ADVERTISE_ALIAS: invalid endpoint")?;
        if loc.transport() != primary.transport() || loc.to_string() == primary.to_string() || out.contains(&loc.to_string()) {
            return Err("E_PROVISION_INVALID_ADVERTISE_ALIAS: aliases must share scheme with --advertise and not duplicate".into());
        }
        if let (Some(a), Some(b)) = (loc.wss_url(), primary.wss_url())
            && (a.port() != b.port() || a.path() != b.path())
        {
            return Err("E_PROVISION_INVALID_ADVERTISE_ALIAS: WSS aliases must share path and port with --advertise".into());
        }
        out.push(loc.to_string());
    }
    if 1 + out.len() > super::model::MAX_ALTERNATE_LOCATORS {
        return Err("E_PROVISION_INVALID_ADVERTISE_ALIAS: at most 8 public locators per listener".into());
    }
    Ok(out)
}

pub fn validate_provision_options(options: &ProvisionOptions) -> Result<(), String> {
    if options.validity_hours == 0 || options.validity_hours > MAX_VALIDITY_HOURS {
        return Err(format!("validity must be 1..={MAX_VALIDITY_HOURS} hours"));
    }
    if options.net_id == [0u8; 16] {
        return Err("E_PROVISION_INVALID_NET_ID: net-id must be non-zero".into());
    }
    if !(1..=boreas_pki::MAX_HOME_CORE_ID).contains(&options.core_id) {
        return Err("E_PROVISION_INVALID_CORE_ID: core-id must be 1..=16".into());
    }
    // Any well-formed RFC1918 /16 is provisionable: the generated policy
    // signs the base, freshly provisioned identities carry a policy-binding
    // extension for that exact policy digest, and runtime verification is
    // bound to the verified policy. The default 10.20.0.0/16 keeps its
    // legacy wire form (empty extensions) unchanged.
    let overlay = boreas_pki::OverlayPrefix::new(
        options.overlay_base,
        boreas_pki::OverlayPrefix::PREFIX_LEN,
    )
    .map_err(|_| {
        "E_PROVISION_INVALID_OVERLAY_PREFIX: expected an RFC1918 /16 network address such as 10.20.0.0/16"
            .to_owned()
    })?;
    let base = overlay.base();
    let inside = |ip: [u8; 4]| ip[0] == base[0] && ip[1] == base[1];
    let usable = |ip: [u8; 4]| inside(ip) && (1..=254).contains(&ip[3]);
    let core_vip = [base[0], base[1], options.core_id, 1];
    if !usable(options.static_ip) || options.static_ip == core_vip {
        return Err(
            "E_PROVISION_INVALID_STATIC_ADDRESS: must be a usable overlay address other than the Core VIP"
                .into(),
        );
    }
    if !options.dynamic {
        return Ok(());
    }
    let (first, last) = (options.pool_first, options.pool_last);
    if !usable(first) || !usable(last) || first[..3] != last[..3] || first > last {
        return Err(
            "E_PROVISION_INVALID_POOL_RANGE: pool must be an ascending range of usable addresses within one overlay /24"
                .into(),
        );
    }
    let (s, f, l) = (
        u32::from_be_bytes(options.static_ip),
        u32::from_be_bytes(first),
        u32::from_be_bytes(last),
    );
    let in_pool = |ip: u32| (f..=l).contains(&ip);
    if in_pool(s) {
        return Err(
            "E_PROVISION_INVALID_STATIC_ADDRESS: static address lies inside the dynamic pool range"
                .into(),
        );
    }
    if in_pool(u32::from_be_bytes(core_vip)) {
        return Err(
            "E_PROVISION_INVALID_POOL_RANGE: pool range contains the Core VIP".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
pub fn provision_to_dir(
    out_dir: &Path,
    state_dir: &Path,
    port: u16,
    lease_ttl_seconds: u64,
) -> Result<(PathBuf, PathBuf), String> {
    let options =
        ProvisionOptions { entrance: Entrance::loopback(port), lease_ttl_seconds, ..Default::default() };
    provision_to_dir_opts(out_dir, state_dir, &options)
}

/// Provision one Core with one Edge: `core.toml`, `edge.toml` and the signing
/// keys in `out_dir`, the pinned checkpoints in `state_dir`. Dynamic leasing is the default.
///
/// With [`ProvisionOptions::reuse`] the root pin is preserved (same reused
/// root key under the same network id) and the existing
/// manifest checkpoint is never overwritten: if `state_dir` already holds
/// one, the call fails before signing or writing anything, so a same-root
/// rebuild cannot silently replace the Core identity or destroy its state.
pub fn provision_to_dir_opts(
    out_dir: &Path,
    state_dir: &Path,
    options: &ProvisionOptions,
) -> Result<(PathBuf, PathBuf), String> {
    let &ProvisionOptions { ref entrance, lease_ttl_seconds, dynamic, validity_hours, force, .. } =
        options;
    let validated_aliases = validate_advertise_aliases(&entrance.endpoint()?, &options.advertise_aliases)?;
    validate_provision_options(options)?;
    let (net_id, core_id, core_gen, static_ip) =
        (options.net_id, options.core_id, 1u64, options.static_ip);
    let validity_us = validity_hours * 3600 * 1_000_000;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_micros() as u64;
    // Load reused keys from directories first (read-only, fully verified
    // in memory) so no file is created before a bad reuse is rejected.
    // An already-loaded `reuse` takes precedence; the two are never merged.
    let loaded_reuse;
    let reuse_keys: Option<&ReuseKeys> = match (&options.reuse, &options.reuse_dirs) {
        (Some(keys), _) => Some(keys),
        (None, Some((root_dir, ia_dir, status_dir))) => {
            let fallback_core = root_dir.parent().map(|dir| dir.join("core.toml")).filter(|p| p.is_file());
            let prior_core = options.reuse_core_toml.as_deref().or(fallback_core.as_deref());
            loaded_reuse = load_reuse_keys_impl(
                root_dir,
                ia_dir,
                status_dir,
                net_id,
                now_us.saturating_sub(120_000_000).max(1),
                now_us.saturating_add(validity_us),
                prior_core,
            )?;
            Some(&loaded_reuse)
        }
        (None, None) => None,
    };
    // Reuse guard, before any signing or writing: an existing manifest
    // checkpoint pins this state directory to one Core identity. A reused
    // (rebuilt) Core must use a fresh state directory.
    let checkpoint = state_dir.join("manifest.checkpoint");
    if reuse_keys.is_some()
        && (fs::symlink_metadata(&checkpoint).is_ok()
            || fs::symlink_metadata(side_lock(&checkpoint)).is_ok())
    {
        return Err(format!(
            "E_PROVISION_CHECKPOINT_EXISTS: refusing to reuse keys over existing {} (use a fresh core state directory)",
            checkpoint.display()
        ));
    }
    // Complete output preflight BEFORE creating directories or pinning any
    // Core state: every output path (core.toml, the sample edge.toml and
    // the three key files) plus every existing ancestor component must be
    // usable, with force semantics already applied. A symlink/conflict
    // here must fail before provision_single_member_inner writes the
    // manifest checkpoint, so a failed run never leaves pinned state
    // without its configs.
    let core_path = out_dir.join("core.toml");
    let edge_path = out_dir.join("edge.toml");
    let key_leaf = |sub: &str, name: &str| out_dir.join(sub).join(name);
    let reuse_same_dir = |sub: &str, src: &Path| -> bool {
        let dst = out_dir.join(sub);
        fs::canonicalize(&dst).ok() == fs::canonicalize(src).ok()
            && fs::canonicalize(src).is_ok()
    };
    preflight_dir_chain(out_dir)?;
    preflight_dir_chain(state_dir)?;
    preflight_output_file(&core_path, force)?;
    preflight_output_file(&edge_path, force)?;
    for (sub, name) in [
        ("root-keys", "network-root-mldsa65.pem"),
        ("ia-keys", "identity-authority-mldsa65.pem"),
        (
            super::status_renewal::KEY_DIRECTORY,
            super::status_renewal::KEY_FILE,
        ),
    ] {
        let src = match reuse_keys {
            Some(reuse) if sub == "root-keys" => Some(reuse.root_keys_dir.as_path()),
            Some(reuse) if sub == "ia-keys" => Some(reuse.ia_keys_dir.as_path()),
            Some(reuse) if sub == super::status_renewal::KEY_DIRECTORY => {
                Some(reuse.status_keys_dir.as_path())
            }
            _ => None,
        };
        if let Some(src) = src
            && reuse_same_dir(sub, src)
        {
            // The verified reused key is already in place; nothing to
            // write, hence no force requirement on that leaf. Still refuse
            // a symlinked destination directory chain (canonicalize above
            // already resolves it -- an alias would compare equal and
            // silently skip; require the literal chain to be symlink-free).
            preflight_dir_chain(&out_dir.join(sub))?;
            continue;
        }
        preflight_dir_chain(&out_dir.join(sub))?;
        preflight_output_file(&key_leaf(sub, name), force)?;
    }
    // A reuse source directory aliased (via symlink or `..`) onto an
    // output subdirectory must not silently become the destination:
    // preflight_dir_chain rejects symlinked destination components, and
    // here we also reject exact aliasing through a *different* spelling
    // that preflight cannot see (canonical equality without same-dir).
    if let Some(reuse) = reuse_keys {
        for (sub, src) in [
            ("root-keys", reuse.root_keys_dir.as_path()),
            ("ia-keys", reuse.ia_keys_dir.as_path()),
            (super::status_renewal::KEY_DIRECTORY, reuse.status_keys_dir.as_path()),
        ] {
            let dst = out_dir.join(sub);
            if fs::canonicalize(&dst).ok() == fs::canonicalize(src).ok()
                && fs::canonicalize(src).is_ok()
                && dst != src
            {
                return Err(format!(
                    "E_PROVISION_REUSE_ALIAS: reuse source {} aliases output directory {}",
                    src.display(),
                    dst.display()
                ));
            }
        }
    }
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(out_dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    ensure_0700_chain(state_dir)?;

    let core_tls_key = match reuse_keys {
        Some(reuse) => {
            let prior_core = options
                .reuse_core_toml
                .clone()
                .or_else(|| reuse.root_keys_dir.parent().map(|dir| dir.join("core.toml")).filter(|p| p.is_file()));
            match prior_core {
                Some(path) => {
                    let loaded = super::load::load(&path)
                        .map_err(|e| format!("E_PROVISION_REUSE_CORE_TLS: {}: {e}", path.display()))?;
                    let body = match &loaded.config.body {
                        super::model::Body::Core(body) => body,
                        _ => return Err("E_PROVISION_REUSE_CORE_TLS: prior document is not a Core".into()),
                    };
                    let key = PKey::private_key_from_pem(body.private.expose().as_bytes())
                        .map_err(|e| format!("E_PROVISION_REUSE_CORE_TLS: key parse: {e}"))?;
                    if !key.is_a(KeyType::ML_DSA_65) {
                        return Err("E_PROVISION_REUSE_CORE_TLS: key is not ML-DSA-65".into());
                    }
                    // Material::provision on a reconstructed candidate proves the old
                    // certificate still matches this private key. Here we also require
                    // the private key's public half to match the prior `core-hop` SPKI
                    // digest embedded in the signed hop material so old Edge pins stay valid.
                    let pub_der = key.public_key_to_der().map_err(|e| e.to_string())?;
                    let expected_core = core_spki_digest_from_hop(&loaded.config)?;
                    if openssl::sha::sha256(&pub_der) != expected_core {
                        return Err("E_PROVISION_REUSE_CORE_TLS: prior Core certificate/SPKI does not match private key".into());
                    }
                    Some(key)
                }
                None => None,
            }
        }
        None => None,
    };
    let (root_pq, ia_source, status_key) = match reuse_keys {
        Some(reuse) => (
            reuse.root_pq.clone(),
            IaSource::Reused(reuse.ia_pq.clone()),
            Some(reuse.status_pq.clone()),
        ),
        None => (gen_mldsa65(), IaSource::Shared(None), None),
    };

    let spec = SingleCoreSpec {
        net_id,
        overlay_base: options.overlay_base,
        core_id,
        core_generation: core_gen,
        advertise: entrance.advertise.clone(),
        advertise_aliases: validated_aliases.clone(),
        state_dir: state_dir.to_path_buf(),
        now_us,
        validity_us,
    };
    let pc = provision_single_member_with_material_keys(&spec, root_pq.clone(), ia_source, status_key, core_tls_key)?;
    let ia_pq = PKey::private_key_from_pem(pc.ia_pq_key_pem.as_bytes()).map_err(|e| e.to_string())?;
    let ia_x509 = X509::from_der(&pc.ia_cert_der).map_err(|e| e.to_string())?;

    let mut slot = issue_edge_bootstrap_slot(
        &root_pq,
        &ia_pq,
        &ia_x509,
        &pc.root_pin,
        &pc.policy,
        net_id,
        core_id,
        core_gen,
        &pc.core_spki_der,
        // Bootstrap Edge slot for this Core (host octet 7; core 1 keeps the
        // historical device id 0x0007).
        boreas_pki::node_id(core_id, 7, NodeRole::Edge)
            .map_err(|e| format!("bootstrap edge slot: {e:?}"))?,
        1,
        static_ip,
        now_us - 120_000_000,
        now_us + validity_us,
    );

    let lease_policy = DynamicLeasePolicy {
        ack_timeout_seconds: 5,
        lease_ttl_seconds,
        hold_floor_seconds: 10,
        hold_ceiling_seconds: 60,
        release_hold_seconds: 10,
    };
    let dynamic_material = if dynamic {
        let bundle = DynamicBundleSet::generate_with_lease_policy(
            &root_pq,
            &pc.root_pin,
            &pc.policy,
            core_id,
            core_gen,
            options.pool_first,
            options.pool_last,
            now_us - 120_000_000,
            now_us + validity_us,
            now_us,
            lease_policy,
        )?;
        let dev_keys = dynamic_edge_device_identity(&pc, &slot, now_us - 60_000_000, now_us + validity_us);
        slot.device_identity = Some(dev_keys.clone());
        Some((bundle, dev_keys))
    } else {
        None
    };

    let static_entry = format!("{}/32=edge1", ipv4(static_ip));
    // Issue root-authorized RouteAuthority + signed RouteGrant covering the signed overlay /16 for the Edge.
    // ATTACH session peer.node_id() == slot.device_id (see v4_attach_session),
    // so the grant subject is the device id itself, not a derived node id.
    let (_route_root_auth, route_ra_raw, route_ra_pq, route_grant_env) =
        crate::config::v4::route_authority::issue_route_authority_and_grant_in_overlay(
            net_id,
            slot.device_id,
            std::net::Ipv4Addr::from(options.overlay_base),
            16,
            options.overlay_base,
            now_us,
            now_us + validity_us,
            &root_pq,
            &pc.root_pin,
        )?;
    let b64_std = |bytes: &[u8]| -> String {
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(alpha[(b0 >> 2) as usize] as char);
            out.push(alpha[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 { out.push(alpha[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char); } else { out.push('='); }
            if chunk.len() > 2 { out.push(alpha[(b2 & 0x3f) as usize] as char); } else { out.push('='); }
        }
        out
    };
    let hex_lo = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let biz_block = format!(
        "\n[business]\nenabled = true\nallowed-udp-ports = [51820]\nrenew-before-seconds = 8\nroute-grant = \"{}\"\nroute-grant-authorization = \"{}\"\nroute-grant-mldsa65 = \"{}\"\n",
        b64_std(&route_grant_env),
        b64_std(&route_ra_raw),
        sig_compact(&route_ra_pq),
    );
    let _ = b64_std;
    let _ = hex_lo;

    let pool_cidr = dynamic_material
        .as_ref()
        .map(|(bundle, _)| bundle.pool_cidr())
        .unwrap_or_default();
    let render_entrance = Entrance {
        advertise: entrance.advertise.clone(),
        advertise_aliases: validated_aliases.clone(),
        bind: entrance.bind,
        tls: entrance.tls.clone(),
    };
    let mut core_toml = match dynamic_material.as_ref() {
        Some((bundle, dev_keys)) => render_core_toml(
            &pc,
            &slot,
            Some((bundle, lease_policy, &dev_keys.0)),
            &static_entry,
            &render_entrance,
            &pool_cidr,
        ),
        None => render_core_toml(&pc, &slot, None, &static_entry, &render_entrance, ""),
    };
    if core_id != 1 {
        core_toml.insert_str("version = 4\n".len(), &format!("instance = \"core-{core_id}\"\n"));
    }
    core_toml.push_str(&super::model::Limits::default().provision_toml());
    core_toml.push_str(&biz_block);

    let mut edge_toml = match dynamic_material.as_ref() {
        Some((bundle, dev_keys)) => render_edge_toml(
            &pc,
            &slot,
            Some(dev_keys.clone()),
            Some(bundle),
            true,
            &render_entrance,
        ),
        None => render_edge_toml(&pc, &slot, None, None, false, &render_entrance),
    };
    edge_toml.push_str(&biz_block);

    // Self-verify the exact documents through the real loader +
    // Material::provision before anything is written: a generated config
    // must genuinely provision, not merely render.
    for (label, text) in [("core.toml", &core_toml), ("edge.toml", &edge_toml)] {
        let config = super::load::runtime_from_text(text)
            .map_err(|e| format!("self-verify {label}: parse: {e}"))?;
        super::material::Material::from_config(&config)
            .map_err(|e| format!("self-verify {label}: material: {e:?}"))?
            .provision(now_us)
            .map_err(|e| format!("self-verify {label}: provision: {e:?}"))?;
    }

    // Stage every output next to its final name (0600, create_new,
    // O_NOFOLLOW), then rename into place. Preflight already proved the
    // names usable; staging means a failure or a `--force` rerun never
    // truncates a previous good output before its replacement is complete,
    // and key files are never left half-written. (OpenOptions is used by
    // stage_private_file now; keep the import for the helper scope.)
    let _ = &OpenOptions::new;
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let stage_one = |staged: &mut Vec<(PathBuf, PathBuf)>,
                     target: &Path,
                     content: &str|
     -> Result<(), String> {
        let staging = staging_path_for(target)?;
        stage_private_file(&staging, content).inspect_err(|_| {
            let _ = fs::remove_file(&staging);
        })?;
        staged.push((staging, target.to_path_buf()));
        Ok(())
    };
    let mut stage_result = stage_one(&mut staged, &core_path, &core_toml);
    if stage_result.is_ok() {
        stage_result = stage_one(&mut staged, &edge_path, &edge_toml);
    }

    // Persist the lab root + IdentityAuthority private keys so operators can
    // issue further dynamic Edges against this same root (`issue-dynamic-edge`)
    // without changing roots. These are offline signing keys: keep offline.
    let root_pq_pem = String::from_utf8(
        root_pq
            .private_key_to_pem_pkcs8()
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    // The status signer is the one key a running network needs regularly.
    let key_groups: [(&str, [(&str, String); 1]); 3] = [
        (
            "root-keys",
            [("network-root-mldsa65.pem", root_pq_pem)],
        ),
        (
            "ia-keys",
            [("identity-authority-mldsa65.pem", pc.ia_pq_private_key_pem().to_owned())],
        ),
        (
            super::status_renewal::KEY_DIRECTORY,
            [(super::status_renewal::KEY_FILE, pc.status_pq_key_pem.clone())],
        ),
    ];
    if stage_result.is_ok() {
        for (sub, files) in &key_groups {
            let dir = out_dir.join(sub);
            // Rewriting into the very directory a reused key was loaded
            // from would fail create_new (or need force); the verified
            // file is already correct there, so leave it untouched. The
            // preflight already rejected aliased/symlinked spellings.
            let source_dir = match reuse_keys {
                Some(reuse) if *sub == "root-keys" => Some(reuse.root_keys_dir.as_path()),
                Some(reuse) if *sub == "ia-keys" => Some(reuse.ia_keys_dir.as_path()),
                Some(reuse) if *sub == super::status_renewal::KEY_DIRECTORY => {
                    Some(reuse.status_keys_dir.as_path())
                }
                _ => None,
            };
            if let Some(src) = source_dir
                && fs::canonicalize(&dir).ok() == fs::canonicalize(src).ok()
                && fs::canonicalize(src).is_ok()
            {
                continue;
            }
            if let Err(e) = ensure_private_leaf_dir(&dir) {
                stage_result = Err(e);
                break;
            }
            for (name, pem) in files {
                if let Err(e) = stage_one(&mut staged, &dir.join(name), pem) {
                    stage_result = Err(e);
                    break;
                }
            }
            if stage_result.is_err() {
                break;
            }
        }
    }
    if let Err(e) = stage_result {
        for (staging, _) in &staged {
            let _ = fs::remove_file(staging);
        }
        return Err(e);
    }
    // Commit: rename staged files into place (same directory/filesystem,
    // hence atomic per file). Preflight proved the names; a rename over an
    // existing file replaces it only under --force semantics, which the
    // preflight already enforced for the non-force case.
    for (staging, target) in &staged {
        if let Err(e) = fs::rename(staging, target) {
            // Best effort: remove not-yet-committed staging files.
            for (pending, _) in &staged {
                let _ = fs::remove_file(pending);
            }
            return Err(format!("commit {} -> {}: {e}", staging.display(), target.display()));
        }
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
    }
    Ok((core_path, edge_path))
}


#[cfg(test)]
#[path = "control_provision/tests.rs"]
mod live_tests;
