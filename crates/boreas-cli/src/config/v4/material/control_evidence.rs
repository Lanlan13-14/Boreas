//! Bounded parser for the operator-supplied current-control evidence set.
//!
//! This is a schema and provisioning input, not a readiness decision. Every
//! object is length-capped and decoded with the existing canonical codecs;
//! cryptographic trust, current epoch, durable anti-rollback and the external
//! fence are enforced later by the revocation runtime against the already
//! provisioned root, policy and membership. A missing complete set and a
//! malformed present set are different errors. Nothing here opens a socket,
//! creates a ledger or treats a local file token as a distributed fence.

use std::net::SocketAddr;

use boreas_pki::v4_current_authority::{self, Manifest};
use boreas_proto::node_directory::{self, Endpoints, Locator, Service};
use toml::{Table, Value};

use super::{
    ED25519_SIGNATURE_LEN, MLDSA65_SIGNATURE_LEN, MaterialError, decode_base64, decode_hex_array,
    decode_hex_box,
};

const MAX_MANIFEST: usize = 4096;
const MAX_GRANT: usize = 16 * 1024;
const MAX_REVOCATION_GRANT: usize = 16 * 1024;
const MAX_KEY_BINDING: usize = 4096;
const MAX_SPKI: usize = 8192;
const MAX_STATUS: usize = 64 * 1024;
const MAX_PEER: usize = 64 * 1024;
const MAX_PEERS: usize = 15;
const MAX_ENDPOINTS: usize = 12 * 1024;
const MAX_LOCATORS: usize = 8;
const MAX_FENCE: usize = 4096;
const MAX_URL: usize = 1024;
const MAX_REGION: usize = 32;

/// One complete, structurally decoded control set. Signature and freshness
/// checks are intentionally not performed by this parser.
pub(in crate::config::v4) struct ControlEvidence {
    pub manifest: Vec<u8>,
    pub manifest_ed25519: [u8; ED25519_SIGNATURE_LEN],
    pub manifest_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    pub grants: Vec<Vec<u8>>,
    pub grant_ed25519: Vec<[u8; ED25519_SIGNATURE_LEN]>,
    pub grant_mldsa65: Vec<Vec<u8>>,
    pub revokers: Vec<Vec<u8>>,
    pub revoker_ed25519: Vec<[u8; ED25519_SIGNATURE_LEN]>,
    pub revoker_mldsa65: Vec<Vec<u8>>,
    pub key_bindings: Vec<Vec<u8>>,
    pub key_binding_ed25519: Vec<[u8; ED25519_SIGNATURE_LEN]>,
    pub key_binding_mldsa65: Vec<Vec<u8>>,
    pub ed25519_spki: Vec<Vec<u8>>,
    pub mldsa65_spki: Vec<Vec<u8>>,
    pub status: Vec<u8>,
    pub status_ed25519: [u8; ED25519_SIGNATURE_LEN],
    pub status_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    pub peers: Vec<PeerEvidence>,
    pub fence: FenceEvidence,
}

pub(in crate::config::v4) struct PeerEvidence {
    pub identity: Vec<u8>,
    pub endpoints: Vec<u8>,
}

impl PeerEvidence {
    /// Exact configured bytes. Verification belongs to `verify_endpoints`.
    pub(in crate::config::v4) fn endpoints(&self) -> &[u8] {
        &self.endpoints
    }
}

pub(in crate::config::v4) enum FenceEvidence {
    /// Operator socket of an already-running linearizable fence. Token 1 is
    /// refused by `UnixSocketCheckpoint`; this parser does not connect.
    Unix { path: String },
    /// Caller-supplied current head and CAS operations. The token must already
    /// be greater than the single-host token.
    Remote {
        token: u64,
        current: Option<([u8; 32], u64)>,
    },
}

/// `None` means the operator supplied no control section. Any present but
/// incomplete or non-canonical section is `ControlEvidenceInvalid`, never a
/// silent empty set.
pub(in crate::config::v4) fn parse_optional(
    root: &Table,
) -> Result<Option<ControlEvidence>, MaterialError> {
    let Some(value) = root.get("control") else {
        return Ok(None);
    };
    let table = value
        .as_table()
        .ok_or(MaterialError::ControlEvidenceInvalid)?;
    reject_unknown(table, &[
        "manifest",
        "manifest-ed25519",
        "manifest-mldsa65",
        "grants",
        "revokers",
        "key-bindings",
        "status",
        "peers",
        "fence",
    ])?;
    let manifest = decode_base64(required_str(table, "manifest")?, MAX_MANIFEST)?;
    Manifest::decode(&manifest).map_err(|_| MaterialError::ControlEvidenceInvalid)?;
    let grants = array(table, "grants", MAX_PEERS + 1)?;
    let revokers = array(table, "revokers", MAX_PEERS + 1)?;
    let bindings = array(table, "key-bindings", MAX_PEERS + 1)?;
    if grants.is_empty()
        || grants.len() != revokers.len()
        || grants.len() != bindings.len()
        || grants.len() > 16
    {
        return Err(MaterialError::ControlEvidenceInvalid);
    }
    let mut grant_raw = Vec::with_capacity(grants.len());
    let mut grant_ed = Vec::with_capacity(grants.len());
    let mut grant_pq = Vec::with_capacity(grants.len());
    for grant in &grants {
        let (raw, ed, pq) = signed_object(grant, &["grant", "ed25519", "mldsa65"], MAX_GRANT)?;
        grant_raw.push(raw);
        grant_ed.push(ed);
        grant_pq.push(pq);
    }
    let mut revoker_raw = Vec::with_capacity(revokers.len());
    let mut revoker_ed = Vec::with_capacity(revokers.len());
    let mut revoker_pq = Vec::with_capacity(revokers.len());
    for revoker in &revokers {
        let (raw, ed, pq) = signed_object(
            revoker,
            &["revocation-grant", "ed25519", "mldsa65"],
            MAX_REVOCATION_GRANT,
        )?;
        revoker_raw.push(raw);
        revoker_ed.push(ed);
        revoker_pq.push(pq);
    }
    let mut binding_raw = Vec::with_capacity(bindings.len());
    let mut binding_ed = Vec::with_capacity(bindings.len());
    let mut binding_pq = Vec::with_capacity(bindings.len());
    let mut ed_spki = Vec::with_capacity(bindings.len());
    let mut pq_spki = Vec::with_capacity(bindings.len());
    for binding in &bindings {
        reject_unknown(binding, &[
            "binding",
            "ed25519",
            "mldsa65",
            "ed25519-spki",
            "mldsa65-spki",
        ])?;
        let raw = decode_base64(required_str(binding, "binding")?, MAX_KEY_BINDING)?;
        boreas_pki::v4_revocation_event::KeyBinding::decode(&raw)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?;
        binding_raw.push(raw);
        binding_ed.push(decode_hex_array(required_str(binding, "ed25519")?)?);
        binding_pq.push(
            decode_hex_box::<MLDSA65_SIGNATURE_LEN>(required_str(binding, "mldsa65")?)?.to_vec(),
        );
        ed_spki.push(decode_base64(
            required_str(binding, "ed25519-spki")?,
            MAX_SPKI,
        )?);
        pq_spki.push(decode_base64(
            required_str(binding, "mldsa65-spki")?,
            MAX_SPKI,
        )?);
    }
    let status = table
        .get("status")
        .and_then(Value::as_table)
        .ok_or(MaterialError::ControlEvidenceInvalid)?;
    let (status_raw, status_ed, status_pq) =
        signed_object(status, &["snapshot", "ed25519", "mldsa65"], MAX_STATUS)?;
    // The snapshot is a signed management envelope. Its TBS is not the raw
    // value, so this layer only bounds it. StatusStore verifies type, issuer,
    // both signatures and freshness before the snapshot can arm a peer.
    let peers = array(table, "peers", MAX_PEERS)?;
    let mut peer_values = Vec::with_capacity(peers.len());
    for peer in &peers {
        reject_unknown(peer, &["identity", "endpoints"])?;
        let identity = decode_base64(required_str(peer, "identity")?, MAX_PEER)?;
        let endpoints = parse_endpoints(
            peer.get("endpoints")
                .ok_or(MaterialError::ControlEvidenceInvalid)?,
        )?;
        peer_values.push(PeerEvidence {
            identity,
            endpoints,
        });
    }
    Ok(Some(ControlEvidence {
        manifest,
        manifest_ed25519: decode_hex_array(required_str(table, "manifest-ed25519")?)?,
        manifest_mldsa65: decode_hex_box(required_str(table, "manifest-mldsa65")?)?,
        grants: grant_raw,
        grant_ed25519: grant_ed,
        grant_mldsa65: grant_pq,
        revokers: revoker_raw,
        revoker_ed25519: revoker_ed,
        revoker_mldsa65: revoker_pq,
        key_bindings: binding_raw,
        key_binding_ed25519: binding_ed,
        key_binding_mldsa65: binding_pq,
        ed25519_spki: ed_spki,
        mldsa65_spki: pq_spki,
        status: status_raw,
        status_ed25519: status_ed,
        status_mldsa65: status_pq,
        peers: peer_values,
        fence: parse_fence(
            table
                .get("fence")
                .ok_or(MaterialError::ControlEvidenceInvalid)?,
        )?,
    }))
}

fn parse_fence(value: &Value) -> Result<FenceEvidence, MaterialError> {
    let table = value
        .as_table()
        .ok_or(MaterialError::ControlEvidenceInvalid)?;
    let kind = required_str(table, "kind")?;
    match kind {
        "unix" => {
            reject_unknown(table, &["kind", "path"])?;
            let path = required_str(table, "path")?;
            if !path.starts_with('/')
                || path.len() > MAX_FENCE
                || path.contains('\0')
                || path.ends_with('/')
            {
                return Err(MaterialError::ControlEvidenceInvalid);
            }
            Ok(FenceEvidence::Unix {
                path: path.to_owned(),
            })
        }
        "remote" => {
            reject_unknown(table, &["kind", "token", "sequence", "digest"])?;
            let token = required_u64(table, "token")?;
            if token <= 1 {
                return Err(MaterialError::ControlEvidenceInvalid);
            }
            let sequence = table.get("sequence");
            let digest = table.get("digest");
            let current = match (sequence, digest) {
                (None, None) => None,
                (Some(_), Some(_)) => Some((
                    decode_hex_array(required_str(table, "digest")?)?,
                    required_u64(table, "sequence")?,
                )),
                _ => return Err(MaterialError::ControlEvidenceInvalid),
            };
            if current.is_some_and(|(_, sequence)| sequence == 0) {
                return Err(MaterialError::ControlEvidenceInvalid);
            }
            Ok(FenceEvidence::Remote { token, current })
        }
        _ => Err(MaterialError::ControlEvidenceInvalid),
    }
}

fn parse_endpoints(value: &Value) -> Result<Vec<u8>, MaterialError> {
    if let Some(text) = value.as_str() {
        let raw = decode_base64(text, MAX_ENDPOINTS)?;
        // A directory publication is the signed envelope. The older unsigned
        // TBS form remains structurally accepted; `verify_endpoints` rejects
        // anything that is not the envelope.
        if node_directory::Envelope::decode(&raw).is_err() && Endpoints::decode(&raw).is_err() {
            return Err(MaterialError::ControlEvidenceInvalid);
        }
        return Ok(raw);
    }
    let table = value
        .as_table()
        .ok_or(MaterialError::ControlEvidenceInvalid)?;
    reject_unknown(table, &[
        "net",
        "policy",
        "issuer",
        "issuer-generation",
        "core",
        "identity-generation",
        "identity-hash",
        "sequence",
        "issued",
        "expires",
        "locators",
    ])?;
    let locators = array(table, "locators", MAX_LOCATORS)?;
    let mut parsed = Vec::with_capacity(locators.len());
    for locator in &locators {
        reject_unknown(locator, &["service", "url", "region", "weight", "capacity"])?;
        let service = match required_str(locator, "service")? {
            "directory" => Service::Directory,
            "attachment" => Service::Attachment,
            "business" => Service::Business,
            "identity-prelude" => Service::IdentityPrelude,
            _ => return Err(MaterialError::ControlEvidenceInvalid),
        };
        let url = required_str(locator, "url")?;
        if url.len() > MAX_URL {
            return Err(MaterialError::ControlEvidenceInvalid);
        }
        node_directory::validate_url(url).map_err(|_| MaterialError::ControlEvidenceInvalid)?;
        // Direct addresses must also satisfy the deployment locator grammar.
        if let Some(address) = url.strip_prefix("direct://") {
            let address: SocketAddr = address
                .parse()
                .map_err(|_| MaterialError::ControlEvidenceInvalid)?;
            if address.port() == 0 {
                return Err(MaterialError::ControlEvidenceInvalid);
            }
        }
        let region = required_str(locator, "region")?;
        if region.len() > MAX_REGION {
            return Err(MaterialError::ControlEvidenceInvalid);
        }
        parsed.push(Locator {
            service,
            url: url.to_owned(),
            region: region.to_owned(),
            weight: u16::try_from(required_u64(locator, "weight")?)
                .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
            capacity: u32::try_from(required_u64(locator, "capacity")?)
                .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        });
    }
    let endpoints = Endpoints {
        net: decode_hex_array(required_str(table, "net")?)?,
        policy: decode_hex_array(required_str(table, "policy")?)?,
        issuer: decode_base64(required_str(table, "issuer")?, 64)?,
        issuer_generation: required_u64(table, "issuer-generation")?,
        core: u8::try_from(required_u64(table, "core")?)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        identity_generation: required_u64(table, "identity-generation")?,
        identity_hash: decode_hex_array(required_str(table, "identity-hash")?)?,
        seq: required_u64(table, "sequence")?,
        issued: required_u64(table, "issued")?,
        expires: required_u64(table, "expires")?,
        locators: parsed,
    };
    endpoints
        .encode()
        .map_err(|_| MaterialError::ControlEvidenceInvalid)
}

fn signed_object(
    table: &Table,
    keys: &[&str],
    limit: usize,
) -> Result<
    (
        Vec<u8>,
        [u8; ED25519_SIGNATURE_LEN],
        Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    ),
    MaterialError,
> {
    reject_unknown(table, keys)?;
    Ok((
        decode_base64(required_str(table, keys[0])?, limit)?,
        decode_hex_array(required_str(table, keys[1])?)?,
        decode_hex_box(required_str(table, keys[2])?)?,
    ))
}

fn array<'a>(table: &'a Table, key: &str, limit: usize) -> Result<Vec<&'a Table>, MaterialError> {
    let values = table
        .get(key)
        .and_then(Value::as_array)
        .ok_or(MaterialError::ControlEvidenceInvalid)?;
    if values.is_empty() || values.len() > limit {
        return Err(MaterialError::ControlEvidenceInvalid);
    }
    values
        .iter()
        .map(|value| {
            value
                .as_table()
                .ok_or(MaterialError::ControlEvidenceInvalid)
        })
        .collect()
}

fn required_str<'a>(table: &'a Table, key: &str) -> Result<&'a str, MaterialError> {
    table
        .get(key)
        .and_then(Value::as_str)
        .ok_or(MaterialError::ControlEvidenceInvalid)
}

fn required_u64(table: &Table, key: &str) -> Result<u64, MaterialError> {
    let value = table
        .get(key)
        .and_then(Value::as_integer)
        .ok_or(MaterialError::ControlEvidenceInvalid)?;
    u64::try_from(value).map_err(|_| MaterialError::ControlEvidenceInvalid)
}

fn reject_unknown(table: &Table, allowed: &[&str]) -> Result<(), MaterialError> {
    if table.keys().all(|key| allowed.contains(&key.as_str())) {
        Ok(())
    } else {
        Err(MaterialError::ControlEvidenceInvalid)
    }
}
