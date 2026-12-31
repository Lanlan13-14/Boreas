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

use boreas_pki::v4_core_trust::{self as core_trust, CoreHopStatement};
use boreas_pki::v4_current_authority::Manifest;
use boreas_proto::node_directory::{self, Endpoints, Locator, Service};
use toml::{Table, Value};

use super::{
    ED25519_SIGNATURE_LEN, MLDSA65_SIGNATURE_LEN, MaterialError, decode_base64, decode_hex_array,
    decode_signature_box,
};
use crate::config::v4::model::{CORE_CONTROL_MAX, Config};
use crate::config::v4::schema::CORE_CONTROL_KEYS;

const MAX_MANIFEST: usize = 4096;
const MAX_GRANT: usize = 16 * 1024;
const MAX_REVOCATION_GRANT: usize = 16 * 1024;
const MAX_KEY_BINDING: usize = 4096;
const MAX_SPKI: usize = 8192;
const MAX_STATUS: usize = 64 * 1024;
const MAX_PEER: usize = 64 * 1024;
/// `peers`, `peer-hops`, `grants`, `revokers` and `key-bindings` are parallel
/// arrays over the membership: at most 16 members, including this host.
const MAX_MEMBERS: usize = 16;
const MAX_PEER_HOP_STATEMENT: usize = core_trust::CORE_HOP_TBS_LEN;
const MAX_ENDPOINTS: usize = 12 * 1024;
const MAX_LOCATORS: usize = 8;
const MAX_FENCE: usize = 4096;
const MAX_URL: usize = 1024;
const MAX_REGION: usize = 32;
/// Hard cap on `relay-grants` entries per Core document. A single Core can
/// name at most 15 peers (cores 1..=16); 16 leaves one spare slot while
/// keeping the encoded `[core.control]` block inside `CORE_CONTROL_MAX`.
pub(crate) const MAX_RELAY_GRANTS: usize = 16;

/// One complete, structurally decoded control set. Signature and freshness
/// checks are intentionally not performed by this parser.
pub(crate) struct ControlEvidence {
    pub manifest: Vec<u8>,
    pub manifest_ed25519: [u8; ED25519_SIGNATURE_LEN],
    pub manifest_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    pub grants: Vec<Vec<u8>>,
    pub grant_ed25519: Vec<[u8; ED25519_SIGNATURE_LEN]>,
    #[allow(
        clippy::vec_box,
        reason = "boxes keep large fixed-size ML-DSA signatures off stack during bounded accumulation"
    )]
    pub grant_mldsa65: Vec<Box<[u8; MLDSA65_SIGNATURE_LEN]>>,
    pub revokers: Vec<Vec<u8>>,
    pub revoker_ed25519: Vec<[u8; ED25519_SIGNATURE_LEN]>,
    #[allow(
        clippy::vec_box,
        reason = "boxes keep large fixed-size ML-DSA signatures off stack during bounded accumulation"
    )]
    pub revoker_mldsa65: Vec<Box<[u8; MLDSA65_SIGNATURE_LEN]>>,
    pub key_bindings: Vec<Vec<u8>>,
    pub key_binding_ed25519: Vec<[u8; ED25519_SIGNATURE_LEN]>,
    #[allow(
        clippy::vec_box,
        reason = "boxes keep large fixed-size ML-DSA signatures off stack during bounded accumulation"
    )]
    pub key_binding_mldsa65: Vec<Box<[u8; MLDSA65_SIGNATURE_LEN]>>,
    pub ed25519_spki: Vec<Vec<u8>>,
    pub mldsa65_spki: Vec<Vec<u8>>,
    pub status: Vec<u8>,
    pub status_ed25519: [u8; ED25519_SIGNATURE_LEN],
    pub status_mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
    pub peers: Vec<PeerEvidence>,
    /// Root-signed Core-hop statements parallel to `peers`, one per entry in
    /// the same declared order (this host included). Here they are only
    /// structurally decoded and kept untrusted: pairing with the
    /// root-verified membership Core/generation, the verified endpoint and
    /// the TLS peer SPKI, and both root-signature checks, happen later in the
    /// revocation runtime. A missing, duplicate or structurally invalid entry
    /// rejects the whole evidence set.
    pub peer_hops: Vec<CoreHopEvidence>,
    pub fence: FenceEvidence,
    /// Optional root-signed Core-to-Core relay grants (`relay-grants`).
    /// Absent key yields an empty vec (no relay; legacy behaviour). Present
    /// but malformed/duplicate entries reject the whole set — see `decode`.
    /// Structurally decoded only: root signatures, pair/SPKI/directory and
    /// epoch checks happen in `revocation_runtime::validate_relay_grants`.
    pub relay_grants: Vec<CoreRelayEvidence>,
}

pub(crate) struct PeerEvidence {
    pub identity: Vec<u8>,
    pub endpoints: Vec<u8>,
}

/// One structurally decoded `[[core.control.relay-grants]]` entry.
/// `grant` is the exact 210-byte canonical `CoreRelayGrant` encoding;
/// signature bytes are fixed-shape and kept untrusted here.
pub(crate) struct CoreRelayEvidence {
    pub grant: Vec<u8>,
    pub ed25519: [u8; ED25519_SIGNATURE_LEN],
    #[allow(
        clippy::large_enum_variant,
        reason = "boxed ML-DSA-65 signature keeps the evidence struct off the stack"
    )]
    pub mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

pub(crate) struct CoreHopEvidence {
    pub statement: Vec<u8>,
    pub ed25519: [u8; ED25519_SIGNATURE_LEN],
    pub mldsa65: Box<[u8; MLDSA65_SIGNATURE_LEN]>,
}

impl PeerEvidence {
    /// Exact configured bytes. Verification belongs to `verify_endpoints`.
    pub(in crate::config::v4) fn endpoints(&self) -> &[u8] {
        &self.endpoints
    }
}

pub(crate) enum FenceEvidence {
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

/// Decode the `[core.control]` evidence block carried by the Core document.
///
/// The Core document is self-contained: the same TOML that carries `[node]`,
/// `[trust]` and `[hop]` also carries the public control evidence, so there is
/// no second file to read and no second parser to agree with. `Missing` (no
/// section at all) and `Invalid` (a present section that is not the exact
/// signed schema) stay different errors.
///
/// Every accepted leaf is a public signed object or a public signature; a
/// signing key cannot appear here because the key space is closed and the
/// decoder never reads `[node]`. The private key path is untouched.
pub(in crate::config::v4) fn parse_from_config(
    config: &Config,
) -> Result<ControlEvidence, MaterialError> {
    let Some(control) = config.control.as_ref() else {
        return Err(MaterialError::ControlEvidenceMissing);
    };
    let table = control.table();
    // Re-encode instead of trusting the stored length: the bound must hold for
    // the bytes this decoder is about to read, not for an earlier copy. A
    // mismatch means the table was not produced by the schema merge.
    let encoded = toml::to_string(&Value::Table(table.clone()))
        .map_err(|_| MaterialError::ControlEvidenceInvalid)?;
    if encoded.is_empty()
        || encoded.len() > CORE_CONTROL_MAX
        || encoded.len() != control.encoded_len()
    {
        return Err(MaterialError::ControlEvidenceInvalid);
    }
    decode(table)
}

/// Exact, deterministic decode of one already-bounded `[core.control]` table.
/// Order of checks is fixed: key space, then shape, then value decoding, then
/// duplicate rejection. Signatures and freshness are still not checked here.
///
/// Parallel-array pairing: `grants`/`revokers`/`key-bindings` pair by array
/// index (one grant, one revoker grant and one key binding per membership
/// member, this host included) and must have equal, non-empty length;
/// `peers`/`peer-hops` form a separate index-paired group with the same
/// intra-group rule. There is no positional correspondence across the two
/// groups: this decoder never compares a length from the grants group with a
/// length from the peers group, and membership consistency is checked
/// separately at runtime. Non-local revokers, key bindings and SPKIs are
/// only structurally decoded here and never take part in a local
/// authorization decision on this host.
fn decode(table: &Table) -> Result<ControlEvidence, MaterialError> {
    reject_unknown(table, CORE_CONTROL_KEYS)?;
    let manifest = decode_base64(required_str(table, "manifest")?, MAX_MANIFEST)?;
    Manifest::decode(&manifest).map_err(|_| MaterialError::ControlEvidenceInvalid)?;
    let grants = array(table, "grants", MAX_MEMBERS)?;
    let revokers = array(table, "revokers", MAX_MEMBERS)?;
    let bindings = array(table, "key-bindings", MAX_MEMBERS)?;
    // One grant, revoker grant and key binding per membership member,
    // including this host; the parallel arrays must have the same length.
    if grants.is_empty() || grants.len() != revokers.len() || grants.len() != bindings.len() {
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
        reject_unknown(
            binding,
            &[
                "binding",
                "ed25519",
                "mldsa65",
                "ed25519-spki",
                "mldsa65-spki",
            ],
        )?;
        let raw = decode_base64(required_str(binding, "binding")?, MAX_KEY_BINDING)?;
        boreas_pki::v4_revocation_event::KeyBinding::decode(&raw)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?;
        binding_raw.push(raw);
        binding_ed.push(decode_hex_array(required_str(binding, "ed25519")?)?);
        binding_pq.push(decode_signature_box::<MLDSA65_SIGNATURE_LEN>(required_str(
            binding, "mldsa65",
        )?)?);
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
    let peers = array(table, "peers", MAX_MEMBERS)?;
    let peer_hops = array(table, "peer-hops", MAX_MEMBERS)?;
    // One hop statement per configured peer, in the same declared order; the
    // pairing is positional, so a missing or extra entry rejects the set.
    if peers.len() != peer_hops.len() {
        return Err(MaterialError::ControlEvidenceInvalid);
    }
    let mut peer_values = Vec::with_capacity(peers.len());
    let mut hop_values = Vec::with_capacity(peer_hops.len());
    let mut hop_core_ids: Vec<u8> = Vec::with_capacity(peer_hops.len());
    for (peer, hop) in peers.into_iter().zip(peer_hops) {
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
        // `hop` is already a `&Table` from `array`; only the closed key space
        // and the exact fixed-length shape are checked here. The statement is
        // structurally decoded, never verified: this layer neither pins the
        // root nor compares a SPKI, and it never produces a
        // `VerifiedCoreHopKey`.
        let (statement, ed25519, mldsa65) = signed_object(
            hop,
            &["statement", "ed25519", "mldsa65"],
            MAX_PEER_HOP_STATEMENT,
        )?;
        if statement.len() != MAX_PEER_HOP_STATEMENT {
            return Err(MaterialError::ControlEvidenceInvalid);
        }
        let decoded = CoreHopStatement::decode_tbs(&statement)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?;
        hop_values.push(CoreHopEvidence {
            statement,
            ed25519,
            mldsa65,
        });
        // Only the decoded statement identifies a duplicate. The raw TBS or
        // the signature shape is not an identity: a repeated (CoreID,
        // generation) pair, or one CoreID named with two different
        // generations, both reject the whole evidence set — every CoreID must
        // appear exactly once. This is a structural consistency check, not
        // trust: nothing here says the CoreID is a provisioned member.
        if hop_core_ids.contains(&decoded.core_id) {
            return Err(MaterialError::ControlEvidenceInvalid);
        }
        hop_core_ids.push(decoded.core_id);
    }
    // Optional `relay-grants`: absent = no relay (empty vec, legacy path).
    // Present must be a non-empty array of at most MAX_RELAY_GRANTS tables,
    // each strictly {grant,ed25519,mldsa65} with a canonical 210-byte grant.
    // Duplicate ordered (local_core,peer_core) pairs reject the whole set.
    let relay_grants = parse_relay_grants(table)?;
    Ok(ControlEvidence {
        manifest,
        manifest_ed25519: decode_hex_array(required_str(table, "manifest-ed25519")?)?,
        manifest_mldsa65: decode_signature_box(required_str(table, "manifest-mldsa65")?)?,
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
        peer_hops: hop_values,
        fence: parse_fence(
            table
                .get("fence")
                .ok_or(MaterialError::ControlEvidenceInvalid)?,
        )?,
        relay_grants,
    })
}

fn parse_relay_grants(table: &Table) -> Result<Vec<CoreRelayEvidence>, MaterialError> {
    let Some(value) = table.get("relay-grants") else {
        return Ok(Vec::new());
    };
    let values = value
        .as_array()
        .ok_or(MaterialError::ControlEvidenceInvalid)?;
    if values.is_empty() || values.len() > MAX_RELAY_GRANTS {
        return Err(MaterialError::ControlEvidenceInvalid);
    }
    let mut out = Vec::with_capacity(values.len());
    let mut pairs: Vec<(u8, u8)> = Vec::with_capacity(values.len());
    for entry in values {
        let entry_table = entry
            .as_table()
            .ok_or(MaterialError::ControlEvidenceInvalid)?;
        let (grant, ed25519, mldsa65) =
            signed_object(entry_table, &["grant", "ed25519", "mldsa65"], 1024)?;
        // Canonical fixed-length form only; decode also re-encodes and
        // compares byte-for-byte, so non-canonical spellings never pass.
        let decoded = boreas_pki::v4_core_relay::CoreRelayGrant::decode(&grant)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?;
        let pair = (decoded.local_core, decoded.peer_core);
        if pairs.contains(&pair) {
            return Err(MaterialError::ControlEvidenceInvalid);
        }
        pairs.push(pair);
        out.push(CoreRelayEvidence {
            grant,
            ed25519,
            mldsa65,
        });
    }
    Ok(out)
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
                    decode_hex_array(required_str(table, "digest")?)
                        .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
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
    reject_unknown(
        table,
        &[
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
        ],
    )?;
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
        net: decode_hex_array(required_str(table, "net")?)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        policy: decode_hex_array(required_str(table, "policy")?)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        issuer: decode_base64(required_str(table, "issuer")?, 64)?,
        issuer_generation: required_u64(table, "issuer-generation")?,
        core: u8::try_from(required_u64(table, "core")?)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        identity_generation: required_u64(table, "identity-generation")?,
        identity_hash: decode_hex_array(required_str(table, "identity-hash")?)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        seq: required_u64(table, "sequence")?,
        issued: required_u64(table, "issued")?,
        expires: required_u64(table, "expires")?,
        locators: parsed,
    };
    endpoints
        .encode()
        .map_err(|_| MaterialError::ControlEvidenceInvalid)
}

#[allow(
    clippy::type_complexity,
    reason = "fixed signed evidence tuple keeps the three verified payloads adjacent and avoids per-object heap allocation"
)]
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
        decode_base64(required_str(table, keys[0])?, limit)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        decode_hex_array(required_str(table, keys[1])?)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
        decode_signature_box(required_str(table, keys[2])?)
            .map_err(|_| MaterialError::ControlEvidenceInvalid)?,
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

#[cfg(test)]
mod tests {
    //! Structural tests for the `[core.control]` peer-hop contract.
    //!
    //! Every fixture is unsigned: signatures are fixed-shape placeholder bytes
    //! and no statement is root-verified here. These tests only prove the
    //! structural contract (closed keys, fixed lengths, positional pairing,
    //! duplicate rejection and the member cap); nothing here builds or asserts
    //! a `VerifiedCoreHopKey`.

    use super::*;
    use boreas_pki::v4_core_trust::{CORE_HOP_TBS_LEN, CoreHopAuthority};
    use boreas_pki::v4_current_authority::Entry;
    use boreas_pki::v4_revocation_event::KeyBinding;
    use boreas_proto::node_directory::Envelope;
    use boreas_proto::v4_reconcile::Namespace;

    const NET: [u8; 16] = [0x11; 16];
    const POLICY_DIGEST: [u8; 32] = [0x22; 32];

    fn b64(bytes: &[u8]) -> String {
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let a = chunk[0];
            let b = chunk.get(1).copied();
            let c = chunk.get(2).copied();
            const T: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            out.push(T[usize::from(a >> 2)] as char);
            out.push(T[usize::from(((a & 0x03) << 4) | b.unwrap_or(0) >> 4)] as char);
            out.push(if b.is_none() {
                '='
            } else {
                T[usize::from((b.unwrap_or(0) & 0x0f) << 2 | c.unwrap_or(0) >> 6)] as char
            });
            out.push(if c.is_none() {
                '='
            } else {
                T[usize::from(c.unwrap_or(0) & 0x3f)] as char
            });
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn manifest() -> Vec<u8> {
        Manifest {
            net: NET,
            root: [0x33; 32],
            policy: POLICY_DIGEST,
            sequence: 1,
            not_before: 1,
            expires: 100,
            entries: vec![Entry {
                core: 1,
                grant_digest: [0x44; 32],
                revoker: Namespace {
                    net: NET,
                    core: 1,
                    key: [0x55; 16],
                    generation: 1,
                    epoch: 1,
                },
                revoker_digest: [0x66; 32],
            }],
        }
        .encode()
        .expect("manifest encodes")
    }

    fn key_binding() -> Vec<u8> {
        KeyBinding {
            grant_digest: [0x44; 32],
            key_id: [0x77; 16],
            ed_spki_hash: [1; 32],
            pq_spki_hash: [2; 32],
            not_before: 1,
            expires: 100,
        }
        .encode()
        .expect("key binding encodes")
    }

    /// Signed-envelope form of one endpoint publication with a valid locator.
    fn endpoints(core: u8, generation: u64, identity_hash: u8) -> Vec<u8> {
        let tbs = Endpoints {
            net: NET,
            policy: POLICY_DIGEST,
            issuer: vec![0x88],
            issuer_generation: 1,
            core,
            identity_generation: generation,
            identity_hash: [identity_hash; 32],
            seq: 1,
            issued: 1,
            expires: 100,
            locators: vec![Locator {
                service: Service::Directory,
                url: "direct://192.0.2.10:7443".to_owned(),
                region: "a".to_owned(),
                weight: 1,
                capacity: 1,
            }],
        }
        .encode()
        .expect("endpoints encode");
        Envelope {
            kind: node_directory::ENDPOINT_TYPE,
            tbs,
            ed: vec![0; 64],
            pq: vec![0; 3309],
        }
        .encode()
        .expect("envelope encodes")
    }

    fn hop_tbs(core_id: u8, generation: u64, spki: u8) -> Vec<u8> {
        CoreHopStatement {
            net_id: NET,
            core_id,
            identity_generation: generation,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: [spki; 32],
            network_policy_digest: POLICY_DIGEST,
            not_before: 1,
            expires: 100,
        }
        .encode_tbs()
        .expect("hop TBS encodes")
    }

    fn signed(raw: &[u8], key: &str) -> Table {
        let mut table = Table::new();
        table.insert(key.to_owned(), Value::String(b64(raw)));
        table.insert("ed25519".to_owned(), Value::String(hex(&[0; 64])));
        table.insert("mldsa65".to_owned(), Value::String(hex(&[0; 3309])));
        table
    }

    /// Members `(core, generation, identity_hash_byte)` in declared order.
    fn control_table(members: &[(u8, u64, u8)]) -> Table {
        let mut table = Table::new();
        table.insert("manifest".to_owned(), Value::String(b64(&manifest())));
        table.insert("manifest-ed25519".to_owned(), Value::String(hex(&[0; 64])));
        table.insert(
            "manifest-mldsa65".to_owned(),
            Value::String(hex(&[0; 3309])),
        );
        let grants = Value::Array(
            members
                .iter()
                .map(|_| Value::Table(signed(&[7; 135], "grant")))
                .collect(),
        );
        let revokers = Value::Array(
            members
                .iter()
                .map(|_| Value::Table(signed(&[8; 135], "revocation-grant")))
                .collect(),
        );
        let mut bindings = Vec::new();
        for (index, _) in members.iter().enumerate() {
            let mut table = signed(&key_binding(), "binding");
            table.insert(
                "ed25519-spki".to_owned(),
                Value::String(b64(&[0x30, index as u8])),
            );
            table.insert("mldsa65-spki".to_owned(), Value::String(b64(&[0x30, 9])));
            bindings.push(Value::Table(table));
        }
        table.insert("grants".to_owned(), grants);
        table.insert("revokers".to_owned(), revokers);
        table.insert("key-bindings".to_owned(), Value::Array(bindings));
        table.insert(
            "status".to_owned(),
            Value::Table(signed(&[9; 32], "snapshot")),
        );
        let mut peers = Vec::new();
        let mut hops = Vec::new();
        for (core, generation, hash) in members {
            let mut peer = Table::new();
            peer.insert("identity".to_owned(), Value::String(b64(&[*core])));
            peer.insert(
                "endpoints".to_owned(),
                Value::String(b64(&endpoints(*core, *generation, *hash))),
            );
            peers.push(Value::Table(peer));
            hops.push(Value::Table(signed(
                &hop_tbs(*core, *generation, *hash),
                "statement",
            )));
        }
        table.insert("peer-hops".to_owned(), Value::Array(hops));
        table.insert("peers".to_owned(), Value::Array(peers));
        table.insert(
            "fence".to_owned(),
            Value::Table(Table::from_iter([
                ("kind".to_owned(), Value::String("remote".to_owned())),
                ("token".to_owned(), Value::Integer(7)),
            ])),
        );
        table
    }

    const ONE: [(u8, u64, u8); 1] = [(1, 1, 0x01)];
    const TWO: [(u8, u64, u8); 2] = [(1, 1, 0x01), (2, 1, 0x02)];

    fn decode_ok(members: &[(u8, u64, u8)]) -> ControlEvidence {
        decode(&control_table(members)).expect("structurally valid control set")
    }

    fn decode_err(table: &Table) {
        assert_eq!(
            decode(table).map(|_| ()).unwrap_err(),
            MaterialError::ControlEvidenceInvalid
        );
    }

    #[test]
    fn peer_hops_pair_positionally_and_stay_untrusted_bytes() {
        let evidence = decode_ok(&TWO);
        assert_eq!(evidence.peers.len(), 2);
        assert_eq!(evidence.peer_hops.len(), 2);
        for ((peer, hop), (core, generation, hash)) in evidence
            .peers
            .iter()
            .zip(&evidence.peer_hops)
            .zip(TWO.iter())
        {
            assert_eq!(peer.identity, [*core]);
            assert_eq!(hop.statement, hop_tbs(*core, *generation, *hash));
            // The exact fixed-size signature shapes are preserved verbatim.
            assert_eq!(hop.ed25519, [0u8; 64]);
            assert_eq!(hop.mldsa65.as_ref(), &[0u8; 3309]);
        }
        // ML-DSA-65 signatures keep the decoder's boxed fixed-size shape.
        assert_eq!(
            evidence.grant_mldsa65[0].as_ref(),
            &[0u8; MLDSA65_SIGNATURE_LEN]
        );
        assert_eq!(
            evidence.revoker_mldsa65[0].as_ref(),
            &[0u8; MLDSA65_SIGNATURE_LEN]
        );
        assert_eq!(
            evidence.key_binding_mldsa65[0].as_ref(),
            &[0u8; MLDSA65_SIGNATURE_LEN]
        );
    }

    #[test]
    fn sixteen_members_including_the_local_core_are_accepted() {
        let members: Vec<(u8, u64, u8)> = (1u8..=16).map(|core| (core, 1, core)).collect();
        let evidence = decode_ok(&members);
        assert_eq!(evidence.peer_hops.len(), 16);
        assert_eq!(evidence.grants.len(), 16);
    }

    #[test]
    fn seventeen_members_are_refused() {
        let mut members: Vec<(u8, u64, u8)> = (1u8..=16).map(|core| (core, 1, core)).collect();
        members.push((16, 2, 0xff));
        decode_err(&control_table(&members));
        // The same cap holds for every per-member array on its own: 17
        // grants, revokers or key bindings are a shape refusal even when the
        // counts would otherwise agree.
        for key in ["grants", "revokers", "key-bindings"] {
            let mut table = control_table(&ONE);
            for name in ["grants", "revokers", "key-bindings"] {
                let Value::Array(values) = table.get_mut(name).expect("per-member array") else {
                    panic!("{name} must be an array");
                };
                let extra = values[0].clone();
                values.extend((0..16).map(|_| extra.clone()));
            }
            let Value::Array(values) = table.get_mut(key).expect("per-member array") else {
                panic!("{key} must be an array");
            };
            let extra = values[0].clone();
            values.push(extra);
            decode_err(&table);
        }
    }

    #[test]
    fn peer_hops_length_must_equal_peers_length_and_never_be_empty() {
        let mut missing = control_table(&TWO);
        let Value::Array(hops) = missing.get_mut("peer-hops").expect("peer-hops") else {
            panic!("peer-hops must be an array");
        };
        hops.pop();
        decode_err(&missing);

        let mut extra = control_table(&TWO);
        let Value::Array(hops) = extra.get_mut("peer-hops").expect("peer-hops") else {
            panic!("peer-hops must be an array");
        };
        let clone = hops[0].clone();
        hops.push(clone);
        decode_err(&extra);

        let mut empty_hops = control_table(&ONE);
        empty_hops.insert("peer-hops".to_owned(), Value::Array(Vec::new()));
        decode_err(&empty_hops);

        let mut no_peers = control_table(&ONE);
        no_peers.insert("peers".to_owned(), Value::Array(Vec::new()));
        no_peers.insert("peer-hops".to_owned(), Value::Array(Vec::new()));
        decode_err(&no_peers);
    }

    #[test]
    fn a_repeated_core_id_is_refused_whatever_the_generation() {
        // Same CoreID and generation twice, even when the raw bytes differ.
        decode_err(&control_table(&[(1, 1, 0x01), (1, 1, 0x01)]));
        decode_err(&control_table(&[(1, 1, 0x01), (1, 1, 0x02)]));
        // Same CoreID named with a different generation is still a duplicate
        // Core, because membership binds exactly one generation per Core.
        decode_err(&control_table(&[(1, 1, 0x01), (1, 2, 0x01)]));
    }

    #[test]
    fn duplicate_detection_uses_the_decoded_statement_not_the_shape() {
        // Two entries with byte-identical placeholder signatures but distinct
        // CoreIDs are not duplicates: the signature shape is not an identity.
        let evidence = decode_ok(&TWO);
        assert_eq!(evidence.peer_hops[0].ed25519, evidence.peer_hops[1].ed25519);
        assert_ne!(
            evidence.peer_hops[0].statement,
            evidence.peer_hops[1].statement
        );
    }

    #[test]
    fn hop_entry_shape_is_closed_and_fixed_length() {
        let base = control_table(&ONE);
        let hop = |table: &Table| {
            let Value::Array(hops) = table.get("peer-hops").expect("peer-hops") else {
                panic!("peer-hops must be an array");
            };
            hops[0].as_table().expect("hop table").clone()
        };
        let mutate = |f: &dyn Fn(&mut Table)| {
            let mut table = base.clone();
            let mut entry = hop(&table);
            f(&mut entry);
            let Value::Array(hops) = table.get_mut("peer-hops").expect("peer-hops") else {
                panic!("peer-hops must be an array");
            };
            hops[0] = Value::Table(entry);
            decode_err(&table);
        };

        // Unknown key inside one hop entry.
        mutate(&|entry| {
            entry.insert("spki".to_owned(), Value::String("canary".to_owned()));
        });
        // Missing key.
        mutate(&|entry| {
            entry.remove("mldsa65");
        });
        // Wrong statement length: one byte short, one byte long, and a
        // zero-filled buffer of the right length (wrong schema version).
        let mut long = hop_tbs(1, 1, 1);
        long.push(0);
        for raw in [
            hop_tbs(1, 1, 1)[..CORE_HOP_TBS_LEN - 1].to_vec(),
            long,
            vec![0; CORE_HOP_TBS_LEN],
        ] {
            mutate(&|entry| {
                entry.insert("statement".to_owned(), Value::String(b64(&raw)));
            });
        }
        // Structurally invalid statements: CoreID 0 and 17, zero generation.
        for (core, generation) in [(0u8, 1u64), (17, 1), (1, 0)] {
            mutate(&|entry| {
                let mut raw = hop_tbs(1, 1, 1);
                raw[20] = core;
                raw[21..29].copy_from_slice(&generation.to_be_bytes());
                entry.insert("statement".to_owned(), Value::String(b64(&raw)));
            });
        }
        // Wrong signature shapes.
        mutate(&|entry| {
            entry.insert("ed25519".to_owned(), Value::String(hex(&[0; 63])));
        });
        mutate(&|entry| {
            entry.insert("mldsa65".to_owned(), Value::String(hex(&[0; 3308])));
        });
        mutate(&|entry| {
            entry.insert("mldsa65".to_owned(), Value::String(hex(&[0; 3310])));
        });
        // A hop entry that is not a table.
        let mut scalar = base.clone();
        scalar.insert(
            "peer-hops".to_owned(),
            Value::Array(vec![Value::String("canary".to_owned())]),
        );
        decode_err(&scalar);
    }

    fn relay_grant_bytes(local: u8, peer: u8) -> Vec<u8> {
        boreas_pki::v4_core_relay::CoreRelayGrant {
            net: NET,
            policy_digest: POLICY_DIGEST,
            local_core: local,
            peer_core: peer,
            local_generation: 1,
            peer_generation: 1,
            local_spki: [0xA1; 32],
            peer_spki: [0xB2; 32],
            auth_epoch: 1,
            policy_epoch: 1,
            local_allocator_epoch: 1,
            peer_allocator_epoch: 1,
            local_first: 0x0A14_0101,
            local_last: 0x0A14_0104,
            peer_first: 0x0A14_0201,
            peer_last: 0x0A14_0204,
            sequence: 1,
            not_before: 1,
            expires: 100,
        }
        .encode()
        .expect("relay grant encodes")
    }

    fn relay_entry(local: u8, peer: u8) -> Value {
        Value::Table(signed(&relay_grant_bytes(local, peer), "grant"))
    }

    #[test]
    fn relay_grants_absent_is_empty_and_present_decodes() {
        let evidence = decode_ok(&ONE);
        assert!(evidence.relay_grants.is_empty());
        let mut table = control_table(&ONE);
        table.insert(
            "relay-grants".to_owned(),
            Value::Array(vec![relay_entry(1, 2), relay_entry(1, 3)]),
        );
        let evidence = decode(&table).expect("relay grants decode");
        assert_eq!(evidence.relay_grants.len(), 2);
        assert_eq!(evidence.relay_grants[0].grant, relay_grant_bytes(1, 2));
        assert_eq!(evidence.relay_grants[0].ed25519, [0u8; 64]);
        assert_eq!(evidence.relay_grants[1].mldsa65.as_ref(), &[0u8; 3309]);
    }

    #[test]
    fn relay_grants_malformed_duplicate_and_over_cap_refused() {
        // Empty present array.
        let mut table = control_table(&ONE);
        table.insert("relay-grants".to_owned(), Value::Array(Vec::new()));
        decode_err(&table);
        // Not an array.
        let mut table = control_table(&ONE);
        table.insert("relay-grants".to_owned(), Value::String("canary".to_owned()));
        decode_err(&table);
        // Duplicate ordered pair (1,2) twice, even with different signature shapes.
        let mut table = control_table(&ONE);
        table.insert(
            "relay-grants".to_owned(),
            Value::Array(vec![relay_entry(1, 2), relay_entry(1, 2)]),
        );
        decode_err(&table);
        // Reverse orientation is a distinct pair: accepted.
        let mut table = control_table(&ONE);
        table.insert(
            "relay-grants".to_owned(),
            Value::Array(vec![relay_entry(1, 2), relay_entry(2, 1)]),
        );
        assert_eq!(decode(&table).expect("reverse pair").relay_grants.len(), 2);
        // Over cap: 17 distinct pairs (local 1..3 x peer) trimmed to unique pairs.
        let mut many = Vec::new();
        for local in 1..=3u8 {
            for peer in 1..=16u8 {
                if peer != local {
                    many.push(relay_entry(local, peer));
                }
            }
        }
        many.truncate(17);
        assert_eq!(many.len(), 17);
        let mut table = control_table(&ONE);
        table.insert("relay-grants".to_owned(), Value::Array(many));
        decode_err(&table);
        // Unknown key inside an entry; truncated grant; wrong sig lengths.
        for mutate in [
            |e: &mut Table| { e.insert("spki".to_owned(), Value::String("canary".to_owned())); },
            |e: &mut Table| { e.insert("grant".to_owned(), Value::String(b64(&relay_grant_bytes(1, 2)[..209]))); },
            |e: &mut Table| { e.insert("ed25519".to_owned(), Value::String(hex(&[0u8; 63]))); },
            |e: &mut Table| { e.insert("mldsa65".to_owned(), Value::String(hex(&[0u8; 3310]))); },
            |e: &mut Table| { e.remove("mldsa65"); },
        ] {
            let mut table = control_table(&ONE);
            let Value::Table(mut entry) = relay_entry(1, 2) else { panic!("table") };
            mutate(&mut entry);
            table.insert("relay-grants".to_owned(), Value::Array(vec![Value::Table(entry)]));
            decode_err(&table);
        }
        // Unknown top-level key still refused (closed key space incl. new key).
        let mut table = control_table(&ONE);
        table.insert("relay-grant".to_owned(), Value::Array(vec![relay_entry(1, 2)]));
        decode_err(&table);
    }

    #[test]
    fn peer_hops_is_a_required_closed_key_of_the_control_table() {
        let mut missing = control_table(&ONE);
        missing.remove("peer-hops");
        decode_err(&missing);
        let mut wrong_type = control_table(&ONE);
        wrong_type.insert("peer-hops".to_owned(), Value::String("canary".to_owned()));
        decode_err(&wrong_type);
        let mut unknown = control_table(&ONE);
        unknown.insert("peer-hop".to_owned(), Value::Array(Vec::new()));
        decode_err(&unknown);
    }
}
