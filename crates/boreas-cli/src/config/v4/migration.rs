//! Minimal v4 candidate verifier: `legacy-verify` only.
//!
//! This module owns exactly one command — the `legacy-verify` dispatch
//! preserved from the retired legacy entry point. It accepts an
//! independently reviewed v4 candidate plus a local node-identity
//! envelope, structurally parses the identity, validates the candidate
//! as a native v4 document, and checks that the candidate's role and
//! network claim match the identity alongside local key-pair and
//! authorization checks.
//!
//! There is deliberately no code here for parsing, reviewing, or
//! creating candidates from v1-v3 sources: v4 owns no parser for those
//! schemas (the v4 model is version-4 only, and those schemas do not
//! derive from it), so `legacy-review` / `legacy-candidate` remain
//! rejected upstream in `cli.rs` with `E_LEGACY_PARSER_UNAVAILABLE`
//! without ever reaching this module. Nothing here reads legacy state,
//! imports material, signs, performs network I/O, or starts a node.
//! Output carries no path, secret, or raw configuration byte: only the
//! candidate digest, its scope, and fixed capability booleans.
use std::{fmt::Write, path::Path};

use boreas_proto::{
    messages::{MAX_SIGNED_OBJECT_LEN, SignedObject},
    objects::{self, MldsaParameterSet, NodeRole as SignedRole, ObjectBody},
};

use super::{model::Role, source};

const USAGE: &str = "boreas config legacy-verify <candidate.toml> --identity <local.signed>\n\
                     Offline only. Verifies an independently reviewed v4 candidate; \
                     never parses, imports, or activates legacy material.";

/// Structural claims decoded from a signed node-identity envelope.
/// This is structure parsing only, never signature, time, or root
/// validation: the resulting claims are usable only for matching a
/// local v4 candidate, and the output of this module never reports
/// them as verified.
#[allow(dead_code)]
struct Identity {
    role: Role,
    network: String,
}

#[allow(dead_code)]
fn decode_identity(data: &[u8]) -> Result<Identity, &'static str> {
    // This is strictly structure parsing, NOT signature, time or root validation.
    let signed = SignedObject::decode(data).map_err(|_| "E_IDENTITY_INVALID_OR_UNSUPPORTED")?;
    let object =
        objects::decode_tbs(&signed.raw_tbs).map_err(|_| "E_IDENTITY_INVALID_OR_UNSUPPORTED")?;
    let ObjectBody::NodeIdentity(node) = object.body else {
        return Err("E_IDENTITY_NOT_NODE");
    };
    let role = match node.role {
        SignedRole::Edge => Role::Edge,
        SignedRole::Core => Role::Core,
        SignedRole::EnrollmentService => return Err("E_IDENTITY_ROLE_UNSUPPORTED"),
    };
    if node.mldsa_parameter_set != MldsaParameterSet::Mldsa65
        || node.identity_pub_mldsa.len() != 1952
    {
        return Err("E_IDENTITY_ALGORITHM_UNSUPPORTED");
    }
    Ok(Identity {
        role,
        network: hex(&node.net_id),
    })
}

#[allow(dead_code)]
fn read_identity(path: &Path) -> Result<Identity, &'static str> {
    let data = source::read_binary(path, MAX_SIGNED_OBJECT_LEN).map_err(|e| e.code())?;
    decode_identity(&data)
}

#[allow(dead_code)]
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[allow(dead_code)]
fn role_name(role: Role) -> &'static str {
    match role {
        Role::Edge => "edge",
        Role::Core => "core",
    }
}

pub(super) fn run(args: &[String]) -> (u8, String, String) {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        return (0, USAGE.into(), String::new());
    }
    let result = match args {
        [action, file, flag, identity] if action == "legacy-verify" && flag == "--identity" => {
            verify_candidate(Path::new(file), Path::new(identity))
        }
        _ => Err("E_LEGACY_USAGE"),
    };
    match result {
        Ok(out) => (0, out, String::new()),
        Err(code) => (2, String::new(), code.into()),
    }
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn verify_candidate(path: &Path, identity_path: &Path) -> Result<String, &'static str> {
    use super::{canonical, material::Material};
    use std::time::{SystemTime, UNIX_EPOCH};
    let identity = read_identity(identity_path)?;
    let source = source::read_single(path).map_err(|e| e.code())?;
    let text = source.members()[0].text();
    let parts = [super::merge::Part::new(0, "<single>", text)];
    let config = super::load::validate(source::Shape::SingleFile, &parts)
        .map_err(|_| "E_TEMPLATE_INVALID")?;
    if config.role != identity.role || config.trust.network.to_hex() != identity.network {
        return Err("E_TEMPLATE_IDENTITY_MISMATCH");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "E_VERIFICATION_TIME")?;
    let now = u64::try_from(now.as_micros()).map_err(|_| "E_VERIFICATION_TIME")?;
    let material = Material::from_config(&config).map_err(|_| "E_V4_MATERIAL_INVALID")?;
    let provisioned = material
        .provision(now)
        .map_err(|_| "E_V4_AUTHORIZATION_INVALID")?;
    if provisioned.role() != identity.role {
        return Err("E_TEMPLATE_IDENTITY_MISMATCH");
    }
    match &provisioned {
        super::material::ProvisionedMaterial::Edge(edge) => {
            edge.edge_client()
                .map_err(|_| "E_V4_LOCAL_IDENTITY_INVALID")?;
        }
        super::material::ProvisionedMaterial::Core(core) => {
            core.core_acceptor()
                .map_err(|_| "E_V4_LOCAL_IDENTITY_INVALID")?;
            core.static_permit_signer()
                .map_err(|_| "E_V4_LOCAL_IDENTITY_INVALID")?;
        }
    }
    let digest = canonical::config_digest(&config).ok_or("E_HASH_UNAVAILABLE")?;
    Ok(format!(
        concat!(
            "{{\"candidate_digest\":\"sha256:{}\",\"digest_scope\":\"local-sensitive\",",
            "\"v4_policy_access_checked\":true,\"local_key_pair_checked\":true,",
            "\"certificate_chain_verified\":false,\"peer_statement_checked_on_handshake\":false,",
            "\"legacy_identity_verified\":false,\"legacy_key_ownership_verified\":false,",
            "\"revocation_reconciled\":false,\"runtime_started\":false}}"
        ),
        hex(&digest)
    ))
}

#[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
fn verify_candidate(_path: &Path, _identity_path: &Path) -> Result<String, &'static str> {
    Err("E_V4_VERIFICATION_UNAVAILABLE")
}

#[cfg(test)]
#[path = "migration/tests.rs"]
mod tests;
