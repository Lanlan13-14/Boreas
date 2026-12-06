//! Offline legacy review and explicit v4 candidate creation. No signing,
//! material import, state access, network I/O, or runtime startup.
use std::{fmt::Write, path::Path};

use boreas_proto::{
    messages::{MAX_SIGNED_OBJECT_LEN, SignedObject},
    objects::{self, MldsaParameterSet, NodeRole as SignedRole, ObjectBody},
};

use super::{
    load,
    model::Role,
    source::{self, Shape},
};
use crate::config::{
    self, NodeRole, RuntimeCapabilities,
    v3::{self, NodeDocument},
};

const USAGE: &str = "boreas config legacy-review <v1-v3-file> [--identity <local.signed>]\n\
                     boreas config legacy-candidate <v1-v3-file> --identity <local.signed> --template <v4-file> --confirm REVIEW-ONLY\n\
                     boreas config legacy-verify <candidate.toml> --identity <local.signed>\n\
                     Offline only. The template is operator-supplied, never signed or activated.";

struct Legacy {
    version: u32,
    role: Option<Role>,
    network: Option<String>,
    node_id: Option<u16>,
    generation: Option<u64>,
    state_dir: std::path::PathBuf,
    flags: Vec<&'static str>,
}

struct Identity {
    role: Role,
    network: String,
    node_id: u16,
    generation: u64,
    ed: [u8; 32],
    ml: Vec<u8>,
}

fn read_legacy(path: &Path) -> Result<Legacy, &'static str> {
    let source = source::read_single(path).map_err(|e| e.code())?;
    let text = source.members()[0].text();
    // These are structural review capabilities, not runtime availability claims.
    let caps = RuntimeCapabilities {
        dns_tcp: true,
        control_socket: true,
        e2e_relay: true,
    };
    match v3::parse_runtime_config(text, caps).map_err(|_| "E_LEGACY_INVALID_OR_UNSUPPORTED")? {
        NodeDocument::Legacy(old) => {
            let role = match old.identity.role {
                NodeRole::Core => Role::Core,
                NodeRole::Edge => Role::Edge,
                _ => return Err("E_LEGACY_ROLE_UNSUPPORTED"),
            };
            let mut flags = vec![
                "legacy-uplink-and-path-counts",
                "legacy-vip-and-identity-claims",
                "legacy-authorizations-not-inspected",
            ];
            if old.dns.is_some() {
                flags.push("dns");
            }
            if old.limits.ipv6 {
                flags.push("ipv6");
            }
            if old.limits.advertise_routes {
                flags.push("route-advertisement");
            }
            if old.limits.accept_routes {
                flags.push("route-acceptance");
            }
            if old.limits.edge_direct {
                flags.push("edge-direct");
            }
            if old.limits.allow_edges {
                flags.push("edge-admission");
            }
            if old.limits.default_route {
                flags.push("default-route");
            }
            if old.security.mode != config::SecurityMode::E2eRequired
                || old.security.suite != config::CryptoSuite::Pq768
            {
                flags.push("security-policy");
            }
            Ok(Legacy {
                version: old.schema.as_u32(),
                role: Some(role),
                network: Some(old.network.net_id.to_ascii_lowercase()),
                node_id: Some(old.identity.node_id),
                generation: Some(old.identity.identity_generation),
                state_dir: old.paths.state_dir,
                flags,
            })
        }
        NodeDocument::V3(old) => {
            let mut flags = vec![
                "bootstrap-and-recovery",
                "legacy-vip-and-identity-claims",
                "legacy-resource-and-tun-settings",
                "legacy-route-direct-and-admission-authorizations-not-inspected",
            ];
            if !old.listen.is_empty() {
                flags.push("legacy-listeners-and-service-kinds");
            }
            if !old.neighbors.is_empty() {
                flags.push("legacy-neighbor-graph");
            }
            if old.listen.iter().any(|l| l.wss_fallback) {
                flags.push("wss-fallback");
            }
            Ok(Legacy {
                version: 3,
                role: None,
                network: None,
                node_id: None,
                generation: None,
                state_dir: old.state_dir,
                flags,
            })
        }
    }
}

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
        node_id: node.node_id,
        generation: node.identity_generation,
        ed: node.identity_pub_ed25519,
        ml: node.identity_pub_mldsa,
    })
}

fn read_identity(path: &Path) -> Result<Identity, &'static str> {
    let data = source::read_binary(path, MAX_SIGNED_OBJECT_LEN).map_err(|e| e.code())?;
    decode_identity(&data)
}

fn compatible(old: &Legacy, identity: &Identity) -> Result<(), &'static str> {
    if old.role.is_some_and(|role| role != identity.role) {
        return Err("E_LEGACY_IDENTITY_ROLE_MISMATCH");
    }
    if old
        .network
        .as_ref()
        .is_some_and(|net| net != &identity.network)
    {
        return Err("E_LEGACY_IDENTITY_NETWORK_MISMATCH");
    }
    if old.node_id.is_some_and(|node| node != identity.node_id)
        || old
            .generation
            .is_some_and(|generation| generation != identity.generation)
    {
        return Err("E_LEGACY_IDENTITY_BINDING_MISMATCH");
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Edge => "edge",
        Role::Core => "core",
    }
}

#[cfg(feature = "openssl-inner-tls")]
fn fingerprint(bytes: &[u8]) -> String {
    format!("\"sha256:{}\"", hex(&openssl::sha::sha256(bytes)))
}
#[cfg(not(feature = "openssl-inner-tls"))]
fn fingerprint(_bytes: &[u8]) -> String {
    "null".into()
}

fn report(old: &Legacy, identity: Option<&Identity>) -> String {
    let role = identity
        .map(|i| i.role)
        .or(old.role)
        .map_or("null".to_owned(), |r| format!("\"{}\"", role_name(r)));
    let keys = identity.map_or_else(|| "null".into(), |i| format!(
        "{{\"claimed_network\":\"{}\",\"claimed_node_id\":{},\"claimed_generation\":{},\"ed25519_sha256\":{},\"mldsa65_sha256\":{}}}",
        i.network, i.node_id, i.generation, fingerprint(&i.ed), fingerprint(&i.ml)));
    let flags = old
        .flags
        .iter()
        .map(|f| format!("\"{f}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "{{\"legacy_version\":{},\"claimed_role\":{},\"identity_candidate\":{},",
            "\"identity_status\":\"unverified-possible-reuse-only\",",
            "\"identity_public_key_fingerprint_scope\":\"local-sensitive\",",
            "\"requires_new_authority\":[\"device-or-core-identity\",\"network-policy-and-trust\",",
            "\"access-and-operational-grants\",\"revocation-and-enrollment-grants-if-needed\",",
            "\"route-and-static-address-permits-if-needed\"],",
            "\"manual_review\":[{}],\"not_imported\":[\"session\",\"attachment\",\"lease\",\"runtime-state\"],",
            "\"verified_signatures\":false,\"legacy_private_key_files_read\":false,\"runtime_started\":false}}"
        ),
        old.version, role, keys, flags
    )
}

fn candidate(
    old: &Legacy,
    identity: &Identity,
    template_path: &Path,
) -> Result<String, &'static str> {
    compatible(old, identity)?;
    // Exact single-file bytes are retained only in the private saved file. No
    // source material or guessed endpoint is inserted into this template.
    let template = source::read_single(template_path).map_err(|e| e.code())?;
    let text = template.members()[0].text();
    let part = [super::merge::Part::new(0, "<single>", text)];
    let model = load::validate(Shape::SingleFile, &part).map_err(|_| "E_TEMPLATE_INVALID")?;
    // Contract examples use these markers for fictitious credentials. Never
    // save an example as if it were a provisioned candidate.
    if text.contains('<') || text.contains('>') {
        return Err("E_TEMPLATE_PLACEHOLDER_OR_UNSUPPORTED");
    }
    if model.role != identity.role {
        return Err("E_TEMPLATE_ROLE_MISMATCH");
    }
    if model.trust.network.to_hex() != identity.network {
        return Err("E_TEMPLATE_NETWORK_MISMATCH");
    }
    // Do not permit a candidate whose derived v4 state root intersects the
    // declared old state. Check syntax without touching either directory.
    let old_state = &old.state_dir;
    if !old_state.is_absolute()
        || old_state.components().any(|c| {
            !matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err("E_LEGACY_STATE_PATH_UNSAFE");
    }
    let new_state = Path::new("/var/lib/boreas/v4")
        .join(model.trust.network.to_hex())
        .join(role_name(model.role))
        .join(&model.instance);
    if old_state.starts_with(&new_state) || new_state.starts_with(old_state) {
        return Err("E_STATE_PATH_OVERLAP");
    }
    let header = "# REVIEW CANDIDATE ONLY: not activated, not signature-verified.\n# Independently reissue and verify all v4 authority; do not import old runtime state.\n# Manually review all legacy intent, identity and key bindings before installation.\n";
    let document = format!("{header}{text}");
    if document.len() > super::merge::MAX_SINGLE_FILE_BYTES {
        return Err("E_CANDIDATE_TOO_LARGE");
    }
    let parts = [super::merge::Part::new(0, "<single>", &document)];
    load::validate(Shape::SingleFile, &parts).map_err(|_| "E_TEMPLATE_INVALID")?;
    Ok(document)
}

pub(super) fn run(args: &[String]) -> (u8, String, String) {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        return (0, USAGE.into(), String::new());
    }
    let result = match args {
        [action, old] if action == "legacy-review" => review(Path::new(old), None),
        [action, old, flag, identity] if action == "legacy-review" && flag == "--identity" => {
            review(Path::new(old), Some(Path::new(identity)))
        }
        [action, file, flag, identity] if action == "legacy-verify" && flag == "--identity" => {
            verify_candidate(Path::new(file), Path::new(identity))
        }
        [
            action,
            old,
            id_flag,
            identity,
            template_flag,
            template,
            confirm_flag,
            confirm,
        ] if action == "legacy-candidate"
            && id_flag == "--identity"
            && template_flag == "--template"
            && confirm_flag == "--confirm"
            && confirm == "REVIEW-ONLY" =>
        {
            create(Path::new(old), Path::new(identity), Path::new(template))
        }
        _ => Err("E_LEGACY_USAGE"),
    };
    match result {
        Ok(out) => (0, out, String::new()),
        Err(code) => (2, String::new(), code.into()),
    }
}

fn review(path: &Path, identity_path: Option<&Path>) -> Result<String, &'static str> {
    let old = read_legacy(path)?;
    let identity = identity_path.map(read_identity).transpose()?;
    if let Some(ref identity) = identity {
        compatible(&old, identity)?;
    }
    Ok(report(&old, identity.as_ref()))
}

#[cfg(all(target_os = "linux", feature = "openssl-inner-tls"))]
fn verify_candidate(path: &Path, identity_path: &Path) -> Result<String, &'static str> {
    use super::{canonical, material::Material};
    use std::time::{SystemTime, UNIX_EPOCH};
    let identity = read_identity(identity_path)?;
    let source = source::read_single(path).map_err(|e| e.code())?;
    let text = source.members()[0].text();
    let parts = [super::merge::Part::new(0, "<single>", text)];
    let config = load::validate(Shape::SingleFile, &parts).map_err(|_| "E_TEMPLATE_INVALID")?;
    if config.role != identity.role || config.trust.network.to_hex() != identity.network {
        return Err("E_TEMPLATE_IDENTITY_MISMATCH");
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "E_VERIFICATION_TIME")?;
    let now = u64::try_from(now.as_micros()).map_err(|_| "E_VERIFICATION_TIME")?;
    let material = Material::from_config(&config).map_err(|_| "E_V4_MATERIAL_INVALID")?;
    let provisioned = material.provision(now).map_err(|_| "E_V4_AUTHORIZATION_INVALID")?;
    if provisioned.role() != identity.role {
        return Err("E_TEMPLATE_IDENTITY_MISMATCH");
    }
    match &provisioned {
        super::material::ProvisionedMaterial::Edge(edge) => {
            edge.edge_client().map_err(|_| "E_V4_LOCAL_IDENTITY_INVALID")?;
        }
        super::material::ProvisionedMaterial::Core(core) => {
            core.core_acceptor().map_err(|_| "E_V4_LOCAL_IDENTITY_INVALID")?;
            core.static_permit_signer().map_err(|_| "E_V4_LOCAL_IDENTITY_INVALID")?;
        }
    }
    let digest = canonical::config_digest(&config).ok_or("E_HASH_UNAVAILABLE")?;
    Ok(format!(
        "{{\"candidate_digest\":\"sha256:{}\",\"digest_scope\":\"local-sensitive\",\"v4_policy_access_checked\":true,\"local_key_pair_checked\":true,\"certificate_chain_verified\":false,\"peer_statement_checked_on_handshake\":false,\"legacy_identity_verified\":false,\"legacy_key_ownership_verified\":false,\"revocation_reconciled\":false,\"runtime_started\":false}}",
        hex(&digest)
    ))
}

#[cfg(not(all(target_os = "linux", feature = "openssl-inner-tls")))]
fn verify_candidate(_path: &Path, _identity_path: &Path) -> Result<String, &'static str> {
    Err("E_V4_VERIFICATION_UNAVAILABLE")
}

fn create(path: &Path, identity_path: &Path, template_path: &Path) -> Result<String, &'static str> {
    let old = read_legacy(path)?;
    let identity = read_identity(identity_path)?;
    let document = candidate(&old, &identity, template_path)?;
    let name = config::save_v4_candidate_bytes(&document).map_err(|_| "E_CANDIDATE_SAVE")?;
    // Name is generated by the candidate writer, not user input.
    Ok(format!(
        "{{\"saved\":true,\"candidate\":\"{}\",\"version\":4,\"activated\":false,\"verified_signatures\":false,\"review\":{}}}",
        name,
        report(&old, Some(&identity))
    ))
}

#[cfg(test)]
#[path = "migration/tests.rs"]
mod tests;
