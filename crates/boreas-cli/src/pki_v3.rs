//! Offline v3 node material assembly. Root and IA keys remain in the CA dir.
//!
//! Retired user entry (Phase G): `boreas pki v3-prepare` no longer reaches
//! [`prepare`]; the dispatcher in `main.rs` rejects it with exit code 2 and
//! the legacy-runtime-retired migration pointer (`boreas <v4-config.toml>`,
//! `boreas migrate inspect` / `boreas migrate plan`). This module is kept
//! only so the retired code path stays compilable/internal for now; it is
//! not a supported way to provision a node.
use boreas_pki::{NetworkRootPin, provisioning::RootsBundle, verify_network_policy};
use boreas_proto::{
    messages::SignedObject,
    node_directory::{Member, Membership},
    objects::{self, MldsaParameterSet, NodeRole, ObjectBody},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|_| "pki v3: cannot read input")?;
    if raw.is_empty() || raw.len() > 1_048_576 {
        return Err("pki v3: empty or oversized input".into());
    }
    Ok(raw)
}
fn output(path: &Path, raw: &[u8]) -> Result<(), String> {
    if path.exists() {
        return Err("pki v3: refusing to overwrite an existing output".into());
    }
    let tmp = path.with_extension("new");
    fs::write(&tmp, raw).map_err(|_| "pki v3: cannot write output")?;
    fs::rename(&tmp, path).map_err(|_| "pki v3: cannot publish output")?;
    Ok(())
}
fn arg(args: &[String], flag: &str) -> Result<PathBuf, String> {
    let i = args
        .iter()
        .position(|s| s == flag)
        .ok_or_else(|| format!("pki v3: missing {flag}"))?;
    args.get(i + 1)
        .map(PathBuf::from)
        .ok_or_else(|| format!("pki v3: missing {flag} value"))
}

/// Assemble the extra, independently signed material required by `node run`.
/// This is an offline provisioning command; it never starts a service.
/// Retired entry point: unreachable from the CLI since Phase G (see the
/// module docs); retained only to keep the legacy code compiling.
pub fn prepare(args: &[String]) -> Result<(), String> {
    let ca = arg(args, "--ca-dir")?;
    let core = arg(args, "--core-dir")?;
    let policy = arg(args, "--policy-dir")?;
    let out = arg(args, "--out-dir")?;
    if args.len() != 8 {
        return Err("pki v3-prepare: expected --ca-dir --core-dir --policy-dir --out-dir".into());
    }
    let now = crate::pki_cmd::now_utc_us()?;
    let roots_raw = read(&ca.join("roots.cbor"))?;
    let roots = RootsBundle::decode(&roots_raw).map_err(|_| "pki v3: invalid roots")?;
    let net = roots.net_id;
    let (root_fp, _) = roots
        .verify_all(net, now)
        .map_err(|_| "pki v3: roots expired or invalid")?;
    let pin = NetworkRootPin::provisioned(
        net,
        roots.root_ed25519_pub_der.clone(),
        MldsaParameterSet::Mldsa65,
        roots.root_mldsa65_pub_der.clone(),
    )
    .map_err(|_| "pki v3: invalid root pin")?;
    let raw = read(&policy.join("tbs.cbor"))?;
    let ed = read(&policy.join("ed25519.sig"))?;
    let pq = read(&policy.join("mldsa65.sig"))?;
    let context = verify_network_policy(&raw, &ed, &pq, &pin, net, now)
        .map_err(|_| "pki v3: policy rejected")?
        .require_default_runtime()
        .map_err(|_| "pki v3: non-default policy")?;
    let identity_raw = read(&core.join("local.signed"))?;
    let envelope =
        SignedObject::decode(&identity_raw).map_err(|_| "pki v3: invalid Core identity")?;
    let object =
        objects::decode_tbs(&envelope.raw_tbs).map_err(|_| "pki v3: invalid identity object")?;
    let ObjectBody::NodeIdentity(node) = object.body else {
        return Err("pki v3: identity is not a node".into());
    };
    if node.role != NodeRole::Core || node.net_id != net {
        return Err("pki v3: identity is not a Core on this network".into());
    }
    let id_hash = openssl::sha::sha256(&envelope.raw_tbs);
    let body = Membership {
        net,
        root: root_fp,
        policy: context.policy_digest(),
        seq: 1,
        issued: now,
        expires: context.validity().1,
        members: vec![Member {
            core: 1,
            identity_generation: node.identity_generation,
            identity_hash: id_hash,
        }],
    };
    let root_ed = read(&ca.join("root.ed25519.key"))?;
    let root_pq = read(&ca.join("root.mldsa65.key"))?;
    let signed = boreas_pki::node_directory::signing::sign_membership_offline(
        &body, &pin, &context, &root_ed, &root_pq, now,
    )
    .map_err(|_| "pki v3: membership signing rejected")?;
    fs::create_dir(&out).map_err(|_| "pki v3: output directory must not exist")?;
    output(&out.join("membership.signed"), &signed)?;
    output(&out.join("root-ed25519.der"), &roots.root_ed25519_pub_der)?;
    output(&out.join("root-mldsa65.der"), &roots.root_mldsa65_pub_der)?;
    output(&out.join("network-policy.tbs"), &raw)?;
    output(&out.join("network-policy.ed25519.sig"), &ed)?;
    output(&out.join("network-policy.mldsa65.sig"), &pq)?;
    println!(
        "{{\"command\":\"pki.v3-prepare\",\"status\":\"ok\",\"core\":1,\"membership_sequence\":1}}"
    );
    Ok(())
}
