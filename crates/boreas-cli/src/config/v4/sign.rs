//! Offline issuance only. Operators must supply current rollback-protected grants
//! and allocate event sequence numbers externally. No ledger or ACK changes.
use super::{load::load, material::Material, source::read_binary};
use boreas_pki::{
    NetworkRootPin, VerifiedNetworkContext,
    next_revocation_event::{KEY_BINDING_LEN, KeyBinding, sign_current, verify_key_binding},
    next_revoke_grant::VerifiedEdgeAccessRevokeScope,
};
use boreas_proto::next_revocation::{Body, ED_SIGNATURE_LEN, MAX_TBS, PQ_SIGNATURE_LEN, Statement};
use openssl::pkey::PKey;
use std::{
    fmt::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn event(raw: &[u8]) -> Option<Statement> {
    let s = Statement::decode(raw).ok()?;
    (matches!(&s.body, Body::Event(_)) && s.encode().ok()? == raw).then_some(s)
}

/// Pure issuance core: every decision (canonical event, scope/hop/binding
/// windows, root-signed key binding, private-key binding, signing) is made here
/// from explicit inputs, with no filesystem access and no clock read.
#[allow(clippy::too_many_arguments)]
fn issue_with(
    scope: &VerifiedEdgeAccessRevokeScope,
    hop_window: (u64, u64),
    root: &NetworkRootPin,
    policy: &VerifiedNetworkContext,
    now: u64,
    tbs: &[u8],
    binding_raw: &[u8],
    root_ed_sig: &[u8],
    root_pq_sig: &[u8],
    ed_der: &[u8],
    pq_der: &[u8],
) -> Option<String> {
    let s = event(tbs)?;
    let b = KeyBinding::decode(binding_raw).ok()?;
    let public = |der: &[u8]| {
        PKey::private_key_from_der(der)
            .ok()?
            .public_key_to_der()
            .ok()
    };
    let (start, end) = hop_window;
    if s.net_id != scope.net_id()
        || s.issuer_core != scope.core_id()
        || s.issuer_generation != scope.core_generation()
        || s.issuer_authorization_epoch != scope.authorization_epoch()
        || s.issuer_key_id.as_slice() != b.key_id
        || s.not_before < start.max(b.not_before)
        || s.expires > end.min(b.expires)
        || now < s.not_before
        || now >= s.expires
    {
        return None;
    }
    let keys = verify_key_binding(
        binding_raw,
        root_ed_sig,
        root_pq_sig,
        &public(ed_der)?,
        &public(pq_der)?,
        scope,
        root,
        policy,
        now,
    )
    .ok()?;
    let signed = sign_current(
        &s,
        &keys,
        ed_der,
        pq_der,
        now,
        scope.core_generation(),
        scope.authorization_epoch(),
    )
    .ok()?;
    let mut out = String::new();
    for byte in signed.raw() {
        write!(out, "{byte:02x}").ok()?;
    }
    Some(out)
}

fn issue(paths: &[String]) -> Option<String> {
    let [config, tbs, binding, root_ed, root_pq, ed, pq] = paths else {
        return None;
    };
    let read = |p: &String, n| read_binary(Path::new(p), n).ok();
    let tbs = read(tbs, MAX_TBS)?;
    let binding = read(binding, KEY_BINDING_LEN)?;
    let root_ed_sig = read(root_ed, ED_SIGNATURE_LEN)?;
    let root_pq_sig = read(root_pq, PQ_SIGNATURE_LEN)?;
    let material = Material::from_config(&load(Path::new(config)).ok()?.config).ok()?;
    let ed = read(ed, 16384)?;
    let pq = read(pq, 16384)?;
    let now = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_micros(),
    )
    .ok()?;
    let provisioned = material.provision(now).ok()?;
    let core = provisioned.as_core()?;
    issue_with(
        &core.revocation_authority().scope(),
        core.core_hop().validity(),
        core.network_root_pin(),
        &core.policy(),
        now,
        &tbs,
        &binding,
        &root_ed_sig,
        &root_pq_sig,
        &ed,
        &pq,
    )
}

pub(super) fn run(paths: &[String]) -> (u8, String, String) {
    if paths.len() != 7
        || paths
            .iter()
            .any(|p| p.is_empty() || p.starts_with('-') || p.chars().any(char::is_control))
    {
        return (2, String::new(), "E_SIGN_USAGE".into());
    }
    match issue(paths) {
        Some(hex) => (0, hex, String::new()),
        None => (1, String::new(), "E_SIGN_REJECTED".into()),
    }
}

#[cfg(test)]
mod tests {
    use boreas_proto::next_revocation::*;
    #[test]
    fn usage_is_redacted() {
        assert_eq!(
            super::run(&["private".into()]),
            (2, String::new(), "E_SIGN_USAGE".into())
        );
    }
    fn event() -> Statement {
        Statement {
            net_id: [1; 16],
            issuer_core: 1,
            issuer_key_id: vec![2; 16],
            issuer_generation: 3,
            issuer_authorization_epoch: 4,
            subject: Subject::Device {
                device_id: 5,
                identity_generation: 6,
            },
            seq: 7,
            not_before: 10,
            expires: 20,
            previous_object_hash: None,
            body: Body::Event(EventBody {
                event_id: [8; 16],
                operation: Operation::RevokeAccess,
                identity_generation: 6,
                revoked_access_epoch: Some(9),
                previous_authorization_hash: None,
                reason: 0,
                session_subject_hash: None,
            }),
        }
    }
    #[test]
    fn only_canonical_events() {
        let event = event();
        let mut raw = event.encode().unwrap();
        assert!(super::event(&raw).is_some());
        raw.push(0);
        assert!(super::event(&raw).is_none());
        assert!(super::event(b"arbitrary").is_none());
        let mut ack = event.clone();
        ack.subject = Subject::Core {
            core_id: 1,
            core_generation: 3,
        };
        ack.body = Body::Ack(AckBody {
            event_digest: [1; 32],
            receiver_core: 1,
            receiver_generation: 3,
            ledger_epoch: 1,
            fence_state: FenceState::Residual,
            executed_at: 11,
            residual_digest: [2; 32],
            ack_id: [3; 16],
        });
        assert!(super::event(&ack.encode().unwrap()).is_none());
    }
}
