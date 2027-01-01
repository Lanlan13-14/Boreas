//! Offline issuance only. Operators must supply current rollback-protected grants
//! and allocate event sequence numbers externally. No ledger or ACK changes.
use super::{load::load, material::Material, source::read_binary};
use boreas_pki::{
    NetworkRootPin, VerifiedNetworkContext,
    v4_revocation_event::{KEY_BINDING_LEN, KeyBinding, sign_current, verify_key_binding},
    v4_revoke_grant::VerifiedEdgeAccessRevokeScope,
};
use boreas_proto::v4_revocation::{Body, MAX_TBS, PQ_SIGNATURE_LEN, Statement};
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
    root_pq_sig: &[u8],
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
        root_pq_sig,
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
    let [config, tbs, binding, root_pq, pq] = paths else {
        return None;
    };
    let read = |p: &String, n| read_binary(Path::new(p), n).ok();
    let tbs = read(tbs, MAX_TBS)?;
    let binding = read(binding, KEY_BINDING_LEN)?;
    let root_pq_sig = read(root_pq, PQ_SIGNATURE_LEN)?;
    let material = Material::from_config(&load(Path::new(config)).ok()?.config).ok()?;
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
        &root_pq_sig,
        &pq,
    )
}

pub(super) fn run(paths: &[String]) -> (u8, String, String) {
    if paths.len() != 5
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
    use super::{issue_with, run};
    use boreas_pki::{
        NetworkRootPin, VerifiedNetworkContext,
        v4_core_trust::{
            CoreHopAuthority, CoreHopStatement, CoreHopVerification, ExpectedCoreHop,
            SIGNING_DOMAIN as CORE_HOP_SIGNING_DOMAIN, verify_core_hop_key_binding,
        },
        v4_revocation_event::{KEY_BINDING_DOMAIN, KeyBinding, verify_current, verify_key_binding},
        v4_revoke_grant::{
            ExpectedRevokerCore, GrantAuthority, RevokeCapabilities, RevokeGrantStatement,
            RevokeGrantVerification, RevokeScope, SIGNING_DOMAIN as GRANT_SIGNING_DOMAIN,
            VerifiedEdgeAccessRevokeScope, verify_edge_access_revoker_grant,
        },
        verify_network_policy,
    };
    use boreas_proto::{
        network_policy::NetworkPolicyCandidate,
        objects::MldsaParameterSet,
        v4_revocation::{self, *},
    };
    use openssl::{
        pkey::{KeyType, PKey, Private},
        sha::sha256,
        sign::Signer,
    };

    const NET_ID: [u8; 16] = [5; 16];
    const CORE_ID: u8 = 6;
    const GENERATION: u64 = 9;
    const EPOCH: u64 = 7;
    const NOW: u64 = 1_000;
    const END: u64 = NOW + 100;

    struct Keys {
        pq: PKey<Private>,
    }

    struct Fixture {
        pin: NetworkRootPin,
        policy: VerifiedNetworkContext,
        scope: VerifiedEdgeAccessRevokeScope,
        hop_window: (u64, u64),
        binding: Vec<u8>,
        root_pq_sig: Vec<u8>,
        pq_der: Vec<u8>,
        raw_event: Vec<u8>,
    }

    fn keys(seed: u8) -> Keys {
        Keys {
            pq: PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32])
                .expect("generate ML-DSA-65"),
        }
    }

    fn sign(key: &PKey<Private>, msg: &[u8]) -> Vec<u8> {
        let mut signer = Signer::new_without_digest(key).expect("signer");
        signer.sign_oneshot_to_vec(msg).expect("signature")
    }

    fn sign_domain(keys: &Keys, domain: &[u8], raw: &[u8]) -> Vec<u8> {
        let mut input = domain.to_vec();
        input.extend_from_slice(raw);
        sign(&keys.pq, &input)
    }

    fn policy(keys: &Keys, pin: &NetworkRootPin) -> VerifiedNetworkContext {
        let candidate = NetworkPolicyCandidate {
            net_id: NET_ID,
            root_key_fingerprint: pin.fingerprint().expect("root fingerprint"),
            overlay_base: [10, 20, 0, 0],
            version: boreas_proto::network_policy::SCHEMA_VERSION,
            seq: 1,
            issued_at: NOW,
            expires: END,
        };
        let raw = candidate.encode_tbs().expect("policy TBS");
        let input = NetworkPolicyCandidate::signature_input(&raw).expect("policy input");
        let pq = sign(&keys.pq, &input);
        verify_network_policy(&raw, &pq, pin, NET_ID, NOW)
            .expect("verify ML-DSA-signed policy")
            .require_default_runtime()
            .expect("runtime policy")
    }

    fn make_fixture() -> Fixture {
        let root = keys(7);
        let pin = NetworkRootPin::provisioned(
            NET_ID,
            MldsaParameterSet::Mldsa65,
            root.pq.public_key_to_der().expect("root PQ SPKI"),
        )
        .expect("provision independent root pin");
        let policy = policy(&root, &pin);

        let hop = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[9; 32])
            .expect("generate hop key");
        let hop_spki = hop.public_key_to_der().expect("hop SPKI");
        let hop_statement = CoreHopStatement {
            net_id: NET_ID,
            core_id: CORE_ID,
            identity_generation: GENERATION,
            authority: CoreHopAuthority::NetworkRoot,
            authority_ref: [0; 16],
            hop_spki_sha256: sha256(&hop_spki),
            network_policy_digest: policy.policy_digest(),
            not_before: NOW,
            expires: END,
        };
        let hop_tbs = hop_statement.encode_tbs().expect("hop TBS");
        let hop_pq_sig = sign_domain(&root, CORE_HOP_SIGNING_DOMAIN, &hop_tbs);
        let hop_token = verify_core_hop_key_binding(&CoreHopVerification {
            statement: &hop_tbs,
            mldsa65_signature: &hop_pq_sig,
            root: &pin,
            expected_core: ExpectedCoreHop::new(CORE_ID, GENERATION).expect("expected core"),
            policy: &policy,
            verified_peer_spki_der: &hop_spki,
            now_us: NOW,
        })
        .expect("verify real Core hop token");

        let grant = RevokeGrantStatement {
            net_id: NET_ID,
            core_id: CORE_ID,
            core_generation: GENERATION,
            authority: GrantAuthority::NetworkRoot,
            authority_ref: [0; 16],
            core_hop_spki_sha256: sha256(&hop_spki),
            scope: RevokeScope::AllEdges,
            capabilities: RevokeCapabilities::ALL,
            authorization_epoch: EPOCH,
            network_policy_digest: policy.policy_digest(),
            not_before: NOW,
            expires: END,
        };
        let grant_tbs = grant.encode_tbs().expect("grant TBS");
        let grant_pq_sig = sign_domain(&root, GRANT_SIGNING_DOMAIN, &grant_tbs);
        let scope = verify_edge_access_revoker_grant(&RevokeGrantVerification {
            grant: &grant_tbs,
            mldsa65_signature: &grant_pq_sig,
            root: &pin,
            policy: &policy,
            expected_core: ExpectedRevokerCore::new(CORE_ID, GENERATION)
                .expect("expected revoker core"),
            core_hop: &hop_token,
            now_us: NOW,
        })
        .expect("verify real Core revoker scope");

        let pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[11; 32])
            .expect("generate event ML-DSA key");
        let pq_der = pq.private_key_to_der().expect("event PQ private DER");
        let key_id = [0x42; 16];
        let binding = KeyBinding {
            grant_digest: scope.grant_digest(),
            key_id,
            pq_spki_hash: sha256(&pq.public_key_to_der().expect("event PQ SPKI")),
            not_before: NOW,
            expires: END,
        }
        .encode()
        .expect("root key binding");
        let root_pq_sig = sign_domain(&root, KEY_BINDING_DOMAIN, &binding);
        let raw_event = event(key_id, NOW, END).encode().expect("event TBS");
        Fixture {
            pin,
            policy,
            scope,
            hop_window: (NOW, END),
            binding,
            root_pq_sig,
            pq_der,
            raw_event,
        }
    }

    fn event(key_id: [u8; 16], not_before: u64, expires: u64) -> Statement {
        Statement {
            net_id: NET_ID,
            issuer_core: CORE_ID,
            issuer_key_id: key_id.to_vec(),
            issuer_generation: GENERATION,
            issuer_authorization_epoch: EPOCH,
            subject: Subject::Device {
                device_id: 5,
                identity_generation: 6,
            },
            seq: 7,
            not_before,
            expires,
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

    fn issue(
        f: &Fixture,
        tbs: &[u8],
        binding: &[u8],
        root_pq: &[u8],
        pq: &[u8],
    ) -> Option<String> {
        issue_with(
            &f.scope,
            f.hop_window,
            &f.pin,
            &f.policy,
            NOW,
            tbs,
            binding,
            root_pq,
            pq,
        )
    }

    fn decode_hex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0);
        input
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |b: u8| match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    _ => panic!("non-lowercase hex digit"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn usage_is_redacted() {
        assert_eq!(
            run(&["private".into()]),
            (2, String::new(), "E_SIGN_USAGE".into())
        );
        let invalid = ["-secret", "event", "binding", "root-pq", "pq"].map(str::to_owned);
        assert_eq!(run(&invalid), (2, String::new(), "E_SIGN_USAGE".into()));
        let legacy = ["core", "event", "binding", "root-ed", "root-pq", "ed", "pq"]
            .map(str::to_owned);
        assert_eq!(run(&legacy), (2, String::new(), "E_SIGN_USAGE".into()));
        let current = ["missing-core", "missing-event", "binding", "root-pq", "pq"]
            .map(str::to_owned);
        assert_eq!(run(&current), (1, String::new(), "E_SIGN_REJECTED".into()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn command_signs_and_verifies_with_provisioned_core_files() {
        use std::{fs, os::unix::fs::{DirBuilderExt, OpenOptionsExt}, time::{SystemTime, UNIX_EPOCH}};

        let home = std::env::var_os("HOME").expect("private test home");
        let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::path::PathBuf::from(home).join(format!("boreas-sign-{unique}"));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let (core_path, _) = crate::config::v4::control_provision::provision_to_dir(
            &dir.join("provisioned"), &dir.join("state"), 4433, 300,
        ).unwrap();
        let root = PKey::private_key_from_pem(&fs::read(dir.join(
            "provisioned/root-keys/network-root-mldsa65.pem",
        )).unwrap()).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
        let loaded = super::load(&core_path).unwrap();
        let material = super::Material::from_config(&loaded.config).unwrap().provision(now).unwrap();
        let core = material.as_core().unwrap();
        let scope = core.revocation_authority().scope();
        let pq = keys(63).pq;
        let spki = pq.public_key_to_der().unwrap();
        let end = now + 30_000_000;
        let key_id = [0x42; 16];
        let binding = KeyBinding {
            grant_digest: scope.grant_digest(),
            key_id,
            pq_spki_hash: sha256(&spki),
            not_before: now,
            expires: end,
        }.encode().unwrap();
        let root_sig = sign_domain(&Keys { pq: root }, KEY_BINDING_DOMAIN, &binding);
        let mut statement = event(key_id, now, end);
        statement.net_id = scope.net_id();
        statement.issuer_core = scope.core_id();
        statement.issuer_generation = scope.core_generation();
        statement.issuer_authorization_epoch = scope.authorization_epoch();
        let tbs = statement.encode().unwrap();
        let put = |name: &str, bytes: &[u8]| {
            use std::io::Write;
            let path = dir.join(name);
            fs::OpenOptions::new().create_new(true).write(true).mode(0o600)
                .open(&path).unwrap().write_all(bytes).unwrap();
            path.into_os_string().into_string().unwrap()
        };
        let args = [
            "sign-revocation".to_owned(),
            core_path.into_os_string().into_string().unwrap(),
            put("event.tbs", &tbs),
            put("binding", &binding),
            put("root.sig", &root_sig),
            put("revoker.der", &pq.private_key_to_der().unwrap()),
        ];
        let (code, output, error) = crate::config::v4::run(&args);
        assert_eq!(code, 0, "{error}");
        let verified_keys = verify_key_binding(
            &binding, &root_sig, &spki, &scope, core.network_root_pin(), &core.policy(), now,
        ).unwrap();
        let verified = verify_current(
            &decode_hex(&output), &verified_keys, now, scope.core_generation(),
            scope.authorization_epoch(),
        ).unwrap();
        assert_eq!(verified.statement(), &statement);
    }

    #[test]
    fn issue_with_emits_hex_real_mldsa_signed_envelope_verified_current() {
        let f = make_fixture();
        let hex = issue(
            &f,
            &f.raw_event,
            &f.binding,
            &f.root_pq_sig,
            &f.pq_der,
        )
        .expect("real issue_with succeeds");
        assert!(!hex.is_empty());
        assert!(
            hex.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        let envelope_bytes = decode_hex(&hex);
        let parsed = v4_revocation::Envelope::decode(&envelope_bytes)
            .expect("decode emitted canonical envelope");
        assert_eq!(parsed.tbs, f.raw_event);
        let keys = verify_key_binding(
            &f.binding,
            &f.root_pq_sig,
            &PKey::private_key_from_der(&f.pq_der)
                .unwrap()
                .public_key_to_der()
                .unwrap(),
            &f.scope,
            &f.pin,
            &f.policy,
            NOW,
        )
        .expect("verify actual root binding");
        let verified = verify_current(&envelope_bytes, &keys, NOW, GENERATION, EPOCH)
            .expect("verify the real ML-DSA event signature");
        assert_eq!(verified.statement(), &event([0x42; 16], NOW, END));
        assert_eq!(verified.raw(), envelope_bytes);
    }

    #[test]
    fn issue_with_rejects_changed_root_signature() {
        let f = make_fixture();
        let mut bad_sig = f.root_pq_sig.clone();
        bad_sig[0] ^= 1;
        assert!(
            issue(
                &f,
                &f.raw_event,
                &f.binding,
                &bad_sig,
                &f.pq_der
            )
            .is_none()
        );
    }

    #[test]
    fn issue_with_rejects_substituted_event_private_key() {
        let f = make_fixture();

        let wrong_pq = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[12; 32])
            .unwrap()
            .private_key_to_der()
            .unwrap();
        assert!(
            issue(
                &f,
                &f.raw_event,
                &f.binding,
                &f.root_pq_sig,
                &wrong_pq
            )
            .is_none()
        );
    }

    #[test]
    fn issue_with_rejects_epoch_mismatch_and_expired_statement() {
        let f = make_fixture();
        let mut wrong_epoch = event([0x42; 16], NOW, END);
        wrong_epoch.issuer_authorization_epoch = EPOCH + 1;
        let wrong_epoch = wrong_epoch.encode().unwrap();
        assert!(
            issue(
                &f,
                &wrong_epoch,
                &f.binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
        let expired = event([0x42; 16], NOW - 10, NOW).encode().unwrap();
        assert!(
            issue(
                &f,
                &expired,
                &f.binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
    }

    #[test]
    fn issue_with_rejects_binding_window_and_key_binding_tampering() {
        let f = make_fixture();
        let too_early = event([0x42; 16], NOW - 1, END).encode().unwrap();
        assert!(
            issue(
                &f,
                &too_early,
                &f.binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
        let too_late = event([0x42; 16], NOW, END + 1).encode().unwrap();
        assert!(
            issue(
                &f,
                &too_late,
                &f.binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
        let mut wrong_binding = f.binding.clone();
        wrong_binding[33] ^= 1;
        assert!(
            issue(
                &f,
                &f.raw_event,
                &wrong_binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
    }

    #[test]
    fn issue_with_rejects_ack_and_arbitrary_bytes() {
        let f = make_fixture();
        let mut ack = event([0x42; 16], NOW, END);
        ack.subject = Subject::Core {
            core_id: CORE_ID,
            core_generation: GENERATION,
        };
        ack.body = Body::Ack(AckBody {
            event_digest: [1; 32],
            receiver_core: CORE_ID,
            receiver_generation: GENERATION,
            ledger_epoch: 1,
            fence_state: FenceState::Residual,
            executed_at: NOW,
            residual_digest: [2; 32],
            ack_id: [3; 16],
        });
        let ack = ack.encode().unwrap();
        assert!(
            issue(
                &f,
                &ack,
                &f.binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
        assert!(
            issue(
                &f,
                b"arbitrary bytes are not an event",
                &f.binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
        let mut trailing = f.raw_event.clone();
        trailing.push(0);
        assert!(
            issue(
                &f,
                &trailing,
                &f.binding,
                &f.root_pq_sig,
                &f.pq_der,
            )
            .is_none()
        );
    }
}
