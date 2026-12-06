use super::*;
use crate::next_revocation_event as ev;
use boreas_proto::next_revocation as wire;

fn signed_event(statement: &wire::Statement, keys: &RootKeys) -> Vec<u8> {
    let tbs = statement.encode().unwrap();
    let m = wire::signature_input(&tbs).unwrap();
    wire::Envelope {
        tbs,
        ed25519: sign(&keys.ed, &m),
        mldsa65: sign(&keys.pq, &m),
    }
    .encode()
    .unwrap()
}
fn statement() -> wire::Statement {
    wire::Statement {
        net_id: NET_ID,
        issuer_core: CORE_ID,
        issuer_key_id: vec![21; 16],
        issuer_generation: GENERATION,
        issuer_authorization_epoch: EPOCH,
        subject: wire::Subject::Device {
            device_id: 42,
            identity_generation: 2,
        },
        seq: 1,
        not_before: NOW,
        expires: NOW + 90,
        previous_object_hash: None,
        body: wire::Body::Event(wire::EventBody {
            event_id: [7; 16],
            operation: wire::Operation::RevokeAccess,
            identity_generation: 2,
            revoked_access_epoch: Some(3),
            previous_authorization_hash: None,
            reason: 1,
            session_subject_hash: None,
        }),
    }
}
fn key_binding(
    f: &Fixture,
    scope: &VerifiedEdgeAccessRevokeScope,
    keys: &RootKeys,
) -> ev::VerifiedRevokerKeys {
    let ed = keys.ed.public_key_to_der().unwrap();
    let pq = keys.pq.public_key_to_der().unwrap();
    let binding = ev::KeyBinding {
        grant_digest: scope.grant_digest(),
        key_id: [21; 16],
        ed_spki_hash: sha256(&ed),
        pq_spki_hash: sha256(&pq),
        not_before: NOW,
        expires: NOW + 100,
    };
    let raw = binding.encode().unwrap();
    let (a, b) = sign_domain(&f.keys, ev::KEY_BINDING_DOMAIN, &raw);
    ev::verify_key_binding(&raw, &a, &b, &ed, &pq, scope, &f.pin, &f.policy, NOW).unwrap()
}
#[test]
fn lifecycle_event_requires_root_bound_independent_dual_signatures_and_scope() {
    let f = fixture();
    let scope = verify_fixture(&f, NOW).unwrap();
    let keys = root_keys(19);
    let trusted = key_binding(&f, &scope, &keys);
    let s = statement();
    let raw = signed_event(&s, &keys);
    assert!(ev::verify_current(&raw, &trusted, NOW, GENERATION, EPOCH).is_ok());
    for field in 0..2 {
        let mut e = wire::Envelope::decode(&raw).unwrap();
        if field == 0 {
            e.ed25519[0] ^= 1;
        } else {
            e.mldsa65[0] ^= 1;
        }
        assert!(
            ev::verify_current(&e.encode().unwrap(), &trusted, NOW, GENERATION, EPOCH).is_err()
        );
    }
    assert!(ev::verify_current(&raw, &trusted, NOW, GENERATION + 1, EPOCH).is_err());
    assert!(ev::verify_current(&raw, &trusted, NOW, GENERATION, EPOCH + 1).is_err());
    assert!(ev::verify_current(&raw, &trusted, NOW + 90, GENERATION, EPOCH).is_err());
    for changed in 0..6 {
        let mut v = s.clone();
        match changed {
            0 => v.net_id = [6; 16],
            1 => v.issuer_core = 1,
            2 => v.issuer_key_id = vec![22; 16],
            3 => v.issuer_generation += 1,
            4 => v.issuer_authorization_epoch += 1,
            _ => v.expires = NOW + 101,
        }
        assert!(
            ev::verify_current(&signed_event(&v, &keys), &trusted, NOW, GENERATION, EPOCH).is_err()
        );
    }
    let mut restricted = f.statement.clone();
    restricted.capabilities = RevokeCapabilities::REVOKE_SESSION;
    let narrow = verify_statement(&f, &restricted, expected(), NOW).unwrap();
    let narrow_keys = key_binding(&f, &narrow, &keys);
    assert!(ev::verify_current(&raw, &narrow_keys, NOW, GENERATION, EPOCH).is_err());
    let ed = keys.ed.public_key_to_der().unwrap();
    let pq = keys.pq.public_key_to_der().unwrap();
    let b = ev::KeyBinding {
        grant_digest: scope.grant_digest(),
        key_id: [21; 16],
        ed_spki_hash: sha256(&ed),
        pq_spki_hash: sha256(&pq),
        not_before: NOW,
        expires: NOW + 100,
    };
    let br = b.encode().unwrap();
    let (a, mut z) = sign_domain(&f.keys, ev::KEY_BINDING_DOMAIN, &br);
    z[0] ^= 1;
    assert!(ev::verify_key_binding(&br, &a, &z, &ed, &pq, &scope, &f.pin, &f.policy, NOW).is_err());
    let (a, z) = sign_domain(&f.keys, ev::KEY_BINDING_DOMAIN, &br);
    assert!(ev::verify_key_binding(&br, &a, &z, &ed, &ed, &scope, &f.pin, &f.policy, NOW).is_err());
    assert!(
        ev::verify_key_binding(&br, &a, &z, &ed, &pq, &narrow, &f.pin, &f.policy, NOW).is_err()
    );
    assert!(ev::KeyBinding::decode(&br[..br.len() - 1]).is_err());
    let mut altered = br.clone();
    altered[33] ^= 1;
    assert!(
        ev::verify_key_binding(&altered, &a, &z, &ed, &pq, &scope, &f.pin, &f.policy, NOW).is_err()
    );
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(ev::verify_current(&trailing, &trusted, NOW, GENERATION, EPOCH).is_err());
    assert!(ev::verify_current(&raw, &trusted, NOW - 1, GENERATION, EPOCH).is_err());
}

#[cfg(target_os = "linux")]
mod durable {
    use super::*;
    use crate::next_revocation_ack_check as ack;
    use crate::next_revocation_log as log;
    use crate::root_authorization as ra;
    use boreas_proto::node_directory as nd;
    use std::{
        fs, io,
        os::unix::fs::{MetadataExt, PermissionsExt},
        sync::atomic::{AtomicUsize, Ordering},
    };
    static ID: AtomicUsize = AtomicUsize::new(0);
    fn bad() -> io::Error {
        io::Error::other("test rejection")
    }
    fn setup() -> (std::path::PathBuf, u32) {
        let dir = std::env::temp_dir().join(format!(
            "formal-revoke-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&dir).unwrap().uid();
        (dir, uid)
    }
    struct Fence(crate::next_revoke_fence::FenceIndex);
    impl log::Fence for Fence {
        fn fence(
            &mut self,
            event: &wire::Statement,
            generation: u64,
        ) -> io::Result<log::FenceState> {
            let digest = sha256(&event.encode().map_err(|_| bad())?);
            let impact = self.0.apply(digest, event).map_err(|_| bad())?;
            if !impact.duplicate && impact.fence_generation != generation {
                return Err(bad());
            }
            Ok(log::FenceState::Fenced)
        }
    }
    struct SignAck<'a>(&'a RootKeys);
    impl log::AckSigner for SignAck<'_> {
        fn sign(
            &mut self,
            event: &ev::VerifiedEvent,
            generation: u64,
            state: log::FenceState,
        ) -> io::Result<Vec<u8>> {
            let digest = *event.candidate().digest.as_bytes();
            let state = match state {
                log::FenceState::Fenced => wire::FenceState::Fenced,
                log::FenceState::Residual => wire::FenceState::Residual,
            };
            let s = wire::Statement {
                net_id: NET_ID,
                issuer_core: CORE_ID,
                issuer_key_id: vec![31; 16],
                issuer_generation: GENERATION,
                issuer_authorization_epoch: 1,
                subject: wire::Subject::Core {
                    core_id: CORE_ID,
                    core_generation: GENERATION,
                },
                seq: generation,
                not_before: NOW,
                expires: NOW + 90,
                previous_object_hash: None,
                body: wire::Body::Ack(wire::AckBody {
                    event_digest: digest,
                    receiver_core: CORE_ID,
                    receiver_generation: GENERATION,
                    ledger_epoch: generation,
                    fence_state: state,
                    executed_at: NOW,
                    residual_digest: [0; 32],
                    ack_id: [44; 16],
                }),
            };
            Ok(signed_event(&s, self.0))
        }
    }
    fn ack_trust(
        f: &Fixture,
        keys: &RootKeys,
    ) -> (
        ra::VerifiedIssuerAuthorization,
        crate::node_directory::VerifiedMembership,
    ) {
        let candidate = ra::RootAuthorizationCandidate {
            net_id: NET_ID,
            issuer_key_id: vec![31; 16],
            issuer_generation: GENERATION,
            purpose: ra::Purpose::CoreOperational,
            ed25519_public_key_der: keys.ed.public_key_to_der().unwrap(),
            mldsa_parameter_set: boreas_proto::objects::MldsaParameterSet::Mldsa65,
            mldsa_public_key_der: keys.pq.public_key_to_der().unwrap(),
            scope: ra::Scope::CoreOperational { core_id: CORE_ID },
            not_before: NOW,
            expires: NOW + 100,
            chain_depth: 1,
            may_delegate: false,
        };
        let raw = candidate.encode_candidate().unwrap();
        let (a, b) = sign_domain(&f.keys, b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0", &raw);
        let grant = ra::verify_raw(&raw, &a, &b, &f.pin, NET_ID, NOW).unwrap();
        let membership = nd::Membership {
            net: NET_ID,
            root: f.pin.fingerprint().unwrap(),
            policy: f.policy.policy_digest(),
            seq: 1,
            issued: NOW,
            expires: NOW + 100,
            members: vec![nd::Member {
                core: CORE_ID,
                identity_generation: GENERATION,
                identity_hash: [9; 32],
            }],
        };
        let tbs = membership.encode().unwrap();
        let msg = nd::signature_input(nd::MEMBERSHIP_TYPE, &tbs).unwrap();
        let raw = nd::Envelope {
            kind: nd::MEMBERSHIP_TYPE,
            tbs,
            ed: sign(&f.keys.ed, &msg),
            pq: sign(&f.keys.pq, &msg),
        }
        .encode()
        .unwrap();
        let membership =
            crate::node_directory::verify_membership(&raw, &f.pin, &f.policy, NOW).unwrap();
        (grant, membership)
    }
    #[test]
    fn exact_ack_survives_restart_and_truncation_never_looks_empty() {
        let f = fixture();
        let scope = verify_fixture(&f, NOW).unwrap();
        let keys = root_keys(19);
        let trusted = key_binding(&f, &scope, &keys);
        let raw = signed_event(&statement(), &keys);
        let verified = ev::verify_current(&raw, &trusted, NOW, GENERATION, EPOCH).unwrap();
        let ack_keys = root_keys(23);
        let (grant, membership) = ack_trust(&f, &ack_keys);
        let check = |r: &[u8], d| {
            ack::check_ack_signatures(r, d, CORE_ID, NOW, &grant, &membership, &f.policy)
                .map_err(|_| bad())
        };
        let verify = |r: &[u8], received| {
            ev::verify_committed(r, &trusted, NOW, received, GENERATION, EPOCH).map_err(|_| bad())
        };
        let (dir, uid) = setup();
        let path = dir.join("log");
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut journal =
            log::RevocationLog::create(&path, uid, NET_ID, CORE_ID, GENERATION, b"local-core")
                .unwrap();
        let reply = journal
            .receive(
                &verified,
                NOW,
                &mut fence,
                &mut SignAck(&ack_keys),
                &mut check.clone(),
            )
            .unwrap();
        let log::Receive::Ack(bytes) = reply else {
            panic!("missing ACK")
        };
        drop(journal);
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut journal = log::RevocationLog::open(
            &path,
            uid,
            NET_ID,
            CORE_ID,
            GENERATION,
            b"local-core",
            &mut fence,
            verify,
            check,
        )
        .unwrap();
        assert_eq!(fence.0.generation(), 1);
        assert_eq!(
            journal
                .receive(
                    &verified,
                    NOW,
                    &mut fence,
                    &mut SignAck(&ack_keys),
                    &mut check.clone()
                )
                .unwrap(),
            log::Receive::Ack(bytes)
        );
        drop(journal);
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(65).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        assert!(
            log::RevocationLog::open(
                &path,
                uid,
                NET_ID,
                CORE_ID,
                GENERATION,
                b"local-core",
                &mut fence,
                verify,
                check
            )
            .is_err()
        );
        fs::remove_file(&path).unwrap();
        assert!(
            log::RevocationLog::open(
                &path,
                uid,
                NET_ID,
                CORE_ID,
                GENERATION,
                b"local-core",
                &mut fence,
                verify,
                check
            )
            .is_err()
        );
        fs::remove_dir_all(dir).unwrap();
    }
    struct Fails;
    impl log::AckSigner for Fails {
        fn sign(
            &mut self,
            _: &ev::VerifiedEvent,
            _: u64,
            _: log::FenceState,
        ) -> io::Result<Vec<u8>> {
            Err(bad())
        }
    }
    #[test]
    fn committed_without_ack_is_replayed_then_signed_once() {
        let f = fixture();
        let scope = verify_fixture(&f, NOW).unwrap();
        let keys = root_keys(19);
        let trusted = key_binding(&f, &scope, &keys);
        let raw = signed_event(&statement(), &keys);
        let verified = ev::verify_current(&raw, &trusted, NOW, GENERATION, EPOCH).unwrap();
        let ack_keys = root_keys(23);
        let (grant, membership) = ack_trust(&f, &ack_keys);
        let mut check = |r: &[u8], d| {
            ack::check_ack_signatures(r, d, CORE_ID, NOW, &grant, &membership, &f.policy)
                .map_err(|_| bad())
        };
        let verify = |r: &[u8], received| {
            ev::verify_committed(r, &trusted, NOW, received, GENERATION, EPOCH).map_err(|_| bad())
        };
        let (dir, uid) = setup();
        let path = dir.join("log");
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut journal =
            log::RevocationLog::create(&path, uid, NET_ID, CORE_ID, GENERATION, b"local-core")
                .unwrap();
        assert!(
            journal
                .receive(&verified, NOW, &mut fence, &mut Fails, &mut check)
                .is_err()
        );
        drop(journal);
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut journal = log::RevocationLog::open(
            &path,
            uid,
            NET_ID,
            CORE_ID,
            GENERATION,
            b"local-core",
            &mut fence,
            verify,
            &mut check,
        )
        .unwrap();
        assert_eq!(fence.0.generation(), 1);
        let digest = *verified.candidate().digest.as_bytes();
        let first = journal
            .retry_ack(digest, &mut fence, &mut SignAck(&ack_keys), &mut check)
            .unwrap();
        let second = journal
            .retry_ack(digest, &mut fence, &mut Fails, &mut check)
            .unwrap();
        assert_eq!(first, second);
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
}
