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
fn operational_revocation_signing_requires_exact_bound_private_keys() {
    let f = fixture();
    let scope = verify_fixture(&f, NOW).unwrap();
    let keys = root_keys(19);
    let trusted = key_binding(&f, &scope, &keys);
    let ed = keys.ed.private_key_to_der().unwrap();
    let pq = keys.pq.private_key_to_der().unwrap();
    let event = ev::sign_current(&statement(), &trusted, &ed, &pq, NOW, GENERATION, EPOCH).unwrap();
    assert_eq!(event.statement(), &statement());
    assert!(ev::verify_current(event.raw(), &trusted, NOW, GENERATION, EPOCH).is_ok());
    let wrong = root_keys(20).ed.private_key_to_der().unwrap();
    assert!(ev::sign_current(&statement(), &trusted, &wrong, &pq, NOW, GENERATION, EPOCH).is_err());
    assert!(ev::sign_current(&statement(), &trusted, &ed, &pq, NOW, GENERATION, EPOCH + 1).is_err());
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
    fn operational_ack_signer_enforces_member_keys_and_emits_verifiable_dual_signature() {
        use crate::next_revocation_ack_signer::OperationalAckSigner;
        use crate::next_revocation_log::AckSigner;
        let f = fixture();
        let scope = verify_fixture(&f, NOW).unwrap();
        let keys = root_keys(19);
        let trusted = key_binding(&f, &scope, &keys);
        let event = ev::verify_current(&signed_event(&statement(), &keys), &trusted, NOW, GENERATION, EPOCH).unwrap();
        let ack_keys = root_keys(23);
        let (grant, membership) = ack_trust(&f, &ack_keys);
        let ed = ack_keys.ed.private_key_to_der().unwrap();
        let pq = ack_keys.pq.private_key_to_der().unwrap();
        assert!(OperationalAckSigner::new(grant.clone(), membership.clone(), f.policy, CORE_ID, GENERATION,
            [8; 32], 1, NOW, NOW + 90, [0; 32], &ed, &pq).is_err());
        let wrong = root_keys(24);
        assert!(OperationalAckSigner::new(grant.clone(), membership.clone(), f.policy, CORE_ID, GENERATION,
            [9; 32], 1, NOW, NOW + 90, [0; 32], &wrong.ed.private_key_to_der().unwrap(), &pq).is_err());
        let mut signer = OperationalAckSigner::new(grant.clone(), membership.clone(), f.policy, CORE_ID, GENERATION,
            [9; 32], 1, NOW, NOW + 90, [0; 32], &ed, &pq).unwrap();
        let raw = signer.sign(&event, 1, log::FenceState::Fenced).unwrap();
        let checked = ack::check_ack_signatures(&raw, *event.candidate().digest.as_bytes(), CORE_ID, NOW,
            &grant, &membership, &f.policy).unwrap();
        assert!(!checked.is_failed());
        assert_eq!(checked.statement().issuer_authorization_epoch, 1);
        assert!(signer.sign(&event, 2, log::FenceState::Fenced).is_err());
    }

    #[test]
    fn signed_ack_before_event_receipt_is_never_published() {
        let f = fixture();
        let scope = verify_fixture(&f, NOW).unwrap();
        let keys = root_keys(19);
        let trusted = key_binding(&f, &scope, &keys);
        let raw = signed_event(&statement(), &keys);
        let event = ev::verify_current(&raw, &trusted, NOW + 1, GENERATION, EPOCH).unwrap();
        let ack_keys = root_keys(23);
        let (grant, membership) = ack_trust(&f, &ack_keys);
        let mut check = |r: &[u8], d| ack::check_ack_signatures(r, d, CORE_ID, NOW + 1, &grant, &membership, &f.policy).map_err(|_| bad());
        let (dir, uid) = setup();
        let path = dir.join("log");
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut journal = log::RevocationLog::create(&path, uid, NET_ID, CORE_ID, GENERATION, b"local-core").unwrap();
        assert!(journal.receive(&event, NOW + 1, &mut fence, &mut SignAck(&ack_keys), &mut check).is_err());
        assert!(journal.local_gap_or_conflict());
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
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
    struct NoGrants;
    impl crate::next_reconcile::CurrentPeerGrant for NoGrants {
        fn current(&self,_:u8,_:u64)->io::Result<ra::VerifiedIssuerAuthorization>{Err(bad())}
    }
    struct LocalGrant(ra::VerifiedIssuerAuthorization);
    impl crate::next_reconcile::CurrentPeerGrant for LocalGrant {
        fn current(&self, core: u8, _: u64) -> io::Result<ra::VerifiedIssuerAuthorization> {
            if core == CORE_ID { Ok(self.0.clone()) } else { Err(bad()) }
        }
    }
    #[test]
    fn signed_current_authority_view_rejects_missing_tampered_and_expired_evidence() {
        use crate::next_address_store::{Checkpoint, Head};
        use crate::next_address::StoreError;
        use crate::next_current_authority::{AuthorityView, Entry, Manifest, DOMAIN};
        use crate::next_reconcile::CurrentPeerGrant;
        #[derive(Default)]
        struct Check(Option<Head>);
        impl Checkpoint for Check {
            fn current(&mut self) -> Result<Option<Head>, StoreError> { Ok(self.0) }
            fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
                if self.0 != old { return Err(StoreError); }
                self.0 = Some(new); Ok(())
            }
        }
        let f = fixture(); let op = root_keys(17); let (grant, _) = ack_trust(&f, &op);
        let scope = verify_fixture(&f, NOW).unwrap();
        let keys = key_binding(&f, &scope, &root_keys(19));
        let manifest = Manifest { net: NET_ID, root: f.pin.fingerprint().unwrap(),
            policy: f.policy.policy_digest(), sequence: 1, not_before: NOW, expires: NOW + 100,
            entries: vec![Entry { core: CORE_ID, grant_digest: grant.authority_digest(),
                revoker: keys.namespace(), revoker_digest: keys.authority_digest() }] };
        let raw = manifest.encode().unwrap(); let (a, b) = sign_domain(&f.keys, DOMAIN, &raw);
        assert!(crate::next_current_authority::verify_manifest(&raw, &a, &b, &f.pin, &f.policy, NOW).is_ok());
        assert!(crate::next_current_authority::verify_manifest(&raw, &a, &b, &f.pin, &f.policy, NOW + 100).is_err());
        let view = AuthorityView::open(&raw, &a, &b, &f.pin, &f.policy, vec![grant.clone()],
            vec![keys.clone()], Check::default(), NOW, true).unwrap();
        assert!(view.current(CORE_ID, NOW).is_ok());
        assert!(view.revoker(keys.namespace(), NOW).is_ok());
        let mut wrong = keys.namespace(); wrong.epoch += 1;
        assert!(view.revoker(wrong, NOW).is_err());
        assert!(AuthorityView::open(&raw, &a, &b, &f.pin, &f.policy, vec![grant.clone()],
            vec![], Check::default(), NOW, true).is_err());
        let mut bad_sig = b.clone(); bad_sig[0] ^= 1;
        assert!(crate::next_current_authority::verify_manifest(&raw, &a, &bad_sig, &f.pin, &f.policy, NOW).is_err());
        assert!(AuthorityView::open(&raw, &a, &bad_sig, &f.pin, &f.policy, vec![grant],
            vec![keys], Check::default(), NOW, true).is_err());
        assert!(view.current(CORE_ID, NOW + 100).is_err());
        assert!(view.current(CORE_ID, NOW).is_err());
    }
    #[test]
    fn signed_ledger_replay_is_anchored_with_real_local_checkpoint() {
        use crate::next_address_store::{Checkpoint, LocalCheckpoint};
        let f = fixture(); let scope = verify_fixture(&f, NOW).unwrap();
        let keys = root_keys(19); let trusted = key_binding(&f, &scope, &keys);
        let raw = signed_event(&statement(), &keys);
        let event = ev::verify_current(&raw, &trusted, NOW, GENERATION, EPOCH).unwrap();
        let ack_keys = root_keys(23); let (grant, membership) = ack_trust(&f, &ack_keys);
        let check = |r: &[u8], d| ack::check_ack_signatures(r, d, CORE_ID, NOW, &grant, &membership, &f.policy).map_err(|_| bad());
        let verify = |r: &[u8], received| ev::verify_committed(r, &trusted, NOW, received, GENERATION, EPOCH).map_err(|_| bad());
        let (dir, uid) = setup(); let path = dir.join("log"); let anchor_path = dir.join("anchor");
        let mut anchor = LocalCheckpoint::create(&anchor_path, uid).unwrap();
        let mut journal = log::RevocationLog::create(&path, uid, NET_ID, CORE_ID, GENERATION, b"local-core").unwrap();
        let initial = journal.checkpoint_head(); anchor.compare_advance(None, initial).unwrap();
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        journal.receive(&event, NOW, &mut fence, &mut SignAck(&ack_keys), &mut check.clone()).unwrap();
        let committed = journal.checkpoint_head(); assert!(committed.sequence > initial.sequence);
        anchor.compare_advance(Some(initial), committed).unwrap(); drop(journal); drop(anchor);
        let mut anchor = LocalCheckpoint::open(&anchor_path, uid).unwrap();
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let journal = log::RevocationLog::open(&path, uid, NET_ID, CORE_ID, GENERATION,
            b"local-core", &mut fence, verify, check).unwrap();
        assert_eq!(anchor.current().unwrap(), Some(journal.checkpoint_head()));
        assert_eq!(fence.0.generation(), 1); assert!(!journal.local_gap_or_conflict());
        drop(journal); drop(anchor); fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn reconciliation_single_core_requires_verified_directory_and_replay() {
        use crate::next_reconcile::{Coordinator,State};
        use std::time::Instant;
        let f=fixture(); let scope=verify_fixture(&f,NOW).unwrap();
        let keys=root_keys(19); let trusted=key_binding(&f,&scope,&keys);
        let raw=signed_event(&statement(),&keys);
        let event=ev::verify_current(&raw,&trusted,NOW,GENERATION,EPOCH).unwrap();
        let ack_keys=root_keys(23);let (grant,membership)=ack_trust(&f,&ack_keys);
        let check=|r:&[u8],d| ack::check_ack_signatures(r,d,CORE_ID,NOW,&grant,&membership,&f.policy).map_err(|_|bad());
        let verify=|r:&[u8],received| ev::verify_committed(r,&trusted,NOW,received,GENERATION,EPOCH).map_err(|_|bad());
        let (dir,uid)=setup();let path=dir.join("log");
        let mut fence=Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut journal=log::RevocationLog::create(&path,uid,NET_ID,CORE_ID,GENERATION,b"local-core").unwrap();
        journal.receive(&event,NOW,&mut fence,&mut SignAck(&ack_keys),&mut check.clone()).unwrap();
        let ns=event.candidate().namespace;let c=journal.reconciliation_checkpoint(ns,1).unwrap();
        assert_ne!(c,journal.reconciliation_checkpoint(ns,0).unwrap());
        assert!(journal.reconciliation_checkpoint(ns,2).is_err());
        use boreas_proto::next_reconcile as rw;
        let request=rw::Request{net:NET_ID,membership:membership.hash(),peer:CORE_ID,generation:GENERATION,nonce:[5;32],entries:vec![]}.encode().unwrap();
        let response=crate::next_reconcile::response_for(&journal,&request,&membership,&f.policy,CORE_ID,NOW).unwrap();
        assert_eq!(response.entries.len(),1);assert_eq!(response.entries[0].checkpoint,c);
        assert_eq!(response.entries[0].overlap_checkpoint,journal.reconciliation_checkpoint(ns,0).unwrap());
        let signed=rw::SignedResponse{tbs:response.encode().unwrap(),ed:sign(&ack_keys.ed,&response.signing_input().unwrap()),pq:sign(&ack_keys.pq,&response.signing_input().unwrap())};
        assert_eq!(rw::SignedResponse::decode(&signed.encode().unwrap()).unwrap(),signed);
        let mut malformed=request.clone();malformed.push(0);assert!(crate::next_reconcile::response_for(&journal,&malformed,&membership,&f.policy,CORE_ID,NOW).is_err());
        drop(journal);
        let mut fence=Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        assert!(Coordinator::open(&path,uid,CORE_ID,GENERATION,[8;32],b"local-core",membership.clone(),f.policy,NOW,&mut fence,verify,check).is_err());
        assert!(Coordinator::open(&path,uid,CORE_ID,GENERATION,[9;32],b"local-core",membership.clone(),f.policy,NOW,&mut fence,|_,_|Err(bad()),check).is_err());
        let mut owner=Coordinator::open(&path,uid,CORE_ID,GENERATION,[9;32],b"local-core",membership.clone(),f.policy,NOW,&mut fence,verify,check).unwrap();
        assert!(owner.matches_context(&f.policy,&membership,CORE_ID,GENERATION,[9;32],NOW));
        assert!(!owner.matches_context(&f.policy,&membership,CORE_ID,GENERATION,[8;32],NOW));
        assert!(!owner.matches_context(&f.policy,&membership,CORE_ID,GENERATION+1,[9;32],NOW));
        assert_eq!(fence.0.generation(),1);
        assert_eq!(owner.log().reconciliation_high(ns).unwrap(),1);
        assert_eq!(owner.log().reconciliation_checkpoint(ns,1).unwrap(),c);
        assert!(owner.readiness(NOW,Instant::now(),&[],&NoGrants).is_err());
        let local_grant=LocalGrant(grant.clone());
        assert_eq!(owner.readiness(NOW,Instant::now(),&[],&local_grant).unwrap(),State::ReadySingleCore);
        assert_eq!(owner.readiness(NOW+1,Instant::now(),&[],&local_grant).unwrap(),State::ReadySingleCore);
        assert!(!owner.matches_context(&f.policy,&membership,CORE_ID,GENERATION,[9;32],NOW));
        assert!(owner.readiness(NOW,Instant::now(),&[],&local_grant).is_err());
        assert_eq!(owner.state(),State::Frozen);
        assert!(!owner.matches_context(&f.policy,&membership,CORE_ID,GENERATION,[9;32],NOW));
        drop(owner);
        let mut fence=Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut owner=Coordinator::open(&path,uid,CORE_ID,GENERATION,[9;32],b"local-core",membership.clone(),f.policy,NOW,&mut fence,verify,check).unwrap();
        assert!(owner.readiness(NOW+101,Instant::now(),&[],&NoGrants).is_err());
        assert_eq!(owner.state(),State::Frozen);
        assert!(owner.readiness(NOW,Instant::now(),&[],&NoGrants).is_err());
        assert!(owner.begin(CORE_ID,NOW).is_err());owner.freeze();
        assert_eq!(owner.state(),State::Frozen);assert!(owner.readiness(NOW,Instant::now(),&[],&NoGrants).is_err());
        drop(owner);fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn operational_reconcile_response_uses_both_exact_authorized_keys() {
        use crate::next_reconcile::Coordinator;
        use boreas_proto::next_reconcile as rw;
        use openssl::sign::Verifier;
        let f = fixture();
        let keys = root_keys(23);
        let (grant, membership) = ack_trust(&f, &keys);
        let (dir, uid) = setup();
        let path = dir.join("log");
        drop(log::RevocationLog::create(&path, uid, NET_ID, CORE_ID, GENERATION, b"local-core").unwrap());
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut owner = Coordinator::open(&path, uid, CORE_ID, GENERATION, [9;32], b"local-core",
            membership.clone(), f.policy, NOW, &mut fence, |_,_| Err(bad()), |_,_| Err(bad())).unwrap();
        let request = rw::Request { net: NET_ID, membership: membership.hash(), peer: CORE_ID,
            generation: GENERATION, nonce: [42;32], entries: vec![] }.encode().unwrap();
        let ed = keys.ed.private_key_to_der().unwrap();
        let pq = keys.pq.private_key_to_der().unwrap();
        let response = rw::SignedResponse::decode(&owner.signed_response_for(&request, NOW, &grant, &ed, &pq).unwrap()).unwrap();
        let body = rw::Response::decode(&response.tbs).unwrap();
        assert_eq!(body.request_hash, sha256(&request));
        assert_eq!(body.peer, CORE_ID);
        let input = body.signing_input().unwrap();
        assert!(Verifier::new_without_digest(&keys.ed).unwrap().verify_oneshot(&response.ed, &input).unwrap());
        assert!(Verifier::new_without_digest(&keys.pq).unwrap().verify_oneshot(&response.pq, &input).unwrap());
        let wrong = root_keys(24).ed.private_key_to_der().unwrap();
        assert!(owner.signed_response_for(&request, NOW, &grant, &wrong, &pq).is_err());
        let mut trailing = request.clone(); trailing.push(0);
        assert!(owner.signed_response_for(&trailing, NOW, &grant, &ed, &pq).is_err());
        assert!(owner.signed_response_for(&request, NOW + 100, &grant, &ed, &pq).is_err());
        drop(owner);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn multi_core_missing_peer_and_unsigned_directory_fail_closed() {
        use crate::next_reconcile::{Coordinator,State};
        use boreas_proto::next_reconcile as rw;
        use std::time::Instant;
        let f=fixture();let keys=root_keys(23);let (grant,_)=ack_trust(&f,&keys);
        let mut members=vec![nd::Member{core:CORE_ID,identity_generation:GENERATION,identity_hash:[9;32]},nd::Member{core:if CORE_ID==1{2}else{1},identity_generation:1,identity_hash:[8;32]}];
        members.sort_by_key(|m|m.core);let other=members.iter().find(|m|m.core!=CORE_ID).unwrap().core;
        let body=nd::Membership{net:NET_ID,root:f.pin.fingerprint().unwrap(),policy:f.policy.policy_digest(),seq:1,issued:NOW,expires:NOW+100,members};
        let tbs=body.encode().unwrap();let msg=nd::signature_input(nd::MEMBERSHIP_TYPE,&tbs).unwrap();
        let mut envelope=nd::Envelope{kind:nd::MEMBERSHIP_TYPE,tbs,ed:sign(&f.keys.ed,&msg),pq:sign(&f.keys.pq,&msg)};
        let membership=crate::node_directory::verify_membership(&envelope.encode().unwrap(),&f.pin,&f.policy,NOW).unwrap();
        envelope.ed[0]^=1;assert!(crate::node_directory::verify_membership(&envelope.encode().unwrap(),&f.pin,&f.policy,NOW).is_err());
        let (dir,uid)=setup();let path=dir.join("log");drop(log::RevocationLog::create(&path,uid,NET_ID,CORE_ID,GENERATION,b"local-core").unwrap());
        let mut fence=Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let check=|r:&[u8],d| ack::check_ack_signatures(r,d,CORE_ID,NOW,&grant,&membership,&f.policy).map_err(|_|bad());
        let mut owner=Coordinator::open(&path,uid,CORE_ID,GENERATION,[9;32],b"local-core",membership.clone(),f.policy,NOW,&mut fence,|_,_|Err(bad()),check).unwrap();
        assert_eq!(owner.state(),State::Reconciling);assert!(owner.readiness(NOW,Instant::now(),&[],&NoGrants).is_err());
        let request=owner.begin(other,NOW).unwrap();
        assert!(owner.begin(other,NOW).is_err());
        owner.disconnected(other);
        let request2=owner.begin(other,NOW).unwrap();
        let a=rw::Request::decode(&request).unwrap();let b=rw::Request::decode(&request2).unwrap();
        assert_eq!(a.peer,other);assert_eq!(a.membership,membership.hash());assert_ne!(a.nonce,b.nonce);
        owner.disconnected(other);assert!(owner.readiness(NOW,Instant::now(),&[],&NoGrants).is_err());
        drop(owner);fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn replayed_gap_cannot_become_single_core_ready() {
        use crate::next_reconcile::Coordinator;use std::time::Instant;
        let f=fixture();let scope=verify_fixture(&f,NOW).unwrap();let keys=root_keys(19);let trusted=key_binding(&f,&scope,&keys);
        let mut second=statement();second.seq=2;let raw=signed_event(&second,&keys);let event=ev::verify_current(&raw,&trusted,NOW,GENERATION,EPOCH).unwrap();
        let ack_keys=root_keys(23);let (grant,membership)=ack_trust(&f,&ack_keys);
        let check=|r:&[u8],d|ack::check_ack_signatures(r,d,CORE_ID,NOW,&grant,&membership,&f.policy).map_err(|_|bad());
        let verify=|r:&[u8],received|ev::verify_committed(r,&trusted,NOW,received,GENERATION,EPOCH).map_err(|_|bad());
        let (dir,uid)=setup();let path=dir.join("log");let mut fence=Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut log=log::RevocationLog::create(&path,uid,NET_ID,CORE_ID,GENERATION,b"local-core").unwrap();
        log.receive(&event,NOW,&mut fence,&mut SignAck(&ack_keys),&mut check.clone()).unwrap();
        assert!(log.local_gap_or_conflict());assert_eq!(log.reconciliation_high(event.candidate().namespace).unwrap(),0);drop(log);
        let mut fence=Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut owner=Coordinator::open(&path,uid,CORE_ID,GENERATION,[9;32],b"local-core",membership.clone(),f.policy,NOW,&mut fence,verify,check).unwrap();
        assert!(owner.readiness(NOW,Instant::now(),&[],&LocalGrant(grant.clone())).is_err());drop(owner);fs::remove_dir_all(dir).unwrap();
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
    fn coordinator_requires_real_ack_recovery_before_single_core_readiness() {
        use crate::next_reconcile::{Coordinator, State};
        let f = fixture(); let scope = verify_fixture(&f, NOW).unwrap();
        let keys = root_keys(19); let trusted = key_binding(&f, &scope, &keys);
        let verified = ev::verify_current(&signed_event(&statement(), &keys), &trusted,
            NOW, GENERATION, EPOCH).unwrap();
        let ack_keys = root_keys(23); let (grant, membership) = ack_trust(&f, &ack_keys);
        let mut check = |r: &[u8], d| ack::check_ack_signatures(r, d, CORE_ID, NOW,
            &grant, &membership, &f.policy).map_err(|_| bad());
        let verify = |r: &[u8], received| ev::verify_committed(r, &trusted, NOW, received,
            GENERATION, EPOCH).map_err(|_| bad());
        let (dir, uid) = setup(); let path = dir.join("log");
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut journal = log::RevocationLog::create(&path, uid, NET_ID, CORE_ID,
            GENERATION, b"local-core").unwrap();
        assert!(journal.receive(&verified, NOW, &mut fence, &mut Fails, &mut check).is_err());
        drop(journal);
        let mut fence = Fence(crate::next_revoke_fence::FenceIndex::new(NET_ID).unwrap());
        let mut owner = Coordinator::open(&path, uid, CORE_ID, GENERATION, [9;32],
            b"local-core", membership.clone(), f.policy, NOW, &mut fence, verify, &mut check).unwrap();
        let local = LocalGrant(grant.clone());
        assert!(owner.readiness(NOW, std::time::Instant::now(), &[], &local).is_err());
        let digest = *verified.candidate().digest.as_bytes();
        assert_eq!(owner.pending_acks(NOW).unwrap(), vec![digest]);
        let first = owner.retry_ack(digest, NOW, &mut fence, &mut SignAck(&ack_keys), &mut check).unwrap();
        let second = owner.retry_ack(digest, NOW, &mut fence, &mut Fails, &mut check).unwrap();
        assert_eq!(first, second); assert!(owner.pending_acks(NOW).unwrap().is_empty());
        assert_eq!(owner.readiness(NOW, std::time::Instant::now(), &[], &local).unwrap(),
            State::ReadySingleCore);
        drop(owner); fs::remove_dir_all(dir).unwrap();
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
        assert!(journal.local_gap_or_conflict());
        assert_eq!(journal.pending_acks().unwrap(), vec![digest]);
        let first = journal
            .retry_ack(digest, &mut fence, &mut SignAck(&ack_keys), &mut check)
            .unwrap();
        let second = journal
            .retry_ack(digest, &mut fence, &mut Fails, &mut check)
            .unwrap();
        assert_eq!(first, second);
        assert!(journal.pending_acks().unwrap().is_empty());
        assert!(!journal.local_gap_or_conflict());
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
}
