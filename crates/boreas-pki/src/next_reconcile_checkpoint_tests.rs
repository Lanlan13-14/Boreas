use super::*;
use crate::{
    next_address_store::{Checkpoint, LocalCheckpoint},
    node_directory::{self, signing},
    root_authorization::{self, NetworkRootPin, RootAuthorizationCandidate, Purpose, Scope},
};
use boreas_proto::{
    network_policy::NetworkPolicyCandidate,
    node_directory::{Member, Membership},
    objects::MldsaParameterSet,
};
use openssl::{pkey::{KeyType, PKey, Private}, sign::Signer};
use std::{os::unix::fs::{MetadataExt, PermissionsExt}, sync::atomic::{AtomicU64, Ordering}};

const NET: [u8; 16] = [0x71; 16];
static NEXT: AtomicU64 = AtomicU64::new(0);
fn pair(seed: u8) -> (PKey<Private>, PKey<Private>) {
    (PKey::generate_ed25519().unwrap(), PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &[seed; 32]).unwrap())
}
fn sign(k: &PKey<Private>, msg: &[u8]) -> Vec<u8> {
    Signer::new_without_digest(k).unwrap().sign_oneshot_to_vec(msg).unwrap()
}
struct Fixture {
    root: (PKey<Private>, PKey<Private>), core: (PKey<Private>, PKey<Private>),
    pin: NetworkRootPin, policy: VerifiedNetworkContext,
}
impl Fixture {
    fn new() -> Self {
        let root = pair(1); let core = pair(2);
        let pin = NetworkRootPin::provisioned(NET, root.0.public_key_to_der().unwrap(), MldsaParameterSet::Mldsa65, root.1.public_key_to_der().unwrap()).unwrap();
        let p = NetworkPolicyCandidate { net_id: NET, root_key_fingerprint: pin.fingerprint().unwrap(), overlay_base: [10,20,0,0], version: 1, seq: 1, issued_at: 100, expires: 10_000 };
        let raw = p.encode_tbs().unwrap(); let msg = NetworkPolicyCandidate::signature_input(&raw).unwrap();
        let policy = crate::verify_network_policy(&raw, &sign(&root.0, &msg), &sign(&root.1, &msg), &pin, NET, 100).unwrap().require_default_runtime().unwrap();
        Self { root, core, pin, policy }
    }
    fn membership(&self, seq: u64, identity: u8) -> VerifiedMembership {
        let m = Membership { net: NET, root: self.policy.root_key_fingerprint(), policy: self.policy.policy_digest(), seq, issued: 100, expires: 900,
            members: vec![Member { core: 1, identity_generation: 1, identity_hash: [identity; 32] }] };
        let raw = signing::sign_membership_offline(&m, &self.pin, &self.policy, &self.root.0.private_key_to_der().unwrap(), &self.root.1.private_key_to_der().unwrap(), 100).unwrap();
        node_directory::verify_membership(&raw, &self.pin, &self.policy, 100).unwrap()
    }
    fn grant(&self, generation: u64, id: u8, expires: u64) -> VerifiedIssuerAuthorization {
        let c = RootAuthorizationCandidate { net_id: NET, issuer_key_id: vec![id], issuer_generation: generation, purpose: Purpose::CoreOperational,
            ed25519_public_key_der: self.core.0.public_key_to_der().unwrap(), mldsa_parameter_set: MldsaParameterSet::Mldsa65,
            mldsa_public_key_der: self.core.1.public_key_to_der().unwrap(), scope: Scope::CoreOperational { core_id: 1 }, not_before: 100, expires, chain_depth: 1, may_delegate: false };
        let raw = c.encode_candidate().unwrap(); let mut msg = b"BOREAS-ROOT-AUTHORIZATION-CANDIDATE\0".to_vec(); msg.extend_from_slice(&raw);
        root_authorization::verify_raw(&raw, &sign(&self.root.0, &msg), &sign(&self.root.1, &msg), &self.pin, NET, 100).unwrap()
    }
}
struct Paths { dir: PathBuf, state: PathBuf, cp: PathBuf, owner: u32 }
impl Paths {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("boreas-reconcile-checkpoint-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&dir).unwrap(); fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let owner = fs::metadata(&dir).unwrap().uid();
        Self { state: dir.join("state"), cp: dir.join("anchor"), dir, owner }
    }
    fn anchor(&self) -> LocalCheckpoint { LocalCheckpoint::create(&self.cp, self.owner).unwrap() }
    fn reopen(&self) -> LocalCheckpoint { LocalCheckpoint::open(&self.cp, self.owner).unwrap() }
}
impl Drop for Paths { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.dir); } }

#[test]
fn verified_monotonic_membership_and_core_survive_restart() {
    let f = Fixture::new(); let p = Paths::new();
    let m1 = f.membership(1, 1); let m2 = f.membership(2, 2);
    let g1 = f.grant(1, 1, 800); let g2 = f.grant(2, 2, 800);
    let mut s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
    s.observe(&f.policy, &m1, &[&g1], 100).unwrap();
    s.observe(&f.policy, &m1, &[&g1], 100).unwrap();
    s.observe(&f.policy, &m2, &[&g2], 100).unwrap();
    assert!(s.observe(&f.policy, &m1, &[&g2], 100).is_err());
    assert!(s.observe(&f.policy, &m2, &[&g1], 100).is_err());
    drop(s);
    let mut s = ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).unwrap();
    assert!(s.observe(&f.policy, &m1, &[&g2], 100).is_err());
    assert!(s.observe(&f.policy, &m2, &[&g1], 100).is_err());
    s.observe(&f.policy, &m2, &[&g2], 100).unwrap();
}

#[test]
fn trusted_utc_floor_survives_restart_and_rollback_fails_closed() {
    let f = Fixture::new(); let p = Paths::new();
    let m = f.membership(1, 1); let g = f.grant(1, 1, 800);
    let mut s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
    s.observe(&f.policy, &m, &[&g], 101).unwrap();
    assert!(s.observe(&f.policy, &m, &[&g], 100).is_err());
    drop(s);
    let mut s = ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).unwrap();
    assert!(s.observe(&f.policy, &m, &[&g], 100).is_err());
    s.observe(&f.policy, &m, &[&g], 101).unwrap();
    s.observe(&f.policy, &m, &[&g], 102).unwrap();
}

#[test]
fn equal_version_conflict_is_durably_frozen() {
    for grant_conflict in [false, true] {
        let f = Fixture::new(); let p = Paths::new(); let m = f.membership(1, 1);
        let different = f.membership(1, 2); let g = f.grant(1, 1, 800); let other = f.grant(1, 2, 800);
        let mut s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
        s.observe(&f.policy, &m, &[&g], 100).unwrap();
        assert!(if grant_conflict { s.observe(&f.policy, &m, &[&other], 100) } else { s.observe(&f.policy, &different, &[&g], 100) }.is_err());
        assert!(s.verify_fence().is_err()); drop(s);
        let mut s = ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).unwrap();
        assert!(s.observe(&f.policy, &m, &[&g], 100).is_err());
        assert!(s.verify_fence().is_err());
    }
}

#[test]
fn missing_duplicate_expired_and_wrong_binding_fail_closed() {
    let f = Fixture::new(); let other = Fixture::new(); let p = Paths::new();
    let m = f.membership(1, 1); let g = f.grant(1, 1, 800); let other_g = other.grant(1, 1, 800);
    let mut s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
    assert!(s.observe(&f.policy, &m, &[], 100).is_err());
    assert!(s.observe(&f.policy, &m, &[&g, &g], 100).is_err());
    assert!(s.observe(&f.policy, &m, &[&g], 800).is_err());
    assert!(s.observe(&f.policy, &m, &[&other_g], 100).is_err());
    assert!(s.observe(&other.policy, &m, &[&g], 100).is_err());
    s.observe(&f.policy, &m, &[&g], 100).unwrap();
    drop(s);
    assert!(ReconcileCheckpoint::open(&p.state, p.owner, &other.policy, p.reopen()).is_err());
}

#[test]
fn lock_file_mode_tampering_and_missing_state_are_rejected() {
    let f = Fixture::new(); let p = Paths::new();
    let mut s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
    // The independent anchor itself is also exclusively locked.
    assert!(LocalCheckpoint::open(&p.cp, p.owner).is_err());
    fs::set_permissions(&p.state, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(s.verify_fence().is_err());
    fs::set_permissions(&p.state, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(s.verify_fence().is_err()); // a storage failure poisons the instance
    drop(s); fs::remove_file(&p.state).unwrap();
    assert!(ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).is_err());
}

#[test]
fn recovery_requires_exact_anchor_committed_staging() {
    let f = Fixture::new(); let p = Paths::new();
    let s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
    let mut image = s.image.clone(); let old = s.head;
    image.revision += 1; image.membership = Mark { seq: 2, digest: [7; 32] };
    let bytes = encode(&image); let new = image_head(&bytes).unwrap(); drop(s);
    let mut cp = p.reopen();
    stage(&side(&p.state, ".staging"), p.owner, &bytes).unwrap(); sync_parent(&p.state).unwrap();
    cp.compare_advance(Some(old), new).unwrap(); drop(cp);
    let mut s = ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).unwrap();
    assert_eq!(s.image.membership.seq, 2); s.verify_fence().unwrap();
}

#[test]
fn uncommitted_staging_and_rolled_back_main_fail_closed() {
    let f = Fixture::new(); let p = Paths::new(); let m = f.membership(1, 1); let g = f.grant(1, 1, 800);
    let mut s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
    let old = read(&p.state, p.owner).unwrap(); s.observe(&f.policy, &m, &[&g], 100).unwrap(); drop(s);
    // Restoring an earlier main image is detected by the separately stored anchor.
    fs::write(&p.state, &old).unwrap();
    assert!(ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).is_err());
}

#[test]
fn pre_cas_staging_lock_replacement_and_hardlink_fail_closed() {
    let f = Fixture::new(); let p = Paths::new();
    let mut s = ReconcileCheckpoint::create(&p.state, p.owner, &f.policy, p.anchor(), 100).unwrap();
    let mut next = s.image.clone(); next.revision += 1;
    stage(&side(&p.state, ".staging"), p.owner, &encode(&next)).unwrap();
    drop(s);
    assert!(ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).is_err());
    fs::remove_file(side(&p.state, ".staging")).unwrap();
    s = ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).unwrap();
    let lock = side(&p.state, ".lock");
    fs::rename(&lock, side(&lock, ".old")).unwrap();
    options(true).open(&lock).unwrap();
    assert!(s.verify_fence().is_err());
    drop(s);
    // Restore the original lock solely to independently exercise hard-link checks.
    fs::remove_file(&lock).unwrap(); fs::rename(side(&lock, ".old"), &lock).unwrap();
    fs::hard_link(&p.state, p.dir.join("second-link")).unwrap();
    assert!(ReconcileCheckpoint::open(&p.state, p.owner, &f.policy, p.reopen()).is_err());
}
