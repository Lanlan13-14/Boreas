use super::*;
use boreas_pki::{v4_address::StoreError, v4_current_authority::Entry};
use boreas_proto::v4_reconcile::Namespace;
use std::{
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Default)]
struct Memory(Arc<Mutex<Option<Head>>>);
impl Checkpoint for Memory {
    fn current(&mut self) -> Result<Option<Head>, StoreError> {
        Ok(*self.0.lock().unwrap())
    }
    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), StoreError> {
        let mut h = self.0.lock().unwrap();
        if *h != old || old.is_some_and(|h| new.sequence <= h.sequence) {
            return Err(StoreError);
        }
        *h = Some(new);
        Ok(())
    }
}
fn setup() -> (PathBuf, u32) {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "boreas-authority-store-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = fs::metadata(&p).unwrap().uid();
    (p, uid)
}
fn bundle(seq: u64) -> Bundle {
    let net = [1; 16];
    let m = Manifest {
        net,
        root: [2; 32],
        policy: [3; 32],
        sequence: seq,
        not_before: 10,
        expires: 20,
        entries: vec![Entry {
            core: 1,
            grant_digest: [4; 32],
            revoker: Namespace {
                net,
                core: 1,
                key: [5; 16],
                generation: 1,
                epoch: 1,
            },
            revoker_digest: [6; 32],
        }],
    };
    Bundle {
        manifest: m.encode().unwrap(),
        ed: vec![7; ED_LEN],
        pq: vec![8; PQ_LEN],
    }
}
// Storage-only tests: verifier simulates a trusted verifier, not production trust.
fn verify(b: &Bundle) -> io::Result<()> {
    if b.ed[0] == 7 {
        Ok(())
    } else {
        Err(bad())
    }
}
#[test]
fn provision_open_update_and_rollback_fail_closed() {
    let (dir, uid) = setup();
    let path = dir.join("current");
    let cp = Memory::default();
    assert!(AuthorityStore::open_with(&path, uid, cp.clone(), verify).is_err());
    let mut s = AuthorityStore::create_with(&path, uid, cp.clone(), &bundle(1), verify).unwrap();
    assert!(AuthorityStore::open_with(&path, uid, cp.clone(), verify).is_err());
    assert_eq!(
        Manifest::decode(&s.load_with(verify).unwrap().manifest)
            .unwrap()
            .sequence,
        1
    );
    let old = fs::read(&path).unwrap();
    s.update_with(&bundle(3), verify).unwrap();
    drop(s);
    let s = AuthorityStore::open_with(&path, uid, cp.clone(), verify).unwrap();
    drop(s);
    fs::write(&path, old).unwrap();
    assert!(AuthorityStore::open_with(&path, uid, cp, verify).is_err());
}
#[test]
fn recover_only_anchor_matched_stage() {
    let (dir, uid) = setup();
    let path = dir.join("current");
    let mut cp = Memory::default();
    let s = AuthorityStore::create_with(&path, uid, cp.clone(), &bundle(1), verify).unwrap();
    drop(s);
    let bytes = bundle(2).encode().unwrap();
    stage(&side(&path, ".staging"), uid, &bytes).unwrap();
    assert!(AuthorityStore::open_with(&path, uid, cp.clone(), verify).is_err());
    let prior = cp.current().unwrap();
    let next = bundle(2).head(&bytes).unwrap();
    cp.compare_advance(prior, next).unwrap();
    let mut s = AuthorityStore::open_with(&path, uid, cp.clone(), verify).unwrap();
    assert_eq!(
        Manifest::decode(&s.load_with(verify).unwrap().manifest)
            .unwrap()
            .sequence,
        2
    );
    assert!(!side(&path, ".staging").exists());
}
#[test]
fn invalid_verifier_and_tampering_poison_live_instance() {
    let (dir, uid) = setup();
    let path = dir.join("current");
    let cp = Memory::default();
    assert!(
        AuthorityStore::create_with(&path, uid, cp.clone(), &bundle(1), |_| Err(bad())).is_err()
    );
    let mut s = AuthorityStore::create_with(&path, uid, cp, &bundle(1), verify).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(s.load_with(verify).is_err());
    assert!(s.load_with(verify).is_err());
}
#[test]
fn rejects_invalid_codec_and_nonincreasing_update() {
    let (dir, uid) = setup();
    let path = dir.join("current");
    let cp = Memory::default();
    let mut broken = bundle(1);
    broken.pq.pop();
    assert!(broken.encode().is_err());
    let mut s = AuthorityStore::create_with(&path, uid, cp, &bundle(1), verify).unwrap();
    assert!(s.update_with(&bundle(1), verify).is_err());
    assert!(s.load_with(verify).is_err());
}
