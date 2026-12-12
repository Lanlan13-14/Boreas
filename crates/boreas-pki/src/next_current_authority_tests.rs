use super::*;

fn sample() -> Manifest {
    let net = [1; 16];
    Manifest { net, root: [2;32], policy: [3;32], sequence: 1, not_before: 10, expires: 20,
        entries: vec![Entry { core: 1, grant_digest: [4;32], revoker: Namespace { net, core: 1, key: [5;16], generation: 1, epoch: 1 }, revoker_digest: [6;32] }] }
}

#[test]
fn manifest_canonical_roundtrip_and_truncation() {
    let m = sample(); let bytes = m.encode().unwrap();
    assert_eq!(Manifest::decode(&bytes).unwrap(), m);
    for i in 0..bytes.len() { assert!(Manifest::decode(&bytes[..i]).is_err()); }
    let mut trailing = bytes; trailing.push(0); assert!(Manifest::decode(&trailing).is_err());
}

#[test]
fn manifest_rejects_duplicate_out_of_order_and_cross_network() {
    let mut m = sample(); m.entries.push(m.entries[0].clone()); assert!(m.encode().is_err());
    m.entries.pop(); m.entries[0].revoker.net = [9;16]; assert!(m.encode().is_err());
    m.entries[0].revoker.net = m.net; m.entries[0].revoker.core = 2; assert!(m.encode().is_err());
    m.entries[0].revoker.core = 1; m.entries[0].revoker.epoch = 0; assert!(m.encode().is_err());
}

#[test]
fn manifest_rejects_invalid_versions_and_times() {
    let mut m = sample(); m.sequence = 0; assert!(m.encode().is_err());
    m.sequence = 1; m.not_before = m.expires; assert!(m.encode().is_err());
    m.not_before = 10; m.entries[0].grant_digest = [0;32]; assert!(m.encode().is_err());
    let mut raw = sample().encode().unwrap(); raw[7] = 2; assert!(Manifest::decode(&raw).is_err());
}

#[derive(Default)]
struct MemoryCheckpoint { head: Option<Head>, fail: bool }
impl Checkpoint for MemoryCheckpoint {
    fn current(&mut self) -> Result<Option<Head>, crate::next_address::StoreError> {
        if self.fail { Err(crate::next_address::StoreError) } else { Ok(self.head) }
    }
    fn compare_advance(&mut self, old: Option<Head>, new: Head) -> Result<(), crate::next_address::StoreError> {
        if self.fail || self.head != old { return Err(crate::next_address::StoreError); }
        self.head = Some(new); Ok(())
    }
}
#[test]
fn checkpoint_requires_provisioning_and_rejects_rollback_equivocation() {
    let a = Head { sequence: 2, digest: [1;32] };
    let b = Head { sequence: 3, digest: [2;32] };
    let mut cp = MemoryCheckpoint::default();
    assert!(pin_manifest(&mut cp, a, false).is_err());
    pin_manifest(&mut cp, a, true).unwrap();
    assert!(pin_manifest(&mut cp, a, true).is_err());
    pin_manifest(&mut cp, a, false).unwrap();
    assert!(pin_manifest(&mut cp, Head { sequence: 2, digest: [3;32] }, false).is_err());
    assert!(pin_manifest(&mut cp, Head { sequence: 1, digest: [4;32] }, false).is_err());
    assert!(pin_manifest(&mut cp, b, false).is_err());
    assert_eq!(cp.head, Some(a));
    // Rejected candidates did not alter the anchor; the exact pinned image is
    // still safe to reopen. A checkpoint I/O error below remains terminal.
    pin_manifest(&mut cp, a, false).unwrap();
    cp.fail = true; assert!(pin_manifest(&mut cp, b, false).is_err());
}
