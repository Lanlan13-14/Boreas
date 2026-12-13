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

#[test]
fn advance_rejects_old_epoch() {
    let current = sample();
    let epoch = current.entries[0].revoker.epoch;
    let digest = current.entries[0].revoker_digest;
    assert!(reject_old_epoch(None, epoch, digest).is_ok());
    assert!(reject_old_epoch(Some((epoch, digest)), epoch, digest).is_ok());
    // A later view must not walk the per-Core epoch backwards.
    assert!(reject_old_epoch(Some((epoch + 1, digest)), epoch, digest).is_err());
    assert!(reject_old_epoch(Some((epoch + 1, [7; 32])), epoch, [8; 32]).is_err());
    // The same advance also refuses an older or repeated manifest sequence
    // before either value can be pinned.
    assert!(reject_stale_or_duplicate_sequence(current.sequence, current.sequence - 1).is_err());
    assert!(reject_stale_or_duplicate_sequence(current.sequence, current.sequence).is_err());
    assert!(reject_stale_or_duplicate_sequence(current.sequence, current.sequence + 1).is_ok());
}

#[test]
fn advance_rejects_identity_mismatch() {
    let current = sample();
    let entry = &current.entries[0];
    assert!(reject_identity_mismatch(entry.core, entry.core, entry.grant_digest, entry.grant_digest).is_ok());
    assert!(reject_identity_mismatch(entry.core, entry.core, entry.revoker_digest, entry.revoker_digest).is_ok());
    // Right core, different grant or revoker digest, is a different identity.
    assert!(reject_identity_mismatch(entry.core, entry.core, entry.grant_digest, [9; 32]).is_err());
    assert!(reject_identity_mismatch(entry.core, entry.core, entry.revoker_digest, [8; 32]).is_err());
    // Digest match cannot move the entry onto another core.
    assert!(reject_identity_mismatch(entry.core, 2, entry.grant_digest, entry.grant_digest).is_err());
    assert!(reject_identity_mismatch(entry.core, entry.core, [0; 32], [0; 32]).is_err());
}
