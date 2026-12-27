#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Shared-group session core (P3-A): uniqueness of credential sessions
//! and static-IP conflict detection.
//!
//! A shared group may have many machines concurrently connected, but each
//! connection must have an independent `SessionID` and an independent
//! dynamic address. Sessions are keyed by `(GroupID, SessionID)` and are
//! never folded into a single peer. Within a group a static IPv4 must not
//! be shared; in fact IPv4 addresses are globally unique across all groups
//! in the table.
//!
//! This module is pure `std`: random session ids are read from
//! `/dev/urandom` (Linux), no `openssl` dependency.

use std::collections::HashMap;
use std::io::Read;
use std::net::Ipv4Addr;

/// Identifier of a shared group (16 bytes, must not be all zero).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GroupId(pub [u8; 16]);

/// Identifier of a single session within a group (16 bytes, non-zero).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GroupSessionId(pub [u8; 16]);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupSessionRecord {
    pub group_id: GroupId,
    pub session_id: GroupSessionId,
    pub generation: u64,
    /// Allocated IPv4 address.
    pub address: Ipv4Addr,
    pub is_dynamic: bool,
    pub admitted_at_us: u64,
}

/// In-memory table of active group sessions.
///
/// Invariants:
/// - `by_session` and `by_address` are kept in sync: every record is
///   indexed both by its `GroupSessionId` and by its `Ipv4Addr`.
/// - An IPv4 address maps to at most one session globally (across groups).
/// - `next_generation` is monotonic and never decreases; a successful
///   admit takes `next_generation + 1`, so generations start at 1.
#[derive(Debug, Default)]
pub struct GroupSessionTable {
    by_session: HashMap<GroupSessionId, GroupSessionRecord>,
    by_address: HashMap<Ipv4Addr, GroupSessionId>,
    next_generation: u64,
}

fn is_zero_id(bytes: &[u8; 16]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Read 16 bytes from `/dev/urandom`.
fn read_random_16() -> Result<[u8; 16], String> {
    let mut buf = [0u8; 16];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
    file.read_exact(&mut buf)
        .map_err(|e| format!("failed to read /dev/urandom: {e}"))?;
    Ok(buf)
}

/// Validate an explicitly requested address (static request path only).
fn validate_requested_ip(ip: Ipv4Addr) -> Result<(), String> {
    let octets = ip.octets();
    if octets[0] == 0 {
        return Err(format!("address {ip} is invalid (0.x network)"));
    }
    if ip.is_loopback() {
        return Err(format!("address {ip} is loopback"));
    }
    if ip.is_multicast() {
        // 224.0.0.0 ..= 239.255.255.255
        return Err(format!("address {ip} is multicast"));
    }
    if ip == Ipv4Addr::new(255, 255, 255, 255) {
        return Err(format!("address {ip} is broadcast"));
    }
    if ip.is_unspecified() {
        return Err(format!("address {ip} is unspecified"));
    }
    Ok(())
}

impl GroupSessionTable {
    pub fn new() -> Self {
        Self {
            by_session: HashMap::new(),
            by_address: HashMap::new(),
            next_generation: 0,
        }
    }

    /// Admit a new group session.
    ///
    /// Failure is side-effect free with respect to stored sessions and
    /// allocated addresses: no record is inserted, no address is consumed.
    /// (The generation counter is only advanced on success.)
    pub fn admit(
        &mut self,
        group_id: GroupId,
        requested_session_id: Option<GroupSessionId>,
        requested_address: Option<Ipv4Addr>,
        dynamic_pool: &[Ipv4Addr],
        now_us: u64,
    ) -> Result<GroupSessionRecord, String> {
        // ---- validate group id ----
        if is_zero_id(&group_id.0) {
            return Err("group_id must not be all zero".to_string());
        }

        // ---- resolve session id (no mutation yet) ----
        let session_id = match requested_session_id {
            Some(sid) => {
                if is_zero_id(&sid.0) {
                    return Err("session_id must not be all zero".to_string());
                }
                if self.by_session.contains_key(&sid) {
                    return Err(format!(
                        "session_id {sid:?} already exists (conflict cannot be overwritten)"
                    ));
                }
                sid
            }
            None => {
                // Generate a non-zero, table-unique random id. Retry a
                // bounded number of times on (astronomically unlikely)
                // collision / all-zero draw.
                let mut chosen: Option<GroupSessionId> = None;
                for _ in 0..1024 {
                    let bytes = read_random_16()?;
                    if is_zero_id(&bytes) {
                        continue;
                    }
                    let candidate = GroupSessionId(bytes);
                    if !self.by_session.contains_key(&candidate) {
                        chosen = Some(candidate);
                        break;
                    }
                }
                match chosen {
                    Some(c) => c,
                    None => {
                        return Err(
                            "failed to generate a unique random session_id".to_string()
                        )
                    }
                }
            }
        };

        // ---- resolve address (no mutation yet) ----
        let (address, is_dynamic) = match requested_address {
            Some(ip) => {
                validate_requested_ip(ip)?;
                if self.by_address.contains_key(&ip) {
                    return Err(format!(
                        "address {ip} is already allocated to another session"
                    ));
                }
                (ip, false)
            }
            None => {
                // First unoccupied entry in the pool. Duplicates in the
                // pool are harmless: occupied check is against the table,
                // and we stop at the first free entry.
                let mut found: Option<Ipv4Addr> = None;
                for &candidate in dynamic_pool {
                    if !self.by_address.contains_key(&candidate) {
                        found = Some(candidate);
                        break;
                    }
                }
                match found {
                    Some(ip) => (ip, true),
                    None => {
                        return Err(
                            "dynamic address pool exhausted: no free address"
                                .to_string(),
                        )
                    }
                }
            }
        };

        // ---- all checks passed: mutate ----
        self.next_generation += 1;
        let record = GroupSessionRecord {
            group_id,
            session_id,
            generation: self.next_generation,
            address,
            is_dynamic,
            admitted_at_us: now_us,
        };
        self.by_session.insert(session_id, record.clone());
        self.by_address.insert(address, session_id);
        Ok(record)
    }

    /// All active sessions for a group, sorted by `admitted_at_us`
    /// (ties broken by generation, which is insertion order).
    pub fn sessions_for_group(&self, group_id: GroupId) -> Vec<&GroupSessionRecord> {
        let mut sessions: Vec<&GroupSessionRecord> = self
            .by_session
            .values()
            .filter(|r| r.group_id == group_id)
            .collect();
        sessions.sort_by(|a, b| {
            a.admitted_at_us
                .cmp(&b.admitted_at_us)
                .then_with(|| a.generation.cmp(&b.generation))
        });
        sessions
    }

    pub fn get(&self, session_id: &GroupSessionId) -> Option<&GroupSessionRecord> {
        self.by_session.get(session_id)
    }

    /// Terminate a single session by SessionID. Returns the removed
    /// record; other sessions in the same group are unaffected.
    /// Missing session yields `Ok(None)`.
    pub fn remove_session(
        &mut self,
        session_id: &GroupSessionId,
    ) -> Result<Option<GroupSessionRecord>, String> {
        match self.by_session.remove(session_id) {
            Some(record) => {
                self.by_address.remove(&record.address);
                Ok(Some(record))
            }
            None => Ok(None),
        }
    }

    /// Group-level revocation: remove every session of `group_id` and
    /// release their addresses. Returns the removed records in
    /// `admitted_at_us` order (generation tie-break).
    pub fn revoke_group(&mut self, group_id: GroupId) -> Vec<GroupSessionRecord> {
        let mut session_ids: Vec<GroupSessionId> = self
            .by_session
            .values()
            .filter(|r| r.group_id == group_id)
            .map(|r| r.session_id)
            .collect();
        // Deterministic removal order (callers/tests may rely on it).
        session_ids.sort_by_key(|sid| {
            let r = &self.by_session[sid];
            (r.admitted_at_us, r.generation)
        });
        let mut removed = Vec::with_capacity(session_ids.len());
        for sid in session_ids {
            if let Some(record) = self.by_session.remove(&sid) {
                self.by_address.remove(&record.address);
                removed.push(record);
            }
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.by_session.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_session.is_empty()
    }

    pub fn contains_address(&self, ip: Ipv4Addr) -> bool {
        self.by_address.contains_key(&ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn gid(fill: u8) -> GroupId {
        let mut b = [0u8; 16];
        b[0] = fill;
        b[15] = fill;
        GroupId(b)
    }

    fn sid(fill: u8) -> GroupSessionId {
        let mut b = [0u8; 16];
        b[0] = fill;
        b[15] = fill.wrapping_add(1);
        GroupSessionId(b)
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn pool(n: u8) -> Vec<Ipv4Addr> {
        (1..=n).map(ip).collect()
    }

    // 1. Same GroupId, 3 admits with random session ids: distinct IPs,
    //    distinct session ids, generation strictly 1,2,3.
    #[test]
    fn same_group_three_admits_distinct_and_generations_increase() {
        let mut t = GroupSessionTable::new();
        let g = gid(1);
        let p = pool(8);
        let r1 = t.admit(g, None, None, &p, 100).unwrap();
        let r2 = t.admit(g, None, None, &p, 200).unwrap();
        let r3 = t.admit(g, None, None, &p, 300).unwrap();

        assert_eq!(r1.generation, 1);
        assert_eq!(r2.generation, 2);
        assert_eq!(r3.generation, 3);

        let sessions: HashSet<GroupSessionId> =
            [r1.session_id, r2.session_id, r3.session_id].into_iter().collect();
        assert_eq!(sessions.len(), 3);
        for s in &sessions {
            assert_ne!(s.0, [0u8; 16]);
        }

        let addrs: HashSet<Ipv4Addr> = [r1.address, r2.address, r3.address]
            .into_iter()
            .collect();
        assert_eq!(addrs.len(), 3);
        assert!(r1.is_dynamic && r2.is_dynamic && r3.is_dynamic);
        assert_eq!(t.len(), 3);
        assert_eq!(t.sessions_for_group(g).len(), 3);
    }

    // 2. Two different GroupIds sharing one dynamic_pool never get the
    //    same IP.
    #[test]
    fn different_groups_sharing_pool_get_no_duplicate_ip() {
        let mut t = GroupSessionTable::new();
        let p = pool(4);
        let a = t.admit(gid(1), None, None, &p, 10).unwrap();
        let b = t.admit(gid(2), None, None, &p, 20).unwrap();
        let c = t.admit(gid(1), None, None, &p, 30).unwrap();
        let d = t.admit(gid(2), None, None, &p, 40).unwrap();

        let addrs: HashSet<Ipv4Addr> =
            [a.address, b.address, c.address, d.address].into_iter().collect();
        assert_eq!(addrs.len(), 4);
        // Pool order: first-free allocation.
        assert_eq!(a.address, ip(1));
        assert_eq!(b.address, ip(2));
        assert_eq!(c.address, ip(3));
        assert_eq!(d.address, ip(4));
        assert_eq!(t.sessions_for_group(gid(1)).len(), 2);
        assert_eq!(t.sessions_for_group(gid(2)).len(), 2);
    }

    // 3. Explicit same static IP twice: second fails, original remains.
    #[test]
    fn explicit_same_static_ip_second_admit_fails_original_remains() {
        let mut t = GroupSessionTable::new();
        let g = gid(1);
        let first = t
            .admit(g, Some(sid(1)), Some(ip(42)), &[], 100)
            .unwrap();
        assert!(!first.is_dynamic);
        assert_eq!(first.address, ip(42));

        let err = t.admit(g, Some(sid(2)), Some(ip(42)), &[], 200);
        assert!(err.is_err());
        // Original untouched, no side effects.
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(&sid(1)).unwrap(), &first);
        assert!(t.get(&sid(2)).is_none());
        assert!(t.contains_address(ip(42)));

        // Also across groups: same static IP in another group fails too.
        let err2 = t.admit(gid(9), Some(sid(3)), Some(ip(42)), &[], 300);
        assert!(err2.is_err());
        assert_eq!(t.len(), 1);
    }

    // 4. Same specified session_id twice: error, even across groups.
    #[test]
    fn same_session_id_second_admit_fails_even_cross_group() {
        let mut t = GroupSessionTable::new();
        let p = pool(4);
        let first = t.admit(gid(1), Some(sid(7)), None, &p, 100).unwrap();

        assert!(t.admit(gid(1), Some(sid(7)), None, &p, 200).is_err());
        assert!(t.admit(gid(2), Some(sid(7)), None, &p, 300).is_err());
        // Explicit-static variant also rejected on session conflict.
        assert!(t
            .admit(gid(2), Some(sid(7)), Some(ip(9)), &[], 400)
            .is_err());
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(&first.session_id).unwrap(), &first);
    }

    // 5. All-zero group_id rejected (both dynamic and static paths),
    //    with no side effects.
    #[test]
    fn zero_group_id_rejected() {
        let mut t = GroupSessionTable::new();
        let p = pool(2);
        assert!(t
            .admit(GroupId([0u8; 16]), None, None, &p, 100)
            .is_err());
        assert!(t
            .admit(GroupId([0u8; 16]), Some(sid(1)), Some(ip(1)), &[], 100)
            .is_err());
        assert!(t.is_empty());
        assert!(!t.contains_address(ip(1)));
    }

    // 6. Illegal explicit IPs rejected: 0.0.0.0, multicast, loopback,
    //    broadcast, other 0.x.
    #[test]
    fn illegal_explicit_ips_rejected() {
        let mut t = GroupSessionTable::new();
        for bad in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 255),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 5, 0, 9),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            let res = t.admit(gid(1), None, Some(bad), &[], 100);
            assert!(res.is_err(), "expected rejection for {bad}");
        }
        assert!(t.is_empty());
        // A valid explicit address just outside the forbidden ranges works.
        let ok = t
            .admit(gid(1), None, Some(Ipv4Addr::new(223, 0, 0, 1)), &[], 100)
            .unwrap();
        assert_eq!(ok.address, Ipv4Addr::new(223, 0, 0, 1));
    }

    // 7. Pool exhaustion: Err and no loss; after removing one session its
    //    IP is reusable and the new generation is larger (not reused).
    #[test]
    fn pool_exhaustion_then_reuse_after_remove_with_newer_generation() {
        let mut t = GroupSessionTable::new();
        let p = pool(2);
        let r1 = t.admit(gid(1), None, None, &p, 100).unwrap();
        let r2 = t.admit(gid(1), None, None, &p, 200).unwrap();
        assert_eq!(r1.generation, 1);
        assert_eq!(r2.generation, 2);

        let err = t.admit(gid(2), None, None, &p, 300);
        assert!(err.is_err());
        assert_eq!(t.len(), 2);

        let removed = t.remove_session(&r1.session_id).unwrap().unwrap();
        assert_eq!(removed, r1);
        assert!(!t.contains_address(r1.address));
        assert_eq!(t.len(), 1);

        let r3 = t.admit(gid(2), None, None, &p, 400).unwrap();
        assert_eq!(r3.address, r1.address); // released IP reused (first free)
        assert!(r3.generation > r2.generation);
        assert_eq!(r3.generation, 3);
        assert_eq!(t.len(), 2);
    }

    // 8. revoke_group removes only that group; other group intact.
    #[test]
    fn revoke_group_only_removes_target_group() {
        let mut t = GroupSessionTable::new();
        let p = pool(8);
        let g1 = gid(1);
        let g2 = gid(2);
        let a1 = t.admit(g1, None, None, &p, 100).unwrap();
        let a2 = t.admit(g1, None, None, &p, 200).unwrap();
        let b1 = t.admit(g2, None, None, &p, 300).unwrap();
        let b2 = t.admit(g2, None, None, &p, 400).unwrap();

        let removed = t.revoke_group(g1);
        assert_eq!(removed.len(), 2);
        assert_eq!(removed[0], a1);
        assert_eq!(removed[1], a2);

        assert!(t.sessions_for_group(g1).is_empty());
        assert_eq!(t.sessions_for_group(g2).len(), 2);
        assert!(t.get(&a1.session_id).is_none());
        assert!(t.get(&a2.session_id).is_none());
        // G2 still fully present (addresses still held).
        assert_eq!(t.get(&b1.session_id).unwrap(), &b1);
        assert_eq!(t.get(&b2.session_id).unwrap(), &b2);
        assert!(t.contains_address(b1.address));
        assert!(t.contains_address(b2.address));
        assert!(!t.contains_address(a1.address));
        assert!(!t.contains_address(a2.address));
        assert_eq!(t.len(), 2);

        // Revoking an empty/unknown group is a no-op returning empty.
        assert!(t.revoke_group(g1).is_empty());
        assert!(t.revoke_group(gid(99)).is_empty());
        assert_eq!(t.len(), 2);

        // Released G1 addresses can be reallocated to a new G1 session.
        let a3 = t.admit(g1, None, None, &p, 500).unwrap();
        assert!(a3.address == a1.address || a3.address == a2.address);
        assert!(a3.generation > b2.generation);
    }

    // 9. remove_session: missing -> Ok(None); removing one does not
    //    affect siblings in the same group.
    #[test]
    fn remove_session_missing_and_sibling_isolation() {
        let mut t = GroupSessionTable::new();
        let p = pool(4);
        let g = gid(1);
        let r1 = t.admit(g, None, None, &p, 100).unwrap();
        let r2 = t.admit(g, None, None, &p, 200).unwrap();

        assert_eq!(t.remove_session(&sid(250)).unwrap(), None);
        assert_eq!(t.len(), 2);

        let removed = t.remove_session(&r1.session_id).unwrap().unwrap();
        assert_eq!(removed, r1);
        assert!(t.get(&r1.session_id).is_none());
        assert_eq!(t.get(&r2.session_id).unwrap(), &r2);
        assert!(t.contains_address(r2.address));
        assert!(!t.contains_address(r1.address));
        assert_eq!(t.len(), 1);

        // Removing again is Ok(None), not an error.
        assert_eq!(t.remove_session(&r1.session_id).unwrap(), None);
    }

    // 10. sessions_for_group sorted by admitted_at_us.
    #[test]
    fn sessions_for_group_sorted_by_admitted_at() {
        let mut t = GroupSessionTable::new();
        let p = pool(8);
        let g = gid(1);
        // Admit out of chronological order via now_us.
        let late = t.admit(g, Some(sid(1)), None, &p, 300).unwrap();
        let early = t.admit(g, Some(sid(2)), None, &p, 100).unwrap();
        let mid = t.admit(g, Some(sid(3)), None, &p, 200).unwrap();
        // Another group's session must not leak in.
        let _other = t.admit(gid(2), Some(sid(4)), None, &p, 50).unwrap();

        let got: Vec<GroupSessionRecord> =
            t.sessions_for_group(g).into_iter().cloned().collect();
        assert_eq!(got, vec![early, mid, late]);
    }

    // 11. Duplicate entries in dynamic_pool do not cause double issue.
    #[test]
    fn duplicate_pool_entries_no_double_allocation() {
        let mut t = GroupSessionTable::new();
        let p = vec![ip(1), ip(1), ip(1), ip(2), ip(2)];
        let r1 = t.admit(gid(1), None, None, &p, 100).unwrap();
        let r2 = t.admit(gid(1), None, None, &p, 200).unwrap();
        assert_eq!(r1.address, ip(1));
        assert_eq!(r2.address, ip(2));
        assert_ne!(r1.address, r2.address);
        // Pool now exhausted despite duplicates.
        assert!(t.admit(gid(1), None, None, &p, 300).is_err());
        assert_eq!(t.len(), 2);
    }

    // 12. Failed admits are side-effect free: len, existing records and
    //     address occupancy unchanged; the would-be session id/address
    //     of a failed admit remain usable afterwards.
    #[test]
    fn failed_admit_has_no_side_effects() {
        let mut t = GroupSessionTable::new();
        let p = pool(4);
        let g = gid(1);
        let base = t.admit(g, Some(sid(1)), None, &p, 100).unwrap();
        let snapshot_len = t.len();

        // Failures of each flavour:
        assert!(t.admit(g, Some(sid(1)), None, &p, 200).is_err()); // dup session
        assert!(t.admit(g, None, Some(base.address), &[], 200).is_err()); // dup addr
        assert!(t.admit(g, None, Some(Ipv4Addr::new(127, 0, 0, 1)), &[], 200).is_err());
        assert!(t.admit(GroupId([0u8; 16]), None, None, &p, 200).is_err());

        assert_eq!(t.len(), snapshot_len);
        assert_eq!(t.get(&sid(1)).unwrap(), &base);
        assert!(t.contains_address(base.address));

        // The session id / address a failed attempt tried to use are
        // still available (no half-record left behind).
        let ok = t.admit(g, Some(sid(2)), Some(ip(77)), &[], 300).unwrap();
        assert_eq!(ok.address, ip(77));
        assert_eq!(t.len(), snapshot_len + 1);
    }

    // 13. Persistent-replay simulation: run the same operation sequence
    //     on two fresh tables; get/len/contains_address must agree at
    //     every step. Deterministic because all session ids are explicit.
    #[test]
    fn replay_simulation_two_tables_agree() {
        fn run_sequence(t: &mut GroupSessionTable) -> Vec<Option<GroupSessionRecord>> {
            let p = pool(6);
            let mut log = Vec::new();
            log.push(t.admit(gid(1), Some(sid(1)), None, &p, 100).ok());
            log.push(t.admit(gid(2), Some(sid(2)), None, &p, 200).ok());
            log.push(t.admit(gid(1), Some(sid(3)), Some(ip(50)), &[], 300).ok());
            log.push(t.remove_session(&sid(2)).ok().flatten());
            log.push(t.admit(gid(2), Some(sid(4)), None, &p, 400).ok());
            log
        }

        let mut t1 = GroupSessionTable::new();
        let mut t2 = GroupSessionTable::new();
        let log1 = run_sequence(&mut t1);
        let log2 = run_sequence(&mut t2);
        assert_eq!(log1, log2);
        assert_eq!(t1.len(), 3);
        assert_eq!(t1.len(), t2.len());
        assert!(!t1.is_empty() && !t2.is_empty());

        for s in [sid(1), sid(2), sid(3), sid(4), sid(99)] {
            assert_eq!(t1.get(&s), t2.get(&s), "get mismatch for {s:?}");
        }
        for a in [ip(1), ip(2), ip(3), ip(50)] {
            assert_eq!(
                t1.contains_address(a),
                t2.contains_address(a),
                "contains_address mismatch for {a}"
            );
        }
        assert!(t1.get(&sid(2)).is_none()); // removed in sequence
        assert!(t1.contains_address(ip(50)));
        // sid(4) reuses the address freed by sid(2) (first free in pool).
        assert_eq!(t1.get(&sid(4)).unwrap().address, ip(2));
        assert_eq!(t1.get(&sid(4)).unwrap().generation, 4);
    }

    // 14. Random session ids: many admits all non-zero & unique,
    //     generations strictly increasing.
    #[test]
    fn random_session_ids_unique_nonzero() {
        let mut t = GroupSessionTable::new();
        let p = pool(64);
        let mut seen_sessions = HashSet::new();
        let mut seen_addrs = HashSet::new();
        let mut prev_gen = 0u64;
        for i in 0..32u64 {
            let r = t.admit(gid(1), None, None, &p, 1000 + i).unwrap();
            assert_ne!(r.session_id.0, [0u8; 16]);
            assert!(seen_sessions.insert(r.session_id));
            assert!(seen_addrs.insert(r.address));
            assert!(r.generation > prev_gen);
            prev_gen = r.generation;
        }
        assert_eq!(t.len(), 32);
    }

    // 15. Empty table basics + explicit records round-trip via get.
    #[test]
    fn empty_table_and_get_roundtrip() {
        let mut t = GroupSessionTable::new();
        assert!(t.is_empty());
        assert_eq!(t.len(), 0);
        assert!(t.get(&sid(1)).is_none());
        assert!(!t.contains_address(ip(1)));
        assert!(t.sessions_for_group(gid(1)).is_empty());

        let r = t
            .admit(gid(3), Some(sid(5)), Some(Ipv4Addr::new(192, 168, 1, 7)), &[], 4242)
            .unwrap();
        assert_eq!(r.group_id, gid(3));
        assert_eq!(r.admitted_at_us, 4242);
        assert!(!r.is_dynamic);
        assert_eq!(t.get(&sid(5)).unwrap(), &r);
        assert!(!t.is_empty());
    }

    // 16. All-zero requested session_id rejected; empty dynamic pool
    //     (dynamic mode) rejected without allocating anything.
    #[test]
    fn zero_session_id_and_empty_pool_rejected() {
        let mut t = GroupSessionTable::new();
        assert!(t
            .admit(gid(1), Some(GroupSessionId([0u8; 16])), None, &pool(2), 100)
            .is_err());
        assert!(t.admit(gid(1), None, None, &[], 100).is_err());
        assert!(t.is_empty());
    }
}