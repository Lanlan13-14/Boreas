//! Production shared-group session coordinator: thread-safe runtime
//! admission over the pure `group_session_core::GroupSessionTable`.
//!
//! Core data-plane code admits every Edge instance that presents a
//! shared-group credential through [`GroupSessionCoordinator`]:
//!
//! - one group may be connected from many instances concurrently, each
//!   instance receiving its own [`GroupSessionId`] and its own leased
//!   IPv4 address (dynamic pool or explicit static address);
//! - IPv4 allocation stays globally unique across groups (delegated to
//!   `GroupSessionTable` invariants), so a released address can be
//!   reused but an address held by an active session is never handed
//!   to a second active session;
//! - [`GroupSessionCoordinator::revoke_group`] flips the per-member
//!   `halt` atomic flag (observable immediately through every live
//!   [`GroupMemberHandle`]) and wakes any task waiting in
//!   [`GroupMemberHandle::wait_until_halted`], then frees the group's
//!   addresses;
//! - dropping or cloning a [`GroupMemberHandle`] never releases the
//!   lease: handles simply share the member entry. Address release is
//!   explicit via [`GroupSessionCoordinator::release`].
//!
//! Pure `std` (random session ids come from `GroupSessionTable`'s
//! `/dev/urandom` path): no `openssl` dependency, so this module
//! compiles and tests identically under default and OpenSSL features.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub use super::group_session_core::{GroupId, GroupSessionId, GroupSessionRecord};

use super::group_session_core::GroupSessionTable;

/// Maximum number of usable host addresses a coordinator pool may
/// contain. Guards `new()` against accidentally materialising a
/// multi-billion-entry candidate list for very short prefixes.
const MAX_POOL_ADDRESSES: u64 = 1 << 20;

/// One admitted group member. Shared (`Arc`) between the coordinator
/// table and every cloned [`GroupMemberHandle`] for that member, so
/// halting the member is visible through all outstanding handles.
#[derive(Debug)]
pub struct GroupMemberEntry {
    pub session_id: GroupSessionId,
    pub group_id: GroupId,
    pub lease_ip: Ipv4Addr,
    pub admitted_at_us: u64,
    pub generation: u64,
    /// Set to `true` when the member must stop forwarding its leased
    /// address (group revocation or this member's release). Data-plane
    /// loops poll this flag per packet/batch.
    pub halt: Arc<AtomicBool>,
    /// Signalled whenever `halt` transitions to `true`.
    pub wake: Arc<Condvar>,
    /// Pairs with `wake` for lost-wakeup-free waiting.
    wake_lock: Arc<Mutex<()>>,
}

impl GroupMemberEntry {
    fn new(record: &GroupSessionRecord) -> Self {
        Self {
            session_id: record.session_id,
            group_id: record.group_id,
            lease_ip: record.address,
            admitted_at_us: record.admitted_at_us,
            generation: record.generation,
            halt: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(Condvar::new()),
            wake_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn is_halted(&self) -> bool {
        self.halt.load(Ordering::SeqCst)
    }

    /// Alias matching the leased-address terminology.
    pub fn ip(&self) -> Ipv4Addr {
        self.lease_ip
    }

    /// Set `halt` and wake every waiter. Idempotent.
    pub fn signal_halt(&self) {
        {
            // Setting the flag under `wake_lock` pairs with the
            // check-then-wait sequence in `wait_until_halted`: either a
            // waiter observes the flag before waiting, or it is already
            // waiting (lock released by the wait) and the notify below
            // cannot be lost.
            let _guard = self
                .wake_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.halt.store(true, Ordering::SeqCst);
        }
        self.wake.notify_all();
    }

    /// Block until `halt` is set or `timeout` elapses. Returns the
    /// final halt state.
    pub fn wait_until_halted(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .wake_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if self.halt.load(Ordering::SeqCst) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return self.halt.load(Ordering::SeqCst);
            }
            let remaining = deadline - now;
            let (next_guard, timeout_result) = self
                .wake
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next_guard;
            if timeout_result.timed_out() {
                return self.halt.load(Ordering::SeqCst);
            }
        }
    }
}

/// Handle handed to the data plane for one admitted member.
///
/// Cloning is cheap and shares the underlying member entry (including
/// the `halt` flag). Dropping a handle does **not** release the IP:
/// the lease lives in the coordinator until `release` /
/// `revoke_group` is called, because a handle may be cloned into
/// several tasks and only the session teardown path knows when the
/// address is truly free.
#[derive(Clone, Debug)]
pub struct GroupMemberHandle {
    entry: Arc<GroupMemberEntry>,
}

impl GroupMemberHandle {
    fn from_entry(entry: Arc<GroupMemberEntry>) -> Self {
        Self { entry }
    }

    pub fn session_id(&self) -> GroupSessionId {
        self.entry.session_id
    }

    /// Raw 16-byte session id (same representation the admission API
    /// accepts as `requested_session` / `release` input).
    pub fn session_bytes(&self) -> [u8; 16] {
        self.entry.session_id.0
    }

    pub fn group_id(&self) -> GroupId {
        self.entry.group_id
    }

    /// Raw 16-byte group id.
    pub fn group_bytes(&self) -> [u8; 16] {
        self.entry.group_id.0
    }

    /// Leased IPv4 address bound to this session.
    pub fn lease_ip(&self) -> Ipv4Addr {
        self.entry.lease_ip
    }

    /// Alias for [`Self::lease_ip`].
    pub fn ip(&self) -> Ipv4Addr {
        self.entry.lease_ip
    }

    pub fn admitted_at_us(&self) -> u64 {
        self.entry.admitted_at_us
    }

    pub fn generation(&self) -> u64 {
        self.entry.generation
    }

    /// `Arc<AtomicBool>` halt flag shared with the coordinator entry:
    /// data-plane loops may hold and poll this directly.
    pub fn halt_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.entry.halt)
    }

    /// True once the group was revoked or this member was released.
    pub fn is_halted(&self) -> bool {
        self.entry.is_halted()
    }

    /// Ask this member (and only this member) to halt and wake its
    /// waiters. Does not release the IP lease; pair with
    /// `GroupSessionCoordinator::release` at teardown when the
    /// address should return to the pool.
    pub fn signal_halt(&self) {
        self.entry.signal_halt();
    }

    /// Block until halted or `timeout` elapses; returns the halt state.
    pub fn wait_until_halted(&self, timeout: Duration) -> bool {
        self.entry.wait_until_halted(timeout)
    }

    /// Shared member entry (handy for data-plane code that wants the
    /// `halt`/`wake` pair directly).
    pub fn entry(&self) -> Arc<GroupMemberEntry> {
        Arc::clone(&self.entry)
    }
}

#[derive(Debug)]
struct Inner {
    table: GroupSessionTable,
    members: HashMap<GroupSessionId, Arc<GroupMemberEntry>>,
}

/// Thread-safe coordinator around one [`GroupSessionTable`] plus a
/// candidate dynamic pool derived from a CIDR.
#[derive(Debug)]
pub struct GroupSessionCoordinator {
    inner: Mutex<Inner>,
    /// Usable host addresses of the constructor CIDR, in ascending
    /// order (network and broadcast addresses excluded).
    pool: Vec<Ipv4Addr>,
}

impl GroupSessionCoordinator {
    /// Build a coordinator whose dynamic pool is every usable host
    /// address of `pool_cidr/prefix_len` (network address, broadcast
    /// address — and for /31 and /32, where no address is usable —
    /// excluded). Rejects prefixes longer than /30 and pools larger
    /// than [`MAX_POOL_ADDRESSES`] hosts.
    pub fn new(pool_cidr: Ipv4Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 30 {
            return Err(format!(
                "pool prefix /{prefix_len} leaves no usable host addresses (prefix_len must be <= 30)"
            ));
        }
        let host_bits = 32u32 - u32::from(prefix_len);
        let host_count: u64 = 1u64 << host_bits;
        let usable = host_count - 2;
        if usable > MAX_POOL_ADDRESSES {
            return Err(format!(
                "pool {pool_cidr}/{prefix_len} has {usable} usable host addresses, exceeding the {MAX_POOL_ADDRESSES} address limit"
            ));
        }
        let mask: u32 = if prefix_len == 0 {
            0
        } else {
            u32::MAX << host_bits
        };
        let network = u32::from(pool_cidr) & mask;
        let mut pool = Vec::with_capacity(usable as usize);
        let mut addr = network + 1;
        // network+1 ..= broadcast-1  (broadcast = network | !mask)
        while addr < network | !mask {
            pool.push(Ipv4Addr::from(addr));
            addr += 1;
        }
        debug_assert_eq!(pool.len() as u64, usable);
        Ok(Self {
            inner: Mutex::new(Inner {
                table: GroupSessionTable::new(),
                members: HashMap::new(),
            }),
            pool,
        })
    }

    /// Coordinator with an explicit candidate pool (e.g. already
    /// filtered by the caller). Same admission semantics — the table
    /// itself guarantees an address is never leased to two active
    /// sessions — but no CIDR derivation or size cap.
    pub fn with_pool(pool: Vec<Ipv4Addr>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                table: GroupSessionTable::new(),
                members: HashMap::new(),
            }),
            pool,
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Candidate dynamic-pool addresses, ascending.
    pub fn pool(&self) -> &[Ipv4Addr] {
        &self.pool
    }

    pub fn pool_capacity(&self) -> usize {
        self.pool.len()
    }

    /// Admit one Edge instance of `group_id`.
    ///
    /// `requested_session` pins the session id (rejected if all-zero
    /// or already active in any group, mirroring `GroupSessionTable`);
    /// `None` draws a fresh random non-zero id. `static_ip` pins the
    /// leased address (rejected if invalid or already leased to any
    /// active session); `None` takes the first free dynamic-pool
    /// address. Errors are side-effect free.
    pub fn admit_member(
        &self,
        group_id: [u8; 16],
        requested_session: Option<[u8; 16]>,
        static_ip: Option<Ipv4Addr>,
        now_us: u64,
    ) -> Result<GroupMemberHandle, String> {
        let mut inner = self.lock_inner();
        let record = inner.table.admit(
            GroupId(group_id),
            requested_session.map(GroupSessionId),
            static_ip,
            &self.pool,
            now_us,
        )?;
        let entry = Arc::new(GroupMemberEntry::new(&record));
        inner.members.insert(record.session_id, Arc::clone(&entry));
        Ok(GroupMemberHandle::from_entry(entry))
    }

    /// Look up a live member handle by session id.
    pub fn handle_for(&self, session_id: [u8; 16]) -> Option<GroupMemberHandle> {
        let inner = self.lock_inner();
        inner
            .members
            .get(&GroupSessionId(session_id))
            .map(|entry| GroupMemberHandle::from_entry(Arc::clone(entry)))
    }

    /// Release one member: halt its waiters, drop it from the table so
    /// its address returns to the pool, and forget its entry.
    /// Returns `true` iff the session was active.
    pub fn release(&self, session_id: [u8; 16]) -> bool {
        let sid = GroupSessionId(session_id);
        let entry = {
            let mut inner = self.lock_inner();
            match inner.table.remove_session(&sid) {
                Ok(Some(_record)) => inner
                    .members
                    .remove(&sid)
                    .unwrap_or_else(|| panic!("group_runtime: table/member maps out of sync")),
                _ => return false,
            }
        };
        // Signal after unlocking so waiters re-acquiring coordinator
        // locks cannot deadlock against this call.
        entry.signal_halt();
        true
    }

    /// Revoke a whole group: halt every live member (visible at once
    /// through all outstanding handles), wake their waiters, remove
    /// them from the table and free their addresses. Returns the
    /// number of members affected. Other groups are untouched.
    pub fn revoke_group(&self, group_id: [u8; 16]) -> usize {
        let gid = GroupId(group_id);
        let (removed_records, entries) = {
            let mut inner = self.lock_inner();
            let records = inner.table.revoke_group(gid);
            let mut entries = Vec::with_capacity(records.len());
            for record in &records {
                if let Some(entry) = inner.members.remove(&record.session_id) {
                    entries.push(entry);
                }
            }
            (records, entries)
        };
        let affected = removed_records.len();
        for entry in &entries {
            entry.signal_halt();
        }
        affected
    }

    /// Active members of a group as `(session_id, lease_ip)` pairs,
    /// sorted by `(admitted_at_us, generation)` — the order the
    /// shared-TUN forwarder expects for per-IP delivery.
    pub fn active_sessions(&self, group_id: [u8; 16]) -> Vec<(GroupSessionId, Ipv4Addr)> {
        let inner = self.lock_inner();
        inner
            .table
            .sessions_for_group(GroupId(group_id))
            .iter()
            .map(|record| (record.session_id, record.address))
            .collect()
    }

    /// Active members of a group as full records.
    pub fn active_records(&self, group_id: [u8; 16]) -> Vec<GroupSessionRecord> {
        let inner = self.lock_inner();
        inner
            .table
            .sessions_for_group(GroupId(group_id))
            .iter()
            .map(|record| (*record).clone())
            .collect()
    }

    pub fn active_count(&self) -> usize {
        self.lock_inner().table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock_inner().table.is_empty()
    }

    /// True iff `ip` is currently leased to an active session.
    pub fn contains_address(&self, ip: Ipv4Addr) -> bool {
        self.lock_inner().table.contains_address(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Barrier;

    fn gid(fill: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = fill;
        b[15] = fill;
        b
    }

    fn sid(fill: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = fill;
        b[15] = fill.wrapping_add(1);
        b
    }

    fn coord(pool_cidr: Ipv4Addr, prefix_len: u8) -> GroupSessionCoordinator {
        GroupSessionCoordinator::new(pool_cidr, prefix_len).unwrap()
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 66, 0, last)
    }

    // 1. Four threads admit concurrently into the same group: distinct
    //    IPs, distinct non-zero session ids, distinct generations.
    #[test]
    fn concurrent_admits_same_group_get_distinct_ips_and_sessions() {
        let coordinator = Arc::new(coord(Ipv4Addr::new(10, 66, 0, 0), 29));
        let group = gid(1);
        let barrier = Arc::new(Barrier::new(4));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&coordinator);
            let b = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                b.wait();
                c.admit_member(group, None, None, 1_000).unwrap()
            }));
        }
        let handles: Vec<GroupMemberHandle> =
            threads.into_iter().map(|t| t.join().unwrap()).collect();

        let sessions: HashSet<GroupSessionId> =
            handles.iter().map(|h| h.session_id()).collect();
        let ips: HashSet<Ipv4Addr> = handles.iter().map(|h| h.lease_ip()).collect();
        let generations: HashSet<u64> = handles.iter().map(|h| h.generation()).collect();
        assert_eq!(sessions.len(), 4);
        assert_eq!(ips.len(), 4);
        assert_eq!(generations.len(), 4);
        for h in &handles {
            assert_ne!(h.session_bytes(), [0u8; 16]);
            assert!(!h.is_halted());
            assert!(coordinator.pool().contains(&h.lease_ip()));
        }
        assert_eq!(coordinator.active_sessions(group).len(), 4);
        // Generations succeeded-admission order starts at 1.
        assert_eq!(*generations.iter().min().unwrap(), 1);
        assert_eq!(*generations.iter().max().unwrap(), 4);
    }

    // 2. revoke_group halts every group member's atomic flag
    //    (immediately visible through already-issued handles) and a
    //    waiter blocked in wait_until_halted wakes; group B untouched.
    #[test]
    fn revoke_group_halts_all_group_members_only() {
        let coordinator = Arc::new(coord(Ipv4Addr::new(10, 66, 0, 0), 28));
        let group_a = gid(1);
        let group_b = gid(2);
        let a1 = coordinator.admit_member(group_a, None, None, 10).unwrap();
        let a2 = coordinator.admit_member(group_a, None, None, 20).unwrap();
        let b1 = coordinator.admit_member(group_b, None, None, 30).unwrap();
        let b_ip = b1.lease_ip();

        let waiter = a1.clone();
        let waiter_thread = std::thread::spawn(move || {
            waiter.wait_until_halted(Duration::from_secs(10))
        });

        assert_eq!(coordinator.revoke_group(group_a), 2);
        // Already-issued handles observe the halt immediately.
        assert!(a1.is_halted());
        assert!(a2.is_halted());
        assert!(a1.halt_flag().load(Ordering::SeqCst));
        assert!(waiter_thread.join().unwrap(), "waiter must wake halted");

        // Group B completely unaffected.
        assert!(!b1.is_halted());
        assert!(!b1.halt_flag().load(Ordering::SeqCst));
        assert_eq!(b1.lease_ip(), b_ip);
        assert!(coordinator.active_sessions(group_a).is_empty());
        assert_eq!(coordinator.active_sessions(group_b).len(), 1);
        assert!(coordinator.contains_address(b_ip));

        // Revoking again (or an unknown group) affects nobody.
        assert_eq!(coordinator.revoke_group(group_a), 0);
        assert_eq!(coordinator.revoke_group(gid(99)), 0);
        assert!(!b1.is_halted());
    }

    // 3. release() returns the address to the pool for reuse while a
    //    still-active sibling keeps its own (different) address; the
    //    released member is halted, the sibling is not.
    #[test]
    fn release_frees_address_for_reuse_without_stealing_sibling() {
        let coordinator = coord(Ipv4Addr::new(10, 66, 0, 0), 29);
        let group = gid(1);
        // /29 pool is .1 ..= .6, first-free allocation.
        let first = coordinator.admit_member(group, None, None, 10).unwrap();
        let sibling = coordinator.admit_member(group, None, None, 20).unwrap();
        assert_eq!(first.lease_ip(), ip(1));
        assert_eq!(sibling.lease_ip(), ip(2));

        assert!(coordinator.release(first.session_bytes()));
        assert!(first.is_halted());
        assert!(!sibling.is_halted());
        assert!(!coordinator.contains_address(ip(1)));
        assert!(coordinator.contains_address(ip(2)));

        // Double release / unknown session release: false, no-op.
        assert!(!coordinator.release(first.session_bytes()));
        assert!(!coordinator.release(sid(77)));

        // The freed address is the first free one and is reused by a
        // new member; the sibling's address is never handed out twice.
        let newcomer = coordinator.admit_member(group, None, None, 30).unwrap();
        assert_eq!(newcomer.lease_ip(), ip(1));
        assert_ne!(newcomer.lease_ip(), sibling.lease_ip());
        assert_ne!(newcomer.session_id(), sibling.session_id());
        let active = coordinator.active_sessions(group);
        assert_eq!(active.len(), 2);
        assert!(active.contains(&(sibling.session_id(), ip(2))));
        assert!(active.contains(&(newcomer.session_id(), ip(1))));
    }

    // 4. Pool of exactly 2 usable addresses: third admit errors
    //    without preempting; after a release, retry succeeds.
    #[test]
    fn pool_exhaustion_third_admit_fails_until_release() {
        // 10.66.0.0/30 -> usable .1, .2
        let coordinator = coord(Ipv4Addr::new(10, 66, 0, 0), 30);
        assert_eq!(coordinator.pool_capacity(), 2);
        let group = gid(1);
        let h1 = coordinator.admit_member(group, None, None, 10).unwrap();
        let h2 = coordinator.admit_member(group, None, None, 20).unwrap();
        assert_eq!(h1.lease_ip(), ip(1));
        assert_eq!(h2.lease_ip(), ip(2));

        let err = coordinator.admit_member(group, None, None, 30).unwrap_err();
        assert!(err.contains("exhausted"), "unexpected error: {err}");
        // Failure is side-effect free: holders keep their addresses.
        assert_eq!(coordinator.active_sessions(group).len(), 2);
        assert!(!h1.is_halted() && !h2.is_halted());

        assert!(coordinator.release(h1.session_bytes()));
        let h3 = coordinator.admit_member(group, None, None, 40).unwrap();
        assert_eq!(h3.lease_ip(), ip(1), "freed slot must be reusable");
        assert_eq!(coordinator.active_sessions(group).len(), 2);
    }

    // 5. Static IP: the same static address requested twice in one
    //    group fails the second time (original keeps it); a distinct
    //    static address succeeds; dynamic allocation never takes a
    //    statically leased address even when it is in the pool.
    #[test]
    fn static_ip_conflict_rejected_and_dynamic_never_steals_static() {
        let coordinator = coord(Ipv4Addr::new(10, 66, 0, 0), 29);
        let group = gid(1);
        let first = coordinator
            .admit_member(group, Some(sid(1)), Some(ip(3)), 10)
            .unwrap();
        assert_eq!(first.lease_ip(), ip(3));

        let err = coordinator
            .admit_member(group, Some(sid(2)), Some(ip(3)), 20)
            .unwrap_err();
        assert!(err.contains("already allocated"), "unexpected error: {err}");
        assert_eq!(coordinator.active_sessions(group).len(), 1);
        assert_eq!(first.lease_ip(), ip(3));
        assert!(!first.is_halted());

        // Dynamic admits skip .3 (leased statically) and stay unique.
        let dyn1 = coordinator.admit_member(group, None, None, 30).unwrap();
        let dyn2 = coordinator.admit_member(group, None, None, 40).unwrap();
        assert_eq!(dyn1.lease_ip(), ip(1));
        assert_eq!(dyn2.lease_ip(), ip(2));
        assert_ne!(dyn1.lease_ip(), ip(3));
        assert_ne!(dyn2.lease_ip(), ip(3));

        // Distinct static address outside the pool works too.
        let other = coordinator
            .admit_member(group, Some(sid(9)), Some(ip(200)), 50)
            .unwrap();
        assert_eq!(other.lease_ip(), ip(200));
    }

    // 6. Requested session-id conflicts (same id twice, incl. cross
    //    group) and all-zero ids are rejected with no side effects;
    //    zero group id rejected too.
    #[test]
    fn requested_session_conflicts_and_zero_ids_rejected() {
        let coordinator = coord(Ipv4Addr::new(10, 66, 0, 0), 29);
        let group = gid(1);
        let first = coordinator
            .admit_member(group, Some(sid(5)), None, 10)
            .unwrap();
        assert!(coordinator
            .admit_member(group, Some(sid(5)), None, 20)
            .is_err());
        assert!(coordinator
            .admit_member(gid(2), Some(sid(5)), None, 30)
            .is_err());
        assert!(coordinator
            .admit_member(group, Some([0u8; 16]), None, 40)
            .is_err());
        assert!(coordinator
            .admit_member([0u8; 16], None, None, 50)
            .is_err());
        assert_eq!(coordinator.active_count(), 1);
        assert_eq!(first.lease_ip(), ip(1));
        assert!(!first.is_halted());
    }

    // 7. Dropping (and cloning) handles never releases the lease:
    //    dropping every handle keeps the address held until the
    //    explicit release; active_sessions still lists the member.
    #[test]
    fn dropping_handle_does_not_release_lease() {
        let coordinator = coord(Ipv4Addr::new(10, 66, 0, 0), 30);
        let group = gid(1);
        let session_bytes;
        {
            let handle = coordinator.admit_member(group, None, None, 10).unwrap();
            session_bytes = handle.session_bytes();
            let clone = handle.clone();
            assert_eq!(clone.lease_ip(), handle.lease_ip());
            // handle + clone dropped here
        }
        // Lease still held: pool of 2, one taken; only one more fits.
        let second = coordinator.admit_member(group, None, None, 20).unwrap();
        assert_eq!(second.lease_ip(), ip(2));
        assert!(coordinator.admit_member(group, None, None, 30).is_err());
        assert_eq!(coordinator.active_sessions(group).len(), 2);
        assert!(coordinator
            .active_sessions(group)
            .iter()
            .any(|(s, _)| s.0 == session_bytes));

        // Explicit release frees it for a new admit.
        assert!(coordinator.release(session_bytes));
        let third = coordinator.admit_member(group, None, None, 40).unwrap();
        assert_eq!(third.lease_ip(), ip(1));
    }

    // 8. CIDR pool derivation: network/broadcast excluded, non-aligned
    //    pool_cidr masked to its network, /31+/32 and oversized pools
    //    rejected; generations keep increasing across releases.
    #[test]
    fn pool_derivation_and_rejections() {
        // 10.66.0.9/29 -> network .8, usable .9 ..= .14
        let c = coord(Ipv4Addr::new(10, 66, 0, 9), 29);
        let expected: Vec<Ipv4Addr> = (9..=14).map(ip).collect();
        assert_eq!(c.pool(), expected.as_slice());

        assert!(GroupSessionCoordinator::new(ip(1), 31).is_err());
        assert!(GroupSessionCoordinator::new(ip(1), 32).is_err());
        assert!(GroupSessionCoordinator::new(ip(1), 33).is_err());
        // /10 has ~4M usable hosts > limit.
        assert!(GroupSessionCoordinator::new(Ipv4Addr::new(10, 0, 0, 0), 10).is_err());

        let group = gid(3);
        let h1 = c.admit_member(group, None, None, 100).unwrap();
        assert_eq!(h1.generation(), 1);
        assert_eq!(h1.lease_ip(), ip(9));
        assert!(c.release(h1.session_bytes()));
        let h2 = c.admit_member(group, None, None, 200).unwrap();
        assert_eq!(h2.generation(), 2);
        assert_eq!(h2.lease_ip(), ip(9), "first-free reuse after release");
        assert_eq!(h2.admitted_at_us(), 200);
    }

    // 9. wait_until_halted times out (returns false) for a live member
    //    and returns true immediately after a per-member halt signal.
    #[test]
    fn wait_until_halted_timeout_then_signal() {
        let coordinator = coord(Ipv4Addr::new(10, 66, 0, 0), 29);
        let handle = coordinator.admit_member(gid(1), None, None, 10).unwrap();
        assert!(!handle.wait_until_halted(Duration::from_millis(30)));
        handle.signal_halt();
        assert!(handle.is_halted());
        assert!(handle.wait_until_halted(Duration::from_secs(1)));
        // Halting via the handle does not release the lease by itself.
        assert!(coordinator.contains_address(handle.lease_ip()));
        assert!(coordinator.release(handle.session_bytes()));
        assert!(!coordinator.contains_address(handle.lease_ip()));
    }

    // 10. At 2x pool capacity with churn (admit/release racing across
    //     threads and groups), no address is ever held by two active
    //     sessions at once, and the final table is consistent.
    #[test]
    fn concurrent_churn_never_double_leases_an_address() {
        let coordinator = Arc::new(coord(Ipv4Addr::new(10, 66, 0, 0), 29));
        let group = gid(7);
        let mut threads = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&coordinator);
            threads.push(std::thread::spawn(move || {
                let mut held: Vec<GroupMemberHandle> = Vec::new();
                let mut seen_ips: HashSet<Ipv4Addr> = HashSet::new();
                for round in 0..25u64 {
                    match c.admit_member(group, None, None, round) {
                        Ok(h) => {
                            // A just-admitted lease must not collide
                            // with any session the coordinator lists.
                            let ip = h.lease_ip();
                            let active = c.active_sessions(group);
                            let holders: Vec<_> =
                                active.iter().filter(|(_, a)| *a == ip).collect();
                            assert_eq!(
                                holders.len(),
                                1,
                                "address {ip} listed for multiple active sessions"
                            );
                            seen_ips.insert(ip);
                            held.push(h);
                        }
                        Err(_) => {
                            // Pool momentarily full: drop the oldest
                            // lease to make room (release is the only
                            // way an address returns; never preempted).
                            // With nothing held locally the failure is
                            // another thread's leases filling the pool.
                            if !held.is_empty() {
                                let old = held.remove(0);
                                assert!(c.release(old.session_bytes()));
                            }
                        }
                    }
                }
                held
            }));
        }
        let mut still_held: Vec<GroupMemberHandle> = Vec::new();
        for t in threads {
            still_held.extend(t.join().unwrap());
        }
        // Whatever remains held is listed exactly once, IPs unique.
        let active = coordinator.active_sessions(group);
        let active_ips: HashSet<Ipv4Addr> = active.iter().map(|(_, a)| *a).collect();
        assert_eq!(active_ips.len(), active.len());
        for h in &still_held {
            assert!(active_ips.contains(&h.lease_ip()));
        }
        assert_eq!(active.len(), still_held.len());
    }
}
